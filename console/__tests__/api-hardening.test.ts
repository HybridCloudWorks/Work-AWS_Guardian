import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiConfigError,
  ApiError,
  getDecisionEvidence,
  getFindings,
  getPolicyState,
  MAX_REASON_LENGTH,
  MESSAGES,
  REQUEST_ID_HEADER,
  REQUEST_TIMEOUT_MS,
  requestPolicyActivation,
  validateApiBaseUrl,
} from "../lib/api";

const validState = {
  policy_engine_id: "pe-1",
  policy_set_version: "v-server",
  enforcement_mode: "LOG_ONLY",
  generation: 3,
  updated_by: "admin",
  updated_at: "2026-10-10T00:00:00Z",
};

const validDecision = {
  decision_id: "d1",
  request_id: "r1",
  correlation_id: "c1",
  actor: "a",
  gateway_id: "gw",
  action_id: "act",
  target: "t",
  decision: "DENY",
  determining_policy_ids: ["p"],
  policy_set_version: "v",
  enforcement_mode: "LOG_ONLY",
  validation_errors: [],
  created_at: "2026-10-10T00:01:00Z",
};

function stubFetch(
  body: unknown,
  opts: { ok?: boolean; status?: number; contentType?: string | null; jsonThrows?: boolean } = {},
) {
  const { ok = true, status = 200, contentType = "application/json", jsonThrows = false } = opts;
  const headers = new Headers();
  if (contentType !== null) headers.set("content-type", contentType);
  const mock = vi.fn().mockResolvedValue({
    ok,
    status,
    headers,
    json: async () => {
      if (jsonThrows) throw new SyntaxError("Unexpected token <");
      return body;
    },
  } as Response);
  vi.stubGlobal("fetch", mock);
  return mock;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("request hardening", () => {
  it("sends no-store, credentials, a timeout signal, and a UUID request-id header", async () => {
    const mock = stubFetch(validState);
    await getPolicyState();
    const init = mock.mock.calls[0][1] as RequestInit;
    expect(init.cache).toBe("no-store");
    expect(init.credentials).toBe("include");
    expect(init.signal).toBeInstanceOf(AbortSignal);
    const headers = init.headers as Record<string, string>;
    expect(headers[REQUEST_ID_HEADER]).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("uses a fresh request id per request", async () => {
    const mock = stubFetch(validState);
    await getPolicyState();
    await getPolicyState();
    const ids = mock.mock.calls.map((c) => (c[1].headers as Record<string, string>)[REQUEST_ID_HEADER]);
    expect(new Set(ids).size).toBe(2);
  });

  it("maps a timeout to a fixed message and never leaks raw error text", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new DOMException("secret-host.internal timed out", "TimeoutError")),
    );
    const err = await getPolicyState().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toBe(MESSAGES.timeout);
    expect((err as ApiError).message).not.toContain("secret-host");
  });

  it("maps an abort to the timeout message and other network errors to a fixed message", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new DOMException("x", "AbortError")));
    await expect(getPolicyState()).rejects.toThrow(MESSAGES.timeout);
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch https://10.0.0.5")));
    await expect(getPolicyState()).rejects.toThrow(MESSAGES.network);
  });

  it("uses a real timeout of 10 seconds", () => {
    expect(REQUEST_TIMEOUT_MS).toBe(10_000);
  });

  it("returns fixed messages for 401 and 403", async () => {
    stubFetch({}, { ok: false, status: 401 });
    await expect(getFindings()).rejects.toThrow(MESSAGES.unauthenticated);
    stubFetch({}, { ok: false, status: 403 });
    await expect(getFindings()).rejects.toThrow(MESSAGES.forbidden);
  });
});

describe("response validation", () => {
  it("rejects a non-JSON content type", async () => {
    stubFetch(validState, { contentType: "text/html" });
    await expect(getPolicyState()).rejects.toThrow(MESSAGES.invalidResponse);
  });

  it("rejects a missing content type", async () => {
    stubFetch(validState, { contentType: null });
    await expect(getPolicyState()).rejects.toThrow(MESSAGES.invalidResponse);
  });

  it("rejects an unparseable body", async () => {
    stubFetch(null, { jsonThrows: true });
    await expect(getPolicyState()).rejects.toThrow(MESSAGES.invalidResponse);
  });

  it.each([
    ["null", null],
    ["array", []],
    ["empty object", {}],
    ["unknown enforcement_mode", { ...validState, enforcement_mode: "ENFORCE" }],
    ["lowercase mode", { ...validState, enforcement_mode: "active" }],
    ["string generation", { ...validState, generation: "3" }],
    ["negative generation", { ...validState, generation: -1 }],
    ["fractional generation", { ...validState, generation: 1.5 }],
    ["non-string version", { ...validState, policy_set_version: 7 }],
  ])("rejects malformed policy state: %s", async (_name, body) => {
    stubFetch(body);
    await expect(getPolicyState()).rejects.toThrow(MESSAGES.invalidResponse);
  });

  it.each([
    ["missing findings key", {}],
    ["findings not an array", { findings: "x" }],
    ["finding item not an object", { findings: [1] }],
    ["finding missing title", { findings: [{ finding_id: "f", rule_id: "r", severity: "H", target_arn: "a", status: "OPEN" }] }],
  ])("rejects malformed findings: %s", async (_name, body) => {
    stubFetch(body);
    await expect(getFindings()).rejects.toThrow(MESSAGES.invalidResponse);
  });

  it.each([
    ["unknown decision", { ...validDecision, decision: "MAYBE" }],
    ["unknown mode", { ...validDecision, enforcement_mode: "ENFORCE" }],
    ["policy ids not strings", { ...validDecision, determining_policy_ids: [1] }],
    ["validation_errors missing", { ...validDecision, validation_errors: undefined }],
  ])("rejects malformed decision evidence: %s", async (_name, record) => {
    stubFetch({ decisions: [record] });
    await expect(getDecisionEvidence("f1")).rejects.toThrow(MESSAGES.invalidResponse);
  });

  it("accepts an empty findings list", async () => {
    stubFetch({ findings: [] });
    await expect(getFindings()).resolves.toEqual([]);
  });
});

describe("requestPolicyActivation", () => {
  it("rejects a reason longer than the cap before sending", async () => {
    const mock = stubFetch({});
    await expect(
      requestPolicyActivation({
        requestedVersion: "v",
        expectedGeneration: 1,
        reason: "x".repeat(MAX_REASON_LENGTH + 1),
        activate: true,
      }),
    ).rejects.toThrow(MESSAGES.reasonTooLong);
    expect(mock).not.toHaveBeenCalled();
  });

  it("accepts a reason exactly at the cap", async () => {
    const mock = stubFetch({});
    await requestPolicyActivation({
      requestedVersion: "v",
      expectedGeneration: 1,
      reason: "x".repeat(MAX_REASON_LENGTH),
      activate: true,
    });
    expect(mock).toHaveBeenCalledTimes(1);
  });
});

describe("validateApiBaseUrl", () => {
  it.each([[undefined], [""], ["   "]])("treats %j as same-origin", (raw) => {
    expect(validateApiBaseUrl(raw)).toBe("");
  });

  it("accepts https and strips a trailing slash", () => {
    expect(validateApiBaseUrl("https://api.example.com/")).toBe("https://api.example.com");
    expect(validateApiBaseUrl("https://api.example.com/v1/")).toBe("https://api.example.com/v1");
  });

  it.each([
    ["http://api.example.com"],
    ["//api.example.com"],
    ["api.example.com"],
    ["ftp://api.example.com"],
    ["javascript:alert(1)"],
    ["https://user:pw@api.example.com"],
    ["https://api.example.com/?x=1"],
  ])("rejects %s", (raw) => {
    expect(() => validateApiBaseUrl(raw)).toThrow(ApiConfigError);
  });

  it("fails requests with a clear error when the env base URL is http", async () => {
    vi.stubEnv("NEXT_PUBLIC_API_BASE_URL", "http://insecure.example.com");
    const mock = stubFetch(validState);
    await expect(getPolicyState()).rejects.toThrow(MESSAGES.config);
    expect(mock).not.toHaveBeenCalled();
  });

  it("prefixes requests with a valid https base URL", async () => {
    vi.stubEnv("NEXT_PUBLIC_API_BASE_URL", "https://api.example.com");
    const mock = stubFetch(validState);
    await getPolicyState();
    expect(mock.mock.calls[0][0]).toBe("https://api.example.com/policy");
  });
});
