// API client for the CCG console.
//
// This module is a view + request sender only. It contains no local
// authorization decision and no AWS mutation client. Every mutation is a
// versioned request to the authenticated API, which delegates to the
// AgentCore Gateway Policy Engine. The browser never flips a finding or policy
// to "authorized" on its own; it only reflects server-confirmed state.
//
// Every response is untrusted: TypeScript types are not checked at runtime, so
// each payload passes a hand-rolled guard before it reaches the UI. Error
// messages shown to the user are fixed strings; raw fetch/network error text
// is never surfaced.

export type EnforcementMode = "LOG_ONLY" | "ACTIVE";

export type PolicyState = {
  policy_engine_id: string;
  // The version the server currently reports as effective. The console treats
  // this as the activation target rather than hardcoding a version literal.
  policy_set_version: string;
  enforcement_mode: EnforcementMode;
  generation: number;
  updated_by: string;
  updated_at: string;
};

export type Finding = {
  finding_id: string;
  rule_id: string;
  severity: string;
  title: string;
  target_arn: string;
  status: string;
};

export type Decision = "ALLOW" | "DENY";

// Mirrors src/ccg/contracts.py DecisionEvidence (§4.2). Rendered per finding so
// a reviewer sees determining policy IDs, policy version, action id, and
// timestamp — the evidence demanded by ACC-02..ACC-06 and ACC-11.
export type DecisionEvidence = {
  decision_id: string;
  request_id: string;
  correlation_id: string;
  actor: string;
  gateway_id: string;
  action_id: string;
  target: string;
  decision: Decision;
  determining_policy_ids: string[];
  policy_set_version: string;
  enforcement_mode: EnforcementMode;
  validation_errors: string[];
  created_at: string;
};

export type ActivationRequest = {
  requestedVersion: string;
  expectedGeneration: number;
  reason: string;
  activate: boolean;
};

export const REQUEST_TIMEOUT_MS = 10_000;
export const MAX_REASON_LENGTH = 200;
// Per-finding evidence fetches are capped until the API offers a batch
// endpoint (e.g. GET /decisions?finding_id=a&finding_id=b), which is the
// right long-term fix for the N+1 read pattern.
export const MAX_EVIDENCE_FETCHES = 25;
// Custom request header. Sent on every request: it is the correlation ID and,
// because a cross-site form or simple request cannot set it, the server can
// require it as an anti-CSRF signal (see README).
export const REQUEST_ID_HEADER = "X-CCG-Request-Id";

// User-facing messages are fixed strings. Nothing from the network, the
// response body, or an exception is interpolated into them.
export const MESSAGES = {
  unauthenticated: "Your session is missing or has expired. Sign in and try again.",
  forbidden: "You are not permitted to perform this action.",
  conflict:
    "API request failed: 409. The policy state changed on the server and has been refreshed. Review it and try again.",
  timeout: "The request timed out. Try again.",
  network: "Unable to reach the API. Try again.",
  invalidResponse: "The API returned an unexpected response.",
  config: "Console misconfigured: NEXT_PUBLIC_API_BASE_URL must be empty (same-origin) or an https URL.",
  reasonTooLong: `The reason must be at most ${MAX_REASON_LENGTH} characters.`,
  generic: "Unable to load compliance state.",
} as const;

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status = 0) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export class ApiConfigError extends ApiError {
  constructor() {
    super(MESSAGES.config, 0);
    this.name = "ApiConfigError";
  }
}

// NEXT_PUBLIC_* values are inlined into the public bundle: never put a secret
// here. Only same-origin (empty) or an https origin/path is accepted.
export function validateApiBaseUrl(raw: string | undefined): string {
  const value = (raw ?? "").trim();
  if (value === "") return "";
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ApiConfigError();
  }
  if (url.protocol !== "https:" || url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
    throw new ApiConfigError();
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
}

function newRequestId(): string {
  return globalThis.crypto.randomUUID();
}

function messageForStatus(status: number): string {
  if (status === 401) return MESSAGES.unauthenticated;
  if (status === 403) return MESSAGES.forbidden;
  if (status === 409) return MESSAGES.conflict;
  return `API request failed: ${status}`;
}

function isTimeout(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "name" in err &&
    ((err as { name: unknown }).name === "TimeoutError" || (err as { name: unknown }).name === "AbortError")
  );
}

async function send(path: string, init?: RequestInit): Promise<Response> {
  const base = validateApiBaseUrl(process.env.NEXT_PUBLIC_API_BASE_URL);
  let response: Response;
  try {
    response = await fetch(`${base}${path}`, {
      ...init,
      credentials: "include",
      cache: "no-store",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: {
        "content-type": "application/json",
        [REQUEST_ID_HEADER]: newRequestId(),
      },
    });
  } catch (err) {
    throw new ApiError(isTimeout(err) ? MESSAGES.timeout : MESSAGES.network);
  }
  if (!response.ok) {
    throw new ApiError(messageForStatus(response.status), response.status);
  }
  return response;
}

async function sendJson<T>(path: string, parse: (value: unknown) => T, init?: RequestInit): Promise<T> {
  const response = await send(path, init);
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new ApiError(MESSAGES.invalidResponse, response.status);
  }
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new ApiError(MESSAGES.invalidResponse, response.status);
  }
  try {
    return parse(payload);
  } catch {
    throw new ApiError(MESSAGES.invalidResponse, response.status);
  }
}

// --- runtime guards (hand-rolled; throw on any mismatch) ---------------------

function fail(): never {
  throw new Error("invalid payload");
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return fail();
  return value as Record<string, unknown>;
}

function readString(record: Record<string, unknown>, key: string): string {
  const value = record[key];
  return typeof value === "string" ? value : fail();
}

function readStringArray(record: Record<string, unknown>, key: string): string[] {
  const value = record[key];
  if (!Array.isArray(value)) return fail();
  return value.map((item) => (typeof item === "string" ? item : fail()));
}

function readEnforcementMode(record: Record<string, unknown>, key: string): EnforcementMode {
  const value = record[key];
  return value === "LOG_ONLY" || value === "ACTIVE" ? value : fail();
}

function readDecision(record: Record<string, unknown>, key: string): Decision {
  const value = record[key];
  return value === "ALLOW" || value === "DENY" ? value : fail();
}

export function parsePolicyState(value: unknown): PolicyState {
  const r = asRecord(value);
  const generation = r.generation;
  if (typeof generation !== "number" || !Number.isSafeInteger(generation) || generation < 0) fail();
  return {
    policy_engine_id: readString(r, "policy_engine_id"),
    policy_set_version: readString(r, "policy_set_version"),
    enforcement_mode: readEnforcementMode(r, "enforcement_mode"),
    generation: generation as number,
    updated_by: readString(r, "updated_by"),
    updated_at: readString(r, "updated_at"),
  };
}

export function parseFinding(value: unknown): Finding {
  const r = asRecord(value);
  return {
    finding_id: readString(r, "finding_id"),
    rule_id: readString(r, "rule_id"),
    severity: readString(r, "severity"),
    title: readString(r, "title"),
    target_arn: readString(r, "target_arn"),
    status: readString(r, "status"),
  };
}

export function parseDecisionEvidence(value: unknown): DecisionEvidence {
  const r = asRecord(value);
  return {
    decision_id: readString(r, "decision_id"),
    request_id: readString(r, "request_id"),
    correlation_id: readString(r, "correlation_id"),
    actor: readString(r, "actor"),
    gateway_id: readString(r, "gateway_id"),
    action_id: readString(r, "action_id"),
    target: readString(r, "target"),
    decision: readDecision(r, "decision"),
    determining_policy_ids: readStringArray(r, "determining_policy_ids"),
    policy_set_version: readString(r, "policy_set_version"),
    enforcement_mode: readEnforcementMode(r, "enforcement_mode"),
    validation_errors: readStringArray(r, "validation_errors"),
    created_at: readString(r, "created_at"),
  };
}

function parseList<T>(value: unknown, key: string, parseItem: (item: unknown) => T): T[] {
  const list = asRecord(value)[key];
  if (!Array.isArray(list)) return fail();
  return list.map(parseItem);
}

// --- endpoints ---------------------------------------------------------------

export function getPolicyState(): Promise<PolicyState> {
  return sendJson("/policy", parsePolicyState);
}

export function getFindings(): Promise<Finding[]> {
  return sendJson("/findings", (value) => parseList(value, "findings", parseFinding));
}

// Read-only decision evidence for a finding (GET /decisions?finding_id=...),
// wired to the endpoint added in task 5.1. Returns an empty list when no
// evidence has been recorded yet.
export function getDecisionEvidence(findingId: string): Promise<DecisionEvidence[]> {
  const query = new URLSearchParams({ finding_id: findingId });
  return sendJson(`/decisions?${query.toString()}`, (value) =>
    parseList(value, "decisions", parseDecisionEvidence),
  );
}

// Build an activation request from server-reported state. The requested
// version is the version the server advertises as effective (`policy_set_version`)
// and the optimistic-concurrency guard is the server's `generation`. There is
// no hardcoded version literal: the console can only ask the server to confirm
// a version the server itself reported.
export function activationRequestFromState(state: PolicyState, reason: string): ActivationRequest {
  return {
    requestedVersion: state.policy_set_version,
    expectedGeneration: state.generation,
    reason,
    // Toggle relative to the server-confirmed mode; the server still decides
    // whether the change is accepted.
    activate: state.enforcement_mode !== "ACTIVE",
  };
}

export async function requestPolicyActivation(input: ActivationRequest): Promise<void> {
  if (input.reason.length > MAX_REASON_LENGTH) {
    throw new ApiError(MESSAGES.reasonTooLong);
  }
  // The success body is not trusted or used: the UI re-reads server state.
  await send("/policy/activation", {
    method: "POST",
    body: JSON.stringify(input),
  });
}
