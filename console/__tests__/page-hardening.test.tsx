import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import ErrorBoundary from "../app/error";
import HomePage from "../app/page";
import { MAX_EVIDENCE_FETCHES, MAX_REASON_LENGTH, MESSAGES } from "../lib/api";

const policyState = {
  policy_engine_id: "pe-1",
  policy_set_version: "2026-10-10T00:00:00Z",
  enforcement_mode: "LOG_ONLY",
  generation: 7,
  updated_by: "admin@example.com",
  updated_at: "2026-10-10T00:00:00Z",
};

const HOSTILE = "<img src=x onerror=alert(1)>";

function finding(id: string, overrides: Record<string, string> = {}) {
  return {
    finding_id: id,
    rule_id: "r",
    severity: "HIGH",
    title: `title-${id}`,
    target_arn: `arn:${id}`,
    status: "OPEN",
    ...overrides,
  };
}

type Route = { body: unknown; ok?: boolean; status?: number; contentType?: string };

function routeFetch(router: (url: string, init?: RequestInit) => Route) {
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const { body, ok = true, status = 200, contentType = "application/json" } = router(url, init);
    return {
      ok,
      status,
      headers: new Headers({ "content-type": contentType }),
      json: async () => body,
    } as Response;
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function basicRouter(overrides: Partial<Record<string, Route>> = {}) {
  return (url: string): Route => {
    if (url.startsWith("/policy/activation")) return overrides.activation ?? { body: {} };
    if (url.startsWith("/policy")) return overrides.policy ?? { body: policyState };
    if (url.startsWith("/findings")) return overrides.findings ?? { body: { findings: [] } };
    if (url.startsWith("/decisions")) return overrides.decisions ?? { body: { decisions: [] } };
    return { body: {} };
  };
}

function activationCalls(fetchMock: ReturnType<typeof routeFetch>) {
  return fetchMock.mock.calls.filter((call) => String(call[0]).startsWith("/policy/activation"));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("hostile content renders as inert text", () => {
  it("does not create elements from title, target_arn, or evidence strings", async () => {
    routeFetch(
      basicRouter({
        findings: { body: { findings: [finding("f1", { title: HOSTILE, target_arn: HOSTILE })] } },
        decisions: {
          body: {
            decisions: [
              {
                decision_id: "d1",
                request_id: "r",
                correlation_id: HOSTILE,
                actor: "a",
                gateway_id: "g",
                action_id: HOSTILE,
                target: HOSTILE,
                decision: "DENY",
                determining_policy_ids: [HOSTILE],
                policy_set_version: "v",
                enforcement_mode: "LOG_ONLY",
                validation_errors: [HOSTILE],
                created_at: "2026-10-10T00:01:00Z",
              },
            ],
          },
        },
      }),
    );

    const { container } = render(<HomePage />);
    await waitFor(() => expect(screen.getByText("Decision evidence")).toBeDefined());

    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByRole("heading", { level: 3, name: HOSTILE })).toBeDefined();
    expect(container.textContent).toContain(HOSTILE);
  });

  it("renders a hostile activation reason as text in the confirm step", async () => {
    routeFetch(basicRouter());
    const { container } = render(<HomePage />);
    await waitFor(() => expect(screen.getByText("LOG_ONLY")).toBeDefined());

    const input = screen.getByLabelText("Activation reason");
    await userEvent.clear(input);
    await userEvent.click(input);
    await userEvent.paste(HOSTILE);
    await userEvent.click(screen.getByRole("button", { name: "Activate permits" }));

    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByRole("alertdialog").textContent).toContain(HOSTILE);
  });
});

describe("malformed and failing responses", () => {
  it.each([
    ["empty findings object", { findings: { body: {} } }],
    ["unknown enforcement mode", { policy: { body: { ...policyState, enforcement_mode: "ENFORCE" } } }],
    ["HTML content type", { policy: { body: "<html>", contentType: "text/html" } }],
    ["null policy", { policy: { body: null } }],
  ])("shows a fixed error and does not crash: %s", async (_name, overrides) => {
    routeFetch(basicRouter(overrides as Partial<Record<string, Route>>));
    render(<HomePage />);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toBe(MESSAGES.invalidResponse));
    expect(screen.getByRole("button", { name: "Activate permits" }).hasAttribute("disabled")).toBe(true);
  });

  it("a malformed evidence response does not blank the findings", async () => {
    routeFetch(
      basicRouter({
        findings: { body: { findings: [finding("f1")] } },
        decisions: { body: { decisions: [{ decision: "MAYBE" }] } },
      }),
    );
    render(<HomePage />);
    await waitFor(() => expect(screen.getByText("title-f1")).toBeDefined());
    expect(screen.getByText("No decision evidence recorded yet.")).toBeDefined();
  });

  it("shows a fixed 401 message", async () => {
    routeFetch(basicRouter({ policy: { body: {}, ok: false, status: 401 } }));
    render(<HomePage />);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toBe(MESSAGES.unauthenticated));
  });

  it("shows a fixed 403 message", async () => {
    routeFetch(basicRouter({ findings: { body: {}, ok: false, status: 403 } }));
    render(<HomePage />);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toBe(MESSAGES.forbidden));
  });

  it("shows a fixed message and no raw text on timeout", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new DOMException("internal-host:8443", "TimeoutError")));
    render(<HomePage />);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toBe(MESSAGES.timeout));
    expect(document.body.textContent).not.toContain("internal-host");
  });

  it("caps per-finding evidence fetches", async () => {
    const many = Array.from({ length: MAX_EVIDENCE_FETCHES + 5 }, (_, i) => finding(`f${i}`));
    const fetchMock = routeFetch(basicRouter({ findings: { body: { findings: many } } }));
    render(<HomePage />);
    await waitFor(() => expect(screen.getByText(`title-f${MAX_EVIDENCE_FETCHES + 4}`)).toBeDefined());
    const evidenceCalls = fetchMock.mock.calls.filter((c) => String(c[0]).startsWith("/decisions"));
    expect(evidenceCalls.length).toBe(MAX_EVIDENCE_FETCHES);
  });
});

describe("activation confirm step", () => {
  it("does not POST until the user confirms, and shows target mode and version", async () => {
    const fetchMock = routeFetch(basicRouter());
    render(<HomePage />);
    await waitFor(() => expect(screen.getByText("LOG_ONLY")).toBeDefined());

    await userEvent.click(screen.getByRole("button", { name: "Activate permits" }));

    const dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("ACTIVE");
    expect(dialog.textContent).toContain(policyState.policy_set_version);
    expect(activationCalls(fetchMock)).toHaveLength(0);

    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(activationCalls(fetchMock)).toHaveLength(1));
    const body = JSON.parse(String((activationCalls(fetchMock)[0][1] as RequestInit).body));
    expect(body.requestedVersion).toBe(policyState.policy_set_version);
    expect(body.requestedVersion).not.toBe("v1");
    expect(body.expectedGeneration).toBe(7);
  });

  it("Cancel closes the step without sending a request", async () => {
    const fetchMock = routeFetch(basicRouter());
    render(<HomePage />);
    await waitFor(() => expect(screen.getByText("LOG_ONLY")).toBeDefined());

    await userEvent.click(screen.getByRole("button", { name: "Activate permits" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));

    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(activationCalls(fetchMock)).toHaveLength(0);
  });

  it("caps the reason input length", async () => {
    routeFetch(basicRouter());
    render(<HomePage />);
    await waitFor(() => expect(screen.getByText("LOG_ONLY")).toBeDefined());
    const input = screen.getByLabelText("Activation reason") as HTMLInputElement;
    expect(input.maxLength).toBe(MAX_REASON_LENGTH);
    await userEvent.clear(input);
    await userEvent.click(input);
    await userEvent.paste("x".repeat(MAX_REASON_LENGTH + 50));
    expect(input.value.length).toBeLessThanOrEqual(MAX_REASON_LENGTH);
  });

  it("disables activation when the reason is blank", async () => {
    routeFetch(basicRouter());
    render(<HomePage />);
    await waitFor(() => expect(screen.getByText("LOG_ONLY")).toBeDefined());
    await userEvent.clear(screen.getByLabelText("Activation reason"));
    expect(screen.getByRole("button", { name: "Activate permits" }).hasAttribute("disabled")).toBe(true);
  });

  it("re-reads server state after a 409 and keeps the error visible", async () => {
    const fetchMock = routeFetch(basicRouter({ activation: { body: {}, ok: false, status: 409 } }));
    render(<HomePage />);
    await waitFor(() => expect(screen.getByText("LOG_ONLY")).toBeDefined());
    const policyReadsBefore = fetchMock.mock.calls.filter((c) => c[0] === "/policy").length;

    await userEvent.click(screen.getByRole("button", { name: "Activate permits" }));
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));

    await waitFor(() => {
      const reads = fetchMock.mock.calls.filter((c) => c[0] === "/policy").length;
      expect(reads).toBeGreaterThan(policyReadsBefore);
    });
    expect(screen.getByRole("alert").textContent).toContain("409");
  });
});

describe("error boundary", () => {
  it("renders a fixed message, not the error text, and can retry", async () => {
    const reset = vi.fn();
    render(<ErrorBoundary error={new Error("db password=hunter2")} reset={reset} />);
    expect(document.body.textContent).not.toContain("hunter2");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(reset).toHaveBeenCalledTimes(1);
  });
});
