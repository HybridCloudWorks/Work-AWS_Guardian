"use client";

import { useEffect, useRef, useState } from "react";
import {
  ActivationRequest,
  activationRequestFromState,
  ApiError,
  DecisionEvidence,
  Finding,
  getDecisionEvidence,
  getFindings,
  getPolicyState,
  MAX_EVIDENCE_FETCHES,
  MAX_REASON_LENGTH,
  MESSAGES,
  PolicyState,
  requestPolicyActivation,
} from "../lib/api";

// Only fixed, user-safe ApiError messages are shown; anything else collapses
// to a generic message so raw exception text never reaches the page.
function safeMessage(err: unknown, fallback: string): string {
  return err instanceof ApiError ? err.message : fallback;
}

export default function HomePage() {
  const [policy, setPolicy] = useState<PolicyState | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [evidence, setEvidence] = useState<Record<string, DecisionEvidence[]>>({});
  const [reason, setReason] = useState("Approved sandbox demo activation");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Snapshot of the server-derived request awaiting explicit confirmation.
  const [pending, setPending] = useState<ActivationRequest | null>(null);
  // Monotonic token: only the latest refresh may write state.
  const refreshToken = useRef(0);
  const cancelRef = useRef<HTMLButtonElement | null>(null);

  async function refresh(preserveError = false) {
    const token = ++refreshToken.current;
    const isCurrent = () => token === refreshToken.current;
    try {
      if (!preserveError) setError(null);
      const [nextPolicy, nextFindings] = await Promise.all([getPolicyState(), getFindings()]);
      if (!isCurrent()) return;
      setPolicy(nextPolicy);
      setFindings(nextFindings);
      // Load decision evidence per finding (capped) so determining policies,
      // version, action id, and timestamp are visible (ACC-02..ACC-06, ACC-11).
      // A batch endpoint is the right long-term fix for this N+1 pattern.
      const pairs = await Promise.all(
        nextFindings.slice(0, MAX_EVIDENCE_FETCHES).map(async (finding) => {
          try {
            return [finding.finding_id, await getDecisionEvidence(finding.finding_id)] as const;
          } catch {
            // A missing evidence read must not blank the findings view.
            return [finding.finding_id, [] as DecisionEvidence[]] as const;
          }
        }),
      );
      if (!isCurrent()) return;
      setEvidence(Object.fromEntries(pairs));
    } catch (err) {
      if (!isCurrent()) return;
      setError(safeMessage(err, MESSAGES.generic));
    }
  }

  useEffect(() => {
    const refreshTimer = window.setTimeout(() => {
      void refresh();
    }, 0);
    return () => {
      window.clearTimeout(refreshTimer);
      // Invalidate any in-flight refresh after unmount.
      refreshToken.current += 1;
    };
  }, []);

  useEffect(() => {
    if (pending) cancelRef.current?.focus();
  }, [pending]);

  function requestConfirmation() {
    if (!policy) return;
    // Request derives version/generation from server-confirmed state; the
    // console never sends a hardcoded version literal.
    setPending(activationRequestFromState(policy, reason));
  }

  async function confirmActivation() {
    if (!pending) return;
    const request = pending;
    setPending(null);
    try {
      setBusy(true);
      setError(null);
      await requestPolicyActivation(request);
      await refresh();
    } catch (err) {
      // Stale-version / replay rejections (ACC-09) surface here as an error;
      // the console does not optimistically flip local mode. Re-read server
      // state (including after a 409) while keeping the error visible.
      setError(safeMessage(err, "Policy activation failed."));
      await refresh(true);
    } finally {
      setBusy(false);
    }
  }

  const trimmedReason = reason.trim();

  return (
    <main>
      <header>
        <div>
          <h1>Continuous Compliance Guardian</h1>
          <p>Dedicated sandbox findings and Cedar-governed remediation evidence.</p>
        </div>
        <button type="button" onClick={() => void refresh()} disabled={busy}>Refresh</button>
      </header>

      {error && <p className="error" role="alert">{error}</p>}

      <section aria-labelledby="policy-heading">
        <h2 id="policy-heading">Effective policy state</h2>
        <div className="grid">
          <div className="card"><strong>Mode</strong><p className="status">{policy?.enforcement_mode ?? "Loading"}</p></div>
          <div className="card"><strong>Policy set</strong><p><code>{policy?.policy_set_version ?? "Loading"}</code></p></div>
          <div className="card"><strong>Generation</strong><p>{policy?.generation ?? "Loading"}</p></div>
          <div className="card"><strong>Updated by</strong><p>{policy?.updated_by ?? "Loading"}</p></div>
        </div>
        <p>Changing this control submits a versioned server request. The browser never authorizes a remediation; mutations must still pass the AgentCore Gateway Policy Engine. The requested version and generation are taken from the server-reported state above.</p>
        <label>
          Activation reason
          <input
            value={reason}
            maxLength={MAX_REASON_LENGTH}
            onChange={(event) => setReason(event.target.value)}
            disabled={busy || pending !== null}
          />
        </label>{" "}
        <button
          type="button"
          onClick={requestConfirmation}
          disabled={!policy || busy || pending !== null || trimmedReason === ""}
        >
          {policy?.enforcement_mode === "ACTIVE" ? "Deactivate permits" : "Activate permits"}
        </button>

        {pending && (
          <div role="alertdialog" aria-labelledby="confirm-heading" aria-describedby="confirm-body" className="card">
            <h3 id="confirm-heading">Confirm policy change</h3>
            <p id="confirm-body">
              Request {pending.activate ? "activation" : "deactivation"} of permits: target mode{" "}
              <strong>{pending.activate ? "ACTIVE" : "LOG_ONLY"}</strong>, policy set version{" "}
              <code>{pending.requestedVersion}</code>, expected generation {pending.expectedGeneration}.
              Reason: <q>{pending.reason}</q>. The server and the Gateway Policy Engine decide whether
              this is accepted.
            </p>
            <button type="button" onClick={() => void confirmActivation()}>Confirm</button>{" "}
            <button type="button" ref={cancelRef} onClick={() => setPending(null)}>Cancel</button>
          </div>
        )}
      </section>

      <section aria-labelledby="findings-heading">
        <h2 id="findings-heading">Current findings</h2>
        {findings.length === 0 ? <p>No findings returned.</p> : findings.map((finding, index) => (
          <article className="card" key={`${finding.finding_id}-${index}`}>
            <h3>{finding.title}</h3>
            <p>{finding.severity} · {finding.status} · <code>{finding.target_arn}</code></p>
            {index < MAX_EVIDENCE_FETCHES ? (
              <DecisionEvidenceList records={evidence[finding.finding_id] ?? []} />
            ) : (
              <p className="evidence-empty">Decision evidence is not loaded for this finding (display limit reached).</p>
            )}
          </article>
        ))}
      </section>

      <section>
        <h2>Authorization boundary</h2>
        <p>Remediation requests are sent to the authenticated API and delegated to the AgentCore Gateway. This console has no direct AWS mutation client and voice is disabled by default.</p>
      </section>
    </main>
  );
}

function DecisionEvidenceList({ records }: { records: DecisionEvidence[] }) {
  if (records.length === 0) {
    return <p className="evidence-empty">No decision evidence recorded yet.</p>;
  }
  return (
    <div className="evidence">
      <h4>Decision evidence</h4>
      <ul>
        {records.map((record, index) => (
          <li className="evidence-item" key={`${record.decision_id}-${index}`}>
            <span className={record.decision === "ALLOW" ? "decision-allow" : "decision-deny"}>
              {record.decision}
            </span>{" "}
            <code>{record.action_id}</code> · policy <code>{record.policy_set_version}</code> ·{" "}
            <span>{record.enforcement_mode}</span>
            <p className="evidence-policies">
              Determining policies:{" "}
              {record.determining_policy_ids.length === 0
                ? "none (default deny)"
                : record.determining_policy_ids.map((id, idx) => <code key={`${id}-${idx}`}>{id}</code>)}
            </p>
            {record.validation_errors.length > 0 && (
              <p className="evidence-errors">Validation errors: {record.validation_errors.join(", ")}</p>
            )}
            <p className="evidence-meta">
              <time dateTime={record.created_at}>{record.created_at}</time> · correlation{" "}
              <code>{record.correlation_id}</code>
            </p>
          </li>
        ))}
      </ul>
    </div>
  );
}
