# CCG console

This Next.js App Router console is a static-exportable read/control surface. It calls an authenticated API configured with `NEXT_PUBLIC_API_BASE_URL` for findings, effective policy state, decision evidence, and policy activation requests.

## No hidden bypass

The browser does not authorize mutations. There is no local authorizer and no AWS mutation client in this app. The guarantees:

- Remediation mode is **server-confirmed state only**. The page reads `enforcement_mode`, `policy_set_version`, and `generation` from the API and renders them; it never flips a local flag to "authorized".
- Policy activation is a **versioned server request**. The requested version and the optimistic-concurrency `expectedGeneration` are derived from the server-reported state (`activationRequestFromState`), never a hardcoded version literal. A stale or replayed version is rejected by the control plane and surfaced in the UI as an error (it does not optimistically change local mode).
- Every remediation request is delegated to the AgentCore Gateway Policy Engine. Cedar is the decision boundary; this console only sends a request and renders the server-confirmed outcome and decision evidence.
- Nova Sonic is not exposed by this shell and remains disabled by default.

## ACC scenario → UI mapping

The console renders the fields the API returns, so the acceptance scenarios are demonstrable once the API is wired (no live data required to see where each shows):

| Scenario | Where it shows in the UI |
|---|---|
| ACC-01 normalized finding + one correlation ID | Current findings list (title, severity, status, target ARN); the per-finding decision evidence shows the correlation ID. |
| ACC-02 denied-while-inactive (default deny) | Decision evidence under the finding: `DENY` with `determining_policy_ids` of `default-deny` and `enforcement_mode` `LOG_ONLY`. |
| ACC-03 allowed with determining permit | Decision evidence: `ALLOW` with the determining permit policy id, action id, and policy version. |
| ACC-04 `Environment=prod` deny | Decision evidence: `DENY` with the prod forbid in `determining_policy_ids`. |
| ACC-05 missing `CCGDemo` deny | Decision evidence: `DENY` recorded for the finding; no target call. |
| ACC-06 forbid precedence over an active permit | Decision evidence: `DENY` listing both the matching forbid and permit in `determining_policy_ids`. |
| ACC-07 idempotent repeated request | Server-confirmed outcome returned by the activation/remediation path (no second mutation); reflected after refresh. |
| ACC-08 activation pre/post audit visibility | Effective policy state panel (mode/version/generation/updated-by) changes to the server-confirmed state after an audited activation. |
| ACC-09 stale/replayed version rejected | Activation error banner (`role="alert"`); effective state is unchanged because the request derives version/generation from server state. |
| ACC-10 partial discovery note | Findings view (findings still render; no false "all clear"); partial-run evidence from the API is surfaced per finding. |
| ACC-11 unregistered/malformed denied | Decision evidence: `DENY` with `validation_errors` populated for a malformed/unregistered request. |

ACC-12/ACC-13 (voice) are out of scope for this shell; voice is disabled by default and no microphone or Nova Sonic stream is started.

## Client hardening (task 8.9, issue #89)

- **Validated responses.** Every API payload (policy state, findings, decision evidence) passes a hand-rolled runtime guard in `lib/api.ts`. Unknown `decision` or `enforcement_mode` values, wrong types, a non-JSON `content-type`, or an unparseable body are rejected with a fixed message. React renders all strings as text, so hostile values such as `<img src=x onerror=alert(1)>` stay inert.
- **Fixed, user-safe errors.** 401, 403, 409, timeouts, and network failures map to fixed messages. Raw fetch or exception text is never displayed. `app/error.tsx` is the route error boundary and also shows a fixed message.
- **Requests.** `cache: "no-store"`, `credentials: "include"`, a 10 s `AbortSignal.timeout`, and a fresh `X-CCG-Request-Id` (`crypto.randomUUID()`) header on every call. A newer refresh supersedes an older one (request token). Per-finding evidence fetches are capped at 25; a batch endpoint (several `finding_id` values per call) is the right long-term fix for this N+1 pattern.
- **Activation.** The button opens a confirm step that shows the target mode, the server-reported policy version, and the generation. Nothing is sent until the user confirms. The reason is limited to 200 characters. After any failed activation, including 409, the console re-reads server state and keeps the error visible. The request is still built from server state and never from a hardcoded version.
- **Base URL.** `NEXT_PUBLIC_API_BASE_URL` must be empty (same-origin) or an `https:` URL without credentials, query, or fragment. Anything else fails every request with a configuration error.
- **`NEXT_PUBLIC_*` values are public.** They are inlined into the browser bundle at build time. Never put a secret, token, or internal-only hostname in them.

## Server requirements (the console cannot enforce these)

The API behind `NEXT_PUBLIC_API_BASE_URL` must provide:

- **Session cookie flags:** `Secure; HttpOnly; SameSite=Lax` (or `Strict` when the API is same-site with the console) and a narrow `Path`. Prefer a `__Host-` prefixed cookie when the API is same-origin. The console sends `credentials: "include"`.
- **CORS (only when the API is cross-origin):** an exact `Access-Control-Allow-Origin` for the console origin (never `*` with credentials), `Access-Control-Allow-Credentials: true`, `Access-Control-Allow-Headers: content-type, x-ccg-request-id`, and `Access-Control-Allow-Methods: GET, POST`. Keep the preflight cache short.
- **CSRF:** every state-changing request carries the custom `X-CCG-Request-Id` header and a JSON body. The server must reject `POST` requests that lack that header, that are not `Content-Type: application/json`, or whose `Origin` is not the console origin. A cross-site form or simple request cannot set a custom header or a JSON content type without a CORS preflight, which the allow-list above denies. The header value is also the correlation ID: log it with the decision evidence.
- **Authorization:** the API authenticates the session and authorizes every call. Return 401 for a missing or expired session and 403 for an authenticated caller who lacks the admin group. The console only renders those states.

## Required hosting headers

Static export (`output: "export"`) cannot set response headers, and this repository does not yet ship the hosting module (CDN or static host) that sets them. Until it does, the console is not safe to publish. The host must send these headers on every response:

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; connect-src 'self' <api-origin>; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `microphone=(), camera=()` |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` (add `preload` only after reviewing the implications) |

Replace `<api-origin>` with the API origin, or drop it when the API is same-origin. **Validate the CSP against a real `next build` output before relying on it.** A static export emits inline bootstrap scripts, so `script-src 'self'` as written may block them. If it does, choose between per-build script hashes and a nonce-capable host, and record the decision in an ADR. Do not add `'unsafe-inline'` or `'unsafe-eval'` to make it pass. `frame-ancestors` is only honored as a header, not as a `<meta>` tag.

## Install and validate

Install and validate with the pinned versions in `package.json`:

```powershell
npm install
npm run typecheck
npm run lint
npm test
npm run build
```
