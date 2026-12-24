# Research: Login Flow Discovery (`login-flow-discovery`)

- **Priority / Slice:** data-only playbook (`#321`), extended for human-required login and
  session-transport handoff (`#371`, `#375`).
- **Skill / check:** `skills/login-flow-discovery/SKILL.md` (no paired check; `checks: []`).
- **Modes:** `passive` + `active`.
- **Related issues:** `#184` (passive auth-discovery / auth profile), `#261` (auth-gate
  response classification), `#335` (`login-flow-discovery` redaction limits), and `#370`
  (hard guard on repeated credential / auth-gate refusals).

## 1. Motivation

Multi-step SPA logins frequently stall autonomous agents in two ways:

1. **Human-required login gates.** Passwordless emailed (or out-of-band) one-time codes and
   client-side CAPTCHA / bot-challenge tokens cannot be completed by an HTTP agent. Without
   explicit playbook guidance, an agent loops on `4xx` validation or challenge rejections and
   may even invent credential names for challenge tokens.
2. **Session-transport mismatches during handoff.** A cookie name referenced by one endpoint's
   spec or redirect flow is not necessarily how an SPA authenticates its API requests (which
   often attach `Authorization: Bearer <token>` from browser storage). Prompting the operator
   for the wrong artifact — or reverting to cookie guesses after evidence confirms Bearer auth
   — wastes turns and can falsely imply the operator is logged out.

## 2. Design

- **Trace before sending any `POST` (§1).** Inspect auth bundles and unauthenticated responses
  first, recording login endpoints, CSRF/custom headers, MFA/SSO steps, human-required gates,
  and the exact API session transport.
- **Human-required login handoff.** Stop before sending login `POST`s when the trace shows an
  emailed/out-of-band one-time code, magic link, or CAPTCHA / bot-challenge token. Ask the
  operator for a pre-authenticated credential (`PARTEX_CRED_SESSION` or `PARTEX_CRED_BEARER`)
  via `/cred set PARTEX_CRED_<NAME>` (hidden prompt), and reference it with the full
  `{{cred:PARTEX_CRED_<NAME>}}` placeholder syntax.
- **Interaction with `Set-Cookie` redaction (`#335`).** Because `Set-Cookie` values are
  redacted from the model (§2), a pre-authenticated credential supplied via `/cred set` is
  the supported way for the operator to hand off a browser-established session.
- **Confirm and stick to the API session transport.** Confirm cookie vs.
  `Authorization: Bearer` from the client's request code before prompting the operator, give one
  concise transport-matched extraction instruction, and do not revert to guessing cookie names once
  the transport is established. An unauthenticated `401` on a protected identity endpoint is
  supporting evidence only: without a `WWW-Authenticate` header it does not distinguish a cookie
  session from a Bearer one.
- **An explicit `Cookie` header is sent with the session's cookies.** When a request names
  cookies, the client sends them together with the cookies the session already holds for that
  host, and an explicitly named cookie replaces a session cookie of the same name. A cookie is
  still sent only to the host that set it. A handoff that supplies only the session cookie
  therefore also carries, for example, a CSRF cookie the target set earlier (#381). Before that
  change the named cookies replaced the session's, and a missing CSRF or bot-protection cookie
  made the request fail in a way that looked like an invalid session.

## 3. Non-goals and boundaries

- **Data-only skill:** Markdown playbook under `skills/`; never imported or executed.
- **No CAPTCHA solving or bypassing:** Challenge gates always stop and hand off to the
  operator.
- **No credential guessing or secret echoing:** Only operator-supplied test credentials or
  captured sessions are used, and values are never repeated in chat or saved reports.
