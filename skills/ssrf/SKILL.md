---
name: ssrf
description: >-
  Invoke when triaging URL-fetch, webhook, import, callback, or remote-media features for SSRF
  leads and planning explicitly authorized, callback-confirmed tests without third-party egress.
modes:
  - passive
  - active
checks:
  - ssrf-lead
license: Apache-2.0
metadata:
  author: partex
  derived_from:
    - usestrix/strix/strix/skills/vulnerabilities/ssrf.md (Apache-2.0)
    - transilienceai/communitytools/skills/server-side/SKILL.md and reference/scenarios/ssrf/ (MIT)
    - BitterSecurity/Decepticon analyst/ssrf and exploit/web/ssrf skills (Apache-2.0)
    - samugit83/redamon/agentic/community-skills/ssrf_exploitation.md and SSRF tests (MIT)
---

# Server-Side Request Forgery (SSRF)

Treat SSRF analysis as three separate activities: **passive lead discovery**, **safe candidate and
authorization planning**, and **callback-evidenced confirmation**. Never collapse them into a
parameter-name finding or an exploitation chain.

**Standards:** OWASP API7:2023, OWASP WSTG-INPV-19, OWASP ASVS v5.0 V1.3.6, CWE-918, RFC 3986,
WHATWG URL, RFC 9110, RFC 6890, OWASP SSRF Prevention Cheat Sheet, and the PortSwigger SSRF
methodology (full citations and reviewed-source provenance are in `docs/skills/ssrf.md`).

## Current capability boundary

`ssrf-lead` is an **explicitly selected** active check; it is never in a default check set. It consumes
only the safe `GET` query candidates the #196 planner produces, sends a small capped set of
token-bearing payload shapes through `ScopedHttpClient` (an optional operator-configured canary host via
`engagement.callbacks.base_url` + `scope.callback_hosts`, plus fixed loopback / RFC1918 / metadata-style
string shapes never dialed by partex), opens no listener, and emits **no findings** on its own.

Every probe records a `ConfigEvidence(format='ssrf-lead')` record and a `needs_follow_up` coverage row
carrying the fresh correlation token (stored intentionally so the operator can grep backend/egress logs).
Use `partex confirm-ssrf <token> --evidence <log-line-or-file>` to store log evidence and promote a
matching lead to a finding. Automatic external callback observers belong to #369; response-only open
redirect belongs to [open-redirect](../open-redirect/SKILL.md): a `Location` response can confirm redirect
behavior without a callback, and no server-side fetch is claimed.

## Route the lead before testing it

| Observed lead | Disposition |
|---|---|
| Concrete declared/observed `GET` query parameter with URL-fetch semantics | Build a passive candidate, remove the selected value, and apply all skip/preflight rules. |
| `POST`/`PUT`/`PATCH`/`DELETE`, request body, header/path injection, stored connector, scheduled webhook, or create/update/test/sync workflow | `needs_follow_up`; no write, trigger, cleanup, or implied approval. |
| `3xx Location` without a server-side callback | [Open-redirect](../open-redirect/SKILL.md) lead, never SSRF proof. |
| Proxy path escape | Path-traversal owner (#110), not an expanded SSRF query check. |
| XML external entity, template evaluation, request-boundary desynchronization, host-header routing, or a named product CVE | Route to the matching vulnerability workflow; do not relabel the entry primitive as generic SSRF. |
| Metadata, private/internal service, non-HTTP protocol, file read, credential access, port sweep, persistence, or RCE objective | Outside #196/#365; stop rather than escalating. |

## Workflow

1. **Harvest before proposing probes.** Review OpenAPI declarations, replayable observed exchanges,
   `list_coverage`, and `ev_*` provenance. Use JavaScript only to prioritize a URL-fetch feature that
   another source corroborates; never add `?url=` to every discovered endpoint.
2. **Classify conservatively.** Distinguish SSRF from open redirect and strong URL-fetch names from
   weak generic names. Require a declared URL format or an observed absolute HTTP(S) value for weak
   names. See [lead-discovery.md](reference/lead-discovery.md).
3. **Build a stable candidate.** One controlled input on one normalized outer operation is one task.
   Remove every value of the selected parameter, preserve unrelated parameters, and merge only exact
   identity matches. Keep skipped leads and reasons visible.
4. **Apply authorization independently to both requests.** The outer target URL must pass the
   engagement scope. The canonical callback must pass a separate operator-supplied callback scope.
   Never infer callback policy from target evidence or model output. See
   [guardrails.md](reference/guardrails.md).
5. **Prepare nothing without a provider.** A candidate is not a finding and a prepared URL sends
   nothing. #365 will own fresh-token observation, persisted callback evidence, and callback-aware
   replay. See [probe-matrix.md](reference/probe-matrix.md) and
   [verification-criteria.md](reference/verification-criteria.md).

## Evidence and reporting discipline

- Require a fresh, unguessable token/path matched to the intended probe, observation window, and
  target-attributed source before claiming SSRF. A response marker is optional supporting evidence,
  not a substitute for the callback.
- DNS-only observation can represent validation or resolution rather than HTTP retrieval. Preserve
  the event type and do not equate it automatically with an HTTP callback.
- No callback, observer failure, timeout, transport error, or exhausted bounded budget is
  `needs_follow_up`/inconclusive, never `no_issue_found`.
- Timing, status, response length, reflected URLs, error text, stale/unrelated callbacks, and canned
  responses are triage signals only.
- Confirm the minimal primitive only. Do not claim internal access, metadata impact, redirect
  following, or exploitability beyond the captured evidence. Proof strength and severity are separate.
- Cite `ev_*` IDs and credential handles/placeholders only. Never copy secrets, one-time links,
  callback credentials, PII, or unrelated internal content into candidates, findings, or reports.
