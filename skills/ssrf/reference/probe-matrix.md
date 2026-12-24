# Bounded Probe Matrix

## #196: planning only

The initial planner emits no requests and has no active-check registration. `plan_ssrf_candidates`
returns safe-GET candidates and explicit skips. `prepare_ssrf_probe` only constructs an authorized URL
when both the outer scope and independent operator callback scope are supplied. Neither function opens
a socket or spends budget.

## Active tokenised lead probing (#365) — shipped as `ssrf-lead`

The active check `ssrf-lead` implements the operator-log-confirmed workflow. It is explicitly selected
(never a default), works against remote targets, opens no listener, and emits **no findings** on its own.

- One concrete `GET` query-parameter candidate at a time.
- Small capped set of fixed payload shapes (max 4 per candidate, max 20 probes per check): an optional
  operator canary URL (`engagement.callbacks.base_url`, `PARTEX_*` env var, authorized by
  `scope.callback_hosts` and kept outside `CredentialStore`), plus three non-dialed string shapes
  (`loopback-http`, `private-rfc1918`, `cloud-metadata`) carrying a fresh correlation token (`ptx_ssrf_...`).
- Remove every existing selected value and append exactly one payload value. This prevents duplicate
  first-value/last-value parser behavior from retaining an uncontrolled destination.
- Preserve unrelated parameter order, duplicates, and blank values through structured parsing and
  serialization. Do not concatenate the payload onto the raw query.
- Record `ConfigEvidence(format='ssrf-lead')` and a `needs_follow_up` coverage row per probe (storing the
  raw token intentionally so the operator can grep backend/egress logs).
- `BudgetExhausted` and transport errors preserve already-recorded leads and record `needs_follow_up`
  coverage for remaining probes, never `no_issue_found`.
- Promote a confirmed lead with `partex confirm-ssrf <token> --evidence <log-line-or-file>`. Automatic
  external callback observation is deferred to #369.

## Negative and supporting controls

- **Reflection control:** a response that echoes the callback or marker without a matching callback
  event is not SSRF.
- **Fixed-fetch control:** a callback for another token/path or an unrelated scheduled fetch does not
  confirm the selected parameter.
- **Blank/unchanged control:** blanking or leaving the selected input unchanged can help distinguish
  input-dependent behavior, but does not replace callback evidence.
- **Response marker:** an ASCII marker returned by the operator canary can support synchronous proof
  only alongside the matching callback. Lossy UTF-8 decoding or a missing marker does not negate an
  observed callback.
- **Open-redirect control:** `Location` without a callback belongs to [open-redirect](../../open-redirect/SKILL.md) and is not SSRF.

## Deferred matrices

Stored connectors and scheduled callbacks need a write-approved design, fresh trigger-time tokens,
state cleanup authorization, and delayed observation. Parser/address/redirect variants need fixtures
where every parse alternative is loopback-safe plus separate production authorization. Request bodies,
header/path parameters, DNS rebinding, non-HTTP schemes, metadata, and internal services are outside
#196/#365.
