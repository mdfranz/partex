# Bounded Probe Matrix

## #196: planning only

The initial planner emits no requests and has no active-check registration. `plan_ssrf_candidates`
returns safe-GET candidates and explicit skips. `prepare_ssrf_probe` only constructs an authorized URL
when both the outer scope and independent operator callback scope are supplied. Neither function opens
a socket or spends budget.

## Eligible first active shape (#365) — shipped as `ssrf-callback`

The active check `ssrf-callback` implements this shape. It is explicitly selected (never a default),
requires `engagement.callbacks.base_url` (an env var name holding the observer base URL) and
`scope.callback_hosts`, and binds a loopback-only observer. Every non-match outcome below is recorded
as `needs_follow_up` coverage, never `no_issue_found`.

- One concrete `GET` query-parameter candidate at a time.
- One operator-controlled HTTP(S) callback with a fresh unguessable path/token per probe.
- Remove every existing selected value and append exactly one callback value. This prevents duplicate
  first-value/last-value parser behavior from retaining an uncontrolled destination.
- Preserve unrelated parameter order, duplicates, and blank values through structured parsing and
  serialization. Do not concatenate the callback onto the raw query.
- Stop on the first matching callback. Do not iterate internal addresses or bypass variants after proof.
- Use a small circuit breaker for repeated identical errors; exhaustion is `needs_follow_up`, not clean.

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
- **Open-redirect control:** `Location` without a callback belongs to #366 and is not SSRF.

## Deferred matrices

Stored connectors and scheduled callbacks need a write-approved design, fresh trigger-time tokens,
state cleanup authorization, and delayed observation. Parser/address/redirect variants need fixtures
where every parse alternative is loopback-safe plus separate production authorization. Request bodies,
header/path parameters, DNS rebinding, non-HTTP schemes, metadata, and internal services are outside
#196/#365.
