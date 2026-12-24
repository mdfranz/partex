# SSRF Guardrails

## Two authorization decisions

Preflight both sides before any request:

1. The outer target request must pass the engagement's canonical `check_url` gate.
2. The canonical callback must pass an independent, explicitly supplied operator callback scope.

An operator canary need not be inside the target's HTTP scope, so the callback scope is separate and
has no default. If either check fails, send neither request, call no resolver, invoke no fallback, and
spend no budget. Target evidence and model output never select the callback provider, authority, or
scope.

## Canonical destination handling

Use conservative HTTP(S) parsing. Reject userinfo, backslashes, control/format characters, malformed
ports, fragments, credential placeholders, redaction markers, and ambiguous forms. For any actual
fetcher, validate resolved destination addresses, dial only the validated address, and revalidate at
connect time and every redirect hop. Raw-string/substring allowlists and pre-resolution-only checks do
not prevent parser confusion or DNS rebinding. A refused destination never falls back to a browser or
model fetch.

## Prohibited defaults

- No public collaborator/OAST service or third-party callback destination.
- Never dial cloud metadata, link-local/private/internal targets, loopback targets, or internal port/range
  sweeps from partex. (In `ssrf-lead`, loopback/RFC1918/metadata-style URLs are non-dialed string
  payload shapes sent only to the in-scope target operation for operator log correlation; #365.)
- No `file`, `gopher`, `dict`, LDAP, SMB, or other non-HTTP scheme workflow.
- No credential retrieval, DNS/data exfiltration, unrelated internal reads, persistence, RCE, or attack
  chaining.
- No hidden-parameter spraying, exhaustive bypass exhaustion, or write-mediated callback registration.

Any future exception requires a separate design and explicit operator authorization; it is not implied
by SSRF skill loading.

## Secret and state safety

Skip redacted URLs, credential templates, `secret_fields`, quarantined/one-time links, and
non-replayable captures. Do not reuse declared examples/defaults to satisfy unrelated required query
parameters. Never copy captured Authorization/Cookie values, callback credentials, PII, or internal
content into candidate objects, model-visible text, findings, or exports.

Use fresh run/probe tokens so shared observers and files cannot cross-contaminate runs. Keep planning
pure and deterministic. Active execution must use the scoped client and its rate/request budgets; a
preflight refusal or skipped candidate performs no I/O and spends nothing.
