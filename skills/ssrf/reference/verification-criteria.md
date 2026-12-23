# SSRF Verification Criteria

## Required proof

A confirmed SSRF finding requires all of the following:

1. A fresh, unguessable token and intended path unique to the run and probe.
2. A callback event matching that token/path, observed after the probe starts and within a bounded
   observation window.
3. Source attribution consistent with the target rather than the tester, another run, or stale traffic.
4. Persisted callback evidence linked to the outer request evidence.

Multiple callbacks for one token produce one finding. Two concurrent runs sharing an observer must not
confirm each other's candidates. An initial callback proves retrieval only; a second independently
observed hop is required before claiming redirect following.

## Event types and supporting evidence

- An HTTP callback is direct evidence of an outbound HTTP request.
- A DNS-only event may represent resolution or validation rather than retrieval. Preserve its type and
  keep it as follow-up unless the fetch path is independently established.
- A known response marker is optional supporting evidence for synchronous SSRF and is insufficient
  alone. Reflection, canned responses, and fixed fetch behavior must be excluded.
- Timing, latency buckets, status/length differences, TLS errors, connection errors, and error text are
  triage signals only.

## Negative and inconclusive outcomes

No matching callback is not a negative result. Asynchronous fetching, resolver/egress filtering,
observer failure, wrong parser behavior, and bounded-budget exhaustion all leave uncertainty. Use
`needs_follow_up`/inconclusive rather than `no_issue_found` for:

- no callback within the observation window;
- target or callback transport failure;
- observer failure or an unavailable provider;
- stale, unrelated, or tester-originated callbacks only;
- repeated identical errors or exhausted probe limits.

## Replay

Callback-aware replay shipped with #365 (`partex verify` on an `ssrf-callback` finding): it issues a fresh
token, opens a new observation window that excludes every earlier event by arrival sequence, and persists
the new callback evidence. A hardened target with a working observer is `not_reproduced`; an observer that
cannot start, a transport error, or budget exhaustion is `inconclusive`. `ssrf-callback` never emits an
HTTP-only `verify_recipe`: replaying the outer request alone cannot observe the proof.

Confirm only the demonstrated primitive. Severity is assessed separately from proof strength; do not
claim internal access, metadata exposure, credential theft, or RCE without corresponding evidence.
