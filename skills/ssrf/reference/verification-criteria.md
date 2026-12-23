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

## Confirmation and replay

#365 ships **operator log confirmation** (`partex confirm-ssrf <token> --evidence <log-line-or-file>`):
the supplied log snippet/file is stored as `ConfigEvidence(format='ssrf-log')` and promotes the matching
`ssrf-lead` record to a finding citing the outer probe, lead record, and log evidence. A log line proves
only that the target issued a request carrying the token; it does not establish response contents,
redirect following, or internal data exposure. Absence of a log line leaves the lead `needs_follow_up`,
never `no_issue_found`.

`ssrf-lead` never emits an HTTP-only `verify_recipe` (replaying the outer request alone cannot observe
backend logs). Automatic external callback observation and fresh-token replay belong to #369.

Confirm only the demonstrated primitive. Severity is assessed separately from proof strength; do not
claim internal access, metadata exposure, credential theft, or RCE without corresponding evidence.
