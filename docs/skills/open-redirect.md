# Open Redirect — Response-Only Confirmation (#366)

## Why a separate check

The shared OpenAPI/observed-traffic planner classifies redirect-shaped parameters separately from
URL-fetch/SSRF leads. The proof models differ:

- **Open redirect (CWE-601)** is established by an HTTP `3xx` response whose `Location` points to an
  attacker-selectable external destination. No out-of-band observation is required.
- **SSRF (CWE-918)** requires evidence that the server initiated a request, normally a fresh-token
  callback. A `Location` response alone does not establish that behavior.

The check therefore consumes #196's safe-`GET` candidates and the existing `VerificationRecipe` path,
not the SSRF listener/callback design. It emits no callback evidence and never follows `Location`.

## Confirmation rule

A finding requires all of these:

1. A concrete, replayable `GET` query candidate with no captured secret or credential template.
2. Structured replacement of every selected value with exactly one operator destination, preserving
   unrelated parameters and blank/duplicate values.
3. Independent preflight of the outer operation and destination. `engagement.callbacks.base_url` is
   trusted operator configuration; `scope.callback_hosts` supplies independent authorization.
4. A navigational `301`, `302`, `303`, `307`, or `308` response with an absolute (`https://…`) or
   scheme-relative (`//host/…`) `Location`. Other statuses, including `300` and `304`, are excluded.
5. Exact destination equality after normalizing scheme, IDNA/lowercase host, default port, root path,
   query, and fragment. The configured base URL itself cannot contain a query, fragment, or userinfo.
6. A cross-origin `(scheme, host, port)` change from the outer request.

Relative/same-origin redirects, a different destination, malformed or missing `Location`, reflection
without a redirect, transport failures, and scope/budget uncertainty are `needs_follow_up`. They are not
findings and are not `no_issue_found`: uncertainty must not become a clean bill of health.

## Query and authorization invariants

`replace_query_parameter()` removes all selected values before adding one controlled value, avoiding
first-value/last-value parameter-pollution ambiguity. Other values retain relative order. The planner
skips captured secrets and non-replayable exchanges rather than copying them into a generated request.

Destination authorization is independent of target authorization. The check does not derive a
destination from target evidence, model output, or a built-in public service. A destination that is not
cross-origin from the candidate is not useful for this check. Neither the initial probe nor verification
resolves or fetches the destination.

## Verification semantics

The single-request recipe re-sends the exact outer URL captured in the finding. The matcher requires:

- both original and replay responses to remain in the `301`/`302`/`303`/`307`/`308` status set;
- equal normalized absolute `Location` values;
- the normalized destination to remain cross-origin from each outer request.

A hardened target that stops returning the same redirect is `not_reproduced`. Transport failure,
unreachability, or budget exhaustion is `inconclusive`, never evidence of a fix.

## Test matrix

- Absolute and scheme-relative cross-origin `Location`.
- Same-origin relative redirect, missing/malformed `Location`, non-HTTP scheme, wrong host, and
  reflection-only `200` response.
- Duplicate selected values, unrelated duplicates, blank values, encoded delimiters, and preservation
  of unrelated parameters.
- Captured-secret exclusion, redacted/credential-template exclusion, outer/destination scope refusal,
  same-origin destination, missing destination, and probe/budget limits.
- Vulnerable replay and hardened replay, asserting zero destination requests in every phase.

## References

- [CWE-601: URL Redirection to Untrusted Site ('Open Redirect')](https://cwe.mitre.org/data/definitions/601.html)
- [OWASP Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [RFC 9110 §15.5.2 `Location`](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2)
- [RFC 3986: URI Generic Syntax](https://www.rfc-editor.org/rfc/rfc3986)
- [OWASP WSTG v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/)
