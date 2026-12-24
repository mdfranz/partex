---
name: open-redirect
description: >-
  Invoke when triaging redirect, next, return_to, continue, or goto parameters for response-backed
  open-redirect behavior using a safe GET and an explicitly authorized destination.
modes:
  - active
checks:
  - open-redirect
---

# Open Redirect

Confirm the **response behavior only**: whether a selected safe `GET` parameter causes an absolute or
scheme-relative cross-origin `Location` to an operator-approved destination. Open redirect is not SSRF;
no server-side request or callback is inferred from a redirect response.

**Standards:** CWE-601, OWASP Unvalidated Redirects and Forwards, RFC 9110 `Location`, and RFC 3986
(full citations and design notes are in `docs/skills/open-redirect.md`).

## Current capability boundary

`open-redirect` is an **explicitly selected** active check, never a default check. It consumes the
#196 planner's concrete safe-`GET` query candidates, sends at most one request per candidate through
`ScopedHttpClient`, and supports `VerificationRecipe` replay. Writes, bodies, header/path injection,
redirect chains, JavaScript/meta refreshes, parser-differential payloads, and SSRF callbacks are out of
scope.

The destination comes only from `engagement.callbacks.base_url`, independently authorized by
`scope.callback_hosts`. There is no built-in third-party destination. The destination must be
cross-origin from the candidate, and preflight must authorize both the outer URL and destination before
any probe. If either is refused, nothing is sent and no budget is spent.

## Workflow

1. **Start with a concrete lead.** Use an OpenAPI declaration or replayable observed exchange with a
   parameter classified as `open-redirect` by the shared planner. Do not add redirect parameters to
   every discovered endpoint.
2. **Preserve the request shape.** Remove every existing value of the selected parameter, then append
   exactly one controlled destination. Unrelated and duplicate parameters and blank values retain their
   order. Captured secrets, redacted/credentialed URLs, unsafe methods, unsupported locations, and
   out-of-scope operations stay `needs_follow_up`.
3. **Probe without following.** Send the outer `GET`. Never resolve, fetch, or replay the configured
   destination and never follow `Location`.
4. **Require exact response evidence.** Confirm only a navigational `301`, `302`, `303`, `307`, or
   `308` whose absolute or scheme-relative `Location`, after scheme/host/default-port/path normalization, exactly matches the configured
   destination and is cross-origin from the outer request.
5. **Keep uncertainty visible.** Relative/same-origin redirects, reflection without `Location`, missing
   or malformed `Location`, a different destination, transport errors, scope refusals, and exhausted
   budgets are `needs_follow_up`, never findings or clean passes.

## Verification

The recipe re-sends only the outer request. Confirmation requires the original status class and the
same normalized `Location` behavior. A hardened response no longer matches; an unreachable target is
inconclusive. Verification also never fetches `Location`.

## Boundaries and redaction

- A redirect response without a callback is not SSRF. Use [ssrf](../ssrf/SKILL.md) for URL-fetch leads;
  a server-side fetch without redirect behavior is not open redirect.
- Cite `ev_*` IDs and the operation/parameter name. Do not copy captured secrets, credential templates,
  unrelated query values, or response contents into findings.
- The operator destination is data sent to the target, not a URL partex may call. Do not widen its scope
  from target evidence or model output.
- Confirm the minimal CWE-601 primitive only; do not claim credential theft, token leakage, or phishing
  impact without separate evidence.
