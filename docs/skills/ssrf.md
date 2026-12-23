# SSRF Skill Research and Engineering Notes

Issue #196. Follow-ups: #365 (callback evidence and active verification), #366 (response-only open
redirect). This document records source provenance, design decisions, and adversarial test criteria for
`skills/ssrf/` and `src/partex/checks/ssrf.py`.

## 1. Scope and evidence model

SSRF analysis is split into passive lead discovery, safe candidate/preflight planning, and active
callback-confirmed verification. #196 implements only the first two and registers no check or network
path. A parameter name, source-to-sink path, response marker, timing difference, status change, or
`Location` response is not an SSRF finding.

A future confirmed finding requires a fresh-token callback event correlated to the intended path,
probe, observation window, and target-attributed source, persisted as evidence linked to the outer
request. No callback remains `needs_follow_up`/inconclusive. Proof and severity are separate: minimal
confirmation does not require internal service access, metadata retrieval, or exploitation chaining.

## 2. Primary standards and defensive references

- [OWASP API7:2023 — Server Side Request Forgery](https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/)
- [CWE-918 — Server-Side Request Forgery](https://cwe.mitre.org/data/definitions/918.html)
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [PortSwigger SSRF methodology](https://portswigger.net/web-security/ssrf)
- [RFC 3986 — URI Generic Syntax](https://www.rfc-editor.org/rfc/rfc3986)
- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)

Destination validation must use canonical components and resolved addresses, not raw substring checks.
Pre-resolution-only validation is vulnerable to DNS rebinding; an actual fetcher must validate at
connect time, dial the checked address, and revalidate every redirect hop.

## 3. Reviewed skill sources

All reviews were read-only at the pinned commits. No external lab, payload, public OAST provider, or
real target was run.

| Source and pinned commit | License | Material independently adapted |
|---|---|---|
| [Strix `strix/skills/vulnerabilities/ssrf.md`](https://github.com/usestrix/strix/blob/cd443cebc7be1518a30fdc8e0c7b17bbc0528449/strix/skills/vulnerabilities/ssrf.md) | Apache-2.0 | Direct/indirect fetch-surface taxonomy, sink capabilities, fresh callback correlation, client-side/mock/source-attribution false positives. |
| [CommunityTools `skills/server-side`](https://github.com/transilienceai/communitytools/tree/95fdc128af4ca1ae16b3226f9430f1bad97b0656/skills/server-side) | MIT | Scenario decision tree, source-first sequencing, stored/second-order lead vocabulary, delayed callbacks, parser fixture taxonomy, lossy-response limits. |
| Decepticon [`analyst/ssrf`](https://github.com/BitterSecurity/Decepticon/blob/579cd0419ed9e81a8da1ede655785625e5af9be0/packages/decepticon/decepticon/skills/standard/analyst/ssrf/SKILL.md), [`exploit/web/ssrf`](https://github.com/BitterSecurity/Decepticon/blob/579cd0419ed9e81a8da1ede655785625e5af9be0/packages/decepticon/decepticon/skills/standard/exploit/web/ssrf/SKILL.md), and `chains/ssrf-to-rce` | Apache-2.0 | Analysis/confirmation/chaining separation, tiered lead names, source-assisted sinks, negative controls, repeated-error circuit breaker. |
| [Shannon SSRF worker prompts](https://github.com/KeygraphHQ/shannon/tree/3bee258345c4cb22fab4f74dab96a68a84b04847/apps/worker/prompts) | **AGPL-3.0** | Technique review only: candidate identity/deduplication, structured handoff, analysis versus realized proof, proof versus severity, control worksheet, synthetic contract tests. No wording, document structure, or schema copied; not listed as `derived_from`. |
| RedAmon [`community-skills/ssrf_exploitation.md`](https://github.com/samugit83/redamon/blob/c0dc5f833dc84e791175e0072c5b0001efd95eb7/agentic/community-skills/ssrf_exploitation.md), SSRF prompts and tests | MIT | Capability gating, candidate quarantine, run-isolated callbacks, lowest-layer refusal tests, DNS-rebinding/mixed-answer cases, redirect/fallback invariants, allowed controls. |

### Claims deliberately rejected

- Response/timing/status/length differences as definitive SSRF or port-state proof.
- Response markers or arbitrary OAST events without fresh-token/source correlation.
- Mandatory exhaustive testing, internal impact, sensitive-data retrieval, or a secure/insecure binary
  verdict where evidence is insufficient.
- Public OAST defaults, third-party destinations, metadata access, non-HTTP protocols, port/network
  sweeps, credential access, persistence, RCE, and automatic attack-chain promotion.
- Reversible create/update/trigger operations without write approval.
- Raw URL allowlists or pre-resolution-only checks as sufficient destination validation.
- Real operator endpoints or infrastructure details copied into tests.

## 4. Planner contract

`plan_ssrf_candidates(evidence, scope)` is deterministic and pure. It accepts OpenAPI
`ConfigEvidence` and observed `HttpEvidence`, then returns `UrlFetchCandidate` and
`SkippedUrlFetchLead` records. It performs no I/O, model call, storage write, finding emission, or
budget operation.

### Eligibility

- Only concrete `GET` query-parameter candidates are eligible for later preparation.
- Strong URL-fetch names are leads by name; weak generic names require a declared URI/URL format or an
  observed absolute HTTP(S) value. Redirect names remain a distinct `open-redirect` class.
- OpenAPI operation parameters override same-name/location path parameters. Multiple concrete servers
  produce distinct outer operations. Relative servers without an origin, unresolved paths, and
  unavailable unrelated required query inputs are skipped rather than filled from examples/defaults.
- Observed and declared evidence merges only for an exact identity. The identity is normalized outer
  method + URL with selected values removed + exact parameter name + lead class.

### Conservative skips

`unsafe-method`, `unsupported-location`, `unreplayable`, `captured-secret`, `out-of-scope`,
`no-concrete-url`, `required-query-unavailable`, and `invalid-query` remain visible with non-sensitive
provenance. Redacted, templated, `secret_fields`, quarantined, one-time, and non-replayable captures
never become probes. JavaScript is corroboration, not a reason to spray `?url=` across endpoints.

### Query mutation

`replace_query_parameter` removes every selected value and appends one controlled value. This prevents
first-value/last-value parser differences from retaining an uncontrolled URL. Unrelated duplicates,
blank values, encoded delimiters, and relative order survive structured serialization.

`prepare_ssrf_probe(candidate, scope, callback_url=..., callback_scope=...)` revalidates the outer URL,
canonicalizes and validates the callback against an independent operator scope, then constructs the
request shape. The callback cannot contain userinfo, fragments, placeholders, redaction markers, or
ambiguous URL forms. If either scope fails, mutation/execution does not occur. The independent scope
allows an operator canary outside target HTTP scope without widening that target scope; there is no
callback default derived from evidence.

## 5. Adversarial test matrix

Current hermetic tests cover:

- Duplicate/blank/encoded query parameters and selected-value removal.
- Strong/weak name classification and SSRF/open-redirect separation.
- Stable identity, changed-value deduplication, source merging, and distinct parameter/method identity.
- Secret, redacted, templated, unsafe-method, and outer-scope skips.
- Concrete OpenAPI extraction, URI corroboration, path overrides, multiple servers, unsupported
  locations, unresolved paths, required inputs, relative servers, and secret-bearing specs.
- Callback canonicalization and independent scope refusal before query mutation.
- Fragment/template/redaction rejection and open-redirect preparation refusal.
- Data-only skill loading with `checks: []` and all four references present.

#365 should add two loopback servers and callback evidence fixtures for canonical blind/synchronous
retrieval, reflection, fixed fetch, delayed events, stale/unrelated/tester events, concurrent runs,
redirect/not-followed behavior, mixed DNS answers, validation-to-connect rebinding, observer failure,
secret redaction, budget exhaustion, and hardened fresh-token replay. Every parser alternative must be
loopback-safe, and a synthetic explicitly allowed control must accompany hostile refusal cases.

## 6. Follow-up boundaries

- **#365:** trusted callback provider, persisted callback evidence, explicit safe-method active check,
  DNS-versus-HTTP event semantics, fresh-token verification, and run isolation. No production listener
  inside a check and no implicit third-party provider.
- **#366:** response-only open-redirect check using existing HTTP evidence and verification; never
  follows `Location` and never treats it as SSRF.
- **Later, separately authorized:** stored/write-mediated SSRF, parser/redirect variants, body/header
  parameters, DNS rebinding, and other advanced techniques. Metadata, non-HTTP exploitation, data
  exfiltration, and RCE are not default follow-ups.
