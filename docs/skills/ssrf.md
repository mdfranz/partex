# Research: `ssrf` (Server-Side Request Forgery)

- **Priority / Slice:** Data-only playbook and pure candidate planner (issue #196);
  operator-controlled callback observation, active canary probing, persisted callback
  evidence, and fresh-token verification (issue #365, shipped); response-only
  open-redirect probing belongs to #366.
- **Skill Path:** `skills/ssrf/SKILL.md` (`reference/lead-discovery.md`,
  `reference/probe-matrix.md`, `reference/verification-criteria.md`,
  `reference/guardrails.md`)
- **Check ID & Protocol:** `ssrf-callback` (active, explicitly selected, `observer_aware`).
  It consumes the #196 planner's safe `GET` candidates, probes through the scoped
  `TargetClient`, and confirms only with a fresh-token callback observed by the
  operator-configured loopback `CallbackSpy` (`target.py`, the one socket-owning module).
  Findings cite both the outer exchange and a `callback_event` evidence record; verification
  is callback-aware (fresh token, fresh window) and never emits an HTTP-only recipe.
  Passive lead discovery consumes `openapi-spec-review` declarations and replayable
  `HttpEvidence`; `js-analysis` provides corroboration only.
- **Standards & References:**
  - **OWASP WSTG v4.2:**
    - [WSTG-INPV-19 — Testing for Server-Side Request Forgery](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery)
    - [WSTG-INPV-04 — Testing for HTTP Parameter Pollution](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution)
    - [WSTG-CLNT-04 — Testing for Client-side URL Redirect](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect)
      (#366 boundary)
  - **OWASP API Security Top 10 (2023):**
    - [API7:2023 — Server Side Request Forgery](https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/)
  - **OWASP ASVS v5.0:** `V1.3.6` (Level 2 — SSRF allowlist validation of protocols,
    domains, paths, and ports and character sanitization before calling another service;
    mapped to CWE-918).
  - **[OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)**
    & **[PortSwigger Web Security Academy — SSRF](https://portswigger.net/web-security/ssrf)**.
  - **IETF / WHATWG specifications:**
    - [RFC 3986 — URI Generic Syntax](https://www.rfc-editor.org/rfc/rfc3986)
    - [WHATWG URL Living Standard](https://url.spec.whatwg.org/)
    - [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110) (§15.4 redirects
      and cross-origin `Authorization` header stripping)
    - [RFC 6890 — Special-Purpose IP Address Registries](https://www.rfc-editor.org/rfc/rfc6890)
      & [RFC 8190 — Updates to the Special-Purpose IP Address Registries](https://www.rfc-editor.org/rfc/rfc8190)
    - [RFC 8305 — Happy Eyeballs Version 2](https://www.rfc-editor.org/rfc/rfc8305)
      (dual-stack connection racing)
  - **CWEs:** [CWE-918](https://cwe.mitre.org/data/definitions/918.html) (Server-Side
    Request Forgery), [CWE-601](https://cwe.mitre.org/data/definitions/601.html) (URL
    Redirection to Untrusted Site / Open Redirect),
    [CWE-367](https://cwe.mitre.org/data/definitions/367.html) (TOCTOU Race Condition /
    DNS Rebinding), [CWE-441](https://cwe.mitre.org/data/definitions/441.html)
    (Unintended Proxy or Intermediary / Confused Deputy).
  - **Primary research & defensive references:**
    - Orange Tsai (Black Hat USA 2017) —
      [*A New Era of SSRF — Exploiting URL Parser in Trending Programming Languages*](https://www.blackhat.com/docs/us-17/thursday/us-17-Tsai-A-New-Era-Of-SSRF-Exploiting-URL-Parser-In-Trending-Programming-Languages.pdf)
    - Claroty Team82 & Snyk (2022) — *Exploiting URL Parsing Confusion* (five
      parser-confusion categories across 16 URL parsing libraries)
    - Stripe [`smokescreen`](https://github.com/stripe/smokescreen) (egress proxy
      connect-time IP pinning model)
    - AWS EC2 IMDSv2 session-token (`PUT` + `X-aws-ec2-metadata-token-ttl-seconds`) and
      `HttpPutResponseHopLimit=1` hardening model

---

## 1. Why a Separate Playbook (and Clean Boundaries with Existing Skills)

SSRF analysis spans three distinct phases that must never be collapsed into a single
parameter-name alert or exploitation chain: **passive lead discovery**, **safe candidate
and authorization preflight planning**, and **callback-evidenced active confirmation**.
#196 implements only the first two and registers no check or network path. A parameter
name, source-to-sink path, response marker, timing difference, status change, or
`Location` header is **not** an SSRF finding.

A future confirmed finding (#365) requires a fresh-token callback event correlated to the
intended path, probe, observation window, and target-attributed source, persisted as
evidence linked to the outer request. Missing callback evidence remains
`needs_follow_up`/inconclusive, never `no_issue_found`. Proof and severity remain separate:
minimal confirmation does not require internal service access, metadata retrieval, or
exploitation chaining.

Clean boundaries with existing ParTEx skills and engine contracts:

- **`openapi-spec-review`** harvests URL-shaped parameters (`url`, `callback`, `webhook`,
  `redirect`, `next`, `return_to`) into the combined `ssrf-or-open-redirect` coverage lead.
  `skills/ssrf/` and `src/partex/checks/ssrf.py` own conservative separation into `ssrf`
  versus `open-redirect` leads and safe-GET candidate planning.
- **`js-analysis`** extracts endpoints, URL-valued examples, and fetch/import feature
  clues passively without executing JavaScript. Those clues corroborate declared or
  observed candidates; they never trigger `?url=` spraying across discovered JS routes.
- **`open-redirect` (#366)** owns response-only redirect behavior (`3xx Location` without
  a server-side fetch). `open-redirect` can reuse `replace_query_parameter`, but open
  redirects are **never** SSRF proof and are refused by `prepare_ssrf_probe`.
- **`path-traversal` (#110)** owns proxy path escape and dot-segment routing confusion
  rather than expanding the safe-GET query-parameter SSRF planner.
- **Neighboring vulnerability classes** (XXE, SSTI, HTTP request smuggling, `Host`-header
  routing, and named product CVEs) route to their own workflows instead of being relabeled
  as generic SSRF.
- **`target.py` single socket door & `verify.py` gap:** Active execution must stay inside
  `ScopedHttpClient` and its rate/request budgets; a check must never open its own
  production listener. Current `verify.py` models HTTP exchange replay only, so blind SSRF
  recipes return `None` until callback-aware verification lands in #365.

---

## 2. Protocol, URL-Parser, & Resolution Failure Modes Naive Scanners and Defenses Hit

Destination validation must compare canonical components and resolved addresses, not raw
substrings. Research into real-world HTTP clients, validators, and OAST workflows surfaces
five recurring failure modes that both SSRF defenses and testing tools get wrong.

### 2.1 WHATWG URL vs. RFC 3986 Parser Differentials

Orange Tsai (2017) and Claroty Team82 & Snyk (2022) demonstrated that there is no single
universal URL parser: traditional backend libraries (`urllib`, `java.net.URI`, `parse_url`,
custom regexes) largely reflect RFC 3986 (or RFC 2396), whereas browsers and newer runtimes
(Node.js `URL`, Chromium, modern Go/Rust shims) implement the error-tolerant WHATWG URL
Living Standard. When a **validator** parses with one engine and the **fetcher** parses
with another, identical input strings yield different authorities or destinations.

The five Team82/Snyk parser-confusion categories, plus two classic authority bugs:

1. **Scheme confusion:** disagreement on valid scheme characters or prefixes alters where
   the scheme ends and whether input is treated as hierarchical or relative.
2. **Slashes confusion:** RFC 3986 expects `://`, while WHATWG normalizes single or extra
   slashes (`http:/host`, `http:///host`) into authority delimiters.
3. **Backslash confusion (`\` vs. `/`):** RFC 3986 treats `\` as a path character, whereas
   WHATWG converts `\` to `/` for special schemes (`http`, `https`), shifting host
   boundaries (e.g., `http://a.test\@b.test`).
4. **URL-encoded data confusion:** mismatch in *when* percent-decoding occurs (`%2f`,
   `%3f`, `%2e%2e`, double-encoding) between validation and downstream dispatch.
5. **Scheme mixup:** ambiguity when nested or relative inputs mix hierarchical and
   non-hierarchical schemes.
6. **`@` userinfo authority confusion:** parsers disagreeing over multiple `@` symbols or
   unencoded delimiters inside userinfo (`https://allowed.test@target.test/`).
7. **`#` fragment truncation:** a validator evaluating the full string (or suffix after
   `#`) while the HTTP client discards fragments before sending on the wire.

**Mitigation principle:** validate and fetch with the **exact same parser**, canonicalize
before policy checks, reject ambiguous forms (`userinfo`, backslashes, control/format
characters, malformed ports, fragments, semicolons, invalid percent escapes), and compare
structured components against explicit allowlists — never raw substrings or regexes.

### 2.2 Special-Purpose IP Addressing & Alternative Numeric Encodings (RFC 6890 / RFC 8190)

Blocklisting naive strings like `127.0.0.1` or `localhost` breaks against both RFC 6890 /
RFC 8190 special-purpose ranges and non-canonical address notations accepted by OS
resolvers (`inet_aton` / `getaddrinfo`):

- **Special-purpose ranges to account for in defenses:** loopback (`127.0.0.0/8`, `::1`),
  unspecified (`0.0.0.0/8`, `::`), RFC 1918 private space (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`, `fe80::/10`),
  shared/CGNAT space (`100.64.0.0/10`), unique local IPv6 (`fc00::/7`), IPv4-mapped IPv6
  (`::ffff:0:0/96`), and NAT64 well-known prefix (`64:ff9b::/96`).
- **Alternative encodings & host tricks:** octal (`0177.0.0.1`), hex (`0x7f000001`),
  decimal integer (`2130706433`), shorthand IPv4 (`127.1`), IPv6 zone IDs (`%25`),
  trailing-dot FQDNs (`host.test.`), and IDNA/NFKC Unicode folding.

In ParTEx, parser and encoding bypass variants are **not** default production probes; any
future test suite keeps every possible parse interpretation constrained strictly to
explicitly authorized loopback fixtures.

### 2.3 DNS Resolution, Mixed A/AAAA Answers, & TOCTOU Rebinding (CWE-367)

Pre-resolution-only checks are **not** TOCTOU-safe — they are precisely what DNS
rebinding exploits. With a low-TTL authoritative record, an attacker's domain can return an
allowed public IP during the validator's `getaddrinfo()` call and a disallowed internal or
loopback IP during the fetcher's subsequent `connect()` call.

Two related hazards compound this:

- **Mixed safe/unsafe A/AAAA answers:** dual-stack resolvers and Happy Eyeballs v2
  ([RFC 8305](https://www.rfc-editor.org/rfc/rfc8305)) race IPv6 and IPv4 candidates.
  Validating only `answers[0]` lets the client dial an unvalidated unsafe address in the
  same response.
- **CNAME chains & re-resolution across redirects:** policy checks must cover the final
  resolved address set, not only the initial hostname.

**Gold-standard defense (connect-time pinning):** validate *every* resolved address
against the policy (fail the entire destination if any returned IP is disallowed), and
bind the outbound socket directly to the checked IP address (the Stripe `smokescreen` and
ParTEx `target.py` model) while preserving the expected HTTP `Host` and TLS SNI.

### 2.4 HTTP Redirects & Cross-Origin Credential Handling (RFC 9110 §15.4)

Validating only the initial URL fails whenever an allowed server responds with `3xx
Location`:

- **Method preservation (`302`/`303` vs. `307`/`308`):** `303` (and legacy `302` handling
  in many clients) downgrades non-`GET` requests to `GET` and drops the body; `307` and
  `308` strictly preserve the HTTP method and request body across hops.
- **Cross-origin credential stripping:** HTTP clients must strip `Authorization`, `Cookie`,
  and `Proxy-Authorization` when a redirect crosses scheme, host, or port boundaries —
  and on `https` → `http` downgrades — or internal tokens leak to the redirected target.
- **Per-hop revalidation:** a real fetcher must cap redirect hops and re-run canonical
  parsing, scope/allowlist validation, and connect-time IP pinning on every hop (or
  disable redirect following entirely).

For SSRF proof, an initial callback proves **server-side retrieval only**; claiming that
the target followed a redirect requires a separately observed second hop.

### 2.5 Blind / Deferred SSRF & Five Callback False-Positive Traps

Blind and asynchronous fetchers (webhooks, job queues, crawlers) return little or no
inline signal. Automated scanners repeatedly hit five traps:

1. **DNS prefetch / validation vs. HTTP retrieval:** OS libraries, URL validators,
   firewalls, or security scanners frequently emit `A`/`AAAA` queries without ever opening
   a TCP/HTTP connection. A DNS-only callback proves name resolution or validation, not
   HTTP retrieval; preserve event type and never equate DNS-only hits with HTTP callbacks.
2. **Reflection, canned responses, & lossy UTF-8 decoding:** echoing a callback URL or
   canary marker in a response body can be simple input reflection. Conversely, binary
   or lossy UTF-8 decoding can corrupt an inline ASCII marker even when a real fetch
   succeeded — making an inline marker optional supporting evidence, never a substitute
   for the callback.
3. **Timing, status, & length overclaims:** latency differences, TLS/connect errors,
   status shifts, and response sizes are triage signals only — never SSRF confirmation or
   port-state proof. Uniform error responses can reflect auth failure, filtering, or a
   non-fetching endpoint, so they remain `needs_follow_up`, not clean passes.
4. **Tester-originated, stale, & cross-run callbacks:** callbacks triggered by the
   tester's browser/client, delayed events from an earlier probe, or shared observer logs
   across concurrent runs produce false positives. Every probe needs a fresh, unguessable
   run- and probe-specific token/path, bounded observation window, and target-attributed
   source.
5. **Query-parameter duplication / HTTP Parameter Pollution (`WSTG-INPV-04`):** appending
   `&url=<canary>` to a URL that already contains `url=<old>` leaves backend first-value
   vs. last-value parsers able to fetch the uncontrolled original URL.
   `replace_query_parameter` removes **every** existing value of the selected parameter
   before appending exactly one controlled value.

---

## 3. Modern Fetch Surfaces & Proof-vs-Severity Rationale

Real-world SSRF surfaces extend far beyond `?url=` query strings:

- **Direct URL-fetch parameters:** link previews, health checks, proxy/relay endpoints,
  URL validators, webhook test endpoints.
- **Media, document, & feed fetchers:** remote avatars/images, SVG/CSS external resource
  loading, HTML-to-PDF/screenshot headless renderers, RSS/Atom/OpenAPI/schema importers.
- **Identity & API federation:** OIDC discovery / JWKS / SAML metadata fetchers, GraphQL
  resolvers performing outbound HTTP calls.
- **Stored / second-order connectors:** configuration fields such as `base_url`,
  `api_url`, `instance_url`, `auth_url`, `endpoint`, `webhook_url`, and `callback_url`
  paired with deferred `test`, `validate`, `sync`, `refresh`, or `connect` triggers.
  Creating, updating, triggering, or deleting those resources crosses the write boundary
  — even when reversible — so they remain passive `needs_follow_up` leads in #196/#365.

**Cloud metadata hardening & why ParTEx separates proof from severity:** Modern cloud
platforms mitigate naive `GET` SSRF against `169.254.169.254` with defense-in-depth
controls — AWS EC2 **IMDSv2** (requiring a `PUT` session token with
`X-aws-ec2-metadata-token-ttl-seconds` plus default `HttpPutResponseHopLimit=1` so
responses drop across container/bridge hops), GCP (`Metadata-Flavor: Google`), and Azure
(`Metadata: true`). Consequently, the inability to read metadata does not prove a fetcher
is safe, and a simple `GET` callback does not prove metadata or internal access. Per
`PLAN.md` §17.2, ParTEx confirms the **minimal primitive** via an operator-controlled
callback and assesses severity separately — excluding cloud metadata, private/internal
scans, non-HTTP schemes (`file://`, `gopher://`, `dict://`, LDAP, SMB), credential
theft, persistence, and RCE chaining.

---

## 4. Reviewed Skill Sources & Provenance Matrix

All reviews were read-only at the pinned commits. No external lab, payload, public OAST
provider, or real target was run.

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
- Mandatory exhaustive testing, internal impact, sensitive-data retrieval, or a
  secure/insecure binary verdict where evidence is insufficient.
- Public OAST defaults, third-party destinations, metadata access, non-HTTP protocols,
  port/network sweeps, credential access, persistence, RCE, and automatic attack-chain
  promotion.
- Reversible create/update/trigger operations without write approval.
- Raw URL allowlists or pre-resolution-only checks as sufficient destination validation.
- Real operator endpoints or infrastructure details copied into tests.

---

## 5. Deterministic Planner & Preflight Contract (`src/partex/checks/ssrf.py`)

`plan_ssrf_candidates(evidence, scope)` is deterministic and pure. It accepts OpenAPI
`ConfigEvidence` and observed `HttpEvidence`, and returns `SsrfCandidatePlan` containing
`UrlFetchCandidate` and `SkippedUrlFetchLead` records. It performs no I/O, model call,
storage write, finding emission, or budget operation.

### Public surface

- **Functions:** `classify_url_lead`, `plan_ssrf_candidates`, `prepare_ssrf_probe`,
  `replace_query_parameter`.
- **Types & records:** `LeadKind` (`'ssrf' | 'open-redirect'`), `SkipReason`,
  `UrlFetchCandidate`, `SkippedUrlFetchLead`, `SsrfCandidatePlan`, `PreparedSsrfProbe`.

### Eligibility & identity

- Only concrete `GET` query-parameter candidates are eligible for later preparation.
- Strong URL-fetch names are leads by name; weak generic names (`path`, `page`, `to`,
  `out`, `ref`, `load`, `file`, `document`, `host`, `domain`, `site`) require a declared
  URI/URL format (`uri`, `url`, `uri-reference`) or an observed absolute HTTP(S) value.
  Redirect names (`redirect`, `redirect_uri`, `redirect_url`, `next`, `next_url`,
  `return_to`, `return_url`, `continue`, `goto`) remain a distinct `open-redirect` class.
- OpenAPI operation-level parameters override same-name/location path-level parameters.
  Multiple concrete servers produce distinct outer operations. Relative servers without
  an origin, unresolved path templates, and unavailable unrelated required query inputs are
  skipped rather than filled from examples or defaults.
- Stable identity (`candidate_id`) is the truncated SHA-256 of
  `method \0 url_without_selected_values \0 parameter \0 lead_kind`, canonicalized on
  scheme, host, and default port. Observed and declared evidence merges only for an exact
  identity match.

### Conservative skip reasons (exact `SkipReason` literal set)

| `SkipReason` | Meaning |
|---|---|
| `unsafe-method` | Non-`GET` method (`POST`/`PUT`/`PATCH`/`DELETE`, etc.) |
| `unsupported-location` | Declared parameter not in `query` (e.g., header, path, cookie, body) |
| `unreplayable` | Non-replayable capture, credential template placeholder, redaction marker, or URL fragment |
| `captured-secret` | Evidence carries `secret_fields`; URL redacted to `[secret-bearing-url]` and detail suppressed |
| `out-of-scope` | Outer URL rejected by `check_url(scope, ...)` |
| `no-concrete-url` | Unresolved OpenAPI path template, malformed server URL, or relative server without origin |
| `required-query-unavailable` | Another required query parameter exists; examples/defaults are never replayed |
| `invalid-query` | Exceeds `_MAX_QUERY_FIELDS = 100`, contains `;` separator ambiguity, or has malformed/non-UTF-8 percent escapes |

Redacted, templated, `secret_fields`, quarantined, one-time, and non-replayable captures
never become probes. JavaScript is corroboration only, not a reason to spray `?url=`
across endpoints.

### Query mutation & independent authorization preflight

`replace_query_parameter` removes every selected value and appends exactly one controlled
value. Unrelated duplicates, blank values, encoded delimiters, and relative order survive
structured serialization (`parse_qsl(..., keep_blank_values=True, max_num_fields=100,
errors='strict')` + `urlencode`).

`prepare_ssrf_probe(candidate, scope, callback_url=..., callback_scope=...)` re-checks
safe-`GET` and replayable candidate invariants, validates the outer URL against `scope`,
canonicalizes and validates the callback against an **independent** operator
`callback_scope`, and only then calls `replace_query_parameter` and re-validates the
final outer URL. Callbacks containing userinfo, fragments, placeholders, redaction
markers, or ambiguous query syntax are rejected. If either scope check fails, query
mutation and execution never occur. There is no callback default derived from target
evidence.

---

## 6. Adversarial Test Matrix & Follow-Up Fixture-Triad Blueprint (#365 / #366)

### Current hermetic coverage (`tests/test_ssrf.py`, 43 tests)

- Duplicate/blank/encoded query parameters and selected-value removal.
- Strong/weak name classification and `ssrf` / `open-redirect` separation.
- Stable canonical identity (scheme/host/default-port), changed-value deduplication,
  source merging, and distinct parameter/method identity.
- Secret (`query`, `userinfo`, `path`, and OpenAPI `secret_fields`), redacted, templated,
  unsafe-method, and outer-scope skips with secret non-disclosure assertions.
- Concrete OpenAPI extraction, referenced `$ref` URI schemas, path-level overrides,
  multiple servers, unsupported locations, unresolved paths, required inputs, relative
  servers, and malformed server URLs.
- Callback canonicalization and independent scope refusal **before** query mutation.
- Fragment, placeholder, double-encoded placeholder, redaction, semicolon, field-count,
  malformed-escape, invalid-UTF-8, forged-candidate, and `open-redirect` refusal.
- Data-only skill loading via `build_registry` with `checks: ['ssrf-callback']` and all four
  references present.
- #365 live matrix on two loopback servers (`tests/plugins/ssrf_servers.py`): blind retrieval,
  synchronous retrieval plus marker, reflection-only, fixed-fetch, stale-token, redirect not
  followed, open redirect without fetch, delayed callback past the window, hardened replay,
  observer failure, outer/callback refusal-before-send, captured-secret exclusion, budget
  exhaustion, `CallbackEvidence` store/bundle round trips and redaction, and the observer's
  refusal of unauthorized or non-loopback binds.

### Fixture-triad blueprint for #365 (two loopback servers + callback observer) — implemented

1. **Clean & false-positive-resistant cases (zero SSRF findings):**
   - Reflection-only endpoint echoing the callback URL/marker with no callback event.
   - Fixed-fetch endpoint hitting an unrelated/static URL.
   - Open-redirect (`3xx Location`) without a server-side fetch (routed to #366).
   - Redirect-not-followed: initial callback proves retrieval only; second hop is never
     claimed unless independently observed.
   - Stale, unrelated-token, tester-originated, and concurrent-run callbacks rejected.
   - Mixed safe/unsafe DNS answers and validation-to-connect rebinding refused at the
     lowest client boundary (paired with a synthetic explicitly allowed loopback control).
2. **Vulnerable callback-confirmed cases:**
   - Canonical blind SSRF confirmed by a fresh-token HTTP callback persisted as evidence
     linked to the outer probe.
   - Synchronous SSRF with optional ASCII marker alongside the matching callback (plus
     lossy UTF-8 response variant proving callback alone remains sufficient).
   - Delayed callback arriving within the bounded observation window.
   - Fresh-token replay: vulnerable target stays `confirmed`; hardened target with working
     observer transitions to `not_reproduced`.
3. **Insufficient-evidence / inconclusive cases (`needs_follow_up`, never `no_issue_found`):**
   - No callback within the observation window.
   - DNS-only event preserved with distinct event type (not auto-equated with HTTP).
   - Observer failure/unavailability (returns `inconclusive`, never `not_reproduced`).
   - Outer or callback refusal-before-send (no request, no resolver call, no budget spent),
     captured-secret exclusion, and budget exhaustion.

Every parser alternative in future fixtures must be loopback-safe, and every hostile
refusal case must pair with a synthetic explicitly allowed control so guards never
silently break authorized traffic.

### Follow-up boundaries

- **#365:** trusted operator callback provider, persisted callback evidence, explicit
  safe-method active check, DNS-versus-HTTP event semantics, fresh-token verification,
  and run isolation. No production listener inside a check and no implicit third-party
  provider.
- **#366:** response-only open-redirect check using existing HTTP evidence and
  verification; never follows `Location` and never treats it as SSRF.
- **Later, separately authorized:** stored/write-mediated SSRF, parser/redirect variants,
  body/header parameters, DNS rebinding, and other advanced techniques. Metadata,
  non-HTTP exploitation, data exfiltration, and RCE are not default follow-ups.
