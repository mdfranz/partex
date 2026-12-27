# Response Header Policy Reference

Detailed evaluation rules for the `header-security` passive check across HTML, API, and
redirect `HttpExchange` records.

## 1. HTTP Strict Transport Security (HSTS)

- **Applies to:** All `https://` responses (`2xx`, `3xx`, `4xx`, `5xx`). Not applicable
  to plain `http://` responses (unless evaluating an HTTP-to-HTTPS redirect chain, where
  the final HTTPS response carries the header).
- **Baseline:** `Strict-Transport-Security: max-age=31536000` (or `63072000` with
  `includeSubDomains`).
- **Violations:**
  - Header absent on an HTTPS response.
  - `max-age=0` (actively disables HSTS) or `max-age` below 1 year (`31536000`).
  - **Malformed max-age (#38):** a quoted value (`max-age="31536000"`) is valid and accepted;
    a missing or unparseable `max-age` is its own `Malformed HSTS max-age directive` finding,
    never treated as `max-age=0`.

## 2. Content Security Policy (CSP — W3C CSP3 / `WSTG-CLNT-12`)

- **Applies to:** `2xx` HTML and active document responses (`text/html`,
  `application/xhtml+xml`; also note `image/svg+xml` which can execute inline `<script>` unless
  sandboxed via CSP). Inapplicable to `application/json` API responses and `3xx` redirects
  without HTML bodies.
- **Baseline:** Present `Content-Security-Policy` defining `default-src` / `script-src`
  without `'unsafe-inline'`, `'unsafe-eval'`, or scheme/host wildcards (`*`, `http:`), and
  restricting framing via `frame-ancestors 'none'` or `'self'`.
- **Precision (#38):**
  - `'unsafe-inline'` alongside a `'nonce-…'`/`'sha256-…'` source is ignored by CSP2+
    browsers — not a violation. `'unsafe-eval'` is still honored alongside nonces and stays
    one.
  - A full CSP3 fallback pattern (`'nonce-…' 'strict-dynamic' https:`) makes host-source
    wildcards legacy-only — not a violation.
  - **Nonce / `'strict-dynamic'` completeness:** `default-src` does not fall back for
    `base-uri` or `frame-ancestors`. A nonce/`'strict-dynamic'` policy that omits
    `base-uri 'none'`/`'self'` (allowing `<base>` tag hijack of relative scripts) or
    `object-src 'none'` remains incomplete under W3C CSP3 / strict-CSP guidance.
- **Multiple enforced headers (#52):** browsers apply every enforced policy (intersection).
  A weakness counts only when **every** enforced header permits it; framing counts as
  CSP-controlled only when every header defines `frame-ancestors`.
- **Report-only (#52):** `Content-Security-Policy-Report-Only` never enforces. A weakness
  that exists only in a report-only policy is never reported as enforced; when the enforced
  policy is unsafe and a report-only policy removes the weakness, the finding says a
  stricter report-only policy is deployed but not enforced.
- **Violations:**
  - Header absent on an HTML response.
  - `script-src` or `default-src` permits `'unsafe-inline'`, `'unsafe-eval'`, or `*`
    (after the precision rules above).
  - `Content-Security-Policy-Report-Only` present without an enforcing policy (missing
    enforced CSP; note the unenforced report-only policy).

## 3. MIME Sniffing Protection

- **Applies to:** All `2xx` responses with a body (HTML, JSON, scripts, static assets).
- **Baseline:** `X-Content-Type-Options: nosniff`.
- **Violations:** Header absent or set to a value other than `nosniff`.

## 4. Cookie Attributes (`Set-Cookie` — `draft-ietf-httpbis-rfc6265bis` / `WSTG-SESS-02`)

- **Applies to:** Any response emitting one or more `Set-Cookie` headers.
- **Baseline:** Cookies carrying session or authentication state require `Secure` (on
  HTTPS, CWE-614), `HttpOnly` (CWE-1004), and `SameSite=Lax` or `SameSite=Strict` (CWE-1275;
  `SameSite=None` requires `Secure`).
- **Prefix and `Partitioned` invariants:**
  - `__Host-` prefix (`draft-ietf-httpbis-rfc6265bis`): must carry `Secure`, `Path=/`, and
    **no** `Domain` attribute (host-locked to defeat subdomain cookie tossing).
  - `__Secure-` prefix (`draft-ietf-httpbis-rfc6265bis`): must carry `Secure` over `https://`.
  - `__Http-` / `__Host-Http-` prefixes (`draft-ietf-httpbis-rfc6265bis` extension): add
    mandatory `HttpOnly` so the cookie cannot be read or written from client-side scripts
    (`__Host-Http-` combines `__Host-` host-locking with `HttpOnly`).
  - `Partitioned` attribute (CHIPS — `draft-cutler-httpbis-partitioned-cookies`): must carry
    `Secure`.
- **Schemeful Same-Site (`draft-ietf-httpbis-rfc6265bis`):** modern browsers include the URL
  scheme when computing same-site boundaries — `http://example.com` and
  `https://example.com` are cross-site.
- **Redaction rule:** Record only the cookie **name** and missing/weak attribute flags in
  finding output. Never include the cookie value in `title`, `description`, or
  `remediation`.
- **Classification (#38):** match session-like names by whole name tokens (separators and
  camelCase boundaries; `__Host-Http-`/`__Secure-`/`__Host-`/`__Http-` prefixes stripped)
  plus a curated classic-name list — `sid` inside `inside` or `user` inside `user_prefs` is
  not a session cookie. CSRF double-submit cookies (`csrf`/`xsrf` tokens) are
  security-relevant but legitimately JS-readable: `Secure`/`SameSite` apply, `HttpOnly` does
  not — **except** when prefixed with `__Http-` or `__Host-Http-`, which always require
  `HttpOnly` under RFC 6265bis.
- **Dynamic/nonce cookie-name normalization (#532):** per-request nonce cookie names
  (after stripping any recognized prefix above) collapse after the delimiter (`_`, `-`, `.`)
  into a wildcard family `cookie:PREFIX_*` when the tail is:
  - a canonical UUID;
  - a single alphanumeric ASCII segment of length >= 8 containing both a letter and a digit
    that is hex, has >= 2 separate digit runs, or has length >= 12 with >= 4 adjacent-letter
    case transitions; or
  - a delimited `[A-Za-z0-9_-]+` tail of length >= 12 containing `_` or `-` and both a
    letter and a digit, not starting with a short version word (`v2`, `oauth2`), where every
    chunk is nonce-like (chunks of length >= 8 must pass the single-segment nonce check;
    shorter chunks have a digit, are < 3 chars, or are mixed-case) and at least one chunk
    mixes letters and digits.
  Numeric-only suffixes (e.g. `token_1`, `session_12345678`) and fixed word/algorithm names
  (e.g. `auth_oauth2callback`, `session_sha256sum`) are left uncollapsed. Static
  cookies sharing a family's prefix (e.g. `csrf_token` alongside `csrf_token_<nonce>`) stay
  separate findings (`cookie:csrf_token` vs `cookie:csrf_token_*`).
- **Boundary:** Attribute gaps are this check's finding class. Session semantics —
  classifying session-bearing cookies, tokens in URLs or `Referer`-exposed redirects,
  and probe-verified token lifecycle — belong to `auth-session-controls`
  (`session-cookie-config` / `token-weakness`); do not double-report attribute-only
  gaps when both checks run.

## 5. Cross-Origin Resource Sharing (CORS — WHATWG Fetch / `WSTG-CLNT-07`)

- **Applies to:** Responses containing `Access-Control-Allow-Origin` (ACAO, CWE-942).
- **Finding classes:**
  - **`Permissive CORS with credentials` (`medium`):**
    - `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`
      (browsers reject `*` + credentials per the WHATWG Fetch Standard, but server intent
      indicates misconfiguration).
    - `Access-Control-Allow-Origin: null` with `Access-Control-Allow-Credentials: true`
      (exploitable via sandboxed `<iframe sandbox="allow-scripts">`). Note that request
      `Origin: null` is handled here rather than under reflection.
  - **`Reflected CORS origin with credentials` (#530):**
    - Triggered when a captured request carries a valid HTTP(S) `Origin` header distinct
      from the target's normalized Fetch origin tuple `(scheme, host, port)`, and the
      response echoes that exact origin into `Access-Control-Allow-Origin` alongside
      `Access-Control-Allow-Credentials: true`. Non-HTTP(S) and malformed `Origin` values
      are ignored, and same-origin reflections are excluded.
    - **Cross-site or scheme-downgrade reflection (`high`):** any cross-site origin (or an
      `http://` origin reflected by an `https://` target, which is cross-site under
      schemeful same-site rules) is rated `high` across **all** HTTP status codes, including
      `3xx` redirects and `401` challenges — echoing an arbitrary origin on an
      unauthenticated error/redirect still demonstrates origin-agnostic CORS logic even
      though browsers block credentialed preflight `401`/`302` responses. Readers should
      confirm any reflected cross-site origin is not an explicitly trusted allowlist entry.
    - **Schemeful same-site reflection (`low`):** reflection of a same-scheme subdomain or
      parent/sibling origin (e.g. `https://app.example.com` -> `https://api.example.com`)
      is rated `low` with a note to confirm an explicit allowlist is enforced rather than
      arbitrary reflection. Without a bundled Public Suffix List, `header-security` uses an
      approximate eTLD+1 heuristic covering common multi-label ccTLDs (e.g. `co.uk`,
      `com.au`, `co.jp`, `co.kr`, `com.tr`, `com.tw`, etc.) and shared-hosting / regional
      cloud suffixes (`a.run.app`, `run.app`, `*.r.appspot.com`, `appspot.com`,
      `onrender.com`, `s3.<region>.amazonaws.com`, `s3-<region>.amazonaws.com`,
      `execute-api.<region>.amazonaws.com`, `github.io`, `pages.dev`, `vercel.app`,
      `netlify.app`, `herokuapp.com`, `web.app`, `azurewebsites.net`, `cloudfront.net`,
      etc.); uncommon multi-label public suffixes may be treated as same-site and need
      operator review.
    - **`Vary: Origin` caching note:** when ACAO dynamically reflects `Origin` and the
      response omits `Vary: Origin` (or `Vary: *`), the finding notes the cross-origin
      cache-poisoning risk.
- **Compliant case:** `Access-Control-Allow-Origin: *` without credentials on explicitly
  public, unauthenticated static/API responses is acceptable; do not flag without
  credentialed or sensitive context. Same-origin reflection and non-credentialed reflection
  are not flagged by `Reflected CORS origin with credentials`.

## 6. Framing / Clickjacking Controls (#52)

- **Applies to:** `2xx` HTML document responses. Inapplicable to JSON APIs and `3xx`
  redirect stubs.
- **Baseline:** either `X-Frame-Options: DENY|SAMEORIGIN` **or** an enforced CSP
  `frame-ancestors` directive. `X-Frame-Options: ALLOW-FROM` is obsolete (ignored by modern
  browsers) and treated as absent, with the reason named in the finding.
- **Violations:**
  - **Missing framing policy** (`low`): neither control present on an HTML response.
  - **Weak frame-ancestors policy:** the enforced `frame-ancestors` permits —
    - `*` or a bare scheme source (`https:`) — `medium` (any site can frame);
    - any `http:` source, a loopback host (`localhost`, `127.0.0.1`, `[::1]`), or a
      wildcard subdomain of shared hosting (`*.pages.dev`, `*.vercel.app`, `*.netlify.app`,
      `*.github.io`, `*.herokuapp.com`, `*.web.app`, `*.azurewebsites.net` — the suffix
      list is data, extended as suffixes surface) — `low`.
- **Report-only:** a report-only `frame-ancestors` never counts as enforcement; when one is
  deployed alongside an unsafe enforced policy, the finding says so.
- **Source normalization:** explicit host sources are compared case-insensitively with
  trailing slashes and ports honored (`https://Partner.Example.com:8443/` is a normal
  explicit origin, not a finding).

## 7. Finding aggregation (#38, #530, #532)

- Findings aggregate **per host and issue class**: one finding per `(host, subject, title)`
  with every affected evidence ID attached. A 500-exchange bundle yields one
  `Missing HSTS header` finding per host, not one per exchange.
- Dynamic/nonce-suffixed cookie names collapse into a single `cookie:PREFIX_*` finding per
  host with a constant family summary and a capped sample list (`MAX_LISTED_COOKIE_NAMES = 5`
  names plus the count of collapsed distinct names). Cookie attribute gaps union across the
  affected responses (missing attributes are listed once); severity is `medium` when the union
  holds more than one missing attribute.
- CORS uses distinct titles sharing `subject='header:access-control-allow-origin'` so
  passive `Permissive CORS with credentials` (`*`/`null`, `medium`) and confirmed
  `Reflected CORS origin with credentials` (`high` cross-site / `low` schemeful same-site)
  never merge into contradictory descriptions. When both same-site and cross-site reflected
  origins hit the same host, the aggregated finding carries the max severity (`high`) and
  lists reflected origins sorted, capped at `MAX_LISTED_ORIGINS = 10` per summary with a
  remainder count (all evidence IDs are kept).
- Descriptions name the affected host and the count of captured responses.
