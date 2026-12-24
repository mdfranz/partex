# Redaction review — preserving security testing without widening exposure (2026-12-24)

**Reviewed revision:** `dc50895` on `main` (merge of PR #399)

**Status:** evidence review and recommendations, not an implemented design or a normative specification.
[PLAN.md](../PLAN.md) remains authoritative when it and this review disagree.

## Executive summary

The current policy has two different failure modes:

1. **Generic keyword scrubbing destroys harmless security-testing context.** In a 16-case synthetic
   payload matrix through the real local JSONL telemetry path, 10 payloads were replaced wholesale by
   Logfire's default scrubber. Already-redacted header values, cookie attributes, CSRF names, password
   policy text, and auth-analysis code were among the losses.
2. **The same mechanism does not reliably remove target-sensitive data.** In a real Pydantic AI
   instrumentation probe, a synthetic serial number and MAC address remained verbatim in
   `gen_ai.input.messages` and `pydantic_ai.all_messages` under default scrubbing.

The root problem is therefore not simply "too much redaction." It is a policy based partly on keywords,
applied across destinations with different risk profiles. The recommended direction is:

- preserve structure, names, routes, status, and security context;
- classify values by their origin and sensitivity;
- apply different policies to local evidence, model providers, local diagnostic logs, and remote Logfire;
- keep operator-provisioned credentials behind placeholders and approval;
- make remote Logfire metadata-only by default, rather than relying on keyword matches;
- preserve useful local diagnostics without broadly exposing more data to models or remote services.

## 1. Scope and method

### 1.1 Implementation reviewed

The principal paths reviewed were:

- capture and secret marking in [`target.py`](../src/partex/target.py), especially `_capture()`,
  `_secret_fields()`, `_request_span()`, and `LIVE_VISIBLE_RESPONSE_HEADERS`;
- value replacement in [`models.py`](../src/partex/models.py), especially `scrub_secrets()`, `scrub_url()`,
  and `redact()`;
- live model returns in [`agent_adapter/tester.py`](../src/partex/agent_adapter/tester.py), especially
  `_exchange_for_model()` and `save_report()`, plus approval audit records in
  [`agent_adapter/approval.py`](../src/partex/agent_adapter/approval.py);
- redacted read tools in [`agent_adapter/tools.py`](../src/partex/agent_adapter/tools.py);
- auxiliary model roles and egress checks in [`agent_adapter/search.py`](../src/partex/agent_adapter/search.py)
  and [`agent_adapter/decide.py`](../src/partex/agent_adapter/decide.py);
- default and explicit-secret exports in [`export.py`](../src/partex/export.py) and operator-only secret
  extraction in [`operator_export.py`](../src/partex/operator_export.py);
- local and remote telemetry setup in [`telemetry.py`](../src/partex/telemetry.py);
- the evidence and telemetry contracts in [PLAN §5](../PLAN.md#5-data-contracts) and
  [PLAN §11.1](../PLAN.md#111-logfire-observability-and-secret-safety), plus the current
  [ARCHITECTURE secrets section](../ARCHITECTURE.md#secrets).

Relevant regression coverage includes [`tests/test_target.py`](../tests/test_target.py),
[`tests/test_agent_tester.py`](../tests/test_agent_tester.py), and
[`tests/test_telemetry.py`](../tests/test_telemetry.py). In particular, current tests establish that
cookie attributes survive value redaction, target-issued custom auth/CSRF headers are visible only in
the live tool view, and default scrubbing removes a tool result containing `password=hunter2`.

### 1.2 Measurements

All measurements were local and hermetic. No real credentials, live targets, model providers, or remote
telemetry endpoints were used.

**Payload matrix.** Section 2.1 lists the exact inputs used for this rerun. Where the original
review gave only a description, we supplied a synthetic string matching that description.

1. Call `configure_telemetry(log_path=path, remote=False, service_version="test", content=False)`
   with a fresh JSONL path.
2. For each row in table order, open a `logfire.span("tool")` and call
   `span.set_attribute("gen_ai.tool.call.result", payload)` as in
   [the telemetry test helper](../tests/test_telemetry.py). Use the text inside the input cell’s
   backticks verbatim as a string, including any JSON quotes.
3. Read the JSONL records containing `attributes["gen_ai.tool.call.result"]` in order and compare
   each value with the input.
4. Repeat with `content=True` and a fresh file.

**Model-history probe.** A `TestModel` agent received a prompt containing the synthetic identifier
`fixture-serial-123456` and fixture MAC address `00:11:22:33:44:55`. The local JSONL emitted by the real
Pydantic AI instrumentation was then searched for that marker. This measures attribute-level content
retention; it does not require or imply a remote export.

**Path examples.** We compared direct calls to `scrub_target_path()` with local JSONL records from
`ScopedHttpClient._request_span()` for synthetic GET URLs under `https://example.test`. We used an empty
credential store, `remote=False`, and `content=False`. Entering and exiting the span requires no HTTP send.

The 16-case matrix is an illustrative regression set, not a statistical sample of operator workloads.
The earlier field report in #100 supplies independent operational corroboration: 6 of 16 `run_code`
calls in one reviewed session lost code or output to keyword scrubbing.

## 2. Evidence

### 2.1 Local payload matrix

"Preserved" means the complete attribute value survived byte-for-byte. A result such as
`[Scrubbed due to 'auth']` counts as a loss even when the input contained no credential.

| Case | Exact string input | Default (`content=False`) | `content=True` |
|---|---|---:|---:|
| `ordinary_status` | `GET /status -> 200 OK` | preserved | preserved |
| `api_users` | `{"id":123,"name":"Example"}` | preserved | preserved |
| `login_route` | `POST /api/login -> 401` | preserved | preserved |
| `auth_word_only` | `authenticate authorization authn` | **scrubbed: `auth`** | preserved |
| `authorization_header_redacted` | `Authorization: <redacted>` | **scrubbed: `Auth`** | preserved |
| `cookie_attributes` | `Set-Cookie: sid=<redacted>; Path=/; Secure; HttpOnly; SameSite=Lax` | **scrubbed: `Cookie`** | preserved |
| `csrf_header_redacted` | `X-CSRF-Token: <redacted>` | **scrubbed: `CSRF`** | preserved |
| `session_field` | `session state=active role=reader` | **scrubbed: `session`** | preserved |
| `token_field_redacted` | `access_token=<redacted>; token_type=Bearer` | **scrubbed: `access_token`** | preserved |
| `secret_key_name_only` | `secret_key: <redacted>` | **scrubbed: `secret`** | preserved |
| `api_key_name_only` | `apiKey=<redacted>` | **scrubbed: `apiKey`** | preserved |
| `password_policy_text` | `Minimum password length is 12 characters` | **scrubbed: `password`** | preserved |
| `openapi_auth_schema` | `{"components":{"securitySchemes":{}}}` | preserved | preserved |
| `run_code_auth_analysis` | `re.compile("auth")` | **scrubbed: `auth`** | preserved |
| `run_code_route_analysis` | `re.compile("/api/")` | preserved | preserved |
| `cookie_free_json` | `{"username":"example","role":"reader","mfa_required":true}` | preserved | preserved |
| **Total unchanged** | | **6 / 16** | **16 / 16** |

The important distinction is between a **secret value** and the **security context needed to use or test
it**. `Authorization: <redacted>`, a cookie's `SameSite` attribute, and the source of an auth-route regex
are context. Replacing their entire containing payload prevents offline reconstruction without providing
a proportional confidentiality benefit.

### 2.2 Model-history retention under default scrubbing

The synthetic serial/MAC prompt appeared in both emitted agent spans:

| Span | Attribute containing the marker |
|---|---|
| `chat test` | `gen_ai.input.messages` |
| `invoke_agent agent` | `pydantic_ai.all_messages` |

The marker appeared in 2 of 2 emitted spans. Default scrubbing did not remove it for two compounding
reasons: arbitrary target identifiers need not contain a scrubber keyword, and Logfire 6.3.0 places
`gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.system_instructions`, and
`pydantic_ai.all_messages` in `BaseScrubber.KEY_ONLY_KEYS`—parsing nested JSON (up to depth 4) to match
dictionary *keys* while skipping regex pattern-matching on string *values* altogether. As a result, even
strings that do contain scrubber keywords (such as `password=hunter2` in a prompt or tool return) are
blanked on `execute_tool`'s `gen_ai.tool.call.result` yet survive verbatim in subsequent `chat` and
`invoke_agent` message-history attributes under `content=False`. This agrees with and sharpens the
earlier remote-export observation in #238: message history carries both target data and keyword-bearing
text even when tool spans look scrubbed.

Conversely, `CONTENT_ATTRIBUTES` does not include `pydantic_ai.all_messages`, so nested JSON *keys*
matching scrubber patterns inside `pydantic_ai.all_messages` remain subject to key scrubbing even when
`content=True` (`--logfire-content`). Neither mode provides a clean remote content boundary, and the
startup text is accurate when it says model message history is exported either way.

### 2.3 Target-path transformation

The helper masks numeric segments whenever it runs. Logfire 6.3.0 calls
[`keep_target_path()`](../src/partex/telemetry.py) only on a scrubber match. A numeric ID alone
did not trigger the callback. Both the `target_path` attribute and the path in `logfire.msg` showed
the values in the last column.

| Input | Direct `scrub_target_path()` | Local request span |
|---|---|---|
| `/api/v1/users` | `/api/v1/users` | `/api/v1/users` |
| `/api/users/123` | `/api/users/[redacted]` | `/api/users/123` |
| `/api/users/123/roles/2` | `/api/users/[redacted]/roles/[redacted]` | `/api/users/123/roles/2` |
| `/api/session/123` | `/api/session/[redacted]` | `/api/session/[redacted]` |
| `/api/session/550e8400-e29b-41d4-a716-446655440000` | `/api/session/[redacted]` | `/api/session/[redacted]` |
| `/api/oauth/authorize` | `/api/oauth/authorize` | `/api/oauth/authorize` |
| `/app;jsessionid=8F3A2B9C1D` | `/app;[redacted]` | `/app;[redacted]` |

The same ID survived under `/api/users` and disappeared under `/api/session`. Local diagnostics can
therefore lose IDs depending on the route. A remote policy that requires consistent ID removal
would need to apply that transformation independently of keyword matches.

### 2.4 Local and remote configuration are coupled

`configure_telemetry()` passes one Logfire `ScrubbingOptions(callback=...)` into the shared configuration
and attaches the local `JsonlSpanExporter` via `additional_span_processors`. In Logfire 6.3.0, every
processor in `additional_span_processors` sits downstream of `ScrubbingSpanProcessor` (and `logfire.span()`
formats `logfire.msg` eagerly through the configured scrubber). Consequently:

- default keyword scrubbing affects local JSONL as well as remote export;
- `--logfire-content` / `PARTEX_LOGFIRE_CONTENT=1` changes local output too, including when remote export
  is off;
- the intended #238 rule—full local diagnostics with a separate remote content gate—is not the behavior
  established by this implementation.

A single global scrubbing callback cannot express fundamentally different local and remote content
policies.

## 3. Current boundary inventory

| Destination | Current behavior at the reviewed revision | Assessment |
|---|---|---|
| **SQLite evidence** | Target-issued values are generally retained for deterministic replay. Configured and retired engagement credentials are scrubbed from captured URLs, `Cookie` request headers, response headers, and response bodies. Request credential templates remain as templates; non-template secrets in other request headers or bodies stay stored for replay and are marked in `secret_fields`. | Correct foundation for replay; the database is sensitive local state, not a sanitized export. |
| **SQLite `tool_calls` and `save_report`** | Audit rows record header names and request-body sizes/hashes rather than raw header values or bodies; `save_report` runs deterministic credential scrubbing before writing mode-`0600` Markdown files. | Good structural-preservation pattern that avoids generic keyword loss. |
| **Live `http_request` result** | `secret_fields` are redacted. Response bodies are available up to `MODEL_BODY_CHARS` (8,000). `X-Auth-Token`, `X-CSRF-Token`, and `X-XSRF-Token` response values are selectively visible; `Set-Cookie` values stay redacted. | A useful, deliberate exception for interactive login and CSRF flows. Those values can now enter model history. |
| **`list_evidence` / `lookup_evidence`** | Marked fields are redacted, including the custom response headers exposed by the live view. | Safe and consistent for read tools, but the live-versus-lookup difference needs to remain explicit. |
| **Default JSON/bundle/report export** | Marked values become `<redacted>`; cookie names and attributes survive. `--include-secrets` is an explicit operator choice with a warning. | Good default boundary. |
| **Operator `/secrets` export** | Writes captured secret values to a mode-`0600` local file without returning them to the model. | Good controlled operator escape hatch. |
| **Auxiliary model roles (`web_search`, `decide`)** | `partex_search_agent` (#334) and `partex_decision_agent` (#256) set per-agent `InstrumentationSettings(include_content=False, ...)` by default, omitting prompt/response content from both local and remote SDK spans while `WebSearcher` emits a curated `partex.web_search` span. Note that `decide.scrub_text()` and `search._contains_secret()` currently match literal substrings rather than sharing `models.scrub_secrets()` / `models.carries_secret()`. | Good default remote hygiene for auxiliary providers, though string matching should be unified with `models.py` and local diagnostic expectations kept explicit. |
| **Local JSONL diagnostic log** | Mode `0600`, but subject to the shared Logfire keyword scrubber and content flag. | Too destructive for offline debugging; also sensitive because message history can retain target data. |
| **Remote Logfire** | Opt-in transport, but the same scrubbing callback is used. Message-history attributes can contain arbitrary target data under default scrubbing. | Needs a stricter, explicit default policy. |
| **Cookie values** | Every `Set-Cookie` value is marked, including benign preference cookies; attributes remain readable. The cookie jar replays values automatically. | A defensible safe default that nevertheless blocks pure double-submit cookie-to-header CSRF flows. |
| **Downloaded artifacts in `run_code`** | The current run's artifact mount is read-only, but snippets can read raw file bytes. | "The model never sees cleartext secrets" is not an absolute guarantee. Artifact analysis guidance and deterministic checks must not be confused with a mandatory raw-byte redaction layer. |

Two additional boundaries matter when reasoning about exposure:

- a token returned in a response body can be visible to the model and is retained locally unless it matches
  a registered engagement credential;
- credentials supplied ad hoc in chat are not automatically registered for capture-time secret marking,
  which is one reason #335 recommends operator-managed credential references.

Model-facing redaction and remote-telemetry redaction therefore protect related but distinct egress paths.

## 4. Proposed policy: classify by origin and destination

This section is a recommendation for review, not current behavior.

### 4.1 Data classes

| Data class | Examples | Recommended default |
|---|---|---|
| **Operator-provisioned credentials** | Current and retired `PARTEX_CRED_*` values, passwords, OTPs, operator-supplied session tokens | Never expose to models, default exports, or remote telemetry. Substitute at send time after approval. Local replay should use the credential store or placeholder, not require a diagnostic log to contain the value. |
| **Target-issued session material** | `Set-Cookie` values, bearer tokens, CSRF tokens, response-body tokens | Retain locally where replay requires it. Redact remotely by default. Reveal selectively to the live model only when needed for the next request. |
| **Target-sensitive non-credential data** | Serial numbers, MAC addresses, usernames, internal hostnames, customer data, response bodies | Preserve when needed for evidence and testing. Treat as remote content even when no secret-shaped value is present. |
| **Security metadata and structure** | Header/cookie/field names, cookie attributes, routes, methods, status codes, evidence IDs, redaction markers | Preserve locally and, with deliberate path/URL sanitization, remotely. Do not erase a payload merely because it mentions auth, cookies, sessions, or passwords. |
| **Intentional public research data** | Validated search queries and public source metadata | Preserve according to the explicit search-egress policy; do not mistake it for target evidence. |

### 4.2 Destination policies

| Destination | Recommended policy |
|---|---|
| **SQLite evidence** | Remain the complete local engagement record, subject to existing capture-time handling of operator credentials. Protect it as sensitive local state. Do not keyword-scrub security context. |
| **Model provider** | Supply data required for the task, with operator credentials hidden and target session material selectively exposed only where necessary. Do not relax this boundary merely to improve local logs. |
| **Default exports and reports** | Continue value-only redaction and explicit `--include-secrets` opt-in. |
| **Local JSONL** | Preserve model/tool content needed to reconstruct a session, including `run_code` source/results and useful object IDs. Apply deterministic partex credential redaction rather than generic keyword destruction. |
| **Remote Logfire, default** | Export a metadata allowlist: timing, span names, `run_id`, model/provider names, token usage, status, error classes, evidence IDs, and sanitized target-request metadata. Drop or replace raw message history, instructions, final results, and tool arguments/results. |
| **Remote Logfire with content opt-in** | Target content may be included deliberately, but known engagement credentials should still receive deterministic value redaction. Content opt-in should not disable every secret safeguard. |

A remote-specific filtering exporter or processor is required, paired with disabling or replacing
Logfire's global keyword scrubber (for example via deterministic credential scrubbing) so processors in
the local path receive intact security context. The implementation should not strip content globally from
analyst/reviewer Pydantic AI instrumentation, because doing so would also remove it from the local log.

## 5. Boundaries that should not be relaxed

The review does not recommend weakening these existing controls:

- engagement files name credential environment variables rather than embedding values;
- current and retired credential values remain in the redaction set;
- `{{cred:...}}` substitution occurs at send time, with per-request operator approval;
- state-changing and credentialed requests cannot be approved by model output;
- default exports and reports redact secret values;
- `/secrets` remains operator-only, local, and mode `0600`;
- `logfire.instrument_httpx()` remains disabled on the target client because it would bypass partex's
  curated target spans and credential boundaries;
- cookie value redaction preserves cookie names and attributes for policy checks and redacted round-trips;
- scope, DNS pinning, request budgets, and cross-origin credential stripping are independent of redaction
  and must not be traded for convenience.

## 6. Recommended implementation sequence

1. **Separate local and remote telemetry processing (#238).** Keep local diagnostics and add an explicit
   remote content policy. Test both sinks in the same process so the shared-instrumentation constraint is
   exercised directly.
2. **Stop keyword-scrubbing useful local security context (#100).** Preserve `run_code`, redacted headers,
   cookie attributes, and security terminology. Decide deliberately how raw SDK arguments are sanitized
   locally; do not assume that every raw argument is safe merely because tool returns are redacted.
3. **Keep remote default metadata-only.** Remove or summarize message-history and raw tool I/O attributes
   instead of hoping sensitive values match a keyword.
4. **Address double-submit CSRF without exposing all cookies (#335).** One candidate is a same-origin
   `{{cookie:NAME}}` placeholder resolved from the session jar at send time after operator approval. This
   needs a design review; it is not implemented or decided here.
5. **Reconcile documentation and tests.** PLAN §5, PLAN §11.1, ARCHITECTURE, USAGE, and startup messaging
   should describe the actual sink-specific behavior once implemented.

## 7. Acceptance matrix for the redesign

A hermetic test should drive one scripted session with both a local JSONL exporter and an in-memory
remote-path exporter. It should establish all of the following:

- every case in the 16-payload matrix retains its useful structure locally;
- actual credential values are replaced locally where required, without deleting the entire payload;
- `run_code` source and output remain reviewable locally;
- the default remote path contains no synthetic serial, MAC, credential value, response body, system
  instructions, or model history;
- the default remote path retains timing, status, model/usage metadata, evidence IDs, and sanitized target
  request metadata;
- local and remote path behavior matches the explicit object-ID decision;
- raw, percent-encoded, mixed-case-encoded, and JSON-escaped forms of configured credentials remain covered;
- replaced and retired credentials remain covered;
- `--logfire-content` changes only the intended remote policy, not the local log's usefulness;
- remote content opt-in does not accidentally include configured credential values;
- no `httpx` target-client spans appear;
- local file permissions remain `0600`, and no network exporter exists unless remote export was requested.

The key assertion is not "no sensitive words appear." It is "only the intended values and attributes are
present at each destination."

## 8. Open decisions

1. **Raw local SDK arguments.** Should local logs retain raw tool arguments after deterministic credential
   scrubbing, or only curated/model-visible equivalents? Tool returns being redacted does not prove raw
   arguments are safe.
2. **Remote content opt-in.** The recommendation is to include target content while still redacting known
   engagement credentials. This is stricter than treating the flag as a raw-content switch.
3. **Path object IDs.** A reasonable split is exact IDs locally and route-like templates remotely, but the
   final policy should be explicit and tested.
4. **Cookie-to-header placeholders.** Same-origin matching, approval text, audit representation, replay
   behavior, and missing-cookie errors need design before a `{{cookie:NAME}}` mechanism is accepted.
5. **Live versus lookup visibility.** Decide whether the custom-header live exception is intentionally
   single-shot or whether a same-session redacted readback mechanism is needed.
6. **Retention and rotation.** Local logs are less exposed than remote traces but remain sensitive.
   Retention, rotation, and independent local-content controls remain part of #100.
7. **Search queries in remote metadata.** Queries have intentionally left the machine for the search
   provider, but Logfire may be a different third party. Keeping `search_query` should remain a conscious
   choice.

## 9. References

- [#100](https://github.com/mdfranz/partex/issues/100) — local-log review, `run_code` context loss, Logfire
  review, and credential precedence.
- [#238](https://github.com/mdfranz/partex/issues/238) — remote Logfire content opt-in and the requirement
  to keep local and remote logging simultaneous with different content policies.
- [#335](https://github.com/mdfranz/partex/issues/335) — double-submit CSRF and ad-hoc credential redaction
  limitations.
- [#396](https://github.com/mdfranz/partex/issues/396) / PR #399 — OTP handling and the custom auth/CSRF
  live-view versus export boundary.
- [PLAN §5](../PLAN.md#5-data-contracts), [PLAN §11.1](../PLAN.md#111-logfire-observability-and-secret-safety),
  [ARCHITECTURE secrets](../ARCHITECTURE.md#secrets), and [RUNTIME credentials](../RUNTIME.md#operator-approval-and-credentials).
