# `checks` implementation summary

Deterministic Python security checks loaded via the `partex.checks` entry-point group.

See [../IMPL.md](../IMPL.md) for the package overview, [ARCHITECTURE.md](../../../ARCHITECTURE.md) for system boundaries, and [PLAN.md](../../../PLAN.md) for specifications.

## Protocols & registration

- [`__init__.py`](__init__.py): Defines `TargetClient`, `HeaderInput`, `PassiveCheck` (`applies_to`, `review`), and `ActiveCheck` (`applies_to`, async `probe`, `verify_recipe`, `verify_match`, `verify_match_all`, and optional `role_aware = True`).
- [`builtin.py`](builtin.py): Re-exports the 6 built-in passive check instances; all 8 built-in checks are registered under `[project.entry-points."partex.checks"]` in [pyproject.toml](../../../pyproject.toml).

## Built-in checks

| Check ID | Module | Class | Mode & hooks | Focus |
| --- | --- | --- | --- | --- |
| `header-security` | [`header_security.py`](header_security.py) | `HeaderSecurityCheck` | passive | HTTP response security headers (HSTS, CSP, framing, `X-Content-Type-Options`), cookie flags, and permissive CORS |
| `js-analysis` | [`js_analysis.py`](js_analysis.py) | `JsAnalysisCheck` | passive, `coverage` | Offline `tree-sitter` JS bundle and response parsing (never executes JS): endpoints, config, risky DOM sinks, exposed source maps, and high-entropy embedded secrets |
| `api-contract-conformance` | [`api_inventory.py`](api_inventory.py) | `ApiContractConformanceCheck` | passive, `coverage` | OpenAPI operation inventory (`build_operation_inventory`, `collapse_path_ids`) vs. captured HTTP traffic |
| `openapi-spec-review` | [`openapi_spec_review.py`](openapi_spec_review.py) | `OpenApiSpecReviewCheck` | passive, `coverage` | Security issues visible directly in an OpenAPI specification |
| `privacy-signals` | [`privacy_signals.py`](privacy_signals.py) | `PrivacySignalsCheck` | passive | Third-party tracker SDK markers and missing consent signals |
| `server-error` | [`server_error.py`](server_error.py) | `ServerErrorCheck` | passive | Unhandled 5xx responses and internal debug disclosure (`discloses_internals`) |
| `version-disclosure` | [`version_disclosure.py`](version_disclosure.py) | `VersionDisclosureCheck` | active, `coverage`, `verify_recipe`, `verify_match` / `verify_match_all` | Server/framework version banners and verbose error pages on unknown-path probes |
| `authz-boundary` | [`authorization.py`](authorization.py) | `AuthzBoundaryCheck` | active (`role_aware = True`), `coverage`, `verify_recipe`, `verify_match` / `verify_match_all` | Cross-role BOLA/IDOR/BFLA probing (`harvest_candidates`) using per-role `RoleHandle` clients |

## Check invariants

- **Engine owns persistence & IDs:** Checks return `FindingDraft`s citing captured `ev_*` IDs (and optional `CoverageEntry` rows); [`engine.py`](../engine.py) validates references, assigns deterministic `fn_*` IDs, and writes SQLite.
- **Pure passive checks:** Passive checks make no network, model, or storage calls; downloaded files are read only through verified artifact helpers in [`artifacts.py`](../artifacts.py).
- **Scoped active probes:** Active checks send traffic solely through the `TargetClient` (or per-role `RoleHandle`s) passed to `probe(...)` and never construct their own HTTP client. Non-`role_aware` checks may reuse matching pre-captured safe-method exchanges unless refreshed.
- **Replay semantics live on the check:** [`verify.py`](../verify.py) executes `verify_recipe(...)` inside the run's recorded scope snapshot and delegates reproduction verdicts to `verify_match_all(...)` (falling back to `verify_match(...)`).
- **Skills stay data:** Markdown playbooks under [`skills/`](../../../skills) are inert guidance paired by `check_id`, never imported or executed by check code.
