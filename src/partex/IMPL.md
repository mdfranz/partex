# `partex` implementation summary

`src/partex/` is the Python 3.14 package implementing the `partex` CLI, deterministic engine, built-in checks, SQLite store, and optional AI agent layer.

See [ARCHITECTURE.md](../../ARCHITECTURE.md) for the system map and boundaries, [RUNTIME.md](../../RUNTIME.md) for execution isolation and failure modes, and [PLAN.md](../../PLAN.md) for specifications and contracts.

## Core package modules

| Area | Module | Responsibility |
| --- | --- | --- |
| **CLI & entry point** | [`__init__.py`](__init__.py) | Package metadata |
| | [`__main__.py`](__main__.py) | `python -m partex` / script entry point delegating to `cli.py` |
| | [`cli.py`](cli.py) | 14 subcommands (`review`, `test`, `verify`, `chat`, `agent`, `runs`, `show`, `report`, `reports`, `checks`, `import-har`, `export-bundle`, `nmap`, `sandboxes`), exit codes, text/JSON output, and `--logfire` wiring |
| **Contracts & errors** | [`models.py`](models.py) | Strict Pydantic contracts (`extra='forbid'`), discriminated `Evidence` union, `redact()`, and `scrub_secrets()` |
| | [`ids.py`](ids.py) | Canonical JSON encoding and deterministic content-hash IDs |
| | [`errors.py`](errors.py) | `PartexError` hierarchy and stable `rule_code` values |
| **Inputs & capture conversion** | [`engagement.py`](engagement.py) | Engagement manifest loading and validation (rules E1–E7) |
| | [`bundle.py`](bundle.py) | Offline evidence bundle load and validation |
| | [`har_io.py`](har_io.py) | MITM-free HAR import and bundle export |
| | [`nmap.py`](nmap.py) | `nmap -oX` scan conversion to authorized URL entries |
| | [`probes.py`](probes.py) | Bundle surface extraction into scoped live probe candidates |
| **Authorization, scope & HTTP** | [`scope.py`](scope.py) | Host/port/path matching, exclusions, URL-list parsing, and scope extension |
| | [`target.py`](target.py) | `ScopedHttpClient` over `httpx2`: DNS pinning, unfollowed redirects, budgets, cookie jar, `{{cred:NAME}}` substitution, and capture-time redaction |
| | [`roles.py`](roles.py) | Per-role client handles sharing one request budget and DNS pin table |
| | [`credentials.py`](credentials.py) | In-memory engagement credential values keyed by environment-variable name |
| **Execution & analysis** | [`engine.py`](engine.py) | `run_review`, `run_test`, `live_session`, check ordering, capture-time and per-check commits, and automatic discovery-check reruns |
| | [`verify.py`](verify.py) | Replay of finding `verify_recipe`s under the run's recorded scope snapshot (`confirmed`, `not_reproduced`, `inconclusive`) |
| | [`registry.py`](registry.py) | `partex.checks` entry-point discovery and inert `skills/` metadata loading |
| | [`openapi_resolver.py`](openapi_resolver.py) | In-package OpenAPI 3.0/3.1 subset `$ref` resolver backed by `referencing` with no network retriever |
| | [`artifacts.py`](artifacts.py) | SHA-256-verified reads of local downloaded artifact files |
| **Persistence & reporting** | [`storage.py`](storage.py) | Plain `sqlite3` WAL store (`SCHEMA_VERSION = 5`), `RunStore` writer and read-only `RunReader` across 8 tables (`engagements`, `runs`, `evidence`, `findings`, `verifications`, `tool_calls`, `coverage_entries`, `web_research`) |
| | [`export.py`](export.py) | Canonical JSON run export with default secret redaction |
| | [`operator_export.py`](operator_export.py) | Operator-only Markdown report and `0600` secrets file exports |
| | [`report.py`](report.py) | Cross-run reporting rollup for `partex report` |
| | [`targets.py`](targets.py) | Deterministic cross-run target discovery rollup |
| | [`status.py`](status.py) | Deterministic run `/status` and `/journey` methodology rollup |
| | [`display.py`](display.py) | Display helpers shared by the `/status` and `/targets` rollups |
| **Local runtime & telemetry** | [`paths.py`](paths.py) | Default state directory, DB, artifact, and report path resolution |
| | [`telemetry.py`](telemetry.py) | Default `0600` local JSONL span log and opt-in Logfire export |
| | [`models_config.py`](models_config.py) | Model resolution for analyst, search, and decision roles plus Gemini safety settings |
| | [`sandboxes.py`](sandboxes.py) | Read-only host probes for Monty, Docker, Podman, and Linux `bubblewrap` |

## Built-in checks (`checks/`)

See [checks/IMPL.md](checks/IMPL.md) for protocol hooks and invariants. [`checks/__init__.py`](checks/__init__.py) defines check protocols and draft types, and [`checks/builtin.py`](checks/builtin.py) exposes the entry-point targets registered under `[project.entry-points."partex.checks"]` in [pyproject.toml](../../pyproject.toml).

| Check ID | Mode | Module | Focus |
| --- | --- | --- | --- |
| `header-security` | passive | [`checks/header_security.py`](checks/header_security.py) | HTTP response security headers, cookies, and CORS policy |
| `js-analysis` | passive | [`checks/js_analysis.py`](checks/js_analysis.py) | Tree-sitter JS bundle and source-map analysis (endpoints, sinks, config, embedded secrets) |
| `api-contract-conformance` | passive | [`checks/api_inventory.py`](checks/api_inventory.py) | OpenAPI inventory and captured-traffic contract conformance |
| `openapi-spec-review` | passive | [`checks/openapi_spec_review.py`](checks/openapi_spec_review.py) | Security issues visible directly in an OpenAPI specification |
| `privacy-signals` | passive | [`checks/privacy_signals.py`](checks/privacy_signals.py) | Third-party tracker SDKs and missing consent signals |
| `server-error` | passive | [`checks/server_error.py`](checks/server_error.py) | Unhandled 5xx server errors |
| `version-disclosure` | active | [`checks/version_disclosure.py`](checks/version_disclosure.py) | Server/framework version banners and verbose errors (replayable) |
| `authz-boundary` | active (`role_aware`) | [`checks/authorization.py`](checks/authorization.py) | Cross-role BOLA/IDOR/BFLA boundary probing |

## Agent layer (`agent_adapter/`)

See [agent_adapter/IMPL.md](agent_adapter/IMPL.md) for module details and invariants. `agent_adapter/` is the only subpackage that imports `pydantic_ai_pax`, and offline or deterministic CLI commands (`review`, `test`, `verify`, `runs`, `show`, `report`, `reports`, `checks`, `import-har`, `export-bundle`, `nmap`, `sandboxes`) never load it.

| Module | Responsibility |
| --- | --- |
| [`agent_adapter/__init__.py`](agent_adapter/__init__.py) | `run_chat`, `run_agent`, `brief`, `CHAT_SETTINGS`, and Pax terminal/plugin wiring |
| [`agent_adapter/auto.py`](agent_adapter/auto.py) | Headless `--auto` / `--auto --plan` runner via `agent.iter(...)` with `RepairToolArguments`, `WrapUpAtLimits`, and `WriteGate(ask=None)` |
| [`agent_adapter/initial_prompt.py`](agent_adapter/initial_prompt.py) | `InitialPromptPlugin` and prompt validation for CLI-only `-p`/`--prompt` and `--prompt-file` |
| [`agent_adapter/tester.py`](agent_adapter/tester.py) | `partex_tester_agent`, direct target/check/report tools, and Monty `CodeMode` over read tools plus read-only `/artifacts` |
| [`agent_adapter/reviewer.py`](agent_adapter/reviewer.py) | `partex_reviewer_agent` for read-only `partex chat <run-id>` |
| [`agent_adapter/tools.py`](agent_adapter/tools.py) | 10 run-scoped, redacted, `<partex_untrusted_data>`-framed read tools |
| [`agent_adapter/approval.py`](agent_adapter/approval.py) | `WriteGate`, `WriteAction`, and Pax `TerminalAnswerer` inline picker |
| [`agent_adapter/scope_plugin.py`](agent_adapter/scope_plugin.py) | Operator-only Pax plugin for `/scope`, `/method`, `/budget`, `/cred`, `/report`, and `/secrets` |
| [`agent_adapter/cred_command.py`](agent_adapter/cred_command.py) | Hidden-prompt `/cred` subcommand handler |
| [`agent_adapter/targets_plugin.py`](agent_adapter/targets_plugin.py) | Operator-only `/targets` command and status badge |
| [`agent_adapter/status_plugin.py`](agent_adapter/status_plugin.py) | Operator-only `/status` and `/journey` commands |
| [`agent_adapter/research_plugin.py`](agent_adapter/research_plugin.py) | Operator-only `/research` command over saved web research |
| [`agent_adapter/search.py`](agent_adapter/search.py) | `partex_search_agent`, `WebSearcher`, egress validation, and `web_research` persistence |
| [`agent_adapter/decide.py`](agent_adapter/decide.py) | `partex_decision_agent`, `DecisionRunner`, `frame_decision_excerpt`, and predicate lint |
| [`agent_adapter/skills.py`](agent_adapter/skills.py) | Deferred `load_capability` wrapper for inert `skills/` Markdown playbooks |
| [`agent_adapter/usage.py`](agent_adapter/usage.py) | `UsageRecordingModel` wrapper recording token and call totals on `runs` |

## Key implementation invariants

- **One socket door:** Only `target.py` opens HTTP sockets for engine traffic; checks, `verify.py`, and agent tools use the `ScopedHttpClient` they are handed.
- **One Pax boundary:** Only `agent_adapter/` imports `pydantic_ai_pax`; `review`, `test`, `verify`, and offline utilities run without Pax, Monty, or any model.
- **Explicit store roles:** `RunStore` owns all SQLite writes under strict `SCHEMA_VERSION` enforcement (no pre-1.0 migrations); read-only paths use `RunReader`.
- **Untrusted bytes & in-memory credentials:** Model-facing evidence and search results are redacted and framed in `<partex_untrusted_data>`. Credential values stay in `credentials.py` memory. For an approved live-agent `http_request`, `target.py` substitutes credential placeholders at send time.
- **Code vs. data:** Executable checks load only through `partex.checks` entry points; `skills/` Markdown is data, never imported or executed.
