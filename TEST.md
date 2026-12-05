# Testing

`partex`'s automated test suite is strictly hermetic: no non-loopback network traffic, no real model calls, no remote telemetry export, and isolated temporary local state. It pairs unit and integration tests with loopback HTTP spy servers, fake Pydantic AI models, and supply-chain and transport gate scripts.

See [ARCHITECTURE.md](ARCHITECTURE.md) for system boundaries, [RUNTIME.md](RUNTIME.md) for execution isolation, [PLAN.md](PLAN.md) (§14) for test specifications, and [CLAUDE.md](CLAUDE.md) for contributor workflow rules.

## Quality gate & commands

The CI pipeline in [.github/workflows/ci.yml](.github/workflows/ci.yml) runs on Ubuntu Linux with Python 3.14 and `uv`:

```bash
uv lock --check
uv sync --frozen
uv run ruff check
uv run ruff format --check
uv run ty check
uv run pytest
```

`uv run pytest` uses `anyio_mode = "auto"` and executes `scripts/check_greenfield.py`, `scripts/check_httpx2_gate.py`, and `tests/` ([pyproject.toml](pyproject.toml)). Useful targeted runs:

- `uv run pytest tests/test_target.py` — run one test file.
- `uv run pytest --cov` — run with branch coverage enabled (`branch = true`, `source = ["partex"]`).

## Hermetic isolation boundaries

Four session-wide `autouse` guards in [tests/conftest.py](tests/conftest.py) apply to tests collected under `tests/`. [tests/test_harness.py](tests/test_harness.py) exercises the guards. The standalone greenfield and transport checks are collected separately and use offline dependency installation and a loopback server, respectively.

| Boundary | Guard fixture | Enforced rule |
| --- | --- | --- |
| **Network** | `block_non_loopback_network` | Monkeypatches `socket.socket.connect` and `connect_ex` to raise `HermeticNetworkError` on any non-loopback IPv4/IPv6 endpoint (`127.0.0.1`, `::1`, and `localhost` remain allowed). |
| **Models** | `block_real_models` | Sets `pydantic_ai.models.ALLOW_MODEL_REQUESTS = False` and wraps `Agent._pick_raw_model` (unwrapping `WrapperModel`s) to raise `HermeticModelError` for anything other than `TestModel` or `FunctionModel`. |
| **Telemetry** | `block_telemetry_export` | Strips `LOGFIRE_TOKEN` and `LOGFIRE_SEND_TO_LOGFIRE`, sets `PARTEX_LOG_FILE=off`, configures `logfire.configure(send_to_logfire=False, console=False)`, and raises `HermeticTelemetryError` if code tries to enable remote export. Exposes `in_memory_span_exporter` (and `capfire`) for span assertions. |
| **Local storage** | `isolate_local_storage` | Points `PARTEX_STATE_DIR`, `XDG_STATE_HOME`, and `XDG_CONFIG_HOME` at session temporary directories and unsets `PARTEX_DB`. |

## Shared plugins & fixtures

Shared test plugins are registered via `pytest_plugins` in [tests/conftest.py](tests/conftest.py) alongside supporting test packages:

- [tests/plugins/store.py](tests/plugins/store.py): `tmp_store_path` and async `tmp_store` providing a fresh SQLite `RunStore` per test.
- [tests/plugins/target_app.py](tests/plugins/target_app.py) & [fixtures/target_app/app.py](fixtures/target_app/app.py): `target_app`, a deliberately vulnerable `127.0.0.1` HTTP server with a version-leaking `Server` banner, missing security headers, stack-trace 404 / SPA `catch_all` modes, an `/admin/shutdown` exclusion decoy, a `hardened` toggle for verification replay, and a `server.requests` wire log.
- [tests/plugins/target_server.py](tests/plugins/target_server.py): `target_server`, a minimal loopback HTTP spy server recording every received request for `ScopedHttpClient` tests.
- [tests/plugins/decision.py](tests/plugins/decision.py): Hermetic `FunctionModel` fake decision model covering calibrated `answered`, `unsure_handoff`, `unfillable_handoff`, `refused`, `timeout`, `api_error`, `unexpected`, and `uncalibrated` modes (`NO_ANSWER_FAILURE_MODES`).
- [tests/plugins/banner_leak_ep/](tests/plugins/banner_leak_ep/): Sample installable check distribution exercising `partex.checks` entry-point discovery.

Static test inputs live under [fixtures/](fixtures/):

| Directory | Contents |
| --- | --- |
| [fixtures/bundles/](fixtures/bundles/) | Valid, malformed, header, JS, server-error, OpenAPI, and API-inventory evidence bundles |
| [fixtures/engagements/](fixtures/engagements/) | Valid and invalid engagement manifests (rules E1–E7, roles, user-agent, inline credentials) |
| [fixtures/har/](fixtures/har/) | HAR recordings and corpus inputs for `import-har` and probe extraction |
| [fixtures/js/](fixtures/js/) | JavaScript bundles and source maps for `js-analysis` |
| [fixtures/nmap/](fixtures/nmap/) | `nmap -oX` XML outputs for scope conversion |
| [fixtures/skills/](fixtures/skills/) | Fixture skill playbook (`banner-leak`) |
| [fixtures/decisions/](fixtures/decisions/) | Decision-model benchmark cases (`cases.json`) for offline evaluation |

## Suite layout

| Area | Modules | Focus |
| --- | --- | --- |
| **Supply-chain & transport gates** | [scripts/check_greenfield.py](scripts/check_greenfield.py), [scripts/check_httpx2_gate.py](scripts/check_httpx2_gate.py) | Fresh wheel build & install verifying hash-pinned PyPI dependencies and Monty worker startup; loopback TLS server proving pinned DNS with original `Host`/SNI/cert verification and unfollowed redirects |
| **Harness, contracts & persistence** | [test_harness.py](tests/test_harness.py), [test_models.py](tests/test_models.py), [test_ids.py](tests/test_ids.py), [test_storage.py](tests/test_storage.py), [test_export.py](tests/test_export.py), [test_artifacts.py](tests/test_artifacts.py), [test_telemetry.py](tests/test_telemetry.py), [test_sandboxes.py](tests/test_sandboxes.py) | Isolation guards, Pydantic models and redaction, content-hash IDs, SQLite schema/transactions, JSON export, verified artifact reads, local span logging, sandbox probes |
| **Inputs, scope & HTTP client** | [test_engagement.py](tests/test_engagement.py), [test_bundle.py](tests/test_bundle.py), [test_har_io.py](tests/test_har_io.py), [test_nmap.py](tests/test_nmap.py), [test_urls_file.py](tests/test_urls_file.py), [test_probes.py](tests/test_probes.py), [test_scope.py](tests/test_scope.py), [test_target.py](tests/test_target.py), [test_roles.py](tests/test_roles.py), [test_insecure_tls.py](tests/test_insecure_tls.py), [test_user_agent.py](tests/test_user_agent.py) | E1–E7 validation, bundle/HAR/nmap/URL-list parsing, probe seeding, host/port/path matching, `ScopedHttpClient` DNS pinning/redirects/budgets/cookies/credentials, per-role handles, TLS policy, User-Agent policy |
| **Engine, checks & verification** | [test_engine.py](tests/test_engine.py), [test_engine_live.py](tests/test_engine_live.py), [test_auto_discovery.py](tests/test_auto_discovery.py), [test_verify.py](tests/test_verify.py), [test_registry.py](tests/test_registry.py), [test_openapi_resolver.py](tests/test_openapi_resolver.py), [test_report.py](tests/test_report.py), [test_check_header_security.py](tests/test_check_header_security.py), [test_js_analysis.py](tests/test_js_analysis.py), [test_api_inventory.py](tests/test_api_inventory.py), [test_check_openapi_spec_review.py](tests/test_check_openapi_spec_review.py), [test_check_privacy_signals.py](tests/test_check_privacy_signals.py), [test_check_server_error.py](tests/test_check_server_error.py), [test_version_disclosure.py](tests/test_version_disclosure.py), [test_authorization.py](tests/test_authorization.py) | Passive and live run lifecycles, automatic discovery reruns, replay verification verdicts, entry-point & skill loading, OpenAPI `$ref` resolution, cross-run reports, and all 8 built-in checks |
| **Agent layer, Pax plugins & approvals** | [test_agent_reviewer.py](tests/test_agent_reviewer.py), [test_agent_tester.py](tests/test_agent_tester.py), [test_agent_search.py](tests/test_agent_search.py), [test_agent_skills.py](tests/test_agent_skills.py), [test_decide.py](tests/test_decide.py), [test_models_config.py](tests/test_models_config.py), [test_targets_plugin.py](tests/test_targets_plugin.py), [test_write_approval.py](tests/test_write_approval.py), [test_write_flags.py](tests/test_write_flags.py) | Reviewer & tester agents, Monty `CodeMode` isolation, isolated web search & egress validation, deferred skills, decision runner & predicate lint, model resolution, `/targets`, `WriteGate` approvals, and method/write flags |
| **CLI & shell wrappers** | [test_cli.py](tests/test_cli.py), [test_partex_sh.py](tests/test_partex_sh.py), [test_clean_state_sh.py](tests/test_clean_state_sh.py) | CLI subcommands, exit codes, JSON output, `./partex.sh`, and `scripts/clean-state.sh` |

## Opt-in live evaluations (outside CI)

Two manual scripts evaluate real decision models and are never executed by `pytest` or CI:

- [scripts/eval_decisions.py](scripts/eval_decisions.py): Runs [fixtures/decisions/cases.json](fixtures/decisions/cases.json) through `resolve_decision_model()`, `frame_decision_excerpt()`, and `DecisionRunner` against a live decision model, reporting accuracy, Brier score, refusal/handoff/error rates, adversarial spoofing rate, and latency percentiles.
- [scripts/validate_run.py](scripts/validate_run.py): Opens a saved run strictly through `RunReader` (no writes, no target traffic) to preview decision-model assessments against captured evidence.

## Conventions for adding tests

- **Loopback servers and wire spies:** Bind HTTP test doubles to `127.0.0.1` and assert `len(server.requests) == 0` to prove blocked or out-of-scope requests put zero bytes on the wire.
- **Fake models only:** Swap real models with `TestModel` or `FunctionModel` (via `agent.override(...)` or `tests/plugins/decision.py`).
- **Keep guards untouched:** Add new shared fixtures as modules under `tests/plugins/` and append them to `pytest_plugins` in `tests/conftest.py` rather than modifying the session guard fixtures.
- **Assert spans locally:** Use `in_memory_span_exporter` or `capfire` to verify span attributes and secret scrubbing without enabling remote Logfire export.
- **Synthetic secrets only:** Use clearly synthetic placeholder values in fixtures and tests; never commit real credentials or target identifiers.
