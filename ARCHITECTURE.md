# Architecture

How `partex` is put together, as built on `main`. This is a map for finding your way around the code.
[PLAN.md](PLAN.md) is the specification: it holds the data contracts, the exact rules and the roadmap, and it wins
where the two disagree on design. [RUNTIME.md](RUNTIME.md) covers execution boundaries and [DEPS.md](DEPS.md)
dependency choices. (`docs/lineage/ARCHITECTURE.md` is unrelated: a historical comparison of other projects.)

## Overview

`partex` tests web applications and APIs that the operator is authorized to test. Traffic and captured files become
**evidence**, **checks** turn evidence into **findings**, findings can be **verified** by replaying requests, and all of
it is recorded in one SQLite database. A model is optional: it can direct a live session or review a saved run, but
`review`, `test` and `verify` run without one.

```mermaid
flowchart LR
    Operator([Operator])
    CLI["cli.py"]
    Adapter["agent_adapter/<br/>agents, tools, slash commands"]
    Engine["engine.py<br/>run lifecycle"]
    Verify["verify.py"]
    Checks["checks/<br/>passive and active"]
    Target["target.py<br/>ScopedHttpClient"]
    Store[("storage.py<br/>SQLite RunStore")]
    App([Target application])
    Model([Model provider])

    Operator --> CLI
    CLI --> Engine
    CLI --> Verify
    CLI --> Adapter
    Adapter <--> Model
    Adapter --> Engine
    Engine --> Checks
    Engine --> Target
    Verify --> Target
    Checks -. "active checks only" .-> Target
    Target --> App
    Engine --> Store
    Verify --> Store
    Adapter -- "reads, audit, usage" --> Store
```

## Ways in

| Path | Commands | Traffic to target | Model |
| --- | --- | --- | --- |
| Passive review | `review` | none | none |
| Live test | `test` | scoped | none |
| Verification | `verify` | scoped replay | none |
| Live agent session | `agent` | scoped, operator-directed | required |
| Saved-run review | `chat` | none | required |
| Offline utilities | `confirm-ssrf`, `runs`, `show`, `report`, `reports`, `checks`, `import-har`, `export-bundle`, `nmap`, `sandboxes` | none | none |

See [USAGE.md](USAGE.md) for flags and operator behaviour.

## Components

| Area | Modules | Responsibility |
| --- | --- | --- |
| Command line | `cli.py`, `__main__.py` | Argument parsing, exit codes, text or JSON output |
| Contracts | `models.py`, `ids.py`, `errors.py` | Pydantic models, redaction, canonical JSON, content-hash IDs, error taxonomy |
| Inputs | `engagement.py`, `bundle.py`, `har_io.py`, `nmap.py`, `probes.py` | Load and validate engagements and bundles; HAR and nmap conversion; probe candidates from a bundle |
| Authorization | `scope.py`, `target.py`, `roles.py`, `credentials.py` | URL matching, the send-time gate, budgets, per-role clients, in-memory credentials |
| Execution | `engine.py`, `verify.py` | Run lifecycle, check ordering, commits, replay verdicts |
| Analysis | `checks/`, `registry.py`, `openapi_resolver.py`, `artifacts.py` | Checks, check and skill discovery, OpenAPI resolution, verified reads of downloaded files |
| Persistence and output | `storage.py`, `export.py`, `operator_export.py`, `report.py`, `targets.py`, `display.py` | SQLite store, JSON export, Markdown reports, cross-run rollups |
| Agent layer | `agent_adapter/`, `models_config.py` | Agents, tools, approval, search and decision roles, terminal plugins |
| Local environment | `paths.py`, `telemetry.py`, `sandboxes.py` | State directory, local trace log, sandbox detection |

All paths are under `src/partex/`.

## Boundaries

These are the rules a change must not break.

- **One door to the target.** Engine traffic is sent only by `ScopedHttpClient` in `target.py`. Checks, verification
  and agent tools are handed a client; they never build their own HTTP stack. There is no send path that skips
  validation.
- **Authorization is enforced in code.** Live runs need an engagement with an attestation and the `--authorized` flag.
  Prompts and skills grant nothing.
- **Only the operator widens authority.** `/scope`, `/method`, `/budget` and `/cred` are terminal commands the model cannot call.
  The live agent's `http_request` tool requires operator approval for state-changing requests and for every request
  that uses a credential placeholder. The approval gate denies such requests in unattended sessions.
- **Checks are code, skills are data.** Checks load only from installed packages through the `partex.checks` entry
  point. Skills under `skills/` are Markdown that is read, never imported or executed.
- **All writes go through `RunStore`.** The engine and verification record runs, evidence and results. The agent layer
  adds its tool-call audit, model usage and saved research through the same store. Everything else reads through
  `RunReader`, which opens the database read-only.
- **Target bytes are untrusted.** Evidence shown to a model is redacted and framed as untrusted data.
- **Pax stays in one place.** Only `agent_adapter/` imports `pydantic_ai_pax`.

## The send-time gate

Every request passes these in `target.py` before anything leaves the machine (rules in PLAN §4.2):

1. **Scheme and port:** `http` or `https`, on an allowed port.
2. **Host:** an exact match, resolved once per run and pinned, with the original `Host`, SNI and certificate check kept.
3. **Path:** inside an allowed prefix under every reading of the path; exclusions win.
4. **Method:** allowed by the engagement's method policy.
5. **Budgets:** the request rate (`max_rps`), total requests (`max_requests`) and writes (`max_write_requests`).

Redirects are never followed automatically; a follow is validated like a new request. Role clients share one request
budget and one DNS pin table. Each client keeps the cookies the target sets and sends them on later requests, so a
request after a login is not anonymous.

## Runs and evidence

A **run** is one review, test or agent session. Evidence is one of three kinds: an HTTP exchange, a configuration
excerpt, or a downloaded artifact. IDs are hashes of canonical JSON, so the same content gets the same ID.

```mermaid
stateDiagram-v2
    [*] --> created
    created --> invalid: input fails validation
    created --> checks_complete: checks finish
    created --> checks_failed: a check raises
```

An agent session stays `created` while open and is finalized when it closes.

A live test runs in this order: gates (check selection, authorization, engagement, credentials), baseline capture,
optional seeded probes, active checks, then passive checks over everything captured. Evidence is committed as it is
captured and findings as each check finishes, so a crash or an exhausted budget keeps what was already paid for. A
passive review instead publishes its findings in one transaction, or none if a check fails.

`verify` replays a finding's recipe inside the scope recorded on its run and records `confirmed`, `not_reproduced` or
`inconclusive`. It never deletes a finding.

## Checks

A **passive check** evaluates evidence without network, model or database access. It can read verified local artifacts
through `artifacts.py`. An **active check** also probes through the client it is given and can supply a replay recipe.
Both return drafts, which the engine validates, assigns IDs and stores. A check that needs two identities is marked
`role_aware` and receives per-role clients.

Built-in checks are registered in `pyproject.toml`; `uv run partex checks` lists them with their skills. The
[README](README.md#skills-and-checks) has the catalog.

With `agent --bundle`, passive checks run on the imported capture in a separate run before the live session.
The tester can compare those results with an earlier run and the current session through
[read-tool selectors](USAGE.md#imported-evidence-and-live-sessions). Only the current run's artifact directory is mounted in Monty.

## Agent layer

| Agent | Used by | Can do |
| --- | --- | --- |
| Tester | `agent` | Read tools, scoped requests and downloads, checks, saved reports, and sandboxed `run_code` |
| Reviewer | `chat` | Read-only tools for the selected run and related evidence |
| Search (optional) | `web_search` | Provider-native web search only: no host tools, database or target access |
| Decision (optional) | decision role | Closed-set questions with no tools |

Inside `run_code` (Monty), only the read tools can be called. Anything that can reach the target stays a direct tool
call, so scope, budget, approval and audit always apply.

Pax handles `/status` and `/journey` locally in both sessions. In a live session, [Plan Mode](USAGE.md#plan-mode-and-startup-traffic)
restricts agent tools after the startup pass. Approving a plan leaves the per-request approval gate in place.

## Secrets

Engagements name credential environment variables, never values. Values are held in memory, seeded from those
variables or typed with `/cred set` or `/cred otp`. The model sees only credential names and uses `{{cred:NAME}}` in `http_request`.
After the operator approves that request, `target.py` substitutes the credential value at send time.

Every client redacts the engagement's credentials as it captures: from URLs (scheme, host and port stay as written),
response headers and response bodies. Other sensitive values, such as credential request headers and `Set-Cookie`,
are listed in `secret_fields`, which exports and model-facing tool results redact by default.

The live `http_request` result can show target-issued `X-Auth-Token`, `X-CSRF-Token` and `X-XSRF-Token` values.
Evidence readback and default exports redact those headers. The client also scrubs registered credential
values echoed by the target.

**Treat the database as sensitive.** It still holds secrets in cleartext, including session cookies and tokens the
target issues. Matching covers a credential as written, percent-encoded or JSON-escaped, not other transformations,
and downloaded file contents are not altered. A token returned in a response body is visible to the model.

## Persistence

All structured state is in one SQLite file, handled by `storage.py` with plain `sqlite3` (no ORM). The database is
`--db`, else `$PARTEX_DB`, else `partex.db` in the state directory (`$PARTEX_STATE_DIR`, else
`~/.local/state/partex`). Downloaded files and saved reports sit beside it in `<db>.artifacts/<run_id>/` and
`<db>.reports/<run_id>/`. `scripts/clean-state.sh` removes old state.

| Table | One row is |
| --- | --- |
| `engagements` | The authorization a live run used: target, scope, attestation, operator |
| `runs` | One session: state, scope in force, requests and model tokens spent |
| `evidence` | One captured item, stored whole as JSON |
| `findings` | One finding, citing evidence IDs |
| `verifications` | One replay verdict for a finding |
| `tool_calls` | One audited action, redacted before writing |
| `coverage_entries` | What was tested on a surface, and the outcome |
| `web_research` | One saved web search answer; never evidence |

`RunStore` writes; `RunReader` opens the database read-only, so reading is safe during a run (WAL). Changes that must
agree share a transaction, such as a captured exchange and its request count, or a scope amendment and its audit row.
`evidence_id` is a content hash, so a repeated exchange is stored once but still counts against the budget.
`finding_key` identifies the same issue across runs.

Before 1.0 there are no migrations: a database with another schema version (`PRAGMA user_version`) is refused.

## Planned, not built

PLAN.md also describes a browser capture harness (`browser.py`, M7) and model-written run summaries. Neither is on
`main`.
