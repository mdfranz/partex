# Auto and prompt-driven agent modes — design discussion and roadmap (2026-12-26)

**Reviewed revision:** `c60a28d` on `main` (locked at `pydantic-ai-slim 2.84.0`, `pydantic-ai-harness 1.0.0`, `pydantic-ai-pax 1.0.0`, `pydantic-graph 2.84.0`, `pydantic-monty 1.7.0`)

**Status:** design discussion and sliced implementation proposal, not an already-implemented design or a normative specification. [PLAN.md](../PLAN.md) remains authoritative when it and this document disagree.

## 1. Context and orthogonal model

The interactive-first design of `partex agent` was an enabling constraint: locking scope, authorization, budgets, capture-time redaction, and `WriteGate` approvals behind an operator-in-the-loop Pax session let the engine and evidence contracts settle before introducing unattended LLM execution. [PLAN.md §9](../PLAN.md#9-agent-and-pax-integration) and [§15 (M5)](../PLAN.md#15-milestones) have always called for an eventual `--auto` loop driving the same `partex_tester_agent` directly via `agent.run()` / `agent.iter()` instead of Pax `chat()`.

Rather than building three separate agent code paths for (1) observe-and-steer in the TUI, (2) prompt-to-plan, and (3) headless autonomous runs, all prompt-driven and automatic workflows decompose cleanly onto **two orthogonal axes**:

1. **Prompt / goal:** optional `-p`/`--prompt TEXT` or `--prompt-file PATH` (falling back to a reviewed built-in default investigation goal when omitted in `--auto` mode).
2. **Execution surface & gate:** interactive Pax TUI vs. headless (no TUI), optionally combined with Plan Mode (`--plan`).

All modes share the same `partex_tester_agent`, engine session lifecycle, `ScopedHttpClient`, `WriteGate`, deferred skills, optional `WebSearcher`, and SQLite auditing — only the outer driver changes.

```mermaid
flowchart TB
    Entry["./partex.sh / partex agent"]
    Entry -->|"--no-tui (model-free)"| Det["partex test + partex show\n(deterministic, no LLM)"]
    Entry -->|"default or -p/--prompt | --prompt-file"| TUI["Interactive Pax chat()\nInitialPromptPlugin on SessionStart"]
    Entry -->|"--plan [-p/--prompt | --prompt-file]"| TUIPlan["Interactive Pax chat() + PlanMode\nzero-egress until exit_plan_mode approved"]
    Entry -->|"--auto [-p/--prompt | --prompt-file]"| Auto["Headless auto.py\nasync with agent.iter(...) + WrapUpAtLimits"]
    Entry -->|"--auto --plan [-p/--prompt | --prompt-file]"| AutoPlan["Headless auto.py + PartexPlanModeGuard\nzero post-baseline target/search egress"]

    TUI --> Core["Shared core: partex_tester_agent + LiveSession + ScopedHttpClient + WriteGate + RunStore"]
    TUIPlan --> Core
    Auto --> Core
    AutoPlan --> Core
```

### Mode matrix

| Invocation (`./partex.sh` / `partex agent`) | Driver | Prompt source | LLM? | Post-baseline target & search egress | Write / credential approvals |
| --- | --- | --- | --- | --- | --- |
| `./partex.sh --no-tui <target>` | `partex test` + `partex show` (existing) | None | No | Deterministic checks + optional seeded bundle probes | Denied (headless) |
| `./partex.sh -p "..." \| --prompt-file PATH <target>` | Pax `chat()` + `InitialPromptPlugin` | `-p` / `--prompt-file` | Yes | Allowed under scope & budget (observe & steer live) | Interactive `WriteGate` |
| `./partex.sh --plan -p "..." \| --prompt-file PATH <target>` | Pax `chat()` + `PlanModePlugin` + `InitialPromptPlugin` | `-p` / `--prompt-file` | Yes | Blocked by `PartexPlanModeGuard` until `exit_plan_mode` approved | Interactive `WriteGate` after plan approval |
| `./partex.sh --auto [-p "..." \| --prompt-file PATH] <target>` | `auto.py` via `async with agent.iter(...)` | `-p` / `--prompt-file`, or `DEFAULT_AUTO_PROMPT` | Yes | Allowed under scope, budget & `UsageLimits` (opt-in `-S` search with circuit-breaker) | Fail-fast exit `2` on CLI write flags; `WriteGate(ask=None)` defense-in-depth |
| `./partex.sh --auto --plan [-p "..." \| --prompt-file PATH] <target>` | `auto.py` + `PartexPlanModeGuard` | `-p` / `--prompt-file`, or `DEFAULT_AUTO_PROMPT` | Yes | Zero post-baseline target or search egress (fresh target still runs initial baseline unless `--from`/`--resume` is passed; startup search probe skipped) | Fail-fast exit `2` on CLI write flags; `WriteGate(ask=None)` defense-in-depth |

---

## 2. Baseline capabilities already on `main`

Most building blocks are already present on `main` (`c60a28d`) or inside the locked dependencies:

- **Session orchestration ([`src/partex/agent_adapter/__init__.py`](../src/partex/agent_adapter/__init__.py)):** `run_agent` manages authorization, bundle review (`run='bundle'`), `engine.live_session(...)`, `UsageRecordingModel`, optional `WebSearcher` / `DecisionRunner`, isolated Pax `SettingsStore`, and plugin registration. Neither `initial_prompt.py` nor `auto.py` exists yet.
- **Plan Mode ([`src/partex/agent_adapter/plan_mode.py`](../src/partex/agent_adapter/plan_mode.py), `#441`):** `PlanModePlugin`, `PartexPlanModeGuard`, and `DENIED_IN_PLAN_MODE_METADATA_KEY` already block `http_request`, `http_request_batch`, `download_asset`, `run_check`, `save_report`, and `web_search` in code while leaving read tools, `discover_js_assets`, `list_surface`, and Monty `run_code` available. Headless consoles already omit interactive `AskUser` / approval handlers so `exit_plan_mode` fails closed without hanging.
- **Fail-closed write gate ([`src/partex/agent_adapter/approval.py`](../src/partex/agent_adapter/approval.py)):** `WriteGate` with `ask=None` denies every state-changing (`POST`/`PUT`/`PATCH`/`DELETE`) and `{{cred:...}}` approval request automatically in non-TTY / headless runs (`UNATTENDED`).
- **Isolated web search ([`src/partex/agent_adapter/search.py`](../src/partex/agent_adapter/search.py), `#111`, `#113`, `#144`):** `partex_search_agent` runs one-shot with `WebSearch(local=None)` and zero function tools, deps, DB, target-client, or filesystem access. `WebSearcher` enforces `SEARCH_QUERY_MAX_CHARS = 200`, `SEARCH_MAX_CALLS_PER_SESSION = 20`, `SEARCH_TIMEOUT = 90s`, `SEARCH_MAX_OUTPUT_TOKENS = 4096`, `SEARCH_MAX_SOURCES = 20`, and `SEARCH_CONTENT_FILTER_WARNING_THRESHOLD = 2`, persists successful searches to `web_research` (`wr_*`), and records token usage under `role='search'`. `verify_search_model` ([`search.py#L293`](../src/partex/agent_adapter/search.py#L293)) runs one target-free probe query before `live_session` opens. `web_search` is already listed in `PLAN_MODE_DENIED_TOOLS`.
- **Wrapper script ([`partex.sh`](../partex.sh)):** Supports `--no-tui` (`PARTEX_NO_TUI=1`) for deterministic model-free `partex test` + `partex show`, and passes live sessions through to `partex agent`.
- **Two-pool sub-budgets (`#443`):** [`LiveSession.subtask_handle`](../src/partex/engine.py#L1555) supports `pool: Literal['subagent', 'verification_reserve']` with `safe_only=True`, giving future `--auto` hardening an engine-enforced 90%/10% budget split.
- **Read-time surface inventory (`#447`):** [`list_surface`](../src/partex/agent_adapter/tools.py#L260) exposes captured evidence, OpenAPI specs, and coverage rows read-only for planning and triage.
- **Exit-code helper & findings store:** [`_run_exit_code(state, has_findings)`](../src/partex/cli.py#L167) maps `(state, bool(findings))` to `0` / `3` / `1`, and [`RunReader.findings(run_id)`](../src/partex/storage.py#L489) (inherited by `RunStore`) reads committed engine findings.
- **Locked library primitives verified in `.venv`:**
  - `pydantic_ai_pax.plugins.PluginHost.send_input` — queues a prompt entered before the Pax prompt opens (such as from `on_session_start`) to run as turn 1.
  - `pydantic_ai_harness.wrap_up_at_limits.WrapUpAtLimits` — disables all **function tools** on the final wrap-up turn when `UsageLimits` or the run timeout leaves room for only one more request, permitting only output tools. Because `build_tester_agent` ([`tester.py#L950`](../src/partex/agent_adapter/tester.py#L950)) uses `output_type=str`, the wrap-up turn can emit **final text only** (never `save_report` or `web_search`).
  - `pydantic_ai_harness.step_persistence` (`StepPersistence`, `SqliteStepStore`, `ToolEffectRecord`) — an `AbstractCapability` that attaches cleanly to **both** `agent.run()` and `agent.iter()`, persisting continuable snapshots and tool-effect statuses (`started | completed | failed`) and resuming via `continue_run(store, run_id=...)` passed as `message_history=...`.
  - `pydantic_ai_harness.detect_loops.DetectLoops` and `pydantic_ai_harness.tool_output_limits.ToolOutputLimits` — loop and response-size guards.

---

## 3. Mode-by-mode implementation design and trade-offs

### 3.1 Mode 1 — Interactive TUI observe-and-steer (`-p` / `--prompt`, `--prompt-file`)

- **Driver:** Normal `partex agent` flow opening Pax `chat()`, plus a small built-in `InitialPromptPlugin` (`src/partex/agent_adapter/initial_prompt.py`) that calls `PluginHost.send_input(prompt)` on `SessionStart`.
- **Live control preserved:** Because the session stays inside Pax, the operator gets full live transcript observation, `Esc` cancellation, queued follow-up prompts while a turn runs, operator-only slash commands (`/status`, `/journey`, `/targets`, `/scope`, `/budget`, `/method`, `/cred`), and interactive `WriteGate` approvals. When turn 1 finishes (or hits `--request-limit`), the TUI stays open for follow-up.
- **Unified startup behavior (briefing + pause):** [`_pause_on(summary, console)`](../src/partex/agent_adapter/__init__.py#L147) is already a no-op when `summary is None`, so briefing and pause are designed as **one startup decision**, not two independent switches: when `-p` or `--prompt-file` is passed, `brief()` is skipped by default (faster, cheaper, no pause), and `_pause_on` is never shown even if the operator explicitly opts back into briefing.
- **CLI-only prompt flags (no env var):** `-p`/`--prompt` and `--prompt-file` stay CLI-only (no `PARTEX_PROMPT` environment variable) so a sticky exported variable cannot unexpectedly auto-fire turn 1 in later interactive sessions.
- **Command-injection guard:** `PluginHost.send_input` interprets text starting with `/` or `!`, as well as bare `clear`, as Pax commands rather than model prompts. `InitialPromptPlugin` (and CLI validation) must explicitly reject or prevent command dispatch so an operator prompt always enters as a model turn, never as a slash command or shell command.

### 3.2 Mode 2 — Prompt → Plan (`--plan -p "..."` and `--auto --plan`)

Because Plan Mode (`#441`) is already implemented via `PlanModePlugin` and `PartexPlanModeGuard`, composing it with `-p`/`--prompt` requires minimal new plumbing:

- **Interactive (`partex agent --plan -p "..." | --prompt-file PATH`):**
  1. Initial baseline / bundle review runs (or is skipped with `--from` / `--resume`).
  2. Pax opens with Plan Mode active (zero-egress guard blocks `http_request`, `http_request_batch`, `download_asset`, `run_check`, `save_report`, and `web_search`).
  3. `InitialPromptPlugin` submits the prompt → the agent inspects baseline evidence, surface inventory, and artifacts (read tools, `list_surface`, `discover_js_assets`, Monty `run_code`), optionally asks clarifying questions (`ask_user_question`), builds the plan, and calls `exit_plan_mode`.
  4. The operator approves or requests revisions in the TUI; on approval, the guard lifts and the agent executes while the operator observes, steers, and approves writes via `WriteGate`.
- **Headless plan-only (`partex agent --auto --plan [-p "..." | --prompt-file PATH]`):**
  - **Pre-plan capture matches interactive `--plan`:** Per [USAGE.md](../USAGE.md#plan-mode-and-startup-traffic) and [PLAN.md §9](../PLAN.md#9-agent-and-pax-integration), a fresh target still runs the deterministic initial baseline / bundle review first, then enters Plan Mode with **zero post-baseline target egress**; passing `--from` or `--resume` skips the initial target pass so zero target sockets open.
  - **No startup search probe:** Because `exit_plan_mode` fails closed in headless mode, `web_search` can never be unlocked during `--auto --plan`. `verify_search_model` is skipped and `WebSearcher` is not bound (with a clear `stderr` note if `-S`/`PARTEX_SEARCH_MODEL` was set), guaranteeing zero external search egress.
  - Emits the generated plan without issuing any post-baseline target or search requests, useful for reviewing an attack plan before committing request budget in a follow-up `--resume -p ...` session.

### 3.3 Mode 3 — Headless `--auto` (no TUI)

New module `src/partex/agent_adapter/auto.py` driving `partex_tester_agent` directly via `async with agent:` and **`async with agent.iter(...)`** — with no Pax TUI and no TTY requirement.

**Why `agent.iter(...)` from day one (`#488`):** Using `agent.iter(...)` in Slice 2 gives concise node-by-node progress logging on `stderr` and clean `KeyboardInterrupt` shutdown immediately, and because `StepPersistence` is an `AbstractCapability` (attaching cleanly to `agent.iter()`), Slice 3 (`#489`) layers persistence, budget reserves, steering, and hooks without rewriting the core driver.

**Preserving `--no-tui` & env-var contract:** `./partex.sh --no-tui` continues to mean *model-free* deterministic `partex test` + `partex show`. Introducing `--auto` (with optional `PARTEX_AUTO=1`, strict `== '1'` boolean — never unprefixed `AUTO`) avoids breaking existing scripts and keeps deterministic vs. LLM-driven headless execution unambiguous; combining `--auto` with `--no-tui` fails fast with exit `2`. Broader `partex.sh` env-var hygiene (boolean `=0` parsing, prefixed `PARTEX_RUN_ID`/`PARTEX_READ_ONLY`/`PARTEX_NO_TUI`, `PARTEX_REQUEST_LIMIT` default alignment with `200`, `-M read` clearing `PARTEX_ALLOW_METHODS`, and `PARTEX_SEARCH_MODEL` parity in `cli.py`) is tracked separately in [#491](https://github.com/mdfranz/partex/issues/491).

**Safety, contract, and lifecycle details:**
- **Fail-fast write flags (`PLAN.md` §4.2):** Pairing `--auto` with `-M write|delete`, `--allow-method`, or `--max-writes` fails fast at startup with exit code `2` (usage error) rather than silently accepting the flags and denying every write at runtime. `WriteGate(ask=None)` remains active as defense-in-depth for engagement JSON files declaring write methods or `{{cred:...}}` placeholders, ensuring zero sockets open for denied writes.
- **Findings source and exit codes (`PLAN.md` §6):** Progress goes to `stderr`; final summary goes to `stdout` (JSON when non-TTY or `--json`). After `live_session` finalizes, `auto.py` reads committed engine findings via `await store.findings(run_id)` (covering initial checks, automatic `refresh_discovery()` passes, and `run_check` calls) and computes the exit code with [`_run_exit_code(run.state, bool(findings))`](../src/partex/cli.py#L167): `0` (completed, no findings), `3` (completed, findings), `1` (fatal), `130` (interrupted). Model prose (`result.output`) and `save_report` files are **not** committed findings (`PLAN.md` §2/§9) and do not trigger exit `3`.
- **`WrapUpAtLimits` vs. `save_report`:** Because `WrapUpAtLimits` disables all function tools (`save_report`, `web_search`) on the final wrap-up request and `partex_tester_agent` uses `output_type=str`, the wrap-up turn guarantees a **final text summary** (`result.output` emitted on `stdout` / JSON `output`, with `wrapped_up_by` metadata recorded in JSON) — **not** a `save_report` call. Calling `save_report` happens during normal tool-calling turns (encouraged by `DEFAULT_AUTO_PROMPT` and future `#442` budget reminders). Note that `WrapUpAtLimits` monitors `UsageLimits` / run timeout; when `ScopedHttpClient`'s HTTP `max_requests` budget hits `0`, `http_request` returns `ToolFailed` while leaving normal turns free to call `save_report` and finish.
- **Reviewed default goal prompt (first-class `#488` deliverable):** When `-p`/`--prompt-file` is omitted, `--auto` uses a dedicated, reviewed `DEFAULT_AUTO_PROMPT` (or `auto_instructions.md` alongside `tester_instructions.md`), explicitly scoped to: inspect baseline findings, `list_surface`, and coverage gaps first; prioritize high-signal safe checks and probes within budget; stop retrying denied writes or tripped search; call `save_report` during normal turns if warranted; and finish with a concise findings and coverage summary.

**Phased `--auto` capabilities (same `agent.iter(...)` driver):**

| Slice | Capabilities attached | Key properties |
| --- | --- | --- |
| **Slice 2 — `--auto` v1 (`#488`)** | `DetectLoops`, `ToolOutputLimits`, `RepairToolArguments`, `WrapUpAtLimits` + `WebSearcher` circuit-breaker | Small, hermetic-testable, clean `stderr` progress, `result.output` wrap-up text summary, `RunStore.findings()` exit code `0`/`3`, fail-fast write flags, reviewed `DEFAULT_AUTO_PROMPT` |
| **Slice 3 — `--auto` hardening (`#489`)** | Slice 2 + `StepPersistence(SqliteStepStore)`, 90%/10% `subtask_handle` pool split, `GoalReanchor`, optional `TrajectoryJudge` / `DecisionRunner` steering, `Hooks` auditing | Crash-resumable snapshots via `continue_run`, protects the 10% `'verification_reserve'` pool for `blind_verifier` (`#451`) and coverage settlement (`#448`), coordinator-only / shared-cap search |

### 3.4 Web search (`partex_search_agent`) integration in `--auto`

Because `--auto` drives the same `partex_tester_agent` and `TesterDeps`, passing `-S`/`--search-model` (or inheriting `PARTEX_SEARCH_MODEL`) reuses the existing `WebSearcher` pipeline out of the box: opt-in only, isolated one-shot `Agent` with `WebSearch(local=None)`, egress validation, 20-call/session cap, 90s timeout, `web_research` (`wr_*`) persistence, and `role='search'` token accounting (never overwriting `runs.model`). Because `web_search` is a function tool, `WrapUpAtLimits` automatically disables it on the final wrap-up turn.

Four headless-specific behaviors are required:

1. **Unattended circuit-breaker (`#488`):** In [`search.py`](../src/partex/agent_adapter/search.py#L329-L343), reaching `SEARCH_CONTENT_FILTER_WARNING_THRESHOLD` (`2`) emits an `operator_warning` telling the human to exit and resume with `-S`, while still letting the model retry up to 20 calls. In `--auto`, route `operator_warning` to `stderr` + JSON `warnings`, and **trip a session circuit-breaker** once content-filter refusals hit the threshold (or after N consecutive timeouts / 5xx provider errors), failing subsequent `web_search` calls immediately with a clear `ToolFailed` and zero external calls.
2. **Skip startup search probe under `--auto --plan` (`#488`):** Under `--auto --plan`, `web_search` is permanently denied in code (`exit_plan_mode` fails closed). Skip `verify_search_model` and leave `searcher=None` (noting on `stderr` if `-S`/`PARTEX_SEARCH_MODEL` was configured) so zero external search traffic leaves the host.
3. **Explicit visibility (`#488`):** Always print the active search model (or `off`) on `stderr` and include `search_model`, `web_searches_used`, and `warnings` in `--auto`'s JSON summary so inherited `PARTEX_SEARCH_MODEL` egress is never invisible in CI logs.
4. **Coordinator-only / shared cap in Slice 3 (`#489`):** Keep `web_search` on the lead coordinator (or sharing the single session `WebSearcher` so `SEARCH_MAX_CALLS_PER_SESSION = 20` cannot multiply across sub-agents), and **never** attach `web_search` to `blind_verifier` (`#451`) so verification stays strictly evidence-bounded.

---

## 4. Remaining open implementation questions

Settled from review: unified briefing+`_pause_on` skip and CLI-only `-p`/`--prompt-file` (no `PARTEX_PROMPT`) (§3.1), baseline-then-zero-post-baseline-egress for `--auto --plan` (§3.2), `WrapUpAtLimits` final text summary without faking `save_report` (§3.3), fail-fast exit `2` on `--auto` + write flags and `--auto` + `--no-tui` (§3.3), strict `PARTEX_AUTO=1` (§3.3), promoted `DEFAULT_AUTO_PROMPT` deliverable (§3.3), `agent.iter()` from day one (§3.3), and opt-in `WebSearcher` integration with circuit-breaker (§3.4).

Still open for implementation:

1. **Output channel and format for `--auto --plan`:** Emit Markdown to `stdout`, support `--out PATH`, or also persist a plan artifact readable from a subsequent `--resume` session?
2. **Consecutive error threshold for the `--auto` search circuit-breaker (`#488`):** Exact consecutive timeout / 5xx count (e.g. `2` or `3`) before tripping alongside `SEARCH_CONTENT_FILTER_WARNING_THRESHOLD = 2`.

---

## 5. Phased implementation roadmap and tracking issues

| Slice | Tracking issue | Scope & key deliverables | Dependencies / related issues |
| --- | --- | --- | --- |
| **Slice 1 — Interactive prompt & Prompt → Plan** | [#487](https://github.com/mdfranz/partex/issues/487) | `-p`/`--prompt` and `--prompt-file` on `partex agent` and `./partex.sh`; `InitialPromptPlugin` via `PluginHost.send_input` with leading `/` / `!` / `clear` guard; unified briefing+`_pause_on` skip; composes directly with `--plan` | Refs `#441`, `#473`, `#474`, `#351` |
| **Slice 2 — Headless `--auto` v1 & `--auto --plan`** | [#488](https://github.com/mdfranz/partex/issues/488) | `src/partex/agent_adapter/auto.py` using `async with agent.iter(...)`; `UsageLimits`, `WrapUpAtLimits` (final text summary + `wrapped_up_by`), `DetectLoops`, `ToolOutputLimits`, `RepairToolArguments`; preserve `--no-tui`; fail-fast exit `2` on CLI write flags + `WriteGate(ask=None)`; `RunStore.findings()` → `_run_exit_code()` (`0`/`3`/`1`/`130`); reviewed `DEFAULT_AUTO_PROMPT`; `--auto --plan` (baseline matches interactive, startup search probe skipped); `WebSearcher` circuit-breaker + `stderr`/JSON visibility | Refs `#487`, `#209`, `#210`, `#211`, `#240`, `#441` |
| **Slice 3 — Long-running `--auto` hardening** | [#489](https://github.com/mdfranz/partex/issues/489) | Capabilities layered onto `#488`'s `agent.iter(...)` driver: `StepPersistence(SqliteStepStore)` + `continue_run`; 90%/10% reserve via `LiveSession.subtask_handle` (`#443`); `GoalReanchor` + optional `TrajectoryJudge` / `DecisionRunner` steering; `Hooks` tool auditing; coordinator-only / shared-cap `WebSearcher` (excluded from `blind_verifier`); align checkpoint primitives with `partex run` | Blocked by `#488`, `#210`, `#211`, `#448`, `#451`; refs `#240`, `#263`, `#443`, `#450` |
| **Wrapper hygiene (parallel cleanup)** | [#491](https://github.com/mdfranz/partex/issues/491) | Strict `env_bool()` (`=0` stays off), prefixed `PARTEX_RUN_ID`/`PARTEX_READ_ONLY`/`PARTEX_NO_TUI`, `PARTEX_REQUEST_LIMIT` default alignment with `200`, safe `PARTEX_ALLOW_METHODS` parsing + `-M read` clear, and `PARTEX_SEARCH_MODEL` parity in `cli.py` | Refs `#487`, `#488` |
