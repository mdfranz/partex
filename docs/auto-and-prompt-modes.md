# Auto and prompt-driven agent modes — design discussion and roadmap (2026-12-26)

**Reviewed revision:** `c60a28d` on `main` (locked at `pydantic-ai-slim 2.84.0`, `pydantic-ai-harness 1.0.0`, `pydantic-ai-pax 1.0.0`, `pydantic-graph 2.84.0`, `pydantic-monty 1.7.0`)

**Status:** design discussion and sliced implementation proposal, not an already-implemented design or a normative specification. [PLAN.md](../PLAN.md) remains authoritative when it and this document disagree.

## 1. Context and orthogonal model

The interactive-first design of `partex agent` was an enabling constraint: locking scope, authorization, budgets, capture-time redaction, and `WriteGate` approvals behind an operator-in-the-loop Pax session let the engine and evidence contracts settle before introducing unattended LLM execution. [PLAN.md §9](../PLAN.md#9-agent-and-pax-integration) and [§15 (M5)](../PLAN.md#15-milestones) have always called for an eventual `--auto` loop driving the same `partex_tester_agent` directly via `agent.run()` / `agent.iter()` instead of Pax `chat()`.

Rather than building three separate agent code paths for (1) observe-and-steer in the TUI, (2) prompt-to-plan, and (3) headless autonomous runs, all prompt-driven and automatic workflows decompose cleanly onto **two orthogonal axes**:

1. **Prompt / goal:** optional `-p`/`--prompt TEXT` or `--prompt-file PATH` (falling back to a built-in default investigation goal when omitted in `--auto` mode).
2. **Execution surface & gate:** interactive Pax TUI vs. headless (no TUI), optionally combined with Plan Mode (`--plan`).

All modes share the same `partex_tester_agent`, engine session lifecycle, `ScopedHttpClient`, `WriteGate`, deferred skills, and SQLite auditing — only the outer driver changes.

```mermaid
flowchart TB
    Entry["./partex.sh / partex agent"]
    Entry -->|"--no-tui (model-free)"| Det["partex test + partex show\n(deterministic, no LLM)"]
    Entry -->|"default or -p/--prompt"| TUI["Interactive Pax chat()\nInitialPromptPlugin on SessionStart"]
    Entry -->|"--plan [-p/--prompt]"| TUIPlan["Interactive Pax chat() + PlanMode\nzero-egress until exit_plan_mode approved"]
    Entry -->|"--auto [-p/--prompt]"| Auto["Headless auto.py\nagent.run() / agent.iter() + WrapUpAtLimits"]
    Entry -->|"--auto --plan [-p/--prompt]"| AutoPlan["Headless auto.py + PartexPlanModeGuard\nzero-egress plan export"]

    TUI --> Core["Shared core: partex_tester_agent + LiveSession + ScopedHttpClient + WriteGate + RunStore"]
    TUIPlan --> Core
    Auto --> Core
    AutoPlan --> Core
```

### Mode matrix

| Invocation (`./partex.sh` / `partex agent`) | Driver | Prompt source | LLM? | Post-baseline target egress | Write / credential approvals |
| --- | --- | --- | --- | --- | --- |
| `./partex.sh --no-tui <target>` | `partex test` + `partex show` (existing) | None | No | Deterministic checks + optional seeded bundle probes | Denied (headless) |
| `./partex.sh -p "..." <target>` | Pax `chat()` + `InitialPromptPlugin` | `-p` / `--prompt-file` | Yes | Allowed under scope & budget (observe & steer live) | Interactive `WriteGate` |
| `./partex.sh --plan -p "..." <target>` | Pax `chat()` + `PlanModePlugin` + `InitialPromptPlugin` | `-p` / `--prompt-file` | Yes | Blocked by `PartexPlanModeGuard` until `exit_plan_mode` approved | Interactive `WriteGate` after plan approval |
| `./partex.sh --auto [-p "..."] <target>` | `auto.py` via `agent.run()` / `agent.iter()` | `-p` / `--prompt-file`, or default goal | Yes | Allowed under scope, budget & `UsageLimits` | Denied (fail-closed `WriteGate`) |
| `./partex.sh --auto --plan [-p "..."] <target>` | `auto.py` + `PartexPlanModeGuard` | `-p` / `--prompt-file`, or default goal | Yes | Blocked in code; emits plan and exits | Denied (fail-closed) |

---

## 2. Baseline capabilities already on `main`

Most building blocks are already present on `main` (`c60a28d`) or inside the locked dependencies:

- **Session orchestration ([`src/partex/agent_adapter/__init__.py`](../src/partex/agent_adapter/__init__.py)):** `run_agent` manages authorization, bundle review (`run='bundle'`), `engine.live_session(...)`, `UsageRecordingModel`, optional `WebSearcher` / `DecisionRunner`, isolated Pax `SettingsStore`, and plugin registration. Neither `initial_prompt.py` nor `auto.py` exists yet.
- **Plan Mode ([`src/partex/agent_adapter/plan_mode.py`](../src/partex/agent_adapter/plan_mode.py), `#441`):** `PlanModePlugin`, `PartexPlanModeGuard`, and `DENIED_IN_PLAN_MODE_METADATA_KEY` already block `http_request`, `http_request_batch`, `download_asset`, `run_check`, `save_report`, and `web_search` in code while leaving read tools, `discover_js_assets`, `list_surface`, and Monty `run_code` available. Headless consoles already omit interactive `AskUser` / approval handlers so `exit_plan_mode` fails closed without hanging.
- **Fail-closed write gate ([`src/partex/agent_adapter/approval.py`](../src/partex/agent_adapter/approval.py)):** `WriteGate` with `ask=None` denies every state-changing (`POST`/`PUT`/`PATCH`/`DELETE`) and `{{cred:...}}` approval request automatically in non-TTY / headless runs (`UNATTENDED`).
- **Wrapper script ([`partex.sh`](../partex.sh)):** Supports `--no-tui` (`NO_TUI=1`) for deterministic model-free `partex test` + `partex show`, and passes live sessions through to `partex agent`.
- **Two-pool sub-budgets (`#443`):** [`LiveSession.subtask_handle`](../src/partex/engine.py#L1555) supports `pool: Literal['subagent', 'verification_reserve']` with `safe_only=True`, giving future `--auto` hardening an engine-enforced 90%/10% budget split.
- **Read-time surface inventory (`#447`):** [`list_surface`](../src/partex/agent_adapter/tools.py#L260) exposes captured evidence, OpenAPI specs, and coverage rows read-only for planning and triage.
- **Locked library primitives verified in `.venv`:**
  - `pydantic_ai_pax.plugins.PluginHost.send_input` — queues a prompt entered before the Pax prompt opens (such as from `on_session_start`) to run as turn 1.
  - `pydantic_ai_harness.wrap_up_at_limits.WrapUpAtLimits` — grants a graceful final wrap-up turn as run limits approach.
  - `pydantic_ai_harness.step_persistence` (`StepPersistence`, `SqliteStepStore`, `ToolEffectRecord`) — persists continuable snapshots and tool-effect statuses (`started | completed | failed`).
  - `pydantic_ai_harness.detect_loops.DetectLoops` and `pydantic_ai_harness.tool_output_limits.ToolOutputLimits` — loop and response-size guards.

---

## 3. Mode-by-mode implementation design and trade-offs

### 3.1 Mode 1 — Interactive TUI observe-and-steer (`-p` / `--prompt`, `--prompt-file`)

- **Driver:** Normal `partex agent` flow opening Pax `chat()`, plus a small built-in `InitialPromptPlugin` (`src/partex/agent_adapter/initial_prompt.py`) that calls `PluginHost.send_input(prompt)` on `SessionStart`.
- **Live control preserved:** Because the session stays inside Pax, the operator gets full live transcript observation, `Esc` cancellation, queued follow-up prompts while a turn runs, operator-only slash commands (`/status`, `/journey`, `/targets`, `/scope`, `/budget`, `/method`, `/cred`), and interactive `WriteGate` approvals. When turn 1 finishes (or hits `--request-limit`), the TUI stays open for follow-up.
- **Startup UX:** Skip `_pause_on` (`"Press Enter to open the chat…"`) when an initial prompt is provided so execution begins immediately without blocking on a keypress.
- **Command-injection guard:** `PluginHost.send_input` interprets text starting with `/` or `!`, as well as bare `clear`, as Pax commands rather than model prompts. `InitialPromptPlugin` (and CLI validation) must explicitly reject or prevent command dispatch so an operator prompt always enters as a model turn, never as a slash command or shell command.
- **Briefing trade-off:** Running a separate opening `brief()` call before `-p` adds latency and token cost before the operator's prompt even starts; skipping `brief()` by default when `-p`/`--prompt-file` is passed (with an opt-in flag if desired) is noted as an open decision in §4.

### 3.2 Mode 2 — Prompt → Plan (`--plan -p "..."` and optional `--auto --plan`)

Because Plan Mode (`#441`) is already implemented via `PlanModePlugin` and `PartexPlanModeGuard`, composing it with `-p`/`--prompt` requires minimal new plumbing:

- **Interactive (`partex agent --plan -p "..."`):**
  1. Initial baseline / bundle review runs (or is skipped with `--from` / `--resume`).
  2. Pax opens with Plan Mode active (zero-egress guard blocks `http_request`, `http_request_batch`, `download_asset`, `run_check`, `save_report`, and `web_search`).
  3. `InitialPromptPlugin` submits the prompt → the agent inspects baseline evidence, surface inventory, and artifacts (read tools, `list_surface`, `discover_js_assets`, Monty `run_code`), optionally asks clarifying questions (`ask_user_question`), builds the plan, and calls `exit_plan_mode`.
  4. The operator approves or requests revisions in the TUI; on approval, the guard lifts and the agent executes while the operator observes, steers, and approves writes via `WriteGate`.
- **Headless plan-only (`partex agent --auto --plan [-p "..."]`):**
  - Runs the same zero-egress guard headlessly, where `exit_plan_mode` fails closed without lifting the guard.
  - Emits the generated plan to stdout or a file without issuing any post-baseline target traffic, useful for reviewing an attack plan before committing request budget in a follow-up `--resume -p ...` session.

### 3.3 Mode 3 — Headless `--auto` (no TUI)

New module `src/partex/agent_adapter/auto.py` driving `partex_tester_agent` directly via `agent.run()` / `agent.iter()` inside `async with agent:`, with no Pax TUI and no TTY requirement.

**Preserving `--no-tui`:** `./partex.sh --no-tui` continues to mean *model-free* deterministic `partex test` + `partex show`. Introducing `--auto` avoids breaking existing scripts and keeps deterministic vs. LLM-driven headless execution unambiguous.

**Safety and contract details:**
- **Writes & credentials:** `WriteGate(ask=None)` fails closed on every `POST`/`PUT`/`PATCH`/`DELETE` and `{{cred:...}}` approval request (`PLAN.md` §4.2), ensuring zero sockets open for denied writes.
- **Output & exit codes (`PLAN.md` §6):** Progress goes to `stderr`; final text or JSON summary goes to `stdout` (JSON when non-TTY or `--json`). Exit codes align with `partex test`: `0` (completed, no findings), `3` (completed, findings), `1` (fatal), `130` (interrupted). (Note: interactive `partex agent` currently always exits `0`.)

**Loop architecture comparison:**

| Option | Execution shape | Pros | Cons |
| --- | --- | --- | --- |
| **A. Single bounded run + wrap-up (`--auto` v1)** | One `agent.run(prompt, deps=deps, usage_limits=...)` with `DetectLoops`, `ToolOutputLimits`, `RepairToolArguments`, and `WrapUpAtLimits` | Small, deterministic to test hermetically, reuses `tester.py` directly, gives a graceful final wrap-up turn near limits | Single context window; no crash resumption or blind-verifier sub-agent isolation yet |
| **B. Multi-phase / full `PLAN.md` §9 loop (hardening)** | `agent.iter()` with `StepPersistence(SqliteStepStore)`, 90%/10% pool split (`subtask_handle`), `GoalReanchor`, optional `TrajectoryJudge` / `DecisionRunner` steering, and `Hooks` auditing | Crash-resumable snapshots, protects verification budget from exploratory probing, supports blind verification separation | Larger lifecycle and persistence surface; depends on `#210`, `#211`, `#448`, `#451` |

---

## 4. Open design questions to settle before implementation

1. **Briefing when `-p`/`--prompt-file` is passed:** Skip the separate opening `brief()` call by default (faster and cheaper; the agent reads baseline evidence directly) or keep it unless `--no-briefing` is explicitly passed?
2. **Pairing `--auto` with write flags:** When `--auto` is invoked together with `-M write|delete` or `--allow-method`, should startup reject those flags loudly (fail fast) or accept them and rely on fail-closed `WriteGate` denying every write?
3. **Output channel and schema for `--auto --plan`:** Emit Markdown to stdout, write to `--out PATH`, or also persist a run artifact readable from a subsequent `--resume` session?
4. **Default goal prompt for `--auto` without `-p`:** What concise default prompt should guide a headless run (e.g., review baseline/surface, run safe discovery checks, verify leads within budget, record findings and summary without attempting state-changing writes)?

---

## 5. Phased implementation roadmap and tracking issues

| Slice | Tracking issue | Scope & key deliverables | Dependencies / related issues |
| --- | --- | --- | --- |
| **Slice 1 — Interactive prompt & Prompt → Plan** | [#487](https://github.com/mdfranz/partex/issues/487) | `-p`/`--prompt` and `--prompt-file` on `partex agent` and `./partex.sh`; `InitialPromptPlugin` via `PluginHost.send_input` with leading `/` / `!` / `clear` guard; skip `_pause_on`; composes directly with `--plan` | Refs `#441`, `#473`, `#474`, `#351` |
| **Slice 2 — Headless `--auto` v1 (Option A) & `--auto --plan`** | [#488](https://github.com/mdfranz/partex/issues/488) | `src/partex/agent_adapter/auto.py` via `agent.run()` / `agent.iter()` inside `async with agent:`; `UsageLimits`, `WrapUpAtLimits`, `DetectLoops`, `ToolOutputLimits`, `RepairToolArguments`; preserve `--no-tui`; fail-closed `WriteGate`; PLAN §6 exit codes (`0`/`3`/`1`/`130`); zero-egress `--auto --plan` | Refs `#487`, `#209`, `#210`, `#211`, `#240`, `#441` |
| **Slice 3 — Long-running `--auto` hardening (Option B)** | [#489](https://github.com/mdfranz/partex/issues/489) | `StepPersistence(SqliteStepStore)`; 90%/10% reserve via `LiveSession.subtask_handle` (`#443`); `GoalReanchor` + optional `TrajectoryJudge` / `DecisionRunner` steering; `Hooks` tool auditing; align checkpoint primitives with `partex run` | Blocked by `#488`, `#210`, `#211`, `#448`, `#451`; refs `#240`, `#263`, `#443`, `#450` |
