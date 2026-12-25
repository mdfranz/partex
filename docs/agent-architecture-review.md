# Agent architecture review — baseline, Pax/Harness 1.0 primitives, and multi-agent planning roadmap (2026-12-25)

**Reviewed revision:** `bcdb441` on `main` (merge of PR #428; locked at `pydantic-ai-slim 2.84.0`, `pydantic-ai-harness 1.0.0`, `pydantic-ai-pax 1.0.0`, `pydantic-graph 2.84.0`, `pydantic-monty 1.7.0`)

**Status:** architectural baseline and multi-agent roadmap recommendations, not an already-implemented design or a normative specification. [PLAN.md](../PLAN.md) remains authoritative when it and this review disagree.

## Executive summary

`partex` cleanly separates **deterministic security enforcement** (authorization gates, `ScopedHttpClient`, scope and DNS pinning, request and write budgets, credential substitution and capture-time redaction, single-writer SQLite persistence, deterministic checks, and replay verification) from **interactive LLM reasoning** ([`src/partex/agent_adapter/`](../src/partex/agent_adapter/__init__.py)).

However, interactive live testing (`partex agent`) currently relies on a **single generalist conversation loop** (`partex_tester_agent`) that performs surface triage, hypothesis generation, Monty `run_code` artifact inspection, active HTTP probing, check execution, and report drafting in one growing context window, paced primarily by prompt instructions. Meanwhile, `main`'s lockfile has already upgraded to **`pydantic-ai-slim 2.84.0`**, **`pydantic-ai-harness 1.0.0`**, and **`pydantic-ai-pax 1.0.0`**, which ship native, cache-prefix-safe primitives for structured Plan Mode, human-in-the-loop plan approval, dynamic metacognitive reasoning, advisor/trajectory steering, and concurrent specialist sub-agents.

The recommended direction is:

- **Keep the human operator in the loop at two clean levels:** macro-level **Plan Mode checkpoints** (`--plan` opt-in at startup, plus Pax's built-in `/plan` and `Shift+Tab` anytime, gating target-probing tools via `DENIED_IN_PLAN_MODE_METADATA_KEY` until `exit_plan_mode` is approved, `#441`) and micro-level **`WriteGate` approvals** for every state-changing (`POST`/`PUT`/`PATCH`/`DELETE`) or `{{cred:...}}` request;
- **Layer zero-authority, cache-safe metacognition:** combine System-1 calibrated closed-set classifiers (`DecisionRunner`, `#257`–`#263`) with System-2 per-step `AdaptiveReasoning`, `--planner-model` `Advisor` consultations, request-scoped target budget reminders, and an opt-in `TrajectoryJudge` (`#442`);
- **Add bounded parallel execution via least-privilege specialist `SubAgents` (`#444`):** coordinate stigmergically through committed `RunStore` records (`ev_*`, `fn_*`, coverage rows), keep `planner` and `recon_analyst` strictly read-only (`ReviewDeps`, zero sockets, usable *during* Plan Mode), and restrict background parallel `prober` workers to `SAFE_METHODS`-only per-task sub-budgets enforcing `PLAN.md` §9's 90% engagement reserve (`#443`).

---

## 1. Current agent architecture baseline (`main` @ `bcdb441`)

### 1.1 Active model roles

Four isolated Pydantic AI `Agent` roles exist on `main` today (all constructed with `defer_model_check=True` and wrapped at runtime in [`UsageRecordingModel`](../src/partex/agent_adapter/usage.py)):

| Agent / runner | Entrypoint & lifecycle | Authority & tool surface | Capabilities attached on `main` |
| --- | --- | --- | --- |
| **`partex_reviewer_agent`** ([`reviewer.py`](../src/partex/agent_adapter/reviewer.py)) | Pre-session `brief()` + interactive `partex chat <run-id>` | Read-only `RunReader` (`mode=ro`); 10 redacted, `<partex_untrusted_data>`-framed read tools (`REVIEWER_TOOLS` in [`tools.py`](../src/partex/agent_adapter/tools.py)) | Deferred Markdown skill playbooks (`Capability(..., defer_loading=True)` in [`skills.py`](../src/partex/agent_adapter/skills.py)). _No `CodeMode` yet (`#212`)._ |
| **`partex_tester_agent`** ([`tester.py`](../src/partex/agent_adapter/tester.py)) | Interactive `partex agent <engagement>` after deterministic startup baseline | 10 read tools (callable inside Monty `run_code` + read-only `/artifacts` mount) + 6 direct tools (`http_request`, `http_request_batch`, `download_asset`, `discover_js_assets`, `run_check`, `save_report`) + optional `web_search` | `DetectLoops()`, Monty `CodeMode` (`max_tool_calls=50`, `10 s`, `256 MiB`, `os_access=None`), deferred skills. |
| **`partex_search_agent`** ([`search.py`](../src/partex/agent_adapter/search.py)) | One-shot delegate behind `web_search` (`--search-model` / `-S`) | `WebSearch(local=None)` only (`deps_type=None`, `tools=()`); query egress validator rejects secrets, `ev_`/`fn_` IDs, and credentialed/query URLs; 20-call/session and 20-source caps; persisted to `web_research` | Metadata-only spans (`InstrumentationSettings(include_content=False, ...)`). |
| **`partex_decision_agent`** ([`decide.py`](../src/partex/agent_adapter/decide.py)) | Stateless closed-set classifier (`DecisionRunner`, `--decision-model` / `-D`) | Zero tools, zero deps, positive-predicate lint (`assert_decision_question`), bounded redacted `<partex_untrusted_data>` excerpts (`frame_decision_excerpt`), calibrated `ChoiceQuestion` probabilities | Instantiated in [`agent_adapter/__init__.py`](../src/partex/agent_adapter/__init__.py) as `_decision_runner`, **with zero live consumers wired yet** (`#257`–`#263`). |

### 1.2 Human-in-the-loop (HITL) and authority channels

```mermaid
flowchart TB
    Op["Human Operator (Pax Terminal)"] -->|"Operator-only slash commands\n(never enter model context)"| Plugins["ScopePlugin (/scope, /method, /budget, /cred, /report, /secrets)\nTargetsPlugin (/targets + status bar)\nStatusPlugin (/status, /journey)"]
    Op <-->|"Inline QuestionMenu picker"| Picker["Pax TerminalAnswerer (anyio.Lock)"]

    Op -->|"Chat prompts"| Tester["partex_tester_agent (Single Generalist Context)"]
    Tester -->|"run_code (read-only)"| Monty["Monty Sandbox\n10 REVIEWER_TOOLS + /artifacts RO"]
    Tester -->|"SAFE_METHODS batch (<=50, concurrency 10)"| Batch["http_request_batch"]
    Tester -->|"Writes or {{cred:...}}"| Gate["WriteGate (approval.py)"]
    Gate --> Picker
    Batch --> Client["ScopedHttpClient + LiveSession"]
    Gate --> Client
    Tester -->|"run_check"| Engine["LiveSession.run_check + auto refresh_discovery"]
    Client --> Store[("RunStore SQLite WAL\n(threading.Lock single writer)")]
    Engine --> Store
```

- **Operator-only Pax plugins (`get_capabilities() == ()`):**
  - [`ScopePlugin`](../src/partex/agent_adapter/scope_plugin.py) (`partex_scope`, loaded in `partex agent`): `/scope`, `/method`, `/budget`, `/cred` (hidden prompt via [`cred_command.py`](../src/partex/agent_adapter/cred_command.py)), `/report`, and `/secrets`, plus TTY-only binding of `WriteGate.ask`.
  - [`TargetsPlugin`](../src/partex/agent_adapter/targets_plugin.py) (`partex_targets`, loaded in `chat` and `agent`): `/targets` and a synchronous `StatusSegment` badge in Pax's footer.
  - [`StatusPlugin`](../src/partex/agent_adapter/status_plugin.py) (`partex_status`, loaded in `chat` and `agent`): `/status` and `/journey` methodology timeline rollups over [`status.py`](../src/partex/status.py).
- **Inline write and credential approvals ([`approval.py`](../src/partex/agent_adapter/approval.py)):** Every non-`SAFE_METHODS` request (`POST`, `PUT`, `PATCH`, `DELETE`) and every request carrying a `{{cred:PARTEX_CRED_*}}` placeholder pauses at `WriteGate`, rendered through Pax's `TerminalAnswerer` (failing closed when headless or non-TTY).

### 1.3 Gaps between `PLAN.md` §9 and `main`

1. **Single-context generalist bottleneck:** `partex_tester_agent` handles reconnaissance, planning, JS/OpenAPI inspection, probing, check execution, and report writing inside one transcript. Pacing relies on [`tester_instructions.md`](../src/partex/agent_adapter/tester_instructions.md) (_"After about 15 probes or tool calls... stop"_).
2. **Unattached `PLAN.md` §9 Harness capabilities:** [PLAN §9](../PLAN.md#9-agent-and-pax-integration) specifies `Caching()`, `RetryOnModelErrors`, `RepairToolArguments`, `ToolOutputLimits`, `ToolBudgets`, `SystemReminders([GoalReanchor()])`, `SubAgents`, and `StepPersistence`. On `main`, [`build_tester_agent()`](../src/partex/agent_adapter/tester.py#L892) attaches only `[DetectLoops(), code_mode_capability(artifacts_dir), *skills]` (tracked in `#209`, `#210`, `#211`, `#250`).
3. **Bundle surface visibility for planning:** `partex agent --bundle` extracts bare `METHOD URL` strings via [`probes.py`](../src/partex/probes.py), drops `POST`/`PUT`/`PATCH`/`DELETE` routes, inlines only the first 50 lines into `session_context` (often dominated by hashed static assets), and runs no passive checks over the bundle itself (`#433`, `#434`, `#435`).
4. **Dormant System-1 `DecisionRunner`:** `-D` / `--decision-model` (`#256`) is wired in `models_config.py` and `agent_adapter/__init__.py`, awaiting its consumers (`#257`–`#263`).
5. **No structured plan artifact or mid-run metacognition:** Operators cannot inspect or approve a structured multi-wave plan before active probes begin, and no advisor or trajectory watchdog nudges the model off SPA catch-all / soft-404 loops.

---

## 2. Roadmap synthesis: 4 converging agent tracks

Open `area:agent` and orchestration issues group cleanly into four tracks:

| Track | Existing & new issues | Architectural role |
| --- | --- | --- |
| **1. Pax boundary & per-agent guards** | `#351` (Pax `!` output, command trimming, `/plan` & `/tasks` vs. `/forks`), `#422` (approval picker API), `#209` (`Caching`, `RetryOnModelErrors`, `RepairToolArguments`), `#210` & `#250` (`ToolOutputLimits`, `ToolBudgets`, `DetectLoops`, `GoalReanchor`), `#211` (`UsageLimits`, `WrapUpAtLimits`, `ReportRemainingBudget`, `SpendLimits`), `#430` / `#426` / `#324` (`--fallback-model`, `/chain`, `/model`), `#129` / `#418` (token cost, compaction, prompt-cache stability) | Hardens the Pax host boundary and ensures neither the foreground agent nor delegated sub-agents loop, overflow context, bust prompt caches, or silently burn budgets. |
| **2. Structured surface & ground-truth ledgers** | `#433` (passive review on `--bundle` exposed read-only as `run='bundle'`), `#434` (classified `list_seed_surface` tool + write-route inventory), `#435` (API/document prioritization), `#432` (`/status` HAR probe coverage), `#175` (`list_surface` + `role` selector on `http_request`), `#157` (spec-driven reachability ledger), `#219` (`observations` ledger) | Supplies a planner and read-only recon specialists with structured, queryable surface categories, passive findings, auth roles, and coverage gaps instead of raw HTTP noise. |
| **3. System-1 & System-2 metacognition** | **System-1 (`-D`):** `#261` (soft-404 / SPA catch-all / WAF classification), `#257` (calibrated skill suggestions), `#262` (multi-host probe triage), `#259` (advisory risk badge on held writes), `#258` / `#276` / `#280` (finding triage), `#263` (semantic loop & coverage-closure judge).<br>**System-2 (`#442`):** `AdaptiveReasoning`, `--planner-model` `Advisor`, `EngagementBudgetReminder`, opt-in `TrajectoryJudge`. | Combines cheap single-pass calibrated classifications (`DecisionRunner`; `#261` filters SPA catch-all `200` shells before `#257` / `#263`) with dynamic per-step thinking effort and zero-authority strategic steering. |
| **4. Plan Mode, parallel specialists & runbooks** | **`#441`** (Harness `1.0` `PlanMode`, `DENIED_IN_PLAN_MODE_METADATA_KEY`, `--plan`, TTY `AskUser`), **`#443`** (`LiveSession._findings_lock` & `SAFE_METHODS` per-task sub-budgets), **`#444`** (parallel specialist `SubAgents` & `DynamicWorkflow`), `#278` & `#279` (fresh-context read-only reporting & `web_search` enrichment), `#240` (`partex run` checkpointed runbooks — declared `--auto` precursor) | Introduces human-approved wave planning, engine-enforced sub-budget concurrency, context-isolated parallel specialists, and supervised phase checkpoints prior to M5 `--auto`. |

---

## 3. Native primitives unlocked in `pydantic-ai-slim 2.84.0`, `pydantic-ai-harness 1.0.0` & `pydantic-ai-pax 1.0.0`

Inspecting the locked `1.0.0` / `2.84.0` packages shows that `partex` does **not** need a bespoke orchestration runtime, custom `/plan` command, or fork of Pax:

1. **First-class `PlanMode` (`pydantic_ai_harness.plan_mode`) + Pax `SessionPlanMode` (`pydantic_ai_pax.runtime.plan_mode`):**
   - Every `pydantic_ai_pax.chat()` session in Pax `1.0.0` natively wires `/plan [on|off|status]`, **`Shift+Tab` toggle**, status-bar mode indicator, live Rich `PlanPanels` rendered in the transcript (`SqlitePlanStore` in `plan.db`), and an inline **`exit_plan_mode` HITL approval picker** (`Approve and start implementing` vs. `Keep planning` + typed revision feedback).
   - **Zero-coupling tool gating:** `pydantic_ai_harness._plan_mode_markers.DENIED_IN_PLAN_MODE_METADATA_KEY` (`'denied_in_plan_mode'`) lets `partex`'s active/writing tools (`http_request`, `http_request_batch`, `download_asset`, `run_check`, `save_report`) declare `metadata={'denied_in_plan_mode': ...}`. While Plan Mode is active, `PlanModeGuard` blocks all marked tools, `DynamicWorkflow` (`run_workflow`), and writable sub-agents (`SubAgent(read_only=False)`) in code before any socket or `WriteGate` prompt, while keeping read tools, Monty `run_code` (read-only mounts), `SubAgent(..., read_only=True)` specialists, and `Planning` tools (`write_plan`, `read_plan`, `enable_subtasks=True` DAG dependencies) available.
   - **Cache-prefix stability:** Plan Mode instructions use `InstructionPart(..., dynamic=True, name='mode', on_change='append')`, and `<plan_reminder>` updates ride on tool/user channels with `ModelSource('agent')` (zero authority), preserving earlier prompt-cache prefixes.
2. **`AdaptiveReasoning` (`pydantic_ai_harness.adaptive_reasoning`):**
   - Adjusts `ModelSettings(thinking=...)` per model step (`deliberate='high'` on new user prompts, `ToolFailed` refusals, or `ModelRetry`; `routine='low'`/`'medium'` on steps answering only successful tool returns) and accepts a custom `select(ctx)` callback (e.g., keeping `'high'` while `PlanMode` is active or after a `DiscoveryUpdate`).
3. **`Advisor` (`pydantic_ai_harness.advisor`) & `TrajectoryJudge` (`pydantic_ai_harness.trajectory_judge`):**
   - `Advisor` exposes provider-native `AdvisorTool` (Anthropic/OpenRouter) or a local-agent fallback so an interactive executor model can consult a stronger `--planner-model` at planning or obstacle inflection points without switching the session model.
   - `TrajectoryJudge` reviews recent trajectory slices out-of-band and returns `AllGood` or `Steer(message)` (`JudgeSteeringPart` + `JudgeFeedbackPart` tagged `ModelSource('trajectory judge')` — untrusted, zero authority).
4. **`SubAgents` + `TaskControl` (`pydantic_ai_harness.sub_agents`), `DynamicWorkflow`, and `2.84.0` usage reservations:**
   - `pydantic_ai_pax.chat()` already wires `SessionRuntime.tasks` (`Tasks`), sub-agent footer activity, the `/tasks` interactive viewer/steerer, and `TerminalAnswerer`'s `anyio.Lock` (printing `Task [xxxxxxxx] requests your input` if a child task ever prompts).
   - `pydantic-ai-slim 2.84.0` adds `pydantic_ai._usage_reservations` (`RequestReservation`, `ToolCallReservation`), atomically reserving in-flight model requests and tool calls across overlapping parallel delegates sharing `ctx.usage` so concurrent fan-outs cannot overshoot `UsageLimits` by the width of the fan-out.
   - Directly informs `#351`: **keep `/plan` and `/tasks`** (structured Harness capabilities), and **remove `/fork` / `/forks`** (which clone the full mutable `TesterDeps` session without sub-budgets or `SAFE_METHODS` isolation).
5. **`WorkLog` (`pydantic_ai_harness.work_log`) & expanded `DecisionModel` backends (`2.84.0`):**
   - `WorkLog` indexes full pre-truncation tool outputs (including nested Monty `run_code` calls via `parent_tool_call_id`) behind BM25 `search_work_log` / sliced `read_work_log`, pairing naturally with `ToolOutputLimits` (`#210`).
   - `pydantic-ai-slim 2.84.0` adds `OpenRouterDecisionsModel` and `CloudflareDecisionsModel` alongside `GoogleDecisionsModel`, `OpenAIDecisionsModel`, and `SystemOneModel`.

---

## 4. Target multi-agent architecture & engine concurrency boundaries

### 4.1 Design invariants

1. **Stigmergy through `RunStore`, never raw transcript dumps:** Specialist sub-agents coordinate through committed engine records (`ev_*`, `fn_*`, coverage ledger rows, `SqlitePlanStore`) and return terse summaries citing IDs so the coordinator's context window stays compact.
2. **Least-privilege `Deps` projection:** `planner`, `recon_analyst`, and `reporter` (`#278`) receive read-only `ReviewDeps` (`read_only=True`, zero access to `ScopedHttpClient` or `WriteGate`). Only `prober` and `blind_verifier` receive scoped task handles, and `agent_folders=None` stays enforced so workspace files can never define executable sub-agents.
3. **Two-tier human-in-the-loop control without prompt floods:**
   - **Plan Mode (`#441`):** Opt-in `--plan` at `partex agent` startup (plus `/plan` and `Shift+Tab` anytime) lets the agent and read-only specialists inspect baseline/bundle evidence, draft a wave DAG (`write_plan`), clarify choices (`AskUser` on TTY), and pause at `exit_plan_mode` for operator approval.
   - **Foreground-only writes (`#443`, `#444`):** Background parallel `prober` tasks are hard-restricted in code to `SAFE_METHODS` (`GET`, `HEAD`, `OPTIONS`) with zero `{{cred:...}}` substitution. State-changing or credential-bearing requests remain exclusively on the foreground coordinator behind `WriteGate` (or supervised phase declarations in `#240`).

### 4.2 Specialist & metacognition topology

```mermaid
flowchart TB
    subgraph HITL["Human-in-the-Loop (Pax 1.0 Terminal)"]
        Slash["/scope /method /budget /cred\n/status /journey /targets /plan /tasks"]
        Menu["TerminalAnswerer (anyio.Lock)\n1. exit_plan_mode & AskUser (Macro-HITL)\n2. WriteGate HTTP Approval (Micro-HITL)"]
    end

    subgraph Meta["Metacognition Layer (Zero Authority, Cache-Safe)"]
        S1["System-1: DecisionRunner (-D)\n#261 Soft-404/WAF filter -> #257 Skills\n#259 Write risk badge · #263 Loop/coverage"]
        S2["System-2 (#442): AdaptiveReasoning\nAdvisor (--planner-model)\nTrajectoryJudge (--judge-model)"]
        Rem["Budget & Goal Anchors (#210, #211, #442)\nReportRemainingBudget + EngagementBudgetReminder\nGoalReanchor + ToolBudgets + DetectLoops"]
    end

    Lead["Lead Coordinator: partex_tester_agent\nOwns PlanMode / Planning + Foreground WriteGate"]

    subgraph Workers["Parallel Specialist SubAgents (#444 via SubAgents / DynamicWorkflow)"]
        PlanAg["planner (read_only=True)\nReviewDeps + list_seed_surface (#434)\nCallable during PlanMode; zero sockets"]
        ReconAg["recon_analyst (read_only=True)\nReviewDeps + Monty /artifacts + run='bundle' (#433)\nBackground JS AST / OpenAPI / HAR mining"]
        ProberAg["prober (read_only=False, SAFE_METHODS only)\nSub-budget handle (#443) + role (#175)\nParallel per-host / per-skill safe probing"]
        VerifAg["blind_verifier (Context-Isolated, PLAN §9)\nReceives ONLY finding_id / evidence_ids\nDraws from 10% verification reserve"]
        ReportAg["reporter (Fresh Context, #278/#279)\nReviewDeps + engine facts + web_search\nValidated save_report output"]
    end

    HITL <--> Lead
    Meta -.->|"Advise / Steer / Remind"| Lead
    Lead -->|"PlanMode or live"| PlanAg
    Lead -->|"Background TaskControl"| ReconAg
    Lead -->|"Post-approval parallel fan-out"| ProberAg
    Lead -->|"Blind handoff"| VerifAg
    Lead -->|"Fresh-context synthesis"| ReportAg
```

### 4.3 Engine concurrency readiness (`#443`)

Reviewing [`engine.py`](../src/partex/engine.py) and [`storage.py`](../src/partex/storage.py) confirms most concurrency primitives are already in place:
- `RunStore._Connection` serializes every SQLite call behind `threading.Lock()` in worker threads (`anyio.to_thread.run_sync`).
- `ScopedHttpClient` shares one rate limiter, one DNS pin table, and one request budget across concurrent tasks (already exercised by `http_request_batch`'s `anyio.create_task_group()`).
- `LiveSession` already serializes discovery passes (`_discovery_lock`) and live scope/budget amendments (`_scope_amendment_lock`, `#319`).

Two narrow engine/target additions tracked in **`#443`** complete parallel sub-agent safety:
1. **`LiveSession._findings_lock` in `run_check()`:** Wrap post-probe/post-review finding deduplication (`self.findings`), `commit_findings()`, `self.findings.extend(new)`, and `_record_coverage()` in an `anyio.Lock()` (preserving clean lock ordering with `_discovery_lock`) so concurrent `run_check` calls cannot race.
2. **Atomic per-task `SAFE_METHODS` sub-budget handles (`LiveSession.subtask_handle`):** Reserve outbound HTTP requests atomically before send against both a per-delegation `max_requests` slice and `PLAN.md` §9's 90% sub-agent pool ceiling (preserving the final 10% of `scope.max_requests` for verification/settlement), refuse non-`SAFE_METHODS` and `{{cred:...}}` substitution in code when `safe_only=True`, and tag `tool_calls` rows with `subagent` / `task_id` provenance.

---

## 5. Phased implementation sequence

| Phase | Issues | Deliverables & dependencies |
| --- | --- | --- |
| **Phase 1: Surface & guardrail prerequisites** | `#433`, `#434`, `#209`, `#210`, `#211`, `#351` | Passive review on `--bundle` (`run='bundle'`), classified `list_seed_surface` tool, Harness caching/retry/output/loop/spend limits, and Pax command boundary (keeping `/plan` and `/tasks`, removing `/fork`, `/forks`, `/monty`, and `!` model history leakage). |
| **Phase 2: Native `1.0` Plan Mode & HITL checkpoints** | **[#441](https://github.com/mdfranz/partex/issues/441)** _(unblocked)_ | `DENIED_IN_PLAN_MODE_METADATA_KEY` on `http_request`, `http_request_batch`, `download_asset`, `run_check`, and `save_report`; opt-in `partex agent --plan` (`Planning(enable_subtasks=True)` + `SqlitePlanStore`); TTY-only `AskUser`; `plan_approval` audit rows. |
| **Phase 3: System-1 & System-2 metacognition** | `#261` → `#257`, `#259`, `#263`; **[#442](https://github.com/mdfranz/partex/issues/442)** _(blocked by `#210`)_ | `#261` soft-404/SPA catch-all classification feeding `#257` skill suggestions and `#263` semantic loop/coverage checks; `#442` per-step `AdaptiveReasoning`, `--planner-model` `Advisor`, request-scoped `EngagementBudgetReminder`, and opt-in `--judge-model` `TrajectoryJudge`. |
| **Phase 4: Engine sub-budgets, parallel `SubAgents` & runbooks** | **[#443](https://github.com/mdfranz/partex/issues/443)** _(unblocked)_ → **[#444](https://github.com/mdfranz/partex/issues/444)** _(blocked by `#351`, `#433`, `#434`, `#441`, `#443`)_ → `#278`, `#240` | `#443` `LiveSession._findings_lock` and `SAFE_METHODS` sub-budget handles; `#444` parallel `planner`, `recon_analyst`, `prober`, and `blind_verifier` via `SubAgents(task_control=TaskControl())` / `DynamicWorkflow`; converging with `#278` fresh-context reporting and `#240` checkpointed runbooks (`partex run`). |
