# Runtime

What each execution environment in `partex` can access, how long its state lives, and how failures are handled, as built on this branch. Unbuilt and deferred designs sit at the bottom under [Planned and deferred](#planned-and-deferred).

[PLAN.md](PLAN.md) owns milestone sequencing and validation gates; [ARCHITECTURE.md](ARCHITECTURE.md) covers the component map, send-time gate, secret redaction, and persistence; [DEPS.md](DEPS.md) covers library choices and browser engine options.

## Environments at a glance

| Environment | Access (`network / fs / DB / creds`) | State lifetime | On failure |
| --- | --- | --- | --- |
| **Passive checks** (`review`, post-capture in `test` / `agent`) | Verified local artifact reads through `artifacts.py`. No network, model, DB, or credential access. | Stateless per run | In `review`, marks run `checks_failed` and publishes nothing; in live runs, earlier evidence and findings stay committed |
| **Active checks & `verify`** (`test`, `verify`, `run_check`) | Outbound HTTP only via `ScopedHttpClient` (or per-role clients); no DB handle; no direct cred reads | Per-run / per-replay | Evidence commits at capture time and findings per check, preserving captured work on crash or budget exhaustion; `verify` records `inconclusive` on transport/budget error without deleting findings |
| **Saved-run reviewer** (`partex chat <run-id>`, `partex_reviewer_agent`) | Model provider network only; read-only DB (`RunReader`); no target HTTP client, write tools, Monty mount, or creds | Session-scoped; conversation & history persisted in `<db>.clai2/` | Failed startup briefing prints a warning and still opens chat |
| **Live agent** (`partex agent <engagement>`, `partex_tester_agent`) | Model provider + scoped target HTTP via direct tools; `RunStore` writes via tools; `save_report` writes to `<db>.reports/<run_id>/`; receives operator credentials by name (`{{cred:NAME}}`) | Session-scoped (`created` until exit, then finalized); ephemeral Pax config dir | Tool errors return to the model and are audited; aborted sessions keep committed evidence and findings |
| **Monty `run_code` sandbox** (inside `partex agent`) | Zero OS authority (`os_access=None`: no network, shell, env, clock); read-only `/artifacts` mount for current run only; 11 read tools; no creds | Fresh per session; discarded on exit | Exceeding time (`10 s`), memory (`256 MiB`), or tool-call (`50`) limits aborts the snippet without mutating stored state |
| **Web search agent** (`--search-model`, `partex_search_agent`) | Provider-native search only (`WebSearch(local=None)`, no host socket); zero host tools, deps, DB, target client, or fs | Stateless one-shot per call (`20` calls/session cap) | Content-filter blocks return a short message and audit `content-filter`; refused or failed queries are audited and never saved to `web_research` |
| **Decision model** (`--decision-model`, `partex_decision_agent`) | Provider API only (bounded redacted excerpts); zero tools, deps, DB, target client, or fs | Stateless one-shot per call (`100` calls/session cap) | Never raises; returns a typed `DecisionResult` (`answered \| handoff \| refused \| timeout \| error`) |

## Deterministic checks and verification

Installed Python checks loaded through `partex.checks` entry points are trusted code; Markdown playbooks under `skills/` are inert guidance data and are never imported or executed.

- **Passive checks** return finding drafts from validated evidence, including verified reads of local artifacts. The engine validates evidence references and owns persistence.
- **Active checks and `verify`** receive `ScopedHttpClient` (or per-role clients when `role_aware`), never build their own HTTP stack, and never write to SQLite directly. Capture-time evidence commits and per-check finding commits preserve already paid-for work if a run crashes or exhausts its budget.
- **`verify`** replays a finding's recipe inside the scope snapshot recorded on its run and records `confirmed`, `not_reproduced`, or `inconclusive` without deleting the finding.

## Interactive terminal sessions (Pax)

`partex chat <run-id>` and `partex agent <engagement>` run over Pax with `CHAT_SETTINGS` (`model=None`, `code_mode=False`, `speculative_code_mode=False`, `session_namer=False`). Pax's workspace Code Mode, `coder`, and saved or drop-in user plugins stay disabled, and both commands enforce a per-prompt turn cap (`DEFAULT_REQUEST_LIMIT = 200`, overridable via `--request-limit`).

Both sessions register `partex_targets`, `partex_status` and `partex_research`. Pax handles `/targets`, `/status`, `/journey` and `/research` locally. Each interactive model request has a four-minute deadline, including streaming and retries.

- **Saved-run chat** opens SQLite read-only through `RunReader` and calls the eleven reviewer tools directly. Pax stores its settings and history beside the database in `<db>.clai2/`.
- **Live testing** adds `partex_scope` and `partex_plan_mode`, attaches `DetectLoops` and uses a temporary settings directory. The engine can run the initial target pass and check a search provider before Pax opens. During [Plan Mode](USAGE.md#plan-mode-and-startup-traffic), the tester blocks new target requests, downloads, checks, report writes and searches. Planning does not confer write permission.
- **Imported evidence** has its own passive run. Selecting `run='bundle'` reads those results without extending the filesystem mount. The shared `list_surface` read tool combines the scoped capture inventory with observed exchanges, OpenAPI operations, and coverage.

## Monty Code Mode (`run_code` in `partex agent`)

`partex_tester_agent` attaches `CodeMode` directly with `eager=True`, `mount=MountDir('/artifacts', <db>.artifacts/<run_id>, 'read-only')`, `os_access=None`, `max_tool_calls=50`, and resource limits of **10 seconds** and **256 MiB**.

- **Sandbox isolation:** `run_code` has no network, shell, environment variables, clock, or host filesystem access outside `/artifacts`. `import socket` and `import subprocess` fail, and writes to `/artifacts` raise `PermissionError`. Because only the current run's directory is mounted, downloads from earlier runs (potentially other targets) remain invisible.
- **Session lifetime:** Sandbox state starts fresh per session and is discarded on exit; snippet errors or resource-limit terminations never alter stored evidence or findings.
- **Packaging and host detection:** `pydantic-monty`, its client, and its worker runtime ship as exact-pinned PyPI wheels in `uv.lock` (Pax depends on `pydantic-monty` even when Code Mode is off). [scripts/check_greenfield.py](scripts/check_greenfield.py) verifies version resolution and worker startup in a fresh environment, and `partex sandboxes` probes Monty, Docker, Podman, and Linux `bubblewrap` via argument-list calls (`5 s` timeout, never a shell).

| Callable only inside `run_code` (Monty) | Direct agent tools only (outside Monty) |
| --- | --- |
| `list_runs`, `list_findings`, `get_finding`, `list_evidence`, `list_coverage`, `list_surface`, `lookup_evidence`, `list_research`, `lookup_research`, `list_reports`, `read_report` | `http_request`, `http_request_batch`, `download_asset`, `discover_js_assets`, `run_check`, `save_report`, and (when `--search-model` is set) `web_search` |

Naming a direct tool inside a `run_code` snippet raises a `NameError`, so scope checks, rate limits, request budgets, egress validation, write approvals, and audit rules always apply outside the sandbox.

## Operator approval and credentials

See [ARCHITECTURE.md#secrets](ARCHITECTURE.md#secrets) for capture-time redaction and `secret_fields` rules. At runtime:

- **Write approval (`WriteGate`):** For state-changing requests from the live agent's `http_request` tool, the operator can approve once, approve for the session, or deny. Session approval is keyed by method, scheme, host, port, and exact path.
- **In-memory credentials:** Credential values stay in memory only, seeded from engagement environment variable names or entered via `/cred set` or single-use `/cred otp`. The model sees only names and writes `{{cred:NAME}}`; `target.py` substitutes the value at send time.
- **Model visibility.** The live response can include [selected target-issued headers](ARCHITECTURE.md#secrets) that evidence readback redacts. Response bodies and raw files read from `/artifacts` can contain sensitive data.
- **Per-send credential approval:** Each `http_request` that uses credential placeholders requires separate approval, including requests that use safe methods.
- **Unattended sessions:** The approval gate denies requests that require approval when there is no interactive terminal.

## Isolated model roles

### Web search (`--search-model`)

Optional and off by default. Accepts `anthropic:`, `google:` (API key), `google-cloud:` (Vertex ADC), or `openai:` (Responses API), and never Pydantic AI Gateway.

- **Isolation:** Runs in a separate one-shot `partex_search_agent` with `WebSearch(local=None)` (provider-native search only—`partex` opens no host socket) and zero function tools, deps, DB handles, target clients, or filesystem access.
- **Provider controls:** Anthropic sets `anthropic_web_tools_allowed_callers=['direct']` and `max_uses=3` (disabling server-side code-execution dynamic filtering and preserving citations). OpenAI sets `openai_include_web_search_sources=True`.
- **Egress validation and bounds:** Queries are collapsed, capped at `200` characters, and refused before send if empty or containing registered secrets, `ev_`/`fn_` IDs, or URLs with embedded credentials or query strings. Sessions are capped at `20` calls, `20` sources per query, and `4,000` answer characters. Successful results persist to `web_research` and return framed in `<partex_untrusted_data>`.
- **Deadlines.** The startup search probe has a 60-second deadline. Ordinary search calls have a separate 90-second deadline.
- **Failure handling:** Provider content-filter blocks return a short message and audit `content-filter` without leaking provider response bodies. Refused or failed queries are audited but never saved to `web_research`.

### Decision model (`--decision-model` / `-D`)

Optional and off by default. Accepts `google-decisions:`, `openai-decisions:` (calibrated single-pass prefill), or degraded uncalibrated `anthropic:` via `NativeOutput` (`calibrated=False`, `top_p=None`, never faking `p=1.0`); never Gateway or Vertex ADC.

- **Isolation:** Runs in a stateless one-shot `partex_decision_agent` (`DecisionRunner` in `agent_adapter/decide.py`) with zero tools, deps, DB handles, target-client access, or filesystem mounts.
- **Framing and linting:** Inputs are secret-redacted, bounded (`4,000` characters default), and framed in `<partex_untrusted_data>` via `frame_decision_excerpt` alongside untrusted-data instructions. Write-time lint rejects empty, negated, date/time, and arithmetic predicates.
- **Limits and failure handling:** Enforces a per-call timeout (`10 s` default) and session call cap (`100` calls default), emits metadata-only spans by default (`include_content=False`), and carries the same egress class as the analyst (bounded redacted evidence excerpts sent to the configured provider). Calls never raise on failure—they always return a typed `DecisionResult` (`answered | handoff | refused | timeout | error`).

## Planned and deferred

None of the items below are built on `main`.

- **Reviewer Code Mode (`partex chat`).** Intended design attaches `CodeMode(tools=['list_findings', 'get_finding', 'lookup_evidence'], eager=True, mount=None, os_access=None)` directly to `partex_reviewer_agent` (keeping Pax's workspace Code Mode off) so generated Python can group findings, compare headers, and correlate records. Host tools enforce the current run ID and redact results before returning them; the sandbox gets no filesystem mounts, credentials, shell, network access, or store handles. State starts fresh per review invocation, may live across turns within that invocation, and is discarded on exit (even if conversation history is retained) or after a terminal time or memory limit; turn cancellation cancels pending work, and retrying never alters stored evidence or findings.
- **Speculative reads (depends on Reviewer Code Mode).** Opt-in only. Eager Code Mode runs complete statements as they stream; speculation starts independent reads whose IDs are already known while dependent reads wait. Attaching `CodeMode(..., speculate=['list_findings', 'get_finding', 'lookup_evidence'])` directly on `partex_reviewer_agent` avoids Pax's stock `SpeculativeExecution` allowlist (`SPECULATIVE_TOOLS`, which hardcodes `FileSystem`, `PaxDocs`, and `ClaiDocs` and overrides `read_only` metadata) without modifying Pax. Speculative calls count against concurrency and tool-call limits from launch (including discarded calls), and unused work is cancelled where possible. Enable by default only if offline fixture benchmarks comparing direct calls, eager Code Mode, and eager + speculation (answer accuracy, latency, calls started/reused/discarded, redaction, run isolation, cancellation) show the latency gain justifies the added work.
- **Browser capture harness (M7).** Evidence producer and active probe surface only, never a check runtime (deterministic checks and `verify` keep `ScopedHttpClient`). Primary mode attaches over CDP to an operator-launched Chromium so `partex` manages no browser binaries and never touches operator credentials (the browser holds the session); managed Chromium is used only for credential-free mock-stub discovery and localhost CI fixtures. Scope is enforced at the automation-layer route hook (out-of-scope navigations and requests aborted before send and recorded on the run), sharing the engagement's `max_rps` / `max_requests` budgets. Browser contexts map 1:1 to `engagement.roles` with isolated storage state discarded at session end. Every exchange commits at capture time (`capture:browser:<seq>`), so crashes or cancellations leave committed evidence readable. `Cookie` and `Authorization` headers are blanket-marked `secret_fields`; `Set-Cookie` is marked value-only so cookie attributes stay visible to policy checks and redacted round-trips. Harness commands pin anyio's `asyncio` backend and fail loudly on `trio`. See [PLAN.md](PLAN.md) §13.6 and [DEPS.md](DEPS.md).
- **Full Python and native tools (deferred).** Defer a second runtime until an offline analysis task needs packages or binaries unavailable in Monty. Evaluate a local microVM (such as BoxLite or Smol) with networking disabled, a copy of required inputs, no host credentials, and a disposable guest, treating outputs as untrusted data (a full Python kernel under the host user's account carries that user's authority).
