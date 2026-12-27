# `agent_adapter` implementation summary

Optional interactive AI and terminal layer (`partex chat` and `partex agent`), and the only package in `partex` that imports `pydantic_ai_pax`.

See [../IMPL.md](../IMPL.md) for the package overview, [RUNTIME.md](../../../RUNTIME.md) for execution isolation and limits, [PYDANTIC.md](../../../PYDANTIC.md) for Pydantic AI / Pax / Monty wiring, and [ARCHITECTURE.md](../../../ARCHITECTURE.md) for system boundaries.

## Module map

| Area | Module | Key symbols & responsibility |
| --- | --- | --- |
| **Session orchestration** | [`__init__.py`](__init__.py) | `run_chat`, `run_agent`, `brief`, `CHAT_SETTINGS`, `DEFAULT_REQUEST_LIMIT`, isolated Pax `SettingsStore`, and plugin wiring |
| | [`auto.py`](auto.py), [`auto_instructions.md`](auto_instructions.md) | `run_auto`, `AutoRunResult`, `DEFAULT_AUTO_PROMPT`, `DEFAULT_AUTO_PLAN_PROMPT` — headless `agent.iter(...)` runner with `RepairToolArguments`, `WrapUpAtLimits`, `WriteGate(ask=None)`, and `--auto --plan` |
| **Agents & tools** | [`reviewer.py`](reviewer.py) | `partex_reviewer_agent`, `build_reviewer_agent`, `BRIEFING_PROMPT` — read-only saved-run reviewer over `RunReader` |
| | [`tester.py`](tester.py), [`tester_instructions.md`](tester_instructions.md) | `partex_tester_agent`, `build_tester_agent`, `TesterDeps`, direct tools (`http_request`, `http_request_batch`, `download_asset`, `discover_js_assets`, `run_check`, `save_report`, optional `web_search`), `DetectLoops`, and Monty `CodeMode` over `CODE_MODE_TOOLS` + read-only `/artifacts` |
| | [`tools.py`](tools.py) | `ReviewDeps`, `frame_untrusted`, `UNTRUSTED_TAG`, and the 11 run-scoped redacted read tools in `REVIEWER_TOOLS` (including `list_surface`) |
| | [`skills.py`](skills.py) | `skill_capabilities`, `usable_skills` — wraps inert `skills/` Markdown as deferred `Capability` playbooks loaded via `load_capability` |
| | [`usage.py`](usage.py) | `UsageRecordingModel` — `WrapperModel` persisting per-role token and call totals on `runs` |
| **Operator controls & approvals** | [`approval.py`](approval.py) | `WriteGate`, `WriteAction`, `Decision`, `terminal_asker` — Pax's inline `TerminalAnswerer` picker for HTTP approvals in the live agent |
| | [`scope_plugin.py`](scope_plugin.py) | `ScopePlugin`, `ScopeControl` — operator-only `/scope`, `/method`, `/budget`, `/cred`, `/report`, and `/secrets` slash commands with staged confirm/cancel flows |
| | [`cred_command.py`](cred_command.py) | `handle_cred` — hidden-prompt `/cred` handler keeping credential values in memory only |
| | [`targets_plugin.py`](targets_plugin.py) | `TargetsPlugin`, `TargetsControl` — operator-only `/targets` command and Pax status bar segment |
| | [`status_plugin.py`](status_plugin.py) | `StatusPlugin`, `StatusControl` — operator-only `/status` and `/journey` commands |
| | [`research_plugin.py`](research_plugin.py) | `ResearchPlugin`, `ResearchControl` — operator-only `/research` view of saved `web_research` answers, sources, failures, and citing reports |
| | [`initial_prompt.py`](initial_prompt.py) | `InitialPromptPlugin`, `InitialPromptControl`, `validate_initial_prompt`, `load_prompt_file`, `resolve_initial_prompt` — operator-only CLI `-p`/`--prompt` and `--prompt-file` auto-submit on startup |
| **Isolated one-shot model roles** | [`search.py`](search.py) | `partex_search_agent`, `build_search_agent`, `WebSearcher`, `validate_search_query`, `extract_sources` — native-only `WebSearch(local=None)`, egress validation, 20-call/session and 20-source caps, `web_research` persistence |
| | [`decide.py`](decide.py) | `partex_decision_agent`, `DecisionRunner`, `ChoiceSpec`, `DecisionResult`, `frame_decision_excerpt`, `assert_decision_question` — stateless closed-set classifier with timeout/cap, metadata-only spans, predicate lint, and non-raising typed outcomes |

## Agent-layer invariants

- **Pax isolation:** `CHAT_SETTINGS` forces `model=None`, `code_mode=False`, `speculative_code_mode=False`, and `session_namer=False`; private settings stores keep user or drop-in Pax plugins and `coder` unloaded.
- **Operator-only authority:** Slash commands live in Pax plugins and never reach the model. For the live agent's `http_request` tool, `WriteGate` handles state-changing requests and requires separate approval each time a request uses a credential placeholder. The gate denies requests that require approval in non-TTY sessions.
- **Cache-stable prompt:** the tester's `session_context` instructions stay fixed for the session. What the operator can change (scope, method policy, credential names) is the `engagement_policy` state, recorded in history only when it changes; spent counters and the request ceiling are a request-scoped reminder. A newly registered credential is scrubbed from the displayed target URL, seed preview, and past policy statements and diffs. Redaction can invalidate cached history.
- **Monty tool partition:** Inside `partex agent`, `CodeMode` wraps only the 11 pure read tools (`CODE_MODE_TOOLS`) with `os_access=None`, `10 s` / `256 MiB` / `50`-call limits, and a read-only `/artifacts` mount for the current run. Every target-reaching or writing tool stays a direct call outside Monty.
- **Imported bundle run:** an authorized `agent --bundle` session first runs every installed passive check over the bundle as its own passive run (no traffic). `ReviewDeps.bundle_run_id` makes it readable as `run='bundle'`, with registered engagement credentials scrubbed from what is returned; briefing and session instructions carry its counts.
- **Untrusted framing & role isolation:** All evidence, research, and report tool results return inside `<partex_untrusted_data>`. `partex_search_agent` and `partex_decision_agent` run one-shot with `deps_type=None` and zero host tools, DB handles, target clients, or filesystem access.
