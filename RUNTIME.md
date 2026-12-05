# Partex runtime decisions

[PLAN.md](PLAN.md) owns milestone sequencing and validation gates. This document defines what
each execution environment can access, how long its state lives, and how failures are handled.

## Deterministic passive checks

Run installed Python checks through the passive engine. Check packages are trusted code.
Checks receive validated evidence and return findings candidates. The engine validates
evidence references and owns persistence. Markdown skills remain guidance. The passive
pipeline can complete without model calls or a model-code runtime.

## M5 read-only reviewer and live agent

`partex chat <run-id>` (read-only reviewer) and `partex agent <engagement>` (live session) are implemented over Pax.
Both load only partex's own operator plugins, from a settings store of their own, with Pax's `run.code_mode` and
`run.speculative_code_mode` off: `/targets` in both, and in `agent` also `/scope`, `/method`, `/budget`, `/cred`,
`/report` and `/secrets`. Slash commands never reach the model. Host sandbox detection (`partex sandboxes`, #84) and
live-session Monty Code Mode (#83, below) are implemented.

**Reviewer Code Mode (planned, not built).** The reviewer calls its read tools directly today. The intended design
attaches `CodeMode(tools=['list_findings', 'get_finding', 'lookup_evidence'], eager=True, ..., mount=None,
os_access=None)` directly to `partex_reviewer_agent`, so generated Python can group findings, compare captured headers
and correlate records. Host tools enforce the current run ID and redact results before returning them to the snippet.
The sandbox gets no filesystem mounts, credentials, shell, network access or store handles.

**Live session (`partex agent`, #83).** `partex_tester_agent` carries `CodeMode(tools=[...read tools...],
eager=True, mount=MountDir('/artifacts', <db>.artifacts/<run_id>, 'read-only'), os_access=None,
max_tool_calls=50, resource_limits=...)`, with limits of 10 seconds and 256 MiB. The model gets one `run_code` tool whose Python runs in Monty
with no network, shell, env, clock, or filesystem beyond the read-only `/artifacts` mount; `import socket`
and `import subprocess` fail and a write to the mount raises `PermissionError`. Only the pure read tools
(`list_runs`, `list_findings`, `get_finding`, `list_evidence`, `list_coverage`, `lookup_evidence`, `list_research`,
`lookup_research`, `list_reports`, `read_report`) are wrapped, so they are callable *only* from `run_code`.
`http_request`, `http_request_batch`, `download_asset`, `discover_js_assets`, `run_check`, `save_report`, and
(when `--search-model` is set) `web_search` stay direct tool calls: scope, rate limit, budget, egress rules, and
audit apply exactly as before, and a snippet that names one gets an undefined-name error. When `--search-model` is
configured (`anthropic:`, `google:` API key, `google-cloud:` ADC, or `openai:`; never Gateway), `web_search` runs in a
separate one-shot agent with `WebSearch(local=None)` (provider-native search only — partex opens no host socket)
and zero function tools, deps, or filesystem/DB access. On Anthropic it sends `allowed_callers=['direct']`, so the
model calls search itself and never from a server-side code-execution sandbox (which would also drop source
citations). On OpenAI it uses the Responses API and asks for each search's source URLs
(`openai_include_web_search_sources`). A search blocked by the provider's content filter fails with a short message
and is audited as `content-filter`. Downloads are stored per run (`<db>.artifacts/<run_id>/`) and only the
current run's directory is mounted, so earlier runs' files (possibly from other targets) stay invisible. Wrapped calls still write their `tool_calls` audit rows. Pax's
`run.code_mode` stays off and `coder` stays unloaded. State is fresh per session.

**Approval and credentials (#65, #183).** A state-changing request waits for the operator's answer in the terminal.
Credential values are held in memory only, seeded from the engagement's variables or typed with `/cred set`. The model
sees names and writes `{{cred:NAME}}`; `target.py` substitutes the value at send time. Every request that sends a
credential needs its own approval, safe methods included, with no approve-for-session. With no terminal to ask,
anything that needs approval is denied and nothing is sent.

**Decision model (`--decision-model` / `-D`, #256).** Optional and off by default (`google-decisions:`,
`openai-decisions:`, or degraded uncalibrated `anthropic:` via `NativeOutput`; never Gateway or
Vertex ADC). Each decision call runs in a stateless, one-shot `partex_decision_agent`
(`DecisionRunner` in `agent_adapter/decide.py`) with zero tools, deps, DB handles, target-client
access, or filesystem mounts. Inputs are bounded, secret-redacted, and framed in
`<partex_untrusted_data>` via `frame_decision_excerpt` alongside explicit untrusted-data
instructions. Calls enforce per-call timeouts and a session cap, return a typed `DecisionResult`
(`answered | handoff | refused | timeout | error`, with `calibrated=False` and `top_p=None` for
uncalibrated `anthropic:`, never faking `p=1.0`) without raising on failure, emit metadata-only
spans by default (`include_content=False`, #238), and carry the same egress class as the analyst
(bounded redacted evidence excerpts sent to the configured provider).

Start with fresh sandbox state for each review invocation. State may live across turns within
that invocation and is discarded on exit, including when conversation history is retained.
Enforce time, memory, output, and tool-call limits. Cancel pending work when a turn is
cancelled, and discard the sandbox session after a terminal time or memory limit. The
operator can retry the review without changing stored evidence or findings.

## M5 speculative reads

Not built yet; it depends on reviewer Code Mode. Keep speculation opt-in. Eager Code Mode runs complete statements as they stream. Speculation
can start independent reads before execution reaches their statement. Two lookups whose IDs
are already known are candidates. A lookup that needs an ID from an earlier result must wait.

Pax's stock `SpeculativeExecution` allowlist hardcodes `FileSystem`, `PaxDocs`, and the legacy `ClaiDocs` tools (`SPECULATIVE_TOOLS`) and overrides `read_only` metadata. Attaching `CodeMode(..., speculate=['list_findings', 'get_finding', 'lookup_evidence'])` directly on `partex_reviewer_agent` restricts speculation to the reviewer's run-scoped reads without modifying Pax, and counts speculative calls against concurrency and tool-call limits from launch, including calls that are discarded. Cancel unused work where possible.

Compare direct calls, eager Code Mode, and eager Code Mode with speculation on the same
offline fixtures. Record answer accuracy, time to answer, and calls started, reused, or
discarded. Verify redaction, run isolation, and cancellation in each mode. Consider enabling
speculation by default only if the observed latency improvement justifies the added work.

## M7 browser capture harness

Not built yet. The harness is an evidence producer and an active probe surface, never a check runtime:
deterministic checks and the verification runner keep the scoped client. Primary mode
attaches over CDP to an operator-launched Chromium, so partex never manages browser binaries
or touches the operator's credentials — the browser holds the session. Managed Chromium is
used only for the credential-free mock-stub discovery mode and CI fixtures against localhost.

Scope is enforced at the automation-layer route hook, not prompts: out-of-scope navigations
and requests are aborted before send and recorded on the run, and harness requests share
the engagement's `max_rps` / `max_requests` budgets. Browser contexts map one-to-one onto
`engagement.roles` with isolated storage state, discarded at session end. Every exchange
commits at capture time (source `capture:browser:<seq>`), so a browser crash or cancelled
session leaves all committed evidence readable; `Cookie`/`Authorization` headers from
browser captures are blanket-marked `secret_fields`, and `Set-Cookie` is marked value-only
so cookie attributes stay visible to policy checks and redacted round-trips; both are
redacted at the export and model-facing boundaries like any other secret. Commands that
touch the harness pin anyio's
asyncio backend (Playwright's async API is asyncio-native) and fail loudly on trio. The
M7 gate is [PLAN.md](PLAN.md) §13.6; engine options and the raw-CDP fallback are recorded
in [DEPS.md](DEPS.md).

## Full Python and native tools

Defer a second runtime until an offline analysis task needs packages or binaries unavailable
in Monty. Evaluate a local microVM such as BoxLite or Smol with networking disabled, a copy
of the required inputs, no host credentials, and a disposable guest. Treat outputs as
untrusted data. A full Python kernel under the host user's account has that user's authority.

## M0 local dependencies

Pax depends on `pydantic-monty` even when Code Mode is disabled. Install the metapackage, client,
and worker runtime as the locked PyPI wheels (exact-pinned together). Verify version resolution
and worker startup in a fresh environment, as `scripts/check_greenfield.py` does.
