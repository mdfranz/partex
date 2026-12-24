# Partex agent work on acer-cr516g

The local AgentsView archive contains **33 attributable non-merge commits** and 9 merge commits, all in **partex**.
Thirteen are fixes or hardening, ten documentation, five features, three dependencies or tooling, and two refactors.
The types are a hand classification.

## Archive coverage

The December 5, 2026 snapshot contains 21 partex session records dating back to November 18: 10 main sessions and
11 Claude Code subagents. Claude Code has 5 main sessions, Antigravity CLI 3 and Codex 2. The Claude Code and Codex
session files on disk match the archive; Antigravity was not checked against its own files. The session that wrote
this summary was still running.

Of the 33 commits, **29 were reachable from `main`** and 4 are in the open [PR #350](https://github.com/mdfranz/partex/pull/350).
The 29 are about 10% of the non-merge commits added to `main` since November 18.

| Agent | Commits | Merge commits | Output tokens |
| --- | --- | --- | --- |
| Claude Code | 23 | 8 | about 520k |
| Antigravity CLI | 8 | 1 | about 183k |
| Codex | 2 | 0 | about 28k |

## What agents shipped or submitted for review

| Commit date (UTC) | Agent | Workstream | Change | Commit IDs | PR |
| --- | --- | --- | --- | --- | --- |
| Nov 18 | Claude Code | Dependencies | Resolved Pydantic packages from PyPI, relocked, and added an SSH agent check script. | `5d7f71d`, `8911896`, `7263b4d` | [#14](https://github.com/mdfranz/partex/pull/14) |
| Nov 19 | Antigravity CLI | JavaScript analysis, #69 | Added full JavaScript download and a tree-sitter analysis check; preferred IPv4 in the resolver. | `af210b5`, `82e6c3f` | [#75](https://github.com/mdfranz/partex/pull/75) |
| Nov 20 | Antigravity CLI | Sandboxes, #84 | Added the `sandboxes` subcommand and listed sandboxes in `partex.sh`. | `40ba454`, `5e58193` | [#85](https://github.com/mdfranz/partex/pull/85) |
| Nov 20 | Antigravity CLI | Documentation lineage | Moved historical documents to `docs/lineage/` and refreshed plan and status. | `2f00f4b` | [#93](https://github.com/mdfranz/partex/pull/93) |
| Nov 20 | Claude Code | Code Mode, #83 | Added `run_code` to the live session and limited its mount to the current run's artifacts. | `4284586`, `5f965d3` | [#98](https://github.com/mdfranz/partex/pull/98) |
| Nov 29-30 | Claude Code | Follow-up fixes | One commit on each PR: date lint, resume write authority, JavaScript coverage hook, privacy signals, HAR import, telemetry scrubbing, credential scan. | `244400a`, `1cc8a61`, `fb9e537`, `a46a48f`, `4f2ca1c`, `61e732a`, `5b40ba5` | [#285](https://github.com/mdfranz/partex/pull/285), [#254](https://github.com/mdfranz/partex/pull/254), [#286](https://github.com/mdfranz/partex/pull/286), [#287](https://github.com/mdfranz/partex/pull/287), [#289](https://github.com/mdfranz/partex/pull/289), [#290](https://github.com/mdfranz/partex/pull/290), [#307](https://github.com/mdfranz/partex/pull/307) |
| Nov 30 | Codex, Claude Code | Artifact reads, #312 | Shared one verified artifact reader, then refused non-regular and oversized files. | `172c288`, `74f79cd` | [#313](https://github.com/mdfranz/partex/pull/313) |
| Dec 5 | Claude Code | Budget display, #319 | Made `/budget` counts and previews clearer and refused `-0`. | `f445d60` | [#327](https://github.com/mdfranz/partex/pull/327) |
| Dec 5 | Claude Code, Antigravity CLI, Codex | Documentation review | Added `ARCHITECTURE.md`, `TEST.md` and `IMPL.md` files, and revised `RUNTIME.md`, `PLAN.md` and `PYDANTIC.md`. | `8dec763`, `d1c3745`, `1b46c29`, `db37879`, `3300381`, `976b77f`, `82c4b8e`, `b36c16e`, `6e5f590` | [#343](https://github.com/mdfranz/partex/pull/343) |
| Dec 5 | Claude Code | Search and telemetry | Capped search output, added session telemetry and search cost, moved tester instructions to Markdown, and added a startup search check. | `87761d5`, `47aa358`, `c0d7900`, `74e991c` | [#350](https://github.com/mdfranz/partex/pull/350) |

By lines changed (added plus removed, without `uv.lock`): documentation 1,370; tests and fixtures 1,302; checks 765;
core engine, CLI, network and storage 512; agent adapter 439; scripts, CI and dependencies 324; skills 92.

Claude Code also filed issues, reviewed PRs, resolved merge conflicts and debugged live runs. Codex watched
repository activity and reviewed refactoring options and a PR.

## Files changed by agent

Paths are relative to the repository. Each row lists the files touched by the attributed commits.

| Agent | Workstream | Files |
| --- | --- | --- |
| Claude Code | Dependencies (#14) | `.github/workflows/ci.yml`, `CLAUDE.md`, `DEPS.md`, `PLAN.md`, `README.md`, `RUNTIME.md`, `pyproject.toml`, `scripts/check-ssh-agent.sh`, `scripts/check_greenfield.py`, `uv.lock` |
| Antigravity CLI | JavaScript analysis (#69) | `DEPS.md`, `PLAN.md`, `fixtures/js/sample.js`, `pyproject.toml`, `skills/js-analysis/SKILL.md`, `skills/js-analysis/reference/analysis-rules.md`, `src/partex/agent_adapter/tester.py`, `src/partex/agent_adapter/tools.py`, `src/partex/checks/builtin.py`, `src/partex/checks/js_analysis.py`, `src/partex/engine.py`, `src/partex/ids.py`, `src/partex/models.py`, `src/partex/storage.py`, `src/partex/target.py`, `tests/test_cli.py`, `tests/test_js_analysis.py`, `tests/test_target.py`, `uv.lock` |
| Antigravity CLI | Sandboxes subcommand (#84) | `partex.sh`, `src/partex/cli.py` |
| Antigravity CLI | Documentation lineage | `ARCHITECTURE.md`, `DEPS.md`, `PARTX_SKILL_PLAN.md`, `PLAN.md`, `README.md`, `RUNTIME.md`, `SKILLS.md`, `SOURCES.md`, `docs/lineage/ARCHITECTURE.md`, `docs/lineage/SKILLS.md`, `docs/lineage/SOURCES.md`, `docs/skills/README.md` |
| Claude Code | Code Mode, `run_code` (#83) | `PLAN.md`, `README.md`, `RUNTIME.md`, `src/partex/agent_adapter/__init__.py`, `src/partex/agent_adapter/tester.py`, `src/partex/checks/js_analysis.py`, `src/partex/engine.py`, `src/partex/storage.py`, `tests/test_agent_tester.py`, `tests/test_js_analysis.py` |
| Claude Code | Decision date lint (#282) | `src/partex/agent_adapter/decide.py`, `tests/test_decide.py` |
| Claude Code | Resume write authority (#253) | `README.md`, `partex.sh`, `scripts/list_runs.py`, `scripts/resume_engagement.py`, `tests/test_partex_sh.py` |
| Claude Code | JavaScript coverage hook (#272) | `src/partex/checks/js_analysis.py`, `tests/test_js_analysis.py` |
| Claude Code | Privacy signals (#227) | `src/partex/checks/js_analysis.py`, `src/partex/checks/privacy_signals.py`, `tests/test_check_privacy_signals.py` |
| Claude Code | HAR import (#239) | `src/partex/cli.py`, `src/partex/har_io.py`, `tests/test_har_io.py` |
| Claude Code | Telemetry path scrubbing (#269) | `PLAN.md`, `PYDANTIC.md`, `src/partex/target.py`, `src/partex/telemetry.py`, `tests/test_target.py`, `tests/test_telemetry.py` |
| Claude Code | HAR credential scan and method policy (#294, #306) | `partex.sh`, `src/partex/agent_adapter/scope_plugin.py`, `src/partex/agent_adapter/tester.py`, `src/partex/engine.py`, `src/partex/har_io.py`, `src/partex/target.py`, `tests/test_agent_tester.py`, `tests/test_har_io.py`, `tests/test_partex_sh.py` |
| Codex | Shared artifact reader (#312) | `src/partex/artifacts.py`, `src/partex/checks/js_analysis.py`, `src/partex/checks/privacy_signals.py`, `tests/test_js_analysis.py` |
| Claude Code | Artifact read refusals (#312) | `src/partex/artifacts.py`, `tests/test_artifacts.py` |
| Claude Code | Budget display (#319) | `PLAN.md`, `USAGE.md`, `src/partex/agent_adapter/scope_plugin.py`, `src/partex/agent_adapter/tester.py`, `src/partex/engine.py`, `src/partex/target.py`, `tests/test_agent_tester.py` |
| Claude Code | Documentation review | `ARCHITECTURE.md`, `PLAN.md`, `README.md`, `RUNTIME.md`, `USAGE.md`, `docs/skills/PLAN.md`, `docs/skills/README.md`, `docs/skills/privacy-review.md`, `skills/login-flow-discovery/SKILL.md` |
| Antigravity CLI | Documentation review | `PYDANTIC.md`, `README.md`, `RUNTIME.md`, `TEST.md`, `src/partex/IMPL.md`, `src/partex/agent_adapter/IMPL.md`, `src/partex/checks/IMPL.md` |
| Codex | Documentation review | `ARCHITECTURE.md`, `PYDANTIC.md`, `RUNTIME.md`, `TEST.md`, `src/partex/IMPL.md`, `src/partex/agent_adapter/IMPL.md`, `src/partex/checks/IMPL.md` |
| Claude Code | Search and telemetry (PR #350) | `PLAN.md`, `PYDANTIC.md`, `src/partex/agent_adapter/IMPL.md`, `src/partex/agent_adapter/__init__.py`, `src/partex/agent_adapter/search.py`, `src/partex/agent_adapter/tester.py`, `src/partex/agent_adapter/tester_instructions.md`, `src/partex/cli.py`, `src/partex/engine.py`, `src/partex/telemetry.py`, `tests/test_agent_search.py`, `tests/test_telemetry.py` |

## Agent refusals

**Development agents:** I found no safety refusal. Claude Code's recorded stop reasons were only `tool_use` and
`end_turn`, Codex recorded no error or refusal events, and nothing was found in Antigravity replies or logs.
Antigravity tool results are not stored, so that evidence is weaker. A quietly narrowed answer would not be detected.

**partex runtime, separate from development:** the local logs for December 5 hold 21 search spans. Fifteen succeeded,
3 failed on a wrong model ID, and 3 were blocked by the search model: one by Gemini (`content_filter`) and two by
Claude Sonnet 5.5 (`refusal`). partex audits all three as `content-filter`.

## Limits

- Commits are attributed when their subject appears in a git command an agent ran on this host (merge commits by
  time), restricted to this host's UTC offset. This is a lower bound: rewritten commits are missed.
- AgentsView stores no Antigravity tool results and records many of its tool calls twice, so tool failure, retry and
  health figures are not comparable across agents.

## Sessions behind the commit inventory

IDs accepted by `agentsview session get`:

- Claude Code: `83d9f840-b454-49e8-b282-8749e9c12c90` (#14), `ad9496de-7242-4132-be4f-f8ada749239b` (#98),
  `b074817f-82bf-4241-9292-6ac2aee9eef2` (follow-ups, #313), `77e42caa-60a1-4501-b7d3-f48d04a79e4b` (#327, #343),
  `1215a7ea-74f7-41e6-8e41-4c0e61289e0e` (#350)
- Antigravity CLI: `antigravity-cli:863b221e-5101-460e-9714-6673fc4978eb` (#75, #85, #93),
  `antigravity-cli:afe3d8d3-702e-4222-b6e9-2b4621387fff` (#343)
- Codex: `codex:01a22529-6dd8-79f1-99b9-e3080803659a` (#313), `codex:01a245fd-d368-7e92-83c4-57848c2865a3` (#343)
