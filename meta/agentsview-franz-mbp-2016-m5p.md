# Partex agent work on `franz-mbp-2016-m5p`

**Generated:** 2026-12-05  
**Host:** `franz-mbp-2016-m5p`  
**Tooling:** `agentsview v0.50.0`  
**Window:** `2026-11-19T01:00Z` – `2026-12-05T19:50Z`

---

## 1. Archive coverage and summary

This host's AgentsView archive holds **35 `partex` session records** (34 interactive, 1 subagent) across 4 harnesses: `antigravity-cli` (8), `claude` (15), `codex` (5), `opencode` (7).

Matching the `git commit` commands each session ran (and AgentsView's own commit detection) to `git log` attributes **67 non-merge commits** to a session on this host; 65 are reachable from `origin/main` (22% of the 297 non-merge commits on `main`). The rest of `main` was written on other hosts or by agents without a session here; see the other `agentsview-<host>.md` reports.

## 2. Agent portfolio

| Agent | Sessions | Attributed commits | Lines (+/-, excl. lockfile) | Messages | Agent min | Output tokens | Cost | Models |
|---|---|---|---|---|---|---|---|---|
| `antigravity-cli` | 8 | 2 | +4,342 / -125 | 513 | 407 | 495,252 | $33.29 | `gemini-4-argon`, `gemini-4-carbon` |
| `claude` | 15 | 56 | +10,445 / -1,430 | 2,099 | 1,048 | 1,393,279 | $141.19 | `claude-opus-4-8`, `claude-opus-5-5`, `claude-sonnet-5`, `claude-sonnet-5-5` |
| `codex` | 5 | 4 | +744 / -148 | 443 | 219 | 143,074 | $9.69 | `gpt-6-luna`, `gpt-6.1-terra`, `gpt-6.2-sol` |
| `opencode` | 7 | 5 | +932 / -61 | 374 | 232 | 337,405 | $7.88 | `deepseek-pro-latest`, `glm-5.3`, `kimi-k3` |

Total estimated cost: **$192.06**. Costs are computed by AgentsView v0.50.0 from token counts. `deepseek-pro-latest` is a "latest" router alias that matches no row in AgentsView's price table, so its 106,585 output tokens are unpriced ($0.00 means unpriced, not free) and total spend is slightly understated. `glm-5.3` was priced through a close-name fallback (`zai/glm-5.3`), so its figure is approximate.

## 3. What agents shipped or submitted for review

Each row is one PR (or one unmerged branch) containing commits attributed to a session on this host. Model is the model of the message that ran `git commit`. Intent is a heuristic from file paths and PR/commit wording, not a hand classification.

| Date | Agent / model | Intent | PR | Change | Commits | Lines | Main areas |
|---|---|---|---|---|---|---|---|
| 2026-11-19 | `claude` claude-opus-5-5 | Feature | [#43](https://github.com/mdfranz/partex/pull/43) | Contracts: list-of-pair headers, finding subject, async ActiveCheck, PARTEX_ creds (#39) | `8dcc39b` | +856 / -489 | tests & fixtures, core engine, CLI, network & storage, checks |
| 2026-11-19 | `claude` claude-opus-5-5 | Feature | [#46](https://github.com/mdfranz/partex/pull/46) | CLI: review, runs, show, checks; exit codes, DB path, --logfire (#9) | `1f7224e` | +866 / -73 | scripts, CI & dependencies, core engine, CLI, network & storage, tests & fixtures |
| 2026-11-19 | `claude` claude-opus-5-5 | Feature | [#50](https://github.com/mdfranz/partex/pull/50) | partex chat <run-id>: read-only reviewer + gateway model routing (#49) | `f89a13f`, `db34114`, `5498289`, `4ea90f2` | +972 / -25 | agent adapter, tests & fixtures, core engine, CLI, network & storage |
| 2026-11-19 | `claude` claude-opus-5-5 | Fix / hardening | [#55](https://github.com/mdfranz/partex/pull/55) | Scope matching: segment boundaries, all path interpretations, refuse double encoding (#36) | `c3f2a77` | +216 / -15 | core engine, CLI, network & storage, tests & fixtures |
| 2026-11-19 | `claude` claude-opus-5-5 | Fix / hardening | [#56](https://github.com/mdfranz/partex/pull/56) | Target capture: cap response bodies, body notes, mark target-issued cookies secret (#37) | `b810254` | +291 / -25 | tests & fixtures, core engine, CLI, network & storage |
| 2026-11-19 | `claude` claude-opus-5-5; `claude` claude-opus-4-8 | Feature | [#57](https://github.com/mdfranz/partex/pull/57) | partex agent: iterative operator-directed probes from CLAI2 (GET-only first slice, #54) | `a7b8fe3`, `d63148f`, `f287868` | +1,203 / -42 | agent adapter, tests & fixtures, core engine, CLI, network & storage |
| 2026-11-19 | `claude` claude-opus-4-8 | Feature | [#62](https://github.com/mdfranz/partex/pull/62) | partex report: cross-run rollup (findings, model spend, tool audit) + llm_usage in show (# | `85b6f1c` | +465 / -3 | core engine, CLI, network & storage, tests & fixtures |
| 2026-11-19 | `claude` claude-sonnet-5-5 | Feature | [#63](https://github.com/mdfranz/partex/pull/63) | partex agent: iterative operator-directed probes (#54) | `f0ffc30`, `9bb4f35`, `d466064` | +225 / -39 | agent adapter, core engine, CLI, network & storage, tests & fixtures |
| 2026-11-19 | `claude` claude-sonnet-5-5 | Feature | [#66](https://github.com/mdfranz/partex/pull/66) | probe.sh: flags, authorization prompt, --resume | `40e0cf0` | +53 / -15 | core engine, CLI, network & storage |
| 2026-11-19 | `claude` claude-sonnet-5-5 | Feature | [#67](https://github.com/mdfranz/partex/pull/67) | Log spans to a local JSONL file by default (PLAN §11.1) | `6d53c29` | +206 / -15 | tests & fixtures, core engine, CLI, network & storage, documentation |
| 2026-11-19 | `claude` claude-sonnet-5-5 | Feature | [#68](https://github.com/mdfranz/partex/pull/68) | agent: operator-confirmed /scope add in a live session (#64) | `5301dd0` | +363 / -11 | core engine, CLI, network & storage, agent adapter, tests & fixtures |
| 2026-11-19 | `claude` claude-sonnet-5-5 | Refactor | [#70](https://github.com/mdfranz/partex/pull/70) | Rename probe.sh to partex.sh; add list command | `ab0a5d0`, `d59c754` | +51 / -9 | core engine, CLI, network & storage, scripts, CI & dependencies, tests & fixtures |
| 2026-11-19 | `claude` claude-sonnet-5-5 | Feature | [#75](https://github.com/mdfranz/partex/pull/75) | feat: full JS download and tree-sitter js-analysis check (#69) | `58ad1e6` | +257 / -33 | core engine, CLI, network & storage, agent adapter, checks |
| 2026-11-19 | `claude` claude-sonnet-5-5 | Fix / hardening | [#77](https://github.com/mdfranz/partex/pull/77) | Scope confirm: atomic persistence + hermetic test; partex.sh list from any directory (#72, | `fd02f3d`, `27ba712` | +153 / -19 | tests & fixtures, core engine, CLI, network & storage, scripts, CI & dependencies |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Feature | [#82](https://github.com/mdfranz/partex/pull/82) | Opt-in acceptance of invalid TLS certificates (--insecure), recorded on the run (#71) | `d673d8e`, `aedaa38` | +343 / -16 | core engine, CLI, network & storage, tests & fixtures, documentation |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Feature | [#85](https://github.com/mdfranz/partex/pull/85) | partex sandboxes: detect which sandboxes this host can run (#84) | `69f0543` | +160 / -0 | core engine, CLI, network & storage, tests & fixtures |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Tooling / deps | [#87](https://github.com/mdfranz/partex/pull/87) | CI: run on Linux x86_64 and macOS; fix macOS socket-path test (#86) | `b615ae1` | +14 / -3 | scripts, CI & dependencies, tests & fixtures |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Feature | [#89](https://github.com/mdfranz/partex/pull/89) | agent: operator-only /report and /secrets exports (#88) | `ad510dc` | +381 / -6 | documentation, core engine, CLI, network & storage, scripts, CI & dependencies |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Feature | [#90](https://github.com/mdfranz/partex/pull/90) | Live runs: run passive checks over captured evidence (#51) | `e93e294` | +244 / -25 | core engine, CLI, network & storage, tests & fixtures, documentation |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Feature | [#94](https://github.com/mdfranz/partex/pull/94) | version-disclosure: detect catch-all routes; record error pages as not exercised (#53) | `6338ff1` | +330 / -5 | tests & fixtures, agent adapter, core engine, CLI, network & storage |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Fix / hardening | [#97](https://github.com/mdfranz/partex/pull/97) | Fix /report crashing on coverage entries (#96) | `98dcb88` | +37 / -1 | core engine, CLI, network & storage, tests & fixtures |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Feature | [#99](https://github.com/mdfranz/partex/pull/99) | Agents: offer skills as deferred capabilities (#59) | `fabe88a` | +281 / -7 | agent adapter, tests & fixtures, documentation |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Feature | [#105](https://github.com/mdfranz/partex/pull/105) | agent: add Monty run_code guidance to the tester prompt (#103) | `fee30a8` | +50 / -2 | agent adapter, tests & fixtures |
| 2026-11-20 | `claude` claude-sonnet-5-5 | Feature | [#106](https://github.com/mdfranz/partex/pull/106) | agent: save_report host tool + turn off CLAI2 session namer (#104, #102) | `37953cb` | +173 / -9 | agent adapter, core engine, CLI, network & storage, tests & fixtures |
| 2026-11-21 | `opencode` kimi-k3 | Docs | [#120](https://github.com/mdfranz/partex/pull/120) | PLAN: engagement method policy, write budget, and shared approval primitive | `bc77088` | +57 / -5 | documentation |
| 2026-11-21 | `claude` claude-sonnet-5-5 | Feature | [#122](https://github.com/mdfranz/partex/pull/122) | scope: authorized-URLs file (exact URL allowlist) | `8def11b`, `a1f0aaa`, `7ead7eb`, `5a64bca`, `cf5132f` | +596 / -47 | core engine, CLI, network & storage, tests & fixtures, documentation |
| 2026-11-21 | `claude` claude-opus-5-5 | Feature | [#142](https://github.com/mdfranz/partex/pull/142) | storage/agent: persist web_search research in SQLite (web_research, schema v3) | `0e9b0c9` | +607 / -49 | agent adapter, core engine, CLI, network & storage, tests & fixtures |
| 2026-11-21 | `codex` gpt-6.2-sol | Feature | [#148](https://github.com/mdfranz/partex/pull/148) | Use a shared Partex state directory | `46dda27`, `7a6d5fc` | +292 / -64 | tests & fixtures, core engine, CLI, network & storage, documentation |
| 2026-11-21 | `claude` claude-opus-5-5 | Fix / hardening | [#149](https://github.com/mdfranz/partex/pull/149) | header-security URL cap (#140); neutralize terminal controls in partex reports (#141) | `36e823f` | +79 / -3 | tests & fixtures, checks, core engine, CLI, network & storage |
| 2026-11-21 | `antigravity-cli` gemini-4-carbon | Feature | [#151](https://github.com/mdfranz/partex/pull/151) | S1: api-inventory — OpenAPI subset resolver and api-contract-conformance check | `8b2f608` | +3,702 / -106 | tests & fixtures, documentation, core engine, CLI, network & storage |
| 2026-11-21 | `opencode` deepseek-pro-latest | Docs | [#163](https://github.com/mdfranz/partex/pull/163) | PLAN §15: reconcile M3/M5 milestone status with landed work | `6ac1928` | +3 / -3 | documentation |
| 2026-11-21 | `antigravity-cli` gemini-4-carbon | Feature | [#164](https://github.com/mdfranz/partex/pull/164) | api-inventory: register live-captured OpenAPI specs as ConfigEvidence (#155) | `7952043` | +640 / -19 | core engine, CLI, network & storage, tests & fixtures, skills |
| 2026-11-21 | `codex` gpt-6.2-sol | Feature | [#168](https://github.com/mdfranz/partex/pull/168) | Trace scoped target requests with the run ID | `00da037` | +216 / -84 | scripts, CI & dependencies, core engine, CLI, network & storage, tests & fixtures |
| 2026-11-22 | `opencode` glm-5.3; `opencode` deepseek-pro-latest | Feature | [#169](https://github.com/mdfranz/partex/pull/169) | authz-boundary: BOLA/IDOR/BFLA role-pair probing (S2) | `714c47f`, `eeb416d` | +869 / -53 | tests & fixtures, checks, core engine, CLI, network & storage |
| 2026-11-23 | `claude` claude-sonnet-5-5 | Feature | [#251](https://github.com/mdfranz/partex/pull/251) | Public-URL testing: unlimited requests, --logfire, turn limit, --thinking, loop nudges | `4a137ab`, `ed0169a`, `a54855a`, `a322198`, `97b154d`, `3c12cbc`, `3b9e1f0`, `22d0d66`, `4de819e` | +215 / -45 | core engine, CLI, network & storage, tests & fixtures, scripts, CI & dependencies |
| 2026-11-23 | `claude` claude-sonnet-5-5 | Mixed (unmerged) | — | commits on unmerged/other branches | `370d992`, `447f194` | +134 / -4 | agent adapter, tests & fixtures |
| 2026-11-24 | `claude` claude-sonnet-5-5 | Feature | [#254](https://github.com/mdfranz/partex/pull/254) | partex.sh: --resume continues testing; --read-only for chat only (#253) | `28baaba` | +142 / -13 | scripts, CI & dependencies, documentation, tests & fixtures |
| 2026-11-27 | `opencode` kimi-k3 | Tests / fixtures | [#266](https://github.com/mdfranz/partex/pull/266) | models: decision-model role (-D), pydantic-ai >=2.75 bump, decide runner, and eval fixture | `f2ab2b2` | +3 / -0 | tests & fixtures |
| 2026-11-27 | `codex` gpt-6.2-sol | Docs | [#283](https://github.com/mdfranz/partex/pull/283) | Document the evidence behind the operational architecture review | `f3f1762` | +236 / -0 | documentation |
| 2026-11-28 | `claude` claude-opus-5-5 | Fix / hardening | [#284](https://github.com/mdfranz/partex/pull/284) | approval: scrub engagement secrets from URLs in WriteAction display, audit rows, and appro | `79417d1` | +80 / -26 | agent adapter, tests & fixtures |
| 2026-12-04 | `claude` claude-opus-5-5 | Tooling / deps | [#318](https://github.com/mdfranz/partex/pull/318) | Migrate type checking from pyright to ty; upgrade locked deps | `b361ae0`, `2e87255` | +402 / -356 | tests & fixtures, agent adapter, core engine, CLI, network & storage |

### Per-commit attribution

One row per attributed commit, for joining across hosts. A commit with two rows had two sessions credited. `On main` is false for commits only on unmerged branches, or for a pre-rebase copy of a commit whose rebased copy is on main (matched by subject).

| Commit | Date (UTC) | Agent | Model | Session ID | PR | On main | Subject |
|---|---|---|---|---|---|---|---|
| `8dcc39b` | 2026-11-19 01:20 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #43 | yes | Contracts: list-of-pair headers, finding subject, async ActiveCheck, PARTEX_ cre |
| `1f7224e` | 2026-11-19 01:56 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #46 | yes | CLI: review, runs, show, checks; exit codes, DB path, --logfire (#9) |
| `f89a13f` | 2026-11-19 03:01 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #50 | yes | partex chat <run-id>: read-only reviewer over a saved run, gateway routing (#49) |
| `db34114` | 2026-11-19 03:09 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #50 | yes | partex chat: open with a briefing of the run (#49) |
| `5498289` | 2026-11-19 03:12 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #50 | yes | partex chat: pause on the briefing before CLAI2 takes the screen (#49) |
| `4ea90f2` | 2026-11-19 03:21 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #50 | yes | partex chat: list_evidence tool; pin CLAI2 settings (no Code Mode, agent's model |
| `c3f2a77` | 2026-11-19 03:35 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #55 | yes | Scope matching: segment boundaries, more path interpretations, refuse double enc |
| `b810254` | 2026-11-19 03:42 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #56 | yes | Target capture: cap response bodies, body notes, mark target-issued cookies secr |
| `a7b8fe3` | 2026-11-19 03:55 | `claude` | `claude-opus-5-5` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #57 | yes | partex agent: iterative operator-directed probes from CLAI2, GET-only first slic |
| `d63148f` | 2026-11-19 09:46 | `claude` | `claude-opus-4-8` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #57 | yes | partex agent/chat: instruct terse, answer-first replies (#54) |
| `f287868` | 2026-11-19 10:03 | `claude` | `claude-opus-4-8` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #57 | yes | partex agent: record llm_usage and audit read tools locally (#54) |
| `85b6f1c` | 2026-11-19 14:06 | `claude` | `claude-opus-4-8` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | #62 | yes | partex report: cross-run rollup + llm_usage in show (#61) |
| `f0ffc30` | 2026-11-19 16:53 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #63 | yes | Replace top-level allowlist with specific ignores; ignore local SQLite DBs; add  |
| `9bb4f35` | 2026-11-19 16:54 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #63 | yes | Update PLAN.md (#54) |
| `d466064` | 2026-11-19 17:50 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #63 | yes | Expose earlier same-target runs to agent/chat via list_runs; fix probe.sh on mac |
| `40e0cf0` | 2026-11-19 19:35 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #66 | yes | probe.sh: command-line flags, authorization prompt, --resume (latest run) |
| `6d53c29` | 2026-11-19 19:48 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #67 | yes | Log spans to a local JSONL file by default for live/model commands (PLAN §11.1) |
| `5301dd0` | 2026-11-19 20:37 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #68 | yes | agent: operator-confirmed /scope add in a live session (#64) |
| `ab0a5d0` | 2026-11-19 21:38 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #70 | yes | Rename probe.sh to partex.sh; add list command for saved runs |
| `d59c754` | 2026-11-19 21:44 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #70 | yes | partex.sh: no Gateway route or Gateway key for full model strings (openai:...) |
| `58ad1e6` | 2026-11-19 23:34 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #75 | yes | js-analysis: address review of #75 |
| `fd02f3d` | 2026-11-19 23:42 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #77 | yes | Scope confirm: persist snapshot and audit atomically, fix loopback test; partex. |
| `27ba712` | 2026-11-19 23:53 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #77 | yes | CLAUDE.md: allow bundling small unrelated issues in one PR |
| `d673d8e` | 2026-11-20 00:04 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #82 | yes | Opt-in acceptance of invalid TLS certificates (--insecure, tls.verify=false), re |
| `69f0543` | 2026-11-20 00:23 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #85 | yes | partex sandboxes: detect which sandboxes this host can run (#84) |
| `aedaa38` | 2026-11-20 00:26 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #82 | yes | Merge main; make the strict-TLS test message portable (macOS and Linux OpenSSL w |
| `b615ae1` | 2026-11-20 00:28 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #87 | yes | CI: run on Linux x86_64 and macOS; short path for the unix-socket test (#86) |
| `ad510dc` | 2026-11-20 00:53 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #89 | yes | agent: operator-only /report and /secrets exports (#88) |
| `e93e294` | 2026-11-20 02:05 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #90 | yes | Live runs: run passive checks over captured evidence in partex test and agent (# |
| `6338ff1` | 2026-11-20 02:49 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #94 | yes | version-disclosure: detect catch-all routes and record error pages as not exerci |
| `98dcb88` | 2026-11-20 02:50 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #97 | yes | Report: print coverage outcome and reason (was reading a nonexistent status fiel |
| `fabe88a` | 2026-11-20 03:31 | `claude` | `claude-sonnet-5-5` | `f53ee108-8348-4141-87d8-0a9a8389e258` | #99 | yes | Agents: offer skills as deferred capabilities (load_capability) (#59) |
| `fee30a8` | 2026-11-20 12:16 | `claude` | `claude-sonnet-5-5` | `f6455675-2b61-457e-836a-feb16e34f5bb` | #105 | yes | agent: add Monty run_code guidance to the tester prompt (#103) |
| `37953cb` | 2026-11-20 12:45 | `claude` | `claude-sonnet-5-5` | `f6455675-2b61-457e-836a-feb16e34f5bb` | #106 | yes | agent: save_report host tool; turn off CLAI2's session namer (#104, #102) |
| `bc77088` | 2026-11-21 16:23 | `opencode` | `kimi-k3` | `opencode:ses_e0119acdaffeFOwyI1Ce2w4AGf` | #120 | yes | PLAN: engagement method policy, write budget, shared approval primitive (#119) |
| `8def11b` | 2026-11-21 17:02 | `claude` | `claude-sonnet-5-5` | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | #122 | yes | scope: authorized-URLs file (exact URL allowlist) for test/agent and partex.sh ( |
| `a1f0aaa` | 2026-11-21 17:04 | `claude` | `claude-sonnet-5-5` | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | #122 | yes | partex.sh: -u makes <target-url> optional; resolve a relative URLs file before t |
| `7ead7eb` | 2026-11-21 17:09 | `claude` | `claude-sonnet-5-5` | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | #122 | yes | scope: URL list entries without a port cover 80 and 443 (#121) |
| `5a64bca` | 2026-11-21 17:14 | `claude` | `claude-sonnet-5-5` | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | #122 | yes | scope: typed denials, rule-specific advice, and /scope add <url> with a URL list |
| `cf5132f` | 2026-11-21 17:17 | `claude` | `claude-sonnet-5-5` | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | #122 | yes | scope: --recursive treats every URL in the URLs file as a path prefix (#121) |
| `0e9b0c9` | 2026-11-21 20:24 | `claude` | `claude-opus-5-5` | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | #142 | yes | storage/agent: persist web_search research in SQLite (web_research, schema v3) ( |
| `46dda27` | 2026-11-21 21:34 | `codex` | `gpt-6.2-sol` | `codex:01a1ffbc-0488-7773-8d3d-d14c7492c612` | #148 | yes | Use a shared Partex state directory |
| `36e823f` | 2026-11-21 21:35 | `claude` | `claude-opus-5-5` | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | #149 | yes | header-security: cap listed URLs per grouped finding (#140); partex reports: neu |
| `8b2f608` | 2026-11-21 22:02 | `antigravity-cli` | `gemini-4-carbon` | `antigravity-cli:847a9f76-0840-481f-8ae6-9c13766cc04c` | #151 | yes | S1: add OpenAPI subset resolver, api-contract-conformance check, and skill updat |
| `7a6d5fc` | 2026-11-21 22:02 | `codex` | `gpt-6.2-sol` | `codex:01a1ffbc-0488-7773-8d3d-d14c7492c612` | #148 | yes | Isolate Partex chat history and test state |
| `6ac1928` | 2026-11-21 22:41 | `opencode` | `deepseek-pro-latest` | `opencode:ses_dffc54cd5ffeJmNoWHSQF7iEXB` | #163 | yes | PLAN §15: mark #53/#76 (M3) and #83/#59/#88 (M5) landed; snapshot reflects main  |
| `7952043` | 2026-11-21 22:59 | `antigravity-cli` | `gemini-4-carbon` | `antigravity-cli:847a9f76-0840-481f-8ae6-9c13766cc04c` | #164 | yes | api-inventory: register live-captured OpenAPI 3.0/3.1 specs as ConfigEvidence (# |
| `00da037` | 2026-11-21 23:54 | `codex` | `gpt-6.2-sol` | `codex:01a1ffbc-0488-7773-8d3d-d14c7492c612` | #168 | yes | Trace scoped target requests with the run ID (#58) |
| `714c47f` | 2026-11-22 00:45 | `opencode` | `deepseek-pro-latest` | `opencode:ses_dffc54cd5ffeJmNoWHSQF7iEXB` | #169 | yes | authz-boundary check: BOLA/BFLA role-pair probing (#27) |
| `eeb416d` | 2026-11-22 01:47 | `opencode` | `glm-5.3` | `opencode:ses_dff4484f9ffek573C9JFsSh9WW` | #169 | yes | authz-boundary: review fixes — deterministic verify lead, safe-method gate, toke |
| `4a137ab` | 2026-11-23 19:20 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | budget: -n 0 means unlimited requests (max_rps still paces) |
| `ed0169a` | 2026-11-23 19:20 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | partex.sh: add --logfire to opt into remote trace export |
| `a54855a` | 2026-11-23 19:20 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | agent_adapter: close two prompt gaps seen in traces |
| `a322198` | 2026-11-23 19:20 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | agent: per-prompt turn limit in partex.sh (-L, default 40) and a pacing rule |
| `97b154d` | 2026-11-23 20:34 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | telemetry: keep model and tool content out of Logfire's default scrubber |
| `3c12cbc` | 2026-11-23 22:40 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | agent: --thinking sets the tester model's reasoning effort (partex.sh -T) |
| `3b9e1f0` | 2026-11-23 22:42 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | agent_adapter: nudge the tester when it repeats itself (DetectLoops) |
| `22d0d66` | 2026-11-23 23:15 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | models: max_requests must be an integer, so false no longer means unlimited |
| `4de819e` | 2026-11-23 23:15 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #251 | yes | telemetry: keep default scrubbing; --logfire-content opts in to unscrubbed tool  |
| `370d992` | 2026-11-23 23:34 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | — | no | agent_adapter: attach Caching, RetryOnModelErrors and RepairToolArguments (#209) |
| `447f194` | 2026-11-23 23:34 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | — | no | agent_adapter: attach Caching, RetryOnModelErrors and RepairToolArguments (#209) |
| `28baaba` | 2026-11-24 00:00 | `claude` | `claude-sonnet-5-5` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | #254 | yes | partex.sh: --resume continues testing; --read-only keeps the chat-only mode (#25 |
| `f2ab2b2` | 2026-11-27 18:00 | `opencode` | `kimi-k3` | `opencode:ses_de1ff7ef6ffeHNbU9zaf6wqMoA` | #266 | yes | tests: set GOOGLE_API_KEY in the decision-model coexist test (hermetic) (#256) |
| `f3f1762` | 2026-11-27 18:13 | `codex` | `gpt-6.2-sol` | `codex:01a21e0c-d177-76b2-98e9-07815982b924` | #283 | yes | docs: add evidence-based architecture review |
| `79417d1` | 2026-11-28 19:22 | `claude` | `claude-opus-5-5` | `75c0e536-1409-4ae8-a63c-4837755152da` | #284 | yes | approval: match secrets in any per-character URL encoding (#260) |
| `b361ae0` | 2026-12-04 14:57 | `claude` | `claude-opus-5-5` | `ae076a1a-cbb9-4d7a-9be0-e147a27b60f9` | #318 | yes | Migrate type checking from pyright to ty |
| `2e87255` | 2026-12-04 14:57 | `claude` | `claude-opus-5-5` | `ae076a1a-cbb9-4d7a-9be0-e147a27b60f9` | #318 | yes | Upgrade locked dependencies within the 2-day cool-off |

### Sessions behind the commit inventory

Opaque ids accepted by `agentsview session get`, with the PRs and commit count credited to each session.

| Agent | Session ID | Commits | PRs |
|---|---|---|---|
| `antigravity-cli` | `antigravity-cli:847a9f76-0840-481f-8ae6-9c13766cc04c` | 2 | #151, #164 |
| `claude` | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | 12 | #251, #254 |
| `claude` | `75c0e536-1409-4ae8-a63c-4837755152da` | 1 | #284 |
| `claude` | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | 12 | #43, #46, #50, #55, #56, #57, #62 |
| `claude` | `ae076a1a-cbb9-4d7a-9be0-e147a27b60f9` | 2 | #318 |
| `claude` | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | 7 | #122, #142, #149 |
| `claude` | `f53ee108-8348-4141-87d8-0a9a8389e258` | 20 | #63, #66, #67, #68, #70, #75, #77, #82, #85, #87, #89, #90, #94, #97, #99 |
| `claude` | `f6455675-2b61-457e-836a-feb16e34f5bb` | 2 | #105, #106 |
| `codex` | `codex:01a1ffbc-0488-7773-8d3d-d14c7492c612` | 3 | #148, #168 |
| `codex` | `codex:01a21e0c-d177-76b2-98e9-07815982b924` | 1 | #283 |
| `opencode` | `opencode:ses_de1ff7ef6ffeHNbU9zaf6wqMoA` | 1 | #266 |
| `opencode` | `opencode:ses_dff4484f9ffek573C9JFsSh9WW` | 1 | #169 |
| `opencode` | `opencode:ses_dffc54cd5ffeJmNoWHSQF7iEXB` | 2 | #163, #169 |
| `opencode` | `opencode:ses_e0119acdaffeFOwyI1Ce2w4AGf` | 1 | #120 |

## 4. Changed lines by code area (attributed commits)

| Area | `antigravity-cli` | `claude` | `codex` | `opencode` |
|---|---|---|---|---|
| tests & fixtures | 2,161 | 6,200 | 279 | 427 |
| core engine, CLI, network & storage | 1,488 | 3,220 | 262 | 35 |
| agent adapter | 0 | 1,613 | 18 | 0 |
| checks | 665 | 339 | 0 | 462 |
| documentation | 25 | 227 | 311 | 68 |
| scripts, CI & dependencies | 1 | 269 | 22 | 1 |
| skills | 127 | 7 | 0 | 0 |

## 5. What kind of work each agent and model did

Tool calls classified from command text and edited paths (counts, not effort). Many agents (notably Claude Code) edit files through shell commands (`python3 - <<EOF`, `sed -i`, `cat >`) rather than an edit tool, so shell writes are counted as edits. Work-type labels come from reading each session's prompts.

| Agent | Model | Calls | explore | edit-src | edit-tests | edit-docs | edit-skills | verify | git-commit | pr-create | pr-read | pr-feedback | pr-merge | issue-write | run-engine | logs-db | logfire-query | research-web |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `antigravity-cli` | `gemini-4-argon` | 64 | 41 |  |  | 4 |  |  | 2 |  | 6 |  |  |  |  |  |  |  |
| `antigravity-cli` | `gemini-4-carbon` | 870 | 382 | 48 | 40 | 50 | 18 | 34 | 16 | 5 | 9 | 1 | 2 | 19 | 7 | 11 |  | 13 |
| `claude` | `claude-opus-4-8` | 308 | 115 | 16 | 18 | 4 |  | 56 | 6 | 1 | 11 | 4 | 4 | 4 | 1 | 19 | 7 |  |
| `claude` | `claude-opus-5-5` | 1207 | 440 | 67 | 90 | 40 | 2 | 151 | 21 | 9 | 46 | 8 | 1 | 22 | 9 | 36 | 8 |  |
| `claude` | `claude-sonnet-5` | 20 | 10 |  |  | 1 |  |  |  |  |  |  |  | 1 | 2 | 4 |  |  |
| `claude` | `claude-sonnet-5-5` | 2010 | 686 | 95 | 89 | 65 | 6 | 160 | 64 | 21 | 80 | 11 | 8 | 34 | 89 | 95 | 27 | 1 |
| `codex` | `gpt-6-luna` | 22 | 5 |  | 1 |  |  | 3 |  |  | 2 |  |  | 1 |  |  |  |  |
| `codex` | `gpt-6.1-terra` | 16 | 5 |  |  | 1 |  |  |  |  |  |  |  |  |  |  |  |  |
| `codex` | `gpt-6.2-sol` | 657 | 162 | 8 | 10 | 12 | 2 | 36 | 6 | 4 | 36 | 7 |  | 4 | 31 | 31 |  |  |
| `opencode` | `deepseek-pro-latest` | 181 | 93 | 11 | 8 | 3 |  | 16 | 2 | 2 | 2 | 2 |  | 6 |  |  |  |  |
| `opencode` | `glm-5.3` | 232 | 121 | 15 | 4 | 3 |  | 9 | 1 |  | 7 | 2 |  | 10 | 1 | 24 |  | 1 |
| `opencode` | `kimi-k3` | 143 | 68 |  | 1 | 13 |  | 15 | 3 | 1 | 2 | 1 |  | 7 |  |  |  |  |

| Agent | architecture-review | docs | implementation | issue-triage | pr-review | repo-admin | research | run-analysis | tooling-migration | troubleshooting |
|---|---|---|---|---|---|---|---|---|---|---|
| `antigravity-cli` | 1 | 1 | 2 | 1 | 2 |  | 1 |  |  |  |
| `claude` |  |  | 4 |  | 3 | 2 | 1 | 1 | 3 | 1 |
| `codex` | 2 |  | 1 |  | 1 | 1 |  |  |  |  |
| `opencode` | 2 | 1 |  |  | 2 |  | 1 | 1 |  |  |

Reading of the table:

- Claude Code is both the main implementer and the operator: it edits code, runs the engine (`run-engine`), queries Logfire, opens/merges PRs and cleans up branches.
- On this host Antigravity CLI is the largest non-Claude implementer by tool activity and the main author of `skills/` edits (few of its commits are attributable here: #151, #164).
- Codex on this host mostly reviews and analyses (PR reads/feedback, skills/tools gap analyses); its commits here are the shared state directory (#148), request tracing (#168) and the architecture-review doc (#283).
- opencode sessions here are advisory/review-heavy; its implementation work on this host is the `authz-boundary` check (DeepSeek) and review fixes (GLM 5.3).

## 6. opencode, pi and open-weight models (cross-host, from GitHub stamps)

Source: the `Agent hostname` / `Agent Name` stamps CLAUDE.md requires on issues, PRs and comments, joined with PR file lists. This covers hosts whose sessions are not in this archive (e.g. pi ran on `pi5-8gb-5a7f55`). "model not recorded" means the stamp names only the agent.

| Agent (model) | Hosts | Issues authored | PRs authored | Commented / reviewed |
|---|---|---|---|---|
| opencode (deepseek-pro-latest) | franz-mbp-2016-m5p | 0 | 0 | 2 |
| opencode (glm-5.3) | franz-mbp-2016-m5p, hp-g2-32gb, pi5-8gb-5a7f55 | 6 | 0 | 4 |
| opencode (kimi-k3) | franz-mbp-2016-m5p, m4-mini-24gbi.local | 4 | 1 | 5 |
| opencode (model not recorded) | franz-mbp-2016-m5p, franz-optiplex-7050, hp-g2-32gb, m4-mini-24gbi.local, pi5-8gb-5a7f55 | 2 | 8 | 41 |
| pi (stamped Claude; see note) | pi5-8gb-5a7f55 | 0 | 5 | 5 |
| pi (glm-5.3-prime) | hp-g2-32gb, pi5-8gb-5a7f55 | 5 | 0 | 2 |
| pi (model not recorded) | franz-mbp-2016-m5p, pi5-8gb-5a7f55 | 0 | 5 | 5 |

Cross-reference: the `hp-g2-32gb` report (`agentsview-hp-g2-32gb.md`) attributes the early M3 PRs stamped only "opencode" there (#31, #33, #41, #45, #48) to an opencode session running `z-ai/glm-5.3`; this report records that, and the pi5 corrections below, as those hosts' findings, not something observable from this archive.

Issue → implementation hand-offs involving open-weight models:

| Issue | Filed by | Title | Implemented via |
|---|---|---|---|
| #110 | opencode (glm-5.3) | path-traversal — directory-escape probing and directory-listing exposure (CWE-22 | not implemented yet |
| #119 | opencode (kimi-k3) | PLAN amendment: engagement method policy, write budget, and one shared approval  | #120 opencode (model not recorded) |
| #132 | opencode (glm-5.3) | tcp: endpoint scope gate + stdlib banner probe (TcpEvidence, tcp-banner check) | not implemented yet |
| #133 | opencode (glm-5.3) | tls: stdlib handshake probe (TlsEvidence, tls-config check) | not implemented yet |
| #134 | opencode (glm-5.3) | deps: cryptography as partex[tls] extra + tls-chain passive check over captured  | not implemented yet |
| #135 | opencode (glm-5.3) | http: engagement default User-Agent (HttpPolicy + --user-agent) on every scoped  | #150 claude (model not recorded) |
| #176 | opencode (glm-5.3) | verify: hand all replays to verify_match — role-pair findings can't rest on the  | #198 pi (model not recorded) |
| #192 | pi (glm-5.3-prime) | skills: GraphQL security playbook (introspection, per-field authz, batching, dee | #231 pi (stamped Claude; see note) |
| #193 | pi (glm-5.3-prime) | js-analysis: fetch and parse exposed source maps (biggest disclosure win per eff | #235 claude (model not recorded); #234 pi (stamped Claude; see note) |
| #194 | pi (glm-5.3-prime) | BOLA property-level evidence: role-pair response diffing (OWASP API3 independent | not implemented yet |
| #195 | pi (glm-5.3-prime) | auth-session-controls: session fixation / cookie tossing and SameSite-Lax suffic | not implemented yet |
| #196 | pi (glm-5.3-prime) | skills: SSRF / open-redirect follow-up — give the harvested coverage leads an ow | not implemented yet |
| #280 | opencode (kimi-k3) | PLAN amendment: finding-triage annotations (the PLAN decision #258 is gated on) | not implemented yet |
| #281 | opencode (kimi-k3) | approval: measure decision-label vs operator-choice agreement once #259 has real | not implemented yet |
| #282 | opencode (kimi-k3) | decide: extend question lint to reject date/arithmetic predicate classes | #285 agy/antigravity (model not recorded) |

**`pi` and the `pi agent` git identity** (per the `pi5-8gb-5a7f55` report, `agentsview-pi5-8gb-5a7f55.md`):

- Git author `pi agent` is the git identity configured on the Pi 5 host, not the pi harness. Both pi and Antigravity CLI sessions on that host committed under it, so the 19 `pi agent` commits in git are not all pi.
- pi itself (models `glm-5.3`, `glm-5.3-prime`, `deepseek-v4-pro-0813`: all open-weight) landed 10 PRs: #197, #198, #202, #203, #207, #229, #230, #231, #233, #234. Antigravity CLI (Gemini 4) on that host landed #284, #285, #286, #290, #316, #326, #330.
- Stamps and trailers saying "pi (Claude)" / `Co-Authored-By: Claude` on #229–#234 conflict with that host's session logs, whose model mix lists no Claude model. Treat those self-reported Claude labels as unreliable: the work was done by open-weight models.
- So open-weight models both specified and implemented work: GLM 5.3 prime filed #192–#196 and pi (GLM/DeepSeek) implemented #192 and #193; GLM 5.3 filed #176 (opencode here) and pi (GLM 5.3) implemented it in #198.

## 7. Work without an attributed commit

Many sessions produced decisions rather than commits: 8 PR-review sessions, 5 architecture/plan reviews, 3 issue-triage/run-analysis sessions, and 3 repo-admin sessions (merge ordering, branch pruning). Per-session summaries are in section 9.

Issues and PRs by number, from the `Agent hostname` / `Agent Name` stamps this host's agents left on GitHub (a stamp is added on every issue/PR/comment an agent writes):

| Agent (as stamped) | Issues filed | PRs opened | PRs reviewed / commented on (not opened) | Issues commented on (not filed) |
|---|---|---|---|---|
| `agy` | 6: #296, #297, #298, #299, #300, #301 | 4: #47, #151, #164, #302 | 0: — | 4: #24, #65, #117, #155 |
| `claude` | 36: #35, #36, #37, #38, #39, #40, #49, #51, #52, #53, #54, #83, #84, #86, #88, #96, #103, #104, #107, #109, #123, #124, #125, #126, #127, #128, #129, #130, #152, #153, #154, #155, #156, #157, #250, #253 | 26: #43, #46, #50, #55, #56, #57, #68, #77, #82, #85, #87, #89, #90, #94, #97, #99, #105, #106, #108, #122, #142, #149, #251, #252, #254, #318 | 6: #75, #92, #148, #255, #284, #350 | 16: #8, #9, #59, #61, #64, #71, #72, #73, #102, #111, #113, #121, #140, #141, #209, #359 |
| `codex` | 7: #170, #172, #177, #178, #179, #180, #181 | 1: #168 | 1: #251 | 1: #58 |
| `opencode` | 10: #110, #119, #132, #133, #134, #135, #176, #280, #281, #282 | 1: #120 | 2: #169, #266 | 6: #27, #65, #116, #117, #162, #258 |

## 8. Agent refusals

**Development agents:** 2,795 assistant messages across 34 sessions were scanned for refusal or policy language (this analysis session is excluded). 1 pattern match(es), each read by hand: none was a declined request; they are code or design discussion (e.g. a developer noting an API "can't do that directly"). No safety refusal was found. Only assistant replies were scanned, not tool results, and a quietly narrowed answer would not be detected. `partex` runtime refusals (search-model content filters) are a separate matter: see the other hosts' reports, which hold runtime logs.

## 9. Session inventory (opaque ids accepted by `agentsview session get`; no prompts; summaries are hand-labelled)

| Started (UTC) | Session ID | Agent | Role | Span | Agent min | Msgs | Output tok | Peak ctx | Cost | Health | Fail/churn | Models | Primary work | Branch | PRs | Summary |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-19 01:00 | `8793d01c-1bd4-4eb1-85f1-a9529c1420c7` | `claude` | human | 924m | 228m | 513 | 448,667 | 649,308 | $78.14 | C (63) | 14/0 | `claude-opus-4-8`, `claude-opus-5-5` | implementation | main | #43, #46, #48, #50, #55, #56, #57, #60, #62 | Maintainer/orchestrator session: picked up and implemented issues (#39, #36, #37), built the first probe shell scripts against the AI gateway, bisected gateway model failures via Logfire, filed follow-up issues, reviewed |
| 2026-11-19 01:09 | `antigravity-cli:6b14a0e6-3fbe-4335-9754-0df529a9325b` | `antigravity-cli` | human | 79m | 54m | 59 | 47,514 | 163,380 | $3.55 | B (85) | 0/0 | `gemini-4-carbon` | research |  | #47 | Web research on the first skills to test; populated docs/skills; asked for a probe runner script. |
| 2026-11-19 02:04 | `codex:01a1f18b-e475-78a1-bb40-df5027929778` | `codex` | human | 6m | 6m | 17 | 1,683 | 38,721 | $0.08 | A (100) | 0/0 | `gpt-6.1-terra` | architecture-review | issue-9-cli |  | Reviewed and refreshed PLAN.md against actual progress; moved the refresh to a plan-refresh branch. |
| 2026-11-19 16:49 | `a42b0148-b434-4b83-b0e0-f727ee7999c6` | `claude` | human | 0m | 0m | 4 | 622 | 56,815 | $0.15 | A (100) | 0/0 | `claude-sonnet-5-5` | repo-admin | issue-54-agent |  | Tightened .gitignore. |
| 2026-11-19 16:50 | `f53ee108-8348-4141-87d8-0a9a8389e258` | `claude` | human | 644m | 287m | 534 | 304,232 | 602,610 | $20.81 | C (69) | 12/0 | `claude-sonnet-5-5` | implementation | issue-54-agent | #57, #63, #67, #68, #70, #75, #77, #82, #85, #87, #89, #90, #92, #94, #97, #99 | Longest Claude/Sonnet session (16 PRs): probe.sh to partex.sh, runtime scope extension (#64), file logging by default, -a approvals flow, sandbox detection, CI matrix on Linux and macOS, HAR import testing; reviewed PR 7 |
| 2026-11-19 23:27 | `agent-a16d63ca367f79fcd` | `claude` | sub | 1m | 1m | 8 | 6,868 | 78,530 | $0.31 | A (100) | 0/0 | `claude-sonnet-5-5` | research | main |  | Claude subagent (no user prompts): delegated lookup. |
| 2026-11-20 10:11 | `antigravity-cli:d30dbc42-d0e1-48e0-92c9-6da728909b99` | `antigravity-cli` | human | 87m | 40m | 22 | 9,377 | 56,078 | $0.62 | A (100) | 0/0 | `gemini-4-carbon` | docs |  |  | Rewrote docs/talk.md (autonomous pentesting agents with Pydantic AI), added Monty sandbox execution material. |
| 2026-11-20 11:43 | `f6455675-2b61-457e-836a-feb16e34f5bb` | `claude` | human | 232m | 98m | 205 | 122,641 | 222,649 | $6.60 | B (75) | 8/0 | `claude-sonnet-5`, `claude-sonnet-5-5` | run-analysis | main | #105, #106, #108, #13885 | Analysed latest runs via Logfire and local logs; filed issues (Monty guidance, save_report, batch request tool, upstream pydantic-ai/gateway pain points); implemented queued issues (PRs 105/106/108); upgraded Pydantic pa |
| 2026-11-20 15:30 | `opencode:ses_e066b6521ffeXqgI9MNE3HIMCD` | `opencode` | human | 89m | 33m | 49 | 45,975 | 101,261 | $0.90 | B (88) | 4/0 | `glm-5.3` | run-analysis |  |  | Reviewed the latest run and wrote an issue for a better directory-traversal skill. |
| 2026-11-21 16:17 | `opencode:ses_e0119acdaffeFOwyI1Ce2w4AGf` | `opencode` | human | 7m | 6m | 28 | 17,460 | 82,661 | $0.95 | A (93) | 1/1 | `kimi-k3` | docs |  |  | Reviewed codebase and design docs to remove passive-tool framing (PLAN.md, AGENTS.md, issues). |
| 2026-11-21 16:25 | `antigravity-cli:c6d79c8b-378d-4950-9aec-8431e5633f1f` | `antigravity-cli` | human | 25m | 19m | 27 | 25,526 | 192,480 | $1.57 | A (97) | 1/0 | `gemini-4-carbon` | pr-review |  |  | Reviewed the current PR and issues it touched; recommended fixes. |
| 2026-11-21 16:29 | `f1d1cc58-dcbb-4ce4-ade7-59434d5b78d1` | `claude` | human | 357m | 151m | 288 | 189,474 | 443,433 | $18.72 | B (79) | 7/0 | `claude-opus-5-5`, `claude-sonnet-5-5` | implementation | issue-119-plan-probe-policy | #122, #142, #148, #149, #151 | Google ADC search testing with gateway default model; implemented --urls file scope (#121), --recursive scope, issue #113 in a worktree, PR conflict fixes (#142); reviewed PRs 148 and 151 (OpenAPI library tradeoffs) and  |
| 2026-11-21 18:01 | `opencode:ses_e00bb11c5ffeb0QwHbjWo7P6ZW` | `opencode` | human | 21m | 18m | 30 | 52,317 | 99,917 | $0.87 | A (95) | 1/0 | `glm-5.3` | research |  |  | Evaluated low-level TCP/TLS probing options and fingerprinting libraries; opened issues for stdlib-based TLS analysis and user-agent control. |
| 2026-11-21 20:08 | `antigravity-cli:847a9f76-0840-481f-8ae6-9c13766cc04c` | `antigravity-cli` | human | 171m | 112m | 161 | 188,624 | 511,232 | $11.64 | A (95) | 1/0 | `gemini-4-carbon` | implementation |  | #151 | Picked up issues #24 and #155; updated affected skills in the same PR; pushed branches. |
| 2026-11-21 20:11 | `codex:01a1ffbc-0488-7773-8d3d-d14c7492c612` | `codex` | human | 3056m | 164m | 287 | 108,685 | 294,864 | $7.84 | B (77) | 0/0 | `gpt-6-luna`, `gpt-6.2-sol` | implementation | issue-121-urls-file | #148, #163, #168, #169, #171 | Moved all state to XDG_STATE_HOME (PR, review fixes, #58 request tracing, #181); then skills/tools/fixture gap analysis and dependency-aware issue creation. |
| 2026-11-21 22:29 | `opencode:ses_dffc54cd5ffeJmNoWHSQF7iEXB` | `opencode` | human | 137m | 83m | 116 | 106,585 | 251,593 | $0.00 | B (75) | 3/4 | `deepseek-pro-latest` | architecture-review |  |  | Project-state vs plan review, plan doc updates, skills and skill-docs review, started issue #27. |
| 2026-11-22 00:50 | `opencode:ses_dff4484f9ffek573C9JFsSh9WW` | `opencode` | human | 72m | 60m | 85 | 74,466 | 127,841 | $2.29 | C (68) | 8/2 | `glm-5.3` | pr-review |  |  | Reviewed PR 169 and made quick fixes. |
| 2026-11-22 00:51 | `antigravity-cli:2a4174ea-c503-4289-a3e5-b4ef058e49a3` | `antigravity-cli` | human | 37m | 37m | 56 | 59,344 | 387,777 | $2.20 | A (100) | 0/0 | `gemini-4-carbon` | architecture-review |  |  | Reviewed skills against plugins/features and implemented the chosen options. |
| 2026-11-22 01:52 | `25effb5c-f517-4479-8184-747f07af5d09` | `claude` | human | 11m | 9m | 32 | 21,411 | 119,806 | $1.66 | A (94) | 2/0 | `claude-opus-5-5` | tooling-migration | HEAD |  | Used agentsview to mine Claude/Codex/opencode sessions for development skill candidates (SKILL_CANDIDATES.md). |
| 2026-11-23 15:19 | `2ac4d40c-6a6a-4458-a1b8-042c22b887ce` | `claude` | human | 524m | 127m | 224 | 112,409 | 210,962 | $5.03 | B (80) | 6/0 | `claude-sonnet-5-5` | implementation | main | #251, #252, #254 | Fixed failing runs, reviewed and fixed a PR in a worktree, public-URL testing branch, -n 0 unlimited requests, Logfire span/scrubbing fixes, issue #209 resume (PRs 251/252/254). |
| 2026-11-23 22:53 | `codex:01a20a9d-0b62-7e40-a255-9fb741cd8c11` | `codex` | human | 18m | 10m | 26 | 5,113 | 69,264 | $0.30 | A (100) | 0/0 | `gpt-6.2-sol` | pr-review | public-url-testing | #251 | Critical review of the latest PR, posted comments. |
| 2026-11-24 12:58 | `d18de61e-f7ba-4c81-a4c3-60da3b0d8374` | `claude` | human | 17m | 10m | 11 | 4,530 | 76,668 | $0.29 | A (100) | 0/0 | `claude-sonnet-5-5` | pr-review | issue-253-resume-continue-testing | #255 | Reviewed the documentation PR (#255) and posted feedback. |
| 2026-11-27 17:14 | `opencode:ses_de1ff7ef6ffeHNbU9zaf6wqMoA` | `opencode` | human | 46m | 31m | 65 | 40,602 | 164,152 | $2.87 | A (98) | 0/0 | `kimi-k3` | architecture-review |  |  | Targeted architecture review of human-vs-agent autonomy abstractions, wrote docs/arch-review-112726.md, proposed new issues. |
| 2026-11-27 17:28 | `codex:01a21e0c-d177-76b2-98e9-07815982b924` | `codex` | human | 46m | 30m | 68 | 20,657 | 148,644 | $1.17 | A (100) | 0/0 | `gpt-6.2-sol` | architecture-review | issue-256-decision-model | #266, #283 | Critically checked the arch review against code/docs/issues, integrated the assessment, opened a PR for another agent to review (#256 branch). |
| 2026-11-27 18:12 | `antigravity-cli:f9c2bd19-027c-44e2-bc2a-ff8cc51c3cda` | `antigravity-cli` | human | 35m | 23m | 33 | 35,657 | 243,838 | $1.56 | A (100) | 0/0 | `gemini-4-argon` | pr-review |  | #283 | Reviewed PR 283 and committed fixes to the branch. |
| 2026-11-27 19:07 | `opencode:ses_de19812adffeozLOqOS8bve6O9` | `opencode` | human | 0m | 0m | 1 | 0 | 0 | $0.00 | — (—) | 0/0 | — | pr-review |  |  | Single prompt to review the arch review doc in PR 283; no response recorded. |
| 2026-11-28 19:16 | `75c0e536-1409-4ae8-a63c-4837755152da` | `claude` | human | 12m | 9m | 32 | 16,369 | 94,235 | $1.31 | A (97) | 1/0 | `claude-opus-5-5` | pr-review | issue-256-decision-model | #284 | Reviewed, commented on and fixed an open PR (#284). |
| 2026-11-29 13:38 | `0e1e8a36-ec9f-4729-9ae1-27feeae65aee` | `claude` | human | 6m | 3m | 15 | 4,304 | 71,543 | $0.60 | A (100) | 0/0 | `claude-opus-5-5` | troubleshooting | main |  | Debugged resuming a run and Google ADC configuration for the search model. |
| 2026-11-29 13:47 | `antigravity-cli:d74f4308-2027-435b-9920-a610d637654c` | `antigravity-cli` | human | 187m | 70m | 96 | 79,809 | 436,379 | $7.24 | A (97) | 1/0 | `gemini-4-carbon` | implementation |  |  | Explored DNS lookup capability, implemented --recursive scope with -u, fixed bugs, upgraded Logfire SDK and updated DEPS/PLAN guidance, opened PR. |
| 2026-11-29 14:58 | `antigravity-cli:0d7287d9-ba8e-483e-bc3f-db74d980d3e5` | `antigravity-cli` | human | 60m | 53m | 59 | 49,401 | 309,704 | $4.93 | A (97) | 1/0 | `gemini-4-carbon` | issue-triage |  |  | Analysed a live run, drafted issues which the user approved one by one. |
| 2026-12-01 22:52 | `ff39e0cd-d567-41d6-8dfd-26c5f992bbb7` | `claude` | human | 799m | 27m | 28 | 9,355 | 80,525 | $0.62 | A (97) | 1/0 | `claude-sonnet-5-5` | repo-admin | main | #316 | Triaged open PRs and branches, pruned stale ones, ordered merges (PR #316). |
| 2026-12-03 07:40 | `codex:01a23ad9-1686-72e0-b31a-5785aa218544` | `codex` | human | 11m | 11m | 45 | 6,936 | 53,227 | $0.31 | B (85) | 0/0 | `gpt-6.2-sol` | repo-admin | main | #283, #317 | Reviewed/merged the documentation PR, opened a PR for the docs branch, checked CI. |
| 2026-12-04 14:48 | `ae076a1a-cbb9-4d7a-9be0-e147a27b60f9` | `claude` | human | 12m | 9m | 61 | 29,625 | 124,672 | $2.48 | A (97) | 1/0 | `claude-opus-5-5` | tooling-migration | main | #318 | Migrated pyright to ty in two commits, updated dependency locks within the cool-off, opened PR #318. |
| 2026-12-05 14:28 | `d82c0f47-488b-4d6b-bbd0-2287a4184f93` | `claude` | human | 80m | 13m | 19 | 6,689 | 84,689 | $0.41 | A (100) | 0/0 | `claude-sonnet-5-5` | pr-review | migrate-to-ty | #350 | Reviewed PR #350 (ty migration); flagged removed search-agent telemetry; posted feedback. |
| 2026-12-05 18:03 | `3a28c7f9-0f97-470e-81d4-a702f6d0cb86` | `claude` | human | 107m | 74m | 125 | 116,083 | 331,085 | $4.05 | B (85) | 5/0 | `claude-sonnet-5-5` | tooling-migration | migrate-to-ty |  | This session: created the agentsview-hostname branch and built meta/ agent/model map. |

## 10. Model mix, health and timeline

### Model mix

| Model | Harness | Sessions | Output tokens | Cost |
|---|---|---|---|---|
| `claude-opus-5-5` | `claude` | 6 | 524,016 | $61.35 |
| `claude-opus-4-8` | `claude` | 1 | 121,130 | $39.59 |
| `claude-sonnet-5-5` | `claude` | 10 | 746,184 | $39.22 |
| `gemini-4-carbon` | `antigravity-cli` | 7 | 459,595 | $31.74 |
| `gpt-6.2-sol` | `codex` | 4 | 133,951 | $9.59 |
| `glm-5.3` | `opencode` | 3 | 172,758 | $4.06 |
| `kimi-k3` | `opencode` | 2 | 58,062 | $3.82 |
| `claude-sonnet-5` | `claude` | 1 | 17,896 | $2.23 |
| `gemini-4-argon` | `antigravity-cli` | 1 | 35,657 | $1.56 |
| `gpt-6.1-terra` | `codex` | 1 | 1,683 | $0.08 |
| `gpt-6-luna` | `codex` | 1 | 7,440 | $0.02 |
| `deepseek-pro-latest` | `opencode` | 1 | 106,585 | $0.00 |

### Health and friction

| Agent | Sessions | Avg health | Grades | Tool failures | Retries | Edit churn | Compactions | Max peak ctx |
|---|---|---|---|---|---|---|---|---|
| `antigravity-cli` | 8 | 96 | 7 A, 1 B | 4 | 0 | 0 | 1 | 511,232 |
| `claude` | 15 | 89 | 9 A, 4 B, 2 C | 57 | 0 | 0 | 4 | 649,308 |
| `codex` | 5 | 92 | 3 A, 2 B | 0 | 6 | 0 | 1 | 294,864 |
| `opencode` | 7 | 86 | 3 A, 2 B, 1 C, 1 — | 17 | 0 | 7 | 0 | 251,593 |

### Daily activity (UTC)

| Date | Sessions | Messages | Output tokens | Cost | Harnesses |
|---|---|---|---|---|---|
| 2026-11-19 | 6 | 1,135 | 809,586 | $103.03 | `antigravity-cli` (1), `claude` (4), `codex` (1) |
| 2026-11-20 | 3 | 276 | 177,993 | $8.12 | `antigravity-cli` (1), `claude` (1), `opencode` (1) |
| 2026-11-21 | 7 | 937 | 688,671 | $41.58 | `antigravity-cli` (2), `claude` (1), `codex` (1), `opencode` (3) |
| 2026-11-22 | 3 | 173 | 155,221 | $6.15 | `antigravity-cli` (1), `claude` (1), `opencode` (1) |
| 2026-11-23 | 2 | 250 | 117,522 | $5.33 | `claude` (1), `codex` (1) |
| 2026-11-24 | 1 | 11 | 4,530 | $0.29 | `claude` (1) |
| 2026-11-27 | 4 | 167 | 96,916 | $5.60 | `antigravity-cli` (1), `codex` (1), `opencode` (2) |
| 2026-11-28 | 1 | 32 | 16,369 | $1.31 | `claude` (1) |
| 2026-11-29 | 3 | 170 | 133,514 | $12.77 | `antigravity-cli` (2), `claude` (1) |
| 2026-12-01 | 1 | 28 | 9,355 | $0.62 | `claude` (1) |
| 2026-12-03 | 1 | 45 | 6,936 | $0.31 | `codex` (1) |
| 2026-12-04 | 1 | 61 | 29,625 | $2.48 | `claude` (1) |
| 2026-12-05 | 2 | 144 | 122,772 | $4.47 | `claude` (2) |


### Pace, concurrency and repo outcomes

- **Time:** 26.2 h active and 31.8 h of agent time across 35 sessions (31.7 h interactive, 1 min subagent). Peak concurrency: 3 agents at 2026-11-21 20:11 UTC.
- **Velocity:** turn cycle p50 3.3s, p90 12.4s, mean 5.1s; first response p50 2.6s; 109 messages per active hour.
- **Session archetypes:** 22 quick, 5 standard, 5 deep, 2 marathon.
- **Repo outcomes during these sessions** (`report stats --include-git-outcomes`): 170 commits, +25,792 / -2,993 lines, 596 files changed. This counts all commits in the repo during session windows, so it is larger than the attributed-commit figure in section 2.

### On-disk vs archive check

Session files found on disk for this repo compared with sessions in the AgentsView archive (only agents whose files are easy to match to the repo are checked).

| Agent | Files on disk | Sessions in archive | Note |
|---|---|---|---|
| `claude` | 15 | 15 | all `*.jsonl` under `~/.claude/projects/*partex*` (includes worktree dirs and subagent files) |
| `codex` | 6 | 5 | rollout files under `~/.codex/sessions` whose header mentions partex (the sixth file is a session from a different checkout, `pydantic.dev-partex-intent`, correctly archived under another project) |
| `opencode` | 0 of 7 archived ids found in `opencode.db` | 7 | the live `opencode.db` holds 44 sessions across all projects, dated 2026-08-25 to 2026-09-29, so it predates this repo's opencode sessions (Nov 20-27); those are only in the AgentsView archive |
| `antigravity-cli` | 9 conversation dbs mention the repo path | 8 | `~/.gemini/antigravity-cli/conversations/*.db` (substring match on the checkout path; may include sessions from other checkouts) |

## 11. Attribution methodology and limits

- **Commit attribution:** `git commit` commands in each session's tool calls (Claude `Bash`, Codex `exec`, Antigravity `run_command`, opencode `shell`) plus AgentsView's own commit detection are matched to non-merge commits in `git log --all` by subject and a ±3 h time window. The model is the model of the message that issued the command. This is a lower bound: amended or rewritten commits and commits made outside an agent session are missed.
- **PR membership:** commits are assigned to a PR from the `Merge pull request #N` merge commit ancestry; unmerged branches show as "—".
- **Other hosts:** this archive only sees this host. Commits by other hosts, and pi (which has no sessions here), are visible only through git author, `Co-Authored-By` trailers and GitHub stamps (section 6).
- **Cost:** computed by AgentsView from token counts (upgraded from v0.47.0 to v0.50.0 during this analysis, which added Gemini pricing). `deepseek-pro-latest` matches no price row (unpriced), and `glm-5.3` uses a fallback price match, so both are approximate.
- **Tool-call classification** (section 5) is regex based on command text and paths and is not a measure of effort or quality. Work-type labels are hand-assigned from reading prompts.
- Minutes, velocity, archetypes and repo outcomes come from `agentsview report activity` / `report stats`; issue and PR lists come from GitHub stamps.
- The inventory includes the analysis session that wrote this report, captured while it was still running (the refusal scan excludes it). Opaque session ids are included for reproducibility; no transcripts, prompts or raw tool output are.
