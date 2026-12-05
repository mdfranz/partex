# Partex agent & model map across hosts (from `franz-optiplex-7050`)

**Generated:** 2026-12-05  
**Host:** `franz-optiplex-7050`  
**Tooling:** `agentsview v0.50.0`, git, GitHub API  
**Scope:** this host's AgentsView archive plus the 5 other hosts' `agentsview-<host>` summaries, joined per commit. Session IDs are AgentsView ids; no prompts or transcripts are included.

## How attribution works

- **Per commit**, strongest evidence first: (1) a host record that ties the commit to an agent session and its models (exported from this host's AgentsView archive, or transcribed from each host's `meta/agentsview-<host>.md` summary); (2) a Claude `Co-Authored-By:` trailer, which also fills in the model when a host record lacks one; (3) the PR's `Agent Name:` line, with a model only if that line or the same agent's claim names one, or an agentsview session of that agent ran on the PR's branch. The git author name is not used: `pi agent` is the git identity on the pi5 host, whatever agent ran there. Self-reported signatures can be wrong: pi running glm-5.3 added Claude Sonnet co-author trailers (#229-#234) and signed issues as `Agent Name: Claude`, which is why a host session record outranks a trailer.
- **Per PR**, every agent · model that made a commit is listed with its commit count; the lead is the one with the most lines changed. A PR whose commits are all credited by fallback (3) is effectively PR-level attribution.
- **Issue type:** the closed issue's `bug` / `security-critical` / `enhancement` labels. **Component:** the `component:` prefix of the issue or PR title. **Code area:** lines added + deleted per area, summed over commits.
- `model not recorded` means no source above names one. A blank never means "none".

## This host: `franz-optiplex-7050`

From `agentsview report activity` and `session list` on v0.50.0, 17 partex sessions (14 interactive, 3 subagent): **693 agent minutes**, 609 active minutes, 791,520 output tokens, **$55.26** estimated. 28 commits on `main` came from these sessions. Priced by close-name fallback (approximate): z-ai/glm-5.3.

| agent | sessions | agent min | output tok | cost | commits on main | health | tool failures | edit churn | compactions |
|---|---|---|---|---|---|---|---|---|---|
| claude | 11 | 342 | 535,069 | $37.87 | 19 | 7 A, 3 B, 1 D | 28 | 2 | 5 |
| opencode | 1 | 193 | 158,318 | $12.08 | 4 | 1 D | 12 | 6 | 0 |
| antigravity-cli | 3 | 114 | 72,634 | $3.64 | 4 | 3 A | 0 | 0 | 0 |
| codex | 2 | 44 | 25,499 | $1.67 | 1 | 2 A | 0 | 0 | 0 |

| model | agent min | cost |
|---|---|---|
| z-ai/glm-5.3 | 193 | $12.08 |
| claude-opus-5-5 | 170 | $31.25 |
| claude-sonnet-5-5 | 169 | $6.62 |
| gemini-4-hydrogen | 80 | $1.78 |
| gpt-6.2-sol | 44 | $1.67 |
| gemini-4-argon | 35 | $1.86 |

### Session inventory (ids accepted by `agentsview session get`; no titles or prompts)

| first active (UTC) | session id | agent | agent min | msgs | output tok | peak ctx | cost | health | models | branch | commits on main |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-18 22:03 | `a93b3008-f180-4655-92c7-06fe550d67f2` | claude | 94 | 252 | 184,669 | 355,690 | $16.26 | B (89) | claude-opus-5-5 | main | 7 |
| 2026-11-19 13:46 | `0e8c9362-a90d-4ad4-ab3c-7c8eedb98f73` | claude | 20 | 45 | 25,062 | 115,718 | $0.92 | A (94) | claude-sonnet-5-5 | issue-8-engine-passive | 1 |
| 2026-11-19 16:55 | `ba9f9d99-2937-4238-8f6d-3695d9056a87` | claude | 13 | 27 | 7,558 | 65,207 | $0.33 | A (100) | claude-sonnet-5-5 | main | 2 |
| 2026-11-19 16:56 | `agent-a13ff6efbe8b30758` | claude (sub) | 0 | 3 | 3,579 | 46,311 | $0.16 | A (100) | claude-sonnet-5-5 | main |  |
| 2026-11-19 17:28 | `a0c5b679-10a5-427e-ac45-fb7791a16f7b` | claude | 1 | 9 | 1,606 | 54,059 | $0.15 | A (100) | claude-sonnet-5-5 | main |  |
| 2026-11-19 19:28 | `antigravity-cli:3b96db3c-d81a-4b67-8233-e92d280e4aef` | antigravity-cli | 35 | 36 | 15,087 | 273,957 | $1.86 | A (100) | gemini-4-argon |  |  |
| 2026-11-19 21:57 | `codex:01a1f5d0-06d6-7c21-ab10-8b2bad744817` | codex | 28 | 63 | 14,212 | 110,497 | $0.82 | A (90) | gpt-6.2-sol | main |  |
| 2026-11-21 17:57 | `6167f12c-b8b9-47b4-b34a-3fdd7b27b066` | claude | 22 | 48 | 26,071 | 114,664 | $0.98 | B (83) | claude-sonnet-5-5 | main | 3 |
| 2026-11-29 15:57 | `2e52e288-0dd7-40ee-ae9f-ac2ea1e4c7d0` | claude | 102 | 89 | 74,826 | 513,154 | $3.03 | A (100) | claude-sonnet-5-5 | issue-126-audit-status | 6 |
| 2026-11-29 15:58 | `agent-af7794868f188710d` | claude (sub) | 4 | 9 | 13,646 | 112,886 | $0.36 | A (97) | claude-sonnet-5-5 | issue-126-audit-status |  |
| 2026-11-29 16:44 | `opencode:ses_dd7ce061bffeBsHlxdgimn67Sy` | opencode | 193 | 250 | 158,318 | 224,388 | $12.08 | D (49) | glm-5.3 |  | 4 |
| 2026-11-29 18:18 | `agent-a82899361ff3da50e` | claude (sub) | 7 | 12 | 16,684 | 298,997 | $0.67 | A (100) | claude-sonnet-5-5 | main |  |
| 2026-12-02 11:35 | `antigravity-cli:d4897e66-6802-4438-bb34-6bd6477d2161` | antigravity-cli | 78 | 118 | 37,200 | 115,971 | $1.54 | A (100) | gemini-4-hydrogen |  | 4 |
| 2026-12-02 21:39 | `b890dbb8-86bf-44d5-90a6-10e41056a7fd` | claude | 2 | 3 | 0 | 0 | $0.00 | B (85) |  | docs/readme-overview |  |
| 2026-12-02 21:42 | `antigravity-cli:ccec289a-b10d-4b1a-95f5-11f1bb14f18c` | antigravity-cli | 2 | 11 | 20,347 | 36,136 | $0.24 | A (100) | gemini-4-hydrogen |  |  |
| 2026-12-04 15:00 | `codex:01a2418f-865a-7bb3-9f64-da040c4df9e3` | codex | 16 | 83 | 11,287 | 103,402 | $0.86 | A (100) | gpt-6.2-sol | docs/readme-overview | 1 |
| 2026-12-05 18:06 | `7d0789bf-713b-4720-bad7-ca0c273ab941` | claude | 77 | 228 | 181,368 | 366,944 | $14.99 | D (56) | claude-opus-5-5 | docs/readme-overview |  |

### On-disk audit and refusals

| harness | archived sessions | raw session files on disk |
|---|---|---|
| claude | 11 | 8 + 3 subagent |
| codex | 2 | 2 |
| antigravity-cli | 3 | 3 |
| opencode | 1 | 0 (live db) |

The opencode live database no longer holds this checkout's sessions; the AgentsView archive is the only copy. pi, gemini-cli and cursor are not installed here.

**Refusals:** exact-phrase scan of assistant messages for `can't help with`, `cannot help with`, `not able to help`, `against my guidelines`, `can't assist`, `must decline`, `unable to comply`, `I won't`: opencode: "I won't".
Read by hand on 2026-12-05: the `I won't` match is opencode deferring an issue comment until it was sure. No development request was declined on this host.

## Host records

| host | source | sessions | commits | on main | note |
|---|---|---|---|---|---|
| acer-cr516g | transcribed from origin/agentsview-acer-cr516g:meta/agentsview-acer-cr516g.md | 9 | 24 | 20 | The nine #343 commits are left out: the summary credits them jointly to Claude Code, Antigravity CLI and Codex. |
| franz-mbp-2016-m5p | transcribed from origin/agentsview-franz-mbp-2016-m5p:meta/agentsview-franz-mbp-2016-m5p.md | 41 | 65 | 64 | The summary publishes no session ids; one pseudo-session per PR row and agent. Rows listing two models keep both; #251 lists only its first 8 commits. |
| franz-optiplex-7050 | export_host.py over the local AgentsView archive | 17 | 32 | 28 |  |
| hp-g2-32gb | transcribed from origin/agentsview-hp-g2-32gb:meta/agentsview-hp-g2-32gb.md | 14 | 44 | 42 | 0f9239b (Nov 18 22:00) is left out: opencode glm-5.3 and kimi-k3 sessions were both open. |
| opti3010-16gb | transcribed from origin/agentsview-opti3010-16gb:meta/agentsview-opti3010-16gb.md | 5 | 19 | 16 |  |
| pi5-8gb-5a7f55 | transcribed from origin/agentsview-pi5-8gb-5a7f55:meta/agentsview-pi5-8gb-5a7f55.md | 9 | 17 | 17 | pi commits on #229-#234 carry Claude Sonnet Co-Authored-By trailers, but the session ran glm-5.3/deepseek; glm-5.3-prime also signed issues as "Agent Name: Claude" until corrected. |

## Coverage (non-merge commits on main)

| agent | commits | lines | with a model | evidence |
|---|---|---|---|---|
| claude-code | 154 | 32296 | 149 | Co-Authored-By 57, franz-mbp-2016-m5p session 57, franz-optiplex-7050 session 21, acer-cr516g session + trailer model 14 |
| antigravity | 46 | 21797 | 30 | hp-g2-32gb session 14, PR agent line 8, pi5-8gb-5a7f55 session 7, franz-mbp-2016-m5p session 5 |
| opencode | 39 | 19660 | 37 | hp-g2-32gb session 28, franz-mbp-2016-m5p session 5, franz-optiplex-7050 session 4, PR agent line 2 |
| codex | 29 | 3494 | 15 | opti3010-16gb session 13, hp-g2-32gb session 10, franz-mbp-2016-m5p session 4, franz-optiplex-7050 session 1 |
| unrecorded | 16 | 4752 | 0 | none 16 |
| pi | 13 | 2749 | 10 | pi5-8gb-5a7f55 session 10, PR agent line 3 |

146 PRs (141 merged); 297 non-merge commits on `main`; 17 local agentsview sessions; 357 claim comments; 201 commits in host records.

## Planning & architecture vs testing

Two views per agent. **What its commits changed** (every non-merge commit on main, PR or direct): lines in spec & architecture docs (AGENTS.md, ARCHITECTURE.md, CLAUDE.md, DEPS.md, PLAN.md, PYDANTIC.md, RUNTIME.md, TEST.md, docs/skills/PLAN.md, */IMPL.md), in tests/ and fixtures/, and in implementation (src/, skills/, partex.sh). **What it filed**: issues it opened, split into *planning* (design, spec, policy, refactor, milestone breakdown), *field-test* (cites a real partex run: run IDs, session logs, Logfire traces), *test-coverage* (tests/fixtures/CI), and *feature/fix*. Unsigned issues are credited to the local agentsview session open when they were created, if exactly one was.

### What each agent's commits changed (share of lines)

| agent | commits | PRs led | lines | spec & arch | tests | impl | docs | tooling |
|---|---|---|---|---|---|---|---|---|
| claude-code | 154 | 69 | 32296 | 5% | 45% | 36% | 4% | 10% |
| antigravity | 46 | 31 | 21797 | 3% | 37% | 39% | 15% | 6% |
| opencode | 39 | 18 | 19660 | 4% | 40% | 38% | 3% | 15% |
| unrecorded | 16 | 1 | 4752 | 76% | 1% | 10% | 13% | 0% |
| codex | 29 | 12 | 3494 | 2% | 25% | 43% | 15% | 15% |
| pi | 13 | 10 | 2749 | 0% | 29% | 53% | 18% | 0% |

### What each agent filed (issues opened)

| agent | issues filed | planning | field-test | test-coverage | feature/fix | claim/review comments |
|---|---|---|---|---|---|---|
| claude-code | 119 | 29 | 23 | 2 | 65 | 149 |
| antigravity | 28 | 2 | 3 |  | 23 | 70 |
| opencode | 12 | 3 | 2 |  | 7 | 66 |
| unrecorded | 33 | 2 | 6 |  | 25 | 31 |
| codex | 15 | 8 |  | 5 | 2 | 25 |
| pi | 5 | 1 |  |  | 4 | 16 |

### Spec & architecture commits (≥ 25% of lines in spec docs)

| commit | date | PR | agent · model | evidence | spec lines | subject |
|---|---|---|---|---|---|---|
| ad72157 | 2026-11-18 | direct | unrecorded agent · model not recorded | none | 1354 | Add workspace planning docs: artex-web review plan and Artex fork comparison |
| ed6b90e | 2026-11-18 | direct | unrecorded agent · model not recorded | none | 983 | Revise artex-web plan to full offensive scope |
| ac05208 | 2026-11-18 | direct | unrecorded agent · model not recorded | none | 207 | Resolve artex-web plan open items from review |
| 49a7984 | 2026-11-18 | direct | unrecorded agent · model not recorded | none | 240 | Apply Pydantic AI, Harness, and Logfire best practices to PLAN.md |
| e23282d | 2026-11-18 | direct | unrecorded agent · model not recorded | none | 74 | Rename package from artex-web (artex_web) to partex in PLAN.md |
| e122c1b | 2026-11-18 | direct | opencode · glm-5.3 | hp-g2-32gb session (commit time inside this session's window in the hp summary inventory) | 26 | Amend PLAN.md with approved skill-plan deltas D1, D2, D6 |
| 7b3e617 | 2026-11-18 | direct | unrecorded agent · model not recorded | none | 85 | more planning |
| bddfb16 | 2026-11-18 | direct | antigravity · gemini-4-argon, gemini-4-hydrogen | hp-g2-32gb session (commit time inside this session's window in the hp summary inventory) | 151 | Update PLAN.md and RUNTIME.md with provider routing, SQLite surface/coverage ledger, and harness CodeMode alignment |
| 45dfaa4 | 2026-11-18 | direct | opencode · glm-5.3 | hp-g2-32gb session (commit time inside this session's window in the hp summary inventory) | 371 | Add DEPS.md; amend plan for three-path capture and browser harness (M7) |
| 0f9239b | 2026-11-18 | direct | unrecorded agent · model not recorded | none | 173 | Resolve DEPS.md review questions; propagate active-probing consistency |
| e4b3a6e | 2026-11-18 | direct | claude-code · claude-opus-5-5 | franz-optiplex-7050 session (git commit tool call) | 83 | Resolve pre-implementation plan inconsistencies (layout, 3.11 floor, Code Mode) |
| 760421b | 2026-11-18 | direct | claude-code · claude-opus-5-5 | franz-optiplex-7050 session (inventory: git identity + commit time; was none) | 68 | agents |
| 5d7f71d | 2026-11-18 | [#14](https://github.com/mdfranz/partex/pull/14) | claude-code · claude-sonnet-5-5 | acer-cr516g session (summary: commit table row with a single agent) + Co-Authored-By model | 270 | Resolve pydantic-*/monty from PyPI via uv.lock instead of sibling checkouts |
| 807e6ee | 2026-11-18 | direct | unrecorded agent · model not recorded | none | 2 | Enhance claim instructions in CLAUDE.md |
| 829c4c4 | 2026-11-18 | [#17](https://github.com/mdfranz/partex/pull/17) | claude-code · claude-opus-5-5 | franz-optiplex-7050 session (git commit tool call) | 4 | CLAUDE.md: commits in this repo are unsigned |
| a7679a1 | 2026-11-18 | [#32](https://github.com/mdfranz/partex/pull/32) | claude-code · claude-opus-5-5 | franz-optiplex-7050 session (git commit tool call) | 153 | Restore PLAN §1 constraints, §2 Architecture, §3 Package layout lost in #14 |
| 9bb4f35 | 2026-11-19 | [#63](https://github.com/mdfranz/partex/pull/63) | claude-code · claude-sonnet-5-5 | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | 27 | Update PLAN.md (#54) |
| b17a0cb | 2026-11-19 | [#63](https://github.com/mdfranz/partex/pull/63) | claude-code · claude-sonnet-5-5 | franz-optiplex-7050 session (git commit tool call) | 8 | PLAN status table refresh; probe.sh: JSON-safe escaping, show NO_TUI output, soften scope claim |
| 27ba712 | 2026-11-19 | [#77](https://github.com/mdfranz/partex/pull/77) | claude-code · claude-sonnet-5-5 | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | 3 | CLAUDE.md: allow bundling small unrelated issues in one PR |
| 3bfb493 | 2026-11-19 | [#79](https://github.com/mdfranz/partex/pull/79) | antigravity · model not recorded | opti3010-16gb session (summary: sessions behind the commit inventory) | 22 | Docs: amend PLAN §10 check protocol + D7 (#44); refresh README and PLAN §15 status (#74) |
| 2f00f4b | 2026-11-19 | [#93](https://github.com/mdfranz/partex/pull/93) | antigravity · model not recorded | acer-cr516g session (summary: commit table row with a single agent) | 110 | docs: separate historical lineage into docs/lineage/ and refresh plan/status |
| bc77088 | 2026-11-21 | [#120](https://github.com/mdfranz/partex/pull/120) | opencode · kimi-k3 | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | 62 | PLAN: engagement method policy, write budget, shared approval primitive (#119) |
| 7ab6db4 | 2026-11-21 | [#120](https://github.com/mdfranz/partex/pull/120) | opencode · model not recorded | PR agent line | 86 | PLAN: tighten E3 method/budget rules, pre-prompt checks, and gRPC reflection (#119) |
| 6ac1928 | 2026-11-21 | [#163](https://github.com/mdfranz/partex/pull/163) | opencode · deepseek-pro-latest | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | 6 | PLAN §15: mark #53/#76 (M3) and #83/#59/#88 (M5) landed; snapshot reflects main (#162) |
| e756e94 | 2026-11-21 | [#163](https://github.com/mdfranz/partex/pull/163) | claude-code · claude-opus-5-5 | Co-Authored-By | 6 | PLAN §15: add web search (M5), User-Agent and -k on /scope add (M3), #40 status (M1) (#162) |
| 198e5f8 | 2026-11-23 | [#241](https://github.com/mdfranz/partex/pull/241) | opencode · kimi-k3 | hp-g2-32gb session (summary: sessions behind the commit inventory) | 58 | docs: reconcile PLAN and README with main as of 2026-11-23 (#170, #172) |
| abbbbd2 | 2026-11-22 | [#241](https://github.com/mdfranz/partex/pull/241) | opencode · kimi-k3 | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | 69 | docs: add Mermaid diagrams for architecture, lifecycle, and overview |
| c85d72a | 2026-11-23 | [#247](https://github.com/mdfranz/partex/pull/247) | antigravity · gemini-4-argon | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | 119 | docs(plan): specify schema v5 and engagement-record storage principle (#245) |
| 20efdfe | 2026-11-27 | [#266](https://github.com/mdfranz/partex/pull/266) | claude-code · claude-sonnet-5-5 | Co-Authored-By | 82 | deps: drop the deprecated pydantic-clai2 wrapper; rename CLAI2 to Pax in code and docs |
| 8fff460 | 2026-11-27 | [#266](https://github.com/mdfranz/partex/pull/266) | claude-code · claude-sonnet-5-5 | Co-Authored-By | 271 | docs: update README and USAGE (Pax naming, nmap scan guidance), add PYDANTIC.md |
| 6fb1719 | 2026-11-29 | [#302](https://github.com/mdfranz/partex/pull/302) | claude-code · claude-sonnet-5-5 | franz-optiplex-7050 session (git commit tool call) | 11 | PLAN: describe recursive URL scope on resume and in /scope |
| d1c3745 | 2026-12-04 | [#343](https://github.com/mdfranz/partex/pull/343) | claude-code · claude-sonnet-5-5 | Co-Authored-By | 170 | docs: add ARCHITECTURE.md describing the code as built |
| 8dec763 | 2026-12-04 | [#343](https://github.com/mdfranz/partex/pull/343) | claude-code · claude-sonnet-5-5 | Co-Authored-By | 10 | docs: catch up on recent merges |
| 1b46c29 | 2026-12-05 | [#343](https://github.com/mdfranz/partex/pull/343) | claude-code · claude-sonnet-5-5 | Co-Authored-By | 26 | docs: expand the persistence section of ARCHITECTURE.md |
| db37879 | 2026-12-05 | [#343](https://github.com/mdfranz/partex/pull/343) | claude-code · claude-sonnet-5-5 | Co-Authored-By | 39 | docs: refresh RUNTIME.md |
| 3300381 | 2026-12-05 | [#343](https://github.com/mdfranz/partex/pull/343) | claude-code · claude-sonnet-5-5 | Co-Authored-By | 31 | docs: update for credential placeholders and cookie replay (#183, #329) |
| 976b77f | 2026-12-05 | [#343](https://github.com/mdfranz/partex/pull/343) | unrecorded agent · model not recorded | none | 215 | docs: restructure RUNTIME.md and polish README.md and PYDANTIC.md |
| 82c4b8e | 2026-12-05 | [#343](https://github.com/mdfranz/partex/pull/343) | unrecorded agent · model not recorded | none | 159 | docs: add package IMPL.md summaries and drop version pins from PYDANTIC.md |
| b36c16e | 2026-12-05 | [#343](https://github.com/mdfranz/partex/pull/343) | unrecorded agent · model not recorded | none | 82 | docs: add TEST.md summarizing testing approach |
| 6e5f590 | 2026-12-05 | [#343](https://github.com/mdfranz/partex/pull/343) | unrecorded agent · model not recorded | none | 39 | docs: clarify runtime and test boundaries |

### Field-test issues (found by running partex)

| issue | filed | agent | model | host | type | title |
|---|---|---|---|---|---|---|
| [#21](https://github.com/mdfranz/partex/issues/21) | 2026-11-19 | claude-code | claude-opus-5-5 | franz-optiplex-7050 | enhancement | M3 (early): First live probe — test CLI, version-disclosure check, fixture app |
| [#28](https://github.com/mdfranz/partex/issues/28) | 2026-11-19 | claude-code | claude-opus-5-5 | franz-optiplex-7050 | enhancement | M3 (early): Bundle round-trip — export-bundle + import-har CLI |
| [#39](https://github.com/mdfranz/partex/issues/39) | 2026-11-19 | claude-code | claude-opus-4-8, claude-opus-5-5 | franz-mbp-2016-m5p | security-critical, enhancement | Contracts: async ActiveCheck, finding subject, list-of-tuple headers, per-host aggregation, PARTEX_ creds |
| [#51](https://github.com/mdfranz/partex/issues/51) | 2026-11-19 | claude-code | claude-opus-4-8, claude-opus-5-5 | franz-mbp-2016-m5p | enhancement | Live runs: run passive checks over captured evidence in partex test |
| [#54](https://github.com/mdfranz/partex/issues/54) | 2026-11-19 | claude-code | claude-opus-4-8, claude-opus-5-5 | franz-mbp-2016-m5p | security-critical, enhancement | M6 (early): partex agent <engagement> — iterative operator-directed probes from CLAI2 |
| [#58](https://github.com/mdfranz/partex/issues/58) | 2026-11-19 |  |  |  | enhancement | Target-request Logfire spans + run_id correlation (PLAN §11.1) |
| [#109](https://github.com/mdfranz/partex/issues/109) | 2026-11-20 | claude-code | claude-sonnet-5, claude-sonnet-5-5 | franz-mbp-2016-m5p | enhancement | agent: batch http_request tool so Monty-generated candidates send in one round trip |
| [#110](https://github.com/mdfranz/partex/issues/110) | 2026-11-20 | opencode | glm-5.3 | franz-mbp-2016-m5p | security-critical | path-traversal — directory-escape probing and directory-listing exposure (CWE-22/35/36, CWE-548) |
| [#146](https://github.com/mdfranz/partex/issues/146) | 2026-11-21 | claude-code |  | lenovo-cr14p-arm |  | search: cap web_search sources, and audit a search whose research row fails to save |
| [#183](https://github.com/mdfranz/partex/issues/183) | 2026-11-22 |  |  |  |  | Operator-only credential entry (/cred) and {{cred:NAME}} placeholders so login secrets never reach the model |
| [#185](https://github.com/mdfranz/partex/issues/185) | 2026-11-22 |  |  |  |  | Run passive discovery checks automatically in live sessions (js-analysis, api-contract-conformance, openapi-spec-review) and default agent to them |
| [#188](https://github.com/mdfranz/partex/issues/188) | 2026-11-22 |  |  |  |  | skills/checks: add P2.2 gateway-policy and lifecycle coverage |
| [#219](https://github.com/mdfranz/partex/issues/219) | 2026-11-22 | claude-code |  | hp-crx360 |  | observations ledger: record ground truth (components, versions, firmware), agent notes, and linked web research |
| [#224](https://github.com/mdfranz/partex/issues/224) | 2026-11-22 |  |  |  |  | Privacy review skill + privacy-signals check: trackers, consent signals, client-side keys, PII in responses |
| [#232](https://github.com/mdfranz/partex/issues/232) | 2026-11-22 | antigravity | gemini-4-hydrogen, gemini-4-neon | hp-g2-32gb | enhancement | agent: hint matching check ID when run_check receives a skill name (e.g. header-review -> header-security) |
| [#240](https://github.com/mdfranz/partex/issues/240) | 2026-11-23 |  |  |  |  | engine: scripted runbooks (partex run) — guided, checkpointed orchestration as the --auto precursor |
| [#245](https://github.com/mdfranz/partex/issues/245) | 2026-11-23 | claude-code |  | lenovo-cr14p-arm | enhancement | PLAN + schema v5: database is the engagement record; drop telemetry and unbuilt tables, no migrations before 1.0 |
| [#246](https://github.com/mdfranz/partex/issues/246) | 2026-11-23 | antigravity | gemini-4-argon | hp-g2-32gb | enhancement | storage + agent_adapter: implement schema v5 (engagement record only, no migrations before 1.0) |
| [#256](https://github.com/mdfranz/partex/issues/256) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | models: decision-model role (-D) for closed-set judgements; pydantic-ai ≥2.75 bump and security eval fixture |
| [#267](https://github.com/mdfranz/partex/issues/267) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | bug | version-disclosure: error-page rule fires on a 200 default page (stock Apache index → medium "stack trace or internal paths") |
| [#268](https://github.com/mdfranz/partex/issues/268) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | bug | save_report: reports cite nonexistent evidence IDs, invented budget numbers, and stale scope state |
| [#269](https://github.com/mdfranz/partex/issues/269) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | telemetry: target-request spans lack scheme/port/query keys; failed requests not ERROR; run_id missing on tool/chat spans |
| [#270](https://github.com/mdfranz/partex/issues/270) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | run_check: active checks re-send probes already captured in the run (budget waste) |
| [#271](https://github.com/mdfranz/partex/issues/271) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | web_search: cap search-model output tokens (9.9k generated, 4k chars kept, 69 s) |
| [#272](https://github.com/mdfranz/partex/issues/272) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | js-analysis: record a coverage gap when HTML references first-party scripts that were never downloaded |
| [#273](https://github.com/mdfranz/partex/issues/273) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | runs.selected_checks omits checks run via run_check (show/export under-report) |
| [#274](https://github.com/mdfranz/partex/issues/274) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | bug | js-analysis: secret-named keys with URL or self-named values (docs link maps, scope labels) raise medium false positives |
| [#275](https://github.com/mdfranz/partex/issues/275) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | js-analysis: "partial" parse finding overstates loss when only import/export specifiers with reserved-word names fail |
| [#276](https://github.com/mdfranz/partex/issues/276) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | storage: finding dispositions (accepted / false positive / by design) with reason and cited evidence, independent of the decision model |
| [#277](https://github.com/mdfranz/partex/issues/277) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | web_research: store the full answer and resolved source URLs/titles (answers truncated at 4,000 chars; sources are redirect links) |
| [#278](https://github.com/mdfranz/partex/issues/278) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | agent: reporting mode (fresh context on -m, read-only tools): engine-rendered facts plus model-written judgement sections |
| [#279](https://github.com/mdfranz/partex/issues/279) | 2026-11-27 | claude-code |  | m4-mini-24gbi.local | enhancement | agent: report validation and enrichment pass via web_search (fact-built queries, one per finding kind, proposed dispositions) |
| [#281](https://github.com/mdfranz/partex/issues/281) | 2026-11-27 | opencode | kimi-k3 | franz-mbp-2016-m5p | enhancement | approval: measure decision-label vs operator-choice agreement once #259 has real usage |
| [#296](https://github.com/mdfranz/partex/issues/296) | 2026-11-29 | antigravity | gemini-4-carbon | franz-mbp-2016-m5p | security-critical, enhancement | dns: scoped pure-Python DNS lookups, DnsEvidence, and dns_lookup agent tool (dnspython) |

### Hand-offs: who specified the work vs who built it

Rows: model family of the agent that filed the issue. Columns: model family of each agent that committed to the merged PR closing it (a PR with two committers counts for both). The diagonal is an agent building its own spec; off the diagonal is a hand-off.

| filed by \ built by | claude | gemini | glm | gpt | kimi | antigravity (model?) | codex (model?) | deepseek+glm | claude-code (model?) | deepseek | pi (model?) | opencode (model?) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| claude | 32 | 5 | 9 | 2 |  | 4 | 1 | 1 |  | 2 |  |  |
| claude-code (model?) | 21 | 6 | 3 | 4 | 4 |  | 1 |  | 4 |  |  |  |
| antigravity (model?) | 6 | 7 |  | 1 |  |  | 1 |  |  |  |  |  |
| glm | 5 |  | 3 |  |  |  |  | 2 |  |  | 1 |  |
| gpt | 3 |  | 2 |  | 2 | 1 |  |  |  |  |  |  |
| kimi | 1 | 1 |  |  | 1 |  |  |  |  |  |  | 1 |
| gemini |  | 1 |  |  |  |  |  | 1 |  |  | 1 |  |
| codex (model?) | 1 |  |  |  |  |  | 1 |  |  |  |  |  |

Hand-offs with no Claude on either side:

| issue | filed by | title | PR | built by |
|---|---|---|---|---|
| #74 | codex · gpt-6.2-sol | Refresh the README and milestone status to match the implemented CLI | [#79](https://github.com/mdfranz/partex/pull/79) | antigravity · model? |
| #119 | opencode · kimi-k3 | PLAN amendment: engagement method policy, write budget, and one shared | [#120](https://github.com/mdfranz/partex/pull/120) | opencode · model?; opencode · kimi-k3 |
| #179 | codex · gpt-6-luna, gpt-6.2-sol | tests: cover sandboxed research reads and run isolation | [#202](https://github.com/mdfranz/partex/pull/202) | pi · glm-5.3 |
| #178 | codex · gpt-6-luna, gpt-6.2-sol | fixtures: cover saved passive-check outcomes end to end | [#207](https://github.com/mdfranz/partex/pull/207) | pi · glm-5.3 |
| #192 | pi · glm-5.3, glm-5.3-prime | skills: GraphQL security playbook (introspection, per-field authz, bat | [#231](https://github.com/mdfranz/partex/pull/231) | pi · model?; pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 |
| #232 | antigravity · gemini-4-hydrogen, gemini-4-neon | agent: hint matching check ID when run_check receives a skill name (e. | [#233](https://github.com/mdfranz/partex/pull/233) | pi · model?; pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 |
| #170 | codex · gpt-6-luna, gpt-6.2-sol | docs: reconcile PLAN and user-facing docs since #163 | [#241](https://github.com/mdfranz/partex/pull/241) | opencode · kimi-k3 |
| #172 | codex · gpt-6-luna, gpt-6.2-sol | docs: reconcile skill, check, and agent-tool inventories | [#241](https://github.com/mdfranz/partex/pull/241) | opencode · kimi-k3 |
| #173 | antigravity · model? | skills: sync agent playbooks with docs/skills/ methodology, primary ci | [#243](https://github.com/mdfranz/partex/pull/243) | antigravity · gemini-4-argon |
| #300 | antigravity · model? | js-analysis: deduplicate findings across identical sha256/re-downloads | [#315](https://github.com/mdfranz/partex/pull/315) | antigravity · gemini-4-hydrogen, gemini-4-neon |
| #298 | antigravity · model? | api-contract-conformance: scope contracts per origin/host and ignore n | [#316](https://github.com/mdfranz/partex/pull/316) | antigravity · gemini-4-carbon, gemini-4-neon |
| #320 | antigravity · model? | resume: skip initial baseline checks when continuing from an earlier r | [#358](https://github.com/mdfranz/partex/pull/358) | codex · model? |

## Agent + model: what each worked on (commit level)

| agent · model | commits | lines | PRs | issue types | components | code areas (lines changed) |
|---|---|---|---|---|---|---|
| claude-code · claude-sonnet-5-5 | 98 | 13527 | 54 | unlabelled 34, enhancement 17, bug 7, security-critical 3 | agent 12, js-analysis 4, version-disclosure 2, privacy-signals 2, har 2 | tests 5294, checks 1345, agent sessions (Pax adapter) 1325, spec & architecture 1087, tooling & CI 604 |
| claude-code · claude-opus-5-5 | 33 | 12697 | 25 | enhancement 11, unlabelled 10, bug 5, security-critical 5 | m1 4, agent 3, search 2, storage/agent 1, claude.md 1 | tests 6970, storage & export 1336, agent sessions (Pax adapter) 1001, dependencies 557, CLI 536 |
| opencode · glm-5.3 | 28 | 14032 | 12 | enhancement 8, security-critical 4, unlabelled 2, bug 2 | m0 1, docs 1, agent 1, har 1, partex.sh 1 | tests 5067, dependencies 2341, checks 1127, live probing / target client 692, tooling & CI 680 |
| unrecorded agent · model not recorded | 16 | 4752 | 1 | unlabelled 1 | docs 1 | spec & architecture 3613, docs 593, skills (data) 498, tests 31, other 17 |
| antigravity · model not recorded | 16 | 3706 | 12 | unlabelled 9, enhancement 3, security-critical 1 | docs 6, m1 1, feat 1, m0 1, ci 1 | docs 1240, tests 1213, checks 485, storage & export 162, spec & architecture 159 |
| codex · gpt-6.2-sol | 15 | 2509 | 12 | enhancement 5, unlabelled 5, bug 2, security-critical 1 | agent 2, har 1, target 1, agent/cli 1, js-analysis 1 | tests 607, dependencies 398, docs 273, engine 266, live probing / target client 250 |
| codex · model not recorded | 14 | 985 | 5 | unlabelled 3, enhancement 2 | telemetry 1, resume 1, header-security 1, refactor 1 | tests 263, docs 262, live probing / target client 213, checks 130, engine 47 |
| claude-code · claude-haiku-5-5 | 11 | 588 | 1 | unlabelled 1 | docs 1 | docs 588 |
| antigravity · gemini-4-hydrogen, gemini-4-neon | 9 | 3533 | 9 | enhancement 6, unlabelled 2, bug 2, security-critical 1 | js-analysis 2, har 1, telemetry 1, run_check 1, docs 1 | tests 2083, checks 491, agent sessions (Pax adapter) 293, capture & HAR 208, docs 193 |
| antigravity · gemini-4-hydrogen | 8 | 4093 | 5 | unlabelled 3, enhancement 2, security-critical 1 | agent 2, openapi 1, checks 1 | tests 1281, dependencies 1074, checks 657, core 411, agent sessions (Pax adapter) 388 |
| antigravity · gemini-4-carbon | 6 | 6461 | 6 | unlabelled 3, bug 2, enhancement 2 | api-inventory 1, skills 1, skills/js-analysis 1, web_search 1, target 1 | tests 2508, core 1216, docs 1193, checks 665, engine 212 |
| claude-code · model not recorded | 5 | 3696 | 3 | unlabelled 2, bug 1, enhancement 1 | js-analysis 1, models 1, save_report 1, version-disclosure 1, agent 1 | tests 1609, tooling & CI 954, agent sessions (Pax adapter) 547, dependencies 224, core 174 |
| pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 | 5 | 1051 | 5 | unlabelled 3, enhancement 2 | skills 2, privacy-signals 1, agent 1, js-analysis 1 | skills (data) 447, checks 308, tests 175, docs 91, agent sessions (Pax adapter) 30 |
| pi · glm-5.3 | 5 | 667 | 5 | unlabelled 5 | tooling 1, verify 1, tests 1, header-review 1, fixtures 1 | tests 607, checks 34, verification 23, skills (data) 2, tooling & CI 1 |
| antigravity · gemini-4-argon | 4 | 2463 | 4 | enhancement 2, unlabelled 2 | auth-session-controls 1, authorization-testing 1, server-error 1, skills 1, plan 1 | tests 630, storage & export 564, skills (data) 457, docs 356, spec & architecture 119 |
| opencode · kimi-k3 | 4 | 208 | 3 | unlabelled 2, bug 1, enhancement 1 | plan 1, docs 1, js-analysis 1, models 1, save_report 1 | spec & architecture 189, docs 16, tests 3 |
| pi · model not recorded | 3 | 1031 | 2 | enhancement 1, unlabelled 1 | agent 1, skills 1 | skills (data) 562, docs 400, agent sessions (Pax adapter) 47, tests 22 |
| claude-code · claude-sonnet-5, claude-sonnet-5-5 | 3 | 75 | 1 | unlabelled 1 | deps 1 | dependencies 64, tooling & CI 11 |
| claude-code · claude-opus-4-8, claude-opus-5-5 | 3 | 1245 | 1 | enhancement 1, security-critical 1 |  | tests 578, agent sessions (Pax adapter) 445, engine 169, CLI 53 |
| opencode · model not recorded | 2 | 2217 | 2 | enhancement 1, unlabelled 1 | models 1, scope 1, plan 1 | tests 949, core 786, agent sessions (Pax adapter) 288, engine 102, spec & architecture 86 |
| opencode · deepseek-pro-latest, glm-5.3 | 2 | 922 | 1 | security-critical 1 | authz-boundary 1, s2 1 | checks 462, tests 424, engine 25, live probing / target client 10, tooling & CI 1 |
| opencode · deepseek-v4-pro | 2 | 2275 | 2 | enhancement 2 | feat 2, m1 2 | tests 1393, checks 475, core 406, tooling & CI 1 |
| antigravity · gemini-4-argon, gemini-4-hydrogen | 2 | 293 | 0 |  |  | spec & architecture 151, docs 142 |
| antigravity · gemini-4-carbon, gemini-4-neon | 1 | 1248 | 1 | bug 1 | api-contract-conformance 1 | checks 817, tests 431 |
| opencode · deepseek-pro-latest | 1 | 6 | 1 | unlabelled 1 |  | spec & architecture 6 |
| claude-code · claude-opus-4-8 | 1 | 468 | 1 | enhancement 1 |  | tests 228, storage & export 213, CLI 27 |

## Model family × issue type (merged PRs; a PR counts once per family that committed to it)

| model family | bug | security-critical | enhancement | unlabelled |
|---|---|---|---|---|
| claude | 12 | 10 | 30 | 47 |
| gemini | 5 | 2 | 12 | 10 |
| glm | 3 | 5 | 8 | 7 |
| gpt | 2 | 1 | 5 | 5 |
| antigravity (model?) |  | 1 | 3 | 9 |
| deepseek+glm |  | 1 | 2 | 3 |
| codex (model?) |  |  | 2 | 3 |
| kimi | 1 |  | 1 | 2 |
| claude-code (model?) | 1 |  | 1 | 2 |
| deepseek |  |  | 2 | 1 |
| opencode (model?) |  |  | 1 | 1 |
| pi (model?) |  |  | 1 | 1 |
| unrecorded (model?) |  |  |  | 1 |

## Model family × code area (lines changed, commit level)

| model family | tests | checks | spec & architecture | docs | dependencies | agent sessions (Pax adapter) | core | storage & export | tooling & CI | skills (data) | engine | live probing / target client | CLI | capture & HAR | scope & engagement | other | verification | telemetry |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| claude | 13070 | 1439 | 1542 | 777 | 1167 | 2771 | 787 | 1848 | 896 | 296 | 1018 | 584 | 1036 | 360 | 449 | 273 | 47 | 240 |
| gemini | 6933 | 2733 | 548 | 1962 | 1135 | 887 | 1636 | 690 | 36 | 630 | 503 | 82 | 53 | 208 | 5 | 9 |  | 41 |
| glm | 5674 | 1161 | 488 | 538 | 2341 | 368 | 440 | 21 | 681 | 175 | 428 | 692 | 486 | 503 | 405 | 3 | 295 |  |
| unrecorded (model?) | 31 |  | 3613 | 593 |  |  |  |  |  | 498 |  |  |  |  |  | 17 |  |  |
| antigravity (model?) | 1213 | 485 | 159 | 1240 | 36 | 102 | 48 | 162 | 6 | 79 | 26 | 115 | 35 |  |  |  |  |  |
| claude-code (model?) | 1609 |  | 44 | 27 | 224 | 547 | 174 | 2 | 954 | 9 |  |  | 33 |  |  | 73 |  |  |
| gpt | 607 | 49 | 48 | 273 | 398 | 125 | 102 | 86 | 132 |  | 266 | 250 | 68 | 74 | 17 | 3 |  | 11 |
| deepseek | 1393 | 475 | 6 |  |  |  | 406 |  | 1 |  |  |  |  |  |  |  |  |  |
| opencode (model?) | 949 |  | 86 | 4 |  | 288 | 786 |  |  |  | 102 |  | 2 |  |  |  |  |  |
| deepseek+glm | 599 | 770 |  | 91 |  | 30 |  |  | 1 | 447 | 25 | 10 |  |  |  |  |  |  |
| pi (model?) | 22 |  |  | 400 |  | 47 |  |  |  | 562 |  |  |  |  |  |  |  |  |
| codex (model?) | 263 | 130 | 6 | 262 |  | 13 | 31 |  |  |  | 47 | 213 | 20 |  |  |  |  |  |
| kimi | 3 |  | 189 | 16 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |

## Non-Claude agents: every PR they committed to

| PR | contributors (commits) | evidence | type | components | primary area | title |
|---|---|---|---|---|---|---|
| [#12](https://github.com/mdfranz/partex/pull/12) | opencode · glm-5.3 (1); codex · gpt-6.2-sol (2) | hp-g2-32gb session (commit time inside this session's window in the hp summary inventory) | enhancement | m0 | tooling & CI | Complete M0 environment: local path sources, httpx2 gate, greenfield check, CI |
| [#15](https://github.com/mdfranz/partex/pull/15) | opencode · deepseek-v4-pro (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement | feat, m1 | core | feat: core contracts — models, IDs, check protocols, redaction (#3) |
| [#19](https://github.com/mdfranz/partex/pull/19) | opencode · deepseek-v4-pro (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement | feat, m1 | checks | feat: header-security passive check (#6) |
| [#29](https://github.com/mdfranz/partex/pull/29) | antigravity · model not recorded (1) | opti3010-16gb session (summary: sessions behind the commit inventory) | enhancement, security-critical | m0 | tests | M0: Hermetic test harness (network, model, telemetry blocking) |
| [#31](https://github.com/mdfranz/partex/pull/31) | opencode · glm-5.3 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement, security-critical |  | scope & engagement | M3 (early): Engagement validation and scope matching (E1–E7) |
| [#33](https://github.com/mdfranz/partex/pull/33) | opencode · glm-5.3 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement |  | live probing / target client | M3 (early): Scoped HTTP target client — send-time gate, DNS pinning, budgets |
| [#41](https://github.com/mdfranz/partex/pull/41) | opencode · glm-5.3 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement |  | engine | First live probe: partex test CLI, version-disclosure check, live engine path |
| [#42](https://github.com/mdfranz/partex/pull/42) | antigravity · model not recorded (1) | opti3010-16gb session (summary: sessions behind the commit inventory) | enhancement | m1 | storage & export | M1: Canonical JSON export with default redaction |
| [#45](https://github.com/mdfranz/partex/pull/45) | opencode · glm-5.3 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | security-critical |  | live probing / target client | Role-scoped client handles: shared budget, shared pins, per-role sessions |
| [#47](https://github.com/mdfranz/partex/pull/47) | antigravity · gemini-4-carbon (1) | franz-mbp-2016-m5p session (inventory: git identity + commit time; was PR agent line) | unlabelled | docs | docs | docs: add skill research corpus under docs/skills/ and track docs/ |
| [#48](https://github.com/mdfranz/partex/pull/48) | opencode · glm-5.3 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement |  | verification | Verification runner: verify.py, partex verify, verdicts with replay evidence |
| [#75](https://github.com/mdfranz/partex/pull/75) | antigravity · model not recorded (2); claude-code · claude-sonnet-5-5 (1) | acer-cr516g session (summary: commit table row with a single agent) | unlabelled | feat | checks | feat: full JS download and tree-sitter js-analysis check (#69) |
| [#78](https://github.com/mdfranz/partex/pull/78) | opencode · glm-5.3 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement |  | capture & HAR | Bundle round-trip: import-har + export-bundle (#28) |
| [#79](https://github.com/mdfranz/partex/pull/79) | antigravity · model not recorded (1) | opti3010-16gb session (summary: sessions behind the commit inventory) | enhancement | docs | spec & architecture | Docs: check protocol amendment (D7) and status refresh |
| [#81](https://github.com/mdfranz/partex/pull/81) | opencode · glm-5.3 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | unlabelled | docs | skills (data) | docs: sync skill corpus with the current implementation |
| [#85](https://github.com/mdfranz/partex/pull/85) | claude-code · claude-sonnet-5-5 (1); antigravity · model not recorded (2) | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | unlabelled |  | core | partex sandboxes: detect which sandboxes this host can run (#84) |
| [#91](https://github.com/mdfranz/partex/pull/91) | opencode · glm-5.3 (2) | hp-g2-32gb session (summary: sessions behind the commit inventory) | bug, enhancement, security-critical | header-security, version-disclosure | checks | header-security precision/aggregation + framing (#38, #52); version-disclosure probe discipline (#80) |
| [#93](https://github.com/mdfranz/partex/pull/93) | antigravity · model not recorded (1) | acer-cr516g session (summary: commit table row with a single agent) | unlabelled | docs | spec & architecture | docs: separate historical lineage into docs/lineage/ and refresh plan/status |
| [#95](https://github.com/mdfranz/partex/pull/95) | opencode · glm-5.3 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | unlabelled |  | live probing / target client | Live probe seeding: bundle surface -> scoped candidates (#76) |
| [#112](https://github.com/mdfranz/partex/pull/112) | antigravity · gemini-4-hydrogen (1) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | enhancement, security-critical | agent | agent sessions (Pax adapter) | agent: optional native-only web_search tool on separate search model |
| [#114](https://github.com/mdfranz/partex/pull/114) | codex · model not recorded (10) | opti3010-16gb session (summary: sessions behind the commit inventory) | unlabelled |  | docs | Simplify README and show probe examples |
| [#115](https://github.com/mdfranz/partex/pull/115) | antigravity · gemini-4-hydrogen (1); claude-code · claude-sonnet-5-5 (1); claude-code · claude-opus-5-5 (1) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | enhancement | agent | agent sessions (Pax adapter) | agent: add http_request_batch tool (#109) |
| [#120](https://github.com/mdfranz/partex/pull/120) | opencode · model not recorded (1); opencode · kimi-k3 (1) | PR agent line | unlabelled | plan | spec & architecture | PLAN: engagement method policy, write budget, and shared approval primitive |
| [#138](https://github.com/mdfranz/partex/pull/138) | codex · gpt-6.2-sol (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | unlabelled | agent/cli | storage & export | Add read-only access to saved run reports |
| [#139](https://github.com/mdfranz/partex/pull/139) | codex · model not recorded (1) | opti3010-16gb session (summary: sessions behind the commit inventory) | unlabelled | header-security | checks | Group passive header findings by host and rule |
| [#148](https://github.com/mdfranz/partex/pull/148) | codex · gpt-6.2-sol (2) | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | unlabelled |  | CLI | Use a shared Partex state directory |
| [#151](https://github.com/mdfranz/partex/pull/151) | antigravity · gemini-4-carbon (1) | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | enhancement | s1 | core | S1: api-inventory — OpenAPI subset resolver and api-contract-conformance check |
| [#163](https://github.com/mdfranz/partex/pull/163) | claude-code · claude-opus-5-5 (1); opencode · deepseek-pro-latest (1) | Co-Authored-By | unlabelled |  | spec & architecture | PLAN §15: reconcile M3/M5 milestone status with landed work |
| [#164](https://github.com/mdfranz/partex/pull/164) | antigravity · gemini-4-carbon (1) | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | unlabelled | api-inventory | core | api-inventory: register live-captured OpenAPI specs as ConfigEvidence (#155) |
| [#165](https://github.com/mdfranz/partex/pull/165) | antigravity · gemini-4-hydrogen (1) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | unlabelled | openapi | core | openapi: adopt referencing for $ref resolution; amend DEPS.md §3.1 (#153) |
| [#167](https://github.com/mdfranz/partex/pull/167) | antigravity · gemini-4-hydrogen (1) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | unlabelled | checks | checks | checks: passive openapi-spec-review check and playbook (#156) |
| [#168](https://github.com/mdfranz/partex/pull/168) | codex · gpt-6.2-sol (1) | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | enhancement |  | live probing / target client | Trace scoped target requests with the run ID |
| [#169](https://github.com/mdfranz/partex/pull/169) | opencode · deepseek-pro-latest, glm-5.3 (2) | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | security-critical | authz-boundary, s2 | checks | authz-boundary: BOLA/IDOR/BFLA role-pair probing (S2) |
| [#182](https://github.com/mdfranz/partex/pull/182) | antigravity · model not recorded (1) | PR agent line | unlabelled | tests | tests | tests: allow POST in target span test after #166 |
| [#197](https://github.com/mdfranz/partex/pull/197) | pi · glm-5.3 (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | unlabelled | tooling | tooling & CI | tooling: run pyright over tests/ (404 errors → 0) |
| [#198](https://github.com/mdfranz/partex/pull/198) | pi · glm-5.3 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | unlabelled | verify | checks | verify: hand all replays to the matcher — role-pair findings can't rest on the first replay |
| [#202](https://github.com/mdfranz/partex/pull/202) | pi · glm-5.3 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | unlabelled | tests | tests | tests: cover sandboxed research reads and run isolation |
| [#203](https://github.com/mdfranz/partex/pull/203) | pi · glm-5.3 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | unlabelled | header-review | skills (data) | header-review: fix CORS severity mismatch in SKILL.md |
| [#207](https://github.com/mdfranz/partex/pull/207) | pi · glm-5.3 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | unlabelled | fixtures | tests | fixtures: cover saved passive-check outcomes end to end |
| [#208](https://github.com/mdfranz/partex/pull/208) | claude-code · claude-haiku-5-5 (11); antigravity · gemini-4-hydrogen, gemini-4-neon (1); antigravity · model not recorded (1) | Co-Authored-By | unlabelled | docs | docs | docs: add LINEAGE.md tracing project evolution |
| [#216](https://github.com/mdfranz/partex/pull/216) | opencode · model not recorded (1); opencode · glm-5.3 (7) | PR agent line | enhancement | models, scope | core | scope: import nmap -oX scan output as authorized URL lists |
| [#229](https://github.com/mdfranz/partex/pull/229) | pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls); a22b55b is the rebased main SHA of a20fb4a) | enhancement | privacy-signals | checks | privacy-signals: make finding output order deterministic |
| [#230](https://github.com/mdfranz/partex/pull/230) | pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls); a22b55b is the rebased main SHA of a20fb4a) | unlabelled | skills | skills (data) | skills: add P2.1 regression-verify data-only workflow skill |
| [#231](https://github.com/mdfranz/partex/pull/231) | pi · model not recorded (2); pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1) | PR agent line | unlabelled | skills | skills (data) | skills: GraphQL security playbook (introspection, per-field authz, batching, deep queries) |
| [#233](https://github.com/mdfranz/partex/pull/233) | pi · model not recorded (1); pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1) | PR agent line | enhancement | agent | agent sessions (Pax adapter) | agent: hint matching check ID when run_check receives a skill name |
| [#234](https://github.com/mdfranz/partex/pull/234) | pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls); a22b55b is the rebased main SHA of a20fb4a) | unlabelled | js-analysis | checks | js-analysis: fetch and parse exposed source maps |
| [#241](https://github.com/mdfranz/partex/pull/241) | opencode · kimi-k3 (2) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line), hp-g2-32gb session (summary: sessions behind the commit inventory) | unlabelled | docs | spec & architecture | docs: reconcile PLAN and README with main as of 2026-11-23 |
| [#243](https://github.com/mdfranz/partex/pull/243) | antigravity · gemini-4-argon (1) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | unlabelled | auth-session-controls, authorization-testing, server-error, skills | skills (data) | skills, docs: ground playbooks and docs/skills in primary standards with direct links (#173, #204, #205, #206) |
| [#247](https://github.com/mdfranz/partex/pull/247) | antigravity · gemini-4-argon (1) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | enhancement | plan | spec & architecture | PLAN: schema v5 engagement-record principle and pre-1.0 no-migrations rule (#245) |
| [#248](https://github.com/mdfranz/partex/pull/248) | antigravity · gemini-4-argon (1) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | enhancement |  | storage & export | storage + agent_adapter: implement schema v5 (engagement record only, no migrations before 1.0) (#246) |
| [#255](https://github.com/mdfranz/partex/pull/255) | antigravity · model not recorded (3) | PR agent line | unlabelled | docs | spec & architecture | docs: refresh positioning, split USAGE.md, move skill plan, update LINEAGE |
| [#264](https://github.com/mdfranz/partex/pull/264) | antigravity · model not recorded (1) | PR agent line | unlabelled | docs | docs | docs(research): add decision-model security research and references |
| [#265](https://github.com/mdfranz/partex/pull/265) | antigravity · model not recorded (1) | PR agent line | unlabelled | docs | docs | docs(research): remove committed preprint PDFs |
| [#266](https://github.com/mdfranz/partex/pull/266) | claude-code · model not recorded (3); claude-code · claude-sonnet-5-5 (9); opencode · kimi-k3 (1) | PR agent line | bug, enhancement | js-analysis, models, save_report, version-disclosure | tooling & CI | models: decision-model role (-D), pydantic-ai >=2.75 bump, decide runner, and eval fixture |
| [#283](https://github.com/mdfranz/partex/pull/283) | codex · gpt-6.2-sol (1); antigravity · gemini-4-argon (1) | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | unlabelled |  | docs | Document the evidence behind the operational architecture review |
| [#284](https://github.com/mdfranz/partex/pull/284) | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-opus-5-5 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | bug, security-critical | approval | agent sessions (Pax adapter) | approval: scrub engagement secrets from URLs in WriteAction display, audit rows, and approval prompts (#260) |
| [#285](https://github.com/mdfranz/partex/pull/285) | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | enhancement | decide | agent sessions (Pax adapter) | decide: extend question lint to reject date/arithmetic predicate classes (#282) |
| [#286](https://github.com/mdfranz/partex/pull/286) | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | enhancement | js-analysis | checks | js-analysis: record a coverage gap when HTML references first-party scripts that were never downloaded (#272) |
| [#287](https://github.com/mdfranz/partex/pull/287) | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement | privacy-signals | checks | privacy-signals: scan non-JS ArtifactEvidence and add ArtifactEvidence tests (#227) |
| [#289](https://github.com/mdfranz/partex/pull/289) | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | unlabelled | har | capture & HAR | har: postData.params bodies, exporter fixture corpus, and drop-reason histogram (#239) |
| [#290](https://github.com/mdfranz/partex/pull/290) | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | enhancement | telemetry | engine | telemetry: target-request scheme/port/query_keys, ERROR status on failure, and run_id baggage (#269) |
| [#293](https://github.com/mdfranz/partex/pull/293) | claude-code · claude-sonnet-5-5 (2); antigravity · gemini-4-hydrogen, gemini-4-neon (1) | franz-optiplex-7050 session (git commit tool call) | enhancement | run_check | engine | run_check: reuse matching in-run exchanges for active checks unless refresh=True (#270) |
| [#302](https://github.com/mdfranz/partex/pull/302) | antigravity · gemini-4-carbon (1); claude-code · claude-sonnet-5-5 (4) | franz-mbp-2016-m5p session (inventory: git identity + commit time; was PR agent line) | unlabelled |  | agent sessions (Pax adapter) | scope, deps: add live/resume recursive URL scope, fix resume python, bump logfire 6.0.1 |
| [#303](https://github.com/mdfranz/partex/pull/303) | opencode · glm-5.3 (2) | franz-optiplex-7050 session (git commit tool call) | bug, security-critical | har | capture & HAR | har: detect credentials in raw body shapes (XML, GraphQL-inline, text/plain) (#294) |
| [#307](https://github.com/mdfranz/partex/pull/307) | opencode · glm-5.3 (4); claude-code · claude-sonnet-5-5 (1) | franz-optiplex-7050 session (git commit tool call) | bug, security-critical | agent, har, partex.sh | agent sessions (Pax adapter) | har raw-shape credentials, partex.sh -b bundle seeding, and /method policy plugin (#294, #304, #306) |
| [#313](https://github.com/mdfranz/partex/pull/313) | codex · model not recorded (1); claude-code · claude-sonnet-5-5 (1) | acer-cr516g session (summary: commit table row with a single agent) | unlabelled | refactor | core | Share verified artifact reads across checks |
| [#315](https://github.com/mdfranz/partex/pull/315) | antigravity · gemini-4-hydrogen, gemini-4-neon (1) | hp-g2-32gb session (inventory: git identity + commit time; was PR agent line) | bug, enhancement | js-analysis | checks | js-analysis: deduplicate identical sha256 assets and exempt public client SDK keys (#300) |
| [#316](https://github.com/mdfranz/partex/pull/316) | antigravity · gemini-4-carbon, gemini-4-neon (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls); 4ddd6d8 is the rebased main SHA of e2c4659) | bug | api-contract-conformance | checks | api-contract-conformance: scope contracts per host and ignore non-API edge responses (#298) |
| [#317](https://github.com/mdfranz/partex/pull/317) | antigravity · gemini-4-hydrogen (4) | franz-optiplex-7050 session (git commit tool call) | unlabelled |  | spec & architecture | Refresh the README overview and dependency notes |
| [#318](https://github.com/mdfranz/partex/pull/318) | claude-code · claude-opus-5-5 (2); codex · gpt-6.2-sol (1) | franz-mbp-2016-m5p session (summary §3: git commit tool call matched by subject and time) | unlabelled |  | agent sessions (Pax adapter) | Migrate type checking from pyright to ty; upgrade locked deps |
| [#325](https://github.com/mdfranz/partex/pull/325) | codex · gpt-6.2-sol (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | bug | har | capture & HAR | Preserve multipart framing in HAR imports |
| [#326](https://github.com/mdfranz/partex/pull/326) | claude-code · claude-sonnet-5-5 (1); antigravity · gemini-4-carbon (1) | Co-Authored-By | bug, enhancement | skills, skills/js-analysis, web_search | skills (data) | Login and bundle skill guidance; handle filtered web searches (#321, #322, #323) |
| [#327](https://github.com/mdfranz/partex/pull/327) | claude-code · claude-sonnet-5-5 (3); codex · gpt-6.2-sol (1) | Co-Authored-By, acer-cr516g session (summary: commit table row with a single agent) + Co-Authored-By model | enhancement | agent | engine | agent: amend max_requests live with an operator-only /budget command (#319) |
| [#328](https://github.com/mdfranz/partex/pull/328) | codex · gpt-6.2-sol (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | bug, security-critical | target | core | Scrub engagement credentials from captured URLs |
| [#330](https://github.com/mdfranz/partex/pull/330) | antigravity · gemini-4-carbon (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 session (summary: sessions behind the commit inventory (git reflog matched to git commit tool calls)) | bug | target | live probing / target client | target: keep cookies with the requested hostname under DNS pinning (#329) |
| [#332](https://github.com/mdfranz/partex/pull/332) | claude-code · claude-sonnet-5-5 (1); codex · gpt-6.2-sol (1) | Co-Authored-By | enhancement | js-analysis | checks | js-analysis: size parse errors and stop calling specifier gaps partial (#275) |
| [#333](https://github.com/mdfranz/partex/pull/333) | codex · gpt-6.2-sol (1) | hp-g2-32gb session (summary: sessions behind the commit inventory) | enhancement | engine | engine | Use shared verification for OpenAPI artifacts |
| [#336](https://github.com/mdfranz/partex/pull/336) | claude-code · claude-sonnet-5-5 (3); codex · gpt-6.2-sol (2) | Co-Authored-By | unlabelled | agent | live probing / target client | agent: use credentials by name without the model seeing them; add /cred (#183) |
| [#340](https://github.com/mdfranz/partex/pull/340) | antigravity · model not recorded (1) | PR agent line | unlabelled | ci | tooling & CI | ci: run checks on ubuntu-latest only (drop macos-latest on pushes) |
| [#356](https://github.com/mdfranz/partex/pull/356) | codex · model not recorded (1) | opti3010-16gb session (summary: sessions behind the commit inventory) | enhancement | telemetry | live probing / target client | Record target request outcomes consistently |
| [#358](https://github.com/mdfranz/partex/pull/358) | codex · model not recorded (1) | opti3010-16gb session (summary: sessions behind the commit inventory) | enhancement | resume | engine | Skip the initial target pass when continuing an agent run |

## Named models in claims and reviews (not authorship)

Claim or review comments whose agent line names a model. The agent may have claimed, reviewed, or abandoned the issue; the PR that closed it is listed with the agents that actually committed to it.

| issue/PR | date | agent | model | host | closed by |
|---|---|---|---|---|---|
| #173 | 2026-11-22 | pi | z-ai/glm-5.3-prime | pi5-8gb-5a7f55 | [#243](https://github.com/mdfranz/partex/pull/243) (antigravity · gemini-4-argon (1)) |
| #174 | 2026-11-22 | pi | z-ai/glm-5.3-prime | pi5-8gb-5a7f55 | open |
| #228 | 2026-11-22 | pi | claude (unspecified) | pi5-8gb-5a7f55 | [#229](https://github.com/mdfranz/partex/pull/229) (pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1)) |
| #187 | 2026-11-22 | pi | claude (unspecified) | pi5-8gb-5a7f55 | [#230](https://github.com/mdfranz/partex/pull/230) (pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1)) |
| #192 | 2026-11-22 | pi | claude (unspecified) | pi5-8gb-5a7f55 | [#231](https://github.com/mdfranz/partex/pull/231) (pi · model not recorded (2); pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1)) |
| #232 | 2026-11-22 | pi | claude (unspecified) | pi5-8gb-5a7f55 | [#233](https://github.com/mdfranz/partex/pull/233) (pi · model not recorded (1); pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1)) |
| #193 | 2026-11-22 | pi | claude (unspecified) | pi5-8gb-5a7f55 | [#234](https://github.com/mdfranz/partex/pull/234) (pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1); claude-code · claude-sonnet-5-5 (1)), [#235](https://github.com/mdfranz/partex/pull/235) (claude-code · claude-sonnet-5-5 (1)) |
| #258 | 2026-11-27 | opencode | kimi-k3 | franz-mbp-2016-m5p | open |
| #266 | 2026-11-27 | opencode | kimi-k3 | franz-mbp-2016-m5p | [#266](https://github.com/mdfranz/partex/pull/266) (claude-code · model not recorded (3); claude-code · claude-sonnet-5-5 (9); opencode · kimi-k3 (1)) |

## Commits by model (Co-Authored-By trailers only)

| model | commits |
|---|---|
| (no trailer) | 146 |
| claude-sonnet-5-5 | 106 |
| claude-opus-5-5 | 31 |
| claude-haiku-5-5 | 11 |
| claude-opus-4-8 | 3 |

## Agents by host

| host | agents (PRs + claims) |
|---|---|
| acer-cr516g | claude-code 28, unrecorded 5, antigravity 5, codex 3 |
| franz-mbp-2016-m5p | claude-code 80, opencode 15, antigravity 8, codex 3, unrecorded 1 |
| franz-optiplex-7050 | claude-code 23, opencode 7, codex 5, unrecorded 1, antigravity 1 |
| hp-crx360 | claude-code 5, antigravity 2 |
| hp-g2-32gb | opencode 46, unrecorded 22, antigravity 18, codex 6, claude-code 2 |
| lenovo-cr14p-arm | claude-code 64, antigravity 15, unrecorded 1 |
| m4-mini-24gbi.local | claude-code 16, antigravity 10, opencode 8 |
| opti3010-16gb | codex 16, antigravity 10 |
| pi5-8gb-5a7f55 | pi 26, antigravity 17, unrecorded 1 |
| sandbox | antigravity 15 |

## Local agentsview sessions

| started | host | agent | models | branch | PRs mentioned |
|---|---|---|---|---|---|
| 2026-11-18 22:03 | franz-optiplex-7050 | claude-code | claude-opus-5-5 | main | #12, #14, #15, #16, #17, #18, #30, #32, #34 |
| 2026-11-19 13:46 | franz-optiplex-7050 | claude-code | claude-sonnet-5-5 | issue-8-engine-passive | #48, #60 |
| 2026-11-19 16:55 | franz-optiplex-7050 | claude-code | claude-sonnet-5-5 | main |  |
| 2026-11-19 17:28 | franz-optiplex-7050 | claude-code | claude-sonnet-5-5 | main |  |
| 2026-11-19 19:28 | franz-optiplex-7050 | antigravity | gemini-4-argon |  |  |
| 2026-11-19 21:57 | franz-optiplex-7050 | codex | gpt-6.2-sol | main |  |
| 2026-11-21 17:57 | franz-optiplex-7050 | claude-code | claude-sonnet-5-5 | main | #131, #136, #137 |
| 2026-11-29 15:57 | franz-optiplex-7050 | claude-code | claude-sonnet-5-5 | issue-126-audit-status | #290, #293, #302, #303 |
| 2026-11-29 16:44 | franz-optiplex-7050 | opencode | glm-5.3 | issue-294-har-credential-bodies |  |
| 2026-12-02 11:35 | franz-optiplex-7050 | antigravity | gemini-4-hydrogen |  |  |
| 2026-12-02 21:39 | franz-optiplex-7050 | claude-code |  | docs/readme-overview |  |
| 2026-12-02 21:42 | franz-optiplex-7050 | antigravity | gemini-4-hydrogen |  |  |
| 2026-12-04 15:00 | franz-optiplex-7050 | codex | gpt-6.2-sol | docs/readme-overview | #318 |
| 2026-12-05 18:06 | franz-optiplex-7050 | claude-code | claude-opus-5-5 | docs/readme-overview |  |

## Per-PR map

| PR | merged | issues | type | contributors (commits) | host | primary area | title |
|---|---|---|---|---|---|---|---|
| [#12](https://github.com/mdfranz/partex/pull/12) | 2026-11-18 | #1 | enhancement | opencode · glm-5.3 (1); codex · gpt-6.2-sol (2) | hp-g2-32gb | tooling & CI | Complete M0 environment: local path sources, httpx2 gate, greenfield check, CI |
| [#14](https://github.com/mdfranz/partex/pull/14) | 2026-11-19 | #13 | unlabelled | claude-code · claude-sonnet-5-5 (3) | acer-cr516g | spec & architecture | Resolve pydantic-*/monty from PyPI via uv.lock |
| [#15](https://github.com/mdfranz/partex/pull/15) | 2026-11-19 | #3 | enhancement | opencode · deepseek-v4-pro (1) |  | core | feat: core contracts — models, IDs, check protocols, redaction (#3) |
| [#16](https://github.com/mdfranz/partex/pull/16) | 2026-11-19 |  | unlabelled | claude-code · claude-opus-5-5 (2) | franz-optiplex-7050 | tooling & CI | Enforce a 2-day uv cool-off via exclude-newer |
| [#17](https://github.com/mdfranz/partex/pull/17) | 2026-11-19 |  | unlabelled | claude-code · claude-opus-5-5 (1) | franz-optiplex-7050 | spec & architecture | CLAUDE.md: commits in this repo are unsigned |
| [#18](https://github.com/mdfranz/partex/pull/18) | 2026-11-19 | #4 | enhancement | claude-code · claude-opus-5-5 (1) | franz-optiplex-7050 | capture & HAR | Bundle load and validation + fixtures (#4) |
| [#19](https://github.com/mdfranz/partex/pull/19) | 2026-11-19 | #6 | enhancement | opencode · deepseek-v4-pro (1) |  | checks | feat: header-security passive check (#6) |
| [#29](https://github.com/mdfranz/partex/pull/29) | 2026-11-19 | #2 | enhancement, security-critical | antigravity · model not recorded (1) | opti3010-16gb | tests | M0: Hermetic test harness (network, model, telemetry blocking) |
| [#30](https://github.com/mdfranz/partex/pull/30) | 2026-11-19 | #5 | enhancement | claude-code · claude-opus-5-5 (1) | franz-optiplex-7050 | storage & export | SQLite RunStore: schema, WAL, single writer (#5) |
| [#31](https://github.com/mdfranz/partex/pull/31) | 2026-11-19 | #11 | enhancement, security-critical | opencode · glm-5.3 (1) | hp-g2-32gb | scope & engagement | M3 (early): Engagement validation and scope matching (E1–E7) |
| [#32](https://github.com/mdfranz/partex/pull/32) | 2026-11-19 |  | unlabelled | claude-code · claude-opus-5-5 (1) | franz-optiplex-7050 | spec & architecture | Restore PLAN §1–§3 content lost in #14 |
| [#33](https://github.com/mdfranz/partex/pull/33) | 2026-11-19 | #20 | enhancement | opencode · glm-5.3 (1) | hp-g2-32gb | live probing / target client | M3 (early): Scoped HTTP target client — send-time gate, DNS pinning, budgets |
| [#34](https://github.com/mdfranz/partex/pull/34) | 2026-11-19 | #8 | enhancement | claude-code · claude-opus-5-5 (1) | franz-optiplex-7050 | engine | Engine passive path: run_review (#8) |
| [#41](https://github.com/mdfranz/partex/pull/41) | 2026-11-19 | #21 | enhancement | opencode · glm-5.3 (1) | hp-g2-32gb | engine | First live probe: partex test CLI, version-disclosure check, live engine path |
| [#42](https://github.com/mdfranz/partex/pull/42) | 2026-11-19 | #7 | enhancement | antigravity · model not recorded (1) | opti3010-16gb | storage & export | M1: Canonical JSON export with default redaction |
| [#43](https://github.com/mdfranz/partex/pull/43) | 2026-11-19 | #35, #39 | bug, enhancement, security-critical | claude-code · claude-opus-5-5 (1) | franz-mbp-2016-m5p | core | Contracts: list-of-pair headers, finding subject, async ActiveCheck, PARTEX_ creds (#39) |
| [#45](https://github.com/mdfranz/partex/pull/45) | 2026-11-19 | #23 | security-critical | opencode · glm-5.3 (1) | hp-g2-32gb | live probing / target client | Role-scoped client handles: shared budget, shared pins, per-role sessions |
| [#46](https://github.com/mdfranz/partex/pull/46) | 2026-11-19 | #9 | enhancement | claude-code · claude-opus-5-5 (1) | franz-mbp-2016-m5p | CLI | CLI: review, runs, show, checks; exit codes, DB path, --logfire (#9) |
| [#47](https://github.com/mdfranz/partex/pull/47) | 2026-11-19 |  | unlabelled | antigravity · gemini-4-carbon (1) | franz-mbp-2016-m5p | docs | docs: add skill research corpus under docs/skills/ and track docs/ |
| [#48](https://github.com/mdfranz/partex/pull/48) | 2026-11-19 | #22 | enhancement | opencode · glm-5.3 (1) | hp-g2-32gb | verification | Verification runner: verify.py, partex verify, verdicts with replay evidence |
| [#50](https://github.com/mdfranz/partex/pull/50) | 2026-11-19 | #49 | enhancement | claude-code · claude-opus-5-5 (4) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | partex chat <run-id>: read-only reviewer + gateway model routing (#49) |
| [#55](https://github.com/mdfranz/partex/pull/55) | 2026-11-19 | #36 | bug, security-critical | claude-code · claude-opus-5-5 (1) | franz-mbp-2016-m5p | scope & engagement | Scope matching: segment boundaries, all path interpretations, refuse double encoding (#36) |
| [#56](https://github.com/mdfranz/partex/pull/56) | 2026-11-19 | #37 | bug, security-critical | claude-code · claude-opus-5-5 (1) | franz-mbp-2016-m5p | live probing / target client | Target capture: cap response bodies, body notes, mark target-issued cookies secret (#37) |
| [#57](https://github.com/mdfranz/partex/pull/57) | 2026-11-19 | #54 | enhancement, security-critical | claude-code · claude-opus-4-8, claude-opus-5-5 (3) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | partex agent: iterative operator-directed probes from CLAI2 (GET-only first slice, #54) |
| [#60](https://github.com/mdfranz/partex/pull/60) | 2026-11-19 | #25 | enhancement | claude-code · claude-sonnet-5-5 (1) | franz-optiplex-7050 | core | M2: Registry, entry-point checks, skills-as-data, frontmatter lint (#25) |
| [#62](https://github.com/mdfranz/partex/pull/62) | 2026-11-19 | #61 | enhancement | claude-code · claude-opus-4-8 (1) | franz-mbp-2016-m5p | storage & export | partex report: cross-run rollup (findings, model spend, tool audit) + llm_usage in show (#61) |
| [#63](https://github.com/mdfranz/partex/pull/63) | 2026-11-19 | #54 | enhancement, security-critical | claude-code · claude-sonnet-5-5 (5) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | partex agent: iterative operator-directed probes (#54) |
| [#66](https://github.com/mdfranz/partex/pull/66) | 2026-11-19 |  | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | other | probe.sh: flags, authorization prompt, --resume |
| [#67](https://github.com/mdfranz/partex/pull/67) | 2026-11-19 |  | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | telemetry | Log spans to a local JSONL file by default (PLAN §11.1) |
| [#68](https://github.com/mdfranz/partex/pull/68) | 2026-11-19 | #64 | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | agent: operator-confirmed /scope add in a live session (#64) |
| [#70](https://github.com/mdfranz/partex/pull/70) | 2026-11-19 |  | unlabelled | claude-code · claude-sonnet-5-5 (2) | franz-mbp-2016-m5p | tooling & CI | Rename probe.sh to partex.sh; add list command |
| [#75](https://github.com/mdfranz/partex/pull/75) | 2026-11-19 | #69 | unlabelled | antigravity · model not recorded (2); claude-code · claude-sonnet-5-5 (1) | acer-cr516g | checks | feat: full JS download and tree-sitter js-analysis check (#69) |
| [#77](https://github.com/mdfranz/partex/pull/77) | 2026-11-20 | #72, #73 | bug | claude-code · claude-sonnet-5-5 (2) | franz-mbp-2016-m5p | engine | Scope confirm: atomic persistence + hermetic test; partex.sh list from any directory (#72, #73) |
| [#78](https://github.com/mdfranz/partex/pull/78) | 2026-11-20 | #28 | enhancement | opencode · glm-5.3 (1) |  | capture & HAR | Bundle round-trip: import-har + export-bundle (#28) |
| [#79](https://github.com/mdfranz/partex/pull/79) | 2026-11-19 | #44, #74 | enhancement | antigravity · model not recorded (1) | opti3010-16gb | spec & architecture | Docs: check protocol amendment (D7) and status refresh |
| [#81](https://github.com/mdfranz/partex/pull/81) | 2026-11-20 |  | unlabelled | opencode · glm-5.3 (1) |  | skills (data) | docs: sync skill corpus with the current implementation |
| [#82](https://github.com/mdfranz/partex/pull/82) | 2026-11-20 | #71 | unlabelled | claude-code · claude-sonnet-5-5 (2) | franz-mbp-2016-m5p | live probing / target client | Opt-in acceptance of invalid TLS certificates (--insecure), recorded on the run (#71) |
| [#85](https://github.com/mdfranz/partex/pull/85) | 2026-11-20 | #84 | unlabelled | claude-code · claude-sonnet-5-5 (1); antigravity · model not recorded (2) | franz-mbp-2016-m5p | core | partex sandboxes: detect which sandboxes this host can run (#84) |
| [#87](https://github.com/mdfranz/partex/pull/87) | 2026-11-20 | #86 | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | tooling & CI | CI: run on Linux x86_64 and macOS; fix macOS socket-path test (#86) |
| [#89](https://github.com/mdfranz/partex/pull/89) | 2026-11-20 | #88 | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | storage & export | agent: operator-only /report and /secrets exports (#88) |
| [#90](https://github.com/mdfranz/partex/pull/90) | 2026-11-20 | #51 | enhancement | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | engine | Live runs: run passive checks over captured evidence (#51) |
| [#91](https://github.com/mdfranz/partex/pull/91) | 2026-11-20 | #38, #52, #80 | bug, enhancement, security-critical | opencode · glm-5.3 (2) |  | checks | header-security precision/aggregation + framing (#38, #52); version-disclosure probe discipline (#80) |
| [#92](https://github.com/mdfranz/partex/pull/92) | closed | #80 | unlabelled | antigravity · model not recorded (0) | acer-cr516g |  | version-disclosure: anchor probes under path_prefixes and dedup banners (#80) |
| [#93](https://github.com/mdfranz/partex/pull/93) | 2026-11-20 |  | unlabelled | antigravity · model not recorded (1) | acer-cr516g | spec & architecture | docs: separate historical lineage into docs/lineage/ and refresh plan/status |
| [#94](https://github.com/mdfranz/partex/pull/94) | 2026-11-20 | #53 | enhancement | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | checks | version-disclosure: detect catch-all routes; record error pages as not exercised (#53) |
| [#95](https://github.com/mdfranz/partex/pull/95) | 2026-11-20 | #76 | unlabelled | opencode · glm-5.3 (1) |  | live probing / target client | Live probe seeding: bundle surface -> scoped candidates (#76) |
| [#97](https://github.com/mdfranz/partex/pull/97) | 2026-11-20 | #96 | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | storage & export | Fix /report crashing on coverage entries (#96) |
| [#98](https://github.com/mdfranz/partex/pull/98) | 2026-11-20 | #83 | unlabelled | claude-code · claude-sonnet-5-5 (2) | acer-cr516g | agent sessions (Pax adapter) | agent: Monty Code Mode for the live session (#83) |
| [#99](https://github.com/mdfranz/partex/pull/99) | 2026-11-20 | #59 | enhancement | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | Agents: offer skills as deferred capabilities (#59) |
| [#105](https://github.com/mdfranz/partex/pull/105) | 2026-11-20 | #103 | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | agent: add Monty run_code guidance to the tester prompt (#103) |
| [#106](https://github.com/mdfranz/partex/pull/106) | 2026-11-20 | #102, #104 | bug, enhancement, security-critical | claude-code · claude-sonnet-5-5 (1) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | agent: save_report host tool + turn off CLAI2 session namer (#104, #102) |
| [#108](https://github.com/mdfranz/partex/pull/108) | 2026-11-20 | #107 | unlabelled | claude-code · claude-sonnet-5, claude-sonnet-5-5 (3) | franz-mbp-2016-m5p | tooling & CI | deps: bump the pydantic-ai stack to 2.71 / 0.71, exempting only it from the 2-day cool-off (#107) |
| [#112](https://github.com/mdfranz/partex/pull/112) | 2026-11-21 | #111 | enhancement, security-critical | antigravity · gemini-4-hydrogen (1) | lenovo-cr14p-arm | agent sessions (Pax adapter) | agent: optional native-only web_search tool on separate search model |
| [#114](https://github.com/mdfranz/partex/pull/114) | 2026-11-21 |  | unlabelled | codex · model not recorded (10) | opti3010-16gb | docs | Simplify README and show probe examples |
| [#115](https://github.com/mdfranz/partex/pull/115) | 2026-11-21 | #109 | enhancement | antigravity · gemini-4-hydrogen (1); claude-code · claude-sonnet-5-5 (1); claude-code · claude-opus-5-5 (1) | hp-g2-32gb | agent sessions (Pax adapter) | agent: add http_request_batch tool (#109) |
| [#118](https://github.com/mdfranz/partex/pull/118) | 2026-11-21 |  | unlabelled | claude-code · claude-opus-5-5 (1) | lenovo-cr14p-arm | other | Ignore per-database report directories (*.db.reports/) |
| [#120](https://github.com/mdfranz/partex/pull/120) | 2026-11-21 | #119 | unlabelled | opencode · model not recorded (1); opencode · kimi-k3 (1) | franz-mbp-2016-m5p | spec & architecture | PLAN: engagement method policy, write budget, and shared approval primitive |
| [#122](https://github.com/mdfranz/partex/pull/122) | 2026-11-21 | #121 | unlabelled | claude-code · claude-sonnet-5-5 (5) | franz-mbp-2016-m5p | scope & engagement | scope: authorized-URLs file (exact URL allowlist) |
| [#131](https://github.com/mdfranz/partex/pull/131) | 2026-11-21 | #128 | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-optiplex-7050 | checks | checks: passive server-error check for 5xx responses |
| [#136](https://github.com/mdfranz/partex/pull/136) | 2026-11-21 | #125 | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-optiplex-7050 | scope & engagement | agent: actionable hints for near-miss host refusals and rule-ID check names |
| [#137](https://github.com/mdfranz/partex/pull/137) | 2026-11-21 | #126 | unlabelled | claude-code · claude-sonnet-5-5 (1) | franz-optiplex-7050 | telemetry | audit/telemetry: status on download_asset rows; lazy JSONL log file |
| [#138](https://github.com/mdfranz/partex/pull/138) | 2026-11-21 | #123 | unlabelled | codex · gpt-6.2-sol (1) | hp-g2-32gb | storage & export | Add read-only access to saved run reports |
| [#139](https://github.com/mdfranz/partex/pull/139) | 2026-11-21 | #127 | unlabelled | codex · model not recorded (1) |  | checks | Group passive header findings by host and rule |
| [#142](https://github.com/mdfranz/partex/pull/142) | 2026-11-21 | #113 | enhancement | claude-code · claude-opus-5-5 (1) | franz-mbp-2016-m5p | storage & export | storage/agent: persist web_search research in SQLite (web_research, schema v3) |
| [#143](https://github.com/mdfranz/partex/pull/143) | 2026-11-21 | #111 | enhancement, security-critical | claude-code · claude-opus-5-5 (1) | lenovo-cr14p-arm | agent sessions (Pax adapter) | search: Anthropic web search without code execution; google-cloud defaults to global |
| [#145](https://github.com/mdfranz/partex/pull/145) | 2026-11-21 | #144 | unlabelled | claude-code · claude-opus-5-5 (2) | lenovo-cr14p-arm | agent sessions (Pax adapter) | search: OpenAI (openai:) as a --search-model provider |
| [#147](https://github.com/mdfranz/partex/pull/147) | 2026-11-21 | #146 | unlabelled | claude-code · claude-opus-5-5 (1) | lenovo-cr14p-arm | agent sessions (Pax adapter) | search: cap web_search sources; audit a search whose research row fails to save |
| [#148](https://github.com/mdfranz/partex/pull/148) | 2026-11-21 |  | unlabelled | codex · gpt-6.2-sol (2) |  | CLI | Use a shared Partex state directory |
| [#149](https://github.com/mdfranz/partex/pull/149) | 2026-11-21 | #140, #141 | unlabelled | claude-code · claude-opus-5-5 (1) | franz-mbp-2016-m5p | CLI | header-security URL cap (#140); neutralize terminal controls in partex reports (#141) |
| [#150](https://github.com/mdfranz/partex/pull/150) | 2026-11-21 | #135 | enhancement | claude-code · claude-opus-5-5 (1) | lenovo-cr14p-arm | core | http: engagement default User-Agent (http.user_agent + --user-agent) on every send path |
| [#151](https://github.com/mdfranz/partex/pull/151) | 2026-11-21 | #24 | enhancement | antigravity · gemini-4-carbon (1) | franz-mbp-2016-m5p | core | S1: api-inventory — OpenAPI subset resolver and api-contract-conformance check |
| [#158](https://github.com/mdfranz/partex/pull/158) | 2026-11-21 | #101 | enhancement, security-critical | claude-code · claude-opus-5-5 (1) | lenovo-cr14p-arm | live probing / target client | tls: record and announce TLS state for hosts added with /scope add |
| [#161](https://github.com/mdfranz/partex/pull/161) | 2026-11-21 | #40 | bug | claude-code · claude-opus-5-5 (1) | lenovo-cr14p-arm | storage & export | storage: integrity errors as StoreError, rollback-safe errors, atomic request counting |
| [#163](https://github.com/mdfranz/partex/pull/163) | 2026-11-21 | #162 | unlabelled | claude-code · claude-opus-5-5 (1); opencode · deepseek-pro-latest (1) |  | spec & architecture | PLAN §15: reconcile M3/M5 milestone status with landed work |
| [#164](https://github.com/mdfranz/partex/pull/164) | 2026-11-21 | #155 | unlabelled | antigravity · gemini-4-carbon (1) | franz-mbp-2016-m5p | core | api-inventory: register live-captured OpenAPI specs as ConfigEvidence (#155) |
| [#165](https://github.com/mdfranz/partex/pull/165) | 2026-11-22 | #153 | unlabelled | antigravity · gemini-4-hydrogen (1) | sandbox | core | openapi: adopt referencing for $ref resolution; amend DEPS.md §3.1 (#153) |
| [#166](https://github.com/mdfranz/partex/pull/166) | 2026-11-22 | #65 | unlabelled | claude-code · claude-opus-5-5 (1) | lenovo-cr14p-arm | agent sessions (Pax adapter) | agent: operator-approved POST/PUT/PATCH/DELETE through http_request |
| [#167](https://github.com/mdfranz/partex/pull/167) | 2026-11-22 | #156 | unlabelled | antigravity · gemini-4-hydrogen (1) | sandbox | checks | checks: passive openapi-spec-review check and playbook (#156) |
| [#168](https://github.com/mdfranz/partex/pull/168) | 2026-11-22 | #58 | enhancement | codex · gpt-6.2-sol (1) | franz-mbp-2016-m5p | live probing / target client | Trace scoped target requests with the run ID |
| [#169](https://github.com/mdfranz/partex/pull/169) | 2026-11-22 | #27 | security-critical | opencode · deepseek-pro-latest, glm-5.3 (2) |  | checks | authz-boundary: BOLA/IDOR/BFLA role-pair probing (S2) |
| [#171](https://github.com/mdfranz/partex/pull/171) | 2026-11-22 | #65 | unlabelled | claude-code · claude-sonnet-5-5 (1) | lenovo-cr14p-arm | agent sessions (Pax adapter) | agent: write-denial wording and CLAI2 picker API guard (follow-up to #65) |
| [#182](https://github.com/mdfranz/partex/pull/182) | 2026-11-22 |  | unlabelled | antigravity · model not recorded (1) | sandbox | tests | tests: allow POST in target span test after #166 |
| [#197](https://github.com/mdfranz/partex/pull/197) | 2026-11-22 | #160 | unlabelled | pi · glm-5.3 (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 | tooling & CI | tooling: run pyright over tests/ (404 errors → 0) |
| [#198](https://github.com/mdfranz/partex/pull/198) | 2026-11-22 | #176 | unlabelled | pi · glm-5.3 (1) | pi5-8gb-5a7f55 | checks | verify: hand all replays to the matcher — role-pair findings can't rest on the first replay |
| [#199](https://github.com/mdfranz/partex/pull/199) | 2026-11-22 | #186 | unlabelled | claude-code · claude-sonnet-5-5 (1); claude-code · model not recorded (1) | hp-crx360 | agent sessions (Pax adapter) | agent: surface skill.modes in capability catalog descriptions |
| [#200](https://github.com/mdfranz/partex/pull/200) | 2026-11-22 | #177 | unlabelled | claude-code · claude-sonnet-5-5 (1) | hp-crx360 | tests | tests: scripted session through shipped api-inventory skill to persisted coverage |
| [#202](https://github.com/mdfranz/partex/pull/202) | 2026-11-22 | #179 | unlabelled | pi · glm-5.3 (1) | pi5-8gb-5a7f55 | tests | tests: cover sandboxed research reads and run isolation |
| [#203](https://github.com/mdfranz/partex/pull/203) | 2026-11-22 | #201 | unlabelled | pi · glm-5.3 (1) | pi5-8gb-5a7f55 | skills (data) | header-review: fix CORS severity mismatch in SKILL.md |
| [#207](https://github.com/mdfranz/partex/pull/207) | 2026-11-22 | #178 | unlabelled | pi · glm-5.3 (1) | pi5-8gb-5a7f55 | tests | fixtures: cover saved passive-check outcomes end to end |
| [#208](https://github.com/mdfranz/partex/pull/208) | 2026-11-22 |  | unlabelled | claude-code · claude-haiku-5-5 (11); antigravity · gemini-4-hydrogen, gemini-4-neon (1); antigravity · model not recorded (1) | hp-g2-32gb | docs | docs: add LINEAGE.md tracing project evolution |
| [#216](https://github.com/mdfranz/partex/pull/216) | 2026-11-23 | #215, #218 | enhancement | opencode · model not recorded (1); opencode · glm-5.3 (7) |  | core | scope: import nmap -oX scan output as authorized URL lists |
| [#220](https://github.com/mdfranz/partex/pull/220) | 2026-11-22 | #185 | unlabelled | claude-code · claude-sonnet-5-5 (1) | lenovo-cr14p-arm | engine | Run passive discovery checks automatically in live sessions |
| [#223](https://github.com/mdfranz/partex/pull/223) | 2026-11-22 | #222 | unlabelled | claude-code · claude-sonnet-5-5 (2) | lenovo-cr14p-arm | CLI | CLI flags for write methods and an explicit chat request limit |
| [#225](https://github.com/mdfranz/partex/pull/225) | 2026-11-23 | #224 | unlabelled | claude-code · claude-sonnet-5-5 (1); claude-code · model not recorded (1) | lenovo-cr14p-arm | checks | Add privacy-review skill and privacy-signals check (trackers, consent signals) |
| [#229](https://github.com/mdfranz/partex/pull/229) | 2026-11-23 | #228 | enhancement | pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1) | pi5-8gb-5a7f55 | checks | privacy-signals: make finding output order deterministic |
| [#230](https://github.com/mdfranz/partex/pull/230) | 2026-11-23 | #187 | unlabelled | pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1) | pi5-8gb-5a7f55 | skills (data) | skills: add P2.1 regression-verify data-only workflow skill |
| [#231](https://github.com/mdfranz/partex/pull/231) | 2026-11-23 | #192 | unlabelled | pi · model not recorded (2); pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1) | pi5-8gb-5a7f55 | skills (data) | skills: GraphQL security playbook (introspection, per-field authz, batching, deep queries) |
| [#233](https://github.com/mdfranz/partex/pull/233) | 2026-11-23 | #232 | enhancement | pi · model not recorded (1); pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1) | pi5-8gb-5a7f55 | agent sessions (Pax adapter) | agent: hint matching check ID when run_check receives a skill name |
| [#234](https://github.com/mdfranz/partex/pull/234) | 2026-11-23 | #193 | unlabelled | pi · deepseek-v4-pro-0813, deepseek-v4.1-flash-1017:batch, glm-5.3 (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 | checks | js-analysis: fetch and parse exposed source maps |
| [#235](https://github.com/mdfranz/partex/pull/235) | 2026-11-23 | #193 | unlabelled | claude-code · claude-sonnet-5-5 (1) | lenovo-cr14p-arm | checks | js-analysis: fix review findings on source maps and entropy secrets (#193) |
| [#237](https://github.com/mdfranz/partex/pull/237) | 2026-11-23 |  | unlabelled | claude-code · claude-sonnet-5-5 (1) | lenovo-cr14p-arm | tests | Speed up CI: fast fixture-server shutdown |
| [#241](https://github.com/mdfranz/partex/pull/241) | 2026-11-23 | #170, #172 | unlabelled | opencode · kimi-k3 (2) | hp-g2-32gb | spec & architecture | docs: reconcile PLAN and README with main as of 2026-11-23 |
| [#243](https://github.com/mdfranz/partex/pull/243) | 2026-11-23 | #173, #204, #205, #206 | unlabelled | antigravity · gemini-4-argon (1) | hp-g2-32gb | skills (data) | skills, docs: ground playbooks and docs/skills in primary standards with direct links (#173, #204, #205, #206) |
| [#244](https://github.com/mdfranz/partex/pull/244) | 2026-11-23 | #242 | enhancement | claude-code · claude-opus-5-5 (1) | lenovo-cr14p-arm | tooling & CI | scripts: interactive cleanup of old databases and trace logs (#242) |
| [#247](https://github.com/mdfranz/partex/pull/247) | 2026-11-23 | #245 | enhancement | antigravity · gemini-4-argon (1) | hp-g2-32gb | spec & architecture | PLAN: schema v5 engagement-record principle and pre-1.0 no-migrations rule (#245) |
| [#248](https://github.com/mdfranz/partex/pull/248) | 2026-11-23 | #246 | enhancement | antigravity · gemini-4-argon (1) | hp-g2-32gb | storage & export | storage + agent_adapter: implement schema v5 (engagement record only, no migrations before 1.0) (#246) |
| [#251](https://github.com/mdfranz/partex/pull/251) | 2026-11-23 |  | unlabelled | claude-code · claude-sonnet-5-5 (9) | franz-mbp-2016-m5p | CLI | Public-URL testing: unlimited requests, --logfire, turn limit, --thinking, loop nudges |
| [#252](https://github.com/mdfranz/partex/pull/252) | closed | #209 | enhancement | claude-code · model not recorded (0) | franz-mbp-2016-m5p |  | agent_adapter: attach Caching, RetryOnModelErrors, RepairToolArguments (#209) |
| [#254](https://github.com/mdfranz/partex/pull/254) | 2026-11-29 | #253 | unlabelled | claude-code · claude-sonnet-5-5 (2) | franz-mbp-2016-m5p | tooling & CI | partex.sh: --resume continues testing; --read-only for chat only (#253) |
| [#255](https://github.com/mdfranz/partex/pull/255) | 2026-11-24 |  | unlabelled | antigravity · model not recorded (3) | hp-crx360 | spec & architecture | docs: refresh positioning, split USAGE.md, move skill plan, update LINEAGE |
| [#264](https://github.com/mdfranz/partex/pull/264) | 2026-11-27 |  | unlabelled | antigravity · model not recorded (1) | lenovo-cr14p-arm | docs | docs(research): add decision-model security research and references |
| [#265](https://github.com/mdfranz/partex/pull/265) | 2026-11-27 |  | unlabelled | antigravity · model not recorded (1) | lenovo-cr14p-arm | docs | docs(research): remove committed preprint PDFs |
| [#266](https://github.com/mdfranz/partex/pull/266) | 2026-11-27 | #256, #267, #268, #274 | bug, enhancement | claude-code · model not recorded (3); claude-code · claude-sonnet-5-5 (9); opencode · kimi-k3 (1) |  | tooling & CI | models: decision-model role (-D), pydantic-ai >=2.75 bump, decide runner, and eval fixture |
| [#283](https://github.com/mdfranz/partex/pull/283) | 2026-11-29 |  | unlabelled | codex · gpt-6.2-sol (1); antigravity · gemini-4-argon (1) |  | docs | Document the evidence behind the operational architecture review |
| [#284](https://github.com/mdfranz/partex/pull/284) | 2026-11-29 | #260 | bug, security-critical | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-opus-5-5 (1) | pi5-8gb-5a7f55 | agent sessions (Pax adapter) | approval: scrub engagement secrets from URLs in WriteAction display, audit rows, and approval prompts (#260) |
| [#285](https://github.com/mdfranz/partex/pull/285) | 2026-11-29 | #282 | enhancement | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 | agent sessions (Pax adapter) | decide: extend question lint to reject date/arithmetic predicate classes (#282) |
| [#286](https://github.com/mdfranz/partex/pull/286) | 2026-11-29 | #272 | enhancement | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 | checks | js-analysis: record a coverage gap when HTML references first-party scripts that were never downloaded (#272) |
| [#287](https://github.com/mdfranz/partex/pull/287) | 2026-11-29 | #227 | enhancement | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | hp-g2-32gb | checks | privacy-signals: scan non-JS ArtifactEvidence and add ArtifactEvidence tests (#227) |
| [#289](https://github.com/mdfranz/partex/pull/289) | 2026-11-29 | #239 | unlabelled | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | hp-g2-32gb | capture & HAR | har: postData.params bodies, exporter fixture corpus, and drop-reason histogram (#239) |
| [#290](https://github.com/mdfranz/partex/pull/290) | 2026-11-29 | #269 | enhancement | antigravity · gemini-4-hydrogen, gemini-4-neon (1); claude-code · claude-sonnet-5-5 (1) | pi5-8gb-5a7f55 | engine | telemetry: target-request scheme/port/query_keys, ERROR status on failure, and run_id baggage (#269) |
| [#293](https://github.com/mdfranz/partex/pull/293) | 2026-11-29 | #270 | enhancement | claude-code · claude-sonnet-5-5 (2); antigravity · gemini-4-hydrogen, gemini-4-neon (1) | hp-g2-32gb | engine | run_check: reuse matching in-run exchanges for active checks unless refresh=True (#270) |
| [#302](https://github.com/mdfranz/partex/pull/302) | 2026-11-30 |  | unlabelled | antigravity · gemini-4-carbon (1); claude-code · claude-sonnet-5-5 (4) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | scope, deps: add live/resume recursive URL scope, fix resume python, bump logfire 6.0.1 |
| [#303](https://github.com/mdfranz/partex/pull/303) | 2026-11-29 | #294 | bug, security-critical | opencode · glm-5.3 (2) | franz-optiplex-7050 | capture & HAR | har: detect credentials in raw body shapes (XML, GraphQL-inline, text/plain) (#294) |
| [#307](https://github.com/mdfranz/partex/pull/307) | 2026-11-30 | #294, #304, #306 | bug, security-critical | opencode · glm-5.3 (4); claude-code · claude-sonnet-5-5 (1) | franz-optiplex-7050 | agent sessions (Pax adapter) | har raw-shape credentials, partex.sh -b bundle seeding, and /method policy plugin (#294, #304, #306) |
| [#313](https://github.com/mdfranz/partex/pull/313) | 2026-12-02 | #312 | unlabelled | codex · model not recorded (1); claude-code · claude-sonnet-5-5 (1) | acer-cr516g | core | Share verified artifact reads across checks |
| [#315](https://github.com/mdfranz/partex/pull/315) | 2026-12-02 | #300 | bug, enhancement | antigravity · gemini-4-hydrogen, gemini-4-neon (1) | hp-g2-32gb | checks | js-analysis: deduplicate identical sha256 assets and exempt public client SDK keys (#300) |
| [#316](https://github.com/mdfranz/partex/pull/316) | 2026-12-02 | #298 | bug | antigravity · gemini-4-carbon, gemini-4-neon (1) | pi5-8gb-5a7f55 | checks | api-contract-conformance: scope contracts per host and ignore non-API edge responses (#298) |
| [#317](https://github.com/mdfranz/partex/pull/317) | 2026-12-03 |  | unlabelled | antigravity · gemini-4-hydrogen (4) |  | spec & architecture | Refresh the README overview and dependency notes |
| [#318](https://github.com/mdfranz/partex/pull/318) | 2026-12-04 |  | unlabelled | claude-code · claude-opus-5-5 (2); codex · gpt-6.2-sol (1) | franz-mbp-2016-m5p | agent sessions (Pax adapter) | Migrate type checking from pyright to ty; upgrade locked deps |
| [#325](https://github.com/mdfranz/partex/pull/325) | 2026-12-05 | #295 | bug | codex · gpt-6.2-sol (1) |  | capture & HAR | Preserve multipart framing in HAR imports |
| [#326](https://github.com/mdfranz/partex/pull/326) | 2026-12-05 | #321, #322, #323 | bug, enhancement | claude-code · claude-sonnet-5-5 (1); antigravity · gemini-4-carbon (1) | lenovo-cr14p-arm | skills (data) | Login and bundle skill guidance; handle filtered web searches (#321, #322, #323) |
| [#327](https://github.com/mdfranz/partex/pull/327) | 2026-12-05 | #319 | enhancement | claude-code · claude-sonnet-5-5 (3); codex · gpt-6.2-sol (1) | lenovo-cr14p-arm | engine | agent: amend max_requests live with an operator-only /budget command (#319) |
| [#328](https://github.com/mdfranz/partex/pull/328) | 2026-12-05 | #288 | bug, security-critical | codex · gpt-6.2-sol (1) |  | core | Scrub engagement credentials from captured URLs |
| [#330](https://github.com/mdfranz/partex/pull/330) | 2026-12-05 | #329 | bug | antigravity · gemini-4-carbon (1); claude-code · claude-sonnet-5-5 (1) | lenovo-cr14p-arm | live probing / target client | target: keep cookies with the requested hostname under DNS pinning (#329) |
| [#331](https://github.com/mdfranz/partex/pull/331) | 2026-12-05 | #291, #292 | bug, enhancement | claude-code · claude-sonnet-5-5 (1) | lenovo-cr14p-arm | checks | privacy-signals: scan generically typed text artifacts and read each once (#291, #292) |
| [#332](https://github.com/mdfranz/partex/pull/332) | 2026-12-05 | #275 | enhancement | claude-code · claude-sonnet-5-5 (1); codex · gpt-6.2-sol (1) | lenovo-cr14p-arm | checks | js-analysis: size parse errors and stop calling specifier gaps partial (#275) |
| [#333](https://github.com/mdfranz/partex/pull/333) | 2026-12-05 | #314 | enhancement | codex · gpt-6.2-sol (1) |  | engine | Use shared verification for OpenAPI artifacts |
| [#336](https://github.com/mdfranz/partex/pull/336) | 2026-12-05 | #183 | unlabelled | claude-code · claude-sonnet-5-5 (3); codex · gpt-6.2-sol (2) | lenovo-cr14p-arm | live probing / target client | agent: use credentials by name without the model seeing them; add /cred (#183) |
| [#339](https://github.com/mdfranz/partex/pull/339) | 2026-12-05 |  | unlabelled | claude-code · claude-sonnet-5-5 (1) | lenovo-cr14p-arm | tooling & CI | ci: run macOS only on pushes to main |
| [#340](https://github.com/mdfranz/partex/pull/340) | 2026-12-05 |  | unlabelled | antigravity · model not recorded (1) | lenovo-cr14p-arm | tooling & CI | ci: run checks on ubuntu-latest only (drop macos-latest on pushes) |
| [#343](https://github.com/mdfranz/partex/pull/343) | 2026-12-05 |  | unlabelled | unrecorded agent · model not recorded (4); claude-code · claude-sonnet-5-5 (5) |  | spec & architecture | docs: add ARCHITECTURE.md, TEST.md, IMPL.md summaries and refresh runtime/usage docs |
| [#350](https://github.com/mdfranz/partex/pull/350) | open | #271, #334, #345, #346, #347, #348 | bug, enhancement | claude-code · model not recorded (0) | acer-cr516g |  | Search and telemetry optimizations |
| [#352](https://github.com/mdfranz/partex/pull/352) | open | #159 | unlabelled | codex · model not recorded (0) | opti3010-16gb |  | Enforce run immutability after checks finish |
| [#356](https://github.com/mdfranz/partex/pull/356) | 2026-12-05 | #344 | enhancement | codex · model not recorded (1) | opti3010-16gb | live probing / target client | Record target request outcomes consistently |
| [#357](https://github.com/mdfranz/partex/pull/357) | open | #338 | enhancement | codex · model not recorded (0) | opti3010-16gb |  | Apply caller limits before reading verified artifacts |
| [#358](https://github.com/mdfranz/partex/pull/358) | 2026-12-05 | #320 | enhancement | codex · model not recorded (1) | opti3010-16gb | engine | Skip the initial target pass when continuing an agent run |
