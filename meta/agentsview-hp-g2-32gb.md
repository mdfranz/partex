# Partex agent work on `hp-g2-32gb`

**Generated:** 2026-12-05  
**Host:** `hp-g2-32gb`  
**Tooling:** `agentsview v0.48.0`  
**Window:** `2026-11-18T17:16:26Z` – `2026-12-05T18:29:49Z` (18 calendar days, 9 active days)

---

## 1. Archive Coverage & Executive Summary

The local AgentsView archive on `hp-g2-32gb` contains **36 `partex` session records** (33 interactive human sessions and 3 `antigravity-cli` subagent sessions) across three harnesses: `antigravity-cli` (18), `opencode` (10), and `codex` (8). An on-disk audit confirms no missing harnesses on this host: `claude`, `pi`, `gemini-cli`, and `cursor` directories are not present; `~/.codex/sessions` has 8 `.jsonl` files (8/8 matched 1-for-1 in `agentsview`); `~/.local/share/opencode/opencode.db` is indexed (`10` `partex` sessions); and `~/.gemini/antigravity-cli/conversations/` has 21 `.db` files. (One non-`partex` session in `tmp` queried `partex` via `agentsview` and is excluded from project totals.)

Combining `agentsview`'s `commit_links` table (22 records, covering `codex` and `opencode`) with `git commit` commands recorded in `tool_calls` (which captures `antigravity-cli` and pre-`commit_links` sessions) yields **45 unique attributable non-merge commits** (43 reachable from `main`, plus 2 pre-rebase commits `fe5367b` and `69f3f31`). Those 43 commits represent **14.5% of the 297 non-merge commits** added to `main` since November 18. By hand-classified intent, the 45 commits comprise **16 fixes/hardening**, **12 features**, **12 documentation/skill-plan updates**, and **5 test/CI/tooling additions**. Excluding `uv.lock`, the 45 commits changed **+15,607 / -1,093 LOC** (net **+14,514**):

- **By area (added + removed, excl. `uv.lock`):** tests & fixtures `7,647`; core engine, CLI, network & storage `4,355`; checks `1,710`; documentation `1,580`; scripts, CI & dependencies `890`; agent adapter `345`; skills `173`.

| Metric | Value | Source |
|---|---:|---|
| Total sessions | **36** (33 interactive, 3 subagent, 0 automated) | `report-stats.json` |
| Total messages | **4,213** (215 user messages) | `report-stats.json` |
| Active / Agent minutes | **1,128.15 min** active (18.80 h) / **1,212.54 min** agent (20.21 h) | `report-activity.json` |
| Total output tokens | **1,842,495** | `report-activity.json` |
| Total estimated cost | **$120.87** ($115.58 interactive + $5.28 subagent) | `report-activity.json` |
| Distinct models used | **11** across 3 agent harnesses | `report-activity.json` |
| Total tool calls | **4,201** | `report-stats.json` |
| Attributed non-merge commits | **45** (43 reachable from `main`) | `sessions.db` + `git log` |
| Repo-wide outcomes (window) | **337** commits, **+43,218 / -6,667** LOC, **92** PRs opened / **88** merged | `report-stats.json` |

> **Cost accounting note:** `report-activity.json` reports **$120.87** (`120,866,888` microdollars) across `2026-11-18`–`2026-12-06`. Summing `session-usage-own.json` (`agentsview session usage-batch --own-only`) yields **$120.92**, with the ~$0.05 delta reflecting the in-progress session at collection time.

---

## 2. Agent Portfolio Breakdown

| Agent | Sessions (Human / Sub) | Attributed Commits | Messages (User) | Output Tokens | Agent Min (Int / Sub) | Cost (`activity`) | Cost Share | Avg Health | Grades |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `antigravity-cli` | 18 (15 / 3) | 5 | 2,191 (77) | 796,507 | 626.0 (557.6 / 68.4) | $46.93 | 38.8% | 97.4 | 16 A, 2 B |
| `opencode` | 10 (10 / 0) | 29 | 1,560 (85) | 985,199 | 435.0 (435.0 / 0.0) | $70.21 | 58.1% | 65.8 | 1 A, 3 B, 1 C, 3 D, 1 F, 1 — |
| `codex` | 8 (8 / 0) | 11 | 462 (53) | 60,549 | 151.5 (151.5 / 0.0) | $3.72 | 3.1% | 96.6 | 7 A, 1 B |
| **Total** | **36 (33 / 3)** | **45** | **4,213 (215)** | **1,842,255** | **1,212.5 (1,144.1 / 68.4)** | **$120.87** | **100%** | — | **24 A, 6 B, 1 C, 3 D, 1 F, 1 —** |

---

## 3. What Agents Shipped or Submitted for Review

| Commit date (UTC) | Agent | Workstream | Change | Commit IDs | PR |
|---|---|---|---|---|---|
| Nov 18 | `codex`, `opencode`, `antigravity-cli` | Bootstrap & skill planning | Synthesized web/API skill priorities (`PARTX_SKILL_PLAN.md`), amended `PLAN.md` (D1, D2, D6), added `README.md`, `DEPS.md`, `RUNTIME.md` updates, Python 3.14 scaffold, offline wheel check, and M0 CI/gates. | `eb7c0ee`, `7941ff5`, `5bbd05c`, `e122c1b`, `13ec28f`, `bddfb16`, `1088792`, `45dfaa4`, `0f9239b`, `74bfeee`, `a2e3b82`, `80e9c30` | [#12](https://github.com/mdfranz/partex/pull/12) |
| Nov 18–19 | `opencode` | Core contracts (#3) & header security (#6) | Added models, IDs, check protocols, redaction, and passive `header-security` check. | `87d0a56`, `4a3ac63` | [#15](https://github.com/mdfranz/partex/pull/15), [#19](https://github.com/mdfranz/partex/pull/19) |
| Nov 19 | `opencode` | Engagement & HTTP client (#11, #20) | Added engagement validation/scope matching (E1–E7, hostile-URL gate) and scoped HTTP target client (send-time gate, DNS pinning, budget). | `8aa3106`, `5bbe075` | [#31](https://github.com/mdfranz/partex/pull/31), [#33](https://github.com/mdfranz/partex/pull/33) |
| Nov 19 | `opencode` | Live engine, roles & verification | Added `partex test` CLI, `version-disclosure`, role-scoped client handles, and probe → verify → replay runner. | `efb34b0`, `5b15af2`, `f05a00f` | [#41](https://github.com/mdfranz/partex/pull/41), [#45](https://github.com/mdfranz/partex/pull/45), [#48](https://github.com/mdfranz/partex/pull/48) |
| Nov 19–20 | `opencode` | Bundle round-trip & seeding (#28, #76) | Added `import-har` / `export-bundle`, synced skill corpus, improved `header-security` + `version-disclosure` precision, and seeded live probes from bundles. | `20b3b05`, `ecefdc5`, `fe5367b`, `69f3f31`, `b290beb`, `4974a7d`, `72f17ad` | [#78](https://github.com/mdfranz/partex/pull/78), [#81](https://github.com/mdfranz/partex/pull/81), [#91](https://github.com/mdfranz/partex/pull/91), [#95](https://github.com/mdfranz/partex/pull/95) |
| Nov 21 | `codex` | Saved run reports (#123) | Added read-only access to saved run reports (`list_reports`, `read_report`). | `6c9d4bd` | [#138](https://github.com/mdfranz/partex/pull/138) |
| Nov 22 | `opencode` | Nmap import, initial pass & safety settings (#215, #218) | Imported `nmap -oX` scan targets, added initial startup probe pass with live TTY output, and configured Gemini safety-filter defaults/overrides (`PARTEX_GOOGLE_SAFETY_SETTINGS`). | `c190bfc`, `72550a4`, `d852ad8`, `d9516c5`, `2d8c607`, `c665507`, `8727dab` | [#216](https://github.com/mdfranz/partex/pull/216) |
| Nov 23 | `opencode` | Docs reconciliation (#170, #172) | Reconciled `PLAN.md` and `README.md` with `main`. | `198e5f8` | [#241](https://github.com/mdfranz/partex/pull/241) |
| Nov 29 | `antigravity-cli` | Follow-ups (#227, #239, #270) | Scanned non-JS `ArtifactEvidence` in `privacy-signals`, reconstructed HAR `postData.params` bodies, and reused matching in-run exchanges in `run_check` unless `refresh=True`. | `325e744`, `ef5aca1`, `0697d8e` | [#287](https://github.com/mdfranz/partex/pull/287), [#289](https://github.com/mdfranz/partex/pull/289), [#293](https://github.com/mdfranz/partex/pull/293) |
| Dec 5 | `codex` | Hardening & redaction sweep (#295, #288, #314, #275, #319, #183) | Preserved multipart HAR framing, scrubbed credentials from captured URLs, used shared verification for OpenAPI artifacts, required complete JS parse-gap specifiers, serialized live scope/budget amendments, and redacted credential echoes/cookies. | `e03823d`, `f7319f8`, `b2fb7e9`, `70f29b2`, `e83c23a`, `c5878d6`, `2fa765b` | [#325](https://github.com/mdfranz/partex/pull/325), [#328](https://github.com/mdfranz/partex/pull/328), [#333](https://github.com/mdfranz/partex/pull/333), [#332](https://github.com/mdfranz/partex/pull/332), [#327](https://github.com/mdfranz/partex/pull/327), [#336](https://github.com/mdfranz/partex/pull/336) |

---

## 4. Files Changed by Agent

Paths are relative to the repository. Each row lists the files touched by the attributed commits for that workstream.

| Agent | Workstream | Files |
|---|---|---|
| `codex` | Bootstrap (#12) | `SOURCE_SKILL_SYNTHESIS.md`, `WEB_API_SKILL_PRIORITIES.md`, `pyproject.toml`, `scripts/check_greenfield.py`, `src/partex/__init__.py`, `src/partex/__main__.py`, `uv.lock` |
| `opencode` | Bootstrap & M0 (#12) | `.github/workflows/ci.yml`, `DEPS.md`, `PARTX_SKILL_PLAN.md`, `PLAN.md`, `README.md`, `RUNTIME.md`, `SOURCE_SKILL_SYNTHESIS.md`, `WEB_API_SKILL_PRIORITIES.md`, `pyproject.toml`, `scripts/check_greenfield.py`, `scripts/check_httpx2_gate.py`, `skills/api-inventory/*`, `skills/auth-session-controls/*`, `skills/authorization-testing/*`, `skills/header-review/*`, `uv.lock` |
| `antigravity-cli` | Bootstrap docs (#12) | `PLAN.md`, `README.md`, `RUNTIME.md` |
| `opencode` | Core contracts (#15) | `src/partex/checks/__init__.py`, `src/partex/errors.py`, `src/partex/ids.py`, `src/partex/models.py`, `tests/test_ids.py`, `tests/test_models.py` |
| `opencode` | Header security (#19) | `pyproject.toml`, `src/partex/checks/builtin.py`, `src/partex/checks/header_security.py`, `tests/test_check_header_security.py` |
| `opencode` | Engagement & scope (#31) | `fixtures/engagements/*/engagement.json` (14 fixtures), `src/partex/engagement.py`, `src/partex/scope.py`, `tests/test_engagement.py`, `tests/test_scope.py` |
| `opencode` | Scoped HTTP client (#33) | `src/partex/target.py`, `tests/plugins/target_server.py`, `tests/test_target.py` |
| `opencode` | Live probe & CLI (#41) | `fixtures/engagements/target-app*/engagement.json`, `fixtures/target_app/app.py`, `pyproject.toml`, `scripts/check_greenfield.py`, `src/partex/__main__.py`, `src/partex/checks/__init__.py`, `src/partex/checks/version_disclosure.py`, `src/partex/cli.py`, `src/partex/engine.py`, `tests/test_engine_live.py`, `tests/test_version_disclosure.py` |
| `opencode` | Role-scoped clients (#45) | `fixtures/engagements/roles/engagement.json`, `src/partex/roles.py`, `src/partex/target.py`, `tests/plugins/target_server.py`, `tests/test_roles.py` |
| `opencode` | Verification runner (#48) | `fixtures/target_app/app.py`, `src/partex/checks/__init__.py`, `src/partex/checks/version_disclosure.py`, `src/partex/cli.py`, `src/partex/storage.py`, `src/partex/verify.py`, `tests/test_verify.py`, `tests/test_version_disclosure.py` |
| `opencode` | Bundle round-trip & seeding (#78, #81, #91, #95) | `PLAN.md`, `docs/skills/README.md`, `docs/skills/version-disclosure.md`, `fixtures/har/fixture.har`, `skills/header-review/*`, `skills/version-disclosure/SKILL.md`, `src/partex/agent_adapter/__init__.py`, `src/partex/agent_adapter/tester.py`, `src/partex/checks/header_security.py`, `src/partex/checks/version_disclosure.py`, `src/partex/cli.py`, `src/partex/engine.py`, `src/partex/har_io.py`, `src/partex/probes.py`, `tests/conftest.py`, `tests/plugins/target_app.py`, `tests/test_check_header_security.py`, `tests/test_har_io.py`, `tests/test_probes.py`, `tests/test_version_disclosure.py` |
| `codex` | Saved run reports (#138) | `PLAN.md`, `README.md`, `src/partex/agent_adapter/tester.py`, `src/partex/agent_adapter/tools.py`, `src/partex/cli.py`, `src/partex/storage.py`, `tests/test_agent_reviewer.py`, `tests/test_agent_tester.py`, `tests/test_cli.py` |
| `opencode` | Nmap import, initial pass & safety (#216) | `.gitignore`, `PLAN.md`, `README.md`, `fixtures/nmap/sweep.xml`, `fixtures/nmap/version.xml`, `partex.sh`, `src/partex/agent_adapter/__init__.py`, `src/partex/agent_adapter/reviewer.py`, `src/partex/agent_adapter/scope_plugin.py`, `src/partex/agent_adapter/search.py`, `src/partex/agent_adapter/tester.py`, `src/partex/cli.py`, `src/partex/engine.py`, `src/partex/models_config.py`, `src/partex/nmap.py`, `src/partex/scope.py`, `tests/test_agent_reviewer.py`, `tests/test_agent_search.py`, `tests/test_agent_tester.py`, `tests/test_api_inventory.py`, `tests/test_models_config.py`, `tests/test_nmap.py`, `tests/test_partex_sh.py` |
| `opencode` | Docs reconciliation (#241) | `PLAN.md`, `README.md` |
| `antigravity-cli` | Privacy signals (#287) | `src/partex/checks/privacy_signals.py`, `tests/test_check_privacy_signals.py` |
| `antigravity-cli` | HAR params & corpus (#289) | `fixtures/har/corpus/burp.har`, `fixtures/har/corpus/chrome.har`, `fixtures/har/corpus/firefox.har`, `src/partex/cli.py`, `src/partex/har_io.py`, `tests/test_har_io.py` |
| `antigravity-cli` | `run_check` reuse (#293) | `src/partex/agent_adapter/tester.py`, `src/partex/engine.py`, `src/partex/target.py`, `tests/test_agent_tester.py`, `tests/test_engine_live.py` |
| `codex` | Multipart HAR (#325) | `src/partex/har_io.py`, `src/partex/models.py`, `tests/test_har_io.py` |
| `codex` | URL credential scrub (#328) | `src/partex/agent_adapter/approval.py`, `src/partex/models.py`, `src/partex/target.py`, `tests/test_target.py` |
| `codex` | OpenAPI verification (#333) | `src/partex/engine.py`, `tests/test_artifacts.py` |
| `codex` | JS parse-gap specifiers (#332) | `src/partex/checks/js_analysis.py`, `tests/test_js_analysis.py` |
| `codex` | Live scope/budget serialization (#327) | `src/partex/engine.py`, `tests/test_agent_tester.py` |
| `codex` | Credential echo & cookie redaction (#336) | `src/partex/agent_adapter/tester.py`, `src/partex/credentials.py`, `src/partex/engine.py`, `src/partex/target.py`, `tests/test_write_approval.py` |

---

## 5. Partex Work Without an Attributed Commit

Several `hp-g2-32gb` sessions performed valuable non-commit work:
- **Issues Filed:** `opencode` filed **18 GitHub issues** across 5 sessions (including M1/M2 bootstrap slices on Nov 18, live probe seeding and `version-disclosure` on Nov 19, 4 skill/check gap issues on Nov 22, 4 nmap/safety/coverage issues on Nov 22, and HAR `postData.params` + scripted runbooks on Nov 23); `antigravity-cli` filed **2 GitHub issues** on Nov 22 (`skill.modes` catalog surfacing and `run_check` skill-name hints).
- **PR Reviews:** `opencode` approved PR `#34` (`2026-11-18 21:29`) and commented on `#78` and `#92` (`2026-11-19 23:29`); `antigravity-cli` reviewed PR `#98` (`2026-11-20 03:28`) and approved PR `#166` (`2026-11-21 23:02`, `http_request` operator approval); `codex` reviewed PRs `#327`, `#332`, `#336` (`2026-12-05 01:06`) and open PRs (`2026-11-22 14:05`).
- **Research & Architecture:** `codex` evaluated `../monty` fit for `PLAN.md` (`2026-11-18 19:35`); `antigravity-cli` ran 3 parallel subagents (`2026-11-18 20:28`) while authoring `README.md`; `antigravity-cli` performed skill gap analyses (`2026-11-22 09:24`, `2026-11-23 01:36`) and schema simplification review (`2026-11-23 03:01`).
- **Live Testing & Tooling:** `antigravity-cli` ran live Gemini API tests with `./partex.sh` (`2026-11-22 18:29`) and built a `clai2` plugin while working in the `partex` workspace (`2026-11-22 21:37`).

---

## 6. Agent Refusals

- **Development agents:** **0 safety refusals** were found across all 36 `hp-g2-32gb` transcripts (checked all non-tool assistant messages in `sessions.db` for refusal/policy/filter language).
- **`partex` runtime safety settings:** In `opencode:ses_dfb841453ffeAL72UKJV7mNdWV` (Nov 22, PR #216), `opencode` analyzed `partex_tester_agent` runtime spans on `gemini-3.8-flash` and implemented `PARTEX_GOOGLE_SAFETY_SETTINGS` (defaulting configurable content filters to `off` for `google:`/`google-cloud:` model roles while keeping non-configurable CSAM/PII filters active).

---

## 7. Model Mix, Tool Mix & Health Signals

### Model Mix (`report-activity.json`, 11 models)

| Model | Agent Min (Int / Sub) | Total Cost | Cost / Agent Min |
|---|---:|---:|---:|
| `z-ai/glm-5.3` | 333.4 (333.4 / 0.0) | $64.56 | $0.194 |
| `Gemini 4 Neon (High)` | 52.4 (52.4 / 0.0) | $9.87 | $0.188 |
| `Gemini 4 Argon (High)` | 122.2 (54.2 / 68.0) | $7.29 | $0.060 |
| `Gemini 4 Neon (XHigh)` | 80.3 (80.3 / 0.0) | $7.29 | $0.091 |
| `Gemini 4 Argon (Medium)` | 84.2 (84.2 / 0.0) | $7.17 | $0.085 |
| `Gemini 4 Hydrogen (XHigh)` | 92.8 (92.8 / 0.0) | $6.30 | $0.068 |
| `Gemini 4 Hydrogen (High)` | 85.8 (85.8 / 0.0) | $5.14 | $0.060 |
| `moonshotai/kimi-k3` | 32.0 (32.0 / 0.0) | $3.92 | $0.123 |
| `Gemini 4 Hydrogen (Medium)` | 99.8 (99.8 / 0.0) | $3.87 | $0.039 |
| `gpt-6.2-sol` | 151.5 (151.5 / 0.0) | $3.72 | $0.025 |
| `deepseek/deepseek-v4-pro` | 69.6 (69.6 / 0.0) | $1.74 | $0.025 |

### Tool Mix & Velocity (`report-stats.json`)
- **4,201 total tool calls:** `Bash` 1,645 (39.2%), `Read` 1,272 (30.3%), `Edit` 761 (18.1%), `Write` 294 (7.0%), `Other` 111 (2.6%), `Grep` 53 (1.3%), `Task` 31 (0.7%), `Tool` 20 (0.5%), `Glob` 14 (0.3%).
- **Velocity:** Turn cycle p50 `0.0s`, p90 `3.1s`, mean `6.55s` (`203.7` messages/active hour).
- **Archetypes (human):** `19` quick, `11` standard, `3` deep, `0` marathon.

### Health & Friction Concentration
- `antigravity-cli`: `0` tool failures, `8` retries, `0` edit churn, `2` compactions (`0` mid-task), max peak context `510,023`.
- `codex`: `0` tool failures, `2` retries, `0` edit churn, `0` compactions, max peak context `145,211`.
- `opencode`: `84` tool failures, `0` retries, `58` edit churn, `0` compactions, max peak context `391,902`. All 5 `C`/`D`/`F` sessions were in `opencode` (`ses_e0ef10f32` F/39, `ses_e0f6f08dc` D/42, `ses_e09db102f` D/49, `ses_dfb841453` D/50, `ses_e0f2d2a0d` C/67). The 3 `D`-grade `z-ai/glm-5.3` sessions alone cost **$58.52 (48.4% of total spend)**.

---

## 8. Daily Activity Timeline (UTC)

| Date | Sessions | Messages (User) | Output Tokens | Own Cost | Harnesses Used |
|---|---:|---:|---:|---:|---|
| 2026-11-18 | 15 | 1,409 (93) | 654,406 | $48.03 | `antigravity-cli` (5), `codex` (5), `opencode` (5) |
| 2026-11-19 | 1 | 388 (14) | 203,177 | $21.00 | `opencode` (1) |
| 2026-11-20 | 1 | 54 (3) | 7,379 | $0.23 | `antigravity-cli` (1) |
| 2026-11-21 | 3 | 175 (11) | 35,761 | $1.30 | `antigravity-cli` (2), `codex` (1) |
| 2026-11-22 | 7 | 1,011 (50) | 530,190 | $28.97 | `antigravity-cli` (4), `opencode` (2), `codex` (1) |
| 2026-11-23 | 3 | 465 (17) | 176,303 | $9.36 | `antigravity-cli` (2), `opencode` (1) |
| 2026-11-28 | 2 | 359 (7) | 145,072 | $12.80 | `antigravity-cli` (1), `opencode` (1) |
| 2026-11-30 | 1 | 113 (2) | 62,468 | $2.21 | `antigravity-cli` (1) |
| 2026-12-05 | 3 | 237 (18) | 27,188 | $2.26 | `antigravity-cli` (2), `codex` (1) |

---

## 9. Complete Session Inventory (36 Sessions)

| Started (UTC) | Agent | Role | Span | Msgs (User) | Output Tok | Peak Ctx | Own Cost | Health | Fails / Churn | Outcome | Models | Topic / First Message |
|---|---|---|---:|---:|---:|---:|---:|:---:|---:|---|---|---|
| 2026-11-18 17:16 | `antigravity-cli` | human | 0.0m | 1 (1) | 0 | 0 | n/a | A (100) | 0 / 0 | unknown | — | `pwd` |
| 2026-11-18 17:52 | `codex` | human | 6.0m | 33 (7) | 5,027 | 40,975 | $0.16 | A (98) | 0 / 0 | completed | `gpt-6.2-sol` | Review this repo |
| 2026-11-18 17:59 | `opencode` | human | 50.7m | 44 (5) | 46,469 | 62,013 | $0.71 | B (86) | 2 / 2 | completed | `z-ai/glm-5.3` | Git worktrees list |
| 2026-11-18 19:27 | `antigravity-cli` | human | 120.4m | 163 (15) | 60,596 | 326,259 | $4.39 | A (100) | 0 / 0 | completed | `Gemini 4 Argon (High)`, `Gemini 4 Hydrogen (Medium)` | create a new README.md based on the files in this... |
| 2026-11-18 19:35 | `codex` | human | 12.5m | 50 (10) | 8,155 | 57,775 | $0.35 | A (100) | 0 / 0 | completed | `gpt-6.2-sol` | Review ../monty fit for PLAN.md |
| 2026-11-18 20:28 | `antigravity-cli` | subagent | 23.3m | 114 (0) | 8,996 | 496,185 | $1.58 | A (100) | 0 / 0 | completed | `Gemini 4 Argon (High)` | *(child of `e5bf28fa`)* |
| 2026-11-18 20:28 | `antigravity-cli` | subagent | 25.7m | 101 (0) | 30,598 | 397,652 | $2.06 | A (100) | 0 / 0 | completed | `Gemini 4 Argon (High)` | *(child of `e5bf28fa`)* |
| 2026-11-18 20:28 | `antigravity-cli` | subagent | 24.1m | 115 (0) | 23,149 | 479,157 | $1.64 | A (100) | 0 / 0 | completed | `Gemini 4 Argon (High)` | *(child of `e5bf28fa`)* |
| 2026-11-18 21:29 | `opencode` | human | 274.6m | 383 (21) | 262,453 | 391,902 | $23.83 | D (42) | 18 / 19 | completed | `z-ai/glm-5.3` | Review new skills files against existing ones |
| 2026-11-18 21:51 | `opencode` | human | 16.6m | 40 (5) | 33,551 | 85,961 | $1.72 | B (84) | 0 / 4 | completed | `moonshotai/kimi-k3` | Active Python Clients and Browser Control |
| 2026-11-18 22:22 | `codex` | human | 0.3m | 7 (1) | 315 | 17,921 | $0.03 | A (100) | 0 / 0 | completed | `gpt-6.2-sol` | Refresh upstream |
| 2026-11-18 22:24 | `codex` | human | 0.8m | 7 (2) | 389 | 19,118 | $0.03 | B (85) | 0 / 0 | abandoned | `gpt-6.2-sol` | Ensure monty and pydantic-ai |
| 2026-11-18 22:26 | `codex` | human | 25.6m | 83 (16) | 10,074 | 44,365 | $0.43 | A (100) | 0 / 0 | completed | `gpt-6.2-sol` | Verify Python 3.14 readiness |
| 2026-11-18 22:41 | `opencode` | human | 61.9m | 159 (4) | 106,020 | 172,246 | $5.33 | C (67) | 7 / 3 | completed | `z-ai/glm-5.3` | Issue #1 progress |
| 2026-11-18 23:47 | `opencode` | human | 47.9m | 109 (6) | 58,614 | 136,784 | $0.49 | F (39) | 23 / 4 | completed | `deepseek/deepseek-v4-pro` | Review open issues for a starting point |
| 2026-11-19 23:29 | `opencode` | human | 217.9m | 388 (14) | 203,177 | 343,620 | $21.00 | D (49) | 16 / 13 | completed | `z-ai/glm-5.3` | Main sync and project status |
| 2026-11-20 03:28 | `antigravity-cli` | human | 11.5m | 54 (3) | 7,379 | 49,657 | $0.23 | A (98) | 0 / 0 | completed | `Gemini 4 Hydrogen (Medium)` | sync main and review 98 |
| 2026-11-21 13:40 | `antigravity-cli` | human | 91.2m | 63 (3) | 15,698 | 58,072 | $0.38 | A (100) | 0 / 0 | completed | `Gemini 4 Hydrogen (Medium)` | which issue can you pick up on |
| 2026-11-21 19:00 | `codex` | human | 33.2m | 60 (3) | 10,252 | 66,581 | $0.51 | A (100) | 0 / 0 | completed | `gpt-6.2-sol` | Confirm availability |
| 2026-11-21 23:02 | `antigravity-cli` | human | 136.0m | 52 (5) | 9,811 | 68,838 | $0.41 | A (100) | 0 / 0 | completed | `Gemini 4 Hydrogen (Medium)` | see what PR need review |
| 2026-11-22 09:24 | `antigravity-cli` | human | 8.0m | 74 (6) | 16,029 | 97,739 | $0.39 | A (100) | 0 / 0 | completed | `Gemini 4 Hydrogen (Medium)` | lets do a gap analysis of the skill in `@[skills]`... |
| 2026-11-22 09:52 | `opencode` | human | 52.7m | 44 (3) | 29,474 | 93,174 | $1.25 | A (94) | 2 / 0 | completed | `deepseek/deepseek-v4-pro` | Recent skill issues vs source material |
| 2026-11-22 14:05 | `codex` | human | 0.5m | 7 (1) | 353 | 20,545 | $0.05 | A (100) | 0 / 0 | completed | `gpt-6.2-sol` | Review an open PR |
| 2026-11-22 14:08 | `antigravity-cli` | human | 17.7m | 91 (5) | 45,272 | 176,127 | $1.89 | A (98) | 0 / 0 | completed | `Gemini 4 Hydrogen (XHigh)`, `Gemini 4 Neon (XHigh)` | `/usage` |
| 2026-11-22 18:19 | `opencode` | human | 196.2m | 317 (20) | 211,515 | 238,050 | $13.69 | D (50) | 13 / 11 | completed | `z-ai/glm-5.3` | Import Nmap scan targets |
| 2026-11-22 18:29 | `antigravity-cli` | human | 13.9m | 82 (5) | 19,655 | 118,346 | $1.14 | A (100) | 0 / 0 | completed | `Gemini 4 Hydrogen (XHigh)`, `Gemini 4 Neon (XHigh)` | i have a gemini API key set lets do a test with... |
| 2026-11-22 21:37 | `antigravity-cli` | human | 213.1m | 396 (10) | 207,892 | 510,023 | $10.56 | A (100) | 0 / 0 | completed | `Gemini 4 Hydrogen (XHigh)`, `Gemini 4 Neon (XHigh)` | I'd like a clai2 plugin to succintely describe... |
| 2026-11-23 01:13 | `opencode` | human | 18.7m | 75 (6) | 33,926 | 100,191 | $2.19 | B (81) | 3 / 2 | completed | `moonshotai/kimi-k3` | PLAN.md offensive capabilities and merges |
| 2026-11-23 01:36 | `antigravity-cli` | human | 27.2m | 149 (1) | 48,038 | 254,718 | $1.65 | A (100) | 0 / 0 | completed | `Gemini 4 Argon (Medium)` | lets take another pass at the skills... |
| 2026-11-23 03:01 | `antigravity-cli` | human | 905.1m | 241 (10) | 94,339 | 507,241 | $5.51 | A (98) | 0 / 0 | completed | `Gemini 4 Argon (Medium)` | take a look at the latest issue on schema sim... |
| 2026-11-28 19:12 | `opencode` | human | 0.0m | 1 (1) | 0 | 0 | n/a | — | 0 / 0 | unknown | — | find an issue and start working on it |
| 2026-11-28 19:13 | `antigravity-cli` | human | 4663.5m | 358 (6) | 145,072 | 457,035 | $12.80 | B (75) | 0 / 0 | completed | `Gemini 4 Hydrogen (High)`, `Gemini 4 Neon (High)` | pick up an issue and start working on it |
| 2026-11-30 01:37 | `antigravity-cli` | human | 31.3m | 113 (2) | 62,468 | 178,129 | $2.21 | A (100) | 0 / 0 | completed | `Gemini 4 Hydrogen (High)`, `Gemini 4 Neon (High)` | can you pick up issue 300 |
| 2026-12-05 01:06 | `codex` | human | 133.0m | 215 (13) | 25,984 | 145,211 | $2.17 | A (90) | 0 / 0 | completed | `gpt-6.2-sol` | Review recent issues |
| 2026-12-05 18:11 | `antigravity-cli` | human | 4.4m | 3 (3) | 0 | 0 | n/a | B (85) | 0 / 0 | abandoned | — | `/effort` |
| 2026-12-05 18:25 | `antigravity-cli` | human | 4.0m | 19 (2) | 1,204 | 17,258 | $0.14 | A (100) | 0 / 0 | unknown | `Gemini 4 Hydrogen (Medium)` | lets create a new breanch called agentsview-h... |

---

## 10. Attribution Methodology, Gaps & Session IDs

- **Commit attribution:** Queried `commit_links` (22 records) and `tool_calls` (`git commit -m ...`) in `~/.agentsview/sessions.db`, matched commit subjects to local `git log --all --no-merges`, deduplicated across rebases (preferring `main`-reachable SHAs), and mapped merged PRs via `git log --merges --ancestry-path <sha>..main`.
- **Limits:** `agentsview`'s `commit_links` table did not populate `antigravity-cli` commits (captured via `tool_calls` instead), and `antigravity-cli` tool failure/health metrics are not directly comparable to `opencode`/`codex` because `antigravity-cli` transcripts in `agentsview` have `summary` fidelity without separate tool-failure signals.
- **Sessions behind the commit inventory** (accepted by `agentsview session get`):
  - `codex`: `codex:01a1efc9-9ba3-7ac3-9821-27de84f06cf3` (#12), `codex:01a1f0c4-159e-7f20-922d-54d691137b29` (#12), `codex:01a1ff7b-3a1d-7aa2-9fb6-481aef5696b4` (#138), `codex:01a243bc-f68a-7f93-af2f-8520db8b1217` (#325, #327, #328, #332, #333, #336)
  - `opencode`: `opencode:ses_e102fb861ffemG9FYCpWn4VXx9` (#12), `opencode:ses_e0f6f08dcffeGihlCNULiH4sQ5` (#12, #31, #33, #41, #45, #48), `opencode:ses_e0f5b0888ffeaRrln5HYQns7zw` (#12), `opencode:ses_e0f2d2a0dffe4cNUlRlolPIt3a` (#12), `opencode:ses_e0ef10f32ffeEspFm4fFK1e8mw` (#15, #19), `opencode:ses_e09db102fffe7DaEtFvdEmDg6X` (#78, #81, #91, #95), `opencode:ses_dfb841453ffeAL72UKJV7mNdWV` (#216), `opencode:ses_dfa08aa57ffeDAIUpQaWYzrK58` (#241)
  - `antigravity-cli`: `antigravity-cli:e5bf28fa-c20f-4669-8965-4d48cef2eb64` (#12), `antigravity-cli:79a967e3-c623-4e9f-8a3d-4cc0aa8271b6` (#287, #289, #293)
