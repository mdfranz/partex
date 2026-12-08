# AgentsView report across seven hosts

Partex's early work split across the engine, operator interface, and assessment checks. **opencode** built core contracts and the scoped HTTP and verification layers. **Claude Code** turned those pieces into an interactive operator workflow and carried many follow-up fixes. **Antigravity CLI** worked from test infrastructure and export through JavaScript and OpenAPI coverage. **Codex** moved from CI and review into state management and run reliability, while **pi** joined during the coverage build-out to turn test and skill gaps into small PRs.

The December 5, 2026 snapshots cover three overlapping phases. Foundation work on November 18–20 included the Python scaffold, locked dependencies, passive engine, and tests (M0–M2). The November 19–23 build-out added the scoped runtime, reviewer and agent interfaces, and the first JavaScript and OpenAPI checks (M3, M5, and early M6 work). Late November through December 5 shifted toward hardening those features, restoring context on resume, and bringing documentation up to date. [Project lineage](../LINEAGE.md) · [Milestones](../PLAN.md#15-milestones)

## What each harness worked on

### Claude Code

On the Acer, Claude Code moved dependencies to locked PyPI releases. On the MacBook, **Opus 5.5** built the first operator CLI and read-only reviewer, then added persistence for web research. **Opus 4.8** implemented cross-run reporting and shared the first interactive-session PR with Opus 5.5. **Sonnet 5.5** continued the interactive agent work and added Monty Code Mode. This work connected the engine to the operator experience, from inspecting a saved run to working inside a live session. [Acer report](agentsview-acer-cr516g.md) · [MacBook report](agentsview-franz-mbp-2016-m5p.md)

On the Lenovo during the November 21–23 build-out, Opus 5.5 extended web search to more providers and added atomic request accounting in storage. Sonnet 5.5 added `privacy-signals` and integrated passive discovery into live sessions. By December 5, the Lenovo's Sonnet work focused on using those features reliably, including filtered search responses, credential redaction, and coverage fixes for JavaScript and privacy signals. [Lenovo commit inventory](agentsview-lenovo-cr14p-arm.md#per-commit-attribution)

Other hosts recorded Claude Code follow-ups across resume permissions, HAR handling, check coverage, and telemetry, often alongside Antigravity CLI. The Acer snapshot also records search output limits and session telemetry and shared credit for the architecture and testing docs in PR #343. [Acer report](agentsview-acer-cr516g.md) · [OptiPlex commit map](agentsview-franz-optiplex-7050.md#agent--model-what-each-worked-on-commit-level)

### Antigravity CLI

Antigravity CLI started with hermetic tests and redacted JSON export on the Opti3010. It then built the first JavaScript analysis check on the Acer. On the MacBook, **Gemini 4 Carbon** added OpenAPI inventory and contract conformance, then connected captured specs to those checks. The sequence spans the test and evidence infrastructure and the features that used it. [Opti3010 report](agentsview-opti3010-16gb.md) · [Acer report](agentsview-acer-cr516g.md) · [MacBook report](agentsview-franz-mbp-2016-m5p.md)

On the Lenovo, **Gemini 4 Neon** introduced the native web search tool, improved OpenAPI reference handling, and added the passive specification review check during the build-out. On November 27, Neon documented decision-model research and **Gemini 4 Hydrogen** implemented the decision-model role and evaluation fixture. [Lenovo commit inventory](agentsview-lenovo-cr14p-arm.md#per-commit-attribution)

Later work concentrated on gaps found by using the checks. The Pi report ties Neon to missing-script coverage, decision question lint, and request telemetry. It ties Carbon to per-host OpenAPI scoping and redirect cookie handling. On the HP, Antigravity CLI extended privacy coverage, corrected HAR import, and worked on evidence reuse. The HP sessions list both Hydrogen and Neon for those commits. [Pi report](agentsview-pi5-8gb-5a7f55.md) · [HP report](agentsview-hp-g2-32gb.md) · [OptiPlex PR map](agentsview-franz-optiplex-7050.md#per-pr-map)

### opencode

The HP report traces opencode from the Python scaffold and skill plan through the first working engine paths. The commit map credits **DeepSeek V4 Pro** with the evidence models, check contracts, and passive header check. It credits **GLM-5.3** with the engagement and scope layer, scoped HTTP client, first live engine path, and verification runner. This work gave the later reviewer and interactive agent common evidence and run semantics. [HP report](agentsview-hp-g2-32gb.md) · [OptiPlex PR map](agentsview-franz-optiplex-7050.md#per-pr-map)

As the feature set grew, GLM-5.3 worked on HAR round-tripping and Nmap import, then returned to HAR and request-policy hardening on the OptiPlex. **Kimi K3** contributed to the approval-policy design and reconciled `PLAN.md` and the README with the implementation. The Lenovo inventory identifies a separate Hydrogen commit on the reconciliation PR that added architecture and lifecycle diagrams. On the MacBook, **DeepSeek Pro Latest** and GLM-5.3 contributed to the authorization check alongside opencode's architecture review and issue triage. [HP report](agentsview-hp-g2-32gb.md) · [MacBook report](agentsview-franz-mbp-2016-m5p.md) · [OptiPlex PR map](agentsview-franz-optiplex-7050.md#per-pr-map) · [Lenovo commit inventory](agentsview-lenovo-cr14p-arm.md#per-commit-attribution)

### Codex

Codex contributed to the scaffold and CI gates, then spent much of the build-out on operator workflows and review. **GPT-6.2-sol** added read-only access to saved reports, shared state-directory support, and request tracing. On the Opti3010, Codex iterated on onboarding and grouped passive findings by host and rule while preserving their evidence. On the Pi, its recorded work included decision-model review and offline evaluation design. [HP report](agentsview-hp-g2-32gb.md) · [MacBook report](agentsview-franz-mbp-2016-m5p.md) · [Opti3010 report](agentsview-opti3010-16gb.md) · [Pi report](agentsview-pi5-8gb-5a7f55.md)

By December 5, much of the recorded Codex implementation was reliability work. The HP ties GPT-6.2-sol to HAR fidelity, URL redaction, and verified OpenAPI artifact reads. The Opti3010 ties Codex to run immutability, request outcome reporting, artifact size limits, and resume behavior. The Opti3010 source records the harness for this work and leaves the model unspecified. [HP report](agentsview-hp-g2-32gb.md) · [Opti3010 report](agentsview-opti3010-16gb.md)

### pi

pi's ten attributed commits came from two November 22 implementation sessions during the coverage build-out. With **GLM-5.3**, pi tightened test typing and replay verification, added sandbox isolation tests and saved-run fixtures, and improved deterministic check output and the skill library. The Pi report credits **DeepSeek V4 Pro 0813** with the check-ID hint and JavaScript source-map support in the second session. An earlier session using GLM-5.3 and GLM-5.3 Prime filed five skill and check gaps, two of which pi implemented that day. [Pi report](agentsview-pi5-8gb-5a7f55.md)

GLM-5.3 offers a direct comparison across two harnesses. Under opencode it appears on early engine and HTTP client work and later HAR maintenance. Under pi it appears on tests, verification fixes, and skills in two concentrated batches. These are the assignments documented by the archives, with different hosts and project phases. [HP report](agentsview-hp-g2-32gb.md) · [OptiPlex report](agentsview-franz-optiplex-7050.md) · [Pi report](agentsview-pi5-8gb-5a7f55.md)

## How work passed between harnesses

- **Web research.** Antigravity CLI with Gemini 4 Neon added the initial web search tool on the Lenovo. Claude Code with Opus 5.5 extended the provider support there and implemented SQLite persistence on the MacBook. The Lenovo and Acer later contributed search reliability and telemetry fixes. [Initial search tool](https://github.com/mdfranz/partex/pull/112) · [Provider support](https://github.com/mdfranz/partex/pull/145) · [Research persistence](https://github.com/mdfranz/partex/pull/142) · [Lenovo report](agentsview-lenovo-cr14p-arm.md) · [Acer report](agentsview-acer-cr516g.md)
- **Tests and fixtures.** Codex sessions using GPT-6 Luna and GPT-6.2-sol identified gaps in sandbox isolation and end-to-end saved outcomes. pi with GLM-5.3 implemented the tests and fixture bundles. [Sandbox tests](https://github.com/mdfranz/partex/pull/202) · [Saved-outcome fixtures](https://github.com/mdfranz/partex/pull/207)
- **Check coverage.** Antigravity CLI contributed the decision-lint, missing-script, and telemetry changes on the Pi. Claude Code followed up from the Acer with separate commits in the same PRs. [Decision lint](https://github.com/mdfranz/partex/pull/285) · [Script coverage](https://github.com/mdfranz/partex/pull/286) · [Request telemetry](https://github.com/mdfranz/partex/pull/290)
- **Artifact handling.** Codex and Claude Code introduced and hardened a common artifact reader. Codex moved OpenAPI onto it. Antigravity CLI review then identified an opportunity to apply the caller's size limit before reading, and Codex implemented it on the Opti3010. [Shared reader](https://github.com/mdfranz/partex/pull/313) · [OpenAPI adoption](https://github.com/mdfranz/partex/pull/333) · [Size limiting](https://github.com/mdfranz/partex/pull/357)

## Attribution coverage

The OptiPlex map assigns a harness to 281 of 297 non-merge commits on `main` and records a model for 241. It credits Claude Code with 154 commits, Antigravity CLI with 46, opencode with 39, Codex with 29, and pi with 13. Test changes are substantial for the three largest contributors. The map attributes 45% of Claude Code's changed lines, 40% of opencode's, and 37% of Antigravity CLI's to tests and fixtures. Commit counts also leave out architecture reviews, issue filing, and PR reviews recorded in the host reports. [Commit coverage](agentsview-franz-optiplex-7050.md#coverage-non-merge-commits-on-main) · [Planning and testing breakdown](agentsview-franz-optiplex-7050.md#planning--architecture-vs-testing)

Model attribution in this summary uses session-linked evidence where available. The OptiPlex map also uses Git trailers and PR stamps and draws on earlier revisions of some reports. The Lenovo inventory links 41 commits already present in the 297-commit `main` snapshot to individual Claude Code or Antigravity CLI sessions. The coverage figures above describe the published OptiPlex map. The Pi archive identifies GLM and DeepSeek activity on commits carrying Claude trailers, and the Acer records joint credit across three harnesses for PR #343. [OptiPlex methodology](agentsview-franz-optiplex-7050.md#how-attribution-works) · [Lenovo commit inventory](agentsview-lenovo-cr14p-arm.md#per-commit-attribution) · [Pi report](agentsview-pi5-8gb-5a7f55.md) · [Acer report](agentsview-acer-cr516g.md)

## Host activity and delivery

| Source report | Source revision | Session records | Attributed non-merge commits | Reached `main` |
| --- | --- | ---: | ---: | ---: |
| [acer-cr516g](agentsview-acer-cr516g.md) | `dcf3221` | 21 | 33 | 29 |
| [franz-mbp-2016-m5p](agentsview-franz-mbp-2016-m5p.md) | `36e260d` | 35 | 67 | 65 |
| [franz-optiplex-7050](agentsview-franz-optiplex-7050.md) | `0251950` | 17 | 32 | 28 |
| [hp-g2-32gb](agentsview-hp-g2-32gb.md) | `e88f937` | 36 | 45 | 43 |
| [lenovo-cr14p-arm](agentsview-lenovo-cr14p-arm.md) | `df1a03c` | 19 | 44 | 41 |
| [opti3010-16gb](agentsview-opti3010-16gb.md) | `46122b9` | 7 | 19 | 16 |
| [pi5-8gb-5a7f55](agentsview-pi5-8gb-5a7f55.md) | `3d493fd` | 9 | 17 | 17 |
| **Sum of host rows** | | **144** | **257** | **239** |

The snapshots span November 18 to December 5 UTC, with different cutoffs by host. Session records include subagents where the source counts them. The Acer and MacBook counts include their reporting sessions. The Lenovo and Pi counts exclude them. The Opti3010 archive includes one record without messages. The OptiPlex row uses its local activity, since its report also transcribes records from other machines.

The `main` column uses each source's Git snapshot and includes two Pi commits matched to rebased SHAs. The Lenovo's 44 attributed commits include two superseded commits and one on an open PR at the time of the report. The sums count host attributions before cross-host SHA deduplication. The source reports use commit commands, archive links, and Git history to establish attribution with varying coverage.

## Usage by host

| Host | Output tokens | Estimated cost | Active hours | Agent hours |
| --- | ---: | ---: | ---: | ---: |
| franz-mbp-2016-m5p | 2,369,010 | $192.06 | 26.0 | 31.6 |
| franz-optiplex-7050 | 788,448 | $54.98 | 10.12 | 11.53 |
| hp-g2-32gb | 1,842,495 | $120.87 | 18.80 | 20.21 |
| lenovo-cr14p-arm | 1,225,559 | $82.32 | 14.47 | 16.22 |
| pi5-8gb-5a7f55 | 534,505 | $31.61 | 6.67 | 6.73 |
| **Five-host subtotal** | **6,760,017** | **$481.84** | **~76.1** | **~86.3** |
| acer-cr516g | ~731,000 | — | — | — |
| opti3010-16gb | — | — | — | — |

The MacBook token count sums its per-harness portfolio rows. The HP figure uses the `report activity` headline, which is 240 tokens above its portfolio subtotal. The Acer estimate sums three rounded harness counts. A dash indicates an unpublished figure. Active and agent hours sum the reported host durations, which can overlap across machines. Cost comes from AgentsView model pricing. The MacBook estimate leaves 106,585 output tokens unpriced under `deepseek-pro-latest`. Both the MacBook and the OptiPlex use approximate price-table matches for `glm-5.3`.

## Refusals and telemetry limits

The Opti3010 report identified one explicit development refusal episode involving two issues. The other six reports found no explicit refusals in their reviewed development records. The Acer separately reported three Partex runtime search refusals or content-filter events in 21 spans. The development scans and runtime logs measure different events and have different coverage.

AgentsView versions and harness capture differ across hosts. The Acer documents duplicate Antigravity CLI tool calls and missing tool results in its snapshot. The MacBook documents improved capture and fewer duplicate calls in v0.50.0. The Lenovo built a fresh archive after a database migration error and later matched the session and output-token counts against the repaired archive. Its cost and time estimates come from the fresh archive. [Lenovo archive note](agentsview-lenovo-cr14p-arm.md#archive-note)
