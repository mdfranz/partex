# AgentsView report across six hosts

The six December 5, 2026 snapshots record **125 Partex session records** and **213 reported non-merge commit attributions**. The Git totals are sums of the host reports. The OptiPlex commit map separately covers 297 non-merge commits on `main`. Four hosts publish enough usage data for a subtotal of **5,534,458 output tokens and $399.52 in estimated cost**.

## Host activity and delivery

| Source report | Source revision | Session records | Attributed non-merge commits | Reached `main` |
| --- | --- | ---: | ---: | ---: |
| [acer-cr516g](agentsview-acer-cr516g.md) | `dcf3221` | 21 | 33 | 29 |
| [franz-mbp-2016-m5p](agentsview-franz-mbp-2016-m5p.md) | `36e260d` | 35 | 67 | 65 |
| [franz-optiplex-7050](agentsview-franz-optiplex-7050.md) | `0251950` | 17 | 32 | 28 |
| [hp-g2-32gb](agentsview-hp-g2-32gb.md) | `e88f937` | 36 | 45 | 43 |
| [opti3010-16gb](agentsview-opti3010-16gb.md) | `46122b9` | 7 | 19 | 16 |
| [pi5-8gb-5a7f55](agentsview-pi5-8gb-5a7f55.md) | `3d493fd` | 9 | 17 | 17 |
| **Sum of host rows** | | **125** | **213** | **198** |

The snapshots span November 18 to December 5 UTC, with different cutoffs by host. Session records include subagents where the source counts them. The Acer report includes its in-progress session, the MacBook count includes the session that produced its report, the Opti3010 archive includes one record without messages, and the Pi report counts completed sessions. The OptiPlex row uses only its local activity, since its report also transcribes records from the other five machines.

The `main` column uses each source's Git snapshot and includes two Pi commits matched to rebased SHAs. The sums count host attributions before cross-host SHA deduplication. They describe reported delivery and leave room for work missing from the archives. The source reports use commit commands, archive links, and Git history to establish attribution with varying coverage.

## Usage with comparable figures

| Host | Output tokens | Estimated cost | Active hours | Agent hours |
| --- | ---: | ---: | ---: | ---: |
| franz-mbp-2016-m5p | 2,369,010 | $192.06 | 26.0 | 31.6 |
| franz-optiplex-7050 | 788,448 | $54.98 | 10.12 | 11.53 |
| hp-g2-32gb | 1,842,495 | $120.87 | 18.80 | 20.21 |
| pi5-8gb-5a7f55 | 534,505 | $31.61 | 6.67 | 6.73 |
| **Four-host subtotal** | **5,534,458** | **$399.52** | **~61.6** | **~70.1** |
| acer-cr516g | ~731,000 | — | — | — |
| opti3010-16gb | — | — | — | — |

The MacBook token count sums its per-harness portfolio rows. The HP figure uses the `report activity` headline, which is 240 tokens above its portfolio subtotal. The Acer estimate sums three rounded harness counts. A dash indicates an unpublished figure. Active and agent hours sum the reported host durations, which can overlap across machines. Cost comes from AgentsView model pricing. The MacBook estimate leaves 106,585 output tokens unpriced under `deepseek-pro-latest`. Both the MacBook and the OptiPlex use approximate price-table matches for `glm-5.3`.

## What the agents worked on

The MacBook had the most reported local non-merge commits (67), with 56 attributed to Claude Code across the engine, CLI, storage, agent integration, and related tests. The HP had the most session records (36), with 29 of its 45 commits attributed to opencode. On the Pi, `pi` contributed 10 of 17 non-merge commits and Antigravity CLI contributed seven. The Acer documented shared contributions to the nine-commit architecture and documentation review in PR #343. The Opti3010 recorded ten README revisions in PR #114 alongside work on test isolation, export redaction, and artifact handling. The OptiPlex's own sessions contributed to early planning and later documentation work.

The OptiPlex's [cross-host commit map](agentsview-franz-optiplex-7050.md#coverage-non-merge-commits-on-main) finds a harness for 281 of 297 commits and a model for 241. Claude Code accounts for 154 commits, Antigravity CLI for 46, opencode for 39, Codex for 29, and `pi` for 13. The map supplements session records with Git trailers and PR stamps. Those fallbacks are weaker evidence. The Pi report documents Claude trailers on commits made in sessions running other models, and the Acer reports joint credit across three harnesses for PR #343. The OptiPlex map used earlier versions of some host files, including the MacBook report.

Reviews, issue filing, and release or repository maintenance also appear in the source reports. For example, the Pi report records 10 issues filed and four PRs reviewed. The Opti3010 report records review and issue selection sessions without attributable commits. These activities have uneven coverage across hosts.

## Refusals and telemetry limits

The Opti3010 report identified one explicit development refusal episode involving two issues. The other five reports found no explicit refusals in their reviewed development records. The Acer separately reported three Partex runtime search refusals or content-filter events in 21 spans. The development scans and runtime logs measure different events and have different coverage.

AgentsView versions and harness capture differ across hosts. The Acer documents duplicate Antigravity CLI tool calls and missing tool results in its snapshot. The MacBook documents improved capture and fewer duplicate calls in v0.50.0. Tool counts, health grades, and failure rates are available in the individual reports where measured.
