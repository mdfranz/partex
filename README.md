# partex

Partex is a local, terminal-native, evidence-first web and API security testing workbench in Python 3.14, built on the Pydantic AI stack with Pax TUI as the primary operator interface.

Use deterministic checks to review captured traffic, HAR exports and OpenAPI specifications offline. Open a saved run in read-only chat or start a live session with sandboxed Python analysis through Monty. Live requests pass through scope checks, rate limits and write approvals. Replayable verification connects findings to captured evidence.

Target lists can be imported from a list of authorized URLs or an external Nmap XML scan, or managed mid-session via operator-only slash commands. Every captured artifact, finding, verification trace, and token usage record is persisted in an auditable local SQLite engagement database with automatic secret redaction, provider-agnostic model routing with an optional isolated search model, and local JSONL or opt-in remote tracing using Pydantic Logfire.

| 1. Session launch & initial briefing | 2. Privacy check & `js-analysis` skill loading |
| :---: | :---: |
| ![Session launch and Pax TUI briefing](img/01-pax-tui-briefing.png) | ![Privacy check summary and js-analysis skill loading](img/02-privacy-and-js-analysis.png) |
| **3. Sandboxed Python sink triage (Monty)** | **4. Extracted API map & read-only probe proposal** |
| ![Sandboxed Monty run_code JS sink triage](img/03-monty-js-sink-triage.png) | ![Extracted API endpoint map and probe proposal](img/04-api-map-and-probe-proposal.png) |

## Why `partex` exists

Authorized security requires **multi-provider support** and a **strong open harness built on trusted components**: operators can run open-weights models for cybersecurity use cases without arbitrary provider blocking or vendor lock-in, while relying on deterministic, code-enforced blocking—scope gates, rate budgets, interactive write approvals, and sandboxed execution—rather than model-side guardrails.

Web and API security testing usually splits into two extremes:

- **Traditional scanners and proxies** are deterministic and controllable, but brittle when reasoning about API contracts, business workflows, or cross-role authorization boundaries.
- **Autonomous AI pentesting platforms** are exploratory, but often arrive as heavy multi-service stacks (Docker, Postgres, web UIs, MITM proxies) that enforce scope in prompts, execute third-party skill scripts, and let models invent findings without replayable proof.

`partex` takes a deliberate middle path, built for two audiences:

- **AI engineers** studying a real-world reference architecture for pairing an LLM with hard security boundaries, sandboxed Code Mode, untrusted-data framing, and deterministic persistence.
- **Security engineers & operators** who want a controllable, reproducible, single-machine CLI/TUI workbench where every finding links to captured evidence and every outbound request passes a code-level scope gate.

The core boundary splits the work cleanly: **a deterministic Python engine owns authorization, network sockets, scope, secret redaction, SQLite durability, checks, and verification**, while **the AI agent owns interactive investigation, synthesis, and sandboxed evidence correlation**. 

Offline review and baseline active/verification runs work completely model-free; interactive sessions layer over the exact same store. Because `partex` is multi-model and provider-agnostic, you can pair direct frontier providers, open-weights models directly or through Pydantic AI Gateway and OpenRouter, and an independently configured, isolated search model without vendor lock-in. Decision-model support under active development.

## What `partex` deliberately avoids

| Deliberate non-goal | What `partex` does instead |
| --- | --- |
| **Not completely autonomous** | Operator-in-the-loop by design: live runs require written engagement authorization (`--authorized`), strict scope/RPS/request budgets, operator confirmation via operator-only slash commands out of model reach (`/scope add`, `/scope nmap`), and interactive terminal approval for every state-changing request (`POST`/`PUT`/`PATCH`/`DELETE`, denied automatically when headless). The model can never mutate findings or scope directly. |
| **No GUI or web UI** | Terminal-first CLI and Pax TUI (`partex chat`, `partex agent`, `./partex.sh`), scriptable and headless-capable for CI. |
| **No multi-user server or hosted daemon** | Built for one operator on one machine with a local SQLite (WAL) database (`partex.db`). No Postgres, message broker, or container cluster required. |
| **No MITM proxy** | Captures traffic only through `partex`'s own `ScopedHttpClient`, operator-exported HAR files (`partex import-har`), and the planned M7 Playwright/CDP capture harness (`browser.py`) — never by intercepting external tools or browser traffic. |
| **No executable skills** | Markdown playbooks under [`skills/`](skills/) are inert data loaded on demand via `load_capability` — never imported or executed. Executable checks load solely from installed Python distributions via `partex.checks` entry points. |

## How and why it was built

`partex` grew out of studying the ARTEX security platforms while committing to a greenfield Python implementation with zero shared code, schema, or runtime. Dependencies are hash-pinned in `uv.lock` with a 2-day PyPI cool-off on third-party packages, automated provenance checks, and no prebuilt container images.

It was designed spec-first around three core principles—capture-time evidence durability, inert data-only skill playbooks, and code-enforced scope boundaries—and built through parallel multi-agent pull requests with strict static typing and a hermetic test suite that blocks non-loopback network traffic, live model calls, and external telemetry. Over successive iterations, it evolved from an offline passive review pipeline into a full authorized probing, replayable verification, and interactive agent workbench (see [PLAN.md](PLAN.md) and [LINEAGE.md](LINEAGE.md)).

## Architecture & Pydantic stack

```mermaid
flowchart LR
    Offline["Bundle or HAR (import-har)"] --> Review["partex review (passive, model-free)"]
    Target["Target + Scope (-u / -N)"] --> Client["ScopedHttpClient (scope + write-approval gate)"]
    Client --> Live["partex test / partex agent (passive + active + verify)"]
    Review --> DB[("partex.db")]
    Live --> DB
    DB --> Inspect["partex show / chat / reports"]
```

The [Pydantic](https://github.com/pydantic/pydantic) ecosystem provides the typed contracts, agent runtime, sandboxed code execution, terminal shell, and trace observability that enforce these boundaries:

- **Pax ([`pydantic-ai-pax`](https://pypi.org/project/pydantic-ai-pax/)):** Gives operators a fast, terminal-native interface where sensitive controls—scope, targets, secrets, and reporting—remain strictly out of the model's reach.
- **Pydantic AI Harness ([`pydantic-ai-harness`](https://pypi.org/project/pydantic-ai-harness/)):** Prevents runaway probing loops and enforces human-in-the-loop approval for state-changing actions, independent of whichever model is running.
- **Pydantic AI ([`pydantic-ai-slim`](https://pypi.org/project/pydantic-ai-slim/)):** Keeps investigation provider-agnostic and prompt-injection-resilient, quarantining untrusted target responses and isolating external web search so the model cannot bypass engagement boundaries.
- **Monty ([`pydantic-monty`](https://pypi.org/project/pydantic-monty/)):** Runs Python analysis over read tools and the current session’s read-only artifacts without granting network or shell access.
- **Logfire ([`logfire`](https://pypi.org/project/logfire/)):** Records model and request diagnostics. Local JSONL retains detailed context with registered credentials redacted. Remote export is opt-in.
- **Pydantic ([`pydantic`](https://pypi.org/project/pydantic/)):** Ensures every evidence record, scope rule, and finding is a strict, auditable contract—so malformed target output or schema drift can never silently corrupt the engagement record.

### Reviewing a session

Use `/status` to see outstanding checks and coverage gaps, and `/journey` to inspect recorded actions. Both work in live sessions and saved-run chat. An [imported capture](USAGE.md#imported-evidence-and-live-sessions) gets its own passive review so you can distinguish earlier evidence from live observations. [Plan Mode](USAGE.md#plan-mode-and-startup-traffic) lets you review the agent's proposed work after the initial target pass.

## Analyst, search and decision models

The live session uses an analyst model and can configure search and decision models separately. Saved-run chat needs only the reviewer model.

- **Provider-agnostic analyst & reviewer:** Supports direct frontier providers, open-weights models, OpenRouter, and Pydantic AI Gateway routes. Because the local SQLite database is the durable engagement record rather than a vendor-hosted thread, you can **switch models across phases of the same assessment**—run deterministic checks model-free, probe live with a fast or open-weights model, and re-examine any saved run read-only with a heavier reasoning model.
- **Why `partex` decouples the analyst model from the search model:**
  - *Pair any analyst with native web search (or disable it completely):* Open-weights and Gateway-routed models often lack native server-side web search. Decoupling lets them delegate public reference lookups to a dedicated native-search provider—or omit search entirely to eliminate external research egress.
  - *Independent cost, latency, and filter tuning:* Reasoning effort, turn budgets, and provider safety-filter settings for security evidence can be tuned for the analyst independently from search, with token spend tracked per run.
  - *Hard egress and privilege isolation:* Web search runs in a separate zero-tool context with no access to engagement data, target clients, or the filesystem; outbound queries are validated to prevent secret or target leakage, and results return framed as untrusted data. See [USAGE.md](USAGE.md) and [RUNTIME.md](RUNTIME.md) for enforced limits and provider settings.

| Role | Supported providers | Capabilities & access | Granular controls |
| --- | --- | --- | --- |
| **Analyst / Reviewer** (`partex agent`, `partex chat`) | Any Pydantic AI `provider:model` (`anthropic:`, `openai:`, `google:`, `google-cloud:`, `openrouter:`, …) or Pydantic AI Gateway route | Live tester with scoped tools and Monty, or saved-run reviewer with direct reads. Both support deferred skills. | `--thinking` / `-T`, `--request-limit` / `-L`, `PARTEX_GOOGLE_SAFETY_SETTINGS`, `DetectLoops`, `llm_usage` tracking |
| **Web Search** (optional, off by default) | Native server-side search only: `anthropic:`, `google:`, `google-cloud:` (Vertex ADC), `openai:` (Responses API); never Gateway | Isolated one-shot `Agent` with `WebSearch(local=None)` only — zero tools, DB, target client, or filesystem | Query egress validation (no secrets/URLs/`ev_`/`fn_` IDs, 200-char max), 20 calls/session, 20 sources/query, Anthropic `direct`-only + `max_uses=3`, results persisted to `web_research` |
| **Decision** (optional, off by default) | `google-decisions:`, `openai-decisions:` or uncalibrated `anthropic:` | Chooses among fixed options using bounded excerpts and no tools | `--decision-model` / `-D` selects a model. Features opt in separately. |

Tester and reviewer sessions have a four-minute limit per model request, including streaming and provider retries. If a model request times out, Pax reports the failure and the operator can enter another prompt. The limit has no CLI setting.

See **[USAGE.md](USAGE.md)** for interactive AI sessions (`partex.sh`, OpenRouter, Pydantic AI Gateway, direct Gemini), `nmap -oX` and URL-list scoping (`-N`, `-u`), write-approval flags (`-M`, `-w`, `-W`), operator slash commands, CLI subcommands, and `PARTEX_STATE_DIR` management.

## Skills and checks

`partex` intentionally separates **testing methodology** from **executable analysis**:

- **Checks** are deterministic Python analyzers that inspect captured evidence (passive) or send scoped probes (active) to produce reproducible, evidence-linked findings—with no model in the loop.
- **Skills** are inert Markdown playbooks that give the AI agent structured testing methodology, false-positive guardrails, and verification criteria. They are loaded only on demand to keep context lean and are never imported or executed as code.

This split lets baseline coverage run completely deterministically and model-free, while enabling the agent to investigate complex workflows, interpret results, and cover playbook-only domains (such as GraphQL or regression drift) against the same evidence store. See [`skills/`](skills/) for the playbooks and [`src/partex/checks/`](src/partex/checks/) for the registered checks.

| Skill | Mode | Check | What it covers | Playbook and references |
| --- | --- | --- | --- | --- |
| [`header-review`](skills/header-review/SKILL.md) | passive | [`header-security`](src/partex/checks/header_security.py) | Missing or weak security headers (HSTS, CSP, framing, `X-Content-Type-Options`), cookie attributes, and permissive CORS, applied by response type | [response policies](skills/header-review/reference/response-policies.md), [research notes](docs/skills/header-review.md) |
| [`version-disclosure`](skills/version-disclosure/SKILL.md) | active | [`version-disclosure`](src/partex/checks/version_disclosure.py) | Server and framework version banners and stack traces, confirmed by replaying a single request | [verification criteria](skills/version-disclosure/reference/verification-criteria.md), [research notes](docs/skills/version-disclosure.md) |
| [`js-analysis`](skills/js-analysis/SKILL.md) | passive | [`js-analysis`](src/partex/checks/js_analysis.py) | Full JavaScript bundles parsed offline with `tree-sitter` for endpoints, embedded config, and risky DOM sinks; fetches and parses exposed ECMA-426 source maps and flags high-entropy embedded secrets | [analysis rules](skills/js-analysis/reference/analysis-rules.md) |
| [`api-inventory`](skills/api-inventory/SKILL.md) | passive | [`api-contract-conformance`](src/partex/checks/api_inventory.py) | Normalized inventory of observed API operations reconciled against declared OpenAPI 3.0/3.1 contracts (shadow routes, unobserved operations, schema gaps) | [contract matching](skills/api-inventory/reference/contract-matching.md), [research notes](docs/skills/api-inventory.md) |
| [`openapi-spec-review`](skills/openapi-spec-review/SKILL.md) | passive | [`openapi-spec-review`](src/partex/checks/openapi_spec_review.py) | Spec-level gaps in OpenAPI 3.0/3.1 documents: missing auth, weak schemes, internal server URLs, credential query params, sensitive response fields | none |
| [`server-error`](skills/server-error/SKILL.md) | passive | [`server-error`](src/partex/checks/server_error.py) | Unhandled HTTP 5xx responses and debug-page disclosure already present in captured evidence | none |
| [`privacy-review`](skills/privacy-review/SKILL.md) | passive | [`privacy-signals`](src/partex/checks/privacy_signals.py) | Third-party tracker, analytics, session-replay, error-monitoring, ad, chat, and CAPTCHA SDKs and consent-management signals (static signals, not legal conclusions) | [tracker signatures](skills/privacy-review/reference/tracker-signatures.md), [research notes](docs/skills/privacy-review.md) |
| [`authorization-testing`](skills/authorization-testing/SKILL.md) | active and passive | [`authz-boundary`](src/partex/checks/authorization.py) | Broken object-level and function-level authorization (BOLA, IDOR, BFLA) by replaying operations across two engagement roles | [role-pair probing](skills/authorization-testing/reference/role-pair-probing.md), [research notes](docs/skills/authorization-testing.md) |
| [`open-redirect`](skills/open-redirect/SKILL.md) | active, opt-in | [`open-redirect`](src/partex/checks/open_redirect.py) | Evaluates redirect responses without following the destination | [research notes](docs/skills/open-redirect.md) |
| [`ssrf`](skills/ssrf/SKILL.md) | active, opt-in | [`ssrf-lead`](src/partex/checks/ssrf.py) | Records leads separately from findings confirmed with independent evidence | [research notes](docs/skills/ssrf.md) |
| [`auth-session-controls`](skills/auth-session-controls/SKILL.md) | passive and active | Not yet registered | Session cookie configuration and token lifecycle weaknesses (`session-cookie-config`, `token-weakness` staged; left out of catalog until installed) | [session and token checks](skills/auth-session-controls/reference/session-and-token-checks.md), [research notes](docs/skills/auth-session-controls.md) |
| [`login-flow-discovery`](skills/login-flow-discovery/SKILL.md) | active | No check (playbook only) | Tracing a multi-step, SSO, or 2FA login from client code, carrying the session, and verifying it with one request | [research notes](docs/skills/login-flow-discovery.md) |
| [`graphql`](skills/graphql/SKILL.md) | passive and active | No check (playbook only) | GraphQL introspection, field suggestions, federation subgraphs, CSRF, per-field/nested-edge/mutation authorization, and batching/alias/depth limits | [graphql probing](skills/graphql/reference/graphql-probing.md), [research notes](docs/skills/graphql.md) |
| [`regression-verify`](skills/regression-verify/SKILL.md) | passive and active | No check (playbook only) | Re-verifying earlier findings against a changed target and re-reviewing exported bundles for regression drift between runs | [drift classes](skills/regression-verify/reference/drift-classes.md), [prioritization](skills/regression-verify/reference/prioritization.md) |

## Documentation map

| Document | Purpose |
| --- | --- |
| [USAGE.md](USAGE.md) | Operator guide: installation, providers, `nmap`/URL scoping, write approvals, slash commands, tools, CLI reference, state cleanup |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Short map of the code as built: components, boundaries, run lifecycle, agent layer, and persistence |
| [PLAN.md](PLAN.md) | Canonical architecture, data contracts, scope & approval rules, validation gates, and milestone status (§15) |
| [RUNTIME.md](RUNTIME.md) | Execution boundaries, Monty Code Mode isolation, web search isolation, and planned M7 browser capture runtime |
| [PYDANTIC.md](PYDANTIC.md) | Pax plugins, model roles, Harness capabilities, Monty and tracing |
| [Agent architecture review](docs/agent-architecture-review.md) | December 25 design review and proposals for future agent work |
| [Redaction review](docs/redaction-review.md) | December 24 analysis of data exposure and proposed protections |
| [DEPS.md](DEPS.md) | Dependency policy, locked stack decisions, `tree-sitter`/`referencing`/`httpx2`, and browser automation strategy |
| [LINEAGE.md](LINEAGE.md) | Project evolution log across merged PRs, technical decisions, and cross-cutting concerns addressed |
| [CLAUDE.md](CLAUDE.md) / [AGENTS.md](AGENTS.md) | Multi-agent repo conventions, `uv` rules, and non-negotiable architectural invariants |
| [docs/skills/PLAN.md](docs/skills/PLAN.md) | Skill taxonomy, frontmatter contract, engine deltas D1–D7, and staged roadmap |
| [docs/skills/README.md](docs/skills/README.md) | Security research notes, primary standards links, and false-positive guardrails per skill |
| [docs/lineage/SOURCES.md](docs/lineage/SOURCES.md) | Historical provenance of external ARTEX platforms and open-source skill corpora studied during design |
