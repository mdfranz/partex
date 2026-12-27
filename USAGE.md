# Usage & Operator Guide

This guide covers installing `partex`, running offline reviews and authorized live probes, configuring model providers and native web search, scoping targets, governing budgets and state-changing writes, and managing local state. For project positioning, deliberate non-goals, and architecture, see [README.md](README.md); for internal specs, see [PLAN.md](PLAN.md) and [RUNTIME.md](RUNTIME.md).

## Installation & offline review

From the repository root, use Python 3.14 or newer and `uv`:

```sh
uv sync --frozen
uv run partex review fixtures/bundles/valid --all
```

This reviews the bundled offline HTTP traffic without a model or network connection, prints sample findings, and exits with code `3`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Completed with no findings |
| `2` | CLI usage or argument error |
| `3` | Completed with findings |
| `1` | Validation, scope, storage, or operational failure |

### HAR import and bundle export

To review captured browser traffic offline without a MITM proxy, export a HAR from your browser and convert it into a passive bundle:

```sh
uv run partex import-har capture.har --out ./my-bundle --target https://example.com
uv run partex review ./my-bundle --all
```

HAR import skips static media by default, including bodyless `304` responses for those resources. Use `--keep-static` with `import-har` or the wrapper's HAR import to retain them. The bundle limit defaults to 500 evidence files. Set `PARTEX_MAX_EVIDENCE_FILES` to a positive integer or use `./partex.sh --max-evidence-files N` to change it.

Some exporters record a multipart upload as a list of parts without the raw body. The import then rebuilds the body, leaves out binary parts it does not have, and marks the request `body_note: reconstructed` (or `truncated` if a value was cut at the size cap).

To export a previously captured run from `partex.db` back into a passive-reviewable bundle (redacting `secret_fields` by default; pass `--include-secrets` to emit cleartext):

```sh
uv run partex export-bundle RUN_ID --out ./exported-bundle
```

## Active probes & local fixture target

Live checks send HTTP requests and require explicit authorization. To try one against the bundled deliberately vulnerable test app, start the fixture server from the repository root:

```sh
uv run python fixtures/target_app/app.py
```

In a second terminal, run the interactive launcher in model-free `--no-tui` mode against the local URL. The launcher prompts you to record an authorization attestation:

```sh
./partex.sh --no-tui http://127.0.0.1:8765/
```

The `version-disclosure` check probes for evidence such as:

| Request | Example evidence |
| --- | --- |
| `GET /robots.txt` | A response header reveals the software version, such as `Server: FixtureTarget/2.3.1`. |
| `GET /partex-nonexistent-probe-0` | A `404` response includes internal details, such as a stack trace. |

### Listing, inspecting, and resuming runs

- `./partex.sh list` (or `./partex.sh -l`) lists saved runs from the default database along with detected host sandboxes.
- `uv run partex show RUN_ID --format text` prints saved evidence, findings, coverage gaps, and `llm_usage`.
- `uv run partex show RUN_ID --format markdown` (or `md`) prints the full report that `/report` writes: every finding with its description, remediation, verifications and linked evidence (headers and body excerpts), then coverage, web research, a tool-call tally and the evidence index. Secrets are redacted unless you pass `--include-secrets`; add `--out PATH` to write a file. The report carries target content, so handle it like the JSON export.
- `uv run partex reports RUN_ID` lists Markdown reports saved by the agent's `save_report` tool; `uv run partex reports RUN_ID NAME` prints one report (both accept `--db PATH` and `--json`).
- `./partex.sh --read-only [RUN_ID]` opens a read-only Pax chat session over a saved run without contacting the target. Chat still uses the configured model provider.
- `./partex.sh --resume [RUN_ID]` continues testing: opens a new live session on the earlier run's recorded target, latest scope (including accepted amendments), TLS policy, and authorization (leaving the earlier run unchanged). Write methods are not carried over: pass `-M`/`-w`/`-W` again to allow them. `-n`, `-R`, `-k`, and `-a` override the stored budget, rate, TLS policy, and attestation; a target URL or `-N` is refused with `--resume`.

When you omit the run ID, the wrapper prefers the newest non-bundle run and falls back to the newest bundle if necessary. Resume restores credential and role **names**. Supply their values again in the environment. The initial target pass is skipped by default. With the direct CLI, `agent --from RUN_ID` reads the earlier run alongside the supplied engagement, and adding `--checks` requests an initial pass.

### Imported evidence and live sessions

Use `partex review` for a model-free, offline review. In an authorized interactive session, `partex agent --bundle DIR` also runs passive checks on the capture before opening the live run. The wrapper accepts a bundle directory or HAR file via `-b` / `--bundle`. The passive review has its own run ID.

| Read-tool selector | Source |
| --- | --- |
| `run='current'` | The live session's evidence and findings |
| `run='previous'` | The earlier run supplied with `--from` or selected by `--resume` |
| `run='bundle'` | The imported capture's passive review, when available |

The interactive agent can inspect the combined capture, observed, and OpenAPI surface with `list_surface`. Imported routes alone do not establish that the live session visited them. The wrapper's `--no-tui` path uses `partex test`, which can send eligible seeded requests automatically.

### Plan Mode and startup traffic

**A fresh `--plan` session can contact the target before the first prompt.** The engine still performs its initial capture, URL-list seeding and selected checks. A configured search model also receives a startup test query. For analysis without target traffic, use `review` or open a saved run with `chat`.

Once Pax opens, `--plan` starts the agent in Plan Mode and restores it on `/new`. While Plan Mode is active, the guard blocks `http_request`, `http_request_batch`, `download_asset`, `run_check`, `save_report` and `web_search`. When you toggle Plan Mode on mid-turn before it is bound for the conversation, those six tools ask for your approval for the rest of that turn and full Plan Mode starts on the next prompt. Evidence reads, local analysis, skills and planning remain available. The guard keeps those six tools blocked if activation fails.

On an interactive terminal, `exit_plan_mode` lets you approve the plan or request revisions. Approval restores the ordinary permission checks. Writes still pass through the write gate. Credentialed requests require approval every time. Headless sessions cannot approve a plan. Use `/plan off` for an immediate record of a skipped approval in `/journey`. The plugin detects Shift+Tab changes on the next turn, so [quitting immediately can leave a gap](https://github.com/mdfranz/partex/issues/426#issuecomment-8073263739).

### Starting with an initial prompt (`-p` / `--prompt`, `--prompt-file`)

Pass `-p` / `--prompt TEXT` or `--prompt-file PATH` (mutually exclusive) to auto-submit turn 1 as soon as Pax opens, while staying inside the TUI to observe, steer (`Esc`, follow-ups, slash commands), and approve writes via the write gate:

```sh
./partex.sh -p "Inspect the baseline evidence and summarize coverage gaps." http://127.0.0.1:8765/
./partex.sh --plan --prompt-file goal.md http://127.0.0.1:8765/
```

- **CLI-only:** there is no `PARTEX_PROMPT` environment variable, so an exported value cannot unexpectedly auto-fire turn 1 in later interactive sessions.
- **Briefing and pause:** passing `-p` or `--prompt-file` skips the opening model briefing by default; even if you pass `--briefing` explicitly on `partex agent`, startup never pauses at `Press Enter to open the chat…`.
- **Command-injection guard:** prompts starting with `/`, starting with `!`, or equal to bare `clear` are rejected before any store or socket opens, so the initial prompt always runs as a model turn rather than a Pax slash command or shell line.
- **Composes with `--plan`:** Plan Mode activates before turn 1 is submitted, keeping `http_request`, `http_request_batch`, `download_asset`, `run_check`, `save_report`, and `web_search` blocked until `exit_plan_mode` is approved.
- **Wrapper exclusions:** in `partex.sh`, `-p` / `--prompt-file` are rejected with `--read-only` and `--no-tui`.

### Headless `--auto` and `--auto --plan`

Pass `--auto` (or set `PARTEX_AUTO=1`, strict `== '1'`; never unprefixed `AUTO`) to drive `partex_tester_agent` headlessly via `async with agent.iter(...)` with no Pax TUI or TTY requirement. Progress prints concisely to `stderr` only; the final summary prints to `stdout` (JSON automatically when non-TTY or with `--json`):

```sh
./partex.sh --auto -a "Authorized test" http://127.0.0.1:8765/
./partex.sh --auto --plan --out plan.md -a "Authorized test" http://127.0.0.1:8765/
```

- **`--no-tui` is unchanged:** `./partex.sh --no-tui` remains model-free deterministic `partex test` + `partex show`. Combining `--auto` with `--no-tui` or `--read-only` fails fast with exit `2`.
- **Fail-closed writes:** pairing `--auto` with `-M write|delete`, `--allow-method`, or `--max-writes` fails fast with exit `2`. `WriteGate(ask=None)` remains active at runtime so any write method or `{{cred:...}}` placeholder declared in an engagement file is denied without opening a socket.
- **Exit codes and findings:** exit `0` (no committed findings) or `3` (committed findings) is computed from committed engine findings (`store.findings(run_id)` via `_run_exit_code`); model prose and `save_report` files alone do not trigger exit `3`. Fatal errors exit `1`; interruption exits `130`.
- **Limit wrap-up:** `WrapUpAtLimits` disables function tools (`save_report`, `web_search`) on the final turn so `--auto` finishes cleanly with a text summary (`result.output` and `wrapped_up_by` in JSON).
- **Headless planning (`--auto --plan`):** pre-plan capture matches interactive `--plan` (baseline on a fresh target; skipped with `--from` / `--resume`), skips `verify_search_model` with `searcher=None`, keeps all Plan Mode-denied tools blocked in code, and emits the Markdown plan to `stdout` (or `--out PATH`).
- **Web search circuit-breaker:** with `-S` / `PARTEX_SEARCH_MODEL`, `operator_warning` routes to `stderr` and JSON `warnings`, `search_model` and `web_searches_used` are always reported, and `web_search` trips closed for the rest of the run after 2 consecutive content-filter refusal waves or 3 consecutive timeout/HTTP 5xx failures.

## Multi-model configuration: analyst, search, and decision models

`partex review` and `partex test` are model-free by default. Saved-run chat uses the reviewer model. Live sessions support up to three independent model roles.

- **Analyst / reviewer model (`--model` / `-m`, plus optional `--gateway-route` / `-r`):** Drives investigation, tool calls, Monty `run_code` evidence correlation, and read-only chat. Accepts any Pydantic AI `provider:model` string or Pydantic AI Gateway route. Because runs live in `partex.db`, you can probe live with one model, review the saved run read-only with another (`--read-only`), or continue live testing with a different model (`--resume`).
- **Web search model (`--search-model` / `-S`):** Optional and off by default. Backs only the `web_search` tool in an isolated zero-tool agent using provider-native search, so you can give an open-weights or Gateway-routed analyst access to live public reference lookups — or omit it for zero search egress.
- **Decision model (`--decision-model` / `-D` / `PARTEX_DECISION_MODEL`):** Optional and off by default. Backs closed-set single-pass judgements (`google-decisions:gemini-decision-1` or `openai-decisions:gpt-6-luna` returning calibrated probabilities with zero output tokens, or degraded uncalibrated `anthropic:claude-haiku-5-5` via `NativeOutput` with `calibrated=False`, `top_p=None`). Turning `-D` on enables no feature by itself (individual features have their own switches).

### Mixing analyst and search models

You can combine providers freely per session or across stages of a run:

```sh
# Open-weights / Gateway analyst + fast direct Gemini web search
./partex.sh -m zai-org/GLM-5.3 -r doubleword -S google:gemini-3.8-flash http://127.0.0.1:8765/

# OpenRouter analyst + Anthropic Haiku web search
./partex.sh -m openrouter:deepseek/deepseek-v4.1-flash-1017 -S anthropic:claude-haiku-4-5 http://127.0.0.1:8765/

# Direct Gemini for both roles (or omit -S to leave web search off)
./partex.sh -m google:gemini-3.8-flash -S google:gemini-3.8-flash http://127.0.0.1:8765/

# Switch analyst models later when reviewing a saved run in read-only chat
./partex.sh -m anthropic:claude-sonnet-5-5 --read-only

# Or continue live testing a saved run with another model and overridden limits
./partex.sh -m anthropic:claude-sonnet-5-5 --resume RUN_ID -n 0
```

### OpenRouter

Set `OPENROUTER_API_KEY` and pass an `openrouter:` model string:

```sh
./partex.sh -m openrouter:deepseek/deepseek-v4.1-flash-1017 --read-only
```

### Pydantic AI Gateway (Doubleword)

To use a model served via Pydantic AI Gateway (such as `zai-org/GLM-5.3` on the `doubleword` route), set `PYDANTIC_AI_GATEWAY_API_KEY`. If the Gateway region cannot be inferred or you need a specific endpoint, set `PYDANTIC_AI_GATEWAY_BASE_URL` to the URL from your Gateway Connect page (a trailing `/doubleword` is handled automatically):

```sh
./partex.sh -m zai-org/GLM-5.3 -r doubleword --read-only
```

### Direct Google Gemini & safety settings

Set `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) and use the `google:` prefix for the main model (`-m`) and/or native `web_search` (`-S`). No Gateway key is needed for direct `google:` strings; omit `-S` to keep web search off (or pass `--read-only` without `-S` for chat only):

```sh
./partex.sh -m google:gemini-3.8-flash -S google:gemini-3.8-flash http://127.0.0.1:8765/
```

Because authorized security testing discusses exploit and payload evidence that Gemini's `"dangerous content"` filter can flag (`finishReason: SAFETY`), `partex` **disables configurable content filters by default** for `google:` and `google-cloud:` model roles. Startup prints the effective thresholds, while Google's non-configurable CSAM and PII filters remain on. Set `PARTEX_GOOGLE_SAFETY_SETTINGS` to a preset (`off`, `high`) or a JSON `[{"category": "HARM_CATEGORY_…", "threshold": "BLOCK_…"}]` list to override it (in `agent`, it applies to whichever of `-m` and `-S` is a Google model; setting it when neither is one refuses to start):

```sh
PARTEX_GOOGLE_SAFETY_SETTINGS=off ./partex.sh -m google:gemini-3.8-flash http://127.0.0.1:8765/
```

### Optional web search (`--search-model` / `-S`)

Web search is off unless `--search-model` (or `-S` in `partex.sh`, or `PARTEX_SEARCH_MODEL`) is set. When enabled, `web_search` runs in a separate one-shot `Agent` with `WebSearch(local=None)` and zero host tools, DB handles, target-client access, or filesystem mounts:

- **Supported providers (never Gateway):**
  - `anthropic:<model>` (`ANTHROPIC_API_KEY`) — pins `allowed_callers=['direct']` (disables server-side code execution so citations stay intact and Zero Data Retention applies) and caps server-side tool invocations at `max_uses=3` per query.
  - `google:<model>` (`GOOGLE_API_KEY` or `GEMINI_API_KEY`).
  - `google-cloud:<model>` (Application Default Credentials and `GOOGLE_CLOUD_PROJECT`; defaults to `global` location, overridable via `GOOGLE_CLOUD_LOCATION`).
  - `openai:<model>` (`OPENAI_API_KEY`, Responses API) — sets `openai_include_web_search_sources=True` so citations are returned (`openai-chat:` is rejected at startup); has no per-query search limit and costs more per query than the others, so prefer a small model.
- **Filtered searches:** If the provider's content filter blocks a search, the first failure asks the model to rephrase neutrally or continue without it, and the audit row records `content-filter`. After **two filtered results in one session**, partex prints an operator warning naming the configured search model and tells the tester to stop rephrasing. Anthropic models can refuse ordinary authorized security-research queries under their `cyber` policy. Live switching is not currently available: exit and use `./partex.sh --resume -S <provider:model>` (or `--resume run_<id>` to select an earlier run) to continue with a different provider, such as `openai:` or `google:`, or resume without `-S` to disable web search. This creates a new run that reads the earlier one, reuses the recorded target, latest scope and authorization, and resets write authority; the startup search probe runs again. Do not try to word queries around the filter. The warning contains no query or provider response body and is printed only once per session.
- **Startup validation:** Fails fast at startup on bare model names, `gateway/...` prefixes, `openai-chat:`, or missing credentials/Vertex ADC (without echoing credential or token contents). The one harmless startup query proves that the model and credentials work; it cannot predict later refusals of security-research queries, which is why the repeated-filter warning exists.
- **Search deadline:** An ordinary search has a 90-second wall-clock deadline, separate from the 60-second startup probe and the output-token, source, native-tool-use, and session-call limits. A timed-out search counts toward the session limit and records a timeout in the audit, with no research entry. A provider timeout is reported separately. Continue without search or resume with a different `--search-model`; Partex does not retry or switch providers automatically.
- **Outbound query & budget guardrails:** Search queries leave this machine directly to the provider and never pass through Pydantic AI Gateway. Before a query is sent, `validate_search_query` enforces a 200-character limit and blocks URLs, internal `ev_`/`fn_` IDs, and known engagement secrets. Sessions are capped at 20 `web_search` calls and 20 sources per query (recording `sources_total` if trimmed); results return framed as untrusted data and persist in `web_research`.

### Optional decision model (`--decision-model` / `-D`)

Closed-set decision scoring is off unless `--decision-model` (or `-D` in `partex.sh`, or `PARTEX_DECISION_MODEL`) is set. Each call runs in an isolated zero-tool `DecisionRunner` with per-call timeout and session call caps:

- **Supported providers (never Gateway):**
  - `google-decisions:<model>` (e.g. `google-decisions:gemini-decision-1`, requires `GOOGLE_API_KEY` or `GEMINI_API_KEY`).
  - `openai-decisions:<model>` (e.g. `openai-decisions:gpt-6-luna`, requires `OPENAI_API_KEY`).
  - `anthropic:<model>` (e.g. `anthropic:claude-haiku-5-5`, requires `ANTHROPIC_API_KEY`) — degraded uncalibrated option using `NativeOutput` (`calibrated=False`, `top_p=None`; never fakes `p=1.0`, and callers must explicitly opt into uncalibrated responses with `allow_uncalibrated=True`).
- **Excluded paths:** `gateway/...` and bare names are rejected because Pydantic AI Gateway proxies generative endpoints rather than dedicated `/decisions` endpoints. `google-cloud-decisions:` (Vertex ADC is not supported by Gemini Decisions) and `PARTEX_GOOGLE_SAFETY_SETTINGS` (no `safetySettings` field on Decisions) are rejected at startup.
- **Egress & privacy:** Decision calls send bounded, secret-redacted evidence excerpts framed in `<partex_untrusted_data>` directly to the configured provider — the same data class the analyst (`-m`) already sees, sent to one additional provider. Local spans record metadata only by default (`--logfire-content` is required to include prompt/answer content).
- **Security eval harness (opt-in, never in CI):** Benchmark a provider on the bundled security + adversarial spoofing fixture (`fixtures/decisions/cases.json`) with:

```sh
uv run python scripts/eval_decisions.py -D google-decisions:gemini-decision-1 --ab-unsure --check-order-invariance
```

## Target scoping: URL lists & `nmap` imports

Every live run enforces scope in code inside `ScopedHttpClient` (`src/partex/target.py`) rather than via prompts.

### Exact URL allowlists (`-u` / `--urls-file`)

Restrict a session to exact URLs listed in a file (one per line, `#` comments, trailing `/*` for a path prefix):

```sh
./partex.sh -u urls.txt http://127.0.0.1:8765/
```

- `<target-url>` is optional with `-u`: the first URL in the file becomes the baseline target (an explicit `<target-url>` must be listed in the file).
- A URL without an explicit port covers both `80` and `443`; add `:port` to pin one.
- Anything unlisted is refused by the scope gate before touching the wire.
- Add `--recursive` (`PARTEX_RECURSIVE=1`) to treat every listed URL as a path prefix (so `http://foo/` allows everything under `foo`).

### Importing `nmap -oX` scans (`-N` / `partex nmap`)

Generate the scan XML with TCP service detection (`-sV`) and XML output (`-oX`):

```sh
nmap -sV -oX scan.xml <targets>
```

(Add `-p <ports>` or `-p-` to scan non-default ports, `-sT` if unprivileged or `-sS` with privileges, and `-Pn` if targets block host-discovery probes. `-n` is fine unless you plan to pass `--use-hostnames` to `partex nmap`.)

- **Why `-sV` matters:** `partex` imports open TCP ports (`protocol="tcp"`, `state="open"`) on up hosts whose `<service>` name is `http`, `https`, `http-alt`, `https-alt`, or `http-proxy`, promoting HTTP services with `tunnel="ssl"` to `https://` while skipping non-HTTP TLS services (such as `ajp13` or `xmpp`). Without `-sV`, non-standard ports are not probed for HTTP or TLS, and ports with no service name only fall back to `{80: http, 443: https}`.
- **File requirements:** UTF-8 nmap XML (`<nmaprun>` root, ≤ 64 MiB); entity declarations and external DTDs are refused.

Import the scan directly into a live session:

```sh
./partex.sh -N scan.xml
```

- Each open HTTP(S) port on an up host becomes a `scheme://host:port/*` entry in the session's URL allowlist; ports running other services (SSH, databases, TLS-wrapped non-HTTP) are reported and skipped, never guessed.
- The session opens with one initial `GET` per imported target, captured as evidence and shown live on a terminal; `partex.sh` automatically raises `--max-requests` when the import needs room.
- `<target-url>` is optional with `-N`, and `-N` can be combined with `-u` (or passed via `PARTEX_NMAP_FILE`).

To inspect or edit the converted target list before starting a session (or combine a fast TCP discovery sweep with a targeted `-sV` pass), run the standalone converter:

```sh
uv run partex nmap scan.xml [--use-hostnames] [--out targets.txt]
# or multiple passes together:
uv run partex nmap sweep.xml sv.xml --out targets.txt
```

`partex nmap` unions entries across multiple scan files in first-seen order, writes `# source:` lines recording each scan file and its SHA-256 hash, and defaults to scanned IPv4/IPv6 addresses (pass `--use-hostnames` to use scan PTR hostnames instead).

## Budgets, write policy, turn limits, thinking & telemetry

| Setting | `partex.sh` flag / env | Direct CLI flag | Behavior |
| --- | --- | --- | --- |
| Request budget | `-n N` / `PARTEX_MAX_REQUESTS` (default `50`) | `scope.max_requests` in `engagement.json` | Hard ceiling (`100000` max); `0` means unlimited requests (still paced by `max_rps`; booleans like `false` are rejected) |
| Rate limit | `-R N` / `PARTEX_MAX_RPS` (default `2`) | `scope.max_rps` in `engagement.json` | Requests per second ceiling (`64` max) |
| Write methods | `-M read\|write\|delete`, `-w METHOD`, `-W N` | `--allow-method METHOD`, `--max-writes N` (`test` / `agent`) | `read` = `GET`/`HEAD`/`OPTIONS` only (default); `write` adds `POST`/`PUT`/`PATCH`; `delete` adds `DELETE`. Every write waits for terminal approval; `--no-tui` / headless sessions deny all writes |
| Model turn limit | `-L N` / `PARTEX_REQUEST_LIMIT` (default: the CLI's) | `--request-limit N` (`agent` / `chat`, default `200`) | Caps model turns per prompt before pausing for the operator |
| Reasoning effort | `-T LEVEL` / `PARTEX_THINKING` | `--thinking minimal\|low\|medium\|high\|xhigh\|max` (`agent`) | Controls tester model reasoning effort; lower values reduce latency and spend |
| Plan Mode startup | `--plan` / `PARTEX_PLAN=1`, `--no-plan` | `--plan` (`agent`) | Start Pax in [Plan Mode](#plan-mode-and-startup-traffic) after the startup pass. Incompatible with the wrapper's `--read-only` and `--no-tui`, which ignore `PARTEX_PLAN=1`. |
| Initial prompt | `-p TEXT` / `--prompt TEXT`, `--prompt-file PATH` (CLI-only) | `-p` / `--prompt`, `--prompt-file` (`agent`) | Auto-submit turn 1 on startup (no env var); skips briefing by default and never pauses on `--briefing`. Incompatible with `--read-only` and `--no-tui`. |
| Opening briefing | (default on without `-p`) | `--briefing` / `--no-briefing` (`agent`) | Control whether `partex agent` prints an opening model summary before chat opens. |
| Headless `--auto` | `--auto` / `PARTEX_AUTO=1`, `--json`, `--out PATH` | `--auto`, `--json`, `--out PATH` (`agent`) | Run `partex_tester_agent` headlessly via `agent.iter()` (forbids write flags and `--no-tui`; `--out` requires `--auto --plan`). Exit `0`/`3` from committed findings. |
| TLS verification | `-k` / `PARTEX_INSECURE=1` | `--insecure` (`test` / `agent`) | Accepts invalid target certs; recorded on run/evidence and announced on `/scope add` confirmations |
| Local trace log | `--log-file PATH\|off` / `PARTEX_LOG_FILE` | `--log-file PATH\|off` | Retains detailed model and tool context with registered credentials redacted. Treat as sensitive. Written as mode-`0600` JSONL under `logs/` by default for `review`/`test`/`verify`/`chat`/`agent` |
| Remote Logfire | `--logfire` / `PARTEX_LOGFIRE=1` | `--logfire` | Opt-in remote span export (requires `LOGFIRE_TOKEN`); off by default |
| Remote span content | `--logfire-content` / `PARTEX_LOGFIRE_CONTENT=1` | `--logfire-content` | Bypasses the default keyword scrubber for selected remote model and tool fields. Local JSONL redaction is independent. Use only for non-sensitive data. |

The wrapper's on/off variables (`PARTEX_PLAN`, `PARTEX_INSECURE`, `PARTEX_RECURSIVE`, `PARTEX_NO_TUI`, `PARTEX_READ_ONLY`, `PARTEX_AUTO`) take `1` (on), or `0` or empty (off); anything else is refused. `PARTEX_RUN_ID` supplies the run for `--from`, `--resume` and `--read-only`. The former `RUN_ID` is ignored, and the wrapper refuses to start while the former `CHAT_ONLY` or `NO_TUI` is set to anything but `0` or empty. A typed `-M read` drops `PARTEX_ALLOW_METHODS`.

## Interactive operator commands & agent tools

### Operator-only slash commands (Pax plugins)

Slash commands are intercepted by the Pax terminal host and never exposed to the model:

| Command | Availability | What it does |
| --- | --- | --- |
| `/targets [host \| --all \| --findings]` | `agent`, `chat`, standalone Pax | Deterministic, secret-redacted rollup of discovered targets, paths, banners, findings, and coverage gaps across the current run or saved runs. Usable standalone in Pax via `partex.agent_adapter.targets_plugin:TargetsPlugin`. |
| `/status [run_id \| --all]` | `agent`, `chat`, standalone Pax | Summarizes checks, skills and coverage gaps. Use `--all` for the full list. |
| `/journey [run_id \| --all]` | `agent`, `chat`, standalone Pax | Shows the recorded timeline. Use `--all` to include unchanged discovery passes and untruncated steps. |
| `/research [n \| wr_id \| run_id \| --all]` | `agent`, `chat`, standalone Pax | Lists saved web searches, including failed ones, or shows one answer with its sources and the reports that cite it. Runs immediately, even during a turn. The content is third-party text, not evidence. |
| `/scope` | `agent` | Shows the current scope and engagement limits. |
| `/scope add <host[:port]\|url>` | `agent` | Stages a scope extension (and announces `-k` insecure TLS status if active); takes effect only after `/scope confirm`. |
| `/scope nmap <scan.xml>` | `agent` | Stages an `nmap -oX` import batch; `/scope confirm` applies it atomically and records the scan path and SHA-256 hash. |
| `/method [read \| write [N] \| delete [N] \| budget N]` | `agent` | Shows the method policy, or stages new allowed methods and write budget; takes effect only after `/method confirm`. Each write still needs approval. |
| `/cred [set NAME \| list \| clear NAME]` | `agent` | Holds a credential in memory, typed at a hidden prompt. The agent uses it as `{{cred:NAME}}`; every such request waits for approval. `partex.sh` also loads exported `PARTEX_CRED_*` variables. |
| `/cred otp [NAME]` | `agent` | Enter a single-use code at the hidden prompt. The default name is `PARTEX_CRED_OTP`. Keep the value out of chat and the command line. |
| `/budget [N \| +N \| unlimited]` | `agent` | Shows the request budget, or stages a new `max_requests`; takes effect only after `/budget confirm`. Requests already used still count. The last confirmed ceiling also limits later `partex verify` replays of the run. |
| `/plan [on\|off\|status]` or Shift+Tab | `agent` | Inspect or toggle [Plan Mode](#plan-mode-and-startup-traffic). Mid-turn, target, check, report-write and search calls ask you first; full Plan Mode starts on the next prompt. |
| `/report [path]` | `agent` | Writes a secret-redacted Markdown report of the active run to disk. |
| `/secrets [path]` | `agent` | Writes captured secret values to a mode-`0600` file on disk without echoing them to chat. |

### Agent tools

| Tools | What they do |
| --- | --- |
| `list_runs`, `list_findings`, `get_finding`, `list_evidence`, `lookup_evidence`, `list_coverage` | Inspect saved runs, findings, redacted evidence, and check coverage. Inside `partex agent`, these run inside the Monty `run_code` sandbox. |
| `list_surface` | Inspect the classified surface across imported capture routes, observed exchanges, OpenAPI operations, and coverage (`uncovered_only=True` filters to unexercised or `needs_follow_up` routes). See [imported evidence](#imported-evidence-and-live-sessions). |
| `http_request`, `http_request_batch`, `download_asset`, `discover_js_assets`, `run_check` | Send scoped requests (individually or as a concurrent batch with per-item audit), download in-scope assets, discover JS bundles, and execute installed checks. Non-safe methods require `scope.allowed_methods`, `scope.max_write_requests`, and interactive terminal approval. |
| `run_code`, `save_report` | Analyze evidence and read-only `/artifacts` downloads inside the Monty sandbox, or persist a Markdown report from the live session. |
| `list_research`, `lookup_research` | Inspect web research saved by `web_search` for the current run or a chosen run. |
| `list_reports`, `read_report` | Retrieve Markdown reports saved by `save_report` for the current run or an attached previous or bundle run. |
| `load_capability` | Load a skill playbook from the deferred capability catalog on demand. |
| `web_search` | Optional (`--search-model` / `-S`). Queries public references via an isolated zero-tool `anthropic:`, `google:`, `google-cloud:`, or `openai:` agent. |

## CLI subcommands

Run `uv run partex --help` or `uv run partex <command> --help` for full options:

| Command | Mode | Purpose |
| --- | --- | --- |
| `partex review <bundle>` | Offline, model-free | Run deterministic passive checks (`--checks` or `--all`) over an offline bundle |
| `partex test <engagement>` | Live, model-free | Run baseline/active/passive checks against an authorized target (`--authorized` required) |
| `partex verify <run-id> <finding-id>` | Live, model-free | Replay a finding's verification recipe to test reproducibility (`--authorized` required) |
| `partex confirm-ssrf` | Offline, model-free | Record operator confirmation of a saved lead against independent log evidence |
| `partex agent <engagement>` | Live, interactive TUI | Open a scoped Pax live testing session (`--authorized` and `--model` required) |
| `partex chat <run-id>` | Model provider only | Open a read-only Pax reviewer over a saved run (`--model` required) |
| `partex runs` | Offline | List runs stored in the database (`--json` supported) |
| `partex show <run-id>` | Offline | Export or display a saved run (`--format text\|json\|markdown`, `--include-secrets`, `--out`) |
| `partex report` | Offline | Cross-run rollup of findings, model spend, and tool calls |
| `partex reports <run-id> [name]` | Offline | List or print saved Markdown reports |
| `partex import-har <file.har>` | Offline | Convert an operator-exported HAR into a scope-filtered passive bundle |
| `partex export-bundle <run-id>` | Offline | Export a run's captured evidence as a passive-reviewable bundle |
| `partex nmap <scan.xml...>` | Offline | Convert `nmap -oX` scan files into authorized URL-list entries with skip report |
| `partex checks` | Offline | List installed `partex.checks` entry points and joined skills (`--skill-dir`) |
| `partex sandboxes` | Offline | Detect available host sandboxes (`monty`, `docker`, `podman`, `bubblewrap`) |

## Local state & cleanup

Set `PARTEX_STATE_DIR` to choose where `partex` stores all persistent local state (relative paths resolve from your current working directory):

```sh
export PARTEX_STATE_DIR="$HOME/partex-state"
```

When unset, `partex` uses `$XDG_STATE_HOME/partex` (or `~/.local/state/partex` if `XDG_STATE_HOME` is unset, empty, or relative):

| Path within the state directory | Contents |
| --- | --- |
| `partex.db` | Saved engagement runs, evidence, findings, verifications, tool calls, coverage, research, and usage totals (SQLite WAL, schema v5) |
| `partex.db.artifacts/` | Downloaded per-run artifacts (mode `0600`) |
| `partex.db.reports/` | Saved Markdown reports by run |
| `partex.db.exports/` | Operator exports from `/report` and `/secrets` |
| `logs/` | Local JSONL diagnostic trace logs (mode `0600`) |
| `partex.db.clai2/` | Read-only chat history and terminal settings for this database |

Use `--db PATH` or `PARTEX_DB` to target a different database (its sibling `.artifacts/`, `.reports/`, `.exports/`, and `.clai2/` directories sit alongside it; live `agent` sessions use temporary terminal storage). Use `--log-file PATH` or `PARTEX_LOG_FILE` to override the trace log path.

### Pre-1.0 schema rule & cleaning old state

Before 1.0, `partex` does not run database schema migrations: if an older database's `user_version` does not match the current schema (v5), export any needed data first (`partex export-bundle` or `partex show --format json`), then remove stale databases and trace logs interactively with:

```sh
scripts/clean-state.sh [--older-than DAYS] [--db-only] [--logs-only] [--dry-run]
```

Every deletion requires typing `y` at a terminal (there is no `--yes` flag). To inspect legacy databases from earlier versions, pass `--db` explicitly (for example `./partex-probe.db` or `${XDG_DATA_HOME:-$HOME/.local/share}/partex/partex.db`).
