#!/usr/bin/env bash
# partex.sh: open a `partex agent` session on a target: baseline + version-disclosure and passive discovery, a briefing, then
# the Pax terminal where you direct further GET/HEAD/OPTIONS probes and checks (model via the Gateway).
#
#   ./partex.sh http://192.168.12.1/home      # asks who authorized the test
#   ./partex.sh -a 'I own 192.168.12.1 and authorize this test, 2026-11-19' http://192.168.12.1/home
#
# Usage: ./partex.sh [options] <target-url> | -u URLS_FILE | -N NMAP_XML |   ./partex.sh list [-d DB]       (flags override the environment variables in [])
#   -a, --attestation TEXT   who authorized testing the target [PARTEX_ATTESTATION]; prompted for if unset
#   -m, --model NAME         model [PARTEX_MODEL, default zai-org/GLM-5.3]
#   -r, --route NAME         gateway route for a bare model name [PARTEX_GATEWAY_ROUTE, default doubleword]. A
#                            full model string (anything with a ':', e.g. openai:gpt-5 or
#                            gateway/anthropic:claude-sonnet-5-5) uses no route unless you pass one.
#   -S, --search-model NAME  optional separate model for web_search [PARTEX_SEARCH_MODEL]: anthropic:<name>,
#                            google:<name> (API key), google-cloud:<name> (ADC), or openai:<name>; off unless set. Queries
#                            leave this machine and never go through the Gateway. Anthropic may filter security-research
#                            queries; repeated filters warn the operator to resume with another provider or disable search.
#   -D, --decision-model NAME
#                            optional decision model for closed-set judgements [PARTEX_DECISION_MODEL]:
#                            google-decisions:<name>, openai-decisions:<name>, or degraded uncalibrated
#                            anthropic:<name>; off unless set. Bounded redacted excerpts leave this
#                            machine directly to the provider (never Gateway).
#                            Gemini safety filters: partex disables the provider's configurable content filters by
#                            default for google:/google-cloud: models (#218) — authorized testing carries exploit and
#                            payload evidence they flag. Set PARTEX_GOOGLE_SAFETY_SETTINGS to change that: a preset
#                            (off, high) or a JSON [{"category": "HARM_CATEGORY_…", "threshold": "BLOCK_…"}] list.
#                            Startup prints the effective thresholds; the provider's non-configurable CSAM/PII filters
#                            stay on. A non-Google model with the variable set refuses to start.
#   -d, --db PATH            database [PARTEX_DB, default partex.db in the state directory]
#                            Set PARTEX_STATE_DIR to override the state directory for all local files.
#   -f, --from RUN_ID        brief from an earlier run and skip the initial baseline [PARTEX_RUN_ID]
#       --resume [RUN_ID]    continue testing: a new session on the earlier run's target, scope and recorded
#                            authorization (no target URL or attestation needed), reading that run; the latest
#                            run if RUN_ID is omitted. Skips the initial baseline. Keeps scope amendments and TLS; write
#                            methods are NOT carried over (pass -M/-w/-W again). -n, -R, -k, -a, --recursive override [PARTEX_RUN_ID]
#       --read-only [RUN_ID] chat on an earlier run without contacting the target [PARTEX_READ_ONLY=1, PARTEX_RUN_ID]
#   -k, --insecure           accept invalid TLS certificates (self-signed, expired, mismatch) for the target
#                            [PARTEX_INSECURE=1]; recorded on the run, never available to the model
#   -u, --urls-file PATH     file of authorized URLs, one per line (# comments; a trailing /* allows a path prefix)
#                            [PARTEX_URLS_FILE]. Only those URLs can be requested. <target-url> is then optional: the first
#                            URL in the file is the baseline target; an explicit one must be listed.
#       --recursive          with -u or --resume: treat every listed URL as a path prefix (http://foo/ allows all of foo)
#                            [PARTEX_RECURSIVE=1, with -u only; a resumed run needs the flag itself]
#   -N, --nmap-file PATH     import authorized targets from an `nmap -oX` scan file: its open HTTP(S) ports become the
#                            authorized-URL list (one scheme://host:port/* entry each; everything else is reported and
#                            skipped), so only scanned host:port targets can be requested [PARTEX_NMAP_FILE]. The session
#                            opens with one initial GET per listed target, each captured as evidence and shown live on a
#                            terminal (--max-requests is raised automatically when the import needs the room). Merges
#                            with -u. <target-url> is then optional: the first imported entry is the baseline target.
#   -b, --bundle PATH        seed the session with a captured surface (#76): a bundle directory (import-har or
#                            export-bundle output) or a .har file, imported first to the session's temp dir [PARTEX_BUNDLE].
#                            With a <target-url>, a .har import filters to its origin (entries outside are dropped; a HAR
#                            with none in scope refuses). Without one, the bundle's declared target proposes the session
#                            target — the authorization prompt confirms it before anything is sent. Interactive sessions
#                            review the bundle offline in a separate run. Under --no-tui the bundle's
#                            GET/HEAD/OPTIONS surface is sent automatically as seeded probes under the session budget.
#       --max-evidence-files N
#                            cap evidence files per bundle, including HAR imports [PARTEX_MAX_EVIDENCE_FILES, default 500]
#       --keep-static        include static media (including bodyless 304s) when importing a HAR with -b
#       --logfire            also send traces to Logfire [PARTEX_LOGFIRE=1]; needs LOGFIRE_TOKEN
#       --logfire-content    skip default Logfire scrubbing for remote prompts and tool I/O [PARTEX_LOGFIRE_CONTENT=1];
#                            raw tool results can then carry secrets, so use it on non-sensitive targets only
#   -l, --list               list the runs saved in the database (same as the word `list`) and exit
#   -n, --max-requests N     request budget for the session [PARTEX_MAX_REQUESTS, default 50; ceiling 100000;
#                            0 = unlimited, still paced by --max-rps]
#   -R, --max-rps N          requests per second [PARTEX_MAX_RPS, default 2; ceiling 64]
#   -M, --method MODE        what the session may send [PARTEX_METHOD, default read]: read = GET/HEAD/OPTIONS only
#                            (typed, -M read also drops PARTEX_ALLOW_METHODS);
#                            write = also POST, PUT, PATCH; delete = write plus DELETE. write/delete need a budget:
#                            --max-writes, default 10 here. Each write still waits for your approval; --no-tui denies them
#   -w, --allow-method M     also authorize one state-changing method (POST, PUT, PATCH, DELETE); repeatable
#                            [PARTEX_ALLOW_METHODS, whitespace-separated]. Needs --max-writes (or --method)
#   -W, --max-writes N       budget of state-changing requests [PARTEX_MAX_WRITES, ceiling 1000]
#   -L, --request-limit N    most model turns one prompt may take before it stops and waits for you
#                            [PARTEX_REQUEST_LIMIT, default: partex agent's, 200]; raise it for a long investigation
#   -T, --thinking LEVEL     reasoning effort of the tester model: minimal|low|medium|high|xhigh|max
#                            [PARTEX_THINKING, default: the provider's]; lower is faster and cheaper
#       --plan               start chat in Plan Mode [PARTEX_PLAN=1]. Initial target requests and any search
#                            provider check still run before chat opens. Read-only and no-TUI modes ignore
#                            PARTEX_PLAN, whether set by flag or variable.
#       --no-plan            override PARTEX_PLAN=1
#   -p, --prompt TEXT        initial prompt to auto-submit as turn 1 when Pax opens (CLI-only; no env var;
#                            skips the opening briefing by default; composes with --plan)
#       --prompt-file PATH   UTF-8 file with the initial prompt (CLI-only; mutually exclusive with -p/--prompt)
#       --auto               run headlessly without the Pax TUI via agent.iter() [PARTEX_AUTO=1]; forbids write
#                            flags and is incompatible with --no-tui and --read-only
#       --json               with --auto: emit structured JSON summary to stdout (default when non-TTY)
#       --out PATH           with --auto --plan: write the generated Markdown plan to PATH (defaults to stdout)
#       --no-tui             run `partex test` + show only [PARTEX_NO_TUI=1]
#
# On/off variables take 1 (on), or 0 or empty (off); anything else is refused.
#   -h, --help
# Required for the chat step: PYDANTIC_AI_GATEWAY_API_KEY when the model goes through the Gateway (a bare model
# name, or gateway/...); a direct provider string such as openai:... needs that provider's own key (OPENAI_API_KEY).
# Request spans are written to the local trace log by default. Pass --logfire (or set PARTEX_LOGFIRE=1) to opt into remote export.
#
# Traffic: the session opens with 3 GETs (TARGET_URL, /robots.txt, /partex-nonexistent-probe-0); after that
# only what you ask for in the chat (GET/HEAD/OPTIONS). 2 req/s, budget 50 per session (--max-rps /
# --max-requests change them), host and port locked
# to TARGET_URL, /logout|/reboot|/reset|/restart|/factory excluded — scope is checked by partex, not the model.
set -euo pipefail
export PYDANTIC_AI_NO_BANNER=${PYDANTIC_AI_NO_BANNER:-1}  # skip pydantic-ai's startup banner between findings and briefing

usage() { sed -n '/^# Usage:/,/^#   -h/s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; }
env_bool() {  # 1 for "1", nothing for "0" or unset/empty; anything else is a usage error
  case ${!1:-} in
    1) echo 1 ;;
    ''|0) ;;
    *) echo "$1 must be 1 or 0, got: ${!1}" >&2; return 2 ;;
  esac
}
# Renamed (#491). Refuse rather than ignore: a session would otherwise start where the operator asked for none.
for _old in CHAT_ONLY:PARTEX_READ_ONLY NO_TUI:PARTEX_NO_TUI; do
  _name=${_old%:*}
  [[ -z ${!_name:-} || ${!_name} == 0 ]] || { echo "$_name is no longer read; set ${_old#*:}=1 and unset $_name" >&2; exit 2; }
done
TARGET_URL=
MODEL=${PARTEX_MODEL:-zai-org/GLM-5.3}
ROUTE=${PARTEX_GATEWAY_ROUTE-doubleword}
ROUTE_SET=${PARTEX_GATEWAY_ROUTE+1}
SEARCH_MODEL=${PARTEX_SEARCH_MODEL:-}
DECISION_MODEL=${PARTEX_DECISION_MODEL:-}
DB=${PARTEX_DB:-}
ATTESTATION=${PARTEX_ATTESTATION:-}
URLS_FILE=${PARTEX_URLS_FILE:-}
NMAP_FILE=${PARTEX_NMAP_FILE:-}
BUNDLE=${PARTEX_BUNDLE:-}
KEEP_STATIC=
RECURSIVE=$(env_bool PARTEX_RECURSIVE)
RECURSIVE_FLAG=  # --recursive typed on this command line; only that may widen a resumed run's stored URL list
LIST=
INSECURE=$(env_bool PARTEX_INSECURE)
READ_ONLY=$(env_bool PARTEX_READ_ONLY)
RESUME=$READ_ONLY
MAX_REQUESTS_SET=${PARTEX_MAX_REQUESTS:+1} MAX_RPS_SET=${PARTEX_MAX_RPS:+1}  # --resume: override the stored budget/rate
NO_TUI=$(env_bool PARTEX_NO_TUI)
AUTO_MODE=$(env_bool PARTEX_AUTO)
OUT_FILE=
OUT_FILE_SET=
JSON_OUT=
PLAN_MODE=$(env_bool PARTEX_PLAN)
PLAN_FLAG=  # --plan typed; only then does it conflict with --read-only or --no-tui
PROMPT=
PROMPT_SET=
PROMPT_FILE=
PROMPT_FILE_SET=
MAX_REQUESTS=${PARTEX_MAX_REQUESTS:-50}
MAX_RPS=${PARTEX_MAX_RPS:-2}
read -r -d '' -a ENV_METHODS <<<"${PARTEX_ALLOW_METHODS:-}" || true  # split on whitespace, never glob
ALLOW_METHODS=()  # -w
METHOD_SET=
MAX_WRITES=${PARTEX_MAX_WRITES:-}
REQUEST_LIMIT=${PARTEX_REQUEST_LIMIT:-}  # unset: partex agent's own default
REQUEST_LIMIT_SET=${PARTEX_REQUEST_LIMIT:+1}
THINKING=${PARTEX_THINKING:-}
METHOD=${PARTEX_METHOD:-read}
RUN_ID=${PARTEX_RUN_ID:-}   # with --resume: the run to open; otherwise the run to read (--from)
while [[ $# -gt 0 ]]; do
  case $1 in
    -a|--attestation) ATTESTATION=${2?$1 needs a value}; shift 2 ;;
    -m|--model) MODEL=${2?$1 needs a value}; shift 2 ;;
    -r|--route) ROUTE=${2?$1 needs a value}; ROUTE_SET=1; shift 2 ;;
    -S|--search-model) SEARCH_MODEL=${2?$1 needs a value}; export PARTEX_SEARCH_MODEL=$2; shift 2 ;;
    -D|--decision-model) DECISION_MODEL=${2?$1 needs a value}; export PARTEX_DECISION_MODEL=$2; shift 2 ;;
    -d|--db) DB=${2?$1 needs a value}; shift 2 ;;
    -f|--from) RUN_ID=${2?$1 needs a value}; shift 2 ;;
    --resume) RESUME=1; shift; if [[ ${1:-} == run_* ]]; then RUN_ID=$1; shift; fi ;;
    --read-only) RESUME=1 READ_ONLY=1; shift; if [[ ${1:-} == run_* ]]; then RUN_ID=$1; shift; fi ;;
    --recursive) RECURSIVE=1 RECURSIVE_FLAG=1; shift ;;
    -u|--urls-file) URLS_FILE=${2?$1 needs a value}; shift 2 ;;
    -N|--nmap-file) NMAP_FILE=${2?$1 needs a value}; shift 2 ;;
    -b|--bundle) BUNDLE=${2?$1 needs a value}; shift 2 ;;
    --keep-static) KEEP_STATIC=1; shift ;;
    --max-evidence-files)
      [[ ${2:-} =~ ^0*[1-9][0-9]*$ ]] || { echo "--max-evidence-files requires a positive integer" >&2; exit 2; }
      export PARTEX_MAX_EVIDENCE_FILES=$2
      shift 2 ;;
    -k|--insecure) INSECURE=1; shift ;;
    --logfire) export PARTEX_LOGFIRE=1; shift ;;
    --logfire-content) export PARTEX_LOGFIRE_CONTENT=1; shift ;;
    -l|--list) LIST=1; shift ;;
    -n|--max-requests) MAX_REQUESTS=${2?$1 needs a value}; MAX_REQUESTS_SET=1; shift 2 ;;
    -R|--max-rps) MAX_RPS=${2?$1 needs a value}; MAX_RPS_SET=1; shift 2 ;;
    -M|--method) METHOD=${2?$1 needs a value}; METHOD_SET=1; shift 2 ;;
    -w|--allow-method) ALLOW_METHODS+=("${2?$1 needs a value}"); shift 2 ;;
    -W|--max-writes) MAX_WRITES=${2?$1 needs a value}; shift 2 ;;
    -L|--request-limit) REQUEST_LIMIT=${2?$1 needs a value}; REQUEST_LIMIT_SET=1; shift 2 ;;
    -T|--thinking) THINKING=${2?$1 needs a value}; shift 2 ;;
    --plan) PLAN_MODE=1 PLAN_FLAG=1; shift ;;
    --no-plan) PLAN_MODE= PLAN_FLAG=; shift ;;
    --auto) AUTO_MODE=1; shift ;;
    --json) JSON_OUT=1; shift ;;
    --out) OUT_FILE=${2?$1 needs a value}; OUT_FILE_SET=1; shift 2 ;;
    -p|--prompt) PROMPT=${2?$1 needs a value}; PROMPT_SET=1; shift 2 ;;
    --prompt-file) PROMPT_FILE=${2?$1 needs a value}; PROMPT_FILE_SET=1; shift 2 ;;
    --no-tui) NO_TUI=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    list) if [[ -z $TARGET_URL ]]; then LIST=1; shift; else echo "unexpected argument: $1" >&2; exit 2; fi ;;
    *) [[ -z $TARGET_URL ]] || { echo "unexpected argument: $1" >&2; exit 2; }; TARGET_URL=$1; shift ;;
  esac
done
[[ $# -eq 0 || -n $TARGET_URL ]] || TARGET_URL=$1
[[ -n $PLAN_FLAG || -z $READ_ONLY$NO_TUI ]] || PLAN_MODE=  # a leftover PARTEX_PLAN=1 does not block those modes
# A typed -M read means read only, so it drops the exported methods (methods typed with -w still apply).
[[ -n $METHOD_SET && $METHOD == read ]] || ALLOW_METHODS+=(${ENV_METHODS[@]+"${ENV_METHODS[@]}"})
[[ -z $PROMPT_SET || -z $PROMPT_FILE_SET ]] || { echo "-p/--prompt and --prompt-file are mutually exclusive" >&2; exit 2; }
[[ -z $PROMPT_FILE_SET || -n $PROMPT_FILE ]] || { echo "--prompt-file must not be empty" >&2; exit 2; }
[[ -z $OUT_FILE_SET || -n $OUT_FILE ]] || { echo "--out must not be empty" >&2; exit 2; }
if [[ ( -n $PROMPT_SET || -n $PROMPT_FILE_SET ) && -n $READ_ONLY ]]; then
  echo "-p/--prompt and --prompt-file are only for live agent sessions; drop them with --read-only" >&2
  exit 2
fi
if [[ ( -n $PROMPT_SET || -n $PROMPT_FILE_SET ) && -n $NO_TUI ]]; then
  echo "-p/--prompt and --prompt-file need an agent session; drop them with --no-tui" >&2
  exit 2
fi
case $OUT_FILE in ''|/*) ;; *) OUT_FILE=$PWD/$OUT_FILE ;; esac
if [[ -n $AUTO_MODE && -n $NO_TUI ]]; then
  echo "--auto and --no-tui are mutually exclusive" >&2
  exit 2
fi
if [[ -n $AUTO_MODE && -n $READ_ONLY ]]; then
  echo "--auto is only for live agent sessions; drop --auto with --read-only" >&2
  exit 2
fi
if [[ -n $AUTO_MODE && ( $METHOD != read || ${#ALLOW_METHODS[@]} -gt 0 || -n $MAX_WRITES ) ]]; then
  echo "--auto forbids write methods (-M write|delete, --allow-method, --max-writes)" >&2
  exit 2
fi
if [[ -n $OUT_FILE_SET && ( -z $AUTO_MODE || -z $PLAN_MODE ) ]]; then
  echo "--out requires --auto --plan" >&2
  exit 2
fi
if [[ -n $JSON_OUT && -z $AUTO_MODE ]]; then
  echo "--json requires --auto" >&2
  exit 2
fi
case $PROMPT_FILE in ''|/*) ;; *) PROMPT_FILE=$PWD/$PROMPT_FILE ;; esac
_validate_prompt_text() {
  python3 -c 'import sys
text = sys.argv[1].strip()
if not text:
    print("initial prompt must not be empty", file=sys.stderr)
    raise SystemExit(2)
if text.startswith(("/", "!")) or text.lower() == "clear":
    print(
        "initial prompt cannot start with '\''/'\'' or '\''!'\'' or be '\''clear'\'' "
        "(Pax treats those as commands); phrase it as a model prompt instead",
        file=sys.stderr,
    )
    raise SystemExit(2)' "$1"
}
if [[ -n $PROMPT_SET ]]; then
  _validate_prompt_text "$PROMPT" || exit 2
fi
if [[ -n $PROMPT_FILE_SET ]]; then
  [[ -f $PROMPT_FILE ]] || { echo "prompt file not found: $PROMPT_FILE" >&2; exit 2; }
  python3 -c 'import pathlib, sys
try:
    text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
except UnicodeDecodeError:
    print(f"prompt file is not valid UTF-8: {sys.argv[1]}", file=sys.stderr)
    raise SystemExit(2)
except OSError as exc:
    print(f"cannot read prompt file {sys.argv[1]}: {exc.strerror or exc}", file=sys.stderr)
    raise SystemExit(2)
stripped = text.strip()
if not stripped:
    print("initial prompt must not be empty", file=sys.stderr)
    raise SystemExit(2)
if stripped.startswith(("/", "!")) or stripped.lower() == "clear":
    print(
        "initial prompt cannot start with '\''/'\'' or '\''!'\'' or be '\''clear'\'' "
        "(Pax treats those as commands); phrase it as a model prompt instead",
        file=sys.stderr,
    )
    raise SystemExit(2)' "$PROMPT_FILE" || exit 2
fi
PROMPT_ARGS=()
[[ -z $PROMPT_SET ]] || PROMPT_ARGS=("--prompt=$PROMPT")
[[ -z $PROMPT_FILE_SET ]] || PROMPT_ARGS=(--prompt-file "$PROMPT_FILE")
[[ $MAX_REQUESTS =~ ^(0|[1-9][0-9]*)$ ]] || { echo "MAX_REQUESTS must be 0 (unlimited) or a positive integer, got: $MAX_REQUESTS" >&2; exit 2; }
[[ -z $REQUEST_LIMIT_SET || $REQUEST_LIMIT =~ ^[1-9][0-9]*$ ]] || { echo "REQUEST_LIMIT must be a positive integer, got: $REQUEST_LIMIT" >&2; exit 2; }
[[ -z $THINKING || $THINKING =~ ^(minimal|low|medium|high|xhigh|max)$ ]] || { echo "THINKING must be minimal, low, medium, high, xhigh or max, got: $THINKING" >&2; exit 2; }
[[ $MAX_RPS =~ ^[1-9][0-9]*$ ]] || { echo "MAX_RPS must be a positive integer, got: $MAX_RPS" >&2; exit 2; }
case $METHOD in
  read) ;;
  write) ALLOW_METHODS+=(POST PUT PATCH) ;;
  delete) ALLOW_METHODS+=(POST PUT PATCH DELETE) ;;
  *) echo "--method must be read, write or delete, got: $METHOD" >&2; exit 2 ;;
esac
[[ $METHOD == read || -n $MAX_WRITES ]] || MAX_WRITES=10
[[ -z $MAX_WRITES || $MAX_WRITES =~ ^[1-9][0-9]*$ ]] || { echo "MAX_WRITES must be a positive integer, got: $MAX_WRITES" >&2; exit 2; }
[[ ${#ALLOW_METHODS[@]} -eq 0 || -n $MAX_WRITES ]] || { echo "--allow-method needs --max-writes" >&2; exit 2; }
WRITE_ARGS=(); for _m in ${ALLOW_METHODS[@]+"${ALLOW_METHODS[@]}"}; do WRITE_ARGS+=(--allow-method "$_m"); done
[[ -z $MAX_WRITES ]] || WRITE_ARGS+=(--max-writes "$MAX_WRITES")
[[ -n $ROUTE_SET || $MODEL != *:* ]] || ROUTE=  # a full model string is not routed through a Gateway route
case ${PARTEX_STATE_DIR:-} in
  ''|/*) ;;
  *) PARTEX_STATE_DIR=$(pwd -P)/$PARTEX_STATE_DIR
     export PARTEX_STATE_DIR ;;
esac
state_dir=${PARTEX_STATE_DIR:-}
if [[ -z $state_dir ]]; then  # match partex's default; only absolute XDG base paths are valid
  case ${XDG_STATE_HOME:-} in
    /*) state_dir=$XDG_STATE_HOME/partex ;;
    *) state_dir=~/.local/state/partex ;;
  esac
fi
DB=${DB:-$state_dir/partex.db}
case $DB in /*) ;; *) DB=$PWD/$DB ;; esac  # absolute, before the cd below (BSD realpath has no -m)
case $URLS_FILE in ''|/*) ;; *) URLS_FILE=$PWD/$URLS_FILE ;; esac  # likewise
case $NMAP_FILE in ''|/*) ;; *) NMAP_FILE=$PWD/$NMAP_FILE ;; esac  # and likewise
case $BUNDLE in ''|/*) ;; *) BUNDLE=$PWD/$BUNDLE ;; esac  # and likewise
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)  # absolute, resolved before the cd (works from any directory)
cd "$SCRIPT_DIR"
partex() { uv run --quiet partex "$@"; }
auto_note() {
  if [[ -n $AUTO_MODE ]]; then
    printf '%s\n' "$*" >&2
  else
    printf '%s\n' "$*"
  fi
}

if [[ -n $LIST ]]; then  # saved runs + available sandboxes; resume any with --resume RUN_ID
  if [[ -e $DB ]]; then
    partex runs --db "$DB" --json | python3 "$SCRIPT_DIR/scripts/list_runs.py" "$DB" "$0"
  else
    echo "no database at $DB (nothing saved yet)"
  fi
  echo
  echo "sandboxes:"
  partex sandboxes --json | python3 -c 'import json, sys
for s in json.load(sys.stdin):
    if "available" not in s:
        continue
    mark = "ok" if s["available"] else "no"
    print("  %-12s [%s]  %s" % (s["name"], mark, s["detail"]))'
  exit 0
fi

if [[ -n $RESUME ]]; then  # an earlier run: --read-only reviews it (no traffic), otherwise a new session continues from it
  if [[ -z ${RUN_ID:-} ]]; then  # default to the most recent usable run in the DB
    RUN_ID=$(partex runs --db "$DB" --json | python3 -c 'import json, sys
runs = [r for r in json.load(sys.stdin) if r["state"] != "invalid"]
runs = [r for r in runs if r["input_kind"] != "bundle"] or runs  # a session has its own offline bundle run (#433)
print(runs[-1]["id"] if runs else "")')
    [[ -n $RUN_ID ]] || { echo "no runs in $DB to resume" >&2; exit 1; }
    auto_note "resuming $RUN_ID (pick another with --resume RUN_ID)"
  fi
  if [[ -n $READ_ONLY ]]; then
    [[ -z $BUNDLE ]] || { echo "--read-only reviews a saved run; drop -b/--bundle (nothing is sent)" >&2; exit 2; }
    [[ -z $PLAN_MODE ]] || { echo "--plan is only for live agent sessions; drop --plan with --read-only" >&2; exit 2; }
    exec uv run --quiet partex chat "$RUN_ID" --db "$DB" --model "$MODEL" ${ROUTE:+--gateway-route "$ROUTE"}
  fi
  [[ -z $TARGET_URL ]] || { echo "--resume continues the run's recorded target; drop $TARGET_URL (or start a new session without --resume)" >&2; exit 2; }
  [[ -z $NMAP_FILE ]] || { echo "--resume keeps the run's recorded scope; -N needs a new session and attestation" >&2; exit 2; }
  TARGET_URL=$(uv run --quiet python "$SCRIPT_DIR/scripts/resume_engagement.py" "$DB" "$RUN_ID" --target) || exit 1
  auto_note "continuing $RUN_ID on $TARGET_URL (a new run; the earlier one stays unchanged)"
fi

[[ -z $URLS_FILE || -f $URLS_FILE ]] || { echo "URLs file not found: $URLS_FILE" >&2; exit 1; }
[[ -z $NMAP_FILE || -f $NMAP_FILE ]] || { echo "nmap scan file not found: $NMAP_FILE" >&2; exit 1; }
eng=$(mktemp -d "${TMPDIR:-/tmp}/partex-engagement.XXXXXX")
nmap_urls=
trap 'rc=$?; [[ -n $nmap_urls ]] && rm -f "$nmap_urls"; rm -rf "$eng"; exit $rc' EXIT  # keep the exit status (bash 3.2 would return the trap's)
nmap_hosts= nmap_urls_count=
if [[ -n $NMAP_FILE ]]; then  # -N: the scan's open HTTP(S) ports become the authorized-URL list (#215)
  nmap_urls=$(mktemp "${TMPDIR:-/tmp}/partex-nmap-urls.XXXXXX")
  if [[ -n $AUTO_MODE ]]; then
    partex nmap "$NMAP_FILE" --out "$nmap_urls" >&2 || exit 1  # keep stdout clean for --auto/--json
  else
    partex nmap "$NMAP_FILE" --out "$nmap_urls" || exit 1  # prints the entries + skip notes for review
  fi
  [[ -z $URLS_FILE ]] || cat "$URLS_FILE" >> "$nmap_urls"  # -u entries merge in after the scan's
  URLS_FILE=$nmap_urls
  read -r nmap_hosts nmap_urls_count <<<"$(python3 - "$nmap_urls" <<'PY'
import sys
from urllib.parse import urlsplit

hosts, urls = set(), 0
for line in open(sys.argv[1], encoding='utf-8'):
    line = line.strip()
    if not line or line.startswith('#'):
        continue
    urls += 1
    hosts.add(urlsplit(line.removesuffix('/*') or '/').netloc)
print(len(hosts), urls)
PY
)"
  # The session opens with one initial GET per listed URL target (#215); make sure the budget
  # covers the import plus working room, or the pass would stop at --max-requests.
  if (( MAX_REQUESTS > 0 && nmap_urls_count + 20 > MAX_REQUESTS )); then
    MAX_REQUESTS=$((nmap_urls_count + 20))
    (( MAX_REQUESTS > 100000 )) && MAX_REQUESTS=100000  # the engagement scope ceiling (E3)
    auto_note "imported $nmap_urls_count URL target(s): raising --max-requests to $MAX_REQUESTS so the initial probe pass fits"
  fi
fi
if [[ -z $TARGET_URL && -n $URLS_FILE ]]; then  # no <target-url>: the first URL in the file is the baseline target
  while IFS= read -r _line || [[ -n $_line ]]; do
    _line=${_line#"${_line%%[![:space:]]*}"}; _line=${_line%"${_line##*[![:space:]]}"}  # trim
    [[ -z $_line || $_line == '#'* ]] && continue
    TARGET_URL=${_line%\*}  # a trailing /* prefix marker becomes the prefix's own URL
    break
  done < "$URLS_FILE"
  [[ -n $TARGET_URL ]] || { echo "no URLs in $URLS_FILE" >&2; exit 1; }
  auto_note "target: $TARGET_URL (first URL in $URLS_FILE)"
fi
if [[ -n $BUNDLE ]]; then  # -b: seed the session with a captured surface (#76; wrapper wiring #304)
  if [[ -f $BUNDLE && $BUNDLE == *.[hH][aA][rR] ]]; then  # any case: app.HAR (bash 3.2 has no ${,,})
    # Imported into the session temp dir (cleaned with the engagement). With a <target-url>, entries outside
    # its origin are dropped; a HAR with none in scope refuses as `har-empty`. Without one, the import's
    # own target inference writes the manifest the proposal below reads.
    if [[ -n $AUTO_MODE ]]; then
      partex import-har "$BUNDLE" --out "$eng/seed-bundle" ${TARGET_URL:+--target "$TARGET_URL"} ${KEEP_STATIC:+--keep-static} >&2
    else
      partex import-har "$BUNDLE" --out "$eng/seed-bundle" ${TARGET_URL:+--target "$TARGET_URL"} ${KEEP_STATIC:+--keep-static}
    fi
    BUNDLE=$eng/seed-bundle
    auto_note "seed bundle imported from HAR${TARGET_URL:+ (surface filtered to ${TARGET_URL} origin)}"
  fi
  [[ -d $BUNDLE ]] || { echo "-b needs a bundle directory or a HAR file named *.har, not: $BUNDLE" >&2; exit 1; }
  if [[ -z $TARGET_URL ]]; then  # the bundle proposes the target; the authorization prompt below confirms it
    TARGET_URL=$(python3 -c 'import json, sys
manifest = json.load(open(sys.argv[1], encoding="utf-8"))
print(manifest.get("target", {}).get("base_url", ""))' "$BUNDLE/bundle.json" 2>/dev/null) || TARGET_URL=
    [[ -n $TARGET_URL ]] || { echo "no target.base_url in $BUNDLE/bundle.json — pass a <target-url>" >&2; exit 1; }
    auto_note "target: $TARGET_URL (from the bundle)"
  fi
fi
[[ -n $TARGET_URL ]] || { echo "usage: $0 [options] [<target-url> | -u URLS_FILE | -N NMAP_XML]  (-h for options)" >&2; exit 2; }
if [[ -z $ATTESTATION && -z $RESUME ]]; then  # a resumed session reuses the run's recorded authorization
  [[ -t 0 ]] || { echo "pass --attestation (or set PARTEX_ATTESTATION): who authorized testing $TARGET_URL" >&2; exit 1; }
  echo "Testing $TARGET_URL sends live requests; partex needs a written authorization on record."
  [[ -z $nmap_urls ]] || echo "This session would request only $nmap_urls_count URL target(s) across $nmap_hosts host(s) imported from $NMAP_FILE — attest that the scanned range is authorized."
  read -r -p "Authorization (e.g. 'I own this host and authorize this test, $(date +%F)'): " ATTESTATION
  [[ -n $ATTESTATION ]] || { echo "no authorization given; nothing was sent" >&2; exit 1; }
fi
[[ -z $RECURSIVE || -n $URLS_FILE || -n $RESUME && -n $RECURSIVE_FLAG ]] || { echo "--recursive needs a URLs file (-u) or --resume (typed as a flag: PARTEX_RECURSIVE does not widen a resumed run)" >&2; exit 2; }
RESUME_RECURSIVE=; [[ -z $URLS_FILE && -n $RECURSIVE_FLAG ]] && RESUME_RECURSIVE=1
CLI_RECURSIVE=; [[ -n $URLS_FILE && -n $RECURSIVE ]] && CLI_RECURSIVE=1
[[ $TARGET_URL =~ ^(https?)://([^/:]+)(:([0-9]+))?(/.*)?$ ]] || { echo "bad TARGET_URL: $TARGET_URL" >&2; exit 1; }
host=${BASH_REMATCH[2]} port=${BASH_REMATCH[4]:-$([[ ${BASH_REMATCH[1]} == https ]] && echo 443 || echo 80)}
json_str() { python3 -c 'import json, sys; sys.stdout.write(json.dumps(sys.argv[1]))' "$1"; }

TLS_JSON=; [[ -z $INSECURE ]] || TLS_JSON='"tls": {"verify": false},'
if [[ -n $RESUME ]]; then
  uv run --quiet python "$SCRIPT_DIR/scripts/resume_engagement.py" "$DB" "$RUN_ID" ${MAX_REQUESTS_SET:+--max-requests "$MAX_REQUESTS"} \
    ${MAX_RPS_SET:+--max-rps "$MAX_RPS"} ${INSECURE:+--insecure} ${RESUME_RECURSIVE:+--recursive} ${ATTESTATION:+--attestation "$ATTESTATION"} \
    > "$eng/engagement.json" || exit 1
else
# Exported PARTEX_CRED_* variables become engagement credentials: names only, values stay in the environment.
cred_pairs=
for name in $(compgen -e | grep '^PARTEX_CRED_[A-Z0-9_]*$' || true); do
  [[ -n ${!name} ]] || continue
  cred_pairs+=${cred_pairs:+, }"\"$name\": \"$name\""
done
CREDS_JSON=; [[ -z $cred_pairs ]] || CREDS_JSON="\"credentials\": {$cred_pairs},"
cat > "$eng/engagement.json" <<JSON
{
  "schema_version": 1,
  "target": {"name": $(json_str "$host"), "base_url": $(json_str "$TARGET_URL")},
  "scope": {
    "hosts": [$(json_str "$host")],
    "path_prefixes": ["/"],
    "exclusions": ["/logout", "/reboot", "/reset", "/restart", "/factory"],
    "ports": [$port],
    "max_rps": $MAX_RPS,
    "max_requests": $MAX_REQUESTS
  },
  $TLS_JSON
  $CREDS_JSON
  "authorization": {"attestation": $(json_str "$ATTESTATION"), "operator": $(json_str "${USER:-operator}")},
  "suggested_checks": ["version-disclosure"]
}
JSON
fi

if [[ -n $NO_TUI ]]; then
  [[ -z $PLAN_MODE ]] || { echo "--plan needs the interactive agent session; drop --plan with --no-tui" >&2; exit 2; }
  rc=0
  result=$(partex test "$eng" --authorized --checks version-disclosure --db "$DB" ${URLS_FILE:+--urls-file "$URLS_FILE"} ${BUNDLE:+--bundle "$BUNDLE"} ${CLI_RECURSIVE:+--recursive}) || rc=$?
  printf '%s\n' "$result"
  run=$(grep -o 'run_[0-9a-f]\{32\}' <<<"$result" | head -1 || true)
  [[ -n $run ]] && partex show "$run" --db "$DB" --format text
  exit $(( rc == 3 ? 0 : rc ))
fi

if [[ -n $ROUTE || $MODEL == gateway/* || $MODEL != *:* ]] && [[ -z ${PYDANTIC_AI_GATEWAY_API_KEY:-} ]]; then
  # explicit check: bash 3.2 loses ${:?}'s status in the EXIT trap. Only Gateway models need this key.
  echo 'set PYDANTIC_AI_GATEWAY_API_KEY (or pass --no-tui to skip the session)' >&2
  exit 1
fi
auto_note "opening a partex agent session on $TARGET_URL (db: $DB)"
uv run --quiet partex agent "$eng" --authorized --db "$DB" --model "$MODEL" ${REQUEST_LIMIT_SET:+--request-limit "$REQUEST_LIMIT"} ${THINKING:+--thinking "$THINKING"} ${PLAN_MODE:+--plan} ${AUTO_MODE:+--auto} ${JSON_OUT:+--json} ${OUT_FILE:+--out "$OUT_FILE"} ${ROUTE:+--gateway-route "$ROUTE"} \
  ${SEARCH_MODEL:+--search-model "$SEARCH_MODEL"} ${DECISION_MODEL:+--decision-model "$DECISION_MODEL"} ${URLS_FILE:+--urls-file "$URLS_FILE"} ${BUNDLE:+--bundle "$BUNDLE"} ${CLI_RECURSIVE:+--recursive} ${WRITE_ARGS[@]+"${WRITE_ARGS[@]}"} ${RUN_ID:+--from "$RUN_ID"} ${PROMPT_ARGS[@]+"${PROMPT_ARGS[@]}"}
