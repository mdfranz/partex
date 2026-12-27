"""Agent adapter — the only package that imports ``pydantic_ai_pax`` (PLAN §2, §9).

``run_chat`` opens one run read-only, prints an opening briefing from the reviewer, then hands the
reviewer to the Pax terminal with only the operator-only ``partex_targets`` plugin loaded: no coding
tools, no filesystem, no shell, no network beyond the model provider. ``run_agent`` does the same over a
new live session, adding ``partex_scope`` and the tester's scoped ``http_request`` and ``run_check`` (#54).
"""

import tempfile
from collections.abc import Sequence
from functools import partial
from pathlib import Path
from typing import Any

import anyio.to_thread
from pydantic_ai.capabilities import AgentCapability
from pydantic_ai.exceptions import AgentRunError
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings, ThinkingLevel
from pydantic_ai.usage import UsageLimits

# Imported at module level, before any tool frames text: Pax registers its own framing tags at
# import time, and a tag registered after escaping has started changes how earlier text renders.
from pydantic_ai_pax import chat
from pydantic_ai_pax.config import PluginSettings, Settings
from pydantic_ai_pax.config.settings_store import SettingsStore
from rich.console import Console
from rich.markdown import Markdown
from rich.rule import Rule
from rich.text import Text

from .. import engine
from ..bundle import LoadedBundle, load_bundle
from ..models_config import (
    DecisionModelConfig,
    SearchModelConfig,
    google_safety_summary,
    resolve_google_safety_settings,
    resolve_session_google_safety,
)
from ..probes import bundle_surface, plan_seed_probes, plan_summary, seed_lines
from ..storage import RunReader, RunStore, run_artifact_dir
from ..telemetry import run_span
from .approval import WriteGate
from .decide import ChoiceSpec, DecisionResult, DecisionRunner, frame_decision_excerpt
from .initial_prompt import (
    INITIAL_PROMPT_PLUGIN_FACTORY,
    INITIAL_PROMPT_PLUGIN_ID,
    InitialPromptControl,
    current_initial_prompt,
    resolve_initial_prompt,
    validate_initial_prompt,
)
from .plan_mode import (
    PLAN_MODE_PLUGIN_FACTORY,
    PLAN_MODE_PLUGIN_ID,
    PlanModeControl,
    current_plan_mode,
)
from .research_plugin import RESEARCH_PLUGIN_FACTORY, RESEARCH_PLUGIN_ID, ResearchControl, current_research
from .reviewer import BRIEFING_PROMPT, build_reviewer_agent
from .scope_plugin import SCOPE_PLUGIN_FACTORY, SCOPE_PLUGIN_ID, ScopeControl, current_control
from .search import WebSearcher, build_search_agent, verify_search_model
from .status_plugin import STATUS_PLUGIN_FACTORY, STATUS_PLUGIN_ID, StatusControl, current_status
from .targets_plugin import TARGETS_PLUGIN_FACTORY, TARGETS_PLUGIN_ID, TargetsControl, current_targets
from .tester import TesterDeps, _session_secrets, build_tester_agent, format_baseline_summary
from .tools import ReviewDeps
from .usage import UsageRecordingModel

# Explicit Pax settings, so the operator's saved Pax preferences cannot change what the reviewer is:
# model=None keeps the agent's model (Pax's default model would otherwise override it), and Code Mode
# stays off so the model calls partex's tools natively instead of through a run_code sandbox (RUNTIME.md M5).
# The session namer is off too (#102): it is decorative, Pax hard-codes its output cap at 250 tokens so a
# reasoning model spends it all before answering (OutputTokenLimitExceeded), and it would send engagement
# conversation content to the model a second time.
CHAT_SETTINGS = Settings(model=None, code_mode=False, speculative_code_mode=False, session_namer=False)

DEFAULT_REQUEST_LIMIT = 200
"""Model turns one operator prompt may take. ``chat()`` does not apply Pax's ``request_limit`` setting (only its CLI
does), so without an explicit ``usage_limits`` pydantic-ai's own default of 50 silently stopped long turns mid-task."""

SESSION_MODEL_REQUEST_TIMEOUT_SECONDS = 240.0
"""Wall-clock deadline for one interactive model request, including provider retries and streaming."""

__all__ = [
    'BRIEFING_PROMPT',
    'DEFAULT_AUTO_PLAN_PROMPT',
    'DEFAULT_AUTO_PROMPT',
    'DEFAULT_REQUEST_LIMIT',
    'AutoRunResult',
    'ChoiceSpec',
    'DecisionResult',
    'DecisionRunner',
    'ReviewDeps',
    'TesterDeps',
    'WebSearcher',
    'brief',
    'build_reviewer_agent',
    'build_search_agent',
    'build_tester_agent',
    'frame_decision_excerpt',
    'resolve_initial_prompt',
    'run_agent',
    'run_auto',
    'run_chat',
    'validate_initial_prompt',
]


async def brief(
    model: Model | str,
    deps: ReviewDeps,
    console: Console,
    *,
    model_settings: ModelSettings | None = None,
) -> str | None:
    """Run the reviewer once on :data:`BRIEFING_PROMPT` and print the result; ``None`` if the model failed.

    A failed briefing is reported and the chat still opens: the operator can ask directly.
    *model_settings* carries the Gemini content-filter opt-in (#218), the same as the chat agent.
    """
    with console.status(Text(f'Reviewing {deps.run_id} …')):
        try:
            agent = build_reviewer_agent(model, model_settings=_session_model_settings(model_settings))
            result = await agent.run(BRIEFING_PROMPT, deps=deps)
        except AgentRunError as exc:
            console.print(Text.assemble(('briefing unavailable:', 'yellow'), ' ', str(exc)))
            return None
    console.print(Rule(Text(f'briefing · {deps.run_id}')))
    console.print(Markdown(result.output))
    console.print(Rule())
    return result.output


def _load_seed_bundle(path: Path) -> LoadedBundle:
    """Validate the operator's seed bundle before any store or socket opens (fail fast, #76)."""
    return load_bundle(path)


async def _review_bundle(path: Path, store: RunStore, console: Console) -> str | None:
    """Run every installed passive check over the bundle at *path* (no traffic); its run ID, or ``None``."""
    registry = engine.installed_checks()
    checks = [check_id for check_id, check in registry.items() if callable(getattr(check, 'review', None))]
    if not checks:
        return None
    result = await engine.run_review(path, store, checks, registry=registry)
    if result.state != 'checks_complete':
        console.print(
            Text(f'passive review of the bundle failed ({result.run_id}); continuing without it', style='yellow')
        )
        return None
    console.print(
        Text(
            f'passive review of the bundle: {len(result.findings)} findings, '
            f'{result.evidence_count} exchanges ({result.run_id})',
            style='dim',
        )
    )
    return result.run_id


async def _pause_on(summary: str | None, console: Console) -> None:
    """Pax takes over the screen and shows only its own transcript; let the operator read the briefing
    first. It stays in the terminal's scrollback above the session."""
    if summary is not None and console.is_terminal:
        await anyio.to_thread.run_sync(lambda: console.input('[dim]Press Enter to open the chat…[/]'))


def tester_settings(base: ModelSettings | None, thinking: ThinkingLevel | None) -> ModelSettings | None:
    """*base* plus the operator's reasoning-effort choice; reasoning dominates latency and output tokens."""
    if thinking is None:
        return base
    return {**(base or {}), 'thinking': thinking}


def _session_model_settings(base: ModelSettings | None) -> ModelSettings:
    return {'request_timeout': SESSION_MODEL_REQUEST_TIMEOUT_SECONDS, **(base or {})}


def _offered_skill_names(skills: Sequence[AgentCapability[Any]]) -> tuple[str, ...] | None:
    if not skills:
        return None
    return tuple(cap_id for cap in skills if isinstance(cap_id := getattr(cap, 'id', None), str) and cap_id)


def _safety_warning(console: Console, settings: ModelSettings | None) -> None:
    """Print the startup line for a relaxed Gemini filter set (#218), so the transcript shows it."""
    if summary := google_safety_summary(settings):
        console.print(Text(summary, style='yellow'))


async def run_chat(
    run_id: str,
    db_path: Path,
    model: Model | str,
    *,
    briefing: bool = True,
    skills: Sequence[AgentCapability[ReviewDeps]] = (),
    request_limit: int = DEFAULT_REQUEST_LIMIT,
    console: Console | None = None,
) -> None:
    """Open *run_id* in *db_path* read-only, print a briefing (unless disabled), then start the chat."""
    console = console or Console()
    safety = resolve_google_safety_settings(model)
    _safety_warning(console, safety)
    async with await RunReader.open(db_path) as reader:
        await reader.get_run(run_id)  # unknown run → StoreError(run-not-found) before any model call or UI
        deps = ReviewDeps(run_id=run_id, reader=reader)
        with run_span(run_id, 'chat'):
            summary = await brief(model, deps, console, model_settings=safety) if briefing else None
            await _pause_on(summary, console)
            agent = build_reviewer_agent(
                model, briefing=summary, skills=skills, model_settings=_session_model_settings(safety)
            )
            # Pax stores conversations, input history, and telemetry beside its settings database.
            chat_dir = db_path.with_name(f'{db_path.name}.clai2')
            chat_dir.mkdir(mode=0o700, exist_ok=True)
            targets_control = await TargetsControl.for_reader(reader, run_id)
            status_control = StatusControl.for_reader(reader, run_id, offered_skills=_offered_skill_names(skills))
            token = current_targets.set(targets_control)
            status_token = current_status.set(status_control)
            research_token = current_research.set(ResearchControl.for_reader(reader, run_id))
            try:
                await chat(
                    agent,
                    deps=deps,
                    load_plugins=True,
                    store=SettingsStore(chat_dir / 'config.db'),
                    builtin_plugins=(
                        PluginSettings(id=TARGETS_PLUGIN_ID, factory=TARGETS_PLUGIN_FACTORY),
                        PluginSettings(id=STATUS_PLUGIN_ID, factory=STATUS_PLUGIN_FACTORY),
                        PluginSettings(id=RESEARCH_PLUGIN_ID, factory=RESEARCH_PLUGIN_FACTORY),
                    ),
                    console=console,
                    settings=CHAT_SETTINGS,
                    usage_limits=UsageLimits(request_limit=request_limit),
                )
            finally:
                current_research.reset(research_token)
                current_status.reset(status_token)
                current_targets.reset(token)


async def run_agent(
    engagement_path: Path,
    db_path: Path,
    model: Model | str,
    *,
    authorized: bool,
    insecure: bool = False,
    urls_file: Path | None = None,
    recursive: bool = False,
    user_agent: str | None = None,
    allow_methods: Sequence[str] = (),
    max_writes: int | None = None,
    checks: tuple[str, ...] | None = None,
    from_run: str | None = None,
    bundle: Path | None = None,
    briefing: bool | None = None,
    initial_prompt: str | None = None,
    skills: Sequence[AgentCapability[TesterDeps]] = (),
    search_model: SearchModelConfig | None = None,
    decision_model: DecisionModelConfig | None = None,
    request_limit: int = DEFAULT_REQUEST_LIMIT,
    thinking: ThinkingLevel | None = None,
    plan_mode: bool = False,
    console: Console | None = None,
) -> str:
    """Open a new live session on *engagement_path*, brief, then let the operator direct probes in Pax.

    The engine does the gates (``--authorized``, E1–E7, credentials) before any socket, the baseline
    capture, and the selected active *checks*; the session's run is finalized when the chat ends.
    With *from_run*, a session skips the initial pass unless *checks* are supplied, and its opening
    briefing reads the earlier run when the initial pass is skipped.
    With *bundle*, the imported capture's surface (scope-filtered against this engagement, #76) is
    exposed to the session read-only: the GET/HEAD/OPTIONS candidates are recorded as a
    ``seed_surface`` audit row, and the classified inventory, state-changing routes included, backs the
    agent's context and ``list_surface`` (#434, #447); nothing is sent automatically. An authorized session
    also reviews the bundle offline with every installed passive check first, as its own passive run that the
    read tools and briefing reach as ``run='bundle'`` (#433).
    *thinking* sets the tester model's reasoning effort (None leaves the provider default).
    Returns the session's run ID.
    """
    validated_prompt = validate_initial_prompt(initial_prompt) if initial_prompt is not None else None
    console = console or Console()
    # Resolve before any run row or socket: a bad filter spec refuses startup (#218), fail closed.
    safety, search_safety = resolve_session_google_safety(model, search_model)
    _safety_warning(console, safety or search_safety)
    seed_bundle = await anyio.to_thread.run_sync(_load_seed_bundle, bundle) if bundle is not None else None
    probe_usage = None
    if search_model is not None:  # before any run row or socket to the target
        console.print(Text(f'checking web search ({search_model.spec}) with one test query …', style='dim'))
        probe_usage = await verify_search_model(
            build_search_agent(search_model.model, provider=search_model.provider, model_settings=search_safety),
            spec=search_model.spec,
        )
        console.print('[dim]web search is working[/]')
    initial_pass = from_run is None or checks is not None
    run_briefing = (validated_prompt is None) if briefing is None else briefing
    async with await RunStore.open(db_path) as store:
        if from_run is not None:
            await store.get_run(from_run)  # unknown run → StoreError(run-not-found) before any socket
        # Before the live run, so that run stays the newest one (``--resume`` picks the newest).
        bundle_run_id = None
        if bundle is not None and authorized:
            bundle_run_id = await _review_bundle(bundle, store, console)
        async with engine.live_session(
            engagement_path,
            store,
            authorized=authorized,
            insecure=insecure,
            urls_file=urls_file,
            recursive=recursive,
            user_agent=user_agent,
            allow_methods=allow_methods,
            max_writes=max_writes,
            checks=engine.DEFAULT_AGENT_CHECKS if checks is None else checks,
            initial_pass=initial_pass,
            span_attributes={
                'auto': False,
                'plan_mode': plan_mode,
                'initial_prompt': validated_prompt is not None,
                'briefing': run_briefing,
            },
        ) as session:
            seed_plan = None
            surface = ()
            if seed_bundle is not None:
                seed_plan = await anyio.to_thread.run_sync(lambda: plan_seed_probes(seed_bundle, session.engagement))
                surface = await anyio.to_thread.run_sync(lambda: bundle_surface(seed_bundle, session.engagement))
                lines = seed_lines(seed_plan)
                console.print(Text(f'seed surface from {bundle}: {plan_summary(seed_plan)}', style='dim'))
                # Read-only exposure, still audited: what the session was told about (paths only,
                # no credentials — candidates never carry header values).
                await store.record_tool_call(
                    session.run_id,
                    'seed_surface',
                    {'bundle': str(bundle), 'candidates': len(lines)},
                    {'paths': list(lines)},
                )
            # Record model token/call totals on the run (§7, #54, #245), so the run is auditable offline,
            # not only through the gateway/Logfire.
            recorded = UsageRecordingModel(model, store=store, run_id=session.run_id, role='tester')
            await store.set_model(session.run_id, recorded.model_name)
            searcher: WebSearcher | None = None
            if search_model is not None:
                console.print(Text(f'web search: {search_model.startup_summary()}', style='dim'))
                if probe_usage is not None:
                    await store.record_model_usage(
                        session.run_id,
                        input_tokens=probe_usage.input_tokens,
                        output_tokens=probe_usage.output_tokens,
                        calls=probe_usage.requests,
                    )
                recorded_search = UsageRecordingModel(
                    search_model.model, store=store, run_id=session.run_id, role='search'
                )
                searcher = WebSearcher(
                    config=search_model,
                    agent=build_search_agent(
                        recorded_search, provider=search_model.provider, model_settings=search_safety
                    ),
                    operator_warning=lambda message: console.print(
                        Text.assemble(('web search warning:', 'yellow'), ' ', message)
                    ),
                )
            _decision_runner: DecisionRunner | None = None
            if decision_model is not None:
                console.print(Text(f'decision model: {decision_model.startup_summary()}', style='dim'))
                recorded_decision = UsageRecordingModel(
                    decision_model.model, store=store, run_id=session.run_id, role='decision'
                )
                _decision_runner = DecisionRunner(config=decision_model, model=recorded_decision)

            write_gate = WriteGate()
            deps = TesterDeps(
                run_id=session.run_id,
                reader=store,
                previous_run_id=from_run,
                bundle_run_id=bundle_run_id,
                bundle_secrets=partial(_session_secrets, session),
                session=session,
                store=store,
                seed_surface=surface,
                searcher=searcher,
                write_gate=write_gate,
            )
            briefing_deps = (
                ReviewDeps(
                    run_id=from_run,
                    reader=store,
                    bundle_run_id=bundle_run_id,
                    bundle_secrets=deps.bundle_secrets,
                )
                if from_run is not None and not initial_pass
                else deps
            )
            summary = await brief(recorded, briefing_deps, console, model_settings=safety) if run_briefing else None
            if validated_prompt is None:
                await _pause_on(summary, console)
            baseline_summary = (
                format_baseline_summary(session, await store.findings(session.run_id)) if summary is None else None
            )
            artifacts = run_artifact_dir(store.path, session.run_id)
            artifacts.mkdir(mode=0o700, parents=True, exist_ok=True)
            # The operator-only /scope command is a Pax plugin (slash commands exist only as plugins). A
            # private, empty settings store keeps the operator's saved and drop-in Pax plugins out, and
            # only the partex plugins are declared, so the session loads nothing else (#64).
            # PlanModeControl is shared between the agent-level fail-closed guard (never unloaded even if
            # PlanModePlugin startup raises) and PlanModePlugin (which prints "plan mode: active" only
            # after confirmed activation).
            with tempfile.TemporaryDirectory(prefix='partex-clai2-') as config_dir:
                plan_control = PlanModeControl(
                    session=session,
                    store=store,
                    start_active=plan_mode,
                    plan_db_path=Path(config_dir) / 'plan.db',
                )
                agent = build_tester_agent(
                    recorded,
                    briefing=summary,
                    baseline_summary=baseline_summary,
                    skills=skills,
                    artifacts_dir=artifacts,
                    web_search_enabled=searcher is not None,
                    model_settings=_session_model_settings(tester_settings(safety, thinking)),
                    plan_mode_control=plan_control,
                )
                scope_token = current_control.set(ScopeControl(session, write_gate=write_gate))
                targets_token = current_targets.set(TargetsControl.for_session(session))
                status_token = current_status.set(
                    StatusControl.for_session(
                        session,
                        previous_run_id=from_run,
                        offered_skills=_offered_skill_names(skills),
                    )
                )
                research_token = current_research.set(ResearchControl.for_session(session))
                plan_token = current_plan_mode.set(plan_control)
                initial_prompt_token = (
                    current_initial_prompt.set(InitialPromptControl(validated_prompt))
                    if validated_prompt is not None
                    else None
                )
                builtin_plugins = [
                    PluginSettings(id=SCOPE_PLUGIN_ID, factory=SCOPE_PLUGIN_FACTORY),
                    PluginSettings(id=TARGETS_PLUGIN_ID, factory=TARGETS_PLUGIN_FACTORY),
                    PluginSettings(id=STATUS_PLUGIN_ID, factory=STATUS_PLUGIN_FACTORY),
                    PluginSettings(id=RESEARCH_PLUGIN_ID, factory=RESEARCH_PLUGIN_FACTORY),
                    PluginSettings(id=PLAN_MODE_PLUGIN_ID, factory=PLAN_MODE_PLUGIN_FACTORY),
                ]
                if validated_prompt is not None:
                    # Registered after PlanModePlugin so Plan Mode activates before turn 1 submits.
                    builtin_plugins.append(
                        PluginSettings(id=INITIAL_PROMPT_PLUGIN_ID, factory=INITIAL_PROMPT_PLUGIN_FACTORY)
                    )
                try:
                    await chat(
                        agent,
                        deps=deps,
                        load_plugins=True,
                        store=SettingsStore(Path(config_dir) / 'config.db'),
                        builtin_plugins=tuple(builtin_plugins),
                        console=console,
                        settings=CHAT_SETTINGS,
                        usage_limits=UsageLimits(request_limit=request_limit),
                    )
                finally:
                    if initial_prompt_token is not None:
                        current_initial_prompt.reset(initial_prompt_token)
                    current_plan_mode.reset(plan_token)
                    current_research.reset(research_token)
                    current_status.reset(status_token)
                    current_targets.reset(targets_token)
                    current_control.reset(scope_token)
        return session.run_id


from .auto import DEFAULT_AUTO_PLAN_PROMPT, DEFAULT_AUTO_PROMPT, AutoRunResult, run_auto
