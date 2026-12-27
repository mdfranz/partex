"""Shared live and headless agent session bootstrap (#552).

Centralizes pre-store validation, optional seed-bundle loading/review, startup web-search probing,
``engine.live_session`` lifecycle, usage recording, auxiliary model setup, ``WriteGate`` binding, and
artifact-directory creation for both interactive ``run_agent`` and headless ``run_auto``.
"""

from collections.abc import AsyncGenerator, Callable, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path

import anyio.to_thread
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings, ThinkingLevel
from rich.console import Console
from rich.text import Text

from .. import engine
from ..bundle import LoadedBundle, load_bundle
from ..models_config import (
    DecisionModelConfig,
    SearchModelConfig,
    google_safety_summary,
    resolve_session_google_safety,
)
from ..probes import bundle_surface, plan_seed_probes, plan_summary, seed_lines
from ..storage import RunStore, run_artifact_dir
from .approval import WriteGate
from .decide import DecisionRunner
from .search import SEARCH_AUTO_ERROR_THRESHOLD, WebSearcher, build_search_agent, verify_search_model
from .tester import TesterDeps
from .tools import session_secrets
from .usage import UsageRecordingModel

SESSION_MODEL_REQUEST_TIMEOUT_SECONDS = 240.0
"""Wall-clock deadline for one interactive model request, including provider retries and streaming."""


def tester_settings(base: ModelSettings | None, thinking: ThinkingLevel | None) -> ModelSettings | None:
    """*base* plus the operator's reasoning-effort choice; reasoning dominates latency and output tokens."""
    if thinking is None:
        return base
    return {**(base or {}), 'thinking': thinking}


def session_model_settings(base: ModelSettings | None) -> ModelSettings:
    """Apply :data:`SESSION_MODEL_REQUEST_TIMEOUT_SECONDS` beneath caller-supplied *base* settings."""
    return {'request_timeout': SESSION_MODEL_REQUEST_TIMEOUT_SECONDS, **(base or {})}


def safety_warning(console: Console, settings: ModelSettings | None) -> None:
    """Print the startup line for a relaxed Gemini filter set (#218), so the transcript shows it."""
    if summary := google_safety_summary(settings):
        console.print(Text(summary, style='yellow'))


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


@dataclass(slots=True)
class PreparedAgentSession:
    """Bootstrapped live/auto session bundle returned by :func:`open_agent_session`."""

    store: RunStore
    session: engine.LiveSession
    recorded: UsageRecordingModel
    deps: TesterDeps
    searcher: WebSearcher | None
    decision_runner: DecisionRunner | None
    write_gate: WriteGate
    artifacts_dir: Path
    bundle_run_id: str | None
    safety: ModelSettings | None
    search_safety: ModelSettings | None
    model_settings: ModelSettings
    initial_pass: bool
    active_search_model: SearchModelConfig | None
    _session_stack: AsyncExitStack
    _session_closed: bool = False

    async def _close_session(self, exc: BaseException | None = None) -> None:
        """Finalize ``engine.live_session`` once; safe to call again on outer context exit."""
        if self._session_closed:
            return
        self._session_closed = True
        if exc is None:
            await self._session_stack.aclose()
        else:
            await self._session_stack.__aexit__(type(exc), exc, exc.__traceback__)

    @asynccontextmanager
    async def session_scope(self) -> AsyncGenerator[None]:
        """Run session work and finalize ``engine.live_session`` while :attr:`store` stays open."""
        try:
            yield
        except BaseException as exc:
            await self._close_session(exc)
            raise
        else:
            await self._close_session()


@asynccontextmanager
async def open_agent_session(
    engagement_path: Path,
    db_path: Path,
    model: Model | str,
    *,
    authorized: bool,
    console: Console,
    auto: bool,
    insecure: bool = False,
    urls_file: Path | None = None,
    recursive: bool = False,
    user_agent: str | None = None,
    allow_methods: Sequence[str] = (),
    max_writes: int | None = None,
    checks: tuple[str, ...] | None = None,
    from_run: str | None = None,
    bundle: Path | None = None,
    initial_prompt_present: bool = False,
    run_briefing: bool = False,
    search_model: SearchModelConfig | None = None,
    decision_model: DecisionModelConfig | None = None,
    thinking: ThinkingLevel | None = None,
    plan_mode: bool = False,
    search_warning: Callable[[str], None] | None = None,
) -> AsyncGenerator[PreparedAgentSession]:
    """Bootstrap and tear down a live or headless agent session with fail-fast pre-store gates.

    Callers that need to inspect finalized run state or findings after ``AgentRunError`` (such as
    ``run_auto``) should wrap their model loop in ``prepared.session_scope()`` so
    ``engine.live_session`` finalizes while ``prepared.store`` remains open.
    """
    # Under --auto --plan, exit_plan_mode fails closed so web_search can never unlock: skip probe and egress.
    active_search_model = None if (auto and plan_mode) else search_model
    # Resolve before any run row or socket: a bad filter spec refuses startup (#218), fail closed.
    safety, search_safety = resolve_session_google_safety(model, active_search_model)
    safety_warning(console, safety or search_safety)
    seed_bundle = await anyio.to_thread.run_sync(_load_seed_bundle, bundle) if bundle is not None else None

    probe_usage = None
    if auto:
        if plan_mode and search_model is not None:
            console.print(
                Text(
                    f'web search: disabled under --auto --plan (configured {search_model.spec} skipped; '
                    'zero search egress)',
                    style='dim',
                )
            )
        elif active_search_model is not None:
            console.print(Text(f'checking web search ({active_search_model.spec}) with one test query …', style='dim'))
            probe_usage = await verify_search_model(
                build_search_agent(
                    active_search_model.model, provider=active_search_model.provider, model_settings=search_safety
                ),
                spec=active_search_model.spec,
            )
            console.print(Text(f'web search: {active_search_model.startup_summary()}', style='dim'))
        else:
            console.print(Text('web search: off', style='dim'))
    elif active_search_model is not None:  # before any run row or socket to the target
        console.print(Text(f'checking web search ({active_search_model.spec}) with one test query …', style='dim'))
        probe_usage = await verify_search_model(
            build_search_agent(
                active_search_model.model, provider=active_search_model.provider, model_settings=search_safety
            ),
            spec=active_search_model.spec,
        )
        console.print('[dim]web search is working[/]')

    initial_pass = from_run is None or checks is not None
    warning_cb: Callable[[str], None] = (
        search_warning
        if search_warning is not None
        else lambda message: console.print(Text.assemble(('web search warning:', 'yellow'), ' ', message))
    )

    async with await RunStore.open(db_path) as store:
        if from_run is not None:
            await store.get_run(from_run)  # unknown run → StoreError(run-not-found) before any socket
        # Before the live run, so that run stays the newest one (``--resume`` picks the newest).
        bundle_run_id = None
        if bundle is not None and authorized:
            bundle_run_id = await _review_bundle(bundle, store, console)

        session_stack = AsyncExitStack()
        prepared: PreparedAgentSession | None = None
        try:
            session = await session_stack.enter_async_context(
                engine.live_session(
                    engagement_path,
                    store,
                    authorized=authorized,
                    insecure=insecure,
                    urls_file=urls_file,
                    recursive=recursive,
                    user_agent=user_agent,
                    allow_methods=() if auto else allow_methods,
                    max_writes=None if auto else max_writes,
                    checks=engine.DEFAULT_AGENT_CHECKS if checks is None else checks,
                    initial_pass=initial_pass,
                    span_attributes={
                        'auto': auto,
                        'plan_mode': plan_mode,
                        'initial_prompt': initial_prompt_present,
                        'briefing': False if auto else run_briefing,
                    },
                )
            )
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
            if active_search_model is not None:
                if not auto:
                    console.print(Text(f'web search: {active_search_model.startup_summary()}', style='dim'))
                if probe_usage is not None:
                    await store.record_model_usage(
                        session.run_id,
                        input_tokens=probe_usage.input_tokens,
                        output_tokens=probe_usage.output_tokens,
                        calls=probe_usage.requests,
                    )
                recorded_search = UsageRecordingModel(
                    active_search_model.model, store=store, run_id=session.run_id, role='search'
                )
                searcher = WebSearcher(
                    config=active_search_model,
                    agent=build_search_agent(
                        recorded_search, provider=active_search_model.provider, model_settings=search_safety
                    ),
                    operator_warning=warning_cb,
                    circuit_breaker=auto,
                    error_threshold=SEARCH_AUTO_ERROR_THRESHOLD,
                )

            decision_runner: DecisionRunner | None = None
            if decision_model is not None:
                console.print(Text(f'decision model: {decision_model.startup_summary()}', style='dim'))
                recorded_decision = UsageRecordingModel(
                    decision_model.model, store=store, run_id=session.run_id, role='decision'
                )
                decision_runner = DecisionRunner(config=decision_model, model=recorded_decision)

            # Defense-in-depth: even if engagement JSON declares write methods or credentials, headless denies all.
            write_gate = WriteGate(ask=None) if auto else WriteGate()
            deps = TesterDeps(
                run_id=session.run_id,
                reader=store,
                previous_run_id=from_run,
                bundle_run_id=bundle_run_id,
                bundle_secrets=partial(session_secrets, session),
                session=session,
                store=store,
                seed_surface=surface,
                searcher=searcher,
                write_gate=write_gate,
            )
            artifacts = run_artifact_dir(store.path, session.run_id)
            artifacts.mkdir(mode=0o700, parents=True, exist_ok=True)
            prepared = PreparedAgentSession(
                store=store,
                session=session,
                recorded=recorded,
                deps=deps,
                searcher=searcher,
                decision_runner=decision_runner,
                write_gate=write_gate,
                artifacts_dir=artifacts,
                bundle_run_id=bundle_run_id,
                safety=safety,
                search_safety=search_safety,
                model_settings=session_model_settings(tester_settings(safety, thinking)),
                initial_pass=initial_pass,
                active_search_model=active_search_model,
                _session_stack=session_stack,
            )
            yield prepared
        except BaseException as exc:
            if prepared is not None:
                await prepared._close_session(exc)
            else:
                await session_stack.__aexit__(type(exc), exc, exc.__traceback__)
            raise
        else:
            if prepared is not None:
                await prepared._close_session()
            else:
                await session_stack.aclose()
