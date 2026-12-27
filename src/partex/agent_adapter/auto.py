"""Headless ``--auto`` runner driving ``partex_tester_agent`` via ``agent.iter(...)`` (#488).

Runs without Pax ``chat()`` or a TTY, enforcing fail-closed defaults:
- CLI write flags (``allow_methods``, ``max_writes``) fail fast before any store or socket opens.
- ``WriteGate(ask=None)`` stays bound as runtime defense-in-depth for engagement-JSON write methods or
  ``{{cred:...}}`` placeholders.
- ``RepairToolArguments`` and ``WrapUpAtLimits`` attach on each run under ``UsageLimits(request_limit=...)``;
  because ``partex_tester_agent`` uses ``output_type=str``, wrap-up emits a final text summary rather than
  calling disabled function tools (``save_report``, ``web_search``).
- Under ``--auto --plan``, ``verify_search_model`` is skipped, ``searcher`` stays ``None``, and
  ``headless_plan_approver`` fails closed so zero post-baseline target or search egress occurs.
- Progress prints concisely to ``stderr`` only (never tool arguments or secrets), while ``stdout`` stays
  reserved for the final summary or JSON output.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from functools import partial
from importlib.resources import files
from pathlib import Path
from typing import Any

import anyio.to_thread
from pydantic_ai import Agent
from pydantic_ai.capabilities import AgentCapability
from pydantic_ai.exceptions import AgentRunError, ModelHTTPError
from pydantic_ai.messages import ToolCallPart
from pydantic_ai.models import Model
from pydantic_ai.settings import ThinkingLevel
from pydantic_ai.usage import UsageLimits
from pydantic_ai_harness.planning import InMemoryPlanStore, PlanItem, TaskStatus
from pydantic_ai_harness.repair_tool_arguments import RepairToolArguments
from pydantic_ai_harness.wrap_up_at_limits import WrapUpAtLimits, wrapped_up_by
from rich.console import Console
from rich.text import Text

from .. import engine
from ..defaults import DEFAULT_REQUEST_LIMIT
from ..models_config import DecisionModelConfig, SearchModelConfig, resolve_session_google_safety
from ..probes import bundle_surface, plan_seed_probes, plan_summary, seed_lines
from ..storage import RunStore, run_artifact_dir
from . import (
    _load_seed_bundle,
    _review_bundle,
    _safety_warning,
    _session_model_settings,
    tester_settings,
)
from .approval import WriteGate
from .decide import DecisionRunner
from .initial_prompt import validate_initial_prompt
from .plan_mode import headless_plan_approver
from .search import SEARCH_AUTO_ERROR_THRESHOLD, WebSearcher, build_search_agent, verify_search_model
from .tester import TesterDeps, build_tester_agent, format_baseline_summary
from .tools import session_secrets
from .usage import UsageRecordingModel

DEFAULT_AUTO_PROMPT = files(__package__).joinpath('auto_instructions.md').read_text(encoding='utf-8').rstrip('\n')
"""Reviewed default goal prompt used when ``--auto`` is invoked without ``-p``/``--prompt-file``."""

DEFAULT_AUTO_PLAN_PROMPT = (
    'Inspect the captured baseline evidence, findings, surface inventory (list_surface), coverage gaps, and any '
    'attached --from/--bundle runs using read-only tools and run_code. Do not call target-reaching, check, '
    'report-write, or web_search tools, and do not retry exit_plan_mode if denied. Produce a concrete, '
    'prioritized Markdown security test plan citing existing ev_/fn_ IDs, open coverage gaps, and prerequisites.'
)
"""Reviewed default planning prompt used when ``--auto --plan`` is invoked without ``-p``/``--prompt-file``."""

HEADLESS_AUTO_INSTRUCTIONS = (
    'Headless unattended execution (--auto): there is no interactive operator at a terminal. '
    'Override any interactive pacing rule that asks you to pause after about 15 calls, propose next steps, or wait '
    'for confirmation — complete the requested task in this single run within the request budget. '
    'Never ask the operator to run /scope, /method, /budget, or /cred. '
    'State-changing write requests and {{cred:...}} placeholders are denied automatically, so never retry denied '
    'writes. Stop calling web_search if it is unavailable or circuit-broken. '
    'If you want to persist a report via save_report, call it during a normal tool-calling turn '
    '(a final wrap-up turn triggered at the request limit disables all function tools).'
)
"""Mandatory headless instructions appended on every ``--auto`` run, even with a custom ``-p``/``--prompt-file``."""

HEADLESS_AUTO_PLAN_INSTRUCTIONS = (
    'Headless plan mode (--auto --plan): plans cannot be approved interactively and exit_plan_mode fails closed. '
    'Do not call target-reaching, check, report-write, or web_search tools, and do not retry exit_plan_mode if '
    'denied. Put the complete, concrete Markdown test plan in your final response (and/or record steps with '
    'write_plan).'
)
"""Additional instructions appended on every ``--auto --plan`` run, even with a custom ``-p``/``--prompt-file``."""

_PLAN_STATUS_MARKS: dict[TaskStatus, str] = {
    TaskStatus.pending: '[ ]',
    TaskStatus.in_progress: '[~]',
    TaskStatus.completed: '[x]',
    TaskStatus.blocked: '[!]',
    TaskStatus.cancelled: '[-]',
}


def _format_plan_line(item: PlanItem, prefix: str) -> str:
    mark = _PLAN_STATUS_MARKS.get(item.status, '[ ]')
    deps = f' (depends on: {", ".join(item.depends_on)})' if item.depends_on else ''
    return f'{prefix}{mark} {item.content}{deps}'


def _format_plan_items(items: Sequence[PlanItem]) -> str:
    """Render saved ``InMemoryPlanStore`` steps as Markdown with nested subtasks and dependency notes."""
    ids = {item.id for item in items}
    children: dict[str, list[PlanItem]] = {}
    roots: list[PlanItem] = []
    for item in items:
        if item.parent_id is not None and item.parent_id in ids:
            children.setdefault(item.parent_id, []).append(item)
        else:
            roots.append(item)

    lines = ['## Plan', '']

    def _emit_children(parent_id: str, depth: int) -> None:
        indent = '  ' * depth
        for child in children.get(parent_id, ()):
            lines.append(_format_plan_line(child, f'{indent}- '))
            _emit_children(child.id, depth + 1)

    for index, root in enumerate(roots, start=1):
        lines.append(_format_plan_line(root, f'{index}. '))
        _emit_children(root.id, 1)
    return '\n'.join(lines)


def _format_agent_error(exc: AgentRunError) -> str:
    """Format an ``AgentRunError`` as a concise single line without leaking raw HTTP response bodies."""
    if isinstance(exc, ModelHTTPError):
        return f'model HTTP {exc.status_code} error ({exc.model_name})'
    raw = str(exc).strip()
    first_line = raw.splitlines()[0].strip() if raw else ''
    if not first_line:
        return type(exc).__name__
    return f'{type(exc).__name__}: {first_line[:240]}'


@dataclass(frozen=True, slots=True)
class AutoRunResult:
    """Structured outcome returned by :func:`run_auto` after the session run is finalized in SQLite."""

    run_id: str
    state: str
    plan_mode: bool
    output: str
    findings_count: int
    has_findings: bool
    requests_spent: int
    model_requests: int
    input_tokens: int
    output_tokens: int
    wrapped_up_by: str | None
    search_model: str | None
    web_searches_used: int
    warnings: tuple[str, ...] = ()
    error: str | None = None

    def to_dict(self, *, out_path: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            'run_id': self.run_id,
            'state': self.state,
            'plan_mode': self.plan_mode,
            'output': self.output,
            'findings_count': self.findings_count,
            'has_findings': self.has_findings,
            'requests_spent': self.requests_spent,
            'model_requests': self.model_requests,
            'input_tokens': self.input_tokens,
            'output_tokens': self.output_tokens,
            'wrapped_up_by': self.wrapped_up_by,
            'search_model': self.search_model,
            'web_searches_used': self.web_searches_used,
            'warnings': list(self.warnings),
        }
        if self.error is not None:
            payload['error'] = self.error
        if out_path is not None:
            payload['out'] = out_path
        return payload


async def run_auto(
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
    initial_prompt: str | None = None,
    skills: Sequence[AgentCapability[TesterDeps]] = (),
    search_model: SearchModelConfig | None = None,
    decision_model: DecisionModelConfig | None = None,
    request_limit: int = DEFAULT_REQUEST_LIMIT,
    thinking: ThinkingLevel | None = None,
    plan_mode: bool = False,
    stderr_console: Console | None = None,
) -> AutoRunResult:
    """Run ``partex_tester_agent`` headlessly via ``async with agent.iter(...)`` and return committed metrics."""
    if allow_methods or max_writes is not None:
        raise ValueError('--auto does not allow write methods (--allow-method / --max-writes)')
    validated_prompt = validate_initial_prompt(initial_prompt) if initial_prompt is not None else None
    console = stderr_console if stderr_console is not None else Console(stderr=True)

    # Under --auto --plan, exit_plan_mode fails closed so web_search can never unlock: skip probe and egress.
    active_search_model = None if plan_mode else search_model
    safety, search_safety = resolve_session_google_safety(model, active_search_model)
    _safety_warning(console, safety or search_safety)
    seed_bundle = await anyio.to_thread.run_sync(_load_seed_bundle, bundle) if bundle is not None else None

    probe_usage = None
    if plan_mode and search_model is not None:
        console.print(
            Text(
                f'web search: disabled under --auto --plan (configured {search_model.spec} skipped; zero search egress)',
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

    warnings: list[str] = []

    def _record_warning(message: str) -> None:
        warnings.append(message)
        console.print(Text.assemble(('web search warning:', 'yellow'), ' ', message))

    initial_pass = from_run is None or checks is not None
    output = ''
    wrap_limit: str | None = None
    model_requests = 0
    input_tokens = 0
    output_tokens = 0
    web_searches_used = 0
    run_id = ''
    run_error: str | None = None
    searcher: WebSearcher | None = None

    async with await RunStore.open(db_path) as store:
        if from_run is not None:
            await store.get_run(from_run)
        bundle_run_id = None
        if bundle is not None and authorized:
            bundle_run_id = await _review_bundle(bundle, store, console)
        try:
            async with engine.live_session(
                engagement_path,
                store,
                authorized=authorized,
                insecure=insecure,
                urls_file=urls_file,
                recursive=recursive,
                user_agent=user_agent,
                allow_methods=(),
                max_writes=None,
                checks=engine.DEFAULT_AGENT_CHECKS if checks is None else checks,
                initial_pass=initial_pass,
                span_attributes={
                    'auto': True,
                    'plan_mode': plan_mode,
                    'initial_prompt': validated_prompt is not None,
                    'briefing': False,
                },
            ) as session:
                run_id = session.run_id
                surface = ()
                if seed_bundle is not None:
                    seed_plan = await anyio.to_thread.run_sync(
                        lambda: plan_seed_probes(seed_bundle, session.engagement)
                    )
                    surface = await anyio.to_thread.run_sync(lambda: bundle_surface(seed_bundle, session.engagement))
                    lines = seed_lines(seed_plan)
                    console.print(Text(f'seed surface from {bundle}: {plan_summary(seed_plan)}', style='dim'))
                    await store.record_tool_call(
                        session.run_id,
                        'seed_surface',
                        {'bundle': str(bundle), 'candidates': len(lines)},
                        {'paths': list(lines)},
                    )
                recorded = UsageRecordingModel(model, store=store, run_id=session.run_id, role='tester')
                await store.set_model(session.run_id, recorded.model_name)

                if active_search_model is not None:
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
                        operator_warning=_record_warning,
                        circuit_breaker=True,
                        error_threshold=SEARCH_AUTO_ERROR_THRESHOLD,
                    )

                _decision_runner: DecisionRunner | None = None
                if decision_model is not None:
                    console.print(Text(f'decision model: {decision_model.startup_summary()}', style='dim'))
                    recorded_decision = UsageRecordingModel(
                        decision_model.model, store=store, run_id=session.run_id, role='decision'
                    )
                    _decision_runner = DecisionRunner(config=decision_model, model=recorded_decision)

                # Defense-in-depth: even if engagement JSON declares write methods or credentials, headless denies all.
                write_gate = WriteGate(ask=None)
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
                plan_store = InMemoryPlanStore() if plan_mode else None
                baseline_summary = format_baseline_summary(session, await store.findings(session.run_id))
                agent = build_tester_agent(
                    recorded,
                    baseline_summary=baseline_summary,
                    skills=skills,
                    artifacts_dir=artifacts,
                    web_search_enabled=searcher is not None,
                    model_settings=_session_model_settings(tester_settings(safety, thinking)),
                    plan_mode=plan_mode,
                    plan_store=plan_store,
                    plan_approver=(
                        headless_plan_approver(
                            store=store,
                            run_id=session.run_id,
                            secrets_provider=partial(session_secrets, session),
                        )
                        if plan_mode
                        else None
                    ),
                )
                goal = (
                    validated_prompt
                    if validated_prompt is not None
                    else (DEFAULT_AUTO_PLAN_PROMPT if plan_mode else DEFAULT_AUTO_PROMPT)
                )
                headless_instructions = (
                    f'{HEADLESS_AUTO_INSTRUCTIONS}\n\n{HEADLESS_AUTO_PLAN_INSTRUCTIONS}'
                    if plan_mode
                    else HEADLESS_AUTO_INSTRUCTIONS
                )
                step = 0
                async with (
                    agent,
                    agent.iter(
                        goal,
                        deps=deps,
                        instructions=headless_instructions,
                        usage_limits=UsageLimits(request_limit=request_limit),
                        capabilities=[RepairToolArguments(), WrapUpAtLimits()],
                    ) as agent_run,
                ):
                    async for node in agent_run:
                        if Agent.is_model_request_node(node):
                            step += 1
                            console.print(Text(f'auto: step {step} (requesting model)', style='dim'))
                        elif Agent.is_call_tools_node(node):
                            names = [
                                part.tool_name for part in node.model_response.parts if isinstance(part, ToolCallPart)
                            ]
                            if names:
                                console.print(Text(f'auto: tools -> {", ".join(names)}', style='dim'))
                    result = agent_run.result
                    if result is not None:
                        output = result.output
                        wrap_limit = wrapped_up_by(result.new_messages())
                        usage = result.usage
                    else:
                        usage = agent_run.usage
                    model_requests = usage.requests
                    input_tokens = usage.input_tokens
                    output_tokens = usage.output_tokens
                if plan_store is not None and (plan_items := await plan_store.get_items()):
                    rendered_plan = _format_plan_items(plan_items)
                    if not output.strip():
                        output = rendered_plan
                    elif any(item.content not in output for item in plan_items):
                        output = f'{output.rstrip()}\n\n{rendered_plan}'
                web_searches_used = 0 if searcher is None else searcher.calls_used
        except AgentRunError as exc:
            if not run_id:
                raise
            web_searches_used = 0 if searcher is None else searcher.calls_used
            run_error = _format_agent_error(exc)
            console.print(Text(f'partex: auto run {run_id} failed: {run_error}'), soft_wrap=True)

        run = await store.get_run(run_id)
        findings = await store.findings(run_id)
        return AutoRunResult(
            run_id=run_id,
            state=run.state,
            plan_mode=plan_mode,
            output=output,
            findings_count=len(findings),
            has_findings=bool(findings),
            requests_spent=run.requests_spent,
            model_requests=model_requests,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            wrapped_up_by=wrap_limit,
            search_model=None if active_search_model is None else active_search_model.spec,
            web_searches_used=web_searches_used,
            warnings=tuple(warnings),
            error=run_error,
        )
