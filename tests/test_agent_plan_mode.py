"""Hermetic tests for Harness 1.0 ``PlanMode``, tool markers, TTY-only ``AskUser``, and ``--plan`` (#441)."""

import importlib.util
import io
import json
import subprocess
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable, Iterator
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast

import anyio
import pytest
from pydantic_ai import Agent, AgentStreamEvent, RunContext
from pydantic_ai.exceptions import ApprovalRequired, SkipToolExecution
from pydantic_ai.messages import (
    InstructionPart,
    ModelMessage,
    ModelResponse,
    StatePart,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, DeltaToolCalls, FunctionModel
from pydantic_ai.tools import DeferredToolRequests, ToolDefinition, ToolDenied
from pydantic_ai_harness.ask_user import TOOL_NAME as ASK_USER_TOOL_NAME
from pydantic_ai_harness.ask_user import AskUser, AskUserAnswer, AskUserResponse
from pydantic_ai_harness.permissions import PermissionRequest, approval_metadata, person_only_request
from pydantic_ai_harness.plan_mode import (
    PlanApprovalDecision,
    PlanApprovalRequest,
    PlanMode,
    PlanModeGuard,
)
from pydantic_ai_harness.planning import PlanCreatedEvent, Planning, SqlitePlanStore
from pydantic_ai_pax.builtin_plugins.planning import PlanPanels
from pydantic_ai_pax.commands import Command, Commands
from pydantic_ai_pax.config.project_settings import ProjectSettings
from pydantic_ai_pax.plugins import (
    CommandEnd,
    ConversationChanged,
    NoSettings,
    PluginHost,
    SessionStart,
    TurnStart,
)
from pydantic_ai_pax.runtime.permissions import (
    APPROVE,
    DENY,
    ApprovalHandler,
    DenyUnansweredInSession,
    plain_requests,
)
from pydantic_ai_pax.runtime.plan_mode import SessionPlanMode, has_plan_mode_guard
from pydantic_ai_pax.runtime.session_runtime import create_shell
from rich.console import Console

import partex.agent_adapter
import partex.agent_adapter.plan_mode as plan_mode_mod
from partex.agent_adapter import run_agent
from partex.agent_adapter.approval import Decision, WriteAction, WriteGate
from partex.agent_adapter.plan_mode import (
    PARTEX_PLAN_MODE_INSTRUCTIONS,
    PARTEX_PLAN_MODE_INSTRUCTIONS_BASIC,
    PARTEX_PLAN_MODE_INSTRUCTIONS_NO_PLANNING,
    PARTEX_PLAN_MODE_PENDING_INSTRUCTIONS,
    PENDING_APPROVAL_REASON,
    PLAN_MODE_ALLOWED_TOOLS,
    PLAN_MODE_DENIED_TOOLS,
    UNATTENDED_PLAN_DENIAL,
    PartexPlanModeGuard,
    PartexPlanModeGuidance,
    PlanModeControl,
    PlanModePlugin,
    auditing_plan_approver,
    current_plan_mode,
    headless_plan_approver,
    partex_plan_mode,
    session_secrets,
    tool_plan_mode_metadata,
)
from partex.agent_adapter.skills import SkillCapability
from partex.agent_adapter.tester import TESTER_TOOLS, TesterDeps, build_tester_agent, web_search
from partex.cli import build_parser
from partex.engine import live_session
from partex.models import REDACTED
from partex.status import RunStatusInput, build_status_rollup, gather_run_status, render_journey
from partex.storage import RunReader, RunStore, run_reports_dir

_TARGET_APP = Path(__file__).parent.parent / 'fixtures' / 'target_app' / 'app.py'
_PARTEX_SH = Path(__file__).parent.parent / 'partex.sh'


@pytest.fixture
def target_app() -> Iterator[Any]:
    spec = importlib.util.spec_from_file_location('partex_fixture_target_app_plan_mode', _TARGET_APP)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    server = module.make_server()
    thread = module.serve_thread(server)
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _engagement(tmp_path: Path, server: Any, **scope: object) -> Path:
    scope_data: dict[str, object] = {
        'hosts': ['127.0.0.1'],
        'path_prefixes': ['/'],
        'exclusions': ['/admin/shutdown'],
        'ports': [server.port],
        'max_rps': 64,
        'max_requests': 100,
        'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST'],
        'max_write_requests': 5,
    }
    scope_data.update(scope)
    directory = tmp_path / 'engagement'
    directory.mkdir(exist_ok=True)
    (directory / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture-app', 'base_url': server.base_url + '/'},
                'scope': scope_data,
                'authorization': {'attestation': 'local fixture app on loopback', 'operator': 'test'},
            }
        ),
        encoding='utf-8',
    )
    return directory


def _streaming(respond: Callable[[list[ModelMessage], AgentInfo], ModelResponse]) -> FunctionModel:
    """Wrap *respond* with a stream function because Code Mode enables streaming."""

    async def stream(messages: list[ModelMessage], info: AgentInfo) -> AsyncIterator[str | DeltaToolCalls]:
        deltas: DeltaToolCalls = {}
        for part in respond(messages, info).parts:
            if isinstance(part, TextPart):
                yield part.content
            elif isinstance(part, ToolCallPart):
                deltas[len(deltas)] = DeltaToolCall(
                    name=part.tool_name, json_args=part.args_as_json_str(), tool_call_id=part.tool_call_id
                )
        if deltas:
            yield deltas

    return FunctionModel(respond, stream_function=stream)


def _scripted(steps: list[list[tuple[str, dict[str, Any]]]]) -> FunctionModel:
    queue = list(steps)

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        del messages, info
        if queue:
            calls = queue.pop(0)
            return ModelResponse(
                parts=[
                    ToolCallPart(tool_name=name, args=args, tool_call_id=f'call_{i}_{name}')
                    for i, (name, args) in enumerate(calls)
                ]
            )
        return ModelResponse(parts=[TextPart('done')])

    return _streaming(respond)


def _tool_returns(messages: list[ModelMessage]) -> dict[str, list[ToolReturnPart]]:
    by_name: dict[str, list[ToolReturnPart]] = {}
    for message in messages:
        for part in getattr(message, 'parts', ()):
            if isinstance(part, ToolReturnPart):
                by_name.setdefault(part.tool_name, []).append(part)
    return by_name


def _with_real_shell(
    monkeypatch: pytest.MonkeyPatch,
    body: Callable[[Any, Agent[TesterDeps, str], TesterDeps], Awaitable[None]],
    *,
    force_terminal: bool = True,
) -> None:
    """Patch ``partex.agent_adapter.chat`` to construct and load a real Pax ``SessionRuntime``."""

    async def fake_chat(agent: Agent[TesterDeps, str], **kwargs: Any) -> None:
        shell = create_shell(
            agent,
            deps=kwargs['deps'],
            plugins=(),
            usage_limits=kwargs['usage_limits'],
            console=kwargs['console'],
            settings=kwargs['settings'],
            store=kwargs['store'],
            builtin_plugins=kwargs['builtin_plugins'],
            project=ProjectSettings(),
            headless=not force_terminal,
            load_plugins=kwargs['load_plugins'],
            signals=False,
        )
        try:
            await shell.loader.load_all()
            await body(shell, agent, kwargs['deps'])
        finally:
            await shell.process.aclose()

    monkeypatch.setattr(partex.agent_adapter, 'chat', fake_chat)


class _SpySearcher:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def search(self, query: str, **kwargs: Any) -> str:
        self.calls.append(query)
        return f'unexpected search: {query}'


def test_every_tester_tool_is_explicitly_classified_for_plan_mode() -> None:
    all_names = {tool.__name__ for tool in (*TESTER_TOOLS, web_search)}
    denied_names = set(PLAN_MODE_DENIED_TOOLS)
    allowed_names = set(PLAN_MODE_ALLOWED_TOOLS)
    assert denied_names.isdisjoint(allowed_names)
    assert denied_names | allowed_names == all_names
    for name, phrase in PLAN_MODE_DENIED_TOOLS.items():
        assert tool_plan_mode_metadata(name) == {'denied_in_plan_mode': phrase}
    for name in PLAN_MODE_ALLOWED_TOOLS:
        assert tool_plan_mode_metadata(name) is None


def test_plan_mode_blocks_egress_checks_reports_and_search(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'

    async def go() -> None:
        write_asked: list[WriteAction] = []

        async def spy_write(action: WriteAction) -> Decision:
            write_asked.append(action)
            return Decision('approve', 'operator')

        searcher = _SpySearcher()
        async with (
            await RunStore.open(db) as store,
            live_session(eng, store, authorized=True, initial_pass=False) as session,
        ):
            deps = TesterDeps(
                run_id=session.run_id,
                reader=store,
                session=session,
                store=store,
                searcher=cast(Any, searcher),
                write_gate=WriteGate(ask=spy_write),
            )
            model = _scripted(
                [
                    [('http_request', {'method': 'GET', 'path': '/'})],
                    [('http_request', {'method': 'POST', 'path': '/echo', 'body': 'x=1'})],
                    [('http_request_batch', {'requests': [{'method': 'GET', 'path': '/'}]})],
                    [('download_asset', {'path': '/robots.txt'})],
                    [('run_check', {'check_id': 'version-disclosure'})],
                    [('save_report', {'name': 'blocked-report', 'content': '# nope'})],
                    [('web_search', {'query': 'nginx cve'})],
                ]
            )
            agent = build_tester_agent(
                model,
                web_search_enabled=True,
                plan_mode=True,
                plan_approver=headless_plan_approver(),
            )
            result = await agent.run('try everything in plan mode', deps=deps)
            returns = _tool_returns(result.all_messages())

            for tool_name, phrase in PLAN_MODE_DENIED_TOOLS.items():
                parts = returns[tool_name]
                assert parts, f'expected denial for {tool_name}'
                for part in parts:
                    assert f'Plan mode is active: {phrase} are disabled' in str(part.content)

            assert session.requests_spent == 0
            assert target_app.requests == []
            assert write_asked == []
            assert searcher.calls == []
            assert not run_reports_dir(db, session.run_id).exists()

    anyio.run(go)


def test_read_analysis_skill_and_subtask_planning_work_in_plan_mode(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'
    plan_db = tmp_path / 'plan.db'
    artifacts = tmp_path / 'artifacts'
    artifacts.mkdir()
    (artifacts / 'note.txt').write_text('artifact-token', encoding='utf-8')

    async def go() -> None:
        async with (
            await RunStore.open(db) as store,
            live_session(eng, store, authorized=True, initial_pass=False) as session,
        ):
            deps = TesterDeps(
                run_id=session.run_id,
                reader=store,
                session=session,
                store=store,
            )
            skill = SkillCapability(id='demo-skill', description='Demo playbook', instructions='Follow wave order.')
            plan_store = SqlitePlanStore(str(plan_db), session='conv-1')
            model = _scripted(
                [
                    [
                        ('discover_js_assets', {}),
                        ('load_capability', {'id': 'demo-skill'}),
                        (
                            'run_code',
                            {
                                'code': (
                                    'findings = list_findings()\n'
                                    "text = open('/artifacts/note.txt').read()\n"
                                    "{'findings': findings, 'artifact': text}"
                                )
                            },
                        ),
                        (
                            'write_plan',
                            {
                                'items': [
                                    {'id': 'wave1', 'content': 'Inspect baseline findings'},
                                    {'id': 'wave2', 'content': 'Probe discovered API routes'},
                                ]
                            },
                        ),
                    ],
                    [
                        ('add_subtask', {'parent_id': 'wave1', 'content': 'Review response headers'}),
                        ('set_dependency', {'task_id': 'wave2', 'depends_on_id': 'wave1'}),
                        ('get_available_tasks', {}),
                        ('read_plan', {'hierarchical': True}),
                    ],
                ]
            )
            agent = build_tester_agent(
                model,
                skills=(skill,),
                artifacts_dir=artifacts,
                plan_mode=True,
                plan_store=plan_store,
            )
            result = await agent.run('plan the waves', deps=deps)
            returns = _tool_returns(result.all_messages())

            assert 'discover_js_assets' in returns
            assert 'load_capability' in returns
            assert 'artifact-token' in str(returns['run_code'][0].content)
            assert 'Inspect baseline findings' in str(returns['write_plan'][0].content)
            assert 'add_subtask' in returns
            assert 'set_dependency' in returns
            assert 'Inspect baseline findings' in str(returns['get_available_tasks'][0].content)
            assert 'Review response headers' in str(returns['read_plan'][0].content)

            reopened = SqlitePlanStore(str(plan_db), session='conv-1')
            items = await reopened.get_items()
            assert any(item.content == 'Review response headers' for item in items)

            assert session.requests_spent == 0
            assert target_app.requests == []

    anyio.run(go)


def test_exit_plan_mode_revise_then_approve_and_scrubbed_audit(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_val = 'S3CR3T_PLAN_TOKEN_987'
    monkeypatch.setenv('PARTEX_CRED_TEST', secret_val)
    eng = _engagement(tmp_path, target_app)
    eng_path = eng / 'engagement.json'
    data = json.loads(eng_path.read_text(encoding='utf-8'))
    data['credentials'] = {'PARTEX_CRED_TEST': 'PARTEX_CRED_TEST'}
    eng_path.write_text(json.dumps(data), encoding='utf-8')
    db = tmp_path / 'partex.db'

    async def go() -> None:
        async with (
            await RunStore.open(db) as store,
            live_session(eng, store, authorized=True, initial_pass=False) as session,
        ):
            deps = TesterDeps(
                run_id=session.run_id,
                reader=store,
                session=session,
                store=store,
            )
            decisions = iter(
                [
                    PlanApprovalDecision(approved=False, feedback=f'Focus on auth with secret {secret_val}'),
                    PlanApprovalDecision(approved=True),
                ]
            )
            seen_feedback: list[str] = []

            async def fake_approver(request: PlanApprovalRequest) -> PlanApprovalDecision:
                del request
                return next(decisions)

            approver = auditing_plan_approver(
                fake_approver,
                store=store,
                run_id=session.run_id,
                secrets_provider=lambda: session_secrets(session),
            )

            queue = [
                [('exit_plan_mode', {'summary': f'Wave 1 with {secret_val}'})],
                [('http_request', {'method': 'GET', 'path': '/'})],
                [('exit_plan_mode', {'summary': 'Wave 1: passive review then GET /'})],
                [('http_request', {'method': 'GET', 'path': '/'})],
            ]

            def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
                del info
                for msg in messages:
                    for part in getattr(msg, 'parts', ()):
                        if isinstance(part, ToolReturnPart) and part.tool_name == 'exit_plan_mode':
                            seen_feedback.append(str(part.content))
                if queue:
                    calls = queue.pop(0)
                    return ModelResponse(parts=[ToolCallPart(tool_name=name, args=args) for name, args in calls])
                return ModelResponse(parts=[TextPart('completed')])

            agent = build_tester_agent(
                _streaming(respond),
                plan_mode=True,
                plan_approver=approver,
            )
            result = await agent.run('plan then run', deps=deps)
            returns = _tool_returns(result.all_messages())

            assert any('Focus on auth' in text for text in seen_feedback)
            assert 'Plan mode is active: target HTTP requests are disabled' in str(returns['http_request'][0].content)
            assert '200' in str(returns['http_request'][1].content)
            assert session.requests_spent == 1

            plan_rows = [row for row in await store.tool_calls(session.run_id) if row.tool == 'plan_approval']
            assert len(plan_rows) == 2

            revise, approve = plan_rows
            assert revise.result['decision'] == 'revise'
            assert revise.result['feedback_provided'] is True
            assert secret_val not in json.dumps(revise.args)
            assert secret_val not in json.dumps(revise.result)
            assert REDACTED in revise.args['summary']
            assert REDACTED in revise.result['feedback']

            assert approve.result['decision'] == 'approved'
            assert approve.result['feedback_provided'] is False

    anyio.run(go)


def test_shared_history_append_only_guidance_and_deduplication(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'

    async def go() -> None:
        async with (
            await RunStore.open(db) as store,
            live_session(eng, store, authorized=True, initial_pass=False) as session,
        ):
            deps = TesterDeps(run_id=session.run_id, reader=store, session=session, store=store)
            state = {'active': False}
            external_plan = PlanMode[TesterDeps](active=lambda _ctx: state['active'], planning=False)
            guidance = PartexPlanModeGuidance[TesterDeps]()

            seen_instructions: list[str] = []
            seen_contexts: list[list[str]] = []

            def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
                seen_instructions.append(info.instructions or '')
                seen_contexts.append(
                    [
                        str(getattr(part, 'content', ''))
                        for msg in messages
                        for part in getattr(msg, 'parts', ())
                        if 'capability:partex_plan_mode_guidance:partex_plan_mode' in str(getattr(part, 'content', ''))
                    ]
                )
                return ModelResponse(parts=[TextPart('ok')])

            agent = Agent(
                _streaming(respond),
                deps_type=TesterDeps,
                instructions='STATIC_PREFIX',
                capabilities=[external_plan, guidance],
            )

            # Turn 1 (off) -> Turn 2 (on) -> Turn 3 (off), sharing message_history across all turns.
            res1 = await agent.run('turn 1', deps=deps)
            state['active'] = True
            res2 = await agent.run('turn 2', deps=deps, message_history=res1.all_messages())
            state['active'] = False
            res3 = await agent.run('turn 3', deps=deps, message_history=res2.all_messages())

            # Initial ModelRequest and static instructions stay identical across toggles (cache-prefix-safe).
            assert res2.all_messages()[0] == res1.all_messages()[0]
            assert res3.all_messages()[0] == res1.all_messages()[0]
            assert seen_instructions == ['STATIC_PREFIX', 'STATIC_PREFIX', 'STATIC_PREFIX']
            assert seen_contexts[0] == []
            assert len(seen_contexts[1]) == 1
            # PlanMode(planning=False) binds no Planning, so no planning tool is advertised (#474).
            assert PARTEX_PLAN_MODE_INSTRUCTIONS_NO_PLANNING in seen_contexts[1][0]
            assert 'write_plan' not in seen_contexts[1][0]
            assert 'add_subtask' not in seen_contexts[1][0]
            assert len(seen_contexts[2]) == 2
            assert 'withdrawn' in seen_contexts[2][1].lower()

            # Standalone partex_plan_mode() + PartexPlanModeGuidance does NOT duplicate instructions.
            standalone_seen: list[str] = []

            def record_standalone(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
                del messages
                standalone_seen.append(info.instructions or '')
                return ModelResponse(parts=[TextPart('ok')])

            standalone_agent = Agent(
                _streaming(record_standalone),
                deps_type=TesterDeps,
                instructions='STATIC_PREFIX',
                capabilities=[partex_plan_mode(active=True), PartexPlanModeGuidance[TesterDeps]()],
            )
            await standalone_agent.run('turn 4', deps=deps)
            assert standalone_seen[0].count(PARTEX_PLAN_MODE_INSTRUCTIONS) == 1

            # Verify InstructionPart contract directly.
            part_fn = guidance.get_instructions()
            fake_guard = PlanModeGuard[TesterDeps](active=True)
            dummy_ctx = type(
                'DummyCtx',
                (),
                {
                    'capabilities': {'pm': fake_guard},
                    'messages': [],
                    'run_id': 'r1',
                    'conversation_id': None,
                    'durability': type('Dur', (), {'active': False})(),
                },
            )()
            emitted = part_fn(cast(Any, dummy_ctx))
            assert isinstance(emitted, InstructionPart)
            assert emitted.dynamic is True
            assert emitted.on_change == 'append'
            assert emitted.content == PARTEX_PLAN_MODE_INSTRUCTIONS_NO_PLANNING

    anyio.run(go)


def test_real_session_mid_turn_toggle_asks_first_then_full_plan_mode_next_prompt(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A mid-turn ``/plan on`` follows Pax: marked tools ask a person first this turn, then full Plan Mode (#473)."""
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'
    asked: list[PermissionRequest] = []
    answers = {'http_request': APPROVE, 'run_check': DENY}

    async def scripted_approval(self: Any, request: PermissionRequest) -> AskUserResponse:
        del self
        asked.append(request)
        return AskUserResponse(answers=(AskUserAnswer(header='approve', selected=(answers[request.call.tool_name],)),))

    monkeypatch.setattr(plan_mode_mod.TerminalAnswerer, 'ask_approval', scripted_approval)

    async def body(shell: Any, agent: Agent[TesterDeps, str], deps: TesterDeps) -> None:
        assert shell.plan_mode.active is False
        seen: list[tuple[set[str], str]] = []
        seen_messages: list[str] = []
        step = 0

        def respond_and_toggle(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            nonlocal step
            seen.append(({tool.name for tool in info.function_tools}, info.instructions or ''))
            seen_messages.append(
                '\n'.join(str(getattr(part, 'content', '')) for msg in messages for part in getattr(msg, 'parts', ()))
            )
            step += 1
            if step == 1:
                return ModelResponse(parts=[ToolCallPart(tool_name='discover_js_assets', args={}, tool_call_id='c1')])
            if step == 2:
                # Shift+Tab mid-turn: Pax's SessionPlanMode is pending until the next prompt binds PlanMode.
                shell.plan_mode.toggle()
                assert shell.plan_mode.pending_on is True
                return ModelResponse(
                    parts=[
                        ToolCallPart(tool_name='http_request', args={'method': 'GET', 'path': '/'}, tool_call_id='c2'),
                        ToolCallPart(tool_name='run_check', args={'check_id': 'version-disclosure'}, tool_call_id='c3'),
                    ]
                )
            return ModelResponse(parts=[TextPart('plan as text')])

        baseline_spent = deps.session.requests_spent
        baseline_reqs = len(target_app.requests)

        with shell.plan_mode.turn(bound=False):
            result = await agent.run(
                'go',
                deps=deps,
                model=_streaming(respond_and_toggle),
                capabilities=shell.run_plugins(),
            )

        assert shell.plan_mode.active is True
        # ask_user_question is hidden outside Plan Mode on interactive TTYs.
        assert ASK_USER_TOOL_NAME not in seen[0][0]

        # Each marked call was put to a person (no approve-for-session) instead of a flat denial.
        assert [request.call.tool_name for request in asked] == ['http_request', 'run_check']
        assert all(request.person_only for request in asked)
        assert all(request.reason == PENDING_APPROVAL_REASON for request in asked)
        returns = _tool_returns(result.all_messages())
        assert 'Plan mode is active' not in str(returns['http_request'][0].content)
        assert 'denied' in str(returns['run_check'][0].content)
        assert deps.session.requests_spent == baseline_spent + 1
        assert len(target_app.requests) == baseline_reqs + 1

        # After the toggle the model is told full Plan Mode starts next prompt via PartexPlanModeGuidance's
        # append-only instruction part (standing instructions stay cache-identical across http_request, #492),
        # and is not pointed at tools this turn lacks.
        tools_after, instructions_after = seen[-1]
        assert instructions_after == seen[0][1]
        assert PARTEX_PLAN_MODE_PENDING_INSTRUCTIONS in seen_messages[-1]
        assert PARTEX_PLAN_MODE_PENDING_INSTRUCTIONS not in seen_messages[1]
        assert 'exit_plan_mode' not in tools_after
        assert 'write_plan' not in tools_after

        # Next prompt: Pax binds PlanMode, so marked tools are denied outright and exit_plan_mode is offered.
        asked.clear()
        seen.clear()
        next_turn = _scripted([[('http_request', {'method': 'GET', 'path': '/'})]])
        captured: list[set[str]] = []

        def capture(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            captured.append({tool.name for tool in info.function_tools})
            return next_turn.function(messages, info)

        with shell.plan_mode.turn(bound=True):
            assert shell.plan_mode.pending_on is False
            result = await agent.run('next', deps=deps, model=_streaming(capture), capabilities=shell.run_plugins())
        returns = _tool_returns(result.all_messages())
        assert 'Plan mode is active: target HTTP requests are disabled' in str(returns['http_request'][0].content)
        assert asked == []
        assert 'exit_plan_mode' in captured[0]
        assert 'write_plan' in captured[0]
        assert len(target_app.requests) == baseline_reqs + 1

    _with_real_shell(monkeypatch, body, force_terminal=True)
    anyio.run(
        lambda: run_agent(
            eng,
            db,
            _streaming(lambda m, i: ModelResponse(parts=[TextPart('ok')])),
            authorized=True,
            checks=(),
            briefing=False,
            plan_mode=False,
            console=Console(file=io.StringIO(), force_terminal=True),
        )
    )


def test_real_session_plan_flag_fails_closed_when_activation_raises(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'
    buf = io.StringIO()

    def boom(path: Path) -> None:
        del path
        raise OSError('No space left on device')

    monkeypatch.setattr(plan_mode_mod, '_create_private', boom)

    async def body(shell: Any, agent: Agent[TesterDeps, str], deps: TesterDeps) -> None:
        out = buf.getvalue()
        assert 'plan mode: active' not in out
        assert 'fail closed' in out

        baseline_spent = deps.session.requests_spent
        baseline_reqs = len(target_app.requests)

        model = _scripted(
            [
                [
                    ('http_request', {'method': 'GET', 'path': '/'}),
                    ('run_check', {'check_id': 'version-disclosure'}),
                ]
            ]
        )
        result = await agent.run('try sending', deps=deps, model=model, capabilities=shell.run_plugins())
        returns = _tool_returns(result.all_messages())
        assert 'fail closed' in str(returns['http_request'][0].content)
        assert 'fail closed' in str(returns['run_check'][0].content)
        assert deps.session.requests_spent == baseline_spent
        assert len(target_app.requests) == baseline_reqs

    _with_real_shell(monkeypatch, body, force_terminal=True)
    anyio.run(
        lambda: run_agent(
            eng,
            db,
            _streaming(lambda m, i: ModelResponse(parts=[TextPart('ok')])),
            authorized=True,
            checks=(),
            briefing=False,
            plan_mode=True,
            console=Console(file=buf, force_terminal=True),
        )
    )


def test_real_session_new_under_plan_flag_reenters_plan_mode(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'

    async def body(shell: Any, agent: Agent[TesterDeps, str], deps: TesterDeps) -> None:
        assert shell.plan_mode.active is True
        await shell.commands.execute_async('/new')
        assert shell.plan_mode.active is True

        baseline_spent = deps.session.requests_spent
        baseline_reqs = len(target_app.requests)

        model = _scripted([[('http_request', {'method': 'GET', 'path': '/'})]])
        result = await agent.run('after /new', deps=deps, model=model, capabilities=shell.run_plugins())
        returns = _tool_returns(result.all_messages())
        assert 'Plan mode is active: target HTTP requests are disabled' in str(returns['http_request'][0].content)
        assert deps.session.requests_spent == baseline_spent
        assert len(target_app.requests) == baseline_reqs

    _with_real_shell(monkeypatch, body, force_terminal=True)
    anyio.run(
        lambda: run_agent(
            eng,
            db,
            _streaming(lambda m, i: ModelResponse(parts=[TextPart('ok')])),
            authorized=True,
            checks=(),
            briefing=False,
            plan_mode=True,
            console=Console(file=io.StringIO(), force_terminal=True),
        )
    )


def test_real_session_basic_vs_subtask_instructions_and_ask_user_gating(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _engagement(tmp_path, target_app)
    db_basic = tmp_path / 'basic.db'
    db_sub = tmp_path / 'sub.db'

    # Case 1: without --plan, /plan on gives basic instructions (no subtask-only tools).
    async def body_basic(shell: Any, agent: Agent[TesterDeps, str], deps: TesterDeps) -> None:
        captured: list[tuple[str, set[str]]] = []

        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            del messages
            captured.append((info.instructions or '', {t.name for t in info.function_tools}))
            return ModelResponse(parts=[TextPart('ok')])

        await agent.run('off', deps=deps, model=_streaming(respond), capabilities=shell.run_plugins())
        assert ASK_USER_TOOL_NAME not in captured[-1][1]

        await shell.commands.execute_async('/plan on')
        assert shell.plan_mode.active is True
        await agent.run('on', deps=deps, model=_streaming(respond), capabilities=shell.run_plugins())
        inst, tools = captured[-1]
        assert PARTEX_PLAN_MODE_INSTRUCTIONS_BASIC in inst
        assert 'add_subtask' not in inst
        assert 'set_dependency' not in inst
        assert 'get_available_tasks' not in inst
        assert 'add_subtask' not in tools
        assert ASK_USER_TOOL_NAME in tools

    _with_real_shell(monkeypatch, body_basic, force_terminal=True)
    anyio.run(
        lambda: run_agent(
            eng,
            db_basic,
            _streaming(lambda m, i: ModelResponse(parts=[TextPart('ok')])),
            authorized=True,
            checks=(),
            briefing=False,
            plan_mode=False,
            console=Console(file=io.StringIO(), force_terminal=True),
        )
    )

    # Case 2: with --plan, subtask tools are bound and advertised.
    async def body_sub(shell: Any, agent: Agent[TesterDeps, str], deps: TesterDeps) -> None:
        captured: list[tuple[str, set[str]]] = []

        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            del messages
            captured.append((info.instructions or '', {t.name for t in info.function_tools}))
            return ModelResponse(parts=[TextPart('ok')])

        await agent.run('on', deps=deps, model=_streaming(respond), capabilities=shell.run_plugins())
        inst, tools = captured[-1]
        assert PARTEX_PLAN_MODE_INSTRUCTIONS in inst
        for name in ('add_subtask', 'set_dependency', 'get_available_tasks'):
            assert name in inst
            assert name in tools
        assert ASK_USER_TOOL_NAME in tools

    _with_real_shell(monkeypatch, body_sub, force_terminal=True)
    anyio.run(
        lambda: run_agent(
            eng,
            db_sub,
            _streaming(lambda m, i: ModelResponse(parts=[TextPart('ok')])),
            authorized=True,
            checks=(),
            briefing=False,
            plan_mode=True,
            console=Console(file=io.StringIO(), force_terminal=True),
        )
    )


def _guard_ctx(capabilities: dict[str, Any], *, approved: bool = False, metadata: object = None) -> Any:
    return type(
        'GuardCtx',
        (),
        {
            'capabilities': capabilities,
            'messages': [],
            'run_id': 'r1',
            'conversation_id': None,
            'tool_call_approved': approved,
            'tool_call_metadata': metadata,
            'durability': type('Dur', (), {'active': False})(),
        },
    )()


def test_guidance_names_only_bound_tools_and_ask_user_never_approves() -> None:
    """#474: no planning or exit_plan_mode tool is advertised unless bound; ask_user_question is not approval."""
    part_fn = PartexPlanModeGuidance[Any]().get_instructions()
    for text in (
        PARTEX_PLAN_MODE_INSTRUCTIONS,
        PARTEX_PLAN_MODE_INSTRUCTIONS_BASIC,
        PARTEX_PLAN_MODE_INSTRUCTIONS_NO_PLANNING,
        PARTEX_PLAN_MODE_PENDING_INSTRUCTIONS,
    ):
        assert 'ask_user_question is only for clarifying questions' in text
        assert 'never approves the plan' in text

    # Fail-closed --plan startup: no PlanMode or Planning is bound, so neither is named.
    fail_closed = PartexPlanModeGuard[Any](is_active=lambda _ctx: False, fail_closed_reason=lambda: 'startup failed')
    text = str(part_fn(_guard_ctx({'g': fail_closed})).content)
    for name in ('write_plan', 'read_plan', 'update_task_status', 'add_subtask', 'exit_plan_mode('):
        assert name not in text
    assert '/plan off' in text

    # PlanMode bound with subtask Planning: the full tool list and exit_plan_mode.
    bound = PlanMode[Any](active=True, planning=Planning[Any](enable_subtasks=True))
    host_on = PartexPlanModeGuard[Any](is_active=lambda _ctx: True, host_active=lambda: True)
    emitted = part_fn(_guard_ctx({'g': host_on, 'pm': bound}))
    assert emitted.content == PARTEX_PLAN_MODE_INSTRUCTIONS

    # Host on, nothing bound yet (Pax pending_on): pending guidance only.
    assert host_on.pending_for(_guard_ctx({'g': host_on})) is True
    assert host_on.pending_for(_guard_ctx({'g': host_on, 'pm': bound})) is False
    emitted = part_fn(_guard_ctx({'g': host_on}))
    assert emitted.content == PARTEX_PLAN_MODE_PENDING_INSTRUCTIONS

    # Bound-but-inactive Harness PlanMode paired with fail-closed PartexPlanModeGuard must not advertise exit_plan_mode.
    inactive_bound = PlanMode[Any](active=False, planning=False)
    inactive_text = str(part_fn(_guard_ctx({'g': fail_closed, 'pm': inactive_bound})).content)
    assert 'exit_plan_mode(' not in inactive_text
    assert '/plan off' in inactive_text

    # Active Harness PlanModeGuard carrying PARTEX_PLAN_MODE_INSTRUCTIONS_NO_PLANNING is deduplicated.
    no_planning_guard = PlanModeGuard[Any](active=True, instructions=PARTEX_PLAN_MODE_INSTRUCTIONS_NO_PLANNING)
    assert part_fn(_guard_ctx({'pm': no_planning_guard})).content == ''


def test_pending_guard_holds_marked_tools_for_a_person_only() -> None:
    """#473: while pending, marked tools are held for a person; an agent's approval does not release them."""
    guard = PartexPlanModeGuard[Any](is_active=lambda _ctx: True, host_active=lambda: True)
    tool_def = ToolDefinition(name='http_request', metadata=tool_plan_mode_metadata('http_request'))
    call = ToolCallPart(tool_name='http_request', args={'method': 'GET', 'path': '/'}, tool_call_id='c1')
    args = {'method': 'GET', 'path': '/'}

    async def go() -> None:
        with pytest.raises(ApprovalRequired) as held:
            await guard.before_tool_execute(_guard_ctx({'g': guard}), call=call, tool_def=tool_def, args=args)
        metadata = held.value.metadata
        assert person_only_request(metadata) is True
        requests = DeferredToolRequests(approvals=[call], metadata={'c1': metadata or {}})
        [plain] = plain_requests(requests)
        assert plain.reason == PENDING_APPROVAL_REASON
        assert plain.person_only is True

        by_agent = _guard_ctx({'g': guard}, approved=True, metadata=approval_metadata('agent'))
        with pytest.raises(ApprovalRequired):
            await guard.before_tool_execute(by_agent, call=call, tool_def=tool_def, args=args)

        by_person = _guard_ctx({'g': guard}, approved=True, metadata=approval_metadata('person'))
        assert await guard.before_tool_execute(by_person, call=call, tool_def=tool_def, args=args) == args

        # Once PlanMode is bound (next prompt), even a person's earlier approval is denied outright.
        bound_ctx = _guard_ctx(
            {'g': guard, 'pm': PlanMode[Any](active=True, planning=False)},
            approved=True,
            metadata=approval_metadata('person'),
        )
        with pytest.raises(SkipToolExecution):
            await guard.before_tool_execute(bound_ctx, call=call, tool_def=tool_def, args=args)

        # Fail-closed --plan startup never asks: it denies.
        failed = PartexPlanModeGuard[Any](
            is_active=lambda _ctx: False, host_active=lambda: True, fail_closed_reason=lambda: 'startup failed'
        )
        with pytest.raises(SkipToolExecution):
            await failed.before_tool_execute(_guard_ctx({'g': failed}), call=call, tool_def=tool_def, args=args)

        # Active without an active Harness PlanMode denies with /plan off instead of exit_plan_mode.
        no_harness = PartexPlanModeGuard[Any](is_active=lambda _ctx: True, host_active=lambda: False)
        with pytest.raises(SkipToolExecution) as denied_no_harness:
            await no_harness.before_tool_execute(_guard_ctx({'g': no_harness}), call=call, tool_def=tool_def, args=args)
        assert isinstance(denied_no_harness.value.result, ToolDenied)
        denied_msg = denied_no_harness.value.result.message
        assert '/plan off' in denied_msg
        assert 'exit_plan_mode' not in denied_msg

    anyio.run(go)


async def test_plan_tasks_remain_in_journey_after_the_plan_database_is_removed(tmp_path: Path, target_app: Any) -> None:
    db = tmp_path / 'partex.db'
    secret = 'synthetic-plan-secret'
    task_id = f'task-{secret}'
    eng = _engagement(tmp_path, target_app)

    with TemporaryDirectory(dir=tmp_path) as plan_dir:
        plan_db = Path(plan_dir) / 'plan.db'
        async with (
            await RunStore.open(db) as store,
            live_session(eng, store, authorized=True, initial_pass=False) as session,
        ):
            run_id = session.run_id
            host = PluginHost[Any](name='partex_plan_mode', console=Console(file=io.StringIO()), settings={})
            token = current_plan_mode.set(
                PlanModeControl(session=session, store=store, start_active=True, plan_db_path=plan_db)
            )
            try:
                plugin = PlanModePlugin(host, NoSettings())
            finally:
                current_plan_mode.reset(token)
            session.client.credentials.set('PARTEX_CRED_TEST', secret)
            model = _scripted(
                [
                    [('write_plan', {'items': [{'id': task_id, 'content': f'Review [notes] for {secret}'}]})],
                    [('add_subtask', {'parent_id': task_id, 'content': 'Read fixture summary'})],
                    [('update_task_status', {'task_id': task_id, 'status': 'in_progress'})],
                    [('update_task_statuses', {'updates': [{'task_id': task_id, 'status': 'blocked'}]})],
                    [('update_task_status', {'task_id': task_id, 'status': 'completed'})],
                    [('write_plan', {'items': []})],
                ]
            )
            assert model.stream_function is not None
            agent = Agent(FunctionModel(stream_function=model.stream_function))
            created_events: list[PlanCreatedEvent] = []

            async def observe(_ctx: RunContext[object], events: AsyncIterable[AgentStreamEvent]) -> None:
                async for event in events:
                    if isinstance(event, PlanCreatedEvent):
                        created_events.append(event)

            await agent.run(
                'Maintain a fictional task list',
                conversation_id=host.conversation.conversation_id,
                capabilities=plugin.get_capabilities(),
                event_stream_handler=observe,
            )
            assert len(created_events) == 2
            assert plan_db.exists()

            rows = [row for row in await store.tool_calls(run_id) if row.tool == 'plan_task']
            assert [row.result['action'] for row in rows] == ['created'] * 2 + ['updated'] * 3 + ['removed'] * 2
            assert rows[0].args == {'task_id': f'task-{REDACTED}', 'content': f'Review [notes] for {REDACTED}'}
            assert secret not in repr(rows)
            live_journey = render_journey(await gather_run_status(store, run_id, is_live=True))

    assert not plan_db.exists()
    async with await RunReader.open(db) as reader:
        rollup = await gather_run_status(reader, run_id)
        saved_journey = render_journey(rollup)
        for journey in (live_journey, saved_journey):
            assert 'Plan task created:' in journey
            assert 'Read fixture summary' in journey
            assert '`in_progress` → `blocked`' in journey
            assert '`blocked` → `completed`' in journey
            assert 'Plan task removed:' in journey
            assert '`pending` → `in_progress`' not in journey
            assert secret not in journey
        assert '`pending` → `in_progress`' in render_journey(rollup, show_all=True)


def test_skip_audit_and_journey_rendering(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'

    async def go() -> None:
        async with (
            await RunStore.open(db) as store,
            live_session(eng, store, authorized=True, initial_pass=False) as session,
        ):
            session_plan = SessionPlanMode[Any](
                conversation_id=lambda: 'conv-audit',
                database=tmp_path / 'plan.db',
                managed_externally=lambda: False,
            )
            commands = Commands()
            commands.register(Command(name='plan', description='plan toggle', handler=session_plan.command))
            tty = Console(file=io.StringIO(), force_terminal=True)
            host = PluginHost[Any](name='partex_plan_mode', console=tty, settings={}, commands=commands)
            host.status.plan_mode = lambda: session_plan.active

            token = current_plan_mode.set(
                PlanModeControl(session=session, store=store, start_active=False, plan_db_path=tmp_path / 'plan.db')
            )
            try:
                plugin = PlanModePlugin(host, NoSettings())
            finally:
                current_plan_mode.reset(token)

            # /plan on -> /plan off records decision='skipped' with trigger='/plan off'.
            session_plan.command(['on'])
            await plugin.on_command_end(CommandEnd(text='/plan on'))
            session_plan.command(['off'])
            await plugin.on_command_end(CommandEnd(text='/plan off'))

            # Shift+Tab on -> off (no /plan command) records decision='skipped' on next turn start.
            session_plan.toggle()
            await plugin.on_turn_start(TurnStart(text='first'))
            session_plan.toggle()
            await plugin.on_turn_start(TurnStart(text='second'))

            # Approved exit_plan_mode clears seen_active so no duplicate 'skipped' row is written.
            session_plan.toggle()
            await plugin.on_turn_start(TurnStart(text='third'))

            async def approve_now(request: PlanApprovalRequest) -> PlanApprovalDecision:
                del request
                return PlanApprovalDecision(approved=True)

            real_approver = auditing_plan_approver(
                approve_now,
                store=store,
                run_id=session.run_id,
                on_approved=plugin._mark_approved,
            )
            await real_approver(
                PlanApprovalRequest(call=ToolCallPart(tool_name='exit_plan_mode', args={}), summary='wave 1')
            )
            session_plan.active = False
            await plugin.on_turn_start(TurnStart(text='fourth'))

            rows = [row for row in await store.tool_calls(session.run_id) if row.tool == 'plan_approval']
            assert [(r.result['decision'], r.args.get('trigger')) for r in rows] == [
                ('skipped', '/plan off'),
                ('skipped', 'toggle'),
                ('approved', None),
            ]

            run = await store.get_run(session.run_id)
            rollup = build_status_rollup(
                RunStatusInput(
                    run=run,
                    evidence=(),
                    findings=(),
                    coverage=(),
                    tool_calls=rows,
                )
            )
            journey = render_journey(rollup)
            assert 'Plan approval:' in journey
            assert '`skipped`' in journey
            assert '`/plan off`' in journey
            assert '`approved`' in journey
            assert 'wave 1' in journey

    anyio.run(go)


def test_non_tty_plugin_and_headless_approver_fail_closed(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'

    async def go() -> None:
        async with (
            await RunStore.open(db) as store,
            live_session(eng, store, authorized=True, initial_pass=False) as session,
        ):
            non_tty = Console(file=io.StringIO(), force_terminal=False)
            host = PluginHost[Any](name='partex_plan_mode', console=non_tty, settings={})
            token = current_plan_mode.set(
                PlanModeControl(session=session, store=store, start_active=False, plan_db_path=tmp_path / 'plan.db')
            )
            try:
                plugin = PlanModePlugin(host, NoSettings())
            finally:
                current_plan_mode.reset(token)

            caps = plugin.get_capabilities()
            assert any(isinstance(cap, PartexPlanModeGuard) for cap in caps)
            assert any(isinstance(cap, PartexPlanModeGuidance) for cap in caps)
            assert not any(isinstance(cap, AskUser) for cap in caps)
            assert not any(isinstance(cap, ApprovalHandler) for cap in caps)

            approver = headless_plan_approver(store=store, run_id=session.run_id)
            decision = await approver(
                PlanApprovalRequest(call=ToolCallPart(tool_name='exit_plan_mode', args={}), summary='plan')
            )
            assert decision.approved is False
            assert decision.feedback == UNATTENDED_PLAN_DENIAL
            rows = [row for row in await store.tool_calls(session.run_id) if row.tool == 'plan_approval']
            assert len(rows) == 1
            assert rows[0].result['decision'] == 'revise'
            assert rows[0].result['unattended'] is True

            deps = TesterDeps(run_id=session.run_id, reader=store, session=session, store=store)
            model = _scripted(
                [[('exit_plan_mode', {'summary': 'unattended'})], [('http_request', {'method': 'GET', 'path': '/'})]]
            )
            base_agent = build_tester_agent(model, plan_mode=True)
            unattended_agent = Agent(
                model,
                deps_type=TesterDeps,
                tools=tuple(base_agent._function_toolset.tools.values()),
                capabilities=[partex_plan_mode(active=True), DenyUnansweredInSession[TesterDeps]()],
            )
            result = await unattended_agent.run('try exiting unattended', deps=deps)
            returns = _tool_returns(result.all_messages())
            assert 'exit_plan_mode' in returns
            assert 'Plan mode is active: target HTTP requests are disabled' in str(returns['http_request'][0].content)
            assert session.requests_spent == 0

            # Pending mid-turn toggle without an ApprovalHandler (headless Pax) denies without hanging.
            pending_model = _scripted([[('http_request', {'method': 'GET', 'path': '/'})]])
            pending_agent = Agent(
                pending_model,
                deps_type=TesterDeps,
                tools=tuple(base_agent._function_toolset.tools.values()),
                capabilities=[
                    PartexPlanModeGuard[TesterDeps](is_active=lambda _ctx: True, host_active=lambda: True),
                    DenyUnansweredInSession[TesterDeps](),
                ],
            )
            pending_result = await pending_agent.run('try request while pending headless', deps=deps)
            pending_returns = _tool_returns(pending_result.all_messages())
            pending_return = pending_returns['http_request'][0]
            assert pending_return.outcome == 'denied'
            assert 'no one was available to approve' in str(pending_return.content).lower()
            assert session.requests_spent == 0

    anyio.run(go)


def test_tty_plan_mode_plugin_composes_with_session_plan_mode(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'

    async def go() -> None:
        async with (
            await RunStore.open(db) as store,
            live_session(eng, store, authorized=True, initial_pass=False) as session,
        ):
            session_plan = SessionPlanMode[Any](
                conversation_id=lambda: 'conv-test',
                database=tmp_path / 'plan.db',
                managed_externally=lambda: False,
            )
            commands = Commands()
            commands.register(Command(name='plan', description='plan toggle', handler=session_plan.command))
            tty = Console(file=io.StringIO(), force_terminal=True)
            host = PluginHost[Any](name='partex_plan_mode', console=tty, settings={}, commands=commands)
            host.status.plan_mode = lambda: session_plan.active

            token = current_plan_mode.set(
                PlanModeControl(session=session, store=store, start_active=True, plan_db_path=tmp_path / 'plan.db')
            )
            try:
                plugin = PlanModePlugin(host, NoSettings())
            finally:
                current_plan_mode.reset(token)

            caps = plugin.get_capabilities()
            assert not has_plan_mode_guard(caps)
            assert any(isinstance(cap, PartexPlanModeGuard) for cap in caps)
            assert any(isinstance(cap, PartexPlanModeGuidance) for cap in caps)
            assert any(isinstance(cap, Planning) and cap.enable_subtasks for cap in caps)
            assert any(isinstance(cap, PlanPanels) for cap in caps)
            assert any(isinstance(cap, AskUser) for cap in caps)
            assert any(isinstance(cap, ApprovalHandler) for cap in caps)

            dummy_agent = Agent(_streaming(lambda m, i: ModelResponse(parts=[TextPart('ok')])), deps_type=TesterDeps)
            await plugin.on_session_start(SessionStart(agent=cast(Any, dummy_agent)))
            assert session_plan.active is True
            assert (tmp_path / 'plan.db').exists()

            # Simulate /new conversation switch: re-activates Plan Mode automatically under --plan.
            session_plan.reset()
            assert session_plan.active is False
            await plugin.on_conversation_changed(ConversationChanged(conversation_id='conv-new', title=None))
            assert session_plan.active is True

            # start_active=False (default): omits Planning/PlanPanels and leaves session_plan inactive.
            session_plan_default = SessionPlanMode[Any](
                conversation_id=lambda: 'conv-default',
                database=tmp_path / 'plan-default.db',
                managed_externally=lambda: False,
            )
            commands_default = Commands()
            commands_default.register(
                Command(name='plan', description='plan toggle', handler=session_plan_default.command)
            )
            host_default = PluginHost[Any](name='partex_plan_mode', console=tty, settings={}, commands=commands_default)
            host_default.status.plan_mode = lambda: session_plan_default.active
            token = current_plan_mode.set(
                PlanModeControl(
                    session=session, store=store, start_active=False, plan_db_path=tmp_path / 'plan-default.db'
                )
            )
            try:
                default_plugin = PlanModePlugin(host_default, NoSettings())
            finally:
                current_plan_mode.reset(token)

            default_caps = default_plugin.get_capabilities()
            assert not has_plan_mode_guard(default_caps)
            assert not any(isinstance(cap, Planning) for cap in default_caps)
            assert not any(isinstance(cap, PlanPanels) for cap in default_caps)
            assert any(isinstance(cap, PartexPlanModeGuard) for cap in default_caps)
            assert any(isinstance(cap, PartexPlanModeGuidance) for cap in default_caps)
            assert any(isinstance(cap, AskUser) for cap in default_caps)
            assert any(isinstance(cap, ApprovalHandler) for cap in default_caps)
            await default_plugin.on_session_start(SessionStart(agent=cast(Any, dummy_agent)))
            assert session_plan_default.active is False

            session_plan_default.command(['on'])
            model = _scripted([[('write_plan', {'items': [{'id': 'note', 'content': 'Review fixture notes'}]})]])
            agent = Agent(
                model,
                capabilities=(
                    *default_caps,
                    *session_plan_default.capabilities(has_planning=False, has_panels=False),
                ),
            )
            await agent.run('Make a plan', conversation_id='conv-default')
            (row,) = [row for row in await store.tool_calls(session.run_id) if row.tool == 'plan_task']
            assert row.args == {'task_id': 'note', 'content': 'Review fixture notes'}
            assert row.result == {'action': 'created', 'status': 'pending'}

    anyio.run(go)


def test_cli_and_partex_sh_plan_flag_parsing(tmp_path: Path) -> None:
    parser = build_parser()
    parsed = parser.parse_args(['agent', str(tmp_path), '--authorized', '--model', 'openai:test', '--plan'])
    assert parsed.plan is True

    parsed_default = parser.parse_args(['agent', str(tmp_path), '--authorized', '--model', 'openai:test'])
    assert parsed_default.plan is False

    syntax = subprocess.run(['bash', '-n', str(_PARTEX_SH)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr

    no_tui = subprocess.run(
        ['bash', str(_PARTEX_SH), '--plan', '--no-tui', '-a', 'test auth', 'http://127.0.0.1:8080/'],
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_tui.returncode == 2
    assert '--plan' in no_tui.stderr


def test_real_pax_session_carries_scope_changes_in_history(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#502: the engagement policy state works through Pax's own commands, turn runner and saved history."""
    seen: list[tuple[str, str]] = []

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen.append((info.instructions or '', '\n'.join(str(getattr(p, 'content', '')) for p in messages[-1].parts)))
        return ModelResponse(parts=[TextPart('ok')])

    async def body(shell: Any, agent: Agent[TesterDeps, str], deps: TesterDeps) -> None:
        del agent, deps
        await shell.session.prompt('first')
        await shell.commands.execute_async(f'/scope add localhost:{target_app.port}')
        await shell.commands.execute_async('/scope confirm')
        await shell.session.prompt('second')
        await shell.session.prompt('third')
        statements = [
            str(part.content)
            for message in shell.session.messages
            for part in message.parts
            if isinstance(part, StatePart) and part.key == 'engagement_policy'
        ]
        assert len(statements) == 2
        assert 'Scope hosts: 127.0.0.1\n' in statements[0]
        assert 'Scope hosts: 127.0.0.1, localhost\n' in statements[1]

    _with_real_shell(monkeypatch, body, force_terminal=True)
    anyio.run(
        lambda: run_agent(
            _engagement(tmp_path, target_app),
            tmp_path / 'partex.db',
            _streaming(respond),
            authorized=True,
            checks=(),
            briefing=False,
            console=Console(file=io.StringIO(), force_terminal=True),
        )
    )
    assert len({instructions for instructions, _ in seen}) == 1
    assert ['+Scope hosts: 127.0.0.1, localhost' in text for _, text in seen] == [False, True, False]
