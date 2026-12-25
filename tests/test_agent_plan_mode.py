"""Hermetic tests for Harness 1.0 ``PlanMode``, tool markers, TTY-only ``AskUser``, and ``--plan`` (#441)."""

import importlib.util
import io
import json
import subprocess
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any, cast

import anyio
import pytest
from pydantic_ai import Agent
from pydantic_ai.messages import (
    InstructionPart,
    ModelMessage,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, DeltaToolCalls, FunctionModel
from pydantic_ai_harness.ask_user import AskUser
from pydantic_ai_harness.plan_mode import (
    PlanApprovalDecision,
    PlanApprovalRequest,
    PlanMode,
    PlanModeGuard,
)
from pydantic_ai_harness.planning import Planning, SqlitePlanStore
from pydantic_ai_pax.builtin_plugins.planning import PlanPanels
from pydantic_ai_pax.commands import Command, Commands
from pydantic_ai_pax.plugins import NoSettings, PluginHost, SessionStart
from pydantic_ai_pax.runtime.permissions import ApprovalHandler, DenyUnansweredInSession
from pydantic_ai_pax.runtime.plan_mode import SessionPlanMode, has_plan_mode_guard
from rich.console import Console

from partex.agent_adapter.approval import Decision, WriteAction, WriteGate
from partex.agent_adapter.plan_mode import (
    PARTEX_PLAN_MODE_INSTRUCTIONS,
    PLAN_MODE_DENIED_TOOLS,
    UNATTENDED_PLAN_DENIAL,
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
from partex.agent_adapter.tester import TesterDeps, build_tester_agent
from partex.cli import build_parser
from partex.engine import live_session
from partex.models import REDACTED
from partex.storage import RunStore, run_reports_dir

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


class _SpySearcher:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def search(self, query: str, **kwargs: Any) -> str:
        self.calls.append(query)
        return f'unexpected search: {query}'


def test_denied_tools_have_plural_plan_mode_markers() -> None:
    expected = {
        'http_request',
        'http_request_batch',
        'download_asset',
        'run_check',
        'save_report',
        'web_search',
    }
    assert set(PLAN_MODE_DENIED_TOOLS) == expected
    for name, phrase in PLAN_MODE_DENIED_TOOLS.items():
        meta = tool_plan_mode_metadata(name)
        assert meta == {'denied_in_plan_mode': phrase}
    assert tool_plan_mode_metadata('list_findings') is None
    assert tool_plan_mode_metadata('discover_js_assets') is None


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

            # Plan persists in SqlitePlanStore across runs.
            reopened = SqlitePlanStore(str(plan_db), session='conv-1')
            items = await reopened.get_items()
            assert any(item.content == 'Review response headers' for item in items)

            # Read-only analysis sent zero network traffic.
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

            # First exit_plan_mode returned revision feedback and kept Plan Mode active.
            assert any('Focus on auth' in text for text in seen_feedback)
            assert 'Plan mode is active: target HTTP requests are disabled' in str(returns['http_request'][0].content)
            # Second exit_plan_mode approved and unlocked GET /.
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


def test_dynamic_guidance_is_append_only_and_deduplicated(tmp_path: Path, target_app: Any) -> None:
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

            def record_instructions(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
                del messages, info
                return ModelResponse(parts=[TextPart('ok')])

            agent = Agent(
                _streaming(record_instructions),
                deps_type=TesterDeps,
                instructions='STATIC_PREFIX',
                capabilities=[external_plan, guidance],
            )

            # Off -> emit empty part, no Partex plan instructions.
            res_off = await agent.run('turn 1', deps=deps)
            req_off = res_off.all_messages()[0]
            text_off = str(getattr(req_off, 'instructions', ''))
            assert 'STATIC_PREFIX' in text_off
            assert PARTEX_PLAN_MODE_INSTRUCTIONS not in text_off

            # On -> append-only guidance appears while static prefix stays intact.
            state['active'] = True
            res_on = await agent.run('turn 2', deps=deps)
            req_on = res_on.all_messages()[0]
            text_on = str(getattr(req_on, 'instructions', ''))
            assert text_on.startswith('STATIC_PREFIX')
            assert PARTEX_PLAN_MODE_INSTRUCTIONS in text_on
            assert text_on.count(PARTEX_PLAN_MODE_INSTRUCTIONS) == 1

            # Standalone partex_plan_mode() + PartexPlanModeGuidance does NOT duplicate instructions.
            standalone_agent = Agent(
                _streaming(record_instructions),
                deps_type=TesterDeps,
                instructions='STATIC_PREFIX',
                capabilities=[partex_plan_mode(active=True), PartexPlanModeGuidance[TesterDeps]()],
            )
            res_standalone = await standalone_agent.run('turn 3', deps=deps)
            req_standalone = res_standalone.all_messages()[0]
            text_standalone = str(getattr(req_standalone, 'instructions', ''))
            assert text_standalone.count(PARTEX_PLAN_MODE_INSTRUCTIONS) == 1

            # Verify the emitted InstructionPart contract directly.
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
            assert emitted.content == PARTEX_PLAN_MODE_INSTRUCTIONS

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
            assert any(isinstance(cap, PartexPlanModeGuidance) for cap in caps)
            assert not any(isinstance(cap, AskUser) for cap in caps)
            assert not any(isinstance(cap, ApprovalHandler) for cap in caps)

            # Headless approver returns revise immediately without hanging and audits.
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

            # Pax's DenyUnansweredInSession also fails closed on exit_plan_mode without hanging.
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

            # start_active=True (--plan): provides Planning(enable_subtasks=True), PlanPanels, AskUser, ApprovalHandler.
            token = current_plan_mode.set(
                PlanModeControl(session=session, store=store, start_active=True, plan_db_path=tmp_path / 'plan.db')
            )
            try:
                plugin = PlanModePlugin(host, NoSettings())
            finally:
                current_plan_mode.reset(token)

            caps = plugin.get_capabilities()
            assert not has_plan_mode_guard(caps)
            assert any(isinstance(cap, PartexPlanModeGuidance) for cap in caps)
            assert any(isinstance(cap, Planning) and cap.enable_subtasks for cap in caps)
            assert any(isinstance(cap, PlanPanels) for cap in caps)
            assert any(isinstance(cap, AskUser) for cap in caps)
            assert any(isinstance(cap, ApprovalHandler) for cap in caps)

            dummy_agent = Agent(_streaming(lambda m, i: ModelResponse(parts=[TextPart('ok')])), deps_type=TesterDeps)
            await plugin.on_session_start(SessionStart(agent=cast(Any, dummy_agent)))
            assert session_plan.active is True
            assert (tmp_path / 'plan.db').exists()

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
            assert any(isinstance(cap, PartexPlanModeGuidance) for cap in default_caps)
            assert any(isinstance(cap, AskUser) for cap in default_caps)
            assert any(isinstance(cap, ApprovalHandler) for cap in default_caps)
            await default_plugin.on_session_start(SessionStart(agent=cast(Any, dummy_agent)))
            assert session_plan_default.active is False

    anyio.run(go)


def test_cli_and_partex_sh_plan_flag_parsing(tmp_path: Path) -> None:
    parser = build_parser()
    parsed = parser.parse_args(['agent', str(tmp_path), '--authorized', '--model', 'openai:test', '--plan'])
    assert parsed.plan is True

    parsed_default = parser.parse_args(['agent', str(tmp_path), '--authorized', '--model', 'openai:test'])
    assert parsed_default.plan is False

    # partex.sh syntax check
    syntax = subprocess.run(['bash', '-n', str(_PARTEX_SH)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr

    # partex.sh rejects --plan with --no-tui
    no_tui = subprocess.run(
        ['bash', str(_PARTEX_SH), '--plan', '--no-tui', '-a', 'test auth', 'http://127.0.0.1:8080/'],
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_tui.returncode == 2
    assert '--plan' in no_tui.stderr
