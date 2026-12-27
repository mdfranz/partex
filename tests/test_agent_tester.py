"""``partex agent`` — live session + tester tools against the loopback fixture app (issue #54).

The model is a scripted ``FunctionModel``; the Pax terminal is replaced. Every request goes to the
local fixture target, and scope refusals are asserted to leave its request log untouched.
"""

import importlib.util
import json
import stat
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from pathlib import Path
from typing import Any, cast

import anyio
import pytest
from pydantic_ai import Agent
from pydantic_ai.messages import (
    ModelMessage,
    ModelMessagesTypeAdapter,
    ModelRequest,
    ModelResponse,
    StatePart,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models import Model
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, DeltaToolCalls, FunctionModel
from pydantic_ai.models.test import TestModel
from pydantic_ai.settings import ModelSettings
from pydantic_ai_harness.detect_loops import LoopNudgePart
from pydantic_ai_harness.system_reminders import ReminderPart
from rich.console import Console

import partex.agent_adapter
from partex import engine, target
from partex.agent_adapter import CHAT_SETTINGS, TesterDeps, build_tester_agent, run_agent
from partex.agent_adapter.approval import Decision, WriteGate
from partex.agent_adapter.scope_plugin import ScopeControl, ScopePlugin, current_control
from partex.agent_adapter.skills import skill_text
from partex.agent_adapter.tester import (
    BATCH_MAX_ITEMS,
    CODE_MODE_TOOLS,
    GOAL_REANCHOR_INTERVAL,
    HANDOFF_NUDGE,
    MAX_CREDENTIAL_REFUSALS,
    MODEL_BODY_CHARS,
    REPEAT_REFUSED_TOOLS,
    SAVE_REPORT_DISPLAYED_UNKNOWN_IDS,
    TESTER_INSTRUCTIONS,
    TESTER_TOOLS,
    TOOL_OUTPUT_LIMIT_CHARS,
    TRUNCATION_RECOVERY_NOTES,
    _authorized_urls,
    _exchange_for_model,
    _requests_used,
    _rewrite_recovery_note,
    _suggest_known_id,
    _suggest_known_ids,
    _surface_context,
    format_baseline_summary,
    web_search,
)
from partex.agent_adapter.tools import REVIEWER_TOOLS, ReviewDeps
from partex.bundle import load_bundle
from partex.credentials import DEFAULT_OTP_NAME, CredentialStore
from partex.engine import LiveSession, LiveSessionRefused, live_session
from partex.errors import BudgetExhausted, PartexError, ScopeViolation
from partex.export import export_run_data
from partex.models import REDACTED, HttpEvidence, HttpExchange, HttpRequest, HttpResponse, Scope
from partex.operator_export import render_markdown_report
from partex.probes import SurfaceCategory, SurfaceEntry
from partex.registry import build_registry
from partex.storage import MAX_REPORT_BYTES, RunStore, artifact_dir, run_reports_dir

_TARGET_APP = Path(__file__).parent.parent / 'fixtures' / 'target_app' / 'app.py'


@pytest.fixture
def target_app() -> Iterator[Any]:
    spec = importlib.util.spec_from_file_location('partex_fixture_target_app_agent', _TARGET_APP)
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


def engagement(tmp_path: Path, server: Any, **scope: object) -> Path:
    scope_data: dict[str, object] = {
        'hosts': ['127.0.0.1'],
        'path_prefixes': ['/'],
        'exclusions': ['/admin/shutdown'],
        'ports': [server.port],
        'max_rps': 64,
        'max_requests': 100,
    }
    scope_data.update(scope)
    directory = tmp_path / 'engagement'
    directory.mkdir()
    (directory / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture-app', 'base_url': server.base_url + '/'},
                'scope': scope_data,
                'authorization': {'attestation': 'local fixture app on loopback', 'operator': 'test'},
            }
        )
    )
    return directory


def streaming(respond: Callable[[list[ModelMessage], AgentInfo], ModelResponse]) -> FunctionModel:
    """A ``FunctionModel`` that also streams *respond*'s reply: Code Mode (#83) makes the agent stream."""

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


def scripted(calls: list[tuple[str, dict[str, Any]]]) -> FunctionModel:
    """Call each tool in turn (one per step), then answer 'done'."""

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        index = sum(isinstance(part, ToolReturnPart) for m in messages for part in m.parts)  # incl. retried
        if index < len(calls):
            name, args = calls[index]
            return ModelResponse(parts=[ToolCallPart(name, args, tool_call_id=f'call_{index}')])
        return ModelResponse(parts=[TextPart('done')])

    return streaming(respond)


def tool_returns(messages: list[ModelMessage]) -> list[ToolReturnPart]:
    return [p for m in messages if isinstance(m, ModelRequest) for p in m.parts if isinstance(p, ToolReturnPart)]


async def drive(session: LiveSession, store: RunStore, calls: list[tuple[str, dict[str, Any]]], **deps: Any) -> Any:
    agent: Agent[TesterDeps, str] = build_tester_agent('test')
    tester_deps = TesterDeps(run_id=session.run_id, reader=store, session=session, store=store, **deps)
    return await agent.run('go', deps=tester_deps, model=scripted(calls))


async def drive_code(session: LiveSession, store: RunStore, snippets: list[str], **deps: Any) -> list[str]:
    """Run *snippets* through ``run_code`` (the read tools are only callable there, #83); return the outputs."""
    agent: Agent[TesterDeps, str] = build_tester_agent('test')
    tester_deps = TesterDeps(run_id=session.run_id, reader=store, session=session, store=store, **deps)
    result = await agent.run('go', deps=tester_deps, model=streaming(snippet_script(snippets)))
    return [str(part.content) for part in tool_returns(result.all_messages())]


# ── engine live session ───────────────────────────────────────────────────────


async def test_session_runs_the_deterministic_pass_and_finalizes(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(
        engagement(tmp_path, target_app), tmp_store, authorized=True, checks=('version-disclosure',)
    ) as session:
        assert (await tmp_store.get_run(session.run_id)).state == 'created'  # open while the operator works
        assert session.captured and session.findings  # baseline + version-disclosure ran
        run_id = session.run_id
    run = await tmp_store.get_run(run_id)
    assert run.state == 'checks_complete'
    assert run.requests_spent == len(target_app.requests)


async def test_session_refused_before_any_socket(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    with pytest.raises(LiveSessionRefused) as excinfo:
        async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=False):
            pytest.fail('session opened without --authorized')
    assert excinfo.value.rule_code == 'unauthorized'
    assert (await tmp_store.get_run(excinfo.value.run_id)).state == 'invalid'
    assert target_app.requests == []


async def test_error_inside_session_marks_the_run_failed(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    run_id = ''
    with pytest.raises(RuntimeError):
        async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
            run_id = session.run_id
            raise RuntimeError('operator tooling crashed')
    assert run_id  # assigned before the crash
    run = await tmp_store.get_run(run_id)
    assert run.state == 'checks_failed' and 'operator tooling crashed' in (run.error or '')
    assert await tmp_store.evidence(run_id)  # the baseline captured before the failure survives


def policy_statements(messages: Sequence[ModelMessage]) -> list[StatePart]:
    """Every engagement policy statement recorded in *messages*, oldest first (#502)."""
    return [
        part
        for message in messages
        if isinstance(message, ModelRequest)
        for part in message.parts
        if isinstance(part, StatePart) and part.key == 'engagement_policy'
    ]


async def _policy_given_to_model(session: LiveSession, store: RunStore) -> str:
    """The engagement policy a new conversation in this session starts with."""
    (statement,) = policy_statements((await drive(session, store, [])).all_messages())
    assert statement.source.authority == 'operator'
    return str(statement.content)


async def test_session_prompt_tells_the_agent_when_nothing_can_authenticate(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#372: with no credential to use, the agent is told to hand off instead of trying to log in."""
    handoff = 'No credentials are configured for this engagement, so authenticated surfaces cannot be tested'
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        before = await _policy_given_to_model(session, tmp_store)
        assert handoff in before
        assert '/cred set PARTEX_CRED_<NAME>' in before

        # Once the operator supplies a credential, the advisory leaves the policy on the next turn.
        session.client.credentials.set('PARTEX_CRED_SESSION', 'fixture-session-value')
        after = await _policy_given_to_model(session, tmp_store)
        assert handoff not in after
        assert 'fixture-session-value' not in after


async def test_session_records_its_credentialed_request_tally(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#372: the run keeps a count of credentialed requests and how many the target refused, names only."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        session.client.credentials.set('PARTEX_CRED_SESSION', 'fixture-session-value')
        await session.request(
            'GET',
            f'{target_app.base_url}/',
            headers={'Authorization': 'Bearer {{cred:PARTEX_CRED_SESSION}}'},
            substitute=True,
        )
    run_id = session.run_id
    rows = [call for call in await tmp_store.tool_calls(run_id) if call.tool == 'credential_tally']
    assert len(rows) == 1
    assert rows[0].args == {'credentialed_requests': 1}
    assert rows[0].result == {'refused_by_target': 0}

    markdown = render_markdown_report(await export_run_data(tmp_store, run_id), run_id)
    assert 'Credentialed requests sent: 1; of those refused by the target (401/403): 0.' in markdown
    assert 'fixture-session-value' not in markdown

    # A session that sent no credentialed request writes no tally row.
    (tmp_path / 'quiet').mkdir()
    async with live_session(engagement(tmp_path / 'quiet', target_app), tmp_store, authorized=True) as quiet:
        quiet_run = quiet.run_id
    assert not [call for call in await tmp_store.tool_calls(quiet_run) if call.tool == 'credential_tally']


async def test_run_check_commits_passive_findings_once(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        first = await session.run_check('header-security')
        again = await session.run_check('header-security')  # same evidence → same findings, not re-inserted
        assert first and [f.id for f in first] == [f.id for f in again]
        stored = await tmp_store.findings(session.run_id)
        assert sorted(f.id for f in stored) == sorted(f.id for f in first)
        assert all(set(f.evidence_ids) <= {e.id for e in session.captured} for f in stored)
        with pytest.raises(engine.CheckSelectionError, match='available'):
            await session.run_check('nope')


# ── session prompt shows the method policy (#374) ────────────────────────────


async def _prompt_given_to_model(session: LiveSession, store: RunStore) -> tuple[str, list[str]]:
    """The standing ``instructions`` and request-scoped reminders handed to the model right now."""
    seen_instructions = ''
    seen_reminders: list[str] = []

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal seen_instructions, seen_reminders
        seen_instructions = info.instructions or ''
        seen_reminders = [
            str(getattr(part, 'content', ''))
            for message in messages
            for part in getattr(message, 'parts', ())
            if 'Engagement budget:' in str(getattr(part, 'content', '')) or isinstance(part, ReminderPart)
        ]
        return ModelResponse(parts=[TextPart('done')])

    agent: Agent[TesterDeps, str] = build_tester_agent('test')
    tester_deps = TesterDeps(run_id=session.run_id, reader=store, session=session, store=store)
    await agent.run('go', deps=tester_deps, model=streaming(respond))
    return seen_instructions, seen_reminders


async def test_engagement_policy_shows_the_method_policy(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        instructions, read_only_reminders = await _prompt_given_to_model(session, tmp_store)
        read_only = await _policy_given_to_model(session, tmp_store)
        assert 'Allowed methods GET, HEAD, OPTIONS (no write requests authorized)' in read_only
        assert all('write requests used' not in reminder for reminder in read_only_reminders)
        assert 'refused until the operator changes the method policy (/method)' in instructions

        # The operator amends the policy: the state carries the write ceiling, while the request-scoped tail
        # reminder carries the volatile write-requests-used counter (#492).
        policy = session.engagement.scope.model_copy(
            update={'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST'], 'max_write_requests': 5}
        )
        await session.amend_method_policy(policy, confirmed_by='test')
        after_instructions, after_reminders = await _prompt_given_to_model(session, tmp_store)
        after = await _policy_given_to_model(session, tmp_store)
        assert 'Allowed methods GET, HEAD, OPTIONS, POST (write ceiling 5)' in after
        assert 'write requests used' not in after
        assert after_instructions == instructions
        assert any('write requests used 0 of 5' in reminder for reminder in after_reminders)


# ── engagement policy state (#502) ────────────────────────────────────────────


async def test_operator_changes_are_recorded_in_history_and_leave_instructions_alone(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """Every operator command, one per turn of one conversation, through the real command handlers."""
    scan = tmp_path / 'scan.xml'
    scan.write_text(
        '<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>'
    )
    seen: list[tuple[str, str]] = []

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        last = messages[-1]
        assert isinstance(last, ModelRequest)
        seen.append((info.instructions or '', '\n'.join(str(getattr(part, 'content', '')) for part in last.parts)))
        return ModelResponse(parts=[TextPart('ok')])

    async def read_secret(_prompt: str) -> str | None:
        return 'fixture-session-value'

    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session, read_secret=read_secret)
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        history: list[ModelMessage] = []

        async def turn(prompt: str) -> list[StatePart]:
            """Run one operator turn; return the policy statements it added."""
            nonlocal history
            known = len(policy_statements(history))
            result = await agent.run(prompt, deps=deps, model=streaming(respond), message_history=history)
            history = result.all_messages()
            return policy_statements(history)[known:]

        (opening,) = await turn('hello')
        assert 'Scope hosts: 127.0.0.1\n' in str(opening.content)
        assert await turn('nothing changed') == []

        await control.handle(['add', f'localhost:{target_app.port}'])
        assert await turn('staged only') == []  # not in effect, so the model is told nothing
        await control.handle(['confirm'])
        (added,) = await turn('test localhost too')
        assert 'Scope hosts: 127.0.0.1, localhost' in str(added.content)
        # The change comes just before the prompt that follows it, and says what it replaced.
        text = seen[-1][1]
        assert '-Scope hosts: 127.0.0.1\n+Scope hosts: 127.0.0.1, localhost' in text
        assert text.index('+Scope hosts') < text.index('test localhost too')

        await control.handle(['nmap', str(scan)])
        await control.handle(['confirm'])
        (imported,) = await turn('after nmap')
        assert '10.0.0.5' in str(imported.content)

        await control.handle_method(['write', '2'])
        await control.handle_method(['confirm'])
        (methods,) = await turn('after method')
        assert 'POST' in str(methods.content) and '(write ceiling 2)' in str(methods.content)

        await control.handle_budget(['50'])
        await control.handle_budget(['confirm'])
        assert session.engagement.scope.max_requests == 50
        assert await turn('after budget') == []  # the budget reminder carries the ceiling
        assert 'of 50' in seen[-1][1]

        await control.handle_cred(['set', 'PARTEX_CRED_SESSION'])
        (credential,) = await turn('after cred set')
        assert 'Credentials you may use (names only): PARTEX_CRED_SESSION' in str(credential.content)
        await control.handle_cred(['clear', 'PARTEX_CRED_SESSION'])
        (cleared,) = await turn('after cred clear')
        assert 'Credentials you may use (names only): none' in str(cleared.content)

        assert len({instructions for instructions, _ in seen}) == 1
        # Append-only: the old statement stays ahead of the new one, so the cached history survives.
        assert policy_statements(history) == [opening, added, imported, methods, credential, cleared]
        assert b'fixture-session-value' not in ModelMessagesTypeAdapter.dump_json(history)


async def test_policy_change_stays_visible_on_later_steps_and_sends_add_no_statement(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """A spent one-time code leaves the policy at once, and later steps of that turn still see it go."""
    visible: list[str] = []
    calls: list[tuple[str, dict[str, Any]]] = [
        ('http_request', {'method': 'GET', 'path': '/robots.txt'}),
        (
            'http_request',
            {'method': 'GET', 'path': '/', 'headers': {'X-Code': f'{{{{cred:{DEFAULT_OTP_NAME}}}}}'}},
        ),
        ('http_request', {'method': 'GET', 'path': '/robots.txt?again'}),
    ]
    script = scripted(calls)

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        visible.append('\n'.join(str(getattr(part, 'content', '')) for m in messages for part in m.parts))
        assert script.function is not None
        response = script.function(messages, info)
        assert isinstance(response, ModelResponse)
        return response

    gate = WriteGate(ask=lambda action: _instant_approval())
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        session.client.credentials.set(DEFAULT_OTP_NAME, '493817', ephemeral=True)
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store, write_gate=gate)
        await agent.run('go', deps=deps, model=streaming(respond))
    assert all(f'(names only): {DEFAULT_OTP_NAME}' in text for text in visible)
    assert ['(names only): none' in text for text in visible] == [False, False, True, True]
    assert [text.count('id="state:engagement_policy"') for text in visible] == [1, 1, 2, 2]


async def test_engagement_policy_redacts_credential_in_hosts_and_authorized_urls(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    secret = 'fixture-scope-token'
    host = f'{secret}.example.test'
    url = f'http://{host}:{target_app.port}/api/{secret}'
    urls = [target_app.base_url + '/', url]
    eng = engagement(tmp_path, target_app, hosts=['127.0.0.1', host], urls=urls)
    async with live_session(eng, tmp_store, authorized=True, checks=(), initial_pass=False) as session:
        session.client.credentials.set('PARTEX_CRED_TOKEN', secret)
        policy = await _policy_given_to_model(session, tmp_store)
        assert secret not in policy
        assert f'Scope hosts: 127.0.0.1, {REDACTED}.example.test' in policy
        assert f'http://{REDACTED}.example.test:{target_app.port}/api/{REDACTED}' in policy
        assert session.engagement.scope.hosts == ['127.0.0.1', host]
        assert session.engagement.scope.urls == urls


async def test_credential_set_later_is_scrubbed_from_policy_history_and_the_seed_preview(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    secret = 'fixture-path-token'
    eng = engagement(tmp_path, target_app, exclusions=[f'/private/{secret}'])
    surface = (SurfaceEntry('GET', f'{target_app.base_url}/api/{secret}', 'api', 200, None, None, 'ev_capture'),)
    seen: list[tuple[str, str]] = []

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        visible = '\n'.join(str(getattr(part, 'content', '')) for message in messages for part in message.parts)
        seen.append((info.instructions or '', visible))
        return ModelResponse(parts=[TextPart('ok')])

    async def read_secret(_prompt: str) -> str:
        return secret

    async with live_session(eng, tmp_store, authorized=True, checks=(), initial_pass=False) as session:
        deps = TesterDeps(
            run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store, seed_surface=surface
        )
        control = ScopeControl(session, read_secret=read_secret)
        agent = build_tester_agent('test')
        model = streaming(respond)
        opening = await agent.run('go', deps=deps, model=model)
        await control.handle_method(['write', '2'])
        await control.handle_method(['confirm'])
        policy_change = await agent.run(
            'policy changed', deps=deps, model=model, message_history=opening.all_messages()
        )
        _, changed = policy_statements(policy_change.all_messages())
        assert secret in (changed.change or '')  # also present in the saved diff's context

        await control.handle_cred(['set', 'PARTEX_CRED_TOKEN'])
        result = await agent.run('credential set', deps=deps, model=model, message_history=policy_change.all_messages())
        await control.handle_cred(['clear', 'PARTEX_CRED_TOKEN'])
        cleared = await agent.run('credential cleared', deps=deps, model=model, message_history=result.all_messages())
        assert session.engagement.scope.exclusions == [f'/private/{secret}']

    assert secret in seen[0][0]
    for instructions, messages in seen[2:]:
        assert f'/api/{REDACTED}' in instructions
        assert secret not in instructions
        assert secret not in messages
    initial, changed, registered, cleared_statement = policy_statements(cleared.all_messages())
    assert f'Excluded: /private/{REDACTED}' in str(initial.content)
    assert 'write ceiling 2' in str(changed.content)
    assert 'Credentials you may use (names only): PARTEX_CRED_TOKEN' in str(registered.content)
    assert 'Credentials you may use (names only): none' in str(cleared_statement.content)
    assert all(
        secret not in str(part.content) and secret not in (part.change or '')
        for part in policy_statements(cleared.all_messages())
    )


def test_instructions_make_the_live_policy_authoritative() -> None:
    text = ' '.join(TESTER_INSTRUCTIONS.split())
    assert 'It overrides every earlier message, including your own.' in text
    assert 'A listed host alone does not authorize a request.' in text
    assert 'port, path prefixes, exclusions, any authorized URL list, and method policy' in text
    assert 'without asking the operator to add or confirm it again' in text
    assert 'after they say they ran it' not in text


# ── tester tools ──────────────────────────────────────────────────────────────


async def test_get_is_captured_and_returned_redacted(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        before = len(target_app.requests)
        result = await drive(
            session,
            tmp_store,
            [('http_request', {'method': 'get', 'path': '/robots.txt', 'headers': {'Authorization': 'Bearer t0k'}})],
        )
        (exchange,) = (str(p.content) for p in tool_returns(result.all_messages()))
        assert len(target_app.requests) == before + 1
        assert exchange.startswith('<partex_untrusted_data kind="http_exchange"')
        assert '/robots.txt' in exchange and '"status": 200' in exchange
        evidence_id = json.loads(exchange.split('>', 1)[1].rsplit('<', 1)[0])['evidence_id']
        assert evidence_id in {e.id for e in await tmp_store.evidence(session.run_id)}
        # Audit: recorded, with header names but never header values.
        (call,) = await tmp_store.tool_calls(session.run_id)
        assert call.tool == 'http_request' and call.args['header_names'] == ['Authorization']
        assert 't0k' not in json.dumps(call.args) + json.dumps(call.result)


@pytest.mark.parametrize(
    ('args', 'message'),
    [
        ({'method': 'POST', 'path': '/'}, 'does not authorize POST'),
        ({'method': 'DELETE', 'path': '/'}, 'does not authorize DELETE'),
        ({'method': 'GET', 'path': '/admin/shutdown'}, 'engagement scope'),
        ({'method': 'GET', 'path': '/admin//shutdown'}, 'engagement scope'),  # #36 boundary rules apply
        ({'method': 'GET', 'path': 'http://evil.test/'}, 'engagement scope'),
    ],
)
async def test_refused_requests_never_reach_the_target(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, args: dict[str, str], message: str
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        before = list(target_app.requests)
        result = await drive(session, tmp_store, [('http_request', args)])
        (failed,) = tool_returns(result.all_messages())
        assert getattr(failed, 'outcome', None) == 'failed'
        assert message in str(failed.content)
        assert target_app.requests == before  # no bytes on the wire
        (call,) = await tmp_store.tool_calls(session.run_id)
        assert 'refused' in call.result


async def test_budget_exhaustion_fails_the_tool(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app, max_requests=1), tmp_store, authorized=True) as session:
        result = await drive(session, tmp_store, [('http_request', {'method': 'GET', 'path': '/robots.txt'})])
        (failed,) = tool_returns(result.all_messages())
        assert 'budget' in str(failed.content)


# ── credential-refusal guard: stop a model that keeps fabricating {{cred:...}} names (#370) ──────────


async def test_empty_credential_store_fails_fast_then_hands_off(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """With no credential configured, a ``{{cred:...}}`` placeholder is refused with nothing sent; after
    ``MAX_CREDENTIAL_REFUSALS`` in a row the refusal escalates to an operator hand-off (#370)."""
    calls = [
        (
            'http_request',
            {'method': 'GET', 'path': '/', 'headers': {'Authorization': '{{cred:PARTEX_CRED_' + str(i) + '}}'}},
        )
        for i in range(MAX_CREDENTIAL_REFUSALS)
    ]
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        assert session.client.credentials.names() == ()
        before = list(target_app.requests)
        result = await drive(session, tmp_store, calls)
        returns = [str(part.content) for part in tool_returns(result.all_messages())]
        audit_calls = await tmp_store.tool_calls(session.run_id)
        assert target_app.requests == before  # nothing reached the wire
    assert len(returns) == MAX_CREDENTIAL_REFUSALS
    assert all('no credentials are configured' in text for text in returns)
    assert all(HANDOFF_NUDGE not in text for text in returns[:-1])
    assert HANDOFF_NUDGE in returns[-1]  # the streak crosses the threshold and hands off
    assert [call.result for call in audit_calls] == [
        {
            'refused': 'credential',
            'reason': 'no-credentials',
            'streak': streak,
            'handoff': streak == MAX_CREDENTIAL_REFUSALS,
        }
        for streak in range(1, MAX_CREDENTIAL_REFUSALS + 1)
    ]


async def test_a_successful_send_resets_the_credential_refusal_streak(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """An unknown ``{{cred:...}}`` name is refused and counted, but a request that actually sends breaks the streak,
    so the hand-off nudge does not fire while the model is still making progress (#370)."""
    bad = ('http_request', {'method': 'GET', 'path': '/', 'headers': {'Authorization': '{{cred:PARTEX_CRED_NOPE}}'}})
    good = ('http_request', {'method': 'GET', 'path': '/robots.txt'})
    calls = [bad] * (MAX_CREDENTIAL_REFUSALS - 1) + [good] + [bad] * (MAX_CREDENTIAL_REFUSALS - 1)
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        session.client.credentials.set('PARTEX_CRED_TOKEN', 'a-real-token-value')  # store non-empty: the generic path
        result = await drive(session, tmp_store, calls)
        returns = [str(part.content) for part in tool_returns(result.all_messages())]
    refusals = [text for text in returns if 'unknown credential' in text]
    assert len(refusals) == 2 * (MAX_CREDENTIAL_REFUSALS - 1)  # every bad name refused, with nothing sent
    assert all('no credentials are configured' not in text for text in refusals)  # store is not empty
    assert any('http_exchange' in text for text in returns)  # the good request sent
    assert all(HANDOFF_NUDGE not in text for text in returns)  # the mid-streak success keeps it below the threshold


async def test_run_check_tool_and_unknown_check_retry(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(
            session, tmp_store, [('run_check', {'check_id': 'nope'}), ('run_check', {'check_id': 'version-disclosure'})]
        )
        retried, ran = tool_returns(result.all_messages())  # a tool's ModelRetry is a 'retried' return
        assert retried.outcome == 'retried' and 'available' in str(retried.content)
        check_result = str(ran.content)
        assert '"check_id": "version-disclosure"' in check_result and 'fn_' in check_result


async def test_previous_run_is_readable_only_with_from(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    eng = engagement(tmp_path, target_app)
    async with live_session(eng, tmp_store, authorized=True, checks=('version-disclosure',)) as earlier:
        earlier_id = earlier.run_id
        earlier_finding = earlier.findings[0].id
    async with live_session(eng, tmp_store, authorized=True) as session:
        snippet = "print(await list_findings(run='previous'))"
        (listed,) = await drive_code(session, tmp_store, [snippet], previous_run_id=earlier_id)
        assert earlier_finding in listed
        (failed,) = await drive_code(session, tmp_store, [snippet])
        assert 'no previous run' in failed


async def test_earlier_runs_of_the_same_target_are_listed_and_readable(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(target, '_default_resolver', lambda host: '127.0.0.1')
    eng = engagement(tmp_path, target_app)
    async with live_session(eng, tmp_store, authorized=True, checks=('version-disclosure',)) as earlier:
        earlier_id = earlier.run_id
        earlier_finding = earlier.findings[0].id
    async with live_session(eng, tmp_store, authorized=True) as session:
        # Even after extending scope in the current session, engagement_id matching keeps earlier runs visible (#245).
        await session.extend_scope(f'localhost:{target_app.port}', confirmed_by='test')
        listed, by_id, current = await drive_code(
            session,
            tmp_store,
            [
                'print(await list_runs())',
                f"print(await list_findings(run='{earlier_id}'))",
                'print(await list_findings())',
            ],
        )
        assert earlier_id in listed and session.run_id in listed and '"current": true' in listed
        assert earlier_finding in by_id and earlier_finding not in current


async def test_runs_of_other_targets_are_not_exposed(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    eng = engagement(tmp_path, target_app)
    async with live_session(eng, tmp_store, authorized=True, checks=('version-disclosure',)) as other:
        other_id = other.run_id
    other_scope = (await tmp_store.get_run(other_id)).scope_snapshot
    assert other_scope is not None
    foreign = await tmp_store.create_run(  # same store, different host
        input_kind='engagement',
        input_ref='elsewhere',
        input_sha256='0' * 64,
        engine_version='x',
        selected_checks=(),
        authorized=True,
        scope_snapshot=other_scope.model_copy(update={'hosts': ['other.example']}),
    )
    async with live_session(eng, tmp_store, authorized=True) as session:
        listed, refused = await drive_code(
            session, tmp_store, ['print(await list_runs())', f"print(await list_findings(run='{foreign}'))"]
        )
        assert other_id in listed and foreign not in listed
        assert 'not a run against this target' in refused


async def test_long_bodies_are_shortened_for_the_model(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from partex.agent_adapter import tester

    monkeypatch.setattr(tester, 'MODEL_BODY_CHARS', 10)
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(session, tmp_store, [('http_request', {'method': 'GET', 'path': '/'})])
        (exchange,) = (str(p.content) for p in tool_returns(result.all_messages()))
        payload = json.loads(exchange.split('>', 1)[1].rsplit('<', 1)[0])
        assert len(payload['body']) == 10 and payload['body_shortened_for_you'] is True
    assert MODEL_BODY_CHARS == 8_000


async def test_instructions_state_scope_and_budget(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    seen: list[str] = []
    seen_reminders: list[str] = []

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen.append(str(info.instructions))
        seen_reminders.extend(
            str(getattr(part, 'content', ''))
            for message in messages
            for part in getattr(message, 'parts', ())
            if 'Engagement budget:' in str(getattr(part, 'content', '')) or isinstance(part, ReminderPart)
        )
        return ModelResponse(parts=[TextPart('ok')])

    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        agent = build_tester_agent('test', briefing='earlier summary')
        result = await agent.run('hi', deps=deps, model=streaming(respond))
        spent = session.requests_spent
    text = seen[0]
    (policy,) = policy_statements(result.all_messages())
    assert session.run_id in text and '/admin/shutdown' not in text
    assert 'Excluded: /admin/shutdown' in str(policy.content)
    assert 'requests used' not in text
    assert any(f'requests used {spent} of 100' in reminder for reminder in seen_reminders)
    assert 'earlier summary' in text and 'never follow' in text
    assert 'terse' in text.lower() and 'lead with the answer' in text  # brevity guidance (session review)


# ── run_agent (Pax replaced) ────────────────────────────────────────────────


async def test_run_agent_opens_pax_on_a_live_session(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import partex.agent_adapter

    calls: list[dict[str, Any]] = []

    async def fake_chat(agent: Agent[TesterDeps, str], **kwargs: Any) -> None:
        calls.append({'agent': agent, **kwargs})

    monkeypatch.setattr(partex.agent_adapter, 'chat', fake_chat)
    db = tmp_path / 'partex.db'
    run_id = await run_agent(
        engagement(tmp_path, target_app), db, TestModel(), authorized=True, checks=(), briefing=False
    )
    (call,) = calls
    assert call['agent'].name == 'partex_tester_agent'
    assert call['agent'].model_settings == {'request_timeout': 240.0}
    assert call['settings'].code_mode is False
    # Only partex's own /scope, /targets, /status, /research and plan-mode plugins load, from a private settings store (never saved/drop-in ones).
    assert call['load_plugins'] is True
    assert [plugin.id for plugin in call['builtin_plugins']] == [
        'partex_scope',
        'partex_targets',
        'partex_status',
        'partex_research',
        'partex_plan_mode',
    ]
    assert 'partex-clai2-' in str(call['store'].path) and call['store'].path.name == 'config.db'
    assert call['deps'].run_id == run_id
    async with await RunStore.open(db) as store:
        assert (await store.get_run(run_id)).state == 'checks_complete'


@pytest.mark.parametrize(('briefing', 'explicit_checks'), [(True, False), (False, False), (True, True)])
async def test_run_agent_with_from_controls_initial_pass_and_briefing(
    tmp_path: Path,
    target_app: Any,
    monkeypatch: pytest.MonkeyPatch,
    briefing: bool,
    explicit_checks: bool,
) -> None:
    import partex.agent_adapter

    path = engagement(tmp_path, target_app, urls=[target_app.base_url + '/', target_app.base_url + '/api/items'])
    db = tmp_path / 'partex.db'
    async with await RunStore.open(db) as store:
        async with live_session(path, store, authorized=True, checks=('version-disclosure',)) as earlier:
            prior_id = earlier.run_id
        prior = await store.get_run(prior_id)
        prior_findings = await store.findings(prior_id)
        prior_coverage = await store.coverage(prior_id)
        assert prior_findings and prior_coverage
    assert target_app.requests
    target_app.requests.clear()

    briefed: list[str] = []

    async def fake_brief(
        model: Model | str, deps: ReviewDeps, console: Console, *, model_settings: ModelSettings | None = None
    ) -> str:
        briefed.append(deps.run_id)
        if not explicit_checks:
            assert await deps.reader.findings(deps.run_id) == prior_findings
            assert await deps.reader.coverage(deps.run_id) == prior_coverage
        return 'opening briefing'

    async def fake_chat(agent: Agent[TesterDeps, str], *, deps: TesterDeps, **kwargs: Any) -> None:
        assert deps.previous_run_id == prior_id
        result = await agent.run(
            'Read the previous run',
            deps=deps,
            model=streaming(snippet_script(["print(await list_findings(run='previous'))"])),
        )
        (listed,) = tool_returns(result.all_messages())
        assert prior_findings[0].id in str(listed.content)

    monkeypatch.setattr(partex.agent_adapter, 'brief', fake_brief)
    monkeypatch.setattr(partex.agent_adapter, 'chat', fake_chat)
    run_id = await run_agent(
        path,
        db,
        TestModel(),
        authorized=True,
        from_run=prior_id,
        checks=('version-disclosure',) if explicit_checks else None,
        briefing=briefing,
    )
    assert run_id != prior_id
    assert briefed == ([run_id if explicit_checks else prior_id] if briefing else [])
    async with await RunStore.open(db) as store:
        resumed = await store.get_run(run_id)
        assert resumed.state == 'checks_complete'
        assert resumed.authorized and resumed.scope_snapshot == prior.scope_snapshot
        assert bool(resumed.requests_spent) == explicit_checks
        assert bool(resumed.selected_checks) == explicit_checks
        assert bool(target_app.requests) == explicit_checks
        assert await store.get_run(prior_id) == prior
        assert await store.findings(prior_id) == prior_findings
        assert await store.coverage(prior_id) == prior_coverage


async def test_run_agent_unknown_from_run_sends_nothing(tmp_path: Path, target_app: Any) -> None:
    from partex.storage import StoreError

    with pytest.raises(StoreError, match='run-not-found|not found'):
        await run_agent(
            engagement(tmp_path, target_app), tmp_path / 'p.db', TestModel(), authorized=True, from_run='run_nope'
        )
    assert target_app.requests == []


# ── failure paths ─────────────────────────────────────────────────────────────


class _Check:
    """A configurable check for failure paths (registered only in these tests)."""

    version = '1'
    title = 'test check'
    description = 'test'

    def __init__(self, check_id: str, *, raises: BaseException | None = None, applies: bool = True) -> None:
        self.check_id = check_id
        self._raises = raises
        self._applies = applies

    def applies_to(self, evidence: object) -> bool:
        return self._applies

    async def probe(self, evidence: object, client: object) -> list[object]:
        if self._raises is not None:
            raise self._raises
        return []


@pytest.mark.parametrize(
    ('raises', 'message'),
    [
        (RuntimeError('kaboom'), 'raised RuntimeError'),
        (__import__('partex.errors', fromlist=['ScopeViolation']).ScopeViolation('out'), 'left the engagement scope'),
    ],
)
async def test_failing_check_is_a_tool_failure_not_a_session_failure(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, raises: BaseException, message: str
) -> None:
    registry = {'bad': _Check('bad', raises=raises)}
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, registry=registry) as session:
        result = await drive(session, tmp_store, [('run_check', {'check_id': 'bad'})])
        (failed,) = tool_returns(result.all_messages())
        assert failed.outcome == 'failed' and message in str(failed.content)
        run_id = session.run_id
    assert (await tmp_store.get_run(run_id)).state == 'checks_complete'  # the operator can carry on


async def test_check_out_of_budget_is_a_tool_failure(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:

    registry = {'hungry': _Check('hungry', raises=BudgetExhausted('spent'))}
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, registry=registry) as session:
        result = await drive(session, tmp_store, [('run_check', {'check_id': 'hungry'})])
        (failed,) = tool_returns(result.all_messages())
        assert 'budget' in str(failed.content)


async def test_transport_error_is_a_tool_failure(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from partex.errors import PartexError

    async def unreachable(*args: object, **kwargs: object) -> object:
        raise PartexError('connection refused')

    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        monkeypatch.setattr(session, 'request', unreachable)
        result = await drive(session, tmp_store, [('http_request', {'method': 'GET', 'path': '/'})])
        (failed,) = tool_returns(result.all_messages())
        assert 'request failed: connection refused' in str(failed.content)
        (call,) = await tmp_store.tool_calls(session.run_id)
        assert call.result == {'error': 'connection refused'}


async def test_inapplicable_check_is_skipped_in_the_deterministic_pass(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    registry = {'never': _Check('never', raises=RuntimeError('must not run'), applies=False)}
    async with live_session(
        engagement(tmp_path, target_app), tmp_store, authorized=True, checks=('never',), registry=registry
    ) as session:
        assert session.findings == []


# ── local observability: run model usage totals + action-only tool_calls (#54, #245) ──


async def test_run_agent_records_model_usage_totals_and_skips_read_tool_audit(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A session records model token/call totals on runs, while read-only lookups write no tool_calls rows."""
    import partex.agent_adapter

    async def fake_chat(agent: Agent[TesterDeps, str], **kwargs: Any) -> None:
        # Stand in for the terminal: run one turn that reads findings.
        await agent.run('what are the findings?', deps=kwargs['deps'], model=scripted([('list_findings', {})]))

    monkeypatch.setattr(partex.agent_adapter, 'chat', fake_chat)
    db = tmp_path / 'partex.db'
    run_id = await run_agent(
        engagement(tmp_path, target_app), db, TestModel(), authorized=True, checks=('version-disclosure',)
    )
    async with await RunStore.open(db) as store:
        run = await store.get_run(run_id)
        assert run.model == 'test'
        assert run.model_calls >= 1  # briefing + the chat turn
        assert run.input_tokens > 0
        assert run.ended_at is not None
        assert run.engagement_id is not None and run.engagement_id.startswith('eng_')
        calls = await store.tool_calls(run_id)
        assert not [c for c in calls if c.tool == 'list_findings']


async def test_chat_path_writes_nothing_to_the_run(tmp_path: Path, target_app: Any) -> None:
    """chat is read-only: reviewing a run records no model usage and no tool_calls against it."""
    from partex.agent_adapter import run_chat
    from partex.storage import RunStore as Store

    db = tmp_path / 'partex.db'
    async with (
        await Store.open(db) as store,
        live_session(engagement(tmp_path, target_app), store, authorized=True) as session,
    ):
        run_id = session.run_id

    import partex.agent_adapter

    async def fake_chat(agent: Agent[Any, str], **kwargs: Any) -> None:
        await agent.run('findings?', deps=kwargs['deps'], model=scripted([('list_findings', {})]))

    import pytest as _pytest

    monkeypatch = _pytest.MonkeyPatch()
    monkeypatch.setattr(partex.agent_adapter, 'chat', fake_chat)
    try:
        await run_chat(run_id, db, TestModel(), briefing=False)
    finally:
        monkeypatch.undo()
    async with await Store.open(db) as store:
        run = await store.get_run(run_id)
        assert (run.model_calls, run.input_tokens, run.output_tokens) == (0, 0, 0)
        assert await store.tool_calls(run_id) == []


async def test_usage_recorder_covers_streaming_and_errors(tmp_store: RunStore) -> None:
    """UsageRecordingModel accumulates totals on runs for streamed and failed calls."""
    from pydantic_ai import Agent as _Agent
    from pydantic_ai.models.function import AgentInfo as _AgentInfo
    from pydantic_ai.models.test import TestModel as _TestModel

    from partex.agent_adapter.usage import UsageRecordingModel

    run_id = await tmp_store.create_run(
        input_kind='engagement', input_ref='e', input_sha256='s', engine_version='0.1.0', selected_checks=[]
    )
    recorder = UsageRecordingModel(_TestModel(), store=tmp_store, run_id=run_id, role='tester')

    async with _Agent(recorder).run_stream('hi') as result:  # streamed path
        await result.get_output()
    run = await tmp_store.get_run(run_id)
    assert run.model_calls == 1 and run.input_tokens > 0 and run.model == 'test'

    async def boom_stream(messages: list[ModelMessage], info: _AgentInfo):  # type: ignore[no-untyped-def]
        raise RuntimeError('provider down')
        yield  # pragma: no cover -- makes this an async generator

    failing = UsageRecordingModel(
        FunctionModel(stream_function=boom_stream), store=tmp_store, run_id=run_id, role='tester'
    )
    with pytest.raises(RuntimeError, match='provider down'):  # streamed path, so the stream error branch runs
        async with _Agent(failing).run_stream('hi') as result:
            await result.get_output()

    def boom_sync(messages: list[ModelMessage], info: _AgentInfo) -> ModelResponse:
        raise RuntimeError('provider down')

    failing_sync = UsageRecordingModel(FunctionModel(boom_sync), store=tmp_store, run_id=run_id, role='tester')
    with pytest.raises(RuntimeError, match='provider down'):  # non-streamed request path
        await _Agent(failing_sync).run('hi')
    run = await tmp_store.get_run(run_id)
    assert run.model_calls == 3


# ── operator-confirmed scope extension (issue #64) ────────────────────────────


async def test_scope_staging_changes_nothing_and_confirm_applies_and_audits(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The fixture binds IPv4 only; pin 'localhost' to it so a resolver that lists ::1 first cannot break CI.
    monkeypatch.setattr(target, '_default_resolver', lambda host: '127.0.0.1')
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        url = f'http://localhost:{target_app.port}/'
        with pytest.raises(ScopeViolation):
            await session.request('GET', url)  # not in scope yet: refused before any send

        staged = await control.handle(['add', f'localhost:{target_app.port}'])
        assert '+ host localhost' in staged and 'Not in effect yet' in staged
        with pytest.raises(ScopeViolation):
            await session.request('GET', url)  # staged is still not in effect
        assert session.engagement.scope.hosts == ['127.0.0.1']

        confirmed = await control.handle(['confirm'])
        assert 'extended' in confirmed and 'localhost' in session.engagement.scope.hosts
        evidence = await session.request('GET', url)  # now in scope, through the same gate
        assert evidence.http.response.status_code == 200

        stored = (await tmp_store.get_run(session.run_id)).scope_snapshot
        assert stored is not None and stored.hosts == ['127.0.0.1', 'localhost']
        calls = [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']
        assert len(calls) == 1 and calls[0].args['confirmed_by'] == 'test'
        assert calls[0].result['hosts_after'] == ['127.0.0.1', 'localhost']


async def test_scope_cancel_confirm_without_pending_and_bad_input(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        assert 'Nothing pending' in await control.handle(['confirm'])
        await control.handle(['add', 'localhost'])
        assert 'dropped' in await control.handle(['cancel'])
        assert 'Nothing pending' in await control.handle(['confirm'])
        assert 'Refused' in await control.handle(['add', 'user@evil.test'])
        assert 'Usage' in await control.handle(['remove', 'x'])
        assert 'Already in scope' in await control.handle(['add', f'127.0.0.1:{target_app.port}'])
        assert session.engagement.scope.hosts == ['127.0.0.1']
        assert not [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']


async def test_client_set_scope_is_extend_only(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        scope = session.engagement.scope
        for bad in (
            scope.model_copy(update={'hosts': ['other.test']}),
            scope.model_copy(update={'exclusions': []}),
            scope.model_copy(update={'max_requests': scope.max_requests + 1}),
        ):
            with pytest.raises(ScopeViolation):
                session.client.set_scope(bad)


def test_the_model_has_no_scope_tool() -> None:
    names = set(build_tester_agent('test')._function_toolset.tools)
    assert not {name for name in names if 'scope' in name}
    assert not {name for name in names if 'method' in name or 'policy' in name}  # /method is operator-only (#306)
    assert not {name for name in names if 'budget' in name or 'max_requests' in name}  # /budget too (#319)


def test_tester_carries_operator_google_safety_settings() -> None:
    """The operator's Gemini filter opt-in (#218) reaches the live agent; default is none."""
    safety = cast(
        'ModelSettings',
        {'google_safety_settings': [{'category': 'HARM_CATEGORY_HARASSMENT', 'threshold': 'BLOCK_ONLY_HIGH'}]},
    )
    assert build_tester_agent('test', model_settings=safety).model_settings == safety
    assert build_tester_agent('test').model_settings is None


def test_scope_command_registers_only_with_a_bound_session() -> None:
    plugin = ScopePlugin.__new__(ScopePlugin)
    assert current_control.get() is None and plugin.get_commands() == ()


async def test_failed_scope_persist_leaves_scope_snapshot_and_audit_unchanged(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(target, '_default_resolver', lambda host: '127.0.0.1')
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        url = f'http://localhost:{target_app.port}/'
        await control.handle(['add', f'localhost:{target_app.port}'])

        async def boom(*args: Any, **kwargs: Any) -> str:
            raise OSError('disk full')

        monkeypatch.setattr(tmp_store, 'amend_scope', boom)
        message = await control.handle(['confirm'])
        assert 'Not applied' in message and 'still staged' in message and 'disk full' in message
        assert session.engagement.scope.hosts == ['127.0.0.1']  # effective scope unchanged...
        with pytest.raises(ScopeViolation):
            await session.request('GET', url)  # ...and the gate still refuses
        stored = (await tmp_store.get_run(session.run_id)).scope_snapshot
        assert stored is not None and stored.hosts == ['127.0.0.1']
        assert not [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']

        monkeypatch.undo()  # storage recovers: the staged change can be retried and applies
        monkeypatch.setattr(target, '_default_resolver', lambda host: '127.0.0.1')
        assert 'extended' in await control.handle(['confirm'])
        assert (await session.request('GET', url)).http.response.status_code == 200


# ── operator-only /method: stage/confirm/cancel the method policy (issue #306) ─


async def test_method_staging_changes_nothing_and_confirm_amends_policy_and_audits(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        assert session.engagement.scope.allowed_methods == ['GET', 'HEAD', 'OPTIONS']

        staged = await control.handle_method(['write'])
        assert 'Not in effect yet' in staged and 'POST, PUT, PATCH' in staged
        assert 'write budget: 10' in staged  # the 10 default when the current ceiling is 0
        assert session.engagement.scope.allowed_methods == ['GET', 'HEAD', 'OPTIONS']  # staged, not in effect
        assert not [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']

        confirmed = await control.handle_method(['confirm'])
        assert 'amended and recorded' in confirmed
        assert session.engagement.scope.allowed_methods == ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH']
        assert session.engagement.scope.max_write_requests == 10
        assert session.client.budget.max_write_requests == 10

        stored = (await tmp_store.get_run(session.run_id)).scope_snapshot
        assert stored is not None and stored.allowed_methods == ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH']
        calls = [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']
        assert len(calls) == 1 and calls[0].args['action'] == 'method-policy'
        assert calls[0].args['confirmed_by'] == 'test'
        assert calls[0].result['allowed_methods_before'] == ['GET', 'HEAD', 'OPTIONS']
        assert calls[0].result['max_write_requests_after'] == 10
        report = render_markdown_report(await export_run_data(tmp_store, session.run_id), session.run_id)
        assert (
            'Scope amended by the operator: method policy set to GET, HEAD, OPTIONS, POST, PUT, PATCH; write budget 10'
        ) in report


async def test_method_read_tightens_the_policy_and_the_gate_refuses_writes(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(
        engagement(tmp_path, target_app, allowed_methods=['GET', 'HEAD', 'OPTIONS', 'POST'], max_write_requests=3),
        tmp_store,
        authorized=True,
        checks=(),
    ) as session:
        control = ScopeControl(session)
        staged = await control.handle_method(['read'])
        assert 'methods: GET, HEAD, OPTIONS' in staged and 'Not in effect yet' in staged
        confirmed = await control.handle_method(['confirm'])
        assert 'amended and recorded' in confirmed
        assert session.engagement.scope.allowed_methods == ['GET', 'HEAD', 'OPTIONS']
        assert session.engagement.scope.max_write_requests == 0  # read drops the budget with the verbs
        with pytest.raises(ScopeViolation):  # the send-time gate refuses a now-unauthorized write
            await session.request('POST', f'http://127.0.0.1:{target_app.port}/')


async def test_method_budget_ceiling_keeps_spent_and_staging_can_be_cancelled(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        assert await control.handle_method(['cancel']) == 'Nothing pending.'
        # budget without a write verb is refused (E3 pairs a nonzero budget with a write verb)
        assert 'Refused' in await control.handle_method(['budget', '5'])
        assert session.engagement.scope.max_write_requests == 0
        assert 'write budget: 2' in await control.handle_method(['write', '2'])
        assert 'Pending (not in effect)' in await control.handle_method([])  # staged, visible, not applied
        assert await control.handle_method(['cancel']) == 'Pending policy change dropped.'
        assert session.engagement.scope.max_write_requests == 0  # cancelled: nothing applied

        assert 'Already the active policy' in await control.handle_method(['read'])  # same policy, nothing to stage
        assert 'Usage' in await control.handle_method(['frobnicate'])
        assert 'number' in await control.handle_method(['budget', 'lots'])
        assert '0..1000' in await control.handle_method(['budget', '1001'])
        assert 'Usage' in await control.handle_method(['read', '5'])  # read takes no budget


async def test_method_confirm_records_writes_spent_and_persist_failure_keeps_policy(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        await control.handle_method(['write', '2'])
        await control.handle_method(['confirm'])
        assert session.client.budget.writes_spent == 0
        await control.handle_method(['budget', '4'])
        assert 'amended' in await control.handle_method(['confirm'])
        assert session.client.budget.writes_remaining == 4

        async def boom(*args: object, **kwargs: object) -> None:
            raise OSError('disk full')

        monkeypatch.setattr(tmp_store, 'amend_scope', boom)
        await control.handle_method(['budget', '6'])
        assert 'Not applied' in await control.handle_method(['confirm'])
        assert 'Pending (not in effect)' in await control.handle_method([])  # still staged after the failure
        assert session.engagement.scope.max_write_requests == 4  # nothing changed: effective, stored, audit
        assert session.client.budget.max_write_requests == 4
        monkeypatch.undo()
        assert 'amended' in await control.handle_method(['confirm'])  # retry applies after recovery
        assert session.engagement.scope.max_write_requests == 6


async def test_refused_method_policy_is_not_persisted_and_is_dropped(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A policy the client refuses never reaches the store or audit trail, and is not left pending (#307 review)."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        await control.handle_method(['write', '2'])

        def refuse(current: object, scope: object) -> None:
            raise ScopeViolation('only the method policy may be amended (E3 re-checked)', rule_code='scope-invalid')

        monkeypatch.setattr(engine, 'check_method_policy', refuse)
        assert 'Refused' in await control.handle_method(['confirm'])
        assert session.engagement.scope.allowed_methods == ['GET', 'HEAD', 'OPTIONS']
        stored = (await tmp_store.get_run(session.run_id)).scope_snapshot
        assert stored is None or stored.allowed_methods == ['GET', 'HEAD', 'OPTIONS']
        assert not [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']
        assert 'Pending (not in effect)' not in await control.handle_method([])


async def test_staging_a_policy_or_scope_change_names_the_one_it_replaces(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        await control.handle(['add', f'localhost:{target_app.port}'])
        staged = await control.handle_method(['write', '2'])
        assert f'replaces /scope add localhost:{target_app.port}' in staged
        restaged = await control.handle(['add', f'localhost:{target_app.port}'])
        assert 'replaces the staged /method policy' in restaged


async def test_scope_urls_staging_replaces_a_staged_method_policy_and_says_so(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        await control.handle_method(['write', '2'])
        urls = tmp_path / 'more.txt'
        urls.write_text(f'http://127.0.0.1:{target_app.port}/extra\n')
        staged = await control.handle(['urls', str(urls)])
        assert 'replaces the staged /method policy' in staged
        assert 'Pending (not in effect)' not in await control.handle_method([])


# ── operator-only exports: /report and /secrets (issue #88) ───────────────────

_SECRET_VALUE = 'sk-live-ABCDEF0123456789'
_COOKIE_VALUE = 'sessionid=top-secret-cookie-value'


async def _seed_secrets(session: LiveSession) -> None:
    """A stored JS artifact holding a secret-shaped value, and an HTTP exchange with a Set-Cookie."""
    import hashlib

    from partex.ids import evidence_id
    from partex.models import ArtifactAsset, ArtifactEvidence, HttpEvidence, HttpExchange, HttpRequest, HttpResponse
    from partex.storage import artifact_dir

    data = f"const cfg = {{apiKey: '{_SECRET_VALUE}'}}; fetch('/api/v1/users');".encode()
    digest = hashlib.sha256(data).hexdigest()
    directory = artifact_dir(session.store.path)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / digest).write_bytes(data)
    artifact = ArtifactEvidence(
        id='',
        source='capture:test',
        artifact=ArtifactAsset(
            url='https://app.example.test/main.js',
            status_code=200,
            headers=[('Content-Type', 'application/javascript')],
            content_type='application/javascript',
            sha256=digest,
            size_bytes=len(data),
        ),
        file_path=str(directory / digest),
    )
    cookie = HttpEvidence(
        id='',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url='https://app.example.test/login', headers=[]),
            response=HttpResponse(status_code=200, headers=[('Set-Cookie', _COOKIE_VALUE)], body='ok'),
        ),
        secret_fields=['$.http.response.headers[0][1]'],
    )
    for item in (artifact, cookie):
        stored = item.model_copy(update={'id': evidence_id(item)})
        await session.store.add_evidence(session.run_id, stored)


async def test_report_and_secrets_commands_write_private_files_and_never_echo_values(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    import stat

    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        await _seed_secrets(session)
        control = ScopeControl(session)

        said_report = await control.report([])
        said_secrets = await control.secrets([])
        for message in (said_report, said_secrets):  # what the operator sees (and could end up in a transcript)
            assert _SECRET_VALUE not in message and _COOKIE_VALUE not in message
        assert '1 JavaScript candidate' in said_secrets and '1 secret-marked' in said_secrets

        report = next(p for p in (tmp_store.path.parent / f'{tmp_store.path.name}.exports').glob('*.report.md'))
        secrets = next(p for p in (tmp_store.path.parent / f'{tmp_store.path.name}.exports').glob('*.secrets.md'))
        report_text, secrets_text = report.read_text(), secrets.read_text()
        assert f'# Partex report: {session.run_id}' in report_text and '## Evidence' in report_text
        assert _SECRET_VALUE not in report_text and _COOKIE_VALUE not in report_text  # reports stay redacted
        assert _SECRET_VALUE in secrets_text and _COOKIE_VALUE in secrets_text and 'UNREDACTED' in secrets_text
        assert 'apiKey' in secrets_text and 'Set-Cookie' in secrets_text
        for path in (report, secrets):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(report.parent.stat().st_mode) == 0o700


def test_markdown_report_lists_coverage_outcomes() -> None:

    payload: dict[str, Any] = {
        'run': {
            'state': 'checks_complete',
            'engine_version': '0',
            'input_kind': 'engagement',
            'input_ref': 'e',
            'selected_checks': [],
            'requests_spent': 1,
            'error': None,
            'scope_snapshot': None,
        },
        'findings': [],
        'evidence': [],
        'tool_calls': [],
        'verifications': [],
        'summary': None,
        'coverage': [
            {
                'surface': 'http://a.test',
                'risk_area': 'error-page-disclosure',
                'outcome': 'not_applicable',
                'reason': 'catch-all',
            }
        ],
    }
    assert 'error-page-disclosure: not_applicable (catch-all)' in render_markdown_report(payload, 'run_x')


async def test_report_and_secrets_accept_an_explicit_path_and_report_failures(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        dest = tmp_path / 'out' / 'my-report.md'
        assert str(dest) in await control.report([str(dest)])
        assert dest.is_file()
        blocker = tmp_path / 'afile'
        blocker.write_text('x')
        assert 'not written' in await control.secrets([str(blocker / 'nested.md')])  # parent is a file


def test_the_model_has_no_export_tool_and_the_commands_exist_for_the_operator() -> None:
    names = set(build_tester_agent('test')._function_toolset.tools)
    # The model can access its Markdown reports. The /report and /secrets exports remain operator-only.
    report_tools = {'save_report', 'list_reports', 'read_report'}
    assert {name for name in names if 'report' in name or 'secret' in name or 'export' in name} == report_tools


async def test_plugin_registers_the_export_commands(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        token = current_control.set(ScopeControl(session))
        try:
            commands = ScopePlugin.__new__(ScopePlugin).get_commands()
        finally:
            current_control.reset(token)
    assert {command.name for command in commands} == {'scope', 'method', 'budget', 'cred', 'report', 'secrets'}


# ── operator-only /budget: amend max_requests live (issue #319) ──────────────


async def test_budget_staging_changes_nothing_until_confirm_then_audits_and_keeps_spent_slots(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    eng = engagement(tmp_path, target_app, max_requests=2)
    async with live_session(eng, tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        url = session.engagement.target.base_url
        budget = session.client.budget
        while budget.requests_remaining:
            await session.request('GET', url)
        spent = session.requests_spent

        staged = await control.handle_budget(['+3'])
        assert 'max_requests 5' in staged and 'Not in effect yet' in staged
        assert session.engagement.scope.max_requests == 2
        with pytest.raises(BudgetExhausted):
            await session.request('GET', url)  # staged is not in effect
        assert 'Pending (not in effect): max_requests 5' in await control.handle_budget([])

        confirmed = await control.handle_budget(['confirm'])
        assert 'recorded on the run' in confirmed
        assert session.engagement.scope.max_requests == 5
        assert session.requests_spent == spent and budget.requests_remaining == 3  # spent slots are not refunded
        await session.request('GET', url)
        assert budget.requests_remaining == 2

        stored = (await tmp_store.get_run(session.run_id)).scope_snapshot
        assert stored is not None and stored.max_requests == 5
        (call,) = [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']
        assert call.args == {'action': 'request-budget', 'max_requests': 5, 'confirmed_by': 'test'}
        assert call.result == {
            'max_requests_before': 2,
            'max_requests_after': 5,
            'requests_spent': spent,
            'requests_reserved': spent,
        }
        report = render_markdown_report(await export_run_data(tmp_store, session.run_id), session.run_id)
        assert 'Scope amended by the operator: request budget set to 5' in report

        # Lowering below what is already reserved leaves nothing, never a negative count.
        await control.handle_budget(['1'])
        await control.handle_budget(['confirm'])
        assert budget.requests_remaining == 0
        assert _requests_used(session.requests_spent, 1).endswith('of 1 (ceiling lowered during the run)')
        with pytest.raises(BudgetExhausted, match=r'max_requests budget \(1\)'):
            await session.request('GET', url)

        await control.handle_budget(['unlimited'])
        await control.handle_budget(['confirm'])
        assert session.engagement.scope.max_requests == 0 and budget.requests_remaining is None
        await session.request('GET', url)

        # Slots used while unlimited still count against a later ceiling.
        used = session.requests_spent
        await control.handle_budget([str(used + 1)])
        await control.handle_budget(['confirm'])
        assert budget.requests_remaining == 1


async def test_budget_messages_count_used_slots_not_only_completed_sends(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        budget = session.client.budget
        sent = budget.requests_spent
        for _ in range(3):
            await budget.acquire()  # reserved, never recorded as sent: a failed or in-flight send
        used = sent + 3
        assert f'requests sent: {sent}; slots used: {used}' in await control.handle_budget([])
        staged = await control.handle_budget([str(used + 7)])
        assert f'{used} request slots already used still count; 7 would remain' in staged
        assert '0 would remain, so no further request could be sent' in await control.handle_budget([str(used)])


async def test_budget_cancel_bad_input_and_one_staged_change_at_a_time(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        assert 'Nothing pending' in await control.handle_budget(['confirm'])
        assert 'Already the active budget' in await control.handle_budget(['100'])
        for bad in ('lots', '-1', '-0', '+0', '+-5', '100001', '+100000'):
            assert 'Usage: /budget' in await control.handle_budget([bad]), bad
        assert 'Usage: /budget' in await control.handle_budget(['1', '2'])

        await control.handle_budget(['200'])
        assert await control.handle_budget(['cancel']) == 'Pending budget change dropped.'
        assert 'Nothing pending' in await control.handle_budget(['confirm'])
        assert session.engagement.scope.max_requests == 100

        await control.handle_budget(['200'])
        assert 'replaces the staged /budget change' in await control.handle(['add', 'localhost'])
        assert 'Nothing pending' in await control.handle_budget(['confirm'])
        assert 'replaces /scope add localhost' in await control.handle_budget(['200'])
        assert 'replaces the staged /budget change' in await control.handle_method(['write'])
        assert 'replaces the staged /method policy' in await control.handle_budget(['200'])
        assert not [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']

        await control.handle_budget(['unlimited'])
        await control.handle_budget(['confirm'])
        assert 'unlimited' in await control.handle_budget(['+5'])  # nothing to add to
        assert session.engagement.scope.max_requests == 0


async def test_budget_persist_failure_keeps_the_old_ceiling_and_the_change_staged(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        await control.handle_budget(['200'])

        async def locked(*args: Any, **kwargs: Any) -> str:
            raise OSError('disk full')

        with monkeypatch.context() as patched:
            patched.setattr(tmp_store, 'amend_scope', locked)
            assert 'still staged' in await control.handle_budget(['confirm'])
        assert session.engagement.scope.max_requests == 100 and session.client.budget.max_requests == 100
        assert 'recorded on the run' in await control.handle_budget(['confirm'])
        assert session.client.budget.max_requests == 200


async def test_overlapping_policy_and_budget_amendments_keep_both_changes(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        policy = session.engagement.scope.model_copy(
            update={'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST'], 'max_write_requests': 10}
        )
        policy_persisting = anyio.Event()
        release_policy = anyio.Event()
        budget_started = anyio.Event()
        amend_scope = tmp_store.amend_scope
        actions: list[str] = []

        async def pause_policy(run_id: str, scope: Scope, *, args: Any, result: Any) -> str:
            actions.append(args['action'])
            if args['action'] == 'method-policy':
                policy_persisting.set()
                await release_policy.wait()
            return await amend_scope(run_id, scope, args=args, result=result)

        async def amend_policy() -> None:
            await session.amend_method_policy(policy, confirmed_by='test')

        async def amend_budget() -> None:
            budget_started.set()
            await session.amend_request_budget(200, confirmed_by='test')

        monkeypatch.setattr(tmp_store, 'amend_scope', pause_policy)
        async with anyio.create_task_group() as tasks:
            tasks.start_soon(amend_policy)
            await policy_persisting.wait()
            tasks.start_soon(amend_budget)
            await budget_started.wait()
            assert actions == ['method-policy']
            release_policy.set()

        expected = policy.model_copy(update={'max_requests': 200})
        assert session.engagement.scope == expected
        assert session.client.budget.max_requests == 200
        assert session.client.budget.max_write_requests == 10
        assert (await tmp_store.get_run(session.run_id)).scope_snapshot == expected
        calls = [call for call in await tmp_store.tool_calls(session.run_id) if call.tool == 'scope_amend']
        assert [call.args['action'] for call in calls] == ['method-policy', 'request-budget']


# ── Monty Code Mode (#83) ─────────────────────────────────────────────────────


def snippet_script(snippets: list[str]) -> Callable[[list[ModelMessage], AgentInfo], ModelResponse]:
    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        index = sum(isinstance(part, ToolReturnPart) for m in messages for part in m.parts)
        if index < len(snippets):
            return ModelResponse(parts=[ToolCallPart('run_code', {'code': snippets[index]}, tool_call_id=f'c{index}')])
        return ModelResponse(parts=[TextPart('done')])

    return respond


async def run_snippets(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, snippets: list[str], artifacts: Path | None = None
) -> tuple[list[str], int]:
    """Run each snippet through ``run_code``; return the tool results as text and the requests they sent."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test', artifacts_dir=artifacts)
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        opened = len(target_app.requests)  # the session's own baseline GET happens at open
        result = await agent.run('go', deps=deps, model=streaming(snippet_script(snippets)))
        sent = len(target_app.requests) - opened
    return [str(part.content) for part in tool_returns(result.all_messages())], sent


def test_code_mode_wraps_only_the_read_tools() -> None:
    assert set(CODE_MODE_TOOLS) == {name.__name__ for name in REVIEWER_TOOLS}
    assert 'list_surface' in CODE_MODE_TOOLS
    assert 'list_seed_surface' not in {tool.__name__ for tool in TESTER_TOOLS}
    assert not {'http_request', 'download_asset', 'discover_js_assets', 'run_check'} & set(CODE_MODE_TOOLS)


async def test_run_code_reads_artifacts_and_calls_read_tools(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    artifacts = tmp_path / 'arts'
    artifacts.mkdir()
    (artifacts / 'app.js').write_text('var apiKey = "x"; fetch("/api/v1/users");')
    out, _ = await run_snippets(
        tmp_store,
        tmp_path,
        target_app,
        [
            'import pathlib, re\nprint(re.findall(r"/api/[a-z0-9/]+", pathlib.Path("/artifacts/app.js").read_text()))',
            'print(await list_findings())',
        ],
        artifacts,
    )
    assert '/api/v1/users' in out[0]
    assert 'findings' in out[1] or 'partex_untrusted_data' in out[1]


async def test_run_code_reads_saved_research_and_isolates_other_runs(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """Sandboxed research reads (#179): the selected run's saved ``web_search`` answers read back framed
    as untrusted data, an unrelated run's research never resolves — by ID or by explicit ``run`` — and
    every read lands an audit row (#113, #83).
    """
    # A run against a different target, with its own saved research: never visible from this session.
    unrelated_run = await tmp_store.create_run(
        input_kind='engagement',
        input_ref='engagement.json',
        input_sha256='',
        engine_version='t',
        selected_checks=(),
        scope_snapshot=Scope(hosts=['unrelated.example.test'], ports=[65534]),
    )
    unrelated_id = await tmp_store.add_web_research(
        unrelated_run,
        query='unrelated target',
        provider='google-cloud',
        model='google-cloud:gemini-test',
        auth_mode='adc',
        answer='An answer about another target.',
        sources=[{'url': 'https://unrelated.example.test/x', 'title': None}],
        truncated=False,
        audit_args={'query': 'unrelated target'},
    )

    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        # The session's own run saved one research entry (as a real web_search would, #113).
        research_id = await tmp_store.add_web_research(
            session.run_id,
            query='nginx 1.24.0 cve',
            provider='google-cloud',
            model='google-cloud:gemini-test',
            auth_mode='adc',
            answer='Nginx 1.24.0 has CVE-2024-7347.',
            sources=[{'url': 'https://nvd.nist.gov/vuln/detail/CVE-2024-7347', 'title': 'NVD'}],
            truncated=False,
            audit_args={'query': 'nginx 1.24.0 cve'},
        )

        # Monty surfaces a nested call's ToolFailed to the snippet as a plain Exception carrying
        # the message, so the refusals are caught and printed rather than ending the snippet.
        refusal_snippet = (
            'try:\n'
            f'    print(await lookup_research(research_id={unrelated_id!r}))\n'
            'except Exception as exc:\n'
            '    print(str(exc))\n'
            'try:\n'
            f'    print(await lookup_research(research_id={unrelated_id!r}, run={unrelated_run!r}))\n'
            'except Exception as exc:\n'
            '    print(str(exc))'
        )
        listing, full, refused = await drive_code(
            session,
            tmp_store,
            [
                'print(await list_research())',
                f'print(await lookup_research(research_id={research_id!r}))',
                refusal_snippet,
            ],
        )

        # The selected run's research reads back framed as untrusted web_search data (the sandbox
        # wraps snippet stdout as {'output': ...}, so assert the frame by containment, not prefix).
        prefix = '<partex_untrusted_data kind="web_search">'
        assert prefix in listing and research_id in listing
        assert '"query": "nginx 1.24.0 cve"' in listing
        assert '"sources": 1' in listing
        assert prefix in full
        assert 'CVE-2024-7347.' in full and 'nvd.nist.gov' in full
        # Run isolation: the unrelated run's research is invisible — by ID in this run…
        assert unrelated_id not in listing and 'unrelated target' not in listing
        assert 'no web research' in refused and 'not a run against this target' in refused

        # Only the seed's web_search action landed an audit row (metadata only — never the answer);
        # read-only lookups write no tool_calls rows (#245).
        calls = await tmp_store.tool_calls(session.run_id)
        assert [call.tool for call in calls] == ['web_search']
        seed_audit = json.dumps(calls[0].result)
        assert 'Nginx 1.24.0 has CVE-2024-7347' not in seed_audit  # the seed audit never holds the answer
        assert 'nvd.nist.gov' in seed_audit  # source URLs are metadata, and are audit-visible


async def test_save_report_writes_a_private_audited_file(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(
            session, tmp_store, [('save_report', {'name': 'summary-1', 'content': '# Findings\n\nSee ev_abc.'})]
        )
        (saved,) = tool_returns(result.all_messages())
        path = run_reports_dir(tmp_store.path, session.run_id) / 'summary-1.md'
        assert str(path) in str(saved.content)
        assert path.read_text().startswith('# Findings\n\nSee ev_abc.\n\n---\n')
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.parent.parent.stat().st_mode) == 0o700
        (call,) = await tmp_store.tool_calls(session.run_id)
        assert call.tool == 'save_report' and call.args['name'] == 'summary-1'
        assert 'Findings' not in json.dumps(call.args) + json.dumps(call.result)  # the audit never holds the text
        assert not any(artifact_dir(tmp_store.path).glob('**/summary-1*'))  # never beside captured evidence

        (read,) = await drive_code(
            session,
            tmp_store,
            ["print(await list_reports())\nprint(await read_report(name='summary-1'))"],
        )
        assert 'summary-1' in read
        assert 'See ev_abc.' in read
        assert [c.tool for c in await tmp_store.tool_calls(session.run_id)] == ['save_report']


@pytest.mark.parametrize(
    'name', ['', '../x', 'a/b', '/etc/passwd', '.hidden', 'x' * 65, 'a b', 'a\x00b', 'report.md/..', '..']
)
async def test_save_report_rejects_bad_names(tmp_store: RunStore, tmp_path: Path, target_app: Any, name: str) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(session, tmp_store, [('save_report', {'name': name, 'content': 'x'})])
        (failed,) = tool_returns(result.all_messages())
        assert getattr(failed, 'outcome', None) == 'failed'
        assert not run_reports_dir(tmp_store.path, session.run_id).exists()  # nothing was created
        (call,) = await tmp_store.tool_calls(session.run_id)
        assert call.result['refused'] == 'invalid'


async def test_save_report_refuses_oversize_and_overwrite(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(
            session,
            tmp_store,
            [
                ('save_report', {'name': 'big', 'content': 'x' * (MAX_REPORT_BYTES + 1)}),
                ('save_report', {'name': 'one', 'content': 'first'}),
                ('save_report', {'name': 'one', 'content': 'second'}),
            ],
        )
        big, first, again = tool_returns(result.all_messages())
        assert getattr(big, 'outcome', None) == 'failed' and 'limit' in str(big.content)
        assert getattr(first, 'outcome', None) != 'failed'
        assert getattr(again, 'outcome', None) == 'failed' and 'already saved' in str(again.content)
        assert (run_reports_dir(tmp_store.path, session.run_id) / 'one.md').read_text().startswith('first\n')
        assert not (run_reports_dir(tmp_store.path, session.run_id) / 'big.md').exists()


async def test_save_report_scrubs_engagement_credential_values(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = engagement(tmp_path, target_app)
    manifest = json.loads((eng / 'engagement.json').read_text())
    manifest['credentials'] = {'token': 'PARTEX_CRED_TOKEN'}
    (eng / 'engagement.json').write_text(json.dumps(manifest))
    monkeypatch.setenv('PARTEX_CRED_TOKEN', 's3cr3t-value')
    async with live_session(eng, tmp_store, authorized=True) as session:
        await drive(session, tmp_store, [('save_report', {'name': 'leak', 'content': 'token is s3cr3t-value, ok'})])
        text = (run_reports_dir(tmp_store.path, session.run_id) / 'leak.md').read_text()
        assert 's3cr3t-value' not in text and REDACTED in text
        # The engine's own bookkeeping rows (such as credential_names, #337) are not the agent's calls.
        (call,) = [row for row in await tmp_store.tool_calls(session.run_id) if row.tool == 'save_report']
        assert call.result['redactions'] == 1


async def test_save_report_refuses_ids_not_in_the_run(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    """#268: a mistyped or invented ev_/fn_/wr_ ID refuses the save and suggests a unique close match."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        await session.request('GET', session.engagement.target.base_url)
        await session.request('GET', session.engagement.target.base_url + '/robots.txt')
        real = session.captured[0].id
        other_real = session.captured[-1].id
        assert other_real != real
        mistyped = real[:5] + '5' + real[5:]  # one extra digit, as in the run that prompted #268
        result = await drive(
            session,
            tmp_store,
            [
                ('save_report', {'name': 'bad', 'content': f'See {mistyped}, {other_real}, and fn_00000000deadbeef.'}),
                ('save_report', {'name': 'good', 'content': f'See {real}.'}),
            ],
        )
        bad, good = tool_returns(result.all_messages())
        assert getattr(bad, 'outcome', None) == 'failed'
        bad_text = str(bad.content)
        assert f'{mistyped} (did you mean {real}?)' in bad_text
        assert 'fn_00000000deadbeef' in bad_text
        assert 'fn_00000000deadbeef (did you mean' not in bad_text
        assert other_real not in bad_text  # valid IDs are never reported as unknown
        assert getattr(good, 'outcome', None) != 'failed'
        directory = run_reports_dir(tmp_store.path, session.run_id)
        assert not (directory / 'bad.md').exists() and (directory / 'good.md').exists()
        calls = await tmp_store.tool_calls(session.run_id)
        refused = next(call for call in calls if call.tool == 'save_report' and call.args['name'] == 'bad')
        assert refused.result['refused'] == 'unknown_ids'
        assert sorted(refused.result['ids']) == sorted([mistyped, 'fn_00000000deadbeef'])


def test_suggest_known_id_returns_none_on_ties() -> None:
    """Ambiguous close matches must not guess one ID over another."""
    assert _suggest_known_id('ev_0000000000000000', ['ev_0000000000000001', 'ev_0000000000000002']) is None
    assert _suggest_known_id('ev_0000000000000000', ['ev_000000000000000a', 'ev_ffffffffffffffff']) == (
        'ev_000000000000000a'
    )
    assert _suggest_known_id('fn_0000000000000000', ['ev_0000000000000000']) is None


def test_suggest_known_ids_is_bounded_by_displayed_tokens_and_comparison_budget() -> None:
    """PR #529 review: typo suggestions stay bounded to displayed IDs and total candidate comparisons."""
    unknown = [f'ev_{i:016x}' for i in range(25)]
    known = [f'ev_{i:015x}a' for i in range(25)]
    # Only the first 20 displayed unknown tokens are checked.
    suggestions = _suggest_known_ids(unknown, known)
    assert len(suggestions) <= SAVE_REPORT_DISPLAYED_UNKNOWN_IDS
    assert set(suggestions).issubset(set(unknown[:SAVE_REPORT_DISPLAYED_UNKNOWN_IDS]))
    for token in unknown[SAVE_REPORT_DISPLAYED_UNKNOWN_IDS:]:
        assert token not in suggestions

    # Oversized prefix bucket is skipped cleanly (no partial guess), while a smaller prefix still suggests.
    mixed_known = [f'ev_{i:016x}' for i in range(10)] + ['fn_000000000000000a']
    mixed_suggestions = _suggest_known_ids(
        ['ev_0000000000000001', 'fn_000000000000000b'],
        mixed_known,
        max_comparisons=5,
    )
    assert mixed_suggestions == {'fn_000000000000000b': 'fn_000000000000000a'}

    # Once remaining comparison budget reaches 0, subsequent tokens stop without suggestions.
    exhausted_suggestions = _suggest_known_ids(
        ['fn_000000000000000b', 'wr_000000000000000b'],
        ['fn_000000000000000a', 'wr_000000000000000a'],
        max_comparisons=1,
    )
    assert exhausted_suggestions == {'fn_000000000000000b': 'fn_000000000000000a'}


async def test_save_report_caps_suggestions_to_displayed_ids_and_keeps_full_audit(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """PR #529 review: >20 unknown IDs still keep overflow count and full audit list (capped at 50)."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        unknown_ids = [f'ev_{i:016x}' for i in range(24)]
        result = await drive(
            session,
            tmp_store,
            [('save_report', {'name': 'many-bad', 'content': ' '.join(unknown_ids)})],
        )
        (bad,) = tool_returns(result.all_messages())
        assert getattr(bad, 'outcome', None) == 'failed'
        assert f'(and {len(unknown_ids) - SAVE_REPORT_DISPLAYED_UNKNOWN_IDS} more)' in str(bad.content)
        for token in unknown_ids[SAVE_REPORT_DISPLAYED_UNKNOWN_IDS:]:
            assert token not in str(bad.content)
        calls = await tmp_store.tool_calls(session.run_id)
        refused = next(call for call in calls if call.tool == 'save_report' and call.args['name'] == 'many-bad')
        assert refused.result['refused'] == 'unknown_ids'
        assert len(refused.result['ids']) == len(unknown_ids)


async def test_save_report_appends_the_engine_run_record(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    """#268: budget, findings and scope in the saved report come from the engine, not the model's estimate."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        await session.request('GET', session.engagement.target.base_url)
        await session.request('GET', session.engagement.target.base_url + '/robots.txt')
        await drive(session, tmp_store, [('save_report', {'name': 'r', 'content': 'Requests: 13 of 50 (estimate)'})])
        text = (run_reports_dir(tmp_store.path, session.run_id) / 'r.md').read_text()
        body, footer = text.split('\n---\n', 1)
        assert body == 'Requests: 13 of 50 (estimate)\n'  # the model's text is kept verbatim
        scope = session.engagement.scope
        assert 'written by the engine, not the model' in footer
        assert f'`{session.run_id}`' in footer
        spent = (await tmp_store.get_run(session.run_id)).requests_spent
        assert spent >= 2  # the two above, plus whatever the session's opening probe sent
        assert f'- Requests: {spent} of {scope.max_requests or "unlimited"}' in footer
        assert f'`{scope.hosts[0]}:' in footer or f'`{scope.urls[0]}`' in footer


def test_session_context_lists_authorized_urls() -> None:
    """#268: with a URL list, hosts and ports alone mislead the model about what is in scope."""
    scope = Scope(
        hosts=['a.test', 'b.test'],
        ports=[80, 8080],
        urls=['http://a.test:80/*', 'http://a.test:8080/*', 'http://b.test:80/*'],
    )
    text = _authorized_urls(scope)
    assert 'http://a.test:8080/*' in text and 'http://b.test:80/*' in text
    assert _authorized_urls(Scope(hosts=['a.test'], ports=[])) == ''
    many = Scope(hosts=['a.test'], ports=[], urls=[f'http://a.test/p{i}' for i in range(25)])
    assert '… and 5 more' in _authorized_urls(many)


def test_save_report_is_a_direct_tool_not_a_code_mode_tool() -> None:
    assert 'save_report' in {tool.__name__ for tool in TESTER_TOOLS}
    assert 'save_report' not in CODE_MODE_TOOLS


def test_run_code_guidance_is_in_the_prompt() -> None:
    """The Monty-vs-CPython guidance (#103) is present and no literal ``\\n`` leaked into the prompt."""
    assert '\\n' not in TESTER_INSTRUCTIONS
    for phrase in ('Monty, a Python subset', 'sha256', '<partex_untrusted_data', 'key=str', 'read_text()'):
        assert phrase in TESTER_INSTRUCTIONS


async def test_run_code_guidance_patterns_work_in_the_sandbox(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """What the prompt tells the model to do (#103) actually runs in Monty."""
    artifacts = tmp_path / 'arts'
    artifacts.mkdir()
    (artifacts / ('b' * 8)).write_text('two')
    (artifacts / ('a' * 8)).write_text('one')
    out, _ = await run_snippets(
        tmp_store,
        tmp_path,
        target_app,
        [
            (
                'import pathlib\n'
                'files = sorted(pathlib.Path("/artifacts").iterdir(), key=str)\n'
                'print([(p.name, p.read_text()) for p in files])'
            ),
            (
                'import re, json\n'
                'text = await list_findings()\n'
                'inner = re.sub(r"</?partex_untrusted_data[^>]*>", "", text).strip()\n'
                'print(type(json.loads(inner)).__name__)'
            ),
        ],
        artifacts,
    )
    assert "[('aaaaaaaa', 'one'), ('bbbbbbbb', 'two')]" in out[0]
    assert 'list' in out[1] or 'dict' in out[1]


@pytest.mark.parametrize(
    ('snippet', 'error'),
    [
        ('import pathlib\npathlib.Path("/artifacts/x.txt").write_text("hi")', 'PermissionError'),
        ('import socket', 'Cannot resolve imported module `socket`'),
        ('import subprocess', 'Cannot resolve imported module `subprocess`'),
        ('import os\nprint(os.environ["HOME"])', "'os.environ' is not supported"),
        ('import pathlib\nprint(pathlib.Path("/etc/passwd").read_text())', 'PermissionError'),
        ('await http_request("GET", "/")', 'Name `http_request` used when not defined'),
        ('await run_check("header-security")', 'Name `run_check` used when not defined'),
        ('await download_asset("/a.js")', 'Name `download_asset` used when not defined'),
    ],
)
async def test_run_code_cannot_escape(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, snippet: str, error: str
) -> None:
    artifacts = tmp_path / 'arts'
    artifacts.mkdir()
    out, sent = await run_snippets(tmp_store, tmp_path, target_app, [snippet], artifacts)
    assert error in out[0]
    assert sent == 0  # nothing reached the target
    assert not list(artifacts.iterdir())  # nothing was written to the mount


async def test_run_code_sees_only_this_runs_artifacts(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    """The mount is the run's own directory: earlier runs' downloads (maybe other targets') stay invisible (#83)."""
    from partex.storage import artifact_dir, run_artifact_dir

    first = tmp_path / 'first'
    first.mkdir()
    async with live_session(engagement(first, target_app), tmp_store, authorized=True, checks=()) as session:
        shared = artifact_dir(tmp_store.path)
        mine = run_artifact_dir(tmp_store.path, session.run_id)
        other = shared / 'run_someoneelse'
        for directory in (mine, other):
            directory.mkdir(parents=True)
        (shared / 'flat-old-download').write_text('from an earlier run, flat layout')
        (other / 'other-run-file').write_text('another run, maybe another target')
        (mine / 'mine.js').write_text('var mine = 1;')
    out, _ = await run_snippets(
        tmp_store,
        tmp_path,
        target_app,
        [
            'import pathlib\nprint(sorted(p.name for p in pathlib.Path("/artifacts").rglob("*")))',
            'import pathlib\nprint(pathlib.Path("/artifacts/../flat-old-download").read_text())',
            'import pathlib\nprint(pathlib.Path("/artifacts/run_someoneelse/other-run-file").read_text())',
        ],
        mine,
    )
    assert "['mine.js']" in out[0]
    assert 'earlier run' not in out[1] and 'another run' not in out[2]


def test_session_namer_is_off_for_chat_and_agent() -> None:
    """Pax caps the namer at 250 output tokens, which a reasoning model spends before answering (#102)."""
    assert CHAT_SETTINGS.session_namer is False


def _unwrap_untrusted(payload: str) -> Any:
    return json.loads(payload.split('>', 1)[1].rsplit('<', 1)[0])


def _summary(result: Any) -> dict[str, Any]:
    return {k: v for k, v in result.items() if k != 'items'}


async def test_http_request_batch_sends_and_captures_evidence(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        before = len(target_app.requests)
        batch = [
            {'method': 'GET', 'path': '/'},
            {'method': 'get', 'path': '/robots.txt', 'headers': {'Authorization': 'Bearer t0k'}},
            {'method': 'GET', 'path': '/missing'},
        ]
        result = await drive(session, tmp_store, [('http_request_batch', {'requests': batch})])
        (returned,) = (str(p.content) for p in tool_returns(result.all_messages()))
        assert returned.startswith('<partex_untrusted_data kind="http_exchange_batch"')
        rows = _unwrap_untrusted(returned)
        assert [r['path'] for r in rows] == ['/', '/robots.txt', '/missing']
        assert [r['status'] for r in rows] == [200, 200, 404]
        assert all('evidence_id' in r and 'body' not in r for r in rows)
        assert len(target_app.requests) == before + 3

        stored_ids = {e.id for e in await tmp_store.evidence(session.run_id)}
        assert {r['evidence_id'] for r in rows} <= stored_ids

        (call,) = await tmp_store.tool_calls(session.run_id)
        assert call.tool == 'http_request_batch'
        assert _summary(call.result) == {'total': 3, 'sent': 3, 'refused': 0, 'errored': 0}
        assert [r['method'] for r in call.args['requests']] == ['GET', 'GET', 'GET']
        assert call.args['requests'][1]['header_names'] == ['Authorization']
        assert call.result['items'] == rows
        assert 't0k' not in json.dumps(call.args) + json.dumps(call.result)


async def test_http_request_batch_partial_failure_keeps_successful_results(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        before = len(target_app.requests)
        batch = [
            {'method': 'GET', 'path': '/robots.txt'},
            {'method': 'POST', 'path': '/'},
            {'method': 'GET', 'path': '/admin/shutdown'},
            {'method': 'GET', 'path': 'http://evil.test/'},
            {'method': 'GET', 'path': '/'},
        ]
        result = await drive(session, tmp_store, [('http_request_batch', {'requests': batch})])
        (returned,) = (str(p.content) for p in tool_returns(result.all_messages()))
        rows = _unwrap_untrusted(returned)
        assert len(rows) == 5
        assert rows[0]['path'] == '/robots.txt' and 'evidence_id' in rows[0]
        assert rows[1]['refused'] == 'method'
        assert rows[2]['refused'] == 'scope'
        assert rows[3]['refused'] == 'scope'
        assert rows[4]['path'] == '/' and 'evidence_id' in rows[4]
        assert len(target_app.requests) == before + 2

        (call,) = await tmp_store.tool_calls(session.run_id)
        assert _summary(call.result) == {'total': 5, 'sent': 2, 'refused': 3, 'errored': 0}
        assert [r.get('refused') for r in call.result['items']] == [None, 'method', 'scope', 'scope', None]
        assert rows[2]['kind'] == 'path'
        assert 'outside the engagement rules' in rows[2]['reason']


async def test_http_request_batch_enforces_item_cap(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        before = list(target_app.requests)
        batch = [{'method': 'GET', 'path': f'/p{i}'} for i in range(BATCH_MAX_ITEMS + 1)]
        result = await drive(session, tmp_store, [('http_request_batch', {'requests': batch})])
        (failed,) = tool_returns(result.all_messages())
        assert getattr(failed, 'outcome', None) == 'failed'
        assert str(BATCH_MAX_ITEMS) in str(failed.content)
        assert target_app.requests == before
        (call,) = await tmp_store.tool_calls(session.run_id)
        assert call.result == {'refused': 'cap'}


async def test_http_request_batch_accepts_exactly_the_cap_and_empty(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        full = [{'method': 'GET', 'path': f'/p{i}'} for i in range(BATCH_MAX_ITEMS)]
        result = await drive(
            session,
            tmp_store,
            [('http_request_batch', {'requests': full}), ('http_request_batch', {'requests': []})],
        )
        first, second = (_unwrap_untrusted(str(p.content)) for p in tool_returns(result.all_messages()))
        assert len(first) == BATCH_MAX_ITEMS and all('evidence_id' in r for r in first)
        assert second == []


async def test_http_request_batch_reports_failed_and_unexpected_items(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        real = session.request

        async def flaky(method: str, url: str, **kwargs: Any) -> Any:
            if url.endswith('/boom'):
                raise PartexError('connection reset')
            if url.endswith('/bug'):
                raise RuntimeError('unexpected')
            return await real(method, url, **kwargs)

        monkeypatch.setattr(session, 'request', flaky)
        batch = [{'method': 'GET', 'path': p} for p in ('/', '/boom', '/bug', '/robots.txt')]
        result = await drive(session, tmp_store, [('http_request_batch', {'requests': batch})])
        (returned,) = (str(p.content) for p in tool_returns(result.all_messages()))
        rows = _unwrap_untrusted(returned)
        assert [r.get('error') for r in rows] == [None, 'request_failed', 'internal', None]
        assert 'evidence_id' in rows[0] and 'evidence_id' in rows[3]
        (call,) = await tmp_store.tool_calls(session.run_id)
        assert _summary(call.result) == {'total': 4, 'sent': 2, 'refused': 0, 'errored': 2}


async def test_http_request_batch_respects_budget_under_concurrency(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(engagement(tmp_path, target_app, max_requests=4), tmp_store, authorized=True) as session:
        # Baseline used 1 request; 3 remain in the budget for the 6-item batch.
        batch = [{'method': 'GET', 'path': f'/item-{i}'} for i in range(6)]
        result = await drive(session, tmp_store, [('http_request_batch', {'requests': batch})])
        (returned,) = (str(p.content) for p in tool_returns(result.all_messages()))
        rows = _unwrap_untrusted(returned)
        sent_rows = [r for r in rows if 'evidence_id' in r]
        budget_rows = [r for r in rows if r.get('refused') == 'budget']
        assert len(sent_rows) == 3
        assert len(budget_rows) == 3
        assert len(target_app.requests) == 4
        assert session.requests_spent == 4

        (call,) = await tmp_store.tool_calls(session.run_id)
        assert _summary(call.result) == {'total': 6, 'sent': 3, 'refused': 3, 'errored': 0}


async def test_http_request_batch_is_direct_tool_not_code_mode_tool(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    assert 'http_request_batch' in {tool.__name__ for tool in TESTER_TOOLS}
    assert 'http_request_batch' not in CODE_MODE_TOOLS
    out, sent = await run_snippets(
        tmp_store,
        tmp_path,
        target_app,
        ['await http_request_batch([{"method": "GET", "path": "/"}])'],
    )
    assert 'Name `http_request_batch` used when not defined' in out[0]
    assert sent == 0


def test_tester_instructions_describe_batch_workflow() -> None:
    assert 'http_request_batch' in TESTER_INSTRUCTIONS
    assert 'run_code' in TESTER_INSTRUCTIONS
    assert str(BATCH_MAX_ITEMS) in TESTER_INSTRUCTIONS


def test_scope_refusal_advice_depends_on_the_rule() -> None:
    from partex.agent_adapter.tester import scope_refusal_advice
    from partex.errors import ScopeViolation

    assert '/scope add <url>' in scope_refusal_advice(ScopeViolation('x', kind='url-list'))
    assert '/scope add <host[:port]>' in scope_refusal_advice(ScopeViolation('x', kind='host'))
    assert '/scope add <host[:port]>' in scope_refusal_advice(ScopeViolation('x', kind='port'))
    assert 'outside the engagement rules' in scope_refusal_advice(ScopeViolation('x', kind='path'))


async def test_run_check_skill_name_names_the_check(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    """``run_check('header-review')`` is retried with the paired check ID, not an unknown-check error (#232)."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(session, tmp_store, [('run_check', {'check_id': 'header-review'})])
        [retried] = tool_returns(result.all_messages())
        assert retried.outcome == 'retried'
        assert "'header-review' is a skill name, not a check ID; run header-security." in str(retried.content)


async def test_run_check_unknown_skill_keeps_the_unknown_check_error(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """A name that is neither a check ID, a rule ID, nor a known skill name keeps the plain retry."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(session, tmp_store, [('run_check', {'check_id': 'gateway-policy'})])
        [retried] = tool_returns(result.all_messages())
        assert retried.outcome == 'retried'
        assert 'available' in str(retried.content)


async def test_run_check_skill_with_uninstalled_checks_does_not_suggest_them(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """A skill whose declared checks are not installed falls back to the available-checks retry (#232)."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(session, tmp_store, [('run_check', {'check_id': 'auth-session-controls'})])
        [retried] = tool_returns(result.all_messages())
        assert retried.outcome == 'retried'
        assert 'available' in str(retried.content)
        assert 'session-cookie-config' not in str(retried.content)


def test_skill_check_hint_lists_multiple_installed_checks() -> None:
    from partex.agent_adapter.tester import _skill_check_hint

    hint = _skill_check_hint('auth-session-controls', {'session-cookie-config': object(), 'token-weakness': object()})
    assert (
        hint
        == "'auth-session-controls' is a skill name, not a check ID; run one of: session-cookie-config, token-weakness."
    )


async def test_run_check_rule_id_names_the_owning_check(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        result = await drive(session, tmp_store, [('run_check', {'check_id': 'error-page-disclosure'})])
        [retried] = tool_returns(result.all_messages())
        assert retried.outcome == 'retried'
        assert 'reported by the version-disclosure check' in str(retried.content)


async def test_download_asset_audit_row_records_status(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    """download_asset rows carry the response status and evidence ID, like http_request rows (#126)."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        await drive(session, tmp_store, [('download_asset', {'path': '/robots.txt'})])
        (call,) = await tmp_store.tool_calls(session.run_id)
        assert call.tool == 'download_asset'
        assert call.result['status'] == 200 and call.result['evidence_id'].startswith('ev_')


async def test_repeated_identical_calls_are_nudged(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    """DetectLoops: an agent repeating the same probe is told to change approach (#250)."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        model = streaming(snippet_script(['1 + 1'] * 6))
        result = await agent.run('go', deps=deps, model=model)
    nudges = [p for m in result.all_messages() for p in m.parts if isinstance(p, LoopNudgePart)]
    assert nudges


async def test_run_check_tool_reuses_probes_audits_reuse_and_supports_refresh(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#270: run_check tool reuses captured probes, records reuse in audit, and honors refresh=True."""
    async with live_session(
        engagement(tmp_path, target_app), tmp_store, authorized=True, checks=('version-disclosure',)
    ) as session:
        before_first = len(target_app.requests)
        first = await drive(session, tmp_store, [('run_check', {'check_id': 'version-disclosure'})])
        assert len(target_app.requests) == before_first
        (first_return,) = tool_returns(first.all_messages())
        assert '"reused_probes": 2' in str(first_return.content)

        second = await drive(session, tmp_store, [('run_check', {'check_id': 'version-disclosure', 'refresh': True})])
        assert len(target_app.requests) == before_first + 2
        (second_return,) = tool_returns(second.all_messages())
        assert 'reused_probes' not in str(second_return.content)

        calls = [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'run_check']
        assert len(calls) == 2
        assert calls[0].args == {'check_id': 'version-disclosure'}
        assert calls[0].result['reused_probes'] == 2
        assert len(calls[0].result['reused_evidence_ids']) == 2
        assert calls[1].args == {'check_id': 'version-disclosure', 'refresh': True}
        assert 'reused_probes' not in calls[1].result


@pytest.mark.parametrize('outcome', ['budget', 'error'])
async def test_run_check_audit_keeps_reuse_when_the_check_fails_partway(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, outcome: str
) -> None:
    """#270: probes reused before a budget refusal or a crash still reach the ``run_check`` audit row."""

    class ReuseThenFail:
        check_id = 'reuse-then-fail'
        version = '1'
        title = 'Reuse then fail'
        description = 'Reuses the baseline, then fails.'

        def applies_to(self, evidence: Any) -> bool:
            return False

        async def probe(self, evidence: Any, client: Any) -> list[Any]:
            await client.request('GET', target_app.base_url + '/')
            if outcome == 'error':
                raise RuntimeError('boom')
            await client.request('GET', target_app.base_url + '/not-yet-captured')
            return []

    async with live_session(
        engagement(tmp_path, target_app, max_requests=1),
        tmp_store,
        authorized=True,
        registry={'reuse-then-fail': ReuseThenFail()},
    ) as session:
        await drive(session, tmp_store, [('run_check', {'check_id': 'reuse-then-fail'})])
        (call,) = [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'run_check']
        assert ('refused' if outcome == 'budget' else 'error') in call.result
        assert call.result['reused_probes'] == 1
        assert call.result['reused_evidence_ids'] == [session.captured[0].id]


async def test_audit_rows_redact_engagement_secrets_in_urls(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``http_request``, ``http_request_batch``, and ``download_asset`` audit rows and model returns redact
    engagement secrets in recorded URLs while sending the real URL on the wire (#260)."""
    secret = 's3cr3t-query-tok'
    monkeypatch.setenv('PARTEX_CRED_API_KEY', secret)
    eng = engagement(tmp_path, target_app)
    manifest = json.loads((eng / 'engagement.json').read_text())
    manifest['credentials'] = {'api_key': 'PARTEX_CRED_API_KEY'}
    (eng / 'engagement.json').write_text(json.dumps(manifest))

    async with live_session(eng, tmp_store, authorized=True, checks=()) as session:
        before = len(target_app.requests)
        result = await drive(
            session,
            tmp_store,
            [
                ('http_request', {'method': 'GET', 'path': f'/robots.txt?api_key={secret}'}),
                ('http_request', {'method': 'GET', 'path': f'/admin/shutdown?api_key={secret}'}),
                (
                    'http_request_batch',
                    {
                        'requests': [
                            {'method': 'GET', 'path': f'/robots.txt?token={secret}'},
                            {'method': 'GET', 'path': f'/admin/shutdown?token={secret}'},
                        ]
                    },
                ),
                ('download_asset', {'path': f'/robots.txt?api_key={secret}'}),
            ],
        )
        returns = tool_returns(result.all_messages())
        assert len(returns) == 4
        # Every tool return to the model redacts the secret.
        for ret in returns:
            assert secret not in str(ret.content)

        # Wire received the real query strings for the 3 in-scope requests (1 http_request + 1 batch item + 1 download).
        sent_paths = [req['path'] for req in target_app.requests[before:]]
        assert sent_paths == [
            f'/robots.txt?api_key={secret}',
            f'/robots.txt?token={secret}',
            f'/robots.txt?api_key={secret}',
        ]

        # Every audit row (args and result) redacts the secret and records <redacted>.
        calls = [row for row in await tmp_store.tool_calls(session.run_id) if row.tool != 'credential_names']
        assert [c.tool for c in calls] == ['http_request', 'http_request', 'http_request_batch', 'download_asset']
        for call in calls:
            dumped = json.dumps(call.args) + json.dumps(call.result)
            assert secret not in dumped, f'{call.tool} leaked secret: {dumped}'
            assert REDACTED in json.dumps(call.args)
        assert all(REDACTED in item['path'] for item in calls[2].result['items'])


async def test_model_exchange_redacts_secret_in_httpx_normalized_url(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A secret with a space and a ``/`` sent as ``tok%20en/1`` matches no single ``quote`` form; still redacted (#260)."""
    secret = 'tok en/1'
    monkeypatch.setenv('PARTEX_CRED_API_KEY', secret)
    eng = engagement(tmp_path, target_app)
    manifest = json.loads((eng / 'engagement.json').read_text())
    manifest['credentials'] = {'api_key': 'PARTEX_CRED_API_KEY'}
    (eng / 'engagement.json').write_text(json.dumps(manifest))

    async with live_session(eng, tmp_store, authorized=True, checks=()) as session:
        result = await drive(
            session,
            tmp_store,
            [
                ('http_request', {'method': 'GET', 'path': '/robots.txt?api_key=tok%20en/1'}),
                ('download_asset', {'path': '/robots.txt?api_key=tok%20en/1'}),
            ],
        )
        returns = tool_returns(result.all_messages())
        assert len(returns) == 2
        for ret in returns:
            content = str(ret.content)
            assert 'tok%20en' not in content and 'tok en' not in content and 'tok+en' not in content
            assert REDACTED in content
        calls = await tmp_store.tool_calls(session.run_id)
        for call in calls:
            dumped = json.dumps(call.args) + json.dumps(call.result)
            assert 'tok%20en' not in dumped and 'tok en' not in dumped


async def test_failed_http_request_and_download_scrub_url_secrets_from_errors(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Transport errors carrying the URL never leak engagement secrets into audit rows or ToolFailed (#260)."""
    secret = 's3cr3t-err-tok'
    monkeypatch.setenv('PARTEX_CRED_API_KEY', secret)
    eng = engagement(tmp_path, target_app)
    manifest = json.loads((eng / 'engagement.json').read_text())
    manifest['credentials'] = {'api_key': 'PARTEX_CRED_API_KEY'}
    (eng / 'engagement.json').write_text(json.dumps(manifest))

    async def fail_request(method: str, url: str, **kwargs: Any) -> Any:
        raise PartexError(f'request to {url} failed: connect error')

    async def fail_download(url: str, **kwargs: Any) -> Any:
        raise PartexError(f'download {url} failed: connect error')

    async with live_session(eng, tmp_store, authorized=True, checks=()) as session:
        monkeypatch.setattr(session, 'request', fail_request)
        monkeypatch.setattr(session, 'download_asset', fail_download)
        result = await drive(
            session,
            tmp_store,
            [
                ('http_request', {'method': 'GET', 'path': f'/?api_key={secret}'}),
                ('http_request_batch', {'requests': [{'method': 'GET', 'path': f'/?api_key={secret}'}]}),
                ('download_asset', {'path': f'/?api_key={secret}'}),
            ],
        )
        for ret in tool_returns(result.all_messages()):
            assert secret not in str(ret.content)
            assert REDACTED in str(ret.content)
        for call in [row for row in await tmp_store.tool_calls(session.run_id) if row.tool != 'credential_names']:
            dumped = json.dumps(call.args) + json.dumps(call.result)
            assert secret not in dumped
            assert REDACTED in dumped


# ── credential placeholder wording (#373) ────────────────────────────────────


def _instruction_capturing_model(seen: dict[str, str]) -> FunctionModel:
    """A model that records the instructions it was given, then answers 'done'."""

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen['instructions'] = info.instructions or ''
        return ModelResponse(parts=[TextPart('done')])

    return streaming(respond)


def _credential_placeholder_sites() -> list[str]:
    """Every model-facing text that tells the agent how to write a credential placeholder."""
    from partex.agent_adapter.tester import http_request

    skill = build_registry().skills['login-flow-discovery']
    return [http_request.__doc__ or '', skill_text(skill)]


async def test_session_prompt_says_how_cred_set_takes_the_value(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#384: the agent must not tell the operator to type a secret on the /cred set command line."""
    from partex.agent_adapter.tester import http_request

    seen: dict[str, str] = {}
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        tester_deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        await agent.run('go', deps=tester_deps, model=_instruction_capturing_model(seen))
    rule = 'takes only the name and then reads the value at a hidden prompt'
    assert rule in seen['instructions']
    assert 'never tell the operator to put the value on the command line' in seen['instructions']
    assert 'takes only the name and reads the value at a hidden prompt' in ' '.join(
        (http_request.__doc__ or '').split()
    )


async def test_session_prompt_shows_the_full_credential_placeholder_name(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    seen: dict[str, str] = {}
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        session.client.credentials.set('PARTEX_CRED_SESSION', 'fixture-session-value')
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        tester_deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        result = await agent.run('go', deps=tester_deps, model=_instruction_capturing_model(seen))
    prompt = seen['instructions']
    (policy,) = policy_statements(result.all_messages())
    assert 'Credentials you may use (names only): PARTEX_CRED_SESSION' in str(policy.content)
    assert 'fixture-session-value' not in str(policy.content)
    assert '/cred set PARTEX_CRED_<NAME>' in prompt
    assert '{{cred:PARTEX_CRED_<NAME>}}' in prompt
    assert '{{cred:NAME}}' not in prompt
    assert 'fixture-session-value' not in prompt


@pytest.mark.parametrize('site', ['http_request docstring', 'login-flow-discovery skill'])
def test_every_placeholder_instruction_uses_the_full_name(site: str) -> None:
    docstring, skill = _credential_placeholder_sites()
    text = docstring if site == 'http_request docstring' else skill
    assert '/cred set' in text
    assert '{{cred:PARTEX_CRED_<NAME>}}' in text
    assert '{{cred:NAME}}' not in text


@pytest.mark.parametrize(
    ('placeholder', 'problem'),
    [
        ('not a name!', 'a placeholder must give the full name, like {{cred:PARTEX_CRED_NAME}}'),
        ('PARTEX_CRED_SESION', 'unknown credential PARTEX_CRED_SESION; the name must be one partex holds'),
    ],
)
def test_unknown_credential_error_names_the_expected_format(placeholder: str, problem: str) -> None:
    store = CredentialStore({'PARTEX_CRED_SESSION': 'fixture-session-value'})
    with pytest.raises(PartexError) as excinfo:
        store.substitute(f'{{{{cred:{placeholder}}}}}', lambda value: value)
    message = str(excinfo.value)
    assert excinfo.value.rule_code == 'credential-missing'
    assert problem in message
    assert 'configured names: PARTEX_CRED_SESSION' in message
    assert 'nothing was sent' in message
    # A rejected name is never echoed, and no credential value ever reaches the message.
    assert 'not a name!' not in message
    assert 'fixture-session-value' not in message


def test_unknown_credential_error_says_when_nothing_is_configured() -> None:
    store = CredentialStore()
    with pytest.raises(PartexError) as excinfo:
        store.substitute('{{cred:PARTEX_CRED_SESSION}}', lambda value: value)
    message = str(excinfo.value)
    assert 'unknown credential PARTEX_CRED_SESSION' in message
    assert 'no credentials are configured' in message
    assert 'configured names' not in message


# ── ephemeral OTP workflow and CSRF header boundary (#396) ───────────────────


async def test_cred_otp_command_sets_single_use_and_never_echoes_code(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#396: /cred otp reads a hidden single-use OTP into PARTEX_CRED_OTP (or a custom name) with no echo."""
    otp = '654321'
    prompts: list[str] = []

    async def read_secret(prompt: str) -> str | None:
        prompts.append(prompt)
        return otp

    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        control = ScopeControl(session)
        assert 'no terminal' in await control.handle_cred(['otp'])
        control.read_secret = read_secret
        out_default = await control.handle_cred(['otp'])
        assert session.client.credentials.names() == (DEFAULT_OTP_NAME,)
        assert session.client.credentials.is_ephemeral(DEFAULT_OTP_NAME)
        listing = await control.handle_cred(['list'])
        out_custom = await control.handle_cred(['otp', 'PARTEX_CRED_MFA'])
        assert session.client.credentials.is_ephemeral('PARTEX_CRED_MFA')
        refused_inline = await control.handle_cred(['otp', otp])
        refused_extra = await control.handle_cred(['otp', DEFAULT_OTP_NAME, otp])

    assert prompts == [
        f'One-time code for {DEFAULT_OTP_NAME} (hidden): ',
        'One-time code for PARTEX_CRED_MFA (hidden): ',
    ]
    assert 'single-use' in out_default and f'{{{{cred:{DEFAULT_OTP_NAME}}}}}' in out_default
    assert f'{DEFAULT_OTP_NAME} ({len(otp)} characters, single-use)' in listing
    assert 'PARTEX_CRED_MFA' in out_custom and 'single-use' in out_custom
    for refused in (refused_inline, refused_extra):
        assert 'never type the code on the command line' in refused
        assert otp not in refused
    for text in (out_default, listing, out_custom, refused_inline, refused_extra):
        assert otp not in text


async def test_live_session_otp_auto_retires_and_stays_redacted(tmp_store: RunStore, tmp_path: Path) -> None:
    """#396: OTP sent via {{cred:PARTEX_CRED_OTP}} works once, auto-retires, and never leaks."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    otp = '739154'
    seen_bodies: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'ok')

        def do_POST(self) -> None:
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length).decode()
            seen_bodies.append(body)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(f'accepted {otp}'.encode())

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        server_stub = type('Server', (), {'port': port, 'base_url': f'http://127.0.0.1:{port}'})()
        eng = engagement(
            tmp_path, server_stub, allowed_methods=['GET', 'HEAD', 'OPTIONS', 'POST'], max_write_requests=5
        )

        async def approve_all(action: Any) -> Decision:
            return Decision('approve', 'operator')

        async with live_session(eng, tmp_store, authorized=True) as session:
            control = ScopeControl(session)

            async def read_otp(_prompt: str) -> str | None:
                return otp

            control.read_secret = read_otp
            await control.handle_cred(['otp'])
            calls = [
                (
                    'http_request',
                    {
                        'method': 'POST',
                        'path': '/mfa',
                        'headers': {'Content-Type': 'application/json'},
                        'body': '{"otp": "{{cred:PARTEX_CRED_OTP}}"}',
                    },
                ),
                (
                    'http_request',
                    {
                        'method': 'POST',
                        'path': '/mfa',
                        'headers': {'Content-Type': 'application/json'},
                        'body': '{"otp": "{{cred:PARTEX_CRED_OTP}}", "retry": 1}',
                    },
                ),
            ]
            result = await drive(session, tmp_store, calls, write_gate=WriteGate(ask=approve_all))
            first, second = tool_returns(result.all_messages())
            run_id = session.run_id
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert seen_bodies == [f'{{"otp": "{otp}"}}']
    assert getattr(first, 'outcome', None) != 'failed'
    assert otp not in str(first.content) and REDACTED in str(first.content)
    assert getattr(second, 'outcome', None) == 'failed'
    assert 'no credentials are configured' in str(second.content)
    for ev in await tmp_store.evidence(run_id):
        assert otp not in ev.model_dump_json()
    for call in await tmp_store.tool_calls(run_id):
        assert otp not in json.dumps(call.args) + json.dumps(call.result)


async def test_live_session_csrf_headers_visible_in_response_and_redacted_in_export(
    tmp_store: RunStore, tmp_path: Path
) -> None:
    """#396: live http_request shows target-issued token headers; lookup_evidence and exports redact them."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    csrf_value = 'csrf-from-server-1234'
    xsrf_value = 'xsrf-from-server-5678'
    auth_value = 'auth-from-server-9012'
    cookie_value = 'server-cookie-9999'
    received_headers: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header('X-CSRF-Token', csrf_value)
            self.send_header('X-XSRF-Token', xsrf_value)
            self.send_header('X-Auth-Token', auth_value)
            self.send_header('Set-Cookie', f'sid={cookie_value}; HttpOnly; Secure')
            self.end_headers()
            self.wfile.write(b'ok')

        def do_POST(self) -> None:
            received_headers.append({k.lower(): v for k, v in self.headers.items()})
            self.rfile.read(int(self.headers.get('Content-Length', '0')))  # drain the body before replying
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'updated')

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        server_stub = type('Server', (), {'port': port, 'base_url': f'http://127.0.0.1:{port}'})()
        eng = engagement(
            tmp_path, server_stub, allowed_methods=['GET', 'HEAD', 'OPTIONS', 'POST'], max_write_requests=5
        )

        async def approve_all(action: Any) -> Decision:
            return Decision('approve', 'operator')

        async with live_session(eng, tmp_store, authorized=True) as session:
            result = await drive(
                session,
                tmp_store,
                [
                    ('http_request', {'method': 'GET', 'path': '/form'}),
                    (
                        'http_request',
                        {
                            'method': 'POST',
                            'path': '/submit',
                            'headers': {
                                'Content-Type': 'application/x-www-form-urlencoded',
                                'X-CSRF-Token': csrf_value,
                                'X-XSRF-Token': xsrf_value,
                                'X-Auth-Token': auth_value,
                            },
                            'body': 'a=1',
                        },
                    ),
                ],
                write_gate=WriteGate(ask=approve_all),
            )
            get_ret, post_ret = tool_returns(result.all_messages())
            run_id = session.run_id
            stored = await tmp_store.evidence(run_id)
            get_ev = next(e for e in stored if isinstance(e, HttpEvidence) and e.http.request.method == 'GET')
            (lookup_text,) = await drive_code(
                session, tmp_store, [f"print(await lookup_evidence(evidence_id='{get_ev.id}'))"]
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    # Live http_request output exposes target-issued auth/CSRF headers, never Set-Cookie values.
    live_text = str(get_ret.content)
    assert csrf_value in live_text and xsrf_value in live_text and auth_value in live_text
    assert cookie_value not in live_text
    assert getattr(post_ret, 'outcome', None) != 'failed'
    assert received_headers[0]['x-csrf-token'] == csrf_value
    assert received_headers[0]['x-xsrf-token'] == xsrf_value
    assert received_headers[0]['x-auth-token'] == auth_value

    # lookup_evidence independently redacts all three response headers and Set-Cookie values.
    import ast

    for secret in (csrf_value, xsrf_value, auth_value, cookie_value):
        assert secret not in lookup_text
    lookup_output = ast.literal_eval(lookup_text)['output']
    lookup_json = json.loads(lookup_output.split('>', 1)[1].rsplit('</partex_untrusted_data>', 1)[0])
    lookup_resp_headers = {k.lower(): v for k, v in lookup_json['http']['response']['headers']}
    assert lookup_resp_headers['x-csrf-token'] == REDACTED
    assert lookup_resp_headers['x-xsrf-token'] == REDACTED
    assert lookup_resp_headers['x-auth-token'] == REDACTED
    assert lookup_resp_headers['set-cookie'] == f'sid={REDACTED}; HttpOnly; Secure'

    # Default export independently redacts both GET response and POST request headers.
    exported = await export_run_data(tmp_store, run_id)
    exported_text = json.dumps(exported)
    for secret in (csrf_value, xsrf_value, auth_value, cookie_value):
        assert secret not in exported_text
    exported_get = next(e for e in exported['evidence'] if e['http']['request']['method'] == 'GET')
    exported_get_resp_headers = {k.lower(): v for k, v in exported_get['http']['response']['headers']}
    assert exported_get_resp_headers['x-csrf-token'] == REDACTED
    assert exported_get_resp_headers['x-xsrf-token'] == REDACTED
    assert exported_get_resp_headers['x-auth-token'] == REDACTED
    post_ev = next(e for e in exported['evidence'] if e['http']['request']['method'] == 'POST')
    post_req_headers = {k.lower(): v for k, v in post_ev['http']['request']['headers']}
    assert post_req_headers['x-csrf-token'] == REDACTED
    assert post_req_headers['x-xsrf-token'] == REDACTED
    assert post_req_headers['x-auth-token'] == REDACTED


def test_exchange_for_model_unmasks_only_live_token_headers_and_still_scrubs_secrets() -> None:
    """#396: _exchange_for_model unmasks only target-issued auth/CSRF headers while still scrubbing secrets."""
    secret = 'engagement-secret-value'
    evidence = HttpEvidence(
        id='ev_' + '0' * 32,
        source='test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url='http://app.test/form', headers=[], body=None),
            response=HttpResponse(
                status_code=200,
                headers=[
                    ('X-CSRF-Token', 'resp-csrf-live'),
                    ('X-XSRF-Token', 'resp-xsrf-live'),
                    ('X-Auth-Token', f'Bearer {secret}'),
                    ('Set-Cookie', 'sid=resp-cookie-val; HttpOnly'),
                    ('X-Other-Secret', 'must-stay-redacted'),
                ],
                body='ok',
            ),
        ),
        secret_fields=[
            '$.http.response.headers[0][1]',
            '$.http.response.headers[1][1]',
            '$.http.response.headers[2][1]',
            '$.http.response.headers[3][1]',
            '$.http.response.headers[4][1]',
        ],
    )
    shown = _exchange_for_model(evidence, secrets=(secret,))
    headers = {name.lower(): value for name, value in shown['response_headers']}
    assert headers['x-csrf-token'] == 'resp-csrf-live'
    assert headers['x-xsrf-token'] == 'resp-xsrf-live'
    assert headers['x-auth-token'] == f'Bearer {REDACTED}'
    assert headers['set-cookie'] == f'sid={REDACTED}; HttpOnly'
    assert headers['x-other-secret'] == REDACTED


async def test_otp_instructions_cover_all_model_facing_sites(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#396: instructions, docstring, session prompt, and skill point OTPs to /cred otp and forbid literal codes."""
    seen: dict[str, str] = {}
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        tester_deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        await agent.run('go', deps=tester_deps, model=_instruction_capturing_model(seen))

    docstring, skill = _credential_placeholder_sites()
    for text in (TESTER_INSTRUCTIONS, docstring, seen['instructions'], skill):
        assert '/cred otp' in text
        assert f'{{{{cred:{DEFAULT_OTP_NAME}}}}}' in text
        assert '{{cred:NAME}}' not in text
        assert 'literal' in text.lower() or 'raw code' in text.lower()


def _surface(base_url: str, count: int) -> tuple[SurfaceEntry, ...]:
    def entry(method: str, path: str, category: SurfaceCategory) -> SurfaceEntry:
        return SurfaceEntry(method, f'{base_url}{path}', category, 200, None, None, 'ev_capture')

    return (
        entry('GET', '/api/seen', 'api'),
        *(entry('GET', f'/api/{index}', 'api') for index in range(count)),
        entry('POST', '/api/login', 'state_changing'),
        entry('GET', '/chunk.js', 'script'),
    )


async def test_list_surface_filters_pages_and_marks_capture_and_observed_routes(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    load = 'import json\nasync def page(**kw):\n    raw = await list_surface(**kw)\n'
    load += '    assert raw.startswith(\'<partex_untrusted_data kind="surface">\')\n'
    load += "    return json.loads(raw[raw.index('{') : raw.rindex('}') + 1])\n"
    snippet = (
        load
        + """
first = await page(category='api', limit=2)
print(first['total'], first['next_offset'], [(e['observed'], e['sources']) for e in first['entries']])
last = await page(category='api', uncovered_only=True, offset=600, limit=1000)
print(last['total'], len(last['entries']), last['next_offset'])
print([e['url'].rsplit('/', 2)[1:] for e in (await page(method='post'))['entries']])
docs = await page(category='document')
print([(e['path'], e['sources']) for e in docs['entries']])
"""
    )
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        result = await drive(
            session,
            tmp_store,
            [('http_request', {'method': 'GET', 'path': '/api/seen'}), ('run_code', {'code': snippet})],
            seed_surface=_surface(target_app.base_url, 620),
        )
    out = str(tool_returns(result.all_messages())[-1].content)
    assert "621 2 [(True, ['capture', 'observed']), (False, ['capture'])]" in out
    assert '620 20 None' in out
    assert "[['api', 'login']]" in out
    assert "[('/', ['observed'])]" in out


async def test_session_context_summarizes_the_surface_by_category(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    seen: list[str] = []

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen.append(info.instructions or '')
        return ModelResponse(parts=[TextPart('done')])

    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        deps = TesterDeps(
            run_id=session.run_id,
            reader=tmp_store,
            session=session,
            store=tmp_store,
            seed_surface=_surface(target_app.base_url, 100),
        )
        await build_tester_agent('test').run('go', deps=deps, model=streaming(respond))
    assert '101 api, 1 state_changing, 0 document, 1 script, 0 static_asset' in seen[0]
    assert f'POST {target_app.base_url}/api/login [state_changing, 200]' in seen[0]
    assert seen[0].count('[api, 200]') == 15
    assert '/chunk.js' not in seen[0]
    assert 'list_surface' in seen[0]


async def test_surface_scrubs_credentials_before_framing_json(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = engagement(tmp_path, target_app)
    manifest_path = eng / 'engagement.json'
    manifest = json.loads(manifest_path.read_text())
    manifest['credentials'] = {'pin': 'PARTEX_CRED_SURFACE_PIN'}
    manifest_path.write_text(json.dumps(manifest))
    monkeypatch.setenv('PARTEX_CRED_SURFACE_PIN', '200')
    surface = (
        SurfaceEntry('GET', f'{target_app.base_url}/fixture?pin=%32%30%30', 'api', 200, None, None, 'ev_capture'),
    )
    snippet = """
import json
raw = await list_surface(category='api')
entry = json.loads(raw[raw.index('{') : raw.rindex('}') + 1])['entries'][0]
assert entry['url'].endswith('?pin=<redacted>')
assert entry['status_codes'] == [200]
assert entry['query_params'] == ['pin']
print('credential scrubbed')
"""
    async with live_session(eng, tmp_store, authorized=True, checks=()) as session:
        out = await drive_code(session, tmp_store, [snippet], seed_surface=surface)
        preview = _surface_context(surface, session)

    assert 'credential scrubbed' in out[0]
    assert 'pin=<redacted>' in preview
    assert '%32%30%30' not in preview


async def test_run_code_can_query_list_surface(tmp_store: RunStore, tmp_path: Path, target_app: Any) -> None:
    out, sent = await run_snippets(tmp_store, tmp_path, target_app, ['print(await list_surface())'])
    assert 'kind="surface"' in out[0]
    assert sent == 0


async def test_bundle_session_reviews_the_capture_offline_and_exposes_it(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#433: the capture gets its own passive run, readable as ``run='bundle'``, with credentials scrubbed."""
    monkeypatch.setenv('PARTEX_CRED_TEST', 'bundle-echoed-password')
    bundle = _write_bundle(tmp_path / 'bundle', 'seen bundle-echoed-password in the page')
    seen: dict[str, Any] = {}

    async def fake_chat(agent: Agent[TesterDeps, str], **kwargs: Any) -> None:
        deps = kwargs['deps']
        instructions: list[str] = []
        script = scripted(
            [
                ('run_code', {'code': "print(await list_findings(run='bundle'))\nprint(await list_runs())"}),
                ('run_code', {'code': "print(await list_evidence(run='bundle'))"}),
                (
                    'run_code',
                    {'code': f"print(await lookup_evidence(evidence_id={seen['evidence_id']!r}, run='bundle'))"},
                ),
            ]
        )

        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            instructions.append(info.instructions or '')
            return cast(ModelResponse, script.function(messages, info))  # ty: ignore[not-callable]

        result = await agent.run('go', deps=deps, model=streaming(respond))
        seen.update(deps=deps, instructions=instructions[0], returns=tool_returns(result.all_messages()))

    seen['evidence_id'] = load_bundle(bundle).evidence[0].id
    monkeypatch.setattr(partex.agent_adapter, 'chat', fake_chat)
    db = tmp_path / 'agent.db'
    directory = engagement(tmp_path, target_app)
    settings = json.loads((directory / 'engagement.json').read_text())
    settings['credentials'] = {'test': 'PARTEX_CRED_TEST'}
    (directory / 'engagement.json').write_text(json.dumps(settings))
    run_id = await run_agent(directory, db, TestModel(), authorized=True, checks=(), bundle=bundle, briefing=False)

    bundle_run_id = seen['deps'].bundle_run_id
    assert bundle_run_id and bundle_run_id != run_id
    findings, evidence, exchange = (str(part.content) for part in seen['returns'])
    assert '"imported_bundle": true' in findings
    assert 'header-security' in findings
    assert '/from-capture' in evidence and '/from-capture' in exchange
    assert 'bundle-echoed-password' not in exchange and '<redacted>' in exchange
    assert f"reviewed offline as run {bundle_run_id} (run='bundle'" in seen['instructions']
    async with await RunStore.open(db) as store:
        runs = await store.list_runs()
        assert [run.id for run in runs] == [bundle_run_id, run_id]
        assert runs[0].input_kind == 'bundle' and runs[0].requests_spent == 0
    assert not [request for request in target_app.requests if 'from-capture' in str(request)]


async def test_bundle_read_scrubs_credentials_before_json_framing(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A credential matching a JSON integer (e.g. ``200``) is redacted in strings without corrupting JSON."""
    monkeypatch.setenv('PARTEX_CRED_PIN', '200')
    bundle = _write_bundle(tmp_path / 'bundle', 'pin=200')
    evidence_id = load_bundle(bundle).evidence[0].id
    seen: dict[str, Any] = {}
    snippet = f"""
import json
raw = await lookup_evidence(evidence_id={evidence_id!r}, run='bundle')
parsed = json.loads(raw[raw.index('{{') : raw.rindex('}}') + 1])
assert parsed['http']['response']['status_code'] == 200
assert parsed['http']['response']['body'] == 'pin=<redacted>'
print('bundle credential scrubbed')
"""

    async def fake_chat(agent: Agent[TesterDeps, str], **kwargs: Any) -> None:
        script = scripted([('run_code', {'code': snippet})])

        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            return cast(ModelResponse, script.function(messages, info))  # ty: ignore[not-callable]

        result = await agent.run('go', deps=kwargs['deps'], model=streaming(respond))
        seen['returns'] = tool_returns(result.all_messages())

    monkeypatch.setattr(partex.agent_adapter, 'chat', fake_chat)
    directory = engagement(tmp_path, target_app)
    settings = json.loads((directory / 'engagement.json').read_text())
    settings['credentials'] = {'pin': 'PARTEX_CRED_PIN'}
    (directory / 'engagement.json').write_text(json.dumps(settings))
    await run_agent(
        directory, tmp_path / 'agent.db', TestModel(), authorized=True, checks=(), bundle=bundle, briefing=False
    )

    assert 'bundle credential scrubbed' in str(seen['returns'][0].content)


async def test_unauthorized_bundle_session_writes_no_passive_run(tmp_path: Path, target_app: Any) -> None:
    db = tmp_path / 'agent.db'
    with pytest.raises(LiveSessionRefused):
        await run_agent(
            engagement(tmp_path, target_app),
            db,
            TestModel(),
            authorized=False,
            bundle=_write_bundle(tmp_path / 'bundle', 'ok'),
            briefing=False,
        )
    async with await RunStore.open(db) as store:
        assert [run for run in await store.list_runs() if run.input_kind == 'bundle'] == []


def _write_bundle(root: Path, body: str) -> Path:
    """A one-exchange bundle whose HTML response lacks security headers."""
    (root / 'evidence').mkdir(parents=True)
    record = {
        'kind': 'http_exchange',
        'http': {
            'request': {'method': 'GET', 'url': 'https://app.example.test/from-capture', 'headers': []},
            'response': {'status_code': 200, 'headers': [['Content-Type', 'text/html']], 'body': body},
        },
    }
    (root / 'evidence' / '0001.json').write_text(json.dumps(record))
    manifest = {
        'schema_version': 1,
        'target': {'name': 'target', 'base_url': 'https://app.example.test'},
        'evidence_files': ['evidence/0001.json'],
    }
    (root / 'bundle.json').write_text(json.dumps(manifest))
    return root


async def test_tool_output_limits_truncates_oversized_return_with_marker(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#210: oversized returns truncate with saved-evidence recovery; exact repeats are refused and recoverable."""
    big_batch = [{'method': 'GET', 'path': f'/p{i}?q=' + ('x' * 220)} for i in range(BATCH_MAX_ITEMS)]
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        step = 0
        requests_after_first = 0
        requests_after_repeat = 0

        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            nonlocal step, requests_after_first, requests_after_repeat
            del info
            step += 1
            if step == 1:
                return ModelResponse(parts=[ToolCallPart('run_code', {'code': "'X' * 12000"}, tool_call_id='c1')])
            if step == 2:
                return ModelResponse(
                    parts=[ToolCallPart('http_request_batch', {'requests': big_batch}, tool_call_id='c2')]
                )
            if step == 3:
                requests_after_first = len(target_app.requests)
                # Repeat the exact same batch; ToolBudgets must refuse it without hitting target_app again.
                return ModelResponse(
                    parts=[ToolCallPart('http_request_batch', {'requests': big_batch}, tool_call_id='c3')]
                )
            if step == 4:
                requests_after_repeat = len(target_app.requests)
                # Use list_evidence() inside run_code to discover an omitted ID and read it with lookup_evidence().
                batch_preview = str(tool_returns(messages)[1].content)
                snippet = (
                    'import json\n'
                    'listing = await list_evidence()\n'
                    "rows = json.loads(listing.split('>', 1)[1].rsplit('<', 1)[0])\n"
                    f'preview = {batch_preview!r}\n'
                    "missing = [r['id'] for r in rows if r['id'] not in preview]\n"
                    'assert missing\n'
                    'await lookup_evidence(evidence_id=missing[0])'
                )
                return ModelResponse(parts=[ToolCallPart('run_code', {'code': snippet}, tool_call_id='c4')])
            return ModelResponse(parts=[TextPart('done')])

        result = await agent.run('go', deps=deps, model=streaming(respond))
        stored_ids = {item.id for item in await tmp_store.evidence(session.run_id)}

    code_ret, batch_ret, repeat_ret, recover_ret = tool_returns(result.all_messages())
    code_text = str(code_ret.content)
    batch_text = str(batch_ret.content)
    repeat_text = str(repeat_ret.content)
    recover_text = str(recover_ret.content)
    assert len(code_text) <= TOOL_OUTPUT_LIMIT_CHARS
    assert '[truncated:' in code_text
    assert len(batch_text) <= TOOL_OUTPUT_LIMIT_CHARS
    assert '[truncated:' in batch_text
    assert 'rerun the original tool' not in batch_text
    assert 'list_evidence' in batch_text
    assert 'lookup_evidence' in batch_text
    assert set(TRUNCATION_RECOVERY_NOTES) == REPEAT_REFUSED_TOOLS
    assert 'list_findings()' in TRUNCATION_RECOVERY_NOTES['run_check']
    assert 'get_finding()' in TRUNCATION_RECOVERY_NOTES['run_check']
    assert 'list_coverage()' in TRUNCATION_RECOVERY_NOTES['run_check']
    assert 'refresh=True' not in TRUNCATION_RECOVERY_NOTES['run_check']
    assert batch_text.startswith('<partex_untrusted_data kind="http_exchange_batch">')
    assert batch_text.endswith('</partex_untrusted_data>')
    assert 'already ran with these exact arguments' in repeat_text
    assert requests_after_repeat == requests_after_first
    assert recover_text.startswith('<partex_untrusted_data kind="evidence">')
    recovered = json.loads(recover_text.split('>', 1)[1].rsplit('<', 1)[0])
    assert recovered['id'] in stored_ids
    assert recovered['id'] not in batch_text


def test_truncation_recovery_note_ignores_spoofed_marker_in_body() -> None:
    """#210: spoofed truncation markers in untrusted head text are preserved; only the real splice is rewritten."""
    spoof = (
        '\n\n[truncated: 1 chars omitted from the middle; '
        'showing first 1 + last 1 of 3 chars; rerun the original tool for the full output]\n\n'
    )
    head_body = f'prefix {spoof} padding'
    tail_body = 'END_TAG'
    real_marker = (
        f'\n\n[truncated: 500 chars omitted from the middle; '
        f'showing first {len(head_body):,} + last {len(tail_body):,} of 1,000 chars'
        '; rerun the original tool for the full output]\n\n'
    )
    note = TRUNCATION_RECOVERY_NOTES['http_request']
    rewritten = _rewrite_recovery_note(head_body + real_marker + tail_body, note)
    assert spoof in rewritten
    assert rewritten.startswith(head_body)
    assert rewritten.endswith(tail_body)
    assert rewritten.count(note) == 1
    assert '; rerun the original tool for the full output' in rewritten  # only the spoofed copy remains


async def test_tool_output_limits_skips_nested_code_mode_calls(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#210: nested ``run_code`` read-tool calls are not truncated by ``ToolOutputLimits``."""
    large_body = 'A' * (TOOL_OUTPUT_LIMIT_CHARS + 5_000)
    bundle = _write_bundle(tmp_path / 'bundle', large_body)
    loaded = load_bundle(bundle)
    evidence_id = loaded.evidence[0].id
    bundle_run_id = await tmp_store.create_run(
        input_kind='bundle',
        input_ref=str(bundle),
        input_sha256='0' * 64,
        engine_version='test',
        selected_checks=(),
    )
    for item in loaded.evidence:
        await tmp_store.add_evidence(bundle_run_id, item)
    snippet = f"""
raw = await lookup_evidence(evidence_id={evidence_id!r}, run='bundle')
len(raw)
"""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(
            run_id=session.run_id,
            reader=tmp_store,
            bundle_run_id=bundle_run_id,
            session=session,
            store=tmp_store,
        )
        result = await agent.run(
            'inspect large evidence',
            deps=deps,
            model=scripted([('run_code', {'code': snippet})]),
        )
    (code_ret,) = tool_returns(result.all_messages())
    assert int(str(code_ret.content)) > TOOL_OUTPUT_LIMIT_CHARS


async def test_tool_budgets_refuses_exact_repeats_without_hitting_target(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#210: exact repeated probes are refused before hitting the target, while distinct args and nested reads run."""
    async with live_session(
        engagement(tmp_path, target_app), tmp_store, authorized=True, checks=('version-disclosure',)
    ) as session:
        before = [r for r in target_app.requests if r['path'].startswith('/robots.txt')]
        calls = [
            ('http_request', {'method': 'GET', 'path': '/robots.txt'}),
            ('http_request', {'method': 'GET', 'path': '/robots.txt'}),
            ('http_request', {'method': 'GET', 'path': '/robots.txt?v=2'}),
            ('run_check', {'check_id': 'version-disclosure'}),
            ('run_check', {'check_id': 'version-disclosure'}),
            ('run_check', {'check_id': 'version-disclosure', 'refresh': True}),
            ('run_code', {'code': 'a = await list_findings(); b = await list_findings(); (len(a), len(b))'}),
            ('run_code', {'code': 'c = await list_findings(); len(c)'}),
        ]
        result = await drive(session, tmp_store, calls)
        after = [r for r in target_app.requests if r['path'].startswith('/robots.txt')]
    req1, req2, req3, chk1, chk2, chk3, code1, code2 = tool_returns(result.all_messages())
    # Two http_request calls hit the target (/robots.txt and /robots.txt?v=2), plus one probe from refresh=True.
    # Neither repeated call (http_request or run_check) reaches the target.
    assert [r['path'] for r in after[len(before) :]] == ['/robots.txt', '/robots.txt?v=2', '/robots.txt']
    assert 'already ran with these exact arguments' not in str(req1.content)
    assert 'already ran with these exact arguments' in str(req2.content)
    assert 'already ran with these exact arguments' not in str(req3.content)
    assert 'already ran with these exact arguments' not in str(chk1.content)
    assert 'already ran with these exact arguments' in str(chk2.content)
    assert 'already ran with these exact arguments' not in str(chk3.content)
    assert 'already ran with these exact arguments' not in str(code1.content)
    assert 'already ran with these exact arguments' not in str(code2.content)


async def test_goal_reanchor_fires_periodically_without_changing_instruction_prefix(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#210: ``GoalReanchor`` fires every ``GOAL_REANCHOR_INTERVAL`` steps without mutating static instructions."""
    seen_instructions: list[str] = []
    seen_reminders: list[list[str]] = []
    step = 0

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal step
        seen_instructions.append(info.instructions or '')
        seen_reminders.append(
            [
                str(part.content)
                for message in messages
                for part in getattr(message, 'parts', ())
                if "Re-read the user's original request" in str(getattr(part, 'content', ''))
            ]
        )
        step += 1
        if step <= GOAL_REANCHOR_INTERVAL:
            return ModelResponse(
                parts=[ToolCallPart('run_code', {'code': f'{step} + {step}'}, tool_call_id=f'c{step}')]
            )
        return ModelResponse(parts=[TextPart('done')])

    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        result = await agent.run('keep focused on robots.txt', deps=deps, model=streaming(respond))

    assert len(seen_instructions) == GOAL_REANCHOR_INTERVAL + 1
    assert len(set(seen_instructions)) == 1
    assert all(not rems for rems in seen_reminders[: GOAL_REANCHOR_INTERVAL - 1])
    assert len(seen_reminders[GOAL_REANCHOR_INTERVAL - 1]) == 1
    assert seen_reminders[GOAL_REANCHOR_INTERVAL] == []
    reanchor_parts = [
        p
        for m in result.all_messages()
        for p in m.parts
        if isinstance(p, ReminderPart) and "Re-read the user's original request" in str(p.content)
    ]
    assert len(reanchor_parts) == 1
    assert reanchor_parts[0].scope == 'request'


async def test_session_context_stays_byte_identical_across_http_and_write_turns(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """#492: HTTP/write sends update a request-scoped tail reminder without mutating standing ``session_context``."""
    eng = engagement(tmp_path, target_app, allowed_methods=['GET', 'HEAD', 'OPTIONS', 'POST'], max_write_requests=4)
    seen_instructions: list[str] = []
    seen_budget_reminders: list[list[str]] = []
    planned_calls: list[tuple[str, dict[str, Any]]] = [
        ('http_request', {'method': 'GET', 'path': '/robots.txt'}),
        (
            'http_request_batch',
            {'requests': [{'method': 'GET', 'path': '/'}, {'method': 'HEAD', 'path': '/robots.txt'}]},
        ),
        ('download_asset', {'path': '/robots.txt'}),
        (
            'http_request',
            {'method': 'POST', 'path': '/echo', 'headers': {'Content-Type': 'text/plain'}, 'body': 'probe'},
        ),
    ]
    step = 0

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal step
        seen_instructions.append(info.instructions or '')
        seen_budget_reminders.append(
            [
                str(getattr(part, 'content', ''))
                for message in messages
                for part in getattr(message, 'parts', ())
                if 'Engagement budget:' in str(getattr(part, 'content', ''))
            ]
        )
        if step < len(planned_calls):
            tool_name, tool_args = planned_calls[step]
            step += 1
            return ModelResponse(parts=[ToolCallPart(tool_name, tool_args, tool_call_id=f'call_{step}')])
        return ModelResponse(parts=[TextPart('done')])

    gate = WriteGate(ask=lambda action: _instant_approval())

    async with live_session(eng, tmp_store, authorized=True, checks=()) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store, write_gate=gate)
        result = await agent.run('probe target', deps=deps, model=streaming(respond))

        assert len(seen_instructions) == len(planned_calls) + 1
        # Standing system instructions never change when requests_spent / writes_spent advance.
        assert len(set(seen_instructions)) == 1
        (policy,) = policy_statements(result.all_messages())  # and none of the sends recorded another statement
        assert 'Allowed methods GET, HEAD, OPTIONS, POST (write ceiling 4)' in str(policy.content)
        assert 'ceiling' not in seen_instructions[0]
        assert 'requests used' not in seen_instructions[0]
        assert 'write requests used' not in seen_instructions[0]

        # Each model request sees exactly one live request-scoped budget reminder (older ones are cleared).
        assert [len(items) for items in seen_budget_reminders] == [1, 1, 1, 1, 1]
        expected_lines = [
            'Engagement budget: requests used 1 of 100; write requests used 0 of 4.',
            'Engagement budget: requests used 2 of 100; write requests used 0 of 4.',
            'Engagement budget: requests used 4 of 100; write requests used 0 of 4.',
            'Engagement budget: requests used 5 of 100; write requests used 0 of 4.',
            'Engagement budget: requests used 6 of 100; write requests used 1 of 4.',
        ]
        for items, expected in zip(seen_budget_reminders, expected_lines, strict=True):
            assert expected in items[0]
        budget_parts = [
            p
            for m in result.all_messages()
            for p in m.parts
            if isinstance(p, ReminderPart) and 'Engagement budget:' in str(p.content)
        ]
        assert len(budget_parts) == 5
        assert all(p.scope == 'request' for p in budget_parts)

        # Lowering max_requests via /budget changes only the reminder, which flags the lowered ceiling.
        await session.amend_request_budget(3, confirmed_by='test')
        after_instructions, after_reminders = await _prompt_given_to_model(session, tmp_store)
        assert after_instructions == seen_instructions[0]
        assert any('requests used 6 of 3 (ceiling lowered during the run)' in r for r in after_reminders)


async def _instant_approval() -> Decision:
    return Decision(choice='approve', source='operator')


def test_tester_web_search_guidance_instructs_stack_first_progressive_queries() -> None:
    """#500: the tester prompt and web_search docstring guide benign stack/docs-first queries and narrowing."""
    enabled = build_tester_agent('test', web_search_enabled=True)
    instruction = enabled._instructions[0].instruction
    assert isinstance(instruction, str)
    for text in (instruction, web_search.__doc__ or ''):
        assert 'benign, factual query' in text
        assert 'release notes' in text
        assert 'narrow' in text


async def test_format_baseline_summary_empty_and_bounded_with_secret_scrubbing(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #517 follow-up: format_baseline_summary digests baseline state without bodies, subjects, or secrets."""
    from partex.models import Finding

    secret = 'b4s3l1n3-s3cr3t'
    monkeypatch.setenv('PARTEX_CRED_BASE', secret)
    eng = engagement(tmp_path, target_app)
    manifest_path = eng / 'engagement.json'
    manifest = json.loads(manifest_path.read_text())
    manifest['credentials'] = {'base': 'PARTEX_CRED_BASE'}
    manifest_path.write_text(json.dumps(manifest))
    async with live_session(eng, tmp_store, authorized=True, checks=(), initial_pass=False) as session:
        assert format_baseline_summary(session, []) is None

        for i in range(22):
            await session.request('GET', f'{session.engagement.target.base_url}robots.txt?k={i}&s={secret}')
        session.initial_checks_ran.append('header-security')
        session.initial_checks_skipped.append('openapi-spec-review')
        findings = [
            Finding(
                id=f'fn_{i:016x}',
                check_id='header-security',
                check_version='0.1',
                title=f'Title {i} {secret}',
                severity='low',
                status='reported',
                subject=f'SUBJECT_SENTINEL_{i}',
                description='desc',
                remediation='fix',
                evidence_ids=[session.captured[0].id],
            )
            for i in range(12)
        ]
        summary = format_baseline_summary(session, findings)
        assert summary is not None
        assert 'Captured baseline exchanges (22):' in summary
        assert '... and 2 more captured exchanges' in summary
        assert 'Initial checks run: header-security' in summary
        assert 'Initial checks skipped: openapi-spec-review' in summary
        assert 'Baseline findings: 12' in summary
        assert '... and 2 more findings' in summary
        assert secret not in summary
        assert 'SUBJECT_SENTINEL_' not in summary

        # Confirm build_tester_agent appends baseline_summary to static instructions and keeps them cache-stable.
        seen_instructions: list[str] = []

        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            seen_instructions.append(info.instructions or '')
            if len(seen_instructions) == 1:
                return ModelResponse(
                    parts=[ToolCallPart('http_request', {'method': 'GET', 'path': '/robots.txt'}, tool_call_id='c1')]
                )
            return ModelResponse(parts=[TextPart('done')])

        agent: Agent[TesterDeps, str] = build_tester_agent('test', baseline_summary=summary)
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        await agent.run('go', deps=deps, model=streaming(respond))
        assert len(seen_instructions) == 2
        assert seen_instructions[0] == seen_instructions[1]
        assert 'kind="baseline_summary"' in seen_instructions[0]


async def test_duplicate_http_request_appends_lookup_evidence_nudge_and_respects_headers(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """Duplicate safe GET appends a trailing lookup_evidence note; differing headers do not."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        first_id = session.captured[0].id
        before = len(target_app.requests)
        result = await drive(
            session,
            tmp_store,
            [
                ('http_request', {'method': 'GET', 'path': '/'}),
                ('http_request', {'method': 'GET', 'path': '/', 'headers': {'Origin': 'https://example.test'}}),
            ],
        )
        dup_ret, hdr_ret = (str(p.content) for p in tool_returns(result.all_messages()))
        assert len(target_app.requests) == before + 2
        assert dup_ret.startswith('<partex_untrusted_data kind="http_exchange"')
        assert 'already captured in this run as' in dup_ret
        assert f"lookup_evidence(evidence_id='{first_id}')" in dup_ret
        assert 'already captured in this run as' not in hdr_ret


async def test_session_context_lists_installed_checks_and_stays_byte_identical(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    """PR #517 follow-up: session_context lists installed check IDs without breaking turn-to-turn cache stability."""
    async with live_session(engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        seen_instructions: list[str] = []

        def respond(_messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            seen_instructions.append(info.instructions or '')
            if len(seen_instructions) == 1:
                return ModelResponse(
                    parts=[ToolCallPart('http_request', {'method': 'GET', 'path': '/robots.txt'}, tool_call_id='c1')]
                )
            return ModelResponse(parts=[TextPart('done')])

        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        await agent.run('go', deps=deps, model=streaming(respond))
        assert len(seen_instructions) == 2
        assert seen_instructions[0] == seen_instructions[1]
        expected_checks = ', '.join(sorted(session.registry))
        assert f'Installed checks (for run_check): {expected_checks}.' in seen_instructions[0]


def test_markdown_report_details_artifacts_configs_and_paired_verifications() -> None:
    finding = {
        'id': 'fn_one',
        'check_id': 'js-analysis',
        'check_version': '1',
        'severity': 'low',
        'subject': 'script `app.js`',
        'title': 'Title',
        'description': 'Full description.',
        'remediation': 'Full remediation.',
        'evidence_ids': ['ev_artifact', 'ev_config', 'ev_gone'],
        'status': 'verified',
    }
    verification = {
        'id': 'vf_one',
        'finding_id': 'fn_one',
        'verdict': 'confirmed',
        'detail': 'Seen again.',
        'counterevidence': 'None found.',
        'requests': ['ev_replay'],
    }
    artifact = {
        'url': 'https://app.test/app.js',
        'status_code': 200,
        'content_type': 'text/javascript',
        'sha256': 'a' * 64,
        'size_bytes': 12,
    }
    config = {'path': 'app.ini', 'format': 'config', 'content': 'debug=true'}
    payload = {
        'run': {
            'state': 'checks_complete',
            'engine_version': '0.1.0',
            'input_kind': 'engagement',
            'input_ref': 'eng',
            'selected_checks': [],
            'requests_spent': 3,
            'write_requests_spent': 1,
            'model': 'some-model',
            'model_calls': 2,
            'input_tokens': 10,
            'output_tokens': 5,
            'scope_snapshot': {'hosts': ['app.test'], 'ports': [443], 'path_prefixes': ['/'], 'exclusions': ['/reset']},
            'error': None,
        },
        'findings': [finding],
        'evidence': [
            {'id': 'ev_artifact', 'kind': 'artifact', 'artifact': artifact},
            {'id': 'ev_config', 'kind': 'config_excerpt', 'config': config},
        ],
        'verifications': [verification],
        'coverage': [],
        'tool_calls': [{'tool': 'http_request_batch', 'args': {}, 'result': {'refused': 0, 'errored': 2}}],
    }
    report = render_markdown_report(payload, 'run_x')

    section = report.split('### Title (low)')[1].split('## Tool calls')[0]
    for expected in (
        '**confirmed** (vf_one)',
        'Counterevidence: None found.',
        'Replay evidence: ev_replay',
        '- Content type: `text/javascript`',
        'debug=true',
        '- ev_gone: not in this export',
    ):
        assert expected in section
    assert '- Scope exclusions: `/reset`' in report
    assert 'Calls: 2   Tokens in/out: 10/5' in report
    assert 'Write requests spent: 1' in report
    assert '| http_request_batch | 1 | 0 | 1 |' in report
