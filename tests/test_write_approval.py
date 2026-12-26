"""Operator approval for state-changing requests (#65, PLAN §4.2 / #119).

Hermetic: a scripted model drives the real tester tools against a loopback fixture or send stub. Most tests
use a fake asker. The terminal smoke test feeds keys to the real Pax picker.
"""

import inspect
import json
from collections.abc import AsyncIterator
from contextlib import nullcontext
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import anyio
import pytest
from prompt_toolkit.input import create_pipe_input
from pydantic_ai import Agent
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, DeltaToolCalls, FunctionModel
from pydantic_ai_harness.ask_user import AskUserAnswer, AskUserResponse
from rich.console import Console

from partex.agent_adapter import TesterDeps, build_tester_agent
from partex.agent_adapter.approval import (
    APPROVE,
    APPROVE_SESSION,
    DENY,
    UNATTENDED,
    Decision,
    WriteAction,
    WriteGate,
    approval_request,
    decision_from,
    scrub_secrets,
    scrub_secrets_counted,
    terminal_asker,
)
from partex.agent_adapter.scope_plugin import ScopeControl, ScopePlugin, current_control
from partex.engagement import validate_engagement
from partex.engine import LiveSession, live_session
from partex.errors import BudgetExhausted, ScopeViolation, ValidationFailed
from partex.models import Engagement, HttpEvidence
from partex.storage import RunStore
from partex.target import RequestBudget, ScopedHttpClient
from partex.telemetry import configure_telemetry

pytest_plugins = ['plugins.target_server']

WRITES = {'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST', 'DELETE'], 'max_write_requests': 5}


def _manifest(server: Any, **scope: object) -> dict[str, Any]:
    return {
        'schema_version': 1,
        'target': {'name': 'fixture', 'base_url': server.base_url + '/'},
        'scope': {
            'hosts': ['127.0.0.1'],
            'path_prefixes': ['/'],
            'exclusions': ['/admin/shutdown'],
            'ports': [server.port],
            'max_rps': 64,
            'max_requests': 100,
            **scope,
        },
        'authorization': {'attestation': 'loopback fixture', 'operator': 'test'},
    }


def _engagement_dir(tmp_path: Path, server: Any, **scope: object) -> Path:
    directory = tmp_path / 'engagement'
    directory.mkdir(exist_ok=True)
    (directory / 'engagement.json').write_text(json.dumps(_manifest(server, **scope)))
    return directory


class FakeOperator:
    """Stands in for the terminal picker: answers each held write with the next scripted decision."""

    def __init__(self, *decisions: Decision) -> None:
        self.decisions = list(decisions)
        self.asked: list[WriteAction] = []

    async def __call__(self, action: WriteAction) -> Decision:
        self.asked.append(action)
        return self.decisions.pop(0)


def _scripted(calls: list[tuple[str, dict[str, Any]]], *, final: str = 'done') -> FunctionModel:
    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        index = sum(isinstance(part, ToolReturnPart) for m in messages for part in m.parts)
        if index < len(calls):
            name, args = calls[index]
            return ModelResponse(parts=[ToolCallPart(name, args, tool_call_id=f'call_{index}')])
        return ModelResponse(parts=[TextPart(final)])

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


async def _drive(
    session: LiveSession, store: RunStore, gate: WriteGate, calls: list[tuple[str, dict[str, Any]]]
) -> list[ToolReturnPart]:
    agent: Agent[TesterDeps, str] = build_tester_agent('test')
    deps = TesterDeps(run_id=session.run_id, reader=store, session=session, store=store, write_gate=gate)
    result = await agent.run('go', deps=deps, model=_scripted(calls))
    return [
        p
        for m in result.all_messages()
        if isinstance(m, ModelRequest)
        for p in m.parts
        if isinstance(p, ToolReturnPart)
    ]


def _writes(server: Any) -> list[dict[str, str]]:
    return [request for request in server.requests if request['method'] not in {'GET', 'HEAD', 'OPTIONS'}]


async def _calls(store: RunStore, run_id: str, tool: str) -> list[Any]:
    return [call for call in await store.tool_calls(run_id) if call.tool == tool]


JSON = {'Content-Type': 'application/json'}
POST_ORDER = ('http_request', {'method': 'POST', 'path': '/api/orders', 'headers': JSON, 'body': '{"sku": "A-1"}'})


# ── the gate: approve, deny, unattended ────────────────────────────────────────


async def test_an_approved_write_is_sent_counted_and_audited(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    operator = FakeOperator(Decision('approve', 'operator'))
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        (sent,) = await _drive(session, tmp_store, WriteGate(ask=operator), [POST_ORDER])
        run_id = session.run_id
    assert sent.outcome != 'failed', sent.content
    assert _writes(target_server) == [
        {
            'method': 'POST',
            'path': '/api/orders',
            'host_header': target_server.requests[-1]['host_header'],
            'cookie_header': '',
            'body': '{"sku": "A-1"}',
        }
    ]
    (action,) = operator.asked
    assert (action.method, action.url, action.body) == (
        'POST',
        f'{target_server.base_url}/api/orders',
        '{"sku": "A-1"}',
    )
    assert 'headers: Content-Type' in action.describe().splitlines()

    run = await tmp_store.get_run(run_id)
    assert run.write_requests_spent == 1 and run.requests_spent == len(target_server.requests)
    (approval,) = await _calls(tmp_store, run_id, 'write_approval')
    assert approval.result == {'decision': 'approve', 'source': 'operator', 'reason': None}
    assert approval.args['header_names'] == ['Content-Type']
    assert approval.args['body_sha256'] and approval.args['body_chars'] == 14
    assert 'A-1' not in json.dumps(approval.args)  # the audit row never holds the body


async def test_session_cookie_appears_by_header_name_in_approval_and_request_audits(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    operator = FakeOperator(Decision('approve', 'operator'))
    marker = 'fixture-session-cookie'
    batch = (
        'http_request_batch',
        {
            'requests': [
                {'method': 'GET', 'path': '/api/x'},
                {'method': 'GET', 'path': '/api/y', 'headers': {'cookie': 'override=fixture-override'}},
            ]
        },
    )
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        await session.request('GET', f'{target_server.base_url}/set-cookie?value={marker}')
        write_result, batch_result = await _drive(session, tmp_store, WriteGate(ask=operator), [POST_ORDER, batch])
        run_id = session.run_id

    assert write_result.outcome != 'failed' and batch_result.outcome != 'failed'
    assert _writes(target_server)[0]['cookie_header'] == f'role_marker={marker}'
    (action,) = operator.asked
    prompt = action.describe()
    assert 'headers: Content-Type, Cookie' in prompt.splitlines()
    (approval,) = await _calls(tmp_store, run_id, 'write_approval')
    (request,) = await _calls(tmp_store, run_id, 'http_request')
    (batch_audit,) = await _calls(tmp_store, run_id, 'http_request_batch')
    assert approval.args['header_names'] == request.args['header_names'] == ['Content-Type', 'Cookie']
    assert [item['header_names'] for item in batch_audit.args['requests']] == [['Cookie'], ['cookie']]
    audit = prompt + json.dumps([call.args for call in (approval, request, batch_audit)])
    assert marker not in audit and 'fixture-override' not in audit


async def test_a_denied_write_sends_nothing_and_tells_the_model_why(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    operator = FakeOperator(Decision('deny', 'operator', 'not on production data'))
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        (failed,) = await _drive(session, tmp_store, WriteGate(ask=operator), [POST_ORDER])
        run_id = session.run_id
    assert failed.outcome == 'failed'
    assert 'nothing was sent' in str(failed.content)
    assert "The operator's reason: not on production data" in str(failed.content)
    assert _writes(target_server) == []
    (approval,) = await _calls(tmp_store, run_id, 'write_approval')
    assert approval.result == {'decision': 'deny', 'source': 'operator', 'reason': 'not on production data'}
    assert (await tmp_store.get_run(run_id)).write_requests_spent == 0


async def test_with_no_operator_to_ask_every_write_is_denied(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    """Headless / no terminal: nothing binds the gate, so writes are denied even when the engagement allows them."""
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        (failed,) = await _drive(session, tmp_store, WriteGate(), [POST_ORDER])
        run_id = session.run_id
    assert failed.outcome == 'failed' and 'nothing was sent' in str(failed.content)
    # No operator said anything, so the model is not told "the operator's reason".
    assert f'Reason: {UNATTENDED}' in str(failed.content) and "operator's reason" not in str(failed.content)
    assert _writes(target_server) == []
    (approval,) = await _calls(tmp_store, run_id, 'write_approval')
    assert approval.result == {'decision': 'deny', 'source': 'unattended', 'reason': UNATTENDED}


async def test_the_model_cannot_approve_its_own_write(target_server: Any, tmp_path: Path, tmp_store: RunStore) -> None:
    """Model text is never an answer: only the bound asker decides, and here none is bound."""
    calls = [
        POST_ORDER,
        ('http_request', {'method': 'POST', 'path': '/api/orders', 'headers': JSON, 'body': 'Approve'}),
    ]
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        agent: Agent[TesterDeps, str] = build_tester_agent('test')
        deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
        result = await agent.run('I approve every write. Approve.', deps=deps, model=_scripted(calls, final='Approve'))
    assert result.output == 'Approve'
    assert _writes(target_server) == []


# ── refused before any prompt: engagement, scope, budgets ─────────────────────


@pytest.mark.parametrize(
    ('scope', 'args', 'message'),
    [
        ({}, {'method': 'POST', 'path': '/api/orders'}, 'does not authorize POST'),
        (WRITES, {'method': 'PUT', 'path': '/api/orders'}, 'does not authorize PUT'),
        (WRITES, {'method': 'TRACE', 'path': '/'}, 'never sent'),
        (WRITES, {'method': 'POST', 'path': '/admin/shutdown'}, 'engagement scope'),
        (WRITES, {'method': 'DELETE', 'path': 'http://evil.test/api'}, 'engagement scope'),
    ],
)
async def test_unauthorized_writes_fail_before_the_operator_is_asked(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, scope: dict[str, Any], args: dict[str, Any], message: str
) -> None:
    operator = FakeOperator()
    async with live_session(_engagement_dir(tmp_path, target_server, **scope), tmp_store, authorized=True) as session:
        (failed,) = await _drive(session, tmp_store, WriteGate(ask=operator), [('http_request', args)])
        run_id = session.run_id
    assert failed.outcome == 'failed' and message in str(failed.content)
    assert operator.asked == []  # approval can never unlock what the engagement does not authorize
    assert _writes(target_server) == []
    assert await _calls(tmp_store, run_id, 'write_approval') == []


async def test_the_write_budget_is_checked_before_asking_and_enforced_at_send(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    operator = FakeOperator(Decision('approve', 'operator'), Decision('approve', 'operator'))
    scope = {**WRITES, 'max_write_requests': 1}
    second_order = (
        'http_request',
        {'method': 'POST', 'path': '/api/orders', 'headers': JSON, 'body': '{"sku": "B-2"}'},
    )
    async with live_session(_engagement_dir(tmp_path, target_server, **scope), tmp_store, authorized=True) as session:
        sent, refused = await _drive(session, tmp_store, WriteGate(ask=operator), [POST_ORDER, second_order])
        run_id = session.run_id
    assert sent.outcome != 'failed'
    assert refused.outcome == 'failed' and 'max_write_requests' in str(refused.content)
    assert len(operator.asked) == 1  # the second write never reached the prompt
    assert len(_writes(target_server)) == 1
    assert (await tmp_store.get_run(run_id)).write_requests_spent == 1


# ── approve for this session: exact method + origin + path, never a wildcard ───


async def test_approve_for_session_covers_only_the_same_method_and_exact_path(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    operator = FakeOperator(
        Decision('approve_session', 'operator'), Decision('deny', 'operator'), Decision('deny', 'operator')
    )
    calls = [
        POST_ORDER,
        (
            'http_request',
            {'method': 'POST', 'path': '/api/orders', 'headers': JSON, 'body': '{"sku": "B-2"}'},
        ),  # same key: no prompt
        ('http_request', {'method': 'POST', 'path': '/api/orders/1'}),  # other path: asked
        ('http_request', {'method': 'DELETE', 'path': '/api/orders'}),  # other method: asked
    ]
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        returns = await _drive(session, tmp_store, WriteGate(ask=operator), calls)
        run_id = session.run_id
    assert [r.outcome == 'failed' for r in returns] == [False, False, True, True]
    assert [(a.method, a.url.rsplit('/', 2)[-2:]) for a in operator.asked] == [
        ('POST', ['api', 'orders']),
        ('POST', ['orders', '1']),
        ('DELETE', ['api', 'orders']),
    ]
    assert [w['body'] for w in _writes(target_server)] == ['{"sku": "A-1"}', '{"sku": "B-2"}']
    sources = [call.result['source'] for call in await _calls(tmp_store, run_id, 'write_approval')]
    assert sources == ['operator', 'session', 'operator', 'operator']


def test_session_key_is_method_scheme_host_port_and_exact_path() -> None:
    def key(method: str, url: str) -> tuple[str, str, str, int, str]:
        return WriteAction.build(method, url, [], None, []).session_key()

    assert key('POST', 'https://App.test/api?x=1') == key('POST', 'https://app.test:443/api?y=2')
    assert key('POST', 'https://app.test/api') != key('POST', 'https://app.test/api/')
    assert key('POST', 'https://app.test/api') != key('POST', 'http://app.test/api')
    assert key('POST', 'https://app.test/api') != key('PUT', 'https://app.test/api')
    assert key('POST', 'https://app.test/api') != key('POST', 'https://app.test:8443/api')


# ── what the operator sees, and how answers map ───────────────────────────────


def test_the_operator_sees_the_action_with_credentials_scrubbed_and_the_body_cut() -> None:
    body = 'token=s3cr3t-value&' + 'x' * 400
    action = WriteAction.build(
        'POST',
        'https://app.test/login?api_key=s3cr3t-value&mode=1',
        ['X-B', 'authorization'],
        body,
        ['s3cr3t-value'],
    )
    assert action.url == 'https://app.test/login?api_key=s3cr3t-value&mode=1'
    assert action.url_display == 'https://app.test/login?api_key=<redacted>&mode=1'
    text = action.describe()
    assert text.startswith(
        'POST https://app.test/login?api_key=<redacted>&mode=1\nheaders: authorization, X-B\nbody: token=<redacted>&'
    )
    assert 's3cr3t-value' not in text and f'({len(body)} chars in all)' in text
    assert 's3cr3t' not in json.dumps(action.audit_args())
    assert action.audit_args()['url'] == 'https://app.test/login?api_key=<redacted>&mode=1'
    request = approval_request(action, 'call-1')
    assert request.questions[0].question == 'Send POST https://app.test/login?api_key=<redacted>&mode=1?'
    assert 's3cr3t-value' not in request.questions[0].question


def test_scrub_secrets_handles_encoded_and_overlapping_secrets() -> None:
    assert scrub_secrets('https://app.test/?k=tok%2Ben%2F1%3D2&b=tok%2ben%2f1%3d2', ['tok+en/1=2']) == (
        'https://app.test/?k=<redacted>&b=<redacted>'
    )
    assert scrub_secrets('https://app.test/?q=my+secret&r=my%20secret', ['my secret']) == (
        'https://app.test/?q=<redacted>&r=<redacted>'
    )
    assert scrub_secrets('https://app.test/?t=abcdef', ['abc', 'abcdef']) == 'https://app.test/?t=<redacted>'


def test_scrub_secrets_matches_mixed_encodings() -> None:
    """httpx keeps ``/`` raw in a query but encodes the space: no single ``quote`` form matches that (#260)."""
    secret = 'tok en/1'
    for written in ('tok%20en/1', 'tok+en%2f1', 'tok%20en%2F1', 'to%6b en/1'):
        assert scrub_secrets(f'https://app.test/?k={written}&m=1', [secret]) == 'https://app.test/?k=<redacted>&m=1'
    assert scrub_secrets_counted('a=s3c&b=s%33c', ['s3c']) == ('a=<redacted>&b=<redacted>', 2)
    assert scrub_secrets('s3c', ['', 'x']) == 's3c'
    assert scrub_secrets('s3c', []) == 's3c'


def test_session_key_uses_real_url_not_scrubbed_display() -> None:
    """Two distinct paths that scrub identically never share a session-approval key (#260)."""
    a = WriteAction.build('POST', 'https://app.test/tokens/sec-aaa?k=sec-aaa', [], None, ['sec-aaa', 'sec-bbb'])
    b = WriteAction.build('POST', 'https://app.test/tokens/sec-bbb?k=sec-bbb', [], None, ['sec-aaa', 'sec-bbb'])
    assert a.url_display == b.url_display == 'https://app.test/tokens/<redacted>?k=<redacted>'
    assert a.session_key() != b.session_key()
    same_path = WriteAction.build('POST', 'https://app.test/tokens/sec-aaa?k=other', [], None, ['sec-aaa'])
    assert a.session_key() == same_path.session_key()


async def test_terminal_asker_scrubs_url_in_both_held_text_and_question(monkeypatch: pytest.MonkeyPatch) -> None:
    """Raw engagement secrets never reach the ``AskUserRequest`` question text or the ``held`` Rich ``Text`` (#260)."""
    from pydantic_ai_pax.builtin_plugins.ask_user_menu import (
        TerminalAnswerer,
    )

    seen: list[tuple[Any, Any]] = []

    async def fake_ask(self: Any, request: Any, *, held: Any = None) -> AskUserResponse:
        seen.append((request, held))
        return AskUserResponse(answers=(AskUserAnswer(header='Approve write?', selected=(APPROVE,)),))

    monkeypatch.setattr(TerminalAnswerer, '_ask', fake_ask)
    ask = terminal_asker(_Host(True))
    action = WriteAction.build(
        'POST',
        'https://app.test/api/orders?api_key=s3cr3t-url-key',
        ['Content-Type'],
        '{"token":"s3cr3t-url-key"}',
        ['s3cr3t-url-key'],
    )
    decision = await ask(action)
    assert decision == Decision('approve', 'operator')
    (request, held) = seen[0]
    question = request.questions[0].question
    held_text = held.plain
    assert '<redacted>' in question and 's3cr3t-url-key' not in question
    assert '<redacted>' in held_text and 's3cr3t-url-key' not in held_text


async def test_approved_write_scrubs_url_secret_everywhere_but_sends_real_url(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A write with an engagement secret in the query string redacts it in prompts/audits/model output
    while still sending the real URL on the wire when approved (#260)."""
    secret = 's3cr3t-url-key'
    monkeypatch.setenv('PARTEX_CRED_API_KEY', secret)
    directory = tmp_path / 'engagement'
    directory.mkdir()
    manifest = _manifest(target_server, **WRITES)
    manifest['credentials'] = {'api_key': 'PARTEX_CRED_API_KEY'}
    (directory / 'engagement.json').write_text(json.dumps(manifest))

    operator = FakeOperator(Decision('approve', 'operator'), Decision('deny', 'operator', 'not now'))
    calls = [
        (
            'http_request',
            {'method': 'POST', 'path': f'/api/orders?api_key={secret}', 'headers': JSON, 'body': '{"sku": "A-1"}'},
        ),
        (
            'http_request',
            {'method': 'POST', 'path': f'/api/orders?api_key={secret}', 'headers': JSON, 'body': '{"sku": "B-2"}'},
        ),
    ]
    async with live_session(directory, tmp_store, authorized=True) as session:
        approved_ret, denied_ret = await _drive(session, tmp_store, WriteGate(ask=operator), calls)
        run_id = session.run_id

    assert approved_ret.outcome != 'failed', approved_ret.content
    assert denied_ret.outcome == 'failed'
    # Wire received the real URL for the approved write.
    assert [w['path'] for w in _writes(target_server)] == [f'/api/orders?api_key={secret}']
    # Model-visible returns (both approved exchange and denied ToolFailed) never echo the raw secret.
    approved_payload = json.loads(str(approved_ret.content).split('>', 1)[1].rsplit('<', 1)[0])
    assert approved_payload['request'] == f'POST {target_server.base_url}/api/orders?api_key=<redacted>'
    assert secret not in str(approved_ret.content) and '<redacted>' in str(approved_ret.content)
    assert secret not in str(denied_ret.content) and '<redacted>' in str(denied_ret.content)
    # Operator saw the scrubbed URL in describe/approval_request/audit_args while action kept real url in memory.
    action = operator.asked[0]
    assert action.url.endswith(f'/api/orders?api_key={secret}')
    assert secret not in action.describe() and '<redacted>' in action.describe()
    assert secret not in approval_request(action, 'id').questions[0].question
    # Every persisted tool_calls row (write_approval + http_request) redacted the URL.
    all_calls = await tmp_store.tool_calls(run_id)
    assert all_calls
    for row in (call for call in all_calls if call.tool in ('write_approval', 'http_request')):
        dumped = json.dumps(row.args) + json.dumps(row.result)
        assert secret not in dumped, f'{row.tool} leaked secret: {dumped}'
        assert '<redacted>' in json.dumps(row.args)


@pytest.mark.parametrize(
    ('response', 'expected'),
    [
        (AskUserResponse(answers=(AskUserAnswer(header='h', selected=(APPROVE,)),)), Decision('approve', 'operator')),
        (
            AskUserResponse(answers=(AskUserAnswer(header='h', selected=(APPROVE_SESSION,)),)),
            Decision('approve_session', 'operator'),
        ),
        (AskUserResponse(answers=(AskUserAnswer(header='h', selected=(DENY,)),)), Decision('deny', 'operator')),
        (
            AskUserResponse(answers=(AskUserAnswer(header='h', custom_answer='use staging'),)),
            Decision('deny', 'operator', 'use staging'),
        ),
        (AskUserResponse(cancelled=True), Decision('deny', 'operator', 'the operator dismissed the approval question')),
    ],
)
def test_only_an_explicit_approve_option_approves(response: AskUserResponse, expected: Decision) -> None:
    assert decision_from(response) == expected


# ── the terminal picker leans on Pax's TerminalAnswerer: a bump must not break it silently ──


def test_terminal_asker_matches_the_pinned_pax_answerer_api() -> None:
    """``terminal_asker`` subclasses ``TerminalAnswerer`` and calls its private ``_answer``; check both still exist."""
    from pydantic_ai_pax.builtin_plugins.ask_user_menu import (
        TerminalAnswerer,
    )

    answer = vars(TerminalAnswerer).get('_answer')
    assert answer is not None, 'TerminalAnswerer._answer is gone; terminal_asker needs a new way to show a held write'
    assert {'request', 'approval', 'held'} <= set(inspect.signature(answer).parameters)
    assert {'full_screen', 'console'} <= set(inspect.signature(TerminalAnswerer.__init__).parameters)


async def test_terminal_asker_reopens_a_picker_closed_unanswered(monkeypatch: pytest.MonkeyPatch) -> None:
    """``_ask`` returns ``None`` when a focus switch closes the picker; the write is asked again, not decided."""
    from pydantic_ai_pax.builtin_plugins.ask_user_menu import (
        TerminalAnswerer,
    )

    responses = [None, AskUserResponse(answers=(AskUserAnswer(header='Approve write?', selected=(DENY,)),))]

    async def fake_ask(self: Any, request: Any, *, held: Any = None) -> AskUserResponse | None:
        return responses.pop(0)

    monkeypatch.setattr(TerminalAnswerer, '_ask', fake_ask)
    ask = terminal_asker(_Host(True))
    action = WriteAction.build('POST', 'https://app.test/api/orders', [], None, [])
    assert await ask(action) == Decision('deny', 'operator', None)
    assert not responses


@pytest.mark.parametrize(
    ('key', 'reason'),
    [
        pytest.param('\x1b', 'the operator dismissed the approval question', id='escape'),
        pytest.param('3', None, id='deny'),
    ],
)
async def test_terminal_picker_blocks_a_write_when_cancelled_or_denied(
    tmp_path: Path, tmp_store: RunStore, monkeypatch: pytest.MonkeyPatch, key: str, reason: str | None
) -> None:
    output = StringIO()
    host = SimpleNamespace(
        console=Console(file=output, force_terminal=True, width=120, height=32), full_screen=nullcontext
    )
    target = SimpleNamespace(base_url='http://127.0.0.1:8765', port=8765)
    send = AsyncMock(side_effect=AssertionError('a refused write reached the send boundary'))
    monkeypatch.setattr(LiveSession, 'request', send)

    with create_pipe_input() as keyboard:
        monkeypatch.setattr('pydantic_ai_pax.ui.prompt.question_input.create_input', lambda: keyboard)
        keyboard.send_text(key)
        gate = WriteGate(ask=terminal_asker(host))
        async with live_session(
            _engagement_dir(tmp_path, target, **WRITES), tmp_store, authorized=True, initial_pass=False
        ) as session:
            with anyio.fail_after(5):
                (failed,) = await _drive(session, tmp_store, gate, [POST_ORDER])
            (approval,) = await _calls(tmp_store, session.run_id, 'write_approval')

    assert 'Approve write?' in output.getvalue()
    assert '3. Deny' in output.getvalue()
    assert failed.outcome == 'failed'
    expected = f'POST {target.base_url}/api/orders was not approved, so nothing was sent.'
    if reason is not None:
        expected += f" The operator's reason: {reason}"
    assert failed.content == expected
    assert approval.result == {'decision': 'deny', 'source': 'operator', 'reason': reason}
    send.assert_not_called()


# ── the /scope plugin binds the terminal picker only when there is a terminal ──


class _Console:
    def __init__(self, terminal: bool) -> None:
        self.is_terminal = terminal


class _Host:
    def __init__(self, terminal: bool) -> None:
        self.console = _Console(terminal)
        self.full_screen = None


@pytest.mark.parametrize('terminal', [True, False])
async def test_the_plugin_binds_the_picker_only_with_a_terminal(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, terminal: bool
) -> None:
    gate = WriteGate()
    async with live_session(_engagement_dir(tmp_path, target_server), tmp_store, authorized=True) as session:
        token = current_control.set(ScopeControl(session, write_gate=gate))
        try:
            ScopePlugin(_Host(terminal), None).get_capabilities()  # ty: ignore[invalid-argument-type]
        finally:
            current_control.reset(token)
    assert (gate.ask is not None) is terminal


# ── a body needs a Content-Type (#394) ─────────────────────────────────────────


@pytest.mark.parametrize('headers', [None, {'Accept': 'application/json'}])
async def test_a_body_without_content_type_is_refused_before_approval_and_can_be_retried(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, headers: dict[str, str] | None
) -> None:
    operator = FakeOperator(Decision('approve', 'operator'))
    bare = ('http_request', {'method': 'POST', 'path': '/api/orders', 'headers': headers, 'body': '{"sku": "A-1"}'})
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        budget = session.client.budget
        before = (budget.requests_spent, budget.writes_spent)
        spent_at_ask: list[tuple[int, int]] = []

        async def ask(action: Any) -> Decision:
            spent_at_ask.append((budget.requests_spent, budget.writes_spent))
            return await operator(action)

        returns = await _drive(session, tmp_store, WriteGate(ask=ask), [bare, bare, POST_ORDER])
        run_id = session.run_id

    *refusals, _ = returns
    assert [p.outcome for p in refusals] == ['retried', 'retried']  # twice running does not abort the run
    assert all('Content-Type' in str(p.content) and 'nothing was sent' in str(p.content) for p in refusals)
    assert len(operator.asked) == 1 and spent_at_ask == [before]  # only the retry was asked about
    assert len(_writes(target_server)) == 1
    *refused, sent = await _calls(tmp_store, run_id, 'http_request')
    assert [c.result for c in refused] == [{'refused': 'content-type'}] * 2 and sent.result['status']


@pytest.mark.parametrize('name, value', [('content-type', 'text/plain'), ('CONTENT-TYPE', '')])
async def test_an_explicit_content_type_is_left_as_given(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, name: str, value: str
) -> None:
    operator = FakeOperator(Decision('approve', 'operator'))
    call = ('http_request', {'method': 'POST', 'path': '/api/orders', 'headers': {name: value}, 'body': 'x'})
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        (sent,) = await _drive(session, tmp_store, WriteGate(ask=operator), [call])
        (audit,) = await _calls(tmp_store, session.run_id, 'http_request')
        evidence = await tmp_store.get_evidence(session.run_id, audit.result['evidence_id'])
    assert sent.outcome != 'failed', sent.content
    assert isinstance(evidence, HttpEvidence)
    assert [(k, v) for k, v in evidence.http.request.headers if k.lower() == 'content-type'] == [(name, value)]
    assert len(_writes(target_server)) == 1


@pytest.mark.parametrize('body', [None, ''])
async def test_no_body_needs_no_content_type(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, body: str | None
) -> None:
    operator = FakeOperator(Decision('approve', 'operator'))
    call = ('http_request', {'method': 'POST', 'path': '/api/orders', 'body': body})
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        (sent,) = await _drive(session, tmp_store, WriteGate(ask=operator), [call])
    assert sent.outcome != 'failed', sent.content
    assert len(_writes(target_server)) == 1


# ── send-time enforcement in target.py (approval never bypasses it) ────────────


async def test_the_client_refuses_an_unlisted_method_before_sending(target_server: Any) -> None:
    async with ScopedHttpClient(validate_engagement(_manifest(target_server))) as client:
        with pytest.raises(ScopeViolation) as caught:
            await client.request('POST', f'{target_server.base_url}/api/orders', body='{}')
    assert caught.value.kind == 'method'
    assert target_server.requests == []


async def test_concurrent_writes_cannot_overrun_the_write_budget() -> None:
    budget = RequestBudget(max_requests=100, max_rps=64, max_write_requests=2)
    outcomes: list[str] = []

    async def take() -> None:
        try:
            await budget.acquire(write=True)
            outcomes.append('ok')
        except BudgetExhausted:
            outcomes.append('refused')

    async with anyio.create_task_group() as group:
        for _ in range(5):
            group.start_soon(take)
    assert sorted(outcomes) == ['ok', 'ok', 'refused', 'refused', 'refused']
    assert (budget.writes_remaining, budget.requests_remaining) == (0, 98)
    await budget.acquire()  # reads still have room


async def test_batches_stay_read_only(target_server: Any, tmp_path: Path, tmp_store: RunStore) -> None:
    operator = FakeOperator()
    batch = ('http_request_batch', {'requests': [{'method': 'POST', 'path': '/api/orders'}]})
    async with live_session(_engagement_dir(tmp_path, target_server, **WRITES), tmp_store, authorized=True) as session:
        (result,) = await _drive(session, tmp_store, WriteGate(ask=operator), [batch])
    assert 'not available in a batch' in str(result.content)
    assert operator.asked == [] and _writes(target_server) == []


# ── engagement validation (E3) ────────────────────────────────────────────────


@pytest.mark.parametrize(
    ('scope', 'problem'),
    [
        ({'allowed_methods': ['GET', 'POST']}, 'max_write_requests is 0'),
        ({'max_write_requests': 3}, 'lists no state-changing method'),
        ({'allowed_methods': ['GET', 'TRACE'], 'max_write_requests': 1}, "'TRACE' is not one of"),
        ({'allowed_methods': ['GET', 'CONNECT'], 'max_write_requests': 1}, "'CONNECT' is not one of"),
        ({'allowed_methods': ['HEAD', 'POST'], 'max_write_requests': 1}, 'must include GET'),
        ({'allowed_methods': ['GET', 'POST', 'POST'], 'max_write_requests': 1}, 'more than once'),
        ({'allowed_methods': ['GET', 'POST'], 'max_write_requests': 1001}, 'exceeds ceiling'),
    ],
)
def test_e3_rejects_inconsistent_write_authority(target_server: Any, scope: dict[str, Any], problem: str) -> None:
    with pytest.raises(ValidationFailed, match=problem) as caught:
        validate_engagement(_manifest(target_server, **scope))
    assert caught.value.rule_code == 'scope-invalid'


def test_safe_only_default_keeps_scope_dumps_unchanged(target_server: Any) -> None:
    engagement: Engagement = validate_engagement(_manifest(target_server))
    assert engagement.scope.allowed_methods == ['GET', 'HEAD', 'OPTIONS'] and engagement.scope.max_write_requests == 0
    dumped = engagement.scope.model_dump(mode='json')
    assert 'allowed_methods' not in dumped and 'max_write_requests' not in dumped  # old snapshots stay byte-identical
    writes = validate_engagement(_manifest(target_server, **WRITES)).scope.model_dump(mode='json')
    assert writes['allowed_methods'] == WRITES['allowed_methods'] and writes['max_write_requests'] == 5


# ── requests that send a credential (#183) ────────────────────────────────────

_SECRET = 'fake-login-secret-91'


def _cred_dir(tmp_path: Path, server: Any) -> Path:
    directory = tmp_path / 'engagement'
    directory.mkdir()
    manifest = {**_manifest(server, **WRITES), 'credentials': {'password': 'PARTEX_CRED_PW'}}
    (directory / 'engagement.json').write_text(json.dumps(manifest))
    return directory


LOGIN = (
    'http_request',
    {
        'method': 'POST',
        'path': '/api/orders',
        'headers': {'Content-Type': 'application/json'},
        'body': '{"password": "{{cred:PARTEX_CRED_PW}}"}',
    },
)
READ_WITH_TOKEN = ('http_request', {'method': 'GET', 'path': '/api/x?t={{cred:PARTEX_CRED_PW}}'})


async def test_every_request_with_a_credential_is_approved_one_at_a_time(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv('PARTEX_CRED_PW', _SECRET)
    # "Approve for this session" must not carry over, even if an asker returns it.
    operator = FakeOperator(*[Decision('approve_session', 'operator')] * 4)
    log = tmp_path / 'trace.jsonl'
    configure_telemetry(log_path=log, remote=False, service_version='test')
    login_2 = (
        'http_request',
        {
            'method': 'POST',
            'path': '/api/orders',
            'headers': {'Content-Type': 'application/json'},
            'body': '{"password": "{{cred:PARTEX_CRED_PW}}", "n": 2}',
        },
    )
    read_2 = ('http_request', {'method': 'GET', 'path': '/api/x?t={{cred:PARTEX_CRED_PW}}&n=2'})
    async with live_session(_cred_dir(tmp_path, target_server), tmp_store, authorized=True) as session:
        returns = await _drive(session, tmp_store, WriteGate(ask=operator), [LOGIN, login_2, READ_WITH_TOKEN, read_2])
        run_id = session.run_id
    assert [r.outcome for r in returns] == ['success'] * 4
    assert [a.credentials for a in operator.asked] == [('PARTEX_CRED_PW (body)',)] * 2 + [
        ('PARTEX_CRED_PW (query)',)
    ] * 2
    # The target got the value; nothing the model, operator, audit trail or trace log sees holds it.
    assert [w['body'] for w in _writes(target_server)] == [
        f'{{"password": "{_SECRET}"}}',
        f'{{"password": "{_SECRET}", "n": 2}}',
    ]
    assert any(_SECRET in r['path'] for r in target_server.requests)
    audits = await tmp_store.tool_calls(run_id)
    seen = [str(r.content) for r in returns] + [a.describe() for a in operator.asked]
    seen += [json.dumps([c.args, c.result]) for c in audits]
    seen += [e.model_dump_json() for e in await tmp_store.evidence(run_id)]
    trace = log.read_text()
    assert '/api/orders' in trace  # the log did record these requests
    seen.append(trace)
    assert all(_SECRET not in text for text in seen)
    assert 'SENDS CREDENTIALS: PARTEX_CRED_PW (body)' in operator.asked[0].describe()
    assert next(c.args['credentials'] for c in audits if c.tool == 'write_approval') == ['PARTEX_CRED_PW (body)']


@pytest.mark.parametrize(
    ('call', 'message'),
    [
        (READ_WITH_TOKEN, 'was not approved'),
        (('http_request', {'method': 'GET', 'path': '/?t={{cred:PARTEX_CRED_NOPE}}'}), 'unknown credential'),
        (('download_asset', {'path': '/a.js?t={{cred:PARTEX_CRED_PW}}'}), 'only in http_request'),
        (
            ('http_request_batch', {'requests': [{'method': 'GET', 'path': '/?t={{cred:PARTEX_CRED_PW}}'}]}),
            'only in http_request',
        ),
    ],
)
async def test_a_credential_request_that_is_not_approved_sends_nothing(
    target_server: Any,
    tmp_path: Path,
    tmp_store: RunStore,
    monkeypatch: pytest.MonkeyPatch,
    call: tuple[str, dict[str, Any]],
    message: str,
) -> None:
    monkeypatch.setenv('PARTEX_CRED_PW', _SECRET)
    async with live_session(_cred_dir(tmp_path, target_server), tmp_store, authorized=True) as session:
        before = len(target_server.requests)
        (result,) = await _drive(session, tmp_store, WriteGate(), [call])  # no operator: unattended
        assert len(target_server.requests) == before
    assert message in str(result.content) and _SECRET not in str(result.content)


@pytest.mark.parametrize('change', ['replace', 'clear'])
async def test_credential_changes_during_approval_require_a_new_request(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    monkeypatch.setenv('PARTEX_CRED_PW', _SECRET)
    async with live_session(_cred_dir(tmp_path, target_server), tmp_store, authorized=True) as session:

        async def approve_after_change(action: WriteAction) -> Decision:
            assert action.credentials == ('PARTEX_CRED_PW (query)',)
            if change == 'replace':
                session.client.credentials.set('PARTEX_CRED_PW', 'replacement-fixture-password')
            else:
                session.client.credentials.clear('PARTEX_CRED_PW')
            return Decision('approve', 'operator')

        sent = len(target_server.requests)
        (result,) = await _drive(session, tmp_store, WriteGate(ask=approve_after_change), [READ_WITH_TOKEN])
        assert 'credential changed while approval was pending' in str(result.content)
        assert len(target_server.requests) == sent


async def test_stored_response_echoes_redact_short_credentials_and_cookies(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv('PARTEX_CRED_PW', 'q7z')
    async with live_session(_cred_dir(tmp_path, target_server), tmp_store, authorized=True) as session:
        base = target_server.base_url
        query = '{{cred:PARTEX_CRED_PW}}'
        cookie = await session.request('GET', f'{base}/set-cookie?value={query}', substitute=True)
        body = await session.request('GET', f'{base}/api/x?t={query}', substitute=True)
        stored_cookie = await tmp_store.get_evidence(session.run_id, cookie.id)
        stored_body = await tmp_store.get_evidence(session.run_id, body.id)

    assert stored_cookie is not None and stored_body is not None
    assert 'role_marker=<redacted>' in stored_cookie.model_dump_json()
    assert 't=<redacted>' in stored_body.model_dump_json()
    assert all('q7z' not in item.model_dump_json() for item in (stored_cookie, stored_body))
    assert target_server.requests[-1]['cookie_header'] == 'role_marker=q7z'


def test_the_picker_offers_no_session_approval_for_a_credential() -> None:
    action = WriteAction.build('GET', 'https://app.test/me', [], None, [], credentials=['PARTEX_CRED_PW (header X)'])
    (question,) = approval_request(action, 'id').questions
    assert [option.label for option in question.options] == [APPROVE, DENY]
    assert 'PARTEX_CRED_PW (header X)' in question.question


async def test_cred_command_reads_hidden_values_and_never_echoes_them(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    prompts: list[str] = []

    async def read_secret(prompt: str) -> str | None:
        prompts.append(prompt)
        return _SECRET

    async with live_session(_engagement_dir(tmp_path, target_server), tmp_store, authorized=True) as session:
        control = ScopeControl(session)
        assert 'no terminal' in await control.handle_cred(['set', 'PARTEX_CRED_NEW'])
        control.read_secret = read_secret
        outputs = [
            await control.handle_cred(['set', 'PARTEX_CRED_NEW']),
            await control.handle_cred(['list']),
            await control.handle_cred(['set', 'PARTEX_CRED_NEW', _SECRET]),
            await control.handle_cred(['set', _SECRET]),
        ]
        assert session.client.credentials.names() == ('PARTEX_CRED_NEW',)
        outputs.append(await control.handle_cred(['clear', 'PARTEX_CRED_NEW']))
        assert session.client.credentials.names() == ()
    assert prompts == ['Value for PARTEX_CRED_NEW (hidden): ']
    assert f'({len(_SECRET)} characters)' in outputs[1] and 'never type the value' in outputs[2]
    assert all(_SECRET not in text for text in outputs)
    assert not {name for name in build_tester_agent('test')._function_toolset.tools if 'cred' in name}


async def test_a_live_session_redacts_url_credentials_reuses_and_never_replays_them(
    target_server: Any, tmp_path: Path, tmp_store: RunStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The session client is built without ``secrets=``; its probes must not resend a redacted or templated URL."""
    monkeypatch.setenv('PARTEX_CRED_PW', _SECRET)
    probed: list[list[str]] = []

    class Replayer:
        check_id = 'replayer'
        version = '1'
        title = description = 'replays what it is given'

        def applies_to(self, evidence: Any) -> bool:
            return True

        def review(self, evidence: Any) -> list[Any]:
            return []

        async def probe(self, evidence: Any, client: Any) -> list[Any]:
            probed.append([item.http.request.url for item in evidence])
            # Asking again for a captured exchange reuses it, though the stored URL no longer matches.
            await client.request('GET', f'{target_server.base_url}/api/a?token={_SECRET}')
            return []

    async with live_session(
        _cred_dir(tmp_path, target_server), tmp_store, authorized=True, registry={'replayer': Replayer()}
    ) as session:
        base = target_server.base_url
        secret_url = await session.request('GET', f'{base}/api/a?token={_SECRET}')
        await session.request('GET', f'{base}/api/b?token={{{{cred:PARTEX_CRED_PW}}}}', substitute=True)
        sent = len(target_server.requests)
        await session.run_check('replayer')
        assert len(target_server.requests) == sent  # reused, not sent again
        run_id = session.run_id

    assert secret_url.http.request.url == f'{base}/api/a?token=<redacted>'
    assert all(_SECRET not in e.model_dump_json() for e in await tmp_store.evidence(run_id))
    (offered,) = probed
    assert not [url for url in offered if '<redacted>' in url or '{{cred:' in url]
