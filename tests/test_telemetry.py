"""Default local trace log (PLAN §11.1): path resolution, JSONL span export, file mode."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx2
import logfire
import pytest
from anthropic import AsyncAnthropic
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic_ai import Agent
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, DeltaToolCalls, FunctionModel
from pydantic_ai.models.test import TestModel

from partex.agent_adapter import (
    DecisionRunner,
    TesterDeps,
    WebSearcher,
    build_search_agent,
    build_tester_agent,
)
from partex.credentials import DEFAULT_OTP_NAME
from partex.engine import live_session
from partex.models import REDACTED
from partex.models_config import DecisionModelConfig, SearchModelConfig
from partex.storage import RunStore
from partex.telemetry import (
    JsonlSpanExporter,
    announce_scrubbing,
    bind_run_id,
    bind_session_secrets,
    configure_telemetry,
    isolate_agent_baggage,
    resolve_log_path,
    run_span,
)

pytest_plugins = ['plugins.target_server']


def test_default_path_is_under_the_state_dir_for_logged_commands(tmp_path: Path) -> None:
    path = resolve_log_path('agent', None, {'XDG_STATE_HOME': str(tmp_path)})
    assert path is not None and path.parent == tmp_path / 'partex' / 'logs'
    assert path.name.startswith('agent-') and path.suffix == '.jsonl'


def test_default_log_uses_the_state_override(tmp_path: Path) -> None:
    state = tmp_path / 'custom state'
    env = {'PARTEX_STATE_DIR': str(state), 'XDG_STATE_HOME': str(tmp_path / 'xdg')}
    path = resolve_log_path('agent', None, env)
    assert path is not None and path.parent == state / 'logs'


@pytest.mark.parametrize('command', ['runs', 'show', 'report', 'checks'])
def test_read_only_commands_do_not_log_by_default(command: str, tmp_path: Path) -> None:
    assert resolve_log_path(command, None, {'XDG_STATE_HOME': str(tmp_path)}) is None


def test_flag_beats_env_and_off_disables(tmp_path: Path) -> None:
    env = {'PARTEX_LOG_FILE': str(tmp_path / 'env.jsonl'), 'PARTEX_STATE_DIR': str(tmp_path / 'state')}
    assert resolve_log_path('agent', str(tmp_path / 'flag.jsonl'), env) == tmp_path / 'flag.jsonl'
    assert resolve_log_path('agent', None, env) == tmp_path / 'env.jsonl'
    assert resolve_log_path('agent', 'off', env) is None
    assert resolve_log_path('agent', None, {'PARTEX_LOG_FILE': 'OFF'}) is None
    assert (
        resolve_log_path('runs', str(tmp_path / 'x.jsonl'), {}) == tmp_path / 'x.jsonl'
    )  # explicit wins for any command


def test_spans_are_appended_as_jsonl_with_private_mode(tmp_path: Path) -> None:
    state = tmp_path / 'partex'
    path = state / 'logs' / 'run.jsonl'
    exporter = JsonlSpanExporter(path)
    logfire.configure(send_to_logfire=False, console=False, additional_span_processors=[SimpleSpanProcessor(exporter)])
    with logfire.span('outer', run='r1'):
        logfire.info('inner {x}', x=1)
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    names = {line['name'] for line in lines}
    assert {'outer', 'inner {x}'} <= names
    outer = next(line for line in lines if line['name'] == 'outer')
    assert outer['attributes']['run'] == 'r1' and outer['status'] == 'UNSET' and len(outer['trace_id']) == 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(state.stat().st_mode) == 0o700


def test_log_file_is_created_lazily_on_the_first_span(tmp_path: Path) -> None:
    """A run that exits before emitting any span (usage error, gate refusal) leaves no empty log (#126)."""
    path = tmp_path / 'logs' / 'early-exit.jsonl'
    exporter = JsonlSpanExporter(path)
    exporter.shutdown()
    assert not path.exists() and not path.parent.exists()


def _logged_attributes(path: Path, **attributes: str) -> dict[str, Any]:
    """Emit one span with *attributes* (set through the span API, not ``**kwargs``) and read it back from *path*."""
    with logfire.span('tool') as span:
        for key, value in attributes.items():
            span.set_attribute(key, value)
    return next(json.loads(line) for line in path.read_text().splitlines())['attributes']


def test_content_is_scrubbed_by_default_remotely_while_local_jsonl_uses_deterministic_secrets(tmp_path: Path) -> None:
    """Remote Logfire keeps default keyword scrubbing; local JSONL preserves context and scrubs session secrets (#415)."""
    path = tmp_path / 'scrub.jsonl'
    remote_exporter = InMemorySpanExporter()
    configure_telemetry(
        log_path=path,
        remote=False,
        service_version='test',
        remote_processors=[SimpleSpanProcessor(remote_exporter)],
    )
    with bind_session_secrets(lambda: ('hunter2-registered',)):
        attributes = _logged_attributes(
            path,
            **{
                'gen_ai.tool.call.result': 'Minimum password length is 12; token=hunter2-registered',
            },
        )
    assert attributes['gen_ai.tool.call.result'] == f'Minimum password length is 12; token={REDACTED}'
    (remote_span,) = remote_exporter.get_finished_spans()
    assert remote_span.attributes is not None
    assert 'Scrubbed' in str(remote_span.attributes['gen_ai.tool.call.result'])
    assert 'hunter2-registered' not in str(remote_span.attributes['gen_ai.tool.call.result'])


def test_content_opt_in_affects_remote_sink_only_leaving_local_jsonl_complete(tmp_path: Path) -> None:
    """With --logfire-content, remote CONTENT_ATTRIBUTES survive while non-content attributes stay scrubbed remotely."""
    path = tmp_path / 'scrub.jsonl'
    remote_exporter = InMemorySpanExporter()
    configure_telemetry(
        log_path=path,
        remote=False,
        service_version='test',
        content=True,
        remote_processors=[SimpleSpanProcessor(remote_exporter)],
    )
    attributes = _logged_attributes(
        path,
        **{
            'gen_ai.tool.call.result': 'auth providers: password reset, Cookie: sid=<redacted>',
            'note': 'password policy enabled',
        },
    )
    assert attributes['gen_ai.tool.call.result'] == 'auth providers: password reset, Cookie: sid=<redacted>'
    assert attributes['note'] == 'password policy enabled'
    (remote_span,) = remote_exporter.get_finished_spans()
    assert remote_span.attributes is not None
    assert remote_span.attributes['gen_ai.tool.call.result'] == 'auth providers: password reset, Cookie: sid=<redacted>'
    assert 'Scrubbed' in str(remote_span.attributes['note'])


async def test_agent_tool_span_secret_is_scrubbed_deterministically_locally_and_blanked_remotely(
    tmp_path: Path,
) -> None:
    """Local JSONL replaces registered secrets in place without losing tool context; remote blanks by keyword."""
    path = tmp_path / 'agent.jsonl'
    remote_exporter = InMemorySpanExporter()
    configure_telemetry(
        log_path=path,
        remote=False,
        service_version='test',
        remote_processors=[SimpleSpanProcessor(remote_exporter)],
    )
    agent = Agent(TestModel(call_tools=['probe']))
    reg_secret = 's3cr3t-session-val'

    @agent.tool_plain
    def probe(token: str = 'auth-check') -> str:
        return f'Authorization: Bearer {reg_secret}; Cookie: sid=<redacted>; SameSite=Lax'

    with bind_session_secrets(lambda: (reg_secret,)):
        await agent.run('go')

    spans = [json.loads(line) for line in path.read_text().splitlines()]
    tool_spans = [s for s in spans if s['attributes'].get('gen_ai.tool.name') == 'probe']
    assert tool_spans
    assert all(reg_secret not in json.dumps(s['attributes']) for s in tool_spans)
    assert tool_spans[0]['attributes']['gen_ai.tool.call.result'] == (
        f'Authorization: Bearer {REDACTED}; Cookie: sid=<redacted>; SameSite=Lax'
    )

    remote_tool_spans = [
        sp for sp in remote_exporter.get_finished_spans() if (sp.attributes or {}).get('gen_ai.tool.name') == 'probe'
    ]
    assert remote_tool_spans
    assert 'Scrubbed' in str((remote_tool_spans[0].attributes or {}).get('gen_ai.tool.call.result'))


def test_suppress_unconfigured_warning_silences_noop_span_in_clean_process() -> None:
    env = {k: v for k, v in os.environ.items() if k != 'LOGFIRE_IGNORE_NO_CONFIG'}
    proc = subprocess.run(
        [
            sys.executable,
            '-W',
            'default',
            '-c',
            (
                'import logfire\n'
                'from partex.telemetry import suppress_unconfigured_warning\n'
                'suppress_unconfigured_warning()\n'
                "with logfire.span('test.noop'):\n"
                '    pass\n'
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0
    assert 'LogfireNotConfiguredWarning' not in proc.stderr


async def test_live_session_propagates_run_id_to_agent_chat_and_tool_spans(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    """Under a live session, ``invoke_agent``, ``chat``, ``execute_tool``, and target-request spans carry ``run_id`` (#269)."""
    from collections.abc import AsyncIterator

    eng_dir = tmp_path / 'engagement'
    eng_dir.mkdir()
    (eng_dir / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture', 'base_url': target_server.base_url + '/'},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'ports': [target_server.port],
                    'max_rps': 64,
                    'max_requests': 50,
                },
                'authorization': {'attestation': 'loopback fixture', 'operator': 'test'},
            }
        )
    )

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen_returns = sum(isinstance(part, ToolReturnPart) for m in messages for part in m.parts)
        if seen_returns == 0:
            return ModelResponse(
                parts=[ToolCallPart('http_request', {'method': 'GET', 'path': '/status?k=v'}, tool_call_id='c0')]
            )
        return ModelResponse(parts=[TextPart('done')])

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

    exporter = InMemorySpanExporter()
    logfire.configure(
        send_to_logfire=False,
        console=False,
        additional_span_processors=[SimpleSpanProcessor(exporter)],
    )
    logfire.instrument_pydantic_ai()

    try:
        async with live_session(eng_dir, tmp_store, authorized=True, checks=()) as session:
            run_id = session.run_id
            agent = build_tester_agent('test')
            deps = TesterDeps(run_id=run_id, reader=tmp_store, session=session, store=tmp_store)
            await agent.run('probe status', deps=deps, model=FunctionModel(respond, stream_function=stream))
    finally:
        logfire.configure(send_to_logfire=False, console=False)

    spans = exporter.get_finished_spans()
    by_prefix = {
        prefix: [sp for sp in spans if sp.name.startswith(prefix)]
        for prefix in ('invoke_agent ', 'chat ', 'execute_tool ', 'target request ')
    }
    for prefix, matched in by_prefix.items():
        assert matched, f'expected at least one span starting with {prefix!r}'
        for sp in matched:
            assert sp.attributes is not None and sp.attributes.get('run_id') == run_id


def test_bind_run_id_attaches_baggage_to_nested_spans(in_memory_span_exporter: InMemorySpanExporter) -> None:
    with bind_run_id('run_baggage_test'), logfire.span('outer'), logfire.span('inner'):
        pass
    spans = in_memory_span_exporter.get_finished_spans()
    assert [sp.name for sp in spans] == ['inner', 'outer']
    assert all(sp.attributes is not None and sp.attributes.get('run_id') == 'run_baggage_test' for sp in spans)


def test_keep_target_path_only_relaxes_target_span_attributes() -> None:
    """A plain ``path`` attribute from any other span keeps Logfire's default scrubbing (#290 review)."""
    from logfire import ScrubMatch

    from partex.telemetry import keep_target_path

    def match(*path: str | int, value: object) -> ScrubMatch:
        return ScrubMatch(path=path, value=value, pattern_match=None)  # ty: ignore[invalid-argument-type]

    assert keep_target_path(match('attributes', 'path', value='/home/op/api_key_prod.txt')) is None
    assert keep_target_path(match('attributes', 'query_keys', value='["token"]')) is None
    assert keep_target_path(match('attributes', 'target_path', value='/api/oauth/authorize')) == '/api/oauth/authorize'
    assert keep_target_path(match('attributes', 'target_query_keys', value='["token"]')) == '["token"]'


def test_run_span_groups_a_session_in_one_trace(in_memory_span_exporter: InMemorySpanExporter) -> None:
    with run_span('run_grouped', 'agent'):
        with logfire.span('first turn'):
            pass
        with logfire.span('second turn'):
            pass
    spans = in_memory_span_exporter.get_finished_spans()
    parent = next(sp for sp in spans if sp.name == 'partex.run')
    assert parent.context is not None and parent.attributes is not None
    assert parent.attributes['mode'] == 'agent' and parent.attributes['run_id'] == 'run_grouped'
    for child in (sp for sp in spans if sp.name.endswith('turn')):
        assert child.parent is not None and child.parent.span_id == parent.context.span_id


def test_run_span_records_only_the_class_of_an_exception(in_memory_span_exporter: InMemorySpanExporter) -> None:
    marker = 'response-body-marker'
    with pytest.raises(RuntimeError), run_span('run_failed', 'chat'):
        raise RuntimeError(marker)
    (span,) = in_memory_span_exporter.get_finished_spans()
    assert span.attributes is not None and span.attributes['error_type'] == 'RuntimeError'
    assert marker not in span.to_json()


@pytest.mark.parametrize(('content', 'expected'), [(False, 'default'), (True, 'off for model and tool content')])
def test_announce_scrubbing_names_the_mode(content: bool, expected: str, capsys: pytest.CaptureFixture[str]) -> None:
    announce_scrubbing(content=content)
    assert f'logfire content scrubbing: {expected}' in capsys.readouterr().err


async def _anthropic_spans(path: Path) -> str:
    """One Anthropic SDK call, built the way providers build clients (no ``open_telemetry`` option), no network."""

    def respond(request: httpx2.Request) -> httpx2.Response:
        message = {
            'id': 'msg_1',
            'type': 'message',
            'role': 'assistant',
            'model': 'claude-test',
            'content': [{'type': 'text', 'text': 'reply-marker'}],
            'stop_reason': 'end_turn',
            'usage': {'input_tokens': 1, 'output_tokens': 1},
        }
        return httpx2.Response(200, json=message)

    http_client = httpx2.AsyncClient(transport=httpx2.MockTransport(respond))
    async with AsyncAnthropic(api_key='not-a-key', base_url='http://127.0.0.1:9', http_client=http_client) as client:
        await client.messages.create(
            model='claude-test',
            max_tokens=8,
            system='system-marker',
            messages=[{'role': 'user', 'content': 'prompt-marker'}],
        )
    return path.read_text()


@pytest.mark.parametrize('content', [False, True])
async def test_anthropic_sdk_span_content_follows_the_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bool
) -> None:
    monkeypatch.setenv('ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE', 'content')
    path = tmp_path / 'trace.jsonl'
    configure_telemetry(log_path=path, remote=False, service_version='test', content=content)

    spans = await _anthropic_spans(path)

    assert 'anthropic.messages.create' in spans  # the span exists either way
    for marker in ('system-marker', 'prompt-marker', 'reply-marker'):
        assert (marker in spans) is content


_REVIEW_PAYLOAD_MATRIX: tuple[tuple[str, str, bool], ...] = (
    ('ordinary_status', 'GET /status -> 200 OK', True),
    ('api_users', '{"id":123,"name":"Example"}', True),
    ('login_route', 'POST /api/login -> 401', True),
    ('auth_word_only', 'authenticate authorization authn', False),
    ('authorization_header_redacted', 'Authorization: <redacted>', False),
    ('cookie_attributes', 'Set-Cookie: sid=<redacted>; Path=/; Secure; HttpOnly; SameSite=Lax', False),
    ('csrf_header_redacted', 'X-CSRF-Token: <redacted>', False),
    ('session_field', 'session state=active role=reader', False),
    ('token_field_redacted', 'access_token=<redacted>; token_type=Bearer', False),
    ('secret_key_name_only', 'secret_key: <redacted>', False),
    ('api_key_name_only', 'apiKey=<redacted>', False),
    ('password_policy_text', 'Minimum password length is 12 characters', False),
    ('openapi_auth_schema', '{"components":{"securitySchemes":{}}}', True),
    ('run_code_auth_analysis', 're.compile("auth")', False),
    ('run_code_route_analysis', 're.compile("/api/")', True),
    ('cookie_free_json', '{"username":"example","role":"reader","mfa_required":true}', True),
)


@pytest.mark.parametrize('content', [False, True])
def test_local_jsonl_preserves_all_16_review_payload_matrix_cases_byte_for_byte(tmp_path: Path, content: bool) -> None:
    """docs/redaction-review.md §2.1 & #415: all 16 benign payloads survive byte-for-byte locally; remote unchanged."""
    local_path = tmp_path / 'logs' / f'matrix-{content}.jsonl'
    remote_exporter = InMemorySpanExporter()
    configure_telemetry(
        log_path=local_path,
        remote=False,
        service_version='test',
        content=content,
        remote_processors=[SimpleSpanProcessor(remote_exporter)],
    )
    try:
        for _, payload, _ in _REVIEW_PAYLOAD_MATRIX:
            with logfire.span('tool') as span:
                span.set_attribute('gen_ai.tool.call.result', payload)
    finally:
        logfire.configure(send_to_logfire=False, console=False)

    assert stat.S_IMODE(local_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(local_path.parent.stat().st_mode) == 0o700

    local_results = [
        record['attributes']['gen_ai.tool.call.result']
        for line in local_path.read_text(encoding='utf-8').splitlines()
        if 'gen_ai.tool.call.result' in (record := json.loads(line))['attributes']
    ]
    assert local_results == [payload for _, payload, _ in _REVIEW_PAYLOAD_MATRIX]

    remote_results = [
        str(sp.attributes['gen_ai.tool.call.result'])
        for sp in remote_exporter.get_finished_spans()
        if sp.attributes is not None and 'gen_ai.tool.call.result' in sp.attributes
    ]
    assert len(remote_results) == len(_REVIEW_PAYLOAD_MATRIX)
    for (case_name, payload, survives_remote_default), remote_val in zip(
        _REVIEW_PAYLOAD_MATRIX, remote_results, strict=True
    ):
        if content or survives_remote_default:
            assert remote_val == payload, case_name
        else:
            assert '[Scrubbed due to ' in remote_val, case_name


async def test_dual_sink_live_session_redacts_credentials_preserves_run_code_object_ids_and_aux_roles(
    target_server: Any,
    tmp_path: Path,
    tmp_store: RunStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """docs/redaction-review.md §7 & #415: one scripted dual-sink session covering local + remote policies."""
    from collections.abc import AsyncIterator
    from urllib.parse import quote, quote_plus

    from plugins.decision import FakeDecisionModel
    from pydantic_ai import ModelProfile, WebSearchTool
    from pydantic_ai.models import ModelRequestParameters
    from pydantic_ai.settings import ModelSettings
    from pydantic_ai.usage import RequestUsage

    initial_secret = 'init secret/alpha "v1"'
    replaced_secret = 'repl secret/beta "v2" café'
    cleared_secret = 'cleared-secret-gamma'
    otp_secret = '648291'

    monkeypatch.setenv('PARTEX_CRED_API', initial_secret)
    eng_dir = tmp_path / 'engagement'
    eng_dir.mkdir()
    (eng_dir / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture', 'base_url': target_server.base_url + '/'},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'ports': [target_server.port],
                    'max_rps': 64,
                    'max_requests': 100,
                    'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST'],
                    'max_write_requests': 10,
                },
                'authorization': {'attestation': 'loopback fixture', 'operator': 'test'},
                'credentials': {'api': 'PARTEX_CRED_API'},
            }
        ),
        encoding='utf-8',
    )

    upper_pct = quote(replaced_secret, safe='')
    mixed_chars = list(upper_pct)
    for idx, ch in enumerate(mixed_chars):
        if ch == '%' and idx + 2 < len(mixed_chars) and (idx // 3) % 2 == 1:
            mixed_chars[idx + 1] = mixed_chars[idx + 1].lower()
            mixed_chars[idx + 2] = mixed_chars[idx + 2].lower()
    mixed_pct = ''.join(mixed_chars)
    plus_initial = quote_plus(initial_secret)
    json_replaced = json.dumps(replaced_secret)[1:-1]

    run_code_snippet = (
        'import re\n'
        'auth_re = re.compile("auth")\n'
        'items = await list_evidence()\n'
        'return {"regex": auth_re.pattern, "evidence_count": len(items), "ctx": "Authorization: <redacted>"}\n'
    )

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen_returns = sum(isinstance(part, ToolReturnPart) for m in messages for part in m.parts)
        if seen_returns == 0:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        'http_request',
                        {'method': 'GET', 'path': f'/api/users/123?hint={mixed_pct}'},
                        tool_call_id='c0',
                    )
                ]
            )
        if seen_returns == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        'run_code',
                        {'code': run_code_snippet},
                        tool_call_id='c1',
                    )
                ]
            )
        return ModelResponse(
            parts=[
                TextPart(
                    f'Completed auth review; cleared={cleared_secret} otp={otp_secret} '
                    f'plus={plus_initial} json={json_replaced}'
                )
            ]
        )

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

    class _FakeSearchModel(FunctionModel):
        def __init__(self) -> None:
            super().__init__(
                lambda _m, _i: ModelResponse(parts=[]),
                model_name='fake-search',
                profile=ModelProfile(supported_native_tools=frozenset({WebSearchTool})),
            )

        async def request(
            self,
            messages: list[ModelMessage],
            model_settings: ModelSettings | None,
            model_request_parameters: ModelRequestParameters,
        ) -> ModelResponse:
            return ModelResponse(
                parts=[TextPart('SEARCH_BODY_SENTINEL_991')],
                usage=RequestUsage(input_tokens=12, output_tokens=6),
                model_name='fake-search',
            )

    local_path = tmp_path / 'state' / 'logs' / 'dual-sink.jsonl'
    remote_exporter = InMemorySpanExporter()
    configure_telemetry(
        log_path=local_path,
        remote=False,
        service_version='test',
        content=False,
        remote_processors=[SimpleSpanProcessor(remote_exporter)],
    )

    uuid_seg = '550e8400-e29b-41d4-a716-446655440000'
    try:
        async with live_session(eng_dir, tmp_store, authorized=True, checks=(), initial_pass=False) as session:
            # Rotate credentials and auto-retire a single-use OTP via a real sent POST.
            session.client.credentials.set('PARTEX_CRED_API', replaced_secret)
            session.client.credentials.set('PARTEX_CRED_TEMP', cleared_secret)
            session.client.credentials.clear('PARTEX_CRED_TEMP')
            session.client.credentials.set(DEFAULT_OTP_NAME, otp_secret, ephemeral=True)
            await session.request(
                'POST',
                f'{target_server.base_url}/api/login',
                headers={'Content-Type': 'application/json'},
                body='{"otp": "{{cred:PARTEX_CRED_OTP}}"}',
                substitute=True,
            )
            assert DEFAULT_OTP_NAME not in session.client.credentials.names()

            # Exercise route paths with object IDs, auth route words, and a registered secret segment.
            for route in (
                '/api/v1/users',
                '/api/users/123/roles/2',
                '/api/session/123',
                f'/api/session/{uuid_seg}',
                '/api/oauth/authorize',
                f'/api/tokens/{quote(initial_secret, safe="")}',
            ):
                await session.request('GET', f'{target_server.base_url}{route}')

            # Custom span message with both security keywords and a registered credential.
            with logfire.span('auth note {detail}', detail=f'Cookie: sid=<redacted>; old={plus_initial}'):
                pass

            # Analyst agent turn exercising prompt, http_request args, Monty run_code source/output, and final reply.
            agent = build_tester_agent('test')
            deps = TesterDeps(run_id=session.run_id, reader=tmp_store, session=session, store=tmp_store)
            await agent.run(
                f'Review auth flow (raw={initial_secret}, pct={mixed_pct}, otp={otp_secret})',
                deps=deps,
                model=FunctionModel(respond, stream_function=stream),
            )

            # Auxiliary roles: DecisionRunner and WebSearcher keep metadata-only SDK spans and curated partex.* spans.
            fake_dec = FakeDecisionModel(probs={'api': 0.9, 'static': 0.1})
            dec_cfg = DecisionModelConfig(
                spec='google-decisions:gemini-decision-1',
                provider='google-decisions',
                model_name='gemini-decision-1',
                auth_mode='api_key',
                model=fake_dec,
                calibrated=True,
            )
            await DecisionRunner(config=dec_cfg, model=fake_dec).choose(
                question='Which surface category matches?',
                options={'api': 'JSON API', 'static': 'Static asset'},
                context='<partex_untrusted_data kind="surface">DECISION_BODY_SENTINEL_882</partex_untrusted_data>',
            )

            fake_search_model = _FakeSearchModel()
            search_agent = build_search_agent(fake_search_model, provider='openai')
            search_cfg = SearchModelConfig(
                spec='openai:gpt-5.5',
                provider='openai',
                model_name='gpt-5.5',
                auth_mode='api_key',
                model=fake_search_model,
            )

            async def _noop_audit(_t: str, _a: dict[str, Any], _r: dict[str, Any]) -> None:
                return None

            await WebSearcher(config=search_cfg, agent=search_agent).search(
                'nginx cookie auth csrf advisory',
                secrets=session.client.credentials.secrets(),
                audit=_noop_audit,
            )
    finally:
        logfire.configure(send_to_logfire=False, console=False)

    assert stat.S_IMODE(local_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(local_path.parent.stat().st_mode) == 0o700

    raw_local = local_path.read_text(encoding='utf-8')
    local_spans = [json.loads(line) for line in raw_local.splitlines()]
    remote_spans = remote_exporter.get_finished_spans()

    # 1. No configured, replaced, cleared, or auto-retired OTP credential appears in any encoding locally.
    for forbidden in (
        initial_secret,
        replaced_secret,
        cleared_secret,
        otp_secret,
        upper_pct,
        upper_pct.lower(),
        mixed_pct,
        plus_initial,
        json_replaced,
        'init secret',
        'repl secret',
        'café',
        r'caf\u00e9',
    ):
        assert forbidden not in raw_local

    # 2. Surrounding payloads, prompts, tool args, and Monty run_code auth-analysis source & result stay intact locally.
    run_code_local = [s for s in local_spans if s['attributes'].get('gen_ai.tool.name') == 'run_code']
    assert len(run_code_local) == 1
    rc_args = run_code_local[0]['attributes']['gen_ai.tool.call.arguments']
    rc_res = run_code_local[0]['attributes']['gen_ai.tool.call.result']
    assert 're.compile(\\"auth\\")' in rc_args
    assert 'Authorization: <redacted>' in rc_res
    assert '[Scrubbed due to ' not in raw_local

    http_tool_local = [s for s in local_spans if s['attributes'].get('gen_ai.tool.name') == 'http_request']
    assert len(http_tool_local) == 1
    parsed_http_args = json.loads(http_tool_local[0]['attributes']['gen_ai.tool.call.arguments'])
    assert parsed_http_args == {'method': 'GET', 'path': f'/api/users/123?hint={REDACTED}'}

    note_local = next(s for s in local_spans if s['name'] == 'auth note {detail}')
    assert note_local['attributes']['detail'] == f'Cookie: sid=<redacted>; old={REDACTED}'
    assert note_local['attributes']['logfire.msg'] == f'auth note Cookie: sid=<redacted>; old={REDACTED}'

    # Meanwhile the remote Logfire sink still keyword-scrubbed run_code under content=False.
    run_code_remote = [sp for sp in remote_spans if (sp.attributes or {}).get('gen_ai.tool.name') == 'run_code']
    assert len(run_code_remote) == 1
    assert '[Scrubbed due to ' in str((run_code_remote[0].attributes or {}).get('gen_ai.tool.call.arguments'))
    assert '[Scrubbed due to ' in str((run_code_remote[0].attributes or {}).get('gen_ai.tool.call.result'))

    # 3. Local target request spans preserve exact non-secret object IDs across /api/users/* and /api/session/*,
    # while remote spans still mask keyword-matched routes via scrub_target_path().
    local_target_spans = [s for s in local_spans if s['name'].startswith('target request ')]
    local_paths = [s['attributes']['target_path'] for s in local_target_spans]
    for expected_local_path in (
        '/api/login',
        '/api/v1/users',
        '/api/users/123/roles/2',
        '/api/session/123',
        f'/api/session/{uuid_seg}',
        '/api/oauth/authorize',
        '[redacted]',
        '/api/users/123',
    ):
        assert expected_local_path in local_paths
    session_123_local = next(s for s in local_target_spans if s['attributes']['target_path'] == '/api/session/123')
    assert session_123_local['attributes']['logfire.msg'].endswith('/api/session/123')

    remote_target_paths = [
        str(sp.attributes['target_path'])
        for sp in remote_spans
        if sp.name.startswith('target request ') and sp.attributes is not None
    ]
    assert '/api/session/123' not in remote_target_paths
    assert f'/api/session/{uuid_seg}' not in remote_target_paths
    assert remote_target_paths.count('/api/session/[redacted]') == 2
    assert '/api/users/123/roles/2' not in remote_target_paths
    assert '/api/users/123' not in remote_target_paths
    assert '/api/users/[redacted]/roles/[redacted]' in remote_target_paths
    assert '/api/users/[redacted]' in remote_target_paths

    # 4. Auxiliary roles emit curated partex.decision / partex.web_search spans without leaking prompt/result bodies,
    # and no httpx target-client spans exist.
    assert any(s['name'] == 'partex.decision' for s in local_spans)
    ws_local = next(s for s in local_spans if s['name'] == 'partex.web_search')
    assert ws_local['attributes']['search_query'] == 'nginx cookie auth csrf advisory'
    assert 'DECISION_BODY_SENTINEL_882' not in raw_local
    assert 'SEARCH_BODY_SENTINEL_991' not in raw_local
    assert not any('httpx' in s['name'].lower() for s in local_spans)


async def test_run_test_and_run_verification_bind_and_reset_session_secrets_for_local_jsonl(
    target_server: Any,
    tmp_path: Path,
    tmp_store: RunStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR #461 review: run_test and run_verification bind engagement + role secrets for local JSONL and reset cleanly."""
    from collections.abc import Sequence
    from urllib.parse import quote_plus

    from partex.engine import run_test
    from partex.models import Evidence, Finding, FindingDraft, HttpEvidence, VerificationRecipe, VerificationRequest
    from partex.telemetry import session_secrets
    from partex.verify import run_verification

    cred_secret = 'test-cred-secret/alpha 1'
    role_secret = 'role-admin-secret "beta"'
    monkeypatch.setenv('PARTEX_CRED_MAIN', cred_secret)
    monkeypatch.setenv('PARTEX_CRED_ADMIN', role_secret)

    eng_dir = tmp_path / 'engagement'
    eng_dir.mkdir()
    (eng_dir / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture', 'base_url': target_server.base_url + '/'},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'ports': [target_server.port],
                    'max_rps': 64,
                    'max_requests': 50,
                },
                'authorization': {'attestation': 'loopback fixture', 'operator': 'test'},
                'credentials': {'main': 'PARTEX_CRED_MAIN'},
                'roles': {'admin': 'PARTEX_CRED_ADMIN'},
            }
        ),
        encoding='utf-8',
    )

    class _ActiveSpanCheck:
        check_id = 'fixture-active-span'
        version = '0.1'

        def applies_to(self, evidence: Sequence[Evidence]) -> bool:
            return bool(evidence)

        async def probe(self, evidence: Sequence[Evidence], client: Any) -> list[FindingDraft]:
            with logfire.span(
                'active.probe {note}',
                note=f'Authorization: Bearer {quote_plus(cred_secret)}',
            ):
                pass
            ev = await client.request('GET', f'{target_server.base_url}/status')
            return [
                FindingDraft(
                    check_id=self.check_id,
                    check_version=self.version,
                    severity='low',
                    subject='route:/status',
                    title='Fixture status finding',
                    description='Observed /status',
                    evidence_ids=[ev.id],
                    remediation='None',
                )
            ]

        def verify_recipe(self, finding: Finding, evidence: Sequence[HttpEvidence]) -> VerificationRecipe:
            return VerificationRecipe(
                description='Replay /status',
                requests=[VerificationRequest(method='GET', path='/status')],
            )

        def verify_match(self, finding: Finding, original: HttpEvidence, replay: HttpEvidence) -> bool:
            with logfire.span(
                'verify.match {note}',
                note=f'Cookie: sid=<redacted>; role={json.dumps(role_secret)[1:-1]}',
            ):
                pass
            return replay.http.response.status_code == original.http.response.status_code

    class _PassiveSpanCheck:
        check_id = 'fixture-passive-span'
        version = '0.1'

        def applies_to(self, evidence: Sequence[Evidence]) -> bool:
            return bool(evidence)

        def review(self, evidence: Sequence[Evidence]) -> list[FindingDraft]:
            # Runs on an AnyIO worker thread: verify ContextVar propagation scrubs role_secret there too.
            with logfire.span('passive.review', detail=f'password={role_secret}; SameSite=Lax'):
                pass
            return []

    registry = {
        _ActiveSpanCheck.check_id: _ActiveSpanCheck(),
        _PassiveSpanCheck.check_id: _PassiveSpanCheck(),
    }

    local_path = tmp_path / 'non-session.jsonl'
    configure_telemetry(log_path=local_path, remote=False, service_version='test')
    try:
        assert session_secrets() == ()
        test_res = await run_test(
            eng_dir,
            tmp_store,
            (_ActiveSpanCheck.check_id, _PassiveSpanCheck.check_id),
            authorized=True,
            registry=registry,
        )
        assert test_res.state == 'checks_complete'
        assert session_secrets() == ()
        assert len(test_res.findings) == 1

        verify_res = await run_verification(
            test_res.run_id,
            test_res.findings[0].id,
            tmp_store,
            authorized=True,
            registry=registry,
        )
        assert verify_res.verdict == 'confirmed'
        assert session_secrets() == ()
    finally:
        logfire.configure(send_to_logfire=False, console=False)

    raw_local = local_path.read_text(encoding='utf-8')
    spans = [json.loads(line) for line in raw_local.splitlines()]

    for forbidden in (
        cred_secret,
        quote_plus(cred_secret),
        role_secret,
        json.dumps(role_secret)[1:-1],
        'test-cred-secret',
        'role-admin-secret',
    ):
        assert forbidden not in raw_local

    active_span = next(s for s in spans if s['name'] == 'active.probe {note}')
    assert active_span['attributes']['note'] == f'Authorization: Bearer {REDACTED}'
    assert active_span['attributes']['logfire.msg'] == f'active.probe Authorization: Bearer {REDACTED}'

    passive_span = next(s for s in spans if s['name'] == 'passive.review')
    assert passive_span['attributes']['detail'] == f'password={REDACTED}; SameSite=Lax'

    verify_span = next(s for s in spans if s['name'] == 'verify.match {note}')
    assert verify_span['attributes']['note'] == f'Cookie: sid=<redacted>; role={REDACTED}'
    assert verify_span['attributes']['logfire.msg'] == f'verify.match Cookie: sid=<redacted>; role={REDACTED}'


def test_isolate_agent_baggage_strips_gen_ai_preserves_run_id_and_restores_on_error(
    in_memory_span_exporter: InMemorySpanExporter,
) -> None:
    """#507: isolate_agent_baggage drops gen_ai.* baggage while keeping run_id, custom keys, and trace linkage."""
    from opentelemetry import baggage as otel_baggage

    with (
        logfire.set_baggage(
            **{
                'run_id': 'run_iso_1',
                'custom.key': 'kept',
                'gen_ai.agent.name': 'partex_tester_agent',
                'gen_ai.agent.call.id': 'call_parent',
                'gen_ai.conversation.id': 'conv_parent',
            }
        ),
        logfire.span('parent.span') as parent_span,
    ):
        with isolate_agent_baggage():
            inside = dict(otel_baggage.get_all())
            assert inside == {'run_id': 'run_iso_1', 'custom.key': 'kept'}
            with logfire.span('child.span', **{'gen_ai.agent.name': 'partex_search_agent'}):
                pass
        assert dict(otel_baggage.get_all()) == {
            'run_id': 'run_iso_1',
            'custom.key': 'kept',
            'gen_ai.agent.name': 'partex_tester_agent',
            'gen_ai.agent.call.id': 'call_parent',
            'gen_ai.conversation.id': 'conv_parent',
        }
        with pytest.raises(RuntimeError, match='boom'), isolate_agent_baggage():
            assert 'gen_ai.agent.name' not in otel_baggage.get_all()
            raise RuntimeError('boom')
        assert otel_baggage.get_baggage('gen_ai.agent.name') == 'partex_tester_agent'
        parent_ctx = parent_span.get_span_context()

    finished = in_memory_span_exporter.get_finished_spans()
    child = next(sp for sp in finished if sp.name == 'child.span')
    assert child.parent is not None
    assert parent_ctx is not None
    assert child.parent.span_id == parent_ctx.span_id
    attrs = dict(child.attributes or {})
    assert attrs['run_id'] == 'run_iso_1'
    assert attrs['custom.key'] == 'kept'
    assert attrs['gen_ai.agent.name'] == 'partex_search_agent'
    assert not [key for key in attrs if key.startswith('baggage_conflict.')]


def test_run_span_records_mode_attributes_and_omits_none(
    in_memory_span_exporter: InMemorySpanExporter,
) -> None:
    """PR #517 follow-up: run_span attaches extra non-None mode booleans to partex.run."""
    with run_span(
        'run_mode_1',
        'agent',
        auto=True,
        plan_mode=False,
        initial_prompt=True,
        briefing=False,
        ignored=None,
    ):
        pass
    (span,) = [sp for sp in in_memory_span_exporter.get_finished_spans() if sp.name == 'partex.run']
    attrs = dict(span.attributes or {})
    assert attrs['run_id'] == 'run_mode_1'
    assert attrs['mode'] == 'agent'
    assert attrs['auto'] is True
    assert attrs['plan_mode'] is False
    assert attrs['initial_prompt'] is True
    assert attrs['briefing'] is False
    assert 'ignored' not in attrs


async def test_isolate_agent_baggage_restores_parent_baggage_on_cancellation() -> None:
    """#507: task cancellation inside isolate_agent_baggage restores parent gen_ai.* and run_id baggage."""
    import anyio
    from opentelemetry import baggage as otel_baggage

    entered = anyio.Event()
    inside_snapshot: dict[str, object] = {}
    restored_in_task: dict[str, object] = {}
    parent_baggage = {
        'run_id': 'run_cancel_507',
        'custom.key': 'kept',
        'gen_ai.agent.name': 'partex_tester_agent',
        'gen_ai.agent.call.id': 'call_parent',
        'gen_ai.conversation.id': 'conv_parent',
    }

    async def _worker() -> None:
        try:
            with isolate_agent_baggage():
                inside_snapshot.update(otel_baggage.get_all())
                entered.set()
                await anyio.sleep_forever()
        finally:
            restored_in_task.update(otel_baggage.get_all())

    with logfire.set_baggage(**parent_baggage):
        async with anyio.create_task_group() as tg:
            tg.start_soon(_worker)
            await entered.wait()
            tg.cancel_scope.cancel()
        assert dict(otel_baggage.get_all()) == parent_baggage

    assert inside_snapshot == {'run_id': 'run_cancel_507', 'custom.key': 'kept'}
    assert restored_in_task == parent_baggage


def test_transform_target_path_only_transforms_top_level_target_path() -> None:
    """#496: transform_target_path scrubs top-level target_path attribute/message entries only."""
    from logfire.types import StringValue

    from partex.telemetry import transform_target_path

    jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl'
    assert transform_target_path(StringValue(('attributes', 'target_path'), f'/api/verify/{jwt}')) == (
        '/api/verify/[redacted]'
    )
    assert transform_target_path(StringValue(('message', 'target_path'), f'/api/verify/{jwt}')) == (
        '/api/verify/[redacted]'
    )
    assert transform_target_path(StringValue(('attributes', 'path'), f'/api/verify/{jwt}')) == f'/api/verify/{jwt}'
    assert (
        transform_target_path(StringValue(('attributes', 'nested', 'target_path'), f'/api/verify/{jwt}'))
        == f'/api/verify/{jwt}'
    )
    assert transform_target_path(StringValue(('attributes', 'target_path'), '[redacted]')) == '[redacted]'


async def test_verify_search_model_emits_named_probe_span_and_inherits_run_id_when_bound(
    in_memory_span_exporter: InMemorySpanExporter,
) -> None:
    """#496: verify_search_model emits partex.web_search_probe, inherits run_id in a run trace, and hides raw errors."""
    from pydantic_ai import ModelProfile, WebSearchTool
    from pydantic_ai.exceptions import ModelHTTPError
    from pydantic_ai.models import ModelRequestParameters
    from pydantic_ai.settings import ModelSettings
    from pydantic_ai.usage import RequestUsage

    from partex.agent_adapter.search import verify_search_model
    from partex.errors import PartexError

    class _FakeProbeModel(FunctionModel):
        def __init__(self, *, fail_body: str | None = None) -> None:
            self._fail_body = fail_body
            super().__init__(
                lambda _m, _i: ModelResponse(parts=[]),
                model_name='fake-search',
                profile=ModelProfile(supported_native_tools=frozenset({WebSearchTool})),
            )

        async def request(
            self,
            messages: list[ModelMessage],
            model_settings: ModelSettings | None,
            model_request_parameters: ModelRequestParameters,
        ) -> ModelResponse:
            if self._fail_body is not None:
                raise ModelHTTPError(status_code=404, model_name='missing', body=self._fail_body)
            return ModelResponse(
                parts=[TextPart('ok')],
                usage=RequestUsage(input_tokens=5, output_tokens=3),
                model_name='fake-search',
            )

    logfire.instrument_pydantic_ai()

    # (a) Standalone pre-DB call emits partex.web_search_probe with startup_probe=True and nests child agent spans.
    usage = await verify_search_model(
        build_search_agent(_FakeProbeModel(), provider='google'), spec='google:fake-search'
    )
    assert usage.requests == 1 and usage.input_tokens == 5 and usage.output_tokens == 3
    spans_a = in_memory_span_exporter.get_finished_spans()
    probe_a = next(sp for sp in spans_a if sp.name == 'partex.web_search_probe')
    assert probe_a.context is not None
    attrs_a = dict(probe_a.attributes or {})
    assert attrs_a['model'] == 'google:fake-search'
    assert attrs_a['provider'] == 'google'
    assert attrs_a['startup_probe'] is True
    assert attrs_a['ok'] is True
    child_a = next(sp for sp in spans_a if sp.name.startswith('invoke_agent '))
    assert child_a.context is not None and child_a.context.trace_id == probe_a.context.trace_id
    assert child_a.parent is not None and child_a.parent.span_id == probe_a.context.span_id
    in_memory_span_exporter.clear()

    # (b) Inside run_span, probe inherits run_id, nests under partex.run, and avoids gen_ai baggage conflicts.
    with (
        logfire.set_baggage(**{'gen_ai.agent.name': 'partex_tester_agent'}),
        run_span('run_probe_496', 'agent'),
    ):
        await verify_search_model(build_search_agent(_FakeProbeModel(), provider='google'), spec='google:fake-search')
    spans_b = in_memory_span_exporter.get_finished_spans()
    parent_b = next(sp for sp in spans_b if sp.name == 'partex.run')
    probe_b = next(sp for sp in spans_b if sp.name == 'partex.web_search_probe')
    assert parent_b.context is not None
    assert probe_b.parent is not None and probe_b.parent.span_id == parent_b.context.span_id
    attrs_b = dict(probe_b.attributes or {})
    assert attrs_b['run_id'] == 'run_probe_496'
    assert attrs_b['startup_probe'] is True
    assert not [key for key in attrs_b if key.startswith('baggage_conflict.')]
    in_memory_span_exporter.clear()

    # (c) Failure records error class and HTTP status without leaking raw provider response body.
    raw_sentinel = 'PROBE_RAW_BODY_SENTINEL'
    with pytest.raises(PartexError) as exc_info:
        await verify_search_model(
            build_search_agent(_FakeProbeModel(fail_body=raw_sentinel), provider='google'),
            spec='google:missing',
        )
    assert exc_info.value.rule_code == 'search-unavailable'
    spans_c = in_memory_span_exporter.get_finished_spans()
    probe_c = next(sp for sp in spans_c if sp.name == 'partex.web_search_probe')
    attrs_c = dict(probe_c.attributes or {})
    assert attrs_c['error'] == 'http_404'
    assert attrs_c['error_type'] == 'ModelHTTPError'
    assert raw_sentinel not in probe_c.to_json()
