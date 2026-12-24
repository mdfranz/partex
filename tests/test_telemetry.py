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

from partex.agent_adapter import TesterDeps, build_tester_agent
from partex.engine import live_session
from partex.storage import RunStore
from partex.telemetry import (
    JsonlSpanExporter,
    announce_scrubbing,
    bind_run_id,
    configure_telemetry,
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


def test_content_is_scrubbed_by_default(tmp_path: Path) -> None:
    """Raw tool I/O can carry secrets the SDK captured itself, so the default scrubber stays on (PLAN §11.1)."""
    path = tmp_path / 'scrub.jsonl'
    configure_telemetry(log_path=path, remote=False, service_version='test')
    attributes = _logged_attributes(path, **{'gen_ai.tool.call.result': 'password=hunter2'})
    assert 'hunter2' not in attributes['gen_ai.tool.call.result']


def test_content_opt_in_keeps_tool_content_but_other_attributes_still_scrubbed(tmp_path: Path) -> None:
    """With --logfire-content, tool I/O mentioning auth/password/cookie survives; other attributes stay scrubbed."""
    path = tmp_path / 'scrub.jsonl'
    configure_telemetry(log_path=path, remote=False, service_version='test', content=True)
    attributes = _logged_attributes(
        path,
        **{'gen_ai.tool.call.result': 'auth providers: password reset, Cookie: sid=abc', 'note': 'password=hunter2'},
    )
    assert attributes['gen_ai.tool.call.result'] == 'auth providers: password reset, Cookie: sid=abc'
    assert 'Scrubbed' in attributes['note'] and 'hunter2' not in attributes['note']


async def test_agent_tool_span_secret_is_scrubbed_through_real_instrumentation(tmp_path: Path) -> None:
    """The SDK's own tool-span capture of a secret argument/result is blanked by default.

    The chat spans' message history is a separate attribute that the default scrubber does not catch;
    that is the open content-capture work (#238), not covered here.
    """
    path = tmp_path / 'agent.jsonl'
    configure_telemetry(log_path=path, remote=False, service_version='test')
    agent = Agent(TestModel(call_tools=['probe']))

    @agent.tool_plain
    def probe(token: str) -> str:
        return 'password=hunter2'

    await agent.run('go')
    spans = [json.loads(line) for line in path.read_text().splitlines()]
    tool_spans = [s for s in spans if s['attributes'].get('gen_ai.tool.name') == 'probe']
    assert tool_spans
    assert all('hunter2' not in json.dumps(s['attributes']) for s in tool_spans)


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
