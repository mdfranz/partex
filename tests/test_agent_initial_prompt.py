"""Hermetic tests for ``-p``/``--prompt``, ``--prompt-file``, and ``InitialPromptPlugin`` (#487)."""

import importlib.util
import io
import json
import subprocess
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any, cast

import anyio
import pytest
from pydantic_ai import Agent
from pydantic_ai.messages import (
    ModelMessage,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, DeltaToolCalls, FunctionModel
from pydantic_ai_pax.cli.shell_passthrough import shell_command
from pydantic_ai_pax.commands import expand_bare_command, is_command_input
from pydantic_ai_pax.config.project_settings import ProjectSettings
from pydantic_ai_pax.plugins import NoSettings, SessionStart
from pydantic_ai_pax.runtime.session_runtime import create_shell
from pydantic_ai_pax.ui.prompt.prompt_queue import input_kind
from rich.console import Console

import partex.agent_adapter
from partex.agent_adapter import run_agent
from partex.agent_adapter.initial_prompt import (
    INITIAL_PROMPT_PLUGIN_ID,
    InitialPromptControl,
    InitialPromptPlugin,
    current_initial_prompt,
    load_prompt_file,
    resolve_initial_prompt,
    validate_initial_prompt,
)
from partex.agent_adapter.tester import TesterDeps
from partex.cli import EXIT_USAGE, main
from partex.storage import RunReader

_TARGET_APP = Path(__file__).parent.parent / 'fixtures' / 'target_app' / 'app.py'
_PARTEX_SH = Path(__file__).parent.parent / 'partex.sh'


@pytest.fixture
def target_app() -> Iterator[Any]:
    spec = importlib.util.spec_from_file_location('partex_fixture_target_app_initial_prompt', _TARGET_APP)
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


def _engagement(tmp_path: Path, server: Any) -> Path:
    path = tmp_path / 'engagement.json'
    path.write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture', 'base_url': f'http://127.0.0.1:{server.port}/'},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'exclusions': ['/admin/shutdown'],
                    'ports': [server.port],
                    'max_rps': 64,
                    'max_requests': 50,
                    'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST'],
                    'max_write_requests': 5,
                },
                'authorization': {'attestation': 'authorized fixture test', 'operator': 'test'},
                'suggested_checks': ['version-disclosure'],
            }
        ),
        encoding='utf-8',
    )
    return path


def _streaming(
    fn: Callable[[list[ModelMessage], AgentInfo], ModelResponse],
) -> FunctionModel:
    async def stream(messages: list[ModelMessage], info: AgentInfo) -> AsyncIterator[str | DeltaToolCalls]:
        response = fn(messages, info)
        for part in response.parts:
            if isinstance(part, TextPart):
                yield part.content
            elif isinstance(part, ToolCallPart):
                args = part.args if isinstance(part.args, str) else json.dumps(part.args or {})
                yield {0: DeltaToolCall(name=part.tool_name, json_args=args, tool_call_id=part.tool_call_id)}

    return FunctionModel(fn, stream_function=stream)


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


def _run_wrapper(
    tmp_path: Path, *args: str, env: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    """Run ``partex.sh`` with a stub ``uv`` that logs each invocation's argv as JSON lines."""
    log = tmp_path / 'uv-calls.jsonl'
    log.unlink(missing_ok=True)
    stub = tmp_path / 'uv'
    stub.write_text(
        '#!/usr/bin/env python3\n'
        'import json, sys\n'
        f'with open({str(log)!r}, "a", encoding="utf-8") as fh:\n'
        '    fh.write(json.dumps(sys.argv[1:]) + "\\n")\n',
        encoding='utf-8',
    )
    stub.chmod(0o755)
    import os

    full_env = {**os.environ, 'PATH': f'{tmp_path}:{os.environ["PATH"]}', 'PYDANTIC_AI_GATEWAY_API_KEY': 'stub-key'}
    full_env.pop('PARTEX_PROMPT', None)
    if env:
        full_env.update(env)
    proc = subprocess.run(
        ['bash', str(_PARTEX_SH), *args],
        cwd=tmp_path,
        env=full_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    calls = [json.loads(line) for line in log.read_text(encoding='utf-8').splitlines()] if log.exists() else []
    return proc, calls


# ── Validation & command-injection guard ──────────────────────────────────────


@pytest.mark.parametrize(
    'bad_text',
    [
        '',
        '   ',
        '\n\t\n',
        '/plan',
        '/quit',
        '/scope add example.com',
        '/api/users',
        '  /clear',
        '!ls',
        '!!id',
        '\n!whoami',
        'clear',
        'CLEAR',
        '  Clear \n',
    ],
)
def test_validate_initial_prompt_rejects_empty_and_command_shaped_input(bad_text: str) -> None:
    with pytest.raises(ValueError):
        validate_initial_prompt(bad_text)


@pytest.mark.parametrize(
    'good_text',
    [
        'Inspect /api/users and clear findings!',
        'Check baseline headers and summarize coverage.',
        'Line one\nLine two with /path and !note',
    ],
)
def test_accepted_prompts_always_dispatch_as_pax_prompts(good_text: str) -> None:
    cleaned = validate_initial_prompt(good_text)
    expanded = expand_bare_command(cleaned)
    assert not is_command_input(expanded)
    assert shell_command(expanded) is None
    assert input_kind(expanded) == 'prompt'


def test_load_prompt_file_validation(tmp_path: Path) -> None:
    valid = tmp_path / 'prompt.md'
    valid.write_text('  Summarize baseline findings.  \n', encoding='utf-8')
    assert load_prompt_file(valid) == 'Summarize baseline findings.'

    empty = tmp_path / 'empty.md'
    empty.write_text('  \n\t ', encoding='utf-8')
    with pytest.raises(ValueError, match='must not be empty'):
        load_prompt_file(empty)

    binary = tmp_path / 'binary.md'
    binary.write_bytes(b'\xff\xfe\x00\x01')
    with pytest.raises(ValueError, match='valid UTF-8'):
        load_prompt_file(binary)

    with pytest.raises(ValueError, match='not found'):
        load_prompt_file(tmp_path / 'missing.md')

    with pytest.raises(ValueError, match='directory'):
        load_prompt_file(tmp_path)


def test_resolve_initial_prompt_mutual_exclusivity(tmp_path: Path) -> None:
    prompt_file = tmp_path / 'prompt.txt'
    prompt_file.write_text('from file', encoding='utf-8')
    assert resolve_initial_prompt() is None
    assert resolve_initial_prompt(prompt='hello') == 'hello'
    assert resolve_initial_prompt(prompt_file=prompt_file) == 'from file'
    with pytest.raises(ValueError, match='mutually exclusive'):
        resolve_initial_prompt(prompt='hello', prompt_file=prompt_file)


# ── CLI fail-fast validation & PARTEX_PROMPT ignored ──────────────────────────


def test_cli_prompt_validation_fails_before_store_or_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eng = tmp_path / 'engagement.json'
    eng.write_text('{}', encoding='utf-8')
    db = tmp_path / 'missing.db'
    prompt_file = tmp_path / 'goal.txt'
    prompt_file.write_text('inspect headers', encoding='utf-8')
    empty_file = tmp_path / 'empty.txt'
    empty_file.write_text('   \n', encoding='utf-8')
    binary_file = tmp_path / 'bad.txt'
    binary_file.write_bytes(b'\x80\x81')

    opened: list[str] = []

    async def forbid_open(*args: Any, **kwargs: Any) -> Any:
        opened.append('open')
        raise AssertionError('RunReader.open should not be called')

    async def forbid_run(*args: Any, **kwargs: Any) -> Any:
        opened.append('run')
        raise AssertionError('run_agent should not be called')

    monkeypatch.setattr(RunReader, 'open', forbid_open)
    monkeypatch.setattr(partex.agent_adapter, 'run_agent', forbid_run)

    with pytest.raises(SystemExit) as exc:
        main(
            [
                'agent',
                str(eng),
                '--authorized',
                '--db',
                str(db),
                '--model',
                'openai:gpt-5',
                '--from',
                'run_' + '0' * 32,
                '-p',
                'hi',
                '--prompt-file',
                str(prompt_file),
            ]
        )
    assert exc.value.code == EXIT_USAGE
    assert opened == []
    assert 'not allowed with argument' in capsys.readouterr().err

    cases = [
        ['--prompt-file', str(tmp_path / 'nope.txt')],
        ['--prompt-file', str(tmp_path)],
        ['--prompt-file', str(empty_file)],
        ['--prompt-file', str(binary_file)],
        ['-p', '   '],
        ['-p', '/plan'],
        ['-p', '!id'],
        ['-p', 'clear'],
    ]
    for extra in cases:
        code = main(
            [
                'agent',
                str(eng),
                '--authorized',
                '--db',
                str(db),
                '--model',
                'openai:gpt-5',
                '--from',
                'run_' + '0' * 32,
                *extra,
            ]
        )
        assert code == EXIT_USAGE, f'expected usage error for {extra}'
        assert opened == []
        err = capsys.readouterr().err
        assert 'partex: usage:' in err


def test_cli_ignores_partex_prompt_env_and_forwards_briefing_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = tmp_path / 'engagement.json'
    eng.write_text('{}', encoding='utf-8')
    seen: list[dict[str, Any]] = []

    async def fake_run_agent(*args: Any, **kwargs: Any) -> str:
        seen.append(kwargs)
        return 'run_' + 'a' * 32

    monkeypatch.setenv('PARTEX_PROMPT', 'should be ignored')
    monkeypatch.setattr(partex.agent_adapter, 'run_agent', fake_run_agent)
    monkeypatch.setattr('sys.stdin.isatty', lambda: True)
    monkeypatch.setattr('sys.stdout.isatty', lambda: True)

    assert main(['agent', str(eng), '--authorized', '--model', 'openai:gpt-5']) == 0
    assert seen[-1]['initial_prompt'] is None
    assert seen[-1]['briefing'] is True

    assert main(['agent', str(eng), '--authorized', '--model', 'openai:gpt-5', '-p', 'Check headers']) == 0
    assert seen[-1]['initial_prompt'] == 'Check headers'
    assert seen[-1]['briefing'] is False

    assert (
        main(['agent', str(eng), '--authorized', '--model', 'openai:gpt-5', '-p', 'Check headers', '--briefing']) == 0
    )
    assert seen[-1]['initial_prompt'] == 'Check headers'
    assert seen[-1]['briefing'] is True

    assert main(['agent', str(eng), '--authorized', '--model', 'openai:gpt-5', '--prompt=- Check headers']) == 0
    assert seen[-1]['initial_prompt'] == '- Check headers'
    assert seen[-1]['briefing'] is False

    assert main(['agent', str(eng), '--authorized', '--model', 'openai:gpt-5', '--no-briefing']) == 0
    assert seen[-1]['initial_prompt'] is None
    assert seen[-1]['briefing'] is False


def test_cli_interactive_prompt_without_tty_fails_before_store_or_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eng = tmp_path / 'engagement.json'
    eng.write_text('{}', encoding='utf-8')
    db = tmp_path / 'missing.db'
    opened: list[str] = []

    async def forbid_open(*args: Any, **kwargs: Any) -> Any:
        opened.append('open')
        raise AssertionError('RunReader.open should not be called')

    async def forbid_run(*args: Any, **kwargs: Any) -> Any:
        opened.append('run')
        raise AssertionError('run_agent should not be called')

    async def fake_auto(*args: Any, **kwargs: Any) -> Any:
        from partex.agent_adapter.auto import AutoRunResult

        return AutoRunResult(
            run_id='run_' + 'e' * 32,
            state='checks_complete',
            plan_mode=False,
            output='ok',
            findings_count=0,
            has_findings=False,
            requests_spent=0,
            model_requests=1,
            input_tokens=0,
            output_tokens=0,
            wrapped_up_by=None,
            search_model=None,
            web_searches_used=0,
        )

    monkeypatch.setattr(RunReader, 'open', forbid_open)
    monkeypatch.setattr(partex.agent_adapter, 'run_agent', forbid_run)
    monkeypatch.setattr(partex.agent_adapter, 'run_auto', fake_auto)

    # stdin non-TTY
    monkeypatch.setattr('sys.stdin.isatty', lambda: False)
    monkeypatch.setattr('sys.stdout.isatty', lambda: True)
    assert (
        main(['agent', str(eng), '--authorized', '--db', str(db), '--model', 'openai:gpt-5', '-p', 'Check headers'])
        == EXIT_USAGE
    )
    assert opened == []
    assert 'require an interactive terminal' in capsys.readouterr().err

    # stdout non-TTY
    monkeypatch.setattr('sys.stdin.isatty', lambda: True)
    monkeypatch.setattr('sys.stdout.isatty', lambda: False)
    assert (
        main(['agent', str(eng), '--authorized', '--db', str(db), '--model', 'openai:gpt-5', '-p', 'Check headers'])
        == EXIT_USAGE
    )
    assert opened == []
    assert 'require an interactive terminal' in capsys.readouterr().err

    # --auto is allowed without a TTY.
    monkeypatch.setattr('sys.stdin.isatty', lambda: False)
    assert (
        main(
            [
                'agent',
                str(eng),
                '--authorized',
                '--db',
                str(db),
                '--model',
                'openai:gpt-5',
                '--auto',
                '-p',
                'Check headers',
            ]
        )
        == 0
    )


# ── partex.sh wrapper validation and forwarding ───────────────────────────────


def test_partex_sh_forwards_prompt_and_resolved_prompt_file(tmp_path: Path) -> None:
    prompt_file = tmp_path / 'sub' / 'goal.md'
    prompt_file.parent.mkdir()
    prompt_file.write_text('Inspect baseline\nand report gaps.\n', encoding='utf-8')

    multiline = 'Check headers\nFocus on CSP and HSTS.'
    proc, calls = _run_wrapper(tmp_path, '-a', 'test auth', '-p', multiline, 'http://127.0.0.1:9/')
    assert proc.returncode == 0, proc.stderr
    assert calls
    assert f'--prompt={multiline}' in calls[-1]

    proc, calls = _run_wrapper(tmp_path, '-a', 'test auth', '-p', '- Check headers', 'http://127.0.0.1:9/')
    assert proc.returncode == 0, proc.stderr
    assert '--prompt=- Check headers' in calls[-1]

    proc, calls = _run_wrapper(tmp_path, '-a', 'test auth', '--prompt-file', 'sub/goal.md', 'http://127.0.0.1:9/')
    assert proc.returncode == 0, proc.stderr
    argv = calls[-1]
    assert '--prompt-file' in argv
    assert argv[argv.index('--prompt-file') + 1] == str(prompt_file.resolve())


def test_partex_sh_ignores_partex_prompt_env_and_rejects_bad_combos(tmp_path: Path) -> None:
    prompt_file = tmp_path / 'goal.md'
    prompt_file.write_text('valid prompt', encoding='utf-8')
    empty_file = tmp_path / 'empty.md'
    empty_file.write_text('  \n', encoding='utf-8')
    binary_file = tmp_path / 'bad.md'
    binary_file.write_bytes(b'\xff\xfe')
    cmd_file = tmp_path / 'cmd.md'
    cmd_file.write_text('/plan\n', encoding='utf-8')
    fake_har = tmp_path / 'traffic.har'
    fake_har.write_text('{}', encoding='utf-8')

    proc, calls = _run_wrapper(
        tmp_path,
        '-a',
        'test auth',
        'http://127.0.0.1:9/',
        env={'PARTEX_PROMPT': 'must not forward'},
    )
    assert proc.returncode == 0, proc.stderr
    assert '--prompt' not in calls[-1]
    assert '--prompt-file' not in calls[-1]

    for extra, msg in [
        (['-p', 'hi', '--prompt-file', str(prompt_file)], 'mutually exclusive'),
        (['-p', 'hi', '--prompt-file', ''], 'mutually exclusive'),
        (['--prompt-file', ''], 'must not be empty'),
        (['-p', '   '], 'must not be empty'),
        (['-p', '/plan'], "cannot start with '/'"),
        (['-p', '!ls'], "cannot start with '/'"),
        (['-p', 'clear'], "cannot start with '/'"),
        (['--prompt-file', str(cmd_file)], "cannot start with '/'"),
        (['--prompt-file', str(tmp_path / 'missing.md')], 'not found'),
        (['--prompt-file', str(empty_file)], 'must not be empty'),
        (['--prompt-file', str(binary_file)], 'valid UTF-8'),
        (['--no-tui', '-p', 'hi'], '--no-tui'),
        (['--no-tui', '-b', str(fake_har), '-p', 'hi'], '--no-tui'),
        (['--read-only', '-p', 'hi'], '--read-only'),
        (['--read-only', 'run_' + '1' * 32, '-p', 'hi'], '--read-only'),
        (['--read-only', 'run_' + '1' * 32, '--prompt-file', str(prompt_file)], '--read-only'),
    ]:
        # Pass TARGET_URL only when not using --read-only.
        argv = (
            ['-a', 'test auth', *extra]
            if '--read-only' in extra
            else ['-a', 'test auth', *extra, 'http://127.0.0.1:9/']
        )
        proc, calls = _run_wrapper(tmp_path, *argv)
        assert proc.returncode == 2, f'expected exit 2 for {extra}, got {proc.returncode}'
        assert msg in proc.stderr
        assert calls == []


# ── Plugin behavior & unified briefing/pause ──────────────────────────────────


def test_plugin_submits_once_ignores_reload_and_handles_runtime_error() -> None:
    sent: list[str] = []
    console = Console(file=io.StringIO(), force_terminal=True)

    class FakeHost:
        def __init__(self, *, fail: bool = False) -> None:
            self.console = console
            self.fail = fail

        def send_input(self, text: str) -> None:
            if self.fail:
                raise RuntimeError('not a terminal')
            sent.append(text)

    async def go() -> None:
        token = current_initial_prompt.set(InitialPromptControl('Check baseline headers'))
        try:
            host = FakeHost()
            plugin = InitialPromptPlugin(cast(Any, host), NoSettings())
            assert plugin.get_capabilities() == ()
            dummy_agent = Agent('test')
            await plugin.on_session_start(SessionStart(agent=dummy_agent, reason='reloaded'))
            assert sent == []
            await plugin.on_session_start(SessionStart(agent=dummy_agent, reason='startup'))
            await plugin.on_session_start(SessionStart(agent=dummy_agent, reason='startup'))
            assert sent == ['Check baseline headers']
        finally:
            current_initial_prompt.reset(token)

        token_fail = current_initial_prompt.set(InitialPromptControl('Retry safely'))
        try:
            fail_plugin = InitialPromptPlugin(cast(Any, FakeHost(fail=True)), NoSettings())
            await fail_plugin.on_session_start(SessionStart(agent=Agent('test'), reason='startup'))
            assert isinstance(console.file, io.StringIO)
            assert 'initial prompt warning:' in console.file.getvalue()
        finally:
            current_initial_prompt.reset(token_fail)

    anyio.run(go)


def test_run_agent_rejects_command_shaped_prompt_before_store_or_socket(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'partex.db'
    with pytest.raises(ValueError, match="cannot start with '/'"):
        anyio.run(
            lambda: run_agent(
                eng,
                db,
                _streaming(lambda _m, _i: ModelResponse(parts=[TextPart('ok')])),
                authorized=True,
                checks=(),
                initial_prompt='/quit',
                console=Console(file=io.StringIO(), force_terminal=True),
            )
        )
    assert not db.exists()


def test_unified_briefing_and_pause_behavior(tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = _engagement(tmp_path, target_app)
    events: list[str] = []

    async def fake_brief(*args: Any, **kwargs: Any) -> str:
        events.append('brief')
        return 'summary text'

    async def fake_pause(summary: str | None, console: Console) -> None:
        if summary is not None and console.is_terminal:
            events.append('pause')

    monkeypatch.setattr(partex.agent_adapter, 'brief', fake_brief)
    monkeypatch.setattr(partex.agent_adapter, '_pause_on', fake_pause)

    def _run_case(db_name: str, *, initial_prompt: str | None, briefing: bool | None) -> list[str]:
        events.clear()

        async def body(shell: Any, _agent: Agent[TesterDeps, str], _deps: TesterDeps) -> None:
            taken = shell._inbox.take()
            if initial_prompt is not None:
                assert [entry.text for entry in taken] == [initial_prompt]
            else:
                assert taken == []

        _with_real_shell(monkeypatch, body, force_terminal=True)
        anyio.run(
            lambda: run_agent(
                eng,
                tmp_path / db_name,
                _streaming(lambda _m, _i: ModelResponse(parts=[TextPart('ok')])),
                authorized=True,
                checks=(),
                briefing=briefing,
                initial_prompt=initial_prompt,
                console=Console(file=io.StringIO(), force_terminal=True),
            )
        )
        return list(events)

    # Default with -p: skips both briefing and pause.
    assert _run_case('with_prompt_default.db', initial_prompt='Summarize gaps', briefing=None) == []
    # Explicit --briefing with -p: runs briefing, still never pauses.
    assert _run_case('with_prompt_briefing.db', initial_prompt='Summarize gaps', briefing=True) == ['brief']
    # Default without -p: runs both briefing and pause.
    assert _run_case('no_prompt_default.db', initial_prompt=None, briefing=None) == ['brief', 'pause']


def test_plan_mode_with_initial_prompt_keeps_denied_tools_blocked(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'plan_prompt.db'
    seen_denial: list[str] = []
    prompt_text = 'Plan a passive review of the target'

    async def body(shell: Any, agent: Agent[TesterDeps, str], deps: TesterDeps) -> None:
        assert shell.plan_mode.active is True
        [queued] = shell._inbox.take()
        assert queued.text == prompt_text
        assert INITIAL_PROMPT_PLUGIN_ID in shell.loader.loaded_names()

        step = 0

        def respond(messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
            nonlocal step
            step += 1
            if step == 1:
                return ModelResponse(
                    parts=[
                        ToolCallPart(tool_name='http_request', args={'method': 'GET', 'path': '/'}, tool_call_id='c1')
                    ]
                )
            for msg in messages:
                for part in msg.parts:
                    if isinstance(part, ToolReturnPart) and part.tool_name == 'http_request':
                        seen_denial.append(str(part.content))
            return ModelResponse(parts=[TextPart('blocked as expected')])

        await agent.run(queued.text, deps=deps, model=_streaming(respond), capabilities=shell.run_plugins())

    _with_real_shell(monkeypatch, body, force_terminal=True)
    anyio.run(
        lambda: run_agent(
            eng,
            db,
            _streaming(lambda _m, _i: ModelResponse(parts=[TextPart('ok')])),
            authorized=True,
            checks=(),
            plan_mode=True,
            initial_prompt=prompt_text,
            console=Console(file=io.StringIO(), force_terminal=True),
        )
    )
    assert seen_denial
    assert 'Plan mode is active' in seen_denial[0]


def test_initial_prompt_plugin_emits_span_without_prompt_text(
    in_memory_span_exporter: Any,
) -> None:
    """PR #517 follow-up: partex.initial_prompt logs length and submission outcome, never prompt text."""
    secret_phrase = 'UNIQUE_PROMPT_TEXT_DO_NOT_LOG'
    console = Console(file=io.StringIO(), force_terminal=True)

    class FakeHost:
        def __init__(self, *, fail: bool = False) -> None:
            self.console = console
            self.fail = fail

        def send_input(self, text: str) -> None:
            if self.fail:
                raise RuntimeError('no tty')

    async def go() -> None:
        token = current_initial_prompt.set(InitialPromptControl(secret_phrase))
        try:
            ok_plugin = InitialPromptPlugin(cast(Any, FakeHost()), NoSettings())
            await ok_plugin.on_session_start(SessionStart(agent=Agent('test'), reason='startup'))
        finally:
            current_initial_prompt.reset(token)

        token_fail = current_initial_prompt.set(InitialPromptControl(secret_phrase))
        try:
            fail_plugin = InitialPromptPlugin(cast(Any, FakeHost(fail=True)), NoSettings())
            await fail_plugin.on_session_start(SessionStart(agent=Agent('test'), reason='startup'))
        finally:
            current_initial_prompt.reset(token_fail)

    anyio.run(go)
    spans = [sp for sp in in_memory_span_exporter.get_finished_spans() if sp.name == 'partex.initial_prompt']
    assert len(spans) == 2
    ok_attrs = dict(spans[0].attributes or {})
    fail_attrs = dict(spans[1].attributes or {})
    assert ok_attrs['prompt_chars'] == len(secret_phrase)
    assert ok_attrs['submitted'] is True
    assert fail_attrs['prompt_chars'] == len(secret_phrase)
    assert fail_attrs['submitted'] is False
    assert fail_attrs['error_type'] == 'RuntimeError'
    for sp in spans:
        assert secret_phrase not in sp.to_json()


def test_run_agent_records_mode_attributes_and_baseline_summary_when_briefing_skipped(
    tmp_path: Path,
    target_app: Any,
    monkeypatch: pytest.MonkeyPatch,
    in_memory_span_exporter: Any,
) -> None:
    """PR #517 follow-up: -p sets partex.run mode flags and injects deterministic baseline_summary."""
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'prompt_baseline.db'
    seen_instructions: list[str] = []

    async def body(shell: Any, agent: Agent[TesterDeps, str], deps: TesterDeps) -> None:
        [queued] = shell._inbox.take()

        def respond(_messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            seen_instructions.append(info.instructions or '')
            return ModelResponse(parts=[TextPart('ok')])

        await agent.run(queued.text, deps=deps, model=_streaming(respond), capabilities=shell.run_plugins())

    _with_real_shell(monkeypatch, body, force_terminal=True)
    anyio.run(
        lambda: run_agent(
            eng,
            db,
            _streaming(lambda _m, _i: ModelResponse(parts=[TextPart('ok')])),
            authorized=True,
            checks=('header-security',),
            initial_prompt='Review baseline results',
            console=Console(file=io.StringIO(), force_terminal=True),
        )
    )
    (run_sp,) = [sp for sp in in_memory_span_exporter.get_finished_spans() if sp.name == 'partex.run']
    attrs = dict(run_sp.attributes or {})
    assert attrs['auto'] is False
    assert attrs['plan_mode'] is False
    assert attrs['initial_prompt'] is True
    assert attrs['briefing'] is False
    assert seen_instructions
    assert 'kind="baseline_summary"' in seen_instructions[0]
    assert 'Initial checks run: header-security' in seen_instructions[0]
    assert 'ev_' in seen_instructions[0]
