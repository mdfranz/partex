"""Hermetic tests for headless ``--auto`` mode, ``--auto --plan``, and search circuit-breaker (#488)."""

import importlib.util
import io
import json
import os
import subprocess
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import anyio
import pytest
from pydantic_ai import ToolFailed
from pydantic_ai.exceptions import ContentFilterError, ModelHTTPError, ToolRetriesExceeded
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, DeltaToolCalls, FunctionModel
from pydantic_ai.usage import RequestUsage
from rich.console import Console

import partex.agent_adapter
import partex.agent_adapter.auto as auto_mod
from partex.agent_adapter.auto import (
    DEFAULT_AUTO_PLAN_PROMPT,
    DEFAULT_AUTO_PROMPT,
    HEADLESS_AUTO_INSTRUCTIONS,
    HEADLESS_AUTO_PLAN_INSTRUCTIONS,
    AutoRunResult,
    run_auto,
)
from partex.agent_adapter.plan_mode import PLAN_MODE_DENIED_TOOLS, UNATTENDED_PLAN_DENIAL
from partex.agent_adapter.research_plugin import _failure_reason
from partex.agent_adapter.search import (
    SEARCH_AUTO_ERROR_THRESHOLD,
    SEARCH_CONTENT_FILTER_WARNING_THRESHOLD,
    WebSearcher,
    build_search_agent,
)
from partex.cli import EXIT_FATAL, EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main
from partex.models_config import SearchModelConfig
from partex.storage import RunReader, ToolCallRecord

_TARGET_APP = Path(__file__).parent.parent / 'fixtures' / 'target_app' / 'app.py'
_PARTEX_SH = Path(__file__).parent.parent / 'partex.sh'


@pytest.fixture
def target_app() -> Iterator[Any]:
    spec = importlib.util.spec_from_file_location('partex_fixture_target_app_auto', _TARGET_APP)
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


def _engagement(
    tmp_path: Path, server: Any, *, extra_scope: dict[str, Any] | None = None, creds: dict[str, str] | None = None
) -> Path:
    scope: dict[str, Any] = {
        'hosts': ['127.0.0.1'],
        'path_prefixes': ['/'],
        'exclusions': ['/admin/shutdown'],
        'ports': [server.port],
        'max_rps': 64,
        'max_requests': 50,
    }
    if extra_scope:
        scope.update(extra_scope)
    data: dict[str, Any] = {
        'schema_version': 1,
        'target': {'name': 'fixture', 'base_url': f'http://127.0.0.1:{server.port}/'},
        'scope': scope,
        'authorization': {'attestation': 'authorized fixture test', 'operator': 'test'},
        'suggested_checks': ['version-disclosure'],
    }
    if creds:
        data['credentials'] = creds
    path = tmp_path / 'engagement.json'
    path.write_text(json.dumps(data), encoding='utf-8')
    return path


def _streaming(fn: Callable[[list[ModelMessage], AgentInfo], ModelResponse]) -> FunctionModel:
    async def stream(messages: list[ModelMessage], info: AgentInfo) -> AsyncIterator[str | DeltaToolCalls]:
        response = fn(messages, info)
        for part in response.parts:
            if isinstance(part, TextPart):
                yield part.content
            elif isinstance(part, ToolCallPart):
                args = part.args if isinstance(part.args, str) else json.dumps(part.args or {})
                yield {0: DeltaToolCall(name=part.tool_name, json_args=args, tool_call_id=part.tool_call_id)}

    return FunctionModel(fn, stream_function=stream)


def _scripted(steps: list[list[tuple[str, dict[str, Any]]]], final_text: str = 'done') -> FunctionModel:
    idx = 0

    def respond(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        nonlocal idx
        if idx < len(steps):
            calls = steps[idx]
            idx += 1
            return ModelResponse(
                parts=[
                    ToolCallPart(tool_name=name, args=args, tool_call_id=f'c{idx}_{j}')
                    for j, (name, args) in enumerate(calls)
                ]
            )
        return ModelResponse(parts=[TextPart(final_text)])

    return _streaming(respond)


def _search_config(model: Any) -> SearchModelConfig:
    return SearchModelConfig(
        spec='google:fake-search', provider='google', model_name='fake-search', model=model, auth_mode='api_key'
    )


def _run_wrapper(
    tmp_path: Path, *args: str, env: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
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
    full_env = {**os.environ, 'PATH': f'{tmp_path}:{os.environ["PATH"]}', 'PYDANTIC_AI_GATEWAY_API_KEY': 'stub-key'}
    for var in ('PARTEX_AUTO', 'AUTO', 'NO_TUI', 'PARTEX_NO_TUI', 'PARTEX_PLAN', 'PARTEX_SEARCH_MODEL'):
        full_env.pop(var, None)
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


def _tool_returns(messages: list[ModelMessage]) -> dict[str, list[ToolReturnPart]]:
    out: dict[str, list[ToolReturnPart]] = {}
    for msg in messages:
        if isinstance(msg, ModelRequest):
            for part in msg.parts:
                if isinstance(part, ToolReturnPart):
                    out.setdefault(part.tool_name, []).append(part)
    return out


# ── Default prompts ───────────────────────────────────────────────────────────


def test_default_auto_prompts_cover_key_constraints() -> None:
    assert 'list_surface' in DEFAULT_AUTO_PROMPT
    assert 'save_report' in DEFAULT_AUTO_PROMPT
    assert 'web_search' in DEFAULT_AUTO_PROMPT
    assert 'fn_' in DEFAULT_AUTO_PROMPT and 'ev_' in DEFAULT_AUTO_PROMPT
    assert 'list_surface' in DEFAULT_AUTO_PLAN_PROMPT
    assert 'exit_plan_mode' in DEFAULT_AUTO_PLAN_PROMPT
    assert 'never retry denied writes' in HEADLESS_AUTO_INSTRUCTIONS
    assert '15 calls' in HEADLESS_AUTO_INSTRUCTIONS
    assert '/scope' in HEADLESS_AUTO_INSTRUCTIONS and '/cred' in HEADLESS_AUTO_INSTRUCTIONS
    assert 'exit_plan_mode' in HEADLESS_AUTO_PLAN_INSTRUCTIONS
    assert 'write_plan' in HEADLESS_AUTO_PLAN_INSTRUCTIONS


# ── Headless run_auto, progress on stderr, findings & exit codes ──────────────


def test_run_auto_prose_and_save_report_do_not_trigger_findings(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_clean.db'
    stderr_buf = io.StringIO()
    model = _scripted(
        [[('save_report', {'name': 'notes', 'content': '# Summary\nCRITICAL: I think there is a bug.'})]],
        final_text='Found CRITICAL vulnerability in prose only.',
    )

    result = anyio.run(
        lambda: run_auto(
            eng,
            db,
            model,
            authorized=True,
            checks=(),
            stderr_console=Console(file=stderr_buf, force_terminal=False),
        )
    )
    assert result.state == 'checks_complete'
    assert result.findings_count == 0
    assert result.has_findings is False
    assert result.output == 'Found CRITICAL vulnerability in prose only.'
    assert result.search_model is None
    assert result.web_searches_used == 0
    assert result.warnings == ()
    stderr = stderr_buf.getvalue()
    assert 'web search: off' in stderr
    assert 'auto: step 1' in stderr
    assert 'auto: tools -> save_report' in stderr
    # Progress must never print tool arguments/bodies.
    assert 'CRITICAL: I think' not in stderr


def test_cli_auto_exit_codes_and_json_output(
    tmp_path: Path,
    target_app: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'cli_auto.db'

    def _fake_resolve(model_spec: str, *, gateway_route: str | None = None) -> Any:
        del gateway_route
        return _scripted([], final_text=f'summary for {model_spec}')

    monkeypatch.setattr('partex.models_config.resolve_model', _fake_resolve)

    # No findings → exit 0, structured JSON on stdout.
    code = main(
        ['agent', str(eng), '--authorized', '--db', str(db), '--model', 'test', '--auto', '--json', '--checks', '']
    )
    assert code == EXIT_OK
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    for key in (
        'run_id',
        'state',
        'plan_mode',
        'output',
        'findings_count',
        'has_findings',
        'requests_spent',
        'model_requests',
        'input_tokens',
        'output_tokens',
        'wrapped_up_by',
        'search_model',
        'web_searches_used',
        'warnings',
    ):
        assert key in payload
    assert payload['has_findings'] is False
    assert payload['plan_mode'] is False
    assert 'web search: off' in captured.err

    # Committed finding from run_check → exit 3.
    async def fake_run_auto_with_finding(*args: Any, **kwargs: Any) -> AutoRunResult:
        return AutoRunResult(
            run_id='run_' + 'b' * 32,
            state='checks_complete',
            plan_mode=False,
            output='1 finding',
            findings_count=1,
            has_findings=True,
            requests_spent=3,
            model_requests=1,
            input_tokens=10,
            output_tokens=5,
            wrapped_up_by=None,
            search_model=None,
            web_searches_used=0,
        )

    monkeypatch.setattr(partex.agent_adapter, 'run_auto', fake_run_auto_with_finding)
    code = main(['agent', str(eng), '--authorized', '--db', str(db), '--model', 'test', '--auto', '--json'])
    assert code == EXIT_FINDINGS
    assert json.loads(capsys.readouterr().out)['findings_count'] == 1


def test_run_auto_committed_finding_sets_has_findings_true(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_finding.db'
    model = _scripted([[('run_check', {'check_id': 'header-security'})]], final_text='Header check complete.')

    result = anyio.run(
        lambda: run_auto(
            eng,
            db,
            model,
            authorized=True,
            checks=(),
            stderr_console=Console(file=io.StringIO(), force_terminal=False),
        )
    )
    assert result.state == 'checks_complete'
    assert result.findings_count > 0
    assert result.has_findings is True


# ── Fail-fast CLI & partex.sh flags + PARTEX_AUTO=1 ───────────────────────────


def test_cli_auto_flag_validation_fails_before_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eng = tmp_path / 'engagement.json'
    eng.write_text('{}', encoding='utf-8')
    db = tmp_path / 'missing.db'

    async def forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError('must not open store or run agent on usage error')

    monkeypatch.setattr(RunReader, 'open', forbid)
    monkeypatch.setattr(partex.agent_adapter, 'run_auto', forbid)
    monkeypatch.setattr(partex.agent_adapter, 'run_agent', forbid)

    for extra, msg in [
        (['--auto', '--allow-method', 'POST'], 'forbids write methods'),
        (['--auto', '--max-writes', '5'], 'forbids write methods'),
        (['--out', str(tmp_path / 'plan.md')], '--out requires --auto --plan'),
        (['--auto', '--out', str(tmp_path / 'plan.md')], '--out requires --auto --plan'),
        (['--plan', '--out', str(tmp_path / 'plan.md')], '--out requires --auto --plan'),
        (['--json'], '--json requires --auto'),
    ]:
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
        assert code == EXIT_USAGE, f'expected EXIT_USAGE for {extra}'
        assert msg in capsys.readouterr().err


def test_cli_partex_auto_env_strict_boolean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = tmp_path / 'engagement.json'
    eng.write_text('{}', encoding='utf-8')
    seen: list[str] = []

    async def fake_auto(*args: Any, **kwargs: Any) -> AutoRunResult:
        seen.append('auto')
        return AutoRunResult(
            run_id='run_' + 'c' * 32,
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

    async def fake_agent(*args: Any, **kwargs: Any) -> str:
        seen.append('agent')
        return 'run_' + 'd' * 32

    monkeypatch.setattr(partex.agent_adapter, 'run_auto', fake_auto)
    monkeypatch.setattr(partex.agent_adapter, 'run_agent', fake_agent)

    for env_key, env_val, expected in [
        ('PARTEX_AUTO', '1', 'auto'),
        ('PARTEX_AUTO', '0', 'agent'),
        ('PARTEX_AUTO', 'true', 'agent'),
        ('AUTO', '1', 'agent'),
    ]:
        seen.clear()
        monkeypatch.delenv('PARTEX_AUTO', raising=False)
        monkeypatch.delenv('AUTO', raising=False)
        monkeypatch.setenv(env_key, env_val)
        assert main(['agent', str(eng), '--authorized', '--model', 'openai:gpt-5']) == EXIT_OK
        assert seen == [expected], f'expected {expected} for {env_key}={env_val}'


def test_partex_sh_auto_flags_and_no_tui_unchanged(tmp_path: Path) -> None:
    # --no-tui remains deterministic partex test.
    proc, calls = _run_wrapper(tmp_path, '-a', 'test auth', '--no-tui', 'http://127.0.0.1:9/')
    assert proc.returncode == 0, proc.stderr
    assert calls and 'test' in calls[0] and 'agent' not in calls[0]

    # --auto forwards --auto and --json, and startup line goes to stderr.
    proc, calls = _run_wrapper(tmp_path, '-a', 'test auth', '--auto', '--json', 'http://127.0.0.1:9/')
    assert proc.returncode == 0, proc.stderr
    assert '--auto' in calls[-1] and '--json' in calls[-1]
    assert 'opening a partex agent session' in proc.stderr
    assert 'opening a partex agent session' not in proc.stdout

    # PARTEX_AUTO=1 works; PARTEX_AUTO=0 and unprefixed AUTO=1 do not (other values are refused, #491).
    proc, calls = _run_wrapper(tmp_path, '-a', 'test auth', 'http://127.0.0.1:9/', env={'PARTEX_AUTO': '1'})
    assert proc.returncode == 0 and '--auto' in calls[-1]
    for env in [{'PARTEX_AUTO': '0'}, {'AUTO': '1'}]:
        proc, calls = _run_wrapper(tmp_path, '-a', 'test auth', 'http://127.0.0.1:9/', env=env)
        assert proc.returncode == 0 and '--auto' not in calls[-1]

    # --auto --plan --out resolves relative path before cd.
    proc, calls = _run_wrapper(
        tmp_path, '-a', 'test auth', '--auto', '--plan', '--out', 'plans/out.md', 'http://127.0.0.1:9/'
    )
    assert proc.returncode == 0, proc.stderr
    assert '--out' in calls[-1]
    assert calls[-1][calls[-1].index('--out') + 1] == str((tmp_path / 'plans' / 'out.md').resolve())

    # Incompatible combinations fail fast with exit 2.
    for extra, env, msg in [
        (['--auto', '--no-tui'], None, 'mutually exclusive'),
        (['--auto'], {'NO_TUI': '1'}, 'NO_TUI is no longer read'),
        (['--auto'], {'PARTEX_NO_TUI': '1'}, 'mutually exclusive'),
        (['--auto', '-M', 'write'], None, 'forbids write methods'),
        (['--auto', '-M', 'delete'], None, 'forbids write methods'),
        (['--auto', '--allow-method', 'POST', '-W', '5'], None, 'forbids write methods'),
        (['--auto', '--max-writes', '5'], None, 'forbids write methods'),
        (['--auto', '--read-only', 'run_' + '1' * 32], None, '--read-only'),
        (['--auto', '--out', 'plan.md'], None, '--out requires --auto --plan'),
        (['--auto', '--plan', '--out', ''], None, '--out must not be empty'),
        (['--out', 'plan.md'], None, '--out requires --auto --plan'),
        (['--json'], None, '--json requires --auto'),
    ]:
        argv = (
            ['-a', 'test auth', *extra]
            if '--read-only' in extra
            else ['-a', 'test auth', *extra, 'http://127.0.0.1:9/']
        )
        proc, calls = _run_wrapper(tmp_path, *argv, env=env)
        assert proc.returncode == 2, f'expected exit 2 for {extra}/{env}, got {proc.returncode}: {proc.stderr}'
        assert msg in proc.stderr
        assert calls == []


# ── Defense-in-depth WriteGate(ask=None) ──────────────────────────────────────


def test_run_auto_denies_engagement_json_writes_and_credentials(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv('PARTEX_CRED_TOKEN', 'super-secret-value')
    eng = _engagement(
        tmp_path,
        target_app,
        extra_scope={'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST'], 'max_write_requests': 5},
        creds={'PARTEX_CRED_TOKEN': 'PARTEX_CRED_TOKEN'},
    )
    db = tmp_path / 'auto_gate.db'
    model = _scripted(
        [
            [('http_request', {'method': 'POST', 'path': '/echo', 'body': 'x=1'})],
            [
                (
                    'http_request',
                    {
                        'method': 'GET',
                        'path': '/',
                        'headers': {'Authorization': 'Bearer {{cred:PARTEX_CRED_TOKEN}}'},
                        'substitute': True,
                    },
                )
            ],
        ],
        final_text='denied writes handled',
    )

    result = anyio.run(
        lambda: run_auto(
            eng,
            db,
            model,
            authorized=True,
            checks=(),
            stderr_console=Console(file=io.StringIO(), force_terminal=False),
        )
    )
    assert result.state == 'checks_complete'
    assert all(req.get('method') != 'POST' for req in target_app.requests)
    assert all('super-secret-value' not in str(req) for req in target_app.requests)


# ── WrapUpAtLimits contract ───────────────────────────────────────────────────


def test_run_auto_wrap_up_at_limits_emits_final_text_without_function_tools(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_wrap.db'
    tool_choices_on_wrap: list[Any] = []
    call_count = 0

    def respond(_messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return ModelResponse(parts=[ToolCallPart(tool_name='list_findings', args={}, tool_call_id='c1')])
        tool_choices_on_wrap.append((info.model_settings or {}).get('tool_choice'))
        return ModelResponse(parts=[TextPart('Final wrapped summary.')])

    result = anyio.run(
        lambda: run_auto(
            eng,
            db,
            _streaming(respond),
            authorized=True,
            checks=(),
            request_limit=2,
            stderr_console=Console(file=io.StringIO(), force_terminal=False),
        )
    )
    assert result.state == 'checks_complete'
    assert result.output == 'Final wrapped summary.'
    assert result.wrapped_up_by == 'request_limit'
    assert call_count == 2
    assert tool_choices_on_wrap == ['none']


# ── --auto --plan + --out PATH ────────────────────────────────────────────────


def test_run_auto_plan_blocks_egress_skips_search_probe_and_writes_out(
    tmp_path: Path,
    target_app: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_plan.db'
    probe_calls: list[str] = []

    async def forbid_probe(*args: Any, **kwargs: Any) -> Any:
        probe_calls.append('probe')
        raise AssertionError('verify_search_model must be skipped under --auto --plan')

    monkeypatch.setattr(auto_mod, 'verify_search_model', forbid_probe)
    search_cfg = _search_config(_scripted([], final_text='unused'))

    # 1. Fresh target: runs baseline, then blocks all denied tools and skips search probe.
    model = _scripted(
        [
            [('http_request', {'method': 'GET', 'path': '/'})],
            [('http_request_batch', {'requests': [{'method': 'GET', 'path': '/'}]})],
            [('download_asset', {'path': '/robots.txt'})],
            [('run_check', {'check_id': 'version-disclosure'})],
            [('save_report', {'name': 'blocked', 'content': '# nope'})],
            [('exit_plan_mode', {'summary': 'ready to execute'})],
        ],
        final_text='# Test Plan\n\n- Check headers',
    )
    stderr_buf = io.StringIO()
    result = anyio.run(
        lambda: run_auto(
            eng,
            db,
            model,
            authorized=True,
            checks=(),
            plan_mode=True,
            search_model=search_cfg,
            stderr_console=Console(file=stderr_buf, force_terminal=False),
        )
    )
    assert probe_calls == []
    assert result.plan_mode is True
    assert result.search_model is None
    assert result.web_searches_used == 0
    assert 'disabled under --auto --plan' in stderr_buf.getvalue()
    assert result.output == '# Test Plan\n\n- Check headers'

    # Baseline capture ran once on fresh target; none of the post-baseline model calls hit the server.
    baseline_count = len(target_app.requests)
    assert baseline_count >= 1

    # Audit log recorded the denied headless exit_plan_mode attempt.
    async def read_approval_audit() -> list[Any]:
        async with await RunReader.open(db) as reader:
            return [c for c in await reader.tool_calls(result.run_id) if c.tool == 'plan_approval']

    approvals = anyio.run(read_approval_audit)
    assert approvals and approvals[0].result['decision'] == 'revise'
    assert approvals[0].result['unattended'] is True
    assert UNATTENDED_PLAN_DENIAL in approvals[0].result['feedback']
    assert 'http_request' in PLAN_MODE_DENIED_TOOLS

    # 2. --from skips initial target pass completely (0 new sockets) and --out writes plan file.
    target_app.requests.clear()
    out_file = tmp_path / 'out' / 'plan.md'

    monkeypatch.setattr(
        'partex.models_config.resolve_model', lambda _m, **_kw: _scripted([], final_text='# Saved Plan')
    )
    code = main(
        [
            'agent',
            str(eng),
            '--authorized',
            '--db',
            str(db),
            '--model',
            'test',
            '--from',
            result.run_id,
            '--auto',
            '--plan',
            '--out',
            str(out_file),
        ]
    )
    assert code == EXIT_OK
    assert target_app.requests == []
    assert out_file.read_text(encoding='utf-8') == '# Saved Plan\n'
    captured = capsys.readouterr()
    assert 'plan written to' in captured.err


# ── WebSearcher circuit-breaker & --auto integration ──────────────────────────


def test_web_search_circuit_breaker_trips_on_content_filter() -> None:
    calls: list[str] = []
    warnings: list[str] = []
    audits: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

    def fail_filter(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        calls.append('call')
        raise ContentFilterError('blocked')

    searcher = WebSearcher(
        config=_search_config(FunctionModel(fail_filter)),
        agent=build_search_agent(FunctionModel(fail_filter), provider='google'),
        operator_warning=warnings.append,
        circuit_breaker=True,
    )

    async def audit(tool: str, args: dict[str, Any], res: dict[str, Any]) -> None:
        audits.append((tool, args, res))

    async def go() -> None:
        for _ in range(SEARCH_CONTENT_FILTER_WARNING_THRESHOLD):
            with pytest.raises(ToolFailed):
                await searcher.search('nginx security headers', secrets=(), audit=audit)
        assert searcher.circuit_open is True
        assert searcher.circuit_reason == 'content-filter'
        assert len(warnings) == 1
        used_before = searcher.calls_used
        calls_before = len(calls)

        with pytest.raises(ToolFailed, match='disabled for the rest of this session'):
            await searcher.search('apache security headers', secrets=(), audit=audit)
        assert searcher.calls_used == used_before
        assert len(calls) == calls_before
        assert audits[-1][2] == {'refused': 'circuit-open', 'reason': 'content-filter'}

    anyio.run(go)


def test_web_search_circuit_breaker_trips_after_3_consecutive_errors_and_resets_on_success() -> None:
    mode = {'kind': '503'}
    calls: list[str] = []
    warnings: list[str] = []

    def respond(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        calls.append(mode['kind'])
        if mode['kind'] == '503':
            raise ModelHTTPError(status_code=503, model_name='fake-search', body='unavailable')
        if mode['kind'] == 'timeout':
            raise TimeoutError()
        return ModelResponse(parts=[TextPart('ok answer')])

    searcher = WebSearcher(
        config=_search_config(FunctionModel(respond)),
        agent=build_search_agent(FunctionModel(respond), provider='google'),
        operator_warning=warnings.append,
        circuit_breaker=True,
        error_threshold=SEARCH_AUTO_ERROR_THRESHOLD,
    )

    async def audit(_tool: str, _args: dict[str, Any], _res: dict[str, Any]) -> None:
        pass

    async def go() -> None:
        # 2 errors then success resets consecutive_errors.
        for _ in range(2):
            with pytest.raises(ToolFailed):
                await searcher.search('query one', secrets=(), audit=audit)
        assert searcher.consecutive_errors == 2
        assert searcher.circuit_open is False

        mode['kind'] = 'ok'
        await searcher.search('query ok', secrets=(), audit=audit)
        assert searcher.consecutive_errors == 0
        assert searcher.circuit_open is False

        # 3 consecutive errors (mixing 503 and timeout) trip the circuit-breaker.
        for kind in ('503', 'timeout', '503'):
            mode['kind'] = kind
            with pytest.raises(ToolFailed):
                await searcher.search(f'query {kind}', secrets=(), audit=audit)
        assert searcher.circuit_open is True
        assert searcher.circuit_reason == 'consecutive-errors'
        assert len(warnings) == 1
        assert '3 consecutive' in warnings[0]

        calls_before = len(calls)
        used_before = searcher.calls_used
        with pytest.raises(ToolFailed, match='disabled for the rest of this session'):
            await searcher.search('query after trip', secrets=(), audit=audit)
        assert len(calls) == calls_before
        assert searcher.calls_used == used_before

    anyio.run(go)


def test_run_auto_reports_search_model_usage_and_warnings(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_search.db'

    async def fake_probe(*args: Any, **kwargs: Any) -> RequestUsage:
        return RequestUsage(input_tokens=1, output_tokens=1)

    monkeypatch.setattr(auto_mod, 'verify_search_model', fake_probe)

    def fail_filter(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        raise ContentFilterError('blocked')

    search_cfg = _search_config(FunctionModel(fail_filter))
    model = _scripted(
        [
            [('web_search', {'query': 'nginx version notes'})],
            [('web_search', {'query': 'nginx header docs'})],
            [('web_search', {'query': 'nginx default config'})],
        ],
        final_text='finished after search tripped',
    )
    stderr_buf = io.StringIO()
    result = anyio.run(
        lambda: run_auto(
            eng,
            db,
            model,
            authorized=True,
            checks=(),
            search_model=search_cfg,
            stderr_console=Console(file=stderr_buf, force_terminal=False),
        )
    )
    assert result.search_model == 'google:fake-search'
    assert result.web_searches_used == SEARCH_CONTENT_FILTER_WARNING_THRESHOLD
    assert len(result.warnings) == 1
    assert 'web search: google:fake-search' in stderr_buf.getvalue()
    assert 'web search warning:' in stderr_buf.getvalue()


# ── Review fixes (#517 round 2) ───────────────────────────────────────────────


def test_run_auto_plan_appends_write_plan_steps_when_omitted_from_final_message(
    tmp_path: Path, target_app: Any
) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_plan_items.db'
    model = _scripted(
        [
            [
                (
                    'write_plan',
                    {
                        'items': [
                            {'id': 's1', 'content': 'Inspect response headers on /', 'status': 'pending'},
                            {
                                'id': 's1a',
                                'content': 'Verify CSP and HSTS directives',
                                'status': 'in_progress',
                                'parent_id': 's1',
                            },
                            {
                                'id': 's2',
                                'content': 'Check robots.txt endpoints',
                                'status': 'completed',
                                'depends_on': ['s1'],
                            },
                        ]
                    },
                )
            ]
        ],
        final_text='The plan is written and waiting for approval.',
    )

    result = anyio.run(
        lambda: run_auto(
            eng,
            db,
            model,
            authorized=True,
            checks=(),
            plan_mode=True,
            stderr_console=Console(file=io.StringIO(), force_terminal=False),
        )
    )
    assert result.state == 'checks_complete'
    assert 'The plan is written and waiting for approval.' in result.output
    assert '## Plan' in result.output
    assert '1. [ ] Inspect response headers on /' in result.output
    assert '  - [~] Verify CSP and HSTS directives' in result.output
    assert '2. [x] Check robots.txt endpoints (depends on: s1)' in result.output


def test_cli_auto_plan_out_validates_early_and_falls_back_to_stdout_on_write_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    eng = tmp_path / 'engagement.json'
    eng.write_text('{}', encoding='utf-8')
    db = tmp_path / 'missing.db'

    async def forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError('must not open store or run agent on invalid --out path')

    monkeypatch.setattr(RunReader, 'open', forbid)
    monkeypatch.setattr(partex.agent_adapter, 'run_auto', forbid)

    # Existing directory fails before opening store or model.
    existing_dir = tmp_path / 'adir'
    existing_dir.mkdir()
    code = main(
        [
            'agent',
            str(eng),
            '--authorized',
            '--db',
            str(db),
            '--model',
            'openai:gpt-5',
            '--auto',
            '--plan',
            '--out',
            str(existing_dir),
        ]
    )
    assert code == EXIT_USAGE
    assert 'is a directory' in capsys.readouterr().err

    # Simulated write OSError after run_auto prints plan to stdout and exits 1.
    async def fake_run_auto(*args: Any, **kwargs: Any) -> AutoRunResult:
        return AutoRunResult(
            run_id='run_' + 'e' * 32,
            state='checks_complete',
            plan_mode=True,
            output='# Fallback Plan\n\n1. Check headers',
            findings_count=0,
            has_findings=False,
            requests_spent=0,
            model_requests=1,
            input_tokens=1,
            output_tokens=1,
            wrapped_up_by=None,
            search_model=None,
            web_searches_used=0,
        )

    def fail_write(self: Path, *args: Any, **kwargs: Any) -> int:
        raise OSError('disk full')

    monkeypatch.setattr(partex.agent_adapter, 'run_auto', fake_run_auto)
    monkeypatch.setattr(Path, 'write_text', fail_write)

    target_out = tmp_path / 'plans' / 'plan.md'
    code = main(
        [
            'agent',
            str(eng),
            '--authorized',
            '--db',
            str(db),
            '--model',
            'openai:gpt-5',
            '--auto',
            '--plan',
            '--out',
            str(target_out),
        ]
    )
    assert code == EXIT_FATAL
    captured = capsys.readouterr()
    assert 'disk full' in captured.err
    assert '# Fallback Plan' in captured.out


def test_partex_sh_auto_json_keeps_stdout_clean_for_urls_resume_and_har(tmp_path: Path) -> None:
    # 1. -u URLs file: target selection note goes to stderr.
    urls_file = tmp_path / 'urls.txt'
    urls_file.write_text('http://127.0.0.1:9/\n', encoding='utf-8')
    proc, calls = _run_wrapper(tmp_path, '-a', 'test auth', '--auto', '--json', '-u', str(urls_file))
    assert proc.returncode == 0, proc.stderr
    assert calls and '--auto' in calls[-1]
    assert proc.stdout == ''
    assert 'target: http://127.0.0.1:9/' in proc.stderr
    assert 'opening a partex agent session' in proc.stderr

    # 2. --resume (no run id): stub `uv` to emit a JSON run list for `runs`, a URL for `resume_engagement.py`.
    log = tmp_path / 'uv-calls-resume.jsonl'
    stub = tmp_path / 'uv'
    stub.write_text(
        '#!/usr/bin/env python3\n'
        'import json, sys\n'
        f'with open({str(log)!r}, "a", encoding="utf-8") as fh:\n'
        '    fh.write(json.dumps(sys.argv[1:]) + "\\n")\n'
        'args = sys.argv[1:]\n'
        'if "runs" in args:\n'
        '    print(json.dumps([{"id": "run_" + "a" * 32, "state": "checks_complete", "input_kind": "engagement"}]))\n'
        'elif any(a.endswith("resume_engagement.py") for a in args):\n'
        '    if "--target" in args:\n'
        '        print("http://127.0.0.1:9/")\n'
        '    else:\n'
        '        print("{}")\n'
        'elif "import-har" in args:\n'
        '    print("imported 1 entries into bundle")\n',
        encoding='utf-8',
    )
    stub.chmod(0o755)
    full_env = {**os.environ, 'PATH': f'{tmp_path}:{os.environ["PATH"]}', 'PYDANTIC_AI_GATEWAY_API_KEY': 'stub-key'}
    proc = subprocess.run(
        ['bash', str(_PARTEX_SH), '--auto', '--json', '--resume'],
        cwd=tmp_path,
        env=full_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ''
    assert 'resuming run_' in proc.stderr
    assert 'continuing run_' in proc.stderr

    # 3. -b <har>: import-har stdout and wrapper note both go to stderr.
    har = tmp_path / 'capture.har'
    har.write_text('{"log": {"entries": []}}', encoding='utf-8')
    # Create the target bundle dir the stub doesn't make so `-d $BUNDLE` passes.
    # Instead, let the stub handle `--out <dir>` by creating it.
    stub.write_text(
        '#!/usr/bin/env python3\n'
        'import json, pathlib, sys\n'
        'args = sys.argv[1:]\n'
        'if "import-har" in args:\n'
        '    out = pathlib.Path(args[args.index("--out") + 1])\n'
        '    out.mkdir(parents=True, exist_ok=True)\n'
        '    print("imported 1 entries into bundle")\n',
        encoding='utf-8',
    )
    stub.chmod(0o755)
    proc = subprocess.run(
        ['bash', str(_PARTEX_SH), '-a', 'test auth', '--auto', '--json', '-b', str(har), 'http://127.0.0.1:9/'],
        cwd=tmp_path,
        env=full_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ''
    assert 'imported 1 entries into bundle' in proc.stderr
    assert 'seed bundle imported from HAR' in proc.stderr


def test_run_auto_custom_prompt_still_includes_headless_instructions(tmp_path: Path, target_app: Any) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_custom_prompt.db'
    seen_instructions: list[str] = []

    def respond(_messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen_instructions.append(info.instructions or '')
        return ModelResponse(parts=[TextPart('custom done')])

    result = anyio.run(
        lambda: run_auto(
            eng,
            db,
            _streaming(respond),
            authorized=True,
            checks=(),
            initial_prompt='Review the login page',
            stderr_console=Console(file=io.StringIO(), force_terminal=False),
        )
    )
    assert result.output == 'custom done'
    assert seen_instructions
    assert HEADLESS_AUTO_INSTRUCTIONS in seen_instructions[0]


def test_run_auto_and_cli_handle_agent_run_errors_without_body_leak(
    tmp_path: Path,
    target_app: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_errors.db'

    def raise_http(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        raise ModelHTTPError(status_code=503, model_name='fake-model', body='secret upstream body')

    stderr_buf = io.StringIO()
    http_res = anyio.run(
        lambda: run_auto(
            eng,
            db,
            _streaming(raise_http),
            authorized=True,
            checks=(),
            stderr_console=Console(file=stderr_buf, force_terminal=False),
        )
    )
    assert http_res.state == 'checks_failed'
    assert http_res.run_id.startswith('run_')
    assert http_res.error == 'model HTTP 503 error (fake-model)'
    assert 'secret upstream body' not in (http_res.error or '')
    assert 'secret upstream body' not in stderr_buf.getvalue()
    assert f'partex: auto run {http_res.run_id} failed: model HTTP 503 error (fake-model)' in stderr_buf.getvalue()

    def raise_retries(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        raise ToolRetriesExceeded('bad args\nsecond line', 'http_request', 3, 'validation_error')

    retries_buf = io.StringIO()
    retries_res = anyio.run(
        lambda: run_auto(
            eng,
            db,
            _streaming(raise_retries),
            authorized=True,
            checks=(),
            stderr_console=Console(file=retries_buf, force_terminal=False),
        )
    )
    assert retries_res.state == 'checks_failed'
    assert retries_res.error == 'ToolRetriesExceeded: bad args'
    assert '\n' not in (retries_res.error or '')

    # CLI with --json emits structured error payload and returns EXIT_FATAL (no raw traceback).
    monkeypatch.setattr('partex.models_config.resolve_model', lambda _m, **_kw: _streaming(raise_http))
    code = main(
        ['agent', str(eng), '--authorized', '--db', str(db), '--model', 'test', '--auto', '--json', '--checks', '']
    )
    assert code == EXIT_FATAL
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload['state'] == 'checks_failed'
    assert payload['error'] == 'model HTTP 503 error (fake-model)'
    assert 'secret upstream body' not in captured.out
    assert 'secret upstream body' not in captured.err
    assert 'Traceback' not in captured.err


def test_cli_auto_neutralizes_terminal_controls_in_stdout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    eng = tmp_path / 'engagement.json'
    eng.write_text('{}', encoding='utf-8')
    db = tmp_path / 'ctrl.db'

    async def fake_run_auto(*args: Any, **kwargs: Any) -> AutoRunResult:
        return AutoRunResult(
            run_id='run_' + 'f' * 32,
            state='checks_complete',
            plan_mode=True,
            output='\x1b]0;pwned\x07\n# Plan\t1',
            findings_count=0,
            has_findings=False,
            requests_spent=0,
            model_requests=1,
            input_tokens=1,
            output_tokens=1,
            wrapped_up_by=None,
            search_model=None,
            web_searches_used=0,
        )

    monkeypatch.setattr(partex.agent_adapter, 'run_auto', fake_run_auto)
    code = main(['agent', str(eng), '--authorized', '--db', str(db), '--model', 'openai:gpt-5', '--auto', '--plan'])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert '\x1b' not in out and '\x07' not in out
    assert '\\x1b]0;pwned\\x07\n# Plan\t1' in out


def test_cli_auto_plan_non_tty_defaults_to_markdown_unless_json_explicit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    eng = tmp_path / 'engagement.json'
    eng.write_text('{}', encoding='utf-8')
    db = tmp_path / 'plan_tty.db'

    async def fake_run_auto(*args: Any, **kwargs: Any) -> AutoRunResult:
        return AutoRunResult(
            run_id='run_' + '9' * 32,
            state='checks_complete',
            plan_mode=True,
            output='# Markdown Plan\n\n- Step 1',
            findings_count=0,
            has_findings=False,
            requests_spent=0,
            model_requests=1,
            input_tokens=1,
            output_tokens=1,
            wrapped_up_by=None,
            search_model=None,
            web_searches_used=0,
        )

    monkeypatch.setattr(partex.agent_adapter, 'run_auto', fake_run_auto)
    monkeypatch.setattr('sys.stdout.isatty', lambda: False)

    code = main(['agent', str(eng), '--authorized', '--db', str(db), '--model', 'openai:gpt-5', '--auto', '--plan'])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert out.strip() == '# Markdown Plan\n\n- Step 1'

    code = main(
        ['agent', str(eng), '--authorized', '--db', str(db), '--model', 'openai:gpt-5', '--auto', '--plan', '--json']
    )
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload['output'] == '# Markdown Plan\n\n- Step 1'


def test_research_plugin_renders_circuit_open_refusal_code() -> None:
    call = ToolCallRecord(
        call_id='tc_1',
        tool='web_search',
        args={'query': 'test'},
        result={'refused': 'circuit-open', 'reason': 'consecutive-errors'},
        created_at='2026-12-26T00:00:00+00:00',
    )
    reason = _failure_reason(call)
    assert reason == 'refused: circuit-open'
    assert 'reason unavailable' not in reason


def test_run_auto_sets_mode_span_attributes_and_baseline_summary(
    tmp_path: Path,
    target_app: Any,
    in_memory_span_exporter: Any,
) -> None:
    """PR #517 follow-up: run_auto records mode booleans on partex.run and attaches baseline_summary."""
    eng = _engagement(tmp_path, target_app)
    db = tmp_path / 'auto_telemetry.db'
    seen_instructions: list[str] = []

    def _capture_model(plan: bool) -> FunctionModel:
        def respond(_messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            seen_instructions.append(info.instructions or '')
            return ModelResponse(parts=[TextPart('plan ok' if plan else 'auto ok')])

        async def stream(messages: list[ModelMessage], info: AgentInfo) -> AsyncIterator[str | DeltaToolCalls]:
            del messages
            seen_instructions.append(info.instructions or '')
            yield 'plan ok' if plan else 'auto ok'

        return FunctionModel(respond, stream_function=stream)

    anyio.run(
        lambda: run_auto(
            eng,
            db,
            _capture_model(False),
            authorized=True,
            checks=('header-security',),
            initial_prompt='Check headers',
            stderr_console=Console(file=io.StringIO(), force_terminal=False),
        )
    )
    anyio.run(
        lambda: run_auto(
            eng,
            db,
            _capture_model(True),
            authorized=True,
            checks=(),
            plan_mode=True,
            stderr_console=Console(file=io.StringIO(), force_terminal=False),
        )
    )

    run_spans = [sp for sp in in_memory_span_exporter.get_finished_spans() if sp.name == 'partex.run']
    assert len(run_spans) == 2
    auto_attrs = dict(run_spans[0].attributes or {})
    plan_attrs = dict(run_spans[1].attributes or {})
    assert auto_attrs['auto'] is True
    assert auto_attrs['plan_mode'] is False
    assert auto_attrs['initial_prompt'] is True
    assert auto_attrs['briefing'] is False
    assert plan_attrs['auto'] is True
    assert plan_attrs['plan_mode'] is True
    assert plan_attrs['initial_prompt'] is False
    assert plan_attrs['briefing'] is False
    assert len(seen_instructions) == 2
    assert 'kind="baseline_summary"' in seen_instructions[0]
    assert 'Initial checks run: header-security' in seen_instructions[0]
    assert 'kind="baseline_summary"' in seen_instructions[1]
