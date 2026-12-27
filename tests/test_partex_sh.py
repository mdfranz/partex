"""``partex.sh`` regression checks that need no model, target or network (issue #73)."""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).parent.parent
SCRIPT = REPO / 'partex.sh'

pytestmark = pytest.mark.skipif(shutil.which('bash') is None, reason='bash not available')


def _run_list(cwd: Path, script: str, stub_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    stub = stub_dir / 'uv'  # `uv run partex runs --json` -> a canned run list; nothing real is executed
    stub.write_text(
        '#!/bin/sh\n'
        'if [ "$4" = runs ]; then printf "state dir: %s\\n" "${PARTEX_STATE_DIR:-}" >&2; fi\n'
        'echo \'[{"id":"run_' + 'a' * 32 + '","created_at":"2026-11-19T01:02:03+00:00","state":"checks_complete",'
        '"input_kind":"engagement","input_ref":"/tmp/e","findings_count":2,"requests_spent":5,'
        '"model":null,"hosts":["app.test"]}]\'\n'
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    env = {**os.environ, 'PATH': f'{stub_dir}{os.pathsep}{os.environ["PATH"]}'}
    return subprocess.run(
        ['bash', script, 'list', *args],
        cwd=cwd,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.parametrize('how', ['absolute', 'from-repo-root', 'relative-from-parent', 'relative-from-elsewhere'])
def test_list_finds_its_helper_however_it_is_invoked(how: str, tmp_path: Path) -> None:
    db = tmp_path / 'existing.db'
    db.write_bytes(b'')
    stubs = tmp_path / 'stubs'
    stubs.mkdir()
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    cwd, script = {
        'absolute': (elsewhere, str(SCRIPT)),
        'from-repo-root': (REPO, './partex.sh'),
        'relative-from-parent': (REPO.parent, os.path.relpath(SCRIPT, REPO.parent)),
        'relative-from-elsewhere': (elsewhere, os.path.relpath(SCRIPT, elsewhere)),
    }[how]
    result = _run_list(cwd, script, stubs, '-d', str(db))
    assert result.returncode == 0, result.stderr
    assert 'run_' + 'a' * 32 in result.stdout and 'app.test' in result.stdout


@pytest.mark.parametrize('state_home', ['absolute', 'relative', 'unset'])
def test_list_uses_the_state_database_by_default(
    state_home: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv('PARTEX_DB', raising=False)
    monkeypatch.delenv('PARTEX_STATE_DIR', raising=False)
    monkeypatch.setenv('HOME', str(tmp_path))
    state_root = tmp_path / '.local' / 'state'
    if state_home == 'absolute':
        state_root = tmp_path / 'xdg state'
        monkeypatch.setenv('XDG_STATE_HOME', str(state_root))
    elif state_home == 'relative':
        monkeypatch.setenv('XDG_STATE_HOME', 'relative-state')
    else:
        monkeypatch.delenv('XDG_STATE_HOME', raising=False)
    db = state_root / 'partex' / 'partex.db'
    db.parent.mkdir(parents=True)
    db.touch()
    stubs = tmp_path / 'stubs'
    stubs.mkdir()

    result = _run_list(tmp_path, str(SCRIPT), stubs)

    assert result.returncode == 0, result.stderr
    assert f'1 saved run(s) in {db}' in result.stdout


def test_list_passes_a_relative_state_override_to_partex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('PARTEX_DB', raising=False)
    monkeypatch.setenv('XDG_STATE_HOME', str(tmp_path / 'xdg'))
    monkeypatch.setenv('PARTEX_STATE_DIR', 'custom state')
    state = tmp_path.resolve() / 'custom state'
    state.mkdir()
    db = state / 'partex.db'
    db.touch()
    stubs = tmp_path / 'stubs'
    stubs.mkdir()

    result = _run_list(tmp_path, str(SCRIPT), stubs)

    assert result.returncode == 0, result.stderr
    assert f'1 saved run(s) in {db}' in result.stdout
    assert result.stderr.strip() == f'state dir: {state}'


def test_urls_file_must_exist_before_any_traffic(tmp_path: Path) -> None:
    result = subprocess.run(
        ['bash', str(SCRIPT), '-a', 'test attestation', '-u', str(tmp_path / 'missing.txt'), 'http://127.0.0.1:9/'],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 1
    assert 'URLs file not found' in result.stderr


def test_nmap_file_must_exist_before_any_traffic(tmp_path: Path) -> None:
    result = subprocess.run(
        ['bash', str(SCRIPT), '-a', 'test attestation', '-N', str(tmp_path / 'missing.xml')],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 1
    assert 'nmap scan file not found' in result.stderr


def _run_urls(tmp_path: Path, content: str) -> subprocess.CompletedProcess[str]:
    (tmp_path / 'urls.txt').write_text(content)
    return subprocess.run(  # relative -u path from outside the repo; port 9 on loopback refuses, so no real traffic
        ['bash', str(SCRIPT), '-a', 'test attestation', '-u', 'urls.txt', '--no-tui', '-d', str(tmp_path / 't.db')],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_urls_file_alone_supplies_the_target_from_its_first_url(tmp_path: Path) -> None:
    result = _run_urls(tmp_path, '# header\n\n  http://127.0.0.1:9/app/*  \nhttp://127.0.0.1:9/other\n')
    assert 'target: http://127.0.0.1:9/app/ (first URL in' in result.stdout
    assert 'URLs file not found' not in result.stderr  # the relative path resolved against the caller's cwd


def test_urls_file_without_any_url_is_refused(tmp_path: Path) -> None:
    result = _run_urls(tmp_path, '# nothing here\n\n')
    assert result.returncode == 1
    assert 'no URLs in' in result.stderr


RESUME_RUN = 'run_' + 'b' * 32
RESUME_SCOPE = (
    '{"hosts":["app.test"],"path_prefixes":["/"],"exclusions":[],"ports":[443],"max_rps":2,"max_requests":50,'
    '"allowed_methods":["GET","HEAD","OPTIONS","POST","DELETE"],"max_write_requests":10}'
)


def _resume_db(
    tmp_path: Path,
    *,
    scope_snapshot: str | None = None,
    tls_hosts: list[str] | None = None,
    credential_names: str | None = None,
) -> Path:
    import json
    import sqlite3

    db = tmp_path / 'resume.db'
    with sqlite3.connect(db) as conn:
        conn.execute(
            'CREATE TABLE engagements (id TEXT, name TEXT, base_url TEXT, scope TEXT, attestation TEXT, operator TEXT)'
        )
        conn.execute('CREATE TABLE runs (id TEXT, engagement_id TEXT, scope_snapshot TEXT)')
        conn.execute('CREATE TABLE tool_calls (run_id TEXT, call_id TEXT, tool TEXT, args TEXT, result TEXT)')
        conn.execute(
            'INSERT INTO engagements VALUES (?, ?, ?, ?, ?, ?)',
            ('eng_1', 'app.test', 'https://app.test', RESUME_SCOPE, 'I own app.test', 'op'),
        )
        conn.execute('INSERT INTO runs VALUES (?, ?, ?)', (RESUME_RUN, 'eng_1', scope_snapshot))
        conn.execute('INSERT INTO runs VALUES (?, ?, ?)', ('run_' + 'c' * 32, None, None))
        if tls_hosts is not None:
            conn.execute(
                'INSERT INTO tool_calls VALUES (?, ?, ?, ?, ?)',
                (
                    RESUME_RUN,
                    'c1',
                    'tls_verify_disabled',
                    json.dumps({'hosts': tls_hosts, 'all_in_scope_hosts': False}),
                    '{"verified": false}',
                ),
            )
        if credential_names is not None:
            conn.execute(
                'INSERT INTO tool_calls VALUES (?, ?, ?, ?, ?)',
                (RESUME_RUN, 'c2', 'credential_names', credential_names, '{"loaded": false}'),
            )
    assert json.loads(RESUME_SCOPE)
    return db


def _resume(
    tmp_path: Path, db: Path, *args: str, env: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run ``partex.sh -d DB --resume ...`` against a stub uv; return the result and the agent call + engagement."""
    stub = tmp_path / 'uv'  # record the agent call and the engagement it was handed; forward python to this interpreter
    log = tmp_path / 'agent.log'
    py_log = tmp_path / 'uv_python.log'
    stub.write_text(
        '#!/bin/sh\n'
        f'if [ "$3" = python ]; then echo "$@" >> "{py_log}"; shift 3; exec "{sys.executable}" "$@"; fi\n'
        f'if [ "$4" = agent ]; then echo "$@" > "{log}"; cat "$5/engagement.json" >> "{log}"; fi\n'
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    full_env = {
        **{k: v for k, v in os.environ.items() if not k.startswith('PARTEX_')},
        'PATH': f'{tmp_path}{os.pathsep}{os.environ["PATH"]}',
        'PYDANTIC_AI_GATEWAY_API_KEY': 'k',
        **(env or {}),
    }
    result = subprocess.run(
        ['bash', str(SCRIPT), '-d', str(db), *args],
        env=full_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, log.read_text() if log.exists() else ''


def test_resume_rebuilds_the_engagement_and_continues_from_the_run(tmp_path: Path) -> None:
    """--resume starts a new agent session on the run's stored engagement; -n and -k override it (#253)."""
    result, recorded = _resume(tmp_path, _resume_db(tmp_path), '--resume', RESUME_RUN, '-k', '-n', '0')
    assert result.returncode == 0, result.stderr
    assert f'--from {RESUME_RUN}' in recorded and '--authorized' in recorded
    assert '"base_url": "https://app.test"' in recorded and '"attestation": "I own app.test"' in recorded
    assert '"max_requests": 0' in recorded and '"verify": false' in recorded


def _fresh_resume_db(root: Path, **options: Any) -> Path:
    """A stored-run database in a folder of its own, so repeated cases do not share one file."""
    (root / 'db').mkdir()
    return _resume_db(root / 'db', **options)


def test_resume_carries_credential_and_role_names_but_loads_nothing(tmp_path: Path) -> None:
    """#337: names travel so environment credentials work again; the record itself loads no value."""
    names = json.dumps(
        {
            'credentials': {'session': 'PARTEX_CRED_SESSION'},
            'roles': {'owner': 'PARTEX_ROLE_OWNER', 'guest': 'PARTEX_ROLE_GUEST'},
        }
    )
    result, recorded = _resume(tmp_path, _fresh_resume_db(tmp_path, credential_names=names), '--resume', RESUME_RUN)
    assert result.returncode == 0, result.stderr
    assert '"credentials": {"session": "PARTEX_CRED_SESSION"}' in recorded
    assert '"roles": {"owner": "PARTEX_ROLE_OWNER", "guest": "PARTEX_ROLE_GUEST"}' in recorded

    # A run that declared no credentials adds nothing to the rebuilt engagement.
    (tmp_path / 'none').mkdir()
    result, recorded = _resume(tmp_path, _fresh_resume_db(tmp_path / 'none'), '--resume', RESUME_RUN)
    assert result.returncode == 0, result.stderr
    assert '"credentials"' not in recorded and '"roles"' not in recorded

    # A malformed record is ignored rather than guessed at.
    for index, bad in enumerate(
        ('not json', json.dumps({'credentials': {'session': 1}}), json.dumps({'credentials': {}}))
    ):
        (tmp_path / f'bad{index}').mkdir()
        result, recorded = _resume(
            tmp_path / f'bad{index}',
            _fresh_resume_db(tmp_path / f'bad{index}', credential_names=bad),
            '--resume',
            RESUME_RUN,
        )
        assert result.returncode == 0, result.stderr
        assert '"credentials"' not in recorded


def test_resume_never_carries_over_write_authority(tmp_path: Path) -> None:
    """A stored -M delete scope must not authorize writes in a resumed session unless -M/-w/-W is passed again."""
    result, recorded = _resume(tmp_path, _resume_db(tmp_path), '--resume', RESUME_RUN)
    assert result.returncode == 0, result.stderr
    assert 'allowed_methods' not in recorded and 'max_write_requests' not in recorded
    assert '--allow-method' not in recorded and '--max-writes' not in recorded


def test_resume_uses_the_amended_scope_and_recorded_tls_policy(tmp_path: Path) -> None:
    snapshot = '{"hosts":["app.test","api.app.test"],"path_prefixes":["/"],"exclusions":[],"ports":[443]}'
    db = _resume_db(tmp_path, scope_snapshot=snapshot, tls_hosts=['app.test'])
    result, recorded = _resume(tmp_path, db, '--resume', RESUME_RUN)
    assert result.returncode == 0, result.stderr
    assert '"api.app.test"' in recorded
    assert '"tls": {"verify": false, "insecure_hosts": ["app.test"]}' in recorded
    assert 'resume_engagement.py' in (tmp_path / 'uv_python.log').read_text()


def test_resume_recursive_promotes_stored_urls_to_prefixes(tmp_path: Path) -> None:
    snapshot = (
        '{"hosts":["app.test","api.app.test"],"path_prefixes":["/"],"exclusions":["/logout"],'
        '"urls":["https://app.test","https://api.app.test/v1","https://app.test/*"],"ports":[443]}'
    )
    db = _resume_db(tmp_path, scope_snapshot=snapshot)
    result, recorded = _resume(tmp_path, db, '--resume', RESUME_RUN, '--recursive')
    assert result.returncode == 0, result.stderr
    assert '"urls": ["https://app.test/*", "https://api.app.test/v1/*"]' in recorded
    agent_line = recorded.splitlines()[0]
    assert (
        '--recursive' not in agent_line
    )  # engagement.json carries the promoted urls; agent needs --urls-file for --recursive


def test_resume_refuses_recursive_from_the_environment(tmp_path: Path) -> None:
    """Only a typed --recursive may widen a stored URL list; a leftover PARTEX_RECURSIVE must not."""
    db = _resume_db(tmp_path, scope_snapshot='{"hosts":["app.test"],"urls":["https://app.test/x"]}')
    result, recorded = _resume(tmp_path, db, '--resume', RESUME_RUN, env={'PARTEX_RECURSIVE': '1'})
    assert result.returncode == 2 and 'PARTEX_RECURSIVE does not widen' in result.stderr
    assert recorded == ''


def test_resume_recursive_lists_changes_and_keeps_unpromotable_urls_exact(tmp_path: Path) -> None:
    db = _resume_db(
        tmp_path,
        scope_snapshot='{"hosts":["app.test"],"urls":["https://app.test/x","https://app.test/my%20docs"]}',
    )
    result, recorded = _resume(tmp_path, db, '--resume', RESUME_RUN, '--recursive')
    assert result.returncode == 0, result.stderr
    assert '"urls": ["https://app.test/x/*", "https://app.test/my%20docs"]' in recorded
    assert 'https://app.test/x -> https://app.test/x/*' in result.stderr
    assert 'kept exact (cannot be a prefix) https://app.test/my%20docs' in result.stderr


def test_resume_recursive_refuses_run_without_urls_list(tmp_path: Path) -> None:
    result, recorded = _resume(tmp_path, _resume_db(tmp_path), '--resume', RESUME_RUN, '--recursive')
    assert result.returncode == 1
    assert 'no authorized URL list to make recursive' in result.stderr
    assert recorded == ''


def test_recursive_without_urls_file_or_resume_exits_2(tmp_path: Path) -> None:
    result = subprocess.run(
        ['bash', str(SCRIPT), '-a', 'test attestation', '--recursive', 'http://127.0.0.1:9/'],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 2
    assert '--recursive needs a URLs file (-u) or --resume' in result.stderr


def test_resume_without_recorded_tls_policy_verifies_certificates(tmp_path: Path) -> None:
    result, recorded = _resume(tmp_path, _resume_db(tmp_path), '--resume', RESUME_RUN)
    assert result.returncode == 0, result.stderr
    assert '"tls"' not in recorded


def test_resume_applies_attestation_and_env_budget_overrides(tmp_path: Path) -> None:
    result, recorded = _resume(
        tmp_path,
        _resume_db(tmp_path),
        '--resume',
        RESUME_RUN,
        '-a',
        'Re-authorized 2026-11-28',
        env={'PARTEX_MAX_REQUESTS': '7', 'PARTEX_MAX_RPS': '3'},
    )
    assert result.returncode == 0, result.stderr
    assert '"attestation": "Re-authorized 2026-11-28"' in recorded
    assert '"max_requests": 7' in recorded and '"max_rps": 3' in recorded


@pytest.mark.parametrize(
    ('extra', 'message'),
    [(['https://other.test/'], 'recorded target'), (['-N', 'scan.xml'], '-N needs a new session')],
)
def test_resume_refuses_a_target_url_or_nmap_import(tmp_path: Path, extra: list[str], message: str) -> None:
    result, recorded = _resume(tmp_path, _resume_db(tmp_path), '--resume', RESUME_RUN, *extra)
    assert result.returncode == 2
    assert message in result.stderr and recorded == ''


def test_resume_engagement_reports_an_unreadable_database_without_a_traceback(tmp_path: Path) -> None:
    result = subprocess.run(
        ['python3', str(REPO / 'scripts' / 'resume_engagement.py'), str(tmp_path / 'typo.db'), RESUME_RUN],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 1
    assert result.stderr.startswith('cannot read') and 'Traceback' not in result.stderr


def test_resume_refuses_a_run_without_a_stored_engagement(tmp_path: Path) -> None:
    db = _resume_db(tmp_path)
    result = subprocess.run(
        ['bash', str(SCRIPT), '-d', str(db), '--resume', 'run_' + 'c' * 32],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 1
    assert '--read-only' in result.stderr


def test_partex_sh_help_mentions_decision_model() -> None:
    proc = subprocess.run(
        ['bash', str(SCRIPT), '--help'],
        cwd=REPO,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0
    assert '-D, --decision-model' in proc.stdout
    assert 'PARTEX_DECISION_MODEL' in proc.stdout


# ── -b/--bundle: seed a session with a captured surface (issue #304) ──────────


def _seed_session(
    tmp_path: Path, *args: str, env: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run ``partex.sh`` against a stub ``uv`` that records every ``partex`` call; import-har's out dir is created.

    Nothing real runs: the stub answers every ``partex`` subcommand (``import-har``, ``agent``,
    ``test``) with exit 0, so no model, target or network is reached — the assertions read the
    recorded command lines. ``import-har`` also writes a minimal manifest, because the wrapper
    reads the imported bundle's ``target.base_url`` when no <target-url> was given (#304).
    """
    log = tmp_path / 'partex-calls.log'
    stub = tmp_path / 'uv'
    stub.write_text(
        '#!/bin/sh\n'
        f'echo "$@" >> {log}\n'
        'if [ "$4" = agent ] && [ -n "$STUB_ENV_LOG" ]; then env | grep -E "^PARTEX_(SEARCH|DECISION)_MODEL=" > "$STUB_ENV_LOG"; fi\n'
        f'if [ -n "${{PARTEX_MAX_EVIDENCE_FILES:-}}" ]; then echo "$4 cap=$PARTEX_MAX_EVIDENCE_FILES" >> {log}; fi\n'
        'if [ "$4" = import-har ]; then\n'  # $7 is --out: `uv run --quiet partex import-har <har> --out <dir>`
        '  mkdir -p "$7"\n'
        '  printf \'{"target": {"base_url": "http://127.0.0.1:9/"}}\' > "$7/bundle.json"\n'
        'fi\n'
        f'if [ "$4" = agent ]; then cat "$5/engagement.json" >> {log}; fi\n'
        'exit 0\n'
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    full_env = {
        **{k: v for k, v in os.environ.items() if not k.startswith('PARTEX_')},
        'PATH': f'{tmp_path}{os.pathsep}{os.environ["PATH"]}',
        'PYDANTIC_AI_GATEWAY_API_KEY': 'k',
        **(env or {}),
    }
    result = subprocess.run(
        ['bash', str(SCRIPT), '-a', 'test attestation', '-d', str(tmp_path / 't.db'), *args],
        env=full_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, log.read_text() if log.exists() else ''


def test_bundle_imports_a_har_and_hands_the_seed_bundle_to_the_session(tmp_path: Path) -> None:
    """``-b <file.har>`` imports into the session temp dir (origin-filtered) and passes ``--bundle`` on (#304)."""
    har = tmp_path / 'capture.har'
    har.write_text('{}')  # never parsed here: import-har is stubbed
    result, log = _seed_session(tmp_path, '-b', str(har), 'http://127.0.0.1:9/')
    assert result.returncode == 0, result.stderr
    imports = [line for line in log.splitlines() if ' import-har ' in line]
    assert len(imports) == 1
    assert f'import-har {har} --out ' in imports[0]
    assert '--target http://127.0.0.1:9' in imports[0]
    seed_dir = imports[0].split(' --out ', 1)[1].split(' ', 1)[0]
    assert seed_dir.endswith('/seed-bundle')
    agent = [line for line in log.splitlines() if ' agent ' in line]
    assert len(agent) == 1
    assert f'--bundle {seed_dir}' in agent[0]
    assert 'seed bundle imported from HAR' in result.stdout


def test_bundle_recognises_an_uppercase_har_suffix(tmp_path: Path) -> None:
    har = tmp_path / 'capture.HAR'
    har.write_text('{}')
    result, log = _seed_session(tmp_path, '-b', str(har), 'http://127.0.0.1:9/')
    assert result.returncode == 0, result.stderr
    assert f'import-har {har} --out ' in log


def test_bundle_keep_static_is_forwarded_to_har_import(tmp_path: Path) -> None:
    har = tmp_path / 'capture.har'
    har.write_text('{}')
    result, log = _seed_session(tmp_path, '-b', str(har), '--keep-static')
    assert result.returncode == 0, result.stderr
    imports = [line for line in log.splitlines() if ' import-har ' in line]
    assert len(imports) == 1 and imports[0].endswith(' --keep-static')
    assert all('--keep-static' not in line for line in log.splitlines() if ' agent ' in line)


def test_bundle_limit_flag_overrides_environment_for_import_and_session(tmp_path: Path) -> None:
    har = tmp_path / 'capture.har'
    har.write_text('{}')
    result, log = _seed_session(
        tmp_path, '-b', str(har), '--max-evidence-files', '600', env={'PARTEX_MAX_EVIDENCE_FILES': '500'}
    )
    assert result.returncode == 0, result.stderr
    assert 'import-har cap=600' in log.splitlines()
    assert 'agent cap=600' in log.splitlines()


@pytest.mark.parametrize('values', [(), ('0',), ('invalid',)])
def test_bundle_limit_flag_rejects_invalid_values(tmp_path: Path, values: tuple[str, ...]) -> None:
    result, log = _seed_session(tmp_path, '--max-evidence-files', *values)
    assert result.returncode == 2
    assert '--max-evidence-files requires a positive integer' in result.stderr
    assert not log


def test_bundle_passes_a_bundle_directory_through_without_importing(tmp_path: Path) -> None:
    bundle = tmp_path / 'seed-bundle'
    bundle.mkdir()
    result, log = _seed_session(tmp_path, '-b', str(bundle), 'http://127.0.0.1:9/')
    assert result.returncode == 0, result.stderr
    assert ' import-har ' not in log
    agent = [line for line in log.splitlines() if ' agent ' in line]
    assert len(agent) == 1 and f'--bundle {bundle}' in agent[0]


def test_bundle_env_var_behaves_like_the_flag(tmp_path: Path) -> None:
    bundle = tmp_path / 'seed-bundle'
    bundle.mkdir()
    result, log = _seed_session(tmp_path, 'http://127.0.0.1:9/', env={'PARTEX_BUNDLE': str(bundle)})
    assert result.returncode == 0, result.stderr
    agent = [line for line in log.splitlines() if ' agent ' in line]
    assert len(agent) == 1 and f'--bundle {bundle}' in agent[0]


def test_bundle_reaches_the_headless_test_line_under_no_tui(tmp_path: Path) -> None:
    bundle = tmp_path / 'seed-bundle'
    bundle.mkdir()
    result, log = _seed_session(
        tmp_path, '-b', str(bundle), '--no-tui', 'http://127.0.0.1:9/', env={'PARTEX_NO_TUI': '1'}
    )
    assert result.returncode == 0, result.stderr
    tests = [line for line in log.splitlines() if ' test ' in line]
    assert len(tests) == 1 and f'--bundle {bundle}' in tests[0]


def test_bundle_must_be_a_bundle_directory_or_a_har_file(tmp_path: Path) -> None:
    missing = tmp_path / 'missing.har'
    result, log = _seed_session(tmp_path, '-b', str(missing), 'http://127.0.0.1:9/')
    assert result.returncode == 1
    assert 'needs a bundle directory or a HAR file' in result.stderr
    assert ' agent ' not in log  # nothing reached a session


def test_bundle_is_refused_in_read_only_mode(tmp_path: Path) -> None:
    bundle = tmp_path / 'seed-bundle'
    bundle.mkdir()
    result = subprocess.run(
        [
            'bash',
            str(SCRIPT),
            '-d',
            str(tmp_path / 't.db'),
            '--read-only',
            'run_' + 'd' * 32,
            '-b',
            str(bundle),
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 2
    assert '--read-only reviews a saved run' in result.stderr


def test_bundle_proposes_the_target_when_none_is_given(tmp_path: Path) -> None:
    """With -b and no <target-url>, the bundle manifest's target proposes the session target (#304).

    The same pattern as -u/-N target inference: the proposal is echoed, and the authorization
    prompt (or -a) names it before anything is sent.
    """
    bundle = tmp_path / 'seed-bundle'
    bundle.mkdir()
    (bundle / 'bundle.json').write_text(
        '{"schema_version": 1, "target": {"name": "app", "base_url": "http://127.0.0.1:9/"}}'
    )
    result, log = _seed_session(tmp_path, '-b', str(bundle))
    assert result.returncode == 0, result.stderr
    assert 'target: http://127.0.0.1:9/ (from the bundle)' in result.stdout
    assert ' import-har ' not in log  # a bundle directory passes through, no import
    agent = [line for line in log.splitlines() if ' agent ' in line]
    assert len(agent) == 1 and f'--bundle {bundle}' in agent[0]
    assert '"base_url": "http://127.0.0.1:9/"' in log  # the engagement records the proposed target


def test_bundle_har_without_a_target_imports_without_a_filter(tmp_path: Path) -> None:
    """``-b <file.har>`` with no <target-url>: import-har runs without ``--target``; the manifest proposes (#304)."""
    har = tmp_path / 'capture.har'
    har.write_text('{}')  # never parsed here: import-har is stubbed
    result, log = _seed_session(tmp_path, '-b', str(har))
    assert result.returncode == 0, result.stderr
    imports = [line for line in log.splitlines() if ' import-har ' in line]
    assert len(imports) == 1 and '--target' not in imports[0]
    agent = [line for line in log.splitlines() if ' agent ' in line]
    assert len(agent) == 1
    seed_dir = imports[0].split(' --out ', 1)[1].split(' ', 1)[0]
    assert f'--bundle {seed_dir}' in agent[0]
    assert '"base_url": "http://127.0.0.1:9/"' in log


def test_bundle_without_a_target_and_without_a_manifest_target_refuses(tmp_path: Path) -> None:
    bundle = tmp_path / 'seed-bundle'
    bundle.mkdir()
    (bundle / 'bundle.json').write_text('{"schema_version": 1, "target": {"name": "app"}}')
    result, log = _seed_session(tmp_path, '-b', str(bundle))
    assert result.returncode == 1
    assert 'no target.base_url in' in result.stderr
    assert ' agent ' not in log  # nothing reached a session


def test_partex_sh_help_mentions_the_bundle_flag() -> None:
    proc = subprocess.run(
        ['bash', str(SCRIPT), '--help'],
        cwd=REPO,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0
    assert '-b, --bundle PATH' in proc.stdout
    assert 'PARTEX_BUNDLE' in proc.stdout
    assert '--max-evidence-files N' in proc.stdout
    assert '--keep-static' in proc.stdout


def test_partex_sh_loads_exported_credential_names_but_never_values(tmp_path: Path) -> None:
    result, recorded = _seed_session(
        tmp_path,
        'http://127.0.0.1:9/',
        env={'PARTEX_CRED_PASSWORD': 'fake-launcher-secret', 'PARTEX_CRED_EMPTY': ''},
    )
    assert result.returncode == 0, result.stderr
    assert '"credentials": {"PARTEX_CRED_PASSWORD": "PARTEX_CRED_PASSWORD"}' in recorded
    assert 'fake-launcher-secret' not in recorded + result.stdout + result.stderr
    assert 'PARTEX_CRED_EMPTY' not in recorded


def test_resume_without_an_id_skips_a_sessions_offline_bundle_run(tmp_path: Path) -> None:
    """#433: a refused session leaves its bundle run newest; the latest resumable run is still picked."""
    db = _resume_db(tmp_path)
    runs = [
        {'id': RESUME_RUN, 'state': 'checks_complete', 'input_kind': 'engagement'},
        {'id': 'run_' + 'b' * 32, 'state': 'checks_complete', 'input_kind': 'bundle'},
    ]
    listing = tmp_path / 'runs.json'
    listing.write_text(json.dumps(runs))
    stub = tmp_path / 'uv'
    log = tmp_path / 'agent.log'
    stub.write_text(
        '#!/bin/sh\n'
        f'if [ "$3" = python ]; then shift 3; exec "{sys.executable}" "$@"; fi\n'
        f'if [ "$4" = runs ]; then cat "{listing}"; fi\n'
        f'if [ "$4" = agent ]; then echo "$@" > "{log}"; fi\n'
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith('PARTEX_')},
        'PATH': f'{tmp_path}{os.pathsep}{os.environ["PATH"]}',
        'PYDANTIC_AI_GATEWAY_API_KEY': 'k',
    }
    result = subprocess.run(
        ['bash', str(SCRIPT), '-d', str(db), '--resume'],
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert f'--from {RESUME_RUN}' in log.read_text()


def _agent_call(log: str) -> str:
    (line,) = [line for line in log.splitlines() if ' agent ' in line]
    return line


@pytest.mark.parametrize('value', ['0', ''])
def test_boolean_variables_set_to_off_stay_off(tmp_path: Path, value: str) -> None:
    names = ('PARTEX_PLAN', 'PARTEX_INSECURE', 'PARTEX_RECURSIVE', 'PARTEX_NO_TUI', 'PARTEX_READ_ONLY', 'PARTEX_AUTO')
    result, log = _seed_session(tmp_path, 'http://127.0.0.1:9/', env=dict.fromkeys(names, value))
    assert result.returncode == 0, result.stderr
    call = _agent_call(log)
    assert '--plan' not in call and '--recursive' not in call and '--auto' not in call
    assert '"verify": false' not in log


@pytest.mark.parametrize(
    'name', ['PARTEX_PLAN', 'PARTEX_INSECURE', 'PARTEX_RECURSIVE', 'PARTEX_NO_TUI', 'PARTEX_READ_ONLY', 'PARTEX_AUTO']
)
def test_boolean_variables_refuse_other_values(tmp_path: Path, name: str) -> None:
    result, log = _seed_session(tmp_path, 'http://127.0.0.1:9/', env={name: 'false'})
    assert result.returncode == 2 and f'{name} must be 1 or 0' in result.stderr
    assert not log


def test_prefixed_variables_turn_their_modes_on(tmp_path: Path) -> None:
    env = {'PARTEX_PLAN': '1', 'PARTEX_INSECURE': '1', 'PARTEX_RUN_ID': RESUME_RUN}
    result, log = _seed_session(tmp_path, 'http://127.0.0.1:9/', env=env)
    assert result.returncode == 0, result.stderr
    call = _agent_call(log)
    assert '--plan' in call and f'--from {RESUME_RUN}' in call
    assert '"verify": false' in log


def test_read_only_variable_reviews_the_named_run_without_a_session(tmp_path: Path) -> None:
    result, log = _seed_session(
        tmp_path, env={'PARTEX_READ_ONLY': '1', 'PARTEX_RUN_ID': RESUME_RUN, 'PARTEX_PLAN': '1'}
    )
    assert result.returncode == 0, result.stderr
    assert f' chat {RESUME_RUN} ' in log and ' agent ' not in log


def test_ambient_run_id_is_ignored(tmp_path: Path) -> None:
    result, log = _seed_session(tmp_path, 'http://127.0.0.1:9/', env={'RUN_ID': '1234'})
    assert result.returncode == 0, result.stderr
    assert '--from' not in _agent_call(log)


@pytest.mark.parametrize('name', ['CHAT_ONLY', 'NO_TUI'])
def test_renamed_variables_are_refused(tmp_path: Path, name: str) -> None:
    result, log = _seed_session(tmp_path, 'http://127.0.0.1:9/', env={name: '1'})
    assert result.returncode == 2 and f'{name} is no longer read' in result.stderr
    assert not log


@pytest.mark.parametrize('args', [['--no-plan'], ['--no-tui']])
def test_exported_plan_can_be_overridden(tmp_path: Path, args: list[str]) -> None:
    result, log = _seed_session(tmp_path, *args, 'http://127.0.0.1:9/', env={'PARTEX_PLAN': '1'})
    assert result.returncode == 0, result.stderr
    assert '--plan' not in log


def test_typed_plan_still_conflicts_with_no_tui(tmp_path: Path) -> None:
    result, _ = _seed_session(tmp_path, '--plan', '--no-tui', 'http://127.0.0.1:9/')
    assert result.returncode == 2 and '--plan needs' in result.stderr


@pytest.mark.parametrize(
    ('args', 'env', 'expected'),
    [
        ([], {}, None),
        ([], {'PARTEX_REQUEST_LIMIT': '7'}, '7'),
        (['-L', '9'], {'PARTEX_REQUEST_LIMIT': '7'}, '9'),
    ],
)
def test_request_limit_is_passed_only_when_set(
    tmp_path: Path, args: list[str], env: dict[str, str], expected: str | None
) -> None:
    result, log = _seed_session(tmp_path, *args, 'http://127.0.0.1:9/', env=env)
    assert result.returncode == 0, result.stderr
    call = _agent_call(log)
    if expected is None:
        assert '--request-limit' not in call
    else:
        assert f'--request-limit {expected}' in call


def _methods(call: str) -> list[str]:
    words = call.split()
    return [words[i + 1] for i, word in enumerate(words) if word == '--allow-method']


@pytest.mark.parametrize(
    ('args', 'methods'),
    [([], ['POST', 'PUT']), (['-M', 'read'], []), (['-w', 'DELETE', '-M', 'read'], ['DELETE'])],
)
def test_typed_read_method_drops_exported_methods(tmp_path: Path, args: list[str], methods: list[str]) -> None:
    env = {'PARTEX_ALLOW_METHODS': 'POST\nPUT', 'PARTEX_MAX_WRITES': '3'}
    result, log = _seed_session(tmp_path, *args, 'http://127.0.0.1:9/', env=env)
    assert result.returncode == 0, result.stderr
    assert _methods(_agent_call(log)) == methods


def test_exported_methods_are_not_glob_expanded(tmp_path: Path) -> None:
    env = {'PARTEX_ALLOW_METHODS': '*', 'PARTEX_MAX_WRITES': '3'}
    result, log = _seed_session(tmp_path, 'http://127.0.0.1:9/', env=env)
    assert result.returncode == 0, result.stderr
    assert _methods(_agent_call(log)) == ['*']


@pytest.mark.parametrize('flag', ['-S', '-D'])
def test_typed_empty_model_overrides_the_environment(tmp_path: Path, flag: str) -> None:
    name = {'-S': 'PARTEX_SEARCH_MODEL', '-D': 'PARTEX_DECISION_MODEL'}[flag]
    stub_log = tmp_path / 'model-env'
    result, _ = _seed_session(
        tmp_path, flag, '', 'http://127.0.0.1:9/', env={name: 'openai:x', 'STUB_ENV_LOG': str(stub_log)}
    )
    assert result.returncode == 0, result.stderr
    assert stub_log.read_text() == f'{name}=\n'
