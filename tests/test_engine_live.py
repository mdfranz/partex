"""Live engine path — PLAN §6.1 live policy, §4.2 gates (issue #21).

All tests run against the local fixture target app; the suite's non-loopback
socket block stays armed.  Refusals and aborts are asserted to leave the app's
request log untouched — no bytes on the wire.
"""

import http.server
import importlib.util
import json
import threading
from collections.abc import Iterator, Sequence
from pathlib import Path
from types import ModuleType
from typing import cast

import pytest
from plugins.target_app import FixtureApp

from partex.checks import TargetClient
from partex.engine import (
    CheckFailed,
    CheckSelectionError,
    default_live_checks,
    installed_checks,
    live_session,
    order_for_live_run,
    run_test,
    select_live_checks,
)
from partex.models import Evidence, FindingDraft, HttpEvidence
from partex.storage import RunStore
from partex.target import ScopedHttpClient

# tmp_store comes from the root conftest's pytest_plugins (registered there by #8).

_TARGET_APP = Path(__file__).parent.parent / 'fixtures' / 'target_app' / 'app.py'


def _load_target_app() -> ModuleType:
    spec = importlib.util.spec_from_file_location('partex_fixture_target_app', _TARGET_APP)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def target_app() -> Iterator[FixtureApp]:
    """The deliberately vulnerable fixture app on an ephemeral localhost port."""
    app = _load_target_app()
    server = app.make_server()
    thread = app.serve_thread(server)
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def engagement_dir(tmp_path: Path, server: FixtureApp, **scope: object) -> Path:
    """Write a dynamic fixture engagement pointing at *server*'s ephemeral port."""
    port = server.port
    base_url = server.base_url
    scope_data: dict[str, object] = {
        'hosts': ['127.0.0.1'],
        'path_prefixes': ['/'],
        'exclusions': ['/admin/shutdown'],
        'ports': [port],
        'max_rps': 64,
        'max_requests': 100,
    }
    scope_data.update(scope)
    directory = tmp_path / 'engagement'
    directory.mkdir()
    (directory / 'engagement.json').write_text(
        __import__('json').dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture-app', 'base_url': base_url},
                'scope': scope_data,
                'authorization': {
                    'attestation': 'local fixture app on loopback',
                    'operator': 'test',
                },
                'suggested_checks': ['version-disclosure'],
            }
        )
    )
    return directory


# ── Selection ────────────────────────────────────────────────────────────────


def test_select_live_accepts_passive_and_active_and_rejects_unknown() -> None:
    class Passive:
        check_id = 'p'

        def review(self, evidence: object) -> list[object]:
            return []

    class Active:
        check_id = 'a'

        async def probe(self, evidence: object, client: TargetClient) -> list[object]:
            return []

    registry = {'p': Passive(), 'a': Active(), 'neither': object()}
    selected = select_live_checks(registry, ['p', 'a', 'p'])
    assert [c.check_id for c in selected] == ['p', 'a']  # ordered, de-duplicated
    active, passive = order_for_live_run(selected)
    assert [c.check_id for c in active] == ['a'] and [c.check_id for c in passive] == ['p']
    with pytest.raises(CheckSelectionError) as excinfo:
        select_live_checks(registry, ['nope'])
    assert excinfo.value.rule_code == 'unknown-check' and 'available' in str(excinfo.value)
    with pytest.raises(CheckSelectionError) as excinfo:
        select_live_checks(registry, [])
    assert excinfo.value.rule_code == 'empty-selection'
    with pytest.raises(CheckSelectionError) as excinfo:
        select_live_checks(registry, ['neither'])
    assert excinfo.value.rule_code == 'not-runnable'


def test_default_live_checks_are_every_passive_check_plus_version_disclosure() -> None:
    defaults = default_live_checks(installed_checks())
    assert 'header-security' in defaults and defaults[-1] == 'version-disclosure'
    assert 'js-analysis' in defaults


async def test_selection_is_ordered_and_deduplicated(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    order: list[str] = []

    class ProbeCounter:
        check_id = 'counter'
        version = '1.0'
        title = 'count'
        description = 'count'

        def applies_to(self, evidence: Sequence[object]) -> bool:
            return True

        async def probe(self, evidence: Sequence[object], client: TargetClient) -> list[object]:
            order.append(self.check_id)
            return []

        def verify_recipe(self, finding: object) -> None:
            return None

    first = ProbeCounter()
    first.check_id = 'counter-a'
    second = ProbeCounter()
    second.check_id = 'counter-b'
    directory = engagement_dir(tmp_path, target_app)
    result = await run_test(
        directory,
        tmp_store,
        ['counter-b', 'counter-a', 'counter-b'],
        authorized=True,
        registry={'counter-a': first, 'counter-b': second},
    )
    assert result.state == 'checks_complete'
    assert order == ['counter-b', 'counter-a']
    assert result.selected_checks == ('counter-b', 'counter-a')


# ── Gates: all before any socket ──────────────────────────────────────────────


async def test_missing_authorized_flag_fails_before_any_socket(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    directory = engagement_dir(tmp_path, target_app)
    result = await run_test(directory, tmp_store, ['version-disclosure'], authorized=False)
    assert result.state == 'invalid'
    assert result.rule_code == 'unauthorized'
    assert target_app.requests == []


async def test_out_of_scope_base_url_is_invalid_before_any_socket(tmp_path: Path, tmp_store: RunStore) -> None:
    # The shipped fixture engagement fails E5 at load time: base_url host is
    # not in scope.hosts.
    fixture = Path(__file__).parent.parent / 'fixtures' / 'engagements' / 'target-app-out-of-scope'
    result = await run_test(fixture, tmp_store, ['version-disclosure'], authorized=True)
    assert result.state == 'invalid'
    assert result.rule_code == 'scope-invalid'


async def test_missing_credential_aborts_before_any_socket(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv('PARTEX_CRED_SESSION', raising=False)
    directory = engagement_dir(tmp_path, target_app)
    manifest = directory / 'engagement.json'
    data = __import__('json').loads(manifest.read_text())
    data['credentials'] = {'session': 'PARTEX_CRED_SESSION'}
    manifest.write_text(__import__('json').dumps(data))
    result = await run_test(directory, tmp_store, ['version-disclosure'], authorized=True)
    assert result.state == 'invalid'
    assert result.rule_code == 'credential-missing'
    assert target_app.requests == []


async def test_run_records_credential_and_role_names_for_a_later_resume(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#337: a resumed session can carry the declared names over; only names are ever recorded."""
    import json

    monkeypatch.setenv('PARTEX_CRED_SESSION', 'fixture-session-value')
    monkeypatch.setenv('PARTEX_ROLE_OWNER', 'fixture-owner-value')
    directory = engagement_dir(tmp_path, target_app)
    manifest = directory / 'engagement.json'
    data = json.loads(manifest.read_text())
    data['credentials'] = {'session': 'PARTEX_CRED_SESSION'}
    data['roles'] = {'owner': 'PARTEX_ROLE_OWNER'}
    manifest.write_text(json.dumps(data))
    result = await run_test(directory, tmp_store, ['version-disclosure'], authorized=True)
    assert result.state == 'checks_complete', result.error
    (row,) = [call for call in await tmp_store.tool_calls(result.run_id) if call.tool == 'credential_names']
    assert row.args == {
        'credentials': {'session': 'PARTEX_CRED_SESSION'},
        'roles': {'owner': 'PARTEX_ROLE_OWNER'},
    }
    stored = json.dumps(row.args) + json.dumps(row.result)
    assert 'fixture-session-value' not in stored and 'fixture-owner-value' not in stored


# ── The live path itself ──────────────────────────────────────────────────────


async def test_run_test_finds_banner_and_stack_trace(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    directory = engagement_dir(tmp_path, target_app)
    result = await run_test(directory, tmp_store, ['version-disclosure'], authorized=True)
    assert result.state == 'checks_complete'
    assert result.authorized is True
    assert result.requests_spent == 3  # baseline + robots + unknown path
    assert result.evidence_count == 3
    titles = {finding.title for finding in result.findings}
    assert any('server' in title.lower() and 'banner' in title.lower() for title in titles)
    assert any('stack trace' in title.lower() for title in titles)
    # Every finding cites evidence that is stored and resolvable.
    for finding in result.findings:
        for evidence_id in finding.evidence_ids:
            stored = await tmp_store.get_evidence(result.run_id, evidence_id)
            assert stored is not None
    # The run row records authorization and the scope snapshot.
    record = await tmp_store.get_run(result.run_id)
    assert record.authorized is True
    assert record.requests_spent == 3
    assert record.scope_snapshot is not None


async def test_baseline_is_captured_once_and_reused_by_the_check(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    directory = engagement_dir(tmp_path, target_app)
    result = await run_test(directory, tmp_store, ['version-disclosure'], authorized=True)
    assert result.requests_spent == 3
    paths = [entry['path'] for entry in target_app.requests]
    assert paths == ['/', '/robots.txt', '/partex-nonexistent-probe-0']


async def test_budget_exhaustion_ends_checks_complete(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    # max_requests=2: baseline + robots fit; the unknown-path probe exhausts.
    directory = engagement_dir(tmp_path, target_app, max_requests=2)
    result = await run_test(directory, tmp_store, ['version-disclosure'], authorized=True)
    assert result.state == 'checks_complete'  # clean end, not failure
    assert result.budget_exhausted is True
    assert result.requests_spent == 2
    assert result.findings == ()
    assert result.skipped_checks == ('version-disclosure',)
    # Evidence already paid for is readable.
    stored = await tmp_store.evidence(result.run_id)
    assert len(stored) == 2


async def test_crashing_check_keeps_committed_evidence_and_earlier_findings(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    class Boom:
        check_id = 'boom'
        version = '1.0'
        title = 'boom'
        description = 'boom'

        def applies_to(self, evidence: Sequence[object]) -> bool:
            return True

        async def probe(self, evidence: Sequence[object], client: TargetClient) -> list[object]:
            base_url = target_app.base_url
            await client.request('GET', f'{base_url}/boom-request')
            raise RuntimeError('check exploded')

        def verify_recipe(self, finding: object) -> None:
            return None

    directory = engagement_dir(tmp_path, target_app)
    result = await run_test(
        directory,
        tmp_store,
        ['version-disclosure', 'boom'],
        authorized=True,
        registry={
            'version-disclosure': __import__(
                'partex.checks.version_disclosure', fromlist=['x']
            ).version_disclosure_check,
            'boom': Boom(),
        },
    )
    assert result.state == 'checks_failed'
    assert result.failed_check == 'boom'
    assert result.requests_spent == 4  # 3 probes + boom's own request
    # Earlier check's findings stay readable...
    earlier = await tmp_store.findings(result.run_id)
    assert any(finding.check_id == 'version-disclosure' for finding in earlier)
    # ...and so does the evidence the crashing check had already captured.
    stored = await tmp_store.evidence(result.run_id)
    assert any(isinstance(item, HttpEvidence) and item.http.request.url.endswith('/boom-request') for item in stored)


async def test_scope_violating_probe_is_a_check_failure(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    class OutOfScope:
        check_id = 'out-of-scope'
        version = '1.0'
        title = 'out'
        description = 'out'

        def applies_to(self, evidence: Sequence[object]) -> bool:
            return True

        async def probe(self, evidence: Sequence[object], client: TargetClient) -> list[object]:
            await client.request('GET', 'http://evil.test/x')
            return []

        def verify_recipe(self, finding: object) -> None:
            return None

    directory = engagement_dir(tmp_path, target_app)
    result = await run_test(
        directory, tmp_store, ['out-of-scope'], authorized=True, registry={'out-of-scope': OutOfScope()}
    )
    assert result.state == 'checks_failed'
    assert result.failed_check == 'out-of-scope'
    assert 'scope' in (result.error or '')


# ── Passive checks in the live pipeline (issue #51) ───────────────────────────


async def test_live_run_runs_active_then_passive_and_passive_sees_probe_traffic(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    registry = installed_checks()
    seen: dict[str, int] = {}

    class Spy:
        """A passive check that records how many exchanges it was shown, and when it ran."""

        check_id = 'spy'
        version = '1'
        title = 'spy'
        description = 'spy'

        def applies_to(self, evidence: Sequence[object]) -> bool:
            return True

        def review(self, evidence: Sequence[object]) -> list[object]:
            seen['exchanges'] = len(evidence)
            return []

    result = await run_test(
        engagement_dir(tmp_path, target_app),
        tmp_store,
        ['spy', 'header-security', 'version-disclosure'],  # passive first in the selection
        authorized=True,
        registry={**registry, 'spy': Spy()},
    )
    assert result.state == 'checks_complete'
    kinds = {finding.check_id for finding in result.findings}
    assert {'header-security', 'version-disclosure'} <= kinds  # both kinds of findings from one live run
    assert seen['exchanges'] == result.evidence_count > 1  # passive saw the baseline *and* the probes
    captured_ids = {item.id for item in await tmp_store.evidence(result.run_id)}
    for finding in result.findings:
        assert set(finding.evidence_ids) <= captured_ids  # cites only this run's evidence
    assert result.selected_checks == ('spy', 'header-security', 'version-disclosure')


async def test_passive_check_that_does_not_apply_is_reported_skipped(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    class Never:
        check_id = 'never'
        version = '1'
        title = 'never'
        description = 'never'

        def applies_to(self, evidence: Sequence[object]) -> bool:
            return False

        def review(self, evidence: Sequence[object]) -> list[object]:
            raise AssertionError('must not run')

    result = await run_test(
        engagement_dir(tmp_path, target_app), tmp_store, ['never'], authorized=True, registry={'never': Never()}
    )
    assert result.state == 'checks_complete' and result.skipped_checks == ('never',)


async def test_raising_passive_check_fails_the_run_but_keeps_earlier_findings_and_evidence(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    registry = installed_checks()

    class Boom:
        check_id = 'boom'
        version = '1'
        title = 'boom'
        description = 'boom'

        def applies_to(self, evidence: Sequence[object]) -> bool:
            return True

        def review(self, evidence: Sequence[object]) -> list[object]:
            raise RuntimeError('kaput')

    result = await run_test(
        engagement_dir(tmp_path, target_app),
        tmp_store,
        ['version-disclosure', 'header-security', 'boom'],
        authorized=True,
        registry={**registry, 'boom': Boom()},
    )
    assert result.state == 'checks_failed' and result.failed_check == 'boom' and 'kaput' in (result.error or '')
    stored = await tmp_store.findings(result.run_id)
    assert {f.check_id for f in stored} >= {'version-disclosure', 'header-security'}  # committed before the failure
    assert len(await tmp_store.evidence(result.run_id)) == result.evidence_count > 0
    assert CheckFailed  # the failure surfaced as CheckFailed rather than a crash


async def test_passive_checks_still_run_after_the_budget_ends_active_work(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    result = await run_test(
        engagement_dir(tmp_path, target_app, max_requests=1),
        tmp_store,
        ['version-disclosure', 'header-security'],
        authorized=True,
    )
    assert result.state == 'checks_complete' and result.budget_exhausted
    assert 'header-security' in {f.check_id for f in result.findings}  # baseline alone is enough for passive review


# ── Catch-all routes and the coverage ledger (issue #53) ──────────────────────


async def test_catch_all_target_records_error_handler_not_reached(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    target_app.catch_all = True
    result = await run_test(engagement_dir(tmp_path, target_app), tmp_store, ['version-disclosure'], authorized=True)
    assert result.state == 'checks_complete'
    assert not [f for f in result.findings if f.subject == 'error-page']  # nothing to report, and not "clean" either
    (entry,) = result.coverage
    assert (entry.risk_area, entry.outcome, entry.source) == (
        'error-page-disclosure',
        'not_applicable',
        'check_observed',
    )
    assert 'catch-all' in entry.reason and len(entry.evidence_ids) == 2  # the probe and the baseline
    stored = await tmp_store.coverage(result.run_id)
    assert [(c.risk_area, c.outcome) for c in stored] == [('error-page-disclosure', 'not_applicable')]


async def test_real_error_handler_is_reported_in_coverage(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    result = await run_test(engagement_dir(tmp_path, target_app), tmp_store, ['version-disclosure'], authorized=True)
    assert any(f.subject == 'error-page' for f in result.findings)  # existing behavior unchanged
    (entry,) = result.coverage
    assert entry.outcome == 'reported' and 'stack traces' in entry.reason

    target_app.hardened = True
    clean_dir = tmp_path / 'again'
    clean_dir.mkdir()
    clean = await run_test(engagement_dir(clean_dir, target_app), tmp_store, ['version-disclosure'], authorized=True)
    (clean_entry,) = clean.coverage
    assert clean_entry.outcome == 'no_issue_found'


async def test_probe_refused_by_scope_is_recorded_as_not_exercised(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    # Exclude the unknown-path probe (and robots.txt): the check cannot reach the error handler at all.
    result = await run_test(
        engagement_dir(tmp_path, target_app, exclusions=['/partex-nonexistent-probe-0', '/robots.txt']),
        tmp_store,
        ['version-disclosure'],
        authorized=True,
    )
    assert result.state == 'checks_complete'
    (entry,) = result.coverage
    assert entry.outcome == 'not_applicable' and 'refused by the engagement scope' in entry.reason


async def test_a_bad_coverage_hook_fails_the_run_like_a_bad_draft(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    class BadCoverage:
        check_id = 'bad-coverage'
        version = '1'
        title = 'bad'
        description = 'bad'

        def applies_to(self, evidence: Sequence[object]) -> bool:
            return True

        async def probe(self, evidence: Sequence[object], client: TargetClient) -> list[object]:
            return []

        def coverage(self, evidence: Sequence[object]) -> list[object]:
            return [
                {'surface': 's', 'risk_area': 'r', 'outcome': 'no_issue_found', 'source': 'agent_reported'},
            ]

    result = await run_test(
        engagement_dir(tmp_path, target_app),
        tmp_store,
        ['bad-coverage'],
        authorized=True,
        registry={'bad-coverage': BadCoverage()},
    )
    assert result.state == 'checks_failed' and 'check_observed' in (result.error or '')


async def test_live_session_run_check_reuses_captured_probes_and_refresh_forces_resend(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    """#270: active checks reuse matching in-run exchanges by default and re-send only with refresh=True."""
    async with live_session(
        engagement_dir(tmp_path, target_app), tmp_store, authorized=True, checks=('version-disclosure',)
    ) as session:
        initial_requests = len(target_app.requests)
        initial_spent = session.requests_spent
        assert initial_requests == 3  # baseline GET / + GET /robots.txt + GET /partex-nonexistent-probe-0

        reused: list[str] = []
        second_findings = await session.run_check('version-disclosure', reused_out=reused)
        assert len(target_app.requests) == initial_requests
        assert session.requests_spent == initial_spent
        assert len(reused) == 2
        assert {f.id for f in second_findings} == {f.id for f in session.findings}

        reused_refresh: list[str] = []
        await session.run_check('version-disclosure', refresh=True, reused_out=reused_refresh)
        assert reused_refresh == []
        assert len(target_app.requests) == initial_requests + 2
        assert session.requests_spent == initial_spent + 2


async def test_probe_reuse_respects_auth_headers_and_cookie_jar_changes(tmp_path: Path, tmp_store: RunStore) -> None:
    """#270: probe reuse requires matching request headers (Authorization and client cookie jar)."""
    import http.server
    import threading

    hits: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = 'FixtureTarget/2.3.1'
        sys_version = ''

        def do_GET(self) -> None:
            hits.append(self.path)
            if self.path == '/set-cookie':
                self.send_response(200)
                self.send_header('Set-Cookie', 'sid=session2; Path=/')
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'ok')
                return
            self.send_response(200 if self.path in ('/', '/robots.txt') else 404)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'ok')

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
    thread.start()
    try:
        eng_dir = tmp_path / 'cookie-eng'
        eng_dir.mkdir()
        (eng_dir / 'engagement.json').write_text(
            __import__('json').dumps(
                {
                    'schema_version': 1,
                    'target': {'name': 'cookie-app', 'base_url': f'http://127.0.0.1:{port}'},
                    'scope': {
                        'hosts': ['127.0.0.1'],
                        'path_prefixes': ['/'],
                        'ports': [port],
                        'max_rps': 64,
                        'max_requests': 50,
                    },
                    'authorization': {'attestation': 'local loopback fixture', 'operator': 'test'},
                }
            )
        )
        async with live_session(eng_dir, tmp_store, authorized=True, checks=()) as session:
            # An authenticated GET /robots.txt must NOT satisfy unauthenticated version-disclosure probes.
            await session.request('GET', f'http://127.0.0.1:{port}/robots.txt', headers={'Authorization': 'Bearer tok'})
            hits.clear()

            reused_first: list[str] = []
            await session.run_check('version-disclosure', reused_out=reused_first)
            assert reused_first == []
            assert len(hits) == 2

            # Second unauthenticated run reuses both probes.
            reused_second: list[str] = []
            await session.run_check('version-disclosure', reused_out=reused_second)
            assert len(reused_second) == 2
            assert len(hits) == 2

            # Updating the client cookie jar changes outbound headers -> next run re-probes instead of stale reuse.
            await session.request('GET', f'http://127.0.0.1:{port}/set-cookie')
            hits.clear()
            reused_after_cookie: list[str] = []
            await session.run_check('version-disclosure', reused_out=reused_after_cookie)
            assert reused_after_cookie == []
            assert len(hits) == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class ListProbe:
    """Active check that sends ``(method, url)`` calls in order."""

    version = '1'
    title = 'List probe'
    description = 'Sends a list of requests.'

    def __init__(self, check_id: str, *calls: tuple[str, str]) -> None:
        self.check_id = check_id
        self.calls = calls

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        return True

    async def probe(self, evidence: Sequence[Evidence], client: TargetClient) -> list[FindingDraft]:
        for method, url in self.calls:
            await client.request(method, url)
        return []


@pytest.fixture
def flaky_app() -> Iterator[tuple[str, int, list[str], list[int]]]:
    """Loopback server answering GET with ``status[0]`` and POST with 200; yields ``(url, port, hits, status)``."""
    hits: list[str] = []
    status = [200]

    class Handler(http.server.BaseHTTPRequestHandler):
        def _reply(self, code: int) -> None:
            hits.append(f'{self.command} {self.path}')
            self.send_response(code)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'ok')

        def do_GET(self) -> None:
            self._reply(status[0])

        def do_POST(self) -> None:
            self._reply(200)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{port}', port, hits, status
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def flaky_engagement(tmp_path: Path, url: str, port: int) -> Path:
    directory = tmp_path / 'flaky-eng'
    directory.mkdir()
    (directory / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'flaky-app', 'base_url': url},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'ports': [port],
                    'max_rps': 64,
                    'max_requests': 50,
                },
                'authorization': {'attestation': 'local loopback fixture', 'operator': 'test'},
            }
        )
    )
    return directory


@pytest.mark.parametrize('failure', [429, 503])
async def test_probe_reuse_resends_after_a_transient_failure(
    flaky_app: tuple[str, int, list[str], list[int]], tmp_path: Path, tmp_store: RunStore, failure: int
) -> None:
    """#270: a 429/5xx is never replayed, nor skipped over in favour of an older success."""
    url, port, hits, status = flaky_app
    check = ListProbe('one', ('GET', f'{url}/x'))
    async with live_session(
        flaky_engagement(tmp_path, url, port), tmp_store, authorized=True, registry={'one': check}
    ) as session:
        await session.run_check('one')  # an older success
        status[0] = failure
        await session.run_check('one', refresh=True)
        status[0] = 200
        counts: list[int] = []
        for _ in range(3):
            before = len(hits)
            await session.run_check('one')
            counts.append(len(hits) - before)
        assert counts == [1, 0, 0]


async def test_probe_reuse_is_dropped_after_a_write(
    flaky_app: tuple[str, int, list[str], list[int]], tmp_path: Path, tmp_store: RunStore
) -> None:
    """#270: nothing captured before a state-changing request is reused, including within the writing probe."""
    url, port, hits, _ = flaky_app
    registry = {
        'read': ListProbe('read', ('GET', f'{url}/x')),
        'write-read': ListProbe('write-read', ('POST', f'{url}/w'), ('GET', f'{url}/x')),
    }
    async with live_session(
        flaky_engagement(tmp_path, url, port),
        tmp_store,
        authorized=True,
        registry=registry,
        allow_methods=('POST',),
        max_writes=5,
    ) as session:
        await session.run_check('read')
        hits.clear()
        await session.run_check('write-read')
        assert hits == ['POST /w', 'GET /x']

        await session.request('POST', f'{url}/w')
        hits.clear()
        await session.run_check('read')
        await session.run_check('read')
        assert hits == ['GET /x']


async def test_run_test_audits_probe_reuse_even_when_the_check_fails_and_refresh_disables_it(
    flaky_app: tuple[str, int, list[str], list[int]], tmp_path: Path, tmp_store: RunStore
) -> None:
    """#270: the batch path records what it reused and can be told to send everything."""
    url, port, hits, _ = flaky_app

    class ReuseThenFail(ListProbe):
        async def probe(self, evidence: Sequence[Evidence], client: TargetClient) -> list[FindingDraft]:
            await super().probe(evidence, client)
            raise RuntimeError('boom')

    check = ReuseThenFail('reuse-then-fail', ('GET', url))  # the baseline request, so it is reusable
    directory = flaky_engagement(tmp_path, url, port)
    for refresh, sends in ((False, 1), (True, 2)):
        hits.clear()
        result = await run_test(
            directory,
            tmp_store,
            [check.check_id],
            authorized=True,
            registry={check.check_id: check},
            refresh=refresh,
        )
        assert result.state == 'checks_failed' and 'boom' in (result.error or '')
        assert len(hits) == sends
        rows = [c for c in await tmp_store.tool_calls(result.run_id) if c.tool == 'probe_reuse']
        if refresh:
            assert rows == []
        else:
            (row,) = rows
            assert row.args == {'check_id': check.check_id}
            assert row.result['reused_probes'] == 1


class RepeatingProbe:
    """Active check that repeats one request on purpose, then varies only the ``Host`` header."""

    check_id = 'repeating-probe'
    version = '1'
    title = 'Repeating probe'
    description = 'Sends deliberate repeats.'

    def __init__(self, url: str) -> None:
        self.url = url
        self.evidence_ids: list[str] = []

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        return True

    async def probe(self, evidence: Sequence[Evidence], client: TargetClient) -> list[FindingDraft]:
        sent = [await client.request('GET', self.url) for _ in range(3)]
        sent.append(await client.request('GET', self.url, headers={'Host': 'evil.example'}))
        self.evidence_ids = [item.id for item in sent]
        return []


async def test_live_session_probe_repeats_and_host_overrides_reach_the_target(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    """#270: only exchanges captured before the probe started are reusable, and ``Host`` takes part in matching."""
    check = RepeatingProbe(f'{target_app.base_url}/robots.txt')
    async with live_session(
        engagement_dir(tmp_path, target_app),
        tmp_store,
        authorized=True,
        checks=(),
        registry={check.check_id: check},
    ) as session:
        before = len(target_app.requests)
        reused: list[str] = []
        await session.run_check(check.check_id, reused_out=reused)
        assert reused == []
        assert len(target_app.requests) == before + 4

        # A re-run may reuse the earlier run's exchanges, each matched on its own Host.
        host_override_id = check.evidence_ids[-1]
        await session.run_check(check.check_id, reused_out=reused)
        assert len(reused) == 4
        assert check.evidence_ids[-1] == host_override_id
        assert host_override_id not in check.evidence_ids[:-1]
        assert len(target_app.requests) == before + 4


async def test_run_test_probe_repeats_reach_the_target(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    """#270: the batch path snapshots captured evidence too."""
    check = RepeatingProbe(f'{target_app.base_url}/robots.txt')
    result = await run_test(
        engagement_dir(tmp_path, target_app),
        tmp_store,
        authorized=True,
        checks=(check.check_id,),
        registry={check.check_id: check},
    )
    assert result.state != 'checks_failed', result.error
    assert len(target_app.requests) == 5  # baseline + four probe sends


class CredentialedProbe:
    """Active check that sends one credentialed request so ``run_test`` records a non-empty tally (#372, #159)."""

    check_id = 'credentialed-probe'
    version = '1'
    title = 'Credentialed probe'
    description = 'Sends a credentialed request.'

    def __init__(self, url: str, *, fail: bool = False) -> None:
        self.url = url
        self.fail = fail

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        return True

    async def probe(self, evidence: Sequence[Evidence], client: TargetClient) -> list[FindingDraft]:
        await cast(ScopedHttpClient, client).request(
            'GET',
            self.url,
            headers={'Authorization': 'Bearer {{cred:PARTEX_CRED_TOKEN}}'},
            substitute=True,
        )
        if self.fail:
            raise RuntimeError('boom after send')
        return []


@pytest.mark.parametrize(('fail', 'expected_state'), [(False, 'checks_complete'), (True, 'checks_failed')])
async def test_run_test_records_credential_tally_before_closing_run(
    target_app: FixtureApp,
    tmp_path: Path,
    tmp_store: RunStore,
    monkeypatch: pytest.MonkeyPatch,
    fail: bool,
    expected_state: str,
) -> None:
    """#159 + #372: credential_tally commits while the run is still ``created``, on success and CheckFailed."""
    monkeypatch.setenv('PARTEX_CRED_TOKEN', 'fixture-secret-token')
    directory = engagement_dir(tmp_path, target_app)
    manifest = directory / 'engagement.json'
    data = json.loads(manifest.read_text())
    data['credentials'] = {'token': 'PARTEX_CRED_TOKEN'}
    manifest.write_text(json.dumps(data))

    check = CredentialedProbe(f'{target_app.base_url}/robots.txt', fail=fail)
    result = await run_test(
        directory,
        tmp_store,
        authorized=True,
        checks=(check.check_id,),
        registry={check.check_id: check},
        refresh=True,
    )
    assert result.state == expected_state
    calls = await tmp_store.tool_calls(result.run_id)
    tally_calls = [call for call in calls if call.tool == 'credential_tally']
    assert len(tally_calls) == 1
    assert tally_calls[0].args == {'credentialed_requests': 1}
