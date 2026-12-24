"""Verification runner — PLAN §8 verify, §13.4 verification (issue #22).

The full probe → verify → replay loop against the local fixture app: the
banner variant verifies ``confirmed``, the hardened variant (no version
digits, clean 404s) yields ``not_reproduced``, and an unreachable target
yields ``inconclusive`` with the finding keeping its status.  In every
case the original evidence and the finding remain readable.
"""

import http.server
import importlib.util
import json
import threading
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import cast
from urllib.parse import urlparse

import pytest
from plugins.target_app import FixtureApp

from partex.checks.version_disclosure import version_disclosure_check
from partex.engine import run_test
from partex.errors import PartexError, ValidationFailed
from partex.ids import evidence_id as compute_evidence_id
from partex.models import (
    Finding,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
    Scope,
    VerificationRecipe,
    VerificationRequest,
)
from partex.storage import RunStore
from partex.verify import run_verification

_TARGET_APP = Path(__file__).parent.parent / 'fixtures' / 'target_app' / 'app.py'


@pytest.fixture
def target_app() -> Iterator[FixtureApp]:
    """The fixture app on an ephemeral port; toggle ``server.hardened`` to fix the target."""
    spec = importlib.util.spec_from_file_location('partex_fixture_target_app_verify', _TARGET_APP)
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


async def make_run(tmp_path: Path, store: RunStore, server: FixtureApp, **scope: object) -> tuple[str, list[Finding]]:
    """Run the live probe against the fixture app and return (run_id, findings)."""
    import json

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
    directory.mkdir(exist_ok=True)
    (directory / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture-app', 'base_url': base_url},
                'scope': scope_data,
                'authorization': {'attestation': 'local fixture app on loopback', 'operator': 'test'},
                'suggested_checks': ['version-disclosure'],
            }
        )
    )
    result = await run_test(directory, store, ['version-disclosure'], authorized=True)
    assert result.state == 'checks_complete'
    assert result.findings
    return result.run_id, list(result.findings)


def banner_finding(findings: list[Finding]) -> Finding:
    return next(finding for finding in findings if finding.subject.startswith('header:'))


def error_finding(findings: list[Finding]) -> Finding:
    return next(finding for finding in findings if finding.subject == 'error-page')


# ── confirmed: the banner still reproduces ────────────────────────────────────


async def test_banner_finding_verifies_confirmed(target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore) -> None:
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    result = await run_verification(run_id, banner_finding(findings).id, tmp_store, authorized=True)
    assert result.verdict == 'confirmed'
    assert result.finding_status == 'verified'
    assert result.replay_evidence_ids  # the replay exchange is cited
    assert 'still exhibits' in result.detail
    # The original evidence and the finding both remain readable.  Replay
    # evidence is content-addressed (PLAN §12): an unchanged target may yield
    # the same `ev_` id — either way it resolves in the store.
    original = banner_finding(findings)
    stored = await tmp_store.get_finding(run_id, original.id)
    assert stored is not None and stored.status == 'verified'
    for evidence_id in original.evidence_ids:
        assert await tmp_store.get_evidence(run_id, evidence_id) is not None
    for evidence_id in result.replay_evidence_ids:
        assert await tmp_store.get_evidence(run_id, evidence_id) is not None


async def test_error_page_finding_verifies_confirmed(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    result = await run_verification(run_id, error_finding(findings).id, tmp_store, authorized=True)
    assert result.verdict == 'confirmed'
    assert result.finding_status == 'verified'


# ── not_reproduced: the hardened variant fixed the leak ──────────────────────


async def test_hardened_target_yields_not_reproduced(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    target_app.hardened = True
    result = await run_verification(run_id, banner_finding(findings).id, tmp_store, authorized=True)
    assert result.verdict == 'not_reproduced'
    assert result.finding_status == 'verification_failed'
    # The finding is never deleted and stays readable with its history.
    stored = await tmp_store.get_finding(run_id, banner_finding(findings).id)
    assert stored is not None and stored.status == 'verification_failed'
    verifications = await tmp_store.verifications(run_id)
    assert any(v.verdict == 'not_reproduced' for v in verifications)


# ── inconclusive: no response, finding keeps its status ──────────────────────


async def test_unreachable_target_is_inconclusive_and_keeps_status(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    target_app.shutdown()
    target_app.server_close()
    result = await run_verification(run_id, banner_finding(findings).id, tmp_store, authorized=True)
    assert result.verdict == 'inconclusive'
    assert result.finding_status == 'reported'  # the skill's replay table: inconclusive stays reported
    stored = await tmp_store.get_finding(run_id, banner_finding(findings).id)
    assert stored is not None and stored.status == 'reported'
    verifications = await tmp_store.verifications(run_id)
    assert any(v.verdict == 'inconclusive' for v in verifications)


# ── Gates and errors ─────────────────────────────────────────────────────────


async def test_verify_requires_authorized(target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore) -> None:
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    with pytest.raises(ValidationFailed) as excinfo:
        await run_verification(run_id, banner_finding(findings).id, tmp_store, authorized=False)
    assert excinfo.value.rule_code == 'unauthorized'
    assert len(target_app.requests) == 3  # only the probes ran


async def test_unknown_finding_errors(target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore) -> None:
    run_id, _ = await make_run(tmp_path, tmp_store, target_app)
    with pytest.raises(PartexError, match='not found'):
        await run_verification(run_id, 'fn_missing', tmp_store, authorized=True)


async def test_recipeless_check_is_reported_only(target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore) -> None:
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    original = banner_finding(findings)

    class Recipeless:
        check_id = 'version-disclosure'

        def verify_recipe(self, finding: Finding, evidence: list[object]) -> None:
            return None

    with pytest.raises(PartexError, match='reported-only'):
        await run_verification(
            run_id, original.id, tmp_store, authorized=True, registry={'version-disclosure': Recipeless()}
        )


async def test_runner_hands_every_replay_to_the_matcher(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    """Every captured replay reaches ``verify_match_all`` — the verdict never rests on the lead alone (#176)."""
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    banner = banner_finding(findings)

    class TwoResends:
        """A multi-request recipe: the same banner re-send twice, so two replays are captured."""

        check_id = 'version-disclosure'

        def __init__(self) -> None:
            self.seen: list[HttpEvidence] = []

        def verify_recipe(self, finding: Finding, evidence: list[object]) -> VerificationRecipe | None:
            exchanges = [item for item in evidence if isinstance(item, HttpEvidence)]
            request = VerificationRequest(method='GET', path=exchanges[0].http.request.url)
            return VerificationRecipe(description='re-send the banner twice', requests=[request, request])

        def verify_match_all(self, finding: Finding, original: HttpEvidence, replays: Sequence[HttpEvidence]) -> bool:
            self.seen = list(replays)
            return any(version_disclosure_check.verify_match(finding, original, replay) for replay in replays)

    recorder = TwoResends()
    result = await run_verification(
        run_id, banner.id, tmp_store, authorized=True, registry={'version-disclosure': recorder}
    )
    assert result.verdict == 'confirmed'
    assert len(recorder.seen) == 2  # both replays were handed over, not just the first
    assert result.replay_evidence_ids  # both are cited on the verification either way


async def test_checks_without_verify_match_all_keep_single_replay_semantics(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    """A check predating the multi-replay seam is matched on its first replay, as before (#176)."""
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    banner = banner_finding(findings)

    class OldStyle:
        """Only the single-replay seam — no ``verify_match_all``."""

        check_id = 'version-disclosure'

        def __init__(self) -> None:
            self.matched: list[HttpEvidence] = []

        def verify_recipe(self, finding: Finding, evidence: list[object]) -> VerificationRecipe | None:
            return version_disclosure_check.verify_recipe(
                finding, [item for item in evidence if isinstance(item, HttpEvidence)]
            )

        def verify_match(self, finding: Finding, original: HttpEvidence, replay: HttpEvidence) -> bool:
            self.matched.append(replay)
            return version_disclosure_check.verify_match(finding, original, replay)

    old_style = OldStyle()
    result = await run_verification(
        run_id, banner.id, tmp_store, authorized=True, registry={'version-disclosure': old_style}
    )
    assert result.verdict == 'confirmed'
    assert len(old_style.matched) == 1  # the fallback still matches — once, on the first replay


async def test_replay_runs_inside_the_recorded_scope(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    """The engagement on disk can change; the replay still honors the snapshot."""
    import json

    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    original = banner_finding(findings)
    directory = tmp_path / 'engagement'
    manifest = json.loads((directory / 'engagement.json').read_text())
    manifest['scope']['exclusions'].append('/')  # a post-run re-scope would break the replay
    (directory / 'engagement.json').write_text(json.dumps(manifest))
    result = await run_verification(run_id, original.id, tmp_store, authorized=True)
    assert result.verdict == 'confirmed'  # snapshot, not the mutated file, governs


# ── Headers intact and cookie isolation across steps (#341) ──────────────────


class _CookieOrderServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int]) -> None:
        self.recorded: list[tuple[str, str | None, str | None]] = []
        super().__init__(server_address, _CookieOrderHandler)

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def base_url(self) -> str:
        return f'http://127.0.0.1:{self.port}'


class _CookieOrderHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        server = cast(_CookieOrderServer, self.server)
        authorization = self.headers.get('Authorization')
        cookie = self.headers.get('Cookie')
        server.recorded.append((urlparse(self.path).path, authorization, cookie))
        if authorization == 'Bearer owner-secret-token':
            role = 'owner'
        elif authorization == 'Bearer guest-secret-token':
            role = 'guest'
        else:
            role = None
        if role is not None and urlparse(self.path).path == '/api/orders/1':
            body = json.dumps({'id': '1', 'owner': 'owner', 'amount': 42}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Set-Cookie', f'role_session={role}; Path=/')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b'{"error": "forbidden"}'
        self.send_response(403)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def cookie_order_app() -> Iterator[_CookieOrderServer]:
    server = _CookieOrderServer(('127.0.0.1', 0))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _write_seed_bundle(root: Path, url: str) -> Path:
    evidence_dir = root / 'evidence'
    evidence_dir.mkdir(parents=True)
    item = HttpEvidence(
        id='',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url=url, headers=[('Host', '127.0.0.1')]),
            response=HttpResponse(status_code=200, headers=[('Content-Type', 'application/json')], body='ok'),
        ),
    )
    (evidence_dir / '0001.json').write_text(json.dumps(item.model_dump(mode='json', exclude={'id', 'source'})))
    (root / 'bundle.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'cookie-order', 'base_url': 'http://127.0.0.1:1'},
                'evidence_files': ['evidence/0001.json'],
            }
        )
    )
    return root


async def test_authz_boundary_verify_passes_headers_intact_and_isolates_cookies(
    cookie_order_app: _CookieOrderServer,
    tmp_path: Path,
    tmp_store: RunStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#341: multi-step authz-boundary replay preserves Authorization headers and isolates Set-Cookie."""
    monkeypatch.setenv('PARTEX_CRED_OWNER', 'owner-secret-token')
    monkeypatch.setenv('PARTEX_CRED_GUEST', 'guest-secret-token')
    eng_dir = tmp_path / 'engagement'
    eng_dir.mkdir()
    (eng_dir / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'cookie-order', 'base_url': cookie_order_app.base_url},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'ports': [cookie_order_app.port],
                    'max_rps': 64,
                    'max_requests': 100,
                },
                'roles': {'owner': 'PARTEX_CRED_OWNER', 'guest': 'PARTEX_CRED_GUEST'},
                'authorization': {'attestation': 'local fixture app on loopback', 'operator': 'test'},
                'suggested_checks': ['authz-boundary'],
            }
        )
    )
    seed_bundle = _write_seed_bundle(tmp_path / 'bundle', f'{cookie_order_app.base_url}/api/orders/1')
    run_result = await run_test(eng_dir, tmp_store, ['authz-boundary'], authorized=True, seed_bundle=seed_bundle)
    assert run_result.state == 'checks_complete'
    finding = next(f for f in run_result.findings if f.subject == 'bola:GET /api/orders/{id}')

    cookie_order_app.recorded.clear()
    verify_result = await run_verification(run_result.run_id, finding.id, tmp_store, authorized=True)
    assert verify_result.verdict == 'confirmed'
    assert verify_result.finding_status == 'verified'
    assert verify_result.requests_spent == 2
    assert cookie_order_app.recorded == [
        ('/api/orders/1', 'Bearer guest-secret-token', None),
        ('/api/orders/1', 'Bearer owner-secret-token', None),
    ]


async def test_verify_shares_request_budget_across_isolated_step_clients(
    target_app: FixtureApp, tmp_store: RunStore
) -> None:
    """#341: per-step clients isolate cookies while still sharing one RequestBudget for the verification."""
    scope = Scope(hosts=['127.0.0.1'], ports=[target_app.port], path_prefixes=['/'], max_rps=64, max_requests=1)
    run_id = await tmp_store.create_run(
        input_kind='engagement',
        input_ref='test',
        input_sha256='0' * 64,
        engine_version='0',
        selected_checks=['version-disclosure'],
        scope_snapshot=scope,
    )
    exchange = HttpEvidence(
        id='',
        source=f'capture:{run_id}',
        http=HttpExchange(
            request=HttpRequest(method='GET', url=f'{target_app.base_url}/', headers=[('Host', '127.0.0.1')]),
            response=HttpResponse(status_code=200, headers=[('Server', 'FixtureTarget/2.3.1')], body='ok'),
        ),
    )
    exchange = exchange.model_copy(update={'id': compute_evidence_id(exchange)})
    await tmp_store.add_evidence(run_id, exchange, count_request=True)
    finding = Finding(
        id='fn_budget_test',
        check_id='version-disclosure',
        check_version='0.4',
        severity='low',
        subject='header:server',
        title='Server version banner',
        description='Fixture banner',
        evidence_ids=[exchange.id],
        remediation='Hide version',
        status='reported',
    )
    await tmp_store.commit_findings(run_id, [finding])

    class TwoStepRecipe:
        check_id = 'version-disclosure'

        def verify_recipe(self, f: Finding, evidence: Sequence[object]) -> VerificationRecipe:
            request = VerificationRequest(method='GET', path=f'{target_app.base_url}/')
            return VerificationRecipe(description='two steps', requests=[request, request])

    target_app.requests.clear()
    result = await run_verification(
        run_id, finding.id, tmp_store, authorized=True, registry={'version-disclosure': TwoStepRecipe()}
    )
    assert result.verdict == 'inconclusive'
    assert result.requests_spent == 1
    assert 'budget' in result.detail
    assert len(target_app.requests) == 1


async def test_verify_refuses_credential_placeholder_in_recipe_headers(
    target_app: FixtureApp, tmp_path: Path, tmp_store: RunStore
) -> None:
    """#341: verify refuses {{cred:...}} placeholders in header names or values without sending anything."""
    run_id, findings = await make_run(tmp_path, tmp_store, target_app)
    original = banner_finding(findings)

    class PlaceholderHeaderRecipe:
        check_id = 'version-disclosure'

        def verify_recipe(self, f: Finding, evidence: Sequence[object]) -> VerificationRecipe:
            return VerificationRecipe(
                description='credential placeholder in header',
                requests=[
                    VerificationRequest(
                        method='GET',
                        path=f'{target_app.base_url}/',
                        headers={'Authorization': 'Bearer {{cred:PARTEX_CRED_TOKEN}}'},
                    )
                ],
            )

    target_app.requests.clear()
    result = await run_verification(
        run_id, original.id, tmp_store, authorized=True, registry={'version-disclosure': PlaceholderHeaderRecipe()}
    )
    assert result.verdict == 'inconclusive'
    assert result.requests_spent == 0
    assert 'credential' in result.detail
    assert target_app.requests == []
