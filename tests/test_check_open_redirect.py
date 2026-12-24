"""Response-only open-redirect probing and verification (#366)."""

import json
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any, ClassVar
from urllib.parse import parse_qsl, urlsplit

import pytest

from partex.agent_adapter.skills import skill_text
from partex.checks.open_redirect import OpenRedirectCheck, open_redirect_check
from partex.engine import run_test
from partex.errors import BudgetExhausted, PartexError
from partex.ids import evidence_id
from partex.models import (
    Finding,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
    Scope,
)
from partex.registry import build_registry
from partex.storage import RunStore
from partex.verify import run_verification

DESTINATION = 'https://redirect.example.test/landed'


def _http_ev(
    url: str,
    *,
    status: int = 200,
    headers: list[tuple[str, str]] | None = None,
    body: str = 'ok',
    secret_fields: list[str] | None = None,
) -> HttpEvidence:
    item = HttpEvidence(
        id='',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url=url, headers=[]),
            response=HttpResponse(status_code=status, headers=headers or [], body=body),
        ),
        secret_fields=secret_fields or [],
    )
    return item.model_copy(update={'id': evidence_id(item)})


def _scope(*, callback_hosts: list[str] | None = None) -> Scope:
    return Scope(
        hosts=['app.example.test'],
        path_prefixes=['/'],
        ports=[80, 443],
        callback_hosts=callback_hosts or ['redirect.example.test'],
        max_rps=64,
        max_requests=100,
    )


class _FakeClient:
    def __init__(self, result: Any = None) -> None:
        self.result = result
        self.requests: list[str] = []

    async def request(self, method: str, url: str, **kwargs: Any) -> HttpEvidence:
        self.requests.append(url)
        if isinstance(self.result, Exception):
            raise self.result
        if callable(self.result):
            return self.result(url)
        return _http_ev(url, status=302, headers=[('Location', self.result)])


def _finding(draft: Any) -> Finding:
    return Finding(id='fn_test', status='reported', **draft.model_dump())


async def test_absolute_and_scheme_relative_redirects_find_and_replay_without_destination_traffic() -> None:
    for scheme, location in (
        ('http', 'HTTPS://REDIRECT.EXAMPLE.TEST:443/landed'),
        ('https', '//redirect.example.test/landed'),
    ):
        source = _http_ev(f'{scheme}://app.example.test/go?next=%2Fhome&keep=1')
        client = _FakeClient(location)
        check = OpenRedirectCheck()
        drafts = await check.probe([source], client, scope=_scope(), canary_base_url=DESTINATION)

        assert len(drafts) == 1
        draft = drafts[0]
        assert draft.severity == 'medium'
        assert draft.subject == f'GET {scheme}://app.example.test/go (next)'
        outer_url = client.requests[0]
        pairs = parse_qsl(urlsplit(outer_url).query, keep_blank_values=True)
        assert pairs == [('keep', '1'), ('next', DESTINATION)]
        assert draft.evidence_ids[0] != source.id and draft.evidence_ids[1:] == [source.id]
        assert 'not SSRF' in draft.description
        assert len(client.requests) == 1  # only the outer target; no configured-destination request

        finding = _finding(draft)
        original = _http_ev(outer_url, status=302, headers=[('Location', location)])
        recipe = check.verify_recipe(finding, [original])
        assert recipe is not None and recipe.requests[0].path == outer_url
        assert check.verify_match(finding, original, original)
        same_origin = _http_ev(outer_url, status=302, headers=[('Location', '/home')])
        assert not check.verify_match(finding, original, same_origin)
        different = _http_ev(outer_url, status=302, headers=[('Location', 'https://other.example.test/landed')])
        assert not check.verify_match(finding, original, different)
        no_location = _http_ev(outer_url, status=200)
        assert not check.verify_match(finding, original, no_location)
        not_modified = _http_ev(outer_url, status=304, headers=[('Location', location)])
        assert not check.verify_match(finding, original, not_modified)


@pytest.mark.parametrize(
    ('status', 'location'),
    [
        (302, '/home'),
        (302, '//app.example.test/home'),
        (302, 'https://other.example.test/landed'),
        (302, 'javascript:alert(1)'),
        (302, 'https://['),
        (300, DESTINATION),
        (304, DESTINATION),
        (200, None),
        (200, DESTINATION),  # reflection in a normal response is not a redirect
    ],
)
async def test_non_redirect_or_uncertain_responses_are_follow_up_not_findings_or_clean_passes(
    status: int, location: str | None
) -> None:
    source = _http_ev('http://app.example.test/go?next=%2Fhome')
    headers = [] if location is None else [('Location', location)]
    client = _FakeClient(lambda url: _http_ev(url, status=status, headers=headers, body=location or 'ok'))
    check = OpenRedirectCheck()
    drafts = await check.probe([source], client, scope=_scope(), canary_base_url=DESTINATION)
    assert drafts == []
    (row,) = check.coverage([source])
    assert row.outcome == 'needs_follow_up'
    assert 'Location' in row.reason or 'response' in row.reason


async def test_missing_refused_and_same_origin_destinations_send_nothing() -> None:
    source = _http_ev('http://app.example.test/go?next=%2Fhome')
    for destination, scope in (
        (None, _scope()),
        ('https://other.example.test/landed', _scope()),
        ('http://app.example.test/landed', _scope(callback_hosts=['app.example.test'])),
    ):
        client = _FakeClient(DESTINATION)
        check = OpenRedirectCheck()
        drafts = await check.probe([source], client, scope=scope, canary_base_url=destination)
        assert drafts == [] and client.requests == []
        (row,) = check.coverage([source])
        assert row.outcome == 'needs_follow_up'
        assert 'destination' in row.reason or 'cross-origin' in row.reason


async def test_out_of_scope_outer_candidate_is_skipped_without_a_request() -> None:
    source = _http_ev('http://outside.example.test/go?next=%2Fhome')
    client = _FakeClient(DESTINATION)
    check = OpenRedirectCheck()
    assert await check.probe([source], client, scope=_scope(), canary_base_url=DESTINATION) == []
    assert client.requests == []
    (row,) = check.coverage([source])
    assert row.outcome == 'needs_follow_up' and row.reason.startswith('out-of-scope')


async def test_secret_exclusion_and_structured_duplicate_blank_preservation() -> None:
    secret = 'fixture-secret-value'
    secret_source = _http_ev(
        f'http://app.example.test/go?next=%2Fhome&api_key={secret}',
        secret_fields=['$.http.request.url'],
    )
    client = _FakeClient(DESTINATION)
    check = OpenRedirectCheck()
    assert await check.probe([secret_source], client, scope=_scope(), canary_base_url=DESTINATION) == []
    assert client.requests == []
    (row,) = check.coverage([secret_source])
    assert row.reason.startswith('captured-secret') and secret not in repr(row)

    source = _http_ev('http://app.example.test/go?a=1&a=2&blank=&next=old1&next=old2&encoded=%2Fhome')
    client = _FakeClient(DESTINATION)
    drafts = await OpenRedirectCheck().probe([source], client, scope=_scope(), canary_base_url=DESTINATION)
    assert len(drafts) == 1
    pairs = parse_qsl(urlsplit(client.requests[0]).query, keep_blank_values=True)
    assert pairs == [('a', '1'), ('a', '2'), ('blank', ''), ('encoded', '/home'), ('next', DESTINATION)]


async def test_transport_budget_and_probe_limit_are_not_clean_passes() -> None:
    source = _http_ev('http://app.example.test/go?next=%2Fhome')
    client = _FakeClient(PartexError('simulated timeout'))
    check = OpenRedirectCheck()
    assert await check.probe([source], client, scope=_scope(), canary_base_url=DESTINATION) == []
    assert 'transport/scope uncertainty' in check.coverage([source])[0].reason

    client = _FakeClient(BudgetExhausted('spent'))
    check = OpenRedirectCheck()
    with pytest.raises(BudgetExhausted):
        await check.probe([source], client, scope=_scope(), canary_base_url=DESTINATION)
    assert 'budget exhausted' in check.coverage([source])[0].reason

    sources = [
        _http_ev('http://app.example.test/go-a?next=%2Fhome'),
        _http_ev('http://app.example.test/go-b?next=%2Fhome'),
    ]
    client = _FakeClient(DESTINATION)
    check = OpenRedirectCheck(max_probes=1)
    assert len(await check.probe(sources, client, scope=_scope(), canary_base_url=DESTINATION)) == 1
    assert len(client.requests) == 1
    assert any(row.reason == 'probe-limit-reached' for row in check.coverage(sources))


def test_open_redirect_check_and_skill_are_registered() -> None:
    registry = build_registry()
    assert registry.checks['open-redirect'] is open_redirect_check
    text = skill_text(registry.skills['open-redirect'])
    assert 'never follow `Location`' in text
    assert 'not SSRF' in text
    assert registry.skills['open-redirect'].modes == ('active',)


class _RedirectHandler(BaseHTTPRequestHandler):
    hardened = False
    requests: ClassVar[list[str]] = []
    hosts: ClassVar[list[str]] = []

    def do_GET(self) -> None:
        type(self).requests.append(self.path)
        type(self).hosts.append(self.headers.get('Host', ''))
        if self.path.startswith('/go?'):
            pairs = dict(parse_qsl(urlsplit(self.path).query))
            destination = pairs.get('next', '/home')
            location = '/home' if type(self).hardened else destination
            self.send_response(302)
            self.send_header('Location', location)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture
def redirect_server() -> Iterator[Any]:
    _RedirectHandler.hardened = False
    _RedirectHandler.requests = []
    _RedirectHandler.hosts = []
    server = ThreadingHTTPServer(('127.0.0.1', 0), _RedirectHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _integration_inputs(tmp_path: Path, base_url: str) -> tuple[Path, Path]:
    engagement = tmp_path / 'engagement'
    engagement.mkdir()
    port = urlsplit(base_url).port
    (engagement / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'redirect-fixture', 'base_url': base_url},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'ports': [port],
                    'callback_hosts': ['redirect.example.test'],
                    'max_rps': 64,
                    'max_requests': 20,
                },
                'callbacks': {'base_url': 'PARTEX_TEST_REDIRECT_URL'},
                'authorization': {'attestation': 'loopback fixture', 'operator': 'test'},
            }
        )
    )
    bundle = tmp_path / 'seed'
    bundle.mkdir()
    record = {
        'kind': 'http_exchange',
        'http': {
            'request': {'method': 'GET', 'url': f'{base_url}/go?next=%2Fhome&keep=1', 'headers': []},
            'response': {'status_code': 200, 'headers': [], 'body': 'ok'},
        },
    }
    (bundle / 'evidence').mkdir()
    (bundle / 'evidence/0001.json').write_text(json.dumps(record))
    (bundle / 'bundle.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'redirect-fixture', 'base_url': base_url},
                'evidence_files': ['evidence/0001.json'],
            }
        )
    )
    return engagement, bundle


async def test_loopback_probe_verify_and_hardened_replay(
    redirect_server: Any, tmp_store: RunStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv('PARTEX_TEST_REDIRECT_URL', DESTINATION)
    base_url = f'http://127.0.0.1:{redirect_server.server_address[1]}'
    engagement, bundle = _integration_inputs(tmp_path, base_url)
    result = await run_test(engagement, tmp_store, ['open-redirect'], authorized=True, seed_bundle=bundle)
    assert result.state == 'checks_complete', result.error
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.check_id == 'open-redirect'
    expected_host = f'127.0.0.1:{redirect_server.server_address[1]}'
    assert set(_RedirectHandler.hosts) == {expected_host}

    verified = await run_verification(result.run_id, finding.id, tmp_store, authorized=True)
    assert verified.verdict == 'confirmed'
    assert set(_RedirectHandler.hosts) == {expected_host}

    _RedirectHandler.hardened = True
    hardened = await run_verification(result.run_id, finding.id, tmp_store, authorized=True)
    assert hardened.verdict == 'not_reproduced'
    assert set(_RedirectHandler.hosts) == {expected_host}
