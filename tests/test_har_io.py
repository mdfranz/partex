"""HAR import and bundle export — the MITM-free capture round-trip (issue #28; DEPS.md §3.6).

Both directions are exercised end to end against hermetic fixtures: the committed
``fixtures/har/fixture.har`` imports into a bundle whose ``header-security`` review reproduces
the review of ``fixtures/bundles/valid`` (same evidence IDs → same findings), and a live ``test``
run against the fixture app exports into a bundle that reviews cleanly. Drops, caps, secret
marking, determinism and CLI exit codes are pinned inline; no network beyond loopback, no model.
"""

import base64
import json
import urllib.parse
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from plugins.target_app import FixtureApp

from partex import cli, engine
from partex.bundle import MANIFEST_NAME, MAX_CONTENT_BYTES, load_bundle
from partex.engine import ReviewResult, run_review, run_test
from partex.errors import PartexError, ValidationFailed
from partex.export import IncludeSecretsWarning
from partex.har_io import export_bundle, import_har
from partex.ids import evidence_id
from partex.models import (
    ConfigEvidence,
    ConfigExcerpt,
    Headers,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
    Scope,
    redact,
)
from partex.storage import RunStore
from partex.target import is_replayable

FIXTURES = Path(__file__).parent.parent / 'fixtures'
FIXTURE_HAR = FIXTURES / 'har' / 'fixture.har'
CORPUS_DIR = FIXTURES / 'har' / 'corpus'
VALID_BUNDLE = FIXTURES / 'bundles' / 'valid'
SECRET = 'Bearer har-test-secret-token'
FINDING_FIELDS = ('id', 'check_id', 'severity', 'subject', 'title', 'status')


# ── helpers ───────────────────────────────────────────────────────────────────


def write_har(path: Path, entries: Sequence[dict[str, Any]]) -> Path:
    """Write a minimal but spec-shaped HAR with *entries*."""
    path.write_text(
        json.dumps(
            {
                'log': {
                    'version': '1.2',
                    'creator': {'name': 'test', 'version': '1'},
                    'entries': list(entries),
                }
            }
        )
    )
    return path


def har_entry(
    url: str,
    *,
    method: str = 'GET',
    request_headers: Headers | None = None,
    status: int = 200,
    response_headers: Headers | None = None,
    content: dict[str, Any] | None = None,
    post_data: str | None = None,
) -> dict[str, Any]:
    """One spec-shaped HAR entry; header pairs become ``{name, value}`` objects."""
    request: dict[str, Any] = {
        'method': method,
        'url': url,
        'httpVersion': 'HTTP/1.1',
        'headers': [{'name': name, 'value': value} for name, value in (request_headers or [])],
        'queryString': [],
        'headersSize': -1,
        'bodySize': 0,
    }
    if post_data is not None:
        request['postData'] = {'mimeType': 'text/plain', 'text': post_data}
    response: dict[str, Any] = {
        'status': status,
        'statusText': 'OK',
        'httpVersion': 'HTTP/1.1',
        'headers': [{'name': name, 'value': value} for name, value in (response_headers or [])],
        'content': {} if content is None else content,
        'redirectURL': '',
        'headersSize': -1,
        'bodySize': 0,
    }
    return {'request': request, 'response': response, 'cache': {}, 'timings': {}}


def bundle_files(root: Path) -> dict[str, bytes]:
    """Every file of a written bundle, relative paths → bytes."""
    return {str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob('*')) if path.is_file()}


def finding_rows(result: ReviewResult) -> list[tuple[Any, ...]]:
    return [tuple(getattr(finding, field) for field in FINDING_FIELDS) for finding in result.findings]


def make_evidence(
    url: str = 'https://app.example.test/',
    *,
    status: int = 200,
    headers: Headers | None = None,
    secret_headers: bool = False,
) -> HttpEvidence:
    """One HTTP evidence record, as the live client would commit it."""
    request_headers: Headers = [('Host', urllib.parse.urlsplit(url).hostname or 'app.example.test')]
    response_headers: Headers = headers or [('Content-Type', 'text/html; charset=utf-8')]
    if secret_headers:
        request_headers = [('Cookie', f'session={SECRET}'), *request_headers]
        response_headers = [('Set-Cookie', f'sid={SECRET}; Path=/'), *response_headers]
    evidence = HttpEvidence(
        id='',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url=url, headers=request_headers),
            response=HttpResponse(status_code=status, headers=response_headers, body='<html></html>'),
        ),
        secret_fields=[] if not secret_headers else ['$.http.request.headers[0][1]', '$.http.response.headers[0][1]'],
    )
    return evidence.model_copy(update={'id': evidence_id(evidence)})


@pytest.fixture
def db(tmp_path: Path) -> Path:
    return tmp_path / 'store' / 'partex.db'


# ── import: the fixture round-trip (DEPS.md §3.6) ─────────────────────────────


def test_import_fixture_har_produces_the_valid_bundle_evidence(tmp_path: Path) -> None:
    """The committed HAR imports into a bundle whose HTTP evidence matches fixtures/bundles/valid."""
    out = tmp_path / 'bundle'
    result = import_har(FIXTURE_HAR, out)
    assert result.evidence_count == 5
    assert result.dropped_out_of_scope == 1
    assert result.dropped_hosts == {'cdn.example.test': 1}
    assert result.base_url == 'https://app.example.test'

    loaded = load_bundle(out)
    assert len(loaded.evidence) == 5
    assert not loaded.warnings  # the cdn entry was already dropped at import, not deduped later
    valid = load_bundle(VALID_BUNDLE)
    assert all(isinstance(item, HttpEvidence) for item in loaded.evidence)
    imported_ids = {item.id for item in loaded.evidence if isinstance(item, HttpEvidence)}
    assert imported_ids
    valid_ids = {item.id for item in valid.evidence if isinstance(item, HttpEvidence)}
    assert imported_ids == valid_ids

    manifest = json.loads((out / MANIFEST_NAME).read_text())
    assert manifest['target']['name'] == 'app.example.test'
    assert 'cdn.example.test 1' in manifest['target']['notes']


def test_import_is_deterministic(tmp_path: Path) -> None:
    """Same (HAR, inferred target) → byte-identical bundle."""
    first, second = tmp_path / 'a', tmp_path / 'b'
    import_har(FIXTURE_HAR, first)
    import_har(FIXTURE_HAR, second)
    assert bundle_files(first) == bundle_files(second)


def test_explicit_target_overrides_the_inferred_one(tmp_path: Path) -> None:
    """``--target`` keeps only the entries at that origin; the app host becomes the drop histogram."""
    har = write_har(
        tmp_path / 'capture.har',
        [har_entry('https://app.example.test/'), har_entry('https://cdn.example.test/lib.js')],
    )
    out = tmp_path / 'bundle'
    result = import_har(har, out, target='https://cdn.example.test')
    assert result.evidence_count == 1
    assert result.dropped_out_of_scope == 1
    assert result.dropped_hosts == {'app.example.test': 1}
    loaded = load_bundle(out)
    assert all(isinstance(item, HttpEvidence) for item in loaded.evidence)
    assert [item.http.request.url for item in loaded.evidence if isinstance(item, HttpEvidence)] == [
        'https://cdn.example.test/lib.js'
    ]


def test_import_errors(tmp_path: Path) -> None:
    missing = tmp_path / 'nope.har'
    with pytest.raises(ValidationFailed, match='not found'):
        import_har(missing, tmp_path / 'b1')

    bad_json = tmp_path / 'bad.har'
    bad_json.write_text('not json')
    with pytest.raises(ValidationFailed, match='invalid HAR'):
        import_har(bad_json, tmp_path / 'b2')

    no_entries = tmp_path / 'no-entries.har'
    no_entries.write_text(json.dumps({'log': {'version': '1.2'}}))
    with pytest.raises(ValidationFailed, match='log.entries must be a list'):
        import_har(no_entries, tmp_path / 'b3')

    bad_entry = write_har(tmp_path / 'bad-entry.har', [{'request': {'method': 'GET'}}])
    with pytest.raises(ValidationFailed, match='entry 0'):
        import_har(bad_entry, tmp_path / 'b4')

    foreign = write_har(
        tmp_path / 'foreign.har',
        [har_entry('https://other.example.test/'), har_entry('https://more.example.test/x')],
    )
    with pytest.raises(ValidationFailed, match='no in-scope'):
        import_har(foreign, tmp_path / 'b5', target='https://app.example.test')
    # Without an explicit target the most frequent origin wins, so the import succeeds instead.
    assert import_har(foreign, tmp_path / 'b5b').evidence_count == 1

    unusable_target = write_har(tmp_path / 'unusable.har', [har_entry('https://app.example.test/')])
    with pytest.raises(ValidationFailed, match='no usable target'):
        import_har(unusable_target, tmp_path / 'b6', target='ftp://app.example.test/')


def test_import_body_and_cap_handling(tmp_path: Path) -> None:
    """base64 decodes, binaries refuse, oversize truncates, cap breakers drop with a count."""
    plain = har_entry('https://app.example.test/a', content={'text': 'hello'})
    b64 = har_entry(
        'https://app.example.test/b64',
        content={'encoding': 'base64', 'text': base64.b64encode('grüß'.encode()).decode()},
    )
    binary = har_entry(
        'https://app.example.test/bin',
        content={'encoding': 'base64', 'text': base64.b64encode(bytes([0, 159, 146, 150])).decode()},
    )
    truncated = har_entry('https://app.example.test/big', content={'text': 'x' * (256 * 1024 + 1)})
    long_url = har_entry('https://app.example.test/' + 'a' * (64 * 1024 + 1))
    many_headers = har_entry(
        'https://app.example.test/headers', response_headers=[(f'X-H{i}', 'v') for i in range(101)]
    )
    har = write_har(tmp_path / 'bodies.har', [plain, b64, binary, truncated, long_url, many_headers])
    result = import_har(har, tmp_path / 'bundle')
    assert result.evidence_count == 4  # plain, b64, binary, truncated
    assert result.dropped_oversize == 2  # long_url, many_headers
    loaded = load_bundle(tmp_path / 'bundle')
    by_url = {item.http.request.url: item for item in loaded.evidence if isinstance(item, HttpEvidence)}
    assert by_url['https://app.example.test/a'].http.response.body == 'hello'
    assert by_url['https://app.example.test/b64'].http.response.body == 'grüß'
    assert by_url['https://app.example.test/bin'].http.response.body is None
    assert by_url['https://app.example.test/bin'].http.response.body_note == 'refused'
    assert by_url['https://app.example.test/big'].http.response.body_note == 'truncated'
    big_body = by_url['https://app.example.test/big'].http.response.body
    assert big_body is not None
    assert len(big_body.encode()) == 256 * 1024


def test_import_filters_spa_capture_before_bundle_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('PARTEX_MAX_EVIDENCE_FILES', raising=False)
    root = 'https://app.example.test'
    entries = [
        *[har_entry(f'{root}/images/{i}.PNG?v=2') for i in range(100)],
        *[har_entry(f'{root}/font/{i}', content={'mimeType': ' Font/WOFF2; param=value '}) for i in range(100)],
        *[
            har_entry(f'{root}/cache/{i}.png', status=304, response_headers=[('Content-Length', '900')])
            for i in range(100)
        ],
        *[har_entry(f'{root}/api/{i}') for i in range(250)],
    ]
    har = write_har(tmp_path / 'spa.har', entries)
    out = tmp_path / 'bundle'
    result = import_har(har, out)
    assert result.evidence_count == 250
    assert result.dropped_reasons == {'static_asset': 200, 'not_modified': 100}
    assert result.dropped_oversize == 0
    notes = load_bundle(out).manifest.target.notes
    assert notes is not None
    assert 'filtered 300 in-scope (not_modified 100, static_asset 200)' in notes

    with pytest.raises(ValidationFailed, match='550 in-scope entries exceeds the bundle cap of 500') as excinfo:
        import_har(har, tmp_path / 'keep-static', keep_static=True)
    assert excinfo.value.rule_code == 'har-too-large'


def test_import_keeps_bodyless_304s_without_static_media_indicators(tmp_path: Path) -> None:
    root = 'https://app.example.test'
    retained = [
        har_entry(f'{root}/api/users/5', status=304),
        har_entry(f'{root}/admin', status=304, response_headers=[('Content-Length', '900')]),
        har_entry(f'{root}/static/app.js', status=304),
        har_entry(f'{root}/cached.png', status=304, response_headers=[('Content-Type', 'text/html')]),
    ]
    static_media = har_entry(f'{root}/icon', status=304, content={'mimeType': 'image/png'})
    har = write_har(tmp_path / 'warm-cache.har', [static_media, *retained])
    out = tmp_path / 'bundle'
    result = import_har(har, out)

    assert result.dropped_reasons == {'not_modified': 1}
    assert [item.http.request.url for item in load_bundle(out).evidence if isinstance(item, HttpEvidence)] == [
        entry['request']['url'] for entry in retained
    ]


def test_import_keeps_responses_of_interest_on_static_paths(tmp_path: Path) -> None:
    root = 'https://app.example.test'
    retained = [
        har_entry(f'{root}/cookie.png', status=304, response_headers=[('set-COOKIE', 'sid=fixture')]),
        har_entry(f'{root}/error.png', status=404),
        har_entry(f'{root}/redirect.png', status=302),
        har_entry(f'{root}/upload.png', method='POST'),
        har_entry(f'{root}/map.js.map', content={'mimeType': 'image/png'}),
        har_entry(f'{root}/spec.yaml', content={'mimeType': 'font/woff2'}),
        har_entry(f'{root}/body.png', status=304, content={'text': 'cached body'}),
        har_entry(f'{root}/mislabeled.png', content={'mimeType': 'image/png', 'text': '<html>app</html>'}),
        har_entry(
            f'{root}/mislabeled-b64.png',
            content={
                'mimeType': 'image/png',
                'encoding': 'base64',
                'text': base64.b64encode(b'const data = { flag: true };').decode(),
            },
        ),
        *[
            har_entry(
                f'{root}/content-{i}.png',
                response_headers=[('CONTENT-TYPE', mime)],
                content={'mimeType': 'image/png'},
            )
            for i, mime in enumerate(
                (
                    'text/HTML; charset=UTF-8',
                    'application/problem+json',
                    'image/svg+xml',
                    'application/graphql',
                    'application/x-javascript',
                    'application/vnd.oai.openapi+yaml',
                )
            )
        ],
    ]
    media = har_entry(f'{root}/sound', response_headers=[('Content-Type', 'audio/mpeg')])
    binary_image = har_entry(
        f'{root}/image',
        content={'mimeType': 'image/png', 'encoding': 'base64', 'text': 'iVBORw0KGgo='},
    )
    har = write_har(tmp_path / 'media.har', [media, binary_image, *retained])
    out = tmp_path / 'bundle'
    result = import_har(har, out)
    assert result.dropped_reasons == {'static_asset': 2}
    assert result.evidence_count == len(retained)
    assert [item.http.request.url for item in load_bundle(out).evidence if isinstance(item, HttpEvidence)] == [
        entry['request']['url'] for entry in retained
    ]


def test_import_marks_credential_headers_secret(tmp_path: Path) -> None:
    """Import marks credential headers on each side while keeping other headers visible."""
    har = write_har(
        tmp_path / 'creds.har',
        [
            har_entry(
                'https://app.example.test/',
                request_headers=[
                    ('Cookie', f'session={SECRET}'),
                    ('Authorization', SECRET),
                    ('Proxy-Authorization', SECRET),
                    ('X-Auth-Token', SECRET),
                    ('x-Csrf-Token', SECRET),
                    ('X-XSRF-TOKEN', SECRET),
                    ('X-Info', 'fine'),
                ],
                response_headers=[
                    ('Set-Cookie', f'sid={SECRET}; Path=/; Secure'),
                    ('X-Auth-Token', SECRET),
                    ('x-Csrf-Token', SECRET),
                    ('X-XSRF-TOKEN', SECRET),
                    ('X-Info', 'fine'),
                ],
            )
        ],
    )
    out = tmp_path / 'bundle'
    import_har(har, out)
    [evidence] = load_bundle(out).evidence
    assert isinstance(evidence, HttpEvidence)
    assert evidence.secret_fields == [f'$.http.request.headers[{index}][1]' for index in range(6)] + [
        f'$.http.response.headers[{index}][1]' for index in range(4)
    ]
    redacted = redact(evidence)
    assert isinstance(redacted, HttpEvidence)
    assert SECRET not in redacted.model_dump_json()
    assert redacted.http.request.headers[-1] == ('X-Info', 'fine')
    assert redacted.http.response.headers[-1] == ('X-Info', 'fine')


async def test_import_and_default_export_redact_credential_urls_and_headers(
    tmp_store: RunStore, tmp_path: Path
) -> None:
    secret_urls = [
        'https://synthetic-user:synthetic-password@app.example.test/login',
        'https://synthetic-user@app.example.test/profile',
        'https://app.example.test/key?API%5FKEY=synthetic-key',
        'https://app.example.test/access?access_token=synthetic-access',
        'https://app.example.test/token?token=&token=synthetic-token',
        'https://app.example.test/password?password=synthetic-query-password',
    ]
    public_url = 'https://app.example.test/search?token=&q=public'
    headers = [(name, SECRET) for name in ('X-Auth-Token', 'X-CSRF-Token', 'X-XSRF-Token')]
    entries = [har_entry(url) for url in secret_urls]
    entries.append(har_entry(public_url, request_headers=headers, response_headers=headers))
    imported = tmp_path / 'imported'
    import_har(write_har(tmp_path / 'creds.har', entries), imported)
    for evidence in load_bundle(imported).evidence:
        assert isinstance(evidence, HttpEvidence)
        redacted = redact(evidence)
        assert isinstance(redacted, HttpEvidence)
        if evidence.http.request.url == public_url:
            assert '$.http.request.url' not in evidence.secret_fields
            assert redacted.http.request.url == public_url
        else:
            assert evidence.http.request.url in secret_urls
            assert '$.http.request.url' in evidence.secret_fields
            assert redacted.http.request.url == '<redacted>'
            assert not is_replayable(redacted)

    result = await run_review(imported, tmp_store, ['header-security'])
    assert result.state == 'checks_complete'
    exported = tmp_path / 'exported'
    await export_bundle(tmp_store, result.run_id, exported)

    files = bundle_files(exported)
    assert json.loads(files[MANIFEST_NAME])['target']['base_url'] == 'https://app.example.test'
    assert all(b'synthetic-' not in content and SECRET.encode() not in content for content in files.values())
    exported_urls = [
        json.loads(content)['http']['request']['url'] for name, content in files.items() if name.startswith('evidence/')
    ]
    assert sorted(exported_urls) == ['<redacted>'] * len(secret_urls) + [public_url]


# ── import → review: the round-trip experiment ───────────────────────────────


async def test_imported_har_review_reproduces_valid_bundle_findings(tmp_store: RunStore, tmp_path: Path) -> None:
    """review(import(fixture.har)) == review(fixtures/bundles/valid) for header-security."""
    imported = tmp_path / 'imported-bundle'
    import_har(FIXTURE_HAR, imported)
    original = await run_review(VALID_BUNDLE, tmp_store, ['header-security'])
    replayed = await run_review(imported, tmp_store, ['header-security'])
    assert original.state == 'checks_complete'
    assert replayed.state == 'checks_complete'
    assert finding_rows(replayed) == finding_rows(original)


# ── export ─────────────────────────────────────────────────────────────────────


async def test_export_redacts_by_default_and_optin_warns(tmp_store: RunStore, tmp_path: Path) -> None:
    run_id = await tmp_store.create_run(
        input_kind='engagement',
        input_ref='engagement.json',
        input_sha256='',
        engine_version=engine.engine_version(),
        selected_checks=('header-security',),
        scope_snapshot=Scope(hosts=['app.example.test'], ports=[]),
    )
    await tmp_store.add_evidence(run_id, make_evidence(secret_headers=True))
    await tmp_store.set_state(run_id, 'checks_complete')

    redacted = tmp_path / 'redacted'
    await export_bundle(tmp_store, run_id, redacted)
    record = json.loads((redacted / 'evidence' / '0001.json').read_text())
    assert SECRET not in json.dumps(record)
    assert '<redacted>' in record['http']['request']['headers'][0][1]
    assert record['http']['response']['headers'][0][1] == 'sid=<redacted>; Path=/'
    assert record['secret_fields']  # the markers stay, so future exports stay redact-on-export

    raw = tmp_path / 'raw'
    with pytest.warns(IncludeSecretsWarning, match='include_secrets=True'):
        await export_bundle(tmp_store, run_id, raw, include_secrets=True)
    raw_record = json.loads((raw / 'evidence' / '0001.json').read_text())
    assert SECRET in json.dumps(raw_record)


async def test_export_derives_target_and_is_deterministic(tmp_store: RunStore, tmp_path: Path) -> None:
    run_id = await tmp_store.create_run(
        input_kind='engagement',
        input_ref='engagement.json',
        input_sha256='',
        engine_version=engine.engine_version(),
        selected_checks=('header-security',),
        scope_snapshot=Scope(hosts=['app.example.test'], ports=[]),
    )
    await tmp_store.add_evidence(run_id, make_evidence('https://app.example.test/deep/path'))
    await tmp_store.set_state(run_id, 'checks_complete')

    first, second = tmp_path / 'a', tmp_path / 'b'
    result = await export_bundle(tmp_store, run_id, first)
    await export_bundle(tmp_store, run_id, second)
    assert result.target_name == 'app.example.test'
    assert result.base_url == 'https://app.example.test'
    assert bundle_files(first) == bundle_files(second)
    manifest = json.loads((first / MANIFEST_NAME).read_text())
    assert manifest['target'] == {
        'name': 'app.example.test',
        'base_url': 'https://app.example.test',
        'notes': f'exported from run {run_id}',
    }


async def test_export_errors(tmp_store: RunStore, tmp_path: Path) -> None:
    with pytest.raises(PartexError, match='not found') as excinfo:
        await export_bundle(tmp_store, 'run_does_not_exist', tmp_path / 'b1')
    assert excinfo.value.rule_code == 'run-not-found'

    empty = await tmp_store.create_run(
        input_kind='engagement',
        input_ref='engagement.json',
        input_sha256='',
        engine_version=engine.engine_version(),
        selected_checks=(),
    )
    with pytest.raises(ValidationFailed, match='no evidence'):
        await export_bundle(tmp_store, empty, tmp_path / 'b2')

    config_only = await tmp_store.create_run(
        input_kind='bundle',
        input_ref='bundle.json',
        input_sha256='',
        engine_version=engine.engine_version(),
        selected_checks=(),
    )
    config = ConfigEvidence(
        id='',
        source='evidence/0001.json',
        config=ConfigExcerpt(path='/api', format='openapi', content='{"openapi": "3.0.0"}'),
    )
    await tmp_store.add_evidence(config_only, config.model_copy(update={'id': evidence_id(config)}))
    with pytest.raises(ValidationFailed, match='no HTTP evidence'):
        await export_bundle(tmp_store, config_only, tmp_path / 'b3')


# ── live round-trip: test → export-bundle → review ────────────────────────────


async def test_live_run_exports_to_a_reviewable_bundle(
    target_app: FixtureApp, tmp_store: RunStore, tmp_path: Path
) -> None:
    """Live test on the fixture app → export-bundle → passive review over the captures."""
    base_url = target_app.base_url
    port = target_app.port
    engagement = tmp_path / 'engagement'
    engagement.mkdir()
    (engagement / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture-app', 'base_url': base_url},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'exclusions': ['/admin/shutdown'],
                    'ports': [port],
                    'max_rps': 64,
                    'max_requests': 100,
                },
                'authorization': {
                    'attestation': 'local fixture app on loopback',
                    'operator': 'test',
                },
                'suggested_checks': ['version-disclosure'],
            }
        )
    )
    live = await run_test(engagement, tmp_store, ['version-disclosure'], authorized=True)
    assert live.state == 'checks_complete'
    assert live.evidence_count > 0

    exported = tmp_path / 'exported-bundle'
    export = await export_bundle(tmp_store, live.run_id, exported)
    assert export.evidence_count == live.evidence_count
    assert export.base_url == base_url
    assert export.target_name == '127.0.0.1'

    reviewed = await run_review(exported, tmp_store, ['header-security'])
    assert reviewed.state == 'checks_complete'
    assert finding_rows(reviewed), 'the fixture app has no security headers; review must flag that'


# ── CLI exit codes ─────────────────────────────────────────────────────────────


def test_cli_import_har(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out, _err = _run_cli(capsys, 'import-har', str(FIXTURE_HAR), '--out', str(tmp_path / 'bundle'))
    assert code == 0
    payload = json.loads(out)
    assert payload['evidence_count'] == 5
    assert payload['dropped_hosts'] == {'cdn.example.test': 1}

    bad = tmp_path / 'bad.har'
    bad.write_text('not json')
    code, _out, err = _run_cli(capsys, 'import-har', str(bad), '--out', str(tmp_path / 'b2'))
    assert code == 1
    assert 'partex: har-parse' in err


def test_cli_import_har_keep_static(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    har = write_har(
        tmp_path / 'assets.har',
        [har_entry('https://app.example.test/photo.jpg'), har_entry('https://app.example.test/cache.jpg', status=304)],
    )
    out = tmp_path / 'bundle'
    args = ('import-har', str(har), '--out', str(out))
    code, _, err = _run_cli(capsys, *args)
    assert code == 1
    assert 'har-empty' in err and 'not_modified 1, static_asset 1' in err

    code, stdout, _ = _run_cli(capsys, *args, '--keep-static')
    assert code == 0
    result = json.loads(stdout)
    assert result['dropped_reasons'] == {}
    assert result['evidence_count'] == 2
    assert len(load_bundle(out).evidence) == 2


def test_cli_import_har_respects_bundle_limit_override(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    har = write_har(tmp_path / 'large.har', [har_entry(f'https://app.example.test/{i}') for i in range(539)])
    bundle = tmp_path / 'bundle'
    args = ('import-har', str(har), '--out', str(bundle))

    monkeypatch.delenv('PARTEX_MAX_EVIDENCE_FILES', raising=False)
    code, _, err = _run_cli(capsys, *args)
    assert code == 1
    assert '539 in-scope entries exceeds the bundle cap of 500' in err
    assert not bundle.exists()

    monkeypatch.setenv('PARTEX_MAX_EVIDENCE_FILES', '539')
    code, out, _ = _run_cli(capsys, *args)
    assert code == 0
    assert json.loads(out)['evidence_count'] == 539
    assert len(load_bundle(bundle).evidence) == 539


@pytest.mark.parametrize('value', ['0', '-1', 'invalid'])
def test_cli_import_har_rejects_invalid_bundle_limit(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path, value: str
) -> None:
    monkeypatch.setenv('PARTEX_MAX_EVIDENCE_FILES', value)
    code, _, err = _run_cli(capsys, 'import-har', str(FIXTURE_HAR), '--out', str(tmp_path / 'bundle'))
    assert code == 1
    assert 'bundle-limit-invalid: PARTEX_MAX_EVIDENCE_FILES must be a positive integer' in err


def test_cli_export_bundle(capsys: pytest.CaptureFixture[str], db: Path, tmp_path: Path) -> None:
    async def seed() -> str:
        async with await RunStore.open(db) as store:
            run_id = await store.create_run(
                input_kind='engagement',
                input_ref='engagement.json',
                input_sha256='',
                engine_version=engine.engine_version(),
                selected_checks=(),
                scope_snapshot=Scope(hosts=['app.example.test'], ports=[]),
            )
            await store.add_evidence(run_id, make_evidence())
            await store.set_state(run_id, 'checks_complete')
            return run_id

    import anyio

    run_id = anyio.run(seed)
    out = tmp_path / 'bundle'
    code, captured, _err = _run_cli(capsys, 'export-bundle', run_id, '--db', str(db), '--out', str(out))
    assert code == 0
    assert json.loads(captured)['evidence_count'] == 1

    code, _out, err = _run_cli(capsys, 'export-bundle', 'run_missing', '--db', str(db), '--out', str(out))
    assert code == 1
    assert 'partex:' in err


def test_import_reconstructs_post_data_params_and_marks_secret_body(tmp_path: Path) -> None:
    """#239: ``postData.params`` reconstructs form/multipart bodies, skips binary uploads, and marks secret bodies."""
    params_only = har_entry(
        'https://app.example.test/login',
        method='POST',
        request_headers=[('Content-Type', 'application/x-www-form-urlencoded')],
    )
    params_only['request']['postData'] = {
        'mimeType': 'application/x-www-form-urlencoded',
        'params': [{'name': 'username', 'value': 'alice'}, {'name': 'password', 'value': 'fixture-pass-123'}],
    }

    empty_text_with_params = har_entry(
        'https://app.example.test/token',
        method='POST',
        request_headers=[('Content-Type', 'application/x-www-form-urlencoded')],
    )
    empty_text_with_params['request']['postData'] = {
        'mimeType': 'application/x-www-form-urlencoded',
        'text': '',
        'params': [{'name': 'grant_type', 'value': 'refresh_token'}, {'name': 'refresh_token', 'value': 'tok-xyz'}],
    }

    multipart_mixed = har_entry(
        'https://app.example.test/upload',
        method='POST',
        request_headers=[('Content-Type', 'multipart/form-data; boundary=----TestBoundary')],
    )
    multipart_mixed['request']['postData'] = {
        'mimeType': 'multipart/form-data; boundary=----TestBoundary',
        'params': [
            {'name': 'api_key', 'value': 'fixture-api-key'},
            {'name': 'avatar', 'fileName': 'avatar.png', 'contentType': 'image/png'},
        ],
    }

    binary_only = har_entry(
        'https://app.example.test/avatar',
        method='POST',
        request_headers=[('Content-Type', 'multipart/form-data; boundary=----BinBoundary')],
    )
    binary_only['request']['postData'] = {
        'mimeType': 'multipart/form-data; boundary=----BinBoundary',
        'params': [{'name': 'file', 'fileName': 'avatar.png', 'contentType': 'image/png'}],
    }

    non_secret_search = har_entry(
        'https://app.example.test/search',
        method='POST',
        request_headers=[('Content-Type', 'application/x-www-form-urlencoded')],
    )
    non_secret_search['request']['postData'] = {
        'mimeType': 'application/x-www-form-urlencoded',
        'params': [{'name': 'q', 'value': 'hello world'}, {'name': 'page', 'value': '2'}],
    }

    oversize_params = har_entry(
        'https://app.example.test/big-form',
        method='POST',
        request_headers=[('Content-Type', 'application/x-www-form-urlencoded')],
    )
    oversize_params['request']['postData'] = {
        'mimeType': 'application/x-www-form-urlencoded',
        'params': [{'name': 'payload', 'value': 'a' * (MAX_CONTENT_BYTES + 512)}],
    }

    har = write_har(
        tmp_path / 'params.har',
        [params_only, empty_text_with_params, multipart_mixed, binary_only, non_secret_search, oversize_params],
    )
    out = tmp_path / 'bundle'
    result = import_har(har, out)
    assert result.evidence_count == 6

    loaded = load_bundle(out)
    by_url = {item.http.request.url: item for item in loaded.evidence if isinstance(item, HttpEvidence)}

    login_ev = by_url['https://app.example.test/login']
    assert login_ev.http.request.body == 'username=alice&password=fixture-pass-123'
    assert '$.http.request.body' in login_ev.secret_fields
    redacted_login = redact(login_ev)
    assert isinstance(redacted_login, HttpEvidence)
    assert redacted_login.http.request.body == '<redacted>'

    token_ev = by_url['https://app.example.test/token']
    assert token_ev.http.request.body == 'grant_type=refresh_token&refresh_token=tok-xyz'
    assert '$.http.request.body' in token_ev.secret_fields

    upload_ev = by_url['https://app.example.test/upload']
    assert upload_ev.http.request.body is not None
    assert 'name="api_key"\r\n\r\nfixture-api-key' in upload_ev.http.request.body
    assert 'name="avatar"' not in upload_ev.http.request.body
    assert upload_ev.http.request.body_note == 'reconstructed'
    assert '$.http.request.body' in upload_ev.secret_fields

    assert by_url['https://app.example.test/avatar'].http.request.body is None

    search_ev = by_url['https://app.example.test/search']
    assert search_ev.http.request.body == 'q=hello+world&page=2'
    assert search_ev.secret_fields == []

    big_ev = by_url['https://app.example.test/big-form']
    assert big_ev.http.request.body is not None
    assert len(big_ev.http.request.body.encode()) == MAX_CONTENT_BYTES
    assert big_ev.http.request.body_note == 'truncated'


def test_import_caps_multipart_values_before_closing_boundary(tmp_path: Path) -> None:
    entry = har_entry('https://app.example.test/upload', method='POST')
    entry['request']['postData'] = {
        'mimeType': 'multipart/form-data; boundary=TestBoundary',
        'params': [
            {'name': 'description', 'value': 'é' * MAX_CONTENT_BYTES},
            {'name': 'second', 'value': 'another value'},
        ],
    }
    har = write_har(tmp_path / 'multipart.har', [entry])
    out = tmp_path / 'bundle'
    assert import_har(har, out).evidence_count == 1

    evidence = load_bundle(out).evidence[0]
    assert isinstance(evidence, HttpEvidence)
    request = evidence.http.request
    assert request.body_note == 'truncated'
    assert request.body is not None
    assert request.body.startswith('--TestBoundary\r\nContent-Disposition: form-data; name="description"\r\n\r\né')
    assert request.body.endswith('\r\n--TestBoundary--\r\n')
    assert len(request.body.encode()) <= MAX_CONTENT_BYTES


def test_import_marks_credential_bodies_in_raw_shapes(tmp_path: Path) -> None:
    """#294: XML/SOAP, inline-GraphQL, and ``text/plain`` bodies mark ``$.http.request.body``.

    The structured checks (JSON keys, multipart part names, urlencoded pairs) miss these shapes;
    the raw-text fallback catches them, and a multipart body whose part names are benign no
    longer short-circuits the scan, so a credential inside a part's value is still marked.
    Over-marking stays preferred over a leaked credential (#294).
    """
    soap_xml = har_entry(
        'https://app.example.test/soap',
        method='POST',
        request_headers=[('Content-Type', 'text/xml')],
    )
    soap_xml['request']['postData'] = {
        'mimeType': 'text/xml',
        'text': '<login><username>joe</username><password>fixture-pass-123</password></login>',
    }

    graphql_inline = har_entry(
        'https://app.example.test/graphql',
        method='POST',
        request_headers=[('Content-Type', 'application/json')],
    )
    graphql_inline['request']['postData'] = {
        'mimeType': 'application/json',
        'text': '{"query": "mutation { login(user: \\"joe\\", password: \\"fixture-pass-123\\") }"}',
    }

    text_plain = har_entry(
        'https://app.example.test/beacon',
        method='POST',
        request_headers=[('Content-Type', 'text/plain;charset=UTF-8')],
    )
    text_plain['request']['postData'] = {
        'mimeType': 'text/plain;charset=UTF-8',
        'text': 'username=joe\npassword=fixture-pass-123',
    }

    multipart_benign_name = har_entry(
        'https://app.example.test/upload',
        method='POST',
        request_headers=[('Content-Type', 'multipart/form-data; boundary=----TestBoundary')],
    )
    multipart_benign_name['request']['postData'] = {
        'mimeType': 'multipart/form-data; boundary=----TestBoundary',
        'text': (
            '------TestBoundary\r\n'
            'Content-Disposition: form-data; name="payload"\r\n\r\n'
            '<credentials><token>fixture-token-456</token></credentials>\r\n'
            '------TestBoundary--'
        ),
    }

    benign_note = har_entry(
        'https://app.example.test/note',
        method='POST',
        request_headers=[('Content-Type', 'text/xml')],
    )
    benign_note['request']['postData'] = {
        'mimeType': 'text/xml',
        'text': '<note><to>joe</to><from>alice</from></note>',
    }

    har = write_har(
        tmp_path / 'raw-shapes.har',
        [soap_xml, graphql_inline, text_plain, multipart_benign_name, benign_note],
    )
    result = import_har(har, tmp_path / 'bundle')
    assert result.evidence_count == 5

    loaded = load_bundle(tmp_path / 'bundle')
    by_url = {item.http.request.url: item for item in loaded.evidence if isinstance(item, HttpEvidence)}
    for url in (
        'https://app.example.test/soap',
        'https://app.example.test/graphql',
        'https://app.example.test/beacon',
        'https://app.example.test/upload',
    ):
        evidence = by_url[url]
        assert '$.http.request.body' in evidence.secret_fields, url
        redacted = redact(evidence)
        assert isinstance(redacted, HttpEvidence)
        assert redacted.http.request.body == '<redacted>', url
    assert by_url['https://app.example.test/note'].secret_fields == []


def test_import_exporter_corpus_is_byte_comparable_and_deterministic(tmp_path: Path) -> None:
    """#239: Chrome, Firefox, and Burp fixtures produce byte-identical evidence records and deterministic bundles."""
    evidence_by_exporter: dict[str, dict[str, bytes]] = {}
    for exporter in ('chrome', 'firefox', 'burp'):
        har_path = CORPUS_DIR / f'{exporter}.har'
        out_a = tmp_path / f'{exporter}-a'
        out_b = tmp_path / f'{exporter}-b'
        res = import_har(har_path, out_a)
        import_har(har_path, out_b)
        assert bundle_files(out_a) == bundle_files(out_b)
        assert res.evidence_count == 3
        assert res.dropped_out_of_scope == 1
        loaded = load_bundle(out_a)
        assert len(loaded.evidence) == 3
        assert not loaded.warnings
        if exporter == 'chrome':
            assert res.dropped_reasons == {'invalid_status': 1}
            manifest = json.loads((out_a / MANIFEST_NAME).read_text())
            assert '1 in-scope (invalid_status 1)' in manifest['target']['notes']
        else:
            assert res.dropped_reasons == {}
        evidence_by_exporter[exporter] = {
            name: content for name, content in bundle_files(out_a).items() if name.startswith('evidence/')
        }

    assert evidence_by_exporter['chrome'] == evidence_by_exporter['firefox']
    assert evidence_by_exporter['chrome'] == evidence_by_exporter['burp']
    login_post = json.loads(evidence_by_exporter['chrome']['evidence/0002.json'])
    assert login_post['http']['request']['body'] == 'username=alice&password=fixture-login-pass'
    assert '$.http.request.body' in login_post['secret_fields']


def test_import_drop_reason_histogram_and_cli_summary(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#239: dropped entries record per-reason counts in ImportResult, manifest notes, har-empty, and CLI output."""
    valid = har_entry('https://app.example.test/ok')
    bad_method = har_entry('https://app.example.test/bad-method', method='')
    bad_status = har_entry('https://app.example.test/aborted', status=0)
    bad_headers = har_entry('https://app.example.test/bad-headers')
    bad_headers['request']['headers'] = 'not-a-list'
    long_url = har_entry('https://app.example.test/' + 'a' * (64 * 1024 + 1))
    many_headers = har_entry(
        'https://app.example.test/headers', response_headers=[(f'X-H{i}', 'v') for i in range(101)]
    )
    oos = har_entry('https://cdn.example.test/lib.js')

    har = write_har(
        tmp_path / 'drops.har',
        [valid, bad_method, bad_status, bad_headers, long_url, many_headers, oos],
    )
    bundle_dir = tmp_path / 'bundle'
    result = import_har(har, bundle_dir)
    assert result.evidence_count == 1
    assert result.dropped_out_of_scope == 1
    assert result.dropped_oversize == 2
    assert result.dropped_reasons == {
        'invalid_method': 1,
        'invalid_status': 1,
        'malformed_headers': 1,
        'oversize_url': 1,
        'too_many_headers': 1,
    }
    manifest = json.loads((bundle_dir / MANIFEST_NAME).read_text())
    assert (
        '5 in-scope (invalid_method 1, invalid_status 1, malformed_headers 1, oversize_url 1, too_many_headers 1)'
        in (manifest['target']['notes'])
    )

    code, out, _err = _run_cli(capsys, 'import-har', str(har), '--out', str(tmp_path / 'cli-json'))
    assert code == 0
    payload = json.loads(out)
    assert payload['dropped_reasons'] == result.dropped_reasons

    monkeypatch.setattr(cli, '_wants_json', lambda *_a, **_kw: False)
    code, text_out, _err = _run_cli(capsys, 'import-har', str(har), '--out', str(tmp_path / 'cli-text'))
    assert code == 0
    assert (
        '5 in-scope (invalid_method 1, invalid_status 1, malformed_headers 1, oversize_url 1, too_many_headers 1)'
        in text_out
    )

    all_dropped = write_har(tmp_path / 'all-dropped.har', [bad_status, bad_headers])
    with pytest.raises(ValidationFailed, match='invalid_status 1') as excinfo:
        import_har(all_dropped, tmp_path / 'empty-bundle')
    assert excinfo.value.rule_code == 'har-empty'


def _run_cli(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    """Run one CLI command in-process; capsys keeps stdout a non-TTY (JSON output)."""
    try:
        code = cli.main(list(argv))
    except SystemExit as exc:
        assert isinstance(exc.code, int)
        code = exc.code
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _params_entry(mime: str, params: list[dict[str, Any]], request_headers: Headers | None = None) -> dict[str, Any]:
    entry = har_entry('https://app.example.test/form', method='POST', request_headers=request_headers)
    entry['request']['postData'] = {'mimeType': mime, 'params': params}
    return entry


def test_multipart_rebuild_uses_the_request_header_boundary_when_mime_type_has_none() -> None:
    from partex.har_io import _entry_to_exchange

    entry = _params_entry(
        'multipart/form-data',
        [{'name': 'q', 'value': 'x'}],
        request_headers=[('Content-Type', 'multipart/form-data; boundary=abc')],
    )
    exchange, reason = _entry_to_exchange(entry)
    assert reason is None and exchange is not None
    assert exchange.request.body == '--abc\r\nContent-Disposition: form-data; name="q"\r\n\r\nx\r\n--abc--\r\n'


@pytest.mark.parametrize(
    ('value', 'encoded'),
    [
        ('a%40b.com', 'a%40b.com'),  # Chrome: copied from the raw body, already encoded
        ('a@b.com', 'a%40b.com'),  # Firefox: decoded
        ('a b', 'a+b'),
        ('a+b', 'a+b'),
        ('100%', '100%25'),  # a lone % is not an escape
        ('plain', 'plain'),
    ],
)
def test_urlencoded_rebuild_does_not_double_encode_chrome_params(value: str, encoded: str) -> None:
    from partex.har_io import _entry_to_exchange

    entry = _params_entry('application/x-www-form-urlencoded', [{'name': 'email', 'value': value}])
    exchange, _ = _entry_to_exchange(entry)
    assert exchange is not None
    assert exchange.request.body == f'email={encoded}'


def test_malformed_urls_are_counted_as_invalid_url_not_out_of_scope(tmp_path: Path) -> None:
    valid = har_entry('https://app.example.test/ok')
    bad = [har_entry('https://app.example.test/x') for _ in range(4)]
    bad[0]['request']['url'] = 123
    bad[1]['request']['url'] = 'notaurl'
    bad[2]['request']['url'] = 'https://app.example.test:99999/'
    bad[3]['request']['url'] = 'http://[::1/x'
    data_url = har_entry('data:image/png;base64,AAAA')
    result = import_har(write_har(tmp_path / 'urls.har', [valid, *bad, data_url]), tmp_path / 'bundle')
    assert result.evidence_count == 1
    assert result.dropped_reasons == {'invalid_url': 4}
    assert result.dropped_out_of_scope == 1  # data: is well-formed, just not an HTTP origin


@pytest.mark.parametrize(
    'body',
    [
        'data={"password":"hunter2"}',
        '{"variables": "{\\"password\\": \\"x\\"}"}',
        '<password><![CDATA[s3cret]]></password>',
        '<ns:pin>1234</ns:pin>',
    ],
)
def test_raw_body_scan_catches_quoted_escaped_cdata_and_namespaced_credentials(body: str) -> None:
    from partex.har_io import _body_has_secret

    assert _body_has_secret(body) is True


def test_raw_body_scan_is_linear_on_long_dotted_runs() -> None:
    """A 256 KB body of ``a.a.a...`` used to take minutes (quadratic key matching, #307 review)."""
    import time

    from partex.har_io import _body_has_secret

    started = time.monotonic()
    assert _body_has_secret('a.' * 128_000) is False
    assert time.monotonic() - started < 2
