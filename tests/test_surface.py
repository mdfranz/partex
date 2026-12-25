"""Hermetic unit tests for read-time HTTP/API surface computation (#447, PLAN §17 Q10)."""

import json

from partex.checks.api_inventory import api_contract_conformance_check
from partex.checks.authorization import authz_boundary_check
from partex.checks.openapi_spec_review import openapi_spec_review_check
from partex.ids import evidence_id, sha256_hex
from partex.models import (
    ArtifactAsset,
    ArtifactEvidence,
    ConfigEvidence,
    ConfigExcerpt,
    CoverageEntry,
    Headers,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
)
from partex.openapi_resolver import derive_openapi_config_evidence
from partex.probes import SurfaceCategory, SurfaceEntry
from partex.surface import build_surface, scrub_surface_entry


def _http(
    url: str,
    *,
    method: str = 'GET',
    status: int = 200,
    content_type: str | None = 'application/json',
    req_headers: Headers | None = None,
    body: str | None = '{"ok": true}',
    source: str = 'capture:test',
    secret_fields: list[str] | None = None,
) -> HttpEvidence:
    resp_headers: Headers = [('Content-Type', content_type)] if content_type is not None else []
    item = HttpEvidence(
        id='',
        source=source,
        http=HttpExchange(
            request=HttpRequest(method=method, url=url, headers=list(req_headers or [])),
            response=HttpResponse(status_code=status, headers=resp_headers, body=body),
        ),
        secret_fields=list(secret_fields or []),
    )
    return item.model_copy(update={'id': evidence_id(item)})


def _artifact(
    url: str,
    *,
    status: int = 200,
    content_type: str | None = 'application/javascript',
    content: bytes = b'console.log(1);',
    secret_fields: list[str] | None = None,
) -> ArtifactEvidence:
    headers: Headers = [('Content-Type', content_type)] if content_type is not None else []
    item = ArtifactEvidence(
        id='',
        source='live:download',
        artifact=ArtifactAsset(
            url=url,
            status_code=status,
            headers=headers,
            content_type=content_type,
            sha256=sha256_hex(content),
            size_bytes=len(content),
        ),
        secret_fields=list(secret_fields or []),
    )
    return item.model_copy(update={'id': evidence_id(item)})


def _seed(method: str, url: str, category: SurfaceCategory = 'api', status: int = 200) -> SurfaceEntry:
    return SurfaceEntry(
        method=method,
        url=url,
        category=category,
        status_code=status,
        request_type=None,
        response_type='application/json' if category == 'api' else None,
        source_id='ev_bundle_seed',
    )


def test_combines_capture_observed_and_artifacts_ordered_by_category() -> None:
    base = 'https://app.example.test'
    seed = (
        _seed('GET', f'{base}/api/both?view=compact', 'api', 200),
        _seed('GET', f'{base}/api/capture-only?page=2', 'api', 200),
        _seed('POST', f'{base}/api/submit', 'state_changing', 201),
    )
    ev_home = _http(f'{base}/', content_type='text/html; charset=utf-8', body='<html></html>')
    ev_both_401 = _http(f'{base}/api/both?view=compact', status=401)
    ev_both_200 = _http(f'{base}/api/both?view=compact', status=200)
    ev_bundle_js = _artifact(f'{base}/static/app.js')
    ev_logo = _http(f'{base}/logo.png', content_type='image/png', body=None)

    surface = build_surface(
        [ev_logo, ev_home, ev_both_401, ev_both_200, ev_bundle_js],
        seed_surface=seed,
    )

    assert [(e.category, e.method, e.path, e.sources, e.observed) for e in surface] == [
        ('api', 'GET', '/api/both', ('capture', 'observed'), True),
        ('api', 'GET', '/api/capture-only', ('capture',), False),
        ('state_changing', 'POST', '/api/submit', ('capture',), False),
        ('document', 'GET', '/', ('observed',), True),
        ('script', 'GET', '/static/app.js', ('observed',), True),
        ('static_asset', 'GET', '/logo.png', ('observed',), True),
    ]

    both = surface[0]
    assert both.url == 'https://app.example.test/api/both?view=compact'
    assert (both.scheme, both.host, both.port) == ('https', 'app.example.test', 443)
    assert both.query_params == ('view',)
    assert both.status_codes == (200, 401)
    assert both.source_ids == ('ev_bundle_seed', ev_both_401.id, ev_both_200.id)
    assert not both.is_uncovered

    cap_only = surface[1]
    assert cap_only.url == 'https://app.example.test/api/capture-only?page=2'
    assert cap_only.query_params == ('page',)
    assert cap_only.is_uncovered


def test_openapi_matches_observed_routes_and_distinguishes_unobserved_operations() -> None:
    base = 'https://api.example.test:8443'
    spec_doc = {
        'openapi': '3.1.0',
        'info': {'title': 'Orders API', 'version': '2.0.0'},
        'servers': [{'url': '/v1'}],
        'paths': {
            '/users/{id}': {
                'get': {
                    'parameters': [
                        {'name': 'id', 'in': 'path', 'required': True, 'schema': {'type': 'string'}},
                        {'name': 'expand', 'in': 'query', 'schema': {'type': 'string'}},
                    ],
                    'responses': {
                        '200': {
                            'description': 'ok',
                            'content': {
                                'application/json': {
                                    'schema': {
                                        'type': 'object',
                                        'additionalProperties': False,
                                        'properties': {'id': {'type': 'string'}},
                                    }
                                }
                            },
                        }
                    },
                }
            },
            '/orders': {
                'get': {
                    'parameters': [{'name': 'callback_url', 'in': 'query', 'schema': {'type': 'string'}}],
                    'responses': {'200': {'description': 'ok'}},
                },
                'post': {'responses': {'201': {'description': 'created'}}},
            },
        },
    }
    spec_body = json.dumps(spec_doc)
    spec_fetch = _http(f'{base}/openapi.json', body=spec_body)
    spec_cfg = derive_openapi_config_evidence(spec_body, origin_id=spec_fetch.id, url=spec_fetch.http.request.url)
    assert spec_cfg is not None

    user_get = _http(f'{base}/v1/users/42?trace=1', body='{"id": "42"}')
    evidence = [spec_fetch, spec_cfg, user_get]
    coverage = [
        *api_contract_conformance_check.coverage(evidence),
        *openapi_spec_review_check.coverage(evidence),
    ]

    surface = build_surface(evidence, coverage)
    by_path_method = {(e.method, e.path): e for e in surface}

    observed_user = by_path_method[('GET', '/v1/users/42')]
    assert observed_user.path_template == '/v1/users/{id}'
    assert observed_user.sources == ('observed', 'openapi')
    assert observed_user.observed is True
    assert observed_user.port == 8443
    assert observed_user.query_params == ('expand', 'trace')
    assert spec_cfg.id in observed_user.source_ids and user_get.id in observed_user.source_ids
    assert [c.outcome for c in observed_user.coverage] == ['no_issue_found']
    assert observed_user.is_uncovered is False

    unobserved_orders_get = by_path_method[('GET', '/v1/orders')]
    assert unobserved_orders_get.url == f'{base}/v1/orders'
    assert unobserved_orders_get.path_template == '/v1/orders'
    assert unobserved_orders_get.category == 'api'
    assert unobserved_orders_get.sources == ('openapi',)
    assert unobserved_orders_get.observed is False
    assert unobserved_orders_get.status_codes == ()
    assert unobserved_orders_get.query_params == ('callback_url',)
    assert {c.risk_area for c in unobserved_orders_get.coverage} == {
        'api-contract-conformance',
        'ssrf-or-open-redirect',
    }
    assert unobserved_orders_get.is_uncovered is True

    unobserved_orders_post = by_path_method[('POST', '/v1/orders')]
    assert unobserved_orders_post.category == 'state_changing'
    assert unobserved_orders_post.sources == ('openapi',)
    assert unobserved_orders_post.observed is False
    assert unobserved_orders_post.is_uncovered is True


def test_multihost_openapi_binding_and_coverage_joins_do_not_bleed_across_origins() -> None:
    api_spec = json.dumps(
        {
            'openapi': '3.0.3',
            'info': {'title': 'API', 'version': '1.0'},
            'servers': [{'url': 'https://api.example.test'}],
            'paths': {'/items/{id}': {'get': {'responses': {'200': {'description': 'ok'}}}}},
        }
    )
    cfg = ConfigEvidence(
        id='',
        source='specs/api.json',
        config=ConfigExcerpt(path='specs/api.json', format='openapi', content=api_spec, revision='1.0'),
    )
    cfg = cfg.model_copy(update={'id': evidence_id(cfg)})

    web_exchange = _http(
        'https://web.example.test/items/99?next=https://web.example.test/home',
        source='live:probe:role=user',
    )
    origin_only_cov = CoverageEntry(
        surface='https://web.example.test',
        risk_area='js-bundle-analysis',
        outcome='not_applicable',
        source='check_observed',
        evidence_ids=[web_exchange.id],
        reason='origin-wide row should not attach to individual routes',
    )
    redirect_cov = CoverageEntry(
        surface='GET https://web.example.test/items/99 (next)',
        risk_area='open-redirect',
        outcome='needs_follow_up',
        source='check_observed',
        evidence_ids=[web_exchange.id],
        reason='redirect parameter observed',
    )
    authz_cov = authz_boundary_check.coverage([web_exchange])

    surface = build_surface([cfg, web_exchange], [origin_only_cov, redirect_cov, *authz_cov])
    by_host = {e.host: e for e in surface}

    # web.example.test route must NOT bind to api.example.test's OpenAPI contract,
    # must NOT attach origin-only coverage, and MUST join open-redirect + collapsed-{id} authz coverage.
    web_entry = by_host['web.example.test']
    assert web_entry.path_template is None
    assert web_entry.sources == ('observed',)
    assert {c.risk_area for c in web_entry.coverage} == {'open-redirect', 'authz-boundary'}
    assert web_entry.is_uncovered is True

    # api.example.test declared operation stays unobserved.
    api_entry = by_host['api.example.test']
    assert api_entry.sources == ('openapi',)
    assert api_entry.observed is False
    assert api_entry.path_template == '/items/{id}'


def test_omits_secret_marked_urls_and_scrubs_credentials_without_corrupting_port_or_status() -> None:
    public_http = _http('http://127.0.0.1:52001/api/check?pin=%32%30%30&mode=fast', status=200)
    secret_http = _http(
        'http://127.0.0.1:52001/api/private?api_key=top-secret-url',
        secret_fields=['$.http.request.url'],
    )
    secret_art = _artifact(
        'http://127.0.0.1:52001/static/secret.js?sig=top-secret-art',
        secret_fields=['$.artifact.url'],
    )
    cov = CoverageEntry(
        surface='GET /api/check',
        risk_area='manual-review',
        outcome='needs_follow_up',
        source='agent_reported',
        evidence_ids=[public_http.id],
        reason='echoed secret 200 in parameter',
    )

    surface = build_surface([public_http, secret_http, secret_art], [cov])
    assert len(surface) == 1
    assert 'top-secret' not in repr(surface)

    scrubbed = scrub_surface_entry(surface[0].to_dict(), secrets=('200',))
    assert scrubbed['url'] == 'http://127.0.0.1:52001/api/check?pin=<redacted>&mode=fast'
    assert scrubbed['port'] == 52001
    assert scrubbed['status_codes'] == [200]
    assert scrubbed['query_params'] == ['mode', 'pin']
    assert scrubbed['coverage'][0]['reason'] == 'echoed secret <redacted> in parameter'


def test_not_applicable_coverage_does_not_mark_observed_route_uncovered() -> None:
    health = _http('https://app.example.test/health')
    follow_up = _http('https://app.example.test/api/admin', status=401)
    coverage = [
        CoverageEntry(
            surface='GET /health',
            risk_area='api-contract-conformance',
            outcome='not_applicable',
            source='check_observed',
            evidence_ids=[health.id],
            reason='check not applicable to health endpoint',
        ),
        CoverageEntry(
            surface='GET /api/admin',
            risk_area='authz-boundary',
            outcome='needs_follow_up',
            source='check_observed',
            evidence_ids=[follow_up.id],
            reason='single role observed',
        ),
    ]

    surface = build_surface([health, follow_up], coverage)
    by_path = {entry.path: entry for entry in surface}

    assert [c.outcome for c in by_path['/health'].coverage] == ['not_applicable']
    assert by_path['/health'].is_uncovered is False
    assert by_path['/api/admin'].is_uncovered is True


def test_capture_route_matching_openapi_template_emits_no_duplicate_templated_entry() -> None:
    base = 'https://app.example.test'
    spec_body = json.dumps(
        {
            'openapi': '3.0.3',
            'info': {'title': 'Users', 'version': '1.0'},
            'servers': [{'url': base}],
            'paths': {'/users/{id}': {'get': {'responses': {'200': {'description': 'ok'}}}}},
        }
    )
    spec_fetch = _http(f'{base}/openapi.json', body=spec_body)
    spec_cfg = derive_openapi_config_evidence(spec_body, origin_id=spec_fetch.id, url=spec_fetch.http.request.url)
    assert spec_cfg is not None

    surface = build_surface(
        [spec_fetch, spec_cfg],
        seed_surface=(_seed('GET', f'{base}/users/7'),),
    )

    assert [(e.path, e.path_template, e.sources, e.observed, e.is_uncovered) for e in surface] == [
        ('/users/7', '/users/{id}', ('capture', 'openapi'), False, True),
        ('/openapi.json', None, ('observed',), True, False),
    ]
