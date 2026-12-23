"""SSRF lead planning and preflight (issue #196); tokenised lead probing and log confirmation (issue #365)."""

import http.server
import json
import threading
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, parse_qsl, urlparse, urlsplit

import anyio
import pytest

from partex.agent_adapter.tools import _evidence_summary
from partex.bundle import MAX_CONTENT_BYTES, load_bundle
from partex.checks.ssrf import (
    DEFAULT_PAYLOAD_SHAPES,
    SsrfLeadCheck,
    UrlFetchCandidate,
    classify_url_lead,
    confirm_ssrf_lead,
    plan_ssrf_candidates,
    prepare_ssrf_probe,
    replace_query_parameter,
    validate_canary_base_url,
)
from partex.cli import main as cli_main
from partex.credentials import CredentialStore
from partex.engagement import validate_engagement
from partex.engine import live_session, run_test
from partex.errors import PartexError, ScopeViolation, ValidationFailed
from partex.export import export_run_data
from partex.har_io import export_bundle
from partex.ids import evidence_id
from partex.models import (
    ConfigEvidence,
    ConfigExcerpt,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
    Scope,
)
from partex.operator_export import render_markdown_report
from partex.registry import build_registry
from partex.storage import RunStore


def _scope(*hosts: str) -> Scope:
    return Scope(hosts=list(hosts) or ['app.example.test'], path_prefixes=['/'], ports=[443], max_rps=64)


def _http_ev(
    url: str,
    *,
    method: str = 'GET',
    headers: list[tuple[str, str]] | None = None,
    secret_fields: list[str] | None = None,
    status: int = 200,
    body: str | None = 'ok',
) -> HttpEvidence:
    item = HttpEvidence(
        id='placeholder',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(method=method, url=url, headers=headers or []),
            response=HttpResponse(status_code=status, headers=[], body=body),
        ),
        secret_fields=secret_fields or [],
    )
    return item.model_copy(update={'id': evidence_id(item)})


def _spec_ev(doc: dict[str, Any], *, secret_fields: list[str] | None = None) -> ConfigEvidence:
    item = ConfigEvidence(
        id='placeholder',
        source='bundle/openapi.json',
        config=ConfigExcerpt(path='openapi.json', format='openapi', content=json.dumps(doc), revision='1.0'),
        secret_fields=secret_fields or [],
    )
    return item.model_copy(update={'id': evidence_id(item)})


def _openapi_doc() -> dict[str, Any]:
    return {
        'openapi': '3.1.0',
        'info': {'title': 'Fixture', 'version': '1.0'},
        'servers': [{'url': 'https://app.example.test/v1'}],
        'paths': {
            '/preview': {
                'get': {
                    'parameters': [
                        {'name': 'url', 'in': 'query', 'schema': {'type': 'string', 'format': 'uri'}},
                        {'name': 'page', 'in': 'query', 'schema': {'type': 'string', 'format': 'uri'}},
                        {'name': 'next', 'in': 'query', 'schema': {'type': 'string'}},
                        {'name': 'webhook', 'in': 'header', 'schema': {'type': 'string'}},
                    ],
                    'responses': {'200': {'description': 'ok'}},
                },
                'post': {
                    'parameters': [{'name': 'callback', 'in': 'query', 'schema': {'type': 'string'}}],
                    'responses': {'200': {'description': 'ok'}},
                },
            },
            '/users/{id}': {
                'get': {
                    'parameters': [{'name': 'url', 'in': 'query', 'schema': {'type': 'string'}}],
                    'responses': {'200': {'description': 'ok'}},
                }
            },
            '/required': {
                'get': {
                    'parameters': [
                        {'name': 'url', 'in': 'query', 'required': True, 'schema': {'type': 'string'}},
                        {'name': 'tenant', 'in': 'query', 'required': True, 'schema': {'type': 'string'}},
                    ],
                    'responses': {'200': {'description': 'ok'}},
                }
            },
        },
    }


def test_observed_candidate_removes_all_selected_values_and_preserves_unrelated_query() -> None:
    item = _http_ev(
        'https://app.example.test/preview?url=https%3A%2F%2Fold-one.test&x=1&blank=&x=2&url=https%3A%2F%2Fold-two.test'
    )
    plan = plan_ssrf_candidates([item], _scope())
    (candidate,) = plan.candidates
    assert candidate.method == 'GET'
    assert candidate.url == 'https://app.example.test/preview?x=1&blank=&x=2'
    assert candidate.parameter == 'url'
    assert candidate.lead_kind == 'ssrf'
    assert candidate.evidence_ids == (item.id,)
    assert 'observed-absolute-url' in candidate.observations
    assert 'response-body-observed' in candidate.observations
    assert 'old-one.test' not in repr(plan)
    assert 'old-two.test' not in repr(plan)


def test_weak_names_require_absolute_url_corroboration_but_redirect_names_are_distinct() -> None:
    strong = _http_ev('https://app.example.test/a?page=https%3A%2F%2Fold.test')
    weak = _http_ev('https://app.example.test/a?page=3')
    redirect = _http_ev('https://app.example.test/a?next=%2Fhome')
    plan = plan_ssrf_candidates([strong, weak, redirect], _scope())
    assert [(candidate.parameter, candidate.lead_kind) for candidate in plan.candidates] == [
        ('next', 'open-redirect'),
        ('page', 'ssrf'),
    ]
    assert classify_url_lead('path') is None
    assert classify_url_lead('path', corroborated=True) == 'ssrf'


def test_identity_deduplicates_selected_value_changes_and_merges_sources() -> None:
    first = _http_ev('https://app.example.test/v1/preview?url=https%3A%2F%2Fone.test')
    second = _http_ev('https://app.example.test/v1/preview?url=https%3A%2F%2Ftwo.test')
    doc = _openapi_doc()
    spec = _spec_ev(doc)
    first_plan = plan_ssrf_candidates([first, second], _scope())
    (candidate,) = first_plan.candidates
    assert candidate.evidence_ids == tuple(sorted((first.id, second.id)))

    merged_plan = plan_ssrf_candidates([first, second, spec], _scope())
    merged = next(candidate for candidate in merged_plan.candidates if candidate.parameter == 'url')
    assert merged.candidate_id == candidate.candidate_id
    assert set(merged.evidence_ids) == {first.id, second.id, spec.id}
    assert {'observed-exchange', 'openapi-declared', 'openapi-format-uri'} <= set(merged.observations)


def test_different_parameters_and_methods_do_not_merge() -> None:
    evidence = [
        _http_ev('https://app.example.test/preview?url=https%3A%2F%2Fa.test'),
        _http_ev('https://app.example.test/preview?callback=https%3A%2F%2Fa.test'),
        _http_ev('https://app.example.test/preview?url=https%3A%2F%2Fa.test', method='POST'),
    ]
    plan = plan_ssrf_candidates(evidence, _scope())
    assert [(candidate.parameter, candidate.method) for candidate in plan.candidates] == [
        ('callback', 'GET'),
        ('url', 'GET'),
    ]
    assert [(skip.parameter, skip.reason) for skip in plan.skipped] == [('url', 'unsafe-method')]
    assert len({candidate.candidate_id for candidate in plan.candidates}) == 2


def test_secret_and_unreplayable_captures_are_skipped_without_leaking_values() -> None:
    secret = 'fixture-secret-value'
    secret_item = _http_ev(
        f'https://app.example.test/preview?url=https%3A%2F%2Fa.test&token={secret}',
        headers=[('Authorization', secret)],
        secret_fields=['$.http.request.headers[0][1]', '$.http.request.url'],
    )
    userinfo_secret = _http_ev(
        f'https://user:{secret}@app.example.test/preview?url=https%3A%2F%2Fa.test',
        secret_fields=['$.http.request.url'],
    )
    path_secret = _http_ev(
        f'https://app.example.test/{secret}/preview?url=https%3A%2F%2Fa.test',
        secret_fields=['$.http.request.url'],
    )
    redacted = _http_ev('https://app.example.test/preview?url=%3Credacted%3E')
    templated = _http_ev('https://app.example.test/preview?url=%7B%7Bcred%3ACALLBACK%7D%7D')
    plan = plan_ssrf_candidates([secret_item, userinfo_secret, path_secret, redacted, templated], _scope())
    assert plan.candidates == ()
    assert sorted(skip.reason for skip in plan.skipped) == [
        'captured-secret',
        'captured-secret',
        'captured-secret',
        'unreplayable',
        'unreplayable',
    ]
    assert secret not in repr(plan)


def test_method_and_outer_scope_refusals_are_explicit() -> None:
    evidence = [
        _http_ev('https://app.example.test/import?url=https%3A%2F%2Fa.test', method='POST'),
        _http_ev('https://other.example.test/preview?url=https%3A%2F%2Fa.test'),
    ]
    plan = plan_ssrf_candidates(evidence, _scope())
    assert plan.candidates == ()
    assert [(skip.reason, skip.method) for skip in plan.skipped] == [
        ('out-of-scope', 'GET'),
        ('unsafe-method', 'POST'),
    ]


def test_openapi_candidates_and_skips_are_concrete_and_classified() -> None:
    spec = _spec_ev(_openapi_doc())
    plan = plan_ssrf_candidates([spec], _scope())
    assert [(c.method, c.url, c.parameter, c.lead_kind) for c in plan.candidates] == [
        ('GET', 'https://app.example.test/v1/preview', 'next', 'open-redirect'),
        ('GET', 'https://app.example.test/v1/preview', 'page', 'ssrf'),
        ('GET', 'https://app.example.test/v1/preview', 'url', 'ssrf'),
    ]
    reasons = {(skip.parameter, skip.reason) for skip in plan.skipped}
    assert reasons == {
        ('callback', 'unsafe-method'),
        ('url', 'no-concrete-url'),
        ('url', 'required-query-unavailable'),
        ('webhook', 'unsupported-location'),
    }
    url_candidate = next(candidate for candidate in plan.candidates if candidate.parameter == 'url')
    assert 'openapi-format-uri' in url_candidate.observations


def test_openapi_operation_parameter_overrides_path_parameter_and_servers_are_distinct() -> None:
    doc = {
        'openapi': '3.1.0',
        'info': {'title': 'Fixture', 'version': '1.0'},
        'servers': [
            {'url': 'https://one.example.test/api'},
            {'url': 'https://two.example.test/api'},
        ],
        'paths': {
            '/preview': {
                'parameters': [{'name': 'url', 'in': 'query'}],
                'get': {
                    'parameters': [{'name': 'url', 'in': 'query', 'schema': {'type': 'string'}}],
                    'responses': {'200': {'description': 'ok'}},
                },
            }
        },
    }
    plan = plan_ssrf_candidates([_spec_ev(doc)], _scope('one.example.test', 'two.example.test'))
    assert [(candidate.url, candidate.parameter) for candidate in plan.candidates] == [
        ('https://one.example.test/api/preview', 'url'),
        ('https://two.example.test/api/preview', 'url'),
    ]
    assert plan.skipped == ()


def test_openapi_secret_fields_and_relative_server_without_origin_are_skipped() -> None:
    secret = 'fixture-secret-value'
    secret_doc = _openapi_doc()
    secret_doc['paths'] = {f'/{secret}/preview': secret_doc['paths']['/preview']}
    secret_plan = plan_ssrf_candidates([_spec_ev(secret_doc, secret_fields=['$.config.content'])], _scope())
    assert secret_plan.candidates == ()
    assert {skip.reason for skip in secret_plan.skipped} == {'captured-secret'}
    assert secret not in repr(secret_plan)

    relative_doc = _openapi_doc()
    relative_doc['servers'] = [{'url': '/v1'}]
    relative_plan = plan_ssrf_candidates([_spec_ev(relative_doc)], _scope())
    assert relative_plan.candidates == ()
    assert 'no-concrete-url' in {skip.reason for skip in relative_plan.skipped}


def test_openapi_referenced_uri_schema_and_malformed_server_are_conservative() -> None:
    doc = {
        'openapi': '3.1.0',
        'info': {'title': 'Fixture', 'version': '1.0'},
        'servers': [{'url': 'https://app.example.test'}],
        'components': {'schemas': {'Uri': {'type': 'string', 'format': 'uri'}}},
        'paths': {
            '/preview': {
                'get': {
                    'parameters': [{'name': 'page', 'in': 'query', 'schema': {'$ref': '#/components/schemas/Uri'}}],
                    'responses': {'200': {'description': 'ok'}},
                }
            }
        },
    }
    (candidate,) = plan_ssrf_candidates([_spec_ev(doc)], _scope()).candidates
    assert candidate.parameter == 'page'
    assert 'openapi-format-uri' in candidate.observations

    doc['servers'] = [{'url': 'https://['}]
    plan = plan_ssrf_candidates([_spec_ev(doc)], _scope())
    assert plan.candidates == ()
    assert {skip.reason for skip in plan.skipped} == {'no-concrete-url'}


def test_prepare_probe_canonicalizes_callback_and_controls_exactly_one_value() -> None:
    item = _http_ev(
        'https://app.example.test/preview?url=https%3A%2F%2Fold-one.test&x=1&blank=&x=2&url=https%3A%2F%2Fold-two.test'
    )
    (candidate,) = plan_ssrf_candidates([item], _scope()).candidates
    prepared = prepare_ssrf_probe(
        candidate,
        _scope(),
        callback_url='HTTPS://CANARY.EXAMPLE.TEST:443/hit/fresh-token?mode=http',
        callback_scope=_scope('canary.example.test'),
    )
    assert prepared.callback_url == 'https://canary.example.test/hit/fresh-token?mode=http'
    parts = urlsplit(prepared.url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    assert pairs[:3] == [('x', '1'), ('blank', ''), ('x', '2')]
    assert pairs[3:] == [('url', prepared.callback_url)]
    assert 'old-one.test' not in prepared.url
    assert 'old-two.test' not in prepared.url


def test_callback_refusal_happens_before_query_mutation(monkeypatch: pytest.MonkeyPatch) -> None:
    item = _http_ev('https://app.example.test/preview?url=https%3A%2F%2Fold.test')
    (candidate,) = plan_ssrf_candidates([item], _scope()).candidates

    def unexpected_mutation(*args: Any, **kwargs: Any) -> str:
        raise AssertionError('query mutation ran before callback authorization')

    monkeypatch.setattr('partex.checks.ssrf.replace_query_parameter', unexpected_mutation)
    with pytest.raises(ScopeViolation):
        prepare_ssrf_probe(
            candidate,
            _scope(),
            callback_url='https://unapproved.example.test/hit/token',
            callback_scope=_scope('canary.example.test'),
        )


def test_callback_policy_rejects_fragments_templates_and_open_redirect_preparation() -> None:
    item = _http_ev('https://app.example.test/preview?url=https%3A%2F%2Fold.test&next=%2Fhome')
    plan = plan_ssrf_candidates([item], _scope())
    ssrf_candidate = next(candidate for candidate in plan.candidates if candidate.lead_kind == 'ssrf')
    redirect_candidate = next(candidate for candidate in plan.candidates if candidate.lead_kind == 'open-redirect')
    for callback in (
        'https://canary.example.test/hit/token#fragment',
        'https://canary.example.test/hit/%7B%7Bcred%3ATOKEN%7D%7D',
        'https://canary.example.test/hit/%3Credacted%3E',
        'https://canary.example.test/hit/%257B%257Bcred%253ATOKEN%257D%257D',
        'https://canary.example.test/hit/token?x=1;y=2',
    ):
        with pytest.raises(ScopeViolation):
            prepare_ssrf_probe(
                ssrf_candidate, _scope(), callback_url=callback, callback_scope=_scope('canary.example.test')
            )
    with pytest.raises(ValueError, match='open-redirect'):
        prepare_ssrf_probe(
            redirect_candidate,
            _scope(),
            callback_url='https://canary.example.test/hit/token',
            callback_scope=_scope('canary.example.test'),
        )


@pytest.mark.parametrize(
    'query',
    [
        'url=old&' + '&'.join(f'x{index}=value' for index in range(101)),
        'url=%ZZ',
        'url=%FF',
        'x=1;url=old&url=selected',
    ],
)
def test_invalid_or_ambiguous_queries_are_visible_skips(query: str) -> None:
    item = _http_ev(f'https://app.example.test/preview?{query}')
    plan = plan_ssrf_candidates([item], _scope())
    assert plan.candidates == ()
    (skip,) = plan.skipped
    assert skip.reason == 'invalid-query'
    assert skip.url == '[invalid-query-url]'
    assert skip.parameter == '[unparsed]'


def test_prepare_reestablishes_safe_candidate_invariants() -> None:
    valid = UrlFetchCandidate(
        method='GET',
        url='https://app.example.test/preview',
        parameter='url',
        lead_kind='ssrf',
        evidence_ids=('ev_test',),
        observations=(),
    )
    invalid_candidates = [
        replace(valid, method='POST'),
        replace(valid, url='https://app.example.test/preview#fragment'),
        replace(valid, url='https://app.example.test/%7B%7Bcred%3APATH%7D%7D'),
        replace(valid, url='https://app.example.test/users/{id}'),
        replace(valid, url='https://['),
    ]
    for candidate in invalid_candidates:
        with pytest.raises(ScopeViolation):
            prepare_ssrf_probe(
                candidate,
                _scope(),
                callback_url='https://canary.example.test/hit/token',
                callback_scope=_scope('canary.example.test'),
            )


def test_identity_canonicalizes_scheme_host_and_default_port() -> None:
    uppercase = _http_ev('HTTPS://APP.EXAMPLE.TEST:443/v1/preview?url=https%3A%2F%2Fold.test')
    spec = _spec_ev(_openapi_doc())
    plan = plan_ssrf_candidates([uppercase, spec], _scope())
    merged = next(candidate for candidate in plan.candidates if candidate.parameter == 'url')
    assert merged.url == 'https://app.example.test/v1/preview'
    assert set(merged.evidence_ids) == {uppercase.id, spec.id}
    assert plan_ssrf_candidates([spec, uppercase], _scope()) == plan


def test_replace_query_parameter_handles_blank_duplicates_and_encoded_delimiters() -> None:
    replaced = replace_query_parameter(
        'https://app.example.test/preview?url=old&url=old-two&a=one%2Ctwo&blank=&a=three',
        'url',
        'https://canary.example.test/hit/token',
    )
    pairs = parse_qsl(urlsplit(replaced).query, keep_blank_values=True)
    assert pairs == [
        ('a', 'one,two'),
        ('blank', ''),
        ('a', 'three'),
        ('url', 'https://canary.example.test/hit/token'),
    ]


def test_ssrf_skill_loads_as_data_only_and_names_the_explicit_check() -> None:
    registry = build_registry(checks={})
    skill = registry.skills['ssrf']
    assert skill.checks == ('ssrf-lead',)
    assert skill.modes == ('passive', 'active')
    assert not any(diagnostic.level == 'error' and diagnostic.skill == 'ssrf' for diagnostic in registry.diagnostics)
    references = {path.name for path in (skill.directory / 'reference').glob('*.md')}
    assert references == {'guardrails.md', 'lead-discovery.md', 'probe-matrix.md', 'verification-criteria.md'}


# ── #365: tokenised SSRF lead probing and operator log confirmation ───────────


class _RecordingTargetHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        server = cast('_RecordingTargetServer', self.server)
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        server.requests.append({'path': parsed.path, 'query': query, 'raw_query': parsed.query})
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class _RecordingTargetServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(('127.0.0.1', 0), _RecordingTargetHandler)
        self.requests: list[dict[str, Any]] = []

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def base_url(self) -> str:
        return f'http://127.0.0.1:{self.port}'


@pytest.fixture
def recording_target() -> Iterator[_RecordingTargetServer]:
    server = _RecordingTargetServer()
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def _write_engagement(
    tmp_path: Path,
    target_url: str,
    *,
    callback_hosts: list[str] | None = None,
    callbacks: dict[str, str] | None = None,
    max_requests: int = 100,
    hosts: list[str] | None = None,
) -> Path:
    directory = tmp_path / 'engagement'
    directory.mkdir(exist_ok=True)
    scope: dict[str, Any] = {
        'hosts': hosts if hosts is not None else ['127.0.0.1'],
        'path_prefixes': ['/'],
        'ports': [urlparse(target_url).port],
        'max_rps': 64,
        'max_requests': max_requests,
    }
    if callback_hosts is not None:
        scope['callback_hosts'] = callback_hosts
    manifest: dict[str, Any] = {
        'schema_version': 1,
        'target': {'name': 'ssrf-lead-fixture', 'base_url': target_url},
        'scope': scope,
        'authorization': {'attestation': 'local loopback fixture', 'operator': 'test'},
        'suggested_checks': ['ssrf-lead'],
    }
    if callbacks is not None:
        manifest['callbacks'] = callbacks
    (directory / 'engagement.json').write_text(json.dumps(manifest))
    return directory


def _write_seed_bundle(tmp_path: Path, base_url: str, *paths: str) -> Path:
    bundle = tmp_path / 'seed'
    bundle.mkdir(exist_ok=True)
    records = {
        f'evidence/{index:04d}.json': {
            'kind': 'http_exchange',
            'http': {
                'request': {
                    'method': 'GET',
                    'url': f'{base_url}{path}?url=https%3A%2F%2Fold.example.test',
                    'headers': [],
                },
                'response': {'status_code': 200, 'headers': [], 'body': 'ok'},
            },
        }
        for index, path in enumerate(paths, start=1)
    }
    for name, record in records.items():
        (bundle / name).parent.mkdir(parents=True, exist_ok=True)
        (bundle / name).write_text(json.dumps(record))
    (bundle / 'bundle.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'ssrf-lead-fixture', 'base_url': base_url},
                'evidence_files': list(records),
            }
        )
    )
    return bundle


def _lead_records(evidence: list[Any]) -> list[tuple[ConfigEvidence, dict[str, Any]]]:
    rows: list[tuple[ConfigEvidence, dict[str, Any]]] = []
    for item in evidence:
        if isinstance(item, ConfigEvidence) and item.config.format == 'ssrf-lead':
            rows.append((item, json.loads(item.config.content)))
    return rows


def _base_manifest(target_url: str = 'https://app.example.test') -> dict[str, Any]:
    return {
        'schema_version': 1,
        'target': {'name': 'demo', 'base_url': target_url},
        'scope': {'hosts': ['app.example.test'], 'path_prefixes': ['/'], 'ports': [443]},
        'authorization': {'attestation': 'authorized test', 'operator': 'tester'},
    }


@pytest.mark.parametrize('bad_var', ['HOME', 'AWS_SECRET_ACCESS_KEY', 'https://canary.example.test/cb', 'partex_cb'])
def test_validate_engagement_rejects_non_partex_callback_env_vars(bad_var: str) -> None:
    manifest = _base_manifest()
    manifest['callbacks'] = {'base_url': bad_var}
    with pytest.raises(ValidationFailed) as exc_info:
        validate_engagement(manifest)
    assert exc_info.value.rule_code == 'credential-invalid'


def test_callback_env_vars_stay_outside_credential_store() -> None:
    manifest = _base_manifest()
    manifest['credentials'] = {'api': 'PARTEX_API_TOKEN'}
    manifest['callbacks'] = {'base_url': 'PARTEX_CALLBACK_BASE_URL'}
    engagement = validate_engagement(manifest)
    store = CredentialStore.from_engagement(
        engagement,
        env={
            'PARTEX_API_TOKEN': 'secret-token-value',
            'PARTEX_CALLBACK_BASE_URL': 'https://canary.example.test/cb',
        },
    )
    assert store.names() == ('PARTEX_API_TOKEN',)
    assert 'https://canary.example.test/cb' not in store.secrets()


def test_validate_canary_base_url_preserves_remote_scheme_host_and_path() -> None:
    scope = Scope(hosts=['app.example.test'], callback_hosts=['canary.example.test'])
    canonical, cb_scope = validate_canary_base_url('HTTPS://CANARY.EXAMPLE.TEST:443/cb/v1/', scope)
    assert canonical == 'https://canary.example.test/cb/v1'
    assert cb_scope.hosts == ['canary.example.test']
    assert cb_scope.ports == [443]
    for bad in (
        'https://other.example.test/cb',
        'https://canary.example.test/cb?x=1',
        'https://canary.example.test/cb#frag',
        'https://user:pass@canary.example.test/cb',
        'https://[',
        'https://canary.example.test:notaport/cb',
    ):
        with pytest.raises(ScopeViolation):
            validate_canary_base_url(bad, scope)


async def test_ssrf_lead_probes_without_listener_or_callback_config(
    recording_target: _RecordingTargetServer,
    tmp_store: RunStore,
    tmp_path: Path,
) -> None:
    engagement = _write_engagement(tmp_path, recording_target.base_url)
    bundle = _write_seed_bundle(tmp_path, recording_target.base_url, '/preview')
    result = await run_test(engagement, tmp_store, ['ssrf-lead'], authorized=True, seed_bundle=bundle)
    assert result.state == 'checks_complete', result.error
    assert result.findings == ()
    assert len(recording_target.requests) == 2 + len(DEFAULT_PAYLOAD_SHAPES)  # baseline + seed + 3 shapes
    probe_requests = [r for r in recording_target.requests if r['path'] == '/preview' and 'ptx_ssrf_' in r['raw_query']]
    assert len(probe_requests) == len(DEFAULT_PAYLOAD_SHAPES)

    leads = _lead_records(await tmp_store.evidence(result.run_id))
    assert len(leads) == len(DEFAULT_PAYLOAD_SHAPES)
    tokens = [payload['token'] for _, payload in leads]
    assert len(set(tokens)) == len(DEFAULT_PAYLOAD_SHAPES)
    assert all(token.startswith('ptx_ssrf_') for token in tokens)
    assert {payload['payload_shape'] for _, payload in leads} == {s.name for s in DEFAULT_PAYLOAD_SHAPES}
    for req, (_, payload) in zip(probe_requests, leads, strict=True):
        assert req['query']['url'] == [payload['payload_url']]

    lead_coverage = [c for c in result.coverage if c.risk_area == 'ssrf-lead']
    assert len(lead_coverage) == len(DEFAULT_PAYLOAD_SHAPES)
    assert all(c.outcome == 'needs_follow_up' for c in lead_coverage)
    assert all('confirm-ssrf' in c.reason for c in lead_coverage)


async def test_ssrf_lead_includes_remote_operator_canary_without_dialing_it(
    recording_target: _RecordingTargetServer,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv('PARTEX_TEST_CANARY_URL', 'https://canary.example.test/hooks/')
    engagement = _write_engagement(
        tmp_path,
        recording_target.base_url,
        callback_hosts=['canary.example.test'],
        callbacks={'base_url': 'PARTEX_TEST_CANARY_URL'},
    )
    bundle = _write_seed_bundle(tmp_path, recording_target.base_url, '/preview')
    result = await run_test(engagement, tmp_store, ['ssrf-lead'], authorized=True, seed_bundle=bundle)
    assert result.state == 'checks_complete', result.error
    assert result.findings == ()

    leads = _lead_records(await tmp_store.evidence(result.run_id))
    assert len(leads) == 4  # operator canary + 3 default shapes
    canary_payload = next(p for _, p in leads if p['payload_shape'] == 'operator-canary')
    assert canary_payload['payload_url'] == f'https://canary.example.test/hooks/partex-ssrf/{canary_payload["token"]}'


async def test_ssrf_lead_refuses_bad_or_missing_canary_before_any_request(
    recording_target: _RecordingTargetServer,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv('PARTEX_TEST_CANARY_URL', raising=False)
    missing_env = _write_engagement(
        tmp_path,
        recording_target.base_url,
        callback_hosts=['canary.example.test'],
        callbacks={'base_url': 'PARTEX_TEST_CANARY_URL'},
    )
    result = await run_test(missing_env, tmp_store, ['ssrf-lead'], authorized=True)
    assert result.state == 'invalid'
    assert result.rule_code == 'credential-missing'
    assert result.requests_spent == 0
    assert recording_target.requests == []

    monkeypatch.setenv('PARTEX_TEST_CANARY_URL', 'https://unauthorized.example.test/hooks')
    bad_host = _write_engagement(
        tmp_path,
        recording_target.base_url,
        callback_hosts=['canary.example.test'],
        callbacks={'base_url': 'PARTEX_TEST_CANARY_URL'},
    )
    result = await run_test(bad_host, tmp_store, ['ssrf-lead'], authorized=True)
    assert result.state == 'invalid'
    assert result.rule_code == 'scope-invalid'
    assert result.requests_spent == 0
    assert recording_target.requests == []


async def test_ssrf_lead_skips_secrets_and_open_redirect_without_sending(
    recording_target: _RecordingTargetServer,
) -> None:
    secret = 'fixture-secret-value'
    secret_ev = HttpEvidence(
        id='placeholder',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(
                method='GET',
                url=f'{recording_target.base_url}/preview?url=https://a.test&api_key={secret}',
                headers=[],
            ),
            response=HttpResponse(status_code=200, headers=[], body='ok'),
        ),
        secret_fields=['$.http.request.url'],
    )
    secret_ev = secret_ev.model_copy(update={'id': evidence_id(secret_ev)})
    redirect_ev = _http_ev(f'{recording_target.base_url}/go?next=%2Fhome')
    scope = Scope(hosts=['127.0.0.1'], path_prefixes=['/'], ports=[recording_target.port], max_rps=64)
    check = SsrfLeadCheck()
    stored: list[Any] = []

    class _NeverClient:
        async def request(
            self, method: str, url: str, *, headers: object = None, body: str | None = None
        ) -> HttpEvidence:
            raise AssertionError('skipped candidates must never be sent')

    async def on_evidence(item: Any) -> None:
        stored.append(item)

    drafts = await check.probe(
        [secret_ev, redirect_ev], _NeverClient(), scope=scope, canary_base_url=None, on_evidence=on_evidence
    )
    assert drafts == []
    assert stored == []
    rows = check.coverage([secret_ev, redirect_ev])
    assert len(rows) == 1
    assert rows[0].outcome == 'needs_follow_up'
    assert rows[0].reason.startswith('captured-secret')
    assert secret not in repr(rows)


async def test_budget_exhaustion_preserves_prior_leads_and_records_remaining_coverage(
    recording_target: _RecordingTargetServer,
    tmp_store: RunStore,
    tmp_path: Path,
) -> None:
    # Baseline GET (1) + seed GET (1) + 2 lead probes (2) = 4; third shape exhausts budget.
    engagement = _write_engagement(tmp_path, recording_target.base_url, max_requests=4)
    bundle = _write_seed_bundle(tmp_path, recording_target.base_url, '/preview')
    result = await run_test(engagement, tmp_store, ['ssrf-lead'], authorized=True, seed_bundle=bundle)
    assert result.state == 'checks_complete', result.error
    assert result.budget_exhausted is True
    assert result.findings == ()

    leads = _lead_records(await tmp_store.evidence(result.run_id))
    assert len(leads) == 2

    rows = [c for c in result.coverage if c.risk_area == 'ssrf-lead']
    assert len(rows) == len(DEFAULT_PAYLOAD_SHAPES)
    assert all(c.outcome == 'needs_follow_up' for c in rows)
    assert len([c for c in rows if 'confirm-ssrf' in c.reason]) == 2
    assert len([c for c in rows if 'budget exhausted' in c.reason]) == 1


async def test_transport_error_and_probe_limit_record_inconclusive_coverage(
    recording_target: _RecordingTargetServer,
) -> None:
    scope = Scope(hosts=['127.0.0.1'], path_prefixes=['/'], ports=[recording_target.port], max_rps=64)
    ev = _http_ev(f'{recording_target.base_url}/preview?url=https%3A%2F%2Fa.test')
    stored: list[Any] = []
    calls = 0

    class _FlakyClient:
        async def request(
            self, method: str, url: str, *, headers: object = None, body: str | None = None
        ) -> HttpEvidence:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise PartexError('simulated timeout', rule_code='transport')
            return ev

    async def on_evidence(item: Any) -> None:
        stored.append(item)

    check = SsrfLeadCheck(max_probes=2)
    drafts = await check.probe([ev], _FlakyClient(), scope=scope, on_evidence=on_evidence)
    assert drafts == []
    assert calls == 2
    assert len(stored) == 1
    rows = check.coverage([ev])
    assert len(rows) == len(DEFAULT_PAYLOAD_SHAPES)
    assert 'transport error' in rows[0].reason
    assert 'confirm-ssrf' in rows[1].reason
    assert rows[2].reason == 'probe-limit-reached'


async def test_confirm_ssrf_cli_round_trip_exports_and_agent_tools(
    recording_target: _RecordingTargetServer,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / 'partex.db'
    engagement = _write_engagement(tmp_path, recording_target.base_url)
    bundle = _write_seed_bundle(tmp_path, recording_target.base_url, '/preview')
    async with await RunStore.open(db_path) as store:
        result = await run_test(engagement, store, ['ssrf-lead'], authorized=True, seed_bundle=bundle)
        assert result.state == 'checks_complete', result.error
        leads = _lead_records(await store.evidence(result.run_id))
        assert len(leads) == len(DEFAULT_PAYLOAD_SHAPES)
        lead_ev, payload = leads[0]
        token = payload['token']

        # Missing DB fails without creating one.
        assert cli_main(['confirm-ssrf', token, '--evidence', 'hit', '--db', str(tmp_path / 'missing.db')]) == 1
        assert not (tmp_path / 'missing.db').exists()

        # Unknown token fails cleanly.
        with pytest.raises(PartexError) as exc_info:
            await confirm_ssrf_lead(store, 'ptx_ssrf_nonexistent', 'backend hit')
        assert exc_info.value.rule_code == 'ssrf-lead-not-found'

    # Confirm via CLI with a real log file (run off the event loop since cli_main calls anyio.run).
    log_file = tmp_path / 'backend.log'
    log_file.write_text(f'2026-12-23T12:00:00Z outbound GET {payload["payload_url"]}\n', encoding='utf-8')
    exit_code = await anyio.to_thread.run_sync(
        cli_main, ['confirm-ssrf', token, '--evidence', str(log_file), '--db', str(db_path), '--json']
    )
    assert exit_code == 0
    confirmed_json = json.loads(capsys.readouterr().out)
    assert confirmed_json['already_confirmed'] is False
    assert confirmed_json['token'] == token

    # Repeat confirmation is idempotent: the log line the finding already cites stays its evidence.
    exit_code = await anyio.to_thread.run_sync(
        cli_main,
        [
            'confirm-ssrf',
            token,
            '--evidence',
            f'2026-12-23T12:05:00Z outbound GET {token}',
            '--db',
            str(db_path),
            '--json',
        ],
    )
    assert exit_code == 0
    repeat_json = json.loads(capsys.readouterr().out)
    assert repeat_json['already_confirmed'] is True
    assert repeat_json['finding_id'] == confirmed_json['finding_id']
    assert repeat_json['log_evidence_id'] == confirmed_json['log_evidence_id']

    # A log line without the token confirms nothing, and nothing is stored for it.
    other_token = leads[1][1]['token']
    async with await RunStore.open(db_path) as store:
        evidence_before = await store.evidence(result.run_id)
        for rejected_token, rejected_log in (
            (token, 'backend hit an unrelated url'),
            (other_token, f'2026-12-23T12:06:00Z outbound GET {token}'),
        ):
            with pytest.raises(ValidationFailed) as exc_info:
                await confirm_ssrf_lead(store, rejected_token, rejected_log, run_id=result.run_id)
            assert exc_info.value.rule_code == 'ssrf-log-token-missing'
        # The repeat stored no second log line, and the rejected lines stored no evidence or finding.
        assert await store.evidence(result.run_id) == evidence_before
        assert [f.check_id for f in await store.findings(result.run_id)] == ['ssrf-lead']

    # Verify finding, coverage, bundle round-trip, markdown report, and agent tool summary.
    async with await RunStore.open(db_path) as store:
        finding = await store.get_finding(result.run_id, confirmed_json['finding_id'])
        assert finding is not None
        assert finding.check_id == 'ssrf-lead'
        assert {payload['outer_evidence_id'], lead_ev.id, confirmed_json['log_evidence_id']} <= set(
            finding.evidence_ids
        )
        assert 'does not by itself establish response contents' in finding.description

        cov = await store.coverage(result.run_id)
        confirmed_cov = [c for c in cov if c.outcome == 'reported' and c.risk_area == 'ssrf-lead']
        assert len(confirmed_cov) == 1

        exported = tmp_path / 'exported-bundle'
        await export_bundle(store, result.run_id, exported)
        reloaded = load_bundle(exported)
        reloaded_formats = {item.config.format for item in reloaded.evidence if isinstance(item, ConfigEvidence)}
        assert {'ssrf-lead', 'ssrf-log'} <= reloaded_formats

        export_payload = await export_run_data(store, result.run_id)
        markdown = render_markdown_report(export_payload, result.run_id)
        assert 'Operator-confirmed server-side request (SSRF)' in markdown

        for item in await store.evidence(result.run_id):
            summary = _evidence_summary(item)
            assert summary['id'] == item.id

        assert SsrfLeadCheck().verify_recipe(finding, []) is None


async def test_live_session_runs_ssrf_lead(
    recording_target: _RecordingTargetServer,
    tmp_store: RunStore,
    tmp_path: Path,
) -> None:
    engagement = _write_engagement(tmp_path, recording_target.base_url)
    async with live_session(engagement, tmp_store, authorized=True, checks=()) as session:
        await session.request('GET', f'{recording_target.base_url}/preview?url=https%3A%2F%2Fold.example.test')
        findings = await session.run_check('ssrf-lead')
        assert findings == []
        leads = _lead_records(session.captured)
        assert len(leads) == len(DEFAULT_PAYLOAD_SHAPES)


async def test_confirm_ssrf_rejects_empty_or_oversized_log_evidence(
    tmp_store: RunStore,
    tmp_path: Path,
) -> None:
    empty_file = tmp_path / 'empty.log'
    empty_file.write_text('   \n', encoding='utf-8')
    oversize_file = tmp_path / 'big.log'
    oversize_file.write_bytes(b'x' * (MAX_CONTENT_BYTES + 1))
    for bad in ('   ', str(empty_file), str(oversize_file), str(tmp_path)):
        with pytest.raises(ValidationFailed) as exc_info:
            await confirm_ssrf_lead(tmp_store, 'ptx_ssrf_any', bad)
        assert exc_info.value.rule_code == 'evidence-invalid'
