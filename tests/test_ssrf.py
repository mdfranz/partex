"""Pure SSRF lead planning and authorization preflight (issue #196)."""

import json
from dataclasses import replace
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import pytest

from partex.checks.ssrf import (
    UrlFetchCandidate,
    classify_url_lead,
    plan_ssrf_candidates,
    prepare_ssrf_probe,
    replace_query_parameter,
)
from partex.errors import ScopeViolation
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
from partex.registry import build_registry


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


def test_ssrf_skill_loads_as_data_only_with_no_registered_check() -> None:
    registry = build_registry(checks={})
    skill = registry.skills['ssrf']
    assert skill.checks == ()
    assert skill.modes == ('passive', 'active')
    assert not any(diagnostic.level == 'error' and diagnostic.skill == 'ssrf' for diagnostic in registry.diagnostics)
    references = {path.name for path in (skill.directory / 'reference').glob('*.md')}
    assert references == {'guardrails.md', 'lead-discovery.md', 'probe-matrix.md', 'verification-criteria.md'}
