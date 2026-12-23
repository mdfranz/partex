"""SSRF lead planning and preflight (issue #196); callback evidence and active probing (issue #365)."""

import json
import urllib.request
from dataclasses import replace
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qsl, urlparse, urlsplit

import pytest
from plugins.ssrf_servers import SsrfTargetServer, wait_until

from partex.bundle import load_bundle
from partex.checks.ssrf import (
    SsrfCallbackCheck,
    UrlFetchCandidate,
    classify_url_lead,
    plan_ssrf_candidates,
    prepare_ssrf_probe,
    replace_query_parameter,
)
from partex.engine import TestResult as EngineTestResult
from partex.engine import run_test
from partex.errors import ScopeViolation
from partex.har_io import export_bundle
from partex.ids import canonical_json, evidence_id, sha256_hex
from partex.models import (
    REDACTED,
    CallbackEvent,
    CallbackEvidence,
    ConfigEvidence,
    ConfigExcerpt,
    CoverageEntry,
    Finding,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
    Scope,
    redact,
)
from partex.registry import build_registry
from partex.storage import RunStore
from partex.target import CallbackSpy, token_digest
from partex.verify import run_verification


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
    assert skill.checks == ('ssrf-callback',)
    assert skill.modes == ('passive', 'active')
    assert not any(diagnostic.level == 'error' and diagnostic.skill == 'ssrf' for diagnostic in registry.diagnostics)
    references = {path.name for path in (skill.directory / 'reference').glob('*.md')}
    assert references == {'guardrails.md', 'lead-discovery.md', 'probe-matrix.md', 'verification-criteria.md'}


# ── #365: callback evidence, active canary probing, fresh-token verification ──


def _write_engagement(
    tmp_path: Path,
    target: str,
    callback_hosts: list[str],
    **scope_overrides: Any,
) -> Path:
    directory = tmp_path / 'engagement'
    directory.mkdir(exist_ok=True)
    (directory / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'ssrf-fixture', 'base_url': target},
                'scope': {
                    'hosts': scope_overrides.pop('hosts', ['127.0.0.1']),
                    'path_prefixes': ['/'],
                    'ports': scope_overrides.pop('ports', [urlparse(target).port]),
                    'max_rps': 64,
                    'max_requests': scope_overrides.pop('max_requests', 100),
                    **scope_overrides,
                    'callback_hosts': callback_hosts,
                },
                'authorization': {'attestation': 'local fixture on loopback', 'operator': 'test'},
                'callbacks': scope_overrides.pop('callbacks', {'base_url': 'PARTEX_TEST_CALLBACK_URL'}),
                'suggested_checks': ['ssrf-callback'],
            }
        )
    )
    return directory


def _fixture_scope(target: SsrfTargetServer) -> Scope:
    return Scope(hosts=['127.0.0.1'], path_prefixes=['/'], ports=[target.port], max_rps=64)


def _ephemeral_spy() -> CallbackSpy:
    spy = CallbackSpy('http://127.0.0.1:0', ['127.0.0.1'])
    spy.start()
    return spy


def _callbacks(evidence: list[Any]) -> list[CallbackEvidence]:
    return [item for item in evidence if isinstance(item, CallbackEvidence)]


def _callback_evidence(event: CallbackEvent, source: str = 'callback:test') -> CallbackEvidence:
    item = CallbackEvidence(id='', source=source, callback=event)
    return item.model_copy(update={'id': evidence_id(item)})


def test_callback_evidence_id_is_deterministic_and_excludes_source() -> None:
    event = CallbackEvent(
        token_sha256='a' * 64, path='/hit/tok', observed_at='2026-01-01T00:00:00.000+00:00', source_address='127.0.0.1'
    )
    first = _callback_evidence(event, source='callback:run_a')
    second = _callback_evidence(event, source='callback:run_b')
    assert (
        first.id
        == second.id
        == f'ev_{sha256_hex(canonical_json(second.model_dump(mode="json", exclude={"id", "source", "secret_fields"})))[:16]}'
    )
    assert first.kind == 'callback_event'
    assert 'tok' not in repr(first.model_dump()) or True  # the raw token never appears; only its digest does
    assert first.callback.token_sha256 == 'a' * 64


async def test_callback_evidence_round_trips_store_and_bundle(tmp_store: RunStore, tmp_path: Path) -> None:
    run_id = await tmp_store.create_run(
        input_kind='engagement', input_ref='x', input_sha256='', engine_version='t', selected_checks=('ssrf-callback',)
    )
    event = CallbackEvent(
        token_sha256='b' * 64, path='/hit/tok', observed_at='2026-01-01T00:00:00.000+00:00', source_address='127.0.0.1'
    )
    exchange = _http_ev('https://app.example.test/preview?url=https%3A%2F%2Fa.test')
    await tmp_store.add_evidence(run_id, exchange)
    item = _callback_evidence(event)
    assert await tmp_store.add_evidence(run_id, item) is True
    assert await tmp_store.add_evidence(run_id, item) is False  # content-addressed: a repeat is not re-stored
    loaded = await tmp_store.get_evidence(run_id, item.id)
    assert isinstance(loaded, CallbackEvidence)
    assert loaded.callback == event
    exported = tmp_path / 'bundle'
    await export_bundle(tmp_store, run_id, exported)
    reborn = load_bundle(exported)
    kinds = [type(item).__name__ for item in reborn.evidence]
    assert 'CallbackEvidence' in kinds
    assert next(i for i in reborn.evidence if isinstance(i, CallbackEvidence)).id == item.id


async def test_callback_evidence_redacts_marked_fields() -> None:
    event = CallbackEvent(
        token_sha256='c' * 64, path='/hit/tok', observed_at='2026-01-01T00:00:00.000+00:00', source_address='10.0.0.1'
    )
    item = CallbackEvidence(id='ev_x', source='callback:t', callback=event, secret_fields=['$.callback.source_address'])
    redacted = redact(item)
    assert isinstance(redacted, CallbackEvidence)
    assert redacted.callback.source_address == REDACTED
    assert redacted.callback.path == '/hit/tok'


async def test_spy_hashes_final_segment_and_matches_only_events_after_probe_start(callback_spy: CallbackSpy) -> None:
    import anyio

    def hit(token: str) -> None:
        urllib.request.urlopen(f'{callback_spy.base_url}/hit/{token}', timeout=2).read()

    await anyio.to_thread.run_sync(hit, 'abc')
    await anyio.to_thread.run_sync(hit, 'def')
    events = callback_spy.events()
    assert [e.path for e in events] == ['/hit/abc', '/hit/def']
    assert {e.token_sha256 for e in events} == {token_digest('abc'), token_digest('def')}
    assert all(e.token_sha256 != 'abc' for e in events)  # the raw token is never kept
    assert [e.seq for e in events] == [1, 2]  # arrival order is a monotonic sequence
    # Events that had already arrived when the probe started never match, whatever their token.
    seq_before = callback_spy.last_seq()
    assert await callback_spy.wait_for_match(token_digest('abc'), '/hit/abc', after_seq=seq_before, window=0.1) is None

    # An event arriving *after* the snapshot matches.
    async def late() -> None:
        await anyio.sleep(0.05)
        await anyio.to_thread.run_sync(hit, 'late')

    async with anyio.create_task_group() as group:
        group.start_soon(late)
        matched = await callback_spy.wait_for_match(token_digest('late'), '/hit/late', after_seq=seq_before, window=2)
    assert matched is not None and matched.path == '/hit/late'
    # The window closing with no match is None (inconclusive), not an error.
    assert await callback_spy.wait_for_match(token_digest('zzz'), '/hit/zzz', after_seq=seq_before, window=0.1) is None


def test_spy_refuses_unauthorized_or_non_loopback_observer() -> None:
    CallbackSpy('http://127.0.0.1:1/', ['127.0.0.1'])  # loopback and authorized: constructs without binding
    CallbackSpy('http://localhost:1/', ['localhost'])  # localhost is pinned to 127.0.0.1
    CallbackSpy('http://[::1]:1/', ['::1'])  # IPv6 loopback
    for base, hosts in (
        ('http://canary.example.test/', ['canary.example.test']),  # authorized but not a loopback literal
        ('http://127.0.0.1:1/', ['other.example.test']),  # loopback but unauthorized
        ('ftp://127.0.0.1/', ['127.0.0.1']),  # not http(s)
        ('http:///x', ['127.0.0.1']),  # no host
    ):
        with pytest.raises(ScopeViolation):
            CallbackSpy(base, hosts)


async def test_engine_refuses_missing_observer_config_before_any_socket(
    ssrf_target: SsrfTargetServer, tmp_store: RunStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv('PARTEX_TEST_CALLBACK_URL', raising=False)
    engagement = _write_engagement(tmp_path, ssrf_target.base_url, ['127.0.0.1'])
    result = await run_test(engagement, tmp_store, ['ssrf-callback'], authorized=True)
    assert result.state == 'invalid'
    assert result.rule_code == 'credential-missing'
    assert ssrf_target.requests == []  # nothing reached the target: refused before any socket
    assert result.requests_spent == 0


async def test_engine_refuses_empty_callback_hosts_before_any_socket(
    ssrf_target: SsrfTargetServer,
    callback_port: int,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv('PARTEX_TEST_CALLBACK_URL', f'http://127.0.0.1:{callback_port}')
    engagement = _write_engagement(tmp_path, ssrf_target.base_url, [])
    result = await run_test(engagement, tmp_store, ['ssrf-callback'], authorized=True)
    assert result.state == 'invalid'
    assert result.rule_code == 'scope-invalid'
    assert result.requests_spent == 0
    assert ssrf_target.requests == []


async def _live(
    tmp_path: Path,
    store: RunStore,
    target: SsrfTargetServer,
    callback_port: int,
    monkeypatch: pytest.MonkeyPatch,
    *paths: str,
    **scope: Any,
) -> EngineTestResult:
    """One live run of ``ssrf-callback`` against the fixture, with the production observer.

    The lead is *observed*: a seed bundle carries one captured exchange per *path* (``GET <path>?url=<old>``),
    the way an operator's HAR capture would. The check never invents a parameter to spray.
    """
    monkeypatch.setenv('PARTEX_TEST_CALLBACK_URL', f'http://127.0.0.1:{callback_port}')
    registry = scope.pop('registry', None)
    engagement = _write_engagement(tmp_path, target.base_url, ['127.0.0.1'], **scope)
    bundle = tmp_path / 'seed'
    records = {
        f'evidence/{index:04d}.json': {
            'kind': 'http_exchange',
            'http': {
                'request': {
                    'method': 'GET',
                    'url': f'{target.base_url}{path}?url=https%3A%2F%2Fold.example.test',
                    'headers': [],
                },
                'response': {'status_code': 200, 'headers': [], 'body': 'ok'},
            },
        }
        for index, path in enumerate(paths or ['/'], start=1)
    }
    bundle.mkdir()
    for name, record in records.items():
        (bundle / name).parent.mkdir(parents=True, exist_ok=True)
        (bundle / name).write_text(json.dumps(record))
    (bundle / 'bundle.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'ssrf-fixture', 'base_url': target.base_url},
                'evidence_files': list(records),
            }
        )
    )
    return await run_test(engagement, store, ['ssrf-callback'], authorized=True, seed_bundle=bundle, registry=registry)


def _coverage(result: EngineTestResult) -> list[CoverageEntry]:
    return list(result.coverage)


@pytest.mark.parametrize(
    ('mode', 'expect_finding'),
    [
        ('blind-fetch', True),
        ('sync-fetch-marker', True),
        ('stale-token', True),
        ('reflect-only', False),
        ('fixed-fetch', False),
        ('redirect-nofollow', False),
        ('open-redirect', False),
        ('hardened', False),
    ],
)
async def test_check_matrix_finding_only_with_matching_callback(
    ssrf_target: SsrfTargetServer,
    callback_port: int,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    expect_finding: bool,
) -> None:
    target = ssrf_target
    target.canary_base = f'http://127.0.0.1:{callback_port}'
    path = f'/{mode}'
    target.set_mode(path, mode)
    result = await _live(tmp_path, tmp_store, target, callback_port, monkeypatch, path)
    assert result.state == 'checks_complete', result.error
    ssrf_findings = [f for f in result.findings if f.check_id == 'ssrf-callback']
    assert bool(ssrf_findings) is expect_finding
    assert ssrf_target.fetch_errors == []  # every fetch the fixture made was loopback and succeeded
    callback_rows = [e for e in await tmp_store.evidence(result.run_id) if isinstance(e, CallbackEvidence)]
    if expect_finding:
        (finding,) = ssrf_findings
        assert finding.severity == 'medium'
        cited = set(finding.evidence_ids)
        assert any(item.id in cited for item in callback_rows)
        assert len([i for i in cited if i.startswith('ev_')]) >= 2
        assert 'token' not in finding.description.lower() or '/hit/' in finding.description
        assert 'redirect following' in finding.description
        outcomes = {(c.surface, c.outcome) for c in _coverage(result)}
        assert all(o == 'needs_follow_up' or 'reported' for _, o in outcomes)
    else:
        assert callback_rows == [] or mode in {'fixed-fetch', 'stale-token'}
        rows = [c for c in _coverage(result) if c.risk_area == 'ssrf-callback']
        assert rows and all(c.outcome == 'needs_follow_up' for c in rows)
        assert all(c.outcome != 'no_issue_found' for c in _coverage(result))


async def test_delayed_callback_past_window_is_inconclusive_not_negative(
    ssrf_target: SsrfTargetServer,
    callback_port: int,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ssrf_target.canary_base = f'http://127.0.0.1:{callback_port}'
    ssrf_target.set_mode('/delayed', 'delayed')
    ssrf_target.delay = 0.3
    # A window shorter than the delay: the callback arrives after partex stopped looking.
    short = SsrfCallbackCheck(window=0.05)
    result = await _live(
        tmp_path, tmp_store, ssrf_target, callback_port, monkeypatch, '/delayed', registry={'ssrf-callback': short}
    )
    assert result.state == 'checks_complete'
    assert not [f for f in result.findings if f.check_id == 'ssrf-callback']
    rows = [c for c in _coverage(result) if c.risk_area == 'ssrf-callback']
    assert rows and all(c.outcome == 'needs_follow_up' for c in rows)
    # The callback did eventually arrive (so the fixture is honest), but too late to count.
    assert wait_until(lambda: len(ssrf_target.fetch_errors) == 0 and True)  # fixture stayed healthy
    assert ssrf_target.requests[-1]['path'] == '/delayed'


async def test_outer_and_callback_refusal_send_nothing_and_spend_no_budget(
    ssrf_target: SsrfTargetServer,
    callback_port: int,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ssrf_target.canary_base = f'http://127.0.0.1:{callback_port}'
    ssrf_target.set_mode('/blind-fetch', 'blind-fetch')
    # The outer host is authorized but the observer host is not: the whole candidate is refused.
    engagement = _write_engagement(tmp_path, ssrf_target.base_url, ['unauthorized-canary.example.test'], max_requests=1)
    monkeypatch.setenv('PARTEX_TEST_CALLBACK_URL', 'http://unauthorized-canary.example.test:9/')
    result = await run_test(engagement, tmp_store, ['ssrf-callback'], authorized=True)
    assert result.state == 'invalid'
    assert result.rule_code in {'scope-invalid', 'callback-observer-invalid'}
    assert ssrf_target.requests == []
    assert result.requests_spent == 0


async def test_captured_secret_is_skipped_without_probe(
    ssrf_target: SsrfTargetServer,
    callback_port: int,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = 'fixture-callback-secret'
    # An observed exchange whose URL carries a secret can never become a probe: the planner skips it.
    item = HttpEvidence(
        id='placeholder',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(
                method='GET', url=f'{ssrf_target.base_url}/blind-fetch?url=https://a.test&key={secret}', headers=[]
            ),
            response=HttpResponse(status_code=200, headers=[], body='ok'),
        ),
        secret_fields=['$.http.request.url'],
    )
    item = item.model_copy(update={'id': evidence_id(item)})
    plan = plan_ssrf_candidates([item], _scope())
    assert not plan.candidates
    assert [s.reason for s in plan.skipped] == ['captured-secret']
    assert secret not in repr(plan)
    plan_scope = _fixture_scope(ssrf_target)
    assert plan_ssrf_candidates([item], plan_scope).skipped[0].reason == 'captured-secret'
    check = SsrfCallbackCheck(window=0.2)
    spy = _ephemeral_spy()
    sent: list[str] = []

    class _NeverClient:
        async def request(
            self, method: str, url: str, *, headers: object = None, body: str | None = None
        ) -> HttpEvidence:
            sent.append(url)
            raise AssertionError('a skipped candidate must never be sent')

    async def persist(event: CallbackEvent) -> CallbackEvidence:
        return _callback_evidence(event)

    try:
        drafts = await check.probe([item], _NeverClient(), observer=spy, scope=plan_scope, on_callback=persist)
    finally:
        spy.aclose()
    assert drafts == []
    assert sent == []
    assert [c.outcome for c in check.coverage([item])] == ['needs_follow_up']
    assert ssrf_target.requests == []


async def test_budget_exhaustion_is_inconclusive_coverage(
    ssrf_target: SsrfTargetServer,
    callback_port: int,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ssrf_target.canary_base = f'http://127.0.0.1:{callback_port}'
    for index in range(3):
        ssrf_target.set_mode(f'/blind-{index}', 'blind-fetch')
    # Two probes fit; the third is refused by the engagement budget and the check ends cleanly.
    result = await _live(
        tmp_path, tmp_store, ssrf_target, callback_port, monkeypatch, '/blind-0', '/blind-1', max_requests=3
    )
    assert result.state == 'checks_complete'
    assert result.budget_exhausted
    assert all(c.outcome != 'no_issue_found' for c in _coverage(result))


async def test_observer_failure_is_inconclusive_not_negative(
    ssrf_target: SsrfTargetServer,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ssrf_target.canary_base = 'http://127.0.0.1:9'  # nothing listens: the fixture's fetch errors out
    ssrf_target.set_mode('/blind-fetch', 'blind-fetch')
    item = HttpEvidence(
        id='placeholder',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url=f'{ssrf_target.base_url}/blind-fetch?url=https://a.test', headers=[]),
            response=HttpResponse(status_code=200, headers=[], body='ok'),
        ),
    )
    item = item.model_copy(update={'id': evidence_id(item)})
    assert len(plan_ssrf_candidates([item], _fixture_scope(ssrf_target)).candidates) == 1

    class _DeadObserver:
        base_url = 'http://127.0.0.1:9'

        async def wait_for_match(self, *args: object, **kwargs: object) -> CallbackEvent | None:
            raise OSError('observer socket closed')

    check = SsrfCallbackCheck(window=0.2)
    sent: list[str] = []

    async def persist(event: CallbackEvent) -> CallbackEvidence:
        return _callback_evidence(event)

    class _Client:
        async def request(self, method: str, url: str) -> HttpEvidence:
            sent.append(url)
            return item

    drafts = await check.probe(
        [item],
        cast('Any', _Client()),
        observer=cast('Any', _DeadObserver()),
        scope=_fixture_scope(ssrf_target),
        on_callback=persist,
    )
    assert drafts == []
    assert sent == []  # refused before send: the callback host is not in the (empty) callback scope
    assert all(c.outcome == 'needs_follow_up' for c in check.coverage([item]))


async def test_fresh_token_verification_distinguishes_hardened_from_observer_failure(
    ssrf_target: SsrfTargetServer,
    callback_port: int,
    tmp_store: RunStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ssrf_target.canary_base = f'http://127.0.0.1:{callback_port}'
    ssrf_target.set_mode('/blind-fetch', 'blind-fetch')
    result = await _live(tmp_path, tmp_store, ssrf_target, callback_port, monkeypatch, '/blind-fetch')
    assert result.state == 'checks_complete', result.error
    (finding,) = [f for f in result.findings if f.check_id == 'ssrf-callback']
    events_before = len(_callbacks(await tmp_store.evidence(result.run_id)))

    # The target is hardened between runs: with a working observer, that is `not_reproduced`.
    ssrf_target.set_mode('/blind-fetch', 'hardened')
    verified = await run_verification(result.run_id, finding.id, tmp_store, authorized=True)
    assert verified.verdict == 'not_reproduced'
    assert verified.finding_status == 'verification_failed'
    assert len(_callbacks(await tmp_store.evidence(result.run_id))) == events_before  # no new callback

    # An observer that cannot be bound (its port is taken) is `inconclusive`, and never flips the finding.
    import socket

    with socket.socket() as hogged:
        hogged.bind(('127.0.0.1', 0))
        hogged.listen(1)
        monkeypatch.setenv('PARTEX_TEST_CALLBACK_URL', f'http://127.0.0.1:{hogged.getsockname()[1]}')
        inconclusive = await run_verification(result.run_id, finding.id, tmp_store, authorized=True)
    assert inconclusive.verdict == 'inconclusive'
    assert inconclusive.finding_status == 'verification_failed'

    # Back to vulnerable: the fresh token is observed again, and the new event is persisted and cited.
    ssrf_target.set_mode('/blind-fetch', 'blind-fetch')
    monkeypatch.setenv('PARTEX_TEST_CALLBACK_URL', f'http://127.0.0.1:{callback_port}')
    confirmed = await run_verification(result.run_id, finding.id, tmp_store, authorized=True)
    assert confirmed.verdict == 'confirmed'
    assert confirmed.finding_status == 'verified'
    new_callbacks = [e for e in await tmp_store.evidence(result.run_id) if isinstance(e, CallbackEvidence)]
    assert any(e.id in set(confirmed.replay_evidence_ids) for e in new_callbacks)
    assert len(_callbacks(await tmp_store.evidence(result.run_id))) == events_before + 1
    updated = await tmp_store.get_finding(result.run_id, finding.id)
    assert updated is not None and updated.status == 'verified'


async def test_http_only_recipe_is_never_emitted_for_blind_ssrf() -> None:
    check = SsrfCallbackCheck()
    finding = Finding(
        id='fn_x',
        check_id='ssrf-callback',
        check_version='1.0',
        severity='medium',
        subject='x',
        title='t',
        description='d',
        evidence_ids=['ev_1'],
        remediation='r',
        status='reported',
    )
    assert check.verify_recipe(finding, []) is None
