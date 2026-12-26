"""Tests for the server-error passive check (issue #128).

Hermetic: the check is a pure function over validated evidence.
"""

import pytest

from partex.checks.server_error import CHECK_ID, ServerErrorCheck, discloses_internals, path_pattern
from partex.ids import evidence_id
from partex.models import ConfigEvidence, HttpEvidence, HttpExchange, HttpRequest, HttpResponse

check = ServerErrorCheck()


def _http(
    url: str = 'https://api.test/users/1',
    status: int = 500,
    body: str | None = 'oops',
    method: str = 'GET',
    secret_fields: list[str] | None = None,
) -> HttpEvidence:
    ev = HttpEvidence(
        id='placeholder',
        source='test',
        secret_fields=secret_fields or [],
        http=HttpExchange(
            request=HttpRequest(method=method, url=url, headers=[]),
            response=HttpResponse(status_code=status, headers=[], body=body),
        ),
    )
    ev.id = evidence_id(ev)
    return ev


def test_clean_capture_has_no_findings_and_does_not_apply() -> None:
    evidence = [_http(status=200), _http(status=404), _http(status=302)]
    assert not check.applies_to(evidence)
    assert check.review(evidence) == []


def test_plain_500_is_low() -> None:
    ev = _http()
    [draft] = check.review([ev])
    assert (draft.check_id, draft.severity, draft.evidence_ids) == (CHECK_ID, 'low', [ev.id])
    assert draft.subject == 'route:api.test/users/{id}'
    assert 'CWE-755' in draft.description


def test_stack_trace_body_is_medium() -> None:
    ev = _http(body='Traceback (most recent call last):\n  File "app.py"')
    [draft] = check.review([ev])
    assert draft.severity == 'medium'
    assert 'CWE-209' in draft.description


def test_bare_whitelabel_error_page_stays_low_until_stack_trace_present() -> None:
    """Spring Boot Whitelabel template without stack frames is CWE-755 low, not CWE-209 medium (#204)."""
    assert not discloses_internals('<html><body><h1>Whitelabel Error Page</h1><p>500</p></body></html>')
    assert discloses_internals('Whitelabel Error Page\n    at java.lang.Thread.run(Thread.java:840)')

    bare = _http(body='<html><body><h1>Whitelabel Error Page</h1><p>Internal Server Error</p></body></html>')
    [bare_draft] = check.review([bare])
    assert bare_draft.severity == 'low'
    assert 'CWE-209' not in bare_draft.description

    with_trace = _http(
        body='Whitelabel Error Page\njava.lang.RuntimeException: boom\n\tat org.springframework.web.DispatcherServlet'
    )
    [trace_draft] = check.review([with_trace])
    assert trace_draft.severity == 'medium'
    assert 'CWE-209' in trace_draft.description


@pytest.mark.parametrize('status', [502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530])
def test_gateway_statuses_are_info_unless_debug_body(status: int) -> None:
    [plain] = check.review([_http(status=status)])
    [debug] = check.review([_http(status=status, body='Werkzeug Debugger')])
    assert (plain.severity, debug.severity) == ('info', 'medium')
    assert 'gateway availability' in plain.description
    assert 'CWE-209' in debug.description


@pytest.mark.parametrize('statuses', [(503, 503), (522, 522), (503, 522)])
def test_rolls_up_gateway_failures_across_all_captured_paths(statuses: tuple[int, int]) -> None:
    root = _http('https://api.test/', status=statuses[0])
    robots = _http('https://api.test/robots.txt', status=statuses[1])
    robots_again = _http('https://api.test/robots.txt?variant=1', status=statuses[1])
    other_host = _http('https://other.test/', status=200)
    config = ConfigEvidence.model_construct(id='ev_x', source='test')

    [draft] = check.review([root, other_host, robots, config, robots_again])
    assert (draft.subject, draft.severity) == ('host:api.test', 'info')
    assert draft.evidence_ids == [root.id, robots.id, robots_again.id]
    assert 'All 3 captured responses' in draft.description
    assert '2 distinct path' in draft.description
    assert all(str(status) in draft.description for status in statuses)


def test_gateway_rollup_keeps_ipv6_literals_and_ports_distinct() -> None:
    first = 'https://[2001:db8::1]:443'
    second = 'https://[2001:db8::1:443]'
    captures = [_http(f'{host}/{path}', status=522) for host in (first, second) for path in ('health', 'status')]

    assert [(draft.subject, draft.evidence_ids) for draft in check.review(captures)] == [
        ('host:[2001:db8::1]:443', [captures[0].id, captures[1].id]),
        ('host:[2001:db8::1:443]', [captures[2].id, captures[3].id]),
    ]


@pytest.mark.parametrize('status', [200, 302, 404, 500, 527])
def test_non_gateway_response_keeps_gateway_findings_at_route_level(status: int) -> None:
    root = _http('https://api.test/', status=status)
    route = _http('https://api.test/api/items/1', status=522)
    other_route = _http('https://api.test/robots.txt', status=522)
    drafts = check.review([route, root, other_route])
    by_subject = {draft.subject: draft for draft in drafts}
    assert by_subject['route:api.test/api/items/{id}'].evidence_ids == [route.id]
    assert by_subject['route:api.test/api/items/{id}'].severity == 'info'
    assert by_subject['route:api.test/robots.txt'].evidence_ids == [other_route.id]
    if status >= 500:
        assert by_subject['route:api.test/'].severity == 'low'
    assert len(drafts) == (3 if status >= 500 else 2)


def test_debug_bearing_gateway_response_prevents_host_rollup() -> None:
    quiet = _http('https://api.test/', status=522)
    debug = _http('https://api.test/api/items/1', status=522, body='Werkzeug Debugger')
    drafts = check.review([quiet, debug])
    assert [(draft.subject, draft.severity) for draft in drafts] == [
        ('route:api.test/', 'info'),
        ('route:api.test/api/items/{id}', 'medium'),
    ]


def test_invalid_non_error_url_does_not_hide_gateway_findings() -> None:
    invalid = _http('https://bad.test:invalid/', status=200)
    route = _http('https://api.test/', status=522)
    [draft] = check.review([invalid, route])
    assert draft.evidence_ids == [route.id]


@pytest.mark.parametrize(
    'url',
    [
        'https://synthetic-user:synthetic-password@api.test:invalid/private?token=synthetic-query',
        'https://synthetic-user:synthetic-password@[invalid/private?token=synthetic-query',
        'synthetic-user:synthetic-password?token=synthetic-query',
        '//synthetic-host.test/private?token=synthetic-query',
        'custom://synthetic-host.test/private?token=synthetic-query',
        'http://synthetic-host .test/private?token=synthetic-query',
        'http://synthetic-host\t.test/private?token=synthetic-query',
        'http://synthetic-host\x7f.test/private?token=synthetic-query',
    ],
)
@pytest.mark.parametrize('secret_fields', [[], ['$.http.request.url']])
def test_malformed_url_is_omitted_without_losing_findings(url: str, secret_fields: list[str]) -> None:
    malformed = _http(url, status=522, secret_fields=secret_fields)
    repeated = _http(url, status=522, method='POST', secret_fields=secret_fields)
    valid = _http('https://api.test/health', status=522)

    malformed_draft, valid_draft = check.review([malformed, valid, repeated])

    assert malformed_draft.subject == ('route:redacted-url' if secret_fields else 'route:unparseable-url')
    assert malformed_draft.evidence_ids == [malformed.id, repeated.id]
    assert malformed_draft.severity == 'info'
    for secret in (url, 'synthetic-host', 'synthetic-user', 'synthetic-password', 'synthetic-query', '/private'):
        assert secret not in malformed_draft.subject
        assert secret not in malformed_draft.description
    assert valid_draft.subject == 'route:api.test/health'
    assert valid_draft.evidence_ids == [valid.id]


def test_secret_parseable_urls_are_redacted_and_excluded_from_gateway_rollups() -> None:
    secret_fields = ['$.http.request.url']
    first = _http(
        'https://synthetic-host.test/reset/synthetic-path-token?token=synthetic-query',
        status=522,
        secret_fields=secret_fields,
    )
    second = _http('https://synthetic-host.test/recover/synthetic-other-token', status=522, secret_fields=secret_fields)
    public = _http('https://synthetic-host.test/health', status=522)

    redacted, visible = check.review([first, second, public])

    assert (redacted.subject, redacted.severity, redacted.evidence_ids) == (
        'route:redacted-url',
        'info',
        [first.id, second.id],
    )
    assert 'with a redacted request URL' in redacted.description
    for secret in (
        'synthetic-host',
        '/reset',
        '/recover',
        'synthetic-path-token',
        'synthetic-other-token',
        'synthetic-query',
    ):
        assert secret not in redacted.description
    assert (visible.subject, visible.evidence_ids) == ('route:synthetic-host.test/health', [public.id])


def test_groups_by_host_and_path_pattern() -> None:
    a, b = _http('https://api.test/users/1'), _http('https://api.test/users/2?x=1')
    c = _http('https://api.test/orders/7', body='Fatal error: boom')
    other = _http('https://other.test/users/1')
    drafts = check.review([a, b, c, other])
    by_subject = {d.subject: d for d in drafts}
    assert set(by_subject) == {'route:api.test/users/{id}', 'route:api.test/orders/{id}', 'route:other.test/users/{id}'}
    assert by_subject['route:api.test/users/{id}'].evidence_ids == [a.id, b.id]
    assert by_subject['route:api.test/users/{id}'].severity == 'low'
    assert by_subject['route:api.test/orders/{id}'].severity == 'medium'


def test_group_severity_is_the_maximum() -> None:
    quiet, loud = _http('https://api.test/u/1'), _http('https://api.test/u/2', body='at java.lang.Thread')
    [draft] = check.review([quiet, loud])
    assert draft.severity == 'medium' and draft.evidence_ids == [quiet.id, loud.id]


def test_non_http_evidence_is_ignored() -> None:
    config = ConfigEvidence.model_construct(id='ev_x', source='test')
    assert not check.applies_to([config])


def test_path_pattern_collapses_identifiers() -> None:
    assert path_pattern('https://x.test/a/42/b/123e4567-e89b-12d3-a456-426614174000?q=1') == '/a/{id}/b/{id}'
    assert path_pattern('https://x.test/') == '/'
    assert path_pattern('https://x.test/v2/users') == '/v2/users'
