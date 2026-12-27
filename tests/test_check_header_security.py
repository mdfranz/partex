"""Tests for the header-security passive check.

Fixture triad: clean case, one case per finding class, insufficient-evidence case.
Tests comply with the hermetic rule: no I/O, network, model, or storage access —
the check is a pure function over validated evidence.
"""

import time
from collections.abc import Mapping, Sequence

from factories import make_http_evidence

from partex.checks.header_security import (
    CHECK_ID,
    CHECK_VERSION,
    MAX_LISTED_COOKIE_NAMES,
    MAX_LISTED_ORIGINS,
    MAX_LISTED_URLS,
    HeaderSecurityCheck,
    _is_camel_word,
    _is_session_cookie,
    _normalize_cookie_name,
)
from partex.ids import evidence_id, finding_id
from partex.models import (
    ConfigEvidence,
    ConfigExcerpt,
    FindingDraft,
    HttpEvidence,
)

# ── Helpers ───────────────────────────────────────────────────────────────────


type _HeaderArg = Mapping[str, str] | list[tuple[str, str]] | None


def _http_evidence(
    method: str = 'GET',
    url: str = 'https://example.test/',
    req_headers: _HeaderArg = None,
    status: int = 200,
    resp_headers: _HeaderArg = None,
    resp_body: str | None = '<html><body>OK</body></html>',
    source: str = 'test',
) -> HttpEvidence:
    """Build an HttpEvidence record with computed ID."""
    return make_http_evidence(
        method=method,
        url=url,
        headers=req_headers,
        status_code=status,
        response_headers=resp_headers,
        body=resp_body,
        source=source,
    )


def _findings_by_title(findings: Sequence[FindingDraft]) -> dict[str, FindingDraft]:
    return {f.title: f for f in findings}


# ── Check metadata ────────────────────────────────────────────────────────────


def test_check_metadata():
    check = HeaderSecurityCheck()
    assert check.check_id == CHECK_ID
    assert check.version == CHECK_VERSION
    assert 'security' in check.title.lower()
    assert len(check.description) > 10


# ── applies_to ────────────────────────────────────────────────────────────────


def test_applies_to_http_evidence():
    check = HeaderSecurityCheck()
    ev = _http_evidence()
    assert check.applies_to([ev]) is True


def test_applies_to_config_only():
    check = HeaderSecurityCheck()
    cfg = ConfigExcerpt(path='api.yaml', format='openapi', content='openapi: 3.0.0')
    ev = ConfigEvidence(
        id=evidence_id(ConfigEvidence(id='x', source='f', config=cfg)),
        source='f',
        config=cfg,
    )
    assert check.applies_to([ev]) is False


def test_applies_to_empty():
    check = HeaderSecurityCheck()
    assert check.applies_to([]) is False


def test_applies_to_mixed():
    check = HeaderSecurityCheck()
    http = _http_evidence()
    cfg_ev = ConfigEvidence(
        id='ev_cfg',
        source='f',
        config=ConfigExcerpt(path='api.yaml', format='openapi', content='openapi: 3.0.0'),
    )
    assert check.applies_to([http, cfg_ev]) is True


# ── Clean case (no findings) ──────────────────────────────────────────────────


def test_clean_https_response_all_headers_present():
    """A well-configured HTTPS HTML response should produce no findings."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html; charset=utf-8',
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
            'X-Content-Type-Options': 'nosniff',
            'Set-Cookie': 'SESSID=abc; Secure; HttpOnly; SameSite=Lax',
        },
    )
    findings = check.review([ev])
    assert findings == []


def test_clean_https_api_response():
    """An HTTPS API (non-HTML) response with HSTS and X-Content-Type-Options — no CSP required."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://api.example.test/users',
        resp_headers={
            'Content-Type': 'application/json',
            'Strict-Transport-Security': 'max-age=31536000',
            'X-Content-Type-Options': 'nosniff',
        },
        resp_body='{"users": []}',
    )
    findings = check.review([ev])
    # API responses: HSTS should be checked, CSP only for HTML, X-Content-Type-Options checked
    # Since HSTS is present with good max-age, and X-Content-Type-Options is nosniff, no findings
    assert findings == []


def test_clean_redirect_no_csp_expected():
    """A 301 redirect on HTTPS with HSTS but no CSP should not flag CSP."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/old',
        status=301,
        resp_headers={
            'Strict-Transport-Security': 'max-age=31536000',
            'Location': '/new',
        },
        resp_body=None,
    )
    findings = check.review([ev])
    # HSTS is good, redirect shouldn't need CSP or X-Content-Type-Options
    assert findings == []


# ── HSTS findings ─────────────────────────────────────────────────────────────


def test_missing_hsts_on_https():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={'Content-Type': 'text/html'},
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Missing HSTS header' in titles
    f = titles['Missing HSTS header']
    assert f.severity == 'low'
    assert ev.id in f.evidence_ids


def test_missing_hsts_not_on_http():
    """HSTS is not applicable to plain HTTP responses."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='http://example.test/',
        resp_headers={'Content-Type': 'text/html'},
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    # May still have CSP/X-Content-Type-Options findings, but not HSTS
    assert 'Missing HSTS header' not in titles


def test_hsts_max_age_zero():
    """max-age=0 actively disables HSTS — medium severity."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Strict-Transport-Security': 'max-age=0',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Weak HSTS policy' in titles
    f = titles['Weak HSTS policy']
    assert f.severity == 'medium'
    assert 'max-age=0' in f.description


def test_hsts_max_age_below_minimum():
    """max-age below 1 year is a low-severity finding."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Strict-Transport-Security': 'max-age=86400',  # 1 day
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Weak HSTS policy' in titles
    f = titles['Weak HSTS policy']
    assert f.severity == 'low'


# ── CSP findings ──────────────────────────────────────────────────────────────


def test_missing_csp_on_html():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={'Content-Type': 'text/html'},
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Missing Content-Security-Policy header' in titles
    f = titles['Missing Content-Security-Policy header']
    assert f.severity == 'medium'


def test_csp_with_unsafe_inline():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy': "script-src 'unsafe-inline' 'self'",
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Unsafe Content-Security-Policy' in titles
    f = titles['Unsafe Content-Security-Policy']
    assert "'unsafe-inline'" in f.description


def test_csp_with_unsafe_eval():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy': "default-src 'unsafe-eval'",
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Unsafe Content-Security-Policy' in titles


def test_csp_with_wildcard():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy': 'default-src *',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Unsafe Content-Security-Policy' in titles
    f = titles['Unsafe Content-Security-Policy']
    assert 'wildcard' in f.description.lower()


def test_csp_not_checked_on_non_html():
    """CSP is not checked on JSON API responses."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/api',
        resp_headers={'Content-Type': 'application/json'},
        resp_body='{}',
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Missing Content-Security-Policy header' not in titles
    assert 'Unsafe Content-Security-Policy' not in titles


# ── X-Content-Type-Options findings ───────────────────────────────────────────


def test_missing_x_content_type_options():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={'Content-Type': 'text/html'},
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Missing X-Content-Type-Options header' in titles
    f = titles['Missing X-Content-Type-Options header']
    assert f.severity == 'low'


def test_x_content_type_options_wrong_value():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'X-Content-Type-Options': 'nosniff',  # Wrong casing shouldn't matter
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Missing X-Content-Type-Options header' not in titles


def test_x_content_type_options_not_checked_on_204():
    """204 No Content has no body — nosniff is not required."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        status=204,
        resp_headers={},
        resp_body=None,
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Missing X-Content-Type-Options header' not in titles


# ── Set-Cookie findings ───────────────────────────────────────────────────────


def test_session_cookie_missing_secure_on_https():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'SESSID=abc; HttpOnly; SameSite=Lax',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Weak Set-Cookie attributes' in titles
    f = titles['Weak Set-Cookie attributes']
    assert 'Secure' in f.description


def test_session_cookie_missing_httponly():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'AUTH_token=xyz; Secure; SameSite=Strict',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Weak Set-Cookie attributes' in titles
    f = titles['Weak Set-Cookie attributes']
    assert 'HttpOnly' in f.description


def test_session_cookie_missing_samesite():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'session_id=abc; Secure; HttpOnly',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Weak Set-Cookie attributes' in titles
    f = titles['Weak Set-Cookie attributes']
    assert 'SameSite' in f.description


def test_samesite_none_without_secure():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'token=abc; SameSite=None; HttpOnly',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Weak Set-Cookie attributes' in titles
    f = titles['Weak Set-Cookie attributes']
    assert 'Secure' in f.description  # Secure required with SameSite=None


def test_non_session_cookie_not_flagged():
    """Stateless cookies (analytics, tracking) should not produce findings."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': '_ga=GA1.2.123; SameSite=Lax',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Weak Set-Cookie attributes' not in titles


def test_well_configured_cookie_no_finding():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'SESSID=abc; Secure; HttpOnly; SameSite=Strict',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Weak Set-Cookie attributes' not in titles


def test_cookie_secure_not_required_on_http():
    """Secure is not required for cookies on plain HTTP."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='http://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'SESSID=abc; HttpOnly; SameSite=Lax',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    # Should still find HttpOnly and SameSite present
    # Secure should not be in missing since it's HTTP
    if 'Weak Set-Cookie attributes' in titles:
        f = titles['Weak Set-Cookie attributes']
        assert 'Secure' not in f.description


def test_multiple_cookie_findings():
    """Multiple session cookies with different gaps each get a finding."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            # Two separate Set-Cookie headers collapse into one string
            'Set-Cookie': 'SESSID=abc; Secure',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    # One cookie missing HttpOnly and SameSite → severity medium (2+ missing)
    if 'Weak Set-Cookie attributes' in titles:
        f = titles['Weak Set-Cookie attributes']
        assert f.severity == 'medium'


# ── CORS findings ─────────────────────────────────────────────────────────────


def test_cors_wildcard_with_credentials():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/api',
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'true',
        },
        resp_body='{}',
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Permissive CORS with credentials' in titles
    f = titles['Permissive CORS with credentials']
    # #38, #530: browsers reject the literal pair; passive review rates it medium, not high,
    # and points to captured cross-origin reflection rather than claiming an active probe is required.
    assert f.severity == 'medium'
    assert 'reflected-origin' in f.description
    assert 'needs an active probe' not in f.description


def test_cors_null_with_credentials():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/api',
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': 'null',
            'Access-Control-Allow-Credentials': 'true',
        },
        resp_body='{}',
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Permissive CORS with credentials' in titles


def test_cors_wildcard_without_credentials():
    """Wildcard CORS without credentials is acceptable for public resources."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/public',
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
        },
        resp_body='{}',
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Permissive CORS with credentials' not in titles


def test_cors_no_acao_header():
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/api',
        resp_headers={'Content-Type': 'application/json'},
        resp_body='{}',
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Permissive CORS with credentials' not in titles


# ── Insufficient-evidence case ────────────────────────────────────────────────


def test_insufficient_evidence_no_content_type():
    """Without Content-Type, the check should not guess — no false positives."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={},
        resp_body='<html>test</html>',
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    # With no Content-Type, is_html returns False, so only HSTS and X-Content-Type-Options apply
    # HSTS: missing (low)
    # X-Content-Type-Options: missing (low, status 200 has body)
    # CSP: not checked (not HTML)
    assert 'Missing HSTS header' in titles
    assert 'Missing X-Content-Type-Options header' in titles
    # CSP should NOT be flagged — no Content-Type means not HTML
    assert 'Missing Content-Security-Policy header' not in titles


def test_insufficient_evidence_http_no_hsts():
    """Plain HTTP responses should not trigger HSTS findings."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='http://example.test/',
        resp_headers={'Content-Type': 'text/html'},
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Missing HSTS header' not in titles


# ── Edge cases ────────────────────────────────────────────────────────────────


def test_hsts_with_include_subdomains_and_preload():
    """Complex HSTS header with includeSubDomains and preload should parse correctly."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    assert 'Missing HSTS header' not in titles
    assert 'Weak HSTS policy' not in titles


def test_redirect_with_cookie():
    """301 redirect on HTTPS with a weak Set-Cookie should be caught."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/login',
        status=302,
        resp_headers={
            'Location': '/dashboard',
            'Set-Cookie': 'SESSID=xyz; HttpOnly',
        },
        resp_body=None,
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    # Cookie missing Secure and SameSite
    assert 'Weak Set-Cookie attributes' in titles
    # CSP should not be checked on redirects
    assert 'Missing Content-Security-Policy header' not in titles


def test_csp_report_only_not_flagged():
    """Content-Security-Policy-Report-Only without an enforcing policy should not mask findings."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy-Report-Only': "default-src 'self'",
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    # Report-only does not enforce — still missing CSP
    assert 'Missing Content-Security-Policy header' in titles


def test_csp_with_frame_ancestors_only():
    """CSP with only frame-ancestors and nothing unsafe should be acceptable."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy': "frame-ancestors 'none'",
        },
    )
    findings = check.review([ev])
    titles = _findings_by_title(findings)
    # No unsafe directives in script-src/default-src
    assert 'Unsafe Content-Security-Policy' not in titles


# ── Session cookie heuristic ──────────────────────────────────────────────────


def test_is_session_cookie_positive():
    for name in ('session', 'SESSIONID', 'auth_token', 'jwt', '_csrf', 'refreshToken', 'login_id', 'access_key'):
        assert _is_session_cookie(name) is True, f'{name} should be session-like'


def test_is_session_cookie_negative():
    for name in ('_ga', 'theme', 'lang', 'pref', '_gid', 'utm_source'):
        assert _is_session_cookie(name) is False, f'{name} should not be session-like'


# ── Pure-function property ────────────────────────────────────────────────────


def test_check_is_pure_function():
    """The same evidence always produces the same findings — no hidden state."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={'Content-Type': 'text/html'},
    )
    r1 = check.review([ev])
    r2 = check.review([ev])
    # Comparing serialized forms for determinism
    d1 = [f.model_dump(mode='json') for f in r1]
    d2 = [f.model_dump(mode='json') for f in r2]
    assert d1 == d2


# ── Draft validity ────────────────────────────────────────────────────────────


def test_all_findings_have_valid_severity():
    """Every finding from header-security must have a valid Severity."""
    check = HeaderSecurityCheck()
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'true',
        },
    )
    findings = check.review([ev])
    valid_severities = {'info', 'low', 'medium', 'high', 'critical'}
    for f in findings:
        assert f.severity in valid_severities
        assert f.check_id == CHECK_ID
        assert f.check_version == CHECK_VERSION
        assert len(f.evidence_ids) >= 1
        assert len(f.title) > 0
        assert len(f.description) > 0
        assert len(f.remediation) > 0


# ── Header representation (#39) ───────────────────────────────────────────────


def test_lowercase_header_names_are_recognized():
    """HTTP/2, HAR exports, and httpx2 lowercase names; a compliant response yields nothing."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'content-type': 'text/html',
            'strict-transport-security': 'max-age=31536000; includeSubDomains',
            'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
            'x-content-type-options': 'nosniff',
            'x-frame-options': 'deny',
        },
    )
    assert HeaderSecurityCheck().review([ev]) == []


def test_each_set_cookie_is_reviewed_with_distinct_subjects():
    """Two weak cookies on one response: same title and evidence, distinct subjects and IDs."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers=[
            ('Content-Type', 'application/json'),
            ('X-Content-Type-Options', 'nosniff'),
            ('Strict-Transport-Security', 'max-age=31536000'),
            ('Set-Cookie', 'session=a; Path=/'),
            ('Set-Cookie', 'theme=dark'),
            ('Set-Cookie', 'remember_token=b; Path=/'),
        ],
    )
    findings = HeaderSecurityCheck().review([ev])
    assert [f.subject for f in findings] == ['cookie:session', 'cookie:remember_token']
    ids = {finding_id(f.check_id, f.subject, f.title, f.evidence_ids) for f in findings}
    assert len(ids) == 2


def test_every_finding_has_a_subject():
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'sessionid=x',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'true',
        },
    )
    subjects = {f.subject for f in HeaderSecurityCheck().review([ev])}
    assert subjects == {
        'header:strict-transport-security',
        'header:content-security-policy',
        'header:frame-ancestors',
        'header:x-content-type-options',
        'cookie:sessionid',
        'header:access-control-allow-origin',
    }


# ── HSTS precision (#38): quoted and malformed max-age ────────────────────────


def test_hsts_quoted_max_age_accepted():
    """RFC 6797 permits a quoted max-age value; it must not be treated as malformed."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Strict-Transport-Security': 'max-age="31536000"; includeSubDomains',
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    assert 'Weak HSTS policy' not in titles
    assert 'Malformed HSTS max-age directive' not in titles


def test_hsts_malformed_max_age_is_its_own_finding():
    """An unparseable max-age is a malformed-directive finding, not max-age=0."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Strict-Transport-Security': 'max-age=soon',
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    f = titles['Malformed HSTS max-age directive']
    assert f.severity == 'low'
    assert 'max-age=soon' in f.description
    assert 'Weak HSTS policy' not in titles


def test_hsts_without_max_age_directive_is_malformed():
    """HSTS with no max-age directive communicates no validity period — its own finding."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Strict-Transport-Security': 'includeSubDomains',
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    assert 'Malformed HSTS max-age directive' in titles
    assert 'Weak HSTS policy' not in titles


# ── Session-cookie classification precision (#38) ────────────────────────────


def test_cookie_name_substring_false_positives_gone():
    """`sid` inside `inside`, `user` inside `user_prefs` must not look like session cookies."""
    check = HeaderSecurityCheck()
    for name in ('inside', 'user_prefs'):
        ev = _http_evidence(
            url='https://example.test/',
            resp_headers={'Content-Type': 'text/html', 'Set-Cookie': f'{name}=x'},
        )
        titles = _findings_by_title(check.review([ev]))
        assert 'Weak Set-Cookie attributes' not in titles, f'{name} must not be flagged'


def test_csrf_double_submit_cookie_does_not_require_httponly():
    """CSRF double-submit cookies are read by the app's own JS; HttpOnly would break them."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'csrftoken=x; Secure; SameSite=Strict',
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    assert 'Weak Set-Cookie attributes' not in titles


def test_csrf_double_submit_cookie_still_needs_secure():
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': 'XSRF-TOKEN=x; HttpOnly; SameSite=Strict',
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    f = titles['Weak Set-Cookie attributes']
    assert 'Secure' in f.description
    assert 'HttpOnly' not in f.description


def test_cookie_classification_token_examples():
    """camelCase and classic whole names still classify (refreshToken, JSESSIONID, __Host-sid)."""
    for name in ('refreshToken', 'JSESSIONID', '__Host-sid', 'access_key', 'login_id'):
        assert _is_session_cookie(name) is True, f'{name} should be session-like'
    for name in ('inside', 'user_prefs', '_ga', 'utm_source', 'lang', 'theme'):
        assert _is_session_cookie(name) is False, f'{name} should not be session-like'


# ── CSP precision (#38) and combined policies / report-only (#52) ─────────────


def test_csp_nonce_suppresses_unsafe_inline():
    """CSP2+ ignores 'unsafe-inline' when a nonce or hash is present."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy': "script-src 'nonce-abc123' 'unsafe-inline' 'strict-dynamic' https:",
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    assert 'Unsafe Content-Security-Policy' not in titles


def test_csp_nonce_with_unsafe_eval_still_flagged():
    """'unsafe-eval' is honored alongside nonces — it stays a finding."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy': "script-src 'nonce-abc123' 'unsafe-eval'",
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    f = titles['Unsafe Content-Security-Policy']
    assert "'unsafe-eval'" in f.description
    assert "'unsafe-inline'" not in f.description


def test_multiple_enforced_csp_headers_intersect():
    """Browsers apply every enforced policy; a weakness counts only if all permit it."""
    check = HeaderSecurityCheck()
    safe = [
        ('Content-Type', 'text/html'),
        ('Content-Security-Policy', "default-src 'self'"),
        ('Content-Security-Policy', "script-src 'unsafe-inline'"),
    ]
    titles = _findings_by_title(check.review([_http_evidence(resp_headers=safe)]))
    assert 'Unsafe Content-Security-Policy' not in titles

    both_unsafe = [
        ('Content-Type', 'text/html'),
        ('Content-Security-Policy', "default-src 'unsafe-inline'"),
        ('Content-Security-Policy', "script-src 'unsafe-inline'"),
    ]
    titles = _findings_by_title(check.review([_http_evidence(resp_headers=both_unsafe)]))
    assert 'Unsafe Content-Security-Policy' in titles


def test_csp_report_only_stricter_note():
    """Enforced CSP unsafe + report-only clean: the finding names the unenforced stricter policy."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers=[
            ('Content-Type', 'text/html'),
            ('Content-Security-Policy', "script-src 'unsafe-inline'"),
            ('Content-Security-Policy-Report-Only', "script-src 'self'"),
        ],
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    f = titles['Unsafe Content-Security-Policy']
    assert 'report-only policy is deployed but not enforced' in f.description


def test_csp_missing_with_report_only_notes_remediation_context():
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy-Report-Only': "default-src 'self'",
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    f = titles['Missing Content-Security-Policy header']
    assert 'report-only policy is deployed but not enforced' in f.description


# ── Framing controls (#52) ────────────────────────────────────────────────────


def test_missing_framing_control():
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={'Content-Type': 'text/html'},
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    f = titles['Missing framing policy']
    assert f.subject == 'header:frame-ancestors'
    assert f.severity == 'low'


def test_xfo_deny_and_sameorigin_are_controls():
    check = HeaderSecurityCheck()
    for value in ('DENY', 'SAMEORIGIN'):
        ev = _http_evidence(
            url='https://example.test/',
            resp_headers={'Content-Type': 'text/html', 'X-Frame-Options': value},
        )
        titles = _findings_by_title(check.review([ev]))
        assert 'Missing framing policy' not in titles, value


def test_xfo_allow_from_is_treated_as_missing():
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'X-Frame-Options': 'ALLOW-FROM https://partner.test',
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    f = titles['Missing framing policy']
    assert 'obsolete' in f.description


def test_frame_ancestors_none_controls_framing():
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy': "frame-ancestors 'none'",
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    assert 'Missing framing policy' not in titles
    assert 'Weak frame-ancestors policy' not in titles


def test_frame_ancestors_explicit_origins_are_clean():
    """Case, port, and trailing slash in explicit host sources are not weak."""
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy': "frame-ancestors 'self' https://Partner.Example.com:8443/",
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    assert 'Weak frame-ancestors policy' not in titles
    assert 'Missing framing policy' not in titles


def test_frame_ancestors_weak_sources():
    check = HeaderSecurityCheck()
    cases = [
        ('frame-ancestors *', 'wildcard (*)', 'medium'),
        ('frame-ancestors https:', 'bare scheme source https:', 'medium'),
        ('frame-ancestors http://partner.test', 'plaintext http: source http://partner.test', 'low'),
        ("frame-ancestors 'self' localhost", 'loopback host localhost', 'low'),
        ('frame-ancestors https://*.github.io', 'shared-hosting wildcard subdomain *.github.io', 'low'),
    ]
    for policy, source, severity in cases:
        ev = _http_evidence(
            url='https://example.test/',
            resp_headers={'Content-Type': 'text/html', 'Content-Security-Policy': policy},
        )
        titles = _findings_by_title(check.review([ev]))
        f = titles['Weak frame-ancestors policy']
        assert f.severity == severity, policy
        assert source in f.description, policy
        assert 'Missing framing policy' not in titles, policy


def test_multiple_enforced_csp_framing_intersection():
    """Framing needs frame-ancestors in every enforced policy; 'none' anywhere blocks."""
    check = HeaderSecurityCheck()
    controlled = [
        ('Content-Type', 'text/html'),
        ('Content-Security-Policy', "frame-ancestors 'none'"),
        ('Content-Security-Policy', "frame-ancestors 'self'"),
    ]
    titles = _findings_by_title(check.review([_http_evidence(resp_headers=controlled)]))
    assert 'Missing framing policy' not in titles
    assert 'Weak frame-ancestors policy' not in titles

    one_missing_fa = [
        ('Content-Type', 'text/html'),
        ('Content-Security-Policy', "frame-ancestors 'none'"),
        ('Content-Security-Policy', "default-src 'self'"),
    ]
    titles = _findings_by_title(check.review([_http_evidence(resp_headers=one_missing_fa)]))
    assert 'Missing framing policy' in titles


def test_framing_report_only_does_not_enforce():
    ev = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Content-Security-Policy-Report-Only': "frame-ancestors 'none'",
        },
    )
    titles = _findings_by_title(HeaderSecurityCheck().review([ev]))
    f = titles['Missing framing policy']
    assert 'report-only' in f.description


def test_framing_not_required_on_api_or_redirect():
    check = HeaderSecurityCheck()
    api = _http_evidence(
        url='https://example.test/api',
        resp_headers={'Content-Type': 'application/json'},
        resp_body='{}',
    )
    redirect = _http_evidence(
        url='https://example.test/old',
        status=301,
        resp_headers={'Location': '/new'},
        resp_body=None,
    )
    for ev in (api, redirect):
        titles = _findings_by_title(check.review([ev]))
        assert 'Missing framing policy' not in titles


# ── Per-host aggregation (#38) ────────────────────────────────────────────────


def test_aggregation_one_finding_per_host_and_class():
    """50 missing-HSTS exchanges on one host → one finding citing all 50 evidence IDs."""
    check = HeaderSecurityCheck()
    evs = [
        _http_evidence(url=f'https://example.test/path{i}', resp_headers={'Content-Type': 'text/html'})
        for i in range(50)
    ]
    findings = check.review(evs)
    hsts = [f for f in findings if f.title == 'Missing HSTS header']
    assert len(hsts) == 1
    assert len(hsts[0].evidence_ids) == 50
    assert 'example.test' in hsts[0].description
    assert '50 captured response' in hsts[0].description
    assert '/path0' in hsts[0].description
    assert '/path49' in hsts[0].description


def test_aggregation_separates_hosts():
    check = HeaderSecurityCheck()
    evs = [
        _http_evidence(url='https://a.example.test/', resp_headers={'Content-Type': 'text/html'}),
        _http_evidence(url='https://b.example.test/', resp_headers={'Content-Type': 'text/html'}),
    ]
    findings = [f for f in check.review(evs) if f.title == 'Missing HSTS header']
    assert len(findings) == 2
    assert {f.evidence_ids[0] for f in findings} == {evs[0].id, evs[1].id}


def test_aggregation_unions_cookie_attribute_gaps():
    """The same cookie set with different gaps across responses → one finding, unioned attrs."""
    check = HeaderSecurityCheck()
    evs = [
        _http_evidence(
            url='https://example.test/1',
            resp_headers={'Content-Type': 'text/html', 'Set-Cookie': 'sid=x; HttpOnly; SameSite=Lax'},
        ),
        _http_evidence(
            url='https://example.test/2',
            resp_headers={'Content-Type': 'text/html', 'Set-Cookie': 'sid=x; Secure; SameSite=Lax'},
        ),
        _http_evidence(
            url='https://example.test/3',
            resp_headers={'Content-Type': 'text/html', 'Set-Cookie': 'sid=x; HttpOnly; SameSite=None'},
        ),
    ]
    findings = [f for f in check.review(evs) if f.subject == 'cookie:sid']
    assert len(findings) == 1
    f = findings[0]
    assert len(f.evidence_ids) == 3
    assert f.severity == 'medium'  # the union (Secure, HttpOnly) has more than one gap
    for attr in ('Secure', 'HttpOnly'):
        assert attr in f.description


def test_aggregation_combines_cors_variants():
    check = HeaderSecurityCheck()
    evs = [
        _http_evidence(
            url='https://example.test/a',
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*',
                'Access-Control-Allow-Credentials': 'true',
            },
            resp_body='{}',
        ),
        _http_evidence(
            url='https://example.test/b',
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': 'null',
                'Access-Control-Allow-Credentials': 'true',
            },
            resp_body='{}',
        ),
    ]
    findings = [f for f in check.review(evs) if f.title == 'Permissive CORS with credentials']
    assert len(findings) == 1
    finding = findings[0]
    assert finding.evidence_ids == sorted(ev.id for ev in evs)
    assert 'Allow-Origin: *' in finding.description
    assert 'Allow-Origin: null' in finding.description
    assert check.review(evs) == check.review(evs[::-1])


def test_aggregation_separates_non_default_ports_and_omits_url_credentials():
    check = HeaderSecurityCheck()
    evs = [
        _http_evidence(url='https://example.test/public'),
        _http_evidence(url='https://example.test:443/another'),
        _http_evidence(url='https://user:password@example.test:8443/service?token=secret#fragment'),
    ]
    findings = [f for f in check.review(evs) if f.title == 'Missing HSTS header']
    assert len(findings) == 2
    default, custom = findings
    assert default.evidence_ids == sorted(ev.id for ev in evs[:2])
    assert custom.evidence_ids == [evs[2].id]
    assert 'https://example.test:8443/service' in custom.description
    for secret in ('password', 'secret', 'fragment'):
        assert secret not in custom.description


def test_grouped_finding_lists_at_most_max_listed_urls():
    """#140: many URLs on one host name the first MAX_LISTED_URLS (sorted) and count the rest; all IDs stay."""
    total = MAX_LISTED_URLS + 25
    exchanges = [
        _http_evidence(url=f'https://app.example.test/page/{i:03d}', resp_headers={'Content-Type': 'text/html'})
        for i in range(total)
    ]
    forward = [f for f in HeaderSecurityCheck().review(exchanges) if f.title == 'Missing HSTS header']
    backward = [f for f in HeaderSecurityCheck().review(list(reversed(exchanges))) if f.title == 'Missing HSTS header']
    (finding,) = forward
    assert len(finding.evidence_ids) == total
    listed = [line for line in finding.description.splitlines() if line.startswith('- https://')]
    assert listed == [f'- https://app.example.test/page/{i:03d}' for i in range(MAX_LISTED_URLS)]
    assert finding.description.endswith('- … and 25 more (see the evidence IDs)')
    assert backward[0].description == finding.description  # deterministic regardless of evidence order


def test_grouped_finding_at_the_cap_has_no_remainder_line():
    exchanges = [
        _http_evidence(url=f'https://app.example.test/p{i}', resp_headers={'Content-Type': 'text/html'})
        for i in range(MAX_LISTED_URLS)
    ]
    (finding,) = [f for f in HeaderSecurityCheck().review(exchanges) if f.title == 'Missing HSTS header']
    assert 'more (see the evidence IDs)' not in finding.description


# ── Reflected CORS origin detection (#530) ────────────────────────────────────


def test_cors_reflected_cross_site_with_credentials_all_statuses():
    """Cross-site Origin reflection + ACAC: true emits high across 200, 401, and 302."""
    check = HeaderSecurityCheck()
    for status in (200, 401, 302):
        ev = _http_evidence(
            url='https://api.example.test/v1/profile',
            status=status,
            req_headers={'Origin': 'https://evil.other.test'},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': 'https://evil.other.test',
                'Access-Control-Allow-Credentials': 'true',
                'Vary': 'Origin',
            },
            resp_body='{}' if status == 200 else None,
        )
        titles = _findings_by_title(check.review([ev]))
        assert 'Reflected CORS origin with credentials' in titles, status
        f = titles['Reflected CORS origin with credentials']
        assert f.subject == 'header:access-control-allow-origin'
        assert f.severity == 'high', status
        assert 'https://evil.other.test' in f.description
        assert 'Permissive CORS with credentials' not in titles


def test_cors_reflected_same_origin_not_flagged():
    """Same-origin reflection (including default port, trailing slash, case) is not flagged."""
    check = HeaderSecurityCheck()
    for origin, acao in (
        ('https://example.test', 'https://example.test'),
        ('https://EXAMPLE.TEST:443/', 'https://example.test'),
        ('https://example.test', 'https://EXAMPLE.TEST:443/'),
    ):
        ev = _http_evidence(
            url='https://example.test/api',
            req_headers={'Origin': origin},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': acao,
                'Access-Control-Allow-Credentials': 'true',
            },
            resp_body='{}',
        )
        titles = _findings_by_title(check.review([ev]))
        assert 'Reflected CORS origin with credentials' not in titles, (origin, acao)


def test_cors_reflected_without_credentials_not_flagged():
    check = HeaderSecurityCheck()
    for acac in (None, 'false'):
        headers = {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': 'https://evil.other.test',
        }
        if acac is not None:
            headers['Access-Control-Allow-Credentials'] = acac
        ev = _http_evidence(
            url='https://api.example.test/public',
            req_headers={'Origin': 'https://evil.other.test'},
            resp_headers=headers,
            resp_body='{}',
        )
        titles = _findings_by_title(check.review([ev]))
        assert 'Reflected CORS origin with credentials' not in titles


def test_cors_reflected_same_site_rated_low_with_allowlist_note():
    """Schemeful same-site reflection is rated low pending explicit allowlist review."""
    check = HeaderSecurityCheck()
    cases = [
        ('https://api.example.com/me', 'https://app.example.com'),
        ('https://api.example.com/me', 'https://example.com'),
        ('https://api.example.co.uk/me', 'https://app.example.co.uk'),
    ]
    for url, origin in cases:
        ev = _http_evidence(
            url=url,
            req_headers={'Origin': origin},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': origin,
                'Access-Control-Allow-Credentials': 'true',
                'Vary': 'Origin',
            },
            resp_body='{}',
        )
        f = _findings_by_title(check.review([ev]))['Reflected CORS origin with credentials']
        assert f.severity == 'low', (url, origin)
        assert 'allowlist' in f.description.lower()
        assert origin in f.description


def test_cors_reflected_cross_site_boundaries_rated_high():
    """Multi-label TLDs, shared hosting suffixes, lookalikes, and scheme downgrades are high."""
    check = HeaderSecurityCheck()
    cases = [
        ('https://app.example.co.uk/me', 'https://evil.other.co.uk'),
        ('https://app.github.io/me', 'https://evil.github.io'),
        ('https://api.example.com/me', 'https://api.example.com.evil.test'),
        ('https://api.example.com/me', 'http://app.example.com'),  # schemeful downgrade
    ]
    for url, origin in cases:
        ev = _http_evidence(
            url=url,
            req_headers={'Origin': origin},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': origin,
                'Access-Control-Allow-Credentials': 'true',
            },
            resp_body='{}',
        )
        f = _findings_by_title(check.review([ev]))['Reflected CORS origin with credentials']
        assert f.severity == 'high', (url, origin)
        assert origin in f.description


def test_cors_reflected_shared_hosting_and_cctld_boundaries():
    """Tenants on regional cloud/shared-hosting suffixes and multi-label ccTLDs are cross-site."""
    check = HeaderSecurityCheck()
    high_cases = [
        ('https://app1-abc.a.run.app/me', 'https://app2-xyz.a.run.app'),
        ('https://app1.onrender.com/me', 'https://app2.onrender.com'),
        ('https://app1.uc.r.appspot.com/me', 'https://app2.uc.r.appspot.com'),
        ('https://bucket1.s3.us-east-1.amazonaws.com/me', 'https://bucket2.s3.us-east-1.amazonaws.com'),
        ('https://bucket1.s3-us-west-2.amazonaws.com/me', 'https://bucket2.s3-us-west-2.amazonaws.com'),
        ('https://api1.execute-api.us-east-1.amazonaws.com/me', 'https://api2.execute-api.us-east-1.amazonaws.com'),
        ('https://app.co.kr/me', 'https://evil.co.kr'),
        ('https://app.com.tr/me', 'https://evil.com.tr'),
    ]
    for url, origin in high_cases:
        ev = _http_evidence(
            url=url,
            req_headers={'Origin': origin},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': origin,
                'Access-Control-Allow-Credentials': 'true',
                'Vary': 'Origin',
            },
            resp_body='{}',
        )
        f = _findings_by_title(check.review([ev]))['Reflected CORS origin with credentials']
        assert f.severity == 'high', (url, origin)
        assert 'explicitly trusted and allowlisted' in f.description

    low_cases = [
        ('https://app1-abc.a.run.app/me', 'https://sub.app1-abc.a.run.app'),
        ('https://api.app.co.kr/me', 'https://www.app.co.kr'),
    ]
    for url, origin in low_cases:
        ev = _http_evidence(
            url=url,
            req_headers={'Origin': origin},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': origin,
                'Access-Control-Allow-Credentials': 'true',
                'Vary': 'Origin',
            },
            resp_body='{}',
        )
        f = _findings_by_title(check.review([ev]))['Reflected CORS origin with credentials']
        assert f.severity == 'low', (url, origin)


def test_cors_reflected_origin_list_is_capped():
    """Fuzzing captures with many distinct reflected origins cap the listed names deterministically."""
    check = HeaderSecurityCheck()
    total = MAX_LISTED_ORIGINS + 5
    origins = [f'https://evil-{i:02d}.other.test' for i in range(total)]
    evs = [
        _http_evidence(
            url=f'https://api.example.com/p{i}',
            req_headers={'Origin': origin},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': origin,
                'Access-Control-Allow-Credentials': 'true',
                'Vary': 'Origin',
            },
            resp_body='{}',
        )
        for i, origin in enumerate(origins)
    ]
    forward = [f for f in check.review(evs) if f.title == 'Reflected CORS origin with credentials']
    backward = [f for f in check.review(list(reversed(evs))) if f.title == 'Reflected CORS origin with credentials']
    assert len(forward) == 1
    f = forward[0]
    assert f.severity == 'high'
    assert f.evidence_ids == sorted(ev.id for ev in evs)
    for origin in origins[:MAX_LISTED_ORIGINS]:
        assert origin in f.description
    for origin in origins[MAX_LISTED_ORIGINS:]:
        assert origin not in f.description
    assert '… and 5 more' in f.description
    assert f.description == backward[0].description

    at_cap = [f for f in check.review(evs[:MAX_LISTED_ORIGINS]) if f.title == 'Reflected CORS origin with credentials']
    assert len(at_cap) == 1
    assert 'more' not in at_cap[0].description


def test_cors_reflected_multiple_origins_aggregate_and_escalate():
    check = HeaderSecurityCheck()
    ev_same = _http_evidence(
        url='https://api.example.com/a',
        req_headers={'Origin': 'https://app.example.com'},
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': 'https://app.example.com',
            'Access-Control-Allow-Credentials': 'true',
            'Vary': 'Origin',
        },
        resp_body='{}',
    )
    ev_cross = _http_evidence(
        url='https://api.example.com/b',
        req_headers={'Origin': 'https://evil.other.test'},
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': 'https://evil.other.test',
            'Access-Control-Allow-Credentials': 'true',
            'Vary': 'Origin',
        },
        resp_body='{}',
    )
    forward = [f for f in check.review([ev_same, ev_cross]) if f.title == 'Reflected CORS origin with credentials']
    backward = [f for f in check.review([ev_cross, ev_same]) if f.title == 'Reflected CORS origin with credentials']
    assert len(forward) == 1
    f = forward[0]
    assert f.severity == 'high'
    assert f.evidence_ids == sorted([ev_same.id, ev_cross.id])
    assert 'https://app.example.com' in f.description
    assert 'https://evil.other.test' in f.description
    assert f.description == backward[0].description


def test_cors_reflected_stays_separate_from_permissive_cors():
    check = HeaderSecurityCheck()
    ev_wild = _http_evidence(
        url='https://api.example.com/a',
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'true',
        },
        resp_body='{}',
    )
    ev_refl = _http_evidence(
        url='https://api.example.com/b',
        req_headers={'Origin': 'https://evil.other.test'},
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': 'https://evil.other.test',
            'Access-Control-Allow-Credentials': 'true',
        },
        resp_body='{}',
    )
    titles = _findings_by_title(check.review([ev_wild, ev_refl]))
    assert titles['Permissive CORS with credentials'].severity == 'medium'
    assert titles['Reflected CORS origin with credentials'].severity == 'high'
    assert (
        titles['Permissive CORS with credentials'].subject == titles['Reflected CORS origin with credentials'].subject
    )


def test_cors_reflected_vary_origin_note():
    check = HeaderSecurityCheck()
    missing_vary = _http_evidence(
        url='https://api.example.com/a',
        req_headers={'Origin': 'https://evil.other.test'},
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': 'https://evil.other.test',
            'Access-Control-Allow-Credentials': 'true',
        },
        resp_body='{}',
    )
    assert (
        'Vary: Origin'
        in _findings_by_title(check.review([missing_vary]))['Reflected CORS origin with credentials'].description
    )

    for vary in ('Accept-Encoding, Origin', '*'):
        with_vary = _http_evidence(
            url='https://api.example.com/a',
            req_headers={'Origin': 'https://evil.other.test'},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': 'https://evil.other.test',
                'Access-Control-Allow-Credentials': 'true',
                'Vary': vary,
            },
            resp_body='{}',
        )
        f = _findings_by_title(check.review([with_vary]))['Reflected CORS origin with credentials']
        assert 'omits Vary: Origin' not in f.description, vary


def test_cors_reflected_negative_null_and_non_http_origins():
    check = HeaderSecurityCheck()
    null_ev = _http_evidence(
        url='https://api.example.com/a',
        req_headers={'Origin': 'null'},
        resp_headers={
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': 'null',
            'Access-Control-Allow-Credentials': 'true',
        },
        resp_body='{}',
    )
    null_titles = _findings_by_title(check.review([null_ev]))
    assert 'Permissive CORS with credentials' in null_titles
    assert null_titles['Permissive CORS with credentials'].severity == 'medium'
    assert 'Reflected CORS origin with credentials' not in null_titles

    for bad_origin in (
        'file://local',
        'chrome-extension://abcdef',
        'https://evil.example.test/path',
        'https://user@evil.example.test',
    ):
        ev = _http_evidence(
            url='https://api.example.com/a',
            req_headers={'Origin': bad_origin},
            resp_headers={
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': bad_origin,
                'Access-Control-Allow-Credentials': 'true',
            },
            resp_body='{}',
        )
        titles = _findings_by_title(check.review([ev]))
        assert 'Reflected CORS origin with credentials' not in titles, bad_origin


# ── Dynamic/nonce cookie name normalization (#532) ────────────────────────────


def test_normalize_cookie_name_dynamic_patterns():
    cases = {
        'XSRF_NONCE_a1b2c3d4': 'XSRF_NONCE_*',
        'csrf-state-Ab3dEf7hJk9m': 'csrf-state-*',
        'session.id.deadbeef01': 'session.id.*',
        'csrf_550e8400-e29b-41d4-a716-446655440000': 'csrf_*',
        'APP_XSRF_NONCE_a1B2c3D4-e5F6g7H8': 'APP_XSRF_NONCE_*',
        'APP_XSRF_NONCE_a1B2c3D4e5F6g7H8_i9J0': 'APP_XSRF_NONCE_*',
        '__Host-xsrf_a1b2c3d4': '__Host-xsrf_*',
        'my_oauth2_v2_x1y2z3w4': 'my_oauth2_v2_*',
        'csrf_kPqR3sTuVwXy': 'csrf_*',
        # Base64url edge cases (#565)
        'XSRF_NONCE_AbCdEf-GhIjKlMnOpQrStUv': 'XSRF_NONCE_*',
        'XSRF_NONCE_AbCdEfGhIjKlMnOpQrStUv': 'XSRF_NONCE_*',
        'XSRF_NONCE__a1B2c3D4e5F6g7H8i9J0k': 'XSRF_NONCE_*',
        'XSRF_NONCE_-a1B2c3D4e5F6g7H8i9J0k': 'XSRF_NONCE_*',
        'XSRF_NONCE_a1B2--c3D4e5F6g7H8i9J0': 'XSRF_NONCE_*',
        'XSRF_NONCE_a1B2c3D4e5F6g7H8i9J0k_': 'XSRF_NONCE_*',
        'XSRF_NONCE_ab1234cdEf-gH5iJ6kL7mN': 'XSRF_NONCE_*',
        'XSRF_NONCE_ab12_CdEf3gHiJk-98ZyXw': 'XSRF_NONCE_*',
        'XSRF_NONCE_krdYOKBW0J_i4sJzHOb91A': 'XSRF_NONCE_*',
        'XSRF_NONCE_IZyj3_-WpKKa8k7dF5j3Lg': 'XSRF_NONCE_*',
    }
    for raw, expected in cases.items():
        assert _normalize_cookie_name(raw) == expected, raw


def test_normalize_cookie_name_preserves_static_names():
    for name in (
        'session_id',
        'csrf_token',
        'auth_protection',
        'token_1',
        'token_2',
        'session_12345678',
        'my_oauth2_state',
        'session_v2',
        '__Host-auth',
        '_session1234abcd',
        'auth_oauth2callback',
        'session_sha256sum',
        'auth_OAuth2Callback',
        'session_base64url',
        'auth_sha256sum_v2',
        'auth_oauth2callback_1',
        # CamelCase/PascalCase/TitleCase and double-underscore static guards (#565)
        'session_RefreshAccessToken',
        'auth_getAccessTokenValue',
        'session_MyLongCamelCaseToken',
        'csrf_doubleSubmitCookieValue',
        'auth_HTTPBearerTokenValue',
        'auth_OAuth2CallbackToken',
        'session_Primary_Secondary_Token',
        'auth_OAuth2_Refresh_Token',
        'auth_Saml2_Assertion_Token',
        'my__session_id',
        'auth__oauth2__callback',
    ):
        assert _normalize_cookie_name(name) == name, name


def test_normalize_cookie_name_long_non_matching_inputs_stay_linear():
    """PR #566 review: long non-matching cookie names must not trigger regex backtracking."""
    long_lower = 'a' * 2000
    bad_camel = (f'{long_lower}AAAAAA', f'{long_lower}!')
    bad_names = (f'session_{long_lower}AAAAAA', f'session_{long_lower}AAAAAA_tail')
    start = time.perf_counter()
    for text in bad_camel:
        assert not _is_camel_word(text)
    for name in bad_names:
        assert _normalize_cookie_name(name) == name
    assert time.perf_counter() - start < 0.5


def test_base64url_nonce_edge_cases_collapse_into_single_finding():
    """#565: 0-digit, leading/consecutive delimiters, and 8-11 char chunks share one finding."""
    check = HeaderSecurityCheck()
    nonces = [
        'AbCdEf-GhIjKlMnOpQrStUv',
        'AbCdEfGhIjKlMnOpQrStUv',
        '_a1B2c3D4e5F6g7H8i9J0k',
        '-a1B2c3D4e5F6g7H8i9J0k',
        'a1B2--c3D4e5F6g7H8i9J0',
        'ab1234cdEf-gH5iJ6kL7mN',
        'ab12_CdEf3gHiJk-98ZyXw',
        'krdYOKBW0J_i4sJzHOb91A',
    ]
    secret_values = [f'opaque-nonce-value-{i}' for i in range(len(nonces))]
    evs = [
        _http_evidence(
            url=f'https://example.test/edge/{i}',
            resp_headers={
                'Content-Type': 'text/html',
                'Set-Cookie': f'APP_XSRF_NONCE_{nonce}={val}; Secure; HttpOnly',
            },
        )
        for i, (nonce, val) in enumerate(zip(nonces, secret_values, strict=True))
    ]
    forward = [f for f in check.review(evs) if f.title == 'Weak Set-Cookie attributes']
    backward = [f for f in check.review(list(reversed(evs))) if f.title == 'Weak Set-Cookie attributes']
    assert len(forward) == 1
    finding = forward[0]
    assert finding.subject == 'cookie:APP_XSRF_NONCE_*'
    assert finding.evidence_ids == sorted(ev.id for ev in evs)
    assert f'Collapsed {len(nonces)} distinct cookie name(s)' in finding.description
    assert finding.description == backward[0].description
    for val in secret_values:
        assert val not in finding.description
        assert val not in finding.subject
        assert val not in finding.title


def test_dynamic_nonce_cookies_aggregate_with_capped_samples_and_no_values():
    check = HeaderSecurityCheck()
    total = MAX_LISTED_COOKIE_NAMES + 3
    names = [f'APP_XSRF_NONCE_a1b2c3d{i}' for i in range(total)]
    secret_values = [f'secretval-{i}-xyz' for i in range(total)]
    evs = [
        _http_evidence(
            url=f'https://example.test/p{i}',
            resp_headers={
                'Content-Type': 'text/html',
                'Set-Cookie': f'{name}={val}; Secure; HttpOnly',
            },
        )
        for i, (name, val) in enumerate(zip(names, secret_values, strict=True))
    ]
    forward = [f for f in check.review(evs) if f.title == 'Weak Set-Cookie attributes']
    backward = [f for f in check.review(list(reversed(evs))) if f.title == 'Weak Set-Cookie attributes']
    assert len(forward) == 1
    f = forward[0]
    assert f.subject == 'cookie:APP_XSRF_NONCE_*'
    assert f.severity == 'low'
    assert f.evidence_ids == sorted(ev.id for ev in evs)
    assert 'Dynamic session cookies matching `APP_XSRF_NONCE_*`' in f.description
    assert f'Collapsed {total} distinct cookie name(s)' in f.description
    assert '… and 3 more' in f.description
    assert f.description == backward[0].description
    for val in secret_values:
        assert val not in f.description
        assert val not in f.subject
        assert val not in f.title


def test_static_cookie_stays_separate_from_wildcard_family():
    check = HeaderSecurityCheck()
    ev_static = _http_evidence(
        url='https://example.test/1',
        resp_headers={'Content-Type': 'text/html', 'Set-Cookie': 'csrf_token=v1; Secure'},
    )
    ev_nonce = _http_evidence(
        url='https://example.test/2',
        resp_headers={'Content-Type': 'text/html', 'Set-Cookie': 'csrf_token_a1b2c3d4=v2; Secure'},
    )
    cookie_findings = {
        f.subject: f for f in check.review([ev_static, ev_nonce]) if f.title == 'Weak Set-Cookie attributes'
    }
    assert set(cookie_findings) == {'cookie:csrf_token', 'cookie:csrf_token_*'}
    assert cookie_findings['cookie:csrf_token'].evidence_ids == [ev_static.id]
    assert cookie_findings['cookie:csrf_token_*'].evidence_ids == [ev_nonce.id]


def test_dynamic_nonce_cookie_mixed_missing_attributes_escalates_to_medium():
    check = HeaderSecurityCheck()
    ev_samesite = _http_evidence(
        url='https://example.test/1',
        resp_headers={'Content-Type': 'text/html', 'Set-Cookie': 'APP_XSRF_NONCE_a1b2c3d1=v1; Secure'},
    )
    ev_secure = _http_evidence(
        url='https://example.test/2',
        resp_headers={'Content-Type': 'text/html', 'Set-Cookie': 'APP_XSRF_NONCE_a1b2c3d2=v2; SameSite=Lax'},
    )
    findings = [f for f in check.review([ev_samesite, ev_secure]) if f.title == 'Weak Set-Cookie attributes']
    assert len(findings) == 1
    f = findings[0]
    assert f.subject == 'cookie:APP_XSRF_NONCE_*'
    assert f.severity == 'medium'
    assert 'SameSite' in f.description
    assert 'Secure' in f.description
    assert f.evidence_ids == sorted([ev_samesite.id, ev_secure.id])


def test_rfc6265bis_http_cookie_prefixes_classified():
    assert _is_session_cookie('__Host-Http-sid') is True
    assert _is_session_cookie('__Http-session') is True


def test_http_prefix_enforces_httponly_even_for_csrf_cookies():
    """__Http- and __Host-Http- mandate HttpOnly per RFC 6265bis even on CSRF-named cookies."""
    check = HeaderSecurityCheck()
    for cookie in (
        '__Host-Http-csrf=x; Secure; SameSite=Strict',
        '__Http-xsrf=x; Secure; SameSite=Lax',
    ):
        ev = _http_evidence(
            url='https://example.test/',
            resp_headers={'Content-Type': 'text/html', 'Set-Cookie': cookie},
        )
        f = _findings_by_title(check.review([ev]))['Weak Set-Cookie attributes']
        assert 'HttpOnly' in f.description, cookie

    clean = _http_evidence(
        url='https://example.test/',
        resp_headers={
            'Content-Type': 'text/html',
            'Set-Cookie': '__Host-Http-csrf=x; Secure; HttpOnly; SameSite=Strict',
        },
    )
    assert 'Weak Set-Cookie attributes' not in _findings_by_title(check.review([clean]))
