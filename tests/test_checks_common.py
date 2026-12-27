import ast
from dataclasses import dataclass
from pathlib import Path

import pytest

from partex.checks.common import canonical_url_shape, check_safe_candidate_invariants, is_js_evidence
from partex.errors import ScopeViolation
from partex.models import (
    REDACTED,
    ArtifactAsset,
    ArtifactEvidence,
    ConfigEvidence,
    ConfigExcerpt,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
)

_COMMON_PATH = Path(__file__).resolve().parents[1] / 'src' / 'partex' / 'checks' / 'common.py'


@dataclass(frozen=True, slots=True)
class _Candidate:
    method: str = 'GET'
    url: str = 'https://example.test/go'
    parameter: str = 'next'


def _http_evidence(
    url: str = 'https://example.test/app.js',
    *,
    status_code: int = 200,
    content_type: str | None = 'application/javascript',
    body: str | None = 'console.log(1);',
) -> HttpEvidence:
    headers = [('content-type', content_type)] if content_type is not None else []
    return HttpEvidence(
        id='ev_http000001',
        source='test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url=url, headers=[]),
            response=HttpResponse(status_code=status_code, headers=headers, body=body),
        ),
    )


def _artifact_evidence(
    url: str = 'https://example.test/bundle.js',
    *,
    status_code: int = 200,
    content_type: str | None = 'application/javascript',
) -> ArtifactEvidence:
    headers = [('content-type', content_type)] if content_type is not None else []
    return ArtifactEvidence(
        id='ev_art000001',
        source='test',
        artifact=ArtifactAsset(
            url=url,
            status_code=status_code,
            headers=headers,
            content_type=content_type,
            sha256='a' + '0' * 63,
            size_bytes=16,
        ),
    )


def test_common_module_stays_lightweight() -> None:
    tree = ast.parse(_COMMON_PATH.read_bytes(), filename=str(_COMMON_PATH))
    forbidden_fragments = (
        'agent_adapter',
        'engine',
        'httpx',
        'js_analysis',
        'openapi_resolver',
        'pydantic_ai',
        'ssrf',
        'storage',
        'target',
        'tree_sitter',
        'yaml',
    )
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or '')
            imported.extend(alias.name for alias in node.names)
    assert not any(fragment in name for name in imported for fragment in forbidden_fragments)


@pytest.mark.parametrize(
    ('raw', 'expected'),
    [
        ('HTTP://EXAMPLE.TEST:80', 'http://example.test/'),
        ('HTTPS://EXAMPLE.TEST:443/path?a=1#frag', 'https://example.test/path?a=1#frag'),
        ('https://example.test:80/alt', 'https://example.test:80/alt'),
        ('http://[::1]:80/v6', 'http://[::1]/v6'),
        ('https://[2001:db8::1]:8443/v6?q=1', 'https://[2001:db8::1]:8443/v6?q=1'),
    ],
)
def test_canonical_url_shape_normalizes_origin_and_empty_path(raw: str, expected: str) -> None:
    assert canonical_url_shape(raw) == expected


def test_canonical_url_shape_rejects_non_http_scheme() -> None:
    with pytest.raises(ScopeViolation):
        canonical_url_shape('ftp://example.test/file')


def test_check_safe_candidate_invariants_accepts_clean_get_candidate() -> None:
    check_safe_candidate_invariants(_Candidate())


@pytest.mark.parametrize(
    'candidate',
    [
        _Candidate(method='POST'),
        _Candidate(parameter=''),
        _Candidate(url='https://example.test/go?tok={{cred:PARTEX_CRED_TOKEN}}'),
        _Candidate(url='https://example.test/go?tok=%257B%257Bcred%3APARTEX_CRED_TOKEN%257D%257D'),
        _Candidate(url=f'https://example.test/go?tok={REDACTED}'),
        _Candidate(url='https://example.test/go#section'),
        _Candidate(url='https://example.test/users/{id}/go'),
        _Candidate(url='https://example.test/users/id}/go'),
        _Candidate(url='https://[unclosed/go'),
    ],
)
def test_check_safe_candidate_invariants_rejects_unsafe_shapes(candidate: _Candidate) -> None:
    with pytest.raises(ScopeViolation) as error:
        check_safe_candidate_invariants(candidate)
    assert error.value.rule_code == 'scope-invalid'


@pytest.mark.parametrize(
    'item',
    [
        _http_evidence('https://example.test/script', content_type='application/javascript; charset=utf-8'),
        _http_evidence('https://example.test/script', content_type='text/ecmascript'),
        _http_evidence('https://example.test/app.JS?v=2', content_type='application/octet-stream'),
        _http_evidence('https://example.test/mod.mjs', content_type=None),
        _http_evidence('https://example.test/common.cjs', content_type='text/plain'),
        _artifact_evidence('https://example.test/chunk', content_type='application/x-javascript'),
        _artifact_evidence('https://example.test/worker.mjs', content_type=None),
    ],
)
def test_is_js_evidence_matches_2xx_non_html_js_responses_and_artifacts(
    item: HttpEvidence | ArtifactEvidence,
) -> None:
    assert is_js_evidence(item) is True


@pytest.mark.parametrize(
    'item',
    [
        _http_evidence('https://example.test/missing.js', status_code=404),
        _http_evidence('https://example.test/redirect.js', status_code=302),
        _http_evidence('https://example.test/fallback.js', content_type='text/html; charset=utf-8'),
        _http_evidence('https://example.test/fallback.js', content_type='application/xhtml+xml'),
        _http_evidence('https://example.test/empty.js', body=None),
        _http_evidence('https://example.test/api/data', content_type='application/json'),
        _http_evidence('https://[unclosed/data', content_type='application/json'),
        _artifact_evidence('https://example.test/missing.js', status_code=404),
        _artifact_evidence('https://example.test/soft404.js', content_type='text/html'),
        _artifact_evidence('https://example.test/styles.css', content_type='text/css'),
        ConfigEvidence(
            id='ev_cfg000001',
            source='bundle',
            config=ConfigExcerpt(path='openapi.json', format='json', content='{}'),
        ),
    ],
)
def test_is_js_evidence_rejects_html_non_2xx_bodyless_and_non_js_evidence(
    item: HttpEvidence | ArtifactEvidence | ConfigEvidence,
) -> None:
    assert is_js_evidence(item) is False
