"""Lightweight shared primitives across built-in checks (#547).

Kept free of heavy parser, transport, engine, or storage imports so passive and active checks can share
pure URL-shape, candidate-invariant, and evidence-classification helpers without importing sibling checks.
"""

from typing import Protocol
from urllib.parse import unquote, urlsplit, urlunsplit

from ..credentials import PLACEHOLDER
from ..errors import ScopeViolation
from ..models import REDACTED, ArtifactEvidence, Evidence, HttpEvidence, get_header
from ..scope import parse_scoped_url

__all__ = [
    'SafeUrlCandidate',
    'canonical_url_shape',
    'check_safe_candidate_invariants',
    'is_js_evidence',
]


class SafeUrlCandidate(Protocol):
    """Minimal candidate shape validated by :func:`check_safe_candidate_invariants`."""

    @property
    def method(self) -> str: ...

    @property
    def url(self) -> str: ...

    @property
    def parameter(self) -> str: ...


def canonical_url_shape(url: str) -> str:
    """Canonical scheme/host/default-port shape used for identity and callback construction."""
    view = parse_scoped_url(url)
    parts = urlsplit(url)
    host = f'[{view.host}]' if ':' in view.host else view.host
    default_port = 80 if view.scheme == 'http' else 443
    netloc = host if view.port == default_port else f'{host}:{view.port}'
    return urlunsplit((view.scheme, netloc, parts.path or '/', parts.query, parts.fragment))


def check_safe_candidate_invariants(candidate: SafeUrlCandidate) -> None:
    """Reject non-GET, parameterless, secret-bearing, templated, or fragmented URL candidates."""
    decoded_candidate = unquote(unquote(candidate.url))
    try:
        candidate_parts = urlsplit(candidate.url)
    except ValueError as exc:
        raise ScopeViolation(f'candidate URL is unparseable: {exc}', rule_code='scope-invalid') from exc
    if (
        candidate.method != 'GET'
        or not candidate.parameter
        or PLACEHOLDER.search(decoded_candidate)
        or REDACTED in decoded_candidate
        or candidate_parts.fragment
        or '{' in candidate_parts.path
        or '}' in candidate_parts.path
    ):
        raise ScopeViolation('candidate violates safe-GET/replayable URL invariants', rule_code='scope-invalid')


def _is_js_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    lower = content_type.lower()
    return 'javascript' in lower or 'ecmascript' in lower


def _url_path(url: str) -> str:
    """The lower-cased path of *url*, or ``''`` when it cannot be split (e.g. an unbalanced IPv6 bracket)."""
    try:
        return urlsplit(url).path.lower()
    except ValueError:
        return ''


def _is_js_url(url: str) -> bool:
    return _url_path(url).endswith(('.js', '.mjs', '.cjs'))


def _is_html_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    lower = content_type.lower()
    return 'text/html' in lower or 'application/xhtml+xml' in lower


def is_js_evidence(item: Evidence) -> bool:
    """A successful, non-HTML response that is JavaScript by content type or URL (a ``/x.js`` 404 page is not)."""
    if isinstance(item, ArtifactEvidence):
        asset = item.artifact
        if _is_html_content_type(asset.content_type) or not 200 <= asset.status_code < 300:
            return False
        return _is_js_content_type(asset.content_type) or _is_js_url(asset.url)
    if isinstance(item, HttpEvidence):
        response = item.http.response
        if response.body is None or not 200 <= response.status_code < 300:
            return False
        ct = get_header(response.headers, 'content-type')
        if _is_html_content_type(ct):
            return False
        return _is_js_content_type(ct) or _is_js_url(item.http.request.url)
    return False
