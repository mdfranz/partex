"""SSRF/open-redirect lead planning and authorization preflight (issue #196).

This module is deliberately pure: no transport, sockets, models, storage, or request budget. It turns
OpenAPI declarations and replayable observed exchanges into stable, safe-GET query-parameter candidates.
A candidate is only a lead, never a finding. Preparing a probe additionally requires an explicitly supplied
operator callback URL and an independent callback scope; nothing is derived from target evidence.

The active callback observer, callback evidence, and verification protocol belong to #365. Open-redirect
response probing belongs to #366 and can reuse :func:`replace_query_parameter`.
"""

import hashlib
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

from ..credentials import PLACEHOLDER
from ..errors import ScopeViolation
from ..models import REDACTED, ConfigEvidence, Evidence, HttpEvidence, Scope, get_header
from ..openapi_resolver import HTTP_METHODS
from ..scope import check_url, parse_scoped_url
from ..target import is_replayable
from .openapi_spec_review import (
    _deref_local,
    _expand_server_url,
    _json_pointer,
    _normalize_name,
    _origin_http_for_spec,
    _parse_openapi_mapping,
)

__all__ = [
    'LeadKind',
    'PreparedSsrfProbe',
    'SkipReason',
    'SkippedUrlFetchLead',
    'SsrfCandidatePlan',
    'UrlFetchCandidate',
    'classify_url_lead',
    'plan_ssrf_candidates',
    'prepare_ssrf_probe',
    'replace_query_parameter',
]

type LeadKind = Literal['ssrf', 'open-redirect']
type SkipReason = Literal[
    'unsafe-method',
    'unsupported-location',
    'unreplayable',
    'captured-secret',
    'out-of-scope',
    'no-concrete-url',
    'required-query-unavailable',
    'invalid-query',
]

_MAX_QUERY_FIELDS = 100
_INVALID_PERCENT = re.compile(r'%(?![0-9A-Fa-f]{2})')
_REDIRECT_NAMES = frozenset(
    {
        'redirect',
        'redirect_uri',
        'redirect_url',
        'next',
        'next_url',
        'return_to',
        'return_url',
        'continue',
        'goto',
    }
)
_STRONG_SSRF_NAMES = frozenset(
    {
        'url',
        'uri',
        'target',
        'target_url',
        'dest',
        'destination',
        'callback',
        'callback_url',
        'webhook',
        'webhook_url',
        'image',
        'image_url',
        'avatar',
        'avatar_url',
        'endpoint',
        'link',
        'link_url',
        'fetch',
        'fetch_url',
        'src',
        'source_url',
        'feed',
        'feed_url',
        'import',
        'import_url',
        'proxy',
        'proxy_url',
        'base_url',
        'api_url',
        'instance_url',
        'auth_url',
    }
)
_WEAK_SSRF_NAMES = frozenset({'path', 'page', 'to', 'out', 'ref', 'load', 'file', 'document', 'host', 'domain', 'site'})


@dataclass(frozen=True, slots=True)
class UrlFetchCandidate:
    """One stable controlled-input lead. ``url`` never contains the selected parameter's observed value."""

    method: str
    url: str
    parameter: str
    lead_kind: LeadKind
    evidence_ids: tuple[str, ...]
    observations: tuple[str, ...] = ()

    @property
    def candidate_id(self) -> str:
        """Stable identity for deduplication and a later audit row; not a finding or evidence ID."""
        identity = f'{self.method}\0{self.url}\0{self.parameter}\0{self.lead_kind}'.encode()
        return hashlib.sha256(identity).hexdigest()[:24]

    @property
    def operation(self) -> str:
        return f'{self.method} {self.url}'


@dataclass(frozen=True, slots=True)
class SkippedUrlFetchLead:
    """A recognized lead withheld from active preparation, with a non-sensitive reason."""

    method: str
    url: str
    parameter: str
    lead_kind: LeadKind
    reason: SkipReason
    evidence_id: str
    detail: str = ''

    @property
    def operation(self) -> str:
        return f'{self.method} {self.url}'


@dataclass(frozen=True, slots=True)
class SsrfCandidatePlan:
    candidates: tuple[UrlFetchCandidate, ...]
    skipped: tuple[SkippedUrlFetchLead, ...]


@dataclass(frozen=True, slots=True)
class PreparedSsrfProbe:
    """An authorized request shape only. Creating this object sends nothing and spends no budget."""

    candidate: UrlFetchCandidate
    url: str
    callback_url: str


def classify_url_lead(name: str, *, corroborated: bool = False) -> LeadKind | None:
    """Classify a parameter name without treating a weak generic name as an active lead by itself."""
    _, normalized = _normalize_name(name)
    if normalized in _REDIRECT_NAMES:
        return 'open-redirect'
    if normalized in _STRONG_SSRF_NAMES or (corroborated and normalized in _WEAK_SSRF_NAMES):
        return 'ssrf'
    return None


def _query_pairs(url: str) -> list[tuple[str, str]]:
    query = urlsplit(url).query
    if ';' in query or _INVALID_PERCENT.search(query):
        raise ValueError('ambiguous query separator or malformed percent escape')
    return parse_qsl(query, keep_blank_values=True, max_num_fields=_MAX_QUERY_FIELDS, errors='strict')


def _without_parameter(url: str, parameter: str) -> str:
    parts = urlsplit(url)
    pairs = [(name, value) for name, value in _query_pairs(url) if name != parameter]
    return urlunsplit((parts.scheme, parts.netloc, parts.path or '/', urlencode(pairs), parts.fragment))


def replace_query_parameter(url: str, parameter: str, value: str) -> str:
    """Remove every existing value of *parameter*, then add exactly one controlled value.

    Unrelated parameters, including duplicates and blank values, retain their relative order. Removing all
    selected values prevents first-value/last-value parser differences from leaving an uncontrolled URL in
    the request. Serialization is structural rather than byte-for-byte preservation of the original query.
    """
    base = _without_parameter(url, parameter)
    parts = urlsplit(base)
    pairs = _query_pairs(base)
    pairs.append((parameter, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or '/', urlencode(pairs), parts.fragment))


def _is_absolute_http_value(value: str) -> bool:
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme.lower() in {'http', 'https'} and bool(parts.netloc)


def _canonical_url_shape(url: str) -> str:
    """Canonical scheme/host/default-port shape used for identity and callback construction."""
    view = parse_scoped_url(url)
    parts = urlsplit(url)
    host = f'[{view.host}]' if ':' in view.host else view.host
    default_port = 80 if view.scheme == 'http' else 443
    netloc = host if view.port == default_port else f'{host}:{view.port}'
    return urlunsplit((view.scheme, netloc, parts.path or '/', parts.query, parts.fragment))


def _candidate(
    *,
    method: str,
    url: str,
    parameter: str,
    lead_kind: LeadKind,
    evidence_id: str,
    observations: tuple[str, ...],
    include_query: bool = True,
) -> UrlFetchCandidate:
    if not include_query:
        candidate_url = '[secret-bearing-url]'
    else:
        try:
            candidate_url = _canonical_url_shape(_without_parameter(url, parameter))
        except ScopeViolation, ValueError:
            candidate_url = '[unparseable-url]'
    return UrlFetchCandidate(
        method=method,
        url=candidate_url,
        parameter=parameter,
        lead_kind=lead_kind,
        evidence_ids=(evidence_id,),
        observations=tuple(sorted(set(observations))),
    )


def _skipped(candidate: UrlFetchCandidate, reason: SkipReason, *, detail: str = '') -> SkippedUrlFetchLead:
    return SkippedUrlFetchLead(
        method=candidate.method,
        url=candidate.url,
        parameter=candidate.parameter,
        lead_kind=candidate.lead_kind,
        reason=reason,
        evidence_id=candidate.evidence_ids[0],
        detail='' if reason == 'captured-secret' else detail,
    )


def _observed_leads(item: HttpEvidence, scope: Scope) -> Iterator[UrlFetchCandidate | SkippedUrlFetchLead]:
    request = item.http.request
    method = request.method.upper()
    try:
        pairs = _query_pairs(request.url)
    except ValueError:
        yield SkippedUrlFetchLead(
            method=method,
            url='[invalid-query-url]',
            parameter='[unparsed]',
            lead_kind='ssrf',
            reason='invalid-query',
            evidence_id=item.id,
        )
        return
    names = list(dict.fromkeys(name for name, _ in pairs if name))
    for name in names:
        values = [value for param, value in pairs if param == name]
        corroborated = any(_is_absolute_http_value(value) for value in values)
        lead_kind = classify_url_lead(name, corroborated=corroborated)
        if lead_kind is None:
            continue
        observations = ['observed-exchange']
        if corroborated:
            observations.append('observed-absolute-url')
        response = item.http.response
        if response.body is not None:
            observations.append('response-body-observed')
        if response.body_note is not None:
            observations.append('response-body-incomplete')
        if 300 <= response.status_code < 400 and get_header(response.headers, 'Location') is not None:
            observations.append('redirect-observed')
        if (
            get_header(request.headers, 'Authorization') is not None
            or get_header(request.headers, 'Cookie') is not None
        ):
            observations.append('credential-headers-observed')
        candidate = _candidate(
            method=method,
            url=request.url,
            parameter=name,
            lead_kind=lead_kind,
            evidence_id=item.id,
            observations=tuple(observations),
            include_query=not item.secret_fields,
        )
        if item.secret_fields:
            yield _skipped(candidate, 'captured-secret')
        elif not is_replayable(item) or PLACEHOLDER.search(unquote(request.url)) or urlsplit(candidate.url).fragment:
            yield _skipped(candidate, 'unreplayable')
        elif method != 'GET':
            yield _skipped(candidate, 'unsafe-method')
        else:
            try:
                check_url(scope, candidate.url)
            except ScopeViolation:
                yield _skipped(candidate, 'out-of-scope')
            else:
                yield candidate


def _parameter_schema(param: dict[str, Any], doc: dict[str, Any]) -> tuple[bool, str | None]:
    corroborated = False
    detail: str | None = None
    raw_schema = param.get('schema')
    schema = _deref_local(raw_schema, doc) if isinstance(raw_schema, dict) else None
    if schema is not None:
        fmt = schema.get('format')
        if isinstance(fmt, str) and fmt.lower() in {'uri', 'url', 'uri-reference'}:
            corroborated = True
            detail = f'openapi-format-{fmt.lower()}'
    for container in (param, schema or {}):
        example = container.get('example')
        if isinstance(example, str) and _is_absolute_http_value(example):
            corroborated = True
    return corroborated, detail


def _merged_parameters(
    path_item: dict[str, Any], operation: dict[str, Any], doc: dict[str, Any], raw_tpl: str, method: str
) -> list[tuple[dict[str, Any], str]]:
    merged: dict[tuple[str, str], tuple[dict[str, Any], str]] = {}
    for raw_params, prefix in (
        (path_item.get('parameters'), ('paths', raw_tpl, 'parameters')),
        (operation.get('parameters'), ('paths', raw_tpl, method, 'parameters')),
    ):
        if not isinstance(raw_params, list):
            continue
        for index, raw_param in enumerate(cast(list[Any], raw_params)):
            param = _deref_local(raw_param, doc)
            if param is None:
                continue
            name, location = param.get('name'), param.get('in')
            if not isinstance(name, str) or not name or not isinstance(location, str):
                continue
            pointer = _json_pointer(*prefix, index)
            # Operation-level parameters override path-level parameters with the same name and location.
            merged[(name, location.lower())] = (param, pointer)
    return [merged[key] for key in sorted(merged)]


def _operation_urls(
    doc: dict[str, Any],
    path_item: dict[str, Any],
    operation: dict[str, Any],
    raw_tpl: str,
    origin_url: str | None,
) -> tuple[str, ...]:
    if '{' in raw_tpl or '}' in raw_tpl:
        return ()
    if 'servers' in operation:
        raw_servers = operation['servers']
    elif 'servers' in path_item:
        raw_servers = path_item['servers']
    else:
        raw_servers = doc.get('servers')
    entries = cast(list[Any], raw_servers) if isinstance(raw_servers, list) and raw_servers else [None]
    urls: list[str] = []
    for entry in entries:
        try:
            base = origin_url
            if entry is not None:
                if not isinstance(entry, dict):
                    continue
                expanded = _expand_server_url(cast(dict[str, Any], entry))
                if not expanded or '{' in expanded or '}' in expanded:
                    continue
                base = urljoin(origin_url or '', expanded)
            if not base or not urlsplit(base).netloc:
                continue
            concrete = urljoin(base.rstrip('/') + '/', raw_tpl.lstrip('/'))
            if urlsplit(concrete).fragment:
                continue
            _query_pairs(concrete)
        except ScopeViolation, ValueError:
            continue
        urls.append(concrete)
    return tuple(dict.fromkeys(urls))


def _spec_leads(
    item: ConfigEvidence, http_by_id: dict[str, HttpEvidence], scope: Scope
) -> Iterator[UrlFetchCandidate | SkippedUrlFetchLead]:
    doc = _parse_openapi_mapping(item.config.content)
    if doc is None:
        return
    _, origin_url = _origin_http_for_spec(item, http_by_id)
    raw_paths = cast(dict[Any, Any], doc['paths'])
    for raw_tpl, raw_item in sorted(raw_paths.items(), key=lambda pair: str(pair[0])):
        if not isinstance(raw_tpl, str) or not raw_tpl.startswith('/'):
            continue
        path_item = _deref_local(raw_item, doc)
        if path_item is None:
            continue
        for method in sorted(HTTP_METHODS):
            raw_operation = path_item.get(method)
            if not isinstance(raw_operation, dict):
                continue
            operation = cast(dict[str, Any], raw_operation)
            parameters = _merged_parameters(path_item, operation, doc, raw_tpl, method)
            urls = _operation_urls(doc, path_item, operation, raw_tpl, origin_url)
            for param, pointer in parameters:
                name = param['name']
                location = param['in'].lower()
                corroborated, format_detail = _parameter_schema(param, doc)
                lead_kind = classify_url_lead(name, corroborated=corroborated)
                if lead_kind is None:
                    continue
                observations = ['openapi-declared']
                if corroborated:
                    observations.append('openapi-url-corroborated')
                if format_detail:
                    observations.append(format_detail)
                url = urls[0] if urls else raw_tpl
                candidate = _candidate(
                    method=method.upper(),
                    url=url,
                    parameter=name,
                    lead_kind=lead_kind,
                    evidence_id=item.id,
                    observations=tuple(observations),
                    include_query=not item.secret_fields,
                )
                if item.secret_fields:
                    yield _skipped(candidate, 'captured-secret', detail=pointer)
                elif method != 'get':
                    yield _skipped(candidate, 'unsafe-method', detail=pointer)
                elif location != 'query':
                    yield _skipped(candidate, 'unsupported-location', detail=pointer)
                elif not urls:
                    yield _skipped(candidate, 'no-concrete-url', detail=pointer)
                elif any(
                    other.get('required') is True and other['in'].lower() == 'query' and other['name'] != name
                    for other, _ in parameters
                ):
                    # Declared examples/defaults may be sensitive or stale; the planner never replays them.
                    yield _skipped(candidate, 'required-query-unavailable', detail=pointer)
                else:
                    for concrete_url in urls:
                        concrete = _candidate(
                            method='GET',
                            url=concrete_url,
                            parameter=name,
                            lead_kind=lead_kind,
                            evidence_id=item.id,
                            observations=tuple(observations),
                        )
                        try:
                            check_url(scope, concrete.url)
                        except ScopeViolation:
                            yield _skipped(concrete, 'out-of-scope', detail=pointer)
                        else:
                            yield concrete


def plan_ssrf_candidates(evidence: Sequence[Evidence], scope: Scope) -> SsrfCandidatePlan:
    """Return deterministic safe-GET candidates and explicit skips, without creating requests or findings."""
    merged: dict[str, UrlFetchCandidate] = {}
    skipped: list[SkippedUrlFetchLead] = []
    http_by_id = {item.id: item for item in evidence if isinstance(item, HttpEvidence)}
    for item in evidence:
        if isinstance(item, HttpEvidence):
            results = _observed_leads(item, scope)
        elif isinstance(item, ConfigEvidence) and item.config.format.lower() == 'openapi':
            results = _spec_leads(item, http_by_id, scope)
        else:
            continue
        for result in results:
            if isinstance(result, SkippedUrlFetchLead):
                skipped.append(result)
                continue
            existing = merged.get(result.candidate_id)
            if existing is None:
                merged[result.candidate_id] = result
            else:
                merged[result.candidate_id] = UrlFetchCandidate(
                    method=existing.method,
                    url=existing.url,
                    parameter=existing.parameter,
                    lead_kind=existing.lead_kind,
                    evidence_ids=tuple(sorted(set(existing.evidence_ids + result.evidence_ids))),
                    observations=tuple(sorted(set(existing.observations + result.observations))),
                )
    return SsrfCandidatePlan(
        candidates=tuple(sorted(merged.values(), key=lambda c: (c.method, c.url, c.parameter, c.lead_kind))),
        skipped=tuple(
            sorted(
                skipped,
                key=lambda s: (s.method, s.url, s.parameter, s.lead_kind, s.reason, s.evidence_id, s.detail),
            )
        ),
    )


def _canonical_callback(callback_url: str, callback_scope: Scope) -> str:
    decoded = unquote(unquote(callback_url))
    if PLACEHOLDER.search(decoded) or REDACTED in decoded:
        raise ScopeViolation(
            'callback URL contains a credential placeholder or redaction marker', rule_code='scope-invalid'
        )
    check_url(callback_scope, callback_url)
    if urlsplit(callback_url).fragment:
        raise ScopeViolation('callback URL fragment is not sent in an HTTP request', rule_code='scope-invalid')
    try:
        _query_pairs(callback_url)
        return _canonical_url_shape(callback_url)
    except ValueError as exc:
        raise ScopeViolation(f'callback URL has an invalid query: {exc}', rule_code='scope-invalid') from exc


def prepare_ssrf_probe(
    candidate: UrlFetchCandidate,
    scope: Scope,
    *,
    callback_url: str,
    callback_scope: Scope,
) -> PreparedSsrfProbe:
    """Authorize and construct an SSRF request shape; no I/O and no implicit callback policy.

    ``callback_scope`` is independent because an operator-controlled canary need not be part of the target's
    HTTP scope. Both scopes must explicitly allow their respective URL. Target evidence is never consulted for
    a callback default.
    """
    if candidate.lead_kind != 'ssrf':
        raise ValueError('open-redirect candidates require the response-only preparation path (#366)')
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
    check_url(scope, candidate.url)
    canonical_callback = _canonical_callback(callback_url, callback_scope)
    try:
        probe_url = replace_query_parameter(candidate.url, candidate.parameter, canonical_callback)
    except ValueError as exc:
        raise ScopeViolation(f'candidate URL has an invalid query: {exc}', rule_code='scope-invalid') from exc
    check_url(scope, probe_url)
    return PreparedSsrfProbe(candidate=candidate, url=probe_url, callback_url=canonical_callback)
