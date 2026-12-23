"""SSRF/open-redirect lead planning and authorization preflight (issue #196).

This module is deliberately pure: no transport, sockets, models, storage, or request budget. It turns
OpenAPI declarations and replayable observed exchanges into stable, safe-GET query-parameter candidates.
A candidate is only a lead, never a finding. Preparing a probe additionally requires an explicitly supplied
operator callback URL and an independent callback scope; nothing is derived from target evidence.

The rescoped #365 active check (``ssrf-lead``) consumes only the safe-GET ``ssrf`` candidates from this
planner, sends a small capped set of token-bearing payload shapes through ``ScopedHttpClient``, emits no
findings on its own, and records tokenised ``needs_follow_up`` leads as ``ConfigEvidence(format='ssrf-lead')``
so an operator can correlate backend/egress logs and promote a confirmed lead with ``partex confirm-ssrf``.
Automatic callback observers and fresh-token replay belong to #369; open-redirect response probing belongs
to #366 and can reuse :func:`replace_query_parameter`.
"""

import hashlib
import json
import re
import secrets
import stat
from collections.abc import Awaitable, Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

from ..bundle import MAX_CONTENT_BYTES
from ..credentials import PLACEHOLDER
from ..errors import BudgetExhausted, PartexError, ScopeViolation, ValidationFailed
from ..ids import canonical_json, evidence_id, finding_id
from ..models import (
    REDACTED,
    ConfigEvidence,
    ConfigExcerpt,
    CoverageEntry,
    Evidence,
    Finding,
    HttpEvidence,
    Scope,
    VerificationRecipe,
    get_header,
)
from ..openapi_resolver import HTTP_METHODS
from ..scope import check_url, parse_scoped_url
from ..storage import RunStore
from ..target import is_replayable
from . import TargetClient
from .openapi_spec_review import (
    _deref_local,
    _expand_server_url,
    _json_pointer,
    _normalize_name,
    _origin_http_for_spec,
    _parse_openapi_mapping,
)

__all__ = [
    'CHECK_ID',
    'DEFAULT_PAYLOAD_SHAPES',
    'ConfirmSsrfResult',
    'LeadKind',
    'PayloadShape',
    'PreparedSsrfProbe',
    'SkipReason',
    'SkippedUrlFetchLead',
    'SsrfCandidatePlan',
    'SsrfLeadCheck',
    'UrlFetchCandidate',
    'callback_scope_for',
    'classify_url_lead',
    'confirm_ssrf_lead',
    'plan_ssrf_candidates',
    'prepare_ssrf_probe',
    'replace_query_parameter',
    'ssrf_lead_check',
    'validate_canary_base_url',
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
    try:
        parts = urlsplit(callback_url)
    except ValueError as exc:
        raise ScopeViolation(f'callback URL is unparseable: {exc}', rule_code='scope-invalid') from exc
    if parts.fragment:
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


# ── Active tokenised lead probing and operator confirmation (#365) ────────────

CHECK_ID = 'ssrf-lead'
CHECK_VERSION = '1.0'
CHECK_TITLE = 'Tokenised SSRF Lead Probing'
CHECK_DESCRIPTION = (
    'Send bounded safe-GET probes carrying unique correlation tokens and small fixed payload shapes per '
    'URL-fetch candidate, recording needs_follow_up leads for operator backend/egress log confirmation. '
    'Emits no findings on its own and never dials internal, metadata, or canary URLs.'
)
_RISK_AREA = 'ssrf-lead'
LEAD_FORMAT = 'ssrf-lead'
LOG_FORMAT = 'ssrf-log'
_CANARY_SEGMENT = 'partex-ssrf'
_TOKEN_PREFIX = 'ptx_ssrf_'
_MAX_SHAPES_PER_CANDIDATE = 4
"""Hard cap on payload shapes per candidate (optional operator canary + 3 built-in string shapes)."""
_MAX_PROBES_PER_CHECK = 20
"""Bounded probe circuit breaker; exhaustion is ``needs_follow_up``, never a clean result."""

type EvidenceCommit = Callable[[Evidence], Awaitable[None]]
"""Persist one evidence record (``ConfigEvidence(format='ssrf-lead')``) immediately after a probe."""


@dataclass(frozen=True, slots=True)
class PayloadShape:
    """One bounded token-bearing payload URL template sent to the target as data (never dialed by partex)."""

    name: str
    template: str


DEFAULT_PAYLOAD_SHAPES: tuple[PayloadShape, ...] = (
    PayloadShape('loopback-http', f'http://127.0.0.1/{_CANARY_SEGMENT}/{{token}}'),
    PayloadShape('private-rfc1918', f'http://10.255.255.1/{_CANARY_SEGMENT}/{{token}}'),
    PayloadShape('cloud-metadata', 'http://169.254.169.254/latest/meta-data/?partex_token={token}'),
)
"""Fixed non-dialed payload shapes for operator log correlation; no fuzzing, wordlists, or sweeps."""


@dataclass(frozen=True, slots=True)
class ConfirmSsrfResult:
    """Outcome of promoting a recorded ``ssrf-lead`` probe with operator-supplied log evidence."""

    run_id: str
    token: str
    finding: Finding
    log_evidence_id: str
    lead_evidence_id: str
    outer_evidence_id: str
    already_confirmed: bool


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec='milliseconds')


def callback_scope_for(scope: Scope, callback_base_url: str) -> Scope:
    """The independent canary authorization: ``callback_hosts`` plus the port of the operator's base URL.

    Target ``hosts`` and ``ports`` never migrate into canary authority. A scope with no ``callback_hosts``
    authorizes nothing. Malformed authorities raise :class:`ScopeViolation` (``scope-invalid``).
    """
    if not scope.callback_hosts:
        return Scope(hosts=['callback-not-authorized.invalid'])
    try:
        parts = urlsplit(callback_base_url)
        port = parts.port if parts.port is not None else (443 if parts.scheme == 'https' else 80)
    except ValueError as exc:
        raise ScopeViolation(f'callback base URL has an invalid authority: {exc}', rule_code='scope-invalid') from exc
    return Scope(hosts=list(scope.callback_hosts), ports=[port])


def validate_canary_base_url(base_url: str, scope: Scope) -> tuple[str, Scope]:
    """Validate an operator-supplied canary base URL independently of target scope.

    Preserves the configured scheme, host, non-default port, and path prefix. Rejects queries, fragments,
    userinfo, placeholders, redaction markers, malformed authorities, and hosts outside ``scope.callback_hosts``.
    """
    if not base_url or not base_url.strip():
        raise ScopeViolation('callback base URL must not be empty', rule_code='scope-invalid')
    callback_scope = callback_scope_for(scope, base_url)
    canonical = _canonical_callback(base_url, callback_scope)
    if urlsplit(canonical).query:
        raise ScopeViolation('callback base URL must not include a query string', rule_code='scope-invalid')
    return canonical.rstrip('/'), callback_scope


def _check_safe_candidate_invariants(candidate: UrlFetchCandidate) -> None:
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


def _payload_shapes(canary_base_url: str | None, scope: Scope) -> tuple[list[PayloadShape], Scope | None]:
    shapes: list[PayloadShape] = []
    callback_scope: Scope | None = None
    if canary_base_url:
        canonical_canary, callback_scope = validate_canary_base_url(canary_base_url, scope)
        shapes.append(PayloadShape('operator-canary', f'{canonical_canary}/{_CANARY_SEGMENT}/{{token}}'))
    shapes.extend(DEFAULT_PAYLOAD_SHAPES)
    return shapes[:_MAX_SHAPES_PER_CANDIDATE], callback_scope


def _lead_surface(candidate: UrlFetchCandidate, shape_name: str) -> str:
    return f'{candidate.operation} ({candidate.parameter}, {shape_name})'


def _inconclusive(surface: str, evidence_ids: Sequence[str], reason: str) -> CoverageEntry:
    return CoverageEntry(
        surface=surface,
        risk_area=_RISK_AREA,
        outcome='needs_follow_up',
        source='check_observed',
        evidence_ids=list(evidence_ids),
        reason=reason,
    )


class SsrfLeadCheck:
    """Explicitly selected active check (#365); never part of the default active set.

    Sends bounded safe-GET probes carrying fresh correlation tokens and small fixed payload shapes through
    ``ScopedHttpClient``. Opens no listener, dials no canary or internal address, and emits **no findings**
    on its own. Every probe records a ``ConfigEvidence(format='ssrf-lead')`` record and a
    ``needs_follow_up`` coverage row; ``partex confirm-ssrf <token> --evidence <log>`` promotes a matching
    lead once the operator supplies backend/egress log evidence.

    Raw correlation tokens are stored intentionally so the operator can search backend/egress logs for them.
    Credentials, headers, and captured-secret values are never copied into lead records.
    """

    check_id = CHECK_ID
    version = CHECK_VERSION
    title = CHECK_TITLE
    description = CHECK_DESCRIPTION
    lead_aware = True

    def __init__(self, *, token_bytes: int = 12, max_probes: int = _MAX_PROBES_PER_CHECK) -> None:
        self._token_bytes = token_bytes
        self._max_probes = max_probes
        self._pending: list[CoverageEntry] = []

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        return any(isinstance(item, (HttpEvidence, ConfigEvidence)) for item in evidence)

    async def probe(
        self,
        evidence: Sequence[Evidence],
        client: TargetClient,
        *,
        scope: Scope | None = None,
        canary_base_url: str | None = None,
        on_evidence: EvidenceCommit | None = None,
    ) -> list[Any]:
        """Probe each safe ``ssrf`` candidate with capped tokenised shapes; returns ``[]`` (no auto-findings)."""
        if scope is None or on_evidence is None:
            raise PartexError(
                'ssrf-lead requires scope and evidence-commit context from the engine; nothing was sent',
                rule_code='ssrf-lead-context-missing',
            )
        self._pending = []
        shapes, callback_scope = _payload_shapes(canary_base_url, scope)
        plan = plan_ssrf_candidates(evidence, scope)
        for skip in plan.skipped:
            if skip.lead_kind != 'ssrf':
                continue  # open-redirect leads belong to #366
            self._pending.append(
                _inconclusive(
                    f'{skip.operation} ({skip.parameter})',
                    [skip.evidence_id],
                    f'{skip.reason}: {skip.detail or skip.parameter}',
                )
            )
        ssrf_candidates = [candidate for candidate in plan.candidates if candidate.lead_kind == 'ssrf']
        queue = [(candidate, shape) for candidate in ssrf_candidates for shape in shapes]
        for index, (candidate, shape) in enumerate(queue):
            if index >= self._max_probes:
                for leftover_candidate, leftover_shape in queue[index:]:
                    self._pending.append(
                        _inconclusive(
                            _lead_surface(leftover_candidate, leftover_shape.name),
                            [leftover_candidate.evidence_ids[0]],
                            'probe-limit-reached',
                        )
                    )
                break
            try:
                await self._probe_one(candidate, shape, client, scope, callback_scope, on_evidence)
            except BudgetExhausted as exc:
                self._pending.append(
                    _inconclusive(
                        _lead_surface(candidate, shape.name),
                        [candidate.evidence_ids[0]],
                        f'budget exhausted: {exc}',
                    )
                )
                for leftover_candidate, leftover_shape in queue[index + 1 :]:
                    self._pending.append(
                        _inconclusive(
                            _lead_surface(leftover_candidate, leftover_shape.name),
                            [leftover_candidate.evidence_ids[0]],
                            'budget exhausted: not sent',
                        )
                    )
                raise
        return []

    def coverage(self, evidence: Sequence[Evidence]) -> list[CoverageEntry]:
        """The ledger rows ``probe`` accumulated; empty when ``probe`` did not run."""
        return list(self._pending)

    async def _probe_one(
        self,
        candidate: UrlFetchCandidate,
        shape: PayloadShape,
        client: TargetClient,
        scope: Scope,
        callback_scope: Scope | None,
        on_evidence: EvidenceCommit,
    ) -> None:
        token = f'{_TOKEN_PREFIX}{secrets.token_hex(self._token_bytes)}'
        payload_url = shape.template.format(token=token)
        surface = _lead_surface(candidate, shape.name)
        try:
            if shape.name == 'operator-canary':
                if callback_scope is None:
                    raise ScopeViolation('operator canary scope is missing', rule_code='scope-invalid')
                prepared = prepare_ssrf_probe(candidate, scope, callback_url=payload_url, callback_scope=callback_scope)
                probe_url = prepared.url
                recorded_payload = prepared.callback_url
            else:
                _check_safe_candidate_invariants(candidate)
                check_url(scope, candidate.url)
                try:
                    probe_url = replace_query_parameter(candidate.url, candidate.parameter, payload_url)
                except ValueError as exc:
                    raise ScopeViolation(
                        f'candidate URL has an invalid query: {exc}', rule_code='scope-invalid'
                    ) from exc
                check_url(scope, probe_url)
                recorded_payload = payload_url
        except ScopeViolation as exc:
            self._pending.append(_inconclusive(surface, [candidate.evidence_ids[0]], f'refused: {exc}'))
            return
        sent_at = _now()
        try:
            outer = await client.request('GET', probe_url)
        except BudgetExhausted:
            raise
        except PartexError as exc:
            self._pending.append(_inconclusive(surface, [candidate.evidence_ids[0]], f'transport error: {exc}'))
            return
        lead_payload = {
            'token': token,
            'payload_shape': shape.name,
            'payload_url': recorded_payload,
            'method': candidate.method,
            'url': candidate.url,
            'parameter': candidate.parameter,
            'subject': f'{candidate.method} {candidate.url} ({candidate.parameter})',
            'outer_evidence_id': outer.id,
            'source_evidence_ids': list(candidate.evidence_ids),
            'sent_at': sent_at,
        }
        lead_ev = ConfigEvidence(
            id='',
            source=f'ssrf-lead:{outer.id}',
            config=ConfigExcerpt(
                path=f'ssrf-lead/{token}',
                format=LEAD_FORMAT,
                content=canonical_json(lead_payload).decode(),
            ),
        )
        lead_ev = lead_ev.model_copy(update={'id': evidence_id(lead_ev)})
        await on_evidence(lead_ev)
        self._pending.append(
            _inconclusive(
                surface,
                [outer.id, lead_ev.id],
                f'token={token} shape={shape.name} sent_at={sent_at}; confirm with partex confirm-ssrf {token} --evidence <log>',
            )
        )

    def verify_recipe(self, finding: Finding, evidence: Sequence[Evidence]) -> VerificationRecipe | None:
        """No HTTP-only recipe: log-confirmed SSRF cannot be verified by replaying the outer request alone."""
        return None


def _read_operator_log_evidence(evidence_input: str) -> tuple[str, str]:
    """Load operator log evidence from a regular file path (bounded) or accept an inline log string.

    Returns ``(log_text, source_label)``. Raises ``ValidationFailed(rule_code='evidence-invalid')`` when a
    file is non-regular, empty, oversized, or invalid UTF-8, or when an inline string is blank or oversized.
    """
    is_path = False
    candidate_path: Path | None = None
    if '\n' not in evidence_input and '\r' not in evidence_input and '\x00' not in evidence_input:
        try:
            path = Path(evidence_input)
            if path.exists():
                is_path = True
                candidate_path = path
        except OSError:
            is_path = False
    if is_path and candidate_path is not None:
        try:
            info = candidate_path.stat()
            if not stat.S_ISREG(info.st_mode):
                raise ValidationFailed(
                    f'evidence file {candidate_path} is not a regular file', rule_code='evidence-invalid'
                )
            if info.st_size > MAX_CONTENT_BYTES:
                raise ValidationFailed(f'evidence file exceeds {MAX_CONTENT_BYTES} bytes', rule_code='evidence-invalid')
            with candidate_path.open('rb') as handle:
                raw = handle.read(MAX_CONTENT_BYTES + 1)
        except OSError as exc:
            raise ValidationFailed(f'cannot read evidence file: {exc}', rule_code='evidence-invalid') from exc
        if len(raw) > MAX_CONTENT_BYTES:
            raise ValidationFailed(f'evidence file exceeds {MAX_CONTENT_BYTES} bytes', rule_code='evidence-invalid')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ValidationFailed('evidence file is not valid UTF-8', rule_code='evidence-invalid') from exc
        if not text.strip():
            raise ValidationFailed('evidence file must not be empty', rule_code='evidence-invalid')
        return text, candidate_path.name
    if not evidence_input.strip():
        raise ValidationFailed('log evidence must not be empty', rule_code='evidence-invalid')
    if len(evidence_input.encode('utf-8')) > MAX_CONTENT_BYTES:
        raise ValidationFailed(f'log evidence exceeds {MAX_CONTENT_BYTES} bytes', rule_code='evidence-invalid')
    return evidence_input, 'inline'


def _parse_lead_record(item: ConfigEvidence) -> dict[str, Any] | None:
    if item.config.format != LEAD_FORMAT:
        return None
    try:
        parsed = json.loads(item.config.content)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    data = cast(dict[str, Any], parsed)
    token = data.get('token')
    return data if isinstance(token, str) and token else None


async def _cited_log_evidence_id(store: RunStore, run_id: str, finding: Finding) -> str:
    """The log evidence an existing confirmation cites, or ``''`` when none is recorded."""
    for cited in finding.evidence_ids:
        item = await store.get_evidence(run_id, cited)
        if isinstance(item, ConfigEvidence) and item.config.format == LOG_FORMAT:
            return item.id
    return ''


async def confirm_ssrf_lead(
    store: RunStore,
    token: str,
    evidence_input: str,
    *,
    run_id: str | None = None,
) -> ConfirmSsrfResult:
    """Promote a recorded ``ssrf-lead`` probe to a finding using operator-supplied log evidence (#365).

    *token* must match a ``ConfigEvidence(format='ssrf-lead')`` record already stored in the run, and the
    log text must contain that token. The log text is stored as ``ConfigEvidence(format='ssrf-log')`` and
    cited by the finding. Confirming an already-confirmed lead again is idempotent and stores nothing new.
    """
    clean_token = token.strip()
    if not clean_token:
        raise ValidationFailed('token must not be empty', rule_code='ssrf-token-invalid')
    log_text, source_label = _read_operator_log_evidence(evidence_input)

    search_runs = [run_id] if run_id is not None else [run.id for run in await store.list_runs()]
    matches: list[tuple[str, ConfigEvidence, dict[str, Any]]] = []
    for candidate_run_id in search_runs:
        for item in await store.evidence(candidate_run_id):
            if not isinstance(item, ConfigEvidence):
                continue
            lead = _parse_lead_record(item)
            if lead is not None and lead['token'] == clean_token:
                matches.append((candidate_run_id, item, lead))
    if not matches:
        raise PartexError(f'no ssrf-lead probe found for token {clean_token!r}', rule_code='ssrf-lead-not-found')
    matched_runs = {match[0] for match in matches}
    if len(matched_runs) > 1:
        raise ValidationFailed(
            f'token {clean_token!r} matched multiple runs ({", ".join(sorted(matched_runs))}); pass --run',
            rule_code='ssrf-lead-ambiguous',
        )
    matched_run_id, lead_ev, lead = matches[0]
    if clean_token not in log_text:
        # The token is what ties an operator's log line to this probe; a line without it confirms nothing.
        raise ValidationFailed(
            f'log evidence does not contain correlation token {clean_token!r}', rule_code='ssrf-log-token-missing'
        )
    outer_ev_id = str(lead['outer_evidence_id'])
    source_ids = [str(eid) for eid in lead.get('source_evidence_ids', [])]
    subject = str(lead['subject'])
    shape_name = str(lead['payload_shape'])
    payload_url = str(lead['payload_url'])
    parameter = str(lead['parameter'])
    sent_at = str(lead['sent_at'])

    title = 'Operator-confirmed server-side request (SSRF)'
    existing = next(
        (
            f
            for f in await store.findings(matched_run_id)
            if f.check_id == CHECK_ID and f.subject == subject and f.title == title
        ),
        None,
    )
    if existing is not None:
        # Already confirmed: the log line the finding cites stays its evidence; a second line is not stored.
        return ConfirmSsrfResult(
            run_id=matched_run_id,
            token=clean_token,
            finding=existing,
            log_evidence_id=await _cited_log_evidence_id(store, matched_run_id, existing),
            lead_evidence_id=lead_ev.id,
            outer_evidence_id=outer_ev_id,
            already_confirmed=True,
        )
    log_ev = ConfigEvidence(
        id='',
        source=f'operator-log:{matched_run_id}:{source_label}',
        config=ConfigExcerpt(path=f'ssrf-log/{clean_token}.log', format=LOG_FORMAT, content=log_text),
    )
    log_ev = log_ev.model_copy(update={'id': evidence_id(log_ev)})
    await store.add_evidence(matched_run_id, log_ev)

    cited = list(dict.fromkeys([outer_ev_id, lead_ev.id, log_ev.id, *source_ids]))
    fid = finding_id(CHECK_ID, subject, title, cited)
    finding = Finding(
        id=fid,
        check_id=CHECK_ID,
        check_version=CHECK_VERSION,
        severity='medium',
        subject=subject,
        title=title,
        description=(
            f'Operator log evidence ({log_ev.id}) confirmed correlation token {clean_token} sent via '
            f'parameter {parameter!r} using payload shape {shape_name!r} ({payload_url}) at {sent_at}. '
            'This establishes only what the supplied log line shows: that the target issued a request '
            'carrying the token. It does not by itself establish response contents, redirect following, '
            'or internal data exposure.'
        ),
        evidence_ids=cited,
        remediation=(
            'Validate the fetched URL against an allowlist of schemes and hosts, resolve and pin the '
            'address before connecting, refuse loopback/private/link-local/metadata destinations, and '
            'apply the restriction after every redirect.'
        ),
        status='reported',
    )
    await store.commit_findings(matched_run_id, [finding])
    await store.upsert_coverage(
        matched_run_id,
        [
            CoverageEntry(
                surface=f'{lead["method"]} {lead["url"]} ({parameter}, {shape_name})',
                risk_area=_RISK_AREA,
                outcome='reported',
                source='check_observed',
                evidence_ids=[outer_ev_id, lead_ev.id, log_ev.id],
                reason=f'confirmed by operator log evidence {log_ev.id} for token {clean_token}',
            )
        ],
    )
    return ConfirmSsrfResult(
        run_id=matched_run_id,
        token=clean_token,
        finding=finding,
        log_evidence_id=log_ev.id,
        lead_evidence_id=lead_ev.id,
        outer_evidence_id=outer_ev_id,
        already_confirmed=False,
    )


ssrf_lead_check = SsrfLeadCheck()
