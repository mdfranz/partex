"""Read-time HTTP/API surface computation over captured evidence, OpenAPI specs, and coverage (#447, PLAN §17 Q10).

Combines three read-only inputs without adding SQLite tables:

- ``capture``: routes from an imported ``--bundle`` session surface (:func:`partex.probes.bundle_surface`).
- ``observed``: concrete HTTP exchanges (:class:`~partex.models.HttpEvidence`) and downloaded assets
  (:class:`~partex.models.ArtifactEvidence`) recorded in the run.
- ``openapi``: operations declared in captured or derived OpenAPI 3.0/3.1 :class:`~partex.models.ConfigEvidence`.

Each entry carries safe, secret-redacted metadata (scheme, host, port, method, URL with non-secret query
values preserved, normalized path, matched/declared OpenAPI ``path_template``, query parameter names,
status codes, media types, provenance ``sources``, ``observed`` flag, and ``ev_*`` ``source_ids``) joined
against the run's :class:`~partex.models.CoverageEntry` rows so agents can filter for unexercised or
``needs_follow_up`` / ``not_applicable`` routes (``uncovered_only=True``).
"""

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast
from urllib.parse import parse_qsl, urlsplit

import yaml

from .checks.api_inventory import collapse_path_ids
from .ids import sha256_hex
from .models import (
    ArtifactEvidence,
    ConfigEvidence,
    CoverageEntry,
    Evidence,
    HttpEvidence,
    redact,
    scrub_secrets,
    scrub_url,
)
from .openapi_resolver import (
    HTTP_METHODS,
    DeclaredOperation,
    LoadedContract,
    load_openapi_contract,
    match_operation,
    normalize_request_path,
    resolve_local_pointer,
)
from .probes import (
    SURFACE_CATEGORIES,
    SurfaceCategory,
    SurfaceEntry,
    classify_route,
    display_url,
    media_type,
    parse_media_type,
    route_key,
)

__all__ = [
    'SURFACE_MAX_LIMIT',
    'SURFACE_SOURCES',
    'UNCOVERED_OUTCOMES',
    'ComputedSurfaceEntry',
    'SurfaceCoverage',
    'SurfaceSource',
    'build_surface',
    'scrub_surface_entry',
]

SURFACE_MAX_LIMIT = 200
"""Maximum entries one ``list_surface`` call returns; page with ``offset`` for the rest."""

type SurfaceSource = Literal['capture', 'observed', 'openapi']
SURFACE_SOURCES: tuple[SurfaceSource, ...] = ('capture', 'observed', 'openapi')

type CoverageOutcome = Literal['reported', 'no_issue_found', 'ruled_out', 'not_applicable', 'needs_follow_up']
UNCOVERED_OUTCOMES: frozenset[str] = frozenset({'needs_follow_up', 'not_applicable'})

_REQUEST_URL_SECRET_PATH = '$.http.request.url'
_ARTIFACT_URL_SECRET_PATH = '$.artifact.url'
_DEFAULT_PORTS = {'http': 80, 'https': 443}
_HTTP_METHOD_RE = re.compile(r'^[A-Z]{3,10}$')
_TEMPLATE_TOKEN_RE = re.compile(r'\{([^{}/]+)\}')
_TRAILING_QUALIFIER_RE = re.compile(r'\s+\([^()]+\)\s*$')
_SCOPE_METHOD_PREFIX_RE = re.compile(
    r'^(?P<label>[^/\s][^:]*?):\s+(?P<rest>(?:GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|TRACE|PATH)\s+.+)$'
)


@dataclass(frozen=True, slots=True)
class SurfaceCoverage:
    """One route-level :class:`~partex.models.CoverageEntry` joined onto a surface entry."""

    risk_area: str
    outcome: CoverageOutcome
    source: Literal['check_observed', 'agent_reported']
    reason: str = ''

    def to_dict(self) -> dict[str, Any]:
        return {
            'risk_area': self.risk_area,
            'outcome': self.outcome,
            'source': self.source,
            'reason': self.reason,
        }


@dataclass(frozen=True, slots=True)
class ComputedSurfaceEntry:
    """One discovered or declared route on a run's surface, joined against ``coverage_entries``."""

    method: str
    url: str
    scheme: str | None
    host: str | None
    port: int | None
    path: str
    path_template: str | None
    category: SurfaceCategory
    sources: tuple[SurfaceSource, ...]
    observed: bool
    query_params: tuple[str, ...]
    status_codes: tuple[int, ...]
    request_types: tuple[str, ...]
    response_types: tuple[str, ...]
    source_ids: tuple[str, ...]
    coverage: tuple[SurfaceCoverage, ...] = ()

    @property
    def is_uncovered(self) -> bool:
        """True when not yet observed in captured exchanges, or any joined coverage entry needs follow-up."""
        return not self.observed or any(item.outcome in UNCOVERED_OUTCOMES for item in self.coverage)

    def to_dict(self) -> dict[str, Any]:
        return {
            'method': self.method,
            'url': self.url,
            'scheme': self.scheme,
            'host': self.host,
            'port': self.port,
            'path': self.path,
            'path_template': self.path_template,
            'category': self.category,
            'sources': list(self.sources),
            'observed': self.observed,
            'query_params': list(self.query_params),
            'status_codes': list(self.status_codes),
            'request_types': list(self.request_types),
            'response_types': list(self.response_types),
            'source_ids': list(self.source_ids),
            'coverage': [item.to_dict() for item in self.coverage],
        }


def scrub_surface_entry(entry: Mapping[str, Any], secrets: Iterable[str]) -> dict[str, Any]:
    """Scrub registered secret values from a serialized surface entry without altering JSON structure."""
    secret_tuple = tuple(s for s in secrets if s)
    if not secret_tuple:
        return dict(entry)

    def _scrub_value(value: Any, *, is_url: bool = False) -> Any:
        if isinstance(value, str):
            return scrub_url(value, secret_tuple) if is_url else scrub_secrets(value, secret_tuple)
        if isinstance(value, list):
            return [_scrub_value(item) for item in value]
        if isinstance(value, dict):
            return {k: _scrub_value(v, is_url=(k == 'url')) for k, v in value.items()}
        return value

    return {key: _scrub_value(val, is_url=(key == 'url')) for key, val in entry.items()}


# ── URL, origin, and parameter helpers ───────────────────────────────────────


type _Origin = tuple[str, str, int]


def _parse_origin(url: str) -> _Origin | None:
    try:
        parts = urlsplit(url)
        raw_port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    host = (parts.hostname or '').rstrip('.').lower()
    if not host or '{' in host or '}' in host:
        return None
    port = raw_port if raw_port is not None else _DEFAULT_PORTS[scheme]
    return scheme, host, port


def _authority_key(scheme: str, host: str, port: int) -> str:
    if port != _DEFAULT_PORTS.get(scheme):
        authority = f'[{host}]' if ':' in host else host
        return f'{authority}:{port}'
    return host


def _host_key_from_url(url: str) -> str:
    parsed = _parse_origin(url)
    return '' if parsed is None else _authority_key(*parsed)


def _format_origin(origin: _Origin) -> str:
    scheme, host, port = origin
    bracketed = f'[{host}]' if ':' in host else host
    if port != _DEFAULT_PORTS.get(scheme):
        return f'{scheme}://{bracketed}:{port}'
    return f'{scheme}://{bracketed}'


def _query_param_names(url: str) -> list[str]:
    try:
        query = urlsplit(url).query
    except ValueError:
        return []
    if not query:
        return []
    return sorted({name for name, _ in parse_qsl(query, keep_blank_values=True) if name})


def _append_unique[T](items: list[T], value: T) -> None:
    if value not in items:
        items.append(value)


def _classify_surface_route(
    method: str,
    url_or_path: str,
    response_types: Sequence[str],
    *,
    from_openapi: bool,
) -> SurfaceCategory:
    primary = response_types[0] if response_types else None
    category = classify_route(method, url_or_path, primary)
    if from_openapi and category == 'document' and primary is None:
        return 'api'
    return category


# ── Mutable accumulator during surface assembly ──────────────────────────────


@dataclass(slots=True)
class _RouteBuilder:
    method: str
    url: str
    scheme: str | None
    host: str | None
    port: int | None
    path: str
    path_template: str | None = None
    sources: list[SurfaceSource] = field(default_factory=list)
    query_params: set[str] = field(default_factory=set)
    status_codes: list[int] = field(default_factory=list)
    request_types: list[str] = field(default_factory=list)
    response_types: list[str] = field(default_factory=list)
    source_ids: list[str] = field(default_factory=list)
    fallback_category: SurfaceCategory | None = None

    @property
    def authority(self) -> str:
        if self.scheme is None or self.host is None or self.port is None:
            return ''
        return _authority_key(self.scheme, self.host, self.port)

    @property
    def observed(self) -> bool:
        return 'observed' in self.sources


# ── OpenAPI contract provenance and scoping ──────────────────────────────────


def _expand_server_url(server_raw: Any) -> str:
    if not isinstance(server_raw, dict):
        return ''
    srv = cast(dict[str, Any], server_raw)
    url = srv.get('url')
    if not isinstance(url, str) or not url.strip():
        return ''
    variables = srv.get('variables')
    if isinstance(variables, dict):
        var_map = cast(dict[str, Any], variables)

        def _sub_var(match: re.Match[str]) -> str:
            entry = var_map.get(match.group(1))
            if isinstance(entry, dict):
                default = cast(dict[str, Any], entry).get('default')
                if isinstance(default, str):
                    return default
            return match.group(0)

        url = _TEMPLATE_TOKEN_RE.sub(_sub_var, url)
    return url.strip()


def _deref_local(raw: Any, doc: Mapping[str, Any], seen: frozenset[str] = frozenset()) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    obj = cast(dict[str, Any], raw)
    ref = obj.get('$ref')
    if not isinstance(ref, str):
        return obj
    if ref in seen:
        return {k: v for k, v in obj.items() if k != '$ref'}
    target, err = resolve_local_pointer(doc, ref)
    if err is not None or not isinstance(target, dict):
        return None
    resolved = _deref_local(target, doc, seen | {ref})
    if resolved is None:
        return None
    siblings = {k: v for k, v in obj.items() if k != '$ref'}
    return {**resolved, **siblings}


def _extract_server_origins(content: str) -> list[_Origin]:
    stripped = content.lstrip()
    if not stripped:
        return []
    parsed: Any
    if stripped.startswith('{'):
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            try:
                parsed = yaml.safe_load(content)
            except yaml.YAMLError:
                return []
    else:
        try:
            parsed = yaml.safe_load(content)
        except yaml.YAMLError:
            return []
    if not isinstance(parsed, dict):
        return []
    doc = cast(dict[str, Any], parsed)
    origins: list[_Origin] = []

    def _collect(raw_servers: Any) -> None:
        if not isinstance(raw_servers, list):
            return
        for entry in cast(list[Any], raw_servers):
            if (expanded := _expand_server_url(entry)) and (origin := _parse_origin(expanded)) is not None:
                _append_unique(origins, origin)

    _collect(doc.get('servers'))
    raw_paths = doc.get('paths')
    if isinstance(raw_paths, dict):
        for raw_item in cast(dict[Any, Any], raw_paths).values():
            path_item = _deref_local(raw_item, doc)
            if path_item is None:
                continue
            _collect(path_item.get('servers'))
            for method in HTTP_METHODS:
                raw_op = path_item.get(method)
                if isinstance(raw_op, dict):
                    _collect(cast(dict[str, Any], raw_op).get('servers'))
    return origins


def _extract_capture_origins(
    cfg_ev: ConfigEvidence,
    http_by_id: Mapping[str, HttpEvidence],
    artifact_by_id: Mapping[str, ArtifactEvidence],
    http_exchanges: Sequence[HttpEvidence],
    artifacts: Sequence[ArtifactEvidence],
) -> list[_Origin]:
    origins: list[_Origin] = []
    source = cfg_ev.source
    if source.startswith('derived:'):
        origin_id, sep, clean_url = source.removeprefix('derived:').partition(':')
        if sep:
            if clean_url and (parsed := _parse_origin(clean_url)) is not None:
                _append_unique(origins, parsed)
            if (
                (origin_http := http_by_id.get(origin_id)) is not None
                and _REQUEST_URL_SECRET_PATH not in origin_http.secret_fields
                and (parsed := _parse_origin(origin_http.http.request.url)) is not None
            ):
                _append_unique(origins, parsed)
            if (
                (origin_art := artifact_by_id.get(origin_id)) is not None
                and _ARTIFACT_URL_SECRET_PATH not in origin_art.secret_fields
                and (parsed := _parse_origin(origin_art.artifact.url)) is not None
            ):
                _append_unique(origins, parsed)
    elif (parsed := _parse_origin(source)) is not None:
        _append_unique(origins, parsed)

    if (parsed := _parse_origin(cfg_ev.config.path)) is not None:
        _append_unique(origins, parsed)

    content = cfg_ev.config.content
    if content:
        content_sha = sha256_hex(content.encode('utf-8'))
        for art in artifacts:
            if (
                _ARTIFACT_URL_SECRET_PATH not in art.secret_fields
                and 200 <= art.artifact.status_code < 300
                and art.artifact.sha256 == content_sha
                and (parsed := _parse_origin(art.artifact.url)) is not None
            ):
                _append_unique(origins, parsed)
        for ex in http_exchanges:
            resp = ex.http.response
            if (
                _REQUEST_URL_SECRET_PATH not in ex.secret_fields
                and 200 <= resp.status_code < 300
                and resp.body_note != 'truncated'
                and resp.body == content
                and (parsed := _parse_origin(ex.http.request.url)) is not None
            ):
                _append_unique(origins, parsed)
    return origins


@dataclass(slots=True)
class _ContractScope:
    bound_authorities: frozenset[str]
    preferred_origins: list[_Origin]
    contracts: list[LoadedContract]


def _group_openapi_scopes(
    evidence: Sequence[Evidence],
) -> list[_ContractScope]:
    openapi_items = [
        item for item in evidence if isinstance(item, ConfigEvidence) and item.config.format.lower() == 'openapi'
    ]
    valid_pairs = [
        (item, contract) for item in openapi_items if (contract := load_openapi_contract(item)).load_error is None
    ]
    if not valid_pairs:
        return []

    http_exchanges = [item for item in evidence if isinstance(item, HttpEvidence)]
    http_by_id = {ex.id: ex for ex in http_exchanges}
    artifacts = [item for item in evidence if isinstance(item, ArtifactEvidence)]
    artifact_by_id = {art.id: art for art in artifacts}

    cap_origins_per = [
        _extract_capture_origins(cfg, http_by_id, artifact_by_id, http_exchanges, artifacts) for cfg, _ in valid_pairs
    ]
    srv_origins_per = [_extract_server_origins(cfg.config.content) for cfg, _ in valid_pairs]

    cap_auth_per = [{_authority_key(*o) for o in origins} for origins in cap_origins_per]
    bound_per: list[tuple[set[str], list[_Origin]]] = []
    for idx in range(len(valid_pairs)):
        cap_auth = cap_auth_per[idx]
        other_cap: set[str] = set()
        if cap_auth:
            for j, other in enumerate(cap_auth_per):
                if j != idx:
                    other_cap.update(other)
        kept_srv_origins = [o for o in srv_origins_per[idx] if not cap_auth or _authority_key(*o) not in other_cap]
        preferred: list[_Origin] = []
        for o in (*cap_origins_per[idx], *kept_srv_origins):
            _append_unique(preferred, o)
        bound_auth = cap_auth | {_authority_key(*o) for o in kept_srv_origins}
        bound_per.append((bound_auth, preferred))

    host_groups: list[tuple[set[str], list[_Origin], list[LoadedContract]]] = []
    unbound_contracts: list[LoadedContract] = []
    for idx, (_, contract) in enumerate(valid_pairs):
        b_auth, pref_origins = bound_per[idx]
        if not b_auth:
            unbound_contracts.append(contract)
            continue
        matching = [g_idx for g_idx, (g_auth, _, _) in enumerate(host_groups) if g_auth & b_auth]
        if not matching:
            host_groups.append((set(b_auth), list(pref_origins), [contract]))
        else:
            first_idx = matching[0]
            merged_auth, merged_pref, merged_lcs = host_groups[first_idx]
            merged_auth.update(b_auth)
            for o in pref_origins:
                _append_unique(merged_pref, o)
            merged_lcs.append(contract)
            for extra_idx in reversed(matching[1:]):
                extra_auth, extra_pref, extra_lcs = host_groups.pop(extra_idx)
                merged_auth.update(extra_auth)
                for o in extra_pref:
                    _append_unique(merged_pref, o)
                merged_lcs.extend(extra_lcs)

    scopes = [
        _ContractScope(
            bound_authorities=frozenset(g_auth),
            preferred_origins=g_pref,
            contracts=g_lcs,
        )
        for g_auth, g_pref, g_lcs in host_groups
    ]
    if unbound_contracts:
        scopes.append(_ContractScope(bound_authorities=frozenset(), preferred_origins=[], contracts=unbound_contracts))
    return scopes


# ── Coverage-entry matching ──────────────────────────────────────────────────


def _template_matches_path(template: str, concrete_path: str) -> bool:
    if '{' not in template:
        return template == concrete_path
    tpl_parts = [seg for seg in template.strip('/').split('/') if seg]
    path_parts = [seg for seg in concrete_path.strip('/').split('/') if seg]
    if len(tpl_parts) != len(path_parts):
        return False
    for tpl_seg, path_seg in zip(tpl_parts, path_parts, strict=True):
        if '{' not in tpl_seg and '}' not in tpl_seg:
            if tpl_seg != path_seg:
                return False
            continue
        if _TEMPLATE_TOKEN_RE.fullmatch(tpl_seg):
            if not path_seg:
                return False
            continue
        pieces = ['^']
        pos = 0
        for m in _TEMPLATE_TOKEN_RE.finditer(tpl_seg):
            pieces.append(re.escape(tpl_seg[pos : m.start()]))
            pieces.append('[^/]+')
            pos = m.end()
        pieces.append(re.escape(tpl_seg[pos:]))
        pieces.append('$')
        if not re.compile(''.join(pieces)).fullmatch(path_seg):
            return False
    return True


def _parse_label_hosts(label: str) -> frozenset[str]:
    hosts: set[str] = set()
    base_label = label.split('#', 1)[0].strip()
    for part in base_label.split(','):
        candidate = part.strip()
        if not candidate or candidate.startswith('/'):
            continue
        if host_key := _host_key_from_url(f'http://{candidate}'):
            hosts.add(host_key)
    return frozenset(hosts)


def _coverage_matches_entry(cov: CoverageEntry, entry: _RouteBuilder) -> bool:
    raw_surface = cov.surface.strip()
    if not raw_surface:
        return False

    # Strip trailing " (param...)" qualifiers added by open-redirect / ssrf coverage rows.
    cleaned = _TRAILING_QUALIFIER_RE.sub('', raw_surface).strip()
    label_hosts: frozenset[str] = frozenset()
    if prefix_match := _SCOPE_METHOD_PREFIX_RE.match(cleaned):
        label_hosts = _parse_label_hosts(prefix_match.group('label'))
        cleaned = prefix_match.group('rest').strip()

    if label_hosts and entry.authority and entry.authority not in label_hosts:
        return False

    verb, sep, target = cleaned.partition(' ')
    verb_upper = verb.upper()
    if sep and (verb_upper == 'PATH' or _HTTP_METHOD_RE.fullmatch(verb_upper)):
        target = target.strip()
        if verb_upper != 'PATH' and verb_upper != entry.method:
            return False
        if target.startswith(('http://', 'https://')):
            target_origin = _parse_origin(target)
            if target_origin is None:
                return False
            target_auth = _authority_key(*target_origin)
            if entry.authority and entry.authority != target_auth:
                return False
            if urlsplit(target).query:
                return verb_upper == 'PATH' or route_key(verb_upper, target) == route_key(entry.method, entry.url)
            target_path = normalize_request_path(target)
        elif target.startswith('/'):
            target_path = target.rstrip('/') if target != '/' else '/'
        else:
            return False

        if target_path in {entry.path, entry.path_template}:
            return True
        if entry.path != '/' and entry.path.rstrip('/') == target_path:
            return True
        if (
            entry.path_template is not None
            and entry.path_template.endswith(target_path)
            and cov.evidence_ids
            and bool(set(cov.evidence_ids) & set(entry.source_ids))
        ):
            return True
        if '{' in target_path:
            if collapse_path_ids(entry.path) == target_path:
                return True
            if _template_matches_path(target_path, entry.path):
                return True
        return False

    # Origin-only coverage entries (e.g. "https://app.example.test") apply to the whole host, not one route.
    if '://' in cleaned:
        return False

    # Path-only or "host/path" coverage entries (e.g. invalid OpenAPI spec path or direct path closure).
    if cleaned.startswith('/'):
        norm = cleaned.rstrip('/') if cleaned != '/' else '/'
        if entry.path == norm or (entry.path != '/' and entry.path.rstrip('/') == norm):
            return not cov.evidence_ids or bool(set(cov.evidence_ids) & set(entry.source_ids))
        return False

    slash_idx = cleaned.find('/')
    if slash_idx > 0:
        host_part = cleaned[:slash_idx]
        path_part = cleaned[slash_idx:]
        host_key = _host_key_from_url(f'http://{host_part}')
        if host_key and (not entry.authority or entry.authority == host_key):
            norm = path_part.rstrip('/') if path_part != '/' else '/'
            if entry.path == norm or (entry.path != '/' and entry.path.rstrip('/') == norm):
                return not cov.evidence_ids or bool(set(cov.evidence_ids) & set(entry.source_ids))
    return False


# ── Public surface builder ───────────────────────────────────────────────────


def build_surface(
    evidence: Sequence[Evidence],
    coverage: Sequence[CoverageEntry] = (),
    *,
    seed_surface: Sequence[SurfaceEntry] = (),
    default_base_url: str | None = None,
) -> tuple[ComputedSurfaceEntry, ...]:
    """Compute a run's HTTP/API surface at read time from capture, live evidence, OpenAPI specs, and coverage.

    Ordered deterministically by :data:`~partex.probes.SURFACE_CATEGORIES` (highest signal first), preserving
    registration order within each category. Pure function: performs no I/O, network, or database access.
    """
    builders: dict[tuple[str, str], _RouteBuilder] = {}

    def _upsert_concrete(
        *,
        method: str,
        raw_url: str,
        source_kind: SurfaceSource,
        status_code: int,
        req_type: str | None,
        resp_type: str | None,
        source_id: str,
        fallback_category: SurfaceCategory | None = None,
    ) -> None:
        parsed_origin = _parse_origin(raw_url)
        if parsed_origin is None:
            return
        scheme, host, port = parsed_origin
        clean_url = display_url(raw_url)
        upper_method = method.upper()
        key = route_key(upper_method, clean_url)
        builder = builders.get(key)
        if builder is None:
            builder = _RouteBuilder(
                method=upper_method,
                url=clean_url,
                scheme=scheme,
                host=host,
                port=port,
                path=normalize_request_path(clean_url),
                fallback_category=fallback_category,
            )
            builders[key] = builder
        _append_unique(builder.sources, source_kind)
        builder.query_params.update(_query_param_names(clean_url))
        _append_unique(builder.status_codes, status_code)
        if req_type is not None:
            _append_unique(builder.request_types, req_type)
        if resp_type is not None:
            _append_unique(builder.response_types, resp_type)
        _append_unique(builder.source_ids, source_id)

    # 1. Imported capture surface (--bundle seed_surface), if any.
    for seed in seed_surface:
        _upsert_concrete(
            method=seed.method,
            raw_url=seed.url,
            source_kind='capture',
            status_code=seed.status_code,
            req_type=seed.request_type,
            resp_type=seed.response_type,
            source_id=seed.source_id,
            fallback_category=seed.category,
        )

    # 2. Observed run evidence (HttpEvidence and ArtifactEvidence), with secret_fields redacted.
    for item in evidence:
        if isinstance(item, HttpEvidence):
            if _REQUEST_URL_SECRET_PATH in item.secret_fields:
                continue
            redacted_http = cast(HttpEvidence, redact(item))
            req, resp = redacted_http.http.request, redacted_http.http.response
            method = req.method.strip().upper()
            if not _HTTP_METHOD_RE.fullmatch(method):
                continue
            _upsert_concrete(
                method=method,
                raw_url=req.url,
                source_kind='observed',
                status_code=resp.status_code,
                req_type=media_type(req.headers),
                resp_type=media_type(resp.headers),
                source_id=item.id,
            )
        elif isinstance(item, ArtifactEvidence):
            if _ARTIFACT_URL_SECRET_PATH in item.secret_fields:
                continue
            redacted_art = cast(ArtifactEvidence, redact(item))
            art = redacted_art.artifact
            art_type = parse_media_type(art.content_type) or media_type(art.headers)
            _upsert_concrete(
                method='GET',
                raw_url=art.url,
                source_kind='observed',
                status_code=art.status_code,
                req_type=None,
                resp_type=art_type,
                source_id=item.id,
            )

    # 3. Reconcile OpenAPI ConfigEvidence operations (matching observed/capture routes + adding unobserved ops).
    contract_scopes = _group_openapi_scopes(evidence)
    if contract_scopes:
        all_bound_authorities = frozenset(auth for sc in contract_scopes for auth in sc.bound_authorities)
        default_origin = _parse_origin(default_base_url) if default_base_url else None

        for scope in contract_scopes:
            ops_by_key: dict[str, DeclaredOperation] = {}
            for contract in scope.contracts:
                for op in contract.operations:
                    ops_by_key.setdefault(op.key, op)
            declared_ops = tuple(ops_by_key.values())
            if not declared_ops:
                continue

            if scope.bound_authorities:
                scope_builders = [b for b in builders.values() if b.authority in scope.bound_authorities]
            else:
                scope_builders = [b for b in builders.values() if b.authority not in all_bound_authorities]

            observed_op_keys: set[str] = set()
            for builder in scope_builders:
                match = match_operation(declared_ops, builder.method, builder.url)
                if match is None or match.operation is None:
                    continue
                op = match.operation
                builder.path_template = op.path_template
                _append_unique(builder.sources, 'openapi')
                _append_unique(builder.source_ids, op.contract_evidence_id)
                builder.query_params.update(op.query_params)
                if builder.observed:
                    observed_op_keys.add(op.key)

            # Pick an origin for unobserved declared operations when determinable without guessing scheme.
            scope_origin: _Origin | None = None
            if scope.preferred_origins:
                scope_origin = scope.preferred_origins[0]
            elif default_origin is not None and (
                not scope.bound_authorities or _authority_key(*default_origin) in scope.bound_authorities
            ):
                scope_origin = default_origin
            else:
                distinct_origins: list[_Origin] = []
                for b in scope_builders:
                    if b.scheme is not None and b.host is not None and b.port is not None:
                        _append_unique(distinct_origins, (b.scheme, b.host, b.port))
                if len(distinct_origins) == 1:
                    scope_origin = distinct_origins[0]

            for op in declared_ops:
                if op.key in observed_op_keys:
                    continue
                if scope_origin is not None:
                    op_url = display_url(f'{_format_origin(scope_origin)}{op.path_template}')
                    op_key = route_key(op.method, op_url)
                    op_scheme, op_host, op_port = scope_origin
                else:
                    op_url = op.path_template
                    op_key = (op.method, op.path_template)
                    op_scheme = op_host = op_port = None

                existing = builders.get(op_key)
                if existing is not None:
                    existing.path_template = op.path_template
                    _append_unique(existing.sources, 'openapi')
                    _append_unique(existing.source_ids, op.contract_evidence_id)
                    existing.query_params.update(op.query_params)
                    continue

                resp_types = ['application/json'] if any(r.has_json_media for r in op.responses.values()) else []
                builders[op_key] = _RouteBuilder(
                    method=op.method,
                    url=op_url,
                    scheme=op_scheme,
                    host=op_host,
                    port=op_port,
                    path=op.path_template,
                    path_template=op.path_template,
                    sources=['openapi'],
                    query_params=set(op.query_params),
                    response_types=resp_types,
                    source_ids=[op.contract_evidence_id],
                )

    # 4. Join route-level coverage_entries and finalize immutable ComputedSurfaceEntry records.
    assembled: list[ComputedSurfaceEntry] = []
    for builder in builders.values():
        ordered_sources = tuple(src for src in SURFACE_SOURCES if src in builder.sources)
        from_openapi = 'openapi' in ordered_sources
        if builder.sources == ['capture'] and builder.fallback_category is not None:
            category = builder.fallback_category
        else:
            category = _classify_surface_route(
                builder.method,
                builder.url,
                builder.response_types,
                from_openapi=from_openapi,
            )

        matched_coverage = tuple(
            SurfaceCoverage(
                risk_area=cov.risk_area,
                outcome=cov.outcome,
                source=cov.source,
                reason=cov.reason,
            )
            for cov in coverage
            if _coverage_matches_entry(cov, builder)
        )

        assembled.append(
            ComputedSurfaceEntry(
                method=builder.method,
                url=builder.url,
                scheme=builder.scheme,
                host=builder.host,
                port=builder.port,
                path=builder.path,
                path_template=builder.path_template,
                category=category,
                sources=ordered_sources,
                observed='observed' in ordered_sources,
                query_params=tuple(sorted(builder.query_params)),
                status_codes=tuple(builder.status_codes),
                request_types=tuple(builder.request_types),
                response_types=tuple(builder.response_types),
                source_ids=tuple(builder.source_ids),
                coverage=matched_coverage,
            )
        )

    return tuple(sorted(assembled, key=lambda entry: SURFACE_CATEGORIES.index(entry.category)))
