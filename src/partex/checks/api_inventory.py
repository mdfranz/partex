"""api-contract-conformance — built-in passive check for OpenAPI inventory and contract conformance.

Issue #24 (Slice S1, docs/skills/PLAN.md §4 P1.1).  Pure function over validated evidence: no I/O,
network, model, or storage access.  Registered via the ``partex.checks`` entry point; guidance lives
in ``skills/api-inventory/`` (data, never executed).

Reconciles captured ``HttpEvidence`` exchanges against ``ConfigEvidence`` items with
``config.format == 'openapi'``:

- Normalized operation keys (PLAN §12): ``METHOD /path/{param}`` (static segments win over
  parameterized segments; single-endpoint GraphQL/RPC surfaces collapse to one key).
- Findings:
  - Shadow / undocumented operations (``medium``, OWASP API9:2023)
  - Disallowed / excessive response fields (``medium`` / ``high``, OWASP API3:2023 BOPLA)
- Coverage ledger (``coverage(evidence)``):
  - Conforming operations -> ``no_issue_found``
  - Finding-bearing operations -> ``reported``
  - Unobserved declared operations -> ``needs_follow_up`` (not findings)
  - No contract in bundle / unresolvable external ``$ref`` -> ``not_applicable`` (insufficient evidence)
"""

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import parse_qsl, urlsplit

import yaml

from ..ids import normalized_operation_key, sha256_hex
from ..models import (
    ArtifactEvidence,
    ConfigEvidence,
    CoverageEntry,
    Evidence,
    FindingDraft,
    HttpEvidence,
    Severity,
    get_header,
)
from ..openapi_resolver import (
    HTTP_METHODS,
    DeclaredOperation,
    FieldViolation,
    LoadedContract,
    check_response_body,
    load_openapi_contract,
    match_operation,
    max_violation_severity,
    normalize_request_path,
    resolve_local_pointer,
)

CHECK_ID = 'api-contract-conformance'
CHECK_VERSION = '1.0'
CHECK_TITLE = 'API Contract Conformance and Surface Inventory'
CHECK_DESCRIPTION = (
    'Build a normalized API operation inventory from captured HTTP exchanges and reconcile '
    'observed traffic against OpenAPI config excerpts for undocumented shadow routes (API9:2023) '
    'and disallowed or sensitive response properties (API3:2023).'
)

_NUMERIC_SEG = re.compile(r'^\d+$')
_UUID_SEG = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_LONG_HEX_SEG = re.compile(r'^[0-9a-fA-F]{16,}$')
_API_LIKE_PREFIX = re.compile(r'^/(?:api|v\d+|graphql|gql|rpc|jsonrpc)(?:/|$)', re.IGNORECASE)
_VERSION_PREFIX_RE = re.compile(r'^/(?:api/)?(v\d+)(?:/|$)', re.IGNORECASE)
_TEMPLATE_TOKEN_RE = re.compile(r'\{([^{}/]+)\}')


# ── Helpers ──────────────────────────────────────────────────────────────────


def _origin_of(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme and parts.netloc:
        return f'{parts.scheme}://{parts.netloc}'
    return url


def _host_of(url: str) -> str:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return ''
    scheme = parts.scheme.lower()
    if scheme not in {'http', 'https', ''}:
        return ''
    host = (parts.hostname or '').rstrip('.').lower()
    if not host or '{' in host or '}' in host:
        return ''
    default_port = {'http': 80, 'https': 443}.get(scheme)
    if port is not None and port != default_port:
        authority = f'[{host}]' if ':' in host else host
        return f'{authority}:{port}'
    return host


def _query_param_names(url: str) -> tuple[str, ...]:
    query = urlsplit(url).query
    if not query:
        return ()
    names = {name for name, _ in parse_qsl(query, keep_blank_values=True) if name}
    return tuple(sorted(names))


def collapse_path_ids(url_or_path: str) -> str:
    """Collapse concrete numeric, UUID, and long-hex path segments to ``{id}`` on unmatched paths.

    Static segments (including single-endpoint surfaces like ``/graphql`` or ``/rpc``) stay intact,
    so no raw identifier values enter finding titles, subjects, coverage surfaces, or surface keys.
    """
    norm = normalize_request_path(url_or_path)
    if norm == '/':
        return '/'
    stripped = norm.rstrip('/') if norm != '/' else '/'
    segments = [
        '{id}' if (_NUMERIC_SEG.fullmatch(seg) or _UUID_SEG.fullmatch(seg) or _LONG_HEX_SEG.fullmatch(seg)) else seg
        for seg in stripped.strip('/').split('/')
    ]
    return '/' + '/'.join(segments)


def _is_inside_api_prefix(path: str, server_prefixes: Sequence[str]) -> bool:
    if _API_LIKE_PREFIX.match(path):
        return True
    return any(prefix and (path == prefix or path.startswith(prefix + '/')) for prefix in server_prefixes)


def _is_non_api_edge_or_document_response(exchange: HttpEvidence, server_prefixes: Sequence[str]) -> bool:
    """True for HTML page navigations and edge redirects/challenges/errors outside API prefixes."""
    path = normalize_request_path(exchange.http.request.url)
    if _is_inside_api_prefix(path, server_prefixes):
        return False
    status = exchange.http.response.status_code
    if 300 <= status < 400:
        return True
    if status in {401, 403}:
        return True
    if 500 <= status < 600:
        return True
    if status == 204 and (path == '/' or path == '/.well-known' or path.startswith('/.well-known/')):
        return True
    method = exchange.http.request.method.upper()
    if method in {'GET', 'HEAD'} and 200 <= status < 400:
        ct = (get_header(exchange.http.response.headers, 'Content-Type') or '').lower()
        if 'text/html' in ct or 'application/xhtml+xml' in ct:
            return True
    return False


def _revision_label(revision: str | None, contract_path: str | None = None) -> str:
    if revision:
        return f'contract revision {revision}'
    if contract_path:
        return f'contract {contract_path}'
    return 'contract revision unspecified'


def _declared_versions(operations: Sequence[DeclaredOperation]) -> frozenset[str]:
    versions: set[str] = set()
    for op in operations:
        if match := _VERSION_PREFIX_RE.match(op.path_template):
            versions.add(match.group(1).lower())
    return frozenset(versions)


# ── Contract host provenance extraction ──────────────────────────────────────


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


def _extract_contract_server_hosts(content: str) -> tuple[str, ...]:
    """Extract normalized explicit hostnames declared in OpenAPI ``servers`` lists."""
    stripped = content.lstrip()
    if not stripped:
        return ()
    parsed: Any
    if stripped.startswith('{'):
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            try:
                parsed = yaml.safe_load(content)
            except yaml.YAMLError:
                return ()
    else:
        try:
            parsed = yaml.safe_load(content)
        except yaml.YAMLError:
            return ()
    if not isinstance(parsed, dict):
        return ()
    doc = cast(dict[str, Any], parsed)
    hosts: set[str] = set()

    def _collect(raw_servers: Any) -> None:
        if not isinstance(raw_servers, list):
            return
        for entry in cast(list[Any], raw_servers):
            if (expanded := _expand_server_url(entry)) and (host := _host_of(expanded)):
                hosts.add(host)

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
    return tuple(sorted(hosts))


def _extract_capture_hosts(
    cfg_ev: ConfigEvidence,
    http_by_id: Mapping[str, HttpEvidence],
    artifact_by_id: Mapping[str, ArtifactEvidence],
    http_exchanges: Sequence[HttpEvidence],
    artifacts: Sequence[ArtifactEvidence],
) -> tuple[str, ...]:
    """Extract origin host(s) from ``derived:`` provenance or matching spec captures in *evidence*."""
    hosts: set[str] = set()
    source = cfg_ev.source
    if source.startswith('derived:'):
        origin_id, sep, clean_url = source.removeprefix('derived:').partition(':')
        if sep:
            if clean_url and (host := _host_of(clean_url)):
                hosts.add(host)
            if (origin_http := http_by_id.get(origin_id)) is not None and (
                host := _host_of(origin_http.http.request.url)
            ):
                hosts.add(host)
            if (origin_art := artifact_by_id.get(origin_id)) is not None and (
                host := _host_of(origin_art.artifact.url)
            ):
                hosts.add(host)
    elif urlsplit(source).scheme.lower() in {'http', 'https'} and (host := _host_of(source)):
        hosts.add(host)

    if urlsplit(cfg_ev.config.path).scheme.lower() in {'http', 'https'} and (host := _host_of(cfg_ev.config.path)):
        hosts.add(host)

    content = cfg_ev.config.content
    if content:
        content_sha = sha256_hex(content.encode('utf-8'))
        for art in artifacts:
            if (
                200 <= art.artifact.status_code < 300
                and art.artifact.sha256 == content_sha
                and (host := _host_of(art.artifact.url))
            ):
                hosts.add(host)
        for ex in http_exchanges:
            resp = ex.http.response
            if (
                200 <= resp.status_code < 300
                and resp.body_note != 'truncated'
                and resp.body == content
                and (host := _host_of(ex.http.request.url))
            ):
                hosts.add(host)

    return tuple(sorted(hosts))


# ── Reconciliation core ──────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class _ShadowGroup:
    key: str
    method: str
    path_template: str
    matched_declared_path: bool
    evidence_ids: tuple[str, ...]
    query_params: tuple[str, ...]
    hosts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _MatchedGroup:
    operation: DeclaredOperation
    evidence_ids: tuple[str, ...]
    has_2xx: bool
    violations: tuple[FieldViolation, ...]
    unresolved_ref: str | None
    observed_query_params: tuple[str, ...]
    hosts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ScopedInventory:
    """Reconciliation result for one host-bound (or bundle-wide) contract scope."""

    scope_label: str | None
    """Host/contract qualifier set when multiple contract scopes exist in one run; ``None`` for single-scope."""
    bound_hosts: tuple[str, ...]
    """Normalized host(s) bound to this scope; empty ``()`` when bundle-wide (no host provenance)."""
    contracts: tuple[LoadedContract, ...]
    declared_operations: tuple[DeclaredOperation, ...]
    matched: Mapping[str, _MatchedGroup]
    unobserved: tuple[DeclaredOperation, ...]
    shadows: tuple[_ShadowGroup, ...]


@dataclass(frozen=True, slots=True)
class InventoryAnalysis:
    """Deterministic reconciliation of OpenAPI contracts and HTTP exchanges."""

    contracts: tuple[LoadedContract, ...]
    valid_contracts: tuple[LoadedContract, ...]
    invalid_contracts: tuple[LoadedContract, ...]
    http_exchanges: tuple[HttpEvidence, ...]
    declared_operations: tuple[DeclaredOperation, ...]
    matched: Mapping[str, _MatchedGroup]
    unobserved: tuple[DeclaredOperation, ...]
    shadows: tuple[_ShadowGroup, ...]
    observed_without_contract: tuple[_ShadowGroup, ...]
    scopes: tuple[ScopedInventory, ...] = ()
    invalid_contract_hosts: Mapping[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])


def _build_observed_groups(exchanges: Sequence[HttpEvidence]) -> tuple[_ShadowGroup, ...]:
    obs_groups: dict[str, tuple[str, str, list[str], set[str], set[str]]] = {}
    for ex in exchanges:
        method = ex.http.request.method.upper()
        if method == 'OPTIONS' or ex.http.response.status_code == 404:
            continue
        collapsed = collapse_path_ids(ex.http.request.url)
        op_key = normalized_operation_key(method, collapsed)
        _, _, ev_ids, qparams, hosts = obs_groups.setdefault(op_key, (method, collapsed, [], set(), set()))
        if ex.id not in ev_ids:
            ev_ids.append(ex.id)
        qparams.update(_query_param_names(ex.http.request.url))
        if host := _host_of(ex.http.request.url):
            hosts.add(host)
    return tuple(
        _ShadowGroup(
            key=k,
            method=m,
            path_template=tpl,
            matched_declared_path=False,
            evidence_ids=tuple(ids),
            query_params=tuple(sorted(qp)),
            hosts=tuple(sorted(hs)),
        )
        for k, (m, tpl, ids, qp, hs) in obs_groups.items()
    )


def _reconcile_scope(
    scope_label: str | None,
    bound_hosts: tuple[str, ...],
    scope_contracts: Sequence[LoadedContract],
    scope_exchanges: Sequence[HttpEvidence],
    contract_bodies: frozenset[str],
) -> ScopedInventory:
    ops_by_key: dict[str, DeclaredOperation] = {}
    server_prefixes: list[str] = []
    for contract in scope_contracts:
        for prefix in contract.server_prefixes:
            if prefix and prefix not in server_prefixes:
                server_prefixes.append(prefix)
        for op in contract.operations:
            ops_by_key.setdefault(op.key, op)
    declared_ops = tuple(ops_by_key.values())
    valid_contract_paths = {c.path for c in scope_contracts if c.path.startswith('/')}

    matched_acc: dict[
        str, tuple[DeclaredOperation, list[str], bool, dict[str, FieldViolation], str | None, set[str], set[str]]
    ] = {}
    shadow_acc: dict[str, tuple[str, str, bool, list[str], set[str], set[str]]] = {}

    for ex in scope_exchanges:
        method = ex.http.request.method.upper()
        url = ex.http.request.url
        status = ex.http.response.status_code
        match = match_operation(declared_ops, method, url)

        if match is not None and match.operation is not None:
            op = match.operation
            entry = matched_acc.get(op.key)
            if entry is None:
                ev_ids: list[str] = []
                has_2xx = False
                viol_map: dict[str, FieldViolation] = {}
                unres_ref: str | None = op.unresolved_ref
                qparams: set[str] = set()
                hosts: set[str] = set()
            else:
                _, ev_ids, has_2xx, viol_map, unres_ref, qparams, hosts = entry

            if ex.id not in ev_ids:
                ev_ids.append(ex.id)
            qparams.update(_query_param_names(url))
            if host := _host_of(url):
                hosts.add(host)

            if 200 <= status < 300 and ex.http.response.body_note != 'truncated':
                has_2xx = True
                ct = get_header(ex.http.response.headers, 'Content-Type')
                outcome = check_response_body(op, status, ex.http.response.body, ct)
                if outcome.unresolved_ref is not None and unres_ref is None:
                    unres_ref = outcome.unresolved_ref
                for viol in outcome.violations:
                    prev = viol_map.get(viol.path)
                    if prev is None or (viol.severity == 'high' and prev.severity != 'high'):
                        viol_map[viol.path] = viol

            matched_acc[op.key] = (op, ev_ids, has_2xx, viol_map, unres_ref, qparams, hosts)
            continue

        # Unmatched operation: apply false-positive guardrails (docs/skills/api-inventory.md §4.1, #298).
        if method == 'OPTIONS':
            continue
        if status == 404:
            continue
        if match is not None and status == 405:
            # Declared path template properly rejected the undeclared HTTP method with 405.
            continue
        if match is None and _is_non_api_edge_or_document_response(ex, server_prefixes):
            continue
        if (
            match is None
            and 200 <= status < 300
            and (
                (method == 'GET' and ex.http.response.body is not None and ex.http.response.body in contract_bodies)
                or (method == 'HEAD' and normalize_request_path(url) in valid_contract_paths)
            )
        ):
            # Live spec fetch that delivered the registered OpenAPI contract itself (#155).
            continue

        tpl = match.path_template if match is not None else collapse_path_ids(url)
        shadow_key = normalized_operation_key(method, tpl)
        _, _, prev_matched_path, s_ids, s_qp, s_hosts = shadow_acc.setdefault(
            shadow_key, (method, tpl, match is not None, [], set(), set())
        )
        if ex.id not in s_ids:
            s_ids.append(ex.id)
        s_qp.update(_query_param_names(url))
        if host := _host_of(url):
            s_hosts.add(host)
        shadow_acc[shadow_key] = (method, tpl, prev_matched_path or (match is not None), s_ids, s_qp, s_hosts)

    matched_groups = {
        op_key: _MatchedGroup(
            operation=op,
            evidence_ids=tuple(ev_ids),
            has_2xx=has_2xx,
            violations=tuple(viol_map[p] for p in sorted(viol_map)),
            unresolved_ref=unres_ref,
            observed_query_params=tuple(sorted(qparams)),
            hosts=tuple(sorted(hosts)),
        )
        for op_key, (op, ev_ids, has_2xx, viol_map, unres_ref, qparams, hosts) in matched_acc.items()
    }
    unobserved = tuple(op for op in declared_ops if op.key not in matched_groups)
    shadows = tuple(
        _ShadowGroup(
            key=k,
            method=m,
            path_template=tpl,
            matched_declared_path=matched_path,
            evidence_ids=tuple(ids),
            query_params=tuple(sorted(qp)),
            hosts=tuple(sorted(hs)),
        )
        for k, (m, tpl, matched_path, ids, qp, hs) in shadow_acc.items()
    )
    return ScopedInventory(
        scope_label=scope_label,
        bound_hosts=bound_hosts,
        contracts=tuple(scope_contracts),
        declared_operations=declared_ops,
        matched=matched_groups,
        unobserved=unobserved,
        shadows=shadows,
    )


def build_operation_inventory(evidence: Sequence[Evidence]) -> InventoryAnalysis:
    """Reconcile *evidence* into declared, matched, unobserved, and shadow API operations."""
    openapi_items = [
        item for item in evidence if isinstance(item, ConfigEvidence) and item.config.format.lower() == 'openapi'
    ]
    loaded_pairs = [(item, load_openapi_contract(item)) for item in openapi_items]
    contracts = tuple(lc for _, lc in loaded_pairs)
    valid_pairs = [(item, lc) for item, lc in loaded_pairs if lc.load_error is None]
    valid_contracts = tuple(lc for _, lc in valid_pairs)
    invalid_pairs = [(item, lc) for item, lc in loaded_pairs if lc.load_error is not None]
    invalid_contracts = tuple(lc for _, lc in invalid_pairs)

    http_exchanges = tuple(item for item in evidence if isinstance(item, HttpEvidence))
    http_by_id = {ex.id: ex for ex in http_exchanges}
    artifacts = tuple(item for item in evidence if isinstance(item, ArtifactEvidence))
    artifact_by_id = {art.id: art for art in artifacts}

    invalid_contract_hosts = {
        lc.evidence_id: _extract_capture_hosts(cfg_ev, http_by_id, artifact_by_id, http_exchanges, artifacts)
        for cfg_ev, lc in invalid_pairs
    }

    if not valid_pairs:
        # No usable OpenAPI contract: still normalize observed non-404/non-OPTIONS API/HTTP surface.
        return InventoryAnalysis(
            contracts=contracts,
            valid_contracts=valid_contracts,
            invalid_contracts=invalid_contracts,
            http_exchanges=http_exchanges,
            declared_operations=(),
            matched={},
            unobserved=(),
            shadows=(),
            observed_without_contract=_build_observed_groups(http_exchanges),
            scopes=(),
            invalid_contract_hosts=invalid_contract_hosts,
        )

    capture_hosts_per_contract = [
        _extract_capture_hosts(cfg_ev, http_by_id, artifact_by_id, http_exchanges, artifacts)
        for cfg_ev, _ in valid_pairs
    ]
    server_hosts_per_contract = [_extract_contract_server_hosts(cfg_ev.config.content) for cfg_ev, _ in valid_pairs]

    bound_hosts_per_contract: list[tuple[str, ...]] = []
    for idx in range(len(valid_pairs)):
        cap_set = set(capture_hosts_per_contract[idx])
        srv_set = set(server_hosts_per_contract[idx])
        if cap_set:
            other_cap: set[str] = set()
            for j, other in enumerate(capture_hosts_per_contract):
                if j != idx:
                    other_cap.update(other)
            effective_srv = srv_set - other_cap
        else:
            effective_srv = srv_set
        bound_hosts_per_contract.append(tuple(sorted(cap_set | effective_srv)))

    # Group host-bound contracts whose bound_hosts overlap into connected components (preserving order),
    # keeping unbound offline bundle contracts in a fallback bundle-wide scope.
    host_groups: list[tuple[set[str], set[str], list[LoadedContract]]] = []
    unbound_contracts: list[LoadedContract] = []
    for idx, (_, lc) in enumerate(valid_pairs):
        b_hosts = bound_hosts_per_contract[idx]
        c_hosts = capture_hosts_per_contract[idx]
        if not b_hosts:
            unbound_contracts.append(lc)
            continue
        b_set = set(b_hosts)
        matching_group_indices = [g_idx for g_idx, (g_hosts, _, _) in enumerate(host_groups) if g_hosts & b_set]
        if not matching_group_indices:
            host_groups.append((set(b_set), set(c_hosts), [lc]))
        else:
            first_idx = matching_group_indices[0]
            merged_b, merged_c, merged_lcs = host_groups[first_idx]
            merged_b.update(b_set)
            merged_c.update(c_hosts)
            merged_lcs.append(lc)
            for extra_idx in reversed(matching_group_indices[1:]):
                extra_b, extra_c, extra_lcs = host_groups.pop(extra_idx)
                merged_b.update(extra_b)
                merged_c.update(extra_c)
                merged_lcs.extend(extra_lcs)

    raw_scopes: list[tuple[tuple[str, ...], tuple[str, ...], tuple[LoadedContract, ...]]] = [
        (tuple(sorted(b_set)), tuple(sorted(c_set)), tuple(lcs)) for b_set, c_set, lcs in host_groups
    ]
    if unbound_contracts:
        raw_scopes.append(((), (), tuple(unbound_contracts)))

    all_bound_hosts: set[str] = {h for b_hosts, _, _ in raw_scopes for h in b_hosts}
    multi_scope = len(raw_scopes) > 1
    contract_bodies = frozenset(item.config.content for item in openapi_items)

    used_labels: set[str] = set()
    scopes: list[ScopedInventory] = []
    scoped_exchange_ids: set[str] = set()

    for b_hosts, c_hosts, scope_lcs in raw_scopes:
        if b_hosts:
            b_set = set(b_hosts)
            scope_exchanges = [ex for ex in http_exchanges if _host_of(ex.http.request.url) in b_set]
        else:
            scope_exchanges = [ex for ex in http_exchanges if _host_of(ex.http.request.url) not in all_bound_hosts]
        for ex in scope_exchanges:
            scoped_exchange_ids.add(ex.id)

        label: str | None = None
        if multi_scope:
            if c_hosts:
                candidate_label = ','.join(c_hosts)
            elif b_hosts:
                if len(b_hosts) == 1:
                    candidate_label = b_hosts[0]
                else:
                    obs_hosts = sorted({h for ex in scope_exchanges if (h := _host_of(ex.http.request.url))})
                    candidate_label = ','.join(obs_hosts) if obs_hosts else ','.join(b_hosts)
            else:
                candidate_label = scope_lcs[0].path
            if candidate_label in used_labels:
                candidate_label = f'{candidate_label}#{scope_lcs[0].evidence_id}'
            used_labels.add(candidate_label)
            label = candidate_label

        scopes.append(_reconcile_scope(label, b_hosts, scope_lcs, scope_exchanges, contract_bodies))

    unscoped_exchanges = [ex for ex in http_exchanges if ex.id not in scoped_exchange_ids]
    observed_without_contract = _build_observed_groups(unscoped_exchanges) if unscoped_exchanges else ()

    if len(scopes) == 1:
        only = scopes[0]
        return InventoryAnalysis(
            contracts=contracts,
            valid_contracts=valid_contracts,
            invalid_contracts=invalid_contracts,
            http_exchanges=http_exchanges,
            declared_operations=only.declared_operations,
            matched=only.matched,
            unobserved=only.unobserved,
            shadows=only.shadows,
            observed_without_contract=observed_without_contract,
            scopes=tuple(scopes),
            invalid_contract_hosts=invalid_contract_hosts,
        )

    agg_declared: list[DeclaredOperation] = []
    agg_matched: dict[str, _MatchedGroup] = {}
    agg_unobserved: list[DeclaredOperation] = []
    agg_shadows: list[_ShadowGroup] = []
    for sc in scopes:
        prefix = f'{sc.scope_label}: ' if sc.scope_label else ''
        agg_declared.extend(sc.declared_operations)
        agg_unobserved.extend(sc.unobserved)
        for op_key, m_group in sc.matched.items():
            agg_matched[f'{prefix}{op_key}'] = m_group
        for s_group in sc.shadows:
            agg_shadows.append(
                _ShadowGroup(
                    key=f'{prefix}{s_group.key}' if prefix else s_group.key,
                    method=s_group.method,
                    path_template=s_group.path_template,
                    matched_declared_path=s_group.matched_declared_path,
                    evidence_ids=s_group.evidence_ids,
                    query_params=s_group.query_params,
                    hosts=s_group.hosts,
                )
            )

    return InventoryAnalysis(
        contracts=contracts,
        valid_contracts=valid_contracts,
        invalid_contracts=invalid_contracts,
        http_exchanges=http_exchanges,
        declared_operations=tuple(agg_declared),
        matched=agg_matched,
        unobserved=tuple(agg_unobserved),
        shadows=tuple(agg_shadows),
        observed_without_contract=observed_without_contract,
        scopes=tuple(scopes),
        invalid_contract_hosts=invalid_contract_hosts,
    )


# ── PassiveCheck + coverage & surface hooks ──────────────────────────────────


class ApiContractConformanceCheck:
    """Passive check: OpenAPI contract conformance and normalized API surface inventory."""

    check_id = CHECK_ID
    version = CHECK_VERSION
    title = CHECK_TITLE
    description = CHECK_DESCRIPTION

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        return any(
            isinstance(item, HttpEvidence)
            or (isinstance(item, ConfigEvidence) and item.config.format.lower() == 'openapi')
            for item in evidence
        )

    def review(self, evidence: Sequence[Evidence]) -> Sequence[FindingDraft]:
        analysis = build_operation_inventory(evidence)
        if not analysis.valid_contracts:
            return []

        drafts: list[FindingDraft] = []

        for scope in analysis.scopes:
            primary = scope.contracts[0]
            primary_rev = _revision_label(primary.revision, primary.path)
            declared_vers = _declared_versions(scope.declared_operations)
            label = scope.scope_label

            # 1. Undocumented / shadow operations (OWASP API9:2023).
            for shadow in sorted(scope.shadows, key=lambda s: s.key):
                version_match = _VERSION_PREFIX_RE.match(shadow.path_template)
                obs_ver = version_match.group(1).lower() if version_match else None
                version_note = ''
                if obs_ver and declared_vers and obs_ver not in declared_vers:
                    version_note = (
                        f' Path uses undocumented version prefix {obs_ver} while declared contract '
                        f'specifies {", ".join(sorted(declared_vers))}.'
                    )
                host_clause = f' on {label}' if label else ''
                kind_detail = (
                    f'Captured traffic{host_clause} invokes undeclared HTTP method {shadow.method} on declared path '
                    f'{shadow.path_template}'
                    if shadow.matched_declared_path
                    else f'Captured traffic{host_clause} invokes {shadow.key}, which matches no declared path template'
                )
                subject = f'op:{label}:{shadow.key}' if label else f'op:{shadow.key}'
                title = (
                    f'Undocumented API operation: {shadow.key} ({label})'
                    if label
                    else f'Undocumented API operation: {shadow.key}'
                )
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity='medium',
                        subject=subject,
                        title=title,
                        description=(
                            f'{kind_detail} in OpenAPI ({primary_rev}; {len(shadow.evidence_ids)} captured '
                            f'exchange(s)).{version_note} (OWASP API9:2023 Improper Inventory Management).'
                        ),
                        evidence_ids=sorted(shadow.evidence_ids),
                        remediation=(
                            'Document authorized endpoints and methods in the OpenAPI contract and enforce '
                            'authentication/authorization controls, or retire shadow and legacy API routes '
                            'at the gateway/router.'
                        ),
                    )
                )

            # 2. Disallowed / excessive response fields (OWASP API3:2023 BOPLA).
            for op_key in sorted(scope.matched):
                group = scope.matched[op_key]
                if not group.violations:
                    continue
                op = group.operation
                rev_text = _revision_label(op.revision, op.contract_path)
                severity: Severity = max_violation_severity(group.violations)
                paths_text = ', '.join(v.path for v in group.violations)
                sensitive_paths = [v.path for v in group.violations if v.sensitive]
                sens_note = (
                    f' Sensitive property names exposed: {", ".join(sensitive_paths)}.' if sensitive_paths else ''
                )
                subject = f'op:{label}:{op.key}' if label else f'op:{op.key}'
                title = (
                    f'Disallowed response fields on {op.key} ({label})'
                    if label
                    else f'Disallowed response fields on {op.key}'
                )
                host_for = f'{op.key} on {label}' if label else op.key
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity=severity,
                        subject=subject,
                        title=title,
                        description=(
                            f'2xx JSON response(s) for {host_for} expose undeclared property path(s) beyond '
                            f'the OpenAPI schema ({rev_text}): {paths_text}.{sens_note} '
                            '(OWASP API3:2023 Broken Object Property Level Authorization).'
                        ),
                        evidence_ids=sorted(group.evidence_ids),
                        remediation=(
                            'Serialize responses through explicit output DTOs matching the declared OpenAPI '
                            'schema and strip internal, credential, or privilege fields before returning.'
                        ),
                    )
                )

        return drafts

    def coverage(self, evidence: Sequence[Evidence]) -> list[CoverageEntry]:
        """Ledger entries distinguishing conformance, findings, unobserved declared ops, and insufficient evidence."""
        analysis = build_operation_inventory(evidence)
        entries: list[CoverageEntry] = []

        invalid_path_counts: dict[str, int] = {}
        for inv in analysis.invalid_contracts:
            invalid_path_counts[inv.path] = invalid_path_counts.get(inv.path, 0) + 1

        for invalid in analysis.invalid_contracts:
            rev_suffix = f' ({_revision_label(invalid.revision)})' if invalid.revision else ''
            inv_hosts = analysis.invalid_contract_hosts.get(invalid.evidence_id, ())
            inv_surface = (
                f'{inv_hosts[0]}{invalid.path}' if invalid_path_counts[invalid.path] > 1 and inv_hosts else invalid.path
            )
            entries.append(
                CoverageEntry(
                    surface=inv_surface,
                    risk_area=CHECK_ID,
                    outcome='not_applicable',
                    source='check_observed',
                    evidence_ids=[invalid.evidence_id],
                    reason=f'insufficient evidence: {invalid.load_error}{rev_suffix}',
                )
            )

        if not analysis.valid_contracts:
            if analysis.http_exchanges and not analysis.invalid_contracts:
                first = analysis.http_exchanges[0]
                entries.append(
                    CoverageEntry(
                        surface=_origin_of(first.http.request.url),
                        risk_area=CHECK_ID,
                        outcome='not_applicable',
                        source='check_observed',
                        evidence_ids=[first.id],
                        reason='insufficient evidence: no OpenAPI contract (format: openapi) in bundle',
                    )
                )
            return entries

        for scope in analysis.scopes:
            primary = scope.contracts[0]
            primary_rev = _revision_label(primary.revision, primary.path)
            surface_prefix = f'{scope.scope_label}: ' if scope.scope_label else ''

            for op in scope.declared_operations:
                rev_text = _revision_label(op.revision, op.contract_path)
                surface = f'{surface_prefix}{op.key}'
                matched = scope.matched.get(op.key)
                if matched is None:
                    reason = f'unobserved in bundle ({rev_text})' if op.revision else 'unobserved in bundle'
                    entries.append(
                        CoverageEntry(
                            surface=surface,
                            risk_area=CHECK_ID,
                            outcome='needs_follow_up',
                            source='check_observed',
                            evidence_ids=[op.contract_evidence_id],
                            reason=reason,
                        )
                    )
                    continue

                if matched.violations:
                    entries.append(
                        CoverageEntry(
                            surface=surface,
                            risk_area=CHECK_ID,
                            outcome='reported',
                            source='check_observed',
                            evidence_ids=sorted(matched.evidence_ids),
                            reason=f'disallowed response fields against OpenAPI ({rev_text})',
                        )
                    )
                elif matched.unresolved_ref is not None:
                    entries.append(
                        CoverageEntry(
                            surface=surface,
                            risk_area=CHECK_ID,
                            outcome='not_applicable',
                            source='check_observed',
                            evidence_ids=sorted({*matched.evidence_ids, op.contract_evidence_id}),
                            reason=f'insufficient evidence: unresolvable $ref {matched.unresolved_ref} ({rev_text})',
                        )
                    )
                elif not matched.has_2xx and any(r.schema is not None for r in op.responses.values()):
                    entries.append(
                        CoverageEntry(
                            surface=surface,
                            risk_area=CHECK_ID,
                            outcome='needs_follow_up',
                            source='check_observed',
                            evidence_ids=sorted(matched.evidence_ids),
                            reason=f'no 2xx response captured to verify response schema ({rev_text})',
                        )
                    )
                else:
                    entries.append(
                        CoverageEntry(
                            surface=surface,
                            risk_area=CHECK_ID,
                            outcome='no_issue_found',
                            source='check_observed',
                            evidence_ids=sorted(matched.evidence_ids),
                            reason=f'conforms to OpenAPI ({rev_text})',
                        )
                    )

            for shadow in sorted(scope.shadows, key=lambda s: s.key):
                entries.append(
                    CoverageEntry(
                        surface=f'{surface_prefix}{shadow.key}',
                        risk_area=CHECK_ID,
                        outcome='reported',
                        source='check_observed',
                        evidence_ids=sorted(shadow.evidence_ids),
                        reason=f'undocumented operation not in OpenAPI ({primary_rev})',
                    )
                )

        return entries


api_contract_conformance_check = ApiContractConformanceCheck()
