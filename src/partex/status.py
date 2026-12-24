"""Deterministic, operator-only ``/status`` and ``/journey`` rollup over the run store.

Pure aggregation and formatting over :class:`~partex.storage.RunReader` / :class:`~partex.storage.RunStore`:
no network, no model calls, and no ``pydantic_ai_pax`` imports. Every evidence record is passed through
:func:`partex.models.redact`, query strings and fragments are stripped from displayed URLs and paths,
credential values are never read or rendered (names only), and C0/C1 terminal control sequences are
neutralized before any string is returned.
"""

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, cast
from urllib.parse import urlsplit

import anyio.to_thread

from . import storage
from .export import SEVERITY_RANK
from .models import (
    WRITE_METHODS,
    ArtifactEvidence,
    ConfigEvidence,
    CoverageEntry,
    Evidence,
    Finding,
    HttpEvidence,
    Scope,
    Severity,
    redact,
)
from .registry import Registry, build_registry
from .scope import entry_url
from .storage import ReportRecord, RunReader, RunRecord, RunStore, StoreError, ToolCallRecord, WebResearchRecord
from .targets import OriginKey, canonical_origin, format_origin, sanitize_text

type StatusStore = RunReader | RunStore
type CheckMode = Literal['active', 'passive']
type CoverageOutcome = Literal['reported', 'no_issue_found', 'needs_follow_up', 'not_applicable']

_SEVERITIES: tuple[Severity, ...] = tuple(sorted(SEVERITY_RANK, key=lambda s: -SEVERITY_RANK[s]))
_OUTCOME_ORDER: tuple[CoverageOutcome, ...] = ('reported', 'no_issue_found', 'needs_follow_up', 'not_applicable')
_DEFAULT_UNLOADED_SHOWN = 6
_DEFAULT_COVERAGE_PER_OUTCOME = 8
_DEFAULT_JOURNEY_STEPS = 40
_CRED_NAME_RE = re.compile(r'^PARTEX_[A-Z0-9_]+$')
_INVALID_URL_PLACEHOLDER = '<invalid-url>'
_INTERACTIVE_TOOLS = frozenset(
    {'http_request', 'http_request_batch', 'download_asset', 'run_check', 'discovery_refresh'}
)
_MONOTONIC_BUILTIN_CHECKS = frozenset(
    {
        'api-contract-conformance',
        'authz-boundary',
        'header-security',
        'js-analysis',
        'openapi-spec-review',
        'privacy-signals',
        'server-error',
        'ssrf-lead',
        'version-disclosure',
    }
)
_COVERAGE_RISK_OWNERS: dict[str, str] = {
    'api-contract-conformance': 'api-contract-conformance',
    'authz-boundary': 'authz-boundary',
    'error-page-disclosure': 'version-disclosure',
    'js-analysis': 'js-analysis',
    'ssrf-lead': 'ssrf-lead',
    'ssrf-or-open-redirect': 'openapi-spec-review',
}


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + '…'


def _safe_canonical_origin(url: str) -> OriginKey | None:
    try:
        return canonical_origin(url)
    except ValueError:
        return None


def _is_js_artifact(artifact: ArtifactEvidence) -> bool:
    try:
        path = urlsplit(artifact.artifact.url).path.lower()
    except ValueError:
        path = ''
    content_type = (artifact.artifact.content_type or '').lower()
    return path.endswith(('.js', '.mjs')) or 'javascript' in content_type


def _clean_path(raw: str, primary_origin: OriginKey | None = None, *, limit: int = 56) -> str:
    """Sanitize a URL or path for terminal display, stripping query strings and fragments."""
    cleaned_raw = raw.strip()
    if not cleaned_raw:
        return '/'
    try:
        parts = urlsplit(cleaned_raw)
    except ValueError:
        return _INVALID_URL_PLACEHOLDER
    if parts.scheme and not parts.hostname:
        return _INVALID_URL_PLACEHOLDER
    path = sanitize_text(parts.path or '/')
    if not path.startswith('/'):
        path = '/' + path if parts.scheme and parts.hostname else path
    if parts.scheme and parts.hostname:
        origin_key = _safe_canonical_origin(cleaned_raw)
        if origin_key is None:
            return _INVALID_URL_PLACEHOLDER
        if primary_origin is None or origin_key != primary_origin:
            origin_text = format_origin(*origin_key)
            display = f'{origin_text}{path}' if path != '/' else origin_text
            return _truncate(display, limit)
    return _truncate(path, limit)


def _parse_iso(timestamp: str | None) -> datetime | None:
    if not timestamp:
        return None
    try:
        return datetime.fromisoformat(timestamp)
    except ValueError:
        return None


def _format_offset(start: datetime | None, current: datetime | None) -> str:
    if start is None or current is None:
        return '   —  '
    try:
        seconds = max(0, int((current - start).total_seconds()))
    except TypeError:
        return '   —  '
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f'+{hours}:{minutes:02d}:{secs:02d}'
    return f'+{minutes}:{secs:02d}'


def _format_duration(start: datetime | None, end: datetime | None) -> str | None:
    if start is None or end is None:
        return None
    try:
        seconds = max(0, int((end - start).total_seconds()))
    except TypeError:
        return None
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f'{hours}h {minutes:02d}m'
    if minutes:
        return f'{minutes}m {secs:02d}s'
    return f'{secs}s'


def _format_bytes(size: int) -> str:
    if size < 1024:
        return f'{size} B'
    if size < 1024 * 1024:
        return f'{size / 1024:.1f} KB'
    return f'{size / (1024 * 1024):.1f} MB'


def _as_dict(value: Any) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _as_str_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in cast(Sequence[Any], value) if isinstance(item, str) and item]


@dataclass(frozen=True, slots=True)
class CheckStatus:
    """Execution and finding tally for one registered or observed check."""

    check_id: str
    mode: CheckMode
    initial_runs: int
    manual_runs: int
    auto_runs: int
    failed_runs: int
    finding_count: int
    applicable_now: bool
    skills: tuple[str, ...]
    initial_unknown: bool = False

    @property
    def total_runs(self) -> int:
        return self.initial_runs + self.manual_runs + self.auto_runs

    @property
    def ran(self) -> bool:
        return self.total_runs > 0 or self.finding_count > 0


@dataclass(frozen=True, slots=True)
class JourneyStep:
    """One chronological step (or collapsed burst) in the ``/journey`` timeline."""

    offset: str
    label: str
    detail: str
    minor: bool = False


@dataclass(frozen=True, slots=True)
class RunStatusInput:
    """Pre-loaded data for one run handed to :func:`build_status_rollup`."""

    run: RunRecord
    evidence: Sequence[Evidence]
    findings: Sequence[Finding]
    coverage: Sequence[CoverageEntry]
    tool_calls: Sequence[ToolCallRecord]
    web_research: Sequence[WebResearchRecord] = ()
    reports: Sequence[ReportRecord] = ()
    registry: Registry | None = None
    offered_skills: Sequence[str] | None = None
    is_live: bool = False
    live_base_url: str | None = None
    live_scope: Scope | None = None
    live_requests_spent: int | None = None
    live_writes_spent: int | None = None
    live_credential_names: Sequence[str] = ()
    live_initial_checks_ran: Sequence[str] | None = None
    live_initial_checks_skipped: Sequence[str] | None = None
    live_loaded_skills: Sequence[str] = ()


@dataclass(frozen=True, slots=True)
class RunStatusRollup:
    """Deterministic ``/status`` and ``/journey`` rollup for one run."""

    run_id: str
    state_label: str
    primary_target: str | None
    duration_label: str | None
    requests_spent: int
    max_requests: int
    writes_spent: int
    max_write_requests: int
    write_methods: tuple[str, ...]
    credential_names: tuple[str, ...]
    report_names: tuple[str, ...]
    web_search_count: int
    http_count: int
    artifact_count: int
    js_count: int
    openapi_count: int
    findings: tuple[Finding, ...]
    verified_findings: int
    verification_failed_findings: int
    checks: tuple[CheckStatus, ...]
    skipped_initial_checks: tuple[str, ...]
    unknown_initial_checks: tuple[str, ...]
    loaded_skills: tuple[str, ...]
    unloaded_skills: tuple[str, ...]
    coverage: tuple[CoverageEntry, ...]
    next_steps: tuple[str, ...]
    journey: tuple[JourneyStep, ...]

    @property
    def ran_checks(self) -> tuple[CheckStatus, ...]:
        return tuple(c for c in self.checks if c.ran)

    @property
    def unrun_checks(self) -> tuple[CheckStatus, ...]:
        return tuple(c for c in self.checks if not c.ran)


def _safe_applies_to(check: Any, evidence: Sequence[Evidence]) -> bool:
    hook = getattr(check, 'applies_to', None)
    if not callable(hook):
        return True
    try:
        return bool(hook(evidence))
    except Exception:  # noqa: BLE001 — never crash operator status rendering on a faulty check predicate
        return False


def _determine_primary_origin(
    inp: RunStatusInput, effective_scope: Scope | None, redacted_evidence: Sequence[Evidence]
) -> tuple[OriginKey | None, str | None]:
    candidates: list[str] = []
    if inp.live_base_url:
        candidates.append(inp.live_base_url)
    if effective_scope is not None:
        for entry in effective_scope.urls:
            candidates.append(entry_url(entry))
        if effective_scope.hosts:
            port = effective_scope.ports[0] if effective_scope.ports else 80
            scheme = 'https' if port == 443 else 'http'
            candidates.append(format_origin(scheme, effective_scope.hosts[0], port))
    for item in redacted_evidence:
        if isinstance(item, HttpEvidence):
            candidates.append(item.http.request.url)
        elif isinstance(item, ArtifactEvidence):
            candidates.append(item.artifact.url)
        elif '://' in item.config.path:
            candidates.append(item.config.path)
    for url in candidates:
        if (key := _safe_canonical_origin(url)) is not None:
            return key, format_origin(*key)
    if inp.run.input_kind == 'bundle' and inp.run.input_ref:
        return None, _truncate(sanitize_text(inp.run.input_ref), 56)
    return None, None


def _collect_credential_names(inp: RunStatusInput) -> tuple[str, ...]:
    if inp.is_live:
        return tuple(sorted({sanitize_text(raw) for raw in inp.live_credential_names if sanitize_text(raw)}))
    names: list[str] = []
    for raw in inp.live_credential_names:
        clean = sanitize_text(raw)
        if clean and clean not in names:
            names.append(clean)
    for call in inp.tool_calls:
        args = _as_dict(call.args)
        if call.tool == 'credential_names':
            for mapping_key in ('credentials', 'roles'):
                mapping = _as_dict(args.get(mapping_key))
                for env_name in mapping.values():
                    if isinstance(env_name, str):
                        clean = sanitize_text(env_name)
                        if clean and clean not in names:
                            names.append(clean)
        elif call.tool == 'write_approval':
            for entry in _as_str_list(args.get('credentials')):
                cred_name = sanitize_text(entry.split(' ', 1)[0])
                if _CRED_NAME_RE.fullmatch(cred_name) and cred_name not in names:
                    names.append(cred_name)
    return tuple(sorted(names))


def _usable_skill_names(registry: Registry) -> list[str]:
    return [
        skill.name
        for _, skill in sorted(registry.skills.items())
        if not skill.checks or any(check_id in registry.checks for check_id in skill.checks)
    ]


def _collect_skills(inp: RunStatusInput, registry: Registry) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if inp.offered_skills is not None:
        usable = [sanitize_text(name) for name in inp.offered_skills if sanitize_text(name)]
    else:
        usable = _usable_skill_names(registry)
    loaded: list[str] = []
    for call in inp.tool_calls:
        if call.tool == 'load_skill':
            skill_name = _as_dict(call.args).get('skill')
            if isinstance(skill_name, str):
                clean = sanitize_text(skill_name)
                if clean and clean not in loaded:
                    loaded.append(clean)
    for raw in inp.live_loaded_skills:
        clean = sanitize_text(raw)
        if clean and clean not in loaded:
            loaded.append(clean)
    unloaded = [name for name in usable if name not in loaded]
    return tuple(loaded), tuple(unloaded)


def _is_post_run_evidence(run_id: str, item: Evidence) -> bool:
    return item.source == f'capture:{run_id}:verify' or item.source.startswith(f'operator-log:{run_id}:')


def _collect_checks(
    inp: RunStatusInput,
    registry: Registry,
    redacted_evidence: Sequence[Evidence],
) -> tuple[tuple[CheckStatus, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    findings_by_check: Counter[str] = Counter(finding.check_id for finding in inp.findings)
    initial_counts: Counter[str] = Counter()
    manual_counts: Counter[str] = Counter()
    auto_counts: Counter[str] = Counter()
    failed_counts: Counter[str] = Counter()
    probe_reuse_checks: set[str] = set()
    initial_ran_order: list[str] = []
    initial_skipped_order: list[str] = []
    initial_unknown_order: list[str] = []

    for call in inp.tool_calls:
        args = _as_dict(call.args)
        result = _as_dict(call.result)
        if call.tool == 'run_check':
            raw_cid = args.get('check_id')
            if not isinstance(raw_cid, str) or not raw_cid.strip():
                continue
            cid = sanitize_text(raw_cid)
            if 'finding_ids' in result:
                manual_counts[cid] += 1
            else:
                failed_counts[cid] += 1
        elif call.tool == 'discovery_refresh':
            for cid in _as_str_list(result.get('checks')):
                auto_counts[sanitize_text(cid)] += 1
            for cid in _as_str_list(result.get('failed')):
                failed_counts[sanitize_text(cid)] += 1
        elif call.tool == 'probe_reuse':
            raw_cid = args.get('check_id')
            if isinstance(raw_cid, str) and raw_cid.strip():
                probe_reuse_checks.add(sanitize_text(raw_cid))

    if inp.live_initial_checks_ran is not None:
        for cid in inp.live_initial_checks_ran:
            initial_counts[cid] += 1
            if cid not in initial_ran_order:
                initial_ran_order.append(cid)
        for cid in inp.live_initial_checks_skipped or ():
            if cid not in initial_skipped_order and cid not in initial_ran_order:
                initial_skipped_order.append(cid)
    elif inp.run.state != 'invalid':
        has_later_activity = any(call.tool in _INTERACTIVE_TOOLS for call in inp.tool_calls)
        in_run_evidence = [item for item in redacted_evidence if not _is_post_run_evidence(inp.run.id, item)]
        coverage_owners = {
            owner
            for entry in inp.coverage
            if entry.source == 'check_observed' and (owner := _COVERAGE_RISK_OWNERS.get(entry.risk_area)) is not None
        }
        for cid in inp.run.selected_checks:
            check = registry.checks.get(cid)
            later_ran = (manual_counts[cid] + auto_counts[cid]) > 0
            if cid in probe_reuse_checks or (not later_ran and (findings_by_check[cid] > 0 or cid in coverage_owners)):
                initial_counts[cid] += 1
                if cid not in initial_ran_order:
                    initial_ran_order.append(cid)
            elif not has_later_activity and inp.run.state in ('checks_complete', 'complete') and check is not None:
                if _safe_applies_to(check, in_run_evidence):
                    initial_counts[cid] += 1
                    if cid not in initial_ran_order:
                        initial_ran_order.append(cid)
                elif cid not in initial_skipped_order:
                    initial_skipped_order.append(cid)
            elif (
                not later_ran
                and check is not None
                and cid in _MONOTONIC_BUILTIN_CHECKS
                and not _safe_applies_to(check, in_run_evidence)
            ):
                if cid not in initial_skipped_order:
                    initial_skipped_order.append(cid)
            elif cid not in initial_unknown_order:
                initial_unknown_order.append(cid)

    unknown_set = set(initial_unknown_order)
    all_check_ids = sorted(
        set(registry.checks)
        | set(findings_by_check)
        | set(initial_counts)
        | set(manual_counts)
        | set(auto_counts)
        | set(failed_counts)
        | unknown_set
    )
    statuses: list[CheckStatus] = []
    for cid in all_check_ids:
        check = registry.checks.get(cid)
        mode: CheckMode = 'active' if check is not None and callable(getattr(check, 'probe', None)) else 'passive'
        applicable = _safe_applies_to(check, redacted_evidence) if check is not None else False
        statuses.append(
            CheckStatus(
                check_id=cid,
                mode=mode,
                initial_runs=initial_counts[cid],
                manual_runs=manual_counts[cid],
                auto_runs=auto_counts[cid],
                failed_runs=failed_counts[cid],
                finding_count=findings_by_check[cid],
                applicable_now=applicable,
                skills=tuple(registry.skills_for(cid)),
                initial_unknown=cid in unknown_set,
            )
        )
    statuses.sort(key=lambda c: (0 if c.ran else 1, -c.finding_count, -c.total_runs, c.check_id))
    return tuple(statuses), tuple(initial_ran_order), tuple(initial_skipped_order), tuple(initial_unknown_order)


def _build_next_steps(
    *,
    checks: Sequence[CheckStatus],
    coverage: Sequence[CoverageEntry],
    findings: Sequence[Finding],
    verified_findings: int,
    credential_names: Sequence[str],
    report_names: Sequence[str],
    http_count: int,
) -> tuple[str, ...]:
    suggestions: list[str] = []

    def _label_with_skill(item: CheckStatus) -> str:
        return f'{item.check_id} ({item.skills[0]})' if item.skills else item.check_id

    ready_passive = [_label_with_skill(c) for c in checks if not c.ran and c.mode == 'passive' and c.applicable_now]
    if ready_passive:
        suggestions.append(f'Passive checks ready on captured evidence: {", ".join(ready_passive)}')

    ready_active = [_label_with_skill(c) for c in checks if not c.ran and c.mode == 'active' and c.applicable_now]
    if ready_active:
        suggestions.append(f'Active checks not yet run: {", ".join(ready_active)}')

    follow_ups: list[str] = []
    for entry in coverage:
        if entry.outcome != 'needs_follow_up':
            continue
        area = sanitize_text(entry.risk_area)
        reason = _truncate(sanitize_text(entry.reason), 64) if entry.reason else ''
        item = f'{area} ({reason})' if reason else area
        if item not in follow_ups:
            follow_ups.append(item)
    if follow_ups:
        shown = ', '.join(follow_ups[:3])
        if len(follow_ups) > 3:
            shown += f', +{len(follow_ups) - 3} more'
        suggestions.append(f'Coverage follow-ups ({len(follow_ups)}): {shown}')

    if http_count > 0 and not credential_names:
        suggestions.append(
            'Unauthenticated surface only: /cred set PARTEX_CRED_<NAME> (+ login-flow-discovery) for auth flows'
        )

    unverified = len(findings) - verified_findings
    if findings and unverified > 0:
        suggestions.append(f'Findings verification: {len(findings)} reported, {verified_findings} verified')

    if findings and not report_names:
        suggestions.append('No session report saved yet (/report or save_report)')

    return tuple(suggestions)


@dataclass(slots=True)
class _RawJourneyEvent:
    offset: str
    kind: str
    label: str
    item: str
    outcome: str
    minor: bool = False
    merge_key: str | None = None


def _summarize_scope_amend(args: Mapping[str, Any], result: Mapping[str, Any]) -> str:
    action = args.get('action')
    if action == 'import':
        source = sanitize_text(str(args.get('source', 'import')))
        before = result.get('urls_before')
        after = result.get('urls_after')
        if isinstance(before, int) and isinstance(after, int):
            added = max(0, after - before)
            if source == 'recursive':
                return f'promoted {added} URL entries to recursive /* prefixes ({after} total)'
            return f'imported +{added} URL entries from {_truncate(source, 40)} ({after} total)'
        return f'imported URL entries from {_truncate(source, 40)}'
    if action == 'method-policy':
        methods = ', '.join(_as_str_list(args.get('allowed_methods'))) or 'updated'
        writes = args.get('max_write_requests')
        budget_note = f', write budget {writes}' if isinstance(writes, int) else ''
        return f'method policy -> {methods}{budget_note}'
    if action == 'request-budget':
        ceiling = args.get('max_requests')
        label = 'unlimited' if ceiling == 0 else str(ceiling)
        return f'request budget -> max_requests {sanitize_text(label)}'
    spec = sanitize_text(str(args.get('spec', '')))
    return f'extended scope: {_truncate(spec, 48)}' if spec else 'extended engagement scope'


def _format_tool_event(
    call: ToolCallRecord, start_dt: datetime | None, primary_origin: OriginKey | None
) -> _RawJourneyEvent | None:
    if call.tool in ('credential_names', 'probe_reuse', 'initial_probe'):
        return None
    offset = _format_offset(start_dt, _parse_iso(call.created_at))
    args = _as_dict(call.args)
    result = _as_dict(call.result)

    if call.tool == 'tls_verify_disabled':
        hosts = _as_str_list(args.get('hosts'))
        shown = ', '.join(sanitize_text(h) for h in hosts[:3]) or 'in-scope hosts'
        if len(hosts) > 3:
            shown += f' (+{len(hosts) - 3})'
        return _RawJourneyEvent(offset, 'tls', 'tls_policy', f'TLS verification disabled for {shown}', '')

    if call.tool == 'seed_surface':
        count = args.get('candidates')
        count_text = str(count) if isinstance(count, int) else '?'
        return _RawJourneyEvent(
            offset, 'seed', 'seed_surface', f'{count_text} candidate path(s) exposed from bundle', ''
        )

    if call.tool == 'load_skill':
        skill = sanitize_text(str(args.get('skill', 'unknown')))
        return _RawJourneyEvent(offset, 'load_skill', 'load_skill', skill, '', merge_key='load_skill')

    if call.tool == 'http_request':
        method = sanitize_text(str(args.get('method', 'GET'))).upper() or 'GET'
        path = _clean_path(str(args.get('url', '/')), primary_origin, limit=44)
        if 'status' in result:
            status = result.get('status')
            eid = sanitize_text(str(result.get('evidence_id', '')))
            outcome = f'{status}' + (f' ({eid})' if eid else '')
            return _RawJourneyEvent(
                offset,
                'http_request',
                'http_request',
                f'{method} {path} -> {outcome}',
                str(status),
                merge_key='http_request_ok',
            )
        refused = sanitize_text(str(result.get('refused', '')))
        if refused:
            return _RawJourneyEvent(
                offset,
                'http_request',
                'http_request',
                f'{method} {path} -> refused ({refused})',
                'refused',
                merge_key='http_request_refused',
            )
        err = _truncate(sanitize_text(str(result.get('error', 'failed'))), 40)
        return _RawJourneyEvent(offset, 'http_request', 'http_request', f'{method} {path} -> error ({err})', 'error')

    if call.tool == 'http_request_batch':
        total = result.get('total', args.get('count', 0))
        items = result.get('items')
        reqs = args.get('requests')
        sample_paths: list[str] = []
        has_more_paths = False
        if isinstance(reqs, list):
            all_reqs = cast(list[Any], reqs)
            for idx, req in enumerate(all_reqs):
                req_dict = _as_dict(req)
                raw_url = str(req_dict.get('url', ''))
                if raw_url:
                    p = _clean_path(raw_url, primary_origin, limit=28)
                    if p not in sample_paths:
                        if len(sample_paths) < 3 and idx < 3:
                            sample_paths.append(p)
                        else:
                            has_more_paths = True
        status_counts: Counter[str] = Counter()
        if isinstance(items, list):
            for item in cast(list[Any], items):
                row = _as_dict(item)
                if 'status' in row:
                    status_counts[str(row['status'])] += 1
                elif 'refused' in row:
                    status_counts[f'refused:{sanitize_text(str(row["refused"]))}'] += 1
                elif 'error' in row:
                    status_counts['error'] += 1
        breakdown = ', '.join(f'{key}x{cnt}' if cnt > 1 else key for key, cnt in sorted(status_counts.items()))
        if not breakdown:
            sent = result.get('sent', 0)
            refused_n = result.get('refused', 0)
            errored_n = result.get('errored', 0)
            parts = [f'{sent} sent']
            if refused_n:
                parts.append(f'{refused_n} refused')
            if errored_n:
                parts.append(f'{errored_n} errored')
            breakdown = ', '.join(parts)
        paths_preview = f' ({", ".join(sample_paths)}{", …" if has_more_paths else ""})' if sample_paths else ''
        word = 'request' if total == 1 else 'requests'
        return _RawJourneyEvent(
            offset, 'http_request_batch', 'http_request_batch', f'{total} {word}{paths_preview} -> {breakdown}', ''
        )

    if call.tool == 'download_asset':
        path = _clean_path(str(args.get('url', '/')), primary_origin, limit=44)
        if 'evidence_id' in result:
            size = result.get('size_bytes')
            eid = sanitize_text(str(result.get('evidence_id', '')))
            meta_parts: list[str] = []
            if isinstance(size, int):
                meta_parts.append(_format_bytes(size))
            if eid:
                meta_parts.append(eid)
            suffix = f' ({", ".join(meta_parts)})' if meta_parts else ''
            return _RawJourneyEvent(
                offset, 'download_asset', 'download_asset', f'{path}{suffix}', 'ok', merge_key='download_asset_ok'
            )
        refused = sanitize_text(str(result.get('refused', '')))
        reason = f'refused ({refused})' if refused else _truncate(sanitize_text(str(result.get('error', 'failed'))), 36)
        return _RawJourneyEvent(offset, 'download_asset', 'download_asset', f'{path} -> {reason}', 'err')

    if call.tool == 'discover_js_assets':
        in_s = result.get('in_scope', 0)
        out_s = result.get('out_of_scope', 0)
        return _RawJourneyEvent(
            offset, 'discover_js_assets', 'discover_js_assets', f'{in_s} in-scope, {out_s} out-of-scope JS URL(s)', ''
        )

    if call.tool == 'discovery_refresh':
        checks = [sanitize_text(c) for c in _as_str_list(result.get('checks'))]
        failed = [sanitize_text(c) for c in _as_str_list(result.get('failed'))]
        new_f = result.get('new_findings', 0)
        new_count = new_f if isinstance(new_f, int) else 0
        minor = new_count == 0 and not failed
        parts = []
        if checks:
            f_word = 'finding' if new_count == 1 else 'findings'
            parts.append(f'{", ".join(checks)} -> +{new_count} {f_word}')
        if failed:
            parts.append(f'failed: {", ".join(failed)}')
        detail = '; '.join(parts) or 'no changes'
        return _RawJourneyEvent(offset, 'discovery_refresh', 'auto_discovery', detail, '', minor=minor)

    if call.tool == 'run_check':
        cid = sanitize_text(str(args.get('check_id', 'unknown')))
        refresh = ' (refresh)' if args.get('refresh') else ''
        reused = result.get('reused_probes')
        reuse_note = f', reused {reused}' if isinstance(reused, int) and reused > 0 else ''
        if 'finding_ids' in result:
            fids = _as_str_list(result.get('finding_ids'))
            f_word = 'finding' if len(fids) == 1 else 'findings'
            return _RawJourneyEvent(
                offset, 'run_check', 'run_check', f'{cid}{refresh} -> {len(fids)} {f_word}{reuse_note}', 'ok'
            )
        refused = sanitize_text(str(result.get('refused', '')))
        err = f'refused ({refused})' if refused else _truncate(sanitize_text(str(result.get('error', 'failed'))), 40)
        return _RawJourneyEvent(offset, 'run_check', 'run_check', f'{cid}{refresh} -> {err}', 'err')

    if call.tool == 'write_approval':
        method = sanitize_text(str(args.get('method', ''))).upper()
        path = _clean_path(str(args.get('url', '/')), primary_origin, limit=36)
        decision = sanitize_text(str(result.get('decision', 'unknown')))
        source = sanitize_text(str(result.get('source', '')))
        src_note = f' by {source}' if source else ''
        creds = [sanitize_text(c) for c in _as_str_list(args.get('credentials')) if sanitize_text(c)]
        cred_note = f' [{", ".join(creds[:2])}]' if creds else ''
        return _RawJourneyEvent(
            offset,
            'write_approval',
            'write_approval',
            f'{decision}{src_note} for {method} {path}{cred_note}'.strip(),
            '',
        )

    if call.tool == 'scope_amend':
        return _RawJourneyEvent(offset, 'scope_amend', 'scope_amend', _summarize_scope_amend(args, result), '')

    if call.tool == 'web_search':
        query = _truncate(sanitize_text(str(args.get('query', ''))), 44)
        if 'research_id' in result or 'sources' in result:
            sources = result.get('sources', 0)
            rid = sanitize_text(str(result.get('research_id', '')))
            rid_note = f' ({rid})' if rid else ''
            return _RawJourneyEvent(
                offset, 'web_search', 'web_search', f'"{query}" -> {sources} source(s){rid_note}', ''
            )
        refused = sanitize_text(str(result.get('refused', '')))
        err = f'refused ({refused})' if refused else _truncate(sanitize_text(str(result.get('error', 'failed'))), 36)
        return _RawJourneyEvent(offset, 'web_search', 'web_search', f'"{query}" -> {err}', '')

    if call.tool == 'save_report':
        name = sanitize_text(str(args.get('name', 'report')))
        if 'path' in result:
            size = result.get('size_bytes')
            size_note = f' ({_format_bytes(size)})' if isinstance(size, int) else ''
            return _RawJourneyEvent(offset, 'save_report', 'save_report', f'saved {name}.md{size_note}', '')
        refused = sanitize_text(str(result.get('refused', '')))
        err = f'refused ({refused})' if refused else _truncate(sanitize_text(str(result.get('error', 'failed'))), 36)
        return _RawJourneyEvent(offset, 'save_report', 'save_report', f'{name}.md -> {err}', '')

    if call.tool == 'credential_tally':
        sent = args.get('credentialed_requests', 0)
        refused_n = result.get('refused_by_target', 0)
        return _RawJourneyEvent(
            offset,
            'credential_tally',
            'credential_tally',
            f'{sent} credentialed request(s) sent ({refused_n} 401/403)',
            '',
        )

    return _RawJourneyEvent(offset, call.tool, sanitize_text(call.tool), 'recorded', '')


def _collapse_journey_events(events: Sequence[_RawJourneyEvent]) -> list[JourneyStep]:
    steps: list[JourneyStep] = []
    idx = 0
    while idx < len(events):
        first = events[idx]
        if first.merge_key is None:
            steps.append(JourneyStep(offset=first.offset, label=first.label, detail=first.item, minor=first.minor))
            idx += 1
            continue
        group = [first]
        while idx + 1 < len(events) and events[idx + 1].merge_key == first.merge_key:
            idx += 1
            group.append(events[idx])
        idx += 1
        if len(group) == 1:
            steps.append(JourneyStep(offset=first.offset, label=first.label, detail=first.item, minor=first.minor))
            continue
        label = f'{first.label} x{len(group)}'
        shown_items = [ev.item for ev in group[:3]]
        detail = ', '.join(shown_items)
        if len(group) > 3:
            detail += f', +{len(group) - 3} more'
        steps.append(JourneyStep(offset=first.offset, label=label, detail=detail, minor=first.minor))
    return steps


def _build_initial_step(
    inp: RunStatusInput,
    *,
    initial_ran: Sequence[str],
    initial_skipped: Sequence[str],
    initial_unknown: Sequence[str],
    primary_origin: OriginKey | None,
    redacted_evidence: Sequence[Evidence],
) -> JourneyStep | None:
    if inp.run.state == 'invalid':
        err = _truncate(sanitize_text(inp.run.error or 'validation failed'), 72)
        return JourneyStep(offset='+0:00', label='invalid', detail=err)

    probe_call = next((c for c in inp.tool_calls if c.tool == 'initial_probe'), None)
    has_initial = bool(initial_ran or initial_skipped or initial_unknown or probe_call is not None)
    if not has_initial and inp.run.input_kind == 'bundle' and redacted_evidence:
        has_initial = True
    if not has_initial:
        return None

    parts: list[str] = []
    if inp.run.input_kind == 'bundle':
        parts.append(f'loaded {len(redacted_evidence)} bundle item(s)')
    elif probe_call is not None:
        outcomes = _as_dict(_as_dict(probe_call.result).get('outcomes'))
        up = sum(1 for v in outcomes.values() if v == 'ok')
        parts.append(f'probed {len(outcomes)} URL(s) ({up} up)')
    elif redacted_evidence and isinstance(redacted_evidence[0], HttpEvidence):
        first_http = redacted_evidence[0]
        method = sanitize_text(first_http.http.request.method.upper()) or 'GET'
        path = _clean_path(first_http.http.request.url, primary_origin, limit=32)
        parts.append(f'{method} {path} -> {first_http.http.response.status_code}')

    if initial_ran:
        parts.append(f'ran {", ".join(initial_ran)}')
    if initial_skipped:
        parts.append(f'skipped {", ".join(initial_skipped)}')
    if initial_unknown:
        parts.append(f'initial unknown: {", ".join(initial_unknown)}')

    label = 'bundle review' if inp.run.input_kind == 'bundle' else 'initial pass'
    return JourneyStep(offset='+0:00', label=label, detail='; '.join(parts) or 'started')


def _build_journey(
    inp: RunStatusInput,
    *,
    initial_ran: Sequence[str],
    initial_skipped: Sequence[str],
    initial_unknown: Sequence[str],
    primary_origin: OriginKey | None,
    redacted_evidence: Sequence[Evidence],
) -> tuple[JourneyStep, ...]:
    start_dt = _parse_iso(inp.run.created_at)
    steps: list[JourneyStep] = []
    if (
        initial := _build_initial_step(
            inp,
            initial_ran=initial_ran,
            initial_skipped=initial_skipped,
            initial_unknown=initial_unknown,
            primary_origin=primary_origin,
            redacted_evidence=redacted_evidence,
        )
    ) is not None:
        steps.append(initial)

    raw_events: list[_RawJourneyEvent] = []
    for call in inp.tool_calls:
        ev = _format_tool_event(call, start_dt, primary_origin)
        if ev is not None:
            raw_events.append(ev)
    steps.extend(_collapse_journey_events(raw_events))

    persisted_skills = {
        sanitize_text(str(_as_dict(c.args).get('skill', ''))) for c in inp.tool_calls if c.tool == 'load_skill'
    }
    chat_only_skills = [
        sanitize_text(s)
        for s in inp.live_loaded_skills
        if sanitize_text(s) and sanitize_text(s) not in persisted_skills
    ]
    if chat_only_skills:
        deduped = list(dict.fromkeys(chat_only_skills))
        label = f'load_skill x{len(deduped)}' if len(deduped) > 1 else 'load_skill'
        steps.append(JourneyStep(offset='  live', label=label, detail=f'{", ".join(deduped)} (active chat)'))

    return tuple(steps)


def build_status_rollup(inp: RunStatusInput) -> RunStatusRollup:
    """Build a deterministic, redacted :class:`RunStatusRollup` for one run."""
    registry = inp.registry if inp.registry is not None else build_registry()
    redacted_evidence = [redact(item) for item in inp.evidence]

    http_count = 0
    artifact_count = 0
    js_count = 0
    openapi_count = 0
    for item in redacted_evidence:
        if isinstance(item, HttpEvidence):
            http_count += 1
        elif isinstance(item, ArtifactEvidence):
            artifact_count += 1
            if _is_js_artifact(item):
                js_count += 1
        elif isinstance(item, ConfigEvidence) and item.config.format == 'openapi':
            openapi_count += 1

    effective_scope = inp.live_scope if inp.live_scope is not None else inp.run.scope_snapshot
    primary_origin, primary_target = _determine_primary_origin(inp, effective_scope, redacted_evidence)

    requests_spent = inp.live_requests_spent if inp.live_requests_spent is not None else inp.run.requests_spent
    writes_spent = inp.live_writes_spent if inp.live_writes_spent is not None else inp.run.write_requests_spent
    max_requests = effective_scope.max_requests if effective_scope is not None else 0
    max_write_requests = effective_scope.max_write_requests if effective_scope is not None else 0
    write_methods = (
        tuple(m for m in effective_scope.allowed_methods if m in WRITE_METHODS) if effective_scope is not None else ()
    )

    credential_names = _collect_credential_names(inp)
    report_names = tuple(
        dict.fromkeys(
            [
                *(sanitize_text(r.name) for r in inp.reports if sanitize_text(r.name)),
                *(
                    sanitize_text(str(_as_dict(c.args).get('name', '')))
                    for c in inp.tool_calls
                    if c.tool == 'save_report'
                    and 'path' in _as_dict(c.result)
                    and sanitize_text(str(_as_dict(c.args).get('name', '')))
                ),
            ]
        )
    )

    web_search_calls = sum(
        1
        for c in inp.tool_calls
        if c.tool == 'web_search' and ('research_id' in _as_dict(c.result) or 'sources' in _as_dict(c.result))
    )
    web_search_count = max(len(inp.web_research), web_search_calls)

    sorted_findings = tuple(sorted(inp.findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.check_id, f.id)))
    verified = sum(1 for f in sorted_findings if f.status == 'verified')
    verif_failed = sum(1 for f in sorted_findings if f.status == 'verification_failed')

    checks, initial_ran, initial_skipped, initial_unknown = _collect_checks(inp, registry, redacted_evidence)
    loaded_skills, unloaded_skills = _collect_skills(inp, registry)
    next_steps = _build_next_steps(
        checks=checks,
        coverage=inp.coverage,
        findings=sorted_findings,
        verified_findings=verified,
        credential_names=credential_names,
        report_names=report_names,
        http_count=http_count,
    )
    journey = _build_journey(
        inp,
        initial_ran=initial_ran,
        initial_skipped=initial_skipped,
        initial_unknown=initial_unknown,
        primary_origin=primary_origin,
        redacted_evidence=redacted_evidence,
    )

    start_dt = _parse_iso(inp.run.created_at)
    end_dt = _parse_iso(inp.run.ended_at)
    if end_dt is None and inp.tool_calls:
        end_dt = _parse_iso(inp.tool_calls[-1].created_at)
    duration_label = _format_duration(start_dt, end_dt)

    return RunStatusRollup(
        run_id=sanitize_text(inp.run.id),
        state_label='live' if inp.is_live else sanitize_text(inp.run.state),
        primary_target=primary_target,
        duration_label=duration_label,
        requests_spent=requests_spent,
        max_requests=max_requests,
        writes_spent=writes_spent,
        max_write_requests=max_write_requests,
        write_methods=write_methods,
        credential_names=credential_names,
        report_names=report_names,
        web_search_count=web_search_count,
        http_count=http_count,
        artifact_count=artifact_count,
        js_count=js_count,
        openapi_count=openapi_count,
        findings=sorted_findings,
        verified_findings=verified,
        verification_failed_findings=verif_failed,
        checks=checks,
        skipped_initial_checks=initial_skipped,
        unknown_initial_checks=initial_unknown,
        loaded_skills=loaded_skills,
        unloaded_skills=unloaded_skills,
        coverage=tuple(inp.coverage),
        next_steps=next_steps,
        journey=journey,
    )


async def _load_reports_safe(store: StatusStore, run_id: str) -> list[ReportRecord]:
    try:
        return await anyio.to_thread.run_sync(storage.list_reports, store.path, run_id)
    except StoreError as exc:
        if exc.rule_code == 'report-invalid':
            return []
        raise


async def gather_run_status(
    store: StatusStore,
    run_id: str,
    *,
    registry: Registry | None = None,
    offered_skills: Sequence[str] | None = None,
    is_live: bool = False,
    live_base_url: str | None = None,
    live_scope: Scope | None = None,
    live_requests_spent: int | None = None,
    live_writes_spent: int | None = None,
    live_credential_names: Sequence[str] = (),
    live_initial_checks_ran: Sequence[str] | None = None,
    live_initial_checks_skipped: Sequence[str] | None = None,
    live_loaded_skills: Sequence[str] = (),
) -> RunStatusRollup:
    """Load one run from *store* and compute its :class:`RunStatusRollup`."""
    run = await store.get_run(run_id)
    evidence = await store.evidence(run_id)
    findings = await store.findings(run_id)
    coverage = await store.coverage(run_id)
    tool_calls = await store.tool_calls(run_id)
    web_research = await store.web_research(run_id)
    reports = await _load_reports_safe(store, run_id)
    return build_status_rollup(
        RunStatusInput(
            run=run,
            evidence=evidence,
            findings=findings,
            coverage=coverage,
            tool_calls=tool_calls,
            web_research=web_research,
            reports=reports,
            registry=registry,
            offered_skills=offered_skills,
            is_live=is_live,
            live_base_url=live_base_url,
            live_scope=live_scope,
            live_requests_spent=live_requests_spent,
            live_writes_spent=live_writes_spent,
            live_credential_names=live_credential_names,
            live_initial_checks_ran=live_initial_checks_ran,
            live_initial_checks_skipped=live_initial_checks_skipped,
            live_loaded_skills=live_loaded_skills,
        )
    )


async def latest_usable_run_id(store: StatusStore) -> str | None:
    """Return the newest non-invalid run ID in *store*, or the newest run ID if all are invalid."""
    runs = await store.list_runs()
    if not runs:
        return None
    for run in reversed(runs):
        if run.state != 'invalid':
            return run.id
    return runs[-1].id


def _severity_summary(findings: Sequence[Finding]) -> str:
    counts: dict[Severity, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return ', '.join(f'{counts[sev]} {sev}' for sev in _SEVERITIES if sev in counts)


def _format_ran_check(item: CheckStatus) -> str:
    if item.manual_runs == 0 and item.initial_runs == 0 and item.auto_runs > 0:
        runs_tag = 'auto' if item.auto_runs == 1 else f'auto x{item.auto_runs}'
    else:
        runs_tag = f'x{item.total_runs}' if item.total_runs > 0 else 'reported'
    f_word = 'finding' if item.finding_count == 1 else 'findings'
    findings_tag = f'{item.finding_count} {f_word}' if item.finding_count else '0'
    unknown_tag = ', initial unknown' if item.initial_unknown else ''
    fail_tag = f', {item.failed_runs} failed' if item.failed_runs else ''
    return f'{item.check_id} ({runs_tag} -> {findings_tag}{unknown_tag}{fail_tag})'


def _format_unrun_check(item: CheckStatus) -> str:
    notes: list[str] = []
    if item.initial_unknown:
        notes.append('initial unknown')
    if item.failed_runs:
        notes.append(f'{item.failed_runs} failed')
    elif not item.applicable_now:
        notes.append('not applicable yet')
    return f'{item.check_id} ({", ".join(notes)})' if notes else item.check_id


def render_status(rollup: RunStatusRollup, *, show_all: bool = False) -> str:
    """Render the ``/status`` scoreboard and diff view ("what have we done, what next?")."""
    target_part = f' · {rollup.primary_target}' if rollup.primary_target else ''
    duration_part = f' · {rollup.duration_label}' if rollup.duration_label else ''
    lines = [f'Run {rollup.run_id} ({rollup.state_label}{target_part}{duration_part})']

    req_ceiling = rollup.max_requests or 'unlimited'
    write_part = f'{rollup.writes_spent} / {rollup.max_write_requests} writes'
    if not rollup.max_write_requests and not rollup.write_methods:
        write_part = 'writes disabled'
    creds_part = ', '.join(rollup.credential_names) if rollup.credential_names else 'none'
    if rollup.report_names:
        shown_reports = ', '.join(f'{name}.md' for name in rollup.report_names[:2])
        if len(rollup.report_names) > 2:
            shown_reports += f', +{len(rollup.report_names) - 2} more'
        reports_part = f'{len(rollup.report_names)} ({shown_reports})'
    else:
        reports_part = '0'
    lines.append(
        f'  budget:   {rollup.requests_spent} / {req_ceiling} requests · {write_part} · '
        f'creds: {creds_part} · reports: {reports_part}'
    )

    art_detail = f' ({rollup.js_count} JS)' if rollup.js_count else ''
    search_word = 'web search' if rollup.web_search_count == 1 else 'web searches'
    lines.append(
        f'  captured: {rollup.http_count} HTTP, {rollup.artifact_count} artifact(s){art_detail}, '
        f'{rollup.openapi_count} OpenAPI · {rollup.web_search_count} {search_word}'
    )

    if rollup.findings:
        verif_parts = [f'{rollup.verified_findings} verified']
        if rollup.verification_failed_findings:
            verif_parts.append(f'{rollup.verification_failed_findings} verification_failed')
        lines.append(
            f'  findings: {len(rollup.findings)} total ({_severity_summary(rollup.findings)} · {", ".join(verif_parts)})'
        )
    else:
        lines.append('  findings: none')

    ran = rollup.ran_checks
    unrun = rollup.unrun_checks
    lines.extend(['', f'Checks ({len(ran)}/{len(rollup.checks)} ran):'])
    lines.append(f'  ran:      {", ".join(_format_ran_check(c) for c in ran) if ran else "none"}')
    lines.append(f'  not run:  {", ".join(_format_unrun_check(c) for c in unrun) if unrun else "none"}')

    total_skills = len(rollup.loaded_skills) + len(rollup.unloaded_skills)
    lines.extend(['', f'Skills ({len(rollup.loaded_skills)}/{total_skills} loaded):'])
    lines.append(f'  loaded:   {", ".join(rollup.loaded_skills) if rollup.loaded_skills else "none"}')
    if rollup.unloaded_skills:
        if show_all or len(rollup.unloaded_skills) <= _DEFAULT_UNLOADED_SHOWN:
            unloaded_text = ', '.join(rollup.unloaded_skills)
        else:
            shown = ', '.join(rollup.unloaded_skills[:_DEFAULT_UNLOADED_SHOWN])
            rem = len(rollup.unloaded_skills) - _DEFAULT_UNLOADED_SHOWN
            unloaded_text = f'{shown}, +{rem} more (/status --all)'
    else:
        unloaded_text = 'none'
    lines.append(f'  unloaded: {unloaded_text}')

    lines.append('')
    if rollup.coverage:
        lines.append(f'Coverage ledger ({len(rollup.coverage)} entries):')
        by_outcome: dict[str, list[CoverageEntry]] = {o: [] for o in _OUTCOME_ORDER}
        for entry in rollup.coverage:
            by_outcome.setdefault(entry.outcome, list[CoverageEntry]()).append(entry)
        for outcome in _OUTCOME_ORDER:
            entries = by_outcome.get(outcome, [])
            if not entries:
                continue
            limit = len(entries) if show_all else _DEFAULT_COVERAGE_PER_OUTCOME
            formatted_entries: list[str] = []
            for entry in entries[:limit]:
                area = sanitize_text(entry.risk_area)
                surface = _truncate(sanitize_text(entry.surface), 36)
                reason = _truncate(sanitize_text(entry.reason), 56) if entry.reason else ''
                label = f'{area} [{surface}]' if surface and '://' not in surface else area
                if reason:
                    label += f' ({reason})'
                formatted_entries.append(label)
            summary = '; '.join(formatted_entries)
            if len(entries) > limit:
                summary += f'; +{len(entries) - limit} more'
            lines.append(f'  {outcome}: {summary}')
    else:
        lines.append('Coverage ledger: none recorded yet')

    if rollup.next_steps:
        lines.extend(['', "What's left / next:"])
        for step in rollup.next_steps:
            lines.append(f'  - {step}')

    lines.extend(['', 'Tip: /journey for chronological steps · /targets for per-host surface'])
    return '\n'.join(lines)


def render_journey(rollup: RunStatusRollup, *, show_all: bool = False) -> str:
    """Render the ``/journey`` chronological methodology view ("how did we get here?")."""
    shown = list(rollup.journey) if show_all else [step for step in rollup.journey if not step.minor]
    hidden_minor = len(rollup.journey) - len(shown)

    duration_part = f'{rollup.duration_label} · ' if rollup.duration_label else ''
    f_word = 'finding' if len(rollup.findings) == 1 else 'findings'
    req_word = 'request' if rollup.requests_spent == 1 else 'requests'
    header = (
        f'Journey for {rollup.run_id} '
        f'({duration_part}{rollup.requests_spent} {req_word} · {len(rollup.findings)} {f_word}):'
    )
    if not shown:
        return f'{header}\n\n  No recorded steps yet.'

    lines = [header, '']
    truncated_head = 0
    if not show_all and len(shown) > _DEFAULT_JOURNEY_STEPS:
        truncated_head = len(shown) - _DEFAULT_JOURNEY_STEPS
        lines.append(f'  … {truncated_head} earlier step(s) omitted (/journey --all to show all)')
        display_steps = shown[-_DEFAULT_JOURNEY_STEPS:]
        start_num = truncated_head + 1
    else:
        display_steps = shown
        start_num = 1

    label_width = min(22, max((len(step.label) for step in display_steps), default=12))
    for index, step in enumerate(display_steps, start=start_num):
        lines.append(f'  {index:>2}. {step.offset:>7}  {step.label:<{label_width}}  {step.detail}')

    notes: list[str] = []
    if hidden_minor:
        notes.append(f'{hidden_minor} zero-change auto-discovery pass(es) hidden (/journey --all)')
    notes.append('/status for checks/skills/next summary')
    lines.extend(['', 'Tip: ' + ' · '.join(notes)])
    return '\n'.join(lines)
