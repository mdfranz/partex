"""Deterministic, operator-only ``/status`` and ``/journey`` Markdown rollup over the run store.

Pure aggregation and formatting over :class:`~partex.storage.RunReader` / :class:`~partex.storage.RunStore`:
no network, no model calls, and no ``pydantic_ai_pax`` imports. Every evidence record is passed through
:func:`partex.models.redact`, query strings and fragments are stripped from displayed URLs and paths,
credential values are never read or rendered (names only), C0/C1 terminal control sequences are
neutralized, and target-derived strings are Markdown-escaped before any string is returned.
"""

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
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
    get_header,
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
_DEFAULT_JOURNEY_STEPS = 60
_DEFAULT_BATCH_ITEMS_SHOWN = 15
_DEFAULT_INITIAL_PROBES_SHOWN = 8
_DEFAULT_PATH_LIMIT = 100
_CRED_NAME_RE = re.compile(r'^PARTEX_[A-Z0-9_]+$')
_MD_ESCAPE_RE = re.compile(r'([\\`*_[\]<>~])')
_INVALID_URL_PLACEHOLDER = '<invalid-url>'
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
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


def _middle_elide_path(display: str, limit: int) -> str:
    """Keep both the leading prefix and trailing filename readable when a path exceeds *limit*."""
    if len(display) <= limit:
        return display
    slash = display.rfind('/')
    if slash <= 0 or slash == len(display) - 1:
        return _truncate(display, limit)
    basename = display[slash + 1 :]
    max_base = max(12, limit // 2)
    if len(basename) > max_base:
        basename = '…' + basename[-(max_base - 1) :]
    tail = f'…/{basename}'
    head_budget = limit - len(tail)
    if head_budget <= 1:
        return _truncate(display, limit)
    return display[:head_budget].rstrip('/') + tail


def _md_code(value: str) -> str:
    """Format *value* as a CommonMark inline code span after C0/C1 sanitization."""
    cleaned = sanitize_text(value)
    if not cleaned:
        return '``'
    longest = max((len(run) for run in re.findall(r'`+', cleaned)), default=0)
    fence = '`' * (longest + 1)
    pad = ' ' if cleaned.startswith('`') or cleaned.endswith('`') else ''
    return f'{fence}{pad}{cleaned}{pad}{fence}'


def _md_text(value: str) -> str:
    """Sanitize *value* and escape Markdown control characters in free text."""
    return _MD_ESCAPE_RE.sub(r'\\\1', sanitize_text(value))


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


def _clean_path(raw: str, primary_origin: OriginKey | None = None, *, limit: int = _DEFAULT_PATH_LIMIT) -> str:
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
            return _middle_elide_path(display, limit)
    return _middle_elide_path(path, limit)


def _parse_iso(timestamp: str | None) -> datetime | None:
    if not timestamp:
        return None
    try:
        return datetime.fromisoformat(timestamp)
    except ValueError:
        return None


def _format_shortdate(dt: datetime | None) -> str:
    """Format *dt* as a compact UTC short-date timestamp ``MM-DD HH:MM:SS``."""
    if dt is None:
        return '--:--:--'
    normalized = dt.astimezone(UTC) if dt.tzinfo is not None else dt
    return normalized.strftime('%m-%d %H:%M:%S')


def _format_offset(start: datetime | None, current: datetime | None) -> str:
    if start is None or current is None:
        return '—'
    try:
        seconds = max(0, int((current - start).total_seconds()))
    except TypeError:
        return '—'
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


def _short_media_type(raw: str | None) -> str | None:
    if not raw:
        return None
    media = sanitize_text(raw.partition(';')[0])
    return _truncate(media, 40) if media else None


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
    """One chronological methodology entry in the verbose ``/journey`` Markdown timeline."""

    timestamp: str
    offset: str
    label: str
    headline: str
    details: tuple[str, ...] = ()
    extra_details: tuple[str, ...] = ()
    tail_details: tuple[str, ...] = ()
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
    started_short: str | None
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
        check_code = _md_code(item.check_id)
        return f'{check_code} ({_md_code(item.skills[0])})' if item.skills else check_code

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
        area = _md_code(entry.risk_area)
        reason = _md_text(_truncate(sanitize_text(entry.reason), 72)) if entry.reason else ''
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
            f'Unauthenticated surface only: {_md_code("/cred set PARTEX_CRED_<NAME>")} '
            f'(+ {_md_code("login-flow-discovery")}) for auth flows'
        )

    unverified = len(findings) - verified_findings
    if findings and unverified > 0:
        suggestions.append(f'Findings verification: {len(findings)} reported, {verified_findings} verified')

    if findings and not report_names:
        suggestions.append(f'No session report saved yet ({_md_code("/report")} or {_md_code("save_report")})')

    return tuple(suggestions)


def _format_finding_bullet(finding: Finding) -> str:
    title = _md_text(_truncate(sanitize_text(finding.title), 88))
    subject = _md_text(_truncate(sanitize_text(finding.subject), 48))
    eids = ', '.join(_md_code(eid) for eid in finding.evidence_ids[:2])
    if len(finding.evidence_ids) > 2:
        eids += f', +{len(finding.evidence_ids) - 2} more'
    refs = f'{_md_code(finding.id)}, {eids}' if eids else _md_code(finding.id)
    subj_part = f' — {subject}' if subject else ''
    return f'{_md_code(f"[{finding.severity}]")} {title}{subj_part} ({refs})'


def _format_http_evidence_meta(ev: HttpEvidence | None, eid: str, primary_origin: OriginKey | None) -> str:
    meta: list[str] = []
    if ev is not None:
        if media := _short_media_type(get_header(ev.http.response.headers, 'content-type')):
            meta.append(_md_code(media))
        if ev.http.response.body is not None:
            meta.append(_format_bytes(len(ev.http.response.body.encode())))
        if ev.http.response.status_code in _REDIRECT_STATUSES and (
            loc := get_header(ev.http.response.headers, 'location')
        ):
            meta.append(f'→ {_md_code(_clean_path(loc, primary_origin, limit=64))}')
    if eid:
        meta.append(_md_code(eid))
    return f' ({", ".join(meta)})' if meta else ''


def _format_seed_candidate(raw: str, primary_origin: OriginKey | None) -> str:
    stripped = raw.strip()
    method, sep, url = stripped.partition(' ')
    if sep and url.strip():
        clean_method = sanitize_text(method).upper()
        clean_url = _clean_path(url, primary_origin, limit=88)
        return _md_code(f'{clean_method} {clean_url}') if clean_method else _md_code(clean_url)
    return _md_code(_clean_path(stripped, primary_origin, limit=88))


def _summarize_scope_amend(args: Mapping[str, Any], result: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    action = args.get('action')
    details: list[str] = []
    if action == 'import':
        source = sanitize_text(str(args.get('source', 'import')))
        before = result.get('urls_before')
        after = result.get('urls_after')
        specs = _as_str_list(args.get('specs'))
        for spec in specs[:5]:
            details.append(f'Entry: {_md_code(_clean_path(spec, None, limit=80))}')
        if len(specs) > 5:
            details.append(f'… +{len(specs) - 5} more URL entries')
        if isinstance(before, int) and isinstance(after, int):
            added = max(0, after - before)
            if source == 'recursive':
                return f'promoted **{added}** URL entries to recursive `/*` prefixes (`{after}` total)', tuple(details)
            return (
                f'imported **+{added}** URL entries from {_md_code(_truncate(source, 64))} (`{after}` total)',
                tuple(details),
            )
        return f'imported URL entries from {_md_code(_truncate(source, 64))}', tuple(details)
    if action == 'method-policy':
        methods = ', '.join(_md_code(m) for m in _as_str_list(args.get('allowed_methods'))) or '`updated`'
        writes = args.get('max_write_requests')
        budget_note = f' · write budget `{writes}`' if isinstance(writes, int) else ''
        return f'method policy → {methods}{budget_note}', ()
    if action == 'request-budget':
        ceiling = args.get('max_requests')
        label = 'unlimited' if ceiling == 0 else str(ceiling)
        before_req = result.get('max_requests_before')
        before_note = ''
        if isinstance(before_req, int):
            before_label = 'unlimited' if before_req == 0 else str(before_req)
            before_note = f' (was `{before_label}`)'
        return f'request budget → `max_requests` {_md_code(label)}{before_note}', ()
    spec = sanitize_text(str(args.get('spec', '')))
    hosts_before = set(_as_str_list(result.get('hosts_before')))
    hosts_after = _as_str_list(result.get('hosts_after'))
    added_hosts = [h for h in hosts_after if h not in hosts_before]
    if added_hosts:
        details.append('Added host(s): ' + ', '.join(_md_code(h) for h in added_hosts))
    headline = f'extended scope: {_md_code(_truncate(spec, 72))}' if spec else 'extended engagement scope'
    return headline, tuple(details)


def _format_tool_step(
    call: ToolCallRecord,
    *,
    start_dt: datetime | None,
    primary_origin: OriginKey | None,
    registry: Registry,
    evidence_by_id: Mapping[str, Evidence],
    findings_by_id: Mapping[str, Finding],
) -> JourneyStep | None:
    if call.tool in ('credential_names', 'probe_reuse', 'initial_probe'):
        return None
    call_dt = _parse_iso(call.created_at)
    timestamp = _format_shortdate(call_dt)
    offset = _format_offset(start_dt, call_dt)
    args = _as_dict(call.args)
    result = _as_dict(call.result)

    if call.tool == 'tls_verify_disabled':
        hosts = _as_str_list(args.get('hosts'))
        shown = ', '.join(_md_code(h) for h in hosts[:4]) or 'in-scope hosts'
        if len(hosts) > 4:
            shown += f' (+{len(hosts) - 4} more)'
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='tls_policy',
            headline=f'**TLS policy:** certificate verification disabled for {shown}',
        )

    if call.tool == 'seed_surface':
        count = args.get('candidates')
        count_text = str(count) if isinstance(count, int) else '?'
        paths = _as_str_list(result.get('paths'))
        details = [f'Candidate: {_format_seed_candidate(p, primary_origin)}' for p in paths[:6]]
        if len(paths) > 6:
            details.append(f'… +{len(paths) - 6} more candidate(s)')
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='seed_surface',
            headline=f'**Seed surface:** exposed **{count_text}** candidate path(s) from bundle',
            details=tuple(details),
        )

    if call.tool == 'load_skill':
        skill_name = sanitize_text(str(args.get('skill', 'unknown')))
        skill_meta = registry.skills.get(skill_name)
        meta_suffix = ''
        details = []
        if skill_meta is not None:
            modes = ', '.join(skill_meta.modes)
            paired = ', '.join(_md_code(c) for c in skill_meta.checks)
            if modes and paired:
                meta_suffix = f' *({_md_text(modes)} → {paired})*'
            elif modes:
                meta_suffix = f' *({_md_text(modes)})*'
            if skill_meta.description:
                details.append(_md_text(_truncate(sanitize_text(skill_meta.description), 112)))
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='load_skill',
            headline=f'**Skill loaded:** {_md_code(skill_name)}{meta_suffix}',
            details=tuple(details),
        )

    if call.tool == 'http_request':
        method = sanitize_text(str(args.get('method', 'GET'))).upper() or 'GET'
        path = _clean_path(str(args.get('url', '/')), primary_origin, limit=_DEFAULT_PATH_LIMIT)
        req_target = _md_code(f'{method} {path}')
        details = []
        hdrs = [sanitize_text(h) for h in _as_str_list(args.get('header_names')) if sanitize_text(h)]
        body_chars = args.get('body_chars')
        req_notes: list[str] = []
        if hdrs:
            req_notes.append('headers ' + ', '.join(_md_code(h) for h in hdrs[:6]))
        if isinstance(body_chars, int) and body_chars > 0:
            req_notes.append(f'body {body_chars} chars')
        if req_notes:
            details.append('Request: ' + ' · '.join(req_notes))

        if 'status' in result:
            status = result.get('status')
            eid = sanitize_text(str(result.get('evidence_id', '')))
            ev_obj = evidence_by_id.get(eid)
            http_ev = ev_obj if isinstance(ev_obj, HttpEvidence) else None
            meta = _format_http_evidence_meta(http_ev, eid, primary_origin)
            return JourneyStep(
                timestamp=timestamp,
                offset=offset,
                label='http_request',
                headline=f'**HTTP request:** {req_target} → {_md_code(str(status))}{meta}',
                details=tuple(details),
            )
        refused = sanitize_text(str(result.get('refused', '')))
        if refused:
            reason = sanitize_text(str(result.get('reason', '')))
            if reason:
                details.append(f'Reason: {_md_text(_truncate(reason, 110))}')
            return JourneyStep(
                timestamp=timestamp,
                offset=offset,
                label='http_request',
                headline=f'**HTTP request:** {req_target} → refused ({_md_code(refused)})',
                details=tuple(details),
            )
        err = _md_text(_truncate(sanitize_text(str(result.get('error', 'failed'))), 72))
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='http_request',
            headline=f'**HTTP request:** {req_target} → error ({err})',
            details=tuple(details),
        )

    if call.tool == 'http_request_batch':
        total = result.get('total', args.get('count', 0))
        items = result.get('items')
        reqs = args.get('requests')
        req_list = cast(list[Any], reqs) if isinstance(reqs, list) else []
        item_list = cast(list[Any], items) if isinstance(items, list) else []

        status_counts: Counter[str] = Counter()
        all_item_lines: list[str] = []
        for idx, raw_item in enumerate(item_list):
            row = _as_dict(raw_item)
            req_dict = _as_dict(req_list[idx]) if idx < len(req_list) else {}
            method = sanitize_text(str(req_dict.get('method', 'GET'))).upper() or 'GET'
            raw_target = str(req_dict.get('url', '') or row.get('path', '/'))
            clean_p = _clean_path(raw_target, primary_origin, limit=_DEFAULT_PATH_LIMIT)
            req_code = _md_code(f'{method} {clean_p}')
            if 'status' in row:
                st = str(row['status'])
                status_counts[st] += 1
                eid = sanitize_text(str(row.get('evidence_id', '')))
                ev_obj = evidence_by_id.get(eid)
                http_ev = ev_obj if isinstance(ev_obj, HttpEvidence) else None
                meta = _format_http_evidence_meta(http_ev, eid, primary_origin)
                all_item_lines.append(f'{req_code} → {_md_code(st)}{meta}')
            elif 'refused' in row:
                ref_kind = sanitize_text(str(row['refused']))
                status_counts[f'refused:{ref_kind}'] += 1
                all_item_lines.append(f'{req_code} → refused ({_md_code(ref_kind)})')
            elif 'error' in row:
                status_counts['error'] += 1
                err_kind = _md_text(_truncate(sanitize_text(str(row.get('reason', row['error']))), 64))
                all_item_lines.append(f'{req_code} → error ({err_kind})')

        if not all_item_lines and req_list:
            for req in req_list:
                req_dict = _as_dict(req)
                method = sanitize_text(str(req_dict.get('method', 'GET'))).upper() or 'GET'
                raw_url = str(req_dict.get('url', '/'))
                all_item_lines.append(_md_code(f'{method} {_clean_path(raw_url, primary_origin)}'))

        breakdown = ', '.join(
            f'{_md_code(key)}×{cnt}' if cnt > 1 else _md_code(key) for key, cnt in sorted(status_counts.items())
        )
        if not breakdown:
            refused_val = result.get('refused')
            error_val = result.get('error')
            if isinstance(refused_val, str) and refused_val:
                breakdown = f'refused ({_md_code(refused_val)})'
            elif isinstance(error_val, str) and error_val:
                breakdown = f'error ({_md_text(_truncate(sanitize_text(error_val), 64))})'
            else:
                sent = result.get('sent', 0)
                refused_n = result.get('refused', 0)
                errored_n = result.get('errored', 0)
                parts = [f'{sent} sent']
                if refused_n:
                    parts.append(f'{refused_n} refused')
                if errored_n:
                    parts.append(f'{errored_n} errored')
                breakdown = ', '.join(parts)

        shown_lines = tuple(all_item_lines[:_DEFAULT_BATCH_ITEMS_SHOWN])
        extra_lines = tuple(all_item_lines[_DEFAULT_BATCH_ITEMS_SHOWN:])
        word = 'request' if total == 1 else 'requests'
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='http_request_batch',
            headline=f'**HTTP batch:** **{total}** {word} → {breakdown}',
            details=shown_lines,
            extra_details=extra_lines,
        )

    if call.tool == 'download_asset':
        path = _clean_path(str(args.get('url', '/')), primary_origin, limit=_DEFAULT_PATH_LIMIT)
        req_code = _md_code(f'GET {path}')
        if 'evidence_id' in result:
            eid = sanitize_text(str(result.get('evidence_id', '')))
            ev_obj = evidence_by_id.get(eid)
            art_ev = ev_obj if isinstance(ev_obj, ArtifactEvidence) else None
            status_val = result.get('status', art_ev.artifact.status_code if art_ev is not None else 200)
            meta_parts: list[str] = []
            if art_ev is not None and (media := _short_media_type(art_ev.artifact.content_type)):
                meta_parts.append(_md_code(media))
            size = result.get('size_bytes', art_ev.artifact.size_bytes if art_ev is not None else None)
            if isinstance(size, int):
                meta_parts.append(_format_bytes(size))
            if eid:
                meta_parts.append(_md_code(eid))
            suffix = f' ({", ".join(meta_parts)})' if meta_parts else ''
            return JourneyStep(
                timestamp=timestamp,
                offset=offset,
                label='download_asset',
                headline=f'**Asset download:** {req_code} → {_md_code(str(status_val))}{suffix}',
            )
        refused = sanitize_text(str(result.get('refused', '')))
        reason = (
            f'refused ({_md_code(refused)})'
            if refused
            else f'error ({_md_text(_truncate(sanitize_text(str(result.get("error", "failed"))), 64))})'
        )
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='download_asset',
            headline=f'**Asset download:** {req_code} → {reason}',
        )

    if call.tool == 'discover_js_assets':
        in_s = result.get('in_scope', 0)
        out_s = result.get('out_of_scope', 0)
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='discover_js_assets',
            headline=f'**JS asset discovery:** **{in_s}** in-scope, **{out_s}** out-of-scope script URL(s)',
        )

    if call.tool == 'discovery_refresh':
        checks = [_md_code(c) for c in _as_str_list(result.get('checks'))]
        failed = [_md_code(c) for c in _as_str_list(result.get('failed'))]
        new_f = result.get('new_findings', 0)
        new_count = new_f if isinstance(new_f, int) else 0
        minor = new_count == 0 and not failed
        parts = []
        if checks:
            f_word = 'finding' if new_count == 1 else 'findings'
            parts.append(f'{", ".join(checks)} → **+{new_count} {f_word}**')
        if failed:
            parts.append(f'failed: {", ".join(failed)}')
        detail = '; '.join(parts) or 'no changes'
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='auto_discovery',
            headline=f'**Auto-discovery:** {detail}',
            minor=minor,
        )

    if call.tool == 'run_check':
        cid = sanitize_text(str(args.get('check_id', 'unknown')))
        notes: list[str] = []
        if args.get('refresh'):
            notes.append('refresh')
        reused = result.get('reused_probes')
        if isinstance(reused, int) and reused > 0:
            p_word = 'probe' if reused == 1 else 'probes'
            notes.append(f'reused {reused} {p_word}')
        note_suffix = f' *({", ".join(notes)})*' if notes else ''

        if 'finding_ids' in result:
            fids = _as_str_list(result.get('finding_ids'))
            f_word = 'finding' if len(fids) == 1 else 'findings'
            matched_findings = [findings_by_id[fid] for fid in fids if fid in findings_by_id]
            matched_findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.id))
            finding_lines = [_format_finding_bullet(f) for f in matched_findings]
            for fid in fids:
                if fid not in findings_by_id:
                    finding_lines.append(_md_code(fid))
            return JourneyStep(
                timestamp=timestamp,
                offset=offset,
                label='run_check',
                headline=f'**Check:** {_md_code(cid)} → **{len(fids)} {f_word}**{note_suffix}',
                details=tuple(finding_lines),
            )
        refused = sanitize_text(str(result.get('refused', '')))
        err = (
            f'refused ({_md_code(refused)})'
            if refused
            else f'error ({_md_text(_truncate(sanitize_text(str(result.get("error", "failed"))), 72))})'
        )
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='run_check',
            headline=f'**Check:** {_md_code(cid)}{note_suffix} → {err}',
        )

    if call.tool == 'plan_task':
        action = str(result.get('action', ''))
        if action not in ('created', 'updated', 'removed'):
            return None
        task_id = _md_code(_truncate(sanitize_text(str(args.get('task_id', ''))), 48))
        content = _md_text(_truncate(sanitize_text(str(args.get('content', ''))), 110))
        task = f'{task_id} {content}' if content else task_id
        status = str(result.get('status', ''))
        previous_status = str(result.get('previous_status', ''))
        transitioned = bool(previous_status and previous_status != status)
        status_note = f' ({_md_code(status)})' if status else ''
        if transitioned:
            status_note = f' ({_md_code(previous_status)} → {_md_code(status)})'
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='plan_task',
            headline=f'**Plan task {action}:** {task}{status_note}',
            minor=action == 'updated' and not (transitioned and status in ('completed', 'blocked', 'cancelled')),
        )

    if call.tool == 'plan_approval':
        decision = sanitize_text(str(result.get('decision', 'unknown')))
        trigger = sanitize_text(str(args.get('trigger', '')))
        trigger_note = f' (via {_md_code(trigger)})' if trigger else ''
        unattended_note = ' [unattended]' if result.get('unattended') else ''
        details = []
        summary = sanitize_text(str(args.get('summary', '')))
        if summary:
            details.append(f'Summary: {_md_text(_truncate(summary, 110))}')
        feedback = sanitize_text(str(result.get('feedback', '')))
        if feedback:
            details.append(f'Feedback: {_md_text(_truncate(feedback, 110))}')
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='plan_approval',
            headline=f'**Plan approval:** {_md_code(decision)}{trigger_note}{unattended_note}',
            details=tuple(details),
        )

    if call.tool == 'write_approval':
        method = sanitize_text(str(args.get('method', ''))).upper()
        path = _clean_path(str(args.get('url', '/')), primary_origin, limit=_DEFAULT_PATH_LIMIT)
        decision = sanitize_text(str(result.get('decision', 'unknown')))
        source = sanitize_text(str(result.get('source', '')))
        src_note = f' by {_md_code(source)}' if source else ''
        creds = [_md_code(c) for c in _as_str_list(args.get('credentials')) if sanitize_text(c)]
        cred_note = f' [{", ".join(creds[:3])}]' if creds else ''
        details = []
        reason = sanitize_text(str(result.get('reason', '')))
        if reason:
            details.append(f'Reason: {_md_text(_truncate(reason, 110))}')
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='write_approval',
            headline=f'**Write approval:** {_md_code(decision)}{src_note} for {_md_code(f"{method} {path}")}{cred_note}',
            details=tuple(details),
        )

    if call.tool == 'scope_amend':
        summary, amend_details = _summarize_scope_amend(args, result)
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='scope_amend',
            headline=f'**Scope amended:** {summary}',
            details=amend_details,
        )

    if call.tool == 'web_search':
        query = _md_text(_truncate(sanitize_text(str(args.get('query', ''))), 72))
        if 'research_id' in result or 'sources' in result:
            raw_sources = result.get('sources')
            if isinstance(raw_sources, (list, tuple)):
                source_count = len(raw_sources)
            elif isinstance(raw_sources, int) and not isinstance(raw_sources, bool):
                source_count = max(0, raw_sources)
            else:
                source_count = 0
            rid = sanitize_text(str(result.get('research_id', '')))
            rid_note = f' ({_md_code(rid)})' if rid else ''
            return JourneyStep(
                timestamp=timestamp,
                offset=offset,
                label='web_search',
                headline=f'**Web search:** "{query}" → **{source_count}** source(s){rid_note}',
            )
        refused = sanitize_text(str(result.get('refused', '')))
        err = (
            f'refused ({_md_code(refused)})'
            if refused
            else f'error ({_md_text(_truncate(sanitize_text(str(result.get("error", "failed"))), 64))})'
        )
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='web_search',
            headline=f'**Web search:** "{query}" → {err}',
        )

    if call.tool == 'save_report':
        name = sanitize_text(str(args.get('name', 'report')))
        file_code = _md_code(f'{name}.md')
        if 'path' in result:
            size = result.get('size_bytes')
            size_note = f' ({_format_bytes(size)})' if isinstance(size, int) else ''
            return JourneyStep(
                timestamp=timestamp,
                offset=offset,
                label='save_report',
                headline=f'**Report saved:** {file_code}{size_note}',
            )
        refused = sanitize_text(str(result.get('refused', '')))
        err = (
            f'refused ({_md_code(refused)})'
            if refused
            else f'error ({_md_text(_truncate(sanitize_text(str(result.get("error", "failed"))), 64))})'
        )
        unknown_ids = _as_str_list(result.get('ids'))
        details = []
        if unknown_ids:
            shown_ids = ', '.join(_md_code(i) for i in unknown_ids[:5])
            if len(unknown_ids) > 5:
                shown_ids += f', +{len(unknown_ids) - 5} more'
            details.append(f'Unknown ID(s): {shown_ids}')
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='save_report',
            headline=f'**Report:** {file_code} → {err}',
            details=tuple(details),
        )

    if call.tool == 'credential_tally':
        sent = args.get('credentialed_requests', 0)
        refused_n = result.get('refused_by_target', 0)
        return JourneyStep(
            timestamp=timestamp,
            offset=offset,
            label='credential_tally',
            headline=f'**Credential tally:** **{sent}** credentialed request(s) sent (`{refused_n}` 401/403)',
        )

    return JourneyStep(
        timestamp=timestamp,
        offset=offset,
        label=sanitize_text(call.tool),
        headline=f'**Tool:** {_md_code(call.tool)}',
    )


def _interactive_evidence_ids(tool_calls: Sequence[ToolCallRecord]) -> set[str]:
    ids: set[str] = set()
    for call in tool_calls:
        result = _as_dict(call.result)
        if call.tool in ('http_request', 'download_asset'):
            if isinstance(eid := result.get('evidence_id'), str) and eid:
                ids.add(eid)
        elif call.tool == 'http_request_batch':
            items = result.get('items')
            if isinstance(items, list):
                for raw_item in cast(list[Any], items):
                    if isinstance(eid := _as_dict(raw_item).get('evidence_id'), str) and eid:
                        ids.add(eid)
    return ids


def _build_initial_step(
    inp: RunStatusInput,
    *,
    start_dt: datetime | None,
    initial_ran: Sequence[str],
    initial_skipped: Sequence[str],
    initial_unknown: Sequence[str],
    primary_origin: OriginKey | None,
    redacted_evidence: Sequence[Evidence],
    sorted_findings: Sequence[Finding],
) -> JourneyStep | None:
    timestamp = _format_shortdate(start_dt)
    if inp.run.state == 'invalid':
        err = _md_text(_truncate(sanitize_text(inp.run.error or 'validation failed'), 96))
        return JourneyStep(
            timestamp=timestamp,
            offset='+0:00',
            label='invalid',
            headline=f'**Invalid run:** {err}',
        )

    probe_call = next((c for c in inp.tool_calls if c.tool == 'initial_probe'), None)
    has_initial = bool(initial_ran or initial_skipped or initial_unknown or probe_call is not None)
    if not has_initial and inp.run.input_kind == 'bundle' and redacted_evidence:
        has_initial = True
    if not has_initial:
        return None

    details: list[str] = []
    extra_details: list[str] = []
    tail_details: list[str] = []
    later_eids = _interactive_evidence_ids(inp.tool_calls)

    if inp.run.input_kind == 'bundle':
        headline = f'**Bundle review** — loaded **{len(redacted_evidence)}** evidence item(s)'
    else:
        headline = '**Initial pass**'
        if probe_call is not None:
            outcomes = _as_dict(_as_dict(probe_call.result).get('outcomes'))
            up = sum(1 for v in outcomes.values() if v == 'ok')
            details.append(f'URL-list probe: **{len(outcomes)}** URL(s) probed (**{up}** up)')

        startup_http: list[HttpEvidence] = []
        for item in redacted_evidence:
            if _is_post_run_evidence(inp.run.id, item):
                continue
            if item.id in later_eids:
                break
            if isinstance(item, HttpEvidence):
                startup_http.append(item)
        probe_lines: list[str] = []
        for http_ev in startup_http:
            method = sanitize_text(http_ev.http.request.method.upper()) or 'GET'
            path = _clean_path(http_ev.http.request.url, primary_origin, limit=_DEFAULT_PATH_LIMIT)
            st = http_ev.http.response.status_code
            meta = _format_http_evidence_meta(http_ev, http_ev.id, primary_origin)
            probe_lines.append(f'Startup capture: {_md_code(f"{method} {path}")} → {_md_code(str(st))}{meta}')
        details.extend(probe_lines[:_DEFAULT_INITIAL_PROBES_SHOWN])
        extra_details.extend(probe_lines[_DEFAULT_INITIAL_PROBES_SHOWN:])

    if initial_ran:
        tail_details.append('Checks ran: ' + ', '.join(_md_code(c) for c in initial_ran))
    if initial_skipped:
        tail_details.append('Checks skipped (not applicable): ' + ', '.join(_md_code(c) for c in initial_skipped))
    if initial_unknown:
        tail_details.append('Initial state unknown: ' + ', '.join(_md_code(c) for c in initial_unknown))

    later_run_check_finding_ids: set[str] = set()
    for call in inp.tool_calls:
        if call.tool == 'run_check':
            call_result = _as_dict(call.result)
            if 'finding_ids' in call_result:
                later_run_check_finding_ids.update(_as_str_list(call_result.get('finding_ids')))

    initial_only_findings = [
        f for f in sorted_findings if f.check_id in initial_ran and f.id not in later_run_check_finding_ids
    ]
    for finding in initial_only_findings:
        tail_details.append(_format_finding_bullet(finding))

    label = 'bundle_review' if inp.run.input_kind == 'bundle' else 'initial_pass'
    return JourneyStep(
        timestamp=timestamp,
        offset='+0:00',
        label=label,
        headline=headline,
        details=tuple(details),
        extra_details=tuple(extra_details),
        tail_details=tuple(tail_details),
    )


def _build_journey(
    inp: RunStatusInput,
    *,
    registry: Registry,
    initial_ran: Sequence[str],
    initial_skipped: Sequence[str],
    initial_unknown: Sequence[str],
    primary_origin: OriginKey | None,
    redacted_evidence: Sequence[Evidence],
    sorted_findings: Sequence[Finding],
) -> tuple[JourneyStep, ...]:
    start_dt = _parse_iso(inp.run.created_at)
    evidence_by_id = {item.id: item for item in redacted_evidence}
    findings_by_id = {finding.id: finding for finding in sorted_findings}

    steps: list[JourneyStep] = []
    if (
        initial := _build_initial_step(
            inp,
            start_dt=start_dt,
            initial_ran=initial_ran,
            initial_skipped=initial_skipped,
            initial_unknown=initial_unknown,
            primary_origin=primary_origin,
            redacted_evidence=redacted_evidence,
            sorted_findings=sorted_findings,
        )
    ) is not None:
        steps.append(initial)

    for call in inp.tool_calls:
        step = _format_tool_step(
            call,
            start_dt=start_dt,
            primary_origin=primary_origin,
            registry=registry,
            evidence_by_id=evidence_by_id,
            findings_by_id=findings_by_id,
        )
        if step is not None:
            steps.append(step)

    persisted_skills = {
        sanitize_text(str(_as_dict(c.args).get('skill', ''))) for c in inp.tool_calls if c.tool == 'load_skill'
    }
    chat_only_skills = [
        sanitize_text(s)
        for s in inp.live_loaded_skills
        if sanitize_text(s) and sanitize_text(s) not in persisted_skills
    ]
    for skill_name in dict.fromkeys(chat_only_skills):
        steps.append(
            JourneyStep(
                timestamp='active chat',
                offset='live',
                label='load_skill',
                headline=f'**Skill loaded:** {_md_code(skill_name)} *(active chat)*',
            )
        )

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
        registry=registry,
        initial_ran=initial_ran,
        initial_skipped=initial_skipped,
        initial_unknown=initial_unknown,
        primary_origin=primary_origin,
        redacted_evidence=redacted_evidence,
        sorted_findings=sorted_findings,
    )

    start_dt = _parse_iso(inp.run.created_at)
    end_dt = _parse_iso(inp.run.ended_at)
    if end_dt is None and inp.tool_calls:
        end_dt = _parse_iso(inp.tool_calls[-1].created_at)
    duration_label = _format_duration(start_dt, end_dt)
    started_short = _format_shortdate(start_dt) if start_dt is not None else None

    return RunStatusRollup(
        run_id=sanitize_text(inp.run.id),
        state_label='live' if inp.is_live else sanitize_text(inp.run.state),
        started_short=started_short,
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
    return f'{_md_code(item.check_id)} ({runs_tag} -> {findings_tag}{unknown_tag}{fail_tag})'


def _format_unrun_check(item: CheckStatus) -> str:
    notes: list[str] = []
    if item.initial_unknown:
        notes.append('initial unknown')
    if item.failed_runs:
        notes.append(f'{item.failed_runs} failed')
    elif not item.applicable_now:
        notes.append('not applicable yet')
    code = _md_code(item.check_id)
    return f'{code} ({", ".join(notes)})' if notes else code


def render_status(rollup: RunStatusRollup, *, show_all: bool = False) -> str:
    """Render the Markdown ``/status`` scoreboard and diff view ("what have we done, what next?")."""
    header_meta = [_md_code(rollup.state_label)]
    if rollup.primary_target:
        header_meta.append(_md_code(rollup.primary_target))
    if rollup.started_short:
        header_meta.append(f'{rollup.started_short} UTC')
    if rollup.duration_label:
        header_meta.append(rollup.duration_label)
    lines = [f'### Status · {_md_code(rollup.run_id)} ({" · ".join(header_meta)})', '']

    req_ceiling = rollup.max_requests or 'unlimited'
    write_part = f'`{rollup.writes_spent} / {rollup.max_write_requests}` writes'
    if not rollup.max_write_requests and not rollup.write_methods:
        write_part = 'writes disabled'
    creds_part = ', '.join(_md_code(c) for c in rollup.credential_names) if rollup.credential_names else 'none'
    if rollup.report_names:
        shown_reports = ', '.join(_md_code(f'{name}.md') for name in rollup.report_names[:2])
        if len(rollup.report_names) > 2:
            shown_reports += f', +{len(rollup.report_names) - 2} more'
        reports_part = f'`{len(rollup.report_names)}` ({shown_reports})'
    else:
        reports_part = '`0`'
    lines.append(
        f'- **Budget:** `{rollup.requests_spent} / {req_ceiling}` requests · {write_part} · '
        f'**Creds:** {creds_part} · **Reports:** {reports_part}'
    )

    art_detail = f' (`{rollup.js_count}` JS)' if rollup.js_count else ''
    search_word = 'web search' if rollup.web_search_count == 1 else 'web searches'
    lines.append(
        f'- **Captured:** `{rollup.http_count}` HTTP, `{rollup.artifact_count}` artifact(s){art_detail}, '
        f'`{rollup.openapi_count}` OpenAPI · `{rollup.web_search_count}` {search_word}'
    )

    if rollup.findings:
        verif_parts = [f'{rollup.verified_findings} verified']
        if rollup.verification_failed_findings:
            verif_parts.append(f'{rollup.verification_failed_findings} verification_failed')
        lines.append(
            f'- **Findings:** **{len(rollup.findings)} total** '
            f'({_severity_summary(rollup.findings)} · {", ".join(verif_parts)})'
        )
    else:
        lines.append('- **Findings:** none')

    ran = rollup.ran_checks
    unrun = rollup.unrun_checks
    lines.extend(['', f'#### Checks ({len(ran)}/{len(rollup.checks)} ran)'])
    lines.append(f'- **Ran:** {", ".join(_format_ran_check(c) for c in ran) if ran else "none"}')
    lines.append(f'- **Not run:** {", ".join(_format_unrun_check(c) for c in unrun) if unrun else "none"}')

    total_skills = len(rollup.loaded_skills) + len(rollup.unloaded_skills)
    lines.extend(['', f'#### Skills ({len(rollup.loaded_skills)}/{total_skills} loaded)'])
    loaded_md = ', '.join(_md_code(s) for s in rollup.loaded_skills) if rollup.loaded_skills else 'none'
    lines.append(f'- **Loaded:** {loaded_md}')
    if rollup.unloaded_skills:
        if show_all or len(rollup.unloaded_skills) <= _DEFAULT_UNLOADED_SHOWN:
            unloaded_text = ', '.join(_md_code(s) for s in rollup.unloaded_skills)
        else:
            shown = ', '.join(_md_code(s) for s in rollup.unloaded_skills[:_DEFAULT_UNLOADED_SHOWN])
            rem = len(rollup.unloaded_skills) - _DEFAULT_UNLOADED_SHOWN
            unloaded_text = f'{shown}, +{rem} more (`/status --all`)'
    else:
        unloaded_text = 'none'
    lines.append(f'- **Unloaded:** {unloaded_text}')

    lines.append('')
    if rollup.coverage:
        lines.append(f'#### Coverage ledger ({len(rollup.coverage)} entries)')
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
                area = _md_code(entry.risk_area)
                surface_clean = _truncate(sanitize_text(entry.surface), 44)
                reason = _md_text(_truncate(sanitize_text(entry.reason), 64)) if entry.reason else ''
                label = f'{area} [{_md_code(surface_clean)}]' if surface_clean and '://' not in surface_clean else area
                if reason:
                    label += f' ({reason})'
                formatted_entries.append(label)
            summary = '; '.join(formatted_entries)
            if len(entries) > limit:
                summary += f'; +{len(entries) - limit} more'
            lines.append(f'- **{_md_code(outcome)}:** {summary}')
    else:
        lines.append('#### Coverage ledger\n- None recorded yet')

    if rollup.next_steps:
        lines.extend(['', "#### What's left / next"])
        for step in rollup.next_steps:
            lines.append(f'- {step}')

    lines.extend(['', 'Tip: /journey for verbose chronological timeline · /targets for per-host surface'])
    return '\n'.join(lines)


def render_journey(rollup: RunStatusRollup, *, show_all: bool = False) -> str:
    """Render the verbose Markdown ``/journey`` chronological methodology timeline."""
    shown = list(rollup.journey) if show_all else [step for step in rollup.journey if not step.minor]
    hidden_minor = len(rollup.journey) - len(shown)

    meta_parts: list[str] = []
    if rollup.primary_target:
        meta_parts.append(f'**Target:** {_md_code(rollup.primary_target)}')
    if rollup.duration_label:
        meta_parts.append(f'**Elapsed:** `{rollup.duration_label}`')
    f_word = 'finding' if len(rollup.findings) == 1 else 'findings'
    req_word = 'request' if rollup.requests_spent == 1 else 'requests'
    meta_parts.append(f'**Sent:** `{rollup.requests_spent}` {req_word}')
    sev = f' ({_severity_summary(rollup.findings)})' if rollup.findings else ''
    meta_parts.append(f'**Findings:** **{len(rollup.findings)}** {f_word}{sev}')

    lines = [
        f'### Journey · {_md_code(rollup.run_id)}',
        ' · '.join(meta_parts) + ' *(timestamps in UTC)*',
    ]
    if not shown:
        lines.extend(['', '_No recorded steps yet._'])
        lines.extend(['', 'Tip: /status for checks/skills/next summary'])
        return '\n'.join(lines)

    lines.append('')
    if not show_all and len(shown) > _DEFAULT_JOURNEY_STEPS:
        omitted = len(shown) - _DEFAULT_JOURNEY_STEPS
        lines.append(f'- _… {omitted} earlier step(s) omitted (`/journey --all` to show all)_')
        display_steps = shown[-_DEFAULT_JOURNEY_STEPS:]
    else:
        display_steps = shown

    for step in display_steps:
        lines.append(f'- **{step.timestamp}** (`{step.offset}`) — {step.headline}')
        for sub in step.details:
            lines.append(f'  - {sub}')
        if step.extra_details:
            if show_all:
                for sub in step.extra_details:
                    lines.append(f'  - {sub}')
            else:
                lines.append(f'  - _… +{len(step.extra_details)} more item(s) (`/journey --all`)_')
        for sub in step.tail_details:
            lines.append(f'  - {sub}')

    notes: list[str] = []
    if hidden_minor:
        notes.append(f'{hidden_minor} zero-change auto-discovery pass(es) hidden (/journey --all)')
    notes.append('/status for checks/skills/next summary')
    lines.extend(['', 'Tip: ' + ' · '.join(notes)])
    return '\n'.join(lines)
