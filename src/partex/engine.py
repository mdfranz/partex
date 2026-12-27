"""Run lifecycle — passive and live paths (PLAN §6, §6.1, §7.1).

``run_review`` turns an offline bundle into committed, evidence-backed findings::

    select checks ─▶ create run ─▶ load + validate bundle ─▶ run checks (bounded local workers)
                                     │ invalid                     │ a check raised / bad drafts
                                     ▼                             ▼
                                  invalid                     checks_failed (nothing published)
                                                                   │ ok
                                         validate drafts, assign IDs, one transaction
                                                                   ▼
                                                            checks_complete

The engine is the only writer: checks receive validated evidence and return drafts; they never see
the store. Results are assembled in selection order, so worker count and completion order never
change what is stored. The passive path makes no model, socket, or network call; the live path
opens sockets only through the scoped target client.
"""

import hashlib
import importlib.metadata
import os
import ssl
import sys
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable, Mapping, Sequence
from contextlib import ExitStack, asynccontextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, cast
from urllib.parse import unquote, urlsplit, urlunsplit

import anyio
import anyio.to_thread
import httpx2
from pydantic import ValidationError

from .artifacts import read_verified_artifact
from .bundle import MAX_CONTENT_BYTES, load_bundle
from .checks import HeaderInput, PassiveCheck
from .credentials import PLACEHOLDER
from .engagement import MANIFEST_NAME, check_credentials_available, load_engagement
from .errors import BudgetExhausted, PartexError, ScopeViolation, ValidationFailed
from .ids import evidence_id, finding_id
from .models import (
    SAFE_METHODS,
    WRITE_METHODS,
    ArtifactEvidence,
    ConfigEvidence,
    ConfigExcerpt,
    CoverageEntry,
    Engagement,
    Evidence,
    Finding,
    FindingDraft,
    Headers,
    HttpEvidence,
    HttpPolicy,
    Scope,
    TlsPolicy,
    check_user_agent,
    get_header,
    scrub_secrets,
)
from .openapi_resolver import derive_openapi_config_evidence
from .probes import SeedPlan, plan_seed_probes
from .roles import RoleHandle, role_handles
from .scope import apply_urls, as_prefix, check_url, entry_url, extend_scope, parse_urls_file, validate_scope
from .storage import RunState, RunStore, run_artifact_dir
from .target import (
    DEFAULT_MAX_ASSET_BYTES,
    BudgetPool,
    RequestBudget,
    ScopedHttpClient,
    SubBudget,
    check_method_policy,
    check_request_budget,
    is_replayable,
    preview_request_headers,
    tls_unverified,
)
from .telemetry import bind_session_secrets, run_span

ENTRY_POINT_GROUP = 'partex.checks'
MAX_DRAFTS_PER_CHECK = 1000
DEFAULT_ACTIVE_CHECKS = ('version-disclosure',)
"""Active checks ``partex test`` runs when none are named."""
DISCOVERY_CHECKS = ('js-analysis', 'api-contract-conformance', 'openapi-spec-review')
"""Passive checks a live session re-runs by itself when static sources (downloaded assets, API specs) arrive (#185).
They only read captured evidence, so a pass sends no traffic and spends no budget."""
DEFAULT_AGENT_CHECKS = (*DEFAULT_ACTIVE_CHECKS, *DISCOVERY_CHECKS)
"""What ``partex agent`` runs before the chat opens when ``--checks`` is not given (#185)."""
_NOT_RUN = object()


class CheckSelectionError(PartexError):
    """The requested check selection is unusable (usage error, raised before any run row exists).

    ``rule_code`` is ``unknown-check``, ``not-passive``, or ``empty-selection``.
    """


class CheckFailed(PartexError):
    """A check raised or returned unusable output. Recorded on the run; never escapes ``run_review``."""

    def __init__(self, check_id: str, message: str) -> None:
        super().__init__(f'{check_id}: {message}', rule_code='check-failed')
        self.check_id = check_id


@dataclass(frozen=True, slots=True)
class ReviewResult:
    """Outcome of :func:`run_review`. ``findings`` is empty unless ``state == 'checks_complete'``."""

    run_id: str
    state: RunState
    selected_checks: tuple[str, ...]
    findings: tuple[Finding, ...] = ()
    evidence_count: int = 0
    warnings: tuple[str, ...] = ()
    error: str | None = None
    """Diagnostic for ``invalid`` (prefixed with the validation rule code) or ``checks_failed``."""
    rule_code: str | None = None
    failed_check: str | None = None
    skipped_checks: tuple[str, ...] = field(default=())
    """Selected checks whose ``applies_to`` returned ``False`` for this evidence."""
    coverage: tuple[CoverageEntry, ...] = field(default=())
    """``check_observed`` ledger entries emitted by passive checks."""


def engine_version() -> str:
    return importlib.metadata.version('partex')


def default_workers() -> int:
    return min(4, os.cpu_count() or 1)


# ── Check discovery (minimal; the full registry + skill join is M2, #25) ─────


def installed_checks() -> dict[str, Any]:
    """Load every ``partex.checks`` entry point, keyed by ``check_id``, in entry-point name order.

    Check code loads only from installed distributions — never from a path (PLAN §10).
    """
    checks: dict[str, Any] = {}
    for entry_point in sorted(importlib.metadata.entry_points(group=ENTRY_POINT_GROUP), key=lambda ep: ep.name):
        check = entry_point.load()
        checks[check.check_id] = check
    return checks


def select_passive_checks(registry: Mapping[str, Any], selection: Sequence[str]) -> list[PassiveCheck]:
    """Resolve *selection* (ordered, de-duplicated) to passive checks, or raise :class:`CheckSelectionError`."""
    ordered = list(dict.fromkeys(selection))
    if not ordered:
        raise CheckSelectionError('no checks selected', rule_code='empty-selection')
    unknown = [check_id for check_id in ordered if check_id not in registry]
    if unknown:
        available = ', '.join(sorted(registry)) or '(none installed)'
        raise CheckSelectionError(
            f'unknown check(s): {", ".join(unknown)}; available: {available}', rule_code='unknown-check'
        )
    not_passive = [check_id for check_id in ordered if not callable(getattr(registry[check_id], 'review', None))]
    if not_passive:
        raise CheckSelectionError(
            f'not passive check(s), cannot run on a bundle: {", ".join(not_passive)}', rule_code='not-passive'
        )
    return [registry[check_id] for check_id in ordered]


# ── Passive run ───────────────────────────────────────────────────────────────


async def run_review(
    bundle_path: str | Path,
    store: RunStore,
    checks: Sequence[str],
    *,
    registry: Mapping[str, Any] | None = None,
    workers: int | None = None,
) -> ReviewResult:
    """Review the bundle at *bundle_path* with *checks* (in order) and commit the results to *store*.

    Raises :class:`CheckSelectionError` for an unusable selection, before any run row is created.
    Every other outcome is recorded on the run and returned: ``invalid`` (bundle failed validation),
    ``checks_failed`` (a check raised or produced bad drafts; nothing is published), or
    ``checks_complete``.
    """
    registry = installed_checks() if registry is None else registry
    selected = select_passive_checks(registry, checks)
    selected_ids = tuple(check.check_id for check in selected)
    limit = default_workers() if workers is None else workers
    if limit < 1:
        raise CheckSelectionError(f'workers must be >= 1, got {limit}', rule_code='workers')

    try:
        loaded = await anyio.to_thread.run_sync(lambda: load_bundle(bundle_path, known_checks=registry.keys()))
    except ValidationFailed as exc:
        run_id = await store.create_run(
            input_kind='bundle',
            input_ref=str(bundle_path),
            input_sha256='',
            engine_version=engine_version(),
            selected_checks=selected_ids,
        )
        error = f'{exc.rule_code}: {exc}'
        await store.set_state(run_id, 'invalid', error=error)
        return ReviewResult(run_id, 'invalid', selected_ids, error=error, rule_code=exc.rule_code)

    run_id = await store.create_run(
        input_kind='bundle',
        input_ref=str(bundle_path),
        input_sha256=loaded.fingerprint,
        engine_version=engine_version(),
        selected_checks=selected_ids,
    )
    evidence = loaded.evidence

    try:
        drafts, skipped = await _run_checks(selected, evidence, limit)
        findings = _finalize(selected, drafts, evidence)
        skipped_set = set(skipped)
        coverage: list[CoverageEntry] = []
        for check in selected:
            if check.check_id in skipped_set:
                continue
            coverage.extend(_collect_coverage(check, evidence))
    except CheckFailed as exc:
        await store.set_state(run_id, 'checks_failed', error=str(exc))
        return ReviewResult(
            run_id,
            'checks_failed',
            selected_ids,
            evidence_count=len(evidence),
            warnings=loaded.warnings,
            error=str(exc),
            rule_code=exc.rule_code,
            failed_check=exc.check_id,
        )

    await store.commit_passive(
        run_id,
        evidence,
        findings,
        coverage=coverage,
    )
    return ReviewResult(
        run_id,
        'checks_complete',
        selected_ids,
        findings=tuple(findings),
        evidence_count=len(evidence),
        warnings=loaded.warnings,
        skipped_checks=skipped,
        coverage=tuple(coverage),
    )


async def _run_checks(
    selected: Sequence[PassiveCheck], evidence: Sequence[Evidence], workers: int
) -> tuple[list[object], tuple[str, ...]]:
    """Run every check on a bounded pool. Returns drafts per check in selection order.

    On the first failure the remaining workers are cancelled; the failure reported is the earliest
    failing check in selection order, so the diagnostic doesn't depend on scheduling.
    """
    limiter = anyio.CapacityLimiter(workers)
    results: list[object] = [_NOT_RUN] * len(selected)
    applies: list[bool] = [True] * len(selected)
    failures: dict[int, CheckFailed] = {}

    async def worker(index: int, check: PassiveCheck) -> None:
        def call() -> tuple[bool, object]:
            if not check.applies_to(evidence):
                return False, ()
            return True, check.review(evidence)

        try:
            applies[index], results[index] = await anyio.to_thread.run_sync(call, limiter=limiter)
        except Exception as exc:  # noqa: BLE001 — any check crash becomes checks_failed, never escapes
            failures[index] = CheckFailed(check.check_id, f'raised {type(exc).__name__}: {exc}')
            tg.cancel_scope.cancel()

    async with anyio.create_task_group() as tg:
        for index, check in enumerate(selected):
            tg.start_soon(worker, index, check)

    if failures:
        raise failures[min(failures)]
    if any(result is _NOT_RUN for result in results):  # pragma: no cover — only reachable via external cancellation
        raise anyio.get_cancelled_exc_class()()
    skipped = tuple(check.check_id for check, applied in zip(selected, applies, strict=True) if not applied)
    return results, skipped


def _finalize(
    selected: Sequence[PassiveCheck], drafts_per_check: Sequence[object], evidence: Sequence[Evidence]
) -> list[Finding]:
    """Validate drafts (PLAN §5 contract rules) and assign final finding IDs, in selection order."""
    registered = {item.id for item in evidence}
    findings: dict[str, Finding] = {}
    for check, drafts in zip(selected, drafts_per_check, strict=True):
        if isinstance(drafts, (str, bytes)) or not isinstance(drafts, Sequence):
            raise CheckFailed(check.check_id, f'returned {type(drafts).__name__}, expected a sequence of drafts')
        drafts = cast(Sequence[object], drafts)
        if len(drafts) > MAX_DRAFTS_PER_CHECK:
            raise CheckFailed(check.check_id, f'returned {len(drafts)} drafts (limit {MAX_DRAFTS_PER_CHECK})')
        for position, raw in enumerate(drafts):
            draft = _validate_draft(check, position, raw)
            missing = sorted(set(draft.evidence_ids) - registered)
            if missing:
                raise CheckFailed(check.check_id, f'draft {position} cites unregistered evidence {missing}')
            fid = finding_id(draft.check_id, draft.subject, draft.title, draft.evidence_ids)
            # The same (check, subject, title, evidence) twice is one finding; keep the first.
            findings.setdefault(fid, Finding(id=fid, status='reported', **draft.model_dump()))
    return list(findings.values())


def _collect_coverage(check: Any, evidence: Sequence[Evidence]) -> list[CoverageEntry]:
    """Run a check's optional ``coverage(evidence)`` hook and validate its ``check_observed`` ledger entries."""
    hook = getattr(check, 'coverage', None)
    if not callable(hook):
        return []
    try:
        raw: list[Any] = list(cast('Iterable[Any]', hook(list(evidence))))
    except Exception as exc:
        raise CheckFailed(check.check_id, f'coverage raised {type(exc).__name__}: {exc}') from exc
    registered = {item.id for item in evidence}
    entries: list[CoverageEntry] = []
    for position, item in enumerate(raw):
        try:
            entry = CoverageEntry.model_validate(item.model_dump() if isinstance(item, CoverageEntry) else item)
        except ValidationError as exc:
            raise CheckFailed(
                check.check_id, f'coverage entry {position} is invalid: {exc.errors()[0]["msg"]}'
            ) from exc
        if entry.source != 'check_observed':
            raise CheckFailed(check.check_id, f'coverage entry {position} must have source check_observed')
        if missing := sorted(set(entry.evidence_ids) - registered):
            raise CheckFailed(check.check_id, f'coverage entry {position} cites unregistered evidence {missing}')
        entries.append(entry)
    return entries


async def _record_coverage(
    store: RunStore, run_id: str, check: Any, evidence: Sequence[Evidence]
) -> list[CoverageEntry]:
    """Run a check's optional ``coverage(evidence)`` hook and commit its ledger entries (``check_observed`` only)."""
    entries = _collect_coverage(check, evidence)
    if entries:
        await store.upsert_coverage(run_id, entries)
    return entries


def _validate_draft(check: PassiveCheck, position: int, raw: Any) -> FindingDraft:
    try:
        draft = FindingDraft.model_validate(raw.model_dump() if isinstance(raw, FindingDraft) else raw)
    except ValidationError as exc:
        raise CheckFailed(check.check_id, f'draft {position} is invalid: {exc.errors()[0]["msg"]}') from exc
    if draft.check_id != check.check_id:
        raise CheckFailed(check.check_id, f'draft {position} claims check_id {draft.check_id!r}')
    if draft.check_version != check.version:
        raise CheckFailed(
            check.check_id, f'draft {position} claims check_version {draft.check_version!r}, check is {check.version!r}'
        )
    return draft


# ── Live run (issue #21; PLAN §6.1 live policy, §4.2 rule 5) ───────────────────


@dataclass(frozen=True, slots=True)
class TestResult:
    """Outcome of :func:`run_test`. ``findings`` is empty unless ``state == 'checks_complete'``."""

    run_id: str
    state: RunState
    selected_checks: tuple[str, ...]
    findings: tuple[Finding, ...] = ()
    requests_spent: int = 0
    authorized: bool = False
    evidence_count: int = 0
    error: str | None = None
    """Diagnostic for ``invalid`` (prefixed with the rule code) or ``checks_failed``."""
    rule_code: str | None = None
    failed_check: str | None = None
    skipped_checks: tuple[str, ...] = field(default=())
    """Selected checks that did not run: ``applies_to`` false, or cut short by budget."""
    budget_exhausted: bool = field(default=False)
    """True when ``max_requests`` ended active work cleanly (``checks_complete``, not failure)."""
    coverage: tuple[CoverageEntry, ...] = field(default=())
    """What the checks report they did or did not exercise (``check_observed`` ledger entries, #53)."""
    seeded_count: int = 0
    """Seeded bundle-surface probes actually sent (#76); ``0`` when no ``seed_bundle`` was given."""
    seed_plan: SeedPlan | None = None
    """The plan behind :attr:`seeded_count` — candidates plus every reported drop count."""
    seed_skipped: int = 0
    """Seeds refused by the scope gate at send time. Always 0: candidates are pre-filtered with
    the same gate, so a non-zero value means a logic bug, not a target condition."""


def is_active_check(check: Any) -> bool:
    """Active checks send probes (``probe``); every other registered check reviews captured evidence (``review``).

    A check that defines both is treated as active (its probe runs); no installed check does both today.
    """
    return callable(getattr(check, 'probe', None))


def select_live_checks(registry: Mapping[str, Any], selection: Sequence[str]) -> list[Any]:
    """Resolve *selection* (ordered, de-duplicated) to active and passive checks, or raise :class:`CheckSelectionError`.

    A live run can run both kinds: active checks probe the target, passive checks review every exchange the run
    captured (PLAN §6). The selection order is kept; :func:`order_for_live_run` decides what runs when.
    """
    ordered = list(dict.fromkeys(selection))
    if not ordered:
        raise CheckSelectionError('no checks selected', rule_code='empty-selection')
    unknown = [check_id for check_id in ordered if check_id not in registry]
    if unknown:
        available = ', '.join(sorted(registry)) or '(none installed)'
        raise CheckSelectionError(
            f'unknown check(s): {", ".join(unknown)}; available: {available}', rule_code='unknown-check'
        )
    unusable = [
        check_id
        for check_id in ordered
        if not is_active_check(registry[check_id]) and not callable(getattr(registry[check_id], 'review', None))
    ]
    if unusable:
        raise CheckSelectionError(
            f'check(s) with neither probe() nor review(): {", ".join(unusable)}', rule_code='not-runnable'
        )
    return [registry[check_id] for check_id in ordered]


def order_for_live_run(selected: Sequence[Any]) -> tuple[list[Any], list[Any]]:
    """Split *selected* into ``(active, passive)``, each in selection order.

    Active checks run first so passive checks also see the probe traffic; passive checks run last over every
    exchange the run captured.
    """
    return [c for c in selected if is_active_check(c)], [c for c in selected if not is_active_check(c)]


def default_live_checks(registry: Mapping[str, Any]) -> list[str]:
    """The ``partex test`` default: every installed passive check plus the default active set."""
    passive = [check_id for check_id, check in registry.items() if not is_active_check(check)]
    return [*passive, *(c for c in DEFAULT_ACTIVE_CHECKS if c in registry)]


def _manifest_fingerprint(engagement_path: str | Path) -> str:
    """sha256 over the engagement manifest file bytes (dir or file path both accepted)."""
    path = Path(engagement_path)
    if path.is_dir():
        path = path / MANIFEST_NAME
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _GateRefused(PartexError):
    """A live gate failed before any socket; the caller records the run as ``invalid``."""


def _apply_user_agent(engagement: Engagement, user_agent: str | None) -> Engagement:
    """``--user-agent`` replaces the engagement's ``http.user_agent`` for this run (#135); validated before any socket."""
    if user_agent is None:
        return engagement
    try:
        check_user_agent(user_agent)
    except ValueError as exc:
        raise _GateRefused(f'--user-agent: {exc}', rule_code='http-invalid') from exc
    return engagement.model_copy(update={'http': HttpPolicy(user_agent=user_agent)})


def _apply_write_flags(engagement: Engagement, allow_methods: Sequence[str], max_writes: int | None) -> Engagement:
    """``--allow-method`` / ``--max-writes`` extend the engagement's write authority for this run (#65, #119).

    Same E3 rules as the file: a write method needs a budget and a budget needs a write method. Never widens past
    the ceilings, and approval of each write still happens per action (§4.2).
    """
    if not allow_methods and max_writes is None:
        return engagement
    methods = list(engagement.scope.allowed_methods)
    for method in allow_methods:
        verb = method.strip().upper()
        if verb not in WRITE_METHODS:
            raise _GateRefused(
                f'--allow-method {method!r}: choose from {", ".join(sorted(WRITE_METHODS))}', rule_code='scope-invalid'
            )
        if verb not in methods:
            methods.append(verb)
    budget = engagement.scope.max_write_requests if max_writes is None else max_writes
    if max_writes is not None and max_writes < 0:
        raise _GateRefused('--max-writes must be 0 or more', rule_code='scope-invalid')
    scope = engagement.scope.model_copy(update={'allowed_methods': methods, 'max_write_requests': budget})
    problems = validate_scope(scope)
    if problems:
        raise _GateRefused('write flags: ' + '; '.join(problems), rule_code='scope-invalid')
    return engagement.model_copy(update={'scope': scope})


def _apply_insecure(engagement: Engagement, insecure: bool) -> Engagement:
    """``--insecure`` turns verification off for this run, keeping any ``insecure_hosts`` the file lists."""
    if not insecure or not engagement.tls.verify:
        return engagement
    return engagement.model_copy(update={'tls': TlsPolicy(verify=False, insecure_hosts=engagement.tls.insecure_hosts)})


async def _record_credential_names(store: RunStore, run_id: str, engagement: Engagement) -> None:
    """Record which credential and role names the engagement declares, so a resumed session can carry them over (#337).

    Environment variable names only: no value is ever stored here or anywhere else. Nothing loads from this record.
    """
    if not engagement.credentials and not engagement.roles:
        return
    await store.record_tool_call(
        run_id,
        CREDENTIAL_NAMES_TOOL,
        {'credentials': engagement.credentials, 'roles': engagement.roles},
        {'loaded': False},
    )


async def _record_tls_policy(store: RunStore, run_id: str, engagement: Engagement) -> None:
    """Audit and announce a run that does not verify certificates; silent for the strict default (#71)."""
    tls = engagement.tls
    if tls.verify:
        return
    hosts = tls.insecure_hosts or list(engagement.scope.hosts)
    await store.record_tool_call(
        run_id,
        'tls_verify_disabled',
        {'hosts': hosts, 'all_in_scope_hosts': not tls.insecure_hosts},
        {'verified': False},
    )
    print(f'partex: warning: TLS certificate verification is DISABLED for {", ".join(hosts)}', file=sys.stderr)


def _apply_urls_file(engagement: Engagement, urls_file: str | Path, *, recursive: bool = False) -> Engagement:
    """``--urls-file`` restricts scope to the exact URLs listed; the target's ``base_url`` must be one of them (#121)."""
    try:
        urls = parse_urls_file(Path(urls_file).read_text(encoding='utf-8'), recursive=recursive)
        scope = apply_urls(engagement.scope, urls)
        check_url(scope, engagement.target.base_url)
    except OSError as exc:
        raise _GateRefused(f'cannot read URLs file {urls_file}: {exc}', rule_code='scope-invalid') from exc
    except ScopeViolation as exc:
        raise _GateRefused(f'URLs file {urls_file}: {exc}', rule_code='scope-invalid') from exc
    return engagement.model_copy(update={'scope': scope})


async def _check_live_gates(
    engagement_path: str | Path,
    *,
    authorized: bool,
    insecure: bool = False,
    urls_file: str | Path | None = None,
    recursive: bool = False,
    user_agent: str | None = None,
    allow_methods: Sequence[str] = (),
    max_writes: int | None = None,
) -> Engagement:
    """The live gates, all before any socket: ``--authorized`` (E2 CLI half), E1–E7, credentials present."""
    if not authorized:
        raise _GateRefused('--authorized is required for every live command', rule_code='unauthorized')
    try:
        engagement = await anyio.to_thread.run_sync(load_engagement, engagement_path)
    except ValidationFailed as exc:
        raise _GateRefused(str(exc), rule_code=exc.rule_code or 'engagement-invalid') from exc
    missing = check_credentials_available(engagement)
    if missing:
        raise _GateRefused(f'credential env vars not set: {", ".join(missing)}', rule_code='credential-missing')
    if urls_file is not None:
        engagement = await anyio.to_thread.run_sync(
            partial(_apply_urls_file, engagement, urls_file, recursive=recursive)
        )
    engagement = _apply_write_flags(engagement, allow_methods, max_writes)
    return _apply_user_agent(_apply_insecure(engagement, insecure), user_agent)


async def run_test(
    engagement_path: str | Path,
    store: RunStore,
    checks: Sequence[str],
    *,
    authorized: bool,
    insecure: bool = False,
    urls_file: str | Path | None = None,
    recursive: bool = False,
    user_agent: str | None = None,
    allow_methods: Sequence[str] = (),
    max_writes: int | None = None,
    registry: Mapping[str, Any] | None = None,
    seed_bundle: str | Path | None = None,
    max_seed: int | None = None,
    refresh: bool = False,
) -> TestResult:
    """Run the live path against the engagement at *engagement_path*.

    Order of gates, all before any socket: check selection, the ``--authorized``
    flag (E2 CLI half), engagement validation (E1–E7), credential presence
    (E4/E7 run-start half), and — when *seed_bundle* is given — bundle validation and
    planning (candidates are method+URL only, scope-filtered against this engagement, #76).
    Then: baseline capture, seeded probes (in bundle registration order, so active checks'
    ``applies_to`` sees the seeded evidence), active checks in selection
    order, then passive checks over everything captured, evidence committed **at capture time** and findings **per check** —
    a crash or budget exhaustion keeps everything already paid for (§6.1). Active checks reuse matching in-run
    exchanges unless *refresh* is true; each check that does gets a ``probe_reuse`` audit row.
    """
    registry = installed_checks() if registry is None else registry
    selected = select_live_checks(registry, checks)
    active, passive = order_for_live_run(selected)
    selected_ids = tuple(check.check_id for check in selected)

    async def invalid(rule_code: str, error: str) -> TestResult:
        run_id = await store.create_run(
            input_kind='engagement',
            input_ref=str(engagement_path),
            input_sha256='',
            engine_version=engine_version(),
            selected_checks=selected_ids,
        )
        message = f'{rule_code}: {error}'
        await store.set_state(run_id, 'invalid', error=message)
        return TestResult(run_id, 'invalid', selected_ids, error=message, rule_code=rule_code)

    try:
        engagement = await _check_live_gates(
            engagement_path,
            authorized=authorized,
            insecure=insecure,
            urls_file=urls_file,
            recursive=recursive,
            user_agent=user_agent,
            allow_methods=allow_methods,
            max_writes=max_writes,
        )
    except _GateRefused as exc:
        return await invalid(exc.rule_code or 'engagement-invalid', str(exc))

    # #365: a lead-aware check may carry an optional operator-configured canary host.
    # Validated before the run row exists so a refused canary sends nothing and spends no budget.
    canary_base_url: str | None = None
    if any(getattr(check, 'lead_aware', False) for check in active):
        try:
            canary_base_url = _resolve_canary_base_url(engagement)
        except _GateRefused as exc:
            return await invalid(exc.rule_code or 'scope-invalid', str(exc))

    seed_plan: SeedPlan | None = None
    if seed_bundle is not None:
        try:
            loaded_seed = await anyio.to_thread.run_sync(lambda: load_bundle(seed_bundle))
        except ValidationFailed as exc:
            return await invalid(exc.rule_code or 'bundle-invalid', f'seed bundle {seed_bundle}: {exc}')
        seed_plan = plan_seed_probes(loaded_seed, engagement, limit=max_seed)

    run_id = await store.create_run(
        input_kind='engagement',
        input_ref=str(engagement_path),
        input_sha256=_manifest_fingerprint(engagement_path),
        engine_version=engine_version(),
        selected_checks=selected_ids,
        authorized=True,
        scope_snapshot=engagement.scope,
        engagement=engagement,
    )
    await _record_tls_policy(store, run_id, engagement)
    await _record_credential_names(store, run_id, engagement)

    captured: list[Evidence] = []
    findings: list[Finding] = []
    skipped: list[str] = []
    coverage: list[CoverageEntry] = []
    done: set[str] = set()
    budget_exhausted = False

    async def on_capture(evidence: HttpEvidence) -> None:
        # Capture-time commit: one small transaction per exchange (§6.1), so a
        # mid-run crash discards nothing already sent or received.
        await store.add_evidence(run_id, evidence, count_request=True)
        captured.append(evidence)
        await _maybe_register_openapi(store, run_id, captured, evidence)

    # One engagement-wide budget and DNS pin table shared by the primary client and any role
    # handles (#23/#27), so N roles never multiply ``max_requests``/``max_rps``.
    budget = RequestBudget(engagement.scope.max_requests, engagement.scope.max_rps)
    pins: dict[str, str] = {}
    client = ScopedHttpClient(engagement, source=f'capture:{run_id}', on_capture=on_capture, budget=budget, pins=pins)
    role_client_handles: dict[str, RoleHandle] = {}
    if engagement.roles and any(getattr(check, 'role_aware', False) for check in active):
        role_client_handles = role_handles(
            engagement, on_capture=on_capture, source=f'capture:{run_id}', budget=budget, pins=pins
        )

    async def on_evidence(item: Evidence) -> None:
        # Non-HTTP check evidence (e.g. ssrf-lead records, #365) commits immediately like captures.
        await store.add_evidence(run_id, item)
        captured.append(item)

    seeded = 0
    seed_skipped = 0
    stack = ExitStack()
    stack.enter_context(bind_session_secrets(client.credentials.secrets))
    try:
        try:
            await client.request('GET', engagement.target.base_url)
            # #215 initial probe pass: one GET per active URL-list entry (the baseline target
            # itself is skipped), so checks review every imported host:port, not just base_url.
            if engagement.scope.urls:
                probe_outcomes: dict[str, str] = {}
                # Rule 5: a probe pass cut short by the budget ends it cleanly, like active work.
                budget_exhausted = (
                    budget_exhausted
                    or (
                        await probe_url_entries(
                            partial(client.request, 'GET'),
                            entries=engagement.scope.urls,
                            base_url=engagement.target.base_url,
                            outcomes=probe_outcomes,
                        )
                    )[2]
                    > 0
                )
                if probe_outcomes:
                    await store.record_tool_call(
                        run_id, 'initial_probe', {'total': len(probe_outcomes)}, {'outcomes': probe_outcomes}
                    )
            # Seeded bundle-surface probes (#76): right after the baseline so active checks see
            # the seeded evidence. Candidates are pre-filtered with the same scope gate, so a
            # refusal here is a logic bug — counted, never a run failure (the #80 lesson).
            if seed_plan is not None:
                for candidate in seed_plan.candidates:
                    try:
                        await client.request(candidate.method, candidate.url)
                        seeded += 1
                    except BudgetExhausted:
                        # Rule 5: exhaustion ends seeding cleanly, like active work.
                        budget_exhausted = True
                        break
                    except ScopeViolation:
                        seed_skipped += 1
            for check in active:
                if not check.applies_to(captured):
                    skipped.append(check.check_id)
                    done.add(check.check_id)
                    continue
                reused: list[str] = []
                try:
                    replayable = [item for item in captured if is_replayable(item)]  # probes resend what they get
                    if getattr(check, 'role_aware', False):
                        drafts = await check.probe(replayable, client, roles=role_client_handles)
                    elif getattr(check, 'lead_aware', False):
                        drafts = await check.probe(
                            replayable,
                            client,
                            scope=engagement.scope,
                            canary_base_url=canary_base_url,
                            on_evidence=on_evidence,
                        )
                    elif refresh:
                        drafts = await check.probe(replayable, client)
                    else:
                        probe_client = _ReusingProbeClient(
                            client,
                            scope=engagement.scope,
                            captured=tuple(captured),
                            expected_source=f'capture:{run_id}',
                            reused=reused,
                        )
                        drafts = await check.probe(replayable, probe_client)
                except BudgetExhausted:
                    # Rule 5: exhaustion ends active work cleanly, preserving any coverage the check recorded.
                    coverage.extend(await _record_coverage(store, run_id, check, captured))
                    budget_exhausted = True
                    break
                except ScopeViolation as exc:
                    raise CheckFailed(check.check_id, f'probe left the engagement scope: {exc}') from exc
                except PartexError as exc:
                    raise CheckFailed(check.check_id, f'probe failed: {exc}') from exc
                except Exception as exc:
                    raise CheckFailed(check.check_id, f'raised {type(exc).__name__}: {exc}') from exc
                finally:
                    if reused:
                        await store.record_tool_call(
                            run_id,
                            'probe_reuse',
                            {'check_id': check.check_id},
                            {'reused_probes': len(reused), 'reused_evidence_ids': reused},
                        )
                committed = _finalize([check], [drafts], captured)
                await store.commit_findings(run_id, committed)
                findings.extend(committed)
                coverage.extend(await _record_coverage(store, run_id, check, captured))
                done.add(check.check_id)
            # Passive checks run last, over every exchange captured so far (baseline and probe traffic), and need
            # no budget, so they still run after active work was cut short.
            for check in passive:
                if not check.applies_to(captured):
                    skipped.append(check.check_id)
                    done.add(check.check_id)
                    continue
                try:
                    drafts = await anyio.to_thread.run_sync(check.review, list(captured))
                except Exception as exc:
                    raise CheckFailed(check.check_id, f'raised {type(exc).__name__}: {exc}') from exc
                committed = _finalize([check], [drafts], captured)
                await store.commit_findings(run_id, committed)
                findings.extend(committed)
                coverage.extend(await _record_coverage(store, run_id, check, captured))
                done.add(check.check_id)
        except CheckFailed as exc:
            await _record_credential_tally(store, run_id, client)
            await store.set_state(run_id, 'checks_failed', error=str(exc))
            return TestResult(
                run_id,
                'checks_failed',
                selected_ids,
                findings=tuple(findings),
                requests_spent=client.requests_spent,
                authorized=True,
                evidence_count=len(captured),
                error=str(exc),
                rule_code=exc.rule_code,
                failed_check=exc.check_id,
                skipped_checks=tuple(skipped),
                coverage=tuple(coverage),
                seeded_count=seeded,
                seed_plan=seed_plan,
                seed_skipped=seed_skipped,
            )
        skipped.extend(check.check_id for check in selected if check.check_id not in done)
        await _record_credential_tally(store, run_id, client)
        await store.set_state(run_id, 'checks_complete')
        return TestResult(
            run_id,
            'checks_complete',
            selected_ids,
            findings=tuple(findings),
            requests_spent=client.requests_spent,
            authorized=True,
            evidence_count=len(captured),
            skipped_checks=tuple(skipped),
            budget_exhausted=budget_exhausted,
            coverage=tuple(coverage),
            seeded_count=seeded,
            seed_plan=seed_plan,
            seed_skipped=seed_skipped,
        )
    finally:
        stack.close()
        for handle in role_client_handles.values():
            await handle.client.aclose()
        await client.aclose()


CREDENTIAL_NAMES_TOOL = 'credential_names'
"""The audit-log tool name for the credential and role names a run's engagement declared (#337)."""


CREDENTIAL_TALLY_TOOL = 'credential_tally'
"""The audit-log tool name for a run's credentialed-request tally (#372)."""


async def _record_credential_tally(store: RunStore, run_id: str, client: ScopedHttpClient) -> None:
    """Write how many credentialed requests the run sent, and how many the target refused, to the audit log (#372).

    The operator export and the Markdown report read it from there. Names and counts only: never a value.
    A run that sent no credentialed request writes no row, so nothing changes for runs that stay read-only.
    """
    sent, refused = client.credential_tally()
    if not sent:
        return
    await store.record_tool_call(
        run_id, CREDENTIAL_TALLY_TOOL, {'credentialed_requests': sent}, {'refused_by_target': refused}
    )


def _resolve_canary_base_url(engagement: Engagement) -> str | None:
    """Resolve and validate the optional operator canary base URL from ``engagement.callbacks`` (#365).

    Returns ``None`` when no canary is configured (built-in non-dialed payload shapes still run). When
    ``callbacks.base_url`` is configured, the env var must be set and authorized by ``scope.callback_hosts``;
    nothing in target evidence or model output can supply or widen it. Kept outside ``CredentialStore``.
    """
    variable = engagement.callbacks.get('base_url')
    if variable is None:
        return None
    base_url = os.environ.get(variable, '')
    if not base_url:
        raise _GateRefused(f'callback env var {variable!r} is not set', rule_code='credential-missing')
    if not engagement.scope.callback_hosts:
        raise _GateRefused(
            'scope.callback_hosts is empty: no operator canary host is authorized', rule_code='scope-invalid'
        )
    from .checks.ssrf import validate_canary_base_url

    try:
        canonical, _ = validate_canary_base_url(base_url, engagement.scope)
    except ScopeViolation as exc:
        raise _GateRefused(str(exc), rule_code=exc.rule_code or 'scope-invalid') from exc
    return canonical


def _derive_openapi_from_artifact(item: ArtifactEvidence) -> ConfigEvidence | None:
    """Read a content-addressed ``2xx`` artifact within V4 bounds and derive ``ConfigEvidence`` if OpenAPI 3.x."""
    if not (200 <= item.artifact.status_code < 300):
        return None
    if item.artifact.size_bytes <= 0 or item.artifact.size_bytes > MAX_CONTENT_BYTES:
        return None
    raw, _ = read_verified_artifact(item, max_bytes=MAX_CONTENT_BYTES)
    if raw is None:
        return None
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        return None
    return derive_openapi_config_evidence(text, origin_id=item.id, url=item.artifact.url)


async def _maybe_register_openapi(
    store: RunStore,
    run_id: str,
    captured: list[Evidence],
    item: HttpEvidence | ArtifactEvidence,
) -> None:
    """Register a derived ``ConfigEvidence(format='openapi')`` when *item* is a complete ``2xx`` OpenAPI 3.0/3.1 spec."""
    cfg_ev: ConfigEvidence | None = None
    if isinstance(item, HttpEvidence):
        resp = item.http.response
        if (
            200 <= resp.status_code < 300
            and resp.body is not None
            and resp.body_note is None
            and 'openapi' in resp.body
            and 'paths' in resp.body
        ):
            cfg_ev = await anyio.to_thread.run_sync(
                partial(derive_openapi_config_evidence, resp.body, origin_id=item.id, url=item.http.request.url)
            )
    elif 200 <= item.artifact.status_code < 300 and 0 < item.artifact.size_bytes <= MAX_CONTENT_BYTES:
        cfg_ev = await anyio.to_thread.run_sync(_derive_openapi_from_artifact, item)
    if cfg_ev is None:
        return
    if await store.add_evidence(run_id, cfg_ev):
        captured.append(cfg_ev)


# ── Live session (issue #54; PLAN §9 operator-in-the-loop) ─────────────────────


def _probe_key(url: str) -> tuple[str, str, int, str] | str:
    """Normalize a probe URL so ``http://host:80/*`` and ``http://host/`` collapse to one key."""
    parts = urlsplit(url)
    if not parts.scheme or not parts.hostname:
        return url
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        return url
    if port is None:
        port = 443 if scheme == 'https' else 80
    return scheme, parts.hostname.lower(), port, parts.path or '/'


def _classify_probe_error(exc: PartexError) -> tuple[str, str]:
    """Classify a failed startup probe into ``(outcome_code, terminal_label)``."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack and len(chain) < 16:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        chain.append(current)
        if current.__cause__ is not None:
            stack.append(current.__cause__)
        if current.__context__ is not None:
            stack.append(current.__context__)

    combined = ' '.join(str(item).lower() for item in chain)
    if any(isinstance(item, ssl.SSLCertVerificationError) for item in chain) or (
        'certificate_verify_failed' in combined or 'certificate verify failed' in combined
    ):
        return ('tls_verify_failed', 'tls error (cert verify failed — try -k)')
    if any(isinstance(item, ssl.SSLError) for item in chain) or '[ssl:' in combined:
        return ('tls_error', 'tls error (handshake failed)')
    if (
        any(isinstance(item, (httpx2.TimeoutException, TimeoutError)) for item in chain)
        or 'timed out' in combined
        or 'timeout' in combined
    ):
        return ('timeout', 'unreachable (timeout)')
    return ('unreachable', 'unreachable')


async def probe_url_entries(
    request: Callable[[str], Awaitable[object]],
    *,
    entries: Sequence[str],
    base_url: str,
    verbose: bool | None = None,
    outcomes: dict[str, str] | None = None,
) -> tuple[int, int, int]:
    """The #215 initial probe pass: one ``GET`` per active URL-list entry, before checks run.

    Only at startup (``partex test`` / ``partex agent``): an operator-confirmed import is the
    authorization, every probe is a safe method through the same scope gate and budget, and each
    capture commits at capture time — so the passive checks then review banner and error-page
    evidence from *every* imported host:port, not just the baseline target. ``request`` is a bound
    ``GET`` (``LiveSession.request`` or ``ScopedHttpClient.request``); *entries* is the active
    ``scope.urls``; *base_url* is skipped (the baseline capture already probed it), duplicates
    collapse. A dead host (:class:`PartexError` on connect) is counted and probed past, never a
    run failure; budget exhaustion stops the pass cleanly (PLAN §6). Returns
    ``(probed, failed, unprobed)`` and prints one summary line to stderr. With *verbose* (or on a
    TTY, the default) it also prints a live line per probe as it lands — the pass can take
    minutes at the engagement's rate limit, and a blank terminal reads as a hang. When *outcomes*
    is passed, it is populated with ``url -> 'ok' | 'tls_verify_failed' | 'tls_error' | 'timeout' |
    'unreachable' | 'unprobed'`` per probed URL.
    """
    show = sys.stderr.isatty() if verbose is None else verbose
    seen: set[tuple[str, str, int, str] | str] = {_probe_key(base_url)}
    urls: list[str] = []
    for entry in entries:
        url = entry_url(entry)
        key = _probe_key(url)
        if key not in seen:
            seen.add(key)
            urls.append(url)
    if show and urls:
        print(f'partex: probing {len(urls)} URL-list target(s) …', file=sys.stderr)
    probed = failed = tls_failed = 0
    for index, url in enumerate(urls, start=1):
        stopped = False
        try:
            await request(url)
            probed += 1
            outcome = 'ok'
            if outcomes is not None:
                outcomes[url] = 'ok'
        except BudgetExhausted:
            stopped = True
            outcome = 'stopped (request budget)'
            if outcomes is not None:
                for remaining in urls[index - 1 :]:
                    outcomes[remaining] = 'unprobed'
        except PartexError as exc:
            failed += 1
            code, outcome = _classify_probe_error(exc)
            if code in ('tls_verify_failed', 'tls_error'):
                tls_failed += 1
            if outcomes is not None:
                outcomes[url] = code
        if show:
            print(f'  [{index}/{len(urls)}] {url} — {outcome}', file=sys.stderr)
        if stopped:
            break
    unprobed = len(urls) - probed - failed
    if urls:
        tls_note = f' ({tls_failed} TLS — try -k)' if tls_failed else ''
        print(
            f'partex: initial probe of {len(urls) + 1} URL-list target(s): '
            f'{probed} probed, {failed} unreachable, {unprobed} unprobed (request budget){tls_note}',
            file=sys.stderr,
        )
    return probed, failed, unprobed


class LiveSessionRefused(PartexError):
    """A live gate failed before any socket. The run row is recorded ``invalid`` (``run_id``) for audit."""

    def __init__(self, message: str, *, rule_code: str | None, run_id: str) -> None:
        super().__init__(message, rule_code=rule_code)
        self.run_id = run_id


@dataclass(frozen=True, slots=True)
class DiscoveryUpdate:
    """What one automatic discovery pass produced (#185): which checks ran and what is new in the run."""

    checks: tuple[str, ...]
    new_findings: int
    failed: tuple[str, ...] = ()

    def note(self) -> str:
        """One line for the model: what discovery learned, and where to read it."""
        parts = [f'{self.new_findings} new finding(s)']
        if self.failed:
            parts.append(f'failed: {", ".join(self.failed)}')
        return (
            f'Discovery update (partex ran {", ".join(self.checks) or "no checks"} on newly captured sources; '
            f'no traffic sent): {"; ".join(parts)}. Read them with list_coverage and list_findings before guessing paths.'
        )


def _is_discovery_source(item: Evidence) -> bool:
    """Evidence that feeds the discovery checks: a downloaded asset, or a derived OpenAPI spec."""
    if isinstance(item, ArtifactEvidence):
        return True
    return isinstance(item, ConfigEvidence) and item.config.format.lower() == 'openapi'


def _normalize_probe_url(url: str) -> str:
    """Canonicalize scheme, lowercase host, default port, and non-empty path for probe matching."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or '').lower()
    if not scheme or not host:
        return url
    default_port = {'http': 80, 'https': 443}.get(scheme)
    port = parts.port
    bracketed = f'[{host}]' if ':' in host else host
    netloc = bracketed if (port is None or port == default_port) else f'{bracketed}:{port}'
    path = parts.path or '/'
    return urlunsplit((scheme, netloc, path, parts.query, ''))


def _normalize_probe_headers(headers: Headers) -> tuple[tuple[str, str], ...]:
    """Order-insensitive comparison of every wire header, including caller overrides such as ``Host``."""
    return tuple(sorted((name.lower(), value) for name, value in headers))


class _ReusingProbeClient:
    """``TargetClient`` wrapper that reuses matching in-run safe exchanges before sending (#270).

    *captured* must be a snapshot taken before the probe starts: a check that repeats a request on purpose
    (rate-limit, consistency, replay) has to reach the target, not get its own earlier response back.
    A request is sent afresh when its latest match is a 429 or 5xx, when a state-changing request was captured
    after that match, or once this probe has attempted one itself. Reused IDs are appended to *reused* as they
    happen, so the caller still has them if the probe fails partway.
    """

    def __init__(
        self,
        client: ScopedHttpClient,
        *,
        scope: Scope,
        captured: tuple[Evidence, ...],
        expected_source: str,
        reused: list[str],
    ) -> None:
        self._client = client
        self._scope = scope
        self._captured = captured
        self._expected_source = expected_source
        self._reused = reused
        self._wrote = False

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: HeaderInput | None = None,
        body: str | None = None,
    ) -> HttpEvidence:
        verb = method.upper()
        check_url(self._scope, url)
        if verb not in SAFE_METHODS:
            # Set before sending: a write that fails may still have reached the target.
            self._wrote = True
        elif not self._wrote and verb in self._scope.allowed_methods:
            want_url = _normalize_probe_url(url)
            want_headers = _normalize_probe_headers(
                preview_request_headers(self._client, verb, url, headers=headers, body=body)
            )
            want_body = body or ''
            for item in reversed(self._captured):
                if not isinstance(item, HttpEvidence) or item.source != self._expected_source:
                    continue
                req = item.http.request
                req_url = item._wire_url or req.url  # the stored URL may have had a credential redacted
                if req.method.upper() not in SAFE_METHODS:
                    break  # anything older predates a state change
                if (
                    req.method.upper() == verb
                    and _normalize_probe_url(req_url) == want_url
                    and _normalize_probe_headers(req.headers) == want_headers
                    and (req.body or '') == want_body
                ):
                    status = item.http.response.status_code
                    if status == 429 or status >= 500:
                        break  # likely transient, and an older success must not stand in for it
                    self._reused.append(item.id)
                    return item
        return await self._client.request(method, url, headers=headers, body=body)


def _contains_placeholder(url: str, headers: HeaderInput | None = None, body: str | None = None) -> bool:
    """Whether *url*, *headers*, or *body* carries a ``{{cred:...}}`` placeholder (raw or percent-encoded)."""
    header_pairs = list(headers.items()) if isinstance(headers, Mapping) else list(headers or ())
    parts = (
        url,
        unquote(url),
        body or '',
        *(name for name, _ in header_pairs),
        *(value for _, value in header_pairs),
    )
    return any(PLACEHOLDER.search(part) for part in parts)


def _session_scrub_secrets(session: LiveSession) -> tuple[str, ...]:
    """Registered capture and engagement secrets for scrubbing task-handle audit rows."""
    engagement = session.engagement
    env_values = {os.environ.get(var, '') for var in (*engagement.credentials.values(), *engagement.roles.values())}
    client_secrets: tuple[str, ...] = session.client._secrets
    return tuple(value for value in (*client_secrets, *sorted(env_values)) if value)


def _scrub_audit_payload(value: Any, secrets: Sequence[str]) -> Any:
    """Recursively scrub registered secret strings inside a JSON-serializable audit payload."""
    if isinstance(value, str):
        return scrub_secrets(value, secrets)
    if isinstance(value, Mapping):
        return {
            (scrub_secrets(k, secrets) if isinstance(k, str) else k): _scrub_audit_payload(v, secrets)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_scrub_audit_payload(item, secrets) for item in value]
    return value


def _audit_header_names(headers: HeaderInput | None, wire_headers: Headers | None = None) -> list[str]:
    pairs = list(headers.items()) if isinstance(headers, Mapping) else list(headers or ())
    names = [name for name, _ in pairs]
    if (
        wire_headers is not None
        and 'cookie' not in {name.lower() for name in names}
        and get_header(wire_headers, 'Cookie') is not None
    ):
        names.append('Cookie')
    return sorted(set(names))


class SubtaskHandle:
    """Task-scoped ``LiveSession`` handle enforcing two-pool sub-budgets, ``SAFE_METHODS``, and audit provenance (#443).

    Backed by the parent session's single :class:`ScopedHttpClient` and :class:`RequestBudget` so DNS pins,
    ``max_rps`` pacing, live ``/scope`` and ``/budget`` amendments, and single-writer SQLite persistence stay
    shared across concurrent sub-agent tasks.
    """

    def __init__(
        self,
        *,
        session: LiveSession,
        subbudget: SubBudget,
        task_id: str,
        subagent: str,
        pool: BudgetPool,
        safe_only: bool,
    ) -> None:
        self._session = session
        self._subbudget = subbudget
        self.task_id = task_id
        self.subagent = subagent
        self.pool: BudgetPool = pool
        self.safe_only = safe_only

    @property
    def reserve_ratio(self) -> float:
        """Read-only reserve fraction inherited from the session's :class:`RequestBudget` (#483)."""
        return self._subbudget.reserve_ratio

    @property
    def run_id(self) -> str:
        return self._session.run_id

    @property
    def engagement(self) -> Engagement:
        return self._session.engagement

    @property
    def subbudget(self) -> SubBudget:
        return self._subbudget

    @property
    def max_requests(self) -> int:
        return self._subbudget.max_requests

    @property
    def requests_reserved(self) -> int:
        return self._subbudget.requests_reserved

    @property
    def requests_spent(self) -> int:
        return self._subbudget.requests_spent

    @property
    def requests_remaining(self) -> int:
        return self._subbudget.requests_remaining

    @property
    def pool_ceiling(self) -> int | None:
        return self._subbudget.pool_ceiling

    @property
    def pool_remaining(self) -> int | None:
        return self._subbudget.pool_remaining

    async def record_tool_call(
        self,
        tool: str,
        args: Mapping[str, Any] | None = None,
        result: Mapping[str, Any] | None = None,
    ) -> str:
        """Record a secret-scrubbed ``tool_calls`` row stamped with ``subagent`` and ``task_id`` provenance."""
        secrets = _session_scrub_secrets(self._session)
        stamped_args: dict[str, Any] = {
            **dict(args or {}),
            'subagent': self.subagent,
            'task_id': self.task_id,
        }
        return await self._session.store.record_tool_call(
            self.run_id,
            tool,
            _scrub_audit_payload(stamped_args, secrets),
            _scrub_audit_payload(dict(result or {}), secrets),
        )

    async def _record_refusal(
        self,
        refusal: BaseException,
        tool: str,
        args: Mapping[str, Any],
        result: Mapping[str, Any],
    ) -> None:
        """Best-effort audit of a refusal without masking it (#484).

        A storage/audit failure (e.g. ``StoreError`` from a transitioned run or a transient SQLite
        lock) must never replace the original ``ScopeViolation``/``BudgetExhausted``/``PartexError``
        the caller is about to raise, so it is caught and attached as a note on that exception.
        """
        try:
            await self.record_tool_call(tool, args, result)
        except Exception as audit_exc:  # noqa: BLE001 — a refusal audit must never mask the refusal itself
            refusal.add_note(f'also failed to record {tool} refusal audit: {audit_exc!r}')

    def _enforce_safe_only_request(
        self,
        verb: str,
        url: str,
        *,
        headers: HeaderInput | None,
        body: str | None,
        substitute: bool,
        credential_revisions: Mapping[str, object] | None,
    ) -> None:
        if not self.safe_only:
            return
        if verb not in SAFE_METHODS:
            allowed = ', '.join(sorted(SAFE_METHODS))
            raise ScopeViolation(
                f'subtask handle ({self.subagent}/{self.task_id}) is restricted to safe methods ({allowed}); '
                f'refused {verb}',
                rule_code='safe-methods-only',
                kind='method',
            )
        if substitute or credential_revisions is not None or _contains_placeholder(url, headers, body):
            raise PartexError(
                f'subtask handle ({self.subagent}/{self.task_id}) forbids credential substitution and '
                '{{cred:...}} placeholders; nothing was sent',
                rule_code='credential-disallowed',
            )

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: HeaderInput | None = None,
        body: str | None = None,
        substitute: bool = False,
        credential_revisions: Mapping[str, object] | None = None,
        audit: bool = False,
    ) -> HttpEvidence:
        """Send one request bounded by this handle's ``SAFE_METHODS`` rule, slice ``max_requests``, and ``pool``."""
        verb = method.strip().upper()
        audit_args: dict[str, Any] = {
            'method': verb,
            'url': url,
            'header_names': _audit_header_names(headers),
            'pool': self.pool,
        }
        if body is not None:
            audit_args['body_chars'] = len(body)
        try:
            self._enforce_safe_only_request(
                verb,
                url,
                headers=headers,
                body=body,
                substitute=substitute,
                credential_revisions=credential_revisions,
            )
            evidence = await self._session.client.request(
                verb,
                url,
                headers=headers,
                body=body,
                substitute=substitute,
                credential_revisions=credential_revisions,
                subbudget=self._subbudget,
            )
        except ScopeViolation as exc:
            if audit:
                refused = 'method' if exc.rule_code == 'safe-methods-only' else 'scope'
                await self._record_refusal(exc, 'http_request', audit_args, {'refused': refused, 'reason': str(exc)})
            raise
        except BudgetExhausted as exc:
            if audit:
                await self._record_refusal(exc, 'http_request', audit_args, {'refused': 'budget', 'reason': str(exc)})
            raise
        except PartexError as exc:
            if audit:
                refused_key = 'refused' if exc.rule_code == 'credential-disallowed' else 'error'
                val = 'credential' if exc.rule_code == 'credential-disallowed' else str(exc)
                await self._record_refusal(exc, 'http_request', audit_args, {refused_key: val, 'reason': str(exc)})
            raise
        if audit:
            audit_args['header_names'] = _audit_header_names(headers, evidence.http.request.headers)
            await self.record_tool_call(
                'http_request',
                audit_args,
                {'evidence_id': evidence.id, 'status': evidence.http.response.status_code},
            )
        return evidence

    async def download_asset(
        self,
        url: str,
        *,
        headers: HeaderInput | None = None,
        max_bytes: int = DEFAULT_MAX_ASSET_BYTES,
        audit: bool = False,
    ) -> ArtifactEvidence:
        """Stream a scoped GET-only asset bounded by this handle's ``SAFE_METHODS`` rule, slice, and ``pool``."""
        audit_args: dict[str, Any] = {
            'method': 'GET',
            'url': url,
            'header_names': _audit_header_names(headers),
            'pool': self.pool,
        }
        try:
            if self.safe_only and _contains_placeholder(url, headers, None):
                raise PartexError(
                    f'subtask handle ({self.subagent}/{self.task_id}) forbids credential substitution and '
                    '{{cred:...}} placeholders; nothing was sent',
                    rule_code='credential-disallowed',
                )
            evidence = await self._session.client.download_asset(
                url,
                dest_dir=run_artifact_dir(self._session.store.path, self.run_id),
                headers=headers,
                max_bytes=max_bytes,
                subbudget=self._subbudget,
            )
        except ScopeViolation as exc:
            if audit:
                await self._record_refusal(exc, 'download_asset', audit_args, {'refused': 'scope', 'reason': str(exc)})
            raise
        except BudgetExhausted as exc:
            if audit:
                await self._record_refusal(exc, 'download_asset', audit_args, {'refused': 'budget', 'reason': str(exc)})
            raise
        except PartexError as exc:
            if audit:
                refused_key = 'refused' if exc.rule_code == 'credential-disallowed' else 'error'
                val = 'credential' if exc.rule_code == 'credential-disallowed' else str(exc)
                await self._record_refusal(exc, 'download_asset', audit_args, {refused_key: val, 'reason': str(exc)})
            raise
        if audit:
            await self.record_tool_call(
                'download_asset',
                audit_args,
                {
                    'evidence_id': evidence.id,
                    'status': evidence.artifact.status_code,
                    'sha256': evidence.artifact.sha256,
                    'size_bytes': evidence.artifact.size_bytes,
                },
            )
        return evidence


class LiveSession:
    """One open live run that an operator (through an agent) extends with further requests and checks.

    The engine stays the only writer: requests go through the engagement-scoped client and commit their
    evidence at capture time; checks return drafts that the engine validates and commits. The run stays
    ``created`` while the session is open and is finalized when :func:`live_session` exits.
    """

    def __init__(self, *, run_id: str, engagement: Engagement, registry: Mapping[str, Any], store: RunStore) -> None:
        self.run_id = run_id
        self.engagement = engagement
        self.registry = registry
        self.captured: list[Evidence] = []
        self.findings: list[Finding] = []
        self.initial_checks_ran: list[str] = []
        self.initial_checks_skipped: list[str] = []
        self._store = store
        self._discovery_cursor = 0
        # Strict lock hierarchy (#443): ``_discovery_lock`` -> ``_findings_lock``.
        # ``refresh_discovery()`` holds ``_discovery_lock`` and calls ``run_check()``; ``run_check()``
        # acquires only ``_findings_lock`` (after probe/review finishes) and never ``_discovery_lock``.
        self._discovery_lock = anyio.Lock()
        self._findings_lock = anyio.Lock()
        # Serialize scope snapshots from validation through persistence and client update.
        self._scope_amendment_lock = anyio.Lock()
        self.client = ScopedHttpClient(
            engagement,
            source=f'capture:{run_id}',
            on_capture=self._on_capture,
            on_artifact=self._on_artifact,
            on_failed_send=self._on_failed_send,
        )

    async def _on_capture(self, evidence: HttpEvidence) -> None:
        await self._store.add_evidence(self.run_id, evidence, count_request=True)
        self.captured.append(evidence)
        await _maybe_register_openapi(self._store, self.run_id, self.captured, evidence)

    async def _on_artifact(self, evidence: ArtifactEvidence) -> None:
        await self._store.add_evidence(self.run_id, evidence, count_request=True)
        self.captured.append(evidence)
        await _maybe_register_openapi(self._store, self.run_id, self.captured, evidence)

    async def _on_failed_send(self) -> None:
        await self._store.add_requests_spent(self.run_id, 1)

    @property
    def store(self) -> RunStore:
        """The run store this session writes to (for operator-only exports)."""
        return self._store

    @property
    def requests_spent(self) -> int:
        return self.client.requests_spent

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: HeaderInput | None = None,
        body: str | None = None,
        substitute: bool = False,
        credential_revisions: Mapping[str, object] | None = None,
    ) -> HttpEvidence:
        """Send one request through the scope gate (raises ``ScopeViolation`` / ``BudgetExhausted`` / ``PartexError``).

        *substitute* sends ``{{cred:NAME}}`` values (#183); pass it only for a request the operator approved.
        """
        return await self.client.request(
            method, url, headers=headers, body=body, substitute=substitute, credential_revisions=credential_revisions
        )

    async def download_asset(
        self, url: str, *, headers: HeaderInput | None = None, max_bytes: int = DEFAULT_MAX_ASSET_BYTES
    ) -> ArtifactEvidence:
        """Stream a scoped GET-only asset to disk and register its ``ArtifactEvidence``."""
        return await self.client.download_asset(
            url, dest_dir=run_artifact_dir(self._store.path, self.run_id), headers=headers, max_bytes=max_bytes
        )

    def host_tls_unverified(self, host: str) -> bool:
        """Whether this session accepts invalid TLS certificates for *host* (``-k`` / engagement ``tls``, #101)."""
        return tls_unverified(self.engagement.tls, host)

    def subtask_handle(
        self,
        *,
        task_id: str,
        subagent: str,
        max_requests: int,
        pool: BudgetPool = 'subagent',
        safe_only: bool = True,
    ) -> SubtaskHandle:
        """Create a task-scoped handle sharing this session's client over a two-pool sub-budget (#443, #483)."""
        clean_task_id = task_id.strip()
        clean_subagent = subagent.strip()
        if not clean_task_id:
            raise ValueError('task_id must not be empty')
        if not clean_subagent:
            raise ValueError('subagent must not be empty')
        subbudget = self.client.budget.subbudget(
            max_requests=max_requests,
            pool=pool,
            task_id=clean_task_id,
            subagent=clean_subagent,
        )
        return SubtaskHandle(
            session=self,
            subbudget=subbudget,
            task_id=clean_task_id,
            subagent=clean_subagent,
            pool=pool,
            safe_only=safe_only,
        )

    async def extend_scope(self, spec: str, *, confirmed_by: str) -> tuple[Scope, Scope]:
        """Add the host/port(s) in *spec* to this session's scope; returns ``(before, after)``.

        Only an operator-confirmed call may reach this (never a model tool). The scope only grows: paths,
        exclusions and budgets are unchanged, and the result must pass the E3 checks. The amendment is
        audited as a ``scope_amend`` tool call on the run and the run's scope snapshot is updated. The audit
        row records, per added host, whether its TLS certificates will be verified (#101).
        """
        async with self._scope_amendment_lock:
            before = self.engagement.scope
            after = extend_scope(before, spec)
            if after == before:
                return before, after
            added_hosts = [host for host in after.hosts if host not in before.hosts]
            # Persist the snapshot and the audit row together *before* the scope takes effect: if the write fails
            # the effective scope, the stored scope and the audit trail all still show the previous scope.
            try:
                await self._store.amend_scope(
                    self.run_id,
                    after,
                    args={'spec': spec, 'confirmed_by': confirmed_by},
                    result={
                        'hosts_before': before.hosts,
                        'hosts_after': after.hosts,
                        'ports_before': before.ports,
                        'ports_after': after.ports,
                        'tls_verified': {host: not self.host_tls_unverified(host) for host in added_hosts},
                    },
                )
            except Exception as exc:
                raise PartexError(
                    f'could not record the scope change, so the scope is unchanged: {exc}', rule_code='scope-persist'
                ) from exc
            self.client.set_scope(after)
            self.engagement = self.engagement.model_copy(update={'scope': after})
            return before, after

    async def import_urls(
        self, entries: Sequence[str], *, source: str, source_sha256: str | None, confirmed_by: str
    ) -> tuple[Scope, Scope]:
        """Add URL-list *entries* to this session's scope as one atomic amendment; ``(before, after)``.

        Only an operator-confirmed call may reach this (``/scope nmap``; never a model tool).
        The entries are #121 allowlist entries — host and port pinned per entry — so an import
        never widens scope to a host:port pair the scan did not show. Activating or extending a
        list narrows rule 3 for *every* request, so the caller keeps the engagement's
        ``base_url`` covered (:func:`partex.nmap.ensure_base_url_entry`). The amendment is audited
        as one ``scope_amend`` tool call recording the scan *source* and its sha256 (#215); the
        snapshot and the audit row commit together before the scope takes effect (the same
        ordering guarantee as :meth:`extend_scope`).
        """
        async with self._scope_amendment_lock:
            before = self.engagement.scope
            promoted_prefixes = {entry for entry in entries if entry.endswith('/*')}
            merged: list[str] = []
            for existing in before.urls:
                candidate = as_prefix(existing) if as_prefix(existing) in promoted_prefixes else existing
                if candidate not in merged:
                    merged.append(candidate)
            for entry in entries:
                if entry not in merged:
                    merged.append(entry)
            after = apply_urls(before, merged)
            problems = validate_scope(after)
            if problems:
                raise PartexError(f'imported scope is invalid: {"; ".join(problems)}', rule_code='scope-invalid')
            added_hosts = [host for host in after.hosts if host not in before.hosts]
            try:
                await self._store.amend_scope(
                    self.run_id,
                    after,
                    args={
                        'action': 'import',
                        'specs': list(entries),
                        'source': source,
                        'source_sha256': source_sha256,
                        'confirmed_by': confirmed_by,
                    },
                    result={
                        'hosts_before': before.hosts,
                        'hosts_after': after.hosts,
                        'ports_before': before.ports,
                        'ports_after': after.ports,
                        'urls_before': len(before.urls),
                        'urls_after': len(after.urls),
                        'tls_verified': {host: not self.host_tls_unverified(host) for host in added_hosts},
                    },
                )
            except Exception as exc:
                raise PartexError(
                    f'could not record the scope change, so the scope is unchanged: {exc}', rule_code='scope-persist'
                ) from exc
            self.client.set_scope(after)
            self.engagement = self.engagement.model_copy(update={'scope': after})
            return before, after

    async def amend_method_policy(self, scope: Scope, *, confirmed_by: str) -> tuple[Scope, Scope]:
        """Apply an operator-confirmed **method policy** amendment; returns ``(before, after)`` (#306).

        The one live path besides start-up flags that may change ``allowed_methods`` /
        ``max_write_requests`` — in either direction (tightening is safe: the gate only refuses
        more). Only an operator-confirmed call may reach this (``/method confirm``; never a model
        tool). The new scope must differ from the current one *only* in the policy fields and pass
        the E3 checks (:meth:`ScopedHttpClient.set_method_policy` re-validates). The amendment is
        audited as a ``scope_amend`` tool call and the run's scope snapshot is updated — **persisted
        together before the policy takes effect** (the same ordering guarantee as
        :meth:`extend_scope`): if the write fails, the effective scope, the stored snapshot and the
        audit trail all still show the previous policy. Spent write slots are kept, never refunded
        (``writes_remaining = max(0, ceiling - writes_spent)``).
        """
        async with self._scope_amendment_lock:
            before = self.engagement.scope
            after = scope
            check_method_policy(before, after)  # refuse before anything is persisted (#307 review)
            try:
                await self._store.amend_scope(
                    self.run_id,
                    after,
                    args={
                        'action': 'method-policy',
                        'allowed_methods': list(after.allowed_methods),
                        'max_write_requests': after.max_write_requests,
                        'confirmed_by': confirmed_by,
                    },
                    result={
                        'allowed_methods_before': list(before.allowed_methods),
                        'allowed_methods_after': list(after.allowed_methods),
                        'max_write_requests_before': before.max_write_requests,
                        'max_write_requests_after': after.max_write_requests,
                        'writes_spent': self.client.budget.writes_spent,
                    },
                )
            except Exception as exc:
                raise PartexError(
                    f'could not record the scope change, so the scope is unchanged: {exc}', rule_code='scope-persist'
                ) from exc
            self.client.set_method_policy(after)
            self.engagement = self.engagement.model_copy(update={'scope': after})
            return before, after

    async def amend_request_budget(self, max_requests: int, *, confirmed_by: str) -> tuple[Scope, Scope]:
        """Apply an operator-confirmed ``max_requests`` amendment, ``0`` for unlimited; ``(before, after)`` (#319).

        Only an operator-confirmed call may reach this (``/budget confirm``; never a model tool). Same ordering as
        :meth:`amend_method_policy`: E3 is re-checked, then the scope snapshot and ``scope_amend`` audit row persist
        together before the ceiling takes effect. Reserved slots are kept, never refunded.
        """
        async with self._scope_amendment_lock:
            before = self.engagement.scope
            after = before.model_copy(update={'max_requests': max_requests})
            check_request_budget(before, after)  # refuse before anything is persisted
            try:
                await self._store.amend_scope(
                    self.run_id,
                    after,
                    args={'action': 'request-budget', 'max_requests': max_requests, 'confirmed_by': confirmed_by},
                    result={
                        'max_requests_before': before.max_requests,
                        'max_requests_after': max_requests,
                        'requests_spent': self.requests_spent,
                        'requests_reserved': self.client.budget.requests_reserved,
                    },
                )
            except Exception as exc:
                raise PartexError(
                    f'could not record the scope change, so the scope is unchanged: {exc}', rule_code='scope-persist'
                ) from exc
            self.client.set_request_budget(after)
            self.engagement = self.engagement.model_copy(update={'scope': after})
            return before, after

    async def refresh_discovery(self) -> DiscoveryUpdate | None:
        """Run the passive discovery checks when static sources arrived since the last call (#185).

        Returns ``None`` when nothing new could change their output (the common case, and cheap). Otherwise runs
        each registered :data:`DISCOVERY_CHECKS` that applies, committing findings and coverage exactly
        as an explicit ``run_check`` does; re-runs are idempotent (finding IDs and coverage upserts all
        dedupe). A check that fails is reported in the update, not raised, so a bad bundle cannot end the session.
        Sends no traffic.
        """
        async with self._discovery_lock:
            fresh = self.captured[self._discovery_cursor :]
            self._discovery_cursor = len(self.captured)
            if not any(_is_discovery_source(item) for item in fresh):
                return None
            new_findings = 0
            ran: list[str] = []
            failed: list[str] = []
            for check_id in DISCOVERY_CHECKS:
                check = self.registry.get(check_id)
                if check is None or not check.applies_to(self.captured):
                    continue
                try:
                    _, added = await self._run_check_counted(check_id)
                except CheckFailed:
                    failed.append(check_id)
                else:
                    ran.append(check_id)
                    new_findings += added
            return DiscoveryUpdate(
                checks=tuple(ran),
                new_findings=new_findings,
                failed=tuple(failed),
            )

    async def run_check(
        self,
        check_id: str,
        *,
        refresh: bool = False,
        reused_out: list[str] | None = None,
    ) -> list[Finding]:
        """Run one registered check over this session and commit its new findings; returns all of its findings.

        Active checks probe through the session's scoped client, reusing matching in-run exchanges
        unless *refresh* is true, and appending their evidence IDs to *reused_out* (filled even if the check then
        fails); passive checks review every exchange captured so far. Raises
        :class:`CheckSelectionError` for an unknown ID, ``BudgetExhausted`` when the budget runs out,
        and :class:`CheckFailed` when the check raises or returns invalid drafts.
        """
        findings, _ = await self._run_check_counted(check_id, refresh=refresh, reused_out=reused_out)
        return findings

    async def _run_check_counted(
        self,
        check_id: str,
        *,
        refresh: bool = False,
        reused_out: list[str] | None = None,
    ) -> tuple[list[Finding], int]:
        check = self.registry.get(check_id)
        if check is None:
            available = ', '.join(sorted(self.registry)) or '(none installed)'
            raise CheckSelectionError(f'unknown check {check_id!r}; available: {available}', rule_code='unknown-check')
        evidence = list(self.captured)
        try:
            if callable(getattr(check, 'probe', None)):
                replayable = [item for item in evidence if is_replayable(item)]  # probes resend what they get
                if getattr(check, 'lead_aware', False):
                    try:
                        canary_base_url = _resolve_canary_base_url(self.engagement)
                    except _GateRefused as exc:
                        raise CheckFailed(check_id, str(exc)) from exc

                    async def on_evidence(item: Evidence) -> None:
                        await self._store.add_evidence(self.run_id, item)
                        self.captured.append(item)

                    drafts = await check.probe(
                        replayable,
                        self.client,
                        scope=self.engagement.scope,
                        canary_base_url=canary_base_url,
                        on_evidence=on_evidence,
                    )
                elif refresh:
                    drafts = await check.probe(replayable, self.client)
                else:
                    probe_client = _ReusingProbeClient(
                        self.client,
                        scope=self.engagement.scope,
                        captured=tuple(self.captured),
                        expected_source=f'capture:{self.run_id}',
                        reused=[] if reused_out is None else reused_out,
                    )
                    drafts = await check.probe(replayable, probe_client)
            else:
                drafts = await anyio.to_thread.run_sync(check.review, evidence)
        except BudgetExhausted:
            async with self._findings_lock:
                await _record_coverage(self._store, self.run_id, check, list(self.captured))
            raise
        except ScopeViolation as exc:
            raise CheckFailed(check_id, f'probe left the engagement scope: {exc}') from exc
        except Exception as exc:
            raise CheckFailed(check_id, f'raised {type(exc).__name__}: {exc}') from exc
        # Serialize finding deduplication, persistence, in-memory publication, and coverage upserts without
        # holding ``_findings_lock`` across network probes or worker-thread check execution (#443).
        async with self._findings_lock:
            captured_snapshot = list(self.captured)
            findings = _finalize([check], [drafts], captured_snapshot)
            known = {finding.id for finding in self.findings}
            new = [finding for finding in findings if finding.id not in known]
            await self._store.commit_findings(self.run_id, new)
            self.findings.extend(new)
            await _record_coverage(self._store, self.run_id, check, captured_snapshot)
        return findings, len(new)


@asynccontextmanager
async def live_session(
    engagement_path: str | Path,
    store: RunStore,
    *,
    authorized: bool,
    insecure: bool = False,
    urls_file: str | Path | None = None,
    recursive: bool = False,
    user_agent: str | None = None,
    allow_methods: Sequence[str] = (),
    max_writes: int | None = None,
    checks: Sequence[str] = (),
    initial_pass: bool = True,
    registry: Mapping[str, Any] | None = None,
    span_attributes: Mapping[str, Any] | None = None,
) -> AsyncGenerator[LiveSession]:
    """Open a new live run, do the deterministic pass, and yield it for operator-directed work.

    Same gates as :func:`run_test`, before any socket (a refusal records an ``invalid`` run and raises
    :class:`LiveSessionRefused`). Then a baseline capture of ``target.base_url`` and the selected active
    *checks*, as ``partex test`` does, unless *initial_pass* is false. On exit the run becomes
    ``checks_complete``, or ``checks_failed``
    with the error if the block raised; finalizing is shielded from cancellation.
    """
    registry = installed_checks() if registry is None else registry
    selected = select_live_checks(registry, checks) if initial_pass and checks else []
    selected_ids = tuple(check.check_id for check in selected)
    try:
        engagement = await _check_live_gates(
            engagement_path,
            authorized=authorized,
            insecure=insecure,
            urls_file=urls_file,
            recursive=recursive,
            user_agent=user_agent,
            allow_methods=allow_methods,
            max_writes=max_writes,
        )
    except _GateRefused as exc:
        run_id = await store.create_run(
            input_kind='engagement',
            input_ref=str(engagement_path),
            input_sha256='',
            engine_version=engine_version(),
            selected_checks=selected_ids,
        )
        message = f'{exc.rule_code}: {exc}'
        await store.set_state(run_id, 'invalid', error=message)
        raise LiveSessionRefused(message, rule_code=exc.rule_code, run_id=run_id) from exc
    run_id = await store.create_run(
        input_kind='engagement',
        input_ref=str(engagement_path),
        input_sha256=_manifest_fingerprint(engagement_path),
        engine_version=engine_version(),
        selected_checks=selected_ids,
        authorized=True,
        scope_snapshot=engagement.scope,
        engagement=engagement,
    )
    await _record_tls_policy(store, run_id, engagement)
    await _record_credential_names(store, run_id, engagement)
    session = LiveSession(run_id=run_id, engagement=engagement, registry=registry, store=store)
    with (
        bind_session_secrets(session.client.credentials.secrets),
        run_span(run_id, 'agent', **(span_attributes or {})),
    ):  # one trace (#347, #413)
        try:
            if initial_pass:
                await session.request('GET', engagement.target.base_url)
                # #215 initial probe pass: one GET per active URL-list entry, before the checks, so
                # passive review covers every imported host:port and active checks see all of it.
                if engagement.scope.urls:
                    probe_outcomes: dict[str, str] = {}
                    await probe_url_entries(
                        partial(session.request, 'GET'),
                        entries=engagement.scope.urls,
                        base_url=engagement.target.base_url,
                        outcomes=probe_outcomes,
                    )
                    if probe_outcomes:
                        await store.record_tool_call(
                            run_id, 'initial_probe', {'total': len(probe_outcomes)}, {'outcomes': probe_outcomes}
                        )
                active, passive = order_for_live_run(selected)
                for check in (*active, *passive):  # probes first, so passive checks also see their traffic
                    if check.applies_to(session.captured):
                        await session.run_check(check.check_id)
                        session.initial_checks_ran.append(check.check_id)
                    else:
                        session.initial_checks_skipped.append(check.check_id)
                if (
                    discovery := await session.refresh_discovery()
                ) is not None:  # a baseline that is itself a spec or asset feeds discovery right away
                    for check_id in discovery.checks:
                        if check_id not in session.initial_checks_ran:
                            session.initial_checks_ran.append(check_id)
            yield session
        except BaseException as exc:
            with anyio.CancelScope(shield=True):
                await store.set_state(run_id, 'checks_failed', error=f'{type(exc).__name__}: {exc}')
                await session.client.aclose()
            raise
        else:
            with anyio.CancelScope(shield=True):
                await _record_credential_tally(store, run_id, session.client)
                await store.set_state(run_id, 'checks_complete')
                await session.client.aclose()


# ── Operator log confirmation for ssrf-lead (#365) ────────────────────────────


async def _cited_log_evidence_id(store: RunStore, run_id: str, finding: Finding, log_format: str) -> str:
    """The log evidence an existing confirmation cites, or ``''`` when none is recorded."""
    for cited in finding.evidence_ids:
        item = await store.get_evidence(run_id, cited)
        if isinstance(item, ConfigEvidence) and item.config.format == log_format:
            return item.id
    return ''


async def confirm_ssrf_lead(
    store: RunStore,
    token: str,
    evidence_input: str,
    *,
    run_id: str | None = None,
) -> Any:
    """Promote a recorded ``ssrf-lead`` probe to a finding using operator-supplied log evidence (#365).

    Lives in the engine layer so ``checks/`` stays storage-free. *token* must match a
    ``ConfigEvidence(format='ssrf-lead')`` record already stored in the run, and the log text must contain
    that token. The log text is stored as ``ConfigEvidence(format='ssrf-log')`` and cited by the finding.
    Confirming an already-confirmed lead again is idempotent and stores nothing new.
    """
    from .checks.ssrf import (
        CHECK_ID,
        CONFIRMED_SSRF_TITLE,
        LOG_FORMAT,
        ConfirmSsrfResult,
        build_confirmed_ssrf_coverage,
        build_confirmed_ssrf_finding,
        parse_lead_record,
        read_operator_log_evidence,
    )

    clean_token = token.strip()
    if not clean_token:
        raise ValidationFailed('token must not be empty', rule_code='ssrf-token-invalid')
    log_text, source_label = read_operator_log_evidence(evidence_input)

    search_runs = [run_id] if run_id is not None else [run.id for run in await store.list_runs()]
    matches: list[tuple[str, ConfigEvidence, dict[str, Any]]] = []
    for candidate_run_id in search_runs:
        for item in await store.evidence(candidate_run_id):
            if not isinstance(item, ConfigEvidence):
                continue
            lead = parse_lead_record(item)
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

    existing = next(
        (
            f
            for f in await store.findings(matched_run_id)
            if f.check_id == CHECK_ID and f.subject == subject and f.title == CONFIRMED_SSRF_TITLE
        ),
        None,
    )
    if existing is not None:
        # Already confirmed: the log line the finding cites stays its evidence; a second line is not stored.
        return ConfirmSsrfResult(
            run_id=matched_run_id,
            token=clean_token,
            finding=existing,
            log_evidence_id=await _cited_log_evidence_id(store, matched_run_id, existing, LOG_FORMAT),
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

    cited = list(dict.fromkeys([outer_ev_id, lead_ev.id, log_ev.id, *source_ids]))
    fid = finding_id(CHECK_ID, subject, CONFIRMED_SSRF_TITLE, cited)
    finding = build_confirmed_ssrf_finding(
        finding_id=fid,
        lead=lead,
        token=clean_token,
        log_evidence_id=log_ev.id,
        cited_evidence_ids=cited,
    )
    coverage = build_confirmed_ssrf_coverage(
        lead=lead,
        token=clean_token,
        outer_evidence_id=outer_ev_id,
        lead_evidence_id=lead_ev.id,
        log_evidence_id=log_ev.id,
    )
    await store.record_ssrf_confirmation(matched_run_id, log_evidence=log_ev, finding=finding, coverage=coverage)
    return ConfirmSsrfResult(
        run_id=matched_run_id,
        token=clean_token,
        finding=finding,
        log_evidence_id=log_ev.id,
        lead_evidence_id=lead_ev.id,
        outer_evidence_id=outer_ev_id,
        already_confirmed=False,
    )
