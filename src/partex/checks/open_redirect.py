"""Response-only open-redirect confirmation (#366).

Consumes the #196 safe-GET ``open-redirect`` candidates and replaces exactly one selected query value
with an independently authorized operator destination. Confirmation requires an absolute or
scheme-relative cross-origin ``Location`` that exactly matches that destination after normalization.
Neither probing nor verification follows ``Location`` or fetches the destination.
"""

from collections.abc import Sequence
from urllib.parse import urlsplit, urlunsplit

from ..errors import BudgetExhausted, PartexError, ScopeViolation
from ..models import (
    ConfigEvidence,
    CoverageEntry,
    Evidence,
    Finding,
    FindingDraft,
    HttpEvidence,
    Scope,
    VerificationRecipe,
    VerificationRequest,
    get_header,
)
from ..scope import check_url, parse_scoped_url
from . import TargetClient
from .common import canonical_url_shape, check_safe_candidate_invariants
from .ssrf import (
    EvidenceCommit,
    SkippedUrlFetchLead,
    UrlFetchCandidate,
    plan_ssrf_candidates,
    replace_query_parameter,
    validate_canary_base_url,
)

CHECK_ID = 'open-redirect'
CHECK_VERSION = '1.0'
CHECK_TITLE = 'Response-Only Open Redirect'
CHECK_DESCRIPTION = (
    'Confirm safe-GET open redirects from exact cross-origin Location responses to an independently '
    'authorized operator destination, without following the destination.'
)
_MAX_PROBES_PER_CHECK = 10
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
"""Navigational redirects only: 300, 304, and other 3xx statuses do not establish navigation."""


def _origin(url: str) -> tuple[str, str, int]:
    view = parse_scoped_url(url)
    return view.scheme, view.host, view.port


def _normalize_absolute(url: str) -> str:
    """Canonical absolute HTTP(S) URL for destination/Location comparison, retaining query and fragment."""
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise ScopeViolation('redirect destination must not contain userinfo', rule_code='scope-invalid')
    return canonical_url_shape(url)


def _normalized_location(item: HttpEvidence) -> str | None:
    """Absolute normalized ``Location`` for an absolute/scheme-relative value, else ``None``."""
    raw = get_header(item.http.response.headers, 'location')
    if raw is None or raw != raw.strip() or any(ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        return None
    try:
        parts = urlsplit(raw)
        if parts.scheme:
            if parts.scheme.lower() not in {'http', 'https'} or not parts.netloc:
                return None
            absolute = raw
        else:
            if not raw.startswith('//'):
                return None
            absolute = f'{urlsplit(item.http.request.url).scheme}:{raw}'
        return _normalize_absolute(absolute)
    except ScopeViolation, ValueError:
        return None


def _surface(candidate: UrlFetchCandidate | SkippedUrlFetchLead) -> str:
    """Operation label without unrelated query values, which are not needed in findings or coverage."""
    parts = urlsplit(candidate.url)
    base = urlunsplit((parts.scheme, parts.netloc, parts.path or '/', '', ''))
    return f'{candidate.method} {base} ({candidate.parameter})'


def _coverage(surface: str, evidence_ids: Sequence[str], reason: str, *, reported: bool = False) -> CoverageEntry:
    return CoverageEntry(
        surface=surface,
        risk_area=CHECK_ID,
        outcome='reported' if reported else 'needs_follow_up',
        source='check_observed',
        evidence_ids=list(evidence_ids),
        reason=reason,
    )


def _prepare_probe(candidate: UrlFetchCandidate, scope: Scope, destination: str) -> str:
    """Authorize one outer request shape. Destination authorization was completed by the caller."""
    if candidate.lead_kind != 'open-redirect':
        raise ScopeViolation('candidate is not an open-redirect lead', rule_code='scope-invalid')
    check_safe_candidate_invariants(candidate)
    check_url(scope, candidate.url)
    try:
        probe_url = replace_query_parameter(candidate.url, candidate.parameter, destination)
    except ValueError as exc:
        raise ScopeViolation(f'candidate URL has an invalid query: {exc}', rule_code='scope-invalid') from exc
    check_url(scope, probe_url)
    return probe_url


class OpenRedirectCheck:
    """Explicitly selected safe-method check; the engine supplies destination and scope context."""

    check_id = CHECK_ID
    version = CHECK_VERSION
    title = CHECK_TITLE
    description = CHECK_DESCRIPTION
    lead_aware = True

    def __init__(self, *, max_probes: int = _MAX_PROBES_PER_CHECK) -> None:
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
    ) -> list[FindingDraft]:
        """Probe safe open-redirect candidates; no destination request is ever made."""
        del on_evidence  # response-only check: engine context is accepted but no auxiliary evidence is needed
        if scope is None:
            raise PartexError(
                'open-redirect requires scope context from the engine; nothing was sent',
                rule_code='open-redirect-context-missing',
            )
        self._pending = []
        plan = plan_ssrf_candidates(evidence, scope)
        for skip in plan.skipped:
            if skip.lead_kind == 'open-redirect':
                self._pending.append(
                    _coverage(_surface(skip), [skip.evidence_id], f'{skip.reason}: {skip.detail or skip.parameter}')
                )
        candidates = [candidate for candidate in plan.candidates if candidate.lead_kind == 'open-redirect']
        if not candidates:
            return []

        try:
            if canary_base_url is None:
                raise ScopeViolation(
                    'no redirect destination configured; set engagement.callbacks.base_url and scope.callback_hosts',
                    rule_code='scope-invalid',
                )
            canonical, _ = validate_canary_base_url(canary_base_url, scope)
            destination = _normalize_absolute(canonical)
        except ScopeViolation as exc:
            for candidate in candidates:
                self._pending.append(
                    _coverage(_surface(candidate), list(candidate.evidence_ids), f'destination-refused: {exc}')
                )
            return []

        drafts: list[FindingDraft] = []
        for index, candidate in enumerate(candidates):
            surface = _surface(candidate)
            if index >= self._max_probes:
                for leftover in candidates[index:]:
                    self._pending.append(
                        _coverage(_surface(leftover), list(leftover.evidence_ids), 'probe-limit-reached')
                    )
                break
            try:
                if _origin(candidate.url) == _origin(destination):
                    raise ScopeViolation('redirect destination is not cross-origin from the candidate')
                probe_url = _prepare_probe(candidate, scope, destination)
            except ScopeViolation as exc:
                self._pending.append(_coverage(surface, list(candidate.evidence_ids), f'refused: {exc}'))
                continue
            try:
                outer = await client.request('GET', probe_url)
            except BudgetExhausted:
                self._pending.append(_coverage(surface, list(candidate.evidence_ids), 'budget exhausted: not sent'))
                for leftover in candidates[index + 1 :]:
                    self._pending.append(
                        _coverage(_surface(leftover), list(leftover.evidence_ids), 'budget exhausted: not sent')
                    )
                raise
            except PartexError as exc:
                self._pending.append(
                    _coverage(surface, list(candidate.evidence_ids), f'transport/scope uncertainty: {exc}')
                )
                continue

            location = _normalized_location(outer)
            if (
                location == destination
                and outer.http.response.status_code in _REDIRECT_STATUSES
                and _origin(location) != _origin(outer.http.request.url)
            ):
                evidence_ids = [outer.id, *candidate.evidence_ids]
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity='medium',
                        subject=surface,
                        title='Open redirect to the configured cross-origin destination',
                        description=(
                            f'{surface} returns HTTP {outer.http.response.status_code} with an absolute or '
                            'scheme-relative Location that exactly matches the independently authorized '
                            'cross-origin destination after normalization. The destination was not fetched; '
                            'this confirms response-backed redirect behavior (CWE-601), not SSRF.'
                        ),
                        evidence_ids=evidence_ids,
                        remediation=(
                            'Validate redirect targets against an allowlist of intended application routes or '
                            'origins. Prefer relative application paths and reject external destinations.'
                        ),
                    )
                )
                self._pending.append(
                    _coverage(
                        surface, evidence_ids, 'cross-origin Location matched the authorized destination', reported=True
                    )
                )
            else:
                evidence_ids = [outer.id, *candidate.evidence_ids]
                if (
                    outer.http.response.status_code in _REDIRECT_STATUSES
                    and location is not None
                    and location != destination
                    and _origin(location) != _origin(outer.http.request.url)
                ):
                    reason = (
                        f'cross-origin Location host {_origin(location)[1]} did not match the configured destination'
                    )
                else:
                    reason = 'missing, relative, malformed, non-matching, or non-redirect response; no open redirect confirmed'
                self._pending.append(_coverage(surface, evidence_ids, reason))
        return drafts

    def coverage(self, evidence: Sequence[Evidence]) -> list[CoverageEntry]:
        return list(self._pending)

    def verify_recipe(self, finding: Finding, evidence: Sequence[Evidence]) -> VerificationRecipe | None:
        """Replay only the outer GET; the configured destination is never resolved or fetched."""
        captured = [item for item in evidence if isinstance(item, HttpEvidence)]
        if not captured:
            return None
        original = captured[0]
        return VerificationRecipe(
            description=f'Replay {original.http.request.method} {original.http.request.url} without following Location.',
            requests=[VerificationRequest(method=original.http.request.method, path=original.http.request.url)],
        )

    def verify_match_all(self, finding: Finding, original: HttpEvidence, replays: Sequence[HttpEvidence]) -> bool:
        return any(self.verify_match(finding, original, replay) for replay in replays)

    def verify_match(self, finding: Finding, original: HttpEvidence, replay: HttpEvidence) -> bool:
        """Match status class and normalized Location behavior; destination fetches are irrelevant."""
        original_location = _normalized_location(original)
        replay_location = _normalized_location(replay)
        return (
            original_location is not None
            and replay_location == original_location
            and original.http.response.status_code in _REDIRECT_STATUSES
            and replay.http.response.status_code in _REDIRECT_STATUSES
            and _origin(original_location) != _origin(original.http.request.url)
            and _origin(replay_location) != _origin(replay.http.request.url)
        )


open_redirect_check = OpenRedirectCheck()
