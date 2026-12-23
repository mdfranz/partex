"""Verification runner — PLAN §8 ``verify``, §13.4; issue #22.

Replays a finding's ``verify_recipe`` against the live target and records the
verdict::

    load run + finding + cited evidence ─▶ build recipe ─▶ replay through the
                                           scope gate   scoped client   │
                                                                        ▼
              confirmed ←── check.verify_match_all ── responses received ─┤
              not_reproduced ←────────────── no match ────────────────┤
              inconclusive ←─── transport error / budget spent ─────────┘

Verdict rules (``skills/version-disclosure/reference/verification-criteria.md``
§3, generalized): *confirmed* when the check's matcher says the replayed
responses still exhibit the finding's class — every captured replay is handed
to the matcher (#176), so a role-pair finding confirms only when enough of its
replays still cross; *not_reproduced* when responses arrived and they do not;
*inconclusive* when no usable response arrived
(unreachable, rate-limited, budget exhausted) — recorded, but the finding keeps
its current status.  Verification never deletes a finding: both transitions
retain the original evidence and the replay evidence.
"""

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import anyio

from .credentials import PLACEHOLDER
from .engagement import load_engagement
from .engine import installed_checks
from .errors import BudgetExhausted, PartexError, ScopeViolation, ValidationFailed
from .ids import evidence_id, verification_id
from .models import (
    CallbackEvent,
    CallbackEvidence,
    Engagement,
    Evidence,
    Finding,
    HttpEvidence,
    Scope,
    Verification,
    check_user_agent,
    get_header,
)
from .storage import RunStore
from .target import CallbackSpy, ScopedHttpClient


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """Outcome of one verification replay."""

    run_id: str
    finding_id: str
    verification_id: str
    verdict: Literal['confirmed', 'not_reproduced', 'inconclusive']
    finding_status: str
    """The finding's status after the verdict (``inconclusive`` leaves it unchanged)."""
    requests_spent: int = 0
    replay_evidence_ids: tuple[str, ...] = ()
    detail: str = ''
    counterevidence: str = ''


def _engagement_from_snapshot(
    scope: Scope, origin: str, *, tls_unverified: bool = False, user_agent: str | None = None
) -> Engagement:
    """Rebuild a minimal engagement from the run's stored scope snapshot.

    Verification replays inside the scope the run was *authorized for*, even if
    the engagement file on disk has since changed (PLAN §12: verify re-tests
    the target under the recorded authorization).
    """
    return Engagement.model_validate(
        {
            'schema_version': 1,
            'target': {'name': 'verify-replay', 'base_url': origin},
            'scope': scope.model_dump(),
            # A replay reuses how the original exchange was made: certificates unverified only if they were.
            'tls': {
                'verify': not tls_unverified,
                'insecure_hosts': [urlsplit(origin).hostname] if tls_unverified else [],
            },
            # ...and presents as the original request did, so the replay differs only in time (#135).
            'http': {'user_agent': user_agent},
            'authorization': {
                'attestation': 'scope snapshot recorded by the run under verification',
                'operator': 'partex verify',
            },
        }
    )


def _replayable_user_agent(evidence: HttpEvidence) -> str | None:
    """The User-Agent the original request carried, if it is one partex can send again (else the default)."""
    value = get_header(evidence.http.request.headers, 'user-agent')
    if value is None:
        return None
    try:
        return check_user_agent(value)
    except ValueError:
        return None


def _origin_of(evidence: HttpEvidence) -> str:
    parts = urlsplit(evidence.http.request.url)
    return urlunsplit((parts.scheme, parts.netloc, '', '', ''))


def _absolute_replay_url(path: str, origin: str) -> str:
    """Recipe paths may be absolute URLs (the norm) or origin-relative paths."""
    scheme: str = urlsplit(path).scheme
    if scheme in ('http', 'https'):
        return path
    suffix = path if path.startswith('/') else f'/{path}'
    return f'{origin}{suffix}'


async def run_verification(
    run_id: str,
    finding_id: str,
    store: RunStore,
    *,
    authorized: bool,
    registry: Mapping[str, Any] | None = None,
    user_agent: str | None = None,
    callback_base_url: str | None = None,
) -> VerifyResult:
    """Replay the finding's recipe and record the verdict.

    Requires ``--authorized`` (E2, every live command); the recipe executes
    only inside the run's stored scope snapshot and its engagement budgets.
    """
    if not authorized:
        raise ValidationFailed('--authorized is required for every live command', rule_code='unauthorized')
    if user_agent is not None:
        try:
            check_user_agent(user_agent)
        except ValueError as exc:
            raise ValidationFailed(f'--user-agent: {exc}', rule_code='http-invalid') from exc

    run = await store.get_run(run_id)
    if run.input_kind != 'engagement' or run.scope_snapshot is None:
        raise PartexError(
            f'run {run_id!r} is not a live run; verification replays against the target it recorded',
            rule_code='verify-not-live',
        )
    finding = await store.get_finding(run_id, finding_id)
    if finding is None:
        raise PartexError(f'finding {finding_id!r} not found in run {run_id!r}', rule_code='finding-not-found')
    original_evidence = [item for item in (await _load_cited(store, run_id, finding)) if isinstance(item, HttpEvidence)]
    if not original_evidence:
        raise PartexError(f'finding {finding_id!r} cites no http evidence to replay', rule_code='verify-no-evidence')
    original = original_evidence[0]

    checks = installed_checks() if registry is None else registry
    check = checks.get(finding.check_id)
    if check is None:
        raise PartexError(f'check {finding.check_id!r} is not registered', rule_code='unknown-check')
    # #365: a callback-evidenced finding is re-verified with a fresh token and a fresh observation window; an
    # HTTP-only recipe can never observe the proof, so this path runs instead of the recipe replay. The callback
    # destination comes from the same trusted source the run used: the engagement manifest names the env var,
    # and the environment supplies the value. Never target evidence or a model.
    verify_callback = getattr(check, 'verify_callback', None)
    if verify_callback is not None and callable(verify_callback):
        if callback_base_url is None and run.input_kind == 'engagement':
            try:
                manifest = await anyio.to_thread.run_sync(load_engagement, run.input_ref)
            except ValidationFailed:
                manifest = None
            if manifest is not None and (variable := manifest.callbacks.get('base_url')) is not None:
                callback_base_url = os.environ.get(variable, '')
        return await _run_callback_verification(
            verify_callback,
            finding,
            original_evidence,
            run,
            store,
            run_id,
            _engagement_from_snapshot(
                run.scope_snapshot,
                _origin_of(original),
                tls_unverified=not original.tls_verified,
                user_agent=user_agent or _replayable_user_agent(original),
            ),
            callback_base_url=callback_base_url,
        )

    recipe = check.verify_recipe(finding, original_evidence)
    if recipe is None:
        raise PartexError(
            f'check {finding.check_id!r} provides no replay recipe for this finding (reported-only)',
            rule_code='verify-no-recipe',
        )

    engagement = _engagement_from_snapshot(
        run.scope_snapshot,
        _origin_of(original),
        tls_unverified=not original.tls_verified,
        user_agent=user_agent or _replayable_user_agent(original),
    )
    replays: list[Evidence] = []
    replays: list[Evidence] = []

    async def on_capture(evidence: HttpEvidence) -> None:
        # Capture-time commit (§6.1): the replay is paid for even if the rest fails.
        await store.add_evidence(run_id, evidence, count_request=True)
        replays.append(evidence)

    client = ScopedHttpClient(engagement, source=f'capture:{run_id}:verify', on_capture=on_capture)
    try:
        try:
            for request in recipe.requests:
                if any(PLACEHOLDER.search(part) for part in (request.path, request.body or '')):
                    raise PartexError('the recipe needs a credential, which verify does not substitute')
                absolute = _absolute_replay_url(request.path, _origin_of(original))
                await client.request(request.method, absolute, headers=list(request.headers), body=request.body)
        except BudgetExhausted as exc:
            return await _record(
                store,
                run_id,
                finding,
                replays,
                verdict='inconclusive',
                replayable=False,
                detail=f'replay exhausted the engagement budget: {exc}',
                counterevidence='budget exhaustion is a local limit, not evidence about the target',
                requests_spent=client.requests_spent,
                transition=False,
            )
        except ScopeViolation as exc:
            raise PartexError(
                f'replay left the run scope (recipe or target drift): {exc}', rule_code='verify-scope'
            ) from exc
        except PartexError as exc:
            return await _record(
                store,
                run_id,
                finding,
                replays,
                verdict='inconclusive',
                replayable=False,
                detail=f'replay did not complete: {exc}',
                counterevidence='no response was captured; unreachability is not evidence of a fix',
                requests_spent=client.requests_spent,
                transition=False,
            )
    finally:
        await client.aclose()

    replay_exchanges = [item for item in replays if isinstance(item, HttpEvidence)]
    if not replay_exchanges:
        return await _record(
            store,
            run_id,
            finding,
            replays,
            verdict='inconclusive',
            replayable=False,
            detail='replay captured no http exchange',
            counterevidence='no response was captured; unreachability is not evidence of a fix',
            requests_spent=client.requests_spent,
            transition=False,
        )
    # #176: every captured replay goes to the matcher. Checks that predate the
    # multi-replay seam keep their single-replay semantics via the first replay.
    match_all = getattr(check, 'verify_match_all', None)
    matched = (
        bool(match_all(finding, original, replay_exchanges))
        if match_all is not None
        else bool(check.verify_match(finding, original, replay_exchanges[0]))
    )
    status = replay_exchanges[0].http.response.status_code
    if matched:
        return await _record(
            store,
            run_id,
            finding,
            replays,
            verdict='confirmed',
            replayable=True,
            detail=f'replay still exhibits the finding ({finding.subject}); response status {status}',
            counterevidence=f'the replay reached the target (HTTP {status}); scope, budget, and '
            'reachability preconditions all held',
            requests_spent=client.requests_spent,
            transition=True,
        )
    return await _record(
        store,
        run_id,
        finding,
        replays,
        verdict='not_reproduced',
        replayable=True,
        detail=f'replay no longer exhibits the finding ({finding.subject}); response status {status}',
        counterevidence=f'a clean response arrived (HTTP {status}), so absence is evidence of '
        'absence, not unreachability',
        requests_spent=client.requests_spent,
        transition=True,
    )


async def _run_callback_verification(
    verify_callback: Any,
    finding: Finding,
    original_evidence: Sequence[Evidence],
    run: Any,
    store: RunStore,
    run_id: str,
    engagement: Engagement,
    *,
    callback_base_url: str | None,
) -> VerifyResult:
    """Fresh-token callback replay (#365): the observer and the outer request are both re-run.

    The observer binds only on a loopback address the run's ``scope_snapshot.callback_hosts`` authorizes.
    Every original event is excluded by construction: the fresh token differs, so only a new inbound request
    can match. A working observer with no new callback is ``not_reproduced``; observer failure is
    ``inconclusive``.
    """
    callback_hosts = list(run.scope_snapshot.callback_hosts) if run.scope_snapshot is not None else []
    try:
        observer = CallbackSpy(callback_base_url or '', callback_hosts)
    except ScopeViolation as exc:
        return await _record(
            store,
            run_id,
            finding,
            [],
            verdict='inconclusive',
            replayable=False,
            detail=f'callback observer is not configured for verification: {exc}',
            counterevidence='no observer was available; this is not evidence about the target',
            requests_spent=0,
            transition=False,
        )
    try:
        observer.start()
    except OSError as exc:
        return await _record(
            store,
            run_id,
            finding,
            [],
            verdict='inconclusive',
            replayable=False,
            detail=f'callback observer could not start: {exc}',
            counterevidence='no observer was available; this is not evidence about the target',
            requests_spent=0,
            transition=False,
        )
    replays: list[Evidence] = []

    async def on_capture(evidence: HttpEvidence) -> None:
        await store.add_evidence(run_id, evidence, count_request=True)
        replays.append(evidence)

    async def on_callback(event: CallbackEvent) -> CallbackEvidence:
        evidence = CallbackEvidence(id='', source=f'callback:{run_id}:verify', callback=event)
        evidence = evidence.model_copy(update={'id': evidence_id(evidence)})
        await store.add_evidence(run_id, evidence)
        replays.append(evidence)
        return evidence

    client = ScopedHttpClient(engagement, source=f'capture:{run_id}:verify', on_capture=on_capture)
    try:
        verdict = await verify_callback(finding, original_evidence, client, observer, engagement.scope, on_callback)
    finally:
        await client.aclose()
        observer.aclose()
    if verdict == 'confirmed':
        return await _record(
            store,
            run_id,
            finding,
            replays,
            verdict='confirmed',
            replayable=True,
            detail=f'fresh-token callback re-observed for {finding.subject}',
            counterevidence='a new callback for a fresh token arrived inside a new observation window',
            requests_spent=client.requests_spent,
            transition=True,
        )
    if verdict == 'not_reproduced':
        return await _record(
            store,
            run_id,
            finding,
            replays,
            verdict='not_reproduced',
            replayable=True,
            detail=f'no callback for a fresh token within the window for {finding.subject}',
            counterevidence='the observer was healthy and the outer request completed; absence is evidence of a fix',
            requests_spent=client.requests_spent,
            transition=True,
        )
    return await _record(
        store,
        run_id,
        finding,
        replays,
        verdict='inconclusive',
        replayable=False,
        detail=f'fresh-token verification was inconclusive for {finding.subject}',
        counterevidence='observer, transport, or budget failure is not evidence about the target',
        requests_spent=client.requests_spent,
        transition=False,
    )


async def _load_cited(store: RunStore, run_id: str, finding: Finding) -> list[Evidence]:
    evidence: list[Evidence] = []
    for cited_id in finding.evidence_ids:
        item = await store.get_evidence(run_id, cited_id)
        if item is not None:
            evidence.append(item)
    return evidence


async def _record(
    store: RunStore,
    run_id: str,
    finding: Finding,
    replays: Sequence[Evidence],
    *,
    verdict: Literal['confirmed', 'not_reproduced', 'inconclusive'],
    replayable: bool,
    detail: str,
    counterevidence: str,
    requests_spent: int,
    transition: bool,
) -> VerifyResult:
    """Commit the ``vf_`` record (with replay evidence) and the status transition."""
    request_ids = [item.id for item in replays]
    verification = Verification(
        id=verification_id(finding.id, request_ids),
        finding_id=finding.id,
        check_id=finding.check_id,
        requests=request_ids,
        verdict=verdict,
        replayable=replayable,
        detail=detail,
        counterevidence=counterevidence,
    )
    await store.record_verification(run_id, verification, evidence=replays, transition=transition)
    updated = await store.get_finding(run_id, finding.id)
    return VerifyResult(
        run_id=run_id,
        finding_id=finding.id,
        verification_id=verification.id,
        verdict=verdict,
        finding_status=updated.status if updated is not None else finding.status,
        requests_spent=requests_spent,
        replay_evidence_ids=tuple(request_ids),
        detail=detail,
        counterevidence=counterevidence,
    )
