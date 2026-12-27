"""Hermetic concurrency, lock-order, and two-pool sub-budget tests (#443)."""

import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import anyio
import pytest
from factories import write_engagement
from plugins.target_app import FixtureApp

from partex.agent_adapter.approval import Decision, WriteAction, WriteGate
from partex.engine import live_session
from partex.errors import BudgetExhausted, PartexError, ScopeViolation
from partex.models import CoverageEntry, Evidence, FindingDraft, HttpEvidence
from partex.storage import RunStore, StoreError
from partex.target import RequestBudget, subagent_pool_ceiling


def _write_engagement(
    tmp_path: Path,
    server: FixtureApp,
    *,
    name: str = 'engagement',
    credentials: dict[str, str] | None = None,
    **scope_overrides: object,
) -> Path:
    return write_engagement(
        tmp_path,
        dir_name=name,
        name='fixture-target',
        base_url=server.base_url,
        port=server.port,
        max_requests=20,
        scope=scope_overrides or None,
        credentials=credentials,
        suggested_checks=['version-disclosure'],
        attestation='hermetic loopback test target',
    )


class _OverlappingPassiveCheck:
    """Passive check emitting a deterministic finding + coverage row over the first captured item."""

    def __init__(self, check_id: str, *, delay_s: float = 0.01) -> None:
        self.check_id = check_id
        self.version = '1.0.0'
        self._delay_s = delay_s

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        return bool(evidence)

    def review(self, evidence: Sequence[Evidence]) -> list[FindingDraft]:
        time.sleep(self._delay_s)
        first = evidence[0]
        return [
            FindingDraft(
                check_id=self.check_id,
                check_version=self.version,
                severity='low',
                subject='asset:bundle.js',
                title='Synthetic discovery finding',
                description='Deterministic test finding for concurrent commit deduplication.',
                evidence_ids=[first.id],
                remediation='None (synthetic test check).',
            )
        ]

    def coverage(self, evidence: Sequence[Evidence]) -> list[CoverageEntry]:
        first = evidence[0]
        return [
            CoverageEntry(
                surface='GET /',
                risk_area=self.check_id,
                outcome='reported',
                source='check_observed',
                evidence_ids=[first.id],
                reason='',
            )
        ]


class _HungryActiveCheck:
    """Active check that hits BudgetExhausted and still records check_observed coverage."""

    check_id = 'hungry-active'
    version = '1.0.0'

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        return bool(evidence)

    async def probe(self, evidence: Sequence[Evidence], client: Any) -> list[FindingDraft]:
        first = evidence[0]
        assert isinstance(first, HttpEvidence)
        base = first.http.request.url.rstrip('/')
        for idx in range(10):
            await client.request('GET', f'{base}/api/item-{idx}')
        return []

    def coverage(self, evidence: Sequence[Evidence]) -> list[CoverageEntry]:
        return [
            CoverageEntry(
                surface='GET /api',
                risk_area=self.check_id,
                outcome='needs_follow_up',
                source='check_observed',
                evidence_ids=[],
                reason='budget exhausted mid-probe',
            )
        ]


async def test_run_check_never_acquires_discovery_lock_and_does_not_hold_findings_lock_across_execution(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    """Strict lock hierarchy (#443): ``_discovery_lock`` -> ``_findings_lock``.

    ``run_check()`` must complete even while ``_discovery_lock`` is held externally, and two active checks whose
    ``probe()`` bodies synchronize on a two-party barrier must both execute concurrently outside ``_findings_lock``
    before serializing their commits.
    """
    entered_a = anyio.Event()
    entered_b = anyio.Event()

    class _BarrierActiveCheck:
        version = '1.0.0'

        def __init__(self, check_id: str, mine: anyio.Event, peer: anyio.Event) -> None:
            self.check_id = check_id
            self._mine = mine
            self._peer = peer

        def applies_to(self, evidence: Sequence[Evidence]) -> bool:
            return bool(evidence)

        async def probe(self, evidence: Sequence[Evidence], client: Any) -> list[FindingDraft]:
            self._mine.set()
            with anyio.fail_after(2.0):
                await self._peer.wait()
            return [
                FindingDraft(
                    check_id=self.check_id,
                    check_version=self.version,
                    severity='low',
                    subject=f'barrier:{self.check_id}',
                    title='Concurrent probe barrier finding',
                    description='Both probes ran concurrently before _findings_lock.',
                    evidence_ids=[evidence[0].id],
                    remediation='None.',
                )
            ]

    registry = {
        'check-a': _BarrierActiveCheck('check-a', entered_a, entered_b),
        'check-b': _BarrierActiveCheck('check-b', entered_b, entered_a),
    }
    eng = _write_engagement(tmp_path, target_app, max_requests=10)

    async with live_session(eng, tmp_store, authorized=True, checks=(), registry=registry) as session:
        async with session._discovery_lock, anyio.create_task_group() as tg:
            tg.start_soon(session.run_check, 'check-a')
            tg.start_soon(session.run_check, 'check-b')

        assert len(session.findings) == 2
        stored = await tmp_store.findings(session.run_id)
        assert {f.id for f in stored} == {f.id for f in session.findings}


async def test_concurrent_refresh_discovery_and_run_check_deduplicate_without_races(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    """Concurrent ``refresh_discovery()`` and ``run_check()`` calls commit deduplicated findings and coverage."""
    js_check = _OverlappingPassiveCheck('js-analysis', delay_s=0.02)
    other_check = _OverlappingPassiveCheck('custom-passive', delay_s=0.02)
    registry = {'js-analysis': js_check, 'custom-passive': other_check}
    eng = _write_engagement(tmp_path, target_app, max_requests=20)

    async with live_session(eng, tmp_store, authorized=True, checks=(), registry=registry) as session:
        # Downloading a 200 asset appends an ArtifactEvidence discovery source so refresh_discovery() runs js-analysis.
        await session.download_asset(f'{target_app.base_url}/robots.txt')

        updates: list[Any] = []

        async def _run_discovery() -> None:
            upd = await session.refresh_discovery()
            if upd is not None:
                updates.append(upd)

        async with anyio.create_task_group() as tg:
            tg.start_soon(_run_discovery)
            tg.start_soon(_run_discovery)
            for _ in range(4):
                tg.start_soon(session.run_check, 'js-analysis')
                tg.start_soon(session.run_check, 'custom-passive')

        # Exactly one finding per check_id — no duplicate finding commits or StoreError(store-integrity).
        assert len(session.findings) == 2
        assert {f.check_id for f in session.findings} == {'js-analysis', 'custom-passive'}
        stored_findings = await tmp_store.findings(session.run_id)
        assert [f.id for f in stored_findings] == [f.id for f in session.findings]

        coverage = await tmp_store.coverage(session.run_id)
        assert {(c.surface, c.risk_area) for c in coverage} == {
            ('GET /', 'js-analysis'),
            ('GET /', 'custom-passive'),
        }
        assert len(updates) == 1
        assert updates[0].checks == ('js-analysis',)
        assert updates[0].new_findings in (0, 1)  # 0 if direct run_check committed first, 1 if discovery won; never 2


async def test_run_check_budget_exhausted_records_coverage_under_findings_lock(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    registry = {'hungry-active': _HungryActiveCheck()}
    eng = _write_engagement(tmp_path, target_app, max_requests=2)

    async with live_session(eng, tmp_store, authorized=True, checks=(), registry=registry) as session:
        with pytest.raises(BudgetExhausted):
            await session.run_check('hungry-active', refresh=True)

        coverage = await tmp_store.coverage(session.run_id)
        assert [(c.surface, c.risk_area, c.outcome) for c in coverage] == [
            ('GET /api', 'hungry-active', 'needs_follow_up')
        ]


async def test_concurrent_subagent_pool_caps_at_90_percent_and_preserves_10_percent_verification_reserve(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    """Concurrent ``pool='subagent'`` tasks stop at 90% (9 of 10), leaving 10% (1 of 10) for ``verification_reserve``."""
    before = len(target_app.requests)
    eng = _write_engagement(tmp_path, target_app, max_requests=10)

    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        probers = [
            session.subtask_handle(
                task_id=f'probe-{idx}',
                subagent='prober',
                max_requests=4,
                pool='subagent',
            )
            for idx in range(4)
        ]
        subagent_errors: list[str] = []

        async def _run_prober(idx: int, handle: Any) -> None:
            for step in range(4):
                try:
                    await handle.request('GET', f'{target_app.base_url}/api/p-{idx}-{step}')
                except BudgetExhausted as exc:
                    subagent_errors.append(str(exc))

        async with anyio.create_task_group() as tg:
            for idx, handle in enumerate(probers):
                tg.start_soon(_run_prober, idx, handle)

        total_prober_sent = sum(h.requests_spent for h in probers)
        assert total_prober_sent == 9
        assert all(h.requests_spent <= 4 for h in probers)
        assert session.client.budget.subagent_requests_reserved == 9
        assert session.client.budget.requests_remaining == 1
        assert session.client.budget.pool_remaining('subagent') == 0
        assert session.client.budget.pool_remaining('verification_reserve') == 1
        assert any('subagent pool (90% ceiling: 9 of 10 max_requests) exhausted' in msg for msg in subagent_errors)

        # Now concurrent blind_verifier handles compete for the 10% verification_reserve pool (1 slot).
        verifiers = [
            session.subtask_handle(
                task_id=f'verify-{idx}',
                subagent='blind_verifier',
                max_requests=2,
                pool='verification_reserve',
            )
            for idx in range(2)
        ]
        verifier_errors: list[str] = []

        async def _run_verifier(idx: int, handle: Any) -> None:
            for step in range(2):
                try:
                    await handle.request('GET', f'{target_app.base_url}/api/v-{idx}-{step}')
                except BudgetExhausted as exc:
                    verifier_errors.append(str(exc))

        async with anyio.create_task_group() as tg:
            for idx, handle in enumerate(verifiers):
                tg.start_soon(_run_verifier, idx, handle)

        assert sum(h.requests_spent for h in verifiers) == 1
        assert session.client.budget.verification_reserve_requests_reserved == 1
        assert session.client.budget.requests_remaining == 0
        assert any(
            'verification_reserve pool (10% reserve: 1 of 10 max_requests) exhausted' in msg for msg in verifier_errors
        )

    assert len(target_app.requests) - before == 10


async def test_verification_reserve_cannot_double_spend_when_run_before_subagent_pool_and_foreground_is_accounted(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    """``verification_reserve`` draws strictly from its 10% pool even when run early, and startup/foreground spend
    cannot push ``pool='subagent'`` into eating the 10% reserve."""
    eng = _write_engagement(tmp_path, target_app, max_requests=10)

    async with live_session(eng, tmp_store, authorized=True, checks=()) as session:
        # initial_pass sent 1 baseline GET; send 1 more foreground request (2 non-reserve slots used).
        await session.request('GET', f'{target_app.base_url}/api/fg')
        assert session.requests_spent == 2

        # Run blind_verifier FIRST: with 10 max_requests, its 10% reserve is strictly 1 request.
        verifier = session.subtask_handle(
            task_id='v-early',
            subagent='blind_verifier',
            max_requests=3,
            pool='verification_reserve',
        )
        await verifier.request('GET', f'{target_app.base_url}/api/verify-1')
        with pytest.raises(BudgetExhausted, match=r'verification_reserve pool \(10% reserve: 1 of 10 max_requests\)'):
            await verifier.request('GET', f'{target_app.base_url}/api/verify-2')
        assert verifier.requests_spent == 1

        # Now prober gets only the remaining non-reserve slots up to the 90% ceiling (9 - 2 foreground = 7 slots).
        prober = session.subtask_handle(
            task_id='p-after',
            subagent='prober',
            max_requests=10,
            pool='subagent',
        )
        for idx in range(7):
            await prober.request('GET', f'{target_app.base_url}/api/probe-{idx}')
        with pytest.raises(BudgetExhausted, match=r'subagent pool \(90% ceiling: 9 of 10 max_requests\)'):
            await prober.request('GET', f'{target_app.base_url}/api/probe-over')

        assert prober.requests_spent == 7
        assert session.requests_spent == 10


async def test_task_slice_exhaustion_and_pre_send_refusals_release_budget_cleanly(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    """Task slice limit names the task, and pre-send scope/validation refusals spend zero budget slots."""
    assert subagent_pool_ceiling(70, 0.30) == 49  # exact Decimal math avoids float 48.99999999999999 -> 48

    before = len(target_app.requests)
    eng = _write_engagement(tmp_path, target_app, max_requests=20)

    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        handle = session.subtask_handle(
            task_id='slice-2',
            subagent='prober',
            max_requests=2,
            pool='subagent',
        )
        assert handle.pool_ceiling == 18
        assert handle.requests_remaining == 2

        # Pre-send scope and validation gates must fail before consuming any slice, pool, or engagement slot.
        with pytest.raises(ScopeViolation):
            await handle.request('GET', 'http://evil.example/out-of-scope')
        with pytest.raises(ScopeViolation):
            await handle.request('GET', f'{target_app.base_url}/admin/shutdown')
        with pytest.raises(PartexError, match='max_bytes must be positive'):
            await handle.download_asset(f'{target_app.base_url}/robots.txt', max_bytes=0)

        assert handle.requests_reserved == 0
        assert session.client.budget.requests_reserved == 0
        assert len(target_app.requests) == before

        # Valid request + valid download_asset consume the 2-request task slice.
        await handle.request('GET', f'{target_app.base_url}/api/one')
        await handle.download_asset(f'{target_app.base_url}/robots.txt')
        assert handle.requests_spent == 2
        assert handle.requests_remaining == 0

        with pytest.raises(BudgetExhausted, match=r'task max_requests slice \(2\) exhausted for prober/slice-2'):
            await handle.request('GET', f'{target_app.base_url}/api/three')

    assert len(target_app.requests) - before == 2


async def test_safe_only_handle_refuses_write_methods_and_credentials_with_zero_traffic_and_zero_write_gate_prompts(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``safe_only=True`` refuses POST/PUT/PATCH/DELETE and any ``{{cred:...}}`` use in code before any socket or gate."""
    monkeypatch.setenv('PARTEX_CRED_TOKEN', 'super-secret-token-value')
    eng = _write_engagement(
        tmp_path,
        target_app,
        credentials={'token': 'PARTEX_CRED_TOKEN'},
        allowed_methods=['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'],
        max_write_requests=10,
        max_requests=20,
    )

    gate_prompts = 0

    async def _forbidden_prompt(action: WriteAction) -> Decision:
        nonlocal gate_prompts
        gate_prompts += 1
        raise AssertionError(f'WriteGate must never be prompted for a safe_only task handle: {action}')

    gate = WriteGate(ask=_forbidden_prompt)
    assert gate.ask is not None

    before = len(target_app.requests)
    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        handle = session.subtask_handle(
            task_id='safe-1',
            subagent='prober',
            max_requests=5,
            pool='subagent',
            safe_only=True,
        )

        for method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            with pytest.raises(ScopeViolation, match=rf'restricted to safe methods.*refused {method}') as exc_info:
                await handle.request(
                    method,
                    f'{target_app.base_url}/api/echo',
                    headers={'Content-Type': 'application/json'},
                    body='{"x": 1}',
                    audit=True,
                )
            assert exc_info.value.rule_code == 'safe-methods-only'

        # Credential substitution flags and raw/encoded placeholders are refused on both request() and download_asset().
        with pytest.raises(PartexError, match='forbids credential substitution') as cred_exc:
            await handle.request('GET', f'{target_app.base_url}/robots.txt', substitute=True, audit=True)
        assert cred_exc.value.rule_code == 'credential-disallowed'

        with pytest.raises(PartexError, match='forbids credential substitution'):
            await handle.request(
                'GET',
                f'{target_app.base_url}/robots.txt',
                credential_revisions={'PARTEX_CRED_TOKEN': 'rev'},
            )

        with pytest.raises(PartexError, match='forbids credential substitution'):
            await handle.request(
                'GET',
                f'{target_app.base_url}/robots.txt',
                headers={'Authorization': 'Bearer {{cred:PARTEX_CRED_TOKEN}}'},
            )

        with pytest.raises(PartexError, match='forbids credential substitution'):
            await handle.request(
                'GET',
                f'{target_app.base_url}/robots.txt?tok=%7B%7Bcred:PARTEX_CRED_TOKEN%7D%7D',
            )

        with pytest.raises(PartexError, match='forbids credential substitution'):
            await handle.download_asset(
                f'{target_app.base_url}/robots.txt',
                headers={'X-Token': '{{cred:PARTEX_CRED_TOKEN}}'},
                audit=True,
            )

        assert gate_prompts == 0
        assert len(target_app.requests) == before
        assert handle.requests_reserved == 0
        assert session.client.budget.requests_reserved == 0
        assert session.client.budget.writes_spent == 0

        # Safe GET without credentials works normally.
        ev = await handle.request('GET', f'{target_app.base_url}/robots.txt', audit=True)
        assert ev.http.response.status_code == 200
        assert handle.requests_spent == 1


async def test_live_scope_and_budget_amendments_stay_race_free_with_active_task_handles_and_audit_provenance(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live ``/scope`` and ``/budget`` amendments under ``_scope_amendment_lock`` dynamically bound active handles,
    and ``tool_calls`` rows carry unspoofable, secret-scrubbed ``subagent`` and ``task_id`` provenance."""
    secret_val = 'registered-secret-99182'
    monkeypatch.setenv('PARTEX_CRED_API', secret_val)
    eng = _write_engagement(
        tmp_path,
        target_app,
        credentials={'api': 'PARTEX_CRED_API'},
        max_requests=30,
        max_rps=25,
    )

    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        handle_a = session.subtask_handle(task_id='t-alpha', subagent='prober', max_requests=20, pool='subagent')
        handle_b = session.subtask_handle(task_id='t-beta', subagent='prober', max_requests=20, pool='subagent')

        # Before extending scope to localhost, localhost is out-of-scope (engagement only lists 127.0.0.1).
        localhost_url = f'http://localhost:{target_app.port}/robots.txt'
        with pytest.raises(ScopeViolation):
            await handle_a.request('GET', localhost_url)

        async def _worker(handle: Any, prefix: str) -> None:
            for idx in range(10):
                try:
                    await handle.request('GET', f'{target_app.base_url}/api/{prefix}-{idx}', audit=True)
                except BudgetExhausted:
                    return

        async def _amendments() -> None:
            await anyio.sleep(0.01)
            await session.extend_scope(f'localhost:{target_app.port}', confirmed_by='operator')
            # Tighten max_requests to 6 mid-flight -> subagent 90% ceiling becomes floor(6 * 0.9) = 5!
            await session.amend_request_budget(6, confirmed_by='operator')

        async with anyio.create_task_group() as tg:
            tg.start_soon(_worker, handle_a, 'a')
            tg.start_soon(_worker, handle_b, 'b')
            tg.start_soon(_amendments)

        # Neither handle could exceed the tightened 90% subagent ceiling (5 of 6), leaving 1 slot for verification_reserve!
        total_subagent_sent = handle_a.requests_spent + handle_b.requests_spent
        assert total_subagent_sent <= 5
        assert session.engagement.scope.max_requests == 6
        assert 'localhost' in session.engagement.scope.hosts

        # The reserved 10% slot (1 of 6) works against the newly added localhost scope entry!
        verifier = session.subtask_handle(
            task_id='v-gamma',
            subagent='blind_verifier',
            max_requests=2,
            pool='verification_reserve',
        )
        ev = await verifier.request('GET', localhost_url, audit=True)
        assert ev.http.response.status_code == 200

        # Explicit record_tool_call scrubs secrets and refuses provenance spoofing in caller args.
        await verifier.record_tool_call(
            'http_request_batch',
            {'count': 1, 'note': f'leaked {secret_val}', 'subagent': 'spoofed', 'task_id': 'spoofed'},
            {'detail': f'echo {secret_val}'},
        )

        calls = await tmp_store.tool_calls(session.run_id)
        scope_amends = [c for c in calls if c.tool == 'scope_amend']
        assert len(scope_amends) == 2

        task_calls = [c for c in calls if isinstance(c.args, dict) and 'subagent' in c.args]
        assert len(task_calls) >= total_subagent_sent + 2
        for call in task_calls:
            assert secret_val not in json.dumps(call.args)
            assert secret_val not in json.dumps(call.result)

        batch_call = next(c for c in task_calls if c.tool == 'http_request_batch')
        assert batch_call.args['subagent'] == 'blind_verifier'
        assert batch_call.args['task_id'] == 'v-gamma'
        assert '<redacted>' in batch_call.args['note']
        assert '<redacted>' in batch_call.result['detail']


async def test_subbudget_and_subtask_handle_validation(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    budget = RequestBudget(10, 64)
    other_budget = RequestBudget(10, 64)
    with pytest.raises(ValueError, match='max_requests must be 0 or more'):
        budget.subbudget(max_requests=-1)
    bool_count: Any = True
    with pytest.raises(ValueError, match='max_requests must be 0 or more'):
        budget.subbudget(max_requests=bool_count)
    bad_ratio: Any = True
    for invalid_ratio in (1.0, -0.1, float('nan'), float('inf'), bad_ratio):
        with pytest.raises(ValueError, match='reserve_ratio'):
            RequestBudget(10, 64, reserve_ratio=invalid_ratio)
    with pytest.raises(TypeError):
        budget.subbudget(max_requests=2, reserve_ratio=0.0)  # ty: ignore[unknown-argument]
    with pytest.raises(TypeError):
        budget.pool_ceiling('subagent', reserve_ratio=0.0)  # ty: ignore[unknown-argument]
    with pytest.raises(TypeError):
        budget.pool_remaining('subagent', reserve_ratio=0.0)  # ty: ignore[unknown-argument]
    bad_pool: Any = 'invalid'
    with pytest.raises(ValueError, match='unknown budget pool'):
        budget.subbudget(max_requests=2, pool=bad_pool)

    foreign_slice = other_budget.subbudget(max_requests=2)
    with pytest.raises(ValueError, match='different RequestBudget'):
        await budget.acquire(subbudget=foreign_slice)

    eng = _write_engagement(tmp_path, target_app, max_requests=10)
    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        with pytest.raises(ValueError, match='task_id must not be empty'):
            session.subtask_handle(task_id='   ', subagent='prober', max_requests=2)
        with pytest.raises(ValueError, match='subagent must not be empty'):
            session.subtask_handle(task_id='t-1', subagent='  ', max_requests=2)
        with pytest.raises(TypeError):
            session.subtask_handle(
                task_id='t-2',
                subagent='prober',
                max_requests=2,
                reserve_ratio=0.0,  # ty: ignore[unknown-argument]
            )


async def test_reserve_ratio_is_pinned_on_request_budget_across_shared_handles(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    """#483: reserve_ratio lives once on RequestBudget and cannot be overridden or mutated via handles."""
    budget = RequestBudget(10, 1000, reserve_ratio=0.20)
    assert budget.reserve_ratio == 0.20
    assert budget.pool_ceiling('subagent') == 8
    assert budget.pool_ceiling('verification_reserve') == 2

    sub = budget.subbudget(max_requests=10, pool='subagent', task_id='s-1', subagent='prober')
    res = budget.subbudget(max_requests=10, pool='verification_reserve', task_id='r-1', subagent='blind_verifier')
    assert sub.reserve_ratio == 0.20
    assert res.reserve_ratio == 0.20
    with pytest.raises(AttributeError):
        budget.reserve_ratio = 0.0  # ty: ignore[invalid-assignment]
    with pytest.raises(AttributeError):
        sub.reserve_ratio = 0.0  # ty: ignore[invalid-assignment]

    for _ in range(8):
        await budget.acquire(subbudget=sub)
    with pytest.raises(BudgetExhausted, match='80% ceiling: 8 of 10'):
        await budget.acquire(subbudget=sub)
    assert budget.pool_remaining('subagent') == 0
    assert budget.pool_remaining('verification_reserve') == 2

    for _ in range(2):
        await budget.acquire(subbudget=res)
    with pytest.raises(BudgetExhausted, match='20% reserve: 2 of 10'):
        await budget.acquire(subbudget=res)
    assert budget.pool_remaining('verification_reserve') == 0

    eng = _write_engagement(tmp_path, target_app, max_requests=10)
    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        handle = session.subtask_handle(task_id='t-1', subagent='prober', max_requests=10, pool='subagent')
        assert handle.reserve_ratio == session.client.budget.reserve_ratio == 0.10
        with pytest.raises(AttributeError):
            handle.reserve_ratio = 0.0  # ty: ignore[invalid-assignment]


async def test_post_rate_limiter_budget_lowering_and_url_list_narrowing_release_queued_slots_without_sending(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
) -> None:
    """Tasks queued inside TokenBucket release their slots with zero wire traffic if ``/budget`` lowers the ceiling
    or ``/scope`` narrows URL-list rules before dispatch; unlimited <-> bounded transitions stay consistent."""
    before = len(target_app.requests)
    # Start unlimited (max_requests=0) at max_rps=5 (200ms token interval) so queued tasks sleep in TokenBucket.
    eng = _write_engagement(tmp_path, target_app, max_requests=0, max_rps=5)

    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        prober = session.subtask_handle(task_id='paced-1', subagent='prober', max_requests=6, pool='subagent')
        assert prober.pool_ceiling is None
        assert prober.pool_remaining is None

        outcomes: list[str] = []

        async def _send_queued(path: str) -> None:
            try:
                await prober.request('GET', f'{target_app.base_url}{path}')
                outcomes.append(f'ok:{path}')
            except ScopeViolation:
                outcomes.append(f'scope:{path}')
            except BudgetExhausted:
                outcomes.append(f'budget:{path}')

        async def _narrow_while_queued() -> None:
            await anyio.sleep(0.03)
            # First request took the initial token immediately; remaining tasks are sleeping in TokenBucket.
            # Activate a URL allowlist permitting only base_url ('/') and '/robots.txt', refusing '/api/blocked',
            # and set max_requests=2 -> subagent 90% ceiling = floor(2 * 0.9) = 1 (already filled by request 1!).
            await session.import_urls(
                [target_app.base_url, f'{target_app.base_url}/robots.txt'],
                source='nmap.xml',
                source_sha256='0' * 64,
                confirmed_by='operator',
            )
            await session.amend_request_budget(2, confirmed_by='operator')

        async with anyio.create_task_group() as tg:
            tg.start_soon(_send_queued, '/robots.txt')
            tg.start_soon(_send_queued, '/api/blocked')
            tg.start_soon(_send_queued, '/robots.txt')
            tg.start_soon(_narrow_while_queued)

        # Only the first request dispatched before the ceiling dropped to 2 (subagent ceiling 1);
        # queued tasks woke up, failed closed, and released their reservations cleanly.
        assert prober.requests_spent == 1
        assert prober.requests_reserved == 1
        assert session.client.budget.requests_reserved == 1
        assert session.client.budget.requests_remaining == 1
        assert len(target_app.requests) - before == 1

        # And the 1 remaining slot (the 10% verification_reserve of max_requests=2) is intact for blind_verifier
        # on an allowlisted URL, while '/api/blocked' is refused by the imported URL list without spending it!
        verifier = session.subtask_handle(
            task_id='v-paced',
            subagent='blind_verifier',
            max_requests=2,
            pool='verification_reserve',
        )
        with pytest.raises(ScopeViolation):
            await verifier.request('GET', f'{target_app.base_url}/api/blocked')
        assert verifier.requests_reserved == 0

        ev = await verifier.request('GET', f'{target_app.base_url}/robots.txt')
        assert ev.http.response.status_code == 200
        assert session.client.budget.requests_remaining == 0


async def test_subtask_refusal_survives_failing_audit_write_on_request(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#484: a failing store write must not mask the original request refusal."""
    eng = _write_engagement(tmp_path, target_app, max_requests=20)

    async def _boom(*args: Any, **kwargs: Any) -> str:
        raise StoreError('run already finalized', rule_code='invalid-state')

    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        handle = session.subtask_handle(task_id='t', subagent='prober', max_requests=1, pool='subagent')
        # Patch the store's own write, so the handle's scrub/stamp step runs before the failure (#484 review).
        monkeypatch.setattr(tmp_store, 'record_tool_call', _boom)

        # ScopeViolation (pre-send, out-of-scope host) with audit=True must still raise ScopeViolation.
        with pytest.raises(ScopeViolation) as scope_info:
            await handle.request('GET', 'http://evil.example/out-of-scope', audit=True)
        assert any('refusal audit' in note for note in scope_info.value.__notes__)

        # PartexError (credential-disallowed, pre-send) with audit=True must still raise PartexError,
        # not the StoreError (itself a PartexError) raised by the failing audit write.
        with pytest.raises(PartexError) as cred_info:
            await handle.request('GET', f'{target_app.base_url}/x', substitute=True, audit=True)
        assert cred_info.value.rule_code == 'credential-disallowed'
        assert any('refusal audit' in note for note in cred_info.value.__notes__)

        # Exhaust the single-request slice, then BudgetExhausted with audit=True must still raise BudgetExhausted.
        await handle.request('GET', f'{target_app.base_url}/api/one')
        with pytest.raises(BudgetExhausted) as budget_info:
            await handle.request('GET', f'{target_app.base_url}/api/two', audit=True)
        assert any('refusal audit' in note for note in budget_info.value.__notes__)


async def test_subtask_refusal_survives_failing_audit_write_on_download_asset(
    tmp_store: RunStore,
    tmp_path: Path,
    target_app: FixtureApp,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#484: a failing store write must not mask the original download_asset refusal."""
    eng = _write_engagement(tmp_path, target_app, max_requests=20)

    async def _boom(*args: Any, **kwargs: Any) -> str:
        raise StoreError('run already finalized', rule_code='invalid-state')

    async with live_session(eng, tmp_store, authorized=True, initial_pass=False) as session:
        handle = session.subtask_handle(task_id='t', subagent='prober', max_requests=1, pool='subagent')
        # Patch the store's own write, so the handle's scrub/stamp step runs before the failure (#484 review).
        monkeypatch.setattr(tmp_store, 'record_tool_call', _boom)

        # ScopeViolation on an out-of-scope asset with audit=True must still raise ScopeViolation.
        with pytest.raises(ScopeViolation) as scope_info:
            await handle.download_asset('http://evil.example/out-of-scope.js', audit=True)
        assert any('refusal audit' in note for note in scope_info.value.__notes__)

        # PartexError (credential-disallowed, pre-send placeholder) with audit=True must still raise PartexError,
        # not the StoreError (itself a PartexError) raised by the failing audit write.
        with pytest.raises(PartexError) as cred_info:
            await handle.download_asset(f'{target_app.base_url}/{{{{cred:X}}}}', audit=True)
        assert cred_info.value.rule_code == 'credential-disallowed'
        assert any('refusal audit' in note for note in cred_info.value.__notes__)

        # Exhaust the slice, then BudgetExhausted with audit=True must still raise BudgetExhausted.
        await handle.download_asset(f'{target_app.base_url}/robots.txt')
        with pytest.raises(BudgetExhausted) as budget_info:
            await handle.download_asset(f'{target_app.base_url}/robots.txt', audit=True)
        assert any('refusal audit' in note for note in budget_info.value.__notes__)
