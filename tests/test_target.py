"""Scoped target client — PLAN §4.2 send-time gate (issue #20).

Scope refusals are asserted to put no bytes on the wire via the fixture
server's request log (nothing was received ⇒ nothing was sent).  All tests
run against the localhost fixture server; the suite's non-loopback socket
block stays armed.
"""

import json
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any
from urllib.parse import quote

import anyio
import httpx2
import logfire
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode
from plugins.target_server import FixtureServer

from partex import cli
from partex.credentials import DEFAULT_OTP_NAME, CredentialStore
from partex.engagement import Engagement
from partex.errors import BudgetExhausted, PartexError, ScopeViolation
from partex.models import ArtifactEvidence, Evidence, HttpEvidence, get_all, get_header, redact
from partex.storage import RunStore
from partex.target import (
    DEFAULT_SOURCE,
    RequestBudget,
    ScopedHttpClient,
    TokenBucket,
    preview_credentials,
    preview_request_headers,
)
from partex.telemetry import configure_telemetry, resolve_log_path

pytest_plugins = ['plugins.target_server']


def engagement_for(
    target_server: FixtureServer,
    *,
    hosts: list[str] | None = None,
    ports: list[int] | None = None,
    max_requests: int = 100,
    max_rps: int = 64,
    writes: int = 0,
) -> Engagement:
    server: FixtureServer = target_server
    port = server.port
    base_host = '127.0.0.1'
    return Engagement.model_validate(
        {
            'schema_version': 1,
            'target': {'name': 'fixture-app', 'base_url': f'http://{base_host}:{port}'},
            'scope': {
                'hosts': hosts if hosts is not None else [base_host],
                'path_prefixes': ['/'],
                'exclusions': ['/admin/shutdown'],
                'ports': ports if ports is not None else [port],
                'max_rps': max_rps,
                'max_requests': max_requests,
                **(
                    {'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST'], 'max_write_requests': writes}
                    if writes
                    else {}
                ),
            },
            'authorization': {'attestation': 'fixture authorization', 'operator': 'test'},
        }
    )


# ── Capture: every in-scope request returns and commits evidence ───────────────


async def test_in_scope_request_is_captured(target_server: FixtureServer) -> None:
    captured: list[HttpEvidence] = []

    async def on_capture(evidence: HttpEvidence) -> None:
        captured.append(evidence)

    engagement = engagement_for(target_server)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement, on_capture=on_capture) as client:
        evidence = await client.request('GET', f'{base_url}/api/users')
    assert evidence.id.startswith('ev_')
    assert evidence.source == DEFAULT_SOURCE
    assert evidence.http.response.status_code == 200
    assert evidence.http.request.method == 'GET'
    assert evidence.http.request.url == f'{base_url}/api/users'
    assert evidence.http.request.url.endswith('/api/users')
    assert captured == [evidence]
    assert client.requests_spent == 1


async def test_post_body_and_headers_sent(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server, writes=5)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement) as client:
        evidence = await client.request(
            'POST', f'{base_url}/api/orders', headers={'X-Test': '1'}, body='{"sku": "A-1"}'
        )
    sent = target_server.requests[-1]
    assert sent['method'] == 'POST'
    assert sent['body'] == '{"sku": "A-1"}'
    assert evidence.http.request.body == '{"sku": "A-1"}'
    assert get_header(evidence.http.request.headers, 'X-Test') == '1'


async def test_binary_body_refused_not_stored(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement) as client:
        evidence = await client.request('GET', f'{base_url}/binary')
    assert evidence.http.response.body is None
    assert get_header(evidence.http.response.headers, 'Content-Type') == 'application/octet-stream'


# ── Scope gate: refused before any bytes hit the wire ─────────────────────────


async def test_out_of_scope_host_refused_before_send(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    port = target_server.port
    before = len(target_server.requests)
    async with ScopedHttpClient(engagement) as client:
        with pytest.raises(ScopeViolation, match='not in scope hosts'):
            await client.request('GET', f'http://evil-example.test:{port}/api/users')
    assert len(target_server.requests) == before
    assert client.requests_spent == 0


async def test_excluded_path_refused_before_send(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    base_url = target_server.base_url
    before = len(target_server.requests)
    async with ScopedHttpClient(engagement) as client:
        with pytest.raises(ScopeViolation, match='exclusion'):
            await client.request('GET', f'{base_url}/admin/shutdown')
    assert len(target_server.requests) == before


async def test_out_of_scope_port_refused_before_send(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    bad_port = target_server.port + 1
    before = len(target_server.requests)
    async with ScopedHttpClient(engagement) as client:
        with pytest.raises(ScopeViolation, match='not in scope ports'):
            await client.request('GET', f'http://127.0.0.1:{bad_port}/api/users')
    assert len(target_server.requests) == before


async def test_dot_segment_escape_refused_before_send(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    base_url = target_server.base_url
    before = len(target_server.requests)
    async with ScopedHttpClient(engagement) as client:
        with pytest.raises(ScopeViolation):
            await client.request('GET', f'{base_url}/api/../../admin/shutdown')
    assert len(target_server.requests) == before


def test_no_bypass_api() -> None:
    """The only send paths are request/follow_redirect — no escape hatch (set_scope only ever extends, #64;
    set_method_policy and set_request_budget are the audited operator paths that amend the method policy and
        max_requests, #306/#319)."""
    # credential_tally (#372) only reads two counters; it cannot send anything.
    public = {
        name
        for name in dir(ScopedHttpClient)
        if not name.startswith('_') and callable(getattr(ScopedHttpClient, name, None))
    }
    assert public == {
        'aclose',
        'credential_tally',
        'download_asset',
        'follow_redirect',
        'request',
        'set_scope',
        'set_method_policy',
        'set_request_budget',
    }


# ── Redirects: captured, never auto-followed, re-validated before follow ───────


async def test_redirect_captured_not_followed_automatically(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement) as client:
        evidence = await client.request('GET', f'{base_url}/redirect?to=/api/next')
    assert evidence.http.response.status_code == 302
    assert get_header(evidence.http.response.headers, 'Location') == '/api/next'
    assert len(target_server.requests) == 1


async def test_follow_redirect_in_scope(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement) as client:
        redirect = await client.request('GET', f'{base_url}/redirect?to=/api/next')
        followed = await client.follow_redirect(redirect)
    assert followed.http.response.status_code == 200
    assert followed.http.request.url == f'{base_url}/api/next'
    assert client.requests_spent == 2


async def test_follow_redirect_out_of_scope_refused(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    base_url = target_server.base_url
    before = len(target_server.requests)
    async with ScopedHttpClient(engagement) as client:
        redirect = await client.request('GET', f'{base_url}/redirect?to=http://evil.test/api')
        with pytest.raises(ScopeViolation, match='not in scope hosts'):
            await client.follow_redirect(redirect)
    assert len(target_server.requests) == before + 1  # only the first request was sent


async def test_follow_redirect_to_excluded_path_refused(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement) as client:
        redirect = await client.request('GET', f'{base_url}/redirect?to=/admin/shutdown')
        with pytest.raises(ScopeViolation, match='exclusion'):
            await client.follow_redirect(redirect)


async def test_303_converts_to_get(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server, writes=5)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement) as client:
        redirect = await client.request('POST', f'{base_url}/redirect?to=/api/next&code=303', body='{"a": 1}')
        followed = await client.follow_redirect(redirect)
    sent = target_server.requests[-1]
    assert sent['method'] == 'GET'
    assert sent['body'] == ''
    assert followed.http.request.method == 'GET'
    assert followed.http.request.body is None


# ── Budgets (rule 5) ──────────────────────────────────────────────────────────


async def test_max_requests_budget_exhausted_cleanly(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server, max_requests=2)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement) as client:
        await client.request('GET', f'{base_url}/api/one')
        await client.request('GET', f'{base_url}/api/two')
        with pytest.raises(BudgetExhausted, match='max_requests'):
            await client.request('GET', f'{base_url}/api/three')
    assert client.requests_spent == 2
    assert len(target_server.requests) == 2


async def test_max_requests_zero_is_unlimited(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server, max_requests=0)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement) as client:
        for index in range(5):
            await client.request('GET', f'{base_url}/api/{index}')
        assert client.budget.requests_remaining is None
    assert client.requests_spent == 5


async def test_write_budget_ceiling_changes_keep_spent_never_refunded() -> None:
    """``set_write_ceiling`` (#306): remaining recomputes from what was reserved, so a lower ceiling
    below ``writes_spent`` leaves 0 — never negative, never a refund of reserved slots."""
    budget = RequestBudget(100, 64, max_write_requests=3)
    await budget.acquire(write=True)
    await budget.acquire(write=True)
    assert budget.writes_spent == 2 and budget.writes_remaining == 1
    budget.set_write_ceiling(5)
    assert (budget.max_write_requests, budget.writes_spent, budget.writes_remaining) == (5, 2, 3)
    budget.set_write_ceiling(1)  # below what was already sent
    assert (budget.writes_spent, budget.writes_remaining) == (2, 0)
    with pytest.raises(BudgetExhausted, match='max_write_requests'):
        await budget.acquire(write=True)
    with pytest.raises(ValueError, match='ceiling'):
        budget.set_write_ceiling(-1)


async def test_set_method_policy_amends_only_the_policy_and_reruns_e3(
    target_server: FixtureServer,
) -> None:
    """``set_method_policy`` (#306): the one path besides start-up flags that may change the policy,
    either direction — but nothing else, and E3 re-checked. ``set_scope`` still refuses it."""
    base_url = target_server.base_url
    engagement = engagement_for(target_server, writes=3)
    async with ScopedHttpClient(engagement) as client:
        scope = engagement.scope
        # amending the policy only: verbs and budget, both directions
        tightened = scope.model_copy(update={'allowed_methods': ['GET', 'HEAD', 'OPTIONS'], 'max_write_requests': 0})
        client.set_method_policy(tightened)
        assert client.budget.max_write_requests == 0  # the ceiling moved with the policy
        with pytest.raises(ScopeViolation):  # POST is no longer authorized: refused before any send
            await client.request('POST', f'{base_url}/api/one')

        # nothing else may ride along; E3 (GET kept, known verbs, budget/verb pairing) is re-checked
        for bad in (
            scope.model_copy(update={'hosts': ['other.test']}),  # not a policy field
            scope.model_copy(
                update={'allowed_methods': ['GET', 'HEAD', 'OPTIONS'], 'max_write_requests': 3}
            ),  # 3>0, safe-only
            scope.model_copy(update={'allowed_methods': ['HEAD', 'OPTIONS'], 'max_write_requests': 0}),  # GET gone
            scope.model_copy(
                update={'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'PUSH'], 'max_write_requests': 3}
            ),  # unknown verb
        ):
            with pytest.raises(ScopeViolation):
                client.set_method_policy(bad)

        # set_scope stays extend-only: it must still refuse a policy-only change
        with pytest.raises(ScopeViolation):
            client.set_scope(scope.model_copy(update={'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'DELETE']}))

        # a no-op policy (identical fields) is refused too — an amendment must amend
        with pytest.raises(ScopeViolation):
            client.set_method_policy(tightened)


def test_token_bucket_waits_between_requests() -> None:
    """Deterministic bucket math with an injected clock and sleep."""
    now = 0.0
    waits: list[float] = []

    def clock() -> float:
        return now

    async def fake_sleep(seconds: float) -> None:
        nonlocal now
        waits.append(seconds)
        now += seconds  # time advances only when the bucket's sleep is awaited

    bucket = TokenBucket(2.0, clock=clock, sleep=fake_sleep)

    async def scenario() -> None:
        await bucket.acquire()  # immediate (full token)
        await bucket.acquire()  # must wait 0.5s for the refill
        await bucket.acquire()  # and again

    import anyio

    anyio.run(scenario)
    assert waits == [0.5, 0.5]


class _FakeTime:
    """An injected clock and sleep. While *gate* is set to an unset event, sleepers stay asleep."""

    def __init__(self) -> None:
        self.now = 0.0
        self.gate: anyio.Event | None = None

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        wake_at = self.now + seconds
        if self.gate is None:
            await anyio.lowlevel.checkpoint()
        else:
            await self.gate.wait()
        self.now = max(self.now, wake_at)


async def test_token_bucket_grants_concurrent_callers_in_arrival_order() -> None:
    time = _FakeTime()
    bucket = TokenBucket(2.0, clock=time.clock, sleep=time.sleep)
    granted: list[tuple[int, float]] = []

    async def caller(index: int) -> None:
        await bucket.acquire()
        granted.append((index, time.now))

    async with anyio.create_task_group() as tg:
        for index in range(10):
            tg.start_soon(caller, index)
            await anyio.wait_all_tasks_blocked()

    assert granted == [(index, index / 2.0) for index in range(10)]


async def test_token_bucket_newcomer_cannot_overtake_a_waiter() -> None:
    """A caller arriving once the token has refilled, but before the waiter wakes, queues behind it (#535)."""
    time = _FakeTime()
    bucket = TokenBucket(1.0, clock=time.clock, sleep=time.sleep)
    await bucket.acquire()
    time.gate = anyio.Event()
    granted: list[str] = []

    async def caller(name: str) -> None:
        await bucket.acquire()
        granted.append(name)

    async with anyio.create_task_group() as tg:
        tg.start_soon(caller, 'waiter')
        await anyio.wait_all_tasks_blocked()
        time.now = 1.0
        tg.start_soon(caller, 'newcomer')
        await anyio.wait_all_tasks_blocked()
        assert granted == []
        time.gate.set()

    assert granted == ['waiter', 'newcomer']


@pytest.mark.parametrize('cancelled', [0, 1], ids=['sleeping-head', 'queued-behind'])
async def test_token_bucket_cancelled_caller_gives_up_its_place(cancelled: int) -> None:
    time = _FakeTime()
    bucket = TokenBucket(1.0, clock=time.clock, sleep=time.sleep)
    await bucket.acquire()
    time.gate = anyio.Event()
    scopes = [anyio.CancelScope(), anyio.CancelScope()]
    granted: list[tuple[int, float]] = []

    async def caller(index: int) -> None:
        with scopes[index]:
            await bucket.acquire()
            granted.append((index, time.now))

    async with anyio.create_task_group() as tg:
        for index in range(2):
            tg.start_soon(caller, index)
            await anyio.wait_all_tasks_blocked()
        scopes[cancelled].cancel()
        await anyio.wait_all_tasks_blocked()
        time.gate.set()

    # The survivor gets the very next slot: a cancelled caller leaves no gap behind.
    assert granted == [(1 - cancelled, 1.0)]


async def test_token_bucket_does_not_bank_tokens_while_idle() -> None:
    time = _FakeTime()
    bucket = TokenBucket(2.0, clock=time.clock, sleep=time.sleep)
    await bucket.acquire()
    time.now = 60.0

    granted: list[float] = []
    for _ in range(3):
        await bucket.acquire()
        granted.append(time.now)

    assert granted == [60.0, 60.5, 61.0]


# ── DNS pinning (rule 2): resolve once, keep Host + SNI + cert identity ───────


async def test_pin_resolves_once_and_preserves_host_header(target_server: FixtureServer) -> None:
    port = target_server.port
    engagement = engagement_for(target_server, hosts=['fixture.test'], ports=[port])
    resolutions: list[str] = []

    def resolver(host: str) -> str:
        resolutions.append(host)
        return '127.0.0.1'

    async with ScopedHttpClient(engagement, resolver=resolver) as client:
        first = await client.request('GET', f'http://fixture.test:{port}/api/one')
        second = await client.request('GET', f'http://fixture.test:{port}/api/two')
    assert first.http.response.status_code == 200
    assert second.http.response.status_code == 200
    assert resolutions == ['fixture.test']  # one resolution per run, reused
    for sent in target_server.requests:
        assert sent['host_header'] == f'fixture.test:{port}'


async def test_pin_sets_sni_and_connects_to_pinned_address(target_server: FixtureServer) -> None:
    """The transport rewrites the URL to the pin and marks SNI with the original host."""
    port = target_server.port
    engagement = engagement_for(target_server, hosts=['fixture.test'], ports=[port])
    seen: list[httpx2.Request] = []

    class RecordingTransport(httpx2.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            seen.append(request)
            return httpx2.Response(200, text='stubbed')

    def resolver(host: str) -> str:
        return '127.0.0.1'

    async with ScopedHttpClient(engagement, resolver=resolver, transport=RecordingTransport()) as client:
        await client.request('GET', f'http://fixture.test:{port}/api/x')
    assert client.requests_spent == 1
    request = seen[0]
    assert request.url.host == '127.0.0.1'  # connected to the pin
    assert request.headers['host'] == f'fixture.test:{port}'  # Host preserved
    assert request.extensions['sni_hostname'] == 'fixture.test'  # SNI + cert identity


async def test_pinned_capture_records_hostname_and_follows_relative_redirect(target_server: FixtureServer) -> None:
    """Evidence keeps the requested hostname, not the pinned IP, so a relative redirect stays in scope."""
    port = target_server.port
    engagement = engagement_for(target_server, hosts=['fixture.test'], ports=[port])
    async with ScopedHttpClient(engagement, resolver=lambda host: '127.0.0.1') as client:
        redirect = await client.request('GET', f'http://fixture.test:{port}/redirect?to=/api/next')
        followed = await client.follow_redirect(redirect)
    assert redirect.http.request.url == f'http://fixture.test:{port}/redirect?to=/api/next'
    assert followed.http.request.url == f'http://fixture.test:{port}/api/next'
    assert followed.http.response.status_code == 200


async def test_repeated_response_headers_are_preserved(target_server: FixtureServer) -> None:
    """Each Set-Cookie stays its own pair with its wire casing; nothing is comma-joined."""
    port = target_server.port
    engagement = engagement_for(target_server, hosts=['fixture.test'], ports=[port])

    class CookieTransport(httpx2.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, headers=[('Set-Cookie', 'a=1; Secure'), ('Set-Cookie', 'sid=2')], text='ok')

    async with ScopedHttpClient(engagement, resolver=lambda host: '127.0.0.1', transport=CookieTransport()) as client:
        evidence = await client.request('GET', f'http://fixture.test:{port}/api/x')
    assert get_all(evidence.http.response.headers, 'set-cookie') == ['a=1; Secure', 'sid=2']
    assert ('Set-Cookie', 'sid=2') in evidence.http.response.headers


async def test_ip_literal_scope_host_needs_no_resolution(target_server: FixtureServer) -> None:
    port = target_server.port
    engagement = engagement_for(target_server, hosts=['127.0.0.1'], ports=[port])

    def resolver(host: str) -> str:
        raise AssertionError('resolver must not be called for IP literals')

    async with ScopedHttpClient(engagement, resolver=resolver) as client:
        evidence = await client.request('GET', f'http://127.0.0.1:{port}/api/x')
    assert evidence.http.response.status_code == 200


# ── Secrets: credential-matched fields are marked and redactable ─────────────


async def test_secret_fields_marked_and_redacted(target_server: FixtureServer) -> None:
    engagement = engagement_for(target_server, writes=5)
    base_url = target_server.base_url
    async with ScopedHttpClient(engagement, secrets=('sekrit-token',)) as client:
        evidence = await client.request(
            'POST',
            f'{base_url}/api/login',
            headers={'Authorization': 'Bearer sekrit-token'},
            body='password=sekrit-token',
        )
    # Header secrets are addressed by index, so casing on the wire cannot defeat redaction (#39).
    names = [name.lower() for name, _ in evidence.http.request.headers]
    index = names.index('authorization')
    assert evidence.secret_fields == [f'$.http.request.headers[{index}][1]', '$.http.request.body']
    redacted = redact(evidence)
    assert isinstance(redacted, HttpEvidence)
    assert get_header(redacted.http.request.headers, 'authorization') == '<redacted>'
    assert redacted.http.request.body == '<redacted>'
    assert len(redacted.http.request.headers) == len(evidence.http.request.headers)
    # The canonical id excludes secret_fields, so redaction does not change identity.
    assert get_header(evidence.http.request.headers, 'Authorization') == 'Bearer sekrit-token'


def test_capture_scrubs_url_credentials_before_storage_and_export(
    target_server: FixtureServer, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    engagement = engagement_for(target_server, writes=5)
    base_url = target_server.base_url
    db = tmp_path / 'runs.db'
    asset_dir = tmp_path / 'assets'
    asset_dir.mkdir()
    raw_secret = 'fixture-token'
    encoded_secret = 'fixture part/tail'
    wire_value = 'fixture%20part/tail'
    clean_url = f'{base_url}/binary?token=<redacted>&keep=1'

    async def capture() -> str:
        async with await RunStore.open(db) as store:
            run_id = await store.create_run(
                input_kind='engagement',
                input_ref='fixture',
                input_sha256='0' * 64,
                engine_version='test',
                selected_checks=[],
            )

            async def persist(evidence: Evidence) -> None:
                await store.add_evidence(run_id, evidence)

            async with ScopedHttpClient(
                engagement, secrets=(raw_secret, encoded_secret), on_capture=persist, on_artifact=persist
            ) as client:
                raw = await client.request('GET', f'{base_url}/binary?token={raw_secret}&keep=1')
                encoded = await client.request(
                    'POST',
                    f'{base_url}/binary?token={wire_value}&keep=1',
                    headers={'X-Fixture': wire_value},
                    body=wire_value,
                )
                artifact = await client.download_asset(
                    f'{base_url}/binary?token={wire_value}&keep=1', dest_dir=asset_dir
                )

            assert raw.http.request.url == encoded.http.request.url == artifact.artifact.url == clean_url
            header_index = next(i for i, (name, _) in enumerate(encoded.http.request.headers) if name == 'X-Fixture')
            assert encoded.secret_fields == [f'$.http.request.headers[{header_index}][1]', '$.http.request.body']
            stored = await store.evidence(run_id)
            assert {item.id for item in stored} == {raw.id, encoded.id, artifact.id}
            for item in stored:
                assert isinstance(item, (HttpEvidence, ArtifactEvidence))
                url = item.http.request.url if isinstance(item, HttpEvidence) else item.artifact.url
                assert url == clean_url
            return run_id

    run_id = anyio.run(capture)
    assert [request['path'] for request in target_server.requests] == [
        f'/binary?token={value}&keep=1' for value in (raw_secret, wire_value, wire_value)
    ]
    assert cli.main(['show', run_id, '--db', str(db), '--format', 'json']) == cli.EXIT_OK
    output = capsys.readouterr().out
    assert output.count(clean_url) == 3
    assert all(secret not in output for secret in (raw_secret, encoded_secret, wire_value))


# ── #37: capped capture, body notes, target-issued secrets ────────────────────


def _stub_client(
    target_server: FixtureServer,
    handler: Callable[[httpx2.Request], httpx2.Response]
    | Callable[[httpx2.Request], Coroutine[Any, Any, httpx2.Response]],
    *,
    source: str = DEFAULT_SOURCE,
    secrets: tuple[str, ...] = (),
    writes: int = 0,
) -> ScopedHttpClient:
    """A client on the fixture engagement whose transport is *handler* (no bytes leave the process)."""
    port = target_server.port
    engagement = engagement_for(target_server, hosts=['fixture.test'], ports=[port], writes=writes)
    return ScopedHttpClient(
        engagement,
        source=source,
        secrets=secrets,
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(handler),
    )


def _url(target_server: FixtureServer, path: str = '/api/x') -> str:
    return f'http://fixture.test:{target_server.port}{path}'


async def test_live_redirect_resolves_relative_to_original_url(target_server: FixtureServer) -> None:
    secret = 'fixture-token'
    paths: list[str] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        paths.append(request.url.path)
        if len(paths) == 1:
            return httpx2.Response(302, headers={'Location': 'next'})
        return httpx2.Response(200)

    async with _stub_client(target_server, reply, secrets=(secret,)) as client:
        redirect = await client.request('GET', _url(target_server, f'/{secret}/start'))
        followed = await client.follow_redirect(redirect)

    assert paths == [f'/{secret}/start', f'/{secret}/next']
    assert redirect.http.request.url == _url(target_server, '/<redacted>/start')
    assert followed.http.request.url == _url(target_server, '/<redacted>/next')
    assert secret not in redirect.model_dump_json()


async def test_target_spans_use_default_local_log_without_sensitive_request_data(
    target_server: FixtureServer, tmp_path: Path
) -> None:
    run_id = 'run_' + 'a' * 32
    path_secret = 'private@path-marker'
    encoded_secret = quote(path_secret, safe='')
    log_path = resolve_log_path('test', None, {'PARTEX_STATE_DIR': str(tmp_path)})
    assert log_path is not None and log_path.parent == tmp_path / 'logs'
    configure_telemetry(log_path=log_path, remote=False, service_version='test')

    def reply(request: httpx2.Request) -> httpx2.Response:
        assert request.url.host == '127.0.0.1'
        return httpx2.Response(200, headers={'Set-Cookie': 'session=fixture-response-cookie'}, text='fixture-response')

    try:
        client = _stub_client(target_server, reply, source=f'capture:{run_id}:verify', secrets=(path_secret,), writes=5)
        async with client:
            with logfire.span('test caller'):
                evidence = await client.request(
                    'POST',
                    _url(target_server, '/api/orders?key=fixture-query'),
                    headers={'Authorization': 'Bearer fixture-auth'},
                    body='fixture-body',
                )
                artifact = await client.download_asset(
                    _url(target_server, f'/api/{encoded_secret}?other=fixture-download-query'),
                    dest_dir=tmp_path / 'downloads',
                )
        raw_log = log_path.read_text()
    finally:
        logfire.configure(send_to_logfire=False, console=False)

    records = [json.loads(line) for line in raw_log.splitlines()]
    caller = next(record for record in records if record['name'] == 'test caller')
    spans = [
        record
        for record in records
        if record['name'] == 'target request {method} {scheme}://{host}:{port}{target_path}'
    ]
    assert len(spans) == 2
    for span, (method, path, query_keys, evidence_id) in zip(
        spans,
        [('POST', '/api/orders', ['key'], evidence.id), ('GET', '[redacted]', ['other'], artifact.id)],
        strict=True,
    ):
        assert span['parent_span_id'] == caller['span_id']
        attrs = span['attributes']
        assert (
            attrs['run_id'],
            attrs['method'],
            attrs['scheme'],
            attrs['host'],
            attrs['port'],
            attrs['target_path'],
        ) == (
            run_id,
            method,
            'http',
            'fixture.test',
            target_server.port,
            path,
        )
        assert json.loads(attrs['target_query_keys']) == query_keys
        assert (attrs['status_code'], attrs['evidence_id']) == (200, evidence_id)

    for secret in (
        path_secret,
        encoded_secret,
        'fixture-query',
        'fixture-download-query',
        'fixture-auth',
        'fixture-body',
        'fixture-response',
    ):
        assert secret not in raw_log


async def test_target_span_records_refusals_and_omits_exception_details(
    target_server: FixtureServer, in_memory_span_exporter: InMemorySpanExporter
) -> None:
    def fail(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError('fixture-private-error', request=request)

    async with _stub_client(target_server, fail) as client:
        with pytest.raises(ScopeViolation):
            await client.request('GET', _url(target_server, '/admin/shutdown'))
        with pytest.raises(PartexError, match='fixture-private-error'):
            await client.request('GET', _url(target_server, '/api/x?value=fixture-private-query'))

    refused, span = in_memory_span_exporter.get_finished_spans()
    assert refused.attributes is not None
    assert refused.attributes['failure_stage'] == 'pre_send'
    assert refused.attributes['rule_code'] == 'scope-invalid'
    assert refused.attributes['refusal_kind'] == 'path'
    assert 'request_failed' not in refused.attributes
    assert not refused.events
    assert span.attributes is not None and span.attributes['request_failed'] is True
    assert span.attributes['failure_stage'] == 'transport'
    assert span.attributes['error_type'] == 'ConnectError'
    assert span.attributes['target_path'] == '/api/x'
    assert json.loads(str(span.attributes['target_query_keys'])) == ['value']
    assert 'fixture-private-query' not in json.dumps(dict(span.attributes))
    assert not span.events
    assert span.status.status_code == StatusCode.ERROR
    assert span.status.description == 'ConnectError'
    assert 'fixture-private-error' not in str(span.status.description)


@pytest.mark.parametrize('download', [False, True])
@pytest.mark.parametrize(
    ('error', 'message', 'detail'),
    [
        (httpx2.ReadTimeout, '', 'ReadTimeout'),
        (httpx2.ConnectError, 'refused fixture-token-value', 'ConnectError: refused <redacted>'),
    ],
)
async def test_transport_error_names_type_and_scrubs_message(
    target_server: FixtureServer,
    tmp_path: Path,
    download: bool,
    error: type[httpx2.TransportError],
    message: str,
    detail: str,
) -> None:
    def fail(request: httpx2.Request) -> httpx2.Response:
        raise error(message, request=request)

    async with _stub_client(target_server, fail, secrets=('fixture-token-value',)) as client:
        with pytest.raises(PartexError) as failed:
            if download:
                await client.download_asset(_url(target_server), dest_dir=tmp_path)
            else:
                await client.request('GET', _url(target_server))

    assert str(failed.value).endswith(f' failed: {detail}')


@pytest.mark.parametrize('download', [False, True])
async def test_target_span_records_pre_send_failures(
    target_server: FixtureServer,
    in_memory_span_exporter: InMemorySpanExporter,
    tmp_path: Path,
    download: bool,
) -> None:
    def dns_fail(host: str) -> str:
        raise OSError('private resolver diagnostic')

    def unexpected_send(request: httpx2.Request) -> httpx2.Response:
        pytest.fail('refused request reached the transport')

    engagement = engagement_for(target_server, hosts=['fixture.test'], ports=[target_server.port], max_requests=1)
    async with ScopedHttpClient(
        engagement, resolver=dns_fail, transport=httpx2.MockTransport(unexpected_send)
    ) as client:
        url = _url(target_server, '/api/x?key=private-query-value')
        if not download:
            with pytest.raises(ScopeViolation):
                await client.request('POST', url, headers={'X-Private': 'private-header-value'}, body='private-body')
        for error in (PartexError, BudgetExhausted):
            with pytest.raises(error) as exc:
                if download:
                    await client.download_asset(url, dest_dir=tmp_path)
                else:
                    await client.request('GET', url)
            assert type(exc.value) is error
        assert client.requests_spent == 0

    spans = in_memory_span_exporter.get_finished_spans()
    codes = (
        ['dns-resolution', 'budget-exhausted'] if download else ['scope-invalid', 'dns-resolution', 'budget-exhausted']
    )
    for span, code in zip(spans, codes, strict=True):
        assert span.attributes is not None
        assert span.attributes['failure_stage'] == 'pre_send'
        assert span.attributes['rule_code'] == code
        if code == 'scope-invalid':
            assert span.attributes['refusal_kind'] == 'method'
        assert 'request_failed' not in span.attributes
        assert 'private-' not in span.to_json()
        assert not span.events


async def test_target_span_keeps_substituted_transport_error_class(
    target_server: FixtureServer, in_memory_span_exporter: InMemorySpanExporter
) -> None:
    secret = 'private-substituted-credential'

    def fail(request: httpx2.Request) -> httpx2.Response:
        assert request.url.params['key'] == secret
        raise httpx2.ConnectError(f'private failure: {request.url}', request=request)

    async with _stub_client(target_server, fail) as client:
        client.credentials.set('PARTEX_CRED_TEST', secret)
        with pytest.raises(PartexError) as exc:
            await client.request('GET', _url(target_server, '/api/x?key={{cred:PARTEX_CRED_TEST}}'), substitute=True)
        assert exc.value.__cause__ is None
        assert exc.value.__suppress_context__
        assert secret not in str(exc.value)

    (span,) = in_memory_span_exporter.get_finished_spans()
    assert span.attributes is not None
    assert span.attributes['error_type'] == 'ConnectError'
    assert span.attributes['request_failed'] is True
    assert 'private' not in span.to_json()
    assert not span.events


@pytest.mark.parametrize('status', [302, 404, 503])
async def test_target_span_treats_http_status_consistently(
    target_server: FixtureServer,
    in_memory_span_exporter: InMemorySpanExporter,
    tmp_path: Path,
    status: int,
) -> None:
    async with _stub_client(target_server, lambda request: httpx2.Response(status)) as client:
        await client.request('GET', _url(target_server))
        with pytest.raises(PartexError, match=f'HTTP {status}'):
            await client.download_asset(_url(target_server), dest_dir=tmp_path)

    request, download = in_memory_span_exporter.get_finished_spans()
    for span in (request, download):
        assert span.attributes is not None
        assert span.attributes['status_code'] == status
        assert 'request_failed' not in span.attributes
        assert 'failure_stage' not in span.attributes
        assert span.status.status_code == StatusCode.UNSET
        assert not span.events


@pytest.mark.parametrize('download', [False, True])
async def test_target_span_distinguishes_capture_failure(
    target_server: FixtureServer,
    in_memory_span_exporter: InMemorySpanExporter,
    tmp_path: Path,
    download: bool,
) -> None:
    async def fail_capture(evidence: HttpEvidence | ArtifactEvidence) -> None:
        raise OSError('private write diagnostic')

    engagement = engagement_for(target_server, hosts=['fixture.test'], ports=[target_server.port])
    async with ScopedHttpClient(
        engagement,
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(lambda request: httpx2.Response(200, text='body')),
        on_capture=fail_capture,
        on_artifact=fail_capture,
    ) as client:
        with pytest.raises(OSError, match='private write diagnostic'):
            if download:
                await client.download_asset(_url(target_server), dest_dir=tmp_path)
            else:
                await client.request('GET', _url(target_server))

    (span,) = in_memory_span_exporter.get_finished_spans()
    assert span.attributes is not None
    assert span.attributes['status_code'] == 200
    assert span.attributes['failure_stage'] == 'capture'
    assert span.attributes['error_type'] == 'OSError'
    assert 'request_failed' not in span.attributes
    assert span.status.status_code == StatusCode.ERROR
    assert 'private write diagnostic' not in span.to_json()
    assert not span.events


async def test_target_spans_distinguish_scheme_port_and_query_keys_without_values(
    target_server: FixtureServer, in_memory_span_exporter: InMemorySpanExporter
) -> None:
    """Two requests to the same host on different ports/schemes produce distinguishable spans with keys only (#269)."""
    eng = engagement_for(target_server, hosts=['fixture.test'], ports=[80, 8080, 443])

    def reply(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, text='ok')

    async with ScopedHttpClient(
        eng,
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(reply),
    ) as client:
        await client.request('GET', 'http://fixture.test/TMI/v1/gateway?z=secret-z&get=secret-all&a=1')
        await client.request('GET', 'http://fixture.test:8080/TMI/v1/gateway')
        await client.request('GET', 'https://fixture.test/TMI/v1/gateway')

    spans = in_memory_span_exporter.get_finished_spans()
    assert len(spans) == 3
    signatures = [
        (
            sp.attributes['scheme'],
            sp.attributes['host'],
            sp.attributes['port'],
            sp.attributes['target_path'],
            json.loads(str(sp.attributes['target_query_keys'])),
            sp.attributes['logfire.msg'],
        )
        for sp in spans
        if sp.attributes is not None
    ]
    assert signatures == [
        (
            'http',
            'fixture.test',
            80,
            '/TMI/v1/gateway',
            ['a', 'get', 'z'],
            'target request GET http://fixture.test:80/TMI/v1/gateway',
        ),
        (
            'http',
            'fixture.test',
            8080,
            '/TMI/v1/gateway',
            [],
            'target request GET http://fixture.test:8080/TMI/v1/gateway',
        ),
        (
            'https',
            'fixture.test',
            443,
            '/TMI/v1/gateway',
            [],
            'target request GET https://fixture.test:443/TMI/v1/gateway',
        ),
    ]
    dumped = json.dumps([dict(sp.attributes or {}) for sp in spans])
    assert 'secret-z' not in dumped and 'secret-all' not in dumped


async def test_target_span_keeps_auth_and_secret_named_paths_with_default_scrubbing(
    target_server: FixtureServer, tmp_path: Path
) -> None:
    """Default Logfire scrubbing does not blank pre-scrubbed URL paths like ``/api/oauth/authorize`` (#269)."""
    log_path = tmp_path / 'paths.jsonl'
    configure_telemetry(log_path=log_path, remote=False, service_version='test')
    secret_val = 'real-secret-tok-999'

    try:
        async with _stub_client(
            target_server,
            lambda request: httpx2.Response(200, text='ok'),
            secrets=(secret_val,),
        ) as client:
            await client.request('GET', _url(target_server, '/api/oauth/authorize?client_secret=drop-me'))
            await client.request('GET', _url(target_server, '/link-secret.js'))
            await client.request('GET', _url(target_server, f'/tokens/{secret_val}'))
        raw_log = log_path.read_text()
    finally:
        logfire.configure(send_to_logfire=False, console=False)

    records = [
        json.loads(line)
        for line in raw_log.splitlines()
        if json.loads(line)['name'] == 'target request {method} {scheme}://{host}:{port}{target_path}'
    ]
    assert [r['attributes']['target_path'] for r in records] == [
        '/api/oauth/authorize',
        '/link-secret.js',
        '[redacted]',
    ]
    assert json.loads(records[0]['attributes']['target_query_keys']) == ['client_secret']
    assert '/api/oauth/authorize' in records[0]['attributes']['logfire.msg']
    assert '/link-secret.js' in records[1]['attributes']['logfire.msg']
    assert 'drop-me' not in raw_log and secret_val not in raw_log


async def test_large_body_is_truncated_at_the_cap(target_server: FixtureServer) -> None:
    from partex.target import MAX_BODY_BYTES

    big = b'a' * (MAX_BODY_BYTES * 4)
    async with _stub_client(target_server, lambda request: httpx2.Response(200, content=big)) as client:
        evidence = await client.request('GET', _url(target_server))
    response = evidence.http.response
    assert response.body is not None and len(response.body) == MAX_BODY_BYTES
    assert response.body_note == 'truncated'


async def test_body_exactly_at_the_cap_is_complete(target_server: FixtureServer) -> None:
    from partex.target import MAX_BODY_BYTES

    exact = b'b' * MAX_BODY_BYTES
    async with _stub_client(target_server, lambda request: httpx2.Response(200, content=exact)) as client:
        evidence = await client.request('GET', _url(target_server))
    assert evidence.http.response.body_note is None
    assert len(evidence.http.response.body or '') == MAX_BODY_BYTES


async def test_truncation_inside_a_multibyte_character_keeps_the_text(target_server: FixtureServer) -> None:
    from partex.target import MAX_BODY_BYTES

    body = ('é' * MAX_BODY_BYTES).encode()  # 2 bytes each: the cap lands mid-character half the time
    async with _stub_client(target_server, lambda request: httpx2.Response(200, content=body + b'x')) as client:
        evidence = await client.request('GET', _url(target_server))
    response = evidence.http.response
    assert response.body_note == 'truncated'
    assert response.body is not None and set(response.body) == {'é'}
    assert len(response.body.encode()) <= MAX_BODY_BYTES


async def test_binary_body_is_refused_with_a_note(target_server: FixtureServer) -> None:
    payload = b'\x00\xff\xfe\x00\x01not-text\x00\xff'
    async with _stub_client(target_server, lambda request: httpx2.Response(200, content=payload)) as client:
        evidence = await client.request('GET', _url(target_server))
    assert (evidence.http.response.body, evidence.http.response.body_note) == (None, 'refused')


async def test_gzip_bomb_is_bounded(target_server: FixtureServer) -> None:
    import gzip

    from partex.target import MAX_BODY_BYTES

    bomb = gzip.compress(b'0' * (64 * 1024 * 1024))  # 64 MiB of zeros, ~64 KiB on the wire
    handler = lambda request: httpx2.Response(200, content=bomb, headers=[('Content-Encoding', 'gzip')])
    async with _stub_client(target_server, handler) as client:
        evidence = await client.request('GET', _url(target_server))
    assert evidence.http.response.body_note == 'truncated'
    assert len(evidence.http.response.body or '') == MAX_BODY_BYTES


async def test_response_stream_is_closed(target_server: FixtureServer) -> None:
    closed: list[bool] = []

    class Tracked(httpx2.AsyncByteStream):
        async def __aiter__(self):  # type: ignore[override]
            yield b'x' * 10

        async def aclose(self) -> None:
            closed.append(True)

    async with _stub_client(target_server, lambda request: httpx2.Response(200, stream=Tracked())) as client:
        await client.request('GET', _url(target_server))
    assert closed == [True]


async def test_target_issued_cookies_and_credential_headers_are_secret(target_server: FixtureServer) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            headers=[
                ('Set-Cookie', 'sid=server-issued-token; Path=/; Secure; HttpOnly'),
                ('Set-Cookie', 'theme=dark'),
                ('Content-Type', 'text/plain'),
            ],
            text='ok',
        )

    async with _stub_client(target_server, handler) as client:  # no engagement secrets configured
        evidence = await client.request(
            'GET',
            _url(target_server),
            headers=[('Authorization', 'Bearer model-typed-token'), ('Cookie', 'sid=old'), ('Accept', '*/*')],
        )
    redacted = redact(evidence)
    assert isinstance(redacted, HttpEvidence)
    dumped = redacted.model_dump_json()
    for secret in ('server-issued-token', 'model-typed-token', 'sid=old'):
        assert secret not in dumped
    # Value-only: cookie names and attributes stay visible to checks and reviewers.
    assert get_all(redacted.http.response.headers, 'set-cookie') == [
        'sid=<redacted>; Path=/; Secure; HttpOnly',
        'theme=<redacted>',
    ]
    assert get_header(redacted.http.request.headers, 'cookie') == 'sid=<redacted>'
    assert get_header(redacted.http.request.headers, 'accept') == '*/*'
    # Storage keeps cleartext for replay (§5): only the export/model boundary redacts.
    assert (
        get_header(evidence.http.response.headers, 'set-cookie') == 'sid=server-issued-token; Path=/; Secure; HttpOnly'
    )


async def test_control_character_text_is_refused(target_server: FixtureServer) -> None:
    """Valid UTF-8 that is mostly control characters is binary in disguise: refused, not stored."""
    payload = ('\x01\x02\x03\x04' * 50 + 'hi').encode()
    async with _stub_client(target_server, lambda request: httpx2.Response(200, content=payload)) as client:
        evidence = await client.request('GET', _url(target_server))
    assert (evidence.http.response.body, evidence.http.response.body_note) == (None, 'refused')


async def test_default_scrubbing_redacts_unregistered_tokens_in_target_paths(
    target_server: FixtureServer, tmp_path: Path
) -> None:
    """Route words survive, but runtime tokens that were never registered as secrets do not on remote Logfire (#290, #415)."""
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    log_path = tmp_path / 'tokens.jsonl'
    remote_exporter = InMemorySpanExporter()
    configure_telemetry(
        log_path=log_path,
        remote=False,
        service_version='test',
        remote_processors=[SimpleSpanProcessor(remote_exporter)],
    )
    jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl'
    try:
        async with _stub_client(target_server, lambda request: httpx2.Response(200, text='ok')) as client:
            await client.request('GET', _url(target_server, f'/api/session/{jwt}'))
            await client.request('GET', _url(target_server, '/app;jsessionid=8F3A2B9C1D'))
    finally:
        logfire.configure(send_to_logfire=False, console=False)
    remote_spans = [
        sp for sp in remote_exporter.get_finished_spans() if sp.name.startswith('target request ') and sp.attributes
    ]
    paths = [str(sp.attributes['target_path']) for sp in remote_spans if sp.attributes is not None]
    assert paths == ['/api/session/[redacted]', '/app;[redacted]']
    dumped_remote = json.dumps([sp.to_json() for sp in remote_spans])
    assert jwt not in dumped_remote and '8F3A2B9C1D' not in dumped_remote


@pytest.mark.parametrize('content', [False, True])
async def test_remote_scrubbing_redacts_keyword_free_token_paths_while_local_jsonl_keeps_them(
    target_server: FixtureServer, tmp_path: Path, content: bool
) -> None:
    """Remote Logfire scrubs keyword-free target_path and logfire.msg unconditionally (#496); local keeps them (#415)."""
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    from partex.telemetry import bind_session_secrets

    log_path = tmp_path / f'keyword-free-{content}.jsonl'
    remote_exporter = InMemorySpanExporter()
    configure_telemetry(
        log_path=log_path,
        remote=False,
        service_version='test',
        content=content,
        remote_processors=[SimpleSpanProcessor(remote_exporter)],
    )
    jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl'
    registered_secret = 'registered-tok-496'
    routes = (
        f'/api/verify/{jwt}',
        '/files/42',
        '/files/report;v=998877',
        '/api/oauth/authorize',
        f'/api/verify/{registered_secret}',
    )
    try:
        with bind_session_secrets(lambda: (registered_secret,)):
            async with _stub_client(
                target_server, lambda request: httpx2.Response(200, text='ok'), secrets=(registered_secret,)
            ) as client:
                for route in routes:
                    await client.request('GET', _url(target_server, route))
    finally:
        logfire.configure(send_to_logfire=False, console=False)

    expected_remote = [
        '/api/verify/[redacted]',
        '/files/[redacted]',
        '/files/report;[redacted]',
        '/api/oauth/authorize',
        '[redacted]',
    ]
    remote_spans = [
        sp for sp in remote_exporter.get_finished_spans() if sp.name.startswith('target request ') and sp.attributes
    ]
    assert [str((sp.attributes or {})['target_path']) for sp in remote_spans] == expected_remote
    for sp, expected_path in zip(remote_spans, expected_remote, strict=True):
        assert str((sp.attributes or {})['logfire.msg']).endswith(expected_path)
    dumped_remote = json.dumps([sp.to_json() for sp in remote_spans])
    for forbidden in (jwt, '/files/42', '998877', registered_secret):
        assert forbidden not in dumped_remote

    raw_local = log_path.read_text(encoding='utf-8')
    local_spans = [
        record for line in raw_local.splitlines() if (record := json.loads(line))['name'].startswith('target request ')
    ]
    expected_local = [
        f'/api/verify/{jwt}',
        '/files/42',
        '/files/report;v=998877',
        '/api/oauth/authorize',
        '[redacted]',
    ]
    assert [s['attributes']['target_path'] for s in local_spans] == expected_local
    for sp, expected_path in zip(local_spans, expected_local, strict=True):
        assert sp['attributes']['logfire.msg'].endswith(expected_path)
    assert registered_secret not in raw_local


async def test_cancelled_request_is_not_marked_as_an_error(
    target_server: FixtureServer, in_memory_span_exporter: InMemorySpanExporter
) -> None:
    async def hang(request: httpx2.Request) -> httpx2.Response:
        await anyio.sleep(10)
        return httpx2.Response(200)

    async with _stub_client(target_server, hang) as client:
        with anyio.move_on_after(0.05):
            await client.request('GET', _url(target_server, '/slow'))

    (span,) = in_memory_span_exporter.get_finished_spans()
    assert span.attributes is not None and span.attributes['request_cancelled'] is True
    assert 'error_type' not in span.attributes
    assert span.status.status_code != StatusCode.ERROR


async def test_request_budget_amendment_changes_only_max_requests_and_is_shared() -> None:
    """#319: handles sharing one RequestBudget all see the new ceiling; nothing else may change with it."""

    def ok(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, text='ok')

    engagement = Engagement.model_validate(
        {
            'target': {'name': 'x', 'base_url': 'http://app.test/'},
            'scope': {'hosts': ['app.test'], 'path_prefixes': ['/'], 'max_rps': 64, 'max_requests': 1},
            'authorization': {'attestation': 'hermetic', 'operator': 'test'},
        }
    )
    budget = RequestBudget(1, 64)
    options: dict[str, Any] = {'resolver': lambda host: '127.0.0.1', 'budget': budget}
    async with (
        ScopedHttpClient(engagement, transport=httpx2.MockTransport(ok), **options) as primary,
        ScopedHttpClient(engagement, transport=httpx2.MockTransport(ok), **options) as role,
    ):
        await primary.request('GET', 'http://app.test/')
        with pytest.raises(BudgetExhausted):
            await role.request('GET', 'http://app.test/')

        scope = engagement.scope
        for bad in (
            scope,  # unchanged
            scope.model_copy(update={'max_requests': 100_001}),
            scope.model_copy(update={'max_requests': 5, 'max_rps': 8}),
            scope.model_copy(update={'max_requests': 5, 'hosts': ['app.test', 'other.test']}),
        ):
            with pytest.raises(ScopeViolation):
                primary.set_request_budget(bad)
        assert budget.max_requests == 1

        primary.set_request_budget(scope.model_copy(update={'max_requests': 2}))
        await role.request('GET', 'http://app.test/')
        with pytest.raises(BudgetExhausted):
            await primary.request('GET', 'http://app.test/')


async def test_cookies_stay_with_the_hostname_that_set_them_despite_dns_pinning() -> None:
    """#329: the cookie jar sees the requested hostname, never the pinned address two hosts may share."""
    wire: list[tuple[str, str, str | None, str | None]] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        wire.append(
            (
                request.url.host,
                request.headers['host'],
                request.extensions.get('sni_hostname'),
                request.headers.get('cookie'),
            )
        )
        headers = {'Set-Cookie': 'sid=abc; Path=/'} if request.url.path == '/login' else {}
        return httpx2.Response(200, headers=headers, text='ok')

    engagement = Engagement.model_validate(
        {
            'target': {'name': 'x', 'base_url': 'https://app.test/'},
            'scope': {'hosts': ['app.test', 'other.test'], 'path_prefixes': ['/'], 'max_rps': 64, 'max_requests': 9},
            'authorization': {'attestation': 'hermetic', 'operator': 'test'},
        }
    )
    async with ScopedHttpClient(
        engagement, resolver=lambda host: '127.0.0.1', transport=httpx2.MockTransport(respond)
    ) as client:
        await client.request('GET', 'https://app.test/login')
        replayed = await client.request('GET', 'https://app.test/me')
        await client.request('GET', 'https://other.test/me')

    assert wire == [
        ('127.0.0.1', 'app.test', 'app.test', None),
        ('127.0.0.1', 'app.test', 'app.test', 'sid=abc'),
        ('127.0.0.1', 'other.test', 'other.test', None),
    ]
    assert replayed.http.request.url == 'https://app.test/me'
    redacted = redact(replayed)
    assert isinstance(redacted, HttpEvidence)
    assert get_header(redacted.http.request.headers, 'cookie') == 'sid=<redacted>'


async def test_explicit_cookie_header_is_sent_together_with_the_sessions_cookies() -> None:
    """#381: a supplied session cookie goes out with the cookies the session already holds for that host."""
    wire: list[tuple[str, str | None]] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        wire.append((request.headers['host'], request.headers.get('cookie')))
        headers = {'Set-Cookie': 'csrftoken=abc; Path=/'} if request.url.path == '/' else {}
        return httpx2.Response(200, headers=headers, text='ok')

    engagement = Engagement.model_validate(
        {
            'target': {'name': 'x', 'base_url': 'https://app.test/'},
            'scope': {
                'hosts': ['app.test', 'other.test'],
                'path_prefixes': ['/'],
                'max_rps': 64,
                'max_requests': 9,
            },
            'authorization': {'attestation': 'hermetic', 'operator': 'test'},
        }
    )
    captured: list[HttpEvidence] = []

    async def keep(evidence: HttpEvidence) -> None:
        captured.append(evidence)

    async with ScopedHttpClient(
        engagement,
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(respond),
        credentials=CredentialStore({'PARTEX_CRED_PW': _PASSWORD}),
        on_capture=keep,
    ) as client:
        await client.request('GET', 'https://app.test/')  # the jar now holds csrftoken for app.test
        await client.request('GET', 'https://app.test/me')
        # A credentialed cookie: the session's cookie is sent too.
        supplied = await client.request(
            'GET', 'https://app.test/me', headers={'Cookie': 'session=' + '{{cred:PARTEX_CRED_PW}}'}, substitute=True
        )
        # The approval preview shows the same merged header, with the caller's template.
        preview = preview_request_headers(client, 'GET', 'https://app.test/me', headers={'Cookie': 'session=xyz'})
        assert get_header(preview, 'cookie') == 'csrftoken=abc; session=xyz'
        # An explicitly named cookie replaces the session's cookie of the same name.
        await client.request('GET', 'https://app.test/me', headers={'Cookie': 'csrftoken=zzz; other=1'})
        # The session's cookies stay with the host that set them.
        await client.request('GET', 'https://other.test/me', headers={'Cookie': 'session=xyz'})

    assert wire == [
        ('app.test', None),
        ('app.test', 'csrftoken=abc'),
        ('app.test', f'csrftoken=abc; session={_PASSWORD}'),
        ('app.test', 'csrftoken=zzz; other=1'),
        ('other.test', 'session=xyz'),
    ]
    # Evidence shows the cookie the caller named as its template, beside the session's other cookie,
    # and never the credential value; the whole header is marked as a secret field.
    cookie_index = next(i for i, (name, _) in enumerate(supplied.http.request.headers) if name.lower() == 'cookie')
    assert supplied.http.request.headers[cookie_index][1] == 'csrftoken=abc; session={{cred:PARTEX_CRED_PW}}'
    assert f'$.http.request.headers[{cookie_index}][1]' in supplied.secret_fields
    assert _PASSWORD not in supplied.model_dump_json()


@pytest.mark.parametrize('value', ['', ';'])
async def test_cookie_header_naming_no_cookie_is_recorded_as_empty(value: str) -> None:
    """With no session cookie either, the sent header is empty and evidence must still be recorded (#381)."""
    engagement = Engagement.model_validate(
        {
            'target': {'name': 'x', 'base_url': 'https://app.test/'},
            'scope': {'hosts': ['app.test'], 'path_prefixes': ['/'], 'max_rps': 64, 'max_requests': 9},
            'authorization': {'attestation': 'hermetic', 'operator': 'test'},
        }
    )
    transport = httpx2.MockTransport(lambda request: httpx2.Response(200, text='ok'))

    async with ScopedHttpClient(engagement, resolver=lambda host: '127.0.0.1', transport=transport) as client:
        evidence = await client.request('GET', 'https://app.test/', headers={'Cookie': value})

    assert get_header(evidence.http.request.headers, 'cookie') == ''


async def test_follow_redirect_uses_rotated_jar_cookies_and_strips_cross_origin_credentials() -> None:
    """Redirect follow lets the jar supply updated/domain-scoped cookies and strips cross-origin Authorization."""
    wire: list[tuple[str, str, str | None, str | None, str | None]] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        wire.append(
            (
                request.headers['host'],
                request.url.path,
                request.headers.get('cookie'),
                request.headers.get('authorization'),
                request.headers.get('content-type'),
            )
        )
        match request.url.path:
            case '/pre':
                return httpx2.Response(200, headers={'Set-Cookie': 'sid=preauth; Path=/'}, text='ok')
            case '/login':
                return httpx2.Response(303, headers={'Location': '/me', 'Set-Cookie': 'sid=authed; Path=/'}, text='')
            case '/jump':
                return httpx2.Response(302, headers={'Location': 'http://other.test/land'}, text='')
            case _:
                return httpx2.Response(200, text='ok')

    engagement = Engagement.model_validate(
        {
            'target': {'name': 'x', 'base_url': 'http://app.test/'},
            'scope': {
                'hosts': ['app.test', 'other.test'],
                'path_prefixes': ['/'],
                'allowed_methods': ['GET', 'HEAD', 'OPTIONS', 'POST'],
                'max_write_requests': 3,
                'max_rps': 64,
                'max_requests': 10,
            },
            'authorization': {'attestation': 'hermetic', 'operator': 'test'},
        }
    )
    async with ScopedHttpClient(
        engagement, resolver=lambda host: '127.0.0.1', transport=httpx2.MockTransport(respond)
    ) as client:
        await client.request('GET', 'http://app.test/pre')
        login = await client.request(
            'POST',
            'http://app.test/login',
            headers={'Authorization': 'Bearer role-a', 'Content-Type': 'application/json'},
            body='{}',
        )
        await client.follow_redirect(login)
        jump = await client.request('GET', 'http://app.test/jump', headers={'Authorization': 'Bearer role-a'})
        await client.follow_redirect(jump)

    assert wire == [
        ('app.test', '/pre', None, None, None),
        ('app.test', '/login', 'sid=preauth', 'Bearer role-a', 'application/json'),
        ('app.test', '/me', 'sid=authed', 'Bearer role-a', None),
        ('app.test', '/jump', 'sid=authed', 'Bearer role-a', None),
        ('other.test', '/land', None, None, None),
    ]


async def test_credential_tally_counts_credentialed_requests_and_target_refusals() -> None:
    """#372: a request whose template carried a credential is counted once, and again when the target refuses it."""
    statuses = iter((401, 200, 403))
    refused_then_ok = httpx2.MockTransport(lambda request: httpx2.Response(next(statuses), text='response'))
    header = {'Authorization': 'Bearer {{cred:PARTEX_CRED_PW}}'}

    async with ScopedHttpClient(
        _cred_engagement(),
        resolver=lambda host: '127.0.0.1',
        transport=refused_then_ok,
        credentials=CredentialStore({'PARTEX_CRED_PW': 'fixture-password-value'}),
    ) as client:
        assert client.credential_tally() == (0, 0)
        await client.request('GET', 'http://app.test/me', headers=header, substitute=True)  # 401
        assert client.credential_tally() == (1, 1)
        await client.request('GET', 'http://app.test/me', headers=header, substitute=True)  # 200
        assert client.credential_tally() == (2, 1)


# ── {{cred:NAME}} substitution and redaction (#183) ───────────────────────────

_PASSWORD = 'fake pa"ss/word&1'


def _cred_engagement(**extra: Any) -> Engagement:
    return Engagement.model_validate(
        {
            'target': {'name': 'x', 'base_url': 'http://app.test/'},
            'scope': {
                'hosts': ['app.test'],
                'path_prefixes': ['/'],
                'max_rps': 64,
                'max_requests': 20,
                'allowed_methods': ['GET', 'POST'],
                'max_write_requests': 5,
            },
            'authorization': {'attestation': 'hermetic', 'operator': 'test'},
            **extra,
        }
    )


@pytest.mark.parametrize(
    ('content_type', 'template', 'expected'),
    [
        ('application/json', '{"p":"{{cred:PARTEX_CRED_PW}}"}', '{"p":"fake pa\\"ss/word&1"}'),
        ('application/x-www-form-urlencoded', 'p={{cred:PARTEX_CRED_PW}}', 'p=fake+pa%22ss%2Fword%261'),
        ('text/plain', 'p={{cred:PARTEX_CRED_PW}}', f'p={_PASSWORD}'),
    ],
)
async def test_credentials_are_substituted_on_the_wire_and_never_captured(
    content_type: str, template: str, expected: str
) -> None:
    wire: list[httpx2.Request] = []

    def echo(request: httpx2.Request) -> httpx2.Response:
        wire.append(request)
        return httpx2.Response(200, headers={'X-Echo': _PASSWORD}, text=request.content.decode() + ' ' + _PASSWORD)

    captured: list[HttpEvidence] = []

    async def keep(evidence: HttpEvidence) -> None:
        captured.append(evidence)

    async with ScopedHttpClient(
        _cred_engagement(),
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(echo),
        credentials=CredentialStore({'PARTEX_CRED_PW': _PASSWORD}),
        on_capture=keep,
    ) as client:
        evidence = await client.request(
            'POST',
            'http://app.test/login?t={{cred:PARTEX_CRED_PW}}&keep=1',
            headers={'Content-Type': content_type, 'X-Token': 'v1 {{cred:PARTEX_CRED_PW}}'},
            body=template,
            substitute=True,
        )

    (sent,) = wire
    assert sent.content.decode() == expected
    assert sent.url.params['t'] == _PASSWORD and sent.url.params['keep'] == '1'
    assert sent.headers['x-token'] == f'v1 {_PASSWORD}'
    assert captured == [evidence]
    assert evidence.http.request.url == 'http://app.test/login?t={{cred:PARTEX_CRED_PW}}&keep=1'
    assert evidence.http.request.body == template
    assert get_header(evidence.http.request.headers, 'x-token') == 'v1 {{cred:PARTEX_CRED_PW}}'
    dumped = evidence.model_dump_json()
    for form in ('fake pa', 'fake+pa', 'fake%20pa'):
        assert form not in dumped


@pytest.mark.parametrize(
    ('url', 'headers', 'body'),
    [
        ('http://app.test/?t={{cred:PARTEX_CRED_NOPE}}', {}, None),
        ('http://app.test/?t={{cred:HOME}}', {}, None),
        ('http://app.test/{{cred:PARTEX_CRED_PW}}', {}, None),
        ('http://app.test/', {'{{cred:PARTEX_CRED_PW}}': 'x'}, None),
        ('http://app.test/', {'X': '{{cred:PARTEX_CRED_NL}}'}, None),
    ],
)
async def test_a_refused_placeholder_sends_and_spends_nothing(url: str, headers: dict[str, str], body: None) -> None:
    def unreachable(request: httpx2.Request) -> httpx2.Response:
        raise AssertionError('nothing may be sent')

    store = CredentialStore({'PARTEX_CRED_PW': _PASSWORD, 'PARTEX_CRED_NL': 'line\r\nInjected: 1'})
    async with ScopedHttpClient(
        _cred_engagement(),
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(unreachable),
        credentials=store,
    ) as client:
        with pytest.raises(PartexError) as refused:
            await client.request('GET', url, headers=headers, body=body, substitute=True)
        assert client.budget.requests_remaining == 20
    assert _PASSWORD not in str(refused.value) and 'Injected' not in str(refused.value)


async def test_placeholders_stay_literal_unless_the_caller_asks_for_substitution() -> None:
    wire: list[str] = []

    def ok(request: httpx2.Request) -> httpx2.Response:
        wire.append(request.content.decode())
        return httpx2.Response(200)

    async with ScopedHttpClient(
        _cred_engagement(),
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(ok),
        credentials=CredentialStore({'PARTEX_CRED_PW': _PASSWORD}),
    ) as client:
        await client.request('POST', 'http://app.test/', body='{{cred:PARTEX_CRED_PW}}')
    assert wire == ['{{cred:PARTEX_CRED_PW}}']


async def test_every_client_redacts_engagement_credentials_without_being_told(monkeypatch: pytest.MonkeyPatch) -> None:
    """The live session, ``test`` and ``verify`` clients pass no ``secrets=``."""
    monkeypatch.setenv('PARTEX_CRED_SESSION', 'fake-session-value')
    engagement = _cred_engagement(credentials={'session': 'PARTEX_CRED_SESSION'})
    async with ScopedHttpClient(
        engagement,
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(lambda request: httpx2.Response(200, text='got fake-session-value')),
    ) as client:
        evidence = await client.request('POST', 'http://app.test/', headers={'X-S': 'fake-session-value'}, body='ok')
    redacted = redact(evidence)
    assert isinstance(redacted, HttpEvidence)
    assert get_header(redacted.http.request.headers, 'x-s') == '<redacted>'
    assert evidence.http.response.body == 'got <redacted>'


def test_credential_store_validates_names_and_keeps_replaced_values_redacted() -> None:
    store = CredentialStore()
    for name, value in (('HOME', 'long-enough'), ('PARTEX_CRED_X', 'abc')):
        with pytest.raises(PartexError):
            store.set(name, value)
    store.set('PARTEX_CRED_X', 'first-value')
    store.set('PARTEX_CRED_X', 'second-value')
    assert store.clear('PARTEX_CRED_X') and not store.clear('PARTEX_CRED_X')
    assert store.names() == () and {'first-value', 'second-value'} <= set(store.secrets())
    store.set('PARTEX_CRED_Y', 'visible-nowhere')
    assert 'visible-nowhere' not in repr(store)


def test_credential_store_ephemeral_otp_lifecycle() -> None:
    """#396: ephemeral credentials retire after use and stay redacted for the whole run."""
    store = CredentialStore()
    store.set(DEFAULT_OTP_NAME, '123456', ephemeral=True)
    assert store.is_ephemeral(DEFAULT_OTP_NAME)
    assert store.names() == (DEFAULT_OTP_NAME,)

    # Replacing an ephemeral value keeps the previous code on the redaction list.
    store.set(DEFAULT_OTP_NAME, '654321', ephemeral=True)
    assert store.is_ephemeral(DEFAULT_OTP_NAME)
    assert {'123456', '654321'} <= set(store.secrets())

    # Durable credentials are unaffected by retire_ephemeral.
    store.set('PARTEX_CRED_SESSION', 'durable-session')
    assert not store.is_ephemeral('PARTEX_CRED_SESSION')
    assert store.retire_ephemeral([DEFAULT_OTP_NAME, 'PARTEX_CRED_SESSION']) == (DEFAULT_OTP_NAME,)
    assert store.names() == ('PARTEX_CRED_SESSION',)
    assert not store.is_ephemeral(DEFAULT_OTP_NAME)
    assert {'123456', '654321'} <= set(store.secrets())

    # Re-setting as durable clears any ephemeral mark.
    store.set(DEFAULT_OTP_NAME, '999888', ephemeral=True)
    store.set(DEFAULT_OTP_NAME, '777666', ephemeral=False)
    assert not store.is_ephemeral(DEFAULT_OTP_NAME)
    assert store.retire_ephemeral([DEFAULT_OTP_NAME]) == ()
    assert DEFAULT_OTP_NAME in store.names()


async def test_ephemeral_otp_retires_only_after_a_sent_request_and_stays_redacted() -> None:
    """#396: preview and refused sends do not burn an OTP; a sent request retires it and scrubs echoes."""
    otp = '482910'
    wire: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        wire.append(request.content.decode())
        return httpx2.Response(200, text=f'verified {otp}')

    store = CredentialStore()
    store.set(DEFAULT_OTP_NAME, otp, ephemeral=True)
    async with ScopedHttpClient(
        _cred_engagement(),
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(handler),
        credentials=store,
    ) as client:
        # Previewing does not retire the code.
        uses, revisions = preview_credentials(client, 'http://app.test/mfa', body='{"otp": "{{cred:PARTEX_CRED_OTP}}"}')
        assert uses == (f'{DEFAULT_OTP_NAME} (body)',)
        assert store.names() == (DEFAULT_OTP_NAME,)

        # A refused send (out of scope) does not retire the code.
        with pytest.raises(ScopeViolation):
            await client.request(
                'POST',
                'http://evil.test/mfa',
                headers={'Content-Type': 'application/json'},
                body='{"otp": "{{cred:PARTEX_CRED_OTP}}"}',
                substitute=True,
                credential_revisions=revisions,
            )
        assert store.names() == (DEFAULT_OTP_NAME,)

        # First real send substitutes the code, scrubs echoed OTP, and retires it.
        evidence = await client.request(
            'POST',
            'http://app.test/mfa',
            headers={'Content-Type': 'application/json'},
            body='{"otp": "{{cred:PARTEX_CRED_OTP}}"}',
            substitute=True,
            credential_revisions=revisions,
        )
        assert wire == [f'{{"otp": "{otp}"}}']
        assert store.names() == ()
        assert otp not in evidence.model_dump_json()
        assert evidence.http.response.body == 'verified <redacted>'

        # Second attempt with the same placeholder fails closed as credential-missing.
        with pytest.raises(PartexError) as refused:
            await client.request(
                'POST',
                'http://app.test/mfa',
                headers={'Content-Type': 'application/json'},
                body='{"otp": "{{cred:PARTEX_CRED_OTP}}"}',
                substitute=True,
            )
        assert refused.value.rule_code == 'credential-missing'
        assert len(wire) == 1


@pytest.mark.parametrize('fail_on', ['read', 'close'])
async def test_ephemeral_otp_retires_when_response_stream_errors_after_headers(fail_on: str) -> None:
    """#396: response headers mean the server received the request, so body/close errors still retire the OTP."""
    otp = '519204'
    calls = 0

    class FailingStream(httpx2.AsyncByteStream):
        async def __aiter__(self):  # type: ignore[override]
            if fail_on == 'read':
                raise httpx2.ReadError(f'stream dropped after {otp}')
            yield b'ok'

        async def aclose(self) -> None:
            if fail_on == 'close':
                raise httpx2.ReadError(f'close failed after {otp}')

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        return httpx2.Response(200, stream=FailingStream())

    store = CredentialStore()
    store.set(DEFAULT_OTP_NAME, otp, ephemeral=True)
    async with ScopedHttpClient(
        _cred_engagement(),
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(handler),
        credentials=store,
    ) as client:
        with pytest.raises(PartexError) as failed:
            await client.request(
                'POST',
                'http://app.test/mfa',
                headers={'Content-Type': 'application/json'},
                body='{"otp": "{{cred:PARTEX_CRED_OTP}}"}',
                substitute=True,
            )
        assert otp not in str(failed.value)
        assert store.names() == ()
        assert not store.is_ephemeral(DEFAULT_OTP_NAME)
        assert otp in set(store.secrets())

        with pytest.raises(PartexError) as refused:
            await client.request(
                'POST',
                'http://app.test/mfa',
                headers={'Content-Type': 'application/json'},
                body='{"otp": "{{cred:PARTEX_CRED_OTP}}"}',
                substitute=True,
            )
        assert refused.value.rule_code == 'credential-missing'
        assert calls == 1


async def test_custom_auth_and_csrf_header_redaction_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    """#396: auth/CSRF request and response headers are secret_fields (request ones stripped cross-origin);
    redact() masks both sides while raw stored response values stay available for the live tool view."""
    echoed_secret = 'fixture-echoed-cred'
    monkeypatch.setenv('PARTEX_CRED_SESSION', echoed_secret)
    engagement = _cred_engagement(credentials={'session': 'PARTEX_CRED_SESSION'})

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == '/csrf':
            return httpx2.Response(
                200,
                headers=[
                    ('X-CSRF-Token', 'resp-csrf-token'),
                    ('X-XSRF-Token', 'resp-xsrf-token'),
                    ('X-Auth-Token', 'resp-auth-token'),
                    ('X-Echo', echoed_secret),
                    ('Set-Cookie', 'sid=resp-cookie; HttpOnly; Secure'),
                ],
                text='ok',
            )
        return httpx2.Response(302, headers={'Location': 'http://other.test/next'})

    async with ScopedHttpClient(
        engagement,
        resolver=lambda host: '127.0.0.1',
        transport=httpx2.MockTransport(handler),
    ) as client:
        evidence = await client.request(
            'POST',
            'http://app.test/csrf',
            headers={
                'X-CSRF-Token': 'req-csrf-token',
                'X-XSRF-Token': 'req-xsrf-token',
                'X-Auth-Token': 'req-auth-token',
            },
            body='ok',
        )
        redacted = redact(evidence)
        assert isinstance(redacted, HttpEvidence)
        dumped_redacted = redacted.model_dump_json()
        for header_name in ('x-csrf-token', 'x-xsrf-token', 'x-auth-token'):
            req_idx = next(
                i for i, (name, _) in enumerate(evidence.http.request.headers) if name.lower() == header_name
            )
            resp_idx = next(
                i for i, (name, _) in enumerate(evidence.http.response.headers) if name.lower() == header_name
            )
            assert f'$.http.request.headers[{req_idx}][1]' in evidence.secret_fields
            assert f'$.http.response.headers[{resp_idx}][1]' in evidence.secret_fields
            assert get_header(redacted.http.request.headers, header_name) == '<redacted>'
            assert get_header(redacted.http.response.headers, header_name) == '<redacted>'
        for value in ('resp-csrf-token', 'resp-xsrf-token', 'resp-auth-token'):
            assert value not in dumped_redacted
        # Raw stored evidence retains target-issued values for the live tool view and replay.
        assert get_header(evidence.http.response.headers, 'x-csrf-token') == 'resp-csrf-token'
        assert get_header(evidence.http.response.headers, 'x-xsrf-token') == 'resp-xsrf-token'
        assert get_header(evidence.http.response.headers, 'x-auth-token') == 'resp-auth-token'
        # Response Set-Cookie is still value-redacted and echoed engagement credentials are scrubbed at capture.
        assert get_header(redacted.http.response.headers, 'set-cookie') == 'sid=<redacted>; HttpOnly; Secure'
        assert get_header(evidence.http.response.headers, 'x-echo') == '<redacted>'
        assert get_header(redacted.http.response.headers, 'x-echo') == '<redacted>'

        # Cross-origin redirect drops custom auth and CSRF headers too.
        redirect = await client.request(
            'GET',
            'http://app.test/redir',
            headers={
                'X-CSRF-Token': 'req-csrf-token',
                'X-XSRF-Token': 'req-xsrf-token',
                'X-Auth-Token': 'req-auth-token',
                'X-Keep': 'yes',
            },
        )
        forwarded = dict(client._forwardable_headers(redirect, 'http://other.test/next'))
        lowered = {k.lower(): v for k, v in forwarded.items()}
        assert 'x-csrf-token' not in lowered
        assert 'x-xsrf-token' not in lowered
        assert 'x-auth-token' not in lowered
        assert lowered['x-keep'] == 'yes'


# ── Redacted and templated URLs after capture (#288 follow-up) ────────────────


async def test_url_scrubbing_leaves_scheme_host_and_port_alone(target_server: FixtureServer) -> None:
    async with _stub_client(target_server, lambda request: httpx2.Response(200), secrets=('test',)) as client:
        evidence = await client.request('GET', _url(target_server, '/a/test?q=test'))
    assert evidence.http.request.url == f'http://fixture.test:{target_server.port}/a/<redacted>?q=<redacted>'


@pytest.mark.parametrize('url', ['/x?t=<redacted>', '/x?t=%3Credacted%3E', '/<redacted>/y'])
async def test_a_redacted_url_is_never_sent(target_server: FixtureServer, url: str) -> None:
    def unreachable(request: httpx2.Request) -> httpx2.Response:
        raise AssertionError('nothing may be sent')

    async with _stub_client(target_server, unreachable) as client:
        with pytest.raises(PartexError) as refused:
            await client.request('GET', _url(target_server, url))
        assert refused.value.rule_code == 'url-redacted' and client.requests_spent == 0
