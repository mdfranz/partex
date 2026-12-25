"""Hermetic tests for unified credential expansion/scrubbing and session-scoped telemetry secrets (#413)."""

import json
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

import anyio
import logfire
import pytest
from opentelemetry.context import Context
from opentelemetry.sdk.trace import ReadableSpan, Span, SpanProcessor

from partex.credentials import DEFAULT_OTP_NAME, CredentialStore
from partex.engine import live_session
from partex.models import (
    REDACTED,
    _secrets_pattern,
    carries_secret,
    expand_secrets,
    scrub_secrets,
    scrub_secrets_counted,
    scrub_url,
)
from partex.storage import RunStore
from partex.telemetry import bind_session_secrets, session_secrets


def _write_engagement(
    tmp_path: Path,
    base_url: str,
    port: int,
    *,
    credentials: dict[str, str] | None = None,
    allow_post: bool = False,
) -> Path:
    eng_dir = tmp_path / 'engagement'
    eng_dir.mkdir()
    scope: dict[str, Any] = {
        'hosts': ['127.0.0.1'],
        'path_prefixes': ['/'],
        'ports': [port],
        'max_rps': 64,
        'max_requests': 50,
    }
    if allow_post:
        scope['allowed_methods'] = ['GET', 'HEAD', 'OPTIONS', 'POST']
        scope['max_write_requests'] = 10
    payload: dict[str, Any] = {
        'schema_version': 1,
        'target': {'name': 'fixture-app', 'base_url': base_url + '/'},
        'scope': scope,
        'authorization': {'attestation': 'loopback fixture', 'operator': 'test'},
    }
    if credentials:
        payload['credentials'] = credentials
    (eng_dir / 'engagement.json').write_text(json.dumps(payload), encoding='utf-8')
    return eng_dir


def test_expand_and_scrub_secrets_cover_raw_json_percent_plus_and_longest_first() -> None:
    raw_short = 's3cr3t'
    raw_long = 's3cr3t "alpha"/beta\\end\n2 café'

    expanded = expand_secrets((raw_short, raw_long, ''))
    assert '' not in expanded
    assert list(expanded) == sorted(expanded, key=lambda item: (-len(item), item))
    assert raw_long in expanded
    assert json.dumps(raw_long)[1:-1] in expanded
    assert json.dumps(raw_long, ensure_ascii=False)[1:-1] in expanded

    percent_upper = quote(raw_long, safe='')
    percent_lower = percent_upper.lower()
    # Flip case of alternating percent-escapes to verify mixed hex case within one credential.
    mixed_chars = list(percent_upper)
    for idx, ch in enumerate(mixed_chars):
        if ch == '%' and idx + 2 < len(mixed_chars) and (idx // 3) % 2 == 1:
            mixed_chars[idx + 1] = mixed_chars[idx + 1].lower()
            mixed_chars[idx + 2] = mixed_chars[idx + 2].lower()
    percent_mixed = ''.join(mixed_chars)
    plus_encoded = quote_plus(raw_long)
    json_ascii = json.dumps(raw_long)[1:-1]
    json_utf8 = json.dumps(raw_long, ensure_ascii=False)[1:-1]

    # Even when the caller passes raw strings directly (not CredentialStore.secrets()), every form matches
    # and the longer secret wins over its prefix in every encoding.
    for variant in (raw_long, percent_upper, percent_lower, percent_mixed, plus_encoded, json_ascii, json_utf8):
        sample = f'before={variant}&after=ok'
        assert carries_secret(sample, (raw_short, raw_long))
        assert scrub_secrets(sample, (raw_short, raw_long)) == f'before={REDACTED}&after=ok'

    # Generators work across multi-part helpers like scrub_url without exhausting early.
    url = f'https://user:{quote(raw_long, safe="")}@app.test/callback?tok={plus_encoded}'
    scrubbed_url = scrub_url(url, (item for item in (raw_short, raw_long)))
    assert scrubbed_url == f'https://user:{REDACTED}@app.test/callback?tok={REDACTED}'

    # Expanding in one place only: CredentialStore.secrets() and raw secret tuples build the exact same regex
    # (no 3x/4x re-expansion on quotes or backslashes).
    store = CredentialStore({'PARTEX_CRED_SHORT': raw_short, 'PARTEX_CRED_LONG': raw_long})
    store_pattern = _secrets_pattern(store.secrets())
    raw_pattern = _secrets_pattern((raw_long, raw_short))
    assert store_pattern is not None and raw_pattern is not None
    assert store_pattern.pattern == raw_pattern.pattern


@pytest.mark.parametrize(
    ('secret', 'escaped'),
    [('ab/cd/ef', r'ab\/cd\/ef'), ('café-🌍', r'caf\u00E9-\uD83c\uDf0d')],
)
def test_scrub_alternate_json_spellings_in_text_urls_and_nested_json(secret: str, escaped: str) -> None:
    secrets = (secret,)
    assert carries_secret(escaped, secrets)
    assert scrub_secrets(escaped, secrets) == REDACTED
    assert scrub_url(f'https://app.test/?token={escaped}', secrets) == f'https://app.test/?token={REDACTED}'
    json_body = f'{{"value":"before {escaped} after"}}'
    nested = json.dumps({'body': json_body})
    assert carries_secret(nested, secrets)
    assert json.loads(json.loads(scrub_secrets(nested, secrets))['body']) == {'value': f'before {REDACTED} after'}


@pytest.mark.parametrize('json_body', [r'{"value":"\\/path"}', r'{"value":"\\\/path"}'])
def test_scrub_escaped_slash_preserves_a_preceding_backslash(json_body: str) -> None:
    secrets = ('/path',)
    assert carries_secret(json_body, secrets)
    assert json.loads(scrub_secrets(json_body, secrets)) == {'value': '\\' + REDACTED}

    nested = json.dumps({'body': json_body})
    assert carries_secret(nested, secrets)
    assert json.loads(json.loads(scrub_secrets(nested, secrets))['body']) == {'value': '\\' + REDACTED}


def test_plain_secrets_do_not_build_an_alternate_json_pattern() -> None:
    assert _secrets_pattern(('plain-token',), alternate_json=True) is None


def test_scrub_counts_alternate_and_plain_credentials_in_the_same_json() -> None:
    scrubbed, count = scrub_secrets_counted(r'{"token":"ab\/cd","otp":849201}', ('ab/cd', '849201'))
    assert json.loads(scrubbed) == {'token': REDACTED, 'otp': REDACTED}
    assert count == 2


def test_scrub_alternate_json_in_deeply_nested_json() -> None:
    # 3-level JSON-in-JSON (e.g. OTel message history -> tool result JSON -> target JSON body),
    # preserving a literal preceding backslash before a leading-slash credential.
    inner = r'{"value":"\\\/path","tok":"ab\/cd","user":"caf\u00E9-pw"}'
    three_levels = json.dumps({'messages': json.dumps({'tool_result': inner})})
    secrets = ('/path', 'ab/cd', 'café-pw')
    assert carries_secret(three_levels, secrets)
    scrubbed_three = scrub_secrets(three_levels, secrets)
    unwrapped = json.loads(json.loads(json.loads(scrubbed_three)['messages'])['tool_result'])
    assert unwrapped == {'value': '\\' + REDACTED, 'tok': REDACTED, 'user': REDACTED}


def test_credential_store_secrets_orders_longest_first_and_retains_retired_and_otp() -> None:
    store = CredentialStore({'PARTEX_CRED_API': 'tok-base'})
    store.set('PARTEX_CRED_API', 'tok-base/extended "v2"')
    store.set('PARTEX_CRED_TEMP', 'temp-secret-value')
    store.clear('PARTEX_CRED_TEMP')
    store.set(DEFAULT_OTP_NAME, '849201', ephemeral=True)
    assert store.retire_ephemeral([DEFAULT_OTP_NAME]) == (DEFAULT_OTP_NAME,)

    secrets = store.secrets()
    assert secrets == (
        'tok-base/extended "v2"',
        'temp-secret-value',
        'tok-base',
        '849201',
    )
    assert not any(name in secrets for name in ('PARTEX_CRED_API', 'PARTEX_CRED_TEMP', DEFAULT_OTP_NAME))


def test_bind_session_secrets_nests_and_resets_on_exception() -> None:
    assert session_secrets() == ()
    values = ['outer-secret']
    with bind_session_secrets(lambda: (*values, '')):
        assert session_secrets() == ('outer-secret',)
        values.append('outer-secret-2')
        assert session_secrets() == ('outer-secret', 'outer-secret-2')
        with pytest.raises(RuntimeError, match='boom'), bind_session_secrets(lambda: ('inner-secret',)):
            assert session_secrets() == ('inner-secret',)
            raise RuntimeError('boom')
        assert session_secrets() == ('outer-secret', 'outer-secret-2')
    assert session_secrets() == ()


async def test_live_session_binds_dynamic_telemetry_secrets_including_retired_otp_and_resets(
    target_app: Any,
    tmp_path: Path,
    tmp_store: RunStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initial_secret = 'initial-env-secret-111'
    replaced_secret = 'replaced-live-secret "222"'
    cleared_secret = 'cleared-live-secret-333'
    otp_secret = '739184'
    monkeypatch.setenv('PARTEX_CRED_TOKEN', initial_secret)
    eng_dir = _write_engagement(
        tmp_path,
        target_app.base_url,
        target_app.port,
        credentials={'token': 'PARTEX_CRED_TOKEN'},
        allow_post=True,
    )

    seen_on_span_end: dict[str, tuple[str, ...]] = {}

    class _OnEndRecordingProcessor(SpanProcessor):
        def on_start(self, span: Span, parent_context: Context | None = None) -> None:
            pass

        def on_end(self, span: ReadableSpan) -> None:
            seen_on_span_end[span.name] = session_secrets()

        def shutdown(self) -> None:
            pass

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            return True

    logfire.configure(
        send_to_logfire=False,
        console=False,
        additional_span_processors=[_OnEndRecordingProcessor()],
    )

    assert session_secrets() == ()
    async with live_session(eng_dir, tmp_store, authorized=True, checks=(), initial_pass=False) as session:
        assert initial_secret in session_secrets()
        assert session_secrets() == session.client.credentials.secrets()
        assert 'PARTEX_CRED_TOKEN' not in session_secrets()

        # Replace existing credential, set+clear another, and exercise single-use OTP auto-retirement.
        session.client.credentials.set('PARTEX_CRED_TOKEN', replaced_secret)
        session.client.credentials.set('PARTEX_CRED_EXTRA', cleared_secret)
        session.client.credentials.clear('PARTEX_CRED_EXTRA')
        session.client.credentials.set(DEFAULT_OTP_NAME, otp_secret, ephemeral=True)

        await session.request(
            'POST',
            f'{target_app.base_url}/',
            headers={'Content-Type': 'application/json'},
            body='{"otp": "{{cred:PARTEX_CRED_OTP}}"}',
            substitute=True,
        )
        # OTP auto-retired from active names, yet stays in the live telemetry supplier.
        assert DEFAULT_OTP_NAME not in session.client.credentials.names()
        active_and_retired = session_secrets()
        assert active_and_retired == session.client.credentials.secrets()
        for expected in (
            initial_secret,
            replaced_secret,
            cleared_secret,
            otp_secret,
        ):
            assert expected in active_and_retired

        # Child AnyIO tasks spawned inside the session inherit the ContextVar supplier...
        child_observed: list[tuple[str, ...]] = []

        async def _child() -> None:
            child_observed.append(session_secrets())

        async with anyio.create_task_group() as tg:
            tg.start_soon(_child)
        assert child_observed == [active_and_retired]

        # ...whereas a plain OS worker thread (such as a BatchSpanProcessor export worker) does not inherit
        # the ContextVar and sees (), which is why processors must read session_secrets() in on_start/on_end.
        thread_observed: list[tuple[str, ...]] = []
        worker = threading.Thread(target=lambda: thread_observed.append(session_secrets()))
        worker.start()
        worker.join(timeout=5)
        assert thread_observed == [()]

    # Reset cleanly after normal exit, while the outer partex.run span still saw the secrets in on_end.
    assert session_secrets() == ()
    assert 'partex.run' in seen_on_span_end
    assert otp_secret in seen_on_span_end['partex.run']
    assert initial_secret in seen_on_span_end['partex.run']


async def test_live_session_resets_telemetry_secrets_on_exception_and_cancellation(
    target_app: Any,
    tmp_path: Path,
    tmp_store: RunStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_val = 'ephemeral-run-secret-999'
    monkeypatch.setenv('PARTEX_CRED_TOKEN', secret_val)
    eng_dir = _write_engagement(
        tmp_path,
        target_app.base_url,
        target_app.port,
        credentials={'token': 'PARTEX_CRED_TOKEN'},
    )

    # 1. Exception inside live_session resets session_secrets() to ().
    with pytest.raises(ValueError, match='session failed'):
        async with live_session(eng_dir, tmp_store, authorized=True, checks=(), initial_pass=False):
            assert secret_val in session_secrets()
            raise ValueError('session failed')
    assert session_secrets() == ()

    # 2. AnyIO cancellation while inside live_session resets session_secrets() to ().
    entered = anyio.Event()
    observed_inside: list[tuple[str, ...]] = []
    observed_after_cancel: list[tuple[str, ...]] = []

    async def _run_and_wait(scope: anyio.CancelScope) -> None:
        with scope:
            async with live_session(eng_dir, tmp_store, authorized=True, checks=(), initial_pass=False) as sess:
                sess.client.credentials.set(DEFAULT_OTP_NAME, '901245', ephemeral=True)
                sess.client.credentials.retire_ephemeral([DEFAULT_OTP_NAME])
                observed_inside.append(session_secrets())
                entered.set()
                await anyio.sleep_forever()
        observed_after_cancel.append(session_secrets())

    cancel_scope = anyio.CancelScope()
    async with anyio.create_task_group() as tg:
        tg.start_soon(_run_and_wait, cancel_scope)
        await entered.wait()
        cancel_scope.cancel()

    assert len(observed_inside) == 1
    assert {secret_val, '901245'} <= set(observed_inside[0])
    assert observed_after_cancel == [()]
    assert session_secrets() == ()
