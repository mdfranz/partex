"""Scoped HTTP target client — the only module that opens sockets. PLAN §4.2; issue #20.

Every outbound request — from an active check, the verification runner, or the
agent's HTTP tool — goes through :class:`ScopedHttpClient`, which enforces the
engagement scope immediately before send:

1. **Scheme and port** — ``http``/``https`` only; the effective port must be in
   ``scope.ports`` (empty list: scheme defaults only).
2. **Host** — exact match against ``scope.hosts``; no suffix matching.  A
   per-run **DNS pin** resolves each in-scope host once, connects to the
   pinned address, and preserves the original ``Host`` header, SNI, and
   hostname certificate verification (via the ``sni_hostname`` request
   extension) — the DNS-rebinding guard.
3. **Path** — allowed prefix with exclusions winning, over every
   interpretation of the path (raw, percent-decoded, dot-segment-resolved).
4. **Redirects** — never followed automatically; a redirect is captured as
   evidence and :meth:`ScopedHttpClient.follow_redirect` re-validates the
   location rule-by-rule before any follow.
5. **Budgets** — a token-bucket limiter enforces ``max_rps`` and a run-level
   counter enforces ``max_requests``; exhaustion raises
   :class:`BudgetExhausted` (a clean end to active work, not an error).

There is no API that skips validation: ``request`` and ``follow_redirect`` are
the only send paths, and both validate before resolving or sending anything.

Capture: every exchange becomes an :class:`HttpEvidence` record (canonical
``ev_`` id, ``capture:<run-seq>``-style source) with credential-matched
headers and bodies marked in ``secret_fields``, handed to the engine's commit
callback.  ``target.py`` never writes storage.
"""

import codecs
import hashlib
import http.server
import importlib.metadata
import ipaddress
import json
import os
import re
import socket
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Generator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Self, cast
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urljoin, urlsplit

import anyio
import httpx2
import logfire
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

from partex.bundle import MAX_CONTENT_BYTES, MAX_URL_BYTES
from partex.checks import HeaderInput
from partex.credentials import PLACEHOLDER, CredentialStore
from partex.engagement import Engagement
from partex.errors import BudgetExhausted, PartexError, ScopeViolation
from partex.ids import evidence_id
from partex.models import (
    REDACTED,
    SAFE_METHODS,
    ArtifactAsset,
    ArtifactEvidence,
    CallbackEvent,
    Evidence,
    Headers,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
    Scope,
    TlsPolicy,
    carries_secret,
    get_header,
    scrub_secrets,
    scrub_url,
)
from partex.scope import check_url, normalize_host, parse_scoped_url, validate_scope
from partex.telemetry import suppress_unconfigured_warning

type Resolver = Callable[[str], str]

CaptureCallback = Callable[[HttpEvidence], Awaitable[None]]
ArtifactCallback = Callable[[ArtifactEvidence], Awaitable[None]]
SpendCallback = Callable[[], Awaitable[None]]
"""Called once for a download that sent a request but stored no artifact (non-2xx, oversize, mid-stream error)."""

DEFAULT_SOURCE = 'capture:local'
_RUN_CAPTURE_SOURCE = re.compile(r'capture:(run_[0-9a-f]{32})(?::.*)?')
DEFAULT_TIMEOUT = httpx2.Timeout(30.0)
DEFAULT_MAX_ASSET_BYTES = 20 * 1024 * 1024  # 20 MiB ceiling for full-body asset downloads
DEFAULT_CALLBACK_WINDOW = 5.0
"""Seconds an SSRF probe waits for a fresh-token callback before recording an inconclusive outcome (#365)."""

# A response body that is not valid UTF-8, or is dominated by non-printable
# bytes, is captured as headers only (PLAN §4.3: binary bytes are never
# stored; Content-Type is a hint, not the arbiter).
_NON_PRINTABLE_LIMIT = 0.3

MAX_BODY_BYTES = MAX_CONTENT_BYTES
"""Decoded response bytes kept per exchange (the bundle cap, so a capture always re-imports). The body is
streamed and reading stops one byte past the cap: a hostile or huge response, or a decompression bomb,
never lands in memory, storage, or a model's context whole."""

# Request headers that carry credentials whatever their value (PLAN §5): marked secret on every
# capture, as is every Set-Cookie the target issues (redacted value-only, attributes stay visible).
_CREDENTIAL_REQUEST_HEADERS = frozenset({'authorization', 'proxy-authorization', 'cookie'})


def _default_resolver(host: str) -> str:
    """Resolve *host* to an address via getaddrinfo (preferring IPv4 when available)."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    ipv4 = [info for info in infos if info[0] == socket.AF_INET]
    chosen = ipv4[0] if ipv4 else infos[0]
    return str(chosen[4][0])


def _header_pairs(headers: httpx2.Headers) -> Headers:
    """Headers as wire-order ``(name, value)`` pairs, original casing and repeats preserved."""
    return [(key.decode(headers.encoding), value.decode(headers.encoding)) for key, value in headers.raw]


def _decode_body(content: bytes, *, truncated: bool) -> tuple[str | None, Literal['truncated', 'refused'] | None]:
    """Decode a captured body for storage: ``(text, body_note)``.

    Binary or non-UTF-8 content is refused (``(None, 'refused')``). A truncated body may end inside
    a multi-byte character; the incomplete tail is dropped rather than refusing the whole body.
    """
    decoder = codecs.getincrementaldecoder('utf-8')()
    try:
        text = decoder.decode(content, final=not truncated)
    except UnicodeDecodeError:
        return None, 'refused'
    non_printable = sum(1 for ch in text if ord(ch) < 0x20 and ch not in '\t\n\r')
    if non_printable > _NON_PRINTABLE_LIMIT * max(len(text), 1):
        return None, 'refused'
    return text, 'truncated' if truncated else None


async def _read_capped(response: httpx2.Response) -> tuple[bytes, bool]:
    """Read at most :data:`MAX_BODY_BYTES` of the decoded body: ``(content, truncated)``."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            break
    content = b''.join(chunks)
    return content[:MAX_BODY_BYTES], size > MAX_BODY_BYTES


class TokenBucket:
    """A burst-free rate limiter: one token, refilled at *rate* per second.

    ``clock`` and ``sleep`` are injectable for deterministic tests.
    """

    def __init__(
        self,
        rate: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = anyio.sleep,
    ) -> None:
        self._rate = rate
        self._clock = clock
        self._sleep = sleep
        self._tokens = 1.0
        self._last = clock()
        self._lock = anyio.Lock()

    async def acquire(self) -> None:
        """Wait until a token is available, then consume it."""
        while True:
            async with self._lock:
                now = self._clock()
                self._tokens = min(1.0, self._tokens + (now - self._last) * self._rate)
                self._last = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait = (1.0 - self._tokens) / self._rate
            await self._sleep(wait)


class RequestBudget:
    """Engagement-wide request budget: run counter + rate bucket (§4.2 rule 5).

    One budget object is shared by the primary handle and every role handle
    (PLAN §4.1 D2, issue #23) so ``max_requests`` / ``max_rps`` are the
    *engagement's*, never multiplied per client.  :meth:`acquire` reserves one
    request (raising :class:`BudgetExhausted` when the counter is spent) and
    paces it against the rate bucket; the client records the send after the
    response lands.
    """

    def __init__(self, max_requests: int, max_rps: int, max_write_requests: int = 0) -> None:
        self.max_requests = max_requests
        self.max_write_requests = max_write_requests
        self._remaining: int | None = max_requests or None  # None: unlimited (``max_requests == 0``)
        self._writes_remaining = max_write_requests
        self._writes_sent = 0
        self._reserved = 0
        self._sent = 0
        self._lock = anyio.Lock()
        self._bucket = TokenBucket(float(max_rps))

    @property
    def requests_spent(self) -> int:
        """Requests successfully sent under this budget."""
        return self._sent

    @property
    def requests_reserved(self) -> int:
        """Request slots taken so far, including failed and in-flight sends; what a ceiling is measured against."""
        return self._reserved

    @property
    def requests_remaining(self) -> int | None:
        """Request slots not yet reserved; ``None`` when the budget is unlimited (``max_requests == 0``)."""
        return self._remaining

    @property
    def writes_remaining(self) -> int:
        """State-changing request slots not yet reserved (``max_write_requests``, #65)."""
        return self._writes_remaining

    @property
    def writes_spent(self) -> int:
        """State-changing request slots already reserved (#306): a ceiling change never rewrites history."""
        return self._writes_sent

    def set_write_ceiling(self, ceiling: int) -> None:
        """Set a new ``max_write_requests`` ceiling (#306); spent slots are kept, not refunded.

        The remaining count is recomputed from what was already reserved, so lowering the
        ceiling below ``writes_spent`` leaves ``writes_remaining == 0`` — never negative,
        never a refund of slots an approved send already consumed.
        """
        if ceiling < 0:
            raise ValueError('max_write_requests ceiling must be 0 or more')
        self.max_write_requests = ceiling
        self._writes_remaining = max(0, ceiling - self._writes_sent)

    def set_request_ceiling(self, ceiling: int) -> None:
        """Set a new ``max_requests`` ceiling, ``0`` for unlimited (#319); reserved slots are never refunded.

        Remaining is recomputed from every slot reserved so far (including ones still in flight, ones whose send
        failed, and ones taken while unlimited), so a ceiling at or below that count leaves ``0``.
        """
        if ceiling < 0:
            raise ValueError('max_requests ceiling must be 0 or more')
        self.max_requests = ceiling
        self._remaining = max(0, ceiling - self._reserved) if ceiling else None

    def record_send(self) -> None:
        """Record one completed send (called by the client after the response lands)."""
        self._sent += 1

    async def acquire(self, *, write: bool = False) -> None:
        """Reserve one request slot (and, for a *write*, one write slot) and pace it, or raise :class:`BudgetExhausted`.

        Both counters are checked and taken under one lock, so concurrent calls cannot overrun either budget.
        """
        async with self._lock:
            if self._remaining is not None and self._remaining <= 0:
                raise BudgetExhausted(
                    f'max_requests budget ({self.max_requests}) exhausted; {self._sent} requests were sent',
                    rule_code='budget-exhausted',
                )
            if write and self._writes_remaining <= 0:
                raise BudgetExhausted(
                    f'max_write_requests budget ({self.max_write_requests}) exhausted; {self._writes_sent} were sent',
                    rule_code='write-budget-exhausted',
                )
            self._reserved += 1
            if self._remaining is not None:
                self._remaining -= 1
            if write:
                self._writes_remaining -= 1
                self._writes_sent += 1
        await self._bucket.acquire()


class _PinnedTransport(httpx2.AsyncHTTPTransport):
    """Rewrite the request to the pinned address, preserving Host and SNI.

    A copy of the request carries the pinned IP as its URL host, so httpcore connects to the address
    resolved once per run. The caller's request keeps the hostname, because the client reads response cookies
    against it (#329). The ``Host`` header (set when the request was built)
    and the ``sni_hostname`` extension keep the original hostname for header
    routing, SNI, and certificate verification.

    Certificates are verified unless ``is_insecure(host)`` says the operator accepted invalid TLS for that
    host (#71); only then is a second, non-verifying transport used, so one host never weakens another.
    """

    def __init__(
        self,
        pins: dict[str, str],
        *,
        inner: httpx2.AsyncBaseTransport | None = None,
        is_insecure: Callable[[str], bool] | None = None,
    ) -> None:
        super().__init__(trust_env=False)
        self._pins = pins
        self._inner = inner
        self._is_insecure = is_insecure
        self._insecure_transport: httpx2.AsyncHTTPTransport | None = None

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        host = request.url.host
        pin = self._pins.get(host)
        if pin is not None and pin != host:
            request = httpx2.Request(
                request.method,
                request.url.copy_with(host=pin),
                headers=request.headers,
                stream=request.stream,
                extensions={**request.extensions, 'sni_hostname': host},
            )
        if self._inner is not None:
            return await self._inner.handle_async_request(request)
        if request.url.scheme == 'https' and self._is_insecure is not None and self._is_insecure(host):
            if self._insecure_transport is None:
                self._insecure_transport = httpx2.AsyncHTTPTransport(trust_env=False, verify=False)
            return await self._insecure_transport.handle_async_request(request)
        return await super().handle_async_request(request)

    async def aclose(self) -> None:
        if self._insecure_transport is not None:
            await self._insecure_transport.aclose()
        await super().aclose()


def _same_origin(first: str, second: str) -> bool:
    """Whether *first* and *second* share canonical ``(scheme, host, port)`` identity."""
    try:
        a, b = parse_scoped_url(first), parse_scoped_url(second)
    except ScopeViolation:
        return False
    return (a.scheme, a.host, a.port) == (b.scheme, b.host, b.port)


def tls_unverified(tls: TlsPolicy, host: str) -> bool:
    """Whether *tls* accepts invalid certificates for *host* (#71, #101).

    ``verify: false`` with no ``insecure_hosts`` covers every host in scope, including hosts the operator adds
    later with ``/scope add``. With ``insecure_hosts`` listed, only those hosts are relaxed; added hosts stay strict.
    """
    if tls.verify:
        return False
    try:
        normalized = normalize_host(host)
    except ScopeViolation:
        return False
    if not tls.insecure_hosts:
        return True
    return normalized in {normalize_host(h) for h in tls.insecure_hosts}


def default_user_agent() -> str:
    """``partex/<engine version>``: what a run presents as when the engagement sets no ``http.user_agent`` (#135).

    Honest and stable per run, without disclosing the underlying HTTP library and its version.
    """
    return f'partex/{importlib.metadata.version("partex")}'


def check_method_policy(current: Scope, scope: Scope) -> None:
    """Raise ``ScopeViolation`` unless *scope* is *current* with only a changed, E3-valid method policy (#306).

    Shared by :meth:`ScopedHttpClient.set_method_policy` and the engine, which checks *before* it persists the
    amendment so a refused policy never reaches the stored snapshot or the audit trail (#307 review).
    """
    policy_changed = (scope.allowed_methods, scope.max_write_requests) != (
        current.allowed_methods,
        current.max_write_requests,
    )
    rest_changed = (
        scope.model_copy(
            update={'allowed_methods': current.allowed_methods, 'max_write_requests': current.max_write_requests}
        )
        != current
    )
    if not policy_changed or rest_changed or validate_scope(scope):
        raise ScopeViolation('only the method policy may be amended (E3 re-checked)', rule_code='scope-invalid')


def is_replayable(evidence: Evidence) -> bool:
    """Whether a captured request can be sent again as recorded: nothing in it was redacted from the URL, and it
    holds no ``{{cred:NAME}}`` template, which is only ever filled in for an operator-approved request."""
    if not isinstance(evidence, HttpEvidence):
        return True
    request = evidence.http.request
    parts = (request.url, request.body or '', *(value for _, value in request.headers))
    return not _is_redacted_url(request.url) and not any(PLACEHOLDER.search(part) for part in parts)


def _is_redacted_url(url: str) -> bool:
    return REDACTED in unquote(url)


def _refuse_redacted(url: str) -> None:
    """A redacted URL no longer names the request it came from, and the client never puts a secret back by itself."""
    if _is_redacted_url(url):
        raise PartexError(
            'this URL has a redacted credential in it, so it cannot be replayed; nothing was sent',
            rule_code='url-redacted',
        )


def check_request_budget(current: Scope, scope: Scope) -> None:
    """Raise ``ScopeViolation`` unless *scope* is *current* with only a changed, E3-valid ``max_requests`` (#319)."""
    rest_changed = scope.model_copy(update={'max_requests': current.max_requests}) != current
    if scope.max_requests == current.max_requests or scope.max_requests < 0 or rest_changed or validate_scope(scope):
        raise ScopeViolation('only max_requests may be amended (E3 re-checked)', rule_code='scope-invalid')


@dataclass
class _RequestTrace:
    span: logfire.LogfireSpan
    stage: Literal['pre_send', 'transport', 'capture'] | None = 'pre_send'
    transport_error_type: str | None = None


class ScopedHttpClient:
    """The engagement-scoped HTTP client — the single send-time scope gate.

    All requests validate against the engagement scope before anything reaches
    the network, share the engagement's rate/request budgets, and return as
    captured :class:`HttpEvidence` records (with ``secret_fields`` marked for
    credential-matched headers and bodies).
    """

    def __init__(
        self,
        engagement: Engagement,
        *,
        secrets: Sequence[str] = (),
        source: str = DEFAULT_SOURCE,
        on_capture: CaptureCallback | None = None,
        on_artifact: ArtifactCallback | None = None,
        on_failed_send: SpendCallback | None = None,
        resolver: Resolver | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        timeout: httpx2.Timeout | float = DEFAULT_TIMEOUT,
        budget: RequestBudget | None = None,
        pins: dict[str, str] | None = None,
        credentials: CredentialStore | None = None,
    ) -> None:
        self._engagement = engagement
        self._extra_secrets = tuple(s for s in secrets if s)
        # Built here by default so that every client redacts the engagement's credentials, whoever constructs it.
        self.credentials = credentials if credentials is not None else CredentialStore.from_engagement(engagement)
        self._source = source
        capture = _RUN_CAPTURE_SOURCE.fullmatch(source)
        self._run_id = capture[1] if capture else None
        self._on_capture = on_capture
        self._on_artifact = on_artifact
        self._on_failed_send = on_failed_send
        self._resolver: Resolver = resolver if resolver is not None else _default_resolver
        # The DNS pin table may be shared across handles (role clients resolve
        # each in-scope host once per engagement, not once per role).  The lock
        # stays per-client: two concurrent clients may, benignly, both resolve
        # the same host before either writes the pin.
        self._pins: dict[str, str] = pins if pins is not None else {}
        self._pin_lock = anyio.Lock()
        # One engagement-wide budget shared by every handle bound to it (D2):
        # passing a shared RequestBudget is what makes role clients pool their
        # request/rate allowance instead of each getting a fresh one.
        self._budget = (
            budget
            if budget is not None
            else RequestBudget(
                engagement.scope.max_requests, engagement.scope.max_rps, engagement.scope.max_write_requests
            )
        )
        # A client-level default, so every send path inherits it (request, download_asset, redirects, seeded
        # probes, agent tools, verify replay); a request's own User-Agent header still wins (#135).
        self._client = httpx2.AsyncClient(
            transport=_PinnedTransport(self._pins, inner=transport, is_insecure=self._tls_unverified),
            follow_redirects=False,
            timeout=timeout,
            headers={'User-Agent': engagement.http.user_agent or default_user_agent()},
        )

    @property
    def _secrets(self) -> tuple[str, ...]:
        """Values redacted at capture: the caller's, and everything the credential store holds right now."""
        return (*self._extra_secrets, *self.credentials.secrets())

    @property
    def budget(self) -> RequestBudget:
        """The engagement budget this client draws on (read its remaining counts; it cannot be bypassed)."""
        return self._budget

    @property
    def requests_spent(self) -> int:
        """Number of in-scope requests sent under this client's budget."""
        return self._budget.requests_spent

    def _preview_headers(
        self, method: str, url: str, *, headers: HeaderInput | None = None, body: str | None = None
    ) -> Headers:
        """Compute the wire headers ``request()`` would send (defaults + cookie jar + *headers*) without I/O."""
        header_list = list(headers.items()) if isinstance(headers, Mapping) else list(headers or ())
        built = self._client.build_request(
            method.upper(), url, headers=header_list or None, content=body.encode() if body else None
        )
        return _header_pairs(built.headers)

    def _tls_unverified(self, host: str) -> bool:
        """Whether the operator accepted invalid TLS for *host* (engagement ``tls``; never a model choice)."""
        return tls_unverified(self._engagement.tls, host)

    def set_scope(self, scope: Scope) -> None:
        """Swap in an operator-extended scope; every later request is gated by it (budgets are unchanged).

        Extend-only: the new scope must keep every current host, port, path prefix and exclusion and pass the
        E3 checks, so this can never loosen a boundary. Not a send path: each request is still gated.
        """
        current = self._engagement.scope
        shrinks = (
            not set(current.hosts) <= set(scope.hosts)
            or not set(current.ports) <= set(scope.ports)
            or current.path_prefixes != scope.path_prefixes
            or current.exclusions != scope.exclusions
            or (scope.max_rps, scope.max_requests) != (current.max_rps, current.max_requests)
            or (scope.allowed_methods, scope.max_write_requests)
            != (current.allowed_methods, current.max_write_requests)
        )
        if shrinks or validate_scope(scope):
            raise ScopeViolation('scope may only be extended with hosts or ports', rule_code='scope-invalid')
        self._engagement = self._engagement.model_copy(update={'scope': scope})

    def set_method_policy(self, scope: Scope) -> None:
        """Swap in an operator-amended **method policy** (``allowed_methods`` / ``max_write_requests``, #306).

        The one live path besides start-up flags that may change the policy, in either direction:
        unlike ``set_scope`` (extend-only), tightening is safe — the gate only refuses more. The
        new scope must be the current one with *only* the policy fields changed (hosts, ports,
        paths, exclusions and budgets identical) and pass the E3 checks; the write ceiling moves
        with ``writes_spent`` kept (:meth:`RequestBudget.set_write_ceiling`). Not a send path:
        each request is still gated, and each state-changing send still needs §4.2 approval.
        """
        check_method_policy(self._engagement.scope, scope)
        self._engagement = self._engagement.model_copy(update={'scope': scope})
        self._budget.set_write_ceiling(scope.max_write_requests)

    def set_request_budget(self, scope: Scope) -> None:
        """Swap in an operator-amended ``max_requests`` (#319), up or down; everything else must be identical.

        The ceiling moves on the shared :class:`RequestBudget`, so every handle bound to it sees it.
        """
        check_request_budget(self._engagement.scope, scope)
        self._engagement = self._engagement.model_copy(update={'scope': scope})
        self._budget.set_request_ceiling(scope.max_requests)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying HTTP client (no further requests may be sent)."""
        await self._client.aclose()

    def _trace_value(self, value: str) -> str:
        return '[redacted]' if self._carries_secret(value) or self._carries_secret(unquote(value)) else value

    @contextmanager
    def _request_span(self, method: str, url: str) -> Generator[_RequestTrace]:
        """Record only metadata from the original URL template, including pre-send outcomes."""
        try:
            normalized = httpx2.URL(url)
            parts = urlsplit(str(normalized))
            scheme = parts.scheme.lower()
            port = parts.port or {'http': 80, 'https': 443}.get(scheme, 0)
            host = normalized.host
            path = parts.path or '/'
            query_keys = sorted({self._trace_value(key) for key, _ in parse_qsl(parts.query, keep_blank_values=True)})
        except ValueError, httpx2.InvalidURL:
            scheme, host, port, path, query_keys = '', '', 0, '[invalid URL]', []

        suppress_unconfigured_warning()
        with ExitStack() as stack:
            event = _RequestTrace(
                stack.enter_context(
                    logfire.span(
                        'target request {method} {scheme}://{host}:{port}{target_path}',
                        method=self._trace_value(method),
                        scheme=self._trace_value(scheme),
                        host=self._trace_value(host),
                        port=port,
                        # Uniquely named so telemetry.keep_target_path relaxes scrubbing for these spans only.
                        target_path=self._trace_value(path),
                        target_query_keys=query_keys,
                        run_id=self._run_id,
                    )
                )
            )
            try:
                yield event
            except BaseException as exc:
                # Close without passing the exception to Logfire. Its text can contain the URL or payload.
                try:
                    if not isinstance(exc, Exception):
                        event.span.set_attribute('request_cancelled', True)
                    elif event.stage is not None:
                        self._trace_request_failure(event, exc)
                finally:
                    stack.close()
                raise

    @staticmethod
    def _trace_request_failure(event: _RequestTrace, exc: Exception) -> None:
        span = event.span
        failure_class = event.transport_error_type or type(exc.__cause__ or exc).__name__
        span.set_attribute('failure_stage', event.stage)
        span.set_attribute('error_type', failure_class)
        if event.stage == 'pre_send':
            rule_code = exc.rule_code if isinstance(exc, PartexError) else None
            span.set_attribute('rule_code', rule_code or 'request-pre-send')
            if isinstance(exc, ScopeViolation) and exc.kind:
                span.set_attribute('refusal_kind', exc.kind)
            return
        if event.stage == 'transport':
            span.set_attribute('request_failed', True)
        current = trace.get_current_span()
        if current.get_span_context() == span.get_span_context():
            current.set_status(Status(StatusCode.ERROR, failure_class))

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
        """Send one request through the scope gate and return captured evidence.

        With *substitute*, ``{{cred:NAME}}`` in the query, header values or body is replaced by that credential on
        the wire only; the evidence keeps the placeholder (#183). It is off by default because replayed and
        target-supplied text must never choose which credential gets sent.

        Raises :class:`ScopeViolation` (before any bytes or DNS), including for a method the engagement's
        ``allowed_methods`` does not list, and :class:`BudgetExhausted` when the engagement budget (or, for a
        state-changing method, ``max_write_requests``) is spent. Operator approval of a write happens before
        this call and never bypasses it (#65).
        """
        verb = method.upper()
        with self._request_span(verb, url) as event:
            _refuse_redacted(url)
            check_url(self._engagement.scope, url)  # rules 1–3, before resolution
            if verb not in self._engagement.scope.allowed_methods:
                raise ScopeViolation(
                    f'method {verb} is not in the engagement allowed_methods '
                    f'({", ".join(self._engagement.scope.allowed_methods)})',
                    rule_code='scope-invalid',
                    kind='method',
                )
            header_list = list(headers.items()) if isinstance(headers, Mapping) else list(headers or ())
            wire_url, wire_headers, wire_body = url, header_list, body
            if substitute:  # before the budget and DNS: a refused placeholder sends and spends nothing
                if credential_revisions is not None:
                    self.credentials.check_revisions(credential_revisions)
                wire_url, wire_headers, wire_body = self._substitute(url, header_list, body)
            await self._budget.acquire(write=verb not in SAFE_METHODS)  # rule 5, plus the write budget
            await self._pin_host(url)  # rule 2: resolve once per run
            # build_request (not a bare httpx2.Request) so the client cookie jar and
            # default headers merge into the outbound request — `send()` transmits a
            # request as-is, and role handles must carry their session cookies the
            # way the operator's browser would.
            http_request = self._client.build_request(
                method.upper(),
                wire_url,
                headers=wire_headers or None,
                content=wire_body.encode() if wire_body else None,
            )
            # Evidence records the URL as requested (hostname, not the pinned IP) so redirects and re-import stay in scope.
            # Recorded URL and header values keep the templates; the wire request alone holds the values.
            requested_url = str(http_request.url if wire_url == url else self._client.build_request(verb, url).url)
            templates = {
                wire: template
                for (_, template), (_, wire) in zip(header_list, wire_headers, strict=True)
                if template != wire
            }
            event.stage = 'transport'
            try:
                response = await self._client.send(http_request, follow_redirects=False, stream=True)
                event.span.set_attribute('status_code', response.status_code)
                try:
                    content, truncated = await _read_capped(response)
                finally:
                    await response.aclose()
            except httpx2.HTTPError as exc:
                event.transport_error_type = type(exc).__name__
                if wire_url == url and wire_headers == header_list and wire_body == body:
                    raise PartexError(f'request to {url} failed: {exc}') from exc
                # ``from None``: the exception holds the substituted request.
                raise PartexError(f'request to {url} failed: {scrub_secrets(str(exc), self._secrets)}') from None
            event.stage = 'capture'
            self._budget.record_send()
            evidence = await self._capture(
                http_request, requested_url, response, body, content, truncated, templates=templates
            )
            event.span.set_attribute('evidence_id', evidence.id)
            return evidence

    def _substitute(
        self, url: str, headers: list[tuple[str, str]], body: str | None
    ) -> tuple[str, list[tuple[str, str]], str | None]:
        """The wire form of a request template, each value encoded for where it lands."""
        before_query, mark, query = url.partition('?')
        if PLACEHOLDER.search(before_query) or any(PLACEHOLDER.search(name) for name, _ in headers):
            raise PartexError(
                'credential placeholders are allowed only in the query, header values and body; nothing was sent',
                rule_code='credential-invalid',
            )
        wire_headers: list[tuple[str, str]] = []
        content_type = ''
        for name, value in headers:
            wire = self.credentials.substitute(value, str)
            if wire != value and not (wire.isascii() and wire.isprintable()):
                raise PartexError(
                    'a credential used in a header must be printable ASCII; nothing was sent',
                    rule_code='credential-invalid',
                )
            wire_headers.append((name, wire))
            if name.lower() == 'content-type':
                content_type = value.split(';', 1)[0].strip().lower()
        encode: Callable[[str], str] = str
        if content_type == 'application/json' or content_type.endswith('+json'):
            encode = lambda value: json.dumps(value)[1:-1]
        elif content_type == 'application/x-www-form-urlencoded':
            encode = quote_plus
        wire_body = None if body is None else self.credentials.substitute(body, encode)
        wire_query = self.credentials.substitute(query, lambda value: quote(value, safe=''))
        return before_query + mark + wire_query, wire_headers, wire_body

    async def download_asset(
        self,
        url: str,
        *,
        dest_dir: Path,
        headers: HeaderInput | None = None,
        max_bytes: int = DEFAULT_MAX_ASSET_BYTES,
    ) -> ArtifactEvidence:
        """Stream a scoped GET-only asset (e.g. full JS bundle) to *dest_dir* up to *max_bytes*.

        Out-of-scope, excluded, non-2xx, or over-ceiling responses fail before or without storing.
        Stored files are content-addressed by sha256 with mode ``0600``.
        """
        with self._request_span('GET', url) as event:
            _refuse_redacted(url)
            check_url(self._engagement.scope, url)
            if max_bytes <= 0:
                raise PartexError(f'max_bytes must be positive, got {max_bytes}')
            await self._budget.acquire()
            await self._pin_host(url)
            header_list = list(headers.items()) if isinstance(headers, Mapping) else list(headers or ())
            http_request = self._client.build_request('GET', url, headers=header_list or None)
            requested_url = str(http_request.url)
            tmp_path = dest_dir / f'.tmp-{uuid.uuid4().hex}'
            event.stage = 'transport'
            sent = False
            status_error: PartexError | None = None
            try:
                response = await self._client.send(http_request, follow_redirects=False, stream=True)
                event.stage = 'capture'
                event.span.set_attribute('status_code', response.status_code)
                self._budget.record_send()
                sent = True
                try:
                    if not 200 <= response.status_code < 300:
                        status_error = PartexError(f'asset download {url} returned HTTP {response.status_code}')
                        raise status_error
                    raw_len = response.headers.get('content-length')
                    if raw_len is not None:
                        try:
                            if int(raw_len) > max_bytes:
                                raise PartexError(f'asset {url} exceeds max_bytes ({max_bytes})')
                        except ValueError:
                            pass
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    os.chmod(dest_dir, 0o700)
                    hasher = hashlib.sha256()
                    size = 0
                    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    try:
                        async for chunk in response.aiter_bytes():
                            size += len(chunk)
                            if size > max_bytes:
                                raise PartexError(f'asset {url} exceeds max_bytes ({max_bytes})')
                            hasher.update(chunk)
                            os.write(fd, chunk)
                    finally:
                        os.close(fd)
                finally:
                    await response.aclose()
            except httpx2.HTTPError as exc:
                event.stage = 'capture'
                tmp_path.unlink(missing_ok=True)
                await self._record_failed_send(sent)
                event.stage = 'transport'
                event.transport_error_type = type(exc).__name__
                raise PartexError(f'asset download {url} failed: {exc}') from exc
            except Exception as exc:
                failed_stage = event.stage
                event.stage = 'capture'
                tmp_path.unlink(missing_ok=True)
                await self._record_failed_send(sent)
                event.stage = None if exc is status_error else failed_stage
                raise
            except BaseException:  # cancellation: clean up, no further awaits
                tmp_path.unlink(missing_ok=True)
                raise

            digest = hasher.hexdigest()
            final_path = dest_dir / digest
            os.replace(tmp_path, final_path)
            os.chmod(final_path, 0o600)

            secrets = self._secrets
            resp_headers = [(name, scrub_secrets(value, secrets)) for name, value in _header_pairs(response.headers)]
            secret_fields = [
                f'$.artifact.headers[{index}][1]'
                for index, (name, _) in enumerate(resp_headers)
                if name.lower() == 'set-cookie'
            ]
            asset = ArtifactAsset(
                url=scrub_url(requested_url, self._secrets),
                status_code=response.status_code,
                headers=resp_headers,
                content_type=get_header(resp_headers, 'content-type'),
                sha256=digest,
                size_bytes=size,
            )
            evidence = ArtifactEvidence(
                id='',
                source=self._source,
                artifact=asset,
                file_path=str(final_path),
                secret_fields=secret_fields,
                tls_verified=not (
                    urlsplit(url).scheme == 'https' and self._tls_unverified(urlsplit(url).hostname or '')
                ),
            )
            evidence = evidence.model_copy(update={'id': evidence_id(evidence)})
            if self._on_artifact is not None:
                await self._on_artifact(evidence)
            event.span.set_attribute('evidence_id', evidence.id)
            return evidence

    async def _record_failed_send(self, sent: bool) -> None:
        """A download that reached the target but stored nothing still spent a request; persist it."""
        if sent and self._on_failed_send is not None:
            await self._on_failed_send()

    async def follow_redirect(self, evidence: HttpEvidence) -> HttpEvidence:
        """Follow a captured redirect after re-validating its location.

        Redirects are never followed automatically (rule 4).  The location —
        absolute or relative — is resolved and checked against the scope
        *before* any follow; out-of-scope or excluded locations raise
        :class:`ScopeViolation`.  Status 303 converts to ``GET`` with no body;
        307/308 preserve method and body.
        """
        response = evidence.http.response
        if not 300 <= response.status_code < 400:
            raise PartexError(f'not a redirect: status {response.status_code}')
        location = get_header(response.headers, 'location')
        if location is None:
            raise PartexError('redirect response has no Location header')
        absolute = urljoin(evidence._wire_url or evidence.http.request.url, location)
        check_url(self._engagement.scope, absolute)  # re-validated rule-by-rule
        if response.status_code == 303:
            return await self.request(
                'GET', absolute, headers=self._forwardable_headers(evidence, absolute, drop_body=True)
            )
        return await self.request(
            evidence.http.request.method,
            absolute,
            headers=self._forwardable_headers(evidence, absolute),
            body=evidence.http.request.body,
        )

    def _forwardable_headers(self, evidence: HttpEvidence, destination: str, *, drop_body: bool = False) -> Headers:
        """Recorded request headers safe to replay to *destination*.

        ``Cookie`` is never copied from the recorded wire headers: ``build_request`` reads the client
        cookie jar instead, so a ``Set-Cookie`` on the 3xx response itself takes effect and cookies
        never cross to another host. ``Authorization`` and ``Proxy-Authorization`` are kept only when
        *destination* has the same ``(scheme, host, port)`` origin (RFC 9110 §15.4).
        """
        excluded = {'host', 'content-length', 'transfer-encoding', 'cookie'}
        if drop_body:
            excluded.add('content-type')
        source_url = evidence._wire_url or evidence.http.request.url
        if not _same_origin(source_url, destination):
            excluded |= {'authorization', 'proxy-authorization'}
        return [(key, value) for key, value in evidence.http.request.headers if key.lower() not in excluded]

    async def _pin_host(self, url: str) -> None:
        """Resolve the URL's host once per client, pinning the address (rule 2)."""
        host = parse_scoped_url(url).host
        if host in self._pins:
            return
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            self._pins[host] = host  # IP literal: nothing to resolve or pin
            return
        async with self._pin_lock:
            if host in self._pins:
                return
            try:
                resolved = await anyio.to_thread.run_sync(self._resolver, host)
            except OSError as exc:
                raise PartexError(f'DNS resolution failed for {host}: {exc}', rule_code='dns-resolution') from exc
            self._pins[host] = resolved

    async def _capture(
        self,
        request: httpx2.Request,
        url: str,
        response: httpx2.Response,
        body: str | None,
        content: bytes,
        truncated: bool,
        *,
        templates: Mapping[str, str],
    ) -> HttpEvidence:
        """Build the ``ev_`` record for a sent exchange, mark secrets, commit via callback."""
        credential_values = self.credentials.secrets()
        request_headers = [(name, templates.get(value, value)) for name, value in _header_pairs(request.headers)]
        request_model = HttpRequest(
            method=request.method,
            url=scrub_url(url, self._secrets),
            headers=[
                (name, scrub_secrets(value, credential_values) if name.lower() == 'cookie' else value)
                for name, value in request_headers
            ],
            body=body,
        )
        response_body, body_note = _decode_body(content, truncated=truncated)
        # A target can echo a credential back; the stored response never holds one.
        echoed = self._secrets
        if response_body is not None:
            response_body = scrub_secrets(response_body, echoed)
        response_model = HttpResponse(
            status_code=response.status_code,
            headers=[(name, scrub_secrets(value, echoed)) for name, value in _header_pairs(response.headers)],
            body=response_body,
            body_note=body_note,
        )
        evidence = HttpEvidence(
            id='',
            source=self._source,
            http=HttpExchange(request=request_model, response=response_model),
            secret_fields=self._secret_fields(request_model, body, response_model),
            tls_verified=not (urlsplit(url).scheme == 'https' and self._tls_unverified(urlsplit(url).hostname or '')),
        )
        evidence = evidence.model_copy(update={'id': evidence_id(evidence)})
        if request_model.url != url:
            evidence._wire_url = url  # before the callback, which keeps this object for the rest of the run
        if self._on_capture is not None:
            await self._on_capture(evidence)
        return evidence

    def _secret_fields(self, request: HttpRequest, body: str | None, response: HttpResponse) -> list[str]:
        """Mark secret: credential request headers (by name) and anything carrying an engagement
        credential, and every ``Set-Cookie`` the target issued (redaction keeps its attributes)."""
        paths: list[str] = []
        for index, (name, value) in enumerate(request.headers):
            if name.lower() in _CREDENTIAL_REQUEST_HEADERS or self._carries_secret(value):
                paths.append(f'$.http.request.headers[{index}][1]')
        if body is not None and self._carries_secret(body):
            paths.append('$.http.request.body')
        for index, (name, _) in enumerate(response.headers):
            if name.lower() == 'set-cookie':
                paths.append(f'$.http.response.headers[{index}][1]')
        return paths

    def _carries_secret(self, text: str) -> bool:
        return carries_secret(text, self._secrets)


def preview_credentials(
    client: ScopedHttpClient, url: str, *, headers: HeaderInput | None = None, body: str | None = None
) -> tuple[tuple[str, ...], dict[str, object]]:
    """Return credential labels and opaque revisions for approval after validating substitution without I/O."""
    header_list = list(headers.items()) if isinstance(headers, Mapping) else list(headers or ())
    client._substitute(url, header_list, body)
    places = [('query', url.partition('?')[2]), ('body', body or '')]
    places += [(f'header {name}', value) for name, value in header_list]
    uses = {(name, place) for place, text in places for name in PLACEHOLDER.findall(text)}
    labels = tuple(sorted(f'{name} ({place})' for name, place in uses))
    return labels, client.credentials.revisions(name for name, _ in uses)


def preview_request_headers(
    client: ScopedHttpClient,
    method: str,
    url: str,
    *,
    headers: HeaderInput | None = None,
    body: str | None = None,
) -> Headers:
    """Compute the wire headers ``client.request()`` would send without opening a socket."""
    return client._preview_headers(method, url, headers=headers, body=body)


# ── Operator-controlled callback observer (#365) ──────────────────────────────


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec='milliseconds')


def token_digest(token: str) -> str:
    """SHA-256 of a probe token, the only form of it kept anywhere persistent or in memory beyond the probe."""
    return hashlib.sha256(token.encode()).hexdigest()


class _CallbackServer(http.server.ThreadingHTTPServer):
    """The spy's socket: typed holder for the spy the handler records into."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], spy: CallbackSpy) -> None:
        super().__init__(address, _CallbackHandler)
        self.spy = spy


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    """Records correlation facts only: never a header, query, or body (callback content is target-influenced)."""

    server_version = 'PartexCallback/1.0'
    sys_version = ''

    def do_GET(self) -> None:
        self._record()

    def do_HEAD(self) -> None:
        self._record()

    def do_POST(self) -> None:
        length = int(self.headers.get('content-length') or 0)
        if length:
            # Drain without storing: an inbound body is discarded, not evidence.
            self.rfile.read(min(length, MAX_CONTENT_BYTES))
        self._record()

    def _record(self) -> None:
        spy = cast('_CallbackServer', self.server).spy
        path = urlsplit(self.path).path[:MAX_URL_BYTES]
        # The probe token is the final path segment of the intended callback path; only its hash is kept.
        segment = path.rstrip('/').rpartition('/')[2]
        spy.record(
            CallbackEvent(
                token_sha256=token_digest(unquote(segment)) if segment else '',
                path=path,
                event_type='http',
                method=self.command,
                observed_at=_utc_now_iso(),
                source_address=self.client_address[0],
            )
        )
        payload = b'{"ok": true}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        pass  # keep run output clean


class CallbackSpy:
    """A loopback HTTP listener that records inbound target callbacks as :class:`CallbackEvent` facts.

    This is the only listener partex opens, and only when trusted operator configuration names a callback
    base URL (``Engagement.callbacks`` → an env var) **and** ``scope.callback_hosts`` authorizes its host.
    The bind address is always loopback: a deployment exposes it through an operator-controlled reverse
    proxy, never by having partex bind a public interface. Constructing one sends nothing and spends no
    budget; a refused configuration raises :class:`ScopeViolation` before the socket exists.

    ``record`` runs on the server thread; ``events``/``wait_for_match`` are called from the engine.
    """

    def __init__(self, base_url: str, callback_hosts: Sequence[str]) -> None:
        parts = urlsplit(base_url)
        host = parts.hostname or ''
        port = parts.port if parts.port is not None else (443 if parts.scheme == 'https' else 80)
        if parts.scheme not in {'http', 'https'} or not host:
            raise ScopeViolation(f'callback base URL must be absolute http(s): {base_url!r}', rule_code='scope-invalid')
        if normalize_host(host) not in {normalize_host(candidate) for candidate in callback_hosts}:
            raise ScopeViolation(
                f'callback host {host!r} is not authorized by scope.callback_hosts', rule_code='scope-invalid'
            )
        # Loopback-only bind. A hostname cannot be proven loopback without resolving it (and a name could
        # resolve anywhere), so only a literal loopback address is accepted; ``localhost`` is pinned.
        literal = host if host not in {'localhost', 'localhost.localdomain'} else '127.0.0.1'
        try:
            loopback = ipaddress.ip_address(literal.strip('[]')).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise ScopeViolation(
                f'callback observer may only bind a loopback address, not {host!r}', rule_code='scope-invalid'
            )
        self.base_url = base_url.rstrip('/')
        self._port = port
        self._lock = threading.Lock()
        self._events: list[CallbackEvent] = []
        self._seq = 0
        self._server: _CallbackServer | None = None

    def start(self) -> None:
        """Bind and serve on a daemon thread. Idempotent."""
        with self._lock:
            if self._server is not None:
                return
            server = _CallbackServer(('127.0.0.1', self._port), self)
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
            thread.start()
            self._server = server
            self._address = server.server_address
            self.base_url = f'http://127.0.0.1:{server.server_address[1]}'  # real port when 0 was requested

    def record(self, event: CallbackEvent) -> None:
        """Store one observed event (called from the server thread) with the next sequence number."""
        with self._lock:
            self._seq += 1
            self._events.append(event.model_copy(update={'seq': self._seq}))

    def last_seq(self) -> int:
        """The sequence number of the newest event; a probe snapshots this before it sends."""
        with self._lock:
            return self._seq

    def events(self, *, after_seq: int = 0) -> tuple[CallbackEvent, ...]:
        """Observed events in arrival order, optionally only those with ``seq`` greater than *after_seq*."""
        with self._lock:
            items = tuple(self._events)
        return tuple(item for item in items if item.seq > after_seq)

    async def wait_for_match(
        self, token_sha256: str, path: str, *, after_seq: int, window: float = DEFAULT_CALLBACK_WINDOW
    ) -> CallbackEvent | None:
        """Await the first callback for *token_sha256* at *path* arriving after sequence *after_seq*.

        Matching is on the hashed token and intended path, and excludes every event that had already arrived
        when the probe started, so a stale or unrelated event can never confirm a fresh probe. Returns ``None``
        when the window closes with no match (which is inconclusive, never a negative result).
        """
        deadline = time.monotonic() + window
        while True:
            for event in self.events(after_seq=after_seq):
                if event.token_sha256 == token_sha256 and event.path == path:
                    return event
            if time.monotonic() >= deadline:
                return None
            await anyio.sleep(0.05)

    def aclose(self) -> None:
        """Stop serving and release the socket."""
        with self._lock:
            server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()
