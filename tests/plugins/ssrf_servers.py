"""``ssrf_servers``: a loopback SSRF target fixture plus the production callback observer (#365).

The target fixture is deliberately vulnerable: it fetches the URL in its ``url`` query parameter the way a
real server-side fetch feature would. Behaviors are selected by request path so one server covers the whole
#365 matrix. Every outbound fetch the fixture makes goes to the ``canary`` base it is handed, and the
fixture **refuses** to connect to anything that is not loopback on its own (``_require_loopback``), so the
suite's non-loopback socket block is a backstop, never the only guard.

The callback observer is the real :class:`partex.target.CallbackSpy`, not a test double: the tests exercise
the production listener, hashing, and window logic.
"""

import http.server
import ipaddress
import json
import socket
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from typing import Any, cast
from urllib.parse import parse_qs, urlparse

import pytest

from partex.target import CallbackSpy


def _require_loopback(base_url: str) -> None:
    """The fixture never connects off-loopback, whatever a probe or a parser trick asks of it."""
    host = urlparse(base_url).hostname or ''
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == 'localhost'
    if not loopback:
        raise AssertionError(f'ssrf fixture refused a non-loopback canary: {host!r}')


class _SsrfTargetHandler(http.server.BaseHTTPRequestHandler):
    server_version = 'SsrfFixture/1.0'
    sys_version = ''

    def do_GET(self) -> None:
        server = cast('SsrfTargetServer', self.server)
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        server.requests.append({'path': parsed.path, 'query': parsed.query, 'method': self.command})
        mode = server.mode_for(parsed.path)
        self._respond(mode, query, server)

    def do_POST(self) -> None:
        length = int(self.headers.get('content-length') or 0)
        if length:
            self.rfile.read(length)
        self.do_GET()

    def _respond(self, mode: str, query: dict[str, list[str]], server: SsrfTargetServer) -> None:
        target = query.get('url', [''])[0]
        canary = server.canary_base
        status, headers, body = 200, [], json.dumps({'mode': mode, 'echo': target}).encode()
        if mode == 'hardened' or not target:
            body = b'{"ok": true}'
        elif mode == 'blind-fetch':
            self._fetch(target, canary)
        elif mode == 'sync-fetch-marker':
            fetched = self._fetch(target, canary)
            body = json.dumps({'fetched': fetched}).encode()
        elif mode == 'reflect-only':
            pass  # echoes the URL back (already the default body) without fetching
        elif mode == 'fixed-fetch':
            # Fetches a fixed, unrelated canary path regardless of the supplied URL: a stale/unrelated event.
            self._fetch(f'{canary}/hit/{server.fixed_token}', canary)
        elif mode == 'delayed':
            threading.Timer(server.delay, self._fetch, args=(target, canary)).start()
        elif mode == 'stale-token':
            # Fetches the probe URL *and* an older token: a stale event must not confirm the probe.
            self._fetch(f'{canary}/hit/{server.stale_token}', canary)
            self._fetch(target, canary)
        elif mode == 'redirect-nofollow':
            # Points at the canary but never fetches it: a Location without a callback is not SSRF.
            status, headers = 302, [('Location', target)]
        elif mode == 'open-redirect':
            status, headers = 302, [('Location', '/home')]
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _fetch(self, url: str, canary: str) -> str:
        """The server-side request the vulnerable feature performs; loopback canary only."""
        if not url.startswith(canary):
            # A probe pointing elsewhere is recorded and ignored, never fetched (the fixture's own guard).
            cast('SsrfTargetServer', self.server).refused_fetches.append(url)
            return ''
        _require_loopback(url)
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                return response.read().decode()
        except (urllib.error.URLError, OSError) as exc:
            cast('SsrfTargetServer', self.server).fetch_errors.append(str(exc))
            return ''

    def log_message(self, format: str, *args: object) -> None:
        pass


class SsrfTargetServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler: type[http.server.BaseHTTPRequestHandler]) -> None:
        super().__init__(server_address, handler)
        self.requests: list[dict[str, Any]] = []
        self.refused_fetches: list[str] = []
        self.fetch_errors: list[str] = []
        self.modes: dict[str, str] = {}
        self.canary_base = ''
        self.fixed_token = 'fixed-unrelated-token'
        self.stale_token = 'stale-previous-token'
        self.delay = 1.5

    def mode_for(self, path: str) -> str:
        return self.modes.get(path, 'hardened')

    def set_mode(self, path: str, mode: str) -> None:
        self.modes[path] = mode

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f'http://{host}:{port}'

    @property
    def port(self) -> int:
        return int(self.server_address[1])


@pytest.fixture
def ssrf_target() -> Iterator[SsrfTargetServer]:
    """The SSRF fixture target on an ephemeral loopback port."""
    server = SsrfTargetServer(('127.0.0.1', 0), _SsrfTargetHandler)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def callback_spy() -> Iterator[CallbackSpy]:
    """A running production observer on an ephemeral loopback port, for tests that drive the spy directly."""
    spy = CallbackSpy('http://127.0.0.1:0', ['127.0.0.1'])
    spy.start()
    try:
        yield spy
    finally:
        spy.aclose()


@pytest.fixture
def callback_port() -> int:
    """A free loopback port for the production observer to bind.

    The observer under test is always the one the engine (``run_test``) or the verifier starts, so the fixture
    only reserves a port: it binds, reads the number, and releases immediately before returning.
    """
    probe = socket.socket()
    probe.bind(('127.0.0.1', 0))
    try:
        return int(probe.getsockname()[1])
    finally:
        probe.close()


def wait_until(predicate: Any, timeout: float = 3.0) -> bool:
    """Poll *predicate* until true or *timeout*; for fixture-side async effects."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())
