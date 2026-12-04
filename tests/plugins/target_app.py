"""``target_app``: the deliberately vulnerable fixture app on an ephemeral loopback port.

Shared by live-path tests (registered in the root conftest's ``pytest_plugins``; PLAN §14).
The suite's non-loopback socket block stays armed — the app binds ``127.0.0.1`` only.
"""

import importlib.util
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

import pytest

_TARGET_APP = Path(__file__).parent.parent.parent / 'fixtures' / 'target_app' / 'app.py'


class FixtureApp(Protocol):
    """Static shape of ``fixtures/target_app/app.py``'s server (loaded by path, so not importable)."""

    requests: list[dict[str, str]]
    hardened: bool
    catch_all: bool

    @property
    def base_url(self) -> str: ...

    @property
    def port(self) -> int: ...

    def shutdown(self) -> None: ...

    def server_close(self) -> None: ...


@pytest.fixture
def target_app() -> Iterator[FixtureApp]:
    """The fixture target app on an ephemeral localhost port; every received request is logged."""
    spec = importlib.util.spec_from_file_location('partex_fixture_target_app', _TARGET_APP)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    server = module.make_server()
    thread = module.serve_thread(server)
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
