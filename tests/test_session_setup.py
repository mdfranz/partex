"""Hermetic unit tests for shared live/auto session bootstrap (#552)."""

import io
from pathlib import Path
from typing import Any

import pytest
from factories import write_engagement
from pydantic_ai import ModelProfile, WebSearchTool
from pydantic_ai.exceptions import AgentRunError, ModelHTTPError
from pydantic_ai.messages import ModelMessage, ModelResponse
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.function import FunctionModel
from pydantic_ai.settings import ModelSettings
from rich.console import Console

from partex.agent_adapter.approval import WriteAction
from partex.agent_adapter.session_setup import open_agent_session
from partex.errors import PartexError
from partex.models_config import SearchModelConfig
from partex.storage import RunReader


def _console() -> Console:
    return Console(file=io.StringIO(), force_terminal=False)


async def test_open_agent_session_applies_mode_write_and_approval_policy(tmp_path: Path, target_app: Any) -> None:
    eng = write_engagement(tmp_path, base_url=target_app.base_url + '/', port=target_app.port)

    async with open_agent_session(
        eng,
        tmp_path / 'live.db',
        'test',
        authorized=True,
        console=_console(),
        auto=False,
        allow_methods=('POST',),
        max_writes=3,
        checks=(),
    ) as live:
        assert 'POST' in live.session.engagement.scope.allowed_methods
        assert live.session.engagement.scope.max_write_requests == 3
        assert live.write_gate.ask is None  # interactive plugin binds ask later

    async with open_agent_session(
        eng,
        tmp_path / 'auto.db',
        'test',
        authorized=True,
        console=_console(),
        auto=True,
        allow_methods=('POST',),
        max_writes=3,
        checks=(),
    ) as auto:
        assert 'POST' not in auto.session.engagement.scope.allowed_methods
        assert auto.session.engagement.scope.max_write_requests == 0
        assert auto.write_gate.ask is None
        decision = await auto.write_gate.decide(WriteAction.build('POST', f'{target_app.base_url}/items', (), None, ()))
        assert decision.choice == 'deny'
        assert decision.source == 'unattended'


async def test_session_scope_finalizes_run_while_store_stays_open(tmp_path: Path, target_app: Any) -> None:
    eng = write_engagement(tmp_path, base_url=target_app.base_url + '/', port=target_app.port)

    # Normal completion inside session_scope() finalizes as checks_complete before store closes.
    async with open_agent_session(
        eng,
        tmp_path / 'ok.db',
        'test',
        authorized=True,
        console=_console(),
        auto=True,
        checks=(),
    ) as prepared:
        run_id = prepared.session.run_id
        async with prepared.session_scope():
            pass
        run = await prepared.store.get_run(run_id)
        findings = await prepared.store.findings(run_id)
        assert run.state == 'checks_complete'
        assert findings == []

    # AgentRunError caught outside session_scope() still leaves store open for finalized state/metrics reads.
    async with open_agent_session(
        eng,
        tmp_path / 'err.db',
        'test',
        authorized=True,
        console=_console(),
        auto=True,
        checks=(),
    ) as prepared:
        run_id = prepared.session.run_id
        with pytest.raises(AgentRunError, match='boom'):
            async with prepared.session_scope():
                raise AgentRunError('boom')
        run = await prepared.store.get_run(run_id)
        assert run.state == 'checks_failed'
        assert run.error == 'AgentRunError: boom'


async def test_default_teardown_without_session_scope_finalizes_both_paths(tmp_path: Path, target_app: Any) -> None:
    eng = write_engagement(tmp_path, base_url=target_app.base_url + '/', port=target_app.port)
    ok_db = tmp_path / 'default_ok.db'
    err_db = tmp_path / 'default_err.db'

    async with open_agent_session(
        eng,
        ok_db,
        'test',
        authorized=True,
        console=_console(),
        auto=False,
        checks=(),
    ) as prepared:
        ok_run_id = prepared.session.run_id

    async with await RunReader.open(ok_db) as reader:
        assert (await reader.get_run(ok_run_id)).state == 'checks_complete'

    with pytest.raises(RuntimeError, match='crash'):
        async with open_agent_session(
            eng,
            err_db,
            'test',
            authorized=True,
            console=_console(),
            auto=False,
            checks=(),
        ) as prepared:
            err_run_id = prepared.session.run_id
            raise RuntimeError('crash')

    async with await RunReader.open(err_db) as reader:
        failed = await reader.get_run(err_run_id)
        assert failed.state == 'checks_failed'
        assert failed.error == 'RuntimeError: crash'


async def test_broken_search_probe_fails_before_opening_store(tmp_path: Path, target_app: Any) -> None:
    class FailingSearchModel(FunctionModel):
        def __init__(self) -> None:
            super().__init__(
                lambda _m, _i: ModelResponse(parts=[]),
                model_name='broken-search',
                profile=ModelProfile(supported_native_tools=frozenset({WebSearchTool})),
            )

        async def request(
            self,
            messages: list[ModelMessage],
            model_settings: ModelSettings | None,
            model_request_parameters: ModelRequestParameters,
        ) -> ModelResponse:
            raise ModelHTTPError(status_code=404, model_name='broken-search', body='raw-body')

    eng = write_engagement(tmp_path, base_url=target_app.base_url + '/', port=target_app.port)
    db = tmp_path / 'never-created.db'
    before = len(target_app.requests)
    search_cfg = SearchModelConfig(
        spec='google:broken-search',
        provider='google',
        model_name='broken-search',
        auth_mode='api_key',
        model=FailingSearchModel(),
    )

    with pytest.raises(PartexError) as exc_info:
        async with open_agent_session(
            eng,
            db,
            'test',
            authorized=True,
            console=_console(),
            auto=True,
            search_model=search_cfg,
            checks=(),
        ):
            raise AssertionError('session should not open when search probe fails')

    assert exc_info.value.rule_code == 'search-unavailable'
    assert not db.exists()
    assert len(target_app.requests) == before


async def test_artifacts_dir_is_not_created_before_briefing(
    tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #564 review: open_agent_session computes artifacts_dir without creating it early."""
    import partex.agent_adapter as adapter

    eng = write_engagement(tmp_path, base_url=target_app.base_url + '/', port=target_app.port)
    setup_db = tmp_path / 'setup.db'
    async with open_agent_session(
        eng,
        setup_db,
        'test',
        authorized=True,
        console=_console(),
        auto=False,
        checks=(),
    ) as prepared:
        assert not prepared.artifacts_dir.exists()

    async def fail_brief(*args: Any, **kwargs: Any) -> str | None:
        del args, kwargs
        raise RuntimeError('briefing interrupted')

    monkeypatch.setattr(adapter, 'brief', fail_brief)
    agent_db = tmp_path / 'agent.db'
    with pytest.raises(RuntimeError, match='briefing interrupted'):
        await adapter.run_agent(
            eng,
            agent_db,
            'test',
            authorized=True,
            checks=(),
            briefing=True,
            console=_console(),
        )
    artifacts_root = agent_db.with_name(f'{agent_db.name}.artifacts')
    assert not artifacts_root.exists()
