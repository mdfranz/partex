"""Operator-only ``/status`` and ``/journey`` commands as a Pax plugin.

Supports three modes:
- live ``partex agent`` session (reads current session's store + live budget, scope, credentials, and skill loads);
- read-only ``partex chat`` session (reads through ``RunReader`` plus in-memory chat ``load_capability`` calls);
- standalone ``pax`` (reads from ``StatusPluginSettings.db`` / ``$PARTEX_DB`` / default ``partex.db``).

``get_capabilities()`` always returns ``()`` so operator status views never reach any model context.
"""

import json
import os
from collections.abc import Awaitable, Callable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from pydantic import BaseModel, ConfigDict
from pydantic_ai.messages import ToolCallPart, ToolReturnPart
from pydantic_ai_pax.commands import Command
from pydantic_ai_pax.plugins import Plugin
from rich.markdown import Markdown

from ..engine import LiveSession
from ..errors import PartexError
from ..paths import state_dir
from ..registry import Registry, build_registry
from ..status import (
    RunStatusRollup,
    gather_run_status,
    latest_usable_run_id,
    render_journey,
    render_status,
)
from ..storage import RunReader, StoreError

STATUS_PLUGIN_ID = 'partex_status'
STATUS_PLUGIN_FACTORY = 'partex.agent_adapter.status_plugin:StatusPlugin'
FLAGS = ('--all', '--help')

_STATUS_USAGE = 'Usage: /status [run_id | --all]'
_STATUS_HELP = (
    'Usage: /status [run_id | --all]\n'
    '  /status          Summary of checks ran vs. unrun, skills loaded, coverage, and remaining gaps\n'
    '  /status <run_id> Status summary for a specific saved run\n'
    '  /status --all    Show all unloaded skills and all coverage rows without truncation'
)

_JOURNEY_USAGE = 'Usage: /journey [run_id | --all]'
_JOURNEY_HELP = (
    'Usage: /journey [run_id | --all]\n'
    '  /journey          Verbose chronological methodology timeline for the current (or latest) run\n'
    '  /journey <run_id> Chronological timeline for a specific saved run\n'
    '  /journey --all    Include zero-change auto-discovery passes and omit item/step truncation'
)


class StatusPluginSettings(BaseModel):
    """Optional settings for standalone Pax use; empty when loaded inside partex."""

    model_config = ConfigDict(extra='forbid', frozen=True)

    db: str | None = None


def _resolve_standalone_db(configured: str | None) -> Path:
    if configured:
        return Path(configured).expanduser()
    if env_db := os.environ.get('PARTEX_DB'):
        return Path(env_db).expanduser()
    return state_dir() / 'partex.db'


def extract_loaded_skills(messages: Sequence[Any]) -> tuple[str, ...]:
    """Extract succeeded ``load_capability`` IDs from a Pydantic AI message history without writing anything.

    Requires a matching ``ToolReturnPart`` with ``outcome == 'success'`` so rejected capability IDs
    (``RetryPromptPart`` or ``outcome != 'success'``) and interrupted/unexecuted tool calls are ignored.
    """
    succeeded_ids = {
        part.tool_call_id
        for message in messages
        for part in getattr(message, 'parts', ())
        if isinstance(part, ToolReturnPart)
        and part.tool_name == 'load_capability'
        and part.tool_call_id
        and getattr(part, 'outcome', 'success') == 'success'
    }
    if not succeeded_ids:
        return ()
    loaded: list[str] = []
    for message in messages:
        for part in getattr(message, 'parts', ()):
            if not isinstance(part, ToolCallPart) or part.tool_name != 'load_capability':
                continue
            if not part.tool_call_id or part.tool_call_id not in succeeded_ids:
                continue
            raw_args = part.args
            parsed: dict[str, Any] = {}
            if isinstance(raw_args, dict):
                parsed = cast(dict[str, Any], raw_args)
            elif isinstance(raw_args, str):
                try:
                    candidate = json.loads(raw_args)
                except ValueError, TypeError:
                    candidate = None
                if isinstance(candidate, dict):
                    parsed = cast(dict[str, Any], candidate)
            skill_id = parsed.get('id')
            if isinstance(skill_id, str) and skill_id and skill_id not in loaded:
                loaded.append(skill_id)
    return tuple(loaded)


def _host_messages(host: Any) -> Sequence[Any]:
    conversation = getattr(host, 'conversation', None)
    messages = getattr(conversation, 'messages', None)
    return cast(Sequence[Any], messages) if isinstance(messages, Sequence) else ()


def _render_markdown_to_host(host: Any, output: str) -> str:
    """Print Markdown views via Rich on ``host.console`` when attached, returning the plain footer line."""
    console = getattr(host, 'console', None)
    printer = getattr(console, 'print', None)
    if not callable(printer) or not output.startswith('### '):
        return output
    body, sep, tip = output.rpartition('\n\nTip: ')
    if sep:
        printer(Markdown(body))
        return f'Tip: {tip}'
    printer(Markdown(output))
    return ''


def _wrap_markdown_handler(
    host: Any, handler: Callable[[list[str]], Awaitable[str]]
) -> Callable[[list[str]], Awaitable[str]]:
    async def _run(args: list[str]) -> str:
        return _render_markdown_to_host(host, await handler(args))

    return _run


@dataclass(slots=True)
class StatusControl:
    """Operator-only ``/status`` and ``/journey`` handler across live, chat, and standalone modes."""

    session: LiveSession | None = None
    reader: RunReader | None = None
    run_id: str | None = None
    previous_run_id: str | None = None
    db_path: Path | None = None
    offered_skills: tuple[str, ...] | None = None
    messages_provider: Callable[[], Sequence[Any]] | None = None
    _registry: Registry | None = field(default=None)

    @classmethod
    def for_session(
        cls,
        session: LiveSession,
        *,
        previous_run_id: str | None = None,
        offered_skills: Sequence[str] | None = None,
    ) -> StatusControl:
        """Bind to an active ``partex agent`` :class:`LiveSession`."""
        skills_tuple = tuple(offered_skills) if offered_skills is not None else None
        return cls(
            session=session,
            run_id=session.run_id,
            previous_run_id=previous_run_id,
            offered_skills=skills_tuple,
        )

    @classmethod
    def for_reader(
        cls,
        reader: RunReader,
        run_id: str,
        *,
        offered_skills: Sequence[str] | None = None,
    ) -> StatusControl:
        """Bind read-only to a ``partex chat`` :class:`RunReader`."""
        skills_tuple = tuple(offered_skills) if offered_skills is not None else None
        return cls(reader=reader, run_id=run_id, offered_skills=skills_tuple)

    @classmethod
    def for_db(cls, db_path: Path) -> StatusControl:
        """Bind to a database path for standalone Pax use."""
        return cls(db_path=db_path)

    def _get_registry(self) -> Registry:
        if self._registry is None:
            checks = self.session.registry if self.session is not None else None
            self._registry = build_registry(checks=checks)
        return self._registry

    def completions(self, args: list[str]) -> tuple[str, ...]:
        """Tab completions for ``/status`` and ``/journey`` flags and known run IDs."""
        used = set(args[:-1])
        if '--help' in used or '-h' in used:
            return ()
        candidates = [flag for flag in FLAGS if flag not in used]
        if not any(not arg.startswith('-') for arg in used):
            for rid in (self.run_id, self.previous_run_id):
                if rid is not None and rid not in candidates:
                    candidates.append(rid)
        return tuple(candidates)

    def _live_skills(self) -> tuple[str, ...]:
        if self.messages_provider is None:
            return ()
        return extract_loaded_skills(self.messages_provider())

    async def _load_rollup(self, target_run_id: str | None) -> RunStatusRollup | None:
        registry = self._get_registry()
        if self.session is not None:
            chosen = target_run_id or self.session.run_id
            if chosen == self.session.run_id:
                return await gather_run_status(
                    self.session.store,
                    chosen,
                    registry=registry,
                    offered_skills=self.offered_skills,
                    is_live=True,
                    live_base_url=self.session.engagement.target.base_url,
                    live_scope=self.session.engagement.scope,
                    live_requests_spent=self.session.requests_spent,
                    live_writes_spent=self.session.client.budget.writes_spent,
                    live_credential_names=self.session.client.credentials.names(),
                    live_initial_checks_ran=self.session.initial_checks_ran,
                    live_initial_checks_skipped=self.session.initial_checks_skipped,
                    live_loaded_skills=self._live_skills(),
                )
            return await gather_run_status(self.session.store, chosen, registry=registry)

        if self.reader is not None and self.run_id is not None:
            chosen = target_run_id or self.run_id
            live_skills = self._live_skills() if chosen == self.run_id else ()
            offered = self.offered_skills if chosen == self.run_id else None
            return await gather_run_status(
                self.reader,
                chosen,
                registry=registry,
                offered_skills=offered,
                live_loaded_skills=live_skills,
            )

        assert self.db_path is not None
        async with await RunReader.open(self.db_path) as reader:
            chosen = target_run_id or await latest_usable_run_id(reader)
            if chosen is None:
                return None
            return await gather_run_status(reader, chosen, registry=registry)

    def _parse_args(self, args: list[str], *, usage: str, help_text: str) -> tuple[bool, str | None, str | None]:
        show_all = False
        query_run: str | None = None
        for arg in args:
            if arg in ('-h', '--help'):
                return False, None, help_text
            if arg in ('-a', '--all'):
                show_all = True
            elif arg.startswith('-'):
                return False, None, usage
            elif query_run is None:
                query_run = arg
            else:
                return False, None, usage
        return show_all, query_run, None

    async def handle_status(self, args: list[str]) -> str:
        """Handle ``/status [run_id | --all | --help]``."""
        show_all, query_run, early = self._parse_args(args, usage=_STATUS_USAGE, help_text=_STATUS_HELP)
        if early is not None:
            return early
        try:
            rollup = await self._load_rollup(query_run)
        except (StoreError, PartexError, OSError) as exc:
            if self.db_path is not None:
                return f'Could not read {self.db_path}: {exc}'
            return f'Could not read run status: {exc}'
        if rollup is None:
            return 'No runs recorded yet.'
        return render_status(rollup, show_all=show_all)

    async def handle_journey(self, args: list[str]) -> str:
        """Handle ``/journey [run_id | --all | --help]``."""
        show_all, query_run, early = self._parse_args(args, usage=_JOURNEY_USAGE, help_text=_JOURNEY_HELP)
        if early is not None:
            return early
        try:
            rollup = await self._load_rollup(query_run)
        except (StoreError, PartexError, OSError) as exc:
            if self.db_path is not None:
                return f'Could not read {self.db_path}: {exc}'
            return f'Could not read run journey: {exc}'
        if rollup is None:
            return 'No runs recorded yet.'
        return render_journey(rollup, show_all=show_all)


current_status: ContextVar[StatusControl | None] = ContextVar('partex_status_control', default=None)
"""Set by ``run_agent`` and ``run_chat`` before the chat starts; ``None`` in standalone Pax."""


class StatusPlugin(Plugin[StatusPluginSettings]):
    """Registers the operator-only ``/status`` and ``/journey`` commands."""

    def _control(self) -> StatusControl:
        bound = current_status.get()
        if bound is not None:
            if bound.messages_provider is None:
                bound.messages_provider = lambda: _host_messages(self.host)
            return bound
        control = StatusControl.for_db(_resolve_standalone_db(self.settings.db))
        control.messages_provider = lambda: _host_messages(self.host)
        return control

    def get_capabilities(self) -> Sequence[Any]:
        return ()

    def get_commands(self) -> Sequence[Command]:
        control = self._control()
        return (
            Command(
                name='status',
                description='Show checks, skills, coverage, and remaining gaps for this run: /status [run_id | --all]',
                handler=_wrap_markdown_handler(self.host, control.handle_status),
                complete=control.completions,
            ),
            Command(
                name='journey',
                description='Show verbose chronological methodology timeline for this run: /journey [run_id | --all]',
                handler=_wrap_markdown_handler(self.host, control.handle_journey),
                complete=control.completions,
            ),
        )
