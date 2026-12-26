"""Operator-only ``/research`` command as a Pax plugin (#504): what ``web_search`` added to a run.

Supports the same three modes as ``/status``: a live ``partex agent`` session, a read-only ``partex chat``
session, and standalone ``pax`` (``ResearchPluginSettings.db`` / ``$PARTEX_DB`` / the default database).

``get_capabilities()`` always returns ``()``, so nothing shown here reaches any model context. Everything stored
came from the public web through a search model: it is scrubbed, neutralized and printed as plain text, never as
Markdown, and no source link is ever fetched.
"""

import re
from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from anyio import to_thread
from pydantic import BaseModel, ConfigDict
from pydantic_ai_pax.commands import Command
from pydantic_ai_pax.plugins import Plugin

from ..engine import LiveSession
from ..errors import PartexError
from ..models import REDACTED, carries_secret, scrub_secrets
from ..status import latest_usable_run_id
from ..storage import (
    RunReader,
    RunStore,
    StoreError,
    ToolCallRecord,
    WebResearchRecord,
    list_reports,
    read_report,
    run_reports_dir,
)
from ..targets import sanitize_text
from .status_plugin import _resolve_standalone_db
from .tools import session_secrets

RESEARCH_PLUGIN_ID = 'partex_research'
RESEARCH_PLUGIN_FACTORY = 'partex.agent_adapter.research_plugin:ResearchPlugin'
FLAGS = ('--all', '--help')

_USAGE = 'Usage: /research [n | wr_id | run_id | --all]'
_HELP = (
    f'{_USAGE}\n'
    '  /research          Web searches saved in the current (or latest) run, including failed ones\n'
    '  /research <n>      One entry of that run in full: answer, sources and citing reports\n'
    '  /research <wr_id>  The same by ID, from any saved run\n'
    '  /research <run_id> Web searches saved in a specific run\n'
    '  /research --all    Web searches of every saved run'
)
_NOT_EVIDENCE = 'third-party content, not evidence'
_QUERY_CHARS = 100
_SHOWN_DOMAINS = 3
_SEARCH_REFUSAL_CODES = ('empty', 'length', 'secret', 'id', 'url', 'cap', 'circuit-open')
_SEARCH_ERROR_CODES = ('timeout', 'provider-timeout', 'content-filter', 'record-failed')
_SEARCH_HTTP_ERROR = re.compile(r'HTTP [1-5][0-9]{2}')
_REDIRECT_HOSTS = frozenset({'vertexaisearch.cloud.google.com'})
"""Hosts of provider redirect links, whose own name says nothing about the source (#277)."""

_RESEARCH_ID = re.compile(r'\bwr_[0-9a-f]{16}\b')
_BIDI_CONTROLS = re.compile('[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]')


class ResearchPluginSettings(BaseModel):
    """Optional settings for standalone Pax use; empty when loaded inside partex."""

    model_config = ConfigDict(extra='forbid', frozen=True)

    db: str | None = None


@dataclass(frozen=True, slots=True)
class _View:
    """Where one command reads from, and the live credential values to scrub from what it shows."""

    store: RunReader | RunStore
    run_id: str | None
    secrets: tuple[str, ...] = ()

    def text(self, value: object, limit: int | None = None) -> str:
        """*value* as one safe line. Secrets go first, so truncation can never leave part of one behind."""
        cleaned = sanitize_text(scrub_secrets(str(value), self.secrets))
        cleaned = _BIDI_CONTROLS.sub(lambda match: f'\\u{ord(match.group()):04x}', cleaned)
        if limit is not None and len(cleaned) > limit:
            return cleaned[: limit - 1].rstrip() + '…'
        return cleaned

    def block(self, value: str) -> list[str]:
        """*value* as safe lines, each marked so stored text cannot pass for this command's own output."""
        scrubbed = scrub_secrets(value, self.secrets)
        lines: list[str] = []
        for line in scrubbed.splitlines():
            indent = line[: len(line) - len(line.lstrip(' '))]
            lines.append(f'  | {indent}{self.text(line)}'.rstrip())
        return lines


@dataclass(frozen=True, slots=True)
class _Citations:
    """Which of a run's saved reports cite each research ID; *incomplete* when a report could not be read."""

    reports: dict[str, list[str]]
    incomplete: bool = False


def _scan_reports(db_path: Path, run_id: str) -> _Citations:
    cited: dict[str, list[str]] = {}
    incomplete = False
    try:
        records = list_reports(db_path, run_id)
        # list_reports skips files it cannot read, so compare with what is actually there.
        directory = run_reports_dir(db_path, run_id)
        present = sum(path.suffix == '.md' for path in directory.iterdir()) if directory.is_dir() else 0
        incomplete = present > len(records)
    except OSError, StoreError:
        return _Citations({}, incomplete=True)
    for record in records:
        try:
            content = read_report(db_path, run_id, record.name)
        except StoreError:
            incomplete = True
            continue
        for research_id in sorted(set(_RESEARCH_ID.findall(content))):
            cited.setdefault(research_id, []).append(f'{record.name}.md')
    return _Citations(cited, incomplete)


def _failed_searches(calls: Sequence[ToolCallRecord]) -> list[ToolCallRecord]:
    """``web_search`` audit rows with no saved research: refused, failed, or answered but not saved."""
    return [
        call
        for call in calls
        if call.tool == 'web_search' and not (isinstance(call.result, dict) and call.result.get('research_id'))
    ]


def _failure_reason(call: ToolCallRecord) -> str:
    result: dict[str, Any] = call.result if isinstance(call.result, dict) else {}
    if refused := result.get('refused'):
        return f'refused: {refused}' if refused in _SEARCH_REFUSAL_CODES else 'refused: reason unavailable'
    if error := result.get('error'):
        if isinstance(error, str) and (error in _SEARCH_ERROR_CODES or _SEARCH_HTTP_ERROR.fullmatch(error)):
            return f'failed: {error}'
        return 'failed: reason unavailable'
    return 'answer not saved'


def _when(created_at: str, *, date: bool = False) -> str:
    try:
        stamp = datetime.fromisoformat(created_at).astimezone(UTC)
    except ValueError:
        return '?'
    return stamp.strftime('%Y-%m-%d %H:%M' if date else '%H:%M')


def _source_name(view: _View, source: dict[str, Any]) -> str:
    """Get the source label, checking the raw URL before hostname normalization."""
    url = str(source.get('url') or '')
    if carries_secret(url, view.secrets):
        return REDACTED
    try:
        host = urlsplit(url).hostname or ''
    except ValueError:
        host = ''
    if not host or host in _REDIRECT_HOSTS:
        return str(source.get('title') or host or 'unknown')
    return host


def _sources_summary(view: _View, entry: WebResearchRecord) -> str:
    names = list(dict.fromkeys(view.text(_source_name(view, source), 40) for source in entry.sources))
    count = len(entry.sources)
    if not names:
        return 'no sources'
    more = f', +{len(names) - _SHOWN_DOMAINS} more' if len(names) > _SHOWN_DOMAINS else ''
    return f'{count} source{"" if count == 1 else "s"}: {", ".join(names[:_SHOWN_DOMAINS])}{more}'


def _render_run(
    view: _View,
    run_id: str,
    entries: Sequence[WebResearchRecord],
    failures: Sequence[ToolCallRecord],
    citations: _Citations,
) -> str:
    """One run's searches in time order. Only the current run is numbered: ``/research <n>`` reads that run."""
    first = min((item.created_at for item in (*entries, *failures)), default='')
    lines = [
        f'Web research · {run_id} · {len(entries)} saved, {len(failures)} failed ({_NOT_EVIDENCE})',
        f'First search {_when(first, date=True)}; times are UTC.',
    ]
    rows: list[tuple[str, list[str]]] = []
    for number, entry in enumerate(entries, start=1):
        label = str(number) if run_id == view.run_id else '-'
        details = [_sources_summary(view, entry)]
        if entry.truncated:
            details.append('answer truncated')
        if reports := citations.reports.get(entry.id):
            details.append(f'cited in {", ".join(map(view.text, reports))}')
        row = [
            f'{label:>3}  {_when(entry.created_at)}  {entry.id}  {view.text(entry.query, _QUERY_CHARS)}',
            f'            {" · ".join(details)}',
        ]
        rows.append((entry.created_at, row))
    for call in failures:
        query = call.args.get('query', '') if isinstance(call.args, dict) else ''
        row = [
            f'  -  {_when(call.created_at)}  {view.text(query, _QUERY_CHARS) or "(no query recorded)"}',
            f'            {view.text(_failure_reason(call))}',
        ]
        rows.append((call.created_at, row))
    for _, row in sorted(rows, key=lambda item: item[0]):
        lines += ['', *row]
    if citations.incomplete:
        lines += ['', 'Some saved reports could not be read, so citations may be incomplete.']
    return '\n'.join(lines)


def _render_entry(view: _View, run_id: str, entry: WebResearchRecord, citations: _Citations) -> str:
    where = '' if run_id == view.run_id else ' (not the current run)'
    reports = ', '.join(map(view.text, citations.reports.get(entry.id, ()))) or 'no saved report'
    lines = [
        f'Web research {entry.id} ({_NOT_EVIDENCE})',
        f'Query:    {view.text(entry.query)}',
        f'Run:      {run_id}{where}',
        f'Time:     {_when(entry.created_at, date=True)} UTC',
        f'Model:    {view.text(entry.model)}',
        f'Cited in: {reports}' + (' (some reports could not be read)' if citations.incomplete else ''),
        '',
        'Answer' + (' (truncated when it was saved):' if entry.truncated else ':'),
        *view.block(entry.answer),
        '',
        f'Sources ({len(entry.sources)}; links are not checked):',
    ]
    for number, source in enumerate(entry.sources, start=1):
        lines.append(f'{number:>3}. {view.text(source.get("title") or _source_name(view, source))}')
        lines.append(f'     {view.text(source.get("url") or "(no link)")}')
    return '\n'.join(lines)


@dataclass(slots=True)
class ResearchControl:
    """Operator-only ``/research`` handler across live, chat, and standalone modes."""

    session: LiveSession | None = None
    reader: RunReader | None = None
    run_id: str | None = None
    db_path: Path | None = None

    @classmethod
    def for_session(cls, session: LiveSession) -> ResearchControl:
        """Bind to an active ``partex agent`` :class:`LiveSession`."""
        return cls(session=session, run_id=session.run_id)

    @classmethod
    def for_reader(cls, reader: RunReader, run_id: str) -> ResearchControl:
        """Bind read-only to a ``partex chat`` :class:`RunReader`."""
        return cls(reader=reader, run_id=run_id)

    @classmethod
    def for_db(cls, db_path: Path) -> ResearchControl:
        """Bind to a database path for standalone Pax use."""
        return cls(db_path=db_path)

    def completions(self, args: list[str]) -> tuple[str, ...]:
        """Tab completions: every form takes a single argument."""
        if len(args) > 1:
            return ()
        return FLAGS if self.run_id is None else (*FLAGS, self.run_id)

    @asynccontextmanager
    async def _view(self) -> AsyncGenerator[_View]:
        if self.session is not None:
            # Read at display time, so a credential added mid-session is scrubbed too.
            yield _View(self.session.store, self.session.run_id, session_secrets(self.session))
        elif self.reader is not None:
            yield _View(self.reader, self.run_id)
        else:
            assert self.db_path is not None
            async with await RunReader.open(self.db_path) as reader:
                yield _View(reader, await latest_usable_run_id(reader))

    async def handle(self, args: list[str]) -> str:
        """Handle ``/research [n | wr_id | run_id | --all | --help]``."""
        if len(args) > 1:
            return _USAGE
        query = args[0] if args else None
        if query in ('-h', '--help'):
            return _HELP
        show_all = query in ('-a', '--all')
        by_number = query is not None and query.isascii() and query.isdecimal()
        if query is not None and not (show_all or by_number or query.startswith(('wr_', 'run_'))):
            return _USAGE
        try:
            async with self._view() as view:
                if view.run_id is None:
                    return 'No runs recorded yet.'
                if show_all:
                    return await self._all_runs(view)
                if query is None or query.startswith('run_'):
                    return await self._one_run(view, query or view.run_id)
                if by_number:
                    return await self._by_number(view, view.run_id, query)
                return await self._by_id(view, view.run_id, query)
        except (PartexError, OSError) as exc:
            place = str(self.db_path) if self.db_path is not None else 'web research'
            return f'Could not read {place}: {exc}'

    async def _run_listing(self, view: _View, run_id: str) -> str | None:
        """The rendered run, or ``None`` when it made no web search."""
        entries = await view.store.web_research(run_id)
        failures = _failed_searches(await view.store.tool_calls(run_id))
        if not entries and not failures:
            return None
        citations = await to_thread.run_sync(_scan_reports, view.store.path, run_id)
        return _render_run(view, run_id, entries, failures, citations)

    async def _one_run(self, view: _View, run_id: str) -> str:
        listing = await self._run_listing(view, run_id)
        if listing is None:
            return f'No web research in {run_id}. Use /research --all for every saved run.'
        example = '<n>' if run_id == view.run_id else '<wr_id>'
        return f'{listing}\n\nTip: /research {example} shows an answer and its sources.'

    async def _all_runs(self, view: _View) -> str:
        listings = [await self._run_listing(view, run.id) for run in await view.store.list_runs()]
        shown = [listing for listing in listings if listing is not None]
        if not shown:
            return 'No web research in any saved run.'
        return '\n\n'.join(shown) + '\n\nTip: /research <wr_id> shows an answer and its sources.'

    async def _by_number(self, view: _View, run_id: str, query: str) -> str:
        entries = await view.store.web_research(run_id)
        digits = query.lstrip('0')
        # Compare lengths first: int() refuses absurdly long digit strings.
        if not digits or len(digits) > 9 or int(digits) > len(entries):
            return f'No entry {view.text(query, 20)}: {run_id} has {len(entries)} saved web research entries.'
        return await self._entry(view, run_id, entries[int(digits) - 1])

    async def _by_id(self, view: _View, current: str, research_id: str) -> str:
        others = [run.id for run in reversed(await view.store.list_runs()) if run.id != current]
        for run_id in (current, *others):
            if (entry := await view.store.get_web_research(run_id, research_id)) is not None:
                return await self._entry(view, run_id, entry)
        return f'No saved web research {view.text(research_id, 40)}. Use /research --all to list every entry.'

    async def _entry(self, view: _View, run_id: str, entry: WebResearchRecord) -> str:
        citations = await to_thread.run_sync(_scan_reports, view.store.path, run_id)
        return _render_entry(view, run_id, entry, citations)


current_research: ContextVar[ResearchControl | None] = ContextVar('partex_research_control', default=None)
"""Set by ``run_agent`` and ``run_chat`` before the chat starts; ``None`` in standalone Pax."""


class ResearchPlugin(Plugin[ResearchPluginSettings]):
    """Registers the operator-only ``/research`` command."""

    def _control(self) -> ResearchControl:
        bound = current_research.get()
        if bound is not None:
            return bound
        return ResearchControl.for_db(_resolve_standalone_db(self.settings.db))

    def get_capabilities(self) -> Sequence[Any]:
        return ()

    def get_commands(self) -> Sequence[Command]:
        control = self._control()
        return (
            Command(
                name='research',
                description='Show saved web search answers and sources: /research [n | wr_id | run_id | --all]',
                handler=control.handle,
                complete=control.completions,
                # Read-only, so it need not wait for a long turn to finish.
                during_turn=True,
                args_during_turn=True,
            ),
        )
