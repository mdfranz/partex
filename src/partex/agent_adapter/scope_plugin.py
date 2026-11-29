"""Operator-only ``/scope`` command for a live session — PLAN §4.2, §9; issues #64, #215.

Pax slash commands are handled by the terminal shell and never reach the model, so this is a channel
only the operator can use. ``/scope add <host[:port]|url>`` *stages* a change and shows exactly what
would be added; nothing takes effect until the operator types ``/scope confirm``. ``/scope nmap
<scan.xml>`` stages a whole nmap ``-oX`` import the same way (#215) — one confirm applies the batch
atomically through :meth:`LiveSession.import_urls`, which records the scan source and its sha256 on
the run. The model has no tool that changes scope; the scope gate itself stays in ``target.py``.
"""

import hashlib
from collections.abc import Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

import anyio
from pydantic_ai_pax.commands import Command  # pyright: ignore[reportMissingTypeStubs]
from pydantic_ai_pax.plugins import NoSettings, Plugin  # pyright: ignore[reportMissingTypeStubs]

from ..engine import LiveSession
from ..errors import PartexError
from ..models import Scope
from ..nmap import convert_nmap, ensure_base_url_entry, urls_cover
from ..operator_export import exports_dir, write_report, write_secrets
from ..scope import as_prefix, extend_scope, parse_urls_file
from .approval import WriteGate, terminal_asker

SCOPE_PLUGIN_ID = 'partex_scope'
SCOPE_PLUGIN_FACTORY = 'partex.agent_adapter.scope_plugin:ScopePlugin'
SUBCOMMANDS = ('add', 'confirm', 'cancel', 'nmap', 'urls', 'recursive')
MAX_URLS_FILE_BYTES = 16 * 1024 * 1024
USAGE = (
    'Usage: /scope [add [--recursive] <host[:port]|url> | urls <file> [--recursive] | '
    'recursive | nmap <scan.xml> | confirm | cancel]'
)


def _read_urls_source(path: Path, *, recursive: bool) -> tuple[list[str], str]:
    try:
        if path.exists() and not path.is_file():  # a FIFO would block, a device never ends
            raise PartexError(f'URLs file {path} is not a regular file', rule_code='scope-invalid')
        with path.open('rb') as handle:
            raw = handle.read(MAX_URLS_FILE_BYTES + 1)
    except OSError as exc:
        raise PartexError(f'cannot read URLs file {path}: {exc}', rule_code='scope-invalid') from exc
    if len(raw) > MAX_URLS_FILE_BYTES:
        raise PartexError(f'URLs file {path} is over the {MAX_URLS_FILE_BYTES} byte cap', rule_code='scope-invalid')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise PartexError(f'URLs file {path} is not UTF-8: {exc}', rule_code='scope-invalid') from exc
    return parse_urls_file(text, recursive=recursive), hashlib.sha256(raw).hexdigest()


def describe(scope: Scope) -> str:
    ports = ', '.join(map(str, scope.ports)) or '80/443 (scheme defaults)'
    text = f'hosts: {", ".join(scope.hosts)}\nports: {ports}\npaths: {", ".join(scope.path_prefixes) or "/"}'
    if not scope.urls:
        return text
    promotable = any(as_prefix(u) not in scope.urls for u in scope.urls)
    hint = '; /scope recursive to allow subpaths' if promotable else ''
    return f'{text}\nauthorized URLs: {len(scope.urls)} (/scope add <url> to add one{hint})'


@dataclass(frozen=True, slots=True)
class PendingImport:
    """One staged nmap import (#215): the entries confirm would apply, and the scan they came from."""

    entries: list[str]
    source: str
    source_sha256: str | None
    skipped: list[str]


@dataclass(slots=True)
class ScopeControl:
    """The operator's stage/confirm/cancel state machine over one :class:`LiveSession` (pure, testable)."""

    session: LiveSession
    pending: str | None = field(default=None)
    pending_import: PendingImport | None = field(default=None)
    write_gate: WriteGate | None = field(default=None)
    """The session's write-approval gate (#65); the plugin binds the terminal picker to it."""

    def show(self) -> str:
        text = f'Current scope:\n{describe(self.session.engagement.scope)}'
        if self.pending:
            text += f'\n\nPending (not in effect): {self.pending}. /scope confirm to apply, /scope cancel to drop.'
        if self.pending_import is not None:
            text += (
                f'\n\nPending import (not in effect): {len(self.pending_import.entries)} URL entries from '
                f'{self.pending_import.source}. /scope confirm to apply, /scope cancel to drop.'
            )
        return f'{text}\n\n{USAGE}'

    def stage(self, spec: str, *, recursive: bool = False) -> str:
        before = self.session.engagement.scope
        if recursive:
            if '://' not in spec:
                return 'Refused: --recursive needs a URL (scheme://host[:port]/path)'
            try:
                prefix = as_prefix(spec.strip())
            except PartexError as exc:
                return f'Refused: {exc}'
            if not prefix.endswith('/*'):
                return (
                    f'Refused: {prefix} cannot be a recursive prefix (encoding, "//", ";" or dot segments in its '
                    'path); add it without --recursive'
                )
            spec = prefix
        try:
            after = extend_scope(before, spec)
        except PartexError as exc:
            return f'Refused: {exc}'
        added_hosts = [h for h in after.hosts if h not in before.hosts]
        added_ports = [p for p in after.ports if p not in before.ports]
        added_urls = [u for u in after.urls if u not in before.urls]
        if not added_hosts and not added_ports and not added_urls:
            self.pending = None
            return 'Already in scope; nothing to add.'
        self.pending_import = None
        self.pending = spec
        lines = ['Would add to the engagement scope (ports apply to every host in scope):']
        lines += [f'  + host {host}{self._tls_note(host)}' for host in added_hosts]
        lines += [f'  + port {port}' for port in added_ports]
        lines += [f'  + url {url}' for url in added_urls]
        lines.append('Not in effect yet. Type /scope confirm to apply it, or /scope cancel.')
        return '\n'.join(lines)

    def _batch_entries(self, imported: Sequence[str]) -> list[str]:
        """*imported*, plus an entry for the baseline target only if neither it nor the active list covers that.

        Activating a URL list narrows rule 3 for every request, so the baseline must stay reachable; adding a
        prefix when it already is would widen scope past what the operator's source lists.
        """
        base_url = self.session.engagement.target.base_url
        if urls_cover([*self.session.engagement.scope.urls, *imported], base_url):
            return list(imported)
        return ensure_base_url_entry(imported, base_url)

    async def stage_nmap(self, path_text: str) -> str:
        """``/scope nmap <scan.xml>``: stage the scan's URL entries (#215); nothing takes effect yet."""
        path = Path(path_text).expanduser()
        try:
            imported = await anyio.to_thread.run_sync(partial(convert_nmap, [path]))
        except PartexError as exc:
            return f'Refused: {exc}'
        before = self.session.engagement.scope
        entries = self._batch_entries(imported.entries)
        new_entries = [entry for entry in entries if entry not in before.urls]
        if not new_entries:
            return 'Everything the scan imports is already in the authorized URL list; nothing to add.'
        self.pending = None
        self.pending_import = PendingImport(
            entries=entries, source=str(path), source_sha256=imported.sources[0].sha256, skipped=imported.skipped
        )
        lines = [
            f'Would import {len(new_entries)} URL entries from {path} (only these host:port targets can be requested):'
        ]
        lines += [f'  + url {entry}' for entry in new_entries]
        lines += [f'  skipped: {note}' for note in imported.skipped]
        lines.append('Not in effect yet. Type /scope confirm to apply it, or /scope cancel.')
        return '\n'.join(lines)

    async def stage_urls(self, path_text: str, *, recursive: bool = False) -> str:
        """``/scope urls <file> [--recursive]``: stage a URLs-file batch; nothing takes effect yet."""
        path = Path(path_text).expanduser()
        try:
            parsed, digest = await anyio.to_thread.run_sync(partial(_read_urls_source, path, recursive=recursive))
        except PartexError as exc:
            return f'Refused: {exc}'
        before = self.session.engagement.scope
        entries = self._batch_entries(parsed)
        new_entries = [entry for entry in entries if entry not in before.urls]
        if not new_entries:
            return 'Everything the URLs file lists is already in the authorized URL list; nothing to add.'
        self.pending = None
        self.pending_import = PendingImport(entries=entries, source=str(path), source_sha256=digest, skipped=[])
        lines = [f'Would import {len(new_entries)} URL entries from {path} (only these URL targets can be requested):']
        lines += [f'  + url {entry}' for entry in new_entries]
        lines.append('Not in effect yet. Type /scope confirm to apply it, or /scope cancel.')
        return '\n'.join(lines)

    def stage_recursive(self) -> str:
        """``/scope recursive``: stage promoting every active URL-list entry to a ``/*`` path prefix."""
        before = self.session.engagement.scope
        if not before.urls:
            return (
                'Refused: no authorized URL list is active (all paths under the engagement path_prefixes are already '
                'allowed).'
            )
        entries = list(dict.fromkeys(as_prefix(entry) for entry in before.urls))
        new_entries = [entry for entry in entries if entry not in before.urls]
        kept = [
            f'  = kept exact (cannot be a prefix) {entry}'
            for entry in before.urls
            if not entry.endswith('/*') and as_prefix(entry) == entry
        ]
        if not new_entries:
            reason = (
                'No exact entry can be promoted to a /* prefix'
                if kept
                else 'Every entry in the authorized URL list is already a /* prefix or covered by one'
            )
            return '\n'.join([f'{reason}; nothing to change.', *kept])
        self.pending = None
        self.pending_import = PendingImport(entries=entries, source='recursive', source_sha256=None, skipped=[])
        header = (
            f'Would promote {len(new_entries)} URL entries to recursive /* prefixes '
            '(allowing all non-excluded paths under each):'
        )
        lines = [header, *(f'  + url {entry}' for entry in new_entries), *kept]
        lines.append('Not in effect yet. Type /scope confirm to apply it, or /scope cancel.')
        return '\n'.join(lines)

    def _tls_note(self, host: str) -> str:
        """Flag a host whose certificates will not be verified (``-k`` / ``tls.verify=false`` covers it, #101)."""
        return ' (TLS certificates NOT verified)' if self.session.host_tls_unverified(host) else ''

    async def confirm(self) -> str:
        operator = self.session.engagement.authorization.operator
        if self.pending_import is not None:
            batch = self.pending_import
            try:
                before, after = await self.session.import_urls(
                    batch.entries, source=batch.source, source_sha256=batch.source_sha256, confirmed_by=operator
                )
            except PartexError as exc:
                if exc.rule_code == 'scope-persist':  # nothing changed; keep it staged so /scope confirm can retry
                    return f'Not applied: {exc}\nThe import is still staged; /scope confirm to retry or /scope cancel.'
                self.pending_import = None
                return f'Refused: {exc}'
            self.pending_import = None
            unverified = [h for h in after.hosts if h not in before.hosts and self.session.host_tls_unverified(h)]
            warning = (
                f'\nWarning: TLS certificates will NOT be verified for {", ".join(unverified)} (-k / tls.verify=false).'
                if unverified
                else ''
            )
            changed = len([u for u in after.urls if u not in before.urls])
            if batch.source_sha256 is None:
                return (
                    f'Promoted {changed} URL entries to recursive /* prefixes and recorded it on the run.\n'
                    f'{describe(after)}{warning}'
                )
            return (
                f'Imported {changed} URL entries from {batch.source} and recorded it on the run '
                f'(source sha256 {batch.source_sha256}).\n{describe(after)}{warning}'
            )
        if self.pending is None:
            return (
                'Nothing pending. Use /scope add <host[:port]|url>, /scope urls <file> [--recursive], '
                '/scope recursive, or /scope nmap <scan.xml> first.'
            )
        spec = self.pending
        try:
            before, after = await self.session.extend_scope(spec, confirmed_by=operator)
        except PartexError as exc:
            if exc.rule_code == 'scope-persist':  # nothing changed; keep it staged so /scope confirm can retry
                return f'Not applied: {exc}\nThe change is still staged; /scope confirm to retry or /scope cancel.'
            self.pending = None
            return f'Refused: {exc}'
        self.pending = None
        unverified = [h for h in after.hosts if h not in before.hosts and self.session.host_tls_unverified(h)]
        warning = (
            f'\nWarning: TLS certificates will NOT be verified for {", ".join(unverified)} (-k / tls.verify=false).'
            if unverified
            else ''
        )
        return f'Scope extended and recorded on the run.\n{describe(after)}{warning}'

    def _destination(self, args: list[str], suffix: str) -> Path:
        if args:
            return Path(args[0]).expanduser().resolve()
        return exports_dir(self.session.store.path) / f'{self.session.run_id}.{suffix}.md'

    async def report(self, args: list[str]) -> str:
        """``/report [path]``: Markdown report of this run to disk (redacted). Prints the path and counts only."""
        try:
            result = await write_report(self.session.store, self.session.run_id, self._destination(args, 'report'))
        except (PartexError, OSError) as exc:
            return f'Report not written: {exc}'
        return f'Report written to {result.path} ({result.findings} findings, {result.evidence} evidence; secrets redacted).'

    async def secrets(self, args: list[str]) -> str:
        """``/secrets [path]``: unredacted secret values to a 0600 file. Prints the path and counts, never a value."""
        try:
            result = await write_secrets(self.session.store, self.session.run_id, self._destination(args, 'secrets'))
        except (PartexError, OSError) as exc:
            return f'Secrets not written: {exc}'
        return (
            f'Secrets written to {result.path} (mode 0600): {result.js_secrets} JavaScript candidate(s), '
            f'{result.evidence_secrets} secret-marked evidence field(s). Values are not shown here.'
        )

    def cancel(self) -> str:
        was = self.pending
        batch = self.pending_import
        self.pending, self.pending_import = None, None
        return 'Pending change dropped.' if was or batch else 'Nothing pending.'

    async def handle(self, args: list[str]) -> str:
        match args:
            case []:
                return self.show()
            case ['add', spec]:
                return self.stage(spec)
            case ['add', ('--recursive' | '-r'), spec] | ['add', spec, ('--recursive' | '-r')]:
                return self.stage(spec, recursive=True)
            case ['recursive']:
                return self.stage_recursive()
            case ['urls', path]:
                return await self.stage_urls(path)
            case ['urls', ('--recursive' | '-r'), path] | ['urls', path, ('--recursive' | '-r')]:
                return await self.stage_urls(path, recursive=True)
            case ['nmap', path]:
                return await self.stage_nmap(path)
            case ['confirm']:
                return await self.confirm()
            case ['cancel']:
                return self.cancel()
            case _:
                return USAGE


current_control: ContextVar[ScopeControl | None] = ContextVar('partex_scope_control', default=None)
"""Set by ``run_agent`` before the chat starts; the plugin reads it when Pax loads it."""


class ScopePlugin(Plugin[NoSettings]):
    """Registers the operator-only ``/scope``, ``/report`` and ``/secrets`` commands for the live session; with no
    session bound it contributes nothing. It also binds the terminal picker that answers write approvals (#65)."""

    def get_capabilities(self) -> Sequence[Any]:
        control = current_control.get()
        # Bind only with a real terminal: an operator's keystrokes answer, never the model. Without one, the gate
        # stays unbound and every state-changing request is denied.
        if control is not None and control.write_gate is not None and self.host.console.is_terminal:
            control.write_gate.ask = terminal_asker(self.host)
        return ()

    def get_commands(self) -> Sequence[Command]:
        control = current_control.get()
        if control is None:
            return ()
        return (
            Command(
                name='report',
                description='Write a Markdown report of this run to disk (secrets redacted): /report [path]',
                handler=control.report,
            ),
            Command(
                name='secrets',
                description='Write secret values to a 0600 file, never shown in chat: /secrets [path]',
                handler=control.secrets,
            ),
            Command(
                name='scope',
                description=(
                    'Show or extend the engagement scope (operator only): /scope add <host[:port]|url>, '
                    '/scope urls <file> [--recursive], /scope recursive, /scope nmap <scan.xml>, /scope confirm'
                ),
                handler=control.handle,
                complete=lambda args: SUBCOMMANDS if len(args) <= 1 else (),
            ),
        )
