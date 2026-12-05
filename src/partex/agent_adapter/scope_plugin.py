"""Operator-only ``/scope``, ``/method`` and ``/budget`` commands — PLAN §4.2, §9; issues #64, #215, #306, #319.

Pax slash commands are handled by the terminal shell and never reach the model, so this is a channel
only the operator can use. ``/scope add <host[:port]|url>`` *stages* a change and shows exactly what
would be added; nothing takes effect until the operator types ``/scope confirm``. ``/scope nmap
<scan.xml>`` stages a whole nmap ``-oX`` import the same way (#215) — one confirm applies the batch
atomically through :meth:`LiveSession.import_urls`, which records the scan source and its sha256 on
the run. ``/method read | write [N] | delete [N] | budget N`` stages a **method policy** amendment
(#306) the same way — the policy, unlike hosts, may tighten, since the send-time gate then only
refuses more. ``/budget N | +N | unlimited`` stages a new ``max_requests`` (#319). The model has no tool that
changes scope, policy or budget; the gates stay in ``target.py``.
"""

import hashlib
from collections.abc import Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

import anyio
from pydantic_ai_pax.commands import Command
from pydantic_ai_pax.plugins import NoSettings, Plugin
from pydantic_ai_pax.ui.prompt import line_input

from ..engine import LiveSession
from ..errors import PartexError
from ..models import SAFE_METHODS_ORDERED, Scope
from ..nmap import convert_nmap, ensure_base_url_entry, urls_cover
from ..operator_export import exports_dir, write_report, write_secrets
from ..scope import MAX_REQUESTS_CEILING, as_prefix, extend_scope, parse_urls_file, validate_scope
from .approval import WriteGate, terminal_asker
from .cred_command import CRED_SUBCOMMANDS, SecretReader, handle_cred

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


METHOD_SUBCOMMANDS = ('read', 'write', 'delete', 'budget', 'confirm', 'cancel')
METHOD_USAGE = 'Usage: /method [read | write [N] | delete [N] | budget N | confirm | cancel]'
"""``/method`` stages the *method policy* — ``allowed_methods`` + ``max_write_requests`` (#306).

Unlike ``/scope`` (hosts/ports/URLs, extend-only), the policy may tighten: dropping write verbs
just refuses more at the send-time gate. ``write``/``delete`` need a nonzero write budget —
``N`` sets it, else the current ceiling, else the wrapper's 10 default. ``confirm`` applies
through :meth:`LiveSession.amend_method_policy` (E3 re-checked, snapshot + ``scope_amend`` audit
persisted together before the policy takes effect). Each state-changing send still needs the
§4.2 per-action approval; the model has no tool for any of this.
"""
_DEFAULT_WRITE_BUDGET = 10  # the wrapper's --method write/delete default (partex.sh -M)
_MAX_WRITE_REQUESTS = 1000  # the E3 ceiling (PLAN §4.1)
_MODE_VERBS: dict[str, tuple[str, ...]] = {
    'read': SAFE_METHODS_ORDERED,
    'write': (*SAFE_METHODS_ORDERED, 'POST', 'PUT', 'PATCH'),
    'delete': (*SAFE_METHODS_ORDERED, 'POST', 'PUT', 'PATCH', 'DELETE'),
}


def describe_policy(scope: Scope, *, writes_spent: int) -> str:
    """The ``/method`` view of one scope: the send policy and the write budget state."""
    methods = ', '.join(scope.allowed_methods)
    return (
        f'methods: {methods}\n'
        f'write budget: {writes_spent} of {scope.max_write_requests} sent '
        f'({max(0, scope.max_write_requests - writes_spent)} left)'
    )


BUDGET_SUBCOMMANDS = ('unlimited', 'confirm', 'cancel')
BUDGET_USAGE = (
    f'Usage: /budget [N | +N | unlimited | confirm | cancel] (N is 1..{MAX_REQUESTS_CEILING}; 0 means unlimited)'
)


def describe_budget(max_requests: int) -> str:
    return f'max_requests {max_requests or "unlimited"}'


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
    pending_policy: Scope | None = field(default=None)
    """A staged method-policy amendment (#306); nothing changes until ``/method confirm`` applies it."""
    read_secret: SecretReader | None = field(default=None)
    """The terminal's hidden prompt for ``/cred set``; the plugin binds it when there is a terminal."""
    pending_budget: int | None = field(default=None)
    """A staged ``max_requests`` (#319; ``0`` is unlimited); nothing changes until ``/budget confirm``."""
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
        if self.pending_policy is not None:
            text += (
                f'\n\nPending method policy (not in effect): {describe_policy(self.pending_policy, writes_spent=self.session.client.budget.writes_spent)}'
                f'\n/method confirm to apply it, /method cancel to drop it.'
            )
        if self.pending_budget is not None:
            text += (
                f'\n\nPending request budget (not in effect): {describe_budget(self.pending_budget)}. '
                '/budget confirm to apply it, /budget cancel to drop.'
            )
        return f'{text}\n\n{USAGE}'

    def _dropped_note(self, *, scope: bool, policy: bool, budget: bool = True) -> list[str]:
        """Lines naming the staged changes that staging a new one discards (only one change is staged at a time)."""
        dropped: list[str] = []
        if scope and self.pending is not None:
            dropped.append(f'/scope add {self.pending}')
        if scope and self.pending_import is not None:
            source = self.pending_import.source
            dropped.append(
                'the staged /scope recursive change' if source == 'recursive' else f'the staged import from {source}'
            )
        if policy and self.pending_policy is not None:
            dropped.append('the staged /method policy')
        if budget and self.pending_budget is not None:
            dropped.append('the staged /budget change')
        return [f'Note: this replaces {item}, which was staged but not applied.' for item in dropped]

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
        dropped = self._dropped_note(scope=self.pending != spec, policy=True)
        self.pending_import = None
        self.pending_policy = None
        self.pending_budget = None
        self.pending = spec
        lines = [*dropped, 'Would add to the engagement scope (ports apply to every host in scope):']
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
        dropped = self._dropped_note(scope=True, policy=True)
        self.pending = None
        self.pending_policy = None
        self.pending_budget = None
        self.pending_import = PendingImport(
            entries=entries, source=str(path), source_sha256=imported.sources[0].sha256, skipped=imported.skipped
        )
        lines = [
            *dropped,
            f'Would import {len(new_entries)} URL entries from {path} (only these host:port targets can be requested):',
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
        dropped = self._dropped_note(scope=True, policy=True)
        self.pending = None
        self.pending_policy = None
        self.pending_budget = None
        self.pending_import = PendingImport(entries=entries, source=str(path), source_sha256=digest, skipped=[])
        lines = [
            *dropped,
            f'Would import {len(new_entries)} URL entries from {path} (only these URL targets can be requested):',
        ]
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
        dropped = self._dropped_note(scope=True, policy=True)
        self.pending = None
        self.pending_policy = None
        self.pending_budget = None
        self.pending_import = PendingImport(entries=entries, source='recursive', source_sha256=None, skipped=[])
        header = (
            f'Would promote {len(new_entries)} URL entries to recursive /* prefixes '
            '(allowing all non-excluded paths under each):'
        )
        lines = [*dropped, header, *(f'  + url {entry}' for entry in new_entries), *kept]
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

    def show_policy(self) -> str:
        text = f'Current method policy:\n{describe_policy(self.session.engagement.scope, writes_spent=self.session.client.budget.writes_spent)}'
        if self.pending_policy is not None:
            text += f'\n\nPending (not in effect):\n{describe_policy(self.pending_policy, writes_spent=self.session.client.budget.writes_spent)}'
        return f'{text}\n\n{METHOD_USAGE}'

    def stage_policy(self, mode: str | None, budget: int | None) -> str:
        """Stage a method-policy amendment; nothing changes until ``/method confirm`` applies it (#306).

        ``read`` drops the write budget with the verbs (E3 pairs a nonzero budget with a write
        verb); ``write``/``delete`` take one when the current ceiling is 0 (the 10 default);
        ``budget N`` alone keeps the verbs.
        """
        before = self.session.engagement.scope
        methods = list(_MODE_VERBS[mode]) if mode is not None else list(before.allowed_methods)
        if budget is None:
            if mode == 'read':
                budget = 0
            elif mode in ('write', 'delete') and before.max_write_requests == 0:
                budget = _DEFAULT_WRITE_BUDGET  # write/delete need a nonzero write budget (E3)
        max_writes = before.max_write_requests if budget is None else budget
        after = before.model_copy(update={'allowed_methods': methods, 'max_write_requests': max_writes})
        problems = validate_scope(after)
        if problems:
            return f'Refused: {"; ".join(problems)}'
        if after == before:
            self.pending_policy = None
            return 'Already the active policy; nothing to change.'
        dropped = self._dropped_note(scope=True, policy=False)
        self.pending = None
        self.pending_import = None
        self.pending_budget = None
        self.pending_policy = after
        label = f'/method {mode}' if mode is not None else '/method budget'
        lines = [
            *dropped,
            f'{label} would set the session method policy to:',
            f'  methods: {", ".join(after.allowed_methods)}',
            f'  write budget: {after.max_write_requests} ({self.session.client.budget.writes_spent} already sent)',
        ]
        lines.append(
            'Each state-changing request still waits for your per-action approval; the model has no policy tool.'
        )
        lines.append('Not in effect yet. Type /method confirm to apply it, or /method cancel.')
        return '\n'.join(lines)

    async def confirm_policy(self) -> str:
        """``/method confirm``: apply the staged policy through the engine (audited, persisted, E3 re-checked)."""
        operator = self.session.engagement.authorization.operator
        if self.pending_policy is None:
            return f'Nothing pending. Use /method read | write [N] | delete [N] | budget N first.\n\n{METHOD_USAGE}'
        staged = self.pending_policy
        try:
            before, after = await self.session.amend_method_policy(staged, confirmed_by=operator)
        except PartexError as exc:
            if exc.rule_code == 'scope-persist':  # nothing changed; keep it staged so /method confirm can retry
                return f'Not applied: {exc}\nThe policy change is still staged; /method confirm to retry or /method cancel.'
            self.pending_policy = None  # a refused policy would be refused again; drop it like /scope confirm does
            return f'Refused: {exc}'
        self.pending_policy = None
        removed = [verb for verb in before.allowed_methods if verb not in after.allowed_methods]
        note = (
            f'\nNote: write verbs {", ".join(removed)} are no longer authorized; in-flight or previously approved '
            'sends still re-check the policy at send time.'
            if removed
            else ''
        )
        return (
            f'Method policy amended and recorded on the run.\n'
            f'{describe_policy(after, writes_spent=self.session.client.budget.writes_spent)}{note}'
        )

    def cancel_policy(self) -> str:
        was = self.pending_policy
        self.pending_policy = None
        return 'Pending policy change dropped.' if was is not None else 'Nothing pending.'

    async def handle_cred(self, args: list[str]) -> str:
        """/cred: operator-only credential entry (#183). Never reaches the model."""
        return await handle_cred(self.session.client.credentials, args, self.read_secret)

    def show_budget(self) -> str:
        budget = self.session.client.budget
        remaining = 'unlimited' if budget.requests_remaining is None else budget.requests_remaining
        text = (
            f'Current request budget: {describe_budget(self.session.engagement.scope.max_requests)}\n'
            f'requests sent: {budget.requests_spent}; slots used: {budget.requests_reserved} '
            f'(includes failed and in-flight sends); slots remaining: {remaining}'
        )
        if self.pending_budget is not None:
            text += f'\n\nPending (not in effect): {describe_budget(self.pending_budget)}'
        return f'{text}\n\n{BUDGET_USAGE}'

    def stage_budget(self, spec: str) -> str:
        """Stage a new ``max_requests`` (#319): ``N``, ``+N`` over the active ceiling, or ``unlimited``/``0``."""
        before = self.session.engagement.scope
        added = spec.startswith('+')
        digits = spec.removeprefix('+')
        if spec != 'unlimited' and not digits.isdecimal():  # int() alone would read '-0' as unlimited
            return f'Refused: not a request count: {spec!r}\n\n{BUDGET_USAGE}'
        value = 0 if spec == 'unlimited' else int(digits)
        if added and not value:
            return f'Refused: request count out of range: {spec}\n\n{BUDGET_USAGE}'
        if added:
            if not before.max_requests:
                return f'Refused: the budget is already unlimited; set a number instead.\n\n{BUDGET_USAGE}'
            value += before.max_requests
        problems = validate_scope(before.model_copy(update={'max_requests': value}))
        if problems:
            return f'Refused: {"; ".join(problems)}\n\n{BUDGET_USAGE}'
        if value == before.max_requests:
            self.pending_budget = None
            return 'Already the active budget; nothing to change.'
        dropped = self._dropped_note(scope=True, policy=True, budget=False)
        self.pending = None
        self.pending_import = None
        self.pending_policy = None
        self.pending_budget = value
        reserved = self.session.client.budget.requests_reserved
        used = f'{reserved} request slots already used still count'
        if value:
            left = max(0, value - reserved)
            used += f'; {left} would remain' + ('' if left else ', so no further request could be sent')
        return '\n'.join(
            [
                *dropped,
                f'/budget would set {describe_budget(value)} (now {before.max_requests or "unlimited"}); {used}.',
                'Not in effect yet. Type /budget confirm to apply it, or /budget cancel.',
            ]
        )

    async def confirm_budget(self) -> str:
        """``/budget confirm``: apply the staged ceiling through the engine (audited, persisted, E3 re-checked)."""
        if self.pending_budget is None:
            return f'Nothing pending. Use /budget N | +N | unlimited first.\n\n{BUDGET_USAGE}'
        operator = self.session.engagement.authorization.operator
        try:
            await self.session.amend_request_budget(self.pending_budget, confirmed_by=operator)
        except PartexError as exc:
            if exc.rule_code == 'scope-persist':  # nothing changed; keep it staged so /budget confirm can retry
                return f'Not applied: {exc}\nThe budget change is still staged; /budget confirm to retry or /budget cancel.'
            self.pending_budget = None
            return f'Refused: {exc}'
        self.pending_budget = None
        return f'Request budget amended and recorded on the run.\n{self.show_budget()}'

    def cancel_budget(self) -> str:
        was = self.pending_budget
        self.pending_budget = None
        return 'Pending budget change dropped.' if was is not None else 'Nothing pending.'

    async def handle_budget(self, args: list[str]) -> str:
        """/budget: stage, confirm and cancel ``max_requests`` amendments (#319). Never reaches the model."""
        match args:
            case []:
                return self.show_budget()
            case ['confirm']:
                return await self.confirm_budget()
            case ['cancel']:
                return self.cancel_budget()
            case [spec]:
                return self.stage_budget(spec)
            case _:
                return BUDGET_USAGE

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

    async def handle_method(self, args: list[str]) -> str:
        """/method: stage, confirm and cancel method-policy amendments (#306). Never reaches the model."""
        match args:
            case []:
                return self.show_policy()
            case ['read']:
                return self.stage_policy('read', None)
            case ['write' | 'delete']:
                return self.stage_policy(args[0], None)
            case ['write' | 'delete' | 'budget', budget]:
                mode = None if args[0] == 'budget' else args[0]
                try:
                    limit = int(budget)
                except ValueError:
                    return f'Write budget must be a number, got: {budget!r}\n\n{METHOD_USAGE}'
                if not 0 <= limit <= _MAX_WRITE_REQUESTS:
                    return f'Write budget must be 0..{_MAX_WRITE_REQUESTS}, got: {limit}\n\n{METHOD_USAGE}'
                return self.stage_policy(mode, limit)
            case ['confirm']:
                return await self.confirm_policy()
            case ['cancel']:
                return self.cancel_policy()
            case _:
                return METHOD_USAGE


current_control: ContextVar[ScopeControl | None] = ContextVar('partex_scope_control', default=None)
"""Set by ``run_agent`` before the chat starts; the plugin reads it when Pax loads it."""


class ScopePlugin(Plugin[NoSettings]):
    """Registers the operator-only ``/scope``, ``/method``, ``/budget``, ``/cred``, ``/report`` and ``/secrets`` commands for the
    live session; with no session bound it contributes nothing. It also binds the terminal picker that answers write
    approvals (#65)."""

    def get_capabilities(self) -> Sequence[Any]:
        control = current_control.get()
        # Bind only with a real terminal: an operator's keystrokes answer, never the model. Without one, the gate
        # stays unbound and every state-changing request is denied.
        if control is not None and control.write_gate is not None and self.host.console.is_terminal:
            control.write_gate.ask = terminal_asker(self.host)
        if control is not None and self.host.console.is_terminal:
            control.read_secret = partial(line_input.read_line, console=self.host.console, hidden=True)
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
            Command(
                name='method',
                description=(
                    'Show or amend the session method policy (operator only): /method read | write [N] | '
                    'delete [N] | budget N, then /method confirm — each write still needs your approval'
                ),
                handler=control.handle_method,
                complete=lambda args: METHOD_SUBCOMMANDS if len(args) <= 1 else (),
            ),
            Command(
                name='cred',
                description='Enter or clear credentials the agent can use by name (operator only): /cred set NAME',
                handler=control.handle_cred,
                complete=lambda args: CRED_SUBCOMMANDS if len(args) <= 1 else (),
            ),
            Command(
                name='budget',
                description=(
                    'Show or amend the request budget, max_requests (operator only): /budget N | +N | unlimited, '
                    'then /budget confirm'
                ),
                handler=control.handle_budget,
                complete=lambda args: BUDGET_SUBCOMMANDS if len(args) <= 1 else (),
            ),
        )
