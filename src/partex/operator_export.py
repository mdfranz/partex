"""Operator-only exports to disk — issue #88.

``/report`` writes a Markdown report from the *redacted* export payload. ``/secrets`` writes the secret
values partex redacts everywhere else (JavaScript secret candidates re-extracted from stored artifacts, and
the ``secret_fields`` values of captured HTTP evidence) to a ``0600`` file. Neither is reachable by the model:
they run from operator slash commands, and the command results contain paths and counts, never a value.
"""

import os
import re
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .checks.js_analysis import analyze_js_bytes, iter_js_sources
from .export import ExportStore, IncludeSecretsWarning, export_run_data
from .models import HttpEvidence, parse_secret_path
from .report import errored_call, refused_call
from .storage import RunStore

_DETAIL_CAP = 3  # linked items rendered in full per finding
_EXCERPT_CHARS = 2000
_HEADER_VALUE = re.compile(r'^\$\.http\.(request|response)\.headers\[(\d+)\]\[1\]$')


def exports_dir(db_path: Path) -> Path:
    """Directory beside *db_path* for operator exports (mode 0700, files 0600)."""
    return db_path.parent / f'{db_path.name}.exports'


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.name.endswith('.exports'):
        os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        handle.write(text)
    os.chmod(path, 0o600)


def _cell(value: object) -> str:
    return str(value).replace('|', '\\|').replace('\n', ' ')


def _amendment(args: dict[str, Any]) -> str:
    """One line for a ``scope_amend`` audit row: an added spec, a URL-list batch (count, not entries), or a new
    method policy or request budget."""
    if args.get('action') == 'method-policy':
        methods = ', '.join(args.get('allowed_methods') or [])
        return f'method policy set to {_cell(methods)}; write budget {args.get("max_write_requests")}'
    if args.get('action') == 'request-budget':
        return f'request budget set to {args.get("max_requests") or "unlimited"}'
    if args.get('action') != 'import':
        return str(args.get('spec', '?'))
    count = len(args.get('specs') or [])
    if args.get('source') == 'recursive':
        return f'authorized URL list promoted to recursive /* prefixes (entries in the batch: {count})'
    return f'URL-list import from {_cell(args.get("source", "?"))} (entries in the batch: {count})'


_BACKTICKS = re.compile(r'`+')


def _one_line(value: object) -> str:
    return ' '.join(str(value).splitlines())


def _code(value: object) -> str:
    """Target-controlled text as an inline code span that its own backticks cannot close."""
    text = _one_line(value)
    ticks = '`' * (max(map(len, _BACKTICKS.findall(text)), default=0) + 1)
    pad = ' ' if text.startswith('`') or text.endswith('`') else ''
    return f'{ticks}{pad}{text}{pad}{ticks}'


def _fenced(lines: Sequence[str]) -> list[str]:
    """Target-controlled lines in a fence longer than any backtick run inside them."""
    longest = max((len(run) for line in lines for run in _BACKTICKS.findall(line)), default=0)
    fence = '`' * max(3, longest + 1)
    return [f'{fence}text', *lines, fence]


def _excerpt(body: str) -> list[str]:
    lines = body[:_EXCERPT_CHARS].splitlines()
    if len(body) > _EXCERPT_CHARS:
        lines.append(f'[excerpt: first {_EXCERPT_CHARS} of {len(body)} characters]')
    return lines


def _evidence_url(item: dict[str, Any]) -> str:
    if item['kind'] == 'http_exchange':
        return item['http']['request']['url']
    if item['kind'] == 'artifact':
        return item['artifact']['url']
    return item['config']['path']


def _profile(item: dict[str, Any]) -> tuple[object, ...]:
    """Exchanges that differ only in path or values share a profile, so one of them stands for the rest."""
    if item['kind'] != 'http_exchange':
        return (item['kind'], item['id'])
    request, response = item['http']['request'], item['http']['response']
    return (
        request['method'],
        urlsplit(request['url']).netloc,
        response['status_code'],
        tuple(sorted(name.lower() for name, _ in response['headers'])),
    )


def _evidence_detail(item: dict[str, Any]) -> list[str]:
    heading = [f'##### {item["id"]} ({item["kind"]})', '']
    if item['kind'] == 'http_exchange':
        request, response = item['http']['request'], item['http']['response']
        lines = []
        for label, message, first in (
            ('Request', request, f'{request["method"]} {request["url"]}'),
            ('Response', response, f'HTTP {response["status_code"]}'),
        ):
            block = [first, *(f'{name}: {value}' for name, value in message['headers'])]
            if message['body']:
                block += ['', *_excerpt(message['body'])]
            if note := message.get('body_note'):
                block.append(f'[body {note}]')
            lines += [f'{label}:', '', *_fenced([_one_line(line) for line in block]), '']
        return heading + lines[:-1]
    if item['kind'] == 'artifact':
        artifact = item['artifact']
        return heading + [
            f'- URL: {_code(artifact["url"])}',
            f'- Status: {artifact["status_code"]}',
            f'- Content type: {_code(artifact["content_type"] or "unknown")}',
            f'- Size: {artifact["size_bytes"]} bytes',
            f'- SHA-256: `{artifact["sha256"]}`',
        ]
    config = item['config']
    return heading + [
        f'- Path: {_code(config["path"])}',
        f'- Format: {_code(config["format"])}',
        '',
        *_fenced(_excerpt(config['content'])),
    ]


def _verification(verification: dict[str, Any]) -> list[str]:
    lines = [f'- Verdict: **{verification["verdict"]}** ({verification["id"]})']
    if verification['detail']:
        lines.append(f'  - Detail: {_one_line(verification["detail"])}')
    if verification['counterevidence']:
        lines.append(f'  - Counterevidence: {_one_line(verification["counterevidence"])}')
    if verification['requests']:
        lines.append(f'  - Replay evidence: {", ".join(verification["requests"])}')
    return lines


def _finding_section(
    finding: dict[str, Any], evidence: dict[str, dict[str, Any]], verifications: Sequence[dict[str, Any]]
) -> list[str]:
    linked: list[str] = finding['evidence_ids']
    lines = [
        '',
        f'### {_one_line(finding["title"])} ({finding["severity"]})',
        '',
        f'- ID: `{finding["id"]}`',
        f'- Check: {finding["check_id"]} {finding["check_version"]}',
        f'- Status: {finding["status"]}',
        f'- Subject: {_code(finding["subject"])}',
        f'- Evidence: {len(linked)}',
        '',
        finding['description'],
        '',
        f'**Remediation:** {finding["remediation"]}',
    ]
    if verifications:
        lines += ['', '#### Verification', '']
        for verification in verifications:
            lines += _verification(verification)

    representatives: dict[tuple[object, ...], dict[str, Any]] = {}
    for evidence_id in linked:
        if item := evidence.get(evidence_id):
            representatives.setdefault(_profile(item), item)
    shown = list(representatives.values())[:_DETAIL_CAP]
    lines += ['', '#### Linked evidence', '']
    if len(shown) < len(linked):
        lines += [f'Details for {len(shown)} of {len(linked)}; every linked item is listed below.', '']
    for item in shown:
        lines += [*_evidence_detail(item), '']
    for evidence_id in linked:
        item = evidence.get(evidence_id)
        lines.append(f'- {evidence_id}: {_code(_evidence_url(item)) if item else "not in this export"}')
    return lines


def _run_header(payload: dict[str, Any], created_at: str | None, ended_at: str | None) -> list[str]:
    run = payload['run']
    lines = [
        f'- State: **{run["state"]}**   Engine: {run["engine_version"]}',
        f'- Input: {_code(run["input_kind"] + ":" + run["input_ref"])}',
    ]
    if created_at:
        lines.append(f'- Created: {created_at}   Ended: {ended_at or "not ended"}')
    lines.append(
        f'- Checks: {", ".join(run["selected_checks"]) or "none"}   Evidence: {len(payload["evidence"])}   '
        f'Requests spent: {run["requests_spent"]}   Write requests spent: {run.get("write_requests_spent", 0)}'
    )
    if run.get('model') or run.get('model_calls'):
        lines.append(
            f'- Model: {run.get("model") or "unknown"}   Calls: {run.get("model_calls", 0)}   '
            f'Tokens in/out: {run.get("input_tokens", 0)}/{run.get("output_tokens", 0)}'
        )
    if scope := run.get('scope_snapshot'):
        lines.append(
            f'- Scope: hosts {", ".join(scope["hosts"])}; ports {", ".join(map(str, scope["ports"])) or "defaults"}'
        )
        for label, key in (('path prefixes', 'path_prefixes'), ('exclusions', 'exclusions'), ('URLs', 'urls')):
            if values := scope.get(key):
                lines.append(f'- Scope {label}: {", ".join(map(_code, values))}')
    if run['error']:
        lines.append(f'- Error: {_one_line(run["error"])}')
    return lines


def render_markdown_report(
    payload: dict[str, Any],
    run_id: str,
    *,
    created_at: str | None = None,
    ended_at: str | None = None,
    include_secrets: bool = False,
) -> str:
    """A Markdown report of every finding and its evidence, from an export payload.

    *include_secrets* only labels the output; the payload decides what it holds.
    """
    findings: list[dict[str, Any]] = payload['findings']
    lines = [f'# Partex report: {run_id}', '', *_run_header(payload, created_at, ended_at)]
    calls: list[dict[str, Any]] = payload['tool_calls']
    if any(call['tool'] == 'tls_verify_disabled' for call in calls):
        lines.append('- **TLS certificate verification was disabled for this run.**')
    tallies = [call for call in calls if call['tool'] == 'credential_tally']
    if tallies:
        last = tallies[-1]
        sent = last['args'].get('credentialed_requests', 0)
        refused = last['result'].get('refused_by_target', 0)
        lines.append(f'- Credentialed requests sent: {sent}; of those refused by the target (401/403): {refused}.')
    for call in calls:
        if call['tool'] == 'scope_amend':
            # A policy or budget change can tighten as well as widen, so it is not called an extension.
            verb = 'amended' if call['args'].get('action') in ('method-policy', 'request-budget') else 'extended'
            lines.append(f'- Scope {verb} by the operator: {_amendment(call["args"])}')

    evidence: list[dict[str, Any]] = payload['evidence']
    by_id = {item['id']: item for item in evidence}
    verifications: dict[str, list[dict[str, Any]]] = {}
    for verification in payload['verifications']:
        verifications.setdefault(verification['finding_id'], []).append(verification)

    lines += ['', '## Findings', '']
    if not findings:
        lines.append('No findings.')
    else:
        counts: dict[str, int] = {}
        for finding in findings:
            counts[finding['severity']] = counts.get(finding['severity'], 0) + 1
        lines.append('Severity: ' + ', '.join(f'{count} {severity}' for severity, count in counts.items()))
        lines += [
            '',
            '| Severity | Check | Title | Subject | Status | ID | Evidence |',
            '|---|---|---|---|---|---|---|',
        ]
        for f in findings:
            lines.append(
                f'| {f["severity"]} | {f["check_id"]} | {_cell(f["title"])} | {_cell(f["subject"])} | '
                f'{f["status"]} | {f["id"]} | {len(f["evidence_ids"])} |'
            )
        for f in findings:
            lines += _finding_section(f, by_id, verifications.pop(f['id'], []))
    if verifications:  # their findings are not part of this run's export
        lines += ['', '## Other verifications', '']
        for finding_id, entries in verifications.items():
            for verification in entries:
                lines += [f'For {finding_id}:', '', *_verification(verification), '']

    coverage: list[dict[str, Any]] = payload['coverage']
    if coverage:
        lines += ['', '## Coverage', '']
        lines += [
            f'- {c["surface"]} / {c["risk_area"]}: {c["outcome"]} ({c["reason"]})'
            if c['reason']
            else f'- {c["surface"]} / {c["risk_area"]}: {c["outcome"]}'
            for c in coverage
        ]
    research: list[dict[str, Any]] = payload.get('web_research', [])
    if research:
        lines += [
            '',
            '## Web research',
            '',
            '_Answers from a separate search model over public web pages; not evidence._',
        ]
        for entry in research:
            lines += ['', f'### {_cell(entry["query"])}', '', f'{entry["provider"]} `{entry["model"]}`', '']
            lines += ['> ' + line if line else '>' for line in entry['answer'].splitlines()]
            if entry['truncated']:
                lines.append('> _(truncated)_')
            if entry['sources']:
                lines += ['', 'Sources:']
                lines += [
                    f'- {_cell(source.get("title") or source["url"])}: <{source["url"]}>' for source in entry['sources']
                ]
    if calls:
        tallied: dict[str, list[int]] = {}
        for call in calls:
            row = tallied.setdefault(call['tool'], [0, 0, 0])
            row[0] += 1
            row[1] += refused_call(call['result'])
            row[2] += errored_call(call['result'])
        lines += ['', '## Tool calls', '', '| Tool | Calls | Refused | Errored |', '|---|---|---|---|']
        lines += [f'| {_cell(tool)} | {n} | {r} | {e} |' for tool, (n, r, e) in sorted(tallied.items())]

    lines += ['', '## Evidence', '', '| ID | Kind | Detail |', '|---|---|---|']
    for item in evidence:
        detail = _evidence_url(item)
        if item['kind'] == 'http_exchange':
            detail = f'{item["http"]["request"]["method"]} {detail} -> {item["http"]["response"]["status_code"]}'
        elif item['kind'] == 'artifact':
            artifact = item['artifact']
            detail += (
                f' ({artifact["content_type"] or "unknown type"}, {artifact["size_bytes"]} bytes, '
                f'sha256 {artifact["sha256"][:12]})'
            )
        lines.append(f'| {item["id"]} | {item["kind"]} | {_cell(detail)} |')

    footer = (
        '**UNREDACTED: written with --include-secrets.**'
        if include_secrets
        else '_Secrets are redacted in this report._'
    )
    lines += ['', footer, '']
    return '\n'.join(lines)


@dataclass(frozen=True, slots=True)
class ExportResult:
    path: Path
    findings: int = 0
    evidence: int = 0
    js_secrets: int = 0
    evidence_secrets: int = 0


async def write_report(store: ExportStore, run_id: str, dest: Path) -> ExportResult:
    """Write the Markdown report for *run_id* to *dest* (``0600``); returns the path and counts only."""
    payload = await export_run_data(store, run_id, include_secrets=False)
    run = await store.get_run(run_id)
    text = render_markdown_report(payload, run_id, created_at=run.created_at, ended_at=run.ended_at)
    _write_private(dest, text)
    return ExportResult(dest, findings=len(payload['findings']), evidence=len(payload['evidence']))


def _walk(container: Any, parts: Sequence[str | int]) -> Any:
    for part in parts:
        container = container[part]
    return container


async def write_secrets(store: RunStore, run_id: str, dest: Path) -> ExportResult:
    """Write the unredacted secret values of *run_id* to *dest* (``0600``); returns the path and counts only."""
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', IncludeSecretsWarning)
        evidence = await store.evidence(run_id)

    lines = [
        f'# Secrets for {run_id}',
        '',
        (
            '**UNREDACTED. Real credentials from the target, written for the operator. Do not commit, paste into '
            'chat, or share. Handle like any credential and rotate what is real.**'
        ),
        '',
        '## Candidates found in JavaScript',
        '',
        '| Source | Key or kind | Line | Value |',
        '|---|---|---|---|',
    ]
    js_count = 0
    for evidence_id, url, data in iter_js_sources(evidence):
        seen: set[tuple[int, str]] = set()  # a key-named value that also looks like a token is one secret
        for key, line, value in analyze_js_bytes(data).secret_values:
            if (line, value) in seen:
                continue
            seen.add((line, value))
            lines.append(f'| {_cell(url)} ({evidence_id}) | {_cell(key)} | {line} | `{_cell(value)}` |')
            js_count += 1
    if not js_count:
        lines.append('| none | | | |')

    lines += [
        '',
        '## Secret-marked fields in captured HTTP evidence',
        '',
        '| Evidence | Where | Name | Value |',
        '|---|---|---|---|',
    ]
    field_count = 0
    for item in evidence:
        if not isinstance(item, HttpEvidence):
            continue
        dump = item.model_dump(mode='json')
        for path in item.secret_fields:
            try:
                value = _walk(dump, parse_secret_path(path))
            except KeyError, IndexError, TypeError, ValueError:
                continue
            if not isinstance(value, str) or not value:
                continue
            name, where = path, path
            if match := _HEADER_VALUE.match(path):
                which, index = match.group(1), int(match.group(2))
                name = str(dump['http'][which]['headers'][index][0])
                where = f'{which} header'
            lines.append(f'| {item.id} | {_cell(where)} | {_cell(name)} | `{_cell(value)}` |')
            field_count += 1
    if not field_count:
        lines.append('| none | | | |')
    lines.append('')
    _write_private(dest, '\n'.join(lines))
    return ExportResult(dest, evidence=len(evidence), js_secrets=js_count, evidence_secrets=field_count)
