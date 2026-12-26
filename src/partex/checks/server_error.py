"""server-error — built-in passive check for unhandled server errors (5xx responses).

Issue #128.  Pure function over validated evidence: no I/O, network, model or storage access.
Registered via the ``partex.checks`` entry point.  Guidance lives in ``skills/server-error/``.

Operator- or agent-directed probes (malformed parameters, unexpected types) often provoke
HTTP 500s that nothing else records.  This check flags every captured 5xx response (CWE-755,
improper handling of exceptional conditions) and rates it higher when the body looks like a
stack trace or framework debug page (CWE-209, error message with sensitive information).

Findings aggregate **per host and path pattern**: numeric, UUID and long-hex path segments
collapse to ``{id}``, so fuzzing ``/api/users/1`` … ``/api/users/900`` yields one finding with
every affected evidence ID attached rather than one per request.
Hosts whose captured responses all show a gateway failure without debug details get one
availability finding for the host.
"""

import re
from collections.abc import Sequence
from urllib.parse import urlsplit

from ..models import Evidence, FindingDraft, HttpEvidence, Severity

CHECK_ID = 'server-error'
CHECK_VERSION = '1.0'
CHECK_TITLE = 'Unhandled Server Errors'
CHECK_DESCRIPTION = (
    'Flag 5xx responses captured from the target, rated higher when the body discloses a stack '
    'trace or framework debug page. Group by route or summarize a capture-wide gateway outage for a host.'
)

# Gateway/availability statuses usually reflect infrastructure, not an unhandled application
# exception, so they are informational unless the body itself discloses internals.
_GATEWAY_STATUSES = frozenset({502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530})
_GATEWAY_REMEDIATION = 'Check the gateway and origin health, connectivity, and configuration.'

# Stack-trace and debug-page markers (skills/server-error/SKILL.md). Data, not code.
# Note (#204, docs/skills/version-disclosure.md §3): Spring Boot's default "Whitelabel Error Page"
# is a bare status/message template unless server.error.include-stacktrace is enabled (which adds
# Java stack frames such as "at java.lang." or "at org.springframework."). Bare "Whitelabel Error
# Page" alone is therefore excluded here so a generic 500 template stays `low` (CWE-755) rather
# than escalating to `medium` (CWE-209).
DEBUG_MARKERS = (
    'Traceback (most recent call last):',
    "You're seeing this error because you have DEBUG = True",
    'Werkzeug Debugger',
    'at java.lang.',
    'at org.springframework.',
    'Exception in thread "',
    'System.NullReferenceException',
    'NullReferenceException',
    "Server Error in '/' Application",
    'Stack trace:',
    'Fatal error:',
    'ActionController::',
    'goroutine ',
    '/var/www/',
    '/usr/lib/python',
    'C:\\inetpub\\',
    'node_modules/',
)

_NUMERIC = re.compile(r'\d+')
_UUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
_LONG_HEX = re.compile(r'[0-9a-fA-F]{16,}')
_URL_CONTROL = re.compile(r'[\x00-\x1f\x7f]')
_REQUEST_URL_FIELD = '$.http.request.url'

_SEVERITY_RANK: dict[Severity, int] = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}


def _host_of(url: str) -> str | None:
    """Lowercase HTTP(S) host with any explicit port, or None for an invalid URL."""
    # urlsplit strips leading spaces and certain control characters before parsing.
    if url.startswith(' ') or _URL_CONTROL.search(url):
        return None
    try:
        parts = urlsplit(url)
        host = (parts.hostname or '').lower()
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in {'http', 'https'} or not host or any(ch.isspace() for ch in host):
        return None
    if ':' in host:
        host = f'[{host}]'
    return f'{host}:{port}' if port is not None else host


def path_pattern(url: str) -> str:
    """The URL path with identifier-like segments collapsed to ``{id}`` (query string ignored)."""
    segments = [
        '{id}' if _NUMERIC.fullmatch(seg) or _UUID.fullmatch(seg) or _LONG_HEX.fullmatch(seg) else seg
        for seg in urlsplit(url).path.split('/')
    ]
    return '/'.join(segments) or '/'


def discloses_internals(body: str | None) -> bool:
    """Whether a response body looks like a stack trace or framework debug page."""
    return bool(body) and any(marker in (body or '') for marker in DEBUG_MARKERS)


def _severity(status: int, debug: bool) -> Severity:
    if debug:
        return 'medium'
    return 'info' if status in _GATEWAY_STATUSES else 'low'


def _host_gateway_draft(host: str, group: Sequence[HttpEvidence]) -> FindingDraft:
    path_count = len({urlsplit(ev.http.request.url).path or '/' for ev in group})
    statuses = ', '.join(map(str, sorted({ev.http.response.status_code for ev in group})))
    return FindingDraft(
        check_id=CHECK_ID,
        check_version=CHECK_VERSION,
        severity='info',
        subject=f'host:{host}',
        title='Gateway availability issue',
        description=(
            f'All {len(group)} captured responses from {host} across {path_count} distinct path(s) '
            f'returned gateway errors (HTTP {statuses}).'
        ),
        evidence_ids=[ev.id for ev in group],
        remediation=_GATEWAY_REMEDIATION,
    )


class ServerErrorCheck:
    """Passive check: 5xx responses across captured HTTP exchanges."""

    check_id = CHECK_ID
    version = CHECK_VERSION
    title = CHECK_TITLE
    description = CHECK_DESCRIPTION

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        """Applies if any captured response has a 5xx status."""
        return any(isinstance(ev, HttpEvidence) and 500 <= ev.http.response.status_code <= 599 for ev in evidence)

    def review(self, evidence: Sequence[Evidence]) -> Sequence[FindingDraft]:
        """Cite every 5xx exchange, omitting the location when its URL is secret or invalid."""
        captures: list[tuple[str | None, HttpEvidence]] = []
        by_host: dict[str, list[HttpEvidence]] = {}
        for ev in evidence:
            if isinstance(ev, HttpEvidence):
                host = None if _REQUEST_URL_FIELD in ev.secret_fields else _host_of(ev.http.request.url)
                captures.append((host, ev))
                if host is not None:
                    by_host.setdefault(host, []).append(ev)

        gateway_hosts = {
            host
            for host, items in by_host.items()
            if len(items) >= 2
            and all(
                item.http.response.status_code in _GATEWAY_STATUSES and not discloses_internals(item.http.response.body)
                for item in items
            )
        }
        groups: dict[tuple[str | None, str | None], list[HttpEvidence]] = {}
        for host, ev in captures:
            if 500 <= ev.http.response.status_code <= 599:
                if host is None:
                    pattern = 'redacted-url' if _REQUEST_URL_FIELD in ev.secret_fields else 'unparseable-url'
                else:
                    pattern = None if host in gateway_hosts else path_pattern(ev.http.request.url)
                groups.setdefault((host, pattern), []).append(ev)

        drafts: list[FindingDraft] = []
        for (host, pattern), group in groups.items():
            if host is not None and pattern is None:
                drafts.append(_host_gateway_draft(host, group))
                continue
            severity: Severity = 'info'
            debug_count = 0
            for ev in group:
                debug = discloses_internals(ev.http.response.body)
                debug_count += debug
                level = _severity(ev.http.response.status_code, debug)
                if _SEVERITY_RANK[level] > _SEVERITY_RANK[severity]:
                    severity = level
            statuses = sorted({ev.http.response.status_code for ev in group})
            methods = sorted({ev.http.request.method for ev in group})
            method_label = '/'.join(methods)
            if host is None:
                subject = f'route:{pattern}'
                url_label = 'a redacted' if pattern == 'redacted-url' else 'an unparseable'
                location = f'for {method_label} with {url_label} request URL'
            else:
                subject = f'route:{host}{pattern}'
                location = f'from {host} for {method_label} {pattern}'
            description = f'{len(group)} captured response(s) {location} returned HTTP {", ".join(map(str, statuses))}'
            if severity == 'info':
                description += ', a gateway availability issue.'
                remediation = _GATEWAY_REMEDIATION
            else:
                description += ', an unhandled server-side error condition (CWE-755).'
                remediation = (
                    'Validate input and handle exceptions so the endpoint returns a 4xx for bad requests; '
                    'disable debug pages in production and log error details server-side only.'
                )
            if debug_count:
                description += (
                    f' {debug_count} response(s) expose a stack trace or framework debug page, disclosing '
                    'internal details (CWE-209).'
                )
            drafts.append(
                FindingDraft(
                    check_id=CHECK_ID,
                    check_version=CHECK_VERSION,
                    severity=severity,
                    subject=subject,
                    title='Unhandled server error (5xx) response',
                    description=description,
                    evidence_ids=[ev.id for ev in group],
                    remediation=remediation,
                )
            )
        return drafts


server_error_check = ServerErrorCheck()
