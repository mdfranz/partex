"""Default local trace log — PLAN §11.1.

Commands that send traffic or call a model write every span (model turns, tool calls and their
failures, including scope refusals) to a JSONL file by default, so a session can be reviewed offline
without a Logfire account. The file never leaves the machine: ``send_to_logfire`` stays off unless the
operator passes ``--logfire``. It is created ``0600`` because spans carry model prompts and tool results
(already secret-redacted by the tools, but still engagement data).

``--log-file PATH`` picks the file, ``--log-file off`` (or ``PARTEX_LOG_FILE=off``) disables it, and the
default is ``logs/<command>-<UTC time>-<pid>.jsonl`` within the Partex state directory.
"""

import json
import os
import re
import sys
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult

from .paths import mkdir_private, state_dir

if TYPE_CHECKING:
    from logfire import ScrubMatch

LOG_FILE_ENV = 'PARTEX_LOG_FILE'
LOGFIRE_ENV = 'PARTEX_LOGFIRE'
LOGFIRE_CONTENT_ENV = 'PARTEX_LOGFIRE_CONTENT'
ANTHROPIC_CONTENT_ENV = 'ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE'
"""Puts prompts and replies on the Anthropic SDK's own spans, which Pydantic AI's settings do not control (#353)."""
LOGGED_COMMANDS = frozenset({'review', 'test', 'verify', 'chat', 'agent'})
"""Commands that log to a file by default; the read-only listing/export commands do not."""


def resolve_log_path(command: str, cli_value: str | None, env: Mapping[str, str] | None = None) -> Path | None:
    """``--log-file`` > ``$PARTEX_LOG_FILE`` > a new file under the user state dir; ``None`` when disabled.

    Pure: never creates anything (the exporter creates the directory on first write).
    """
    environ = os.environ if env is None else env
    value = cli_value or environ.get(LOG_FILE_ENV)
    if value:
        return None if value.lower() in {'off', 'none', '0', 'false'} else Path(value)
    if command not in LOGGED_COMMANDS:
        return None
    stamp = datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')
    return state_dir(environ) / 'logs' / f'{command}-{stamp}-{os.getpid()}.jsonl'


def _iso(nanos: int | None) -> str | None:
    return None if nanos is None else datetime.fromtimestamp(nanos / 1e9, UTC).isoformat()


def span_record(span: ReadableSpan) -> dict[str, Any]:
    """One finished span as a JSON-able dict (ids as hex, attributes as given)."""
    context = span.context
    parent = span.parent
    return {
        'name': span.name,
        'trace_id': None if context is None else f'{context.trace_id:032x}',
        'span_id': None if context is None else f'{context.span_id:016x}',
        'parent_span_id': None if parent is None else f'{parent.span_id:016x}',
        'start': _iso(span.start_time),
        'end': _iso(span.end_time),
        'status': span.status.status_code.name,
        'status_description': span.status.description,
        'attributes': dict(span.attributes or {}),
        'events': [
            {'name': event.name, 'time': _iso(event.timestamp), 'attributes': dict(event.attributes or {})}
            for event in span.events
        ],
    }


class JsonlSpanExporter(SpanExporter):
    """Append each finished span to *path* as one JSON line (flushed per export, file mode ``0600``).

    The file is created on the first span, so a command that exits before doing any work (a usage
    error, a gate refusal) leaves no empty log behind (#126).
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._file: TextIO | None = None

    def _open(self) -> TextIO:
        if self._file is None:
            mkdir_private(self.path.parent)
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            self._file = os.fdopen(fd, 'a', encoding='utf-8')
        return self._file

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            file = self._open()
            for span in spans:
                file.write(json.dumps(span_record(span), default=str) + '\n')
            file.flush()
        except OSError, ValueError:  # a full disk or closed file must never break a probe session
            return SpanExportResult.FAILURE
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        if self._file is not None:
            self._file.close()


# Span attributes that carry model prompts, replies and tool I/O. Logfire's default scrubber blanks any value that
# mentions ``auth``, ``secret``, ``password``, ``cookie`` …, which hid most tool results in security testing
# (headers, auth endpoints, config) and made traces useless for debugging. Keeping them is opt-in
# (``--logfire-content``, #238): the SDK captures raw tool arguments and results independently of partex's
# ``redact()`` / ``frame_untrusted``, so they can carry cleartext secrets. Every other attribute, and all
# attributes by default, keep the default scrubbing.
CONTENT_ATTRIBUTES = frozenset(
    {
        'gen_ai.input.messages',
        'gen_ai.output.messages',
        'gen_ai.system_instructions',
        'gen_ai.tool.call.arguments',
        'gen_ai.tool.call.result',
        'final_result',
    }
)


PATH_REDACTED = '[redacted]'  # the marker ScopedHttpClient._trace_value uses in the same attribute
_ROUTE_SEGMENT_RE = re.compile(r'[A-Za-z][A-Za-z._-]{0,39}|v\d{1,3}')
"""A path segment that reads as a route word (``authorize``, ``link-secret.js``, ``v1``), not a value."""


def scrub_target_path(path: str) -> str:
    """Keep the route words of a target path and redact everything that could be a value.

    Matrix parameters (``;jsessionid=...``) are always redacted, and so is any segment that is not a short
    route word: IDs, tokens, JWTs, hex digests. ``/api/oauth/authorize`` stays readable, while
    ``/api/session/eyJhbGci...`` becomes ``/api/session/[redacted]``.
    """
    segments: list[str] = []
    for segment in path.split('/'):
        base, has_params, _ = segment.partition(';')
        kept = base if not base or _ROUTE_SEGMENT_RE.fullmatch(base) else PATH_REDACTED
        segments.append(kept + (f';{PATH_REDACTED}' if has_params else ''))
    return '/'.join(segments)


def keep_target_path(match: ScrubMatch) -> Any:
    """Relax Logfire's keyword scrubber for a few uniquely named partex attributes only (#269, #345).

    ``search_query`` is set on ``partex.web_search`` spans after ``validate_search_query`` refused registered
    secrets, and has left the machine already, so it is kept readable. A token learned at runtime is not
    registered and is not caught here.

    For target-request ``target_path`` / ``target_query_keys``:

    ``ScopedHttpClient._request_span`` already redacts registered secrets in the path and drops every query
    value, but tokens learned at runtime are not registered. So instead of blanking the whole path whenever a
    keyword such as ``auth`` or ``secret`` matches, keep its route words and redact anything value-like
    (:func:`scrub_target_path`). Query parameter *names* are kept as-is. Every other attribute, including a
    plain ``path`` from another library's span, keeps Logfire's default scrubbing.
    """
    path = match.path
    if len(path) < 2 or path[0] not in {'attributes', 'message'}:
        return None
    if path[1] == 'target_path' and isinstance(match.value, str) and match.value.startswith('/'):
        return scrub_target_path(match.value)
    if path[0] == 'attributes' and path[1] in {'target_query_keys', 'search_query'}:
        return match.value
    return None


def keep_content(match: ScrubMatch) -> Any:
    """Scrub callback: return the original value for :data:`CONTENT_ATTRIBUTES` and target paths, else ``None``."""
    if (kept := keep_target_path(match)) is not None:
        return kept
    path = match.path
    return match.value if len(path) >= 2 and path[0] == 'attributes' and path[1] in CONTENT_ATTRIBUTES else None


def configure_telemetry(*, log_path: Path | None, remote: bool, service_version: str, content: bool = False) -> None:
    """Configure Logfire once for the process: the local JSONL log, and remote export only if *remote*.

    With *content*, model and tool content skips the default scrubber (see :data:`CONTENT_ATTRIBUTES`).
    Without it, :data:`ANTHROPIC_CONTENT_ENV` is removed from this process. The SDK reads it when a client is
    constructed, so call this before building any model.
    Target-request ``target_path`` keeps its route words, ``target_query_keys`` its names, and a web search's
    ``search_query`` its text in all modes (:func:`keep_target_path`, #269, #345).

    Never ``instrument_httpx()``: the target client carries engagement credentials.
    """
    import logfire

    if not content:
        os.environ.pop(ANTHROPIC_CONTENT_ENV, None)
    processors = [] if log_path is None else [SimpleSpanProcessor(JsonlSpanExporter(log_path))]
    logfire.configure(
        service_name='partex',
        service_version=service_version,
        send_to_logfire='if-token-present' if remote else False,
        console=False,
        additional_span_processors=processors,
        scrubbing=logfire.ScrubbingOptions(callback=keep_content if content else keep_target_path),
    )
    logfire.instrument_pydantic_ai()


type SecretSupplier = Callable[[], Iterable[str]]

_SESSION_SECRETS: ContextVar[SecretSupplier | None] = ContextVar('partex_session_secrets', default=None)


@contextmanager
def bind_session_secrets(supplier: SecretSupplier) -> Generator[None]:
    """Bind a live session secret supplier so telemetry processors can scrub engagement credentials (#413).

    *supplier* is queried lazily on each :func:`session_secrets` call (never cached or written to disk, and
    exposing values only, never credential names) so credentials added, replaced, cleared, or auto-retired
    during the session remain covered, and the binding resets on normal exit, exception, or cancellation.

    Because the binding lives in a :class:`~contextvars.ContextVar`, downstream telemetry hooks must read
    :func:`session_secrets` synchronously on the session's execution context—inside ``SpanProcessor.on_start``
    / ``SpanProcessor.on_end`` or a synchronous scrubbing callback—never from an asynchronous ``SpanExporter``
    or background worker thread (such as ``BatchSpanProcessor``'s export thread, which runs on a plain
    ``threading.Thread`` without the session context and would silently see ``()``).
    """
    token = _SESSION_SECRETS.set(supplier)
    try:
        yield
    finally:
        _SESSION_SECRETS.reset(token)


def session_secrets() -> tuple[str, ...]:
    """Active and retired engagement secrets for the current live session, or ``()`` outside one (#413).

    Must be called synchronously on the session's context (for example in ``SpanProcessor.on_start`` /
    ``on_end`` or a scrubbing callback), never from a background exporter/worker thread. Spans ending outside
    ``live_session`` (including ``run_test``) also receive ``()``.
    """
    supplier = _SESSION_SECRETS.get()
    if supplier is None:
        return ()
    return tuple(secret for secret in supplier() if secret)


@contextmanager
def bind_run_id(run_id: str) -> Generator[None]:
    """Attach *run_id* to OTel baggage so every child span (agent, chat, tool, target request) carries it (#269)."""
    import logfire

    with logfire.set_baggage(run_id=run_id):
        yield


@contextmanager
def run_span(run_id: str, mode: str) -> Generator[None]:
    """Bind *run_id* and put a whole chat/agent session under one ``partex.run`` span, so one trace (#347).

    An exception leaving the session records its class name only: Logfire would otherwise record the raw
    exception, which can carry URLs or response bodies.
    """
    import logfire

    suppress_unconfigured_warning()
    with bind_run_id(run_id), ExitStack() as stack:
        span = stack.enter_context(logfire.span('partex.run', mode=mode))
        try:
            yield
        except BaseException as exc:
            span.set_attribute('error_type', type(exc).__name__)
            stack.close()  # end the span without handing it the exception
            raise


def suppress_unconfigured_warning() -> None:
    """Silence ``LogfireNotConfiguredWarning`` when telemetry is intentionally disabled."""
    import logfire

    logfire.DEFAULT_LOGFIRE_INSTANCE.config.ignore_no_config = True


def announce_scrubbing(*, content: bool) -> None:
    """Tell the operator what a remote export keeps (stderr, once, #238)."""
    if content:
        line = 'off for model and tool content (--logfire-content); it can carry cleartext secrets'
    else:
        line = (
            'default (tool arguments and results mentioning words like "auth" are blanked; --logfire-content or '
            f'{LOGFIRE_CONTENT_ENV}=1 keeps them). Model message history is exported either way'
        )
    print(f'partex: logfire content scrubbing: {line}', file=sys.stderr)


def announce(path: Path | None) -> None:
    """Tell the operator where the log is (stderr, once, before any terminal UI takes over)."""
    if path is not None:
        print(f'partex: logging to {path}', file=sys.stderr)
