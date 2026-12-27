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
import threading
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from opentelemetry import baggage as otel_baggage
from opentelemetry.context import _SUPPRESS_INSTRUMENTATION_KEY, Context, attach, detach, get_current, get_value
from opentelemetry.sdk.trace import ReadableSpan, Span, SpanProcessor
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

from .models import scrub_secrets
from .paths import mkdir_private, state_dir

if TYPE_CHECKING:
    from logfire import ScrubMatch
    from logfire.types import StringValue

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


_TEMPLATE_FIELD_RE = re.compile(r'\{([^{}:!]+)(?:!([rsa]))?(?::([^{}]*))?\}')


def _format_local_message(template: str, attributes: Mapping[str, Any]) -> str | None:
    """Re-render a Logfire ``msg_template`` from local *attributes* without keyword scrubbing."""
    if '{{' in template or '}}' in template:
        return None

    def replace(match: re.Match[str]) -> str:
        key, conversion, spec = match.group(1), match.group(2), match.group(3) or ''
        if key not in attributes:
            raise KeyError(key)
        value: Any = attributes[key]
        if conversion == 'r':
            value = repr(value)
        elif conversion == 's':
            value = str(value)
        elif conversion == 'a':
            value = ascii(value)
        return format(value, spec)

    try:
        return _TEMPLATE_FIELD_RE.sub(replace, template)
    except (KeyError, ValueError, TypeError):  # fmt: skip
        return None


def _scrub_local_value(value: Any, secrets: Sequence[str]) -> Any:
    """Deterministically replace *secrets* in strings and nested collections without keyword destruction."""
    if not secrets:
        return value
    if isinstance(value, str):
        return scrub_secrets(value, secrets)
    if isinstance(value, Mapping):
        return {_scrub_local_value(k, secrets): _scrub_local_value(v, secrets) for k, v in value.items()}
    if isinstance(value, tuple):
        return tuple(_scrub_local_value(item, secrets) for item in value)
    if isinstance(value, list):
        return [_scrub_local_value(item, secrets) for item in value]
    return value


def local_span_record(span: ReadableSpan, secrets: Sequence[str] = ()) -> dict[str, Any]:
    """One local JSONL span dict: deterministic credential redaction only, security context intact (#415)."""
    record = span_record(span)
    raw_attrs: dict[str, Any] = record['attributes']
    had_scrubbed = raw_attrs.pop('logfire.scrubbed', None) is not None
    if secrets:
        record['name'] = scrub_secrets(record['name'], secrets)
        if isinstance(record['status_description'], str):
            record['status_description'] = scrub_secrets(record['status_description'], secrets)
        raw_attrs = {
            scrub_secrets(str(key), secrets): _scrub_local_value(val, secrets) for key, val in raw_attrs.items()
        }
        record['attributes'] = raw_attrs
        record['events'] = [
            {
                'name': scrub_secrets(event['name'], secrets),
                'time': event['time'],
                'attributes': {
                    scrub_secrets(str(k), secrets): _scrub_local_value(v, secrets)
                    for k, v in event['attributes'].items()
                },
            }
            for event in record['events']
        ]
    if had_scrubbed or 'target_path' in raw_attrs:
        template = raw_attrs.get('logfire.msg_template')
        if isinstance(template, str) and (formatted := _format_local_message(template, raw_attrs)) is not None:
            raw_attrs['logfire.msg'] = scrub_secrets(formatted, secrets) if secrets else formatted
    return record


class JsonlSpanExporter(SpanExporter):
    """Append each finished span to *path* as one JSON line (flushed per export, file mode ``0600``).

    The file is created on the first span, so a command that exits before doing any work (a usage
    error, a gate refusal) leaves no empty log behind (#126).
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._file: TextIO | None = None
        self._lock = threading.Lock()

    def _open(self) -> TextIO:
        if self._file is None:
            mkdir_private(self.path.parent)
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            self._file = os.fdopen(fd, 'a', encoding='utf-8')
        return self._file

    def write_record(self, record: Mapping[str, Any]) -> SpanExportResult:
        """Write one pre-serialized span dict as a JSONL line (mode ``0600``, flushed)."""
        with self._lock:
            try:
                file = self._open()
                file.write(json.dumps(record, default=str) + '\n')
                file.flush()
            except (OSError, ValueError):  # fmt: skip  # a full disk or closed file must never break a probe session
                return SpanExportResult.FAILURE
        return SpanExportResult.SUCCESS

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        with self._lock:
            try:
                file = self._open()
                for span in spans:
                    file.write(json.dumps(span_record(span), default=str) + '\n')
                file.flush()
            except (OSError, ValueError):  # fmt: skip  # a full disk or closed file must never break a probe session
                return SpanExportResult.FAILURE
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None


class _JsonlShutdownProcessor(SpanProcessor):
    """Keeps *exporter* registered in ``additional_span_processors`` for lifecycle management without ``on_end``."""

    def __init__(self, exporter: JsonlSpanExporter) -> None:
        self.span_exporter = exporter

    def shutdown(self) -> None:
        self.span_exporter.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


class LocalJsonlSpanProcessor(SpanProcessor):
    """Synchronous local JSONL processor attached directly to the ``TracerProvider`` (#415).

    Runs ``on_end`` on the caller's execution context *upstream* of Logfire's ``ScrubbingSpanProcessor`` so:
    - :func:`session_secrets` reads the live :class:`~contextvars.ContextVar` synchronously on the session context;
    - known active and retired engagement credentials (raw, percent-encoded, ``+``-encoded, and JSON-escaped) are
      redacted in place via :func:`~partex.models.scrub_secrets` without generic keyword destruction;
    - remote Logfire export keeps its own global ``ScrubbingOptions`` and ``logfire.msg`` formatting unchanged.
    """

    def __init__(self, exporter: JsonlSpanExporter) -> None:
        self.span_exporter = exporter

    def on_start(self, span: Span, parent_context: Context | None = None) -> None:
        pass

    def on_end(self, span: ReadableSpan) -> None:
        if bool(get_value(_SUPPRESS_INSTRUMENTATION_KEY)):
            return
        self.span_exporter.write_record(local_span_record(span, session_secrets()))

    def shutdown(self) -> None:
        self.span_exporter.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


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


def transform_target_path(value: StringValue) -> str:
    """Unconditionally apply :func:`scrub_target_path` to ``target_path`` on remote Logfire spans (#496).

    Logfire's ``ScrubbingOptions(callback=...)`` only runs when a scrubber keyword regex matches, so a
    keyword-free path carrying an unregistered runtime token (e.g. ``/api/verify/eyJhbGciOi...``) would
    otherwise export verbatim. ``transform_string`` runs before pattern matching on both
    ``('message', 'target_path')`` (rendering remote ``logfire.msg``) and ``('attributes', 'target_path')``,
    while :class:`LocalJsonlSpanProcessor` runs upstream and re-renders local ``logfire.msg`` from the
    un-scrubbed ``target_path`` (#415).
    """
    path = value.path
    if (
        len(path) == 2
        and path[0] in {'attributes', 'message'}
        and path[1] == 'target_path'
        and value.value.startswith('/')
    ):
        return scrub_target_path(value.value)
    return value.value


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


def configure_telemetry(
    *,
    log_path: Path | None,
    remote: bool,
    service_version: str,
    content: bool = False,
    remote_processors: Sequence[SpanProcessor] = (),
) -> None:
    """Configure Logfire once for the process: the local JSONL log, and remote export only if *remote*.

    Local JSONL (*log_path*) attaches :class:`LocalJsonlSpanProcessor` directly to the ``TracerProvider``
    upstream of Logfire's ``ScrubbingSpanProcessor`` (#415): security-testing context, ``run_code`` snippets,
    tool arguments/results, and exact non-secret ``target_path`` object IDs stay intact regardless of *content*,
    while active and retired engagement credentials from :func:`session_secrets` are deterministically redacted
    in place. Auxiliary model roles (``partex_search_agent``, ``partex_decision_agent``) keep their per-agent
    ``InstrumentationSettings(include_content=False)`` defaults alongside curated ``partex.web_search`` /
    ``partex.decision`` spans.

    Remote export (*remote* and any test *remote_processors*) sits downstream of Logfire's global scrubber:
    with *content*, :data:`CONTENT_ATTRIBUTES` skip the default keyword scrubber; without it,
    :data:`ANTHROPIC_CONTENT_ENV` is removed from this process (call before building any model). Remote
    ``target_path`` (and its ``logfire.msg``) passes through :func:`scrub_target_path` unconditionally via
    :func:`transform_target_path` (#496), while ``target_query_keys`` keeps its names and ``search_query``
    keeps its text in all modes (:func:`keep_target_path`, #269, #345).

    Never ``instrument_httpx()``: the target client carries engagement credentials.
    """
    import logfire

    if not content:
        os.environ.pop(ANTHROPIC_CONTENT_ENV, None)
    exporter = None if log_path is None else JsonlSpanExporter(log_path)
    processors: list[SpanProcessor] = list(remote_processors)
    if exporter is not None:
        processors.insert(0, _JsonlShutdownProcessor(exporter))
    instance = logfire.configure(
        service_name='partex',
        service_version=service_version,
        send_to_logfire='if-token-present' if remote else False,
        console=False,
        additional_span_processors=processors,
        scrubbing=logfire.ScrubbingOptions(
            callback=keep_content if content else keep_target_path,
            transform_string=transform_target_path,
        ),
    )
    if exporter is not None:
        active = instance if instance is not None else logfire.DEFAULT_LOGFIRE_INSTANCE
        active.config.get_tracer_provider().add_span_processor(LocalJsonlSpanProcessor(exporter))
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
    """Active and retired engagement secrets for the current live run, or ``()`` outside one (#413, #415).

    Bound during ``live_session``, ``run_test``, and ``run_verification``. Must be called synchronously on the
    active execution context (for example in ``SpanProcessor.on_start`` / ``on_end`` or a scrubbing callback),
    never from a background exporter/worker thread. Spans ending outside a bound live command receive ``()``.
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
def isolate_agent_baggage() -> Generator[None]:
    """Strip parent ``gen_ai.*`` OTel baggage around nested auxiliary agent runs (#507).

    Keeps ``run_id``, any non-``gen_ai.*`` baggage entries, and the active parent trace/span context intact,
    and restores the parent baggage on normal exit, exception, or cancellation.
    """
    current = get_current()
    gen_ai_keys = [key for key in otel_baggage.get_all(context=current) if key.startswith('gen_ai.')]
    if not gen_ai_keys:
        yield
        return
    clean = current
    for key in gen_ai_keys:
        clean = otel_baggage.remove_baggage(key, context=clean)
    token = attach(clean)
    try:
        yield
    finally:
        detach(token)


@contextmanager
def run_span(run_id: str, mode: str, **attributes: Any) -> Generator[None]:
    """Bind *run_id* and put a whole chat/agent session under one ``partex.run`` span, so one trace (#347).

    Extra non-``None`` *attributes* (for example ``auto``, ``plan_mode``, ``initial_prompt``, ``briefing``)
    are attached directly to the ``partex.run`` span. An exception leaving the session records its class
    name only: Logfire would otherwise record the raw exception, which can carry URLs or response bodies.
    """
    import logfire

    suppress_unconfigured_warning()
    extra = {key: value for key, value in attributes.items() if value is not None}
    with bind_run_id(run_id), ExitStack() as stack:
        span = stack.enter_context(logfire.span('partex.run', mode=mode, **extra))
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
