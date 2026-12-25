"""HAR import and bundle export — the MITM-free capture round-trip (PLAN §8, §17.5 Q5; DEPS.md §3.6).

Two directions around the passive bundle format (:mod:`partex.bundle`):

- :func:`import_har`: an operator-exported HAR file → a passive-reviewable bundle directory.
  Entries outside the declared target origin are filtered with a reported drop count and a
  per-host histogram (DEPS.md §3.6); an import with zero in-scope entries is an operator error.
- :func:`export_bundle`: a run's stored captures → a bundle directory, so ``partex review`` can
  re-run the passive checks over them. ``secret_fields`` values are redacted by default;
  ``include_secrets=True`` opts back in (and warns).

The same HAR and import options or the same stored evidence produce byte-identical bundles
(PLAN §12) — files are written with the single canonical JSON
encoding and evidence IDs are content-derived. Import and export never open a socket and never
read the engagement file back: everything is derived from the run's stored evidence and scope
snapshot (a live run's engagement path may already be gone, e.g. a script's temp dir).
"""

import base64
import binascii
import json
import re
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast
from warnings import warn

from .bundle import MANIFEST_NAME, MAX_CONTENT_BYTES, MAX_HEADERS, MAX_URL_BYTES, max_evidence_files
from .errors import ValidationFailed
from .export import ExportStore, IncludeSecretsWarning
from .ids import canonical_json, evidence_id
from .models import Headers, HttpEvidence, HttpExchange, HttpRequest, HttpResponse, redact
from .storage import RunRecord

__all__ = [
    'ExportResult',
    'ImportResult',
    'export_bundle',
    'import_har',
]

MAX_HAR_BYTES = 64 * 1024 * 1024
"""Refuse to read a HAR larger than this before parsing (an operator capture of one app stays far below)."""

_EVIDENCE_DIR = 'evidence'

# Request headers whose values are always credentials in an operator capture, mirroring the live
# client's blanket marking (target.py `_CREDENTIAL_REQUEST_HEADERS`); response Set-Cookie values too.
_CREDENTIAL_REQUEST_HEADERS = frozenset({'authorization', 'proxy-authorization', 'cookie'})
_CREDENTIAL_BODY_KEY_RE = re.compile(
    r'(?:pass(?:word|wd|phrase)|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|'
    r'credential|csrf|xsrf|jwt|bearer|session[_-]?id|auth[_-]?token)|^(?:pass|pwd|otp|totp|mfa|pin|auth)$',
    re.IGNORECASE,
)
_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^\s;]+))', re.IGNORECASE)
_MULTIPART_NAME_RE = re.compile(r'Content-Disposition:\s*form-data;[^\r\n]*?\bname="([^"]+)"', re.IGNORECASE)
# Raw-text fallback shapes (#294) for the credential-named keys the structured checks miss:
# ``key=value`` / ``key: value`` pairs (newline-separated ``text/plain`` posts, GraphQL inline
# arguments, JSON fragments inside strings) and ``<key>value</key>`` XML/SOAP elements. Keys are
# boundary-anchored so identifiers inside longer words (``authorize``, ``hunter2``) do not fire;
# values must be non-empty, so a bare ``password=`` is not a credential.
# Linear-time by construction (#307 review): a key may only start where the previous character cannot extend
# it (so a long `a.a.a...` run is tried once, not at every word boundary), and keys/attributes are bounded.
# The key may be followed by a closing (optionally escaped) quote, so `"password":"x"` and `\\"password\\": \\"x\\"`
# match; an element value may be wrapped in CDATA.
_RAW_CREDENTIAL_PAIR_RE = re.compile(
    r'(?<![\w.\-])(?P<pair_key>[A-Za-z_][\w.\-]{0,63})\\?["\']?\s*[=:]\s*\\?["\']?(?P<pair_val>[^"\'\s<>\\]+)'
    r'|<\s*(?P<tag_key>[A-Za-z_][\w.\-:]{0,63})[^<>]{0,256}>\s*(?:<!\[CDATA\[)?\s*(?P<tag_val>[^<\]\s][^<\]]*)',
    re.IGNORECASE,
)
_BINARY_MIME_PREFIXES = ('image/', 'audio/', 'video/')
_BINARY_MIMES = frozenset({'application/octet-stream', 'application/pdf', 'application/zip', 'application/gzip'})
_STATIC_MIME_PREFIXES = (*_BINARY_MIME_PREFIXES, 'font/', 'application/font-', 'application/x-font-')
_STATIC_SUFFIXES = (
    '.png',
    '.jpg',
    '.jpeg',
    '.gif',
    '.webp',
    '.ico',
    '.woff',
    '.woff2',
    '.ttf',
    '.eot',
    '.avif',
    '.bmp',
    '.otf',
    '.mp3',
    '.mp4',
    '.ogg',
    '.wav',
    '.webm',
)
_RETAINED_SUFFIXES = (
    '.html',
    '.htm',
    '.json',
    '.xml',
    '.graphql',
    '.gql',
    '.js',
    '.mjs',
    '.cjs',
    '.map',
    '.yaml',
    '.yml',
    '.svg',
)
_RETAINED_MIME_RE = re.compile(
    r'(?:^|[+./-])(?:html|json|xml|graphql|javascript|ecmascript|yaml|openapi|sourcemap|source-map)(?:$|[+.-])'
)
_TEXT_PART_KINDS = ('text/', 'json', 'xml', 'javascript', 'x-www-form-urlencoded')
_OVERSIZE_REASONS = frozenset({'oversize_url', 'too_many_headers'})


# ── Result types ─────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class ImportResult:
    """What one ``import-har`` did."""

    root: Path
    base_url: str
    target_name: str
    evidence_count: int
    dropped_out_of_scope: int
    """Entries outside the declared target origin, with a per-host histogram in ``dropped_hosts``."""
    dropped_hosts: dict[str, int]
    dropped_oversize: int
    """Entries skipped for exceeding a bundle cap (URL or header count) before any file was written."""
    duplicates: int
    """Entries skipped as byte-identical to an earlier one (the loader would dedup them anyway)."""
    dropped_reasons: dict[str, int] = field(default_factory=dict[str, int])
    """Per-reason counts of entries filtered or rejected before bundle writing."""


@dataclass(frozen=True, slots=True)
class ExportResult:
    """What one ``export-bundle`` did."""

    root: Path
    run_id: str
    base_url: str
    target_name: str
    evidence_count: int
    redacted: bool


# ── HAR import ───────────────────────────────────────────────────────────────


def _origin(url: str) -> str | None:
    """The comparable origin of *url* (scheme, normalized host, effective port), or ``None``.

    Default ports fold away (``https://h:443`` == ``https://h``); hosts are lowercased; only
    ``http``/``https`` are origins here — a HAR's ``data:``/``chrome-extension://`` entries are
    never capture material for a web-app engagement.
    """
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:  # a non-numeric or out-of-range port
        return None
    default = 443 if parsed.scheme == 'https' else 80
    if port is None or port == default:
        return f'{parsed.scheme}://{parsed.hostname.lower()}'
    return f'{parsed.scheme}://{parsed.hostname.lower()}:{port}'


def _is_invalid_url(url: object) -> bool:
    """Whether a HAR entry's URL is malformed: not a string, unparseable, bad port, no scheme, or http(s) without host.

    Well-formed non-HTTP URLs (``data:``, ``chrome-extension://``) are not invalid: they are out of scope.
    """
    if not isinstance(url, str):
        return True
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError:
        return True
    return not parsed.scheme or (parsed.scheme in ('http', 'https') and not parsed.hostname)


def _target_host(base_url: str) -> str:
    host = urllib.parse.urlsplit(base_url).hostname or base_url
    return host.lower()


def _read_har(path: str | Path) -> list[dict[str, Any]]:
    """Read and structurally validate the HAR at *path*; return its entries.

    Only the shape partex consumes is required: a top-level ``log`` object with an ``entries``
    list. Everything else in the spec (``log.version``, ``creator``, page/timing data) is
    ignored, and unknown per-entry fields are left alone rather than guessed at.
    """
    har_path = Path(path)
    if not har_path.is_file():
        raise ValidationFailed(f'{har_path}: HAR file not found', rule_code='har-parse')
    if har_path.stat().st_size > MAX_HAR_BYTES:
        raise ValidationFailed(f'{har_path.name}: larger than {MAX_HAR_BYTES} bytes', rule_code='har-too-large')
    try:
        data: Any = json.loads(har_path.read_text(encoding='utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationFailed(f'{har_path.name}: invalid HAR: {exc}', rule_code='har-parse') from exc
    if not isinstance(data, dict):
        raise ValidationFailed(f'{har_path.name}: invalid HAR: expected a JSON object', rule_code='har-parse')
    top = cast(dict[str, Any], data)
    log = top.get('log')
    if not isinstance(log, dict):
        raise ValidationFailed(f'{har_path.name}: invalid HAR: log must be an object', rule_code='har-parse')
    log_record = cast(dict[str, Any], log)
    entries = log_record.get('entries')
    if not isinstance(entries, list):
        raise ValidationFailed(f'{har_path.name}: invalid HAR: log.entries must be a list', rule_code='har-parse')
    typed: list[dict[str, Any]] = []
    for index, entry in enumerate(cast(list[Any], entries)):
        if not isinstance(entry, dict):
            raise ValidationFailed(
                f'{har_path.name}: entry {index} must be an object with request and response objects',
                rule_code='har-parse',
            )
        record = cast(dict[str, Any], entry)
        if not isinstance(record.get('request'), dict) or not isinstance(record.get('response'), dict):
            raise ValidationFailed(
                f'{har_path.name}: entry {index} must be an object with request and response objects',
                rule_code='har-parse',
            )
        typed.append(record)
    return typed


def _har_headers(raw: Any) -> Headers | None:
    """HAR ``headers`` (a list of ``{name, value}``) → wire-order pairs; ``None`` when malformed."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        return None
    pairs: Headers = []
    for header in cast(list[Any], raw):
        if not isinstance(header, dict):
            return None
        record = cast(dict[str, Any], header)
        name = record.get('name')
        value = record.get('value')
        if not isinstance(name, str) or not isinstance(value, str):
            return None
        pairs.append((name, value))
    return pairs


def _capped_text(text: str, limit: int = MAX_CONTENT_BYTES) -> str:
    """Truncate *text* to the given encoded byte limit, defaulting to the bundle cap.

    The cut may land inside a multi-byte character; the incomplete tail is dropped rather than
    storing a broken encoding (same policy as the live capture's ``_decode_body``).
    """
    encoded = text.encode()
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode(errors='ignore')


def _har_body(content: Any) -> tuple[str | None, Literal['truncated', 'refused'] | None]:
    """HAR response ``content`` → ``(body, body_note)``; ``(None, None)`` when there is no body.

    ``encoding: base64`` is decoded first; non-UTF-8 bytes are refused (``body_note='refused'``,
    the live capture's term for “binary, not stored”). Plain text over the bundle cap is
    truncated with ``body_note='truncated'``.
    """
    if not isinstance(content, dict):
        return None, None
    record = cast(dict[str, Any], content)
    text = record.get('text')
    if not isinstance(text, str):
        return None, None
    if record.get('encoding') == 'base64':
        try:
            decoded = base64.b64decode(text, validate=True)
        except binascii.Error, ValueError:
            return None, 'refused'
        try:
            text = decoded.decode('utf-8')
        except UnicodeDecodeError:
            return None, 'refused'
    if len(text.encode()) > MAX_CONTENT_BYTES:
        return _capped_text(text), 'truncated'
    return text, None


def _is_binary_mime(mime: str) -> bool:
    return mime.startswith(_BINARY_MIME_PREFIXES) or mime in _BINARY_MIMES


_FORM_ENCODED_RE = re.compile(r"[A-Za-z0-9\-._~!*'()+]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9\-._~!*'()+]*)*")


def _form_encode(text: str) -> str:
    """Encode one ``postData.params`` name or value for an ``x-www-form-urlencoded`` body.

    Exporters disagree: Chrome DevTools copies params from the raw body (still encoded, e.g. ``a%40b.com``,
    ``a+b``), Firefox decodes them (``a@b.com``, ``a b``). A value that is already valid form encoding and
    contains an escape (``%XX`` or ``+``) passes through unchanged; anything else is encoded. A decoded value
    that is itself valid encoding (a literal ``a+b``) is ambiguous and passes through.
    """
    if ('%' in text or '+' in text) and _FORM_ENCODED_RE.fullmatch(text):
        return text
    return urllib.parse.quote_plus(text)


def _reconstruct_post_params(
    post: dict[str, Any], request_headers: Headers
) -> tuple[str | None, Literal['reconstructed', 'truncated'] | None]:
    """Reconstruct a request body from HAR ``postData.params`` when ``text`` is absent.

    Returns the body and a note for multipart reconstruction or truncation.
    """
    raw_params = post.get('params')
    if not isinstance(raw_params, list) or not raw_params:
        return None, None
    params = [cast(dict[str, Any], item) for item in cast(list[Any], raw_params) if isinstance(item, dict)]
    named = [param for param in params if isinstance(param.get('name'), str)]
    if not named:
        return None, None

    raw_mime = post.get('mimeType')
    mime_str = raw_mime if isinstance(raw_mime, str) and raw_mime.strip() else ''
    if not mime_str:
        for header_name, header_value in request_headers:
            if header_name.lower() == 'content-type' and header_value.strip():
                mime_str = header_value
                break
    base_mime = mime_str.split(';', 1)[0].strip().lower()
    if _is_binary_mime(base_mime):
        return None, None

    if base_mime == 'multipart/form-data':
        # The stored request keeps its Content-Type header, so the rebuilt body must use that header's
        # boundary when postData.mimeType omits one (a bare 'multipart/form-data').
        header_ctypes = [value for name, value in request_headers if name.lower() == 'content-type']
        match = next(
            (m for m in (_BOUNDARY_RE.search(text) for text in [mime_str, *header_ctypes]) if m is not None), None
        )
        boundary = (match.group(1) or match.group(2)) if match else '----partex-har-boundary'
        closing = f'--{boundary}--\r\n'
        remaining = MAX_CONTENT_BYTES - len(closing.encode())
        if remaining < 0:
            return None, 'truncated'
        chunks: list[str] = []
        truncated = False
        for param in named:
            name = cast(str, param['name'])
            value = param.get('value')
            file_name = param.get('fileName')
            part_ctype = param.get('contentType')
            has_file = isinstance(file_name, str) and bool(file_name)
            ctype_str = part_ctype.strip() if isinstance(part_ctype, str) and part_ctype.strip() else None
            binary_part = (has_file and not isinstance(value, str)) or (
                ctype_str is not None and not any(kind in ctype_str.lower() for kind in _TEXT_PART_KINDS)
            )
            if binary_part:
                continue
            safe_name = name.replace('\r', '').replace('\n', '').replace('"', '\\"')
            disposition = f'Content-Disposition: form-data; name="{safe_name}"'
            if isinstance(file_name, str) and file_name:
                safe_file = file_name.replace('\r', '').replace('\n', '').replace('"', '\\"')
                disposition += f'; filename="{safe_file}"'
            lines = [f'--{boundary}', disposition]
            if ctype_str is not None:
                lines.append(f'Content-Type: {ctype_str}')
            prefix = '\r\n'.join(lines) + '\r\n\r\n'
            value_budget = remaining - len(prefix.encode()) - len('\r\n')
            if value_budget < 0:
                truncated = True
                continue
            text_value = value if isinstance(value, str) else ''
            capped = _capped_text(text_value, value_budget)
            truncated |= capped != text_value
            remaining = value_budget - len(capped.encode())
            chunks.extend([prefix, capped, '\r\n'])
        if truncated:
            return ''.join([*chunks, closing]), 'truncated'
        if not chunks:
            return None, None
        return ''.join([*chunks, closing]), 'reconstructed'

    pairs: list[tuple[str, str]] = []
    for param in named:
        name = cast(str, param['name'])
        value = param.get('value')
        file_name = param.get('fileName')
        if isinstance(file_name, str) and file_name and not isinstance(value, str):
            continue
        pairs.append((name, value if isinstance(value, str) else ''))
    if not pairs:
        return None, None
    rebuilt = '&'.join(f'{_form_encode(name)}={_form_encode(value)}' for name, value in pairs)
    capped = _capped_text(rebuilt)
    # Keep equivalent raw and reconstructed URL-encoded bodies byte-identical across exporters.
    return capped, 'truncated' if capped != rebuilt else None


def _json_has_secret(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in cast(dict[Any, Any], value).items():
            if isinstance(key, str) and _CREDENTIAL_BODY_KEY_RE.search(key) and item is not None and item != '':
                return True
            if _json_has_secret(item):
                return True
    elif isinstance(value, list):
        for item in cast(list[Any], value):
            if _json_has_secret(item):
                return True
    return False


def _raw_text_has_secret(body: str) -> bool:
    """Raw-text fallback of :func:`_body_has_secret`: shapes the structured checks miss (#294).

    Scans for credential-named keys in ``key=value`` / ``key: value`` pairs and
    ``<key>value</key>`` elements, reusing :data:`_CREDENTIAL_BODY_KEY_RE` for the key match.
    Over-marking is acceptable: a false positive redacts a body in exports, a false negative
    leaks a credential.
    """
    for match in _RAW_CREDENTIAL_PAIR_RE.finditer(body):
        key = match.group('pair_key') or match.group('tag_key')
        value = match.group('pair_val') if match.group('pair_key') else match.group('tag_val')
        key = key.rsplit(':', 1)[-1] if key else key  # an XML namespace prefix (`ns:pin`) is not part of the name
        if key and _CREDENTIAL_BODY_KEY_RE.search(key) and value and value.strip():
            return True
    return False


def _body_has_secret(body: str) -> bool:
    """Whether a captured request body appears to carry credentials (password, token, secret, CSRF).

    Structured checks first — JSON keys, multipart part names, urlencoded pairs — then the
    :func:`_raw_text_has_secret` fallback for XML/SOAP, inline-GraphQL, and ``text/plain``
    bodies (#294). A multipart body whose part names are benign no longer short-circuits the
    fallback, so a credential inside a part's value is still marked.
    """
    stripped = body.strip()
    if stripped.startswith(('{', '[')):
        try:
            parsed: Any = json.loads(stripped)
        except ValueError:
            pass
        else:
            if _json_has_secret(parsed):
                return True
    if any(_CREDENTIAL_BODY_KEY_RE.search(name) for name in _MULTIPART_NAME_RE.findall(body)):
        return True
    if '=' in body:
        for key, val in urllib.parse.parse_qsl(body, keep_blank_values=True):
            if _CREDENTIAL_BODY_KEY_RE.search(key) and val:
                return True
    return _raw_text_has_secret(body)


def _secret_fields(exchange: HttpExchange) -> list[str]:
    """Blanket-mark credential header values and secret-bearing request bodies, mirroring live captures.

    An operator capture carries whatever the browser sent and the target issued: request
    ``Cookie``/``Authorization``/``Proxy-Authorization`` values, login/credential request bodies,
    and every response ``Set-Cookie`` value are secrets until proven otherwise, so export/show
    redaction works unchanged.
    """
    paths: list[str] = []
    for index, (name, _) in enumerate(exchange.request.headers):
        if name.lower() in _CREDENTIAL_REQUEST_HEADERS:
            paths.append(f'$.http.request.headers[{index}][1]')
    if exchange.request.body and _body_has_secret(exchange.request.body):
        paths.append('$.http.request.body')
    for index, (name, _) in enumerate(exchange.response.headers):
        if name.lower() == 'set-cookie':
            paths.append(f'$.http.response.headers[{index}][1]')
    return paths


def _static_drop_reason(url: str, status: int, headers: Headers, response: dict[str, Any]) -> str | None:
    if status >= 400 or any(name.lower() == 'set-cookie' for name, _ in headers):
        return None
    if status != 304 and not 200 <= status < 300:
        return None

    raw_content = response.get('content')
    content = cast(dict[str, Any], raw_content) if isinstance(raw_content, dict) else {}
    text = content.get('text')
    has_exported_body = isinstance(text, str) and bool(text)

    mimes = [value for name, value in headers if name.lower() == 'content-type']
    mime = content.get('mimeType')
    if isinstance(mime, str):
        mimes.append(mime)
    media_types = [value.partition(';')[0].strip().lower() for value in mimes]
    path = urllib.parse.unquote(urllib.parse.urlsplit(url).path).lower()
    if path.endswith(_RETAINED_SUFFIXES) or any(_RETAINED_MIME_RE.search(mime) for mime in media_types):
        return None
    if not (path.endswith(_STATIC_SUFFIXES) or any(mime.startswith(_STATIC_MIME_PREFIXES) for mime in media_types)):
        return None
    if status == 304:
        # A Content-Length header can describe the cached representation rather than the transferred body.
        body_size = response.get('bodySize')
        if not has_exported_body and not (isinstance(body_size, int) and body_size > 0):
            return 'not_modified'
        return None
    if has_exported_body:
        # A captured text body may contradict the MIME type or path, even in a base64 export.
        body, _ = _har_body(content)
        if body and '\x00' not in body:
            return None
    return 'static_asset'


def _entry_to_exchange(entry: dict[str, Any], *, keep_static: bool = False) -> tuple[HttpExchange | None, str | None]:
    """Build the :class:`~partex.models.HttpExchange` for one HAR entry, or ``(None, drop_reason)``.

    Drops happen for static noise, bundle cap violations (``oversize_url``, ``too_many_headers``), or field-level
    problems (``invalid_method``, ``invalid_url``, ``invalid_status``, ``malformed_headers``) — a
    single aborted or malformed entry (such as Chrome's ``status: 0``) is counted by reason instead
    of failing the whole capture.
    """
    request = entry['request']
    response = entry['response']
    method = request.get('method')
    url = request.get('url')
    status = response.get('status')
    if not isinstance(method, str) or not method.strip():
        return None, 'invalid_method'
    if not isinstance(url, str) or _origin(url) is None:
        return None, 'invalid_url'
    if isinstance(status, bool) or not isinstance(status, int) or status <= 0:
        return None, 'invalid_status'
    if len(url.encode()) > MAX_URL_BYTES:
        return None, 'oversize_url'
    request_headers = _har_headers(request.get('headers'))
    response_headers = _har_headers(response.get('headers'))
    if request_headers is None or response_headers is None:
        return None, 'malformed_headers'
    if len(request_headers) > MAX_HEADERS or len(response_headers) > MAX_HEADERS:
        return None, 'too_many_headers'
    if not keep_static and method.upper() in ('GET', 'HEAD'):
        reason = _static_drop_reason(url, status, response_headers, response)
        if reason is not None:
            return None, reason
    request_body = request.get('postData')
    body: str | None = None
    request_body_note: Literal['reconstructed', 'truncated'] | None = None
    if isinstance(request_body, dict):
        post = cast(dict[str, Any], request_body)
        text = post.get('text')
        if isinstance(text, str) and text:
            body = _capped_text(text)
        else:
            body, request_body_note = _reconstruct_post_params(post, request_headers)
            if body is None and isinstance(text, str):
                body = _capped_text(text)
    response_body, body_note = _har_body(response.get('content'))
    return (
        HttpExchange(
            request=HttpRequest(
                method=method, url=url, headers=request_headers, body=body, body_note=request_body_note
            ),
            response=HttpResponse(
                status_code=status, headers=response_headers, body=response_body, body_note=body_note
            ),
        ),
        None,
    )


def _default_target(entries: list[dict[str, Any]]) -> str | None:
    """The most frequent request origin in the HAR; ties break by first appearance.

    A capture of one app is dominated by that app's origin, so analytics/CDN hosts lose without
    the operator having to name anything. ``None`` when no entry has a usable origin.
    """
    counts: Counter[str] = Counter()
    for entry in entries:
        url = entry['request'].get('url')
        origin = _origin(url) if isinstance(url, str) else None
        if origin is not None:
            counts[origin] += 1
    if not counts:
        return None
    return counts.most_common(1)[0][0]


def import_har(
    har_path: str | Path,
    out_dir: str | Path,
    *,
    target: str | None = None,
    keep_static: bool = False,
) -> ImportResult:
    """Import the HAR at *har_path* into a passive-reviewable bundle at *out_dir*.

    *target* declares the capture's target origin (scheme + host [+ port]); when omitted it is
    inferred as the most frequent request origin. Entries whose origin does not match exactly
    are dropped with a reported count and per-host histogram; zero in-scope entries is an
    operator error (:class:`~partex.errors.ValidationFailed`, ``rule_code='har-empty'``).
    Static media, including its bodyless cache revalidations, is filtered unless *keep_static* is true.
    Successful imports with the same HAR and options produce a byte-identical bundle.
    """
    limit = max_evidence_files()
    entries = _read_har(har_path)
    base_url = target if target is not None else _default_target(entries)
    normalized = _origin(base_url) if base_url is not None else None
    if base_url is None or normalized is None:
        raise ValidationFailed(f'no usable target: {base_url!r}', rule_code='har-target')

    kept: list[HttpExchange] = []
    dropped_hosts: Counter[str] = Counter()
    dropped_reasons: Counter[str] = Counter()
    duplicates = 0
    seen: set[str] = set()
    for entry in entries:
        url = entry['request'].get('url')
        if _is_invalid_url(url):
            dropped_reasons['invalid_url'] += 1
            continue
        url = cast(str, url)
        entry_origin = _origin(url)
        if entry_origin != normalized:
            dropped_hosts[(urllib.parse.urlsplit(url).hostname or '<no host>').lower()] += 1
            continue
        exchange, reason = _entry_to_exchange(entry, keep_static=keep_static)
        if exchange is None:
            dropped_reasons[reason or 'invalid_entry'] += 1
            continue
        probe = HttpEvidence(id='', source='', http=exchange)
        content_id = evidence_id(probe)
        if content_id in seen:
            duplicates += 1
            continue
        seen.add(content_id)
        kept.append(exchange)

    dropped_oversize = sum(count for reason, count in dropped_reasons.items() if reason in _OVERSIZE_REASONS)

    if not kept:
        details: list[str] = []
        if dropped_hosts:
            details.append(', '.join(f'{host} {count}' for host, count in sorted(dropped_hosts.items())))
        if dropped_reasons:
            details.append(', '.join(f'{reason} {count}' for reason, count in sorted(dropped_reasons.items())))
        detail = f' ({"; ".join(details)})' if details else ''
        raise ValidationFailed(f'no in-scope HAR entries for target {base_url}{detail}', rule_code='har-empty')
    if len(kept) > limit:
        raise ValidationFailed(
            f'{len(kept)} in-scope entries exceeds the bundle cap of {limit}', rule_code='har-too-large'
        )

    dropped = sum(dropped_hosts.values())
    notes = f'imported from {Path(har_path).name}'
    drops: list[str] = []
    if dropped:
        histogram = ', '.join(f'{host} {count}' for host, count in sorted(dropped_hosts.items()))
        drops.append(f'{dropped} out-of-scope (hosts: {histogram})')
    if duplicates:
        drops.append(f'{duplicates} duplicates')
    if drops:
        notes += '; dropped ' + ', '.join(drops)
    if dropped_reasons:
        reason_histogram = ', '.join(f'{reason} {count}' for reason, count in sorted(dropped_reasons.items()))
        notes += f'; filtered {sum(dropped_reasons.values())} in-scope ({reason_histogram})'

    root = Path(out_dir)
    evidence_dir = root / _EVIDENCE_DIR
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_files: list[str] = []
    for index, exchange in enumerate(kept, start=1):
        name = f'{_EVIDENCE_DIR}/{index:04d}.json'
        record = {
            'kind': 'http_exchange',
            'http': exchange.model_dump(mode='json'),
            'secret_fields': _secret_fields(exchange),
        }
        (root / name).write_bytes(canonical_json(record) + b'\n')
        evidence_files.append(name)
    manifest: dict[str, Any] = {
        'schema_version': 1,
        'target': {
            'name': _target_host(base_url),
            'base_url': base_url,
            'notes': notes,
        },
        'evidence_files': evidence_files,
        'suggested_checks': [],
    }
    (root / MANIFEST_NAME).write_bytes(canonical_json(manifest) + b'\n')
    return ImportResult(
        root=root,
        base_url=base_url,
        target_name=manifest['target']['name'],
        evidence_count=len(kept),
        dropped_out_of_scope=dropped,
        dropped_hosts=dict(sorted(dropped_hosts.items())),
        dropped_oversize=dropped_oversize,
        duplicates=duplicates,
        dropped_reasons=dict(sorted(dropped_reasons.items())),
    )


# ── Bundle export ─────────────────────────────────────────────────────────────


async def export_bundle(
    store: ExportStore,
    run_id: str,
    out_dir: str | Path,
    *,
    include_secrets: bool = False,
) -> ExportResult:
    """Write the captures of *run_id* to a passive-reviewable bundle at *out_dir*.

    The target is derived only from stored data (the engagement file may be gone): ``base_url``
    is the origin of the run's first HTTP exchange, ``name`` the first scope-snapshot host.
    ``secret_fields`` values are redacted unless ``include_secrets=True`` (which warns). The
    secret markers themselves are kept either way, so the exported bundle stays redact-on-export.
    """
    limit = max_evidence_files()
    run: RunRecord = await store.get_run(run_id)
    evidence = await store.evidence(run_id)
    if not evidence:
        raise ValidationFailed(f'run {run_id} has no evidence to export', rule_code='export-empty')
    if len(evidence) > limit:
        raise ValidationFailed(
            f'run {run_id} has {len(evidence)} evidence items, over the bundle cap of {limit}',
            rule_code='evidence-too-large',
        )

    first_url = next((item.http.request.url for item in evidence if isinstance(item, HttpEvidence)), None)
    origin = _origin(first_url) if first_url is not None else None
    if origin is None:
        raise ValidationFailed(
            f'run {run_id} has no HTTP evidence to derive a target from', rule_code='export-no-target'
        )
    hosts = [] if run.scope_snapshot is None else run.scope_snapshot.hosts
    name = (hosts[0] if hosts else urllib.parse.urlsplit(origin).hostname or 'target').lower()

    if include_secrets:
        warn(
            f'Exporting run {run_id} with include_secrets=True; output may contain unredacted secrets.',
            IncludeSecretsWarning,
            stacklevel=2,
        )

    root = Path(out_dir)
    evidence_dir = root / _EVIDENCE_DIR
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_files: list[str] = []
    for index, item in enumerate(evidence, start=1):
        record = (item if include_secrets else redact(item)).model_dump(mode='json', exclude={'id', 'source'})
        name_path = f'{_EVIDENCE_DIR}/{index:04d}.json'
        (root / name_path).write_bytes(canonical_json(record) + b'\n')
        evidence_files.append(name_path)
    manifest: dict[str, Any] = {
        'schema_version': 1,
        'target': {
            'name': name,
            'base_url': origin,
            'notes': f'exported from run {run_id}',
        },
        'evidence_files': evidence_files,
        'suggested_checks': [],
    }
    (root / MANIFEST_NAME).write_bytes(canonical_json(manifest) + b'\n')
    return ExportResult(
        root=root,
        run_id=run_id,
        base_url=origin,
        target_name=name,
        evidence_count=len(evidence),
        redacted=not include_secrets,
    )
