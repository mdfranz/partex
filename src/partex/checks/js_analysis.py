"""js-analysis — built-in passive check for downloaded JavaScript bundles and JS responses.

Parses JavaScript offline using ``tree-sitter`` + ``tree-sitter-javascript`` (never executes JS).
Extracts API endpoints, embedded secrets/config (redacted in output), version/build metadata,
``sourceMappingURL`` comments, and risky DOM/JS sinks as low-confidence leads.
"""

import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from html.parser import HTMLParser
from typing import Any, Literal, cast
from urllib.parse import urljoin, urlsplit, urlunsplit

import tree_sitter
import tree_sitter_javascript

from ..artifacts import read_verified_artifact
from ..models import ArtifactEvidence, CoverageEntry, Evidence, FindingDraft, HttpEvidence, Scope, get_header
from ..scope import ScopeViolation, check_url

CHECK_ID = 'js-analysis'
JS_ANALYSIS_RISK = CHECK_ID
CHECK_VERSION = '0.7'
CHECK_TITLE = 'JavaScript Bundle Analysis'
CHECK_DESCRIPTION = (
    'Analyze downloaded or captured JavaScript offline with tree-sitter for API endpoints, '
    'embedded secrets/config (redacted), version/build metadata, sourceMappingURL comments, '
    'and risky DOM/JS sinks.'
)

_JS_LANGUAGE = tree_sitter.Language(tree_sitter_javascript.language())

_STATIC_MOUNT_PREFIX = (
    r'(?:static|assets|img|images|fonts|media|css|js|dist|build|chunks|vendor|node_modules|src|components)/'
)
_STATIC_EXT_SUFFIX = r'\.(?:[cm]?js|[jt]sx?|css|scss|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot)$'
_API_SEGMENT = (
    r'(?:(?:[A-Za-z0-9]+[-_])+api|api(?:[-_][A-Za-z0-9]+)*|v\d+|graphql|auth|oauth2?|'
    r'login|sign[-_]?in|logout|sso|mfa|2fa|token|session|admin|internal|\.well-known)'
)
_API_PATH_RE = re.compile(
    rf'^(?!.*{_STATIC_EXT_SUFFIX})/(?:(?!{_STATIC_MOUNT_PREFIX})[A-Za-z0-9_-]{{1,32}}/)?'
    rf'{_API_SEGMENT}(?:/[A-Za-z0-9_./{{}}:-]*)?$',
    re.IGNORECASE,
)
_SECRET_KEY_RE = re.compile(
    r'(?:api_?key|secret|token|password|passwd|private_?key|auth_?token|client_?secret|access_?key)',
    re.IGNORECASE,
)
_SECRET_VALUE_RE = re.compile(
    r'^(?:sk-[A-Za-z0-9_-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|'
    r'ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|'
    r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})$'
)
_PUBLIC_CLIENT_KEY_RE = re.compile(r'^(?:phc_[A-Za-z0-9]{20,}|pk_(?:live|test)_[A-Za-z0-9]{10,})$')
"""Public-by-design client SDK keys (PostHog project keys, Stripe publishable keys), not secrets (#300)."""
_PUBLIC_SENTRY_DSN_RE = re.compile(
    r'^https?://[A-Za-z0-9]+@(?:[a-z0-9-]+\.)*sentry\.io/\d+(?:[/?#]\S*)?$',
    re.IGNORECASE,
)
"""Public Sentry client DSN (no ``:secret`` in userinfo): error-telemetry destination, not a secret (#300)."""
_PLAIN_URL_RE = re.compile(r'^(?:https?:)?//[^\s/@]+(?:[/?#]\S*)?$', re.IGNORECASE)
"""An ``http(s)://host/...`` link with no ``user:pass@`` userinfo: a destination, not a credential (#274)."""
_PLACEHOLDERS = frozenset(
    {'<redacted>', 'changeme', 'placeholder', 'example', 'your_api_key', 'todo', 'null', 'undefined', 'test', 'dummy'}
)
_VERSION_KEY_RE = re.compile(
    r'^(?:app_?version|version|build_?version|release_?tag|commit_?sha|git_?commit|build_?id|bundle_?id)$',
    re.IGNORECASE,
)
_VERSION_VAL_RE = re.compile(r'(?:v?\d+(?:\.\d+)+|v\d+|[0-9a-f]{7,40})', re.IGNORECASE)
_SOURCEMAP_RE = re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)')
_ROUTER_PATH_KEY_RE = re.compile(r'^(?:path|pathname|route|to)$', re.IGNORECASE)
"""Object keys whose string value is a router path literal (``{ path: '/account' }``)."""
_CHUNK_URL_RE = re.compile(r'\.chunk\.(?:js|mjs)$')
"""Webpack chunk outputs (``/static/js/admin.chunk.js``) — a feature/route lead in minified bundles."""
_BASE64_TOKEN_RE = re.compile(r'^[A-Za-z0-9+/=_-]{20,512}$')
_HEX40_RE = re.compile(r'^[0-9a-fA-F]{40}$')
_UUID_TOKEN_RE = re.compile(
    r'^(?:[A-Za-z]{2,16}-){0,3}[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
)
"""UUIDs and short-prefixed bundler debug-ID UUIDs (``sentry-dbid-<uuid>``): build metadata on innocuous names."""
_NON_SECRET_KEY_RE = re.compile(
    r'(?:integrity|hash|checksum|digest|etag|nonce|chunk|debug_?id|site_?key)', re.IGNORECASE
)
"""Keys whose long random-looking value is an integrity, cache, debug-ID, or public widget site key, not a secret."""
_HASH_PREFIX_RE = re.compile(r'^(?:sha(?:1|224|256|384|512)|md5)-', re.IGNORECASE)
"""Subresource-integrity style values (``sha384-<base64>``): high entropy by construction, never secrets."""
_VENDOR_SOURCE_RE = re.compile(
    r'(?:^|[/\\])node_modules[/\\]|(?:^|[/\\:])webpack[/\\](?:bootstrap|runtime)\b|^external\b', re.IGNORECASE
)
"""Third-party and bundler-runtime entries in a source map's ``sources`` (not the application's own code)."""
_CONTROL_RE = re.compile(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]+')
MAX_SOURCE_NAME_CHARS = 120
"""A source-map ``sources`` entry is target-controlled text; it is cleaned and capped before it reaches a finding."""
_HIGH_ENTROPY_MIN_BITS = 4.5
"""Shannon entropy (bits/char) floor for an identifier-independent secret-shaped token (truffleHog/gitleaks
model: random base64 clears it, random hex (~4.0) does not, so commit/build hashes stay out)."""

_HTTP_METHODS = frozenset({'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'})
_HTTP_CALL_CALLEES = frozenset({'fetch', 'axios'})
MAX_LISTED = 20
"""Occurrences, lines or endpoints listed in one finding; the rest are counted."""
_AXIOS_METHODS = frozenset({'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request'})
_AUTH_HEADER_RE = re.compile(
    r'^(?:authorization|proxy-authorization|x-(?:csrf|xsrf)(?:-token)?|x-auth-token|x-api-key|x-requested-with)$',
    re.IGNORECASE,
)
"""Header names that carry a credential or anti-CSRF value. Only the names are ever recorded (#397)."""
_AUTH_STORAGE_KEY_RE = re.compile(r'auth|token|session|jwt|csrf|xsrf|credential|login|user', re.IGNORECASE)
"""Web-storage key names that plausibly hold a session; the key name is recorded, never what it holds."""
_CHALLENGE_FIELD_RE = re.compile(
    r'^(?:cf-turnstile-response|g-recaptcha-response|h-captcha-response|altcha)$',
    re.IGNORECASE,
)
"""Form or payload field names carrying a CAPTCHA / proof-of-work token (recorded as lowercase names only)."""
_CHALLENGE_HEADER_RE = re.compile(
    r'^(?:x-(?:[a-z]{1,20}-)?)?captcha-(?:rejection|token|response|challenge|error|required)$',
    re.IGNORECASE,
)
"""Response or request header names naming a CAPTCHA / bot-challenge rejection or token (closed vocabulary, no digits)."""
_CHALLENGE_SITE_KEY_RE = re.compile(
    r'^(?:turnstile|recaptcha|hcaptcha|captcha|altcha)[_-]?(?:site[_-]?key|challenge[_-]?url)$',
    re.IGNORECASE,
)
"""Config property or variable names holding a CAPTCHA site key or challenge URL (key name only, never value)."""
_CHALLENGE_LOADERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ('challenges.cloudflare.com', re.compile(r'challenges\.cloudflare\.com', re.IGNORECASE)),
    ('/turnstile/v0/api.js', re.compile(r'/turnstile/v0/api\.js', re.IGNORECASE)),
    (
        'recaptcha/api.js',
        re.compile(r'(?:google\.com|recaptcha\.net)/recaptcha/(?:api|enterprise)\.js', re.IGNORECASE),
    ),
    ('hcaptcha.com/1/api.js', re.compile(r'hcaptcha\.com/1/api\.js|js\.hcaptcha\.com', re.IGNORECASE)),
)
"""Fixed loader labels matched against JS string literals so query-string site keys are never echoed."""


def _canonical_header(name: str) -> str:
    """A header name as it is usually written, so ``x-csrf-token`` is reported as ``X-CSRF-Token``."""
    return '-'.join(
        part.upper() if part in {'csrf', 'xsrf', 'api'} else part.capitalize() for part in name.lower().split('-')
    )


_LONG_RUN_RE = re.compile(r'[A-Za-z0-9+/=_\-]{16,}')
"""An unbroken run of characters, the shape of a pasted value rather than of a key name."""
_WEB_STORAGE_OBJECTS = frozenset({'localStorage', 'sessionStorage'})
_WEB_STORAGE_METHODS = frozenset({'getItem', 'setItem', 'removeItem'})
_HEADER_ACCESSORS = frozenset({'get', 'set', 'append', 'has', 'delete'})


@dataclass(frozen=True, slots=True)
class JsAnalysisResult:
    """Structured findings extracted from one JavaScript source by tree-sitter."""

    endpoints: tuple[str, ...]
    secrets: tuple[tuple[str, int], ...]  # (key_or_kind, 1-based line) — values are never stored
    versions: tuple[tuple[str, str, int], ...]  # (key, value, line)
    sourcemaps: tuple[tuple[str, int], ...]  # (url, line)
    sinks: tuple[tuple[str, int], ...]  # (sink_name, line)
    import_urls: tuple[str, ...]
    has_syntax_errors: bool
    syntax_errors: int = 0
    """Outermost parser error and missing-token nodes."""
    syntax_error_bytes: int = 0
    only_specifier_gaps: bool = False
    """Every error is a reserved word used as an import/export name, so nothing else was lost (#275)."""
    secret_values: tuple[tuple[str, int, str], ...] = field(default=(), repr=False)
    """(key_or_kind, line, value) for the operator-only ``/secrets`` export. Never put these in a finding,
    a log or a model-visible result."""
    auth_hints: tuple[tuple[str, str], ...] = ()
    """``(category, name)`` pairs for login and session signals: header names, storage key names,
    credential modes, authentication schemes and cookie access. Names only; never a value (#397)."""


@dataclass(frozen=True, slots=True)
class JsDiscovery:
    """Discovered script/chunk URLs partitioned by engagement scope (never auto-fetched)."""

    in_scope: tuple[str, ...]
    out_of_scope: tuple[str, ...]


class _ScriptTagParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.srcs: list[str] = []
        self.base: str | None = None  # the first ``<base href>``: relative ``src`` values resolve against it

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == 'base' and self.base is None:
            for name, value in attrs:
                if name.lower() == 'href' and value and value.strip():
                    self.base = value.strip()
            return
        if tag.lower() != 'script':
            return
        for name, value in attrs:
            if name.lower() == 'src' and value and value.strip():
                self.srcs.append(value.strip())


def _is_js_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    lower = content_type.lower()
    return 'javascript' in lower or 'ecmascript' in lower


def _url_path(url: str) -> str:
    """The lower-cased path of *url*, or ``''`` when it cannot be split (e.g. an unbalanced IPv6 bracket)."""
    try:
        return urlsplit(url).path.lower()
    except ValueError:
        return ''


def _is_js_url(url: str) -> bool:
    return _url_path(url).endswith(('.js', '.mjs', '.cjs'))


def _is_html_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    lower = content_type.lower()
    return 'text/html' in lower or 'application/xhtml+xml' in lower


def _is_js_evidence(item: Evidence) -> bool:
    """A successful, non-HTML response that is JavaScript by content type or URL (a ``/x.js`` 404 page is not)."""
    if isinstance(item, ArtifactEvidence):
        asset = item.artifact
        if _is_html_content_type(asset.content_type) or not 200 <= asset.status_code < 300:
            return False
        return _is_js_content_type(asset.content_type) or _is_js_url(asset.url)
    if isinstance(item, HttpEvidence):
        response = item.http.response
        if response.body is None or not 200 <= response.status_code < 300:
            return False
        ct = get_header(response.headers, 'content-type')
        if _is_html_content_type(ct):
            return False
        return _is_js_content_type(ct) or _is_js_url(item.http.request.url)
    return False


def _is_sourcemap_evidence(item: Evidence) -> bool:
    """A successfully downloaded artifact whose URL references a source map (``*.map``)."""
    if not isinstance(item, ArtifactEvidence):
        return False
    asset = item.artifact
    return 200 <= asset.status_code < 300 and _url_path(asset.url).endswith('.map')


def _clean_endpoint(url: str) -> str:
    """An endpoint without userinfo, query string or fragment, so no credential in a URL reaches a finding."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.split('?', 1)[0].split('#', 1)[0]
    netloc = parts.netloc.rsplit('@', 1)[-1]
    return urlunsplit((parts.scheme, netloc, parts.path, '', ''))


def _entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _same_identifier(key: str, value: str) -> bool:
    """Whether *value* is just *key* spelled again (``write_api_key: 'write_api_key'``), ignoring case and ``_``/``-``."""
    return key.lower().replace('-', '_') == value.lower().replace('-', '_')


def _is_public_client_token(value: str) -> bool:
    """Whether *value* is a known public write-only analytics/telemetry or publishable client SDK key (#300).

    Leaves tracker/SDK reporting to ``privacy-signals``; private counterparts (``phx_...``, ``sk_live_...``,
    ``rk_live_...``, legacy ``pub:priv@`` Sentry DSNs) do not match.
    """
    stripped = value.strip()
    return bool(_PUBLIC_CLIENT_KEY_RE.fullmatch(stripped) or _PUBLIC_SENTRY_DSN_RE.fullmatch(stripped))


def _looks_like_secret(value: str, key: str | None = None) -> bool:
    """Value-shape check for a secret-named key: one token (no spaces), long enough, and not a plain word.

    UI strings (``'Enter your password'``), enum words (``'Bearer'``), short labels, plain links to docs or
    settings pages, and a key's own name used as its value (an identity map of scope labels) do not qualify (#274).
    """
    value = value.strip()
    if not 8 <= len(value) <= 512 or any(ch.isspace() for ch in value) or value.lower() in _PLACEHOLDERS:
        return False
    if (
        _PLAIN_URL_RE.match(value)
        or _is_public_client_token(value)
        or (key is not None and _same_identifier(key, value))
    ):
        return False
    has_digit = any(ch.isdigit() for ch in value)
    has_alpha = any(ch.isalpha() for ch in value)
    return (has_digit and has_alpha) or (len(value) >= 16 and _entropy(value) >= 3.5)


def _high_entropy_token(value: str) -> bool:
    """A long, high-entropy token in the base64/url-safe alphabet regardless of its identifier name.

    Catches ``const innocuous = 'q8Kd…'`` that name-based matching misses, while short noise, words, and
    40-char hex (a git commit SHA) stay out (#193)."""
    value = value.strip()
    if value.lower() in _PLACEHOLDERS or not _BASE64_TOKEN_RE.fullmatch(value):
        return False
    if not any(ch.isdigit() for ch in value) or not any(ch.isalpha() for ch in value):
        return False
    if (
        _HEX40_RE.fullmatch(value)
        or _UUID_TOKEN_RE.fullmatch(value)
        or _HASH_PREFIX_RE.match(value)
        or _is_public_client_token(value)
    ):
        return False
    return _entropy(value) >= _HIGH_ENTROPY_MIN_BITS


def _node_text(node: tree_sitter.Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode('utf-8', errors='replace')


def _unquote_string(node: tree_sitter.Node, source: bytes) -> str | None:
    if node.type == 'string':
        raw = _node_text(node, source)
        return raw[1:-1] if len(raw) >= 2 else ''
    if node.type == 'template_string' and not any(c.type == 'template_substitution' for c in node.children):
        raw = _node_text(node, source)
        return raw[1:-1] if len(raw) >= 2 else ''
    return None


def _key_name(node: tree_sitter.Node, source: bytes) -> str | None:
    if node.type in {'identifier', 'property_identifier'}:
        return _node_text(node, source)
    if node.type == 'member_expression':
        prop = node.child_by_field_name('property')
        return _node_text(prop, source) if prop is not None else None
    return _unquote_string(node, source)


def _callee_parts(node: tree_sitter.Node, source: bytes) -> tuple[str | None, str | None]:
    if node.type == 'identifier':
        return _node_text(node, source), None
    if node.type == 'member_expression':
        obj = node.child_by_field_name('object')
        prop = node.child_by_field_name('property')
        return (
            _node_text(obj, source) if obj is not None else None,
            _node_text(prop, source) if prop is not None else None,
        )
    if node.type == 'import':
        return 'import', None
    return None, None


def _walk_nodes(root: tree_sitter.Node) -> list[tree_sitter.Node]:
    stack = [root]
    nodes: list[tree_sitter.Node] = []
    while stack:
        current = stack.pop()
        nodes.append(current)
        stack.extend(reversed(current.children))
    return nodes


_SPECIFIER_GAP_RE = re.compile(rb'[A-Za-z_$][\w$]*\s+as|as\s+[A-Za-z_$][\w$]*')


def _specifier_neighbor(node: tree_sitter.Node, *, before: bool) -> tree_sitter.Node | None:
    neighbor = node.prev_sibling if before else node.next_sibling
    while neighbor is not None and neighbor.type == 'comment':
        neighbor = neighbor.prev_sibling if before else neighbor.next_sibling
    return neighbor


def _is_specifier_gap(node: tree_sitter.Node, text: bytes) -> bool:
    parent = node.parent
    if parent is None or node.named_child_count or _SPECIFIER_GAP_RE.fullmatch(text) is None:
        return False
    before = _specifier_neighbor(node, before=True)
    after = _specifier_neighbor(node, before=False)
    if before is None or after is None:
        return False
    if parent.type == 'named_imports' and text.split()[-1] == b'as':
        # Recovery parses the local alias as a separate, unaliased import specifier.
        return (
            before.type in {'{', ','}
            and after.type == 'import_specifier'
            and after.child_count == 1
            and (alias := after.child_by_field_name('name')) is not None
            and alias.type == 'identifier'
            and (end := _specifier_neighbor(after, before=False)) is not None
            and end.type in {',', '}'}
        )
    if parent.type == 'export_clause' and text.split()[0] == b'as':
        return (
            after.type in {',', '}'}
            and before.type == 'export_specifier'
            and before.child_count == 1
            and (name := before.child_by_field_name('name')) is not None
            and name.type == 'identifier'
            and (start := _specifier_neighbor(before, before=True)) is not None
            and start.type in {'{', ','}
        )
    return False


def _parse_errors(root: tree_sitter.Node, source: bytes) -> tuple[int, int, bool]:
    """``(count, bytes, only_specifier_gaps)`` over the outermost error and missing nodes of one tree.

    The grammar rejects some valid reserved-word names (``import {in as a}``). It recovers from those with a tiny
    ``in as`` / ``as do`` error inside the specifier list; any other shape counts as real loss.
    """
    count = size = 0
    only_gaps = True
    stack = [root]
    while stack:
        node = stack.pop()
        if node.is_error or node.is_missing:
            count += 1
            size += node.end_byte - node.start_byte
            text = source[node.start_byte : node.end_byte]
            only_gaps = only_gaps and _is_specifier_gap(node, text)
        elif node.has_error:
            stack.extend(node.children)
    return count, size, only_gaps and count > 0


@lru_cache(maxsize=16)
def _analyze_cached(digest: str, source: bytes) -> JsAnalysisResult:
    return _analyze(source)


def analyze_js_bytes(source: bytes) -> JsAnalysisResult:
    """Parse *source* with tree-sitter and extract deterministic, redacted analysis results (cached by content)."""
    return _analyze_cached(hashlib.sha256(source).hexdigest(), source)


def _analyze(source: bytes) -> JsAnalysisResult:
    parser = tree_sitter.Parser(_JS_LANGUAGE)
    tree = parser.parse(source)

    endpoints: set[str] = set()
    secrets: list[tuple[str, int]] = []
    seen_secrets: set[tuple[str, int]] = set()
    secret_values: list[tuple[str, int, str]] = []
    versions: list[tuple[str, str, int]] = []
    sourcemaps: list[tuple[str, int]] = []
    sinks: list[tuple[str, int]] = []
    import_urls: list[str] = []
    auth_hints: set[tuple[str, str]] = set()
    header_names: set[str] = set()
    seen_schemes: set[str] = set()

    def add_secret(kind: str, line: int, value: str) -> None:
        entry = (kind, line)
        if entry not in seen_secrets:
            seen_secrets.add(entry)
            secret_values.append((kind, line, value))
            secrets.append(entry)

    def check_key_value(key: str | None, value_node: tree_sitter.Node | None, line: int) -> None:
        if key is None or value_node is None:
            return
        val = _unquote_string(value_node, source)
        if val is None or not val.strip():
            return
        if _VERSION_KEY_RE.fullmatch(key) and _VERSION_VAL_RE.fullmatch(val.strip()):
            versions.append((key, val, line))
        # Secret detection is layered: a secret-named key first, then identifier-independent high entropy (something
        # innocuous-looking assigned a long random token). Known token structure (``ghp_``, ``AKIA``, ``eyJ``) is
        # reported once, as ``token-literal``, by the string visitor below, so it is not repeated here.
        stripped = val.strip()
        kind: str | None = None
        if _SECRET_KEY_RE.search(key) and _looks_like_secret(val, key):
            kind = key
        elif (
            not _NON_SECRET_KEY_RE.search(key)
            and not _SECRET_VALUE_RE.match(stripped)
            and _high_entropy_token(stripped)
        ):
            kind = 'high-entropy-value'
        if kind is not None:
            add_secret(kind, line, val)

    for node in _walk_nodes(tree.root_node):
        line = node.start_point.row + 1
        ntype = node.type

        if ntype == 'comment':
            text = _node_text(node, source)
            if match := _SOURCEMAP_RE.search(text):
                map_url = match.group(1)
                sourcemaps.append((map_url, line))
                if not map_url.startswith('data:'):
                    import_urls.append(map_url)

        elif ntype == 'import_statement':
            src = node.child_by_field_name('source')
            if src is not None and (url := _unquote_string(src, source)):
                import_urls.append(url)

        elif ntype == 'call_expression':
            fn = node.child_by_field_name('function')
            args_node = node.child_by_field_name('arguments')
            if fn is None or args_node is None:
                continue
            args = [c for c in args_node.named_children]
            obj, prop = _callee_parts(fn, source)
            # Login and session hints (#397): names only, never the value a call carries.
            first_arg = _unquote_string(args[0], source) if args else None
            if obj in _WEB_STORAGE_OBJECTS and prop in _WEB_STORAGE_METHODS and first_arg is not None:
                # A key name is not a value, but one shaped like a secret is left out so none can pass this way.
                if _AUTH_STORAGE_KEY_RE.search(first_arg) and not _LONG_RUN_RE.search(first_arg):
                    auth_hints.add(('storage-key', f'{obj}: {first_arg}'))
            elif prop in _HEADER_ACCESSORS and obj is not None and 'header' in obj.lower() and first_arg is not None:
                if _AUTH_HEADER_RE.fullmatch(first_arg):
                    header_names.add(_canonical_header(first_arg))
                elif _CHALLENGE_HEADER_RE.fullmatch(first_arg):
                    auth_hints.add(('challenge-gate', _canonical_header(first_arg)))
            if args and ((obj in _HTTP_CALL_CALLEES and prop is None) or (obj == 'axios' and prop in _AXIOS_METHODS)):
                if url := _unquote_string(args[0], source):
                    endpoints.add(_clean_endpoint(url))
            elif (
                prop == 'open' and len(args) >= 2 and (_unquote_string(args[0], source) or '').upper() in _HTTP_METHODS
            ):
                if url := _unquote_string(args[1], source):  # XMLHttpRequest.open(method, url); not window.open
                    endpoints.add(_clean_endpoint(url))
            elif obj in {'import', 'importScripts'} and prop is None and args:
                if url := _unquote_string(args[0], source):
                    import_urls.append(url)
            elif obj == 'eval' and prop is None:
                sinks.append(('eval', line))
            elif obj == 'document' and prop == 'write':
                sinks.append(('document.write', line))
            elif prop == 'postMessage':
                sinks.append(('postMessage', line))

        elif ntype == 'member_expression':
            # ``document.cookie`` read or written: a cookie session, not a bearer token.
            if _node_text(node.child_by_field_name('property') or node, source) == 'cookie' and (
                _node_text(node.child_by_field_name('object') or node, source) == 'document'
            ):
                auth_hints.add(('cookie-access', 'document.cookie'))

        elif ntype == 'pair':
            key_node = node.child_by_field_name('key')
            key = _key_name(key_node or node, source)
            check_key_value(key, node.child_by_field_name('value'), line)
            value_node = node.child_by_field_name('value')
            # Router path literals (React/Vue route tables) are endpoints the /api/ regex misses.
            if key and _AUTH_HEADER_RE.fullmatch(key):
                header_names.add(_canonical_header(key))
            elif key and _CHALLENGE_FIELD_RE.fullmatch(key):
                auth_hints.add(('challenge-gate', key.lower()))
            elif key and _CHALLENGE_HEADER_RE.fullmatch(key):
                auth_hints.add(('challenge-gate', _canonical_header(key)))
            elif key and _CHALLENGE_SITE_KEY_RE.fullmatch(key):
                auth_hints.add(('challenge-gate', key))
            mode_node = node.child_by_field_name('value')
            mode = _unquote_string(mode_node, source) if mode_node is not None else None
            if key == 'withCredentials' and mode_node is not None and _node_text(mode_node, source) == 'true':
                mode = 'true'
            if key in {'credentials', 'withCredentials'} and mode in {'include', 'same-origin', 'true'}:
                auth_hints.add(('credential-mode', f'{key}: {mode}'))
            if (
                key
                and value_node is not None
                and (val := _unquote_string(value_node, source))
                and _ROUTER_PATH_KEY_RE.fullmatch(key)
                and val.startswith('/')
            ):
                endpoints.add(_clean_endpoint(val))

        elif ntype == 'variable_declarator':
            var_key = _key_name(node.child_by_field_name('name') or node, source)
            check_key_value(var_key, node.child_by_field_name('value'), line)
            if var_key and _CHALLENGE_SITE_KEY_RE.fullmatch(var_key):
                auth_hints.add(('challenge-gate', var_key))

        elif ntype == 'assignment_expression':
            left = node.child_by_field_name('left')
            right = node.child_by_field_name('right')
            if left is not None and left.type == 'member_expression':
                prop = left.child_by_field_name('property')
                if prop is not None and _node_text(prop, source) in {'innerHTML', 'outerHTML'}:
                    sinks.append((_node_text(prop, source), line))
            if left is not None:
                lhs_key = _key_name(left, source)
                check_key_value(lhs_key, right, line)
                if lhs_key and _CHALLENGE_SITE_KEY_RE.fullmatch(lhs_key):
                    auth_hints.add(('challenge-gate', lhs_key))
            # ``withCredentials = true`` written as an assignment, as axios defaults often are (#397).
            if (
                left is not None
                and left.type == 'member_expression'
                and _node_text(left.child_by_field_name('property') or left, source) == 'withCredentials'
                and right is not None
                and _node_text(right, source) == 'true'
            ):
                auth_hints.add(('credential-mode', 'withCredentials: true'))

        elif ntype in {'string', 'template_string'} and (val := _unquote_string(node, source)):
            if _API_PATH_RE.match(val) or _CHUNK_URL_RE.search(val):
                endpoints.add(_clean_endpoint(val))
            if _SECRET_VALUE_RE.match(val):
                add_secret('token-literal', line, val)
            # Login, session, and human-gate hints (#397, #440): names or fixed loader labels only, never a value.
            if _AUTH_HEADER_RE.fullmatch(val):
                header_names.add(_canonical_header(val))
            elif _CHALLENGE_FIELD_RE.fullmatch(val):
                auth_hints.add(('challenge-gate', val.lower()))
            elif _CHALLENGE_HEADER_RE.fullmatch(val):
                auth_hints.add(('challenge-gate', _canonical_header(val)))
            for loader_label, loader_re in _CHALLENGE_LOADERS:
                if loader_re.search(val):
                    auth_hints.add(('challenge-gate', loader_label))
            if val.startswith('Bearer ') or val == 'Bearer':
                seen_schemes.add('Bearer')
            if val.startswith('Basic ') or val == 'Basic':
                seen_schemes.add('Basic')

    error_count, error_bytes, only_gaps = _parse_errors(tree.root_node, source)
    return JsAnalysisResult(
        endpoints=tuple(sorted(endpoints)),
        secrets=tuple(sorted(secrets)),
        versions=tuple(sorted(versions)),
        sourcemaps=tuple(sorted(sourcemaps)),
        sinks=tuple(sorted(sinks)),
        import_urls=tuple(dict.fromkeys(import_urls)),
        auth_hints=tuple(
            sorted(
                auth_hints
                | {('header', name) for name in header_names}
                | {('auth-scheme', scheme) for scheme in seen_schemes}
            )
        ),
        has_syntax_errors=tree.root_node.has_error,
        syntax_errors=error_count,
        syntax_error_bytes=error_bytes,
        only_specifier_gaps=only_gaps,
        secret_values=tuple(sorted(secret_values)),
    )


def _read_js_source(item: Evidence) -> tuple[bytes | None, str, bool, str | None]:
    """Return ``(bytes_or_None, url, truncated, read_error)`` for a JS evidence item."""
    if isinstance(item, ArtifactEvidence):
        data, error = read_verified_artifact(item)
        return data, item.artifact.url, False, error
    assert isinstance(item, HttpEvidence)
    body = item.http.response.body
    assert body is not None
    return body.encode('utf-8'), item.http.request.url, item.http.response.body_note == 'truncated', None


def iter_js_sources(evidence: Sequence[Evidence]) -> Iterator[tuple[str, str, bytes]]:
    """Yield ``(evidence_id, url, source_bytes)`` for each readable JavaScript evidence item."""
    for item in evidence:
        if not _is_js_evidence(item):
            continue
        data, url, _, _ = _read_js_source(item)
        if data is not None:
            yield item.id, url, data


@dataclass(frozen=True, slots=True)
class SourcemapInfo:
    """Metadata parsed from a source-map v3 document.  ``sources`` are *filenames* (paths), never contents."""

    sources: tuple[str, ...]
    has_content: bool
    """Whether original *first-party* source bodies are present (third-party ``node_modules`` bodies do not count)."""
    vendor_count: int = 0
    error: str | None = None


def _safe_name(name: str) -> str:
    """A ``sources`` entry for a finding: control characters and newlines removed, length capped (target-controlled)."""
    cleaned = _CONTROL_RE.sub(' ', name).strip()
    if len(cleaned) > MAX_SOURCE_NAME_CHARS:
        return cleaned[: MAX_SOURCE_NAME_CHARS - 1] + '…'
    return cleaned


def _scheme_netloc(url: str) -> tuple[str, str, str]:
    """``(scheme, host[:port], path)`` lower-cased, userinfo dropped, default HTTP(S) ports elided.

    Raises ``ValueError`` for a malformed port or IPv6 literal (``urlsplit(...).port``).
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or '').lower()
    if ':' in host and not host.startswith('['):
        host = f'[{host}]'
    default_port = {'http': 80, 'https': 443}.get(scheme)
    port = parts.port
    netloc = host if (port is None or port == default_port) else f'{host}:{port}'
    return scheme, netloc, parts.path


def _origin_of(url: str) -> str:
    """Normalized ``scheme://host[:port]`` origin with default HTTP(S) ports elided."""
    scheme, netloc, _ = _scheme_netloc(url)
    return f'{scheme}://{netloc}' if scheme and netloc else url


def _normalize_script_url(url: str) -> str:
    """Origin-normalized URL without userinfo, query, or fragment for matching referenced vs captured scripts."""
    scheme, netloc, path = _scheme_netloc(url)
    return urlunsplit((scheme, netloc, path or '/', '', ''))


def _script_key(url: str) -> tuple[str, str] | None:
    """``(normalized_url, origin)`` for an absolute HTTP(S) URL; ``None`` when relative, empty, or malformed."""
    try:
        scheme, netloc, _ = _scheme_netloc(url)
        if scheme not in {'http', 'https'} or not netloc:
            return None
        return _normalize_script_url(url), _origin_of(url)
    except ValueError:
        return None


def _display_url(url: str) -> str:
    """Normalized URL without userinfo, query, fragment, or default port for finding descriptions and map matching."""
    key = _script_key(url)
    return key[0] if key is not None else _clean_endpoint(url)


def _resolve_map_url(base_url: str, ref: str) -> str | None:
    """Resolve a ``sourceMappingURL`` reference against *base_url* into a normalized match key."""
    try:
        return _display_url(urljoin(base_url, ref))
    except ValueError:
        return None


def _document_base(page_url: str, parser: _ScriptTagParser) -> str:
    """The URL relative ``src`` values resolve against: ``<base href>`` (itself relative to the page) or the page."""
    return urljoin(page_url, parser.base) if parser.base else page_url


def _auth_hint_list(hints: Sequence[tuple[str, str]]) -> str:
    """``category: name`` pairs grouped by category, capped at :data:`MAX_LISTED` with the rest counted."""
    groups: dict[str, list[str]] = {}
    for category, name in hints:
        groups.setdefault(category, []).append(name)
    parts = [f'{category} ({_listed_names(names)})' for category, names in sorted(groups.items())]
    listed = '; '.join(parts[:MAX_LISTED])
    return listed + (f' (+{len(parts) - MAX_LISTED} more)' if len(parts) > MAX_LISTED else '')


def _listed_names(names: Sequence[str]) -> str:
    return ', '.join(_safe_name(name) for name in names)


def _listed(urls: Sequence[str]) -> str:
    """Up to :data:`MAX_LISTED` cleaned URLs, with a ``(+N more)`` tail."""
    more = f' (+{len(urls) - MAX_LISTED} more)' if len(urls) > MAX_LISTED else ''
    return ', '.join(_safe_name(url) for url in urls[:MAX_LISTED]) + more


def _asset_label(urls: Sequence[str]) -> str:
    """Single URL as-is, or ``Identical asset across N URLs (<listed>)`` capped at :data:`MAX_LISTED`."""
    if len(urls) == 1:
        return _safe_name(urls[0])
    return f'Identical asset across {len(urls)} URLs ({_listed(urls)})'


def _first_party_html_scripts(evidence: Sequence[Evidence]) -> dict[str, tuple[list[str], list[str]]]:
    """Map each origin to ``(referenced_script_urls, html_evidence_ids)`` for same-origin ``<script src>`` tags."""
    by_origin_urls: dict[str, list[str]] = {}
    by_origin_seen: dict[str, set[str]] = {}
    by_origin_ids: dict[str, list[str]] = {}
    for item in evidence:
        if not isinstance(item, HttpEvidence):
            continue
        response = item.http.response
        if response.body is None or not 200 <= response.status_code < 300:
            continue
        ct = get_header(response.headers, 'content-type')
        if not _is_html_content_type(ct):
            continue
        page_url = item.http.request.url
        try:
            page_origin = _origin_of(page_url)
        except ValueError:
            continue
        parser = _ScriptTagParser()
        parser.feed(response.body)
        page_base = _document_base(page_url, parser)
        matched_any = False
        for src in parser.srcs:
            try:
                resolved = urljoin(page_base, src)
                parts = urlsplit(resolved)
                if parts.scheme.lower() not in {'http', 'https'}:
                    continue
                if _origin_of(resolved) != page_origin:
                    continue
                normalized = _normalize_script_url(resolved)
            except ValueError:
                continue
            matched_any = True
            seen = by_origin_seen.setdefault(page_origin, set())
            if normalized not in seen:
                seen.add(normalized)
                by_origin_urls.setdefault(page_origin, []).append(normalized)
        if matched_any:
            ids = by_origin_ids.setdefault(page_origin, [])
            if item.id not in ids:
                ids.append(item.id)
    return {origin: (by_origin_urls[origin], by_origin_ids[origin]) for origin in by_origin_urls}


def _load_sourcemap(data: bytes) -> dict[str, Any] | None:
    """The source-map JSON object, or ``None`` when *data* is not one.  Parsed once and shared by the readers below."""
    try:
        raw = json.loads(data.decode('utf-8', 'replace'))
    except json.JSONDecodeError:
        return None
    return cast(dict[str, Any], raw) if isinstance(raw, dict) else None


def _parse_sourcemap(record: dict[str, Any] | None) -> SourcemapInfo:
    """Describe a loaded source-map v3 document.  ``sourcesContent`` is only *counted*, never copied out here."""
    if record is None:
        return SourcemapInfo((), False, error='not a JSON object')
    sources = record.get('sources')
    if not isinstance(sources, list):
        return SourcemapInfo((), False, error='no `sources` list (not a v3 source map)')
    source_items = cast(list[Any], sources)
    if not all(isinstance(item, str) for item in source_items):
        return SourcemapInfo((), False, error='no `sources` string list (not a v3 source map)')
    names = [cast(str, item) for item in source_items]
    content = record.get('sourcesContent')
    has_content = False
    if isinstance(content, list):
        bodies = cast(list[Any], content)
        has_content = any(
            isinstance(body, str) and bool(body) and index < len(names) and not _VENDOR_SOURCE_RE.search(names[index])
            for index, body in enumerate(bodies)
        )
    vendor = sum(1 for name in names if _VENDOR_SOURCE_RE.search(name))
    return SourcemapInfo(tuple(names), has_content, vendor_count=vendor)


def _sourcemap_sources(record: dict[str, Any] | None) -> list[tuple[str, bytes]]:
    """``(source_name, source_bytes)`` for each present first-party ``sourcesContent`` entry.

    Third-party (``node_modules``) and bundler-runtime entries are skipped: their sinks and tokens are the library's,
    not the application's, and analyzing them buries the first-party results.
    """
    if record is None:
        return []
    sources = record.get('sources')
    content = record.get('sourcesContent')
    if not isinstance(sources, list) or not isinstance(content, list):
        return []
    source_names = cast(list[Any], sources)
    bodies = cast(list[Any], content)
    pairs: list[tuple[str, bytes]] = []
    for index, body in enumerate(bodies):
        if not (isinstance(body, str) and body and index < len(source_names)):
            continue
        name = source_names[index]
        if isinstance(name, str) and not _VENDOR_SOURCE_RE.search(name):
            pairs.append((name, body.encode('utf-8')))
    return pairs


@dataclass(slots=True)
class _ParsedMapGroup:
    info: SourcemapInfo
    sources: list[tuple[str, bytes]]
    evidence_ids: set[str] = field(default_factory=set[str])
    urls: set[str] = field(default_factory=set[str])


@dataclass(slots=True)
class _JsCapture:
    evidence_id: str
    raw_url: str
    display_url: str
    truncated: bool


@dataclass(slots=True)
class _JsGroup:
    data: bytes
    captures: list[_JsCapture] = field(default_factory=list[_JsCapture])


@dataclass(slots=True)
class _UnreadableGroup:
    read_error: str
    evidence_ids: set[str] = field(default_factory=set[str])
    urls: set[str] = field(default_factory=set[str])


def _sourcemap_findings(
    urls: Sequence[str], evidence_ids: list[str], info: SourcemapInfo, sources: list[tuple[str, bytes]]
) -> list[FindingDraft]:
    """Findings for a parsed source map: the upgraded sourcemap finding plus the existing js-analysis classes
    run over ``sourcesContent``.  Source *filenames* may appear; source bodies and secret values never do."""
    label = _asset_label(urls)
    drafts: list[FindingDraft] = []
    listed = ', '.join(_safe_name(name) for name in info.sources[:MAX_LISTED])
    more = f' (+{len(info.sources) - MAX_LISTED} more)' if len(info.sources) > MAX_LISTED else ''
    disclosure = (
        'original source bodies are present (sourcesContent)'
        if info.has_content
        else 'only original source filenames are present (sourcesContent absent)'
    )
    if info.vendor_count:
        disclosure += f'; {info.vendor_count} third-party/runtime source(s) were not analyzed'
    drafts.append(
        FindingDraft(
            check_id=CHECK_ID,
            check_version=CHECK_VERSION,
            severity='medium' if info.has_content else 'low',
            subject='js:sourcemap-parsed',
            title='Original source recovered from exposed source map',
            description=(
                f'{label} was downloaded and parsed as a source map: {len(info.sources)} original source(s) '
                f'disclosed ({disclosure}): {listed}{more}'
            ),
            evidence_ids=list(evidence_ids),
            remediation='Serve source maps only outside production, or restrict them so original source is not public.',
        )
    )

    analyzed = [(name, analyze_js_bytes(body)) for name, body in sources]

    endpoints = sorted({ep for _, result in analyzed for ep in result.endpoints})
    if endpoints:
        endpoint_list = ', '.join(endpoints[:MAX_LISTED])
        endpoint_more = f' (+{len(endpoints) - MAX_LISTED} more)' if len(endpoints) > MAX_LISTED else ''
        drafts.append(
            FindingDraft(
                check_id=CHECK_ID,
                check_version=CHECK_VERSION,
                severity='info',
                subject='js:endpoints',
                title='JavaScript API endpoints discovered in a source map',
                description=(
                    f'{label} original sources reference {len(endpoints)} endpoint(s): {endpoint_list}{endpoint_more}.'
                ),
                evidence_ids=list(evidence_ids),
                remediation='Verify discovered endpoints are documented and enforce server-side authorization.',
            )
        )

    secret_sources: dict[str, list[str]] = {}
    for name, result in analyzed:
        for kind, _line in result.secrets:
            secret_sources.setdefault(kind, []).append(name)
    for kind, names in sorted(secret_sources.items()):
        shown = ', '.join(_safe_name(name) for name in list(dict.fromkeys(names))[:MAX_LISTED])
        drafts.append(
            FindingDraft(
                check_id=CHECK_ID,
                check_version=CHECK_VERSION,
                severity='medium',
                subject=f'js:secret:{kind}',
                title='Potential secret or credential embedded in original source',
                description=(
                    f'{label} original source assigns a secret-shaped value (<redacted>) to {kind!r} in '
                    f'{len(names)} location(s) across {len(set(names))} source(s): {shown}.'
                ),
                evidence_ids=list(evidence_ids),
                remediation='Remove credentials/API keys from client-side JavaScript and rotate any exposed secrets.',
            )
        )

    version_keys: set[str] = {key for _, result in analyzed for key, _, _ in result.versions}
    if version_keys:
        keys = ', '.join(sorted(version_keys))
        drafts.append(
            FindingDraft(
                check_id=CHECK_ID,
                check_version=CHECK_VERSION,
                severity='info',
                subject='js:version-disclosure',
                title='Application version or build metadata in original source',
                description=f'{label} original sources disclose build/version metadata under: {keys}.',
                evidence_ids=list(evidence_ids),
                remediation='Avoid shipping internal commit SHAs or build identifiers in public client bundles if not intended.',
            )
        )

    sink_sources: dict[str, set[str]] = {}
    for name, result in analyzed:
        for sink, _line in result.sinks:
            sink_sources.setdefault(sink, set()).add(name)
    for sink, names in sorted(sink_sources.items()):
        shown = ', '.join(_safe_name(name) for name in sorted(names)[:MAX_LISTED])
        drafts.append(
            FindingDraft(
                check_id=CHECK_ID,
                check_version=CHECK_VERSION,
                severity='low',
                subject=f'js:sink:{sink}',
                title=f'Risky DOM/JS sink ({sink}) in original source',
                description=(
                    f'{label} original sources use {sink} in {len(names)} source(s): {shown} '
                    '(low-confidence lead; verify reachability).'
                ),
                evidence_ids=list(evidence_ids),
                remediation='Ensure untrusted input is sanitized or avoided before reaching DOM/JS execution sinks.',
            )
        )

    return drafts


def discover_js_urls(evidence: Sequence[Evidence], scope: Scope | None = None) -> JsDiscovery:
    """Collect ``<script src>`` and JS import/sourcemap URLs from captured evidence (never fetches)."""
    discovered: list[str] = []
    for item in evidence:
        if isinstance(item, HttpEvidence) and item.http.response.body is not None:
            ct = get_header(item.http.response.headers, 'content-type')
            if _is_html_content_type(ct):
                parser = _ScriptTagParser()
                parser.feed(item.http.response.body)
                page_base = _document_base(item.http.request.url, parser)
                for src in parser.srcs:
                    discovered.append(urljoin(page_base, src))
        if _is_js_evidence(item):
            data, base_url, _, _ = _read_js_source(item)
            if data is not None:
                parsed = analyze_js_bytes(data)
                for ref in parsed.import_urls:
                    discovered.append(urljoin(base_url, ref))

    deduped = list(dict.fromkeys(discovered))
    if scope is None:
        return JsDiscovery(in_scope=tuple(deduped), out_of_scope=())
    in_scope: list[str] = []
    out_of_scope: list[str] = []
    for url in deduped:
        try:
            check_url(scope, url)
        except ScopeViolation:
            out_of_scope.append(url)
        else:
            in_scope.append(url)
    return JsDiscovery(in_scope=tuple(in_scope), out_of_scope=tuple(out_of_scope))


def extract_js_surface(evidence: Sequence[Evidence]) -> list[dict[str, Any]]:
    """Return deterministic endpoint surface rows extracted from JS evidence."""
    by_endpoint: dict[str, set[str]] = {}
    for item in evidence:
        if not _is_js_evidence(item):
            continue
        data, _, _, _ = _read_js_source(item)
        if data is None:
            continue
        for ep in analyze_js_bytes(data).endpoints:
            by_endpoint.setdefault(ep, set()).add(item.id)
    return [{'kind': 'endpoint', 'key': ep, 'evidence_ids': sorted(ids)} for ep, ids in sorted(by_endpoint.items())]


def _lines(lines: list[int]) -> str:
    shown = ', '.join(f'line {n}' for n in sorted(set(lines))[:MAX_LISTED])
    extra = len(set(lines)) - MAX_LISTED
    return shown + (f' (+{extra} more)' if extra > 0 else '')


class JsAnalysisCheck:
    """Passive check: deterministic tree-sitter analysis of JavaScript artifacts and responses."""

    check_id = CHECK_ID
    version = CHECK_VERSION
    title = CHECK_TITLE
    description = CHECK_DESCRIPTION

    def __init__(self) -> None:
        self._last_review: tuple[tuple[str, ...], tuple[FindingDraft, ...]] | None = None

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        return any(_is_js_evidence(item) or _is_sourcemap_evidence(item) for item in evidence) or bool(
            _first_party_html_scripts(evidence)
        )

    def coverage(self, evidence: Sequence[Evidence]) -> list[CoverageEntry]:
        """Record per-origin JavaScript analysis coverage, including undownloaded first-party scripts (#272)."""
        html_scripts = _first_party_html_scripts(evidence)
        captured_js_urls: dict[str, set[str]] = {}
        unreadable_js_urls: dict[str, set[str]] = {}
        js_evidence_ids: dict[str, list[str]] = {}
        evidence_origin: dict[str, str] = {}
        for origin, (_, html_ids) in html_scripts.items():
            for eid in html_ids:
                evidence_origin.setdefault(eid, origin)

        for item in evidence:
            if _is_js_evidence(item):
                data, url, _, _ = _read_js_source(item)
                key = _script_key(url)
                if key is None:  # relative, empty, or malformed URL: no origin to attribute it to
                    continue
                norm, origin = key
                js_evidence_ids.setdefault(origin, []).append(item.id)
                evidence_origin[item.id] = origin
                if data is not None:
                    captured_js_urls.setdefault(origin, set()).add(norm)
                else:
                    unreadable_js_urls.setdefault(origin, set()).add(norm)
            elif _is_sourcemap_evidence(item):
                map_item = cast(ArtifactEvidence, item)
                data, _, _, _ = _read_js_source(map_item)
                key = _script_key(map_item.artifact.url)
                if data is not None and key is not None:
                    origin = key[1]
                    js_evidence_ids.setdefault(origin, []).append(item.id)
                    evidence_origin[item.id] = origin

        all_origins = sorted(set(html_scripts) | set(js_evidence_ids))
        if not all_origins:
            return []

        findings_by_origin: Counter[str] = Counter()
        for draft in self._review_cached(evidence):
            for origin in {evidence_origin[eid] for eid in draft.evidence_ids if eid in evidence_origin}:
                findings_by_origin[origin] += 1

        entries: list[CoverageEntry] = []
        for origin in all_origins:
            referenced, html_ids = html_scripts.get(origin, ([], []))
            analyzed_urls = captured_js_urls.get(origin, set())
            unreadable = sorted(unreadable_js_urls.get(origin, set()) - analyzed_urls)
            missing = [url for url in referenced if url not in analyzed_urls and url not in unreadable]
            origin_js_ids = list(dict.fromkeys(js_evidence_ids.get(origin, [])))
            outcome: Literal['reported', 'no_issue_found', 'needs_follow_up']

            if missing or unreadable:
                outcome = 'needs_follow_up'
                gaps: list[str] = []
                if missing:
                    gaps.append(
                        f'{len(missing)} first-party script(s) referenced in HTML were not downloaded: '
                        f'{_listed(missing)}; download with download_asset'
                    )
                if unreadable:
                    gaps.append(
                        f'{len(unreadable)} captured JavaScript artifact(s) could not be read locally: '
                        f'{_listed(unreadable)}'
                    )
                prefix = f'{len(analyzed_urls)} first-party script(s) analyzed, but ' if analyzed_urls else ''
                reason = prefix + '; '.join(gaps)
                evidence_ids = list(dict.fromkeys([*origin_js_ids, *html_ids]))
            else:
                asset_count = len(analyzed_urls) or len(origin_js_ids)
                finding_count = findings_by_origin.get(origin, 0)
                if finding_count:
                    outcome = 'reported'
                    reason = f'analyzed {asset_count} JavaScript asset(s) ({finding_count} finding(s) reported)'
                else:
                    outcome = 'no_issue_found'
                    reason = f'analyzed {asset_count} JavaScript asset(s) with no findings'
                evidence_ids = origin_js_ids
            entries.append(
                CoverageEntry(
                    surface=origin,
                    risk_area=JS_ANALYSIS_RISK,
                    outcome=outcome,
                    source='check_observed',
                    evidence_ids=evidence_ids,
                    reason=reason,
                )
            )
        return entries

    def _review_cached(self, evidence: Sequence[Evidence]) -> Sequence[FindingDraft]:
        """:meth:`review`, reusing the last result for the same evidence ids (the engine calls review, then coverage)."""
        key = tuple(item.id for item in evidence)
        cached = self._last_review
        if cached is not None and cached[0] == key:
            return cached[1]
        drafts = tuple(self.review(evidence))
        self._last_review = (key, drafts)
        return drafts

    def review(self, evidence: Sequence[Evidence]) -> Sequence[FindingDraft]:
        drafts: list[FindingDraft] = []
        # Parse captured source maps first, grouped by sha256, so re-downloads/mirrors collapse into one
        # ``js:sourcemap-parsed`` finding set and supersede matching ``js:sourcemap`` low findings (#193, #300).
        parsed_maps: dict[str, _ParsedMapGroup] = {}
        parsed_map_urls: set[str] = set()
        for item in evidence:
            if not _is_sourcemap_evidence(item):
                continue
            map_item = cast(ArtifactEvidence, item)
            data, _, _, _ = _read_js_source(map_item)
            if data is None:
                continue  # unreadable map artifact → the bundle keeps today's low finding
            digest = map_item.artifact.sha256
            map_url = _display_url(map_item.artifact.url)
            if digest in parsed_maps:
                parsed_maps[digest].evidence_ids.add(map_item.id)
                parsed_maps[digest].urls.add(map_url)
                parsed_map_urls.add(map_url)
                continue
            record = _load_sourcemap(data)
            info = _parse_sourcemap(record)
            if info.error is None:
                parsed_maps[digest] = _ParsedMapGroup(
                    info=info,
                    sources=_sourcemap_sources(record),
                    evidence_ids={map_item.id},
                    urls={map_url},
                )
                parsed_map_urls.add(map_url)

        js_groups: dict[str, _JsGroup] = {}
        unreadable_groups: dict[tuple[str, str], _UnreadableGroup] = {}
        for item in evidence:
            if not _is_js_evidence(item):
                continue
            data, url, truncated, read_error = _read_js_source(item)
            display = _display_url(url)
            if data is None:
                err = read_error or 'unreadable'
                unreadable_digest = item.artifact.sha256 if isinstance(item, ArtifactEvidence) else ''
                ug = unreadable_groups.setdefault((unreadable_digest, err), _UnreadableGroup(read_error=err))
                ug.evidence_ids.add(item.id)
                ug.urls.add(display)
                continue
            digest = item.artifact.sha256 if isinstance(item, ArtifactEvidence) else hashlib.sha256(data).hexdigest()
            group = js_groups.get(digest)
            if group is None:
                group = _JsGroup(data=data)
                js_groups[digest] = group
            group.captures.append(_JsCapture(item.id, url, display, truncated))

        for _, ug in sorted(unreadable_groups.items(), key=lambda entry: (min(entry[1].urls), entry[0])):
            urls = sorted(ug.urls)
            evidence_ids = sorted(ug.evidence_ids)
            desc = (
                f'Could not read JavaScript asset {_safe_name(urls[0])} ({ug.read_error}).'
                if len(urls) == 1
                else f'Could not read {len(urls)} identical JavaScript assets ({_listed(urls)}) ({ug.read_error}).'
            )
            drafts.append(
                FindingDraft(
                    check_id=CHECK_ID,
                    check_version=CHECK_VERSION,
                    severity='info',
                    subject='js:parse-status',
                    title='JavaScript artifact unreadable (analysis skipped)',
                    description=desc,
                    evidence_ids=evidence_ids,
                    remediation='Re-download the asset through download_asset so the full body is available locally.',
                )
            )

        for _, group in sorted(
            js_groups.items(), key=lambda entry: (min(c.display_url for c in entry[1].captures), entry[0])
        ):
            urls = sorted({c.display_url for c in group.captures})
            evidence_ids = sorted({c.evidence_id for c in group.captures})
            label = _asset_label(urls)
            all_truncated = all(c.truncated for c in group.captures)
            result = analyze_js_bytes(group.data)

            if all_truncated or result.has_syntax_errors:
                target = _safe_name(urls[0]) if len(urls) == 1 else f'{len(urls)} identical assets ({_listed(urls)})'
                extent = (
                    f'{result.syntax_errors} parser error(s) covering {result.syntax_error_bytes} of '
                    f'{len(group.data)} bytes'
                )
                if result.only_specifier_gaps and not all_truncated:
                    title = 'JavaScript parse gap in import/export names'
                    description = (
                        f'{target} has {extent}, each a reserved word used as an import or export name, which the '
                        'parser does not accept. The rest of the file was analyzed.'
                    )
                    remediation = 'No action needed.'
                else:
                    reasons: list[str] = []
                    if all_truncated:
                        reasons.append('captured body was truncated at the inline cap')
                    if result.has_syntax_errors:
                        reasons.append(f'tree-sitter reported syntax errors ({extent})')
                    title = 'JavaScript analysis partial (truncated or syntax errors)'
                    description = (
                        f'Analysis of {target} is partial because {" and ".join(reasons)}. '
                        'Results below reflect only the recovered AST.'
                    )
                    remediation = 'Download the full JavaScript asset with download_asset for complete analysis.'
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity='info',
                        subject='js:parse-status',
                        title=title,
                        description=description,
                        evidence_ids=list(evidence_ids),
                        remediation=remediation,
                    )
                )

            if result.endpoints:
                listed = ', '.join(result.endpoints[:MAX_LISTED])
                more = f' (+{len(result.endpoints) - MAX_LISTED} more)' if len(result.endpoints) > MAX_LISTED else ''
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity='info',
                        subject='js:endpoints',
                        title='JavaScript API endpoints discovered',
                        description=f'{label} references {len(result.endpoints)} endpoint(s): {listed}{more}.',
                        evidence_ids=list(evidence_ids),
                        remediation='Verify discovered endpoints are documented and enforce server-side authorization.',
                    )
                )

            if result.auth_hints:
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity='info',
                        subject='js:auth-hints',
                        title='JavaScript login and session signals (names only)',
                        description=(
                            f'{label} references {len(result.auth_hints)} login or session signal(s), as names '
                            f'only and never values: {_auth_hint_list(result.auth_hints)}.'
                        ),
                        evidence_ids=list(evidence_ids),
                        remediation=(
                            'Confirm how the application authenticates API requests before testing its session; '
                            'treat these names as leads to verify, not as findings.'
                        ),
                    )
                )

            secret_lines: dict[str, list[int]] = {}
            for key_or_kind, line in result.secrets:
                secret_lines.setdefault(key_or_kind, []).append(line)
            for key_or_kind, lines in sorted(secret_lines.items()):  # one finding per key, however many hits
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity='medium',
                        subject=f'js:secret:{key_or_kind}',
                        title='Potential secret or credential embedded in JavaScript',
                        description=(
                            f'{label} assigns a secret-shaped value (<redacted>) to {key_or_kind!r} '
                            f'at {_lines(lines)}. Client-side bundles are public to all users.'
                        ),
                        evidence_ids=list(evidence_ids),
                        remediation='Remove credentials/API keys from client-side JavaScript and rotate any exposed secrets.',
                    )
                )

            if result.versions:
                formatted = ', '.join(f'{k}={v!r} (line {ln})' for k, v, ln in result.versions)
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity='info',
                        subject='js:version-disclosure',
                        title='Application version or build metadata in JavaScript',
                        description=f'{label} discloses build/version metadata: {formatted}.',
                        evidence_ids=list(evidence_ids),
                        remediation='Avoid shipping internal commit SHAs or build identifiers in public client bundles if not intended.',
                    )
                )

            if result.sourcemaps:
                # A referenced map that is already captured and parsed is superseded by js:sourcemap-parsed.
                unparsed_groups: dict[tuple[tuple[str, int], ...], tuple[set[str], set[str]]] = {}
                for capture in group.captures:
                    unparsed = tuple(
                        (m, ln)
                        for m, ln in result.sourcemaps
                        if m.startswith('data:') or _resolve_map_url(capture.raw_url, m) not in parsed_map_urls
                    )
                    if unparsed:
                        sm_ids, sm_urls = unparsed_groups.setdefault(unparsed, (set(), set()))
                        sm_ids.add(capture.evidence_id)
                        sm_urls.add(capture.display_url)
                for unparsed_refs, (sm_ids, sm_urls) in sorted(
                    unparsed_groups.items(), key=lambda entry: (min(entry[1][1]), entry[0])
                ):
                    external = [(m, ln) for m, ln in unparsed_refs if not m.startswith('data:')]
                    inline = [ln for m, ln in unparsed_refs if m.startswith('data:')]
                    parts: list[str] = []
                    if external:
                        maps = ', '.join(f'{m} (line {ln})' for m, ln in external)
                        parts.append(
                            f'declares sourceMappingURL: {maps}. No matching source map artifact was captured, so '
                            'the referenced map was not fetched or parsed (out of scope, missing, or 404).'
                        )
                    if inline:  # the data: URI itself can be megabytes; never put it in a finding
                        lines = ', '.join(str(ln) for ln in inline)
                        parts.append(
                            f'embeds an inline (data:) source map at line {lines}; inline maps are not parsed by '
                            'this check, so the original source it carries was not analyzed.'
                        )
                    drafts.append(
                        FindingDraft(
                            check_id=CHECK_ID,
                            check_version=CHECK_VERSION,
                            severity='low',
                            subject='js:sourcemap',
                            title='JavaScript sourceMappingURL exposed',
                            description=f'{_asset_label(sorted(sm_urls))} {" ".join(parts)}',
                            evidence_ids=sorted(sm_ids),
                            remediation='Restrict or omit source map references in production builds if original source should not be public.',
                        )
                    )

            sink_lines: dict[str, list[int]] = {}
            for sink_name, line in result.sinks:
                sink_lines.setdefault(sink_name, []).append(line)
            for sink_name, lines in sorted(sink_lines.items()):  # one finding per sink kind, however many hits
                drafts.append(
                    FindingDraft(
                        check_id=CHECK_ID,
                        check_version=CHECK_VERSION,
                        severity='low',
                        subject=f'js:sink:{sink_name}',
                        title=f'Risky DOM/JS sink ({sink_name}) in JavaScript',
                        description=(
                            f'{label} uses {sink_name} {len(lines)} time(s), at {_lines(lines)} (low-confidence lead; '
                            'verify whether attacker-controlled input can reach this sink).'
                        ),
                        evidence_ids=list(evidence_ids),
                        remediation='Ensure untrusted input is sanitized or avoided before reaching DOM/JS execution sinks.',
                    )
                )

        for _, map_group in sorted(parsed_maps.items(), key=lambda entry: (min(entry[1].urls), entry[0])):
            drafts.extend(
                _sourcemap_findings(
                    sorted(map_group.urls),
                    sorted(map_group.evidence_ids),
                    map_group.info,
                    map_group.sources,
                )
            )

        return drafts


js_analysis_check = JsAnalysisCheck()
