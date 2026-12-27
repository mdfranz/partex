"""header-security — built-in passive check for HTTP response security headers.

PLAN §10 fixture 1; issues #38 and #52.  Pure function over validated evidence: no I/O, network,
model or storage access.  Registered via ``partex.checks`` entry point.

Findings aggregate per host and rule (#38, #127), with distinct non-default ports
and every affected URL and evidence ID attached.

Precision rules (false positives fixed by #38):

- HSTS ``max-age`` accepts quoted values (``max-age="31536000"``); a missing or unparseable
  ``max-age`` is its own ``Malformed HSTS max-age directive`` finding, not ``max-age=0``.
- Session-cookie classification matches whole name tokens (``sid`` no longer matches
  ``inside``); CSRF double-submit cookies are security-relevant but legitimately not
  ``HttpOnly``, so that attribute is not required of them.
- CSP: ``'unsafe-inline'`` alongside a nonce or hash is ignored by CSP2+ browsers and is not
  flagged; a full CSP3 ``'strict-dynamic'`` policy makes legacy host-source wildcards
  fallback-only, so ``*``/``https:`` are not flagged in that pattern.  Multiple enforced CSP
  headers are evaluated as their combined effect (intersection): a weakness counts only if
  every enforced policy permits it.
- ``Access-Control-Allow-Origin: *``/``null`` with credentials is rated ``medium`` passively
  (``Permissive CORS with credentials``): browsers reject the literal pair outright. When a
  captured exchange echoes a cross-origin request ``Origin`` header into
  ``Access-Control-Allow-Origin`` with ``Access-Control-Allow-Credentials: true``, it emits
  ``Reflected CORS origin with credentials`` (#530): ``high`` for cross-site reflection or
  ``http://``-on-``https://`` scheme downgrade, and ``low`` for schemeful same-site
  reflection pending explicit allowlist verification (missing ``Vary: Origin`` is noted).
- Dynamic/nonce-suffixed session or CSRF cookie names (e.g. ``XSRF_NONCE_<random>``) are
  normalized into wildcard families (``cookie:XSRF_NONCE_*``) with bounded sample names so
  per-response nonce cookies do not explode into dozens of duplicate findings (#532).

Framing controls (#52): HTML responses need ``X-Frame-Options: DENY|SAMEORIGIN`` **or** an
enforced CSP ``frame-ancestors``.  ``ALLOW-FROM`` is obsolete and treated as absent.  Weak
``frame-ancestors`` sources (``*``, bare scheme sources, ``http:`` origins, loopback hosts,
wildcard subdomains of shared hosting) are each named in the finding.  Report-only policies
never count as enforcement; when a report-only policy is stricter than the enforced one, the
finding says so.
"""

import ipaddress
import itertools
import re
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from ..models import Evidence, FindingDraft, HttpEvidence, Severity, get_all, get_header, redact

# ── Check metadata ────────────────────────────────────────────────────────────

CHECK_ID = 'header-security'
CHECK_VERSION = '1.4'  # 1.4: reflected CORS origin detection (#530) and nonce cookie-name aggregation (#532)

MAX_LISTED_URLS = 50
"""Affected URLs named in one grouped finding's description; the rest are counted (every evidence ID is kept)."""
MAX_LISTED_COOKIE_NAMES = 5
"""Sample cookie names shown when dynamic/nonce cookies collapse into one wildcard finding (#532)."""
MAX_LISTED_ORIGINS = 10
"""Reflected CORS origins named in one grouped finding's description; the rest are counted (#530)."""
CHECK_TITLE = 'HTTP Response Header Security'
CHECK_DESCRIPTION = (
    'Evaluate HTTP responses for missing or misconfigured security headers: HSTS, CSP '
    '(enforced and report-only), framing controls, X-Content-Type-Options, Set-Cookie '
    'attributes, and CORS.'
)

# ── Policy baselines ──────────────────────────────────────────────────────────

HSTS_MIN_MAX_AGE = 31_536_000  # 1 year

# Session/auth cookie classification (#38): whole-token matching, never substrings, so `sid`
# does not match `inside` and `user` does not match `user_prefs`.
_SESSION_TOKENS = frozenset({'session', 'sess', 'sid', 'auth', 'token', 'jwt', 'sso', 'login', 'access', 'refresh'})
# Classic whole names (compared on the alphanumeric-normalized lowercase name).
_CLASSIC_SESSION_NAMES = frozenset(
    {'sessionid', 'jsessionid', 'phpsessid', 'aspnetsessionid', 'sessid', 'session', 'sid'}
)
# CSRF double-submit cookies: security-relevant (Secure/SameSite apply) but must stay
# JS-readable, so HttpOnly is not required of them.
_CSRF_TOKENS = frozenset({'csrf', 'xsrf'})

# Shared or user-controlled hosting suffixes (#52): anyone who can publish a preview or a site
# under the suffix can frame the app. Data, not code — extend as suffixes surface in reviews.
_SHARED_HOSTING_SUFFIXES = (
    'pages.dev',
    'vercel.app',
    'netlify.app',
    'github.io',
    'herokuapp.com',
    'web.app',
    'azurewebsites.net',
)

# Extended public/shared-hosting suffixes for approximate CORS same-site classification (#530).
# Label-pattern tuples support exact labels, single-label '*' wildcards, and prefix-* wildcards
# (e.g. 's3-*'), sorted longest-first so the most specific rule always wins deterministically.
# Kept separate from _SHARED_HOSTING_SUFFIXES so framing-control behavior stays unchanged.
_CORS_SHARED_HOSTING_SUFFIX_PATTERNS: tuple[tuple[str, ...], ...] = tuple(
    sorted(
        {
            *(tuple(suffix.split('.')) for suffix in _SHARED_HOSTING_SUFFIXES),
            ('s3', 'dualstack', '*', 'amazonaws', 'com'),
            ('*', 'r', 'appspot', 'com'),
            ('s3', '*', 'amazonaws', 'com'),
            ('s3-website', '*', 'amazonaws', 'com'),
            ('execute-api', '*', 'amazonaws', 'com'),
            ('*', 'elb', 'amazonaws', 'com'),
            ('*', 'compute', 'amazonaws', 'com'),
            ('lambda-url', '*', 'on', 'aws'),
            ('s3-*', 'amazonaws', 'com'),
            ('*', 'awsapprunner', 'com'),
            ('a', 'run', 'app'),
            ('up', 'railway', 'app'),
            ('s3', 'amazonaws', 'com'),
            ('storage', 'googleapis', 'com'),
            ('run', 'app'),
            ('appspot', 'com'),
            ('onrender', 'com'),
            ('cloudfront', 'net'),
            ('fly', 'dev'),
            ('workers', 'dev'),
            ('firebaseapp', 'com'),
            ('cloudfunctions', 'net'),
            ('gitlab', 'io'),
            ('railway', 'app'),
            ('amplifyapp', 'com'),
            ('azurestaticapps', 'net'),
            ('hf', 'space'),
            ('streamlit', 'app'),
            ('deno', 'dev'),
            ('replit', 'app'),
            ('glitch', 'me'),
        },
        key=lambda pattern: (-len(pattern), pattern),
    )
)

# Common multi-label public suffixes handled without bundling a full Public Suffix List (#530).
_COMMON_SECOND_LEVEL_TLDS = frozenset(
    {
        'co.uk',
        'org.uk',
        'ac.uk',
        'gov.uk',
        'me.uk',
        'ltd.uk',
        'plc.uk',
        'com.au',
        'net.au',
        'org.au',
        'gov.au',
        'edu.au',
        'co.jp',
        'ne.jp',
        'or.jp',
        'ac.jp',
        'go.jp',
        'com.br',
        'net.br',
        'org.br',
        'co.nz',
        'org.nz',
        'net.nz',
        'co.in',
        'net.in',
        'org.in',
        'gov.in',
        'ac.in',
        'com.sg',
        'com.hk',
        'co.za',
        'org.za',
        'net.za',
        'com.mx',
        'org.mx',
        'com.cn',
        'net.cn',
        'org.cn',
        'gov.cn',
        'co.kr',
        'or.kr',
        'go.kr',
        'ne.kr',
        'com.tr',
        'org.tr',
        'net.tr',
        'gov.tr',
        'com.tw',
        'org.tw',
        'net.tw',
        'co.id',
        'or.id',
        'co.il',
        'org.il',
        'co.th',
        'or.th',
        'com.my',
        'com.ph',
        'com.vn',
        'com.ar',
        'com.co',
        'com.pe',
        'com.ua',
        'com.pl',
        'com.pk',
        'com.ng',
        'com.eg',
        'com.sa',
        'co.ke',
        'com.es',
        'org.es',
        'eu.org',
    }
)

# Cookie name prefixes per draft-ietf-httpbis-rfc6265bis (longest first).
_COOKIE_PREFIXES = ('__host-http-', '__secure-', '__host-', '__http-')

_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_DELIMITED_TAIL_RE = re.compile(r'^[A-Za-z0-9_-]+$')
_VERSION_WORD_RE = re.compile(r'^(?:v\d{1,2}|(?:[a-z]{3,}|[A-Z]{3,}|[A-Z]{1,2}[a-z]{3,})\d{1,2})$')
_HEX_RE = re.compile(r'^[0-9a-fA-F]+$')
_DIGIT_RUN_RE = re.compile(r'\d+')
_CAMEL_WORD_RE = re.compile(r'^(?=[A-Za-z])[a-z]*(?:[A-Z]{1,5}[a-z]+)*(?:[A-Z]{1,4})?$')
_TITLE_WORD_RE = re.compile(r'^[A-Z][a-z]+$')
_UPPER_RUN_RE = re.compile(r'[A-Z]{2,}')
_LOWER_RUN_RE = re.compile(r'[a-z]+')
_TRAILING_SINGLE_UPPER_RE = re.compile(r'[a-z][A-Z]$')

_LOOPBACK_HOSTS = frozenset({'localhost', '127.0.0.1', '::1'})

_SEVERITY_RANK: dict[Severity, int] = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}

_NON_ALNUM = re.compile(r'[^A-Za-z0-9]+')
_CAMEL_BOUNDARY = re.compile(r'(?<=[a-z0-9])(?=[A-Z])')
_BARE_SCHEME = re.compile(r'^[a-z][a-z0-9+.-]*:$')
_NON_LOWER = re.compile(r'[^a-z0-9]')

_CSP_NONCE_OR_HASH = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")


# ── Host / response classification helpers ────────────────────────────────────


def _host_of(url: str) -> str:
    """The identity findings aggregate by: lowercase host with explicit non-default port."""
    parts = urlsplit(url)
    host = (parts.hostname or '').lower()
    if not host:
        return '(unknown host)'
    port = parts.port
    default_port = {'http': 80, 'https': 443}.get(parts.scheme)
    if port is not None and port != default_port:
        authority = f'[{host}]' if ':' in host else host
        return f'{authority}:{port}'
    return host


def _is_html(exchange: HttpEvidence) -> bool:
    """True when the response is an HTML document."""
    ct = (get_header(exchange.http.response.headers, 'Content-Type') or '').lower()
    return 'text/html' in ct or 'application/xhtml+xml' in ct


def _is_https(url: str) -> bool:
    return url.startswith('https://')


# ── Cookie classification (#38) ──────────────────────────────────────────────


def _strip_cookie_prefix(name: str) -> tuple[str, str]:
    """Split a recognized RFC 6265bis cookie prefix (preserving original casing) from the remainder."""
    lower = name.lower()
    for prefix in _COOKIE_PREFIXES:
        if lower.startswith(prefix):
            return name[: len(prefix)], name[len(prefix) :]
    return '', name


def _case_transitions(text: str) -> int:
    return sum(a.isalpha() and b.isalpha() and a.isupper() != b.isupper() for a, b in itertools.pairwise(text))


def _is_camel_word(text: str) -> bool:
    """True when *text* has the shape of a readable camelCase/PascalCase identifier rather than random base64."""
    if len(text) < 8 or not _CAMEL_WORD_RE.fullmatch(text) or _TRAILING_SINGLE_UPPER_RE.search(text):
        return False
    if len(_UPPER_RUN_RE.findall(text)) > 1:
        return False
    return sum(len(run) == 1 for run in _LOWER_RUN_RE.findall(text)) <= 1


def _is_alpha_nonce(text: str) -> bool:
    """True for a 0-digit high-entropy mixed-case ASCII string (length >= 16) that is not camelCase."""
    if len(text) < 16 or not text.isascii() or not text.isalpha() or _is_camel_word(text):
        return False
    upper = sum(ch.isupper() for ch in text)
    lower = len(text) - upper
    return upper >= 4 and lower >= 4 and _case_transitions(text) >= 6


def _is_single_segment_nonce(tail: str) -> bool:
    """True when one alphanumeric ASCII segment of length >= 8 looks like a nonce, not a fixed word."""
    if len(tail) < 8 or not tail.isascii() or not tail.isalnum() or not any(c.isalpha() for c in tail):
        return False
    if not any(c.isdigit() for c in tail):
        return _is_alpha_nonce(tail)
    if _HEX_RE.fullmatch(tail) or len(_DIGIT_RUN_RE.findall(tail)) >= 2:
        return True
    transitions = _case_transitions(tail)
    if len(tail) >= 12 and transitions >= 6:
        return True
    if _is_camel_word(_DIGIT_RUN_RE.sub('', tail)):
        return False
    return (len(tail) >= 12 and transitions >= 4) or transitions >= 3


def _is_nonce_part(part: str) -> bool:
    """True when one segment inside a delimited cookie suffix looks like a nonce chunk, not a plain word."""
    if not part or not part.isascii() or not part.isalnum():
        return False
    if len(part) >= 8:
        return _is_single_segment_nonce(part)
    if any(ch.isdigit() for ch in part):
        return True
    return len(part) < 3 or (not part.islower() and not part.isupper())


def _is_leading_base64_part(part: str) -> bool:
    """True when the first non-empty chunk of a >=16-char base64url tail is not a static prefix word (#565)."""
    if not part or not part.isascii() or not part.isalnum() or _VERSION_WORD_RE.fullmatch(part):
        return False
    if len(part) < 3:
        return True
    if any(ch.isdigit() for ch in part):
        if len(part) < 8 or _is_single_segment_nonce(part):
            return True
        if any(ch.isupper() for ch in part) and any(ch.islower() for ch in part):
            return _case_transitions(part) >= 2 or not _is_camel_word(_DIGIT_RUN_RE.sub('', part))
        return False
    return not (part.islower() or part.isupper() or _TITLE_WORD_RE.fullmatch(part) or _is_camel_word(part))


def _is_delimited_nonce(tail: str) -> bool:
    """True when a ``_``/``-``-delimited tail looks like a random nonce or base64url token (#532, #565)."""
    if len(tail) < 12 or not _DELIMITED_TAIL_RE.fullmatch(tail) or ('_' not in tail and '-' not in tail):
        return False
    raw_parts = re.split(r'[_-]', tail)
    if (
        all(raw_parts)
        and not _VERSION_WORD_RE.fullmatch(raw_parts[0])
        and all(_is_nonce_part(part) for part in raw_parts)
        and any(any(c.isalpha() for c in part) and any(c.isdigit() for c in part) for part in raw_parts)
    ):
        return True
    delim_count = tail.count('_') + tail.count('-')
    if len(tail) < 16 or delim_count * 4 > len(tail):
        return False
    parts = [part for part in raw_parts if part]
    if not parts:
        return False
    joined = ''.join(parts)
    if len(joined) < 12 or not any(c.isalpha() for c in joined) or not _is_leading_base64_part(parts[0]):
        return False
    upper = sum(ch.isupper() for ch in joined)
    lower = sum(ch.islower() for ch in joined)
    transitions = sum(_case_transitions(part) for part in parts)
    digit_runs = len(_DIGIT_RUN_RE.findall(joined))
    if any(ch.isdigit() for ch in joined):
        if upper == 0 or lower == 0:
            return all(_is_nonce_part(part) for part in parts) and digit_runs >= 3
        return digit_runs >= 2 or transitions >= 4 or (upper >= 2 and lower >= 2 and transitions >= 2)
    return (
        upper >= 4
        and lower >= 4
        and transitions >= 6
        and not all(_TITLE_WORD_RE.fullmatch(part) or _is_camel_word(part) for part in parts)
    )


def _normalize_cookie_name(cookie_name: str) -> str:
    """Collapse dynamic/per-request nonce suffixes in cookie names to a wildcard family (#532, #565)."""
    cookie_prefix, remainder = _strip_cookie_prefix(cookie_name)
    for idx, ch in enumerate(remainder):
        if idx == 0 or ch not in ('_', '-', '.'):
            continue
        tail = remainder[idx + 1 :]
        if _UUID_RE.fullmatch(tail) or _is_single_segment_nonce(tail) or _is_delimited_nonce(tail):
            return f'{cookie_prefix}{remainder[:idx]}{ch}*'
    return cookie_name


def _cookie_tokens(name: str) -> list[str]:
    """Split a cookie name into lowercase tokens on separators and camelCase boundaries."""
    _, stripped = _strip_cookie_prefix(name)
    parts: list[str] = []
    # camelCase boundaries vanish under lowercasing, so split before lowering.
    for chunk in _CAMEL_BOUNDARY.split(stripped):
        parts.extend(_NON_ALNUM.split(chunk))
    return [part.lower() for part in parts if part]


def _is_session_cookie(cookie_name: str) -> bool:
    """Heuristic: a cookie is security-relevant if its name suggests auth/session state.

    Per response-policies.md: only flag cookies that carry session or authentication state.
    Stateless cookies (ga, _ga, theme, lang, …) must not produce findings. Whole-token matching
    keeps `inside` (sid), `user_prefs` (user) and similar false positives out (#38).
    """
    if _NON_LOWER.sub('', cookie_name.lower()) in _CLASSIC_SESSION_NAMES:
        return True
    tokens = _cookie_tokens(cookie_name)
    return any(token in _SESSION_TOKENS or token in _CSRF_TOKENS for token in tokens)


def _is_csrf_cookie(cookie_name: str) -> bool:
    """True for CSRF double-submit cookies, which legitimately cannot be HttpOnly."""
    return any(token in _CSRF_TOKENS for token in _cookie_tokens(cookie_name))


def _requires_httponly_prefix(cookie_name: str) -> bool:
    """True when RFC 6265bis __Http- / __Host-Http- prefix mandates HttpOnly."""
    return cookie_name.lower().startswith(('__http-', '__host-http-'))


def _parse_set_cookie(header_value: str) -> tuple[str, dict[str, str]]:
    """Parse a Set-Cookie header into ``(name, attributes)``; attribute keys are lowercase."""
    parts = [p.strip() for p in header_value.split(';')]
    name_value, *attr_parts = parts
    if '=' in name_value:
        name = name_value.split('=', 1)[0].strip()
    else:
        name = name_value.strip()
    lower_attrs: dict[str, str] = {}
    for attr in attr_parts:
        if '=' in attr:
            key, val = attr.split('=', 1)
            lower_attrs[key.strip().lower()] = val.strip()
        else:
            lower_attrs[attr.strip().lower()] = ''
    return name, lower_attrs


# ── CSP parsing and combined-effect evaluation (#38, #52) ─────────────────────


def _parse_csp(header_value: str) -> dict[str, list[str]]:
    """Parse one CSP header into directives: lowercase names → lowercase token lists."""
    directives: dict[str, list[str]] = {}
    for part in header_value.split(';'):
        tokens = part.split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [token.lower() for token in tokens[1:]]
    return directives


@dataclass(frozen=True, slots=True)
class _ScriptEffect:
    """What a set of CSP policies (combined by intersection) permits for scripts."""

    allows_inline: bool
    allows_eval: bool
    allows_wildcard: bool

    def weaknesses(self) -> list[str]:
        parts: list[str] = []
        if self.allows_inline:
            parts.append("'unsafe-inline'")
        if self.allows_eval:
            parts.append("'unsafe-eval'")
        if self.allows_wildcard:
            parts.append('wildcard (*)')
        return parts


def _has_nonce_or_hash(tokens: Sequence[str]) -> bool:
    return any(any(token.startswith(prefix) for prefix in _CSP_NONCE_OR_HASH) for token in tokens)


def _script_effect(values: Sequence[str]) -> _ScriptEffect:
    """Combined script-source effect of *values* (each one enforced CSP header).

    Browsers intersect multiple policies: a source is script-executable only if **every**
    policy allows it. With one header this is that header's effect. Within one policy,
    CSP2+ ignores ``'unsafe-inline'`` when a nonce/hash is present, and ``'strict-dynamic'``
    makes host-source allowlists fallback-only for supporting browsers (#38 precision rules).
    """
    allows_inline = True
    allows_eval = True
    allows_wildcard = True
    for value in values:
        directives = _parse_csp(value)
        tokens = directives.get('script-src', directives.get('default-src', []))
        has_nonce = _has_nonce_or_hash(tokens)
        strict_dynamic = "'strict-dynamic'" in tokens
        allows_inline &= "'unsafe-inline'" in tokens and not has_nonce
        allows_eval &= "'unsafe-eval'" in tokens
        allows_wildcard &= '*' in tokens and not (has_nonce and strict_dynamic)
    return _ScriptEffect(allows_inline, allows_eval, allows_wildcard)


def _framing_sources(values: Sequence[str]) -> tuple[bool, frozenset[str]]:
    """Combined ``frame-ancestors`` effect of *values* (each one enforced CSP header).

    Returns ``(controls_framing, effective_sources)``: framing is CSP-controlled only when
    **every** enforced policy defines ``frame-ancestors``; the effective source set is then
    the intersection (framing is allowed only by sources every policy allows). ``'none'`` in
    any defining policy blocks framing outright.
    """
    token_lists: list[list[str]] = []
    for value in values:
        tokens = _parse_csp(value).get('frame-ancestors')
        if tokens is None:
            return False, frozenset()  # this policy leaves framing unrestricted
        token_lists.append(tokens)
    if not token_lists:
        return False, frozenset()
    if any("'none'" in tokens for tokens in token_lists):
        return True, frozenset()
    effective: frozenset[str] | None = None
    for tokens in token_lists:
        current = frozenset(token.rstrip('/') for token in tokens)
        effective = current if effective is None else effective & current
    assert effective is not None  # token_lists is non-empty here
    return True, effective


def _weak_frame_sources(sources: frozenset[str]) -> list[tuple[str, Severity]]:
    """The weak sources among effective ``frame-ancestors`` sources, in deterministic order."""
    weak: list[tuple[str, Severity]] = []
    for token in sorted(sources):
        if token in ("'self'", "'none'"):
            continue
        if token == '*':
            weak.append(('wildcard (*)', 'medium'))
            continue
        if _BARE_SCHEME.fullmatch(token):
            severity: Severity = 'medium' if token != 'http:' else 'low'
            weak.append((f'bare scheme source {token}', severity))
            continue
        source = token if '//' in token else f'//{token}'
        parts = urlsplit(source)
        scheme = parts.scheme
        hostname = (parts.hostname or '').lower().rstrip('.')
        if scheme == 'http':
            weak.append((f'plaintext http: source {token}', 'low'))
            continue
        if hostname in _LOOPBACK_HOSTS:
            weak.append((f'loopback host {hostname}', 'low'))
            continue
        if hostname.startswith('*.'):
            suffix = hostname[2:].split(':')[0]
            if suffix in _SHARED_HOSTING_SUFFIXES:
                weak.append((f'shared-hosting wildcard subdomain {hostname}', 'low'))
    return weak


# ── Instances and aggregation (#38) ──────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class _Instance:
    """One exchange's occurrence of a finding class, before per-host aggregation."""

    subject: str
    title: str
    severity: Severity
    summary: str
    """Host-level fragment; may contain a ``{details}`` placeholder filled at aggregation."""
    remediation: str
    details: tuple[str, ...] = ()
    """Per-instance pieces unioned at aggregation (missing cookie attributes, HSTS values)."""
    note: str = ''
    """Extra context (report-only policy, obsolete X-Frame-Options, missing Vary: Origin); retained across the group."""
    sample_name: str = ''
    """Original cookie name when normalized into a wildcard family (#532), capped during aggregation."""
    max_listed_details: int | None = None
    """Optional cap on sorted ``{details}`` entries shown in the grouped finding description."""
    severity_by_details: bool = False
    """Cookie class: final severity depends on the unioned details (medium when 2+)."""


def _exchange_instances(exchange: HttpEvidence) -> list[_Instance]:
    """Every finding-class occurrence this exchange exhibits (the old per-exchange drafts)."""
    instances: list[_Instance] = []
    instances.extend(_hsts_instances(exchange))
    instances.extend(_csp_instances(exchange))
    instances.extend(_framing_instances(exchange))
    if inst := _xcto_instance(exchange):
        instances.append(inst)
    instances.extend(_cookie_instances(exchange))
    if inst := _cors_instance(exchange):
        instances.append(inst)
    return instances


# ── HSTS (#38: quoted/malformed max-age) ─────────────────────────────────────


def _hsts_max_age(hsts: str) -> tuple[int | None, str | None]:
    """``(value, raw)``: parsed max-age and the raw directive text; ``(None, raw)`` when absent
    or unparseable (RFC 6797 allows a quoted value: ``max-age="31536000"``)."""
    for part in hsts.split(';'):
        piece = part.strip()
        if piece.lower().startswith('max-age='):
            raw = piece.split('=', 1)[1].strip()
            if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
                raw = raw[1:-1]
            try:
                return int(raw), piece.split('=', 1)[1].strip()
            except ValueError:
                return None, piece.split('=', 1)[1].strip()
    return None, None


def _hsts_instances(exchange: HttpEvidence) -> list[_Instance]:
    url = exchange.http.request.url
    if not _is_https(url):
        return []
    hsts = get_header(exchange.http.response.headers, 'Strict-Transport-Security') or ''
    if not hsts:
        return [
            _Instance(
                subject='header:strict-transport-security',
                title='Missing HSTS header',
                severity='low',
                summary='HTTPS responses lack a Strict-Transport-Security header, allowing downgrade attacks.',
                remediation='Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to all HTTPS responses.',
            )
        ]
    max_age, raw = _hsts_max_age(hsts)
    if max_age is None:
        if raw is None:
            summary = 'The HSTS header carries no max-age directive, so no validity period is communicated.'
        else:
            summary = 'The HSTS max-age directive is unparseable: {details}.'
        return [
            _Instance(
                subject='header:strict-transport-security',
                title='Malformed HSTS max-age directive',
                severity='low',
                summary=summary,
                remediation='Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`; max-age must be a decimal seconds value.',
                details=() if raw is None else (f'observed max-age={raw}',),
            )
        ]
    if max_age == 0:
        return [
            _Instance(
                subject='header:strict-transport-security',
                title='Weak HSTS policy',
                severity='medium',
                summary='HSTS is actively disabled: max-age=0: {details}.',
                remediation='Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.',
                details=('max-age=0',),
            )
        ]
    if max_age < HSTS_MIN_MAX_AGE:
        return [
            _Instance(
                subject='header:strict-transport-security',
                title='Weak HSTS policy',
                severity='low',
                summary='HSTS max-age is below the 1-year minimum: {details}.',
                remediation='Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.',
                details=(f'max-age={max_age}',),
            )
        ]
    return []


# ── CSP (#38: nonce/hash precision; #52: report-only, combined headers) ───────


def _csp_instances(exchange: HttpEvidence) -> list[_Instance]:
    if not _is_html(exchange) or exchange.http.response.status_code >= 300:
        return []
    enforced = get_all(exchange.http.response.headers, 'Content-Security-Policy')
    report_only = get_all(exchange.http.response.headers, 'Content-Security-Policy-Report-Only')
    report_only_note = ''
    if report_only:
        report_only_note = 'A stricter report-only policy is deployed but not enforced.'

    if not enforced:
        return [
            _Instance(
                subject='header:content-security-policy',
                title='Missing Content-Security-Policy header',
                severity='medium',
                summary='HTML responses lack an enforced Content-Security-Policy header.',
                remediation="Add a Content-Security-Policy header with at least `default-src 'self'` to all HTML responses.",
                note=report_only_note,
            )
        ]

    effect = _script_effect(enforced)
    weaknesses = effect.weaknesses()
    if not weaknesses:
        return []
    note = ''
    if report_only and not _script_effect(report_only).weaknesses():
        note = report_only_note
    return [
        _Instance(
            subject='header:content-security-policy',
            title='Unsafe Content-Security-Policy',
            severity='medium',
            summary='The enforced CSP permits {details}, which allows script injection.',
            remediation='Remove unsafe CSP sources: replace `*` with explicit origins, avoid '
            "'unsafe-inline' and 'unsafe-eval'; use nonces or hashes for inline scripts.",
            details=tuple(weaknesses),
            note=note,
        )
    ]


# ── Framing (#52) ────────────────────────────────────────────────────────────


def _framing_instances(exchange: HttpEvidence) -> list[_Instance]:
    if not _is_html(exchange) or exchange.http.response.status_code >= 300:
        return []
    headers = exchange.http.response.headers
    enforced = get_all(headers, 'Content-Security-Policy')
    report_only = get_all(headers, 'Content-Security-Policy-Report-Only')

    xfo_raw = get_header(headers, 'X-Frame-Options') or ''
    xfo_valid = xfo_raw.strip().upper() in ('DENY', 'SAMEORIGIN')

    controlled, effective = _framing_sources(enforced)
    if controlled:
        weak = _weak_frame_sources(effective)
        if not weak and xfo_valid:
            return []
        if weak:
            sources = [item[0] for item in weak]
            severity: Severity = 'low'
            for _, candidate in weak:
                if _SEVERITY_RANK[candidate] > _SEVERITY_RANK[severity]:
                    severity = candidate
            note = ''
            if report_only:
                ro_controlled, ro_effective = _framing_sources(report_only)
                if ro_controlled and not _weak_frame_sources(ro_effective):
                    note = 'A stricter report-only policy is deployed but not enforced.'
            return [
                _Instance(
                    subject='header:frame-ancestors',
                    title='Weak frame-ancestors policy',
                    severity=severity,
                    summary='The enforced CSP frame-ancestors permits {details}, allowing '
                    'framing by untrusted origins (clickjacking).',
                    remediation="Restrict `frame-ancestors` to `'self'` or `'none'`, or to explicit trusted origins.",
                    details=tuple(sources),
                    note=note,
                )
            ]
        # Controlled by CSP with no weak sources: framing is fine (X-Frame-Options optional).
        return []

    # No effective CSP framing control.
    if xfo_valid:
        return []
    note = ''
    if report_only and _framing_sources(report_only)[0]:
        note = 'A report-only frame-ancestors policy is deployed but not enforced.'
    xfo_note = ''
    if xfo_raw:
        xfo_note = (
            'X-Frame-Options: ALLOW-FROM is obsolete and ignored by modern browsers'
            if 'allow-from' in xfo_raw.lower()
            else f'X-Frame-Options: {xfo_raw.strip()!r} is not a framing control (expected DENY or SAMEORIGIN)'
        )
    summary = (
        'HTML responses have neither X-Frame-Options (DENY/SAMEORIGIN) nor an enforced CSP '
        'frame-ancestors directive, allowing framing by untrusted origins (clickjacking).'
    )
    if xfo_note:
        summary = f'{summary} {xfo_note}.'
    return [
        _Instance(
            subject='header:frame-ancestors',
            title='Missing framing policy',
            severity='low',
            summary=summary,
            remediation="Set `Content-Security-Policy: frame-ancestors 'none'` (or `'self'`), "
            'or `X-Frame-Options: DENY`/`SAMEORIGIN` on HTML responses.',
            note=note,
        )
    ]


# ── X-Content-Type-Options ───────────────────────────────────────────────────


def _xcto_instance(exchange: HttpEvidence) -> _Instance | None:
    status = exchange.http.response.status_code
    if status >= 300 or status == 204:
        return None
    xcto = get_header(exchange.http.response.headers, 'X-Content-Type-Options') or ''
    if xcto.lower() != 'nosniff':
        return _Instance(
            subject='header:x-content-type-options',
            title='Missing X-Content-Type-Options header',
            severity='low',
            summary='Responses lack X-Content-Type-Options: nosniff, enabling MIME-sniffing attacks.',
            remediation='Set `X-Content-Type-Options: nosniff` on all responses that carry a body.',
        )
    return None


# ── Set-Cookie (#38: token classification, CSRF double-submit, cleanup) ──────


def _cookie_instances(exchange: HttpEvidence) -> list[_Instance]:
    instances: list[_Instance] = []
    is_https_exchange = _is_https(exchange.http.request.url)
    for header_value in get_all(exchange.http.response.headers, 'Set-Cookie'):
        if not header_value.strip():
            continue
        cookie_name, attrs = _parse_set_cookie(header_value)
        if not _is_session_cookie(cookie_name):
            continue

        missing: list[str] = []
        if is_https_exchange and 'secure' not in attrs:
            missing.append('Secure')
        if (_requires_httponly_prefix(cookie_name) or not _is_csrf_cookie(cookie_name)) and 'httponly' not in attrs:
            missing.append('HttpOnly')
        samesite = attrs.get('samesite', '')
        if not samesite:
            missing.append('SameSite')
        elif samesite.lower() == 'none' and 'secure' not in attrs and 'Secure' not in missing:
            # SameSite=None requires Secure; avoid listing Secure twice under two names.
            missing.append('Secure (required with SameSite=None)')

        if not missing:
            continue
        normalized = _normalize_cookie_name(cookie_name)
        if normalized == cookie_name:
            subject = f'cookie:{cookie_name}'
            summary = f'Session cookie `{cookie_name}` is set without required attributes: {{details}}.'
            remediation = (
                f'Set the missing attributes on the Set-Cookie header for `{cookie_name}`. '
                'HttpOnly prevents JS access, Secure ensures HTTPS-only transport, and '
                'SameSite=Lax or Strict prevents cross-site request forgery.'
            )
            sample_name = ''
        else:
            subject = f'cookie:{normalized}'
            summary = (
                f'Dynamic session cookies matching `{normalized}` are set without required attributes: {{details}}.'
            )
            remediation = (
                f'Set the missing attributes on the Set-Cookie headers matching `{normalized}`. '
                'HttpOnly prevents JS access, Secure ensures HTTPS-only transport, and '
                'SameSite=Lax or Strict prevents cross-site request forgery.'
            )
            sample_name = cookie_name
        instances.append(
            _Instance(
                subject=subject,
                title='Weak Set-Cookie attributes',
                severity='medium',  # recomputed from the unioned details at aggregation
                summary=summary,
                remediation=remediation,
                details=tuple(missing),
                sample_name=sample_name,
                severity_by_details=True,
            )
        )
    return instances


# ── CORS (#38: passive severity re-rate; #530: reflected Origin detection) ───


def _parse_origin(value: str) -> tuple[str, str, int] | None:
    """Parse an HTTP(S) origin string into a normalized ``(scheme, host, port)`` tuple."""
    raw = value.strip()
    if not raw:
        return None
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ('http', 'https'):
        return None
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        return None
    if parts.path not in ('', '/'):
        return None
    host = (parts.hostname or '').lower().rstrip('.')
    if not host:
        return None
    default_port = {'http': 80, 'https': 443}[scheme]
    return scheme, host, default_port if port is None else port


def _target_origin(url: str) -> tuple[str, str, int] | None:
    """Derive the normalized ``(scheme, host, port)`` origin of a captured request URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    hostport = parts.netloc.rsplit('@', 1)[-1]
    return _parse_origin(urlunsplit((parts.scheme, hostport, '', '', '')))


def _format_origin(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    authority = f'[{host}]' if ':' in host else host
    default_port = {'http': 80, 'https': 443}[scheme]
    return f'{scheme}://{authority}' if port == default_port else f'{scheme}://{authority}:{port}'


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _label_matches(label: str, pattern: str) -> bool:
    if pattern == '*':
        return bool(label)
    if pattern.endswith('*'):
        prefix = pattern[:-1]
        return label.startswith(prefix) and len(label) > len(prefix)
    return label == pattern


def _suffix_pattern_matches(labels: list[str], pattern: tuple[str, ...]) -> bool:
    return len(labels) >= len(pattern) and all(
        _label_matches(lbl, pat) for lbl, pat in zip(labels[-len(pattern) :], pattern, strict=True)
    )


def _approx_site(host: str) -> str | None:
    """Approximate registrable domain (eTLD+1) without bundling a full Public Suffix List (#530)."""
    if _is_ip_literal(host):
        return None
    labels = host.split('.')
    if len(labels) < 2:
        return None
    for pattern in _CORS_SHARED_HOSTING_SUFFIX_PATTERNS:
        if _suffix_pattern_matches(labels, pattern):
            if len(labels) == len(pattern):
                return None
            return '.'.join(labels[-(len(pattern) + 1) :])
    if '.'.join(labels[-2:]) in _COMMON_SECOND_LEVEL_TLDS:
        return '.'.join(labels[-3:]) if len(labels) >= 3 else None
    return '.'.join(labels[-2:])


def _is_same_site(origin_a: tuple[str, str, int], origin_b: tuple[str, str, int]) -> bool:
    """Schemeful approximate same-site check: requires identical scheme and matching eTLD+1."""
    if origin_a[0] != origin_b[0]:
        return False
    if origin_a[1] == origin_b[1]:
        return True
    if _is_ip_literal(origin_a[1]) or _is_ip_literal(origin_b[1]):
        return False
    site_a = _approx_site(origin_a[1])
    site_b = _approx_site(origin_b[1])
    return site_a is not None and site_a == site_b


def _has_vary_origin(headers: Sequence[tuple[str, str]]) -> bool:
    """True when any ``Vary`` response header includes ``Origin`` or ``*``."""
    for value in get_all(headers, 'Vary'):
        for token in value.split(','):
            if token.strip().lower() in ('origin', '*'):
                return True
    return False


def _cors_instance(exchange: HttpEvidence) -> _Instance | None:
    headers = exchange.http.response.headers
    acao = get_header(headers, 'Access-Control-Allow-Origin') or ''
    acac = get_header(headers, 'Access-Control-Allow-Credentials') or ''
    if not acao:
        return None
    if acac.lower() == 'true' and acao in ('*', 'null'):
        return _Instance(
            subject='header:access-control-allow-origin',
            title='Permissive CORS with credentials',
            severity='medium',
            summary=f'Responses set Access-Control-Allow-Origin: {acao} with '
            'Access-Control-Allow-Credentials: true — a server misconfiguration that '
            'signals credential-bearing cross-origin intent; browsers reject the literal '
            'pair, and confirming a reflected-origin vulnerability requires a captured '
            'cross-origin Origin exchange (reported separately when observed).',
            remediation='Never combine `Access-Control-Allow-Origin: *` or `null` with '
            '`Access-Control-Allow-Credentials: true`. Restrict ACAO to explicit, '
            'trusted origins when credentials are enabled.',
        )
    if acac.lower() != 'true':
        return None
    req_origin = _parse_origin(get_header(exchange.http.request.headers, 'Origin') or '')
    acao_origin = _parse_origin(acao)
    target_origin = _target_origin(exchange.http.request.url)
    if req_origin is None or acao_origin is None or target_origin is None:
        return None
    if acao_origin != req_origin or req_origin == target_origin:
        return None
    reflected = _format_origin(req_origin)
    note = (
        ''
        if _has_vary_origin(headers)
        else 'Response omits Vary: Origin alongside dynamic Access-Control-Allow-Origin, '
        'risking cross-origin cache poisoning.'
    )
    remediation = (
        'Validate the Origin header against an explicit allowlist of trusted full origins '
        '(exact scheme, host, and port match) before setting Access-Control-Allow-Origin '
        'with Access-Control-Allow-Credentials: true, and include Vary: Origin on dynamic '
        'CORS responses.'
    )
    if _is_same_site(req_origin, target_origin):
        return _Instance(
            subject='header:access-control-allow-origin',
            title='Reflected CORS origin with credentials',
            severity='low',
            summary='Responses reflect same-site Origin header(s) ({details}) into '
            'Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true; '
            'confirm the server enforces an explicit origin allowlist rather than reflecting '
            'arbitrary origins.',
            remediation=remediation,
            details=(reflected,),
            note=note,
            max_listed_details=MAX_LISTED_ORIGINS,
        )
    return _Instance(
        subject='header:access-control-allow-origin',
        title='Reflected CORS origin with credentials',
        severity='high',
        summary='Responses reflect cross-site Origin header(s) ({details}) into '
        'Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true; '
        'if these origins are not explicitly trusted and allowlisted, untrusted sites '
        'can read credentialed responses.',
        remediation=remediation,
        details=(reflected,),
        note=note,
        max_listed_details=MAX_LISTED_ORIGINS,
    )


# ── Aggregation (#38): one finding per host × class, all evidence attached ────


def _format_details(details: set[str], limit: int | None) -> str:
    ordered = sorted(details)
    if limit is None or len(ordered) <= limit:
        return ', '.join(ordered)
    return f'{", ".join(ordered[:limit])}, … and {len(ordered) - limit} more'


def _review_header_security(evidence: Sequence[Evidence]) -> list[FindingDraft]:
    """Run all header-security checks and aggregate the drafts per host and issue class."""
    groups: dict[tuple[str, str, str], list[tuple[_Instance, str, str]]] = {}

    for ev in evidence:
        if not isinstance(ev, HttpEvidence):
            continue
        host = _host_of(ev.http.request.url)
        redacted = redact(ev)
        assert isinstance(redacted, HttpEvidence)
        parts = urlsplit(redacted.http.request.url)
        url = urlunsplit((parts.scheme, parts.netloc.rsplit('@', 1)[-1], parts.path, '', ''))
        for inst in _exchange_instances(ev):
            key = (host, inst.subject, inst.title)
            groups.setdefault(key, []).append((inst, ev.id, url))

    drafts: list[FindingDraft] = []
    for (host, subject, title), group in groups.items():
        first = group[0][0]
        ids = sorted({evidence_id for _, evidence_id, _ in group})
        urls = sorted({url for _, _, url in group if url})
        details_by_summary: dict[str, set[str]] = {}
        limits_by_summary: dict[str, int | None] = {}
        notes: set[str] = set()
        for inst, _, _ in group:
            details_by_summary.setdefault(inst.summary, set()).update(inst.details)
            if inst.max_listed_details is not None:
                prev_limit = limits_by_summary.get(inst.summary)
                limits_by_summary[inst.summary] = (
                    inst.max_listed_details if prev_limit is None else min(prev_limit, inst.max_listed_details)
                )
            if inst.note:
                notes.add(inst.note)
        summaries = [
            summary.replace('{details}', _format_details(details, limits_by_summary.get(summary)))
            for summary, details in sorted(details_by_summary.items())
        ]
        severity = max((inst for inst, _, _ in group), key=lambda inst: _SEVERITY_RANK[inst.severity]).severity
        if first.severity_by_details:
            severity = 'medium' if len(details_by_summary[first.summary]) > 1 else 'low'
        sample_names = sorted({inst.sample_name for inst, _, _ in group if inst.sample_name})
        collapsed_notes: list[str] = []
        if sample_names:
            listed_names = ', '.join(f'`{name}`' for name in sample_names[:MAX_LISTED_COOKIE_NAMES])
            more_names = (
                f', … and {len(sample_names) - MAX_LISTED_COOKIE_NAMES} more'
                if len(sample_names) > MAX_LISTED_COOKIE_NAMES
                else ''
            )
            collapsed_notes.append(
                f'Collapsed {len(sample_names)} distinct cookie name(s) (e.g. {listed_names}{more_names}).'
            )
        description = ' '.join(
            [*summaries, f'Affected host: {host}. {len(ids)} captured response(s).', *collapsed_notes, *sorted(notes)]
        )
        if urls:
            listed = urls[:MAX_LISTED_URLS]
            description += '\n\nAffected URLs:\n' + '\n'.join(f'- {url}' for url in listed)
            if len(urls) > len(listed):
                description += f'\n- … and {len(urls) - len(listed)} more (see the evidence IDs)'
        drafts.append(
            FindingDraft(
                check_id=CHECK_ID,
                check_version=CHECK_VERSION,
                severity=severity,
                subject=subject,
                title=title,
                description=description,
                evidence_ids=ids,
                remediation=first.remediation,
            )
        )
    return drafts


class HeaderSecurityCheck:
    """Passive check: HTTP response security headers across HTTP exchanges."""

    check_id = CHECK_ID
    version = CHECK_VERSION
    title = CHECK_TITLE
    description = CHECK_DESCRIPTION

    def applies_to(self, evidence: Sequence[Evidence]) -> bool:
        """Applies if at least one HttpEvidence record is present."""
        return any(isinstance(ev, HttpEvidence) for ev in evidence)

    def review(self, evidence: Sequence[Evidence]) -> Sequence[FindingDraft]:
        """Evaluate HTTP responses for missing/weak security headers."""
        return _review_header_security(evidence)


# Module-level instance registered via entry point.
header_security_check = HeaderSecurityCheck()
