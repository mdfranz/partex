"""Bundle surface → live probe candidates — the capture→probe bridge (issue #76; PLAN §17.5 Q5).

``partex import-har`` (#28) made an operator capture into passive evidence; this module turns
that evidence into the candidate probe list a live engagement can execute. There is deliberately
**no replay transport**: candidates are method + path + query only, and they run through the
engine's scoped client under the engagement's own gates — never a byte-for-byte replay of
captured requests (PLAN §17.5 Q5: the scoped client stays the only engine-driven live-capture
door).

Locked design decisions (issue #76 comment):

- **No captured secrets leave the box.** ``Cookie``/``Authorization`` values stay in the
  bundle's ``secret_fields``; engagement roles supply credentials the normal way. Candidates
  never carry headers or bodies at all.
- **Methods:** GET/HEAD/OPTIONS only — state-changing requests need #65's operator-approval
  path; other observed methods are counted, not probed.
- **Scope, twice-filtered:** candidates are re-filtered against the **engagement's** scope with
  the same :func:`partex.scope.check_url` gate the client uses — the capture's origin scope is
  not the engagement's. Drops are counted, never silent.
- **Deterministic:** a pure function of (bundle, engagement): the same inputs produce the same
  ordered candidate list (registration order), so seeding is reproducible.

:func:`bundle_surface` is the wider, **read-only** inventory of the same capture (#434): it also lists
state-changing routes, classifies each route, and never carries headers or bodies. Nothing in it is ever sent
automatically.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal, get_args
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from .bundle import LoadedBundle
from .engagement import Engagement
from .errors import ScopeViolation
from .models import WRITE_METHODS, HttpEvidence, get_header, redact
from .scope import check_url
from .target import is_replayable

__all__ = [
    'SEED_METHODS',
    'SURFACE_CATEGORIES',
    'ProbeCandidate',
    'SeedPlan',
    'SurfaceCategory',
    'SurfaceEntry',
    'bundle_surface',
    'classify_route',
    'display_url',
    'media_type',
    'parse_media_type',
    'plan_seed_probes',
    'route_key',
    'seed_lines',
]

SEED_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS'})
"""Methods a seeded probe may use (state-changing methods need #65's approval path)."""

_REQUEST_URL_SECRET_PATH = '$.http.request.url'


@dataclass(frozen=True, slots=True)
class ProbeCandidate:
    """One candidate probe derived from captured evidence: method + URL, nothing else."""

    method: str
    """Uppercase HTTP method, one of :data:`SEED_METHODS`."""

    url: str
    """The absolute captured URL: scheme + host + port + path + query, credentials excluded."""

    source_id: str
    """The bundle evidence ``ev_*`` this candidate was derived from (provenance for the audit)."""


@dataclass(frozen=True, slots=True)
class SeedPlan:
    """The planned candidates plus every reported drop count (never silent)."""

    candidates: tuple[ProbeCandidate, ...]
    dropped_out_of_scope: int
    """Outside the engagement's scope — the capture's origin scope is not the engagement's."""
    dropped_methods: int
    """Observed methods outside GET/HEAD/OPTIONS."""
    dropped_duplicates: int
    """Byte-identical (method, URL) pairs seen earlier in the bundle."""
    dropped_capped: int
    """Candidates beyond ``limit`` (``--max-seed``)."""
    dropped_unreplayable: int = 0
    """Exported with a redacted URL or a credential placeholder, so not a request that can be sent again."""

    @property
    def dropped_total(self) -> int:
        return (
            self.dropped_out_of_scope
            + self.dropped_methods
            + self.dropped_duplicates
            + self.dropped_capped
            + self.dropped_unreplayable
        )


def plan_seed_probes(bundle: LoadedBundle, engagement: Engagement, *, limit: int | None = None) -> SeedPlan:
    """Plan the seeded probes for *engagement* from *bundle*'s captured surface.

    One candidate per observed ``(method, URL)`` in bundle registration order, re-filtered
    against the engagement scope, de-duplicated, and capped at *limit*. Pure and deterministic:
    the same (bundle, engagement, limit) produce the same plan.
    """
    candidates: list[ProbeCandidate] = []
    seen: set[tuple[str, str]] = set()
    out_of_scope = methods = duplicates = capped = unreplayable = 0
    for item in bundle.evidence:
        if not isinstance(item, HttpEvidence):
            continue
        method = item.http.request.method.upper()
        if method not in SEED_METHODS:
            methods += 1
            continue
        if _REQUEST_URL_SECRET_PATH in item.secret_fields or not is_replayable(item):
            unreplayable += 1
            continue
        url = item.http.request.url
        key = (method, url)
        if key in seen:
            duplicates += 1
            continue
        try:
            check_url(engagement.scope, url)
        except ScopeViolation:
            out_of_scope += 1
            continue
        if limit is not None and len(candidates) >= limit:
            capped += 1
            continue
        seen.add(key)
        candidates.append(ProbeCandidate(method=method, url=url, source_id=item.id))
    return SeedPlan(
        candidates=tuple(candidates),
        dropped_out_of_scope=out_of_scope,
        dropped_methods=methods,
        dropped_duplicates=duplicates,
        dropped_capped=capped,
        dropped_unreplayable=unreplayable,
    )


type SurfaceCategory = Literal['api', 'state_changing', 'document', 'script', 'static_asset']

SURFACE_CATEGORIES: tuple[SurfaceCategory, ...] = get_args(SurfaceCategory.__value__)
"""Every category, highest signal first; :func:`bundle_surface` orders its entries this way."""

_SCRIPT_EXTENSIONS = frozenset({'.js', '.mjs', '.cjs'})
_STATIC_EXTENSIONS = frozenset(
    [
        '.css',
        '.map',
        '.png',
        '.jpg',
        '.jpeg',
        '.gif',
        '.svg',
        '.ico',
        '.webp',
        '.avif',
        '.bmp',
        '.woff',
        '.woff2',
        '.ttf',
        '.otf',
        '.eot',
        '.mp3',
        '.mp4',
        '.webm',
        '.ogg',
        '.wav',
        '.pdf',
        '.wasm',
        '.webmanifest',
    ]
)
_STATIC_TYPES = frozenset(
    {'text/css', 'application/manifest+json', 'application/wasm', 'application/pdf', 'application/font-woff'}
)
_API_SEGMENTS = frozenset({'api', 'graphql', 'rest', 'rpc'})
_MEDIA_TYPE = re.compile(r'[a-z0-9][a-z0-9.+_-]{0,62}/[a-z0-9][a-z0-9.+_-]{0,62}')
_DEFAULT_PORTS = {'http': 80, 'https': 443}


@dataclass(frozen=True, slots=True)
class SurfaceEntry:
    """One captured route as shown to a model: never headers, cookies, or bodies."""

    method: str
    url: str
    """Scheme, host, port, path and query, with what the bundle marks secret redacted: no userinfo or fragment."""
    category: SurfaceCategory
    status_code: int
    request_type: str | None
    """Request ``Content-Type`` media type, without parameters."""
    response_type: str | None
    source_id: str


def parse_media_type(raw: str | None) -> str | None:
    """The ``type/subtype`` of a ``Content-Type`` header value, or ``None``; free text never gets through."""
    value = (raw or '').split(';', 1)[0].strip().lower()
    return value if _MEDIA_TYPE.fullmatch(value) else None


def media_type(headers: Sequence[tuple[str, str]]) -> str | None:
    """The ``type/subtype`` of ``Content-Type`` in *headers*, or ``None``."""
    return parse_media_type(get_header(headers, 'content-type'))


def display_url(url: str) -> str:
    """:func:`_line_safe` scheme, host, non-default port, path and query."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or '').lower()
    if ':' in host:
        host = f'[{host}]'
    if parts.port is not None and parts.port != _DEFAULT_PORTS.get(scheme):
        host = f'{host}:{parts.port}'
    return urlunsplit((scheme, host, _line_safe(parts.path or '/'), _line_safe(parts.query), ''))


def _line_safe(part: str) -> str:
    """Percent-encode anything that could break out of a line."""
    return quote(part, safe="/?%:@!$&'()*+,;=-._~[]{}")


def route_key(method: str, url: str) -> tuple[str, str]:
    """What makes two exchanges the same route: method and decoded :func:`display_url`."""
    return method.upper(), unquote(display_url(url))


def classify_route(method: str, url: str, response_type: str | None) -> SurfaceCategory:
    """Deterministic class of a route: the method, then the observed media type, then the path."""
    if method in WRITE_METHODS:
        return 'state_changing'
    path = PurePosixPath(unquote(urlsplit(url).path).lower())
    if response_type is not None:
        if 'javascript' in response_type or 'ecmascript' in response_type:
            return 'script'
        if response_type in _STATIC_TYPES or response_type.startswith(('image/', 'font/', 'audio/', 'video/')):
            return 'static_asset'
        if response_type.endswith(('/json', '+json', '/xml', '+xml')) and response_type != 'application/xhtml+xml':
            return 'api'
    if path.suffix in _SCRIPT_EXTENSIONS:
        return 'script'
    if path.suffix in _STATIC_EXTENSIONS:
        return 'static_asset'
    if path.suffix == '.json' or _API_SEGMENTS.intersection(path.parts):
        return 'api'
    return 'document'


_media_type = media_type
_display_url = display_url
_category = classify_route


def bundle_surface(bundle: LoadedBundle, engagement: Engagement) -> tuple[SurfaceEntry, ...]:
    """The read-only inventory of *bundle*'s in-scope routes, ordered by :data:`SURFACE_CATEGORIES`.

    Unlike :func:`plan_seed_probes` this keeps state-changing routes and routes that cannot be replayed: it
    says what exists, not what to send. One entry per :func:`route_key` (the first observation wins), in
    registration order within a category.
    """
    entries: dict[tuple[str, str], SurfaceEntry] = {}
    for item in bundle.evidence:
        if not isinstance(item, HttpEvidence) or _REQUEST_URL_SECRET_PATH in item.secret_fields:
            continue
        method = item.http.request.method.upper()
        if method not in SEED_METHODS | WRITE_METHODS:
            continue
        try:
            check_url(engagement.scope, item.http.request.url)
        except ScopeViolation:
            continue
        redacted = redact(item)
        assert isinstance(redacted, HttpEvidence)  # redaction keeps the evidence kind
        request, response = redacted.http.request, redacted.http.response
        key = route_key(method, request.url)
        if key in entries:
            continue
        response_type = _media_type(response.headers)
        entries[key] = SurfaceEntry(
            method=method,
            url=_display_url(request.url),
            category=_category(method, request.url, response_type),
            status_code=response.status_code,
            request_type=_media_type(request.headers),
            response_type=response_type,
            source_id=item.id,
        )
    return tuple(sorted(entries.values(), key=lambda entry: SURFACE_CATEGORIES.index(entry.category)))


def seed_lines(plan: SeedPlan) -> tuple[str, ...]:
    """``"METHOD URL"`` per candidate — the read-only surface shown to operators and agents."""
    return tuple(f'{candidate.method} {candidate.url}' for candidate in plan.candidates)


def seed_summary(plan: SeedPlan, seeded: int, *, seed_skipped: int = 0) -> str:
    """One human line describing what a seeding did (used by the CLI and the audit record)."""
    parts = [f'{seeded}/{len(plan.candidates)} seeded']
    if seed_skipped:
        parts.append(f'{seed_skipped} refused at send time')
    if plan.dropped_out_of_scope:
        parts.append(f'{plan.dropped_out_of_scope} out of scope')
    if plan.dropped_methods:
        parts.append(f'{plan.dropped_methods} non-GET/HEAD/OPTIONS')
    if plan.dropped_duplicates:
        parts.append(f'{plan.dropped_duplicates} duplicates')
    if plan.dropped_capped:
        parts.append(f'{plan.dropped_capped} over --max-seed')
    if plan.dropped_unreplayable:
        parts.append(f'{plan.dropped_unreplayable} redacted or templated')
    return f'bundle surface: {", ".join(parts)}'


def plan_summary(plan: SeedPlan) -> str:
    """One human line describing a plan before anything is sent (``partex agent --bundle``)."""
    parts = [f'{len(plan.candidates)} in-scope candidates']
    if plan.dropped_out_of_scope:
        parts.append(f'{plan.dropped_out_of_scope} out of scope')
    if plan.dropped_methods:
        parts.append(f'{plan.dropped_methods} non-GET/HEAD/OPTIONS')
    if plan.dropped_duplicates:
        parts.append(f'{plan.dropped_duplicates} duplicates')
    if plan.dropped_capped:
        parts.append(f'{plan.dropped_capped} over the cap')
    return ', '.join(parts)
