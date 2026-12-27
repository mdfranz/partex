"""Pure helpers for inspecting OpenAPI documents and their evidence provenance."""

import json
import re
from collections.abc import Mapping
from typing import Any, cast

import yaml

from .models import ConfigEvidence, HttpEvidence
from .openapi_resolver import resolve_local_pointer, within_openapi_node_budget

_OAS_VERSION_RE = re.compile(r'^3\.(?:0|1)(?:\.\d+.*)?$')
_TEMPLATE_TOKEN_RE = re.compile(r'\{([^{}/]+)\}')
_CAMEL_BOUNDARY_RE = re.compile(r'(?<=[a-z0-9])(?=[A-Z])')
_NON_ALNUM_RE = re.compile(r'[^A-Za-z0-9]+')


def parse_openapi_mapping(content: str, *, require_contract: bool) -> dict[str, Any] | None:
    """Load a mapping for provenance or require a bounded OpenAPI 3 contract with paths."""
    stripped = content.lstrip()
    if not stripped:
        return None
    parsed: Any
    if stripped.startswith('{'):
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            try:
                parsed = yaml.safe_load(content)
            except yaml.YAMLError:
                return None
    else:
        try:
            parsed = yaml.safe_load(content)
        except yaml.YAMLError:
            return None
    if not isinstance(parsed, dict):
        return None
    doc = cast(dict[str, Any], parsed)
    if not require_contract:
        return doc
    if not within_openapi_node_budget(doc):
        return None
    raw_version = doc.get('openapi')
    if not isinstance(raw_version, str) or not _OAS_VERSION_RE.match(raw_version.strip()):
        return None
    if not isinstance(doc.get('paths'), dict):
        return None
    return doc


def deref_local(raw: Any, doc: Mapping[str, Any], seen: frozenset[str] = frozenset()) -> dict[str, Any] | None:
    """Follow local references and let sibling fields override resolved fields."""
    if not isinstance(raw, dict):
        return None
    obj = cast(dict[str, Any], raw)
    ref = obj.get('$ref')
    if not isinstance(ref, str):
        return obj
    if ref in seen:
        return {k: v for k, v in obj.items() if k != '$ref'}
    target, err = resolve_local_pointer(doc, ref)
    if err is not None or not isinstance(target, dict):
        return None
    resolved = deref_local(target, doc, seen | {ref})
    if resolved is None:
        return None
    siblings = {k: v for k, v in obj.items() if k != '$ref'}
    return {**resolved, **siblings}


def expand_server_url(server: Any) -> str | None:
    """Expand a server URL using its declared string defaults."""
    if not isinstance(server, dict):
        return None
    server_obj = cast(dict[str, Any], server)
    url = server_obj.get('url')
    if not isinstance(url, str) or not url.strip():
        return None
    variables = server_obj.get('variables')
    if isinstance(variables, dict):
        var_map = cast(dict[str, Any], variables)

        def _sub(match: re.Match[str]) -> str:
            entry = var_map.get(match.group(1))
            if isinstance(entry, dict):
                default = cast(dict[str, Any], entry).get('default')
                if isinstance(default, str):
                    return default
            return match.group(0)

        url = _TEMPLATE_TOKEN_RE.sub(_sub, url)
    return url.strip()


def _escape_pointer_token(token: str) -> str:
    return token.replace('~', '~0').replace('/', '~1')


def json_pointer(*tokens: str | int) -> str:
    return '#/' + '/'.join(_escape_pointer_token(str(tok)) for tok in tokens)


def normalize_name(name: str) -> tuple[list[str], str]:
    parts: list[str] = []
    for chunk in _CAMEL_BOUNDARY_RE.split(name):
        parts.extend(_NON_ALNUM_RE.split(chunk))
    tokens = [part.lower() for part in parts if part]
    return tokens, '_'.join(tokens)


def origin_http_for_spec(
    spec_ev: ConfigEvidence, http_by_id: Mapping[str, HttpEvidence]
) -> tuple[HttpEvidence | None, str | None]:
    """Return ``(origin_http, clean_url)`` from a derived spec’s provenance."""
    source = spec_ev.source
    if not source.startswith('derived:'):
        return None, None
    rest = source.removeprefix('derived:')
    origin_id, sep, url = rest.partition(':')
    if not sep or not origin_id:
        return None, None
    return http_by_id.get(origin_id), url or None
