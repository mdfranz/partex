import ast
from importlib.util import resolve_name
from pathlib import Path

import pytest

PACKAGE_ROOT = Path(__file__).resolve().parents[1] / 'src' / 'partex'

# Importer, source module, imported name. Ignore spelling, aliases, and line numbers.
type PrivateImport = tuple[str, str, str]

ALLOWED_PRIVATE_IMPORTS: frozenset[PrivateImport] = frozenset(
    {
        ('partex.agent_adapter', 'partex.agent_adapter.tester', '_session_secrets'),  # #551
        ('partex.agent_adapter.auto', 'partex.agent_adapter', '_load_seed_bundle'),  # #552
        ('partex.agent_adapter.auto', 'partex.agent_adapter', '_review_bundle'),  # #552
        ('partex.agent_adapter.auto', 'partex.agent_adapter', '_safety_warning'),  # #552
        ('partex.agent_adapter.auto', 'partex.agent_adapter', '_session_model_settings'),  # #552
        ('partex.agent_adapter.auto', 'partex.agent_adapter.tester', '_session_secrets'),  # #551
        (
            'partex.agent_adapter.research_plugin',
            'partex.agent_adapter.status_plugin',
            '_resolve_standalone_db',
        ),  # #551
        ('partex.agent_adapter.skills', 'partex.registry', '_split_frontmatter'),
        ('partex.checks.open_redirect', 'partex.checks.ssrf', '_canonical_url_shape'),  # #547
        ('partex.checks.open_redirect', 'partex.checks.ssrf', '_check_safe_candidate_invariants'),  # #547
        ('partex.checks.privacy_signals', 'partex.checks.js_analysis', '_is_js_evidence'),  # #547
        ('partex.checks.ssrf', 'partex.checks.openapi_spec_review', '_deref_local'),  # #546
        ('partex.checks.ssrf', 'partex.checks.openapi_spec_review', '_expand_server_url'),  # #546
        ('partex.checks.ssrf', 'partex.checks.openapi_spec_review', '_json_pointer'),  # #546
        ('partex.checks.ssrf', 'partex.checks.openapi_spec_review', '_normalize_name'),  # #546
        ('partex.checks.ssrf', 'partex.checks.openapi_spec_review', '_origin_http_for_spec'),  # #546
        ('partex.checks.ssrf', 'partex.checks.openapi_spec_review', '_parse_openapi_mapping'),  # #546
    }
)


def _private_imports(package_root: Path) -> set[PrivateImport]:
    imports: set[PrivateImport] = set()
    for path in sorted(package_root.rglob('*.py')):
        parts = path.relative_to(package_root.parent).with_suffix('').parts
        package = '.'.join(parts[:-1])
        importer = package if path.name == '__init__.py' else '.'.join(parts)

        for node in ast.walk(ast.parse(path.read_bytes(), filename=str(path))):
            if not isinstance(node, ast.ImportFrom):
                continue
            try:
                source = resolve_name('.' * node.level + (node.module or ''), package)
            except ImportError:
                # A relative import above the package root has no internal source.
                continue
            if source == importer or (source != package_root.name and not source.startswith(f'{package_root.name}.')):
                continue
            imports.update((importer, source, alias.name) for alias in node.names if alias.name.startswith('_'))
    return imports


def _assert_private_import_boundary(package_root: Path, allowed: frozenset[PrivateImport]) -> None:
    actual = _private_imports(package_root)
    messages = []
    for importer, source, name in sorted(actual - allowed):
        messages.append(f'New private import in {importer}: from {source} import {name}')
    for importer, source, name in sorted(allowed - actual):
        messages.append(f'Remove stale allowlist entry for {importer}: from {source} import {name}')
    if messages:
        pytest.fail('\n'.join(messages), pytrace=False)


def test_internal_private_import_boundary() -> None:
    _assert_private_import_boundary(PACKAGE_ROOT, ALLOWED_PRIVATE_IMPORTS)


def test_detects_private_imports_without_loading_modules(tmp_path: Path) -> None:
    package = tmp_path / 'partex'
    nested = package / 'nested'
    nested.mkdir(parents=True)
    (nested / '__init__.py').write_text('from .helper import _package_helper\n', encoding='utf-8')
    (nested / 'consumer.py').write_text(
        """\
raise RuntimeError('this file must only be parsed')
from partex.root import _absolute
from .helper import (
    _relative as public_alias,
    public as _private_alias,
)
from ..root import _parent
from .. import _root_export
from . import _nested_export
from .consumer import _self
from partex_external import _external
from external import _external
""",
        encoding='utf-8',
    )

    assert _private_imports(package) == {
        ('partex.nested', 'partex.nested.helper', '_package_helper'),
        ('partex.nested.consumer', 'partex.root', '_absolute'),
        ('partex.nested.consumer', 'partex.nested.helper', '_relative'),
        ('partex.nested.consumer', 'partex.root', '_parent'),
        ('partex.nested.consumer', 'partex', '_root_export'),
        ('partex.nested.consumer', 'partex.nested', '_nested_export'),
    }


def test_reports_new_and_stale_private_imports(tmp_path: Path) -> None:
    package = tmp_path / 'partex'
    package.mkdir()
    (package / 'consumer.py').write_text('from .source import _new, _existing\n', encoding='utf-8')
    allowed = frozenset(
        {
            ('partex.consumer', 'partex.source', '_existing'),
            ('partex.consumer', 'partex.source', '_removed'),
        }
    )

    with pytest.raises(pytest.fail.Exception) as error:
        _assert_private_import_boundary(package, allowed)

    assert str(error.value).splitlines() == [
        'New private import in partex.consumer: from partex.source import _new',
        'Remove stale allowlist entry for partex.consumer: from partex.source import _removed',
    ]
