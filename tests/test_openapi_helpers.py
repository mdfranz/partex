import json

import pytest

from partex.checks.api_inventory import _extract_contract_server_hosts
from partex.checks.openapi_spec_review import openapi_spec_review_check
from partex.models import ConfigEvidence, ConfigExcerpt
from partex.openapi_helpers import deref_local, expand_server_url, json_pointer, parse_openapi_mapping
from partex.openapi_resolver import MAX_OPENAPI_NODES, MAX_SCHEMA_DEPTH
from partex.surface import _extract_server_origins


def test_servers_only_document_supplies_provenance_without_triggering_spec_review() -> None:
    content = 'servers:\n  - url: https://service.internal:8443/v1\n'
    assert _extract_contract_server_hosts(content) == ('service.internal:8443',)
    assert _extract_server_origins(content) == [('https', 'service.internal', 8443)]

    def spec_evidence(document: str) -> ConfigEvidence:
        return ConfigEvidence(
            id='ev_spec',
            source='bundle/openapi.yaml',
            config=ConfigExcerpt(path='openapi.yaml', format='openapi', content=document),
        )

    assert list(openapi_spec_review_check.review([spec_evidence(content)])) == []
    with_contract = spec_evidence(content + 'openapi: 3.1.0\npaths: {}\n')
    (finding,) = openapi_spec_review_check.review([with_contract])
    assert finding.subject.endswith(':internal-server-url')


@pytest.mark.parametrize(
    'content',
    [
        '{"openapi": "3.0.3", "paths": {}}',
        '{openapi: 3.0.3, paths: {}}',
        'openapi: 3.0.3\npaths: {}\n',
    ],
)
def test_loads_json_and_yaml_mappings(content: str) -> None:
    assert parse_openapi_mapping(content, require_contract=True) == {'openapi': '3.0.3', 'paths': {}}


@pytest.mark.parametrize('content', ['', '[1, 2]', '{invalid'])
def test_neither_parse_mode_accepts_invalid_mappings(content: str) -> None:
    assert parse_openapi_mapping(content, require_contract=False) is None
    assert parse_openapi_mapping(content, require_contract=True) is None


@pytest.mark.parametrize(
    'content',
    [
        '{"openapi": "2.0", "paths": {}}',
        '{"openapi": "3.1.0", "paths": []}',
        json.dumps({'openapi': '3.1.0', 'paths': {}, 'x-values': [0] * MAX_OPENAPI_NODES}),
        '{"openapi": "3.1.0", "paths": {}, "x-value":' + '[' * MAX_SCHEMA_DEPTH + '0' + ']' * MAX_SCHEMA_DEPTH + '}',
    ],
    ids=['version', 'paths', 'node-count', 'depth'],
)
def test_contract_validation_applies_only_to_contract_callers(content: str) -> None:
    assert parse_openapi_mapping(content, require_contract=False) is not None
    assert parse_openapi_mapping(content, require_contract=True) is None


def test_deref_local_preserves_sibling_precedence_and_stops_at_cycles() -> None:
    first = json_pointer('components', 'first/a~b')
    second = json_pointer('components', 'second')
    doc = {
        'components': {
            'first/a~b': {'$ref': second, 'description': 'first'},
            'second': {'$ref': first, 'description': 'second', 'required': True},
        },
    }
    assert first == '#/components/first~1a~0b'
    assert deref_local({'$ref': first, 'description': 'caller'}, doc) == {'description': 'caller', 'required': True}
    assert deref_local({'$ref': '#/components/missing'}, doc) is None


def test_server_url_expands_string_defaults_and_keeps_unresolved_variables() -> None:
    assert expand_server_url({'url': ' '}) is None
    assert expand_server_url('https://service.example.test') is None
    server = {
        'url': ' https://{host}.example.test:{port}/{version} ',
        'variables': {'host': {'default': 'service'}, 'port': {'default': 8443}},
    }
    assert expand_server_url(server) == 'https://service.example.test:{port}/{version}'
