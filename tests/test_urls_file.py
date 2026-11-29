"""``--urls-file`` authorized-URL allowlist through the live gates (issue #121); loopback fixture only."""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from partex.agent_adapter.scope_plugin import ScopeControl
from partex.checks.js_analysis import discover_js_urls
from partex.engine import live_session, run_test
from partex.errors import ScopeViolation
from partex.storage import RunStore

pytest_plugins = ['plugins.target_server']


def engagement_dir(tmp_path: Path, server: Any) -> Path:
    directory = tmp_path / 'engagement'
    directory.mkdir()
    (directory / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture', 'base_url': server.base_url},
                'scope': {
                    'hosts': ['127.0.0.1'],
                    'path_prefixes': ['/'],
                    'ports': [server.port],
                    'max_rps': 64,
                    'max_requests': 100,
                },
                'authorization': {'attestation': 'local fixture on loopback', 'operator': 'test'},
            }
        )
    )
    return directory


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / 'urls.txt'
    path.write_text(text, encoding='utf-8')
    return path


async def test_listing_the_whole_site_runs_normally(target_server: Any, tmp_path: Path, tmp_store: RunStore) -> None:
    base = target_server.base_url
    directory = engagement_dir(tmp_path, target_server)
    urls = _write(tmp_path, f'# everything on the fixture\n{base}/*\n')
    result = await run_test(directory, tmp_store, ['version-disclosure'], authorized=True, urls_file=urls)
    assert result.state == 'checks_complete'
    assert target_server.requests


@pytest.mark.parametrize(
    ('content', 'detail'),
    [
        ('', 'no URLs'),
        ('ftp://127.0.0.1/x\n', 'line 1'),
        ('http://127.0.0.1:1/never\n', 'base_url'),  # the target's base_url is not listed
    ],
)
async def test_bad_urls_file_fails_before_any_socket(
    content: str, detail: str, target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    directory = engagement_dir(tmp_path, target_server)
    result = await run_test(
        directory, tmp_store, ['version-disclosure'], authorized=True, urls_file=_write(tmp_path, content)
    )
    assert result.state == 'invalid'
    assert result.rule_code == 'scope-invalid'
    assert target_server.requests == []


async def test_missing_urls_file_fails_before_any_socket(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    directory = engagement_dir(tmp_path, target_server)
    result = await run_test(
        directory, tmp_store, ['version-disclosure'], authorized=True, urls_file=tmp_path / 'nope.txt'
    )
    assert result.state == 'invalid'
    assert result.rule_code == 'scope-invalid'
    assert target_server.requests == []


async def test_unlisted_paths_are_refused_on_the_wire(target_server: Any, tmp_path: Path, tmp_store: RunStore) -> None:
    """Only the listed base URL is requested; the check's other probes (/robots.txt, ...) are refused by scope."""
    base = target_server.base_url
    directory = engagement_dir(tmp_path, target_server)
    result = await run_test(
        directory, tmp_store, ['version-disclosure'], authorized=True, urls_file=_write(tmp_path, f'{base}/\n')
    )
    paths = [request['path'] for request in target_server.requests]
    assert set(paths) <= {'/'}, (result.state, paths)


async def test_recursive_allows_everything_under_each_listed_url(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    base = target_server.base_url
    directory = engagement_dir(tmp_path, target_server)
    result = await run_test(
        directory,
        tmp_store,
        ['version-disclosure'],
        authorized=True,
        urls_file=_write(tmp_path, f'{base}/\n'),
        recursive=True,
    )
    assert result.state == 'checks_complete'
    assert {request['path'] for request in target_server.requests} > {'/'}  # /robots.txt etc. now go out


async def test_scope_recursive_promotes_active_url_list_in_one_amendment(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    base = target_server.base_url
    directory = engagement_dir(tmp_path, target_server)
    manifest = json.loads((directory / 'engagement.json').read_text(encoding='utf-8'))
    manifest['scope']['exclusions'] = ['/admin/shutdown']
    (directory / 'engagement.json').write_text(json.dumps(manifest), encoding='utf-8')
    urls = _write(tmp_path, f'{base}/\n')

    async with live_session(directory, tmp_store, authorized=True, urls_file=urls, checks=()) as session:
        control = ScopeControl(session)
        assert '/scope recursive' in await control.handle([])
        with pytest.raises(ScopeViolation) as refused:
            await session.request('GET', f'{base}/robots.txt')
        assert refused.value.kind == 'url-list'

        staged = await control.handle(['recursive'])
        assert f'+ url {base}/*' in staged and 'Not in effect yet' in staged
        assert session.engagement.scope.urls == [f'{base}/']  # staged changes nothing yet

        confirmed = await control.handle(['confirm'])
        assert 'Promoted 1 URL entries to recursive /* prefixes' in confirmed
        assert session.engagement.scope.urls == [f'{base}/*']
        assert '/scope recursive' not in await control.handle([])

        evidence = await session.request('GET', f'{base}/robots.txt')
        assert evidence.http.response.status_code in {200, 404}
        with pytest.raises(ScopeViolation) as excluded:  # exclusions still win over /*
            await session.request('GET', f'{base}/admin/shutdown')
        assert excluded.value.kind == 'path'

        calls = [c for c in await tmp_store.tool_calls(session.run_id) if c.tool == 'scope_amend']
        assert len(calls) == 1
        assert calls[0].args['source'] == 'recursive'
        assert calls[0].args['source_sha256'] is None

        # Every entry is now /*, so a second /scope recursive is a clean no-op.
        assert 'already a /* prefix' in await control.handle(['recursive'])
        assert 'Nothing pending' in await control.handle(['confirm'])


async def test_scope_recursive_refused_without_active_url_list(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    async with live_session(engagement_dir(tmp_path, target_server), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        assert 'Refused: no authorized URL list is active' in await control.handle(['recursive'])
        assert 'Nothing pending' in await control.handle(['confirm'])


async def test_scope_urls_stages_and_confirms_with_and_without_recursive(
    target_server: Any, tmp_path: Path, tmp_store: RunStore
) -> None:
    base = target_server.base_url
    urls_path = tmp_path / 'extra-urls.txt'
    urls_path.write_text('http://10.0.0.5:8080/api\nhttp://10.0.0.6/app\n', encoding='utf-8')
    expected_sha = hashlib.sha256(urls_path.read_bytes()).hexdigest()

    async with live_session(engagement_dir(tmp_path, target_server), tmp_store, authorized=True, checks=()) as session:
        control = ScopeControl(session)
        assert 'Refused' in await control.handle(['urls', str(tmp_path / 'missing.txt')])

        staged = await control.handle(['urls', str(urls_path)])
        assert '+ url http://10.0.0.5:8080/api' in staged and 'Not in effect yet' in staged
        await control.handle(['confirm'])
        assert session.engagement.scope.urls == [
            f'{base}/*',  # baseline kept reachable
            'http://10.0.0.5:8080/api',
            'http://10.0.0.6/app',
        ]
        assert discover_js_urls([], scope=session.engagement.scope)  # scope valid for discovery

        # Re-importing the same file with --recursive promotes the two exact entries in place without duplicating.
        staged_rec = await control.handle(['urls', str(urls_path), '--recursive'])
        assert '+ url http://10.0.0.5:8080/api/*' in staged_rec
        assert '+ url http://10.0.0.6/app/*' in staged_rec
        confirmed_rec = await control.handle(['confirm'])
        assert f'Imported 2 URL entries from {urls_path}' in confirmed_rec
        assert expected_sha in confirmed_rec
        assert session.engagement.scope.urls == [
            f'{base}/*',
            'http://10.0.0.5:8080/api/*',
            'http://10.0.0.6/app/*',
        ]
        assert 'already in the authorized URL list' in await control.handle(['urls', '--recursive', str(urls_path)])

        # /scope add --recursive stages a single URL as /*.
        staged_add = await control.handle(['add', '--recursive', 'http://10.0.0.7/v2'])
        assert '+ url http://10.0.0.7/v2/*' in staged_add
        await control.handle(['confirm'])
        assert 'http://10.0.0.7/v2/*' in session.engagement.scope.urls
