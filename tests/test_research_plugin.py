"""Tests for the operator-only ``/research`` command (#504)."""

import inspect
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel
from pydantic_ai_pax.commands import Commands

from partex.agent_adapter.research_plugin import (
    RESEARCH_PLUGIN_FACTORY,
    RESEARCH_PLUGIN_ID,
    ResearchControl,
    ResearchPlugin,
    ResearchPluginSettings,
    current_research,
)
from partex.engine import live_session
from partex.storage import RunReader, RunStore, run_reports_dir, write_report

REDIRECT = 'https://vertexaisearch.cloud.google.com/grounding-api-redirect/abc'
SOURCES = [
    {'title': 'example.org', 'url': REDIRECT},
    {'title': 'Release notes', 'url': 'https://docs.example.com/notes'},
]


@dataclass
class _FakeHost:
    console: Any = None

    def settings(self, model: type[BaseModel], **kwargs: Any) -> BaseModel:
        return model()


async def _new_run(store: RunStore) -> str:
    return await store.create_run(
        input_kind='engagement', input_ref='x', input_sha256='', engine_version='0.1.0', selected_checks=()
    )


async def _add(store: RunStore, run_id: str, query: str, **extra: Any) -> str:
    values: dict[str, Any] = {'answer': f'answer to {query}', 'sources': SOURCES, 'truncated': False, **extra}
    return await store.add_web_research(
        run_id,
        query=query,
        provider='google',
        model='google:test-model',
        auth_mode='api-key',
        audit_args={'query': query},
        **values,
    )


async def _fail(store: RunStore, run_id: str, query: str, result: dict[str, Any]) -> None:
    await store.record_tool_call(run_id, 'web_search', {'query': query}, result)


def _save_report(store: RunStore, run_id: str, name: str, content: str) -> Path:
    directory = run_reports_dir(store.path, run_id)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    return write_report(directory, name, content)


def _engagement(tmp_path: Path, server: Any, **scope_extra: Any) -> Path:
    scope_data: dict[str, Any] = {
        'hosts': ['127.0.0.1'],
        'path_prefixes': ['/'],
        'exclusions': ['/admin/shutdown'],
        'ports': [server.port],
        'max_rps': 64,
        'max_requests': 100,
    }
    scope_data.update(scope_extra)
    directory = tmp_path / 'engagement'
    directory.mkdir(exist_ok=True)
    (directory / 'engagement.json').write_text(
        json.dumps(
            {
                'schema_version': 1,
                'target': {'name': 'fixture-app', 'base_url': server.base_url + '/'},
                'scope': scope_data,
                'authorization': {'attestation': 'local loopback fixture', 'operator': 'test'},
            }
        ),
        encoding='utf-8',
    )
    return directory


# ── listing ───────────────────────────────────────────────────────────────────


async def test_list_shows_saved_and_failed_searches_with_sources_and_citations(tmp_store: RunStore) -> None:
    run_id = await _new_run(tmp_store)
    first = await _add(tmp_store, run_id, 'alpha release notes')
    await _fail(tmp_store, run_id, 'beta routes', {'error': 'content-filter', 'filter_reason': 'safety'})
    second = await _add(tmp_store, run_id, 'gamma docs', truncated=True, sources=[])
    await _fail(tmp_store, run_id, 'delta', {'refused': 'cap'})
    await _fail(tmp_store, run_id, 'epsilon', {'sources': [REDIRECT], 'error': 'record-failed'})
    await tmp_store.record_tool_call(run_id, 'run_check', {'query': 'unrelated'}, {'error': 'nope'})
    _save_report(tmp_store, run_id, 'baseline', f'See {first}.')

    async with await RunReader.open(tmp_store.path) as reader:
        out = await ResearchControl.for_reader(reader, run_id).handle([])

    assert f'{run_id} · 2 saved, 3 failed (third-party content, not evidence)' in out
    lines = out.splitlines()
    alpha = next(i for i, line in enumerate(lines) if first in line)
    assert lines[alpha].startswith('  1  ') and lines[alpha].endswith('alpha release notes')
    assert lines[alpha + 1].strip() == '2 sources: example.org, docs.example.com · cited in baseline.md'
    gamma = next(i for i, line in enumerate(lines) if second in line)
    assert lines[gamma].startswith('  2  ')
    assert lines[gamma + 1].strip() == 'no sources · answer truncated'
    assert 'failed: content-filter' in out and 'refused: cap' in out and 'failed: record-failed' in out
    assert 'unrelated' not in out
    assert out.index('alpha') < out.index('beta') < out.index('gamma') < out.index('delta')
    assert 'answer to alpha' not in out  # the list never dumps answers
    assert 'could not be read' not in out


async def test_failure_listing_only_shows_recognized_codes(tmp_store: RunStore) -> None:
    run_id = await _new_run(tmp_store)
    await _fail(tmp_store, run_id, 'provider failure', {'error': 'HTTP 502: sample provider prose'})
    await _fail(tmp_store, run_id, 'unknown refusal', {'refused': 'sample refusal prose'})
    await _fail(tmp_store, run_id, 'http failure', {'error': 'HTTP 503', 'status_code': 503})
    await _fail(tmp_store, run_id, 'timed out', {'error': 'provider-timeout'})
    await _fail(tmp_store, run_id, 'rejected query', {'refused': 'length'})
    await _fail(tmp_store, run_id, 'no saved answer', {})

    out = await ResearchControl.for_db(tmp_store.path).handle([])

    assert 'provider failure\n            failed: reason unavailable' in out
    assert 'unknown refusal\n            refused: reason unavailable' in out
    assert 'http failure\n            failed: HTTP 503' in out
    assert 'failed: provider-timeout' in out
    assert 'refused: length' in out
    assert 'answer not saved' in out
    assert 'sample provider prose' not in out
    assert 'sample refusal prose' not in out


async def test_many_domains_are_deduplicated_and_capped(tmp_store: RunStore) -> None:
    run_id = await _new_run(tmp_store)
    sources = [{'title': None, 'url': f'https://s{i % 5}.example/{i}'} for i in range(10)]
    await _add(tmp_store, run_id, 'q', sources=[*sources, {'title': None, 'url': 'http://[bad'}])
    async with await RunReader.open(tmp_store.path) as reader:
        out = await ResearchControl.for_reader(reader, run_id).handle([])
    assert '11 sources: s0.example, s1.example, s2.example, +3 more' in out


# ── one entry, other runs ─────────────────────────────────────────────────────


async def test_entry_by_number_and_id_and_other_runs(tmp_store: RunStore) -> None:
    old, current, quiet = [await _new_run(tmp_store) for _ in range(3)]
    old_id = await _add(tmp_store, old, 'older query', answer='line one\n\n  indented two', truncated=True)
    await _add(tmp_store, current, 'first')
    second = await _add(tmp_store, current, 'second')
    _save_report(tmp_store, current, 'final', f'{second}')

    async with await RunReader.open(tmp_store.path) as reader:
        control = ResearchControl.for_reader(reader, current)
        by_number = await control.handle(['2'])
        assert by_number == await control.handle([second])
        assert 'Query:    second' in by_number and 'Cited in: final.md' in by_number
        assert '  | answer to second' in by_number
        assert '1. example.org' in by_number and REDIRECT in by_number
        assert '2. Release notes' in by_number and 'https://docs.example.com/notes' in by_number
        assert 'not the current run' not in by_number

        from_old = await control.handle([old_id])
        assert f'Run:      {old} (not the current run)' in from_old
        assert 'Answer (truncated when it was saved):' in from_old
        assert '  | line one\n  |\n  |   indented two' in from_old
        assert 'Cited in: no saved report' in from_old

        # Another run's rows are not numbered, because /research <n> reads the current run.
        listing = await control.handle([old])
        assert '  -  ' in listing and old_id in listing and '/research <wr_id>' in listing

        everything = await control.handle(['--all'])
        assert everything.index(old_id) < everything.index(second)
        assert quiet not in everything
        assert 'No web research in' in await control.handle([quiet])


@pytest.mark.parametrize('bad', ['0', '2', '9' * 5000, 'wr_ffffffffffffffff', 'wr_nope'])
async def test_unknown_entries_get_a_clear_message(tmp_store: RunStore, bad: str) -> None:
    run_id = await _new_run(tmp_store)
    await _add(tmp_store, run_id, 'only')
    async with await RunReader.open(tmp_store.path) as reader:
        out = await ResearchControl.for_reader(reader, run_id).handle([bad])
    assert out.startswith('No ') and len(out) < 200


async def test_usage_help_and_unknown_run(tmp_store: RunStore) -> None:
    run_id = await _new_run(tmp_store)
    async with await RunReader.open(tmp_store.path) as reader:
        control = ResearchControl.for_reader(reader, run_id)
        for args in (['nonsense'], ['--nope'], ['1', '2'], ['²']):
            assert (await control.handle(args)).startswith('Usage: /research')
        assert '/research --all' in await control.handle(['--help'])
        assert 'Could not read web research' in await control.handle(['run_' + '0' * 32])
        assert control.completions(['']) == ('--all', '--help', run_id)
        assert control.completions(['--all', '']) == ()


# ── untrusted content ─────────────────────────────────────────────────────────


async def test_untrusted_content_is_neutralized_and_stays_plain_text(tmp_store: RunStore) -> None:
    run_id = await _new_run(tmp_store)
    link = '[docs.example.com](https://evil.example/x)'
    await _add(
        tmp_store,
        run_id,
        'q\x1b]0;title\x07\u202e',
        answer=f'\x1b[2Jcleared\n{link}\nSources (0):\r\n\x9b31mred',
        sources=[{'title': 'a\x1b[31m\nb', 'url': 'https://x.example/\u202egpj'}],
    )
    async with await RunReader.open(tmp_store.path) as reader:
        control = ResearchControl.for_reader(reader, run_id)
        for out in (await control.handle([]), await control.handle(['1'])):
            assert not any(char in out for char in '\x1b\x07\x9b\r\u202e')
        assert f'  | {link}' in out  # the real destination stays visible
        assert '  | Sources (0):' in out  # stored text cannot pass for the command's own headings


async def test_unreadable_report_does_not_hide_research(tmp_store: RunStore) -> None:
    run_id = await _new_run(tmp_store)
    research_id = await _add(tmp_store, run_id, 'q')
    _save_report(tmp_store, run_id, 'good', research_id)
    (run_reports_dir(tmp_store.path, run_id) / 'broken.md').write_bytes(b'\xff\xfe')
    async with await RunReader.open(tmp_store.path) as reader:
        control = ResearchControl.for_reader(reader, run_id)
        listing = await control.handle([])
        assert 'cited in good.md' in listing and 'citations may be incomplete' in listing
        assert 'Cited in: good.md (some reports could not be read)' in await control.handle(['1'])


# ── modes ─────────────────────────────────────────────────────────────────────


async def test_live_session_reads_new_research_scrubs_credentials_and_writes_nothing(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(_engagement(tmp_path, target_app), tmp_store, authorized=True, checks=()) as session:
        token = current_research.set(ResearchControl.for_session(session))
        try:
            plugin = ResearchPlugin.from_host(_FakeHost())  # ty: ignore[invalid-argument-type]
            assert plugin.get_capabilities() == ()
            (command,) = plugin.get_commands()
            registry = Commands()
            registry.register(command)
            for text in ('/research', '/research 1', '/research --all'):
                assert registry.runs_during_turn(text)

            assert 'No web research in' in await registry.execute_async('/research')
            secret = 'Hunter2-long-secret-value'
            research_id = await _add(
                tmp_store,
                session.run_id,
                f'{"x" * 80} {secret}',
                answer=f'the value is {secret}',
                sources=[{'url': f'https://{secret}.example/info', 'title': None}],
            )
            _save_report(tmp_store, session.run_id, f'notes-{secret}', research_id)
            session.client.credentials.set('PARTEX_CRED_TEST', secret)
            calls = await tmp_store.tool_calls(session.run_id)
            sent = len(target_app.requests)
            for text in ('/research', '/research 1', '/research --all'):
                out = await registry.execute_async(text)
                assert 'x' * 80 in out
                assert 'hunter2' not in out.lower()  # Includes truncated and lowercased forms.
                assert 'notes-<redacted>.md' in out
                assert '1 source: <redacted>' in out or '  1. <redacted>' in out
            assert await tmp_store.tool_calls(session.run_id) == calls
            assert len(target_app.requests) == sent
        finally:
            current_research.reset(token)


async def test_standalone_reads_latest_run_and_handles_empty_or_missing_db(
    tmp_store: RunStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def invoke(plugin: ResearchPlugin) -> str:
        result = plugin.get_commands()[0].handler([])
        return str(await result) if inspect.isawaitable(result) else str(result)

    def plugin_for(path: Path) -> ResearchPlugin:
        return ResearchPlugin(_FakeHost(), ResearchPluginSettings(db=str(path)))  # ty: ignore[invalid-argument-type]

    empty = tmp_path / 'empty.db'
    await (await RunStore.open(empty)).aclose()
    assert await invoke(plugin_for(empty)) == 'No runs recorded yet.'
    assert 'Could not read' in await invoke(plugin_for(tmp_path / 'missing.db'))

    run_id = await _new_run(tmp_store)
    research_id = await _add(tmp_store, run_id, 'standalone')
    await tmp_store.aclose()
    assert current_research.get() is None
    monkeypatch.setenv('PARTEX_DB', str(tmp_store.path))
    assert research_id in await invoke(ResearchPlugin.from_host(_FakeHost()))  # ty: ignore[invalid-argument-type]


def test_plugin_constants_match_class() -> None:
    assert RESEARCH_PLUGIN_ID == 'partex_research'
    assert RESEARCH_PLUGIN_FACTORY == f'{ResearchPlugin.__module__}:{ResearchPlugin.__name__}'
