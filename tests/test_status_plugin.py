"""Tests for deterministic ``/status`` and ``/journey`` rollup and ``StatusPlugin`` (#423)."""

import hashlib
import inspect
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    ToolCallPart,
    ToolReturnPart,
)

from partex.agent_adapter.scope_plugin import ScopeControl
from partex.agent_adapter.status_plugin import (
    STATUS_PLUGIN_FACTORY,
    STATUS_PLUGIN_ID,
    StatusControl,
    StatusPlugin,
    StatusPluginSettings,
    current_status,
    extract_loaded_skills,
)
from partex.display import is_js_artifact
from partex.engine import live_session
from partex.ids import evidence_id, finding_id
from partex.models import (
    ArtifactAsset,
    ArtifactEvidence,
    ConfigEvidence,
    ConfigExcerpt,
    CoverageEntry,
    Evidence,
    Finding,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
    Scope,
)
from partex.registry import Registry, Skill
from partex.status import (
    RunStatusInput,
    build_status_rollup,
    gather_run_status,
    latest_usable_run_id,
    render_journey,
    render_status,
)
from partex.storage import ReportRecord, RunReader, RunRecord, RunStore, ToolCallRecord, WebResearchRecord


class _FakePassiveCheck:
    def __init__(self, check_id: str, *, applicable: bool = True) -> None:
        self.check_id = check_id
        self._applicable = applicable

    def applies_to(self, evidence: Any) -> bool:
        return self._applicable and bool(evidence)

    def review(self, evidence: Any) -> list[Any]:
        return []


class _FakeActiveCheck:
    def __init__(self, check_id: str, *, applicable: bool = True) -> None:
        self.check_id = check_id
        self._applicable = applicable

    def applies_to(self, evidence: Any) -> bool:
        return self._applicable and bool(evidence)

    async def probe(self, evidence: Any, client: Any) -> list[Any]:
        return []


def _http_ev(
    url: str,
    *,
    method: str = 'GET',
    status: int = 200,
    headers: list[tuple[str, str]] | None = None,
    body: str | None = 'ok',
    secret_fields: list[str] | None = None,
) -> HttpEvidence:
    ev = HttpEvidence(
        id='',
        source='capture:test',
        http=HttpExchange(
            request=HttpRequest(method=method, url=url, headers=[]),
            response=HttpResponse(status_code=status, headers=headers or [], body=body),
        ),
        secret_fields=secret_fields or [],
    )
    return ev.model_copy(update={'id': evidence_id(ev)})


def _artifact_ev(url: str, *, content_type: str = 'application/javascript') -> ArtifactEvidence:
    payload = b'console.log(1);'
    ev = ArtifactEvidence(
        id='',
        source='capture:test',
        artifact=ArtifactAsset(
            url=url,
            status_code=200,
            headers=[('Content-Type', content_type)],
            content_type=content_type,
            sha256=hashlib.sha256(payload).hexdigest(),
            size_bytes=len(payload),
        ),
    )
    return ev.model_copy(update={'id': evidence_id(ev)})


def _config_ev(path: str, *, fmt: str = 'openapi') -> ConfigEvidence:
    ev = ConfigEvidence(
        id='',
        source='capture:test',
        config=ConfigExcerpt(path=path, format=fmt, content='{"openapi":"3.0.0"}'),
    )
    return ev.model_copy(update={'id': evidence_id(ev)})


def _finding(
    evidence: Evidence,
    *,
    check_id: str = 'version-disclosure',
    severity: Any = 'low',
    subject: str = 'header:server',
    title: str = 'Version banner disclosed',
    status: Any = 'reported',
) -> Finding:
    return Finding(
        id=finding_id(check_id, subject, title, [evidence.id]),
        check_id=check_id,
        check_version='0.1',
        severity=severity,
        subject=subject,
        title=title,
        description='detail',
        evidence_ids=[evidence.id],
        remediation='fix',
        status=status,
    )


def _run_record(
    run_id: str = 'run_11111111111111111111111111111111',
    *,
    scope: Scope | None = None,
    state: Any = 'checks_complete',
    selected_checks: tuple[str, ...] = ('version-disclosure', 'js-analysis'),
    spent: int = 12,
    writes_spent: int = 0,
    ended_at: str | None = '2026-11-22T00:05:02+00:00',
) -> RunRecord:
    return RunRecord(
        id=run_id,
        created_at='2026-11-22T00:00:00+00:00',
        ended_at=ended_at,
        state=state,
        input_kind='engagement',
        input_ref='engagement.json',
        input_sha256='0' * 64,
        engine_version='0.1.0',
        selected_checks=selected_checks,
        authorized=True,
        model='test',
        requests_spent=spent,
        write_requests_spent=writes_spent,
        scope_snapshot=scope,
        error=None,
        findings_count=0,
    )


def _synthetic_registry(tmp_path: Path) -> Registry:
    checks: dict[str, Any] = {
        'version-disclosure': _FakeActiveCheck('version-disclosure'),
        'js-analysis': _FakePassiveCheck('js-analysis'),
        'privacy-signals': _FakePassiveCheck('privacy-signals'),
        'header-security': _FakePassiveCheck('header-security'),
        'server-error': _FakePassiveCheck('server-error'),
        'openapi-spec-review': _FakePassiveCheck('openapi-spec-review', applicable=False),
        'authz-boundary': _FakeActiveCheck('authz-boundary'),
    }
    skills_list = [
        Skill(name='version-disclosure', directory=tmp_path, modes=('active',), checks=('version-disclosure',)),
        Skill(name='js-analysis', directory=tmp_path, modes=('passive',), checks=('js-analysis',)),
        Skill(name='privacy-review', directory=tmp_path, modes=('passive',), checks=('privacy-signals',)),
        Skill(name='header-review', directory=tmp_path, modes=('passive',), checks=('header-security',)),
        Skill(name='server-error', directory=tmp_path, modes=('passive',), checks=('server-error',)),
        Skill(name='openapi-spec-review', directory=tmp_path, modes=('passive',), checks=('openapi-spec-review',)),
        Skill(
            name='authorization-testing', directory=tmp_path, modes=('active', 'passive'), checks=('authz-boundary',)
        ),
        Skill(name='login-flow-discovery', directory=tmp_path, modes=('active', 'passive'), checks=()),
        Skill(name='api-inventory', directory=tmp_path, modes=('passive',), checks=()),
    ]
    return Registry(checks=checks, skills={s.name: s for s in skills_list}, diagnostics=())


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


async def _invoke(command: Any, args: list[str]) -> str:
    result = command.handler(args)
    if inspect.isawaitable(result):
        return str(await result)
    return str(result)


@dataclass
class _FakeConversation:
    messages: list[ModelMessage]


@dataclass
class _FakeHost:
    console: Any = None
    conversation: _FakeConversation | None = None

    def settings(self, model: type[BaseModel], **kwargs: Any) -> BaseModel:
        return model()


# ── pure boundary, rollup, & rendering ────────────────────────────────────────


def test_status_module_does_not_import_pax() -> None:
    """``partex.status`` stays outside ``agent_adapter`` and never imports ``pydantic_ai_pax``."""
    import ast

    import partex.status as status_mod

    tree = ast.parse(inspect.getsource(status_mod))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert not any('pydantic_ai_pax' in name or 'agent_adapter' in name for name in imported)
    assert 'partex.status' in sys.modules


def test_status_and_journey_rollup_diffs_checks_skills_and_collapses_bursts(tmp_path: Path) -> None:
    registry = _synthetic_registry(tmp_path)
    scope = Scope(
        hosts=['app.example.test'],
        ports=[443],
        allowed_methods=['GET', 'HEAD', 'OPTIONS', 'POST'],
        max_write_requests=10,
        max_requests=0,
    )
    ev_root = _http_ev('https://app.example.test/?secret_token=MUST_NOT_LEAK#frag')
    ev_js_main = _artifact_ev('https://app.example.test/static/main.js?token=TOP_SECRET')
    ev_js_chunk = _artifact_ev('https://app.example.test/static/chunk.js')
    ev_spec = _config_ev('https://app.example.test/openapi.json')

    f_banner = _finding(ev_root, check_id='version-disclosure', severity='low', title='Banner\x1b[31m disclosed')
    f_js = _finding(ev_js_main, check_id='js-analysis', severity='info', subject='js:endpoints', title='API routes')
    f_priv = _finding(ev_root, check_id='privacy-signals', severity='info', subject='tracker:demo', title='Tracker')

    tool_calls = [
        ToolCallRecord(
            'c0', 'credential_names', {'credentials': {}, 'roles': {}}, {'loaded': False}, '2026-11-22T00:00:01+00:00'
        ),
        ToolCallRecord(
            'c1',
            'download_asset',
            {'method': 'GET', 'url': 'https://app.example.test/static/main.js?secret=LEAK1'},
            {'evidence_id': ev_js_main.id, 'status': 200, 'size_bytes': 330_000},
            '2026-11-22T00:00:45+00:00',
        ),
        ToolCallRecord(
            'c2',
            'download_asset',
            {'method': 'GET', 'url': 'https://app.example.test/static/chunk.js'},
            {'evidence_id': ev_js_chunk.id, 'status': 200, 'size_bytes': 4_200},
            '2026-11-22T00:00:47+00:00',
        ),
        ToolCallRecord(
            'c3',
            'discovery_refresh',
            {},
            {'checks': ['js-analysis'], 'failed': [], 'new_findings': 0},
            '2026-11-22T00:00:48+00:00',
        ),
        ToolCallRecord(
            'c4',
            'run_check',
            {'check_id': 'js-analysis', 'refresh': True},
            {'finding_ids': [f_js.id]},
            '2026-11-22T00:00:52+00:00',
        ),
        ToolCallRecord(
            'c5',
            'http_request_batch',
            {
                'count': 3,
                'requests': [
                    {'method': 'GET', 'url': 'https://app.example.test/api/v1/status?api_key=LEAK2'},
                    {'method': 'GET', 'url': 'https://app.example.test/api/v1/config'},
                    {'method': 'GET', 'url': 'https://app.example.test/api/v1/missing'},
                ],
            },
            {
                'total': 3,
                'sent': 3,
                'refused': 0,
                'errored': 0,
                'items': [
                    {'path': '/api/v1/status', 'status': 200, 'evidence_id': 'ev_1'},
                    {'path': '/api/v1/config', 'status': 401, 'evidence_id': 'ev_2'},
                    {'path': '/api/v1/missing', 'status': 404, 'evidence_id': 'ev_3'},
                ],
            },
            '2026-11-22T00:01:30+00:00',
        ),
        ToolCallRecord('c6', 'load_skill', {'skill': 'api-inventory'}, {'loaded': True}, '2026-11-22T00:02:00+00:00'),
        ToolCallRecord('c7', 'load_skill', {'skill': 'privacy-review'}, {'loaded': True}, '2026-11-22T00:02:05+00:00'),
        ToolCallRecord(
            'c8',
            'run_check',
            {'check_id': 'privacy-signals'},
            {'finding_ids': [f_priv.id]},
            '2026-11-22T00:02:10+00:00',
        ),
        ToolCallRecord(
            'c9',
            'write_approval',
            {
                'method': 'POST',
                'url': 'https://app.example.test/api/v1/items?tok=LEAK3',
                'credentials': ['PARTEX_CRED_PASSWORD (body)'],
            },
            {'decision': 'denied', 'source': 'operator', 'reason': 'stay read-only'},
            '2026-11-22T00:03:00+00:00',
        ),
        ToolCallRecord(
            'c10',
            'scope_amend',
            {'action': 'request-budget', 'max_requests': 250, 'confirmed_by': 'op'},
            {'max_requests_before': 0, 'max_requests_after': 250},
            '2026-11-22T00:03:30+00:00',
        ),
        ToolCallRecord(
            'c11',
            'web_search',
            {'query': 'framework default error\x07 behavior'},
            {
                'research_id': 'wr_123456',
                'sources': [
                    'https://docs.example.com/a?api_key=LEAK4#section',
                    'https://docs.example.com/b?[spoof](https://evil.test)\x1b[31m',
                ],
                'truncated': False,
            },
            '2026-11-22T00:04:00+00:00',
        ),
        ToolCallRecord(
            'c12',
            'save_report',
            {'name': 'assessment-summary', 'size_bytes': 4096},
            {'refused': 'unknown_ids'},
            '2026-11-22T00:04:40+00:00',
        ),
        ToolCallRecord(
            'c13',
            'save_report',
            {'name': 'assessment-summary', 'size_bytes': 4090},
            {'path': '/tmp/assessment-summary.md', 'size_bytes': 4200, 'redactions': 0},
            '2026-11-22T00:04:55+00:00',
        ),
    ]
    coverage = [
        CoverageEntry(
            surface='https://app.example.test',
            risk_area='js-analysis',
            outcome='reported',
            source='check_observed',
            evidence_ids=[ev_js_main.id],
            reason='2 JS assets analyzed',
        ),
        CoverageEntry(
            surface='GET /api/v1/admin',
            risk_area='authz-boundary',
            outcome='needs_follow_up',
            source='check_observed',
            evidence_ids=[ev_root.id],
            reason='requires authenticated role\x1b[2J',
        ),
    ]
    reports = [
        ReportRecord(
            'run_11111111111111111111111111111111', 'assessment-summary', 4200, '2026-11-22T00:04:55Z', 'a' * 64
        )
    ]
    research = [
        WebResearchRecord(
            id='wr_123456',
            call_id='c11',
            query='framework default error behavior',
            provider='google',
            model='gemini',
            auth_mode='api_key',
            answer='ok',
            sources=({'url': 'https://docs.example.com', 'title': 'Docs'},),
            truncated=False,
            created_at='2026-11-22T00:04:00+00:00',
        )
    ]

    rollup = build_status_rollup(
        RunStatusInput(
            run=_run_record(scope=scope, selected_checks=('version-disclosure', 'js-analysis', 'openapi-spec-review')),
            evidence=[ev_root, ev_js_main, ev_js_chunk, ev_spec],
            findings=[f_banner, f_js, f_priv],
            coverage=coverage,
            tool_calls=tool_calls,
            web_research=research,
            reports=reports,
            registry=registry,
        )
    )

    status_text = render_status(rollup)
    journey_text = render_journey(rollup)
    journey_all = render_journey(rollup, show_all=True)

    # Query secrets and raw terminal escape sequences never appear in either output.
    for secret in ('MUST_NOT_LEAK', 'TOP_SECRET', 'LEAK1', 'LEAK2', 'LEAK3', 'LEAK4'):
        assert secret not in status_text
        assert secret not in journey_text
        assert secret not in journey_all
    assert '\x1b' not in status_text and '\x07' not in journey_text

    # /status diffs ran vs unrun checks, loaded vs unloaded skills, coverage, and actionable next items in Markdown.
    assert '### Status · `run_11111111111111111111111111111111`' in status_text
    assert '`https://app.example.test`' in status_text
    assert '11-22 00:00:00 UTC · 5m 02s' in status_text
    assert (
        '- **Budget:** `12 / unlimited` requests · `0 / 10` writes · '
        '**Creds:** `PARTEX_CRED_PASSWORD` · **Reports:** `1` (`assessment-summary.md`)' in status_text
    )
    assert '- **Captured:** `1` HTTP, `2` artifact(s) (`2` JS), `1` OpenAPI · `1` web search' in status_text
    assert '- **Findings:** **3 total** (1 low, 2 info · 0 verified)' in status_text
    assert '#### Checks (3/7 ran)' in status_text
    assert '`js-analysis` (x2 -> 1 finding, initial unknown)' in status_text
    assert '`privacy-signals` (x1 -> 1 finding)' in status_text
    assert '`version-disclosure` (x1 -> 1 finding)' in status_text
    assert '`header-security`' in status_text and '`server-error`' in status_text
    assert '`openapi-spec-review` (not applicable yet)' in status_text
    assert '#### Skills (2/9 loaded)' in status_text
    assert '- **Loaded:** `api-inventory`, `privacy-review`' in status_text
    assert '/status --all' in status_text
    assert '/status --all' not in render_status(rollup, show_all=True)
    assert (
        '- Passive checks ready on captured evidence: '
        '`header-security` (`header-review`), `server-error` (`server-error`)' in status_text
    )
    assert '- Active checks not yet run: `authz-boundary` (`authorization-testing`)' in status_text
    assert '- Coverage follow-ups (1): `authz-boundary`' in status_text

    # /journey leads with short-date UTC timestamps + offsets (no step numbers) and expands findings, batches, and downloads.
    assert '### Journey · `run_11111111111111111111111111111111`' in journey_text
    assert '  1. ' not in journey_text
    assert '- **11-22 00:00:00** (`+0:00`) — **Initial pass**' in journey_text
    assert '  - Startup capture: `GET /` → `200`' in journey_text
    assert '- **11-22 00:00:45** (`+0:45`) — **Asset download:** `GET /static/main.js` → `200`' in journey_text
    assert '`application/javascript`, 322.3 KB' in journey_text
    assert '- **11-22 00:00:47** (`+0:47`) — **Asset download:** `GET /static/chunk.js` → `200`' in journey_text
    assert '- **11-22 00:00:52** (`+0:52`) — **Check:** `js-analysis` → **1 finding** *(refresh)*' in journey_text
    assert f'  - `[info]` API routes — js:endpoints (`{f_js.id}`, `{ev_js_main.id}`)' in journey_text
    assert '- **11-22 00:01:30** (`+1:30`) — **HTTP batch:** **3** requests → `200`, `401`, `404`' in journey_text
    assert '  - `GET /api/v1/status` → `200` (`ev_1`)' in journey_text
    assert '  - `GET /api/v1/config` → `401` (`ev_2`)' in journey_text
    assert '  - `GET /api/v1/missing` → `404` (`ev_3`)' in journey_text
    assert '- **11-22 00:02:00** (`+2:00`) — **Skill loaded:** `api-inventory` *(passive)*' in journey_text
    assert (
        '- **11-22 00:02:05** (`+2:05`) — **Skill loaded:** `privacy-review` *(passive → `privacy-signals`)*'
        in journey_text
    )
    assert (
        '- **11-22 00:03:00** (`+3:00`) — **Write approval:** `denied` by `operator` for `POST /api/v1/items` '
        '[`PARTEX_CRED_PASSWORD (body)`]' in journey_text
    )
    assert '  - Reason: stay read-only' in journey_text
    assert '**Scope amended:** request budget → `max_requests` `250` (was `unlimited`)' in journey_text
    assert r'**Web search:** "framework default error\\x07 behavior" → **2** source(s) (`wr_123456`)' in journey_text
    assert 'docs.example.com' not in journey_text
    assert 'refused (`unknown_ids`)' in journey_text and '**Report saved:** `assessment-summary.md`' in journey_text
    assert '**Auto-discovery:**' not in journey_text
    assert '1 zero-change auto-discovery pass(es) hidden' in journey_text
    assert '**Auto-discovery:**' in journey_all


def test_extract_loaded_skills_ignores_failed_calls_and_handles_json_strings() -> None:
    messages: list[ModelMessage] = [
        ModelResponse(
            parts=[
                ToolCallPart('load_capability', {'id': 'privacy-review'}, tool_call_id='ok_1'),
                ToolCallPart('load_capability', '{"id": "typo-skill"}', tool_call_id='fail_1'),
                ToolCallPart('load_capability', '{"id": "header-review"}', tool_call_id='ok_2'),
                ToolCallPart('load_capability', '{malformed json', tool_call_id='bad_json'),
            ]
        ),
        ModelRequest(
            parts=[
                ToolReturnPart('load_capability', {'message': 'loaded'}, tool_call_id='ok_1'),
                ToolReturnPart(
                    'load_capability',
                    'unknown capability',
                    tool_call_id='fail_1',
                    outcome='retried',
                ),
                ToolReturnPart('load_capability', {'message': 'loaded'}, tool_call_id='ok_2'),
            ]
        ),
    ]
    assert extract_loaded_skills(messages) == ('privacy-review', 'header-review')


def test_extract_loaded_skills_rejects_failed_only_and_interrupted_histories() -> None:
    # Failed-only history with no ToolReturnPart (e.g. RetryPromptPart-style retry without ToolReturnPart).
    failed_without_tool_return: list[ModelMessage] = [
        ModelResponse(parts=[ToolCallPart('load_capability', {'id': 'unknown-skill'}, tool_call_id='bad_1')]),
        ModelRequest.user_text_prompt('retry prompt without ToolReturnPart'),
    ]
    assert extract_loaded_skills(failed_without_tool_return) == ()

    # Failed-only history with non-success ToolReturnPart outcomes.
    failed_outcomes_only: list[ModelMessage] = [
        ModelResponse(
            parts=[
                ToolCallPart('load_capability', {'id': 'bad-a'}, tool_call_id='ret_1'),
                ToolCallPart('load_capability', {'id': 'bad-b'}, tool_call_id='err_1'),
            ]
        ),
        ModelRequest(
            parts=[
                ToolReturnPart('load_capability', 'unknown', tool_call_id='ret_1', outcome='retried'),
                ToolReturnPart('load_capability', 'failed', tool_call_id='err_1', outcome='failed'),
            ]
        ),
    ]
    assert extract_loaded_skills(failed_outcomes_only) == ()

    # Interrupted / cancelled turn: ToolCallPart emitted, no return recorded yet (or missing tool_call_id).
    interrupted: list[ModelMessage] = [
        ModelResponse(
            parts=[
                ToolCallPart('load_capability', {'id': 'privacy-review'}, tool_call_id='pending_1'),
                ToolCallPart('load_capability', {'id': 'header-review'}, tool_call_id=''),
            ]
        )
    ]
    assert extract_loaded_skills(interrupted) == ()


def test_malformed_saved_urls_render_placeholder_without_crashing(tmp_path: Path) -> None:
    registry = _synthetic_registry(tmp_path)
    ev_valid = _http_ev('https://app.example.test/')
    tool_calls = [
        ToolCallRecord(
            'm1',
            'http_request',
            {'method': 'GET', 'url': 'http://[unclosed-ipv6/login?secret=URL_SECRET_1'},
            {'refused': 'scope', 'reason': 'malformed URL'},
            '2026-11-22T00:00:10+00:00',
        ),
        ToolCallRecord(
            'm2',
            'download_asset',
            {'method': 'GET', 'url': 'http://app.example.test:99999/app.js?token=URL_SECRET_2'},
            {'refused': 'scope'},
            '2026-11-22T00:00:20+00:00',
        ),
        ToolCallRecord(
            'm3',
            'http_request_batch',
            {
                'count': 2,
                'requests': [
                    {'method': 'GET', 'url': 'https:///missing-host/path?key=URL_SECRET_3'},
                    {'method': 'GET', 'url': 'https://app.example.test/ok'},
                ],
            },
            {
                'total': 2,
                'sent': 1,
                'refused': 1,
                'errored': 0,
                'items': [
                    {'path': 'https:///missing-host/path', 'refused': 'scope'},
                    {'path': '/ok', 'status': 200, 'evidence_id': 'ev_ok'},
                ],
            },
            '2026-11-22T00:00:30+00:00',
        ),
        ToolCallRecord(
            'm4',
            'write_approval',
            {'method': 'POST', 'url': 'http://[bad-v6/submit?pw=URL_SECRET_4'},
            {'decision': 'deny', 'source': 'operator'},
            '2026-11-22T00:00:40+00:00',
        ),
    ]
    rollup = build_status_rollup(
        RunStatusInput(
            run=_run_record(selected_checks=('version-disclosure',)),
            evidence=[ev_valid],
            findings=[_finding(ev_valid)],
            coverage=[],
            tool_calls=tool_calls,
            registry=registry,
        )
    )
    status_out = render_status(rollup)
    journey_out = render_journey(rollup)
    assert '<invalid-url>' in journey_out
    assert '/ok' in journey_out
    assert 'https://app.example.test' in status_out
    for secret in ('URL_SECRET_1', 'URL_SECRET_2', 'URL_SECRET_3', 'URL_SECRET_4'):
        assert secret not in status_out
        assert secret not in journey_out


def test_saved_run_does_not_credit_later_check_to_initial_pass_and_marks_unknown(tmp_path: Path) -> None:
    # Registry where openapi-spec-review is applicable once ConfigEvidence(format='openapi') is present.
    base = _synthetic_registry(tmp_path)
    checks = dict(base.checks)
    checks['openapi-spec-review'] = _FakePassiveCheck('openapi-spec-review', applicable=True)
    registry = Registry(checks=checks, skills=base.skills, diagnostics=())

    ev_root = _http_ev('https://app.example.test/')
    ev_spec = _config_ev('https://app.example.test/openapi.json')
    f_banner = _finding(ev_root, check_id='version-disclosure', title='Banner')
    f_spec = _finding(ev_spec, check_id='openapi-spec-review', subject='spec:auth', title='Missing security')

    # Saved interactive run: openapi-spec-review and header-security were in selected_checks, an OpenAPI spec was
    # fetched mid-session, and openapi-spec-review was run manually once afterwards.
    saved_interactive = build_status_rollup(
        RunStatusInput(
            run=_run_record(selected_checks=('version-disclosure', 'openapi-spec-review', 'header-security')),
            evidence=[ev_root, ev_spec],
            findings=[f_banner, f_spec],
            coverage=[],
            tool_calls=[
                ToolCallRecord(
                    't1',
                    'http_request',
                    {'method': 'GET', 'url': 'https://app.example.test/openapi.json'},
                    {'status': 200, 'evidence_id': 'ev_spec_http'},
                    '2026-11-22T00:01:00+00:00',
                ),
                ToolCallRecord(
                    't2',
                    'run_check',
                    {'check_id': 'openapi-spec-review'},
                    {'finding_ids': [f_spec.id]},
                    '2026-11-22T00:01:05+00:00',
                ),
            ],
            registry=registry,
        )
    )
    by_id = {c.check_id: c for c in saved_interactive.checks}
    # version-disclosure ran only at startup (finding recorded, no manual/auto runs).
    assert by_id['version-disclosure'].initial_runs == 1
    assert by_id['version-disclosure'].initial_unknown is False
    # openapi-spec-review ran manually once; startup pass is not double-credited and is marked unknown.
    assert by_id['openapi-spec-review'].initial_runs == 0
    assert by_id['openapi-spec-review'].manual_runs == 1
    assert by_id['openapi-spec-review'].total_runs == 1
    assert by_id['openapi-spec-review'].initial_unknown is True
    # header-security has no recorded findings/coverage and later traffic arrived -> startup state unknown, not ran.
    assert by_id['header-security'].initial_runs == 0
    assert by_id['header-security'].ran is False
    assert by_id['header-security'].initial_unknown is True

    status_out = render_status(saved_interactive)
    journey_out = render_journey(saved_interactive)
    assert '`openapi-spec-review` (x1 -> 1 finding, initial unknown)' in status_out
    assert '`header-security` (initial unknown)' in status_out
    assert 'Checks ran: `version-disclosure`' in journey_out
    assert 'Initial state unknown: `openapi-spec-review`, `header-security`' in journey_out

    # Contrast with a non-interactive batch run (no interactive tool_calls): startup applicability is exact.
    batch_rollup = build_status_rollup(
        RunStatusInput(
            run=_run_record(selected_checks=('version-disclosure', 'header-security')),
            evidence=[ev_root],
            findings=[f_banner],
            coverage=[],
            tool_calls=[],
            registry=registry,
        )
    )
    batch_by_id = {c.check_id: c for c in batch_rollup.checks}
    assert batch_by_id['header-security'].initial_runs == 1
    assert batch_by_id['header-security'].initial_unknown is False


def test_long_paths_preserve_basenames_and_markdown_escapes_untrusted_text(tmp_path: Path) -> None:
    registry = _synthetic_registry(tmp_path)
    ev_root = _http_ev('https://app.example.test/')
    f_spoof = _finding(
        ev_root,
        check_id='header-security',
        severity='medium',
        subject='hdr:[spoof](https://evil.test)',
        title='Missing `CSP` [click](https://evil.test) *bold*',
    )
    uuid_asset = '/_ds/industry-88917e46-c2c3-4e87-99bc-bbfeec0e05b9/_ds_bundle.js'
    deep_asset = '/_ds/' + ('segment/' * 16) + 'styles.css'
    tool_calls = [
        ToolCallRecord(
            'p1',
            'download_asset',
            {'method': 'GET', 'url': f'https://app.example.test{uuid_asset}'},
            {'evidence_id': 'ev_uuid', 'status': 200, 'size_bytes': 300},
            '2026-11-22T00:00:10+00:00',
        ),
        ToolCallRecord(
            'p2',
            'download_asset',
            {'method': 'GET', 'url': f'https://app.example.test{deep_asset}'},
            {'evidence_id': 'ev_deep', 'status': 200, 'size_bytes': 12_158},
            '2026-11-22T00:00:12+00:00',
        ),
        ToolCallRecord(
            'p3',
            'run_check',
            {'check_id': 'header-security'},
            {'finding_ids': [f_spoof.id]},
            '2026-11-22T00:00:15+00:00',
        ),
    ]
    rollup = build_status_rollup(
        RunStatusInput(
            run=_run_record(selected_checks=()),
            evidence=[ev_root],
            findings=[f_spoof],
            coverage=[],
            tool_calls=tool_calls,
            registry=registry,
        )
    )
    journey_out = render_journey(rollup)
    # 64-char UUID asset path is kept intact; >130-char path middle-elides while keeping trailing filename.
    assert f'`GET {uuid_asset}`' in journey_out
    assert '…/styles.css`' in journey_out
    # Untrusted finding title/subject Markdown tokens are escaped so links/emphasis cannot be injected.
    assert r'\[click\](https://evil.test)' in journey_out
    assert r'\[spoof\](https://evil.test)' in journey_out
    assert r'\`CSP\`' in journey_out


def test_review_regressions_seed_surface_web_search_rich_cred_tag_and_initial_findings(tmp_path: Path) -> None:
    from io import StringIO

    from rich.console import Console
    from rich.markdown import Markdown

    registry = _synthetic_registry(tmp_path)
    startup_evs = [_http_ev(f'https://app.example.test/page-{idx}?tok=STARTUP_SECRET_{idx}') for idx in range(10)]
    ev_js_init = _artifact_ev('https://app.example.test/static/boot.js')
    ev_js_later = _artifact_ev('https://app.example.test/static/admin.js')

    f_js_init = _finding(
        ev_js_init, check_id='js-analysis', severity='low', subject='js:boot', title='Initial bundle sink'
    )
    f_ver_init = _finding(
        startup_evs[0], check_id='version-disclosure', severity='low', subject='header:server', title='Initial banner'
    )
    f_ver_later = _finding(
        ev_js_later, check_id='version-disclosure', severity='medium', subject='header:x-powered-by', title='New banner'
    )

    tool_calls = [
        ToolCallRecord(
            'r1',
            'seed_surface',
            {'candidates': 3},
            {
                'paths': [
                    'GET https://app.example.test/api/items?token=SEED_SECRET_1#frag',
                    'OPTIONS https://cdn.example.test/ping?api_key=SEED_SECRET_2',
                    'GET http://[unclosed-ipv6/login?pw=SEED_SECRET_3',
                ]
            },
            '2026-11-22T00:00:10+00:00',
        ),
        ToolCallRecord(
            'r2',
            'download_asset',
            {'method': 'GET', 'url': 'https://app.example.test/static/admin.js'},
            {'evidence_id': ev_js_later.id, 'status': 200, 'size_bytes': 512},
            '2026-11-22T00:00:20+00:00',
        ),
        ToolCallRecord(
            'r3',
            'discovery_refresh',
            {},
            {'checks': ['js-analysis'], 'failed': [], 'new_findings': 0},
            '2026-11-22T00:00:21+00:00',
        ),
        ToolCallRecord(
            'r4',
            'run_check',
            {'check_id': 'version-disclosure', 'refresh': True},
            {'finding_ids': [f_ver_later.id]},
            '2026-11-22T00:00:25+00:00',
        ),
        ToolCallRecord(
            'r5',
            'http_request_batch',
            {'count': 55},
            {'refused': 'cap'},
            '2026-11-22T00:00:30+00:00',
        ),
        ToolCallRecord(
            'r6',
            'web_search',
            {'query': 'bool source payload'},
            {'research_id': 'wr_bool', 'sources': True},
            '2026-11-22T00:00:35+00:00',
        ),
    ]

    rollup = build_status_rollup(
        RunStatusInput(
            run=_run_record(selected_checks=('version-disclosure', 'js-analysis')),
            evidence=[*startup_evs, ev_js_init, ev_js_later],
            findings=[f_js_init, f_ver_init, f_ver_later],
            coverage=[],
            tool_calls=tool_calls,
            registry=registry,
            is_live=True,
            live_base_url='https://app.example.test',
            live_initial_checks_ran=('version-disclosure', 'js-analysis'),
            live_initial_checks_skipped=('openapi-spec-review',),
        )
    )

    status_md = render_status(rollup)
    journey_md = render_journey(rollup)
    journey_all_md = render_journey(rollup, show_all=True)

    # 1. seed_surface strips query strings, fragments, and malformed URLs without leaking secrets.
    for secret in ('SEED_SECRET_1', 'SEED_SECRET_2', 'SEED_SECRET_3', '#frag', 'STARTUP_SECRET_'):
        assert secret not in journey_md
        assert secret not in journey_all_md
    assert '  - Candidate: `GET /api/items`' in journey_md
    assert '  - Candidate: `OPTIONS https://cdn.example.test/ping`' in journey_md
    assert '  - Candidate: `GET <invalid-url>`' in journey_md

    # 2. web_search rejects bool as int and safely reports 0 sources.
    assert '**Web search:** "bool source payload" → **0** source(s) (`wr_bool`)' in journey_md

    # 3. Rich Markdown preserves PARTEX_CRED_<NAME> and code-spanned next-step commands.
    buf = StringIO()
    Console(file=buf, force_terminal=False, width=120).print(Markdown(status_md))
    rendered_status = buf.getvalue()
    assert '/cred set PARTEX_CRED_<NAME>' in rendered_status
    assert 'login-flow-discovery' in rendered_status
    assert '/report' in rendered_status and 'save_report' in rendered_status

    # 4. Initial-pass findings survive discovery_refresh on the same check (js-analysis) and partial run_check IDs.
    assert f_js_init.id in journey_md
    assert f_ver_init.id in journey_md
    assert f_ver_later.id in journey_md
    assert journey_md.count(f_js_init.id) == 1
    assert journey_md.count(f_ver_init.id) == 1
    assert journey_md.count(f_ver_later.id) == 1

    # Nit 1: >8 startup captures keep "+2 more" (and captures 9-10 under --all) directly below capture #8,
    # before "Checks ran:" and initial findings.
    idx_cap8 = journey_md.index('Startup capture: `GET /page-7`')
    idx_more = journey_md.index('+2 more item(s)')
    idx_checks = journey_md.index('Checks ran:')
    assert idx_cap8 < idx_more < idx_checks
    assert (
        journey_all_md.index('Startup capture: `GET /page-7`')
        < journey_all_md.index('Startup capture: `GET /page-9`')
        < journey_all_md.index('Checks ran:')
    )

    # Nit 2: http_request_batch cap refusal renders as refused (`cap`), not "0 sent, cap refused".
    assert '**HTTP batch:** **55** requests → refused (`cap`)' in journey_md


# ── StatusPlugin & StatusControl across live, chat, and standalone modes ──────


async def test_live_session_status_and_journey_update_across_actions(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    eng = _engagement(tmp_path, target_app)
    async with live_session(
        eng, tmp_store, authorized=True, checks=('version-disclosure', 'openapi-spec-review')
    ) as session:
        control = StatusControl.for_session(
            session,
            previous_run_id='run_prev0000000000000000000000000000',
            offered_skills=('version-disclosure', 'header-review', 'privacy-review'),
        )
        token = current_status.set(control)
        try:
            plugin = StatusPlugin.from_host(_FakeHost())  # ty: ignore[invalid-argument-type]
            assert plugin.get_capabilities() == ()
            assert plugin.get_status_segments() == ()
            status_cmd, journey_cmd = plugin.get_commands()
            assert status_cmd.name == 'status' and journey_cmd.name == 'journey'

            # Completions include flags, current run ID, and previous run ID.
            comps = status_cmd.complete([''])
            assert '--all' in comps and session.run_id in comps and 'run_prev0000000000000000000000000000' in comps

            initial_status = await _invoke(status_cmd, [])
            assert f'### Status · `{session.run_id}` (`live` · `http://127.0.0.1:{target_app.port}`' in initial_status
            assert '`version-disclosure` (x1 ->' in initial_status
            assert '`openapi-spec-review` (not applicable yet)' in initial_status
            assert '`header-security`' in initial_status

            # Live credential entry and budget amendment show immediately in /status and /journey.
            session.client.credentials.set('PARTEX_CRED_ADMIN', 'super-secret-value')
            scope_ctrl = ScopeControl(session)
            await scope_ctrl.handle_budget(['200'])
            await scope_ctrl.handle_budget(['confirm'])
            await tmp_store.record_tool_call(session.run_id, 'load_skill', {'skill': 'header-review'}, {'loaded': True})

            updated_status = await _invoke(status_cmd, [])
            assert '`PARTEX_CRED_ADMIN`' in updated_status
            assert 'super-secret-value' not in updated_status
            assert '/ 200` requests' in updated_status
            assert '- **Loaded:** `header-review`' in updated_status

            journey_out = await _invoke(journey_cmd, [])
            assert '**Initial pass**' in journey_out
            assert 'Checks ran: `version-disclosure`' in journey_out
            assert 'Checks skipped (not applicable): `openapi-spec-review`' in journey_out
            assert '**Scope amended:**' in journey_out and '`200`' in journey_out
            assert '**Skill loaded:** `header-review`' in journey_out

            # Clearing the credential updates live /status immediately.
            session.client.credentials.clear('PARTEX_CRED_ADMIN')
            assert '**Creds:** none' in await _invoke(status_cmd, [])

            # Help and invalid args return usage cleanly.
            assert 'Usage: /status' in await _invoke(status_cmd, ['--help'])
            assert 'Usage: /status' in await _invoke(status_cmd, ['--bogus'])
            assert 'Usage: /journey' in await _invoke(journey_cmd, ['a', 'b'])
        finally:
            current_status.reset(token)


async def test_chat_reader_status_plugin_is_read_only_and_reads_live_chat_skills(
    tmp_store: RunStore, tmp_path: Path, target_app: Any
) -> None:
    async with live_session(
        _engagement(tmp_path, target_app), tmp_store, authorized=True, checks=('version-disclosure',)
    ) as session:
        run_id = session.run_id
        await tmp_store.record_tool_call(run_id, 'load_skill', {'skill': 'version-disclosure'}, {'loaded': True})
    before_calls = await tmp_store.tool_calls(run_id)
    await tmp_store.aclose()

    chat_messages: list[ModelMessage] = [
        ModelResponse(parts=[ToolCallPart('load_capability', {'id': 'header-review'}, tool_call_id='chat_c1')]),
        ModelRequest(parts=[ToolReturnPart('load_capability', {'message': 'loaded'}, tool_call_id='chat_c1')]),
    ]
    host = _FakeHost(conversation=_FakeConversation(messages=chat_messages))

    async with await RunReader.open(tmp_store.path) as reader:
        control = StatusControl.for_reader(
            reader, run_id, offered_skills=('version-disclosure', 'header-review', 'privacy-review')
        )
        token = current_status.set(control)
        try:
            plugin = StatusPlugin.from_host(host)  # ty: ignore[invalid-argument-type]
            assert plugin.get_capabilities() == ()
            status_cmd, journey_cmd = plugin.get_commands()
            status_out = await _invoke(status_cmd, [])
            journey_out = await _invoke(journey_cmd, [])
            # Reflects both the persisted run skill and the active review-chat skill without touching SQLite.
            assert '- **Loaded:** `version-disclosure`, `header-review`' in status_out
            assert '**Skill loaded:** `header-review` *(active chat)*' in journey_out
            assert await gather_run_status(reader, run_id)

            # With a Rich Console attached on host, StatusPlugin renders Markdown to console and returns the 1-line tip.
            from io import StringIO

            from rich.console import Console

            buf = StringIO()
            rich_host = _FakeHost(
                console=Console(file=buf, force_terminal=False, width=120),
                conversation=_FakeConversation(messages=chat_messages),
            )
            rich_plugin = StatusPlugin.from_host(rich_host)  # ty: ignore[invalid-argument-type]
            rich_status_cmd, rich_journey_cmd = rich_plugin.get_commands()
            status_ret = await _invoke(rich_status_cmd, [])
            journey_ret = await _invoke(rich_journey_cmd, [])
            rendered_console = buf.getvalue()
            assert status_ret.startswith('Tip: ')
            assert journey_ret.startswith('Tip: ')
            assert run_id in rendered_console
            assert 'Initial pass' in rendered_console
            # Usage/help strings bypass Markdown console printing and return directly.
            assert 'Usage: /journey' in await _invoke(rich_journey_cmd, ['--help'])
        finally:
            current_status.reset(token)

    async with await RunReader.open(tmp_store.path) as reader:
        assert await reader.tool_calls(run_id) == before_calls


async def test_standalone_status_plugin_picks_latest_usable_run_and_handles_empty_or_missing_db(
    tmp_store: RunStore, tmp_path: Path, target_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Empty store returns a clean message rather than crashing.
    empty_db = tmp_path / 'empty.db'
    empty_store = await RunStore.open(empty_db)
    await empty_store.aclose()
    empty_plugin = StatusPlugin(_FakeHost(), StatusPluginSettings(db=str(empty_db)))  # ty: ignore[invalid-argument-type]
    assert await _invoke(empty_plugin.get_commands()[0], []) == 'No runs recorded yet.'
    assert await _invoke(empty_plugin.get_commands()[1], []) == 'No runs recorded yet.'

    # Populate one valid run followed by one invalid run; standalone picks the newest non-invalid run.
    async with live_session(
        _engagement(tmp_path, target_app), tmp_store, authorized=True, checks=('version-disclosure',)
    ) as session:
        valid_run_id = session.run_id
    invalid_id = await tmp_store.create_run(
        input_kind='engagement',
        input_ref='bad',
        input_sha256='',
        engine_version='0.1.0',
        selected_checks=(),
    )
    await tmp_store.set_state(invalid_id, 'invalid', error='E1: bad')
    assert await latest_usable_run_id(tmp_store) == valid_run_id
    db_path = tmp_store.path
    await tmp_store.aclose()

    assert current_status.get() is None
    monkeypatch.setenv('PARTEX_DB', str(db_path))
    env_plugin = StatusPlugin.from_host(_FakeHost())  # ty: ignore[invalid-argument-type]
    status_cmd, journey_cmd = env_plugin.get_commands()
    assert valid_run_id in await _invoke(status_cmd, [])
    assert invalid_id in await _invoke(journey_cmd, [invalid_id])

    missing_plugin = StatusPlugin(
        _FakeHost(),  # ty: ignore[invalid-argument-type]
        StatusPluginSettings(db=str(tmp_path / 'missing.db')),
    )
    assert 'Could not read' in await _invoke(missing_plugin.get_commands()[0], [])


def test_plugin_constants_match_class() -> None:
    assert STATUS_PLUGIN_ID == 'partex_status'
    assert STATUS_PLUGIN_FACTORY == 'partex.agent_adapter.status_plugin:StatusPlugin'


def _journey(*calls: ToolCallRecord, evidence: tuple[Evidence, ...] = ()) -> str:
    rollup = build_status_rollup(
        RunStatusInput(run=_run_record(), evidence=evidence, findings=[], coverage=[], tool_calls=list(calls))
    )
    return render_journey(rollup, show_all=True)


def _tool_call(tool: str, args: Any = None, result: Any = None) -> ToolCallRecord:
    return ToolCallRecord(f'c-{tool}', tool, args, result, '2026-11-22T00:00:05+00:00')


def test_journey_hides_internal_audit_rows() -> None:
    hidden = ('credential_names', 'probe_reuse', 'initial_probe')
    text = _journey(*(_tool_call(tool) for tool in hidden), _tool_call('discover_js_assets', {}, {}))
    assert 'JS asset discovery' in text
    assert '**Tool:**' not in text


def test_journey_names_an_unknown_tool_without_its_payload() -> None:
    text = _journey(_tool_call('future_tool', {'secret': 'PAYLOAD'}, {'other': 'PAYLOAD'}))
    assert '**Tool:** `future_tool`' in text
    assert 'PAYLOAD' not in text


@pytest.mark.parametrize(
    ('tool', 'expected'),
    [
        ('http_request', '**HTTP request:** `GET /` → error (failed)'),
        ('download_asset', '**Asset download:** `GET /` → error (failed)'),
        ('run_check', '**Check:** `unknown` → error (failed)'),
        ('web_search', '**Web search:** "" → error (failed)'),
        ('save_report', '**Report:** `report.md` → error (failed)'),
        ('http_request_batch', '**HTTP batch:** **0** requests → 0 sent'),
        ('seed_surface', '**Seed surface:** exposed **?** candidate path(s) from bundle'),
    ],
)
def test_journey_renders_legacy_rows_with_no_fields(tool: str, expected: str) -> None:
    assert expected in _journey(_tool_call(tool))


@pytest.mark.parametrize('tool', ['http_request', 'download_asset', 'write_approval'])
def test_journey_replaces_a_malformed_saved_url(tool: str) -> None:
    text = _journey(_tool_call(tool, {'url': 'http://[broken?token=LEAK'}, {}))
    assert '<invalid-url>' in text
    assert 'LEAK' not in text


def test_a_malformed_artifact_url_counts_by_content_type_in_display_and_status() -> None:
    artifact = _artifact_ev('http://[broken')
    assert is_js_artifact(artifact)
    rollup = build_status_rollup(
        RunStatusInput(run=_run_record(), evidence=[artifact], findings=[], coverage=[], tool_calls=[])
    )
    assert rollup.js_count == 1
