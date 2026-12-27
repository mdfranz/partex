"""Skills as deferred capabilities (issue #59): a compact catalog, load on demand, data only."""

import json
import re
from pathlib import Path

from pydantic_ai.messages import ModelMessage, ModelRequest, ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from partex.agent_adapter import build_reviewer_agent, build_tester_agent
from partex.agent_adapter.skills import MAX_SKILL_CHARS, skill_capabilities, skill_text, usable_skills
from partex.agent_adapter.tools import ReviewDeps
from partex.engine import run_review
from partex.registry import build_registry, load_skill
from partex.storage import RunStore

API_INVENTORY_FIXTURE = Path(__file__).resolve().parents[1] / 'fixtures' / 'bundles' / 'api-inventory' / 'conforming'


def _write_skill(
    root: Path, name: str, *, description: str, body: str, checks: str = '', ref: str | None = None
) -> Path:
    directory = root / name
    (directory / 'reference').mkdir(parents=True)
    checks_line = f'checks: [{checks}]\n' if checks else ''
    (directory / 'SKILL.md').write_text(
        f'---\nname: {name}\ndescription: {description}\nmodes: [passive, active]\n{checks_line}---\n{body}\n'
    )
    if ref is not None:
        (directory / 'reference' / 'details.md').write_text(ref)
    return directory


def _skills(tmp_path: Path):
    _write_skill(
        tmp_path,
        'demo-playbook',
        description='Use when reviewing demo findings',
        body='# Demo\nSTEP-ONE: read the headers.\n```python\nraise SystemExit("must never run")\n```',
        ref='REFERENCE-DETAIL: severity table',
    )
    _write_skill(tmp_path, 'second-playbook', description='Use for the second thing', body='SECOND-BODY')
    skill_a, _ = load_skill(tmp_path / 'demo-playbook')
    skill_b, _ = load_skill(tmp_path / 'second-playbook')
    assert skill_a is not None and skill_b is not None
    return [skill_a, skill_b]


def test_skill_text_is_the_body_without_frontmatter_plus_references(tmp_path: Path) -> None:
    (skill, _) = _skills(tmp_path)
    text = skill_text(skill)
    assert text.startswith('# Demo') and 'name: demo-playbook' not in text
    assert 'STEP-ONE' in text and 'REFERENCE-DETAIL: severity table' in text and 'Reference: details.md' in text


def test_skill_text_is_capped(tmp_path: Path) -> None:
    _write_skill(tmp_path, 'huge', description='big', body='x' * (MAX_SKILL_CHARS * 2))
    skill, _ = load_skill(tmp_path / 'huge')
    assert skill is not None and len(skill_text(skill)) < MAX_SKILL_CHARS + 100


async def test_catalog_lists_descriptions_and_loading_discloses_the_playbook(
    tmp_path: Path, tmp_store: RunStore
) -> None:
    seen: list[tuple[str, list[str], str]] = []

    def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        history = ' '.join(str(getattr(part, 'content', '')) for m in messages for part in getattr(m, 'parts', []))
        seen.append((str(info.instructions), [tool.name for tool in info.function_tools], history))
        if len(seen) == 1:
            return ModelResponse(parts=[ToolCallPart('load_capability', {'id': 'demo-playbook'})])
        return ModelResponse(parts=[TextPart('ok')])

    run_id = await tmp_store.create_run(
        input_kind='bundle', input_ref='b', input_sha256='0' * 64, engine_version='0', selected_checks=['c']
    )
    agent = build_reviewer_agent(FunctionModel(model), skills=skill_capabilities(_skills(tmp_path)))
    result = await agent.run('go', deps=ReviewDeps(run_id, tmp_store))
    assert result.output == 'ok'
    first, after_load = seen[0], seen[1]
    # The catalog is compact: descriptions only, no playbook text, and the load tool is offered.
    assert 'demo-playbook: [active, passive] Use when reviewing demo findings' in first[0]
    assert 'second-playbook: [active, passive] Use for the second thing' in first[0]
    assert 'STEP-ONE' not in first[0] and 'SECOND-BODY' not in first[0] and 'load_capability' in first[1]
    # After loading, only the chosen playbook (with its reference) is in context.
    context = after_load[2]  # the loaded playbook arrives as a framed context message
    assert 'STEP-ONE' in context and 'REFERENCE-DETAIL' in context and 'SECOND-BODY' not in context
    assert 'STEP-ONE' not in first[2]


def test_agents_run_without_any_skills() -> None:
    tools = set(build_reviewer_agent('test')._function_toolset.tools)
    assert 'load_capability' not in tools  # nothing deferred: no catalog, no load tool
    build_tester_agent('test', skills=[])


def test_playbook_content_is_data_never_executed(tmp_path: Path) -> None:
    # The fenced python above raises SystemExit if anything ever evaluated it; loading must not.
    capabilities = skill_capabilities(_skills(tmp_path))
    assert [c.id for c in capabilities] == ['demo-playbook', 'second-playbook']


def test_catalog_description_leads_with_the_skills_modes(tmp_path: Path) -> None:
    demo, _ = _skills(tmp_path)
    assert skill_capabilities([demo])[0].description == '[active, passive] Use when reviewing demo findings'
    (tmp_path / 'passive-only').mkdir()
    (tmp_path / 'passive-only' / 'SKILL.md').write_text(
        '---\nname: passive-only\ndescription: Read only\nmodes: [passive]\n---\nBODY\n'
    )
    passive, _ = load_skill(tmp_path / 'passive-only')
    assert passive is not None and skill_capabilities([passive])[0].description == '[passive] Read only'
    shipped = {c.id: c for c in skill_capabilities(usable_skills(build_registry().skills, build_registry().checks))}
    assert shipped
    assert all(c.description is not None and c.description.startswith('[') for c in shipped.values())


def test_skills_for_uninstalled_checks_stay_out_of_the_catalog(tmp_path: Path) -> None:
    _write_skill(tmp_path, 'has-check', description='d', body='b', checks='real-check')
    _write_skill(tmp_path, 'draft-only', description='d', body='b', checks='missing-check')
    _write_skill(tmp_path, 'generic', description='d', body='b')
    registry = build_registry([tmp_path], checks={'real-check': object()})
    offered = [skill.name for skill in usable_skills(registry.skills, registry.checks)]
    assert 'has-check' in offered and 'generic' in offered and 'draft-only' not in offered


def test_shipped_skills_for_installed_checks_load() -> None:
    registry = build_registry()
    names = {skill.name for skill in usable_skills(registry.skills, registry.checks)}
    assert {
        'api-inventory',
        'version-disclosure',
        'header-review',
        'js-analysis',
        'openapi-spec-review',
        'privacy-review',
        'server-error',
    } <= names
    capabilities = {c.id: c for c in skill_capabilities(usable_skills(registry.skills, registry.checks))}
    assert 'version-disclosure' in capabilities and capabilities['version-disclosure'].defer_loading is True


async def test_run_chat_and_run_agent_pass_skills_through(tmp_path: Path, tmp_store: RunStore) -> None:
    import inspect

    from partex.agent_adapter import run_agent, run_chat

    for function in (run_chat, run_agent):
        assert 'skills' in inspect.signature(function).parameters


async def test_shipped_skill_session_runs_through_persisted_coverage(tmp_store: RunStore) -> None:
    """Scripted session: catalog -> load the real api-inventory playbook -> paired check's persisted coverage (#177)."""
    registry = build_registry()
    skills = [s for s in usable_skills(registry.skills, registry.checks) if s.name == 'api-inventory']
    assert [c.id for c in skill_capabilities(skills)] == ['api-inventory']
    # The paired passive check runs over the fixture evidence; a conforming bundle is clean, not skipped.
    review = await run_review(API_INVENTORY_FIXTURE, tmp_store, ['api-contract-conformance'])
    assert review.state == 'checks_complete' and review.findings == ()

    catalogs: list[str] = []

    def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        returns = [p for m in messages if isinstance(m, ModelRequest) for p in m.parts if isinstance(p, ToolReturnPart)]
        if not returns:
            catalogs.append(str(info.instructions))
            return ModelResponse(parts=[ToolCallPart('load_capability', {'id': 'api-inventory'}, tool_call_id='c0')])
        if len(returns) == 1:
            return ModelResponse(parts=[ToolCallPart('list_coverage', {}, tool_call_id='c1')])
        return ModelResponse(parts=[TextPart('done')])

    agent = build_reviewer_agent(FunctionModel(model), skills=skill_capabilities(skills))
    result = await agent.run('review', deps=ReviewDeps(review.run_id, tmp_store))

    assert 'api-inventory:' in catalogs[0]  # the real skill is in the catalog, playbook text is not
    assert 'Operation Inventory' not in catalogs[0]
    context = ' '.join(
        str(getattr(part, 'content', '')) for m in result.all_messages() for part in getattr(m, 'parts', [])
    )
    assert '# API Surface Inventory and Contract Conformance' in context  # loaded on demand
    coverage_return = [
        p
        for m in result.all_messages()
        if isinstance(m, ModelRequest)
        for p in m.parts
        if isinstance(p, ToolReturnPart) and p.tool_name == 'list_coverage'
    ]
    assert len(coverage_return) == 1
    start = str(coverage_return[0].content).index('[')
    rows = json.loads(str(coverage_return[0].content)[start : str(coverage_return[0].content).rindex(']') + 1])
    by_surface = {row['surface']: row for row in rows}
    stored = {row.surface: row for row in await tmp_store.coverage(review.run_id)}
    assert set(by_surface) == set(stored) and by_surface  # tool reads back exactly the persisted rows
    assert by_surface['GET /api/v2/users/me']['outcome'] == 'no_issue_found'
    assert by_surface['POST /api/v2/orders']['outcome'] == 'needs_follow_up'  # skipped != checked
    evidence_ids = {item.id for item in await tmp_store.evidence(review.run_id)}
    assert (
        by_surface['GET /api/v2/users/me']['evidence_ids']
        and set(by_surface['GET /api/v2/users/me']['evidence_ids']) <= evidence_ids
    )


def test_login_flow_discovery_covers_human_required_and_transport_handoff() -> None:
    """Data-only playbook classifies human-required logins (#371) and confirms session transport (#375)."""
    registry = build_registry()
    skill = registry.skills['login-flow-discovery']
    assert skill.modes == ('active',)
    assert [d for d in registry.diagnostics if d.skill == 'login-flow-discovery'] == []
    text = skill_text(skill)
    lower = text.lower()
    # Preserves numbered sections referenced elsewhere and #376 placeholder wording.
    assert '## 1. Trace the flow before any `POST`' in text
    assert '## Human-required login' in text
    assert '## 2. Carry the session explicitly' in text
    assert '## 3. Verify once, then stop' in text
    assert '/cred set PARTEX_CRED_<NAME>' in text
    assert '{{cred:PARTEX_CRED_<NAME>}}' in text
    assert '{{cred:NAME}}' not in text
    # #371: human-required gates and pre-authenticated handoff without login POST loops.
    assert 'one-time code' in lower
    assert 'captcha' in lower
    assert 'stop and hand off before sending login `post`s' in lower
    assert 'PARTEX_CRED_SESSION' in text
    assert 'PARTEX_CRED_BEARER' in text
    assert 'redacted from the model' in lower
    # #335: the limits the operator would otherwise find out after a write approval.
    assert 'double-submit csrf cookies cannot be completed yet' in lower
    assert 'is stored as sent' in lower
    # #379 review: a bare 401 does not establish the transport, Bearer has one credential name,
    # and an explicit Cookie header replaces the session's other cookies.
    assert 'client code is the' in lower and 'deciding evidence' in lower
    assert 'does not establish either' in text
    assert 'or `PARTEX_CRED_SESSION`' not in text
    # After #381 the client sends the session's cookies with a supplied one, so the skill no longer
    # makes the agent list every cookie by hand.
    assert 'are sent with it' in lower
    assert 'replaces the session' not in lower
    # #184: corroboration and guardrails live in this playbook, not in a second skill.
    assert '### Corroborate before you trust the trace' in text
    assert '### What is not evidence' in text
    assert 'securitySchemes' in text
    assert '/.well-known/openid-configuration' in text
    assert '/.well-known/oauth-protected-resource' in text
    assert 'A path name alone' in text
    assert 'guessed login `POST`' in text
    assert 'None of these justifies a login `POST`' in text
    assert 'auth-discovery' not in registry.skills
    # #375: confirm cookie vs Authorization: Bearer from client code / 401 and stick to it.
    assert 'Authorization: Bearer' in text
    assert '401' in text
    assert 'stick to the confirmed transport' in lower
    assert 'do not revert to' in lower and 'guessing cookie names' in lower


def test_login_flow_discovery_single_pass_recipe_and_immediate_mfa_handoff() -> None:
    """#395: one bounded Monty recipe replaces serial greps, and an OTP challenge stops analysis."""
    text = skill_text(build_registry().skills['login-flow-discovery'])
    section = text.split('### Single-pass bundle trace', 1)[1].split('### Corroborate before you trust the trace', 1)[0]
    snippet = section.split('```python\n', 1)[1].split('```', 1)[0]

    # The recipe is self-contained, discovers mounted artifacts instead of copying SHA-256 paths,
    # deduplicates by SHA-256, makes one combined regex pass, strips the read-tool envelope, and
    # bounds output per artifact while redacting secret-shaped tokens instead of all quoted strings.
    assert 'await list_evidence()' in snippet
    assert "Path('/artifacts')" in snippet and "row['sha256']" in snippet and 'seen_sha' in snippet
    assert "re.sub(r'</?partex_untrusted_data[^>]*>', '', raw)" in snippet
    assert 'PATTERN.finditer(src)' in snippet and snippet.count('PATTERN.finditer(src)') == 1
    assert "f'{ROUTE}|{MFA}|{GATE}|{SIGNAL}|{STATUS}'" in snippet
    assert 'ROUTE_RE.fullmatch(token)' in snippet
    assert 'MFA_RE.fullmatch(token)' in snippet
    assert 'GATE_RE.fullmatch(token)' in snippet
    assert 'STATUS_RE.fullmatch(token)' in snippet
    assert 'max_total = 40' in snippet and 'per_file =' in snippet and 'context[:360]' in snippet
    assert "src = mask((Path('/artifacts') / row['sha256']).read_text())" in snippet
    assert "'<string>'" not in snippet
    assert 'lambda' not in snippet
    assert r"re.search(r'\.[cm]?js(?:$|[?#])', url, re.IGNORECASE)" in snippet

    carry = text.split('## 2. Carry the session explicitly', 1)[1].split('## 3. Verify once, then stop', 1)[0]
    lower = text.lower()
    assert 'interactive 2fa/mfa means immediate handoff' in lower
    assert 'stop immediately and ask the' in lower
    assert '/cred otp' in carry and '{{cred:PARTEX_CRED_OTP}}' in carry
    assert '/cred set PARTEX_CRED_OTP' not in text
    assert 'do not re-grep bundles' in lower
    assert 'traced client resubmit call site is authoritative' in lower
    assert 'only when that call site actually reads and sends it' in lower
    assert 'never invent a header or cookie' in lower
    for header in ('X-Auth-Token', 'X-CSRF-Token', 'X-XSRF-Token'):
        assert header in carry


def _run_bundle_trace(
    tmp_path: Path, bundles: list[str], url: str = 'https://app.example.test/a.js', *, long_ids: bool = False
) -> str:
    """Run the playbook's recipe in Monty over synthetic bundles, as ``run_code`` would."""
    from pydantic_monty import CollectString, Monty, MountDir

    text = skill_text(build_registry().skills['login-flow-discovery'])
    snippet = text.split('```python\n', 1)[1].split('```', 1)[0].replace('await list_evidence()', 'RAW')
    rows = []
    for index, source in enumerate(bundles):
        (tmp_path / f'sha{index}').write_text(source)
        rows.append(
            {
                'kind': 'artifact',
                'sha256': f'sha{index}',
                'url': url,
                # Real IDs are ``ev_`` plus a SHA-256, which matters for the size of the closing notices.
                'id': f'ev_{index:064d}' if long_ids else f'ev_{index}',
                'content_type': 'application/javascript',
            }
        )
    out = CollectString()
    with Monty() as pool, pool.checkout() as session:
        session.feed_run(
            snippet,
            inputs={'RAW': json.dumps(rows)},
            mount=MountDir(virtual_path='/artifacts', host_path=tmp_path, mode='read-only'),
            print_callback=out,
        )
    return out.output


def test_login_flow_recipe_masks_secrets_in_every_line(tmp_path: Path) -> None:
    """#403: excerpts, route summaries and artifact URLs, including a token an excerpt edge would cut."""
    hex_token = 'deadbeefcafef00d' * 3
    signature = 'sigsigsig' * 4
    jwt = f'eyJ{"a" * 40}.{"b" * 200}.{signature}'
    source = (
        f'x="{jwt}";' + ' ' * 40 + 'fetch("/api/login");'
        f'fetch("/api/reset/{hex_token}");'
        'c={password:"hunter2pw",client_secret:\'s3cretvalue\',apiKey:`k9value`};'
        'h="Bearer abc123def456ghi";csrfToken="tok-777-value";'
    )
    out = _run_bundle_trace(tmp_path, [source], url=f'https://app.example.test/{hex_token}.js?sig=urlsecret1')
    for secret in (
        hex_token,
        signature,
        'hunter2pw',
        's3cretvalue',
        'k9value',
        'abc123def456ghi',
        'tok-777-value',
        'urlsecret1',
    ):
        assert secret not in out
    assert "'/api/reset/{redacted}'" in out
    assert 'password:"{redacted}"' in out and 'Bearer {redacted}' in out
    assert 'OUTPUT TRUNCATED' not in out


def test_login_flow_recipe_bounds_total_output(tmp_path: Path) -> None:
    """#404: one limit covers headings, errors, excerpts and summaries across many artifacts."""
    routes = ''.join(f'fetch("/api/route-{index}-{"x" * 80}");' for index in range(30))
    out = _run_bundle_trace(tmp_path, [f'{routes}//{number}' for number in range(60)])
    assert len(out) <= 24_000
    assert 'OUTPUT TRUNCATED:' in out.splitlines()[-1]


def test_login_flow_recipe_last_bundle_route_survives_the_limit(tmp_path: Path) -> None:
    """#459: a per-bundle share of the limit keeps a route found only in the last artifact visible."""
    bundles = [f'fetch("/api/route-{index}");' for index in range(29)]
    bundles.append('fetch("/api/last-bundle-login");')
    out = _run_bundle_trace(tmp_path, bundles)
    assert len(out) <= 24_000
    assert 'OUTPUT TRUNCATED:' not in out
    assert '/api/last-bundle-login' in out


def test_login_flow_recipe_keeps_the_limit_and_names_untraced_bundles(tmp_path: Path) -> None:
    """#459: the per-bundle shares still add up to one limit, and bundles left out are named."""
    noisy = ''.join(f'fetch("/api/route-{index}-{"y" * 60}");' for index in range(12))
    last = f'{noisy} fetch("/api/last-bundle-login");'
    # 60 bundles each use their whole share: the total stays within the limit and the last one is traced.
    out = _run_bundle_trace(tmp_path, [noisy] * 59 + [last], long_ids=True)
    assert len(out) <= 24_000
    assert '/api/last-bundle-login' in out
    assert 'NOT TRACED' not in out
    # 200 bundles cannot all fit: the limit holds and the closing line says which ones were left out.
    out = _run_bundle_trace(tmp_path, [noisy] * 199 + [last], long_ids=True)
    lines = out.splitlines()
    assert len(out) <= 24_000
    assert '/api/last-bundle-login' not in out
    assert lines[-2].startswith('OUTPUT TRUNCATED: ')
    named = re.fullmatch(
        r'NOT TRACED: (\d+) of 200 artifacts had no room left \(first (ev_\d+), last (ev_\d+)\).*', lines[-1]
    )
    assert named and 100 <= int(named.group(1)) <= 150
    assert named.group(3) == f'ev_{199:064d}'


def test_login_flow_discovery_classifies_captcha_gates_from_passive_signals() -> None:
    """#437: step-scoped passive signals stop before POST, app-wide ones corroborate, and Monty runs the regexes."""
    from pydantic_monty import Monty

    registry = build_registry()
    skill = registry.skills['login-flow-discovery']
    assert [d for d in registry.diagnostics if d.skill == 'login-flow-discovery'] == []
    assert (skill.directory / 'reference' / 'human-required-gates.md').is_file()
    text = skill_text(skill)
    assert len(text) < MAX_SKILL_CHARS
    flat = ' '.join(text.lower().split())

    # The reference is loaded with the playbook and marks the rows no run has observed.
    assert '## Reference: human-required-gates.md' in text
    assert '## Gate signals' in text
    assert '## CDN edge block or application gate' in text
    assert 'not yet observed' in flat

    # Step-scoped signals classify that step before any POST; app-wide signals require corroboration;
    # a rejection only confirms, and only for the request that was rejected.
    assert 'any one **step-scoped** passive signal is enough to classify that login or signup step' in flat
    assert 'app-wide' in flat and 'corroborate it against public configuration flags' in flat
    assert 'confirms the gate but is not needed to classify' in flat
    assert 'for the request that was rejected only' in flat
    assert 'application/problem+json' in text
    assert 'never attempt to solve or bypass a captcha' in flat
    assert 'only the variable name' in flat
    preface = text.split('### Read configuration and policy responses first', 1)[1].split(
        '### Single-pass bundle trace', 1
    )[0]
    assert 'lookup_evidence' in preface and 'read-only `GET`' in preface
    assert 'a response with a header or body field that names a captcha or bot-challenge is evidence of a gate' in flat

    # The recipe gains a bounded gate category and prefixed API routes without changing its output cap.
    snippet = text.split('```python\n', 1)[1].split('```', 1)[0]
    assert 'GATE =' in snippet
    assert "'gate': 6" in snippet
    assert 'max_total = 40' in snippet
    assert r'(?:[\w-]*api|' in snippet

    # Execute the recipe's regex block inside Monty to verify engine compatibility and false-positive bounds.
    regex_defs = 'import re\nROUTE = (' + snippet.split('ROUTE = (', 1)[1].split('\nartifacts = []', 1)[0]
    monty_probe = (
        regex_defs
        + """
def classify(sample):
    out = []
    for m in PATTERN.finditer(sample):
        tok = m.group(0)
        if ROUTE_RE.fullmatch(tok):
            out.append(('route', tok[1:]))
        elif MFA_RE.fullmatch(tok):
            out.append(('mfa', tok))
        elif GATE_RE.fullmatch(tok):
            out.append(('gate', tok))
        elif STATUS_RE.fullmatch(tok):
            out.append(('status', tok))
        else:
            out.append(('signal', tok))
    return out

(
    classify('fetch("/ui-api/auth/email/code/") + fetch("/svc/v1/auth/login") + fetch("/backend/api/v1/session")'),
    classify('img="/assets/logo.png" s="/static/v1/main.js" d="/dist/auth/chunk.js" p="/rapid7.png" a="/apidocs"'),
    classify('k1=compositeKey; k2=oppositeKey; k3=website_keywords'),
    classify('f="cf-turnstile-response"; g=siteKey; h="turnstile_site_key"; w="altcha"'),
)
"""
    )
    with Monty() as pool, pool.checkout() as session:
        routes_ok, routes_rejected, gates_rejected, gates_ok = session.feed_run(monty_probe)
    assert [hit for kind, hit in routes_ok if kind == 'route'] == [
        '/ui-api/auth/email/code/',
        '/svc/v1/auth/login',
        '/backend/api/v1/session',
    ]
    assert [hit for kind, hit in routes_rejected if kind == 'route'] == []
    assert gates_rejected == []
    assert [hit for kind, hit in gates_ok if kind == 'gate'] == [
        'cf-turnstile-response',
        'siteKey',
        'turnstile',
        'site_key',
        'altcha',
    ]


def test_auth_skills_name_login_flow_discovery_as_a_prerequisite() -> None:
    """The two playbooks that assume a working session point at the one that derives it."""
    registry = build_registry()
    for name in ('authorization-testing', 'auth-session-controls'):
        skill = registry.skills[name]
        assert skill is not None
        text = skill_text(skill)
        assert 'Prerequisite' in text
        assert 'login-flow-discovery' in text


async def test_skill_activation_audits_once_for_writable_deps_and_never_for_review_deps(
    tmp_path: Path, tmp_store: RunStore
) -> None:
    """Loading a deferred skill records one ``load_skill`` audit row on writable runs, zero on read-only review."""
    from dataclasses import dataclass

    skills = skill_capabilities(_skills(tmp_path))

    @dataclass(frozen=True)
    class _WritableDeps(ReviewDeps):
        store: RunStore | None = None

    calls = 0

    def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        returns = [p for m in messages if isinstance(m, ModelRequest) for p in m.parts if isinstance(p, ToolReturnPart)]
        if not returns:
            return ModelResponse(parts=[ToolCallPart('load_capability', {'id': 'demo-playbook'}, tool_call_id='c0')])
        return ModelResponse(parts=[TextPart('loaded')])

    # Read-only ReviewDeps writes no tool_calls row.
    ro_run = await tmp_store.create_run(
        input_kind='bundle', input_ref='b', input_sha256='0' * 64, engine_version='0', selected_checks=['c']
    )
    ro_agent = build_reviewer_agent(FunctionModel(model), skills=skills)
    await ro_agent.run('turn 1', deps=ReviewDeps(ro_run, tmp_store))
    assert await tmp_store.tool_calls(ro_run) == []

    # Writable session deps record load_skill once even across resumed turns with the same history.
    rw_run = await tmp_store.create_run(
        input_kind='engagement', input_ref='e', input_sha256='1' * 64, engine_version='0', selected_checks=['c']
    )
    deps = _WritableDeps(run_id=rw_run, reader=tmp_store, store=tmp_store)
    first = await ro_agent.run('turn 1', deps=deps)
    await ro_agent.run('turn 2', deps=deps, message_history=first.all_messages())
    recorded = await tmp_store.tool_calls(rw_run)
    assert len(recorded) == 1
    assert recorded[0].tool == 'load_skill'
    assert recorded[0].args == {'skill': 'demo-playbook'}
    assert recorded[0].result == {'loaded': True}


def test_header_review_skill_documents_cors_reflection_and_nonce_cookies() -> None:
    """#530, #532: header-review stays diagnostic-clean, within cap, and aligned with v1.4 rules."""
    registry = build_registry()
    skill = registry.skills['header-review']
    assert [d for d in registry.diagnostics if d.skill == 'header-review'] == []
    text = skill_text(skill)
    assert len(text) < MAX_SKILL_CHARS
    assert 'Reflected CORS origin with credentials' in text
    assert 'Vary: Origin' in text
    assert 'same-site' in text.lower()
    assert 'cookie:XSRF_NONCE_*' in text
    assert 'cookie:PREFIX_*' in text
