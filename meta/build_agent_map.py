"""Map which coding agents and models worked on which kinds of partex issues and which parts of the code.

Sources, joined per pull request:

- agentsview: sessions whose cwd is a partex checkout, with the models each one used. Covers this
  machine plus any `[[remote_hosts]]` configured in agentsview (synced by `agentsview source sync`).
- GitHub: `Agent hostname:` / `Agent Name:` lines in PR bodies and issue claim comments (every machine),
  issue labels (type) and title prefixes (component).
- git: `Co-Authored-By:` trailers (Claude model per commit) and lines changed per file for each PR.

Run from the repo root: `uv run python meta/build_agent_map.py`. Needs `agentsview` and an authenticated `gh`.
Writes meta/data/*.json, meta/agent_map.json, and meta/AGENT_MAP.md.
"""

import json
import re
import socket
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO = 'mdfranz/partex'
ROOT = Path(__file__).resolve().parent.parent
META = ROOT / 'meta'
DATA = META / 'data'
LOCAL_HOST = socket.gethostname()

type Json = dict[str, Any]

HOST_RE = re.compile(r'Agent hostname:?\s*`?([\w.-]+)', re.IGNORECASE)
NAME_RE = re.compile(r'Agent Name:?\s*`?([^\n`]+?)(?:\s+/\s|`|$)', re.IGNORECASE | re.MULTILINE)
ISSUE_BRANCH_RE = re.compile(r'^issue-((?:\d+-)*\d+)')
COAUTHOR_RE = re.compile(r'^Co-Authored-By:\s*(.+?)\s*<(.+?)>', re.IGNORECASE | re.MULTILINE)
COMPONENT_RE = re.compile(r'^([\w./-]+?)(?:\([^)]*\))?:\s')

ISSUE_TYPES = ['bug', 'security-critical', 'enhancement']
SUPPORT_AREAS = {'tests', 'docs', 'dependencies', 'other'}
# Evidence that an issue came from running partex for real rather than from reading code.
LIVE_RE = re.compile(
    r'run_[0-9a-f]{8,}|\breal (?:session|run|engagement|target)\b|\blive (?:run|engagement|test(?:ing)?)\b|session log|trace[_ ]id'
    r'|\bobserved (?:in|on|during)\b|\bfrom a (?:live|real)\b|logfire (?:trace|showed|shows)',
    re.IGNORECASE,
)
PLANNING_COMPONENTS = {'plan', 'docs', 'design', 'research', 'refactor', 'deps', 'contracts', 'claude.md'}
PLANNING_RE = re.compile(
    r'\b(?:define|design|policy|principle|boundary|reconcile|amend|spec|architecture|roadmap|contract|milestone)\b',
    re.IGNORECASE,
)
TESTING_COMPONENTS = {'tests', 'fixtures', 'ci', 'tooling'}

# Code areas by path prefix; first match wins.
AREAS: list[tuple[str, str]] = [
    ('src/partex/agent_adapter/', 'agent sessions (Pax adapter)'),
    ('src/partex/checks/', 'checks'),
    ('skills/', 'skills (data)'),
    ('src/partex/target.py', 'live probing / target client'),
    ('src/partex/roles.py', 'live probing / target client'),
    ('src/partex/probes.py', 'live probing / target client'),
    ('src/partex/verify.py', 'verification'),
    ('src/partex/scope.py', 'scope & engagement'),
    ('src/partex/engagement.py', 'scope & engagement'),
    ('src/partex/credentials.py', 'scope & engagement'),
    ('src/partex/storage.py', 'storage & export'),
    ('src/partex/export.py', 'storage & export'),
    ('src/partex/operator_export.py', 'storage & export'),
    ('src/partex/report.py', 'storage & export'),
    ('src/partex/har_io.py', 'capture & HAR'),
    ('src/partex/bundle.py', 'capture & HAR'),
    ('src/partex/telemetry.py', 'telemetry'),
    ('src/partex/engine.py', 'engine'),
    ('src/partex/cli.py', 'CLI'),
    ('partex.sh', 'CLI'),
    ('src/partex/', 'core'),
    ('tests/', 'tests'),
    ('fixtures/', 'tests'),
    ('scripts/', 'tooling & CI'),
    ('.github/', 'tooling & CI'),
    ('pyproject.toml', 'tooling & CI'),
    ('uv.lock', 'dependencies'),
    ('docs/', 'docs'),
]


def run(*args: str) -> str:
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def run_json(*args: str) -> Any:
    return json.loads(run(*args))


SPEC_DOCS = {'PLAN.md', 'RUNTIME.md', 'DEPS.md', 'ARCHITECTURE.md', 'PYDANTIC.md', 'TEST.md', 'CLAUDE.md', 'AGENTS.md'}
SPEC = 'spec & architecture'


def area_of(path: str) -> str:
    if path in SPEC_DOCS or path == 'docs/skills/PLAN.md' or path.endswith('/IMPL.md'):
        return SPEC
    for prefix, area in AREAS:
        if path.startswith(prefix):
            return area
    return 'docs' if path.endswith('.md') else 'other'


def normalize_agent(name: str) -> tuple[str, str | None]:
    """`pi (z-ai/glm-5.3-prime)` -> ('pi', 'z-ai/glm-5.3-prime'); `agy` -> ('antigravity', None)."""
    name = name.strip()
    model = None
    if m := re.match(r'(.+?)\s*\((.+)\)$', name):
        name, model = m.group(1), m.group(2).strip()
    key = name.lower()
    agent = {'agy': 'antigravity', 'antigravity-cli': 'antigravity', 'claude': 'claude-code'}.get(key, key)
    if model and model.lower() == 'claude':
        model = 'claude (unspecified)'
    return agent, model


def normalize_model(model: str) -> str:
    """'Claude Sonnet 5.5' and 'claude-sonnet-5-5' -> 'claude-sonnet-5-5'; others lower-cased."""
    m = model.strip().lower()
    if m.startswith('claude') and '(' not in m:
        return m.replace(' ', '-').replace('.', '-')
    return m


def model_family(model: str) -> str:
    m = model.lower()
    for family in ['claude', 'glm', 'kimi', 'deepseek', 'qwen', 'gemini', 'gpt', 'minimax', 'grok', 'mistral']:
        if family in m:
            return family
    return m


# --- sources -----------------------------------------------------------------


def agentsview_sessions() -> list[Json]:
    run('agentsview', 'source', 'sync')  # also syncs any configured remote_hosts
    sessions: list[Json] = []
    cursor: str | None = None
    while True:
        args = ['agentsview', 'session', 'list', '--json', '--limit', '500', '--since', '2026-11-01']
        args += ['--include-one-shot', '--include-automated', '--include-children', '--include-source']
        if cursor:
            args += ['--cursor', cursor]
        page = run_json(*args)
        sessions += page['sessions']
        cursor = page.get('next_cursor')
        if not cursor:
            break
    out: list[Json] = []
    for s in sessions:
        cwd = s.get('cwd') or ''
        if s.get('project') != 'partex' and 'partex' not in cwd:
            continue
        usage = run_json('agentsview', 'session', 'usage', s['id'], '--json')
        branch = s.get('git_branch') or ''
        if not branch and (m := re.search(r'(issue-[\w-]+)', cwd)):
            branch = m.group(1)  # opencode/codex worktree dirs carry the branch name
        source = s.get('file_path') or ''
        out.append(
            {
                'id': s['id'],
                'agent': normalize_agent(s['agent'])[0],
                'host': LOCAL_HOST if source and Path(source).exists() else s['machine'],
                'started_at': s['started_at'],
                'ended_at': s.get('ended_at'),
                'branch': branch or None,
                'title': s.get('display_name'),
                'messages': s['message_count'],
                'output_tokens': s.get('total_output_tokens'),
                'cost_usd': usage.get('cost_usd'),
                'models': sorted({normalize_model(m) for m in usage.get('models') or []}),
                'prs': sorted({p['number'] for p in s.get('pr_links') or [] if p.get('repository') == REPO}),
                'parent': s.get('parent_session_id'),
            }
        )
    # Sessions whose source file is on this disk identify this machine's agentsview ID; opencode keeps
    # sessions in a database, so map by machine ID rather than per file.
    local_ids = {s['host'] for s in out if s['host'] != LOCAL_HOST} & {
        s['machine'] for s in sessions if s.get('file_path') and Path(s['file_path']).exists()
    }
    for s in out:
        if s['host'] in local_ids:
            s['host'] = LOCAL_HOST
    return sorted(out, key=lambda s: s['started_at'])


def github_issues() -> list[Json]:
    fields = 'number,title,labels,body,createdAt'
    raw = run_json('gh', 'issue', 'list', '-R', REPO, '--state', 'all', '--limit', '1000', '--json', fields)
    issues: list[Json] = []
    for i in raw:
        labels = {lb['name'] for lb in i['labels']}
        body = i.get('body') or ''
        m = COMPONENT_RE.match(i['title'])
        component = m.group(1).lower() if m else None
        host = HOST_RE.search(body)
        name = NAME_RE.search(body)
        agent, model = normalize_agent(name.group(1)) if name else (None, None)
        issues.append(
            {
                'number': i['number'],
                'title': i['title'],
                'created_at': i['createdAt'],
                'types': [t for t in ISSUE_TYPES if t in labels],
                'component': component,
                'kind': issue_kind(i['title'], component, body),
                'filed_by': agent,
                'filed_model': model,
                'filed_host': host.group(1) if host else None,
                'filed_source': 'issue body' if agent else None,
            }
        )
    return sorted(issues, key=lambda i: i['number'])


def issue_kind(title: str, component: str | None, body: str) -> str:
    """field-test: found by running partex; planning: design/spec work; test-coverage; else feature/fix."""
    if LIVE_RE.search(body):
        return 'field-test'
    if component in TESTING_COMPONENTS:
        return 'test-coverage'
    if component in PLANNING_COMPONENTS or re.match(r'^(?:M\d|S\d)', title) or PLANNING_RE.search(title):
        return 'planning'
    return 'feature/fix'


def infer_issue_filers(issues: list[Json], sessions: list[Json]) -> None:
    """Credit unsigned issues to the one agentsview session that was open when they were created."""
    for i in issues:
        if i['filed_by']:
            continue
        open_then = [
            s
            for s in sessions
            if not s['parent'] and s['ended_at'] and s['started_at'] <= i['created_at'] <= s['ended_at']
        ]
        if len(open_then) == 1:
            s = open_then[0]
            i['filed_by'] = s['agent']
            i['filed_model'] = ', '.join(s['models']) or None
            i['filed_host'] = s['host']
            i['filed_source'] = 'agentsview session'


def github_prs() -> list[Json]:
    fields = 'number,title,headRefName,createdAt,mergedAt,state,mergeCommit,closingIssuesReferences,body'
    raw = run_json('gh', 'pr', 'list', '-R', REPO, '--state', 'all', '--limit', '1000', '--json', fields)
    prs: list[Json] = []
    for p in raw:
        body = p.get('body') or ''
        host = HOST_RE.search(body)
        name = NAME_RE.search(body)
        agent, model = normalize_agent(name.group(1)) if name else (None, None)
        if agent is None and 'Generated with [Claude Code]' in body:
            agent = 'claude-code'
        branch_issues = []
        if m := ISSUE_BRANCH_RE.match(p['headRefName']):
            branch_issues = [int(n) for n in m.group(1).split('-')]
        comp = COMPONENT_RE.match(p['title'])
        prs.append(
            {
                'number': p['number'],
                'title': p['title'],
                'branch': p['headRefName'],
                'state': p['state'],
                'created_at': p['createdAt'],
                'merged_at': p.get('mergedAt'),
                'merge_commit': (p.get('mergeCommit') or {}).get('oid'),
                'issues': sorted({i['number'] for i in p.get('closingIssuesReferences') or []} | set(branch_issues)),
                'host': host.group(1) if host else None,
                'agent': agent,
                'agent_model': model,
                'title_component': comp.group(1).lower() if comp else None,
            }
        )
    return sorted(prs, key=lambda p: p['number'])


def github_claims() -> list[Json]:
    jq = '.[] | {issue: (.issue_url | split("/") | last | tonumber), at: .created_at, body: .body}'
    lines = run('gh', 'api', '--paginate', f'repos/{REPO}/issues/comments?per_page=100', '--jq', jq)
    claims: list[Json] = []
    for line in lines.splitlines():
        c = json.loads(line)
        host = HOST_RE.search(c['body'])
        if not host:
            continue
        name = NAME_RE.search(c['body'])
        agent, model = normalize_agent(name.group(1)) if name else (None, None)
        claims.append({'issue': c['issue'], 'at': c['at'], 'host': host.group(1), 'agent': agent, 'agent_model': model})
    return claims


def git_commits() -> list[Json]:
    """Every commit on main, with Claude co-author trailers and lines changed per code area."""
    sep = '\x1e'
    fmt = sep.join(['%H', '%P', '%aI', '%an', '%s', '%(trailers:key=Co-Authored-By,unfold)'])
    out = run('git', 'log', 'main', '-z', f'--format={fmt}')
    commits: list[Json] = []
    for rec in out.split('\0'):
        if not rec.strip():
            continue
        sha, parents, date, author, subject, trailers = rec.strip('\n').split(sep)
        models = [normalize_model(n) for n, email in COAUTHOR_RE.findall(trailers) if 'anthropic' in email]
        commits.append(
            {
                'sha': sha,
                'date': date,
                'author': author,
                'subject': subject,
                'merge': len(parents.split()) > 1,
                'models': models,
            }
        )
    lines: dict[str, Counter[str]] = defaultdict(Counter)
    current = ''
    for row in run('git', 'log', 'main', '--no-merges', '--numstat', '--format=@@commit %H').split('\n'):
        if row.startswith('@@commit '):
            current = row.removeprefix('@@commit ')
        elif row.strip():
            added, deleted, path = row.split('\t', 2)
            lines[current][area_of(path)] += 1 if added == '-' else int(added) + int(deleted)
    for c in commits:
        c['lines_by_area'] = dict(lines[c['sha']].most_common())
    return commits


# --- host summaries ----------------------------------------------------------


def load_hosts() -> list[Json]:
    """meta/hosts/*.json here and on origin/agentsview-* branches; a host's own export beats a transcription."""
    found: dict[str, Json] = {}

    def rank(doc: Json) -> tuple[int, str]:
        return (1 if 'export_host' in doc.get('source', '') else 0, doc.get('generated_at', ''))

    def add(doc: Json, where: str) -> None:
        doc = {**doc, 'loaded_from': where}
        if doc['host'] not in found or rank(doc) > rank(found[doc['host']]):
            found[doc['host']] = doc

    for p in sorted((META / 'hosts').glob('*.json')):
        add(json.loads(p.read_text()), str(p.relative_to(ROOT)))
    for ref in run('git', 'for-each-ref', '--format=%(refname:short)', 'refs/remotes/origin/agentsview-*').split():
        for path in run('git', 'ls-tree', '--name-only', ref, 'meta/hosts/').split():
            if path.endswith('.json'):
                add(json.loads(run('git', 'show', f'{ref}:{path}')), f'{ref}:{path}')
    return sorted(found.values(), key=lambda d: d['host'])


def attribute_commits(commits: list[Json], hosts: list[Json]) -> None:
    """Credit each commit: a host's session record, else a Claude co-author trailer."""
    from_hosts: dict[str, Json] = {}
    for h in hosts:
        sessions = {s['id']: s for s in h['sessions']}
        for c in h['commits']:
            s = sessions.get(c['session_id'], {})
            from_hosts[c['sha']] = {
                'agent': s.get('agent'),
                'models': sorted({normalize_model(m) for m in s.get('models') or []}),
                'host': h['host'],
                'session': c['session_id'],
                'evidence': f'{h["host"]} session ({c["evidence"]})',
            }
    for c in commits:
        a = from_hosts.get(c['sha'])
        if a is None and c['models']:
            a = {
                'agent': 'claude-code',
                'models': c['models'],
                'host': None,
                'session': None,
                'evidence': 'Co-Authored-By',
            }
        if a is not None and not a['models'] and c['models']:
            a = {**a, 'models': c['models'], 'evidence': f'{a["evidence"]} + Co-Authored-By model'}
        c['credit'] = a
        c['pr'] = None


def apply_host_issues(issues: list[Json], hosts: list[Json]) -> None:
    """A host record that names the session behind an issue beats the issue body's signature."""
    by_no = {i['number']: i for i in issues}
    for h in hosts:
        sessions = {s['id']: s for s in h['sessions']}
        for rec in h.get('issues', []):
            i, s = by_no.get(rec['number']), sessions.get(rec['session_id'])
            if i is None or s is None:
                continue
            i['filed_by'] = s['agent']
            i['filed_model'] = ', '.join(normalize_model(m) for m in s.get('models') or []) or i['filed_model']
            i['filed_host'] = h['host']
            i['filed_source'] = f'{h["host"]} session'


# --- join --------------------------------------------------------------------


def pr_commits(pr: Json) -> list[str]:
    mc = pr['merge_commit']
    if not mc or pr['state'] != 'MERGED':
        return []
    try:
        return run('git', 'rev-list', f'{mc}^1..{mc}^2').split()
    except subprocess.CalledProcessError:  # squash/rebase merge: one commit
        return [mc]


def pr_lines_by_area(pr: Json) -> dict[str, int]:
    """Lines added + deleted per code area in a merged PR's merge diff (binary files count as 1)."""
    mc = pr['merge_commit']
    if not mc or pr['state'] != 'MERGED':
        return {}
    try:
        numstat = run('git', 'diff', '--numstat', f'{mc}^1', mc)
    except subprocess.CalledProcessError:
        return {}
    lines: Counter[str] = Counter()
    for row in numstat.splitlines():
        added, deleted, path = row.split('\t', 2)
        lines[area_of(path)] += 1 if added == '-' else int(added) + int(deleted)
    return dict(lines.most_common())


def primary_area(lines: dict[str, int]) -> str:
    code = [a for a in lines if a not in SUPPORT_AREAS]
    return code[0] if code else next(iter(lines), 'other')


def build(
    sessions: list[Json], prs: list[Json], claims: list[Json], commits: list[Json], issues: list[Json]
) -> list[Json]:
    by_sha = {c['sha']: c for c in commits}
    issue_by_no = {i['number']: i for i in issues}
    claims_by_issue: dict[int, list[Json]] = defaultdict(list)
    for c in claims:
        claims_by_issue[c['issue']].append(c)
    # A session counts as working on a PR only when it ran on the PR's branch. A PR link in the
    # transcript is often just a mention (triage, review), so it is listed but adds no models.
    sessions_by_pr: dict[int, list[Json]] = defaultdict(list)
    sessions_by_branch: dict[str, list[Json]] = defaultdict(list)
    for s in sessions:
        for n in s['prs']:
            sessions_by_pr[n].append(s)
        if s['branch'] and s['branch'] != 'main':
            sessions_by_branch[s['branch']].append(s)

    rows: list[Json] = []
    for pr in prs:
        own = [by_sha[s] for s in pr_commits(pr) if s in by_sha and not by_sha[s]['merge']]
        worked = {s['id']: s for s in sessions_by_branch[pr['branch']]}
        mentioned = {s['id']: s for s in sessions_by_pr[pr['number']] if s['id'] not in worked}
        # Claim lines are posted on issues and, sometimes, on the PR itself.
        issue_claims = [c for i in [*pr['issues'], pr['number']] for c in claims_by_issue.get(i, [])]
        agents = Counter(c['agent'] for c in issue_claims if c['agent'])
        agent = pr['agent'] or (agents.most_common(1)[0][0] if agents else None)
        if agent is None and worked:
            agent = next(iter(worked.values()))['agent']
        named = sorted(
            {
                normalize_model(m)
                for m in [pr['agent_model'], *(c['agent_model'] for c in issue_claims if c['agent'] == agent)]
                if m and m != 'claude (unspecified)'  # bare "Claude" self-reports proved wrong (pi on glm-5.3)
            }
        )
        branch_models = sorted({m for s in worked.values() if s['agent'] == agent for m in s['models']})
        fallback = {
            'agent': agent,
            'models': named or branch_models,
            'host': pr['host'],
            'session': None,
            'evidence': 'PR agent line'
            + (' + agent-line model' if named else ' + agentsview branch session' if branch_models else ''),
        }
        contributors: dict[str, Json] = {}
        for c in own:
            c['pr'] = pr['number']
            if c['credit'] is None and agent:
                c['credit'] = fallback
            credit = c['credit'] or UNKNOWN
            e = contributors.setdefault(
                who(credit),
                {'agent': credit['agent'], 'models': credit['models'], 'commits': 0, 'lines': 0, 'evidence': set()},
            )
            e['commits'] += 1
            e['lines'] += sum(c['lines_by_area'].values())
            e['evidence'].add(credit['evidence'])
        lines = pr_lines_by_area(pr)
        if not contributors and agent:
            contributors[who(fallback)] = {
                **fallback,
                'commits': 0,
                'lines': sum(lines.values()),
                'evidence': {fallback['evidence']},
            }
        ranked = sorted(contributors.items(), key=lambda kv: (-kv[1]['lines'], -kv[1]['commits']))
        lead = ranked[0][1] if ranked else UNKNOWN
        linked = [issue_by_no[i] for i in pr['issues'] if i in issue_by_no]
        rows.append(
            {
                'pr': pr['number'],
                'title': pr['title'],
                'state': pr['state'],
                'merged_at': pr['merged_at'],
                'issues': pr['issues'],
                'issue_types': sorted({t for i in linked for t in i['types']}) or ['unlabelled'],
                'components': sorted({c for c in [*(i['component'] for i in linked), pr['title_component']] if c}),
                'branch': pr['branch'],
                'host': pr['host'],
                'agent': lead['agent'],
                'models': lead['models'],
                'model_source': ', '.join(sorted(lead['evidence'])) if ranked else None,
                'contributors': [{**v, 'who': k, 'evidence': sorted(v['evidence'])} for k, v in ranked],
                'agents_seen': sorted(set(agents) | ({pr['agent']} if pr['agent'] else set())),
                'hosts_seen': sorted({h for h in [pr['host'], *(c['host'] for c in issue_claims)] if h}),
                'primary_area': primary_area(lines) if lines else None,
                'lines_by_area': lines,
                'commits': [
                    {'sha': c['sha'][:10], 'subject': c['subject'], 'credit': who(c['credit'] or UNKNOWN)} for c in own
                ],
                'agentsview_sessions': [
                    {'id': s['id'], 'agent': s['agent'], 'host': s['host'], 'models': s['models'], 'title': s['title']}
                    for s in worked.values()
                ],
                'agentsview_mentions': [
                    {'id': s['id'], 'agent': s['agent'], 'title': s['title']} for s in mentioned.values()
                ],
            }
        )
    return rows


# --- report ------------------------------------------------------------------

UNKNOWN: Json = {'agent': None, 'models': [], 'host': None, 'session': None, 'evidence': 'none'}


def table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ['| ' + ' | '.join(headers) + ' |', '|' + '---|' * len(headers)]
    lines += ['| ' + ' | '.join(str(c).replace('|', '/') for c in r) + ' |' for r in rows]
    return '\n'.join(lines)


def who(r: Json) -> str:
    """'opencode · z-ai/glm-5.3' or 'antigravity · model not recorded'."""
    agent = r['agent'] or 'unrecorded agent'
    return f'{agent} · {", ".join(r["models"])}' if r['models'] else f'{agent} · model not recorded'


def family_key(r: Json) -> str:
    fams = sorted({model_family(m) for m in r['models']})
    return '+'.join(fams) if fams else f'{r["agent"] or "unrecorded"} (model?)'


def top(counter: Counter[str], n: int = 5) -> str:
    return ', '.join(f'{k} {v}' for k, v in counter.most_common(n))


def credit(c: Json) -> Json:
    return c['credit'] or UNKNOWN


def evidence_kind(evidence: str) -> str:
    """'hp-g2-32gb session (summary: ...) + Co-Authored-By model' -> 'hp-g2-32gb session + Co-Authored-By model'."""
    base = evidence.split(' (', 1)[0]
    return base + (' + trailer model' if evidence.endswith('Co-Authored-By model') else '')


def contributors_cell(r: Json) -> str:
    return '; '.join(f'{c["who"]} ({c["commits"]})' for c in r['contributors']) or '—'


def render(
    rows: list[Json],
    sessions: list[Json],
    claims: list[Json],
    commits: list[Json],
    issues: list[Json],
    hosts: list[Json],
) -> str:
    merged = [r for r in rows if r['state'] == 'MERGED']
    by_pr = {r['pr']: r for r in rows}
    own = [c for c in commits if not c['merge']]
    o: list[str] = ['# Agent & model map: partex', '']
    o.append(
        'Generated by `meta/build_agent_map.py`; do not edit by hand. Raw inputs are in `meta/data/` and `meta/hosts/`.'
    )
    o += ['', '## How attribution works', '']
    o.append(
        '- **Per commit**, strongest evidence first: (1) a host record in `meta/hosts/` that ties the commit to '
        'an agent session and its models (from `meta/export_host.py` on that machine, or transcribed from the '
        "host's summary on its `agentsview-<host>` branch); (2) a Claude `Co-Authored-By:` trailer, which also "
        "fills in the model when a host record lacks one; (3) the PR's `Agent Name:` line, with a model only if "
        "that line or the same agent's claim names one, or an agentsview session of that agent ran on the PR's "
        'branch. The git author name is not used: `pi agent` is the git identity on the pi5 host, whatever '
        'agent ran there. Self-reported signatures can be wrong: pi running glm-5.3 added Claude Sonnet '
        'co-author trailers (#229-#234) and signed issues as `Agent Name: Claude`, which is why a host session '
        'record outranks a trailer.'
    )
    o.append(
        '- **Per PR**, every agent · model that made a commit is listed with its commit count; the lead is the '
        'one with the most lines changed. A PR whose commits are all credited by fallback (3) is effectively '
        'PR-level attribution.'
    )
    o.append(
        "- **Issue type:** the closed issue's `bug` / `security-critical` / `enhancement` labels. "
        '**Component:** the `component:` prefix of the issue or PR title. **Code area:** lines added + '
        'deleted per area, summed over commits.'
    )
    o.append('- `model not recorded` means no source above names one. A blank never means "none".')

    o += ['', '## Host records', '']
    o.append(
        table(
            ['host', 'source', 'loaded from', 'sessions', 'commits', 'on main', 'note'],
            [
                [
                    h['host'],
                    h['source'],
                    h['loaded_from'],
                    len(h['sessions']),
                    len(h['commits']),
                    sum(1 for c in h['commits'] if c['sha'] in {x['sha'] for x in own}),
                    h.get('note', ''),
                ]
                for h in hosts
            ],
        )
    )

    o += ['', '## Coverage (non-merge commits on main)', '']
    by_agent: dict[str, list[Json]] = defaultdict(list)
    for c in own:
        by_agent[credit(c)['agent'] or 'unrecorded'].append(c)
    o.append(
        table(
            ['agent', 'commits', 'lines', 'with a model', 'evidence'],
            [
                [
                    a,
                    len(cs),
                    sum(sum(c['lines_by_area'].values()) for c in cs),
                    sum(1 for c in cs if credit(c)['models']),
                    top(Counter(evidence_kind(credit(c)['evidence']) for c in cs), 4),
                ]
                for a, cs in sorted(by_agent.items(), key=lambda kv: -len(kv[1]))
            ],
        )
    )
    o.append('')
    o.append(
        f'{len(rows)} PRs ({len(merged)} merged); {len(own)} non-merge commits on `main`; {len(sessions)} local '
        f'agentsview sessions; {len(claims)} claim comments; {sum(len(h["commits"]) for h in hosts)} commits in '
        f'host records.'
    )

    o += work_profile(merged, own, issues, claims)

    o += ['', '## Agent + model: what each worked on (commit level)', '']
    groups: dict[str, list[Json]] = defaultdict(list)
    for c in own:
        groups[who(credit(c))].append(c)
    o.append(
        table(
            ['agent · model', 'commits', 'lines', 'PRs', 'issue types', 'components', 'code areas (lines changed)'],
            [
                [
                    k,
                    len(g),
                    sum(sum(c['lines_by_area'].values()) for c in g),
                    len({c['pr'] for c in g if c['pr']}),
                    top(Counter(t for p in {c['pr'] for c in g if c['pr']} for t in by_pr[p]['issue_types'])),
                    top(Counter(x for p in {c['pr'] for c in g if c['pr']} for x in by_pr[p]['components'])),
                    top(sum_lines(g)),
                ]
                for k, g in sorted(groups.items(), key=lambda kv: -len(kv[1]))
            ],
        )
    )

    o += ['', '## Model family × issue type (merged PRs; a PR counts once per family that committed to it)', '']
    fam_type: dict[str, Counter[str]] = defaultdict(Counter)
    for r in merged:
        for fam in {family_key(c) for c in r['contributors']}:
            for t in r['issue_types']:
                fam_type[fam][t] += 1
    cols = [*ISSUE_TYPES, 'unlabelled']
    o.append(
        table(
            ['model family', *cols],
            [[f, *(c[t] or '' for t in cols)] for f, c in sorted(fam_type.items(), key=lambda kv: -kv[1].total())],
        )
    )

    o += ['', '## Model family × code area (lines changed, commit level)', '']
    fam_area: dict[str, Counter[str]] = defaultdict(Counter)
    for c in own:
        fam_area[family_key(credit(c))].update(c['lines_by_area'])
    areas = [a for a, _ in sum(fam_area.values(), Counter()).most_common()]
    o.append(
        table(
            ['model family', *areas],
            [[f, *(c[a] or '' for a in areas)] for f, c in sorted(fam_area.items(), key=lambda kv: -kv[1].total())],
        )
    )

    o += ['', '## Non-Claude agents: every PR they committed to', '']
    spotlight = [r for r in merged if any(c['agent'] not in (None, 'claude-code') for c in r['contributors'])]
    o.append(
        table(
            ['PR', 'contributors (commits)', 'evidence', 'type', 'components', 'primary area', 'title'],
            [
                [
                    pr_link(r['pr']),
                    contributors_cell(r),
                    r['model_source'] or '',
                    ', '.join(r['issue_types']),
                    ', '.join(r['components']),
                    r['primary_area'] or '',
                    r['title'],
                ]
                for r in sorted(spotlight, key=lambda r: r['pr'])
            ],
        )
    )

    o += ['', '## Named models in claims and reviews (not authorship)', '']
    o.append(
        'Claim or review comments whose agent line names a model. The agent may have claimed, reviewed, or '
        'abandoned the issue; the PR that closed it is listed with the agents that actually committed to it.'
    )
    o.append('')
    closing: dict[int, list[Json]] = defaultdict(list)
    for r in rows:
        for i in [*r['issues'], r['pr']]:
            closing[i].append(r)
    o.append(
        table(
            ['issue/PR', 'date', 'agent', 'model', 'host', 'closed by'],
            [
                [
                    f'#{c["issue"]}',
                    c['at'][:10],
                    c['agent'],
                    c['agent_model'],
                    c['host'],
                    ', '.join(f'{pr_link(r["pr"])} ({contributors_cell(r)})' for r in closing.get(c['issue'], []))
                    or 'open',
                ]
                for c in sorted(claims, key=lambda c: c['at'])
                if c['agent_model']
            ],
        )
    )

    o += ['', '## Commits by model (Co-Authored-By trailers only)', '']
    by_model = Counter(m for c in own for m in c['models'])
    by_model['(no trailer)'] = sum(1 for c in own if not c['models'])
    o.append(table(['model', 'commits'], [[m, n] for m, n in by_model.most_common()]))

    o += ['', '## Agents by host', '']
    hosts_seen: dict[str, Counter[str]] = defaultdict(Counter)
    for c in claims:
        hosts_seen[c['host']][c['agent'] or 'unrecorded'] += 1
    for r in rows:
        if r['host']:
            hosts_seen[r['host']][r['agent'] or 'unrecorded'] += 1
    o.append(table(['host', 'agents (PRs + claims)'], [[h, top(c, 8)] for h, c in sorted(hosts_seen.items())]))

    o += ['', '## Local agentsview sessions', '']
    o.append(
        table(
            ['started', 'host', 'agent', 'models', 'branch', 'PRs mentioned', 'title'],
            [
                [
                    s['started_at'][:16].replace('T', ' '),
                    s['host'],
                    s['agent'],
                    ', '.join(s['models']),
                    s['branch'] or '',
                    ', '.join(f'#{n}' for n in s['prs']),
                    s['title'] or '',
                ]
                for s in sessions
                if not s['parent']
            ],
        )
    )

    o += ['', '## Per-PR map', '']
    o.append(
        table(
            ['PR', 'merged', 'issues', 'type', 'contributors (commits)', 'host', 'primary area', 'title'],
            [
                [
                    pr_link(r['pr']),
                    (r['merged_at'] or r['state'].lower())[:10],
                    ', '.join(f'#{i}' for i in r['issues']),
                    ', '.join(r['issue_types']),
                    contributors_cell(r),
                    r['host'] or '',
                    r['primary_area'] or '',
                    r['title'],
                ]
                for r in sorted(rows, key=lambda r: r['pr'])
            ],
        )
    )
    o.append('')
    return '\n'.join(o)


BUCKETS = {
    SPEC: 'spec',
    'tests': 'tests',
    'docs': 'docs',
    'other': 'docs',
    'tooling & CI': 'tooling',
    'dependencies': 'tooling',
}


def work_profile(merged: list[Json], own: list[Json], issues: list[Json], claims: list[Json]) -> list[str]:
    """Planning & architecture vs testing, per agent, from commit lines and the issues each agent filed."""
    o = ['', '## Planning & architecture vs testing', '']
    o.append(
        'Two views per agent. **What its commits changed** (every non-merge commit on main, PR or direct): '
        f'lines in spec & architecture docs ({", ".join(sorted(SPEC_DOCS))}, docs/skills/PLAN.md, */IMPL.md), '
        'in tests/ and fixtures/, and in implementation (src/, skills/, partex.sh). **What it filed**: issues it '
        'opened, split into *planning* (design, spec, policy, refactor, milestone breakdown), *field-test* '
        '(cites a real partex run: run IDs, session logs, Logfire traces), *test-coverage* (tests/fixtures/CI), '
        'and *feature/fix*. Unsigned issues are credited to the local agentsview session open when they were '
        'created, if exactly one was.'
    )
    o.append('')
    lines: dict[str, Counter[str]] = defaultdict(Counter)
    ncommits: Counter[str] = Counter()
    for c in own:
        a = credit(c)['agent'] or 'unrecorded'
        ncommits[a] += 1
        for area, n in c['lines_by_area'].items():
            lines[a][BUCKETS.get(area, 'impl')] += n
    lead = Counter(r['agent'] or 'unrecorded' for r in merged)
    filed: dict[str, Counter[str]] = defaultdict(Counter)
    for i in issues:
        filed[i['filed_by'] or 'unrecorded'][i['kind']] += 1
    comments = Counter(c['agent'] or 'unrecorded' for c in claims)
    agents = sorted(set(ncommits) | set(filed), key=lambda a: -(ncommits[a] + filed[a].total()))

    def pct(c: Counter[str], k: str) -> str:
        return f'{100 * c[k] / c.total():.0f}%' if c.total() else ''

    o.append("### What each agent's commits changed (share of lines)")
    o.append('')
    o.append(
        table(
            ['agent', 'commits', 'PRs led', 'lines', 'spec & arch', 'tests', 'impl', 'docs', 'tooling'],
            [
                [
                    a,
                    ncommits[a],
                    lead[a],
                    lines[a].total(),
                    *(pct(lines[a], b) for b in ['spec', 'tests', 'impl', 'docs', 'tooling']),
                ]
                for a in agents
                if ncommits[a]
            ],
        )
    )
    o.append('')
    o.append('### What each agent filed (issues opened)')
    o.append('')
    kinds = ['planning', 'field-test', 'test-coverage', 'feature/fix']
    o.append(
        table(
            ['agent', 'issues filed', *kinds, 'claim/review comments'],
            [[a, filed[a].total(), *(filed[a][k] or '' for k in kinds), comments[a] or ''] for a in agents],
        )
    )
    o.append('')
    o.append('### Spec & architecture commits (≥ 25% of lines in spec docs)')
    o.append('')
    spec = [
        c
        for c in own
        if c['lines_by_area'] and c['lines_by_area'].get(SPEC, 0) / max(1, sum(c['lines_by_area'].values())) >= 0.25
    ]
    o.append(
        table(
            ['commit', 'date', 'PR', 'agent · model', 'evidence', 'spec lines', 'subject'],
            [
                [
                    c['sha'][:7],
                    c['date'][:10],
                    pr_link(c['pr']) if c['pr'] else 'direct',
                    who(credit(c)),
                    credit(c)['evidence'],
                    c['lines_by_area'][SPEC],
                    c['subject'],
                ]
                for c in reversed(spec)
            ],
        )
    )
    o.append('')
    o.append('### Field-test issues (found by running partex)')
    o.append('')
    o.append(
        table(
            ['issue', 'filed', 'agent', 'model', 'host', 'type', 'title'],
            [
                [
                    f'[#{i["number"]}](https://github.com/{REPO}/issues/{i["number"]})',
                    i['created_at'][:10],
                    i['filed_by'] or '',
                    i['filed_model'] or '',
                    i['filed_host'] or '',
                    ', '.join(i['types']),
                    i['title'],
                ]
                for i in issues
                if i['kind'] == 'field-test'
            ],
        )
    )
    return o


def sum_lines(group: list[Json]) -> Counter[str]:
    total: Counter[str] = Counter()
    for r in group:
        total.update(r['lines_by_area'])
    return total


def pr_link(n: int) -> str:
    return f'[#{n}](https://github.com/{REPO}/pull/{n})'


def dump(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=2, sort_keys=True, default=sorted) + '\n')


def main() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    sessions = agentsview_sessions()
    prs = github_prs()
    issues = github_issues()
    infer_issue_filers(issues, sessions)
    claims = github_claims()
    commits = git_commits()
    hosts = load_hosts()
    attribute_commits(commits, hosts)
    apply_host_issues(issues, hosts)
    rows = build(sessions, prs, claims, commits, issues)
    for name, obj in [
        ('agentsview_sessions', sessions),
        ('prs', prs),
        ('issues', issues),
        ('claims', claims),
        ('commits', commits),
    ]:
        dump(DATA / f'{name}.json', obj)
    dump(META / 'agent_map.json', rows)
    (META / 'AGENT_MAP.md').write_text(render(rows, sessions, claims, commits, issues, hosts))
    print(
        f'{len(rows)} PRs, {len(commits)} commits, {len(sessions)} sessions, {len(claims)} claims, '
        f'{len(issues)} issues, {len(hosts)} host records'
    )


if __name__ == '__main__':
    main()
