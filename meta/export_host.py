"""Export this machine's partex agent sessions and the commits they made to meta/hosts/<hostname>.json.

Reads the local agentsview archive (~/.agentsview/sessions.db) read-only. A commit is credited to a
session when agentsview linked it (`commit_links`) or when the session ran a `git commit` whose input
contains the commit's subject and the commit was made while the session was open.

Run on each machine from a partex checkout: `uv run python meta/export_host.py`, then commit the JSON.
meta/build_agent_map.py merges every meta/hosts/*.json, including ones on origin/agentsview-* branches.
"""

import json
import socket
import sqlite3
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DB = Path.home() / '.agentsview' / 'sessions.db'
HOST = socket.gethostname()
AGENTS = {'claude': 'claude-code', 'antigravity-cli': 'antigravity', 'antigravity': 'antigravity'}

type Json = dict[str, Any]


def run(*args: str) -> str:
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def partex_sessions() -> list[Json]:
    args = ['agentsview', 'session', 'list', '--json', '--limit', '500', '--since', '2026-11-01']
    args += ['--include-one-shot', '--include-automated', '--include-children']
    sessions: list[Json] = []
    cursor: str | None = None
    while True:
        page = json.loads(run(*args, *(['--cursor', cursor] if cursor else [])))
        sessions += page['sessions']
        cursor = page.get('next_cursor')
        if not cursor:
            break
    out: list[Json] = []
    for s in sessions:
        if s.get('project') != 'partex' and 'partex' not in (s.get('cwd') or ''):
            continue
        usage = json.loads(run('agentsview', 'session', 'usage', s['id'], '--json'))
        out.append(
            {
                'id': s['id'],
                'agent': AGENTS.get(s['agent'], s['agent']),
                'models': usage.get('models') or [],
                'started_at': s['started_at'],
                'ended_at': s.get('ended_at'),
                'branch': s.get('git_branch'),
                'title': s.get('display_name'),
                'parent': s.get('parent_session_id'),
                'cost_usd': usage.get('cost_usd'),
            }
        )
    return out


def git_commits() -> list[Json]:
    out = run('git', 'log', '--all', '--no-merges', '--format=%H%x1f%cI%x1f%s')
    return [dict(zip(('sha', 'date', 'subject'), line.split('\x1f'), strict=True)) for line in out.splitlines()]


def commit_inputs(db: sqlite3.Connection, ids: set[str]) -> dict[str, list[str]]:
    """Decoded input text of every `git commit` tool call, per session."""
    rows = db.execute("select session_id, input_json from tool_calls where input_json like '%git commit%'")
    calls: dict[str, list[str]] = {}
    for session_id, raw in rows:
        if session_id not in ids:
            continue
        try:
            text = json.dumps(json.loads(raw), ensure_ascii=False)  # undo & and friends
            text = json.loads(text) if text.startswith('"') else text
        except json.JSONDecodeError, TypeError:
            text = raw or ''
        calls.setdefault(session_id, []).append(str(text).replace('\\"', '"').replace('\\n', '\n'))
    return calls


def attribute(sessions: list[Json], commits: list[Json]) -> list[Json]:
    db = sqlite3.connect(f'file:{DB}?mode=ro', uri=True)
    by_id = {s['id']: s for s in sessions}
    found: dict[str, Json] = {}
    for session_id, sha in db.execute('select session_id, sha from commit_links'):
        if session_id in by_id:
            for c in commits:
                if c['sha'].startswith(sha):
                    found[c['sha']] = {'sha': c['sha'], 'session_id': session_id, 'evidence': 'commit_links'}
    calls = commit_inputs(db, set(by_id))
    slack = timedelta(minutes=10)
    for c in commits:
        if c['sha'] in found or len(c['subject']) < 12:
            continue
        at = utc(c['date'])
        hits = [
            sid
            for sid, texts in calls.items()
            if any(c['subject'] in t for t in texts)
            and utc(by_id[sid]['started_at']) - slack
            <= at
            <= utc(by_id[sid]['ended_at'] or by_id[sid]['started_at']) + slack
        ]
        if len(hits) == 1:
            found[c['sha']] = {'sha': c['sha'], 'session_id': hits[0], 'evidence': 'git commit tool call'}
    subjects = {c['sha']: c['subject'] for c in commits}
    return sorted(
        ({**v, 'subject': subjects[k]} for k, v in found.items()), key=lambda v: by_id[v['session_id']]['started_at']
    )


def main() -> None:
    sessions = partex_sessions()
    commits = attribute(sessions, git_commits())
    out = {
        'host': HOST,
        'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
        'source': 'meta/export_host.py over the local agentsview archive',
        'sessions': sessions,
        'commits': commits,
    }
    dest = ROOT / 'meta' / 'hosts' / f'{HOST}.json'
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(out, indent=2, sort_keys=True) + '\n')
    print(f'{dest.relative_to(ROOT)}: {len(sessions)} sessions, {len(commits)} attributed commits')


if __name__ == '__main__':
    main()
