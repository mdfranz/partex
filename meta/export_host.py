"""Print this machine's partex agent sessions, their models, and the commits they made, as JSON.

Reads the local AgentsView archive (~/.agentsview/sessions.db) read-only, through the `agentsview` CLI
and sqlite. A commit is credited to a session when AgentsView linked it (`commit_links`), or when exactly
one session ran a `git commit` whose input contains the commit's subject while that session was open.

Run from a partex checkout: `uv run python meta/export_host.py > /tmp/<host>.json` (or `-o <path>`), and
use the output to build your `meta/agentsview-<hostname>.md` summary: per-commit agent and model is what
the cross-host map in meta/agentsview-franz-optiplex-7050.md joins on.

Output carries no session ids, titles, prompts or transcripts: sessions get labels like `claude-code-3`.
"""

import argparse
import json
import socket
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path.cwd()  # the partex checkout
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
                '_id': s['id'],
                'agent': AGENTS.get(s['agent'], s['agent']),
                'models': usage.get('models') or [],
                'started_at': s['started_at'],
                'ended_at': s.get('ended_at'),
                'branch': s.get('git_branch'),
                'subagent': bool(s.get('parent_session_id')),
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
    by_id = {s['_id']: s for s in sessions}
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


def anonymize(sessions: list[Json], commits: list[Json]) -> None:
    """Replace AgentsView session ids with per-agent labels in start order."""
    labels: dict[str, str] = {}
    counts: dict[str, int] = {}
    for s in sorted(sessions, key=lambda s: s['started_at']):
        counts[s['agent']] = counts.get(s['agent'], 0) + 1
        labels[s['_id']] = s['id'] = f'{s["agent"]}-{counts[s["agent"]]}'
    for s in sessions:
        del s['_id']
    for c in commits:
        c['session'] = labels[c.pop('session_id')]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('-o', '--output', type=Path, help='write here instead of stdout')
    args = ap.parse_args()
    sessions = partex_sessions()
    commits = attribute(sessions, git_commits())
    anonymize(sessions, commits)
    out = {
        'host': HOST,
        'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
        'source': 'export_host.py over the local AgentsView archive',
        'sessions': sessions,
        'commits': commits,
    }
    text = json.dumps(out, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.write_text(text)
    else:
        sys.stdout.write(text)
    print(f'{HOST}: {len(sessions)} sessions, {len(commits)} attributed commits', file=sys.stderr)


if __name__ == '__main__':
    main()
