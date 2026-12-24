"""Rebuild an engagement file from an earlier run's stored engagement record; used by ``partex.sh --resume``.

Usage: ``python3 scripts/resume_engagement.py DB RUN_ID [--max-requests N] [--max-rps N] [--insecure]
[--recursive] [--attestation TEXT] [--target]``

Prints the engagement JSON (target, scope, authorization) for a new session that continues testing the same
target under the same written authorization; ``--target`` prints only the base URL. Reads the database read-only.

- Scope is the run's latest scope (``runs.scope_snapshot``, which carries accepted amendments), falling back to
  the engagement's scope at start.
- ``--recursive`` promotes the entries in ``scope.urls`` to ``/*`` path prefixes (refusing if the run had no URL
  list), listing each change on stderr; an entry that cannot be a prefix stays exact.
- Write authority is never carried over: ``allowed_methods`` and ``max_write_requests`` are dropped, so writes
  come back only when the operator passes ``-M``/``-w``/``-W`` again.
- TLS: the run's recorded ``tls_verify_disabled`` audit row restores its policy; ``--insecure`` turns
  verification off regardless.
- ``--max-requests``, ``--max-rps`` and ``--attestation`` override the stored values.
- Credential and role *names* are carried over from the run's ``credential_names`` audit row, so credentials
  supplied by environment variable work again (#337). Only names travel: nothing is loaded, and values entered
  during the earlier session are gone and must be supplied again.
"""

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

WRITE_SCOPE_KEYS = ('allowed_methods', 'max_write_requests')


parser = argparse.ArgumentParser()
parser.add_argument('db')
parser.add_argument('run_id')
parser.add_argument('--max-requests', type=int)
parser.add_argument('--max-rps', type=int)
parser.add_argument('--insecure', action='store_true')
parser.add_argument('--recursive', action='store_true')
parser.add_argument('--attestation')
parser.add_argument('--target', action='store_true')
args = parser.parse_args()

try:
    conn = sqlite3.connect(f'{Path(args.db).resolve().as_uri()}?mode=ro', uri=True)
    row = conn.execute(
        'SELECT e.name, e.base_url, COALESCE(r.scope_snapshot, e.scope), e.attestation, e.operator FROM runs r '
        'JOIN engagements e ON e.id = r.engagement_id WHERE r.id = ?',
        (args.run_id,),
    ).fetchone()
    tls_row = conn.execute(
        "SELECT args FROM tool_calls WHERE run_id = ? AND tool = 'tls_verify_disabled' LIMIT 1", (args.run_id,)
    ).fetchone()
    names_row = conn.execute(
        "SELECT args FROM tool_calls WHERE run_id = ? AND tool = 'credential_names' LIMIT 1", (args.run_id,)
    ).fetchone()
except sqlite3.Error as exc:
    sys.exit(f'cannot read {args.db}: {exc}')
if row is None:
    sys.exit(f'{args.run_id} has no stored engagement (a bundle run, or an unknown run): use --read-only')
name, base_url, scope_json, attestation, operator = row
if args.target:
    print(base_url)
    sys.exit(0)
scope: dict[str, Any] = json.loads(scope_json)
for key in WRITE_SCOPE_KEYS:
    scope.pop(key, None)
if args.max_requests is not None:
    scope['max_requests'] = args.max_requests
if args.max_rps is not None:
    scope['max_rps'] = args.max_rps
if args.recursive:
    raw_urls: list[str] = scope.get('urls') or []
    if not raw_urls:
        sys.exit(f'{args.run_id} has no authorized URL list to make recursive')
    from partex.scope import as_prefix  # only here: the other modes need nothing but the standard library

    promoted: list[str] = []
    for entry in raw_urls:
        prefixed = as_prefix(entry)
        if prefixed not in raw_urls:
            print(f'--recursive: {entry} -> {prefixed}', file=sys.stderr)
        elif prefixed == entry and not entry.endswith('/*'):
            print(f'--recursive: kept exact (cannot be a prefix) {entry}', file=sys.stderr)
        if prefixed not in promoted:
            promoted.append(prefixed)
    scope['urls'] = promoted
tls: dict[str, Any] | None = None
if tls_row is not None:
    recorded: dict[str, Any] = json.loads(tls_row[0])
    tls = {'verify': False}
    if not recorded.get('all_in_scope_hosts', True):
        tls['insecure_hosts'] = recorded.get('hosts', [])
if args.insecure:
    tls = {'verify': False}
engagement: dict[str, object] = {
    'schema_version': 1,
    'target': {'name': name, 'base_url': base_url},
    'scope': scope,
    'authorization': {'attestation': args.attestation or attestation, 'operator': operator},
    'suggested_checks': ['version-disclosure'],
}
if tls is not None:
    engagement['tls'] = tls
# Names of environment variables only. A record that is not a mapping of strings is ignored rather than guessed at.
if names_row is not None:
    recorded_names: dict[str, Any]
    try:
        recorded_names = json.loads(names_row[0])
    except ValueError:
        recorded_names = {}
    for key in ('credentials', 'roles'):
        names = recorded_names.get(key) if isinstance(recorded_names, dict) else None
        if (
            isinstance(names, dict)
            and names
            and all(isinstance(k, str) and isinstance(v, str) for k, v in names.items())
        ):
            engagement[key] = names
print(json.dumps(engagement))
