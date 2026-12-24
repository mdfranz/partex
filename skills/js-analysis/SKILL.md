---
name: js-analysis
description: >-
  Invoke when downloading full JavaScript bundles locally and analyzing them offline with
  tree-sitter for API endpoints, embedded secrets/config, build metadata, source maps,
  and risky DOM/JS sinks.
modes:
  - passive
checks:
  - js-analysis
---

# JavaScript Bundle Analysis

Download full JavaScript bundles locally (beyond the 256 KB inline capture cap) through the
scoped client and analyze them deterministically with `tree-sitter` — never execute target
JavaScript.

**Standards:** ECMA-426 (Source Map Format v3), OWASP WSTG v4.2 (`WSTG-CLNT-01` DOM-Based XSS,
`WSTG-CLNT-11` Web Messaging, `WSTG-APIT-01` GraphQL), OWASP API9:2023 (Improper Inventory
Management), CWE-798 (Hard-coded Credentials), CWE-540 (Inclusion of Sensitive Information in
Source Code), CWE-79 (DOM XSS) — full citations and URLs in
`docs/skills/gateway-and-spa-recon.md` and `docs/skills/graphql.md` §7.

## Workflow

1. **Discover assets** with `discover_js_assets` from captured HTML `<script src>` tags and
   JS `import` / `sourceMappingURL` references. Out-of-scope URLs (such as third-party CDNs)
   are listed but never fetched automatically; the operator must run `/scope add` and
   `/scope confirm` if they want to include another host.
2. **Download full bodies** with `download_asset` (GET-only, scope- and budget-gated).
   Stored artifacts are written beside the run database with mode `0600`, content-addressed
   by SHA-256, and registered as `ArtifactEvidence` (`ev_*`). The full JS body is never
   dumped into the model context.
3. **Run the deterministic check** with `run_check('js-analysis')` to parse stored
   JavaScript artifacts and emit evidence-backed findings.
4. **Source maps**: when a bundle's `sourceMappingURL` references a `.map` and that
   map has been captured in scope, download it with `download_asset` (GET-only,
   scope/budget-gated — map URLs are untrusted data) and re-run the check: it parses
   the map, re-runs the same rules over every `sourcesContent` original source, and
   upgrades the finding (`js:sourcemap-parsed`, `medium` when original source bodies
   are present). A referenced map that is out of scope, missing, or `404` stays the
   `low` `js:sourcemap` finding with a coverage note.

## Inspecting bundles with `run_code`

For questions the check does not answer (a webpack chunk map, API routes, an auth handler),
read the downloaded file under `/artifacts/<sha256>` (`list_evidence` says which file is which).
Minified output varies by bundler and version, so write each snippet to survive a miss:

- **Self-contained.** Start every snippet with its imports and define the helpers it uses. Do not
  rely on a name from an earlier call, least of all one that failed.
- **Guard before indexing.** Check that `re.search` matched before calling `.group()`, that a
  list is non-empty before `[0]` or `[-1]`, and that a `split` produced the part you want. Parse
  JSON in `try`/`except ValueError`; a webpack object literal such as `{12:"ab"}` is not JSON, so
  match its pairs with a regex.
- **Bounded output.** Print counts and a short slice of each match, never a whole minified line:
  one line can be the entire bundle.
- **A miss is a result.** Print that nothing matched, then change the pattern. Do not report an
  absence from one pattern as proof the bundle has none.

Chunk map and route summary:

```python
import re
from pathlib import Path

src = Path('/artifacts/<sha256>').read_text()
chunks = dict(re.findall(r'\b(\d+):"([0-9a-f]{6,32})"', src))
print(len(chunks), 'chunk id/hash pairs', list(chunks.items())[:10])
routes = sorted(set(re.findall(r"""["'](/(?:api|v\d+|auth|graphql)\b[^"'\s]{0,120})["']""", src)))
print(len(routes), 'routes', routes[:30])
marker = re.search(r'\.chunk\.js', src)
if marker:
    print(src[max(0, marker.start() - 200) : marker.end() + 50])
else:
    print('no .chunk.js template found')
```

Chunk URLs rebuilt from a map are untrusted data: fetch them only with `download_asset`.

## Check Mapping (`js-analysis`)

| Finding Class | Signal | Expected Severity |
|---|---|---|
| Login and session signals (`js:auth-hints`) | Header names such as `Authorization` or `X-CSRF-Token`, web-storage key names, `credentials: 'include'` or `withCredentials: true`, `Bearer` or `Basic` schemes, `document.cookie` access, and CAPTCHA / bot-challenge gate markers (`challenge-gate`: token field names, `*captcha-rejection*` headers, site-key config names, and challenge loader paths). Names only; never a value. | `info` |
| API endpoints discovered | `fetch`, `axios`, `XMLHttpRequest.open`, router `path:` literals, webpack `*.chunk.js` URLs, and `/api/` / `/*-api/` / `/<svc>/v1/` / `/auth/` / `/.well-known/` / `/graphql` literals | `info` |
| Embedded secret / credential | Secret/token/key identifiers, known token prefixes/structures, and long high-entropy tokens on innocuous identifiers (always `<redacted>`) | `medium` |
| Version / build metadata | `appVersion`, `releaseTag`, `commitSha`, `buildId`, etc. with version/commit tokens | `info` |
| `sourceMappingURL` exposed | `//# sourceMappingURL=...` or `//@ sourceMappingURL=...` comment with no captured/parsed map | `low` |
| Original source recovered from source map | downloaded-and-parsed `.map` (severity `medium` with `sourcesContent`, else `low`) | `medium` / `low` |
| Risky DOM / JS sinks | `eval`, `innerHTML`, `outerHTML`, `document.write`, `postMessage` | `low` |
| Partial / unreadable input | Truncated inline body, tree-sitter syntax errors, or missing local artifact file | `info` |

## Safety and False-Positive Rules

- **Never execute JavaScript.** Parsing uses `tree-sitter` ASTs only.
- **Untrusted URLs.** URLs extracted from JavaScript are untrusted data and are never
  fetched automatically.
- **SSRF lead boundary.** Use URL-valued examples and fetch/import features only to prioritize a
  declared or observed URL-fetch candidate. Do not spray `?url=` onto every JS endpoint. Consult
  [skills/ssrf](../ssrf/SKILL.md) for corroboration, safe candidate planning, and the callback-evidence
  boundary.
- **Redaction.** Secret values are always replaced with `<redacted>` in findings, exports,
  and model-facing summaries. Original source bodies from a source map are analyzed but
  never enter model context or finding text — only source filenames, identifiers, and
  `<redacted>` values appear.
- **Never execute.** Neither downloaded JavaScript nor source-map JSON is ever executed;
  parsing uses `tree-sitter` and `json` only.
- Consult [analysis-rules.md](reference/analysis-rules.md) for vendor/minified filtering
  and non-finding criteria.
