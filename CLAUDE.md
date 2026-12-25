# partex — agent working agreement

Minimal rules for every agent (human-run or autonomous) working in this repo. Iterate here as conventions settle. The spec is [PLAN.md](PLAN.md) (with [RUNTIME.md](RUNTIME.md) and [DEPS.md](DEPS.md)); when this file and PLAN.md disagree on design, PLAN.md wins.

## Picking up an issue

Several agents work in parallel, often on different machines. Before starting:

1. Check `git status --short --branch` and `git worktree list`. Fetch `origin/main` and prune
   stale local worktrees before creating a new one: remove clean worktrees whose branch or PR is
   already merged or closed (`git worktree remove <path>` and `git worktree prune`), leaving
   dirty, unmerged, or actively used worktrees untouched. Update `main` with `git pull --ff-only`
   in a clean checkout, or branch from `origin/main` in a separate worktree if the current checkout
   has other work.
2. Read the issue, its comments, and its **blocked by** links
   (`gh api repos/mdfranz/partex/issues/<n>/dependencies/blocked_by`). Don't start a blocked issue.
3. Check assignees, recent issue comments, open PRs and their bodies, and remote branches
   (`gh api repos/mdfranz/partex/branches`). Check PR comments for handoffs.
4. Claim it by assigning yourself and posting an issue comment with the agent identity header below.
5. Recheck recent claims and open PRs after claiming, before editing. Agents can share a GitHub
   account, so use the hostname and harness to identify each claim. If a competing claim appeared,
   coordinate on the issue before proceeding.
6. Claim one issue at a time: claim, recheck, then move on. Don't claim several issues in one batch.
7. If a claim, branch or open PR already covers the same issue, comment on the issue and let the
   earlier claim own it. Take a different issue or wait.

While working:

- Before pushing a CI fix, run the failing test by name locally and confirm it passes. Don't push a
  fix from a guess; a second cause can surface only after the push.
- When a validation rule becomes stricter, grep the tests and fixtures for requests that send the
  old shape, and update them in the same PR. A stricter rule can break a live test that the new
  tests do not cover.
- After an interrupted session or handoff, confirm the branch, working diff, and issue or PR state
  before resuming. Check which verification commands completed and rerun any whose result is uncertain.
- Comment on the issue (and on the PR, once one is open) when you are blocked, when scope
  changes, or when you find a plan contradiction. Ask there instead of guessing; don't silently
  redesign.
- Keep both the PR and the linked issue updated so monitoring agents can track development and
  review guidance: comment on the issue when you open a PR (linking it), and post a brief
  cross-linked update on **both** the PR and the linked issue when posting or addressing review
  guidance, pushing follow-up fixes, or handing off work (always with the agent identity header
  below).
- One issue = one branch `issue-<n>-<slug>` (a git worktree is fine) = one PR whose body says
  `Closes #<n>`. Never commit directly to `main`.
- Exception: small, unrelated issues may share one branch (`issue-<n>-<m>-<slug>`) and one PR. Claim
  each issue, put a `Closes #<n>` line per issue in the PR body, and say the PR bundles them. Large or
  risky issues stay in their own PR.
- Touch only the files the issue lists under **Owns**. If you must edit a shared file
  (`pyproject.toml`, `tests/conftest.py`, `cli.py`), keep the hunk minimal and say so in the PR.
- Unassign yourself and comment on both the issue and any open PR if you stop before finishing.

## Agent identification on GitHub

Start every agent-authored PR body, issue or PR comment, and PR review with these two lines:

```text
Agent hostname: <output of hostname>
Agent Name: <exact harness name>
```

Use exactly one harness name: `Claude Code`, `Codex`, `OpenCode`, `Antigravity CLI`, or `pi`.
Use the harness running the session. Earlier claims that say `Claude` mean `Claude Code`.

Put the opening agent's header at the top of the PR body, above `Closes #<n>` when present.
This applies to draft PRs and PRs without linked issues. For each claimed issue, link to its claim
comment in the PR body. After opening a PR or editing its body, use
`gh pr view <n> --json body --jq .body` to verify the published header and claim links.
For a handoff, post a comment with your own header on both the PR and the linked issue, and keep
the opening agent's header in the PR body.
If it is missing, ask the opening agent to add it.

## Environment

- Use **uv** for everything: `uv sync`, `uv run pytest`, `uv run ruff check`,
  `uv run ruff format`, `uv run ty check`. No `pip install`, no ad-hoc venvs in the repo.
  Check `uv --version` in the shell that will run verification. If it is missing, check the
  user-local install (commonly `~/.local/bin/uv`). Run checks from the issue worktree. If a
  tool or dependency prevents verification, record the exact blocked check.
- `pydantic-*`, `pydantic-monty*`, and `logfire*` resolve from PyPI through `uv.lock` (PLAN §3.1,
  DEPS §4.1, issue #13); never add `[tool.uv.sources]` path overrides, and bump them only as an
  explicit `uv.lock` change.
- uv enforces a **2-day cool-off** (`[tool.uv] exclude-newer = "2 days"` in `pyproject.toml`):
  nothing uploaded to PyPI in the last 48 hours can enter `uv.lock`, except the named Pydantic
  packages in `exclude-newer-package` (`pydantic-ai-*`, `pydantic-graph`, `pydantic-monty*`,
  `logfire*`; #107). Don't remove it or set a global override; an urgent third-party fix gets a
  reviewed per-package `exclude-newer-package` entry.
- Python floor is **3.14**: use modern syntax (PEP 695 `type` aliases and generics); never add
  `from __future__ import annotations`.
- Style: ruff, single quotes, 120 columns; ty with warnings as errors (`[tool.ty]` in `pyproject.toml`).
  Suppress with a rule-scoped `# ty: ignore[<rule>]`, never a bare ignore.

## Definition of done

- `uv run ruff check`, `uv run ruff format --check`, `uv run ty check`, `uv run pytest` all green.
- Issue acceptance checklist ticked; PR description lists anything skipped.
- Linked issue has a comment pointing to the PR, and review guidance or final status updates are
  reflected on both the PR and the issue.

## Non-negotiables

- Tests are hermetic: no non-loopback network, no real model calls, no real credentials.
- Engagement credentials are env var **names**, never values; never commit secrets.
- Only `target.py` opens sockets for engine traffic (M7 `browser.py` is the one sanctioned
  exception); only `agent_adapter/` imports `pydantic_ai_pax`; the engine is the only DB writer.
- Skills under `skills/` are data: never import or execute them.

## Git notes

- Commits in this repo are **not** signed: set `git config --local commit.gpgsign false` in
  your clone (global signing settings stay as they are). Don't block on a signing prompt.
- On headless Linux or over SSH, if `gh` hangs waiting for a desktop keyring, prefix it with
  `DBUS_SESSION_BUS_ADDRESS=/dev/null`. After a timed-out GitHub write, check whether it landed
  before retrying.
- If SSH push/fetch fails, use the gh credential helper over HTTPS:
  `git -c credential.helper= -c credential.helper='!gh auth git-credential' push https://github.com/mdfranz/partex.git <branch>`
- When creating issues do not include sensitive data including infrastructure details or other findings that could be used to infer what was being tested
- Prune finished worktrees when taking on a new task or after a PR merges (`git worktree remove <path> && git worktree prune`).
  Each worktree carries its own `.venv` (~430 MB), and `/tmp` is often RAM-backed `tmpfs` on Linux
  hosts; check `git -C <path> status --short`, merge/PR status, and running processes first so you
  never remove dirty, unmerged, or in-use worktrees.
