# Contributing to ADTE

ADTE is a solo portfolio project, but every change goes through the same gates a team
would use. This file describes them, in the order a change passes through them.

## 1. One change, one branch

- Each change gets its own branch off `main` (and usually its own git worktree, a separate
  checkout, so unfinished work never mixes with another change).
- `main` is never committed to directly. It is branch-protected: a commit lands only
  through a pull request whose required checks pass, and the rule applies to admins too.
  Force pushes to `main` are disabled.

## 2. Change-controlled code

`adte/engine.py`, `adte/models.py` and `adte/adapters/` decide verdicts. Editing them needs a
recorded decision first: the scope, a rollback tag on the commit before the change, and
proof that the output of the bundled examples is byte-identical before and after
(`scripts/parity_probe.py`, plus the golden-score tests). Decisions are recorded in
[docs/DECISIONS.md](docs/DECISIONS.md). Everything else is edited freely, through the steps
below.

ADTE is recommend-only: it never executes a containment action. A change that would make it
act on a system needs an explicit decision first.

## 3. Before a commit: pre-commit hooks

`pre-commit install` once, then every commit runs:

| Hook | Catches |
|---|---|
| gitleaks | API keys, tokens and passwords in the diff |
| ruff check, ruff format | lint errors and formatting drift |
| check-pins | a Python dependency without both a lower and an upper version bound |
| check-yaml, check-toml, check-json, end-of-file, mixed line endings, large files | broken config files and stray binaries |

Hooks are never skipped (`--no-verify`).

## 4. Tests

- Run `pytest` before opening a pull request. The suite must pass.
- `tests/.min_count` is a floor: `tests/conftest.py` fails the run if fewer tests pass, so a
  test cannot quietly disappear.
- Every new test is shown to **fail on the parent commit** before it counts as proof (run it
  in a throwaway worktree of the parent). A test that passes on the old code proves nothing
  about the change.
- A pull request that changes the number of tests updates the public counts in the same pull
  request: `README.md`, `frontend/src/overview.jsx` and `docs/RUNDOWN.md`.
  `tools/check_public_claims.py` fails CI when they disagree with the real count.

## 5. Pull request and CI

CI (`.github/workflows/ci.yml`) runs on every push. Two checks are required to merge:

- **pre-commit, tests, public claims**: every hook on every file, the full test suite, and
  the public-claims check.
- **frontend build**: `npm ci` and the production esbuild bundle.

A third job (mypy and ruff's bug and security rule sets) reports but does not block.

Pull requests are squash-merged, and the branch is deleted on merge. Third-party GitHub
Actions are pinned to full commit SHAs, not tags.

## 6. Deploy

Railway deploys `main` automatically, but only after CI is green on that commit (Railway's
"Wait for CI"). After a deploy:

- `/health` answers 200 (the process is up);
- `/version` names the deployed commit, which should equal `main`;
- `/api/examples` and `/api/mitre/map` answer 200 (the app works, not just the process).

If a deploy goes wrong, follow [docs/runbooks/rollback.md](docs/runbooks/rollback.md).

## 7. Dependencies

Dependabot ([.github/dependabot.yml](.github/dependabot.yml)) opens weekly update pull
requests for Python packages, the frontend's npm packages and the pinned GitHub Actions. Each
one goes through the same CI gates as any other change and is merged by hand.

## 8. Records

- `CHANGELOG.md`: what changed, per release of work.
- `docs/DECISIONS.md`: why, for the decisions that are hard to reverse.
- `LESSONS.md`: mistakes made once, written down so they are not made twice.
- `docs/incidents/`: postmortems.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
