# Pstack readiness bootstrap evidence (2026-12-19)

Goal: make `/home/donomarchym/Work/portstamp` structurally pstack-compliant without changing
application behavior so later work units pass `check-repo-ready --ship`.

Branch: `chore/pstack-readiness` from `main` at `362393a`.
Structural commit: `241e0bd17b` (`chore(verify): move verify-portstamp helpers under scripts/ and
refresh ClamAV docs`).

## What changed

- Moved the real verify-portstamp helpers (`env.sh`, `run.sh`, `doctor.sh`, `launch.sh`,
  `teardown.sh`, `test_teardown.sh`, `verify.py`, `test_teardown.py`) under
  `.agents/skills/verify-portstamp/scripts/`, with root shims that exec/source them so the
  documented commands keep working.
- Updated `SKILL.md`, `features/README.md`, `features/scan.md`,
  `features/destination-scheme-policy.md`, `features/root-folders.md`, and `verify.py`'s
  missing-environment hint to match the legacy `/var/tmp` tree with fallback to
  `${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}` and the pinned ClamAV 1.5.4
  auto-download in `scripts/preflight.sh`.
- No Rust application code changed; `git diff --name-status main..HEAD` touches only
  `.agents/skills/verify-portstamp/` and this report.

## Before (main at 362393a)

### `check-repo-ready.sh /home/donomarchym/Work/portstamp` (ready mode)

```text
PASS: git repo: /home/donomarchym/Work/portstamp
PASS: .pstack/evidence.yml strict: true
PASS: enforce/evidence-check.mjs executable
PASS: .github/workflows/evidence.yml runs evidence-check.mjs
PASS: .github/pull_request_template.md has mandatory pstack sections
PASS: verification skill: .agents/skills/verify-portstamp/SKILL.md
PASS: feature map index: .agents/skills/verify-portstamp/features/README.md
PASS: feature map has at least one feature file
FAIL: verification skill has no helper file under .agents/skills/verify-portstamp/scripts/
PASS: SKILL.md has Launch section
PASS: SKILL.md has Doctor section
PASS: SKILL.md has Drive section
PASS: SKILL.md has Evidence section
PASS: SKILL.md has Cleanup section
PASS: SKILL.md has Helpers section
NOT READY: /home/donomarchym/Work/portstamp has 1 failure(s) (ready mode)
READY_EXIT=1
```

### `check-repo-ready.sh --ship /home/donomarchym/Work/portstamp` (ship mode)

```text
PASS: git repo: /home/donomarchym/Work/portstamp
PASS: .pstack/evidence.yml strict: true
PASS: enforce/evidence-check.mjs executable
PASS: .github/workflows/evidence.yml runs evidence-check.mjs
PASS: .github/pull_request_template.md has mandatory pstack sections
PASS: verification skill: .agents/skills/verify-portstamp/SKILL.md
PASS: feature map index: .agents/skills/verify-portstamp/features/README.md
PASS: feature map has at least one feature file
FAIL: verification skill has no helper file under .agents/skills/verify-portstamp/scripts/
PASS: SKILL.md has Launch section
PASS: SKILL.md has Doctor section
PASS: SKILL.md has Drive section
PASS: SKILL.md has Evidence section
PASS: SKILL.md has Cleanup section
PASS: SKILL.md has Helpers section
FAIL: ship mode requires a branch, current branch is main
PASS: no uncommitted tracked changes
FAIL: ship mode requires at least one commit ahead of origin/main
FAIL: no committed files under verification/artifacts/
NOT READY: /home/donomarchym/Work/portstamp has 4 failure(s) (ship mode)
SHIP_EXIT=1
```

## Command results

- `bash -n` on all 12 changed shell helpers (six root shims and six `scripts/` helpers): PASS.
- `python3 -B -m py_compile .agents/skills/verify-portstamp/scripts/verify.py
  .agents/skills/verify-portstamp/scripts/test_teardown.py`: PASS.
- `git diff --check`: PASS (no whitespace errors).
- Root shim dispatch smoke tests:
  `bash .agents/skills/verify-portstamp/run.sh --help` exited 0 and printed `usage: verify.py run`;
  `bash .agents/skills/verify-portstamp/doctor.sh --help` exited 0 and printed
  `usage: verify.py doctor`.
- Root env shim test: `bash -c 'set -u; source .agents/skills/verify-portstamp/env.sh; ...'`
  exported `PORTSTAMP_CLAMSCAN`, `PORTSTAMP_CLAMD`, and `PORTSTAMP_LIB_DIR` from the legacy tree
  present on this host.

## After (HEAD on chore/pstack-readiness)

### `check-repo-ready.sh /home/donomarchym/Work/portstamp` (ready mode)

```text
PASS: git repo: /home/donomarchym/Work/portstamp
PASS: .pstack/evidence.yml strict: true
PASS: enforce/evidence-check.mjs executable
PASS: .github/workflows/evidence.yml runs evidence-check.mjs
PASS: .github/pull_request_template.md has mandatory pstack sections
PASS: verification skill: .agents/skills/verify-portstamp/SKILL.md
PASS: feature map index: .agents/skills/verify-portstamp/features/README.md
PASS: feature map has at least one feature file
PASS: verification skill has helper files
PASS: SKILL.md has Launch section
PASS: SKILL.md has Doctor section
PASS: SKILL.md has Drive section
PASS: SKILL.md has Evidence section
PASS: SKILL.md has Cleanup section
PASS: SKILL.md has Helpers section
READY: /home/donomarchym/Work/portstamp (ready mode)
READY_EXIT=0
```

### `check-repo-ready.sh --ship /home/donomarchym/Work/portstamp` (ship mode)

```text
PASS: git repo: /home/donomarchym/Work/portstamp
PASS: .pstack/evidence.yml strict: true
PASS: enforce/evidence-check.mjs executable
PASS: .github/workflows/evidence.yml runs evidence-check.mjs
PASS: .github/pull_request_template.md has mandatory pstack sections
PASS: verification skill: .agents/skills/verify-portstamp/SKILL.md
PASS: feature map index: .agents/skills/verify-portstamp/features/README.md
PASS: feature map has at least one feature file
PASS: verification skill has helper files
PASS: SKILL.md has Launch section
PASS: SKILL.md has Doctor section
PASS: SKILL.md has Drive section
PASS: SKILL.md has Evidence section
PASS: SKILL.md has Cleanup section
PASS: SKILL.md has Helpers section
PASS: ship branch: chore/pstack-readiness
PASS: no uncommitted tracked changes
PASS: commits ahead of origin/main: 2
PASS: strict commit evidence resolves for origin/main..HEAD
PASS: committed verification artifacts exist under verification/artifacts/
READY: /home/donomarchym/Work/portstamp (ship mode)
SHIP_EXIT=0
```

Tracked tree after commits: clean (`git status --short` empty).

## NOT VERIFIED

- Bubblewrap/extraction isolation tests were not run on this laptop or inside nono.
- `dev-harness/run.sh` was not run.
- No scan proof was run (no `clamscan`/`clamd` scan, no `run.sh` scan flow).
- No mount, USB, or device tests were run.
- Full runtime `verify-portstamp` flows (`run.sh`, `doctor.sh`, `launch.sh`, `teardown.sh`) were
  not executed; only shim `--help` dispatch, `env.sh` sourcing and static/syntax checks were run.

## Denials and blockers

- No sandbox/nono denials observed.
- No push, PR, merge, or changes to `main` or other repositories were performed.
