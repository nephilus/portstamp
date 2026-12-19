# Independent verification: portstamp pstack readiness bootstrap

Date: 2026-12-19
Work unit: fresh independent read-only verification of local branch `chore/pstack-readiness` in
`/home/donomarchym/Work/portstamp` (builder report:
`verification/artifacts/2026-12-19-pstack-readiness/report.md`).
State observed: branch HEAD `d072f7085ab41bb7369c130df4a3a9eb42d9b762`; `main`
`362393af8dab97db45de841cef3b60d9c075c393`; tracked working tree clean.

## Checklist

### 1. Branch scope — PASS

Commands and output:

```text
$ git rev-parse HEAD main
d072f7085ab41bb7369c130df4a3a9eb42d9b762
362393af8dab97db45de841cef3b60d9c075c393

$ git status --porcelain
<empty>

$ git branch --show-current
chore/pstack-readiness

$ git diff --name-status main..HEAD
M	.agents/skills/verify-portstamp/SKILL.md
M	.agents/skills/verify-portstamp/doctor.sh
M	.agents/skills/verify-portstamp/env.sh
M	.agents/skills/verify-portstamp/features/README.md
M	.agents/skills/verify-portstamp/features/destination-scheme-policy.md
M	.agents/skills/verify-portstamp/features/root-folders.md
M	.agents/skills/verify-portstamp/features/scan.md
M	.agents/skills/verify-portstamp/launch.sh
M	.agents/skills/verify-portstamp/run.sh
A	.agents/skills/verify-portstamp/scripts/doctor.sh
A	.agents/skills/verify-portstamp/scripts/env.sh
A	.agents/skills/verify-portstamp/scripts/launch.sh
A	.agents/skills/verify-portstamp/scripts/run.sh
A	.agents/skills/verify-portstamp/scripts/teardown.sh
R099	.agents/skills/verify-portstamp/test_teardown.py	.agents/skills/verify-portstamp/scripts/test_teardown.py
A	.agents/skills/verify-portstamp/scripts/test_teardown.sh
R099	.agents/skills/verify-portstamp/verify.py	.agents/skills/verify-portstamp/scripts/verify.py
M	.agents/skills/verify-portstamp/teardown.sh
M	.agents/skills/verify-portstamp/test_teardown.sh
A	verification/artifacts/2026-12-19-pstack-readiness/report.md

$ git log --oneline main..HEAD
d072f70 docs(verification): add pstack readiness evidence report
241e0bd chore(verify): move verify-portstamp helpers under scripts/ and refresh ClamAV docs

$ git diff --name-only main..HEAD | grep -vE '^(\.agents/skills/verify-portstamp/|verification/artifacts/2026-12-19-pstack-readiness/report\.md$)'
none
```

No Rust app code, runtime behavior changes, unrelated files, or secrets (diff scan for common
secret patterns found none). `main` unchanged at `362393a`; tracked working tree clean.

### 2. Verification helper layout — PASS

Real helpers exist under `.agents/skills/verify-portstamp/scripts/`: `doctor.sh`, `env.sh`,
`launch.sh`, `run.sh`, `teardown.sh`, `test_teardown.py`, `test_teardown.sh`, `verify.py`.
Root shims exist for `run.sh`, `doctor.sh`, `launch.sh`, `teardown.sh`, `test_teardown.sh` (each
resolves its own directory and `exec bash "$here/scripts/<name>.sh" "$@"`) and `env.sh` (sources
`$here/scripts/env.sh` from its resolved directory).

Internal path audit:

- `scripts/{run,doctor,launch,teardown,test_teardown}.sh` compute `here` as the `scripts/`
  directory, derive `root` with `git -C "$here" rev-parse --show-toplevel`, source `$here/env.sh`
  (`scripts/env.sh`), and exec `$here/verify.py` or `$here/test_teardown.py` — all resolve inside
  `scripts/`.
- `scripts/verify.py`: `SKILL_DIR = Path(__file__).resolve().parent` (`scripts/`),
  `DEFAULT_ROOT = SKILL_DIR.parents[3]` (repo root). `SKILL_DIR` usages are
  `SKILL_DIR / "test_teardown.sh"` and `SKILL_DIR / "teardown.sh"` — both exist in `scripts/`.
  `LEGACY_CLAMAV_ROOT`, `default_pinned_clamav_root()`, and the missing-env hint agree with
  `env.sh` and `scripts/preflight.sh`.
- `scripts/test_teardown.py`: `SKILL_DIR` (`scripts/`), `DEFAULT_ROOT = SKILL_DIR.parents[3]`;
  `SKILL_DIR / "launch.sh"` and `SKILL_DIR / "teardown.sh"` exist in `scripts/`.

Commands and output:

```text
$ bash -n on all 12 shell helpers (6 root shims + 6 scripts helpers)
OK .agents/skills/verify-portstamp/run.sh
OK .agents/skills/verify-portstamp/doctor.sh
OK .agents/skills/verify-portstamp/launch.sh
OK .agents/skills/verify-portstamp/teardown.sh
OK .agents/skills/verify-portstamp/test_teardown.sh
OK .agents/skills/verify-portstamp/env.sh
OK .agents/skills/verify-portstamp/scripts/run.sh
OK .agents/skills/verify-portstamp/scripts/doctor.sh
OK .agents/skills/verify-portstamp/scripts/launch.sh
OK .agents/skills/verify-portstamp/scripts/teardown.sh
OK .agents/skills/verify-portstamp/scripts/test_teardown.sh
OK .agents/skills/verify-portstamp/scripts/env.sh

$ python3 -B -m py_compile .agents/skills/verify-portstamp/scripts/verify.py .agents/skills/verify-portstamp/scripts/test_teardown.py
PYCOMPILE_OK

$ bash .agents/skills/verify-portstamp/run.sh --help
usage: verify.py run [-h] [--artifacts-dir ARTIFACTS_DIR]
...
rc=0

$ bash .agents/skills/verify-portstamp/doctor.sh --help
usage: verify.py doctor [-h]
...
rc=0

$ bash -c 'source .agents/skills/verify-portstamp/env.sh; echo ...'
CLAMSCAN=/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local/bin/clamscan
CLAMD=/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local/sbin/clamd
LIB=/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local/lib
LD=/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local/lib
```

### 3. Docs accuracy — PASS

- `scripts/env.sh`: selects legacy `/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local` when
  `bin/clamscan` is executable, otherwise
  `${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}/usr/local`; exports
  `PORTSTAMP_CLAMSCAN`, `PORTSTAMP_CLAMD`, `PORTSTAMP_LIB_DIR` unless already set. Matches docs
  in `SKILL.md`, `features/README.md`, `features/scan.md`, `features/root-folders.md`,
  `features/destination-scheme-policy.md`.
- Repo-root `scripts/preflight.sh` exists, pins `CLAMAV_VERSION=1.5.4` with the upstream URL and
  SHA256 check, downloads to `${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}`,
  and `--check` is read-only (`fix=0`, no network/writes). Matches the documented download/check
  behavior.
- `scripts/verify.py` missing-env message: `"missing pinned ClamAV environment: ...; export them or
  run bash scripts/preflight.sh (expected under {default_pinned_clamav_root()})"` where
  `default_pinned_clamav_root()` applies the same legacy-then-cache selection.
- `features/approver-console.md` contains no stale helper-path references; documented commands
  still resolve through root shims.
- No stale `../env.sh` or old flat helper paths remain in the checked docs. (Minor nuance, not a
  contradiction: preflight may accept an existing system ClamAV 1.5.4 and skip downloading; docs
  describe the missing-cache download path.)

### 4. Mechanical gates and artifact — PASS

```text
$ bash /home/donomarchym/.agents/skills/chief-dispatch/scripts/check-repo-ready.sh /home/donomarchym/Work/portstamp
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

$ bash /home/donomarchym/.agents/skills/chief-dispatch/scripts/check-repo-ready.sh --ship /home/donomarchym/Work/portstamp
... (same 15 PASS lines) ...
PASS: ship branch: chore/pstack-readiness
PASS: no uncommitted tracked changes
PASS: commits ahead of origin/main: 2
PASS: strict commit evidence resolves for origin/main..HEAD
PASS: committed verification artifacts exist under verification/artifacts/
READY: /home/donomarchym/Work/portstamp (ship mode)
SHIP_EXIT=0

$ node enforce/evidence-check.mjs commits --repo /home/donomarchym/Work/portstamp --range main..HEAD --strict
evidence OK
EVIDENCE_EXIT=0

$ git diff --check
diff_check_rc=0
```

Every commit has resolvable `Evidence:` lines verified at its own revision:

- `241e0bd17b`: `scripts/verify.py`, `scripts/env.sh`, `SKILL.md`, `features/README.md` exist at
  that commit (`git cat-file -e` each succeeded).
- `d072f7085a`: `verification/artifacts/2026-12-19-pstack-readiness/report.md` and
  `scripts/verify.py` exist at that commit.

Builder report contains exact before/after `check-repo-ready` outputs (observed after outputs
match this run's output; before outputs show the expected helper-file and main/ship failures) and
explicit NOT VERIFIED items. Report matches branch scope and observed state.

### 5. Safety boundaries — PASS

No bwrap/extraction isolation, dev-harness, scan, mount/USB/device tests, or full runtime
verify-portstamp flows were run. No branch/main/worktree mutation, no push, no PR edits, no nono
profile changes, no denials observed. The only file written by verifier was this untracked report
at `/home/donomarchym/Work/portstamp/verify-pstack-readiness-20261219.md`.

## NOT VERIFIED

- Bubblewrap / extraction isolation and any full `run.sh` scan flow.
- `dev-harness/run.sh`, mount/USB/device tests, and real scanner host flows.
- Full runtime `verify-portstamp` flows (`run.sh`, `doctor.sh`, `launch.sh`, `teardown.sh`,
  `test_teardown.sh` beyond syntax and `--help`/`source env.sh` smoke checks).
- `scripts/preflight.sh` download path (not executed; static inspection only) and the
  `env.sh` fallback branch when the legacy tree is absent (legacy tree is present on this host;
  fallback logic verified statically).

## Blockers and denials

- None. No sandbox/nono denials observed.

VERDICT: PASS
