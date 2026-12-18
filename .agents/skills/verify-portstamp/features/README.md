# Portstamp verification map

This directory is the maintained source for verifying Portstamp's user-facing behavior. Read this
index before driving the app, then use the matching feature file as the recipe.

## Baseline preconditions

- Work in the repository worktree that contains this skill; never touch another checkout.
- The wrappers source `scripts/env.sh`, which exports the pinned ClamAV 1.5.4 tools unless
  already set. It uses the legacy tree `/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local`
  when its `clamscan` exists and otherwise
  `${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}/usr/local`:
  `PORTSTAMP_CLAMSCAN=.../bin/clamscan`, `PORTSTAMP_CLAMD=.../sbin/clamd`,
  `PORTSTAMP_LIB_DIR=.../lib`. If the cached build is missing, `bash scripts/preflight.sh`
  verifies the pinned checksum and downloads ClamAV 1.5.4 into that directory; `--check` stays
  read-only.
- Build debug binaries once with `cargo build --locked --bins`; `bash
  .agents/skills/verify-portstamp/doctor.sh` checks toolchain, scanner, binaries and a tmux
  session smoke start on a pre-created socket path (private temp dir, non-destructive).
- Start each run from an isolated scratch workspace (`run.sh` or `launch.sh`). Never drive a jobd
  instance you did not start; never use the main checkout at `~/Work/portstamp`.
- `run.sh` and `launch.sh` set a private `TMUX_TMPDIR` and pre-create
  `$TMUX_TMPDIR/tmux-<uid>/<socket>` before tmux starts. Under nono's pathname socket mediation, a
  missing socket path gives `EACCES` and tmux aborts; tmux inside the sandbox also needs `/run/utmp`
  read. `doctor.sh` proves the same pre-create-and-start path works in the current sandbox.
- Use synthetic fixtures only: `dev-harness/fixtures.py` and the fixture sysfs/USBGuard helpers in
  `tests/usb.py`. No real USB device, real USBGuard, host mount, sudo or scanner host is touched.
- Require both tmux panes to report exactly `80x24`; the approver console refuses smaller areas.
- Bubblewrap cannot run inside nono (mount propagation in a nested user namespace is denied by the
  outer sandbox), so `run.sh` and scan proofs must run from an unsandboxed shell. Inside nono,
  `doctor.sh` checks the non-scan prerequisites only; never work around bwrap.

## Driving conventions

- Start every recipe from the baseline state unless its preconditions say otherwise.
- Prefer the exact TUI screens, keys and CLI commands below over coordinates; TUI keys are handled
  by `portstamp-tui` and CLI output is JSON or explicit stderr.
- Run the one-command proof with `bash .agents/skills/verify-portstamp/run.sh`; it asserts README
  claims and preserves evidence under `artifacts/verify-portstamp/<UTC>-<pid>/`.
- For one feature interactively, run `bash .agents/skills/verify-portstamp/launch.sh`, use the
  printed socket, tmux command and pane IDs, then run
  `bash .agents/skills/verify-portstamp/teardown.sh --evidence <dir>`. Teardown validates the
  per-run nonce marker in scratch and refuses stale/mismatched records before touching processes
  or paths; prove this with `bash .agents/skills/verify-portstamp/test_teardown.sh`.
- Capture the action and resulting state, not only the final screen. Keep evidence after teardown.
- Treat unexpected commands as failures: default `run.sh` must exit non-zero on the first missing
  README claim and write `failure.txt` with partial evidence.

## Proof and skip reporting

- UI proof includes the real 80x24 tmux pane capture with the console identity visible.
- CLI proof includes the command, stdout, stderr and exit code (`exit-codes.json`).
- Mutation proof includes a read-only second view: receipt JSON, ledger SQLite rows, receipt file
  or install directory.
- Record the feature ID and entry point used with every artifact.
- Report an unreachable path with the attempted command and unmet precondition; never report a
  skipped entry point as verified through another path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior.
It then uses exactly four H2 sections in this order.

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with verify-portstamp` starts with `Preconditions:` and uses labeled bullets that
   pair each user action with an exact command, key or screen and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

Keep implementation details out of the map. Name only user paths, stable handles, required state,
commands, and observable proof.

## Features

- [Intake](./intake.md) covers operator listing, selection, review, start confirmation and staging.
- [Scan and report](./scan.md) covers real ClamAV scanning, nested extraction, coverage and disposition.
- [Receipt](./receipt.md) covers console export, receipt JSON, ledger rows and report-only claims.
- [USB allowlist request and approve](./usb-allowlist.md) covers broker fixture classification, `w` capture, approver CLI sign/import and receipt evidence.
- [Approver console](./approver-console.md) covers the approver TUI at 80x24, its single-account queue state and its limits.
- [Destination scheme policy](./destination-scheme-policy.md) covers scheme display and typed S3/NFS acknowledgement in the release approver console, `decision/2` fields in the signed decision and receipt, and `/1` compatibility rules.
- [Root-folder intake and job-boundary capacity gate](./root-folders.md) covers `--intake-mode root-folders`, per-child root runs, capacity holds with retry/cancel, delivery cleanup and child advance outcomes.
