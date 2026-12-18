---
name: verify-portstamp
description: "Verify Portstamp the way an operator and approver do: build debug binaries, start jobd and portstamp-mediad with fixture sysfs/USBGuard, drive the operator and approver TUIs at 80x24 in tmux, export a receipt, and exercise the USB allowlist request/approve flow with reviewer-openable evidence. Use when asked to verify Portstamp, prove a README claim, or run the real product end to end."
---

# Verify Portstamp

Drives the real `portstamp-jobd`, `portstamp-mediad`, `portstamp-tui`, and
`portstamp-device-allowlist` binaries. Rust unit tests are not evidence here; every proof is an
observed TUI screen, JSON receipt, SQLite ledger row, CLI output, or exit code.

## Launch

One command, from the repository root, does the whole happy path and preserves evidence:

```sh
bash .agents/skills/verify-portstamp/run.sh
```

It builds with `cargo build --locked --bins`, starts `jobd` and a real `portstamp-mediad` on an
isolated temporary workspace under `/tmp/portstamp-verify-*`, opens the operator and approver
TUIs in two 80x24 tmux panes, walks intake -> scan -> USB allowlist capture -> approver import ->
receipt export, and cleans up. It exits non-zero on the first unobserved README claim and prints
the evidence directory. Default evidence is `artifacts/verify-portstamp/<UTC>-<pid>/` (gitignored).

Pinned ClamAV 1.5.4 is required for any proof that scans. `run.sh`, `launch.sh`, and `doctor.sh`
source `env.sh`, which exports these unless already set. It uses the legacy tree
`/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local` when its `clamscan` is executable and
otherwise `${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}/usr/local`:

```sh
export PORTSTAMP_CLAMSCAN="${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}/usr/local/bin/clamscan"
export PORTSTAMP_CLAMD="${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}/usr/local/sbin/clamd"
export PORTSTAMP_LIB_DIR="${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}/usr/local/lib"
```

If the cached build is absent, `bash scripts/preflight.sh` verifies the pinned release checksum
and downloads ClamAV 1.5.4 into that directory (`bash scripts/preflight.sh --check` stays
read-only).

Sandbox limit: bubblewrap cannot run inside nono (`bwrap: Failed to make / slave: Operation not
permitted`; mount propagation in a nested user namespace is denied by the outer sandbox). The scan
step launches `clamscan` under `bwrap`, so `run.sh` and any scan proof must run from an unsandboxed
shell; inside nono use `doctor.sh` for the non-scan prerequisites. Do not try to work around
bwrap. A full unsandboxed `run.sh` pass preserves its evidence directory and exits 0.

Ready means `jobd` answers the protocol (`Active`), `mediad` answers `Ping`/`Devices`, both TUI
panes report `80x24` via `tmux list-panes`, the operator pane shows the report-only intake and
`nested.zip`, and the approver pane shows `PORTSTAMP / APPROVER CONSOLE` with
`pending waiver requests`.

For manual driving of one feature, build once and launch a kept workspace:

```sh
cargo build --locked --bins
bash .agents/skills/verify-portstamp/launch.sh
# prints socket, tmux command, pane IDs, and the teardown command
bash .agents/skills/verify-portstamp/teardown.sh --evidence <that evidence dir>
```

The launch uses an isolated scratch workspace, private tmux socket and unique file paths. Before
starting tmux, the harness sets `TMUX_TMPDIR` to its private scratch directory, creates the
`tmux-<uid>` subdirectory (0700) and pre-creates the socket file path
(`$TMUX_TMPDIR/tmux-<uid>/<socket>`). Under nono's `af_unix_mediation=pathname`, tmux's connect()
to a not-yet-existing socket path returns `EACCES` (`Permission denied`) and tmux aborts; with the
path present first, tmux replaces it with the real socket. Inside the sandbox tmux also needs read
access to `/run/utmp` (`/var/run/utmp`), which the sandbox profile must grant; without it
`new-session` hangs. The launch never touches `~/Work/portstamp` or an already-running instance.
Pass `--root-folders` to launch the root-folder intake fixture (`batch-a`, `batch-b`), and add
`--capacity-hold` to force the first child into the job-boundary `capacity_held` screen; see
`features/root-folders.md`.

## Doctor

Read-only prerequisite check; run it whenever a launch or proof looks off:

```sh
bash .agents/skills/verify-portstamp/doctor.sh
```

It checks Python 3.10+, Rust/cargo 1.88+, tmux, openssl, `/usr/bin/bwrap`, the three exported
ClamAV paths and their reported version (`ClamAV 1.5.4` for both `clamscan` and `clamd`), that a
tmux session can start on a pre-created socket path in a private temporary `TMUX_TMPDIR` (the
same path the harness uses; a 10 s timeout reports missing `/run/utmp` read or other sandbox
denial), and that the five debug binaries exist and are executable in `target/debug`
(`portstamp-jobd`, `portstamp-tui`, `portstamp-mediad`, `portstamp-device-allowlist`,
`portstamp-worker-extract`). It writes only its private temporary tmux directory and removes it.
It exits non-zero with the first missing prerequisite. Run `run.sh` or `cargo build --locked
--bins` first if it reports missing binaries.

## Drive

The fixture workspace comes from `dev-harness/fixtures.py` and `tests/usb.py`:

- Intake files: `empty.txt`, `nested.zip`, `notes.txt`, `oversized.bin`.
- `portstamp-mediad` runs with `--sysfs-root` and `--dev-root` pointing at a fixture tree built
  with `usb.attr`/`usb.add_device` from `tests/usb.py`: one blocked mass-storage device (`1-2`, no
  block child), plus composite (`1-3`), network (`1-4`), HID/non-storage (`1-5`) and hub-backed
  (`1-6.1`) devices that the broker must reject. Its `--usbguard` is the fake CLI from
  `tests/usb.py`, which only logs calls.
- Trust files: `usb.trust_file` and `usb.Keys` from `tests/usb.py` generate the Ed25519 key,
  pinned device trust file (`policy_id`, `approver`, public key, `ports: ["1-2"]`) and a waiver
  trust file so the approver TUI's queue RPC succeeds.

Operator TUI keys at 80x24 (pane `%0`, `portstamp-tui --socket PATH`):

- Intake: `c` clear selection, `j`/`k` move, `Space` select, `Enter` review, `Enter` confirm,
  `y` start. Screens show `review selection`, `Start the job for the selected files? y/n`.
- Active job: waits for `processing  reported`, `coverage    COMPLETE_CONFIGURED_INSPECTION`,
  `disposition AWAITING_AUTHORIZATION`. `w` captures the USB allowlist request and prints
  `device allowlist request <32-hex-id> recorded; ...`. `e` exports the receipt and prints
  `receipt exported: job-N-<hex>.json`. `o` opens the object tree; `d` toggles object detail.
- Approver TUI keys at 80x24 (pane `%1`, `portstamp-tui --socket PATH --approver-key PATH`):
  `r` refresh, `Enter` review, `a`/`d` decide with reason, `q` quit. README documents the USB
  allowlist approver as the CLI, not this TUI.

USB allowlist approver CLI (run against the same `jobd.sock`):

```sh
portstamp-device-allowlist --socket "$SOCKET" queue
portstamp-device-allowlist --socket "$SOCKET" show --id "$REQUEST_ID"
# sign the exact `portstamp-device-allowlist/1` body containing the request's `candidate` entry
openssl pkeyutl -sign -rawin -inkey "$APPROVER_KEY" -in allowlist.json -out allowlist.sig
portstamp-device-allowlist --socket "$SOCKET" import \
  --request "$REQUEST_ID" --allowlist allowlist.json --signature allowlist.sig \
  --out-dir "$INSTALL_DIR"
```

`run.sh` asserts the README claims observed in the real screens, receipt JSON, ledger rows and
CLI exit codes. `tests/usb.py` fixture helpers are used for the external boundary only; the real
`jobd`, `mediad`, `tui` and CLI processes are what run.

## Evidence

Each run writes to `artifacts/verify-portstamp/<UTC>-<pid>/` (or `--artifacts-dir`):

- `claims.json` / `claims.txt`: every README claim checked, PASS/FAIL and the observed value.
- `operator-01-intake.txt` ... `operator-10-objects-detail.txt`: real operator pane captures for
  intake, selection, review, start confirmation, active job, reported result, allowlist request,
  receipt export, object tree and detail.
- `approver-01-queue-open.txt`, `approver-02-queue-after-decision.txt`: real approver pane.
- `receipt.json` plus `receipts/`: exported `portstamp-receipt/1` evidence.
- `ledger-dump.json` and `ledger.sqlite3`: job, file, object, scan, allowlist request/decision and
  `device_grants` rows.
- `approver-cli-*.{command,stdout,stderr}` and `approver-cli-import*.stdout`: CLI outputs.
- `exit-codes.json` / `exit-codes.txt`: build, CLI, TUI and TUI-quit exit codes, including expected
  non-zero refusals (impostor signature, different body).
- `broker-devices.json`, `broker-status.json`, `usbguard-calls.log`, `jobd.log`, `mediad.log`,
  `teardown-selftest.txt`, `failure.txt` on failure, `environment.json`, `doctor.txt`.

Proof standards: capture the user action and resulting state, verify side effects in the receipt
and ledger alongside the screen, and treat non-zero expected refusals as evidence only when the
refusal text and unchanged ledger rows are captured. A failure writes `failure.txt` and preserves
the partial evidence.

## Cleanup

`run.sh` kills only the processes it started (`pipeline.Daemon.close`, the `mediad` handle, the
private tmux server) and removes its `/tmp/portstamp-verify-*` scratch directory. It never kills
by process name. Cleanup copies logs, the receipt and a SQLite snapshot into the evidence
directory first, then removes scratch; evidence is never deleted.

`launch.sh` leaves its workspace running until `teardown.sh --evidence <dir>` stops its exact
recorded PIDs/tmux server, copies logs/ledger/receipts to evidence, and removes the scratch
workspace. Launch creates a harness-owned marker directory child inside scratch containing a
per-run 64-hex nonce and records the marker paths and nonce in `launch.json`. Teardown validates
that marker (absolute fixed child paths, real directories/regular file, current-user ownership,
exact nonce) and the recorded process identity (each child is launched with `setsid()`, so its
pid is its recorded process-group and session id; liveness uses `kill(pid, 0)` and the group is
signalled only if `getpgid(pid)`/`getsid(pid)` still match the launch record, without reading
another process's `/proc/<pid>/*`) before stopping any PID/tmux server, copying any file, or
deleting anything. A stale or mismatched record exits non-zero and touches nothing, so a repeated
teardown after the scratch path is reused leaves the replacement directory intact. The helper
`bash .agents/skills/verify-portstamp/test_teardown.sh` proves the repeated-teardown
replacement-sentinel case and the mismatched-nonce case without foreign procfs reads. The
process-group identity check avoids foreign `/proc/<pid>/*` so teardown works under nono 0.83
`capability_elevation` on, which blocks other processes' procfs entries.

## Helpers

Real helpers live under `scripts/`; the same-named files in the skill root are shims that exec
them, so the documented commands above keep working.

- `scripts/run.sh` - one-command full happy path and assertions; default entry point.
- `scripts/doctor.sh` - non-destructive prerequisites check, including a tmux session smoke start
  on a pre-created socket path and the built-binary check.
- `scripts/launch.sh` / `scripts/teardown.sh` - start/stop a kept isolated workspace with both
  80x24 TUI panes; teardown refuses stale or mismatched owner-marker records before killing or
  deleting anything.
- `scripts/test_teardown.sh` - proves repeated teardown refuses a reused scratch path and
  preserves a replacement sentinel; also proves a mismatched nonce is rejected before changes.
- `scripts/verify.py` - the driver (`run`, `doctor`, `launch`, `teardown`).
- `scripts/env.sh` - pinned ClamAV environment exports (`PORTSTAMP_CLAMSCAN`, `PORTSTAMP_CLAMD`,
  `PORTSTAMP_LIB_DIR`) using the legacy tree when present and the preflight cache otherwise.

## What this skill cannot cover

- No real USB hardware, USBGuard daemon, host sysfs or actual mount/authorization: the media broker
  runs against fixture sysfs/dev and the fake USBGuard CLI; no `Grant`/`DeviceMount` is called, so
  the successful privileged mount path remains covered only by broker unit tests with a fake mount
  backend and appliance provisioning.
- No separate operator and approver accounts: the one-command run uses the single development
  account. The two-account role separation (operator cannot import, approver cannot capture, role
  rotation) is covered by `tests/approval.py --roles` on a disposable host with root/user
  namespace, not by this skill. The approver TUI's waiver queue is empty in the single-account
  development shape because self-captured waiver requests are excluded; USB allowlist approval is
  the CLI documented in README, not a TUI screen.
- No real scanner host or production isolation: ClamAV 1.5.4 runs pinned on this host; the Qubes /
  appliance image, real definitions import/update cadence, encrypted quarantine volume and
  signature-authenticated offline updates are not exercised.
- No release uploader, destination registry/S3/NFS qualification, connection preflight, real
  allowlist installation under `/etc/portstamp` or ST provisioning.
- No real audit-health publisher: the development unmonitored banner is expected and holds/clearance
  are not exercised.
- Host safety: fixtures only; no `sudo`, `systemctl`, `reboot`, `mkfs`, `mount`, `wipefs` or real
  device paths are touched. Do not turn this into a mount/device test on the live laptop.

Maintenance: use `/maintain-verification-skill` to keep the feature map and claims honest as
Portstamp changes. Feature recipes live in `features/README.md`.
