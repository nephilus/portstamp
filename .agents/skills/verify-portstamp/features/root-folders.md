# Root-folder intake and job-boundary capacity gate

`portstamp-jobd --intake-mode root-folders` treats each selected first-level subfolder under the
intake root as one child job in a durable root run, and each child job as one delivery milestone.
The run starts the next child only after the current child's delivery receipt is recorded, its
release is denied, refused or expires before delivery, or its waiver is resolved without delivery,
and only after the engine has reaped the previous worker (so a worker still releasing an open media
grant blocks advancement). Before bytes move at each child
boundary (and at a flat-intake `Start`), admission requires free space strictly greater than
`original_size + expanded_limit + audit_reserve + margin`, where `audit_reserve` is the existing
64 MiB headroom and `margin` is one scan-scratch chunk (`chunk_size`, default
`min(64 MiB, --scan-limit)`). A child that fails the gate is a durable capacity-held job with its
reason; it stops the run until the operator retries it after freeing space or cancels it.

## Sub-features

- `root-list` lists selected first-level folders in sorted order with their combined bytes; `Intake` reports `root_folders: true`.
- `root-loose-file` refuses jobd startup if the intake root contains a loose first-level file or non-directory instead of skipping it; an empty first-level folder (including hidden-only contents) also refuses startup.
- `root-review` reviews selected folders and starts the root run only after explicit confirmation.
- `root-capacity-hold` records a durable `capacity_held` job with the formula values and stops the run before staging any bytes.
- `root-retry` rechecks the same strict formula on operator Retry; it stays held if insufficient and starts staging only when it passes.
- `root-cancel` cancels a held or active child; cancelling a held child closes it and lets the run advance.
- `root-advance` advances after a child's delivery receipt is recorded, a release is denied/refused/expired, or a waiver is resolved (recording `delivered`, `denied`, `refused`, `expired`, `waived_approved` or `waived_denied`).
- `root-delivery-cleanup` deletes only the delivered job's expanded derived output files for deliveries with a committed Delivered result, records `derived_cleanups`, keeps originals and derived hashes/ancestry in ledger and receipt, and shows `deleted_after_delivery` on a later receipt export.
- `root-explicit-cleanup` leaves pre-upgrade delivered output trees untouched on startup/reap/root advance; `portstamp-cleanup --socket <jobd.sock>` reports candidates without deleting and `--apply` deletes only those output trees, recording any per-job failure (including unreadable custody/frozen-manifest candidates listed as `unreadable`) without stopping later candidates.
- `root-restart` keeps the durable run and held child across a jobd restart; restart does not auto-retry a held child.

## How to get to it (user POV)

- Start `portstamp-jobd` with `--intake-mode root-folders` and an intake directory whose first-level entries are folders. A loose file at the root makes jobd refuse to start.
- In the operator TUI, the intake screen lists folders; `Space` selects, `Enter` opens the review screen, `Enter` opens the confirmation, and `y` starts the root run. The first child opens on the active screen; `h` opens history to follow later children.
- On a capacity-held child the active screen shows `processing  capacity_held` and the detail formula. Press `t` to retry after freeing space, or `c` then `y` to cancel the held child.
- After the child's delivery receipt is recorded (through the normal release uploader flow), its release is denied, or a waiver decision resolves it, the next child starts and history lists it.
- After a delivered job, export its receipt with `e`; the receipt's derived status is `deleted_after_delivery` with the frozen file hashes, manifest digest and deletion time.

## Driving it with verify-portstamp

Preconditions:

- Build binaries with `cargo build --locked --bins` and export pinned ClamAV via
  `source .agents/skills/verify-portstamp/scripts/env.sh` (the wrappers do this; run
  `bash scripts/preflight.sh` once if the pinned cache is missing).
- `launch.sh` creates root-folder fixtures `batch-a` (`nested.zip`, `notes.txt`) and `batch-b`
  (`empty.txt`, `notes.txt`), prints `SOCKET`, `OPERATOR_PANE`, `APPROVER_PANE`, `TMUX` and a
  teardown command, and never touches another checkout.
- Interactive launches are operator/verify-run checks, not CI gates. CI proof for the same
  behavior is in `tests/root.py` and `tests/oci.py`.

- **Observe root-folder listing.** Run `bash .agents/skills/verify-portstamp/launch.sh
  --root-folders`. Capture the operator pane with the printed tmux command. The screen shows
  `intake`, `selected 0 B (0 folders)`, `[ ] batch-a` and `[ ] batch-b`; no loose top-level fixture
  file is listed.
- **Start and review.** In the operator pane press `j`, `Space`, `j`, `Space`, `Enter`. The
  review screen shows `review root folders`, `2 folders selected on this page` and both folder
  names. Press `Enter`; the confirmation shows `Start the root run for the selected folders? y/n`.
  Press `y`; the active screen shows `active job N` for `batch-a`.
- **Observe reported result.** Wait for `processing  reported` and
  `COMPLETE_CONFIGURED_INSPECTION`; press `e` and see `receipt exported: job-N-<hex>.json`.
- **Observe a capacity hold.** Run `bash .agents/skills/verify-portstamp/launch.sh --root-folders
  --capacity-hold`. Select both folders (`Space`, `j`, `Space`), review, confirm and start as
  above. The active screen shows `processing  capacity_held` and `detail      capacity hold:
  insufficient staging capacity: ...`; the full detail with free, required and the four formula
  components is on the job's `Status` reply and ledger row. No bytes were staged for that child.
- **Retry a hold.** On the held active screen press `t`; the notice shows `retry refused:
  capacity hold: insufficient staging capacity: ...` while free space is still insufficient and
  the screen stays `capacity_held`.
- **Cancel a hold.** On the held active screen press `c`, then `y`; the first child becomes
  `cancelled`, and after `h` history the next selected child `batch-b` is a new `capacity_held`
  job (job 2). Teardown with the printed command.
- **Proof commands.** Run `python3 -B tests/root.py` (CI runs the whole file) and observe the
  PASS lines for loose-file refusal, the flat strict formula, capacity hold/retry/cancel,
  restart-without-auto-retry, denied/refused/expired-release advance, active-worker release
  blocking, and waiver-resolved advance; run
  `python3 -B tests/oci.py --only prove_root_run_delivery_cleanup,prove_late_delivery_result_after_expiry_keeps_output,prove_explicit_cleanup_of_pre_upgrade_delivery,prove_pending_delivered_root_child_without_obligation_keeps_output,prove_explicit_cleanup_handles_unreadable_candidate,prove_cleanup_failure_does_not_stop_later_jobs`
  and observe the PASS lines for delivered cleanup, late-success output preservation, explicit
  report-only/`--apply` cleanup, obligationless root-child advancement, unreadable-candidate
  continuation, and per-job failure continuation.
- **Explicit cleanup command.** For a delivered job whose output tree has no cleanup row, run
  `portstamp-cleanup --socket <SOCKET>` for a report-only JSON listing (job, request, output tree
  path, files, bytes, manifest digest), then `portstamp-cleanup --socket <SOCKET> --apply` to
  delete only those output trees. The command is operator-run, not a CI gate.

## Gotchas

- First-level loose files, symlinks and other non-directories refuse root-folder startup; hidden
  dotfiles are ignored like flat intake. A first-level folder with no regular files refuses
  startup; inside a child folder nested symlinks, special files and unreadable entries are
  skipped like flat intake.
- Root-folder mode selects folders, not files. Child order is the sorted folder order, not the
  order tokens were selected in.
- The capacity formula is strict: free space equal to the requirement is refused. The existing
  `expanded_limit` is part of the requirement; the jobd default is 12 GiB (operator-overridable),
  and the verify launchers and tests pass an explicit value, including a huge `--expanded-limit`
  to force a hold on a roomy test filesystem.
- A held job has no custody job directory and no worker, and is never skipped or retried
  automatically, including after restart. `t` re-checks the formula; only `c`/`Cancel` or a later
  passing retry moves the run.
- A reported child waiting for a pending/verifying release, a retryable failed delivery, or a
  waiver decision is not terminal; denial, refusal, expiry and waiver resolution advance without
  delivery and record which outcome. The next child starts only after the engine reaps the
  previous worker. Completed delivery deletes only that job's expanded output for deliveries with
  a committed Delivered result, never originals or another job's tree. Pre-upgrade delivered
  outputs are untouched by startup/reap/root advance and require the explicit `portstamp-cleanup`
  dry run then `--apply`; a pending delivered root child without an obligation is marked
  delivered and advances without deletion. A late Delivered arriving after expiry is recorded
  Failed with no digest and leaves output intact. A cleanup failure, including an unreadable
  candidate whose custody/frozen manifest cannot be opened, is recorded per job and listed in the
  report (`unreadable` on the candidate) without stopping later candidates from being listed or
  cleaned.
- The active screen prints the detail on one 80-column line and truncates it; the full formula
  values are in the job's `Status` reply and ledger row.
