# Approver console

The approver console is `portstamp-tui --socket PATH --approver-key PATH`. It is a separate TUI
surface at 80x24 that reviews the waiver queue and signs waiver decisions locally; release
decisions use `--release-approver-key`. The USB allowlist approver is the
`portstamp-device-allowlist` CLI, not this console.

## Sub-features

- `approver-open` starts the approver console with `--approver-key` and shows the queue screen.
- `approver-80x24` refuses to operate below 80x24 (`Resize to 80x24 to continue`).
- `approver-queue` loads `pending waiver requests / page 1` from jobd using `--waiver-trust`.
- `approver-account` key file must be a regular owned Ed25519 PEM at mode 0400/0600; the signed
  decision stays evidence and leaves jobs held.
- `approver-two-account` (not covered by single-account run) operator/approver role separation and
  queue filtering.

## How to get to it (user POV)

- Launch `portstamp-tui --socket PATH --approver-key PATH` as the approver account in an 80x24
  terminal.
- Select with Up/Down, page with PgUp/PgDn, `Enter` to review, `a`/`d` to approve/deny with a
  required reason, `y` to sign and record, `Esc` back, `r` refresh, `q` quit.
- For release decisions launch `portstamp-tui --socket PATH --release-approver-key PATH`.

## Driving it with verify-portstamp

Preconditions:

- `jobd` runs with `--waiver-trust FILE` matching the approver key; `--device-trust` is loaded for
  the allowlist flow.
- The console runs in its own 80x24 tmux pane with `TMUX_TMPDIR` isolated to the verification
  workspace; the harness pre-creates the `tmux-<uid>/<socket>` file path there before tmux starts.
  Inside the sandbox tmux also requires `/run/utmp` read, and `doctor.sh` verifies the harness path
  can start a session.

- **Open console.** In the approver pane run `portstamp-tui --socket "$SOCKET" --approver-key
  "$KEY"`. Wait for `PORTSTAMP / APPROVER CONSOLE`, `pending waiver requests / page 1` and the
  footer `Up/Down select  PgUp/PgDn page  Enter review  r refresh  q quit`.
- **Verify size.** Run `tmux list-panes -t verify -F '#{pane_id} #{pane_width}x#{pane_height}'`;
  both the operator and approver panes report `80x24`.
- **Observe queue.** In the single-account development run the waiver queue shows
  `No requests shown. Press r to refresh.` because jobd excludes self-captured waiver requests;
  capture `approver-01-queue-open.txt` and `approver-02-queue-after-decision.txt`. The USB allowlist
  decision happens through `portstamp-device-allowlist` CLI while this pane stays connected.
- **Quit.** Send `q`; with `remain-on-exit on` tmux reports pane dead status `0`, recorded in
  `exit-codes.txt` as `approver-tui`.
- **Proof.** Save the approver pane captures, pane-size listing in `claims.json`/`claims.txt`, and
  exit codes. For a signed waiver decision with two distinct accounts run
  `sudo --preserve-env=PORTSTAMP_CLAMSCAN,PORTSTAMP_CLAMD,PORTSTAMP_LIB_DIR unshare --net \
  python3 -B tests/approval.py --roles` on a disposable host.

## Gotchas

- The approver TUI is the waiver/release console; it has no USB allowlist review screen. Do not
  claim allowlist approval through this TUI. README documents allowlist decisions as CLI.
- In single-account development mode `waiver_queue` filters out requests from the same UID, so the
  queue is legitimately empty; a pending row needs the two-account workflow.
- The key file must be owned by the approver and mode 0400 or 0600; a group/world-readable key
  fails locally at signing and imports nothing.
- The console only operates at `width >= 80 && height >= 24`; smaller panes show the resize notice.
- Approving a waiver records evidence only; jobs stay held and nothing is released or transferred.
- With nono's pathname socket mediation, tmux fails with `Permission denied` on a missing socket
  path; never drive tmux with a fresh `TMUX_TMPDIR` without pre-creating
  `$TMUX_TMPDIR/tmux-<uid>/<socket>`. A tmux command that hangs usually means `/run/utmp` read is
  missing from the sandbox grants.
