# Intake

The operator console lists the local intake directory, previews capacity, lets the operator select
originals with the keyboard, reviews the selection and starts a job only after explicit
confirmation.

## Sub-features

- `intake-list` lists fixture entries with sizes and free space from the daemon.
- `intake-select` toggles one entry with `Space`, selects all with `a`, clears with `c`.
- `intake-review` moves the selection to the review screen with `Enter`.
- `intake-confirm` requires `y` on the start confirmation before anything stages.
- `intake-start` starts the job and shows the tracked active job screen.

## How to get to it (user POV)

- Launch `portstamp-tui --socket PATH` in an 80x24 terminal; the intake screen is the first screen.
- Use `j`/`k` or arrow keys to move, `Space` to select, `Enter` to review, `Enter` to confirm and
  `y` to start, `Esc`/`b` from review to go back, `h` for history, `q` to quit.

## Driving it with verify-portstamp

Preconditions:

- `run.sh` or `launch.sh` has built binaries and started jobd on an isolated fixture workspace.
- Operator pane is `80x24` and shows `PORTSTAMP  DEVELOPMENT / REPORT-ONLY` with the intake list.

- **Observe intake.** Capture the pane. Run `tmux capture-pane -p -t "$OPERATOR_PANE"` (or read
  `operator-01-intake.txt`); the screen shows `intake`, `free ... selected 0 B`, and `[ ] empty.txt`,
  `[ ] nested.zip`, `[ ] notes.txt`, `[ ] oversized.bin`.
- **Select originals.** Move to `nested.zip` and `notes.txt`, pressing `Space` on each. Run
  `tmux send-keys -t "$OPERATOR_PANE" c j Space j Space`; both lines show `[x] nested.zip` and
  `[x] notes.txt`, and the header reports `selected ... (2 files)`.
- **Review.** Press `Enter`. Run `tmux send-keys -t "$OPERATOR_PANE" Enter`; the screen shows
  `review selection`, `2 files selected on this page, ... to stage`, and both filenames.
- **Confirm.** Press `Enter` again. Run `tmux send-keys -t "$OPERATOR_PANE" Enter`; the popup reads
  `Start the job for the selected files? y/n`.
- **Start.** Press `y`. Run `tmux send-keys -t "$OPERATOR_PANE" y`; the screen switches to
  `active job N` and starts polling status.
- **Proof.** Save `operator-02-intake-selected.txt`, `operator-03-review.txt`,
  `operator-04-start-confirm.txt`, `operator-05-active-start.txt` and verify the ledger `jobs` row
  exists via `ledger-dump.json`.

## Gotchas

- `c` clears selection, not the cursor. Keys arrive one event per TUI loop iteration; wait for the
  expected screen text rather than sleeping.
- `oversized.bin` exceeds the fixture `--scan-limit 65536`; selecting it makes the job partial and
  held, not the complete happy path.
- Intake is scanned at jobd startup; adding files to the intake directory later needs `r` refresh
  and jobd re-reading the directory, so the fixture is populated before jobd starts.
- The intake preview is advisory; jobd re-checks capacity on start.
