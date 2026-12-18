# Scan and report

A started job stages the selected originals, extracts a supported nested archive under limits, scans
the originals and derived files with the pinned ClamAV daemon, and reports coverage and disposition
without claiming malware-free certification.

## Sub-features

- `scan-stage` copies and hashes the selected originals into custody.
- `scan-extract` expands `nested.zip` (including the nested `records.tar.gz`) into the per-job tree.
- `scan-clamd` inspects originals and derived objects with the default private `clamd` backend.
- `scan-report` shows `processing  reported`, coverage and disposition in the operator console.
- `scan-disposition` reports `COMPLETE_CONFIGURED_INSPECTION` with `AWAITING_AUTHORIZATION` for the
  clean fixture, never releasing or certifying it.

## How to get to it (user POV)

- Start a job from intake (`intake` recipe) and follow the `active job N` screen in the operator
  console; press `r` to refresh, `o` to inspect objects, `q` to quit.
- Or run the full cycle once with `bash .agents/skills/verify-portstamp/run.sh`.

## Driving it with verify-portstamp

Preconditions:

- `PORTSTAMP_CLAMSCAN`, `PORTSTAMP_CLAMD` and `PORTSTAMP_LIB_DIR` are exported (the wrappers
  source `scripts/env.sh`, selecting the legacy `/var/tmp/portstamp-pinned-tools/clamav-1.5.4`
  tree when present or `${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}` otherwise;
  run `bash scripts/preflight.sh` if the cached build is missing); `doctor.sh` reports
  `ClamAV 1.5.4` for both binaries.
- jobd is running with the fixture definitions directory, `--scan-limit 65536` and the private
  pinned clamd backend; operator pane is `80x24`.

- **Start.** Use the intake recipe to select `nested.zip` and `notes.txt`, confirm and press `y`.
  The active screen shows `active job N`.
- **Wait for the report.** Poll the pane (`tmux capture-pane -p -t "$OPERATOR_PANE"`) until it
  shows `processing  reported`, `this job is finished; its state is final`,
  `coverage    COMPLETE_CONFIGURED_INSPECTION`, and `disposition AWAITING_AUTHORIZATION`.
- **Inspect objects.** Press `o`; the screen shows `objects of job N`, `nested.zip`, the derived
  ancestry and `item.txt`; press `d` and the detail panel shows `sha256`.
- **Proof.** Save the reported screen (`operator-06-reported.txt`), object captures
  (`operator-09-objects.txt`, `operator-10-objects-detail.txt`), the receipt (`receipt.json`) and
  ledger rows (`ledger-dump.json`). Assert the receipt scanner is `clamd`/`clamd_chunked` with
  engine `1.5.4`, `derived.status` is `verified`, the receipt contains the extracted `item.txt`
  object, and ledger `objects` rows are all `complete_configured_inspection` with `detection = 0`.

## Gotchas

- The wrappers select the pinned ClamAV from the legacy tree or the preflight cache; if neither
  has ClamAV 1.5.4, `doctor.sh` fails loudly. Run `bash scripts/preflight.sh` to populate the
  cache, and do not substitute the system scanner for the pinned 1.5.4 build.
- With the default `clamd` backend, a job needs a few seconds for the private daemon to load
  definitions; poll for `processing  reported`, not a fixed sleep.
- The nested archive fixture is `nested.zip`; `oversized.bin` is the partial/held case and must not
  be selected for the complete happy path.
- `AWAITING_AUTHORIZATION` is not a release or a clean certification; the report-only claim stays in
  the receipt even when coverage is complete.
