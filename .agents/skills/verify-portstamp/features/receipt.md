# Receipt

The operator exports a JSON receipt for a reported job. The receipt records the staged originals,
extracted objects, scanner configuration, coverage/disposition, report-only claim, intake media
evidence and allowlist decision evidence; jobd also keeps the durable SQLite ledger rows.

## Sub-features

- `receipt-export` exports from the reported job screen with `e` and names the written file.
- `receipt-file` writes `state/receipts/job-N-<hex>.json` with format `portstamp-receipt/1`.
- `receipt-originals` records exact staged original names, sizes and SHA-256 digests.
- `receipt-report-only` records the claim that no detections is not a clean claim.
- `receipt-ledger` keeps matching job, job_files, objects and job_scan rows in `state/ledger.sqlite3`.

## How to get to it (user POV)

- On the reported job screen in `portstamp-tui`, press `e` (from the active screen or the objects
  screen). The footer notice reads `receipt exported: job-N-<hex>.json`.
- Read the JSON under `state/receipts/` in the jobd state directory, or inspect the ledger with
  SQLite.

## Driving it with verify-portstamp

Preconditions:

- A job has reached `processing  reported` in the operator pane (see scan recipe), and any allowlist
  request/decision that must appear in `intake.device_allowlist_requests` has been imported first.
- The operator pane is `80x24`.

- **Export.** Press `e` in the operator pane (`tmux send-keys -t "$OPERATOR_PANE" e`). Wait for
  `receipt exported: job-N-<hex>.json`; the file exists in `<workspace>/state/receipts/`.
- **Read receipt.** Copy the file and parse JSON. Assert `format == "portstamp-receipt/1"`,
  `processing == "reported"`, `coverage == "complete_configured_inspection"`,
  `disposition == "awaiting_authorization"`, `claim` contains
  `no detections is not a clean claim; release requires authentic authorization; delivery evidence is recorded only after the destination confirms it`,
  `scanner.backend == "clamd"`, `scanner.engine == "1.5.4"`, `derived.status == "verified"`,
  originals match the intake file SHA-256 values, and `objects` contains the nested extracted
  `item.txt` object.
- **Read ledger.** Query `ledger.sqlite3` read-only (or read `ledger-dump.json`): `jobs` row is
  `reported`/`complete_configured_inspection`/`awaiting_authorization`, `job_files` matches the
  originals, `objects` rows are complete with `detection = 0`, `job_scan` decision is `fresh` with
  `reasons = "[]"`, and `device_grants` is empty.
- **Proof.** Save `operator-06-reported.txt`, `operator-08-receipt-exported.txt`, `receipt.json`,
  `ledger-dump.json` and `ledger.sqlite3`, plus the export command/exit-code record.

## Gotchas

- Exporting before the approver imports an allowlist decision produces a receipt showing the
  request as pending; export after the import to prove the decision evidence.
- `e` is only accepted once the job is terminal (`reported`/`failed`/`cancelled`); pressing it while
  processing does nothing silently.
- The ledger is a live SQLite file while jobd runs; read with a read-only connection and copy it
  after stopping jobd (the driver uses SQLite backup / post-stop snapshot).
- A receipt is evidence of configured inspection, not a clean certification; do not rewrite the
  claim wording in assertions.
