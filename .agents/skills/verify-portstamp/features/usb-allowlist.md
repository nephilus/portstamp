# USB allowlist request and approve

When the media broker reports exactly one attached mass-storage device that is not allowlisted, the
operator captures a request from the job screen with `w`; an approver reads the queue, signs a
`portstamp-device-allowlist/1` body off host with the pinned key, and imports it. Capture and import
record evidence only: nothing is mounted or authorized, and a blocked device's absent block node is
recorded as null.

## Sub-features

- `usb-broker-classify` real `portstamp-mediad` reads fixture sysfs, selects the one blocked
  candidate and rejects composite, network, non-storage and hub fixtures.
- `usb-unprovisioned` broker starts without an allowlist and reports every grant is refused.
- `usb-capture` operator `w` on the job screen records one pending request and names its ID; no
  grant row, no USBGuard authorization, no mount.
- `usb-request-evidence` request records port, descriptor hash, vendor/product, serial, null
  `block_device`, pinned policy/key digests and a 7-day window; candidate excludes block_device.
- `usb-approver-queue` approver CLI `queue`/`show` reads the pending request.
- `usb-approver-import` CLI verifies the detached Ed25519 signature (impostor refused), records exact
  signed bytes, digest, policy, approver label, entry count and importing uid; identical re-import
  is idempotent; a different body is refused; `--out-dir` writes 0644 install files.
- `usb-receipt-evidence` exported receipt carries `intake.device_allowlist_requests` with request
  policy/key digests, device evidence and decision evidence.

## How to get to it (user POV)

- Operator: on the reported/active job screen in `portstamp-tui`, press `w`; or run
  `portstamp-device-allowlist --socket PATH request --job N`.
- Approver: run `portstamp-device-allowlist --socket PATH queue` and `show --id ID`, sign the body
  containing the request's `candidate` entry with the pinned Ed25519 key off host, then run
  `portstamp-device-allowlist --socket PATH import --request ID --allowlist FILE --signature FILE`
  (add `--out-dir DIR` for install files).
- Broker/provisioning: `portstamp-mediad --allowlist-trust ... --allowlist ... --allowlist-signature
  ...`; jobd loads the same trust file via `--device-trust` and talks to the broker over
  `--mediad-socket`.

## Driving it with verify-portstamp

Preconditions:

- `jobd` runs with `--device-trust FILE` and `--mediad-socket SOCK`; the real `portstamp-mediad`
  runs with fixture `--sysfs-root`, `--dev-root` and fake `--usbguard` from `tests/usb.py`, with no
  allowlist provisioned. Fixture has candidate `1-2` with no block child.
- A job is reported in the operator pane; approver TUI pane is open; both panes are `80x24`.
- Pinned ClamAV exports are set if the job also scans.

- **Observe broker.** Call `Devices`/`Status` on the broker socket (the driver saves
  `broker-devices.json` and `broker-status.json`). Assert `1-2` is unlisted, not rejected,
  `block_device: null`; `1-3` rejected with `composite`, `1-4` with `network`, `1-5` with
  `mass-storage`, `1-6.1` with `hub`; `Status` is null and `mediad.log` says
  `no signed device allowlist provisioned; every grant is refused`.
- **Capture.** Press `w` in the operator pane (`tmux send-keys -t "$OPERATOR_PANE" w`). Wait for
  `device allowlist request <32-hex-id> recorded; ...`; save the pane capture. Extract the ID.
- **Check capture side effects.** Read `ledger.sqlite3`: `device_allowlist_decisions` count 0,
  `device_grants` count 0; `usbguard-calls.log` has no `allow-device` or `block-device`.
- **Approver reads queue.** Run `portstamp-device-allowlist --socket "$SOCKET" queue` and
  `show --id "$REQUEST_ID"`. Assert the request is pending, job/uid match, evidence port `1-2`,
  descriptor matches broker, `block_device` null, policy/key digests match trust/key, TTL
  `expires_unix - observed_unix == 604800`, and `candidate` parses without `block_device`.
- **Approver signs and imports.** Write `allowlist_body = {"format":"portstamp-device-allowlist/1",
  "policy_id": "<trust policy>", "issued_unix": now-60, "expires_unix": now+3600,
  "entries":[candidate]}` as exact JSON bytes; sign raw Ed25519 with `openssl pkeyutl -sign -rawin`
  using the pinned private key. First try the impostor signature: exit non-zero, stderr contains
  `signature verification failed`, zero decision rows. Then run `import` with the real signature:
  exit 0, JSON decision has exact `allowlist_sha256`, `allowlist_bytes`, `signature_hex`,
  `policy_id`, `approver`, `key_sha256`, `entries == 1`, `imported_by_uid == euid`. Re-run with
  `--out-dir DIR`: exit 0, same decision, `DIR/device-allowlist.json` and `.sig` hold exact bytes
  with mode `0644`. Try a different signed body: exit non-zero with
  `a different decision was already imported`, one decision row unchanged.
- **Export receipt and check ledger.** Press `e` in the operator pane after import; parse receipt:
  `intake.device_grants == []`, `intake.device_allowlist_requests` has one `imported` request with
  matching `policy_sha256`/`approver_key_sha256`, device evidence and decision digest/signature/
  `imported_by_uid` (entry count, no entries array); ledger has one request row, one decision row
  with exact bytes, and zero `device_grants`.
- **Proof.** Save pane capture `operator-07-allowlist-request.txt`, `request-record.json`,
  `approver-cli-*.{command,stdout,stderr}`, `imported-record.json`, `receipt.json`,
  `ledger-dump.json`, `broker-devices.json`, `usbguard-calls.log`, `exit-codes.txt`.

## Gotchas

- A captured request authorizes nothing; never call `Grant`/`DeviceMount` or attempt a real mount.
  The fixture broker is unprovisioned and the fake USBGuard CLI is only a logger.
- Capture requires exactly one unlisted, non-rejected device on a port the pinned trust file
  permits; the blocked-device fixture has no block child, so `block_device` must be null.
- The allowlist `import` command prints two JSON documents when `--out-dir` is given (record plus
  publish summary); parse the stream or parse the record from an import without `--out-dir`.
- `--out-dir` must be an absolute path; files must be regular single-link files for `--allowlist`
  and `--signature`.
- Signing is off-host by design; jobd only verifies and never holds a private key. The approver TUI
  is the waiver console; allowlist approval is the CLI. Two-account role separation requires
  `tests/approval.py --roles` on a disposable host, not this single-account skill run.
- Requests expire seven days after observation; do not hard-code an old timestamp in the body.
