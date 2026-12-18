# Destination scheme policy

Release authorization decisions use `portstamp-release-decision/2`: OCI is the default scheme and
needs no extra acknowledgement, while an approved S3 or NFS decision requires the approver to type
the exact scheme (`s3` or `nfs`) on the confirmation screen after the reason. The scheme is shown
beside the destination in the release queue and review screen, carried in the signed decision and
receipt, and rechecked by the verification worker; legacy `/1` decisions remain readable and valid
for OCI but never count as an S3/NFS acknowledgement.

## Sub-features

- `scheme-request` records jobd's parsed `scheme` in the captured request digest; `/2` decisions must carry both `scheme` and `acknowledged_scheme` keys (omitting `acknowledged_scheme` is refused even for `null` values).
- `scheme-display` shows `scheme <scheme>` beside the destination in the release queue and `destination: <dest> / scheme: <scheme>` on review and confirmation.
- `scheme-ack-s3nfs` requires typing the exact `s3` or `nfs` on the confirmation screen before `y` signs an approval; wrong or missing typing refuses locally and imports nothing.
- `scheme-oci-denial` needs no typed acknowledgement for OCI approval or any denial, and rejects a spurious `acknowledged_scheme`.
- `scheme-legacy` keeps stored `/1` OCI decisions valid and refuses `/1` S3/NFS decisions at import and worker verification so they must be re-decided under `/2`.
- `scheme-record-receipt` stores both fields in the signed `release_decisions` row and exports `release.scheme` plus `release.acknowledged_scheme` when present.
- `scheme-worker-recheck` checks the scheme and acknowledgement again before issuing a capability.

## How to get to it (user POV)

- Operator: in `portstamp-tui --socket PATH`, on a reported job press `l`, enter the policy-allowed
  destination and justification, and submit the release request. The jobd connection preflight
  runs first.
- Approver: launch `portstamp-tui --socket PATH --release-approver-key PATH` as the approver
  account, review the pending release queue, open a request, press `a` or `d`, type the reason and
  continue; approve with `y` or deny with `y`.
- Record evidence: jobd `ReleaseShow` / `ReleaseStatus` RPCs, the `release_decisions` table, and
  the exported receipt's `release` object.

## Driving it with verify-portstamp

Preconditions:

- Build binaries with `cargo build --locked --bins` and source pinned ClamAV via
  `source .agents/skills/verify-portstamp/scripts/env.sh` (or run `bash scripts/preflight.sh`
  once to populate the pinned cache when it is missing).
- Start jobd with `--release-trust PATH` and an uploader socket whose advertised profile names the
  exact approved destination; a two-account deployment also sets `--operator-uid` and
  `--approver-uid` and runs the console as the approver account. In single-account development
  mode the release queue hides self-captured requests, as the waiver queue does.
- The release trust file's `destinations` list contains the exact destination; the scheme comes
  from the destination (`oci://`/`oci+http://`, `s3://`, `nfs:///`). No new trust fields exist.

- **Capture a request.** As the operator, open the reported job in `portstamp-tui`, press `l`,
  enter the approved `s3://` destination and a justification, confirm, and observe the request
  recorded. `ReleaseShow` shows `"scheme":"s3"` in the request and its preflight block. The queue
  (in the two-account view) shows `scheme s3 / destination <destination>`.
- **Review.** As the approver, press `Enter` on the queue entry; scroll with `End` if needed and
  observe `destination: <destination> / scheme: s3`.
- **Refuse an unacknowledged S3 approval.** Press `a`, type a reason, press `Enter`. The
  confirmation screen shows `Sign and import release approval?` and
  `acknowledge by typing the exact scheme s3 (typed -)`. Press `y` without typing; the footer
  shows `type the exact scheme s3 to acknowledge, then y` and nothing is imported. Type `oci` and
  press `y`; the screen shows `(typed oci)` and refuses again.
- **Acknowledge and sign.** Erase `oci` (Backspace), type exactly `s3` and observe `(typed s3)`;
  press `y` and observe `Release authorization recorded.` and `Verification is pending` (wrapped
  at 80 columns). The signed decision bytes contain
  `"format":"portstamp-release-decision/2"`, `"scheme":"s3"`, and
  `"acknowledged_scheme":"s3"`; the receipt's `release` object carries `scheme` and
  `acknowledged_scheme` after the capability is verified.
- **OCI and denial.** For an OCI destination, the confirmation has no typed acknowledgement field;
  `y` signs immediately and the decision carries `"scheme":"oci"` and
  `"acknowledged_scheme":null`. For a denial, `n`/`Esc` work on the confirmation and no
  acknowledgement is requested; the decision has `acknowledged_scheme:null`.
- **Proof commands.** Run `python3 -B tests/release.py` (CI) and observe the PASS lines for
  OCI default/no-ack/spurious-ack refusal, legacy `/1` OCI acceptance and `/1` S3 import and
  worker refusal, NFS acknowledgement, S3 acknowledgement and receipt fields. Run
  `python3 -B tests/approval.py` (CI) and observe the PASS line for the real release console
  queue/review scheme display, local refusal of missing and wrong typed schemes, and the exact
  `/2` signed bytes. `python3 -B tests/release.py --roles` proves the two-account queue-change
  (live profile destination hiding) and operator/approver queue and import path; CI runs
  `tests/release.py` unprivileged and `tests/release.py --roles` as a gate with numeric UIDs
  under `sudo --preserve-env=... unshare --net`. Locally `--roles` needs root in a user namespace
  mapping three uids (or `sudo`), like `tests/approval.py --roles`.

## Gotchas

- The typed scheme prompt appears only on S3/NFS **approval**, never on OCI approval or denial,
  and only after the reason screen. Do not press `y` until the typed value matches exactly.
- On a required acknowledgement confirmation, `Esc` goes back to the reason screen; `n` is a
  typed character for `nfs`, not a cancel key.
- A `/1` decision never counts as an S3/NFS acknowledgement. If an old pending S3/NFS request is
  decided under `/1`, import and verification refuse it; re-decide it under `/2`.
- A `/2` decision must include the `acknowledged_scheme` JSON key (`null` for OCI approval or
  denial); omitting it is refused at import and by the worker.
- In single-account mode the release approver queue filters out requests captured by the same
  UID; use the two-account setup for real queue interactions, while `tests/approval.py` uses a
  protocol-faithful peer for the console proof.
- Fixtures use no real S3/NFS/OCI endpoint; real destination reachability and the human approver's
  signing on the appliance remain operator-run checks.
