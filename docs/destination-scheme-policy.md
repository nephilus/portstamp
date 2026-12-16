# Destination scheme policy

Status: implementation specification for item 3 of `PORTSTAMP-HANDOFF-2026-12-16.md`, built to the
chief decisions of 2026-12-17 that the owner can override. OCI is the default destination scheme;
S3 and NFS approvals require an explicit, per-request approver acknowledgement in the signed
release decision. The pinned release trust keeps its exact destination list; the scheme is derived
from each destination by the existing parser and must match the decision.

## Schema evolution

The signed decision format is `portstamp-release-decision/2`. A `/2` decision requires both the
`scheme` key (repeated from the request destination's parsed scheme) and the
`acknowledged_scheme` key to be present in the signed JSON; omitting `acknowledged_scheme` is
refused even where `null` is the only permitted value. The signer emits the key explicitly with
value:

- equal to `scheme` for an approved `s3` or `nfs` decision;
- `null` for an approved `oci` decision;
- `null` for any denial, regardless of scheme.

Stored records keep their version:

- `portstamp-release-decision/1` decisions and pending `portstamp-release-request/1` requests that
  predate the request `scheme` field remain valid and readable as they were. A legacy request's
  scheme is derived from its destination.
- A `/1` decision never counts as a scheme acknowledgement for `s3` or `nfs`. A pending `s3` or
  `nfs` request decided under `/1` is refused at import and again by the verification worker; it
  must be re-decided under `/2`.
- A `/1` decision for an `oci` destination remains valid and can still be imported and verified.
- A missing or mismatched `scheme` key, a missing `acknowledged_scheme` key, a missing or wrong
  `acknowledged_scheme` on an approved `s3`/`nfs` decision, a spurious acknowledgement on an
  `oci` approval or any denial, and any unknown decision format are refused. Legacy `/1`
  decisions carrying either scheme key are also refused.

New capture records the parsed scheme in the request (`ReleaseRequest.scheme`, optional only so
old stored requests still load). jobd computes it from the validated destination with the scheme
parser; the operator does not supply it. The request digest covers the field. The preflight block
scheme must equal the destination scheme, and the request's recorded scheme must agree with both.

## Policy file and checks

`ReleaseTrustFile` keeps its pinned exact `destinations` list; there are no per-scheme policy
fields in the trust file. Unknown or mismatched schemes are refused. The destination's scheme is
derived by `src/preflight.rs::validate_destination_syntax`: `oci://`/`oci+http://` is `oci`,
`s3://` is `s3`, `nfs:///` is `nfs`.

The same rule is checked in three places:

1. `src/bin/jobd/release_trust.rs::verify` validates the signed JSON keys are present
   (`check_decision_scheme_fields`), validates the destination against the pinned list, and
   validates the `/2` scheme and acknowledgement fields.
2. `src/bin/jobd/release.rs::check_decision` checks the imported, signature-verified and
   presence-checked decision against the stored request's destination, recorded scheme and
   parsed scheme.
3. `src/bin/jobd/release.rs::run` (the verification worker) rechecks the stored signed JSON's
   required keys and the scheme and acknowledgement before issuing any capability.

Denial never requires a typed approval acknowledgement; it authorizes nothing and does not
advance delivery. Its `/2` decision still carries the required `acknowledged_scheme` key with a
`null` value.

## Approver surface and durable record

- The release approver console shows `scheme <scheme>` beside the destination in the queue and
  `destination: <dest> / scheme: <scheme>` on the review screen.
- On approval of an `s3` or `nfs` request, after the reason screen the confirmation screen shows
  `acknowledge by typing the exact scheme <scheme> (typed ...)`. The approver must type exactly
  `s3` or `nfs` on that screen before `y` signs; a wrong or missing scheme refuses locally and
  imports nothing. `Esc` returns to the reason screen. OCI approval needs no extra prompt. Denial
  needs no acknowledgement.
- The signed decision bytes carry the required `scheme` key and `acknowledged_scheme` key
  (`null` for OCI approval and denial). They are stored in the existing `release_decisions` row;
  the receipt carries `release.scheme` and, when `acknowledged_scheme` is non-null,
  `release.acknowledged_scheme`. No new mutable ledger table is added.

## Evidence

Automated and CI-run:

- `tests/release.py` (CI runs it, plus `--roles` for the two-account proof below):
  - OCI capture records `scheme: oci`; `/2` approval succeeds without acknowledgement; a `/2`
    OCI approval carrying `acknowledged_scheme` or omitting the key is refused; a `/2` decision
    missing or mixing up `scheme` is refused; OCI receipt names the scheme and omits
    acknowledgement.
  - A stored `/1` decision with no scheme fields is accepted for OCI; a `/1` S3 decision is refused
    at import and by the worker even when inserted durably; a `/1` denial or decision carrying
    scheme fields is refused.
  - NFS approval without `acknowledged_scheme: nfs`, with the key omitted, or with another scheme
    is refused; a matching NFS decision issues and its receipt carries `scheme: nfs` and
    `acknowledged_scheme: nfs`.
  - S3 approval requires `acknowledged_scheme: s3`; missing key, null, wrong, mismatched,
    spurious, denied-without-key and `/1` decisions are refused; a matching decision issues and
    its receipt carries both fields.
  - The verification worker refuses a durably inserted `/2` OCI decision whose
    `acknowledged_scheme` key is omitted, accepts one with explicit null, refuses a durably
    inserted `/1` decision with explicit null scheme fields, and accepts a `/1` OCI decision
    with both scheme keys absent.
  - Import rejects a `/2` denial with the acknowledgement key omitted and accepts explicit null;
    it rejects `/1` OCI decisions carrying explicit null scheme fields while accepting `/1` OCI
    decisions with both keys absent.
- `tests/approval.py` (CI runs the console proof): drives the real release approver TUI in an
  80x24 tmux pane against a protocol-faithful peer. It proves the queue and review screens show
  the scheme beside the destination; `y` without typing `s3` is refused locally; typing `oci` and
  pressing `y` is refused; typing `s3` and pressing `y` signs the exact
  `portstamp-release-decision/2` bytes with `scheme: s3`, `acknowledged_scheme: s3`, verifies the
  signature with the real public key, and reports the record. It also proves NFS accepts the typed
  letters `nfs` (`n` is typed, not treated as cancel), OCI approval has no typed prompt and signs
  `acknowledged_scheme: null`, and denial has no typed prompt and signs `acknowledged_scheme:
  null` (with `n` still returning to the reason screen).
- Unit tests in `src/release.rs`: `/2` OCI acceptance, `/2` S3/NFS acknowledgement required,
  wrong/missing/mismatched scheme and acknowledgement, omitted `scheme`/`acknowledged_scheme`
  JSON keys refused, legacy `/1` fields absent required and rejected when present, `oci`
  spurious ack, denial with ack, `/1` OCI acceptance, `/1` S3/NFS refusal, and legacy request
  scheme derivation; `src/bin/jobd/release.rs` covers decision binding.

CI gate: `tests/release.py --roles` proves the two-account path (operator captures/preflights, the
approver queue hides a request whose live profile destination changes, the approver queue shows
`scheme: s3`, and the approver imports `/2`). CI runs `tests/release.py` unprivileged for the
single-account proofs and `tests/release.py --roles` with three numeric UIDs under
`sudo --preserve-env=... unshare --net`; a local run without `--roles` still prints SKIP for the
two-account proof.

No real S3/NFS/OCI endpoint is required for these fixtures. Real destination qualification and
the appliance approver's human signing remain operator-run, not automated gates.

## Explicit deferrals

v1 does not add standing or global scheme acknowledgements, per-scheme trust-file policy fields,
a separate warning wizard, changes to preflight or uploader transport, scheme-specific destination
qualification, ack revocation, or any change to denial semantics. It does not add acknowledgement
to waiver or device-allowlist flows. It does not rewrite stored `/1` decisions or pending
requests.
