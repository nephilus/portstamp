# Destination scheme policy — recommendation for owner decision

Status: proposal for the owner. Not authorization to implement. Item 3 of
`PORTSTAMP-HANDOFF-2026-12-16.md` says "OCI recommended default; S3/NFS require explicit approver
ack in the release authorization schema (scheme field checked against policy)." That sentence
fixes the scheme rule, but not the shape of the acknowledgement: where it is recorded, what the
approver sees, and whether it is per-request or standing. Those are product choices; this note
recommends a v1 and lists the deferrals.

## What the code currently does

- `ReleaseTrustFile` (`src/release.rs`) contains `policy_id`, `approver`, `public_key_pem` and an
  exact `destinations` list. It has no scheme field, allowed-scheme list or per-scheme rule.
  `ReleaseTrust::check` (`src/bin/jobd/release_trust.rs`) accepts a signed decision only when its
  `destination` exactly matches one listed destination.
- `ReleaseRequest` carries `input.destination`, the request digest and an optional preflight block;
  it has no separate scheme field. `ReleaseDecision` (`src/release.rs`) is a strict schema
  (`deny_unknown_fields`) with `request_id`, request digest, policy id, outcome, destination,
  justification and validity window; `src/bin/terminal/release_sign.rs` signs those exact bytes,
  and `release.rs::check_decision` checks the destination against the request and the pinned
  policy. There is no acknowledgement field, so an `s3://` or `nfs://` decision is currently
  accepted by signing the same fields as an OCI decision.
- Capture already uses the scheme parser: `src/bin/jobd/release.rs::prepare` requires the
  destination in the pinned list and `preflight::scheme_of` recognizes `oci`, `s3` and `nfs`;
  unknown schemes are refused before the uploader is contacted. The passing preflight block in
  the request binds `scheme` and `destination`, and the queue entry carries `scheme`, `profile`,
  evidence digest and observation/expiry times.
- The approver TUI flow is queue → review → `a`/`d` → reason → confirm (`y`). Its review and
  confirmation screens currently render the request fields and destination; they do not render a
  dedicated scheme line or ask any scheme-specific acknowledgement. Denying is the same key path
  as approving until the outcome is chosen.

## Recommended v1

**The acknowledgement is a per-request, signed field in the release decision.** OCI remains the
default with no extra acknowledgement. `s3` and `nfs` approvals require an explicit
`s3`/`nfs` acknowledgement in the approver-signed decision. The policy check is the existing
pinned exact-destination list, plus checking the signed scheme against the scheme parsed from
that destination; an unknown or mismatched scheme is refused. No standing/blanket trust-file
acknowledgement is added.

Concretely:

1. **Request:** record the parsed `scheme` in `ReleaseRequest` (computed by jobd from the
   validated destination with the existing syntax parser, not supplied by the operator). It is
   part of the request digest and must equal both the preflight scheme and the destination's
   parsed scheme.
2. **Decision schema:** add a required `scheme` field to the signed `ReleaseDecision`, repeated
   from the request like `destination`, plus `acknowledged_scheme` for the explicit approval
   acknowledgement. For an approved `s3`/`nfs` decision, `acknowledged_scheme` must equal
   `scheme`; for an OCI approval it is absent or `oci` under the chosen schema version. Denial
   does not authorize a transfer and requires no scheme acknowledgement.
3. **Policy check:** `release_trust.rs` and `check_decision` verify that the decision destination
   is pinned by policy, the decision `scheme` matches the parsed destination scheme (and the
   request and preflight scheme), and the acknowledgement rule for that scheme is satisfied. The
   verification worker rechecks the same scheme rule before issuing a capability.
4. **What the approver sees:** show the scheme explicitly in the queue/review and confirmation
   screens beside the destination. For `s3`/`nfs`, after choosing approve and entering the reason,
   require the approver to type the exact scheme (`s3` or `nfs`) on the confirmation screen before
   `y` signs; the signed decision then carries `acknowledged_scheme`. OCI approval needs no extra
   typed prompt. The recorded decision and exported receipt show the scheme and acknowledgement.
5. **Where it lives durably:** the signed decision bytes (and therefore the imported decision
   already stored in `release_decisions` and exported with the receipt) carry both fields; no new
   mutable ledger table is needed.

## The owner decisions this needs

1. **Schema evolution:** should adding the required decision fields create a
   `portstamp-release-decision/2` (recommended, so a strict old reader never mistakes an
   unacknowledged S3/NFS decision for a valid one), or keep `/1` with additive optional fields
   and explicitly grandfather old pending requests? Existing /1 decisions and stored requests need
   a stated rule.
2. **UI acknowledgement mechanism:** is typing the exact scheme on the confirmation screen (and
   showing the scheme on the review screen) the required explicit ack, or is a separate key
   toggle sufficient? Should denial ever require ack? Recommendation: approve only, typed scheme
   for S3/NFS.
3. **Policy file shape:** should the pinned trust file stay as the exact destination list with
   scheme derived from each destination (recommended smallest change), or should it gain an
   explicit per-scheme allow/ack policy (`oci`/`s3`/`nfs`, with ownership of the decision to
   permit each scheme)? The latter would also require a compatibility rule for existing trust
   files.

## Explicit deferrals

v1 does not add standing or global scheme acknowledgements, per-scheme trust-file policy fields,
a new warning wizard, changes to preflight or the uploader, scheme-specific destination
qualification, ack revocation, or any change to denial semantics. It does not add ack to waiver
or device-allowlist flows.

## Evidence

This note is a proposal only. No release schema, trust file, TUI, or proof was changed. Current
behaviour is what the existing CI proofs and unit tests cover: `tests/release.py`,
`tests/approval.py`, `tests/oci.py`, `tests/s3.py`, and the release unit tests in `src/release.rs`
and `src/bin/jobd/release.rs`. No test currently proves a scheme acknowledgement because none
exists.
