# Non-mutating connection preflight — v1 recommendation

**Status:** approved by the owner on 2026-12-16 with the four open questions decided — Option A
(uploader-owned 0600 profiles per destination), delivery using the same profile, a 15-minute
preflight lifetime, and failed attempts recorded in the additive table and never queued — and
implemented on the item 1 branch. The plan below is kept as approved; the "Proofs" section now
lists the proofs that exist and what each one shows, and the README is the authoritative
capability and qualification ledger.

## Recommended v1, in one paragraph

Destination credentials never enter jobd or the console. The uploader holds them in its own 0600
profile files, one per destination, and advertises only nonsecret profile names with their scheme
and destination. At request capture the operator picks a profile name and the destination; jobd
first checks the exact destination against the pinned release trust — the policy check, before
anything touches the network — then generates a fresh single-use nonce and asks the uploader to
preflight that profile against that exact destination. The uploader authenticates with its own
credential, performs a bounded read-only check, and returns evidence bound to the nonce. jobd
records the verdict in an additive table and inside the release request digest; the approver
queue lists only requests with a fresh passing preflight. A passing preflight authorizes nothing:
the approver decision, the issued capability and delivery are unchanged.

## Nonsecret references and where the secret lives

- **Profile file** (uploader account, mode 0600, never root-owned or world-readable): scheme,
  exact destination or destination prefix, credential material for OCI/S3 (NFS needs none), the
  endpoint/region it was written for, and for NFS the expected export as `server:/path`.
- **Profile name** is the only thing that crosses a process boundary. The console displays it,
  jobd relays it, the uploader resolves it.
- **Advertisement**: the uploader answers a list of `{name, scheme, destination}` over the
  existing peer-uid-checked socket. Names and destinations are nonsecret by construction; a
  profile that cannot be described without a secret is a configuration error and is refused at
  startup.
- Credentials are read from those files by the uploader, never passed as an argument, an
  environment value, a command line or a log line, and never stored in a ledger row.

## The fork

Preflight must run before an approver sees the request, but no decision exists yet, jobd is
off-network with no destination credentials, and the uploader is the only network path. Two
workable shapes:

**Option A (recommended): uploader-owned profiles selected by a nonsecret reference.** The
operator picks a profile at request time; jobd checks policy and forwards only the approved target
plus a fresh nonce. What it loses: the uploader becomes the single owner of destination
credentials, so profile provisioning, rotation and file permissions are deployment work with no
jobd-side audit of the secret itself; the console cannot use a credential that has no profile; and
a compromised uploader account already had network egress, now with stored secrets to match. What
it gains: the standing rule holds exactly — no destination credential is ever held by jobd or the
console; the approver needs none; and the "only executable requests" queue guarantee survives
because preflight stays automated.

**Option B: a separate uploader-only secret ingress.** A dedicated socket served by the uploader
and admitted to the operator uid carries the credential from the console straight to the uploader,
which keeps it in memory keyed by the nonce; jobd sees only the nonce and target. What it loses: a
second socket with its own admission rule and its own lifetime, a credential in console memory, and
the operator typing a secret for a check they may repeat; more surface for the same property. What
it gains: no stored secrets, only in-memory ones. It is the fallback if storing profiles is
unacceptable.

**Rejected outright:** routing the credential through jobd, even transiently, or having an approver
supply destination credentials. The first violates the standing rule; the second replaces an
automated gate with a human step and hands push-capable credentials to the reviewer. The choice is
between A and B, not between those and a compromise.

## Order of operations (the policy check comes first)

1. Operator selects a destination and a profile name in the release-request screen.
2. **jobd checks the pinned policy before any probe:** the exact destination must appear in the
   live release trust's `destinations` (`src/bin/jobd/release.rs` already refuses one that does
   not), the profile's advertised scheme and destination must match that exact string, and the
   request's manifest must be capturable. Nothing is sent to the uploader until these pass.
3. jobd generates a fresh 128-bit nonce and sends `{nonce, profile, destination}` — no secret.
4. The uploader resolves the profile, refuses a nonce it has seen, refuses a destination outside
   the profile's configured target, runs the read-only check, and returns
   `{nonce, scheme, destination, profile, verdict, evidence, evidence_sha256, observed_unix,
   expires_unix}`.
5. jobd records the attempt keyed by nonce, embeds the result in the request, and discards nothing
   secret because it never had a secret.

## What the check does per scheme, and what it must never do

All checks are bounded by the uploader's existing `--request-timeout-secs` and reuse the transport
authentication already exercised by delivery. None writes, creates, uploads or commits.

- **OCI (`oci://`, `oci+http://`)** — challenge handling and token for `repository:<name>:pull,push`
  (`src/bin/uploader/registry.rs`), then `HEAD` the destination manifest. `200` or `404` passes
  (an empty repository answers 404); `401`, `403` and transport errors fail. Never `PUT`, `POST`,
  an upload session or a blob push.
- **S3 (`s3://bucket/prefix`)** — SigV4 `ListObjectsV2` on the bucket/prefix (`s3.rs`),
  `HeadBucket` as the fallback when listing is denied but the bucket is readable. Never
  `CreateMultipartUpload`, `UploadPart` or `PutObject`.
- **NFS (`nfs:///absolute/path`)** — the deployment provides a mount or automount at that path and
  the uploader verifies the existing mount it actually opened, then stats and reads it. The
  uploader mounts nothing itself and needs no mount privilege. Scope: this delivers
  mount-validated-before-stat only; it does not mount or unmount the export, and true
  mount-and-unmount remains deferred (see Deferrals):
  1. Open the destination directory read-only, `O_DIRECTORY` (which triggers a deployment
     automount if one is configured), and keep the descriptor.
  2. Read that descriptor's mount id with `statx(STATX_MNT_ID)` (`AT_EMPTY_PATH`), so the check
     follows the descriptor's own mount rather than re-resolving a path that could be swapped,
     and does not read `/proc/self/mountinfo`.
  3. Read `/proc/self/mounts` and require an entry whose mount point resolves (via
     `statx(STATX_MNT_ID)`) to that same mount id, whose filesystem type is `nfs` or `nfs4`,
     whose source server and export path match the profile's expected export, and whose mount
     point is the destination or its ancestor.
  4. Only then `stat` and read the directory entries.
  Fail closed when the id has no matching mounts entry, the type is anything else, the server or
  export differs, or the destination is outside the mount. A readable local directory in the
  mount's place therefore fails — the readable-fallback case is a refusal, not a pass. Never a
  write probe, a file creation or a rename. This path avoids `/proc/self/mountinfo` (and
  `/proc/<pid>/fdinfo`) and reads only `/proc/self/mounts`, so it works under nono 0.83 with
  `capability_elevation` enabled, where mountinfo is policy-blocked.

An unknown scheme is refused before any credential is used, as `destination.rs` refuses one today.
Profile load validates the destination with this same scheme syntax before any profile can be
advertised, so userinfo, query or fragment components are refused at startup. Timeouts are per
HTTP request, not cumulative: OCI uses `--request-timeout-secs` (default 3600 s) for each auth,
token and `HEAD` HTTP request (including retries), and S3 uses the same value for each list/head
request. A multi-step check can therefore exceed jobd's 120 s uploader-socket read
timeout and the console's 120 s `ReleaseRequest` RPC deadline; jobd then records a jobd-side
refused row with the timeout reason while the uploader may still finish, and the console may see
the RPC timeout. Lower `--request-timeout-secs` to keep checks inside 120 s. Any transport or
uploader failure records a jobd-side refused row (`uploader_uid` 0, evidence source `jobd`) with
the bounded reason. jobd releases its
engine lock across the network preflight; a concurrent job or custody change in that window is
caught by `check_binding` at import and the worker's verification before any capability issues,
though the request record may remain for the prepared manifest. The uploader's in-memory nonce set
is defense-in-depth; durable single-use is the ledger primary key and claim.

## Where the result is recorded, and what the approver sees

- **Additive ledger table `release_preflights`** (insert-only): nonce, job, scheme, exact
  destination, profile name, verdict, evidence JSON, evidence SHA-256, uploader uid,
  `observed_unix`, `expires_unix`. Failed attempts are recorded for audit and are never queued.
- **Inside the request:** a `preflight` block — format tag, nonce, profile, scheme, destination,
  verdict, evidence SHA-256, observed and expiry times — inside the request digest, which the
  approver decision binds (`src/release.rs`: `ReleaseDecision.request_sha256`). The format tag
  stays `portstamp-release-request/1`; the field is optional on stored records so older requests
  still load, but capture requires it and the queue admits only requests that carry a passing one.
- **Queue:** only requests whose preflight passed, whose exact destination, profile and policy id
  still match live configuration and the pinned trust, and whose `expires_unix` is in the future.
  The console shows scheme, destination, profile name, observation time and evidence digest.
- **Single use:** one preflight nonce binds one capture; a second request naming the same nonce is
  refused, and a trust or destination change invalidates the preflight rather than reusing it.

**Preflight lifetime: 15 minutes** (owner decision 2026-12-16; one named constant,
`PREFLIGHT_TTL_SECS = 900`), after which the request is not queued and the operator captures
again.

## Credential principal

Owner decision (2026-12-16): `ReleaseDeliver` names the same profile and the uploader uses its
own stored credential, so preflight and delivery share one principal. jobd refuses a delivery
whose profile is not the request's preflight profile and whose destination differs; delivery does
not re-check the 15-minute preflight lifetime (that governs queue admission, and the issued
capability's expiry bounds delivery). `tests/oci.py` proves the different-profile refusal and the
same-profile delivery path.

## Proofs added and what they show

Commands: `python3 -B tests/release.py`, `python3 -B tests/s3.py`, `python3 -B tests/oci.py`,
`cargo test --locked` with the pinned ClamAV environment. CI also runs the two-account
`release.py --roles` proof with three numeric UIDs under `sudo --preserve-env=... unshare --net`;
a local run requires root in a user namespace mapping three uids.

- **OCI (`tests/oci.py::prove_preflight_read_only`, `prove_bad_token`,
  `prove_untrusted_token_issuer`, `prove_token_refusal`):** the fixture log shows only `GET`/`HEAD`
  with a `HEAD` of `/manifests/portstamp-preflight`, no `PUT`/`POST` and no blob upload; a good
  profile passes; a wrong profile credential refuses, records a refused attempt with no request
  and leaks neither secret into evidence, logs or the ledger; process arguments carry no
  credential; an untrusted token issuer and a token endpoint refusing the credentials are refused
  at preflight; a delivery naming another profile is refused; a credential refused after a
  passing preflight fails the delivery closed.
- **S3 (`tests/s3.py::prove_preflight_read_only`):** the fixture log shows signed `LIST`/`HEAD`
  only, with no multipart init, part upload, put or manifest; a profile is refused for another
  destination; a nonce is single-use; an unknown scheme is refused before any credential or
  endpoint is touched; a bad credential is refused without reaching logs or evidence and the
  profile file is 0600.
- **NFS mount verification (`src/bin/uploader/nfs.rs` unit tests):** mounts-table parsing and
  `statx(STATX_MNT_ID)` agreement between the descriptor and its mount point pass, as does a
  matching `nfs4` entry; a local filesystem, wrong server, wrong export, destination outside the
  mount point and missing mount id fail closed; a readable local directory against the real
  `/proc/self/mounts` is refused with directory entries and mtimes unchanged; an injected stat
  seam proves mismatched or missing mounts entries fail before the destination is statted. No real
  NFS server is exercised, and the uploader does not mount or unmount: appliance reachability and
  the mount itself remain operator-run checks, not automated gates.
- **Ordering (`tests/release.py::prove_preflight_ordering_and_refusal`):** a destination outside
  the pinned trust and a listed destination with an unknown scheme are refused before the fixture
  uploader records a connection; a profile not advertising the requested destination is refused
  before a preflight request is sent.
- **Nonsecret boundary (`tests/oci.py::prove_preflight_read_only` and `prove_bad_token`,
  `src/bin/uploader/profiles.rs` unit tests):** the request carries the profile name only; the
  jobd/uploader process arguments, logs, ledger and receipt provenance contain neither fixture
  secret; the profile file is 0600; 0644/0640 modes are refused; and a destination carrying
  userinfo or a query is refused at load before it can be advertised, without leaking the secret;
  `tests/s3.py` proves the real uploader process refuses to start on a 0644 profile or a
  userinfo destination without advertising or logging the secret.
- **Nonce, clock and queue (`tests/release.py`, `src/bin/jobd/ledger.rs` and
  `src/bin/jobd/rpc.rs` unit tests):** a refused verdict, a refusing profile-list or preflight
  frame, and a transport failure are recorded as attempts (`uploader_uid` 0 and evidence source
  `jobd` for jobd-side refusals) and never captured or queued; a passing preflight observed after a
  1.2-second delayed profile advertisement is accepted at capture, while a pass returned 901
  seconds after observation is refused as not fresh and records no second request; a passing
  preflight is embedded in the request digest, its nonce claimed once against a matching passing
  row (refused or mismatched rows rejected), reuse refused, a stale preflight hidden from the
  queue, and a changed live profile destination, scheme or name hidden from the queue.
- **Delivery profile (`src/release.rs` unit tests and `tests/oci.py`):** delivery accepts a
  request whose preflight is past its 15-minute queue lifetime, refuses a missing preflight block
  or a delivery naming another profile, and uses the profile's stored credential.
- **Roles (CI-run `tests/release.py --roles` and `tests/approval.py --roles`):** the release
  `--roles` proof shows only the operator captures and triggers the preflight, the approver queue
  hides a request whose live profile advertisement changes, and the approver sees scheme,
  destination, profile name and evidence digest in the queue and imports the decision without
  supplying destination credentials. The approval proof covers the waiver and device-allowlist
  role split. Both run in CI with numeric UIDs.

What is not proven: reachability of the real destination, write permission (no dry-run), a real
NFS mount or export, and anything on the production appliance; those remain operator-run checks.

## Deferrals (v1 does not do these)

- No background or periodic re-preflight, no caching across requests, no retry loop.
- No secret ingress socket (Option B) unless profiles are rejected.
- True mount-and-unmount of the NFS export is deferred: the uploader has no mount privilege and
  mounts or unmounts nothing. The deployment provides the mount or automount, visible in the
  uploader's mount namespace; preflight only validates that existing mount via `statx(STATX_MNT_ID)`
  and `/proc/self/mounts`, then stats and reads the destination, and neither preflight nor delivery
  unmounts it.
  Configuring the mount is out of this repository.
- No network probe of an export over port 2049, and no real-NFS proof in CI.
- No OCI push dry-run and no S3 write or multipart dry-run: a pass proves reachable and
  authenticated now, not "write allowed".
- No preflight for waiver or device-allowlist flows.
- No approver-supplied credentials, no profile hot reload, no multi-destination requests, no proxy
  support.
- No real-destination qualification: all proofs use local fixtures; the default-block appliance
  remains unexercised by this slice.

## Owner decisions (2026-12-16)

1. **Option A:** uploader-owned 0600 profile files per destination; the nonsecret profile name is
   the only reference crossing a process boundary, and jobd never holds a destination credential.
2. **Delivery principal:** `ReleaseDeliver` names the same profile, and the uploader resolves its
   own stored credential so preflight and delivery share one principal.
3. **Preflight lifetime:** 15 minutes, one named constant (`PREFLIGHT_TTL_SECS = 900`).
4. **Failed attempts:** recorded in the additive `release_preflights` table for audit and never
   queued.

The README records these as approved capability behavior; this plan is not a separate policy
record.
