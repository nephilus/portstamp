# Non-mutating connection preflight — v1 recommendation

**Status:** plan for the owner's approval. Not authorization, and nothing here is implemented.
No preflight code, proof or schema exists at this head; every claim below about existing
behaviour cites the file that holds it, and every claim about future proofs is listed as a
required test, not as evidence.

## Recommended v1, in one paragraph

Preflight runs **inside the uploader, on jobd's behalf**, at the moment the operator captures a
release request. The operator enters the destination credential in the console's release-request
screen (masked, wiped after the RPC); the console sends it to jobd in one `ReleasePreflight` RPC;
jobd forwards it over the existing restricted jobd→uploader socket (peer-uid checked, in memory
only, as today's `ReleaseDeliver` does); the uploader performs a read-only, bounded check for the
destination scheme and returns a verdict plus evidence digest; jobd records the verdict in an
additive `release_preflights` table and inside the release request JSON, then discards the
credential. The approver queue lists only requests whose preflight passed and is still fresh. A
passing preflight authorizes nothing: the decision, the issued capability and delivery are
unchanged.

## The fork

Preflight must run before an approver ever sees the request, but at that point no approver
decision exists, jobd is off the network and has no destination credentials, and the uploader is
the only network path.

**Option A (recommended): the uploader preflights on jobd's behalf.** What it loses: jobd is in the
credential path for the duration of one forwarded RPC — it holds the token in memory and must not
persist it. That is already the shape of `ReleaseDeliver` (`src/protocol.rs`: the delivery token
"is held in memory only and handed to the uploader … never written to a file, an argument, an
environment value or a log"), so preflight extends an existing exposure by one RPC rather than
creating a new one. What it gains: the approver needs no destination credential (an approver who
can push is a larger authority than one who can approve), there is one network egress instead of
two, transport authentication is not duplicated, and the queue order — preflighted request, then
approval — survives intact.

**Option B: a separate approver-run tool that holds credentials.** What it loses: the queue
promise. Either the approver must run the tool per request *before* the request is presented — a
human step standing where an automated gate is claimed — or requests appear unpreflighted, and
"approvers see only executable requests" becomes false. It also puts destination credentials in
the approver's hands, and either duplicates the OCI/S3/NFS auth code or widens the uploader socket
to a second uid, which the current admission model (single `--jobd-uid`, `src/bin/uploader/server.rs`)
deliberately avoids. What it gains: jobd never touches the token.

**Position:** Option A. The residual exposure is the same one delivery already has, and it keeps
the preflight automated and out of the approver's manual path. If the owner rejects A on the
ground that jobd must not see the token even transiently, B is the only alternative, and the
"only executable requests" queue guarantee must then be dropped from the design rather than
implied.

## What the check does per scheme, and what it must never do

All checks are bounded by the uploader's existing `--request-timeout-secs` and reuse the transport
authentication already exercised by delivery. None of them writes, creates, uploads or commits.

- **OCI (`oci://`, `oci+http://`)** — a credential handshake plus a read: obtain the token for
  `repository:<name>:pull,push` through the existing challenge handling
  (`src/bin/uploader/registry.rs`), then `HEAD` the destination manifest. `200` or `404` on the
  manifest counts as reachable and authenticated (an empty repository answers 404); `401`, `403`
  and transport errors fail. Never `PUT`, `POST`, mount an upload session or push a blob.
- **S3 (`s3://bucket/prefix`)** — the `access-key-id:secret-access-key` credential signs a
  `ListObjectsV2` on the bucket/prefix (endpoint and region are uploader configuration, per
  `src/bin/uploader/s3.rs`); a signed `HeadBucket` is the fallback when listing is denied but the
  bucket is readable. The endpoint accepting the signature is the evidence. Never
  `CreateMultipartUpload`, never `UploadPart`, never `PutObject`.
- **NFS (`nfs:///absolute/path`)** — `stat` and a directory read of the export root the deployment
  mounted (`src/bin/uploader/nfs.rs` mounts nothing; the mount is deployment), reporting that the
  path exists, is a directory and is readable. Never a write probe, never a file creation, never a
  rename. Note the deliberate deviation from the handoff's "mount+stat": the uploader has no mount
  privilege, and gaining one to prove an export is reachable would be a bigger change than this
  slice; v1 proves the mounted export root instead and says so.

An unknown scheme is refused before any credential is used, exactly as
`src/bin/uploader/destination.rs` refuses one today.

## Where the result is recorded, and what the approver sees

- **Additive ledger table `release_preflights`** (insert-only, one row per attempt): request id if
  one exists, job, scheme, exact destination, verdict, evidence JSON, evidence SHA-256,
  `observed_unix`, `expires_unix`, uploader uid. A failed attempt is recorded here for audit and is
  **not** queued.
- **Inside the request:** the release request JSON gains a `preflight` block — format tag,
  preflight id, scheme, destination, verdict, evidence SHA-256, observed and expiry times — so the
  approver's signed decision, which binds `request_sha256`
  (`src/release.rs`: `ReleaseDecision.request_sha256`), covers the preflight evidence. The request
  format tag stays `portstamp-release-request/1`. The field is optional on the record so requests
  written before it still load, but capture requires it and the queue admits only requests that
  carry a passing one, so a pre-preflight record is never presented to an approver.
- **Queue:** `ReleaseQueue` lists only requests whose preflight verdict is pass, whose exact
  destination and policy id still match the live release trust, and whose `expires_unix` is in the
  future. The console line shows scheme, destination, observation time and evidence digest, so the
  approver reads what was checked without re-running anything.
- **Capture:** `ReleaseRequest` (which already refuses a destination absent from the pinned
  release trust, `src/bin/jobd/release.rs`) additionally requires a fresh passing preflight for the
  same destination and policy; without one it refuses and names the missing check. A failed
  preflight is returned to the operator with the uploader's bounded detail.

**Recommended preflight lifetime: 15 minutes** (one named constant), after which the request is
not queued and the operator re-captures. This is a product decision for the owner, not settled
here; the alternative is to reuse the 24-hour decision window, which would let an approver decide
against a reachability fact from a day earlier.

## What the request schema needs

- `preflight`: `{ format, id, scheme, destination, verdict, evidence_sha256, observed_unix,
  expires_unix }`, covered by the request digest and therefore by the decision.
- The preflight id must be single-use for a capture: one release request names one preflight id,
  and a preflight id is refused if a request already names it.
- Destination and scheme are compared exactly against the request's destination; a trust change or
  destination edit invalidates the preflight rather than silently reusing it.

## Captured credentials

The token travels console→jobd and jobd→uploader over Unix sockets with peer-uid checks, in the
existing header/message shapes, never on a command line, in an environment value, a file or a log.
It is wiped after the forward, as the console wipes its fields today
(`src/bin/terminal/model.rs`). Preflight does not cache it: delivery still asks for its credential
when the operator starts a delivery.

## Proofs this slice must add (none exists yet)

- **OCI:** against the fixture registry already used by `tests/oci.py` — a correct credential
  passes, a wrong one fails, and the fixture's request log shows no `PUT`/`POST` and no blob
  upload.
- **S3:** against the fixture endpoint in `tests/s3.py` — pass with a valid signature, failure with
  a bad key, and no `CreateMultipartUpload`, `UploadPart` or `PutObject` in the endpoint's log.
- **NFS:** a local directory — pass for a readable export root, failure for a missing or unreadable
  one, and the directory's entries and mtimes unchanged afterwards (no write).
- **jobd:** capture refused without a passing preflight; queue hides failed, stale,
  destination-changed and policy-changed preflights; import still requires the approver decision;
  a preflight id cannot be reused; the request JSON carries the block inside its digest.
- **Credentials:** after a preflight, the token appears in no ledger row, no log file and no process
  argument.
- **Roles:** in the two-account workflow only the operator may preflight, and the approver sees the
  result without ever supplying a credential.

Everything above is a test to write. Until those tests exist and CI runs them, nothing in this
plan may be described as proven — including the claim that a destination is reachable.

## Deferrals (v1 does not do these)

- No background or periodic re-preflight, no caching across requests, no retry loop.
- No preflight at delivery time in addition to the existing delivery failures.
- No mount-based NFS probe, and no new mount privilege for the uploader.
- No OCI push dry-run, no S3 write or multipart dry-run: a passing preflight never proves
  "write allowed", only "reachable and authenticated now".
- No preflight for waiver or device-allowlist flows.
- No approver-run preflight tool (that is Option B, rejected above).
- No multi-destination requests, no credential storage, no proxy support, no uploader hot reload.
- No real-destination qualification: all proofs use local fixtures, and the default-block appliance
  remains unexercised by this slice.

## Open questions for the owner

1. Accept Option A (uploader preflights on jobd's behalf) with the transient in-memory token, or
   choose Option B and drop the "only executable requests" queue guarantee?
2. Preflight lifetime: 15 minutes recommended, or the decision window?
3. Record failed preflight attempts in the ledger (recommended) or only return them to the
   operator?
