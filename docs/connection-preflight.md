# Non-mutating connection preflight — v1 recommendation

**Status:** plan for the owner's approval. Not authorization, and nothing here is implemented.
No preflight code, proof or schema exists at this head; every claim below about existing
behaviour cites the file that holds it, and every claim about future proofs is listed as a
required test, not as evidence.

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
  exact destination or destination prefix, credential material for OCI/S3 (NFS needs none), and
  the endpoint/region it was written for.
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
- **NFS (`nfs:///absolute/path`)** — `stat` and a directory read of the export root the deployment
  mounted (`nfs.rs` mounts nothing; the mount is deployment). Never a write probe, a file
  creation or a rename. This deliberately does not satisfy the handoff's "mount+stat": the
  uploader has no mount privilege and gaining one is a larger change than this slice.

An unknown scheme is refused before any credential is used, as `destination.rs` refuses one today.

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

**Recommended preflight lifetime: 15 minutes** (one named constant), after which the request is
not queued and the operator captures again. A product decision for the owner, not settled here.

## Credential principal: the one thing this plan cannot promise by itself

Preflight proves that *the profile's principal* can reach the destination now. Delivery today
takes its credential from the operator's `ReleaseDeliver` (`src/protocol.rs`), so the delivery
principal can differ from the profile's. A check about one identity does not vouch for another.

Recommended within this slice: when a destination has a profile, `ReleaseDeliver` names the same
profile and the uploader uses its own stored credential, so preflight and delivery share one
principal. That is a small change to the delivery handoff and must be stated as part of item 1’s
scope if the owner wants the preflight to mean anything about delivery. The alternative — leave
delivery as it is — makes the preflight advisory about destination access by an identity that may
not perform the delivery, and the README must say exactly that.

## Proofs this slice must add (none exists yet)

- **OCI:** fixture registry from `tests/oci.py` — correct profile passes, a profile whose credential
  is wrong fails, and the fixture log shows no `PUT`/`POST` and no blob upload.
- **S3:** fixture endpoint from `tests/s3.py` — pass and failure, with no multipart init, part
  upload or put in the endpoint log.
- **NFS:** a local directory — pass when readable, failure when missing or unreadable, and the
  entries and mtimes unchanged afterwards.
- **Ordering:** with a destination outside the pinned trust, jobd refuses before the uploader is
  contacted (the fixture uploader records no connection).
- **Nonsecret boundary:** the request, the ledger and the jobd log contain the profile name and
  never the credential; the credential is absent from every process argument.
- **Nonce:** reuse refused; a preflight for one destination refused for another; stale preflight
  hidden from the queue; capture refused without a passing one.
- **Roles:** only the operator preflights; the approver sees the result and supplies nothing.

Until those tests exist and CI runs them, nothing in this plan may be described as proven —
including that a destination is reachable.

## Deferrals (v1 does not do these)

- No background or periodic re-preflight, no caching across requests, no retry loop.
- No secret ingress socket (Option B) unless profiles are rejected.
- No mount-based NFS probe and no new mount privilege.
- No OCI push dry-run and no S3 write or multipart dry-run: a pass proves reachable and
  authenticated now, not "write allowed".
- No preflight for waiver or device-allowlist flows.
- No approver-supplied credentials, no profile hot reload, no multi-destination requests, no proxy
  support.
- No real-destination qualification: all proofs use local fixtures; the default-block appliance
  remains unexercised by this slice.

## Open questions for the owner

1. Option A (stored uploader profiles) or Option B (uploader-only secret ingress)?
2. Should `ReleaseDeliver` use the same profile, so preflight and delivery share one principal?
   Recommended; otherwise the preflight is advisory about a possibly different identity.
3. Preflight lifetime: 15 minutes recommended, or the decision window?
4. Record failed attempts in the ledger (recommended) or return them only to the operator?
