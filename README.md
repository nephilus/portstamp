# Portstamp

Portstamp stages files from a local intake directory, extracts supported archives under resource limits, and scans the originals and derived files with ClamAV. The Linux console shows coverage, disposition, and receipts. Portstamp does not encrypt its own storage; provision the quarantine volume separately.

**Report only.** A scan is not a malware-free certification. A signed waiver records a decision but does not change scan coverage or release a held job. A release authorization request and the approver's signed decision are recorded as evidence; an approved decision may issue a short-lived capability binding. A separate `portstamp-uploader` service can then push the exact authorized originals as an OCI artifact to a destination the release policy permits, and jobd records the registry-confirmed manifest digest. Delivery is evidence of an authorized transport, not a malware-free certification.

## Release uploader (phase 3)

`portstamp-uploader` is a separate unprivileged service with the only network access in the
deployment. jobd is off the network and has no destination credentials; it hands the uploader one
issued capability, the destination, the expiry and the receipt, plus read-only descriptors for
exactly the originals the authorization binds. The uploader cannot open a path in the quarantine
tree. It rechecks the capability with jobd before each registry request.

Destination credentials live only in the uploader's own profile files: one 0600 JSON file
`<name>.json` per destination under `--profile-dir`, owned by the uploader account, in the
`portstamp-destination-profile/1` format (destination, OCI username/secret, S3 access key
id/secret access key, or NFS expected export `server:/path` with no credential). The uploader
refuses a profile directory or file it does not own, a symlink, a group/world-readable file, or a
profile whose scheme does not match its fields. The profile name is the only thing crossing a
process boundary: the uploader advertises `{name, scheme, destination}` to jobd, and the console
selects a profile name from that nonsecret list. There is no login prompt, no credential in the
console, jobd, an RPC message, an argument, an environment value, a log line or a ledger row, and
no credential store other than those files. The owner approved this Option A decision on
2026-12-16.

Delivery uses the same profile: `ReleaseDeliver` names the profile and the uploader resolves its
own stored credential. `ReleaseDeliver` without a matching profile is refused, and the delivery
profile must equal the request's preflight profile. A retry after a dropped response needs no
re-entered credential; the profile must still exist and match the request.

For OCI, the uploader uses the profile's username and secret for Basic authentication on the
registry's protected repository request. If the registry answers that request with a Bearer
challenge, the uploader fetches a token scoped to exactly `repository:<name>:pull,push` from the
issuer the challenge names and pushes with that token; a registry that accepts Basic directly gets
no token exchange. The issuer must share the destination's origin. Repeat
`--token-issuer <ORIGIN>` only to allow an approved separate token service; a challenge naming any
other origin is refused before the Basic credential is sent. Nexus's OCI `/v2/` handshake and
ordinary registry Basic auth both fit this path, including a registry whose `/v2/` answers 200 and
challenges only the protected repository. S3 uses the profile's SigV4 key pair; NFS uses the
deployment's mounted export and the profile's expected `server:/path` as a mount-identity check.

Each original remains one uncompressed OCI layer. The uploader streams one transport chunk at a
time, up to 128 MiB, using `POST`, `PATCH` with `Content-Range`, and a final digest `PUT`. These
are transport requests, not scan chunks. The receipt JSON is the config blob
(`application/vnd.portstamp.receipt.v1+json`). The uploader commits `job-{id}` only after all
blobs are verified.

After a dropped response, the uploader asks the registry for the confirmed offset before sending
more bytes. Its private `--state-dir` holds opaque session URLs, offsets and pending manifest
metadata. It never holds original bytes or registry credentials. Retrying requires a still-valid
authorization and the same profile. Already stored blobs are reused by digest. If the registry has
discarded an upload session, only that unfinished blob starts again.

The manifest still allows at most 4096 originals. Chunking bounds request size; it does not
raise the registry's maximum blob size.

**Bulk transport qualification (2026-12-16, aorus1, disposable endpoints).** Each of the
three transports delivered one **400 GiB** non-sparse original (a single multi-hundred-GB
object — the bulk-lane worst case), was SIGKILLed during the delivery run and recovered
by checkpoint resume, and passed a consumer-side full readback verifying the whole-file
SHA-256. S3 and OCI kills are recorded mid-delivery from durable checkpoint counters; the
NFS kill's offset and phase were not recorded (see table):

| Transport | Endpoint | Upload | Kill point | Resume | Readback |
|---|---|---|---|---|---|
| NFS (directory) | loopback NFSv3 export | 30:45 (222 MiB/s) | not recorded — the watcher matched the checkpoint record's total-bytes field, which is present from the first chunk sync, so neither offset nor phase is evidenced; the restart's 30:47 (≈ the 30:45 upload) indicates the payload was re-delivered from scratch | re-delivered, 30:47 | 8:58, digest verified |
| S3 (multipart) | SeaweedFS gateway, loopback | 34:12 (200 MiB/s) | after part 2 of 3200 | resumed from ListParts, 34:28 | 4:42, digest verified |
| OCI (registry) | zot, loopback | 24:45 (276 MiB/s) | 256 MiB confirmed of 400 GiB | resumed from blob session, 22:52 | 10:28, digest verified |

The S3 and OCI interruption phases are recorded by the driver from the checkpoint's
durable progress counters. The NFS run's interruption is evidenced only by the restart
and readback: the watcher matched the progress record's total byte count — a field
present from the first chunk sync — instead of its durable `done` counter, so neither
the kill's offset nor its phase is recorded; the restart duration (30:47, ≈ the full
upload) suggests the payload was re-delivered from scratch (the driver now reads the
durable counter first). The
OCI readbacks were performed with ranged GETs (the driver's single full-stream GET hit
zot's i/o timeout and truncated; a separate operator-run ranged readback of all
429,496,729,600 bytes verified the digest — the driver now does ranged readback itself).

Two endpoint realities this qualification surfaced and the adapter now handles: SeaweedFS
emits quoted ETags in ListParts as numeric XML character references (`&#34;`), which the
parser must decode or a resumed Complete double-escapes them (fixed); zot's full-stream
blob GET cuts off against a slow consumer at its i/o timeout, so consumer readback of
huge blobs uses ranged requests. These are disposable loopback endpoints, not the pilot
production targets: the batch scales (4–40 TB, many originals per batch) and the
production Nexus remain unqualified until the same run is repeated against them.
All three transports are qualified at single-object scale. NFS-first was chosen for
pilot egress simplicity, but the consumer-side access model points the other way: app
teams receive Nexus repository access by default, so `oci://` delivery needs no
per-consumer bootstrap while NFS needs an export, mount, and credential path per team.
Flipping the operational default to OCI is warranted by that access asymmetry but
still gated on the unqualified items above: the 400 GiB run repeated against the
production pilot registry, batch-scale evidence, and the pilot's actual pull client
tested against a multi-hundred-GB blob (the ranged readback lives in the qualification
harness, not the shipped uploader — the uploader only pushes; no shipped code pulls).

### Non-mutating connection preflight

Before an approval request is presented, jobd runs a read-only connection preflight and embeds
the result in the request digest. The owner approved the four item 1 decisions on 2026-12-16:
uploader-owned 0600 profiles selected by nonsecret name (Option A); delivery names the same
profile; preflight lifetime is 15 minutes; failed attempts are recorded in the additive
`release_preflights` table for audit and are never queued.

Ordering: jobd first checks the pinned release trust's destination policy (and the scheme has a
transport), so an out-of-policy or unknown-scheme destination never contacts the uploader. It then
checks the uploader's live nonsecret advertisement for a profile naming that exact destination and
scheme, generates a fresh single-use nonce, and sends `{nonce, profile, destination}` — no secret.
`--release-trust` is required; without it release capture is refused. The uploader refuses a nonce
it has already answered, refuses a destination other than the one the profile was written for,
and runs one bounded read-only check with its stored credential:

- **OCI:** the `/v2/` authentication handshake (answering a protected-repository challenge) and a
  `HEAD` of manifest `portstamp-preflight`; `200` or `404` passes, `401`/`403`/transport errors
  fail. No `PUT`, `POST`, upload session or blob push.
- **S3:** a SigV4 `ListObjectsV2` on the bucket/prefix, with `HeadBucket` as fallback; no
  `CreateMultipartUpload`, `UploadPart`, `PutObject` or manifest commit.
- **NFS:** the uploader mounts nothing and needs no privilege. It opens the destination directory
  read-only with `O_DIRECTORY`, reads that descriptor's mount id with `statx(STATX_MNT_ID)`, and
  requires an entry in the mount table (default `/proc/self/mounts`, override with `--mounts`)
  whose mount point has that same `statx` mount id, whose filesystem type is `nfs` or `nfs4`,
  whose source names the profile's expected export, and whose mount point is the destination or
  an ancestor. Only then does it `stat` and read the directory. A readable local filesystem in
  the mount's place is refused, not accepted. No write probe, file creation or rename; no
  `/proc/self/mountinfo` or foreign `/proc/<pid>` reads. Scope: this preflight only validates the
  existing deployment-provided mount before the stat; it does not mount or unmount the export,
  and true mount-and-unmount remains deferred because the uploader has no mount privilege.

Each attempt is recorded in `release_preflights` (nonce, job, profile, scheme, destination,
verdict, detail, evidence JSON and SHA-256, uploader uid, observed/expires, and the request id when
claimed). That includes a jobd-side refused row when the uploader cannot be reached, refuses the
profile list or preflight frame, or fails a transport check: `uploader_uid` 0 and evidence source
`jobd` mark that no uploader verdict exists, and the bounded reason is in `detail`. The uploader's
seen-nonce set is in-memory defense-in-depth; durable single-use is the ledger primary key and
claim. A profile is loaded only after its destination passes the scheme's own syntax validation
(userinfo, query and fragment rejected), so a credential embedded in a destination is a startup
configuration error and is never advertised. Preflight timeouts are per HTTP request, not a
cumulative deadline: OCI uses `--request-timeout-secs` (default 3600 s) for each authentication,
token and `HEAD` HTTP request, including retries, and S3 uses the same value for each list/head
request, so a slow multi-step check can exceed the 120 s
jobd/uploader-socket read timeout and the console's 120 s `ReleaseRequest` RPC read timeout. When
that happens jobd records a refused jobd-side attempt and the console may see the RPC timeout while
the uploader's attempt finishes in the background; lower `--request-timeout-secs` to keep checks
inside the RPC deadline.

A passing result is embedded as the request's `preflight` block inside the request digest; the
format tag stays `portstamp-release-request/1` and the field is optional on older stored records,
while capture requires a fresh passing block and claims its nonce once, checking the stored row is
a matching passing attempt. The approver queue shows scheme, destination, profile name,
observation/expiry times and the evidence digest, and admits only requests whose preflight passed,
is unexpired (`PREFLIGHT_TTL_SECS` = 900, the single named constant the owner approved) and still
matches the live profile, destination and pinned policy/key. A passing preflight authorizes
nothing: the approver decision and issued capability rules are unchanged, and the preflight cannot
prove write permission. Delivery matches the request's preflight profile and destination but
deliberately does not re-check the 15-minute preflight lifetime: that lifetime governs queue
admission, while the issued capability's expiry bounds delivery. jobd drops its engine lock across
the network preflight; a concurrent job or custody change in that window is caught by
`check_binding` at import and the worker's verification before any capability issues.

Evidence (CI-run): `tests/release.py` proves an out-of-policy destination and an unsupported
scheme are refused without contacting the uploader; a profile not advertising the requested
destination is refused before a preflight is sent; an uploader refusing the profile list or
preflight frame records a jobd-side refused attempt (`uploader_uid` 0, evidence source `jobd`) and
captures nothing; a refused verdict is recorded and never captured or queued; a passing preflight
observed after a delayed profile advertisement is accepted at capture, while a delayed pass
returned past its lifetime is refused at capture and records no second request; a passing
preflight is embedded in the request digest and its nonce claimed once; and capture records the
exact bytes and digest. The ledger unit tests cover a stale preflight hidden from the queue, a
claim against a refused or mismatched preflight row refused, and nonce reuse refused at capture.
`src/bin/jobd/rpc.rs` unit tests cover a changed live profile destination, scheme or name hiding
queue entries. `src/release.rs` unit tests cover delivery profile matching accepting a preflight
past its queue lifetime and refusing a missing block or another profile. `src/bin/uploader/profiles.rs`
unit tests cover 0644/0640 profile refusal and a userinfo/query destination refused at load
without the secret reaching an error or advertisement. `tests/oci.py` proves the OCI preflight
sends only `GET`/`HEAD` (with a `HEAD` of `portstamp-preflight`), writes nothing, records a
refused credential without capturing, refuses an untrusted token issuer at preflight, refuses a
delivery naming another profile, and fails a credential refused after the preflight closed; the
credential is absent from process arguments, ledger and logs. `tests/s3.py` proves the S3
preflight's signed requests are only `LIST`/`HEAD` with no multipart init, put or manifest, refuses
a profile for another destination, refuses a reused nonce and an unknown scheme before any
credential or endpoint is touched, refuses a bad credential without leaking it into logs or
evidence, checks the profile file is 0600, and proves uploader startup refuses a 0644 profile and a
destination carrying userinfo without advertising or logging the secret. The `src/bin/uploader/nfs.rs` unit tests cover mounts-table parsing, `statx(STATX_MNT_ID)` agreement
between the descriptor and mount point, a matching `nfs4` fixture entry, mismatched
filesystem/server/export/mount point/missing id refusals, a readable local directory against
the real `/proc/self/mounts` refused with entries and mtimes unchanged, and an injected stat
seam proving mount validation fails before the destination is statted. No real NFS server is
exercised by these tests; reachability and mounting on the appliance remain an operator-run check,
not an automated gate. The uploader itself never mounts or unmounts.

`tests/release.py --roles` (the two-account release proof) is a **CI gate**: CI runs
`tests/release.py` for the single-account proofs and `tests/release.py --roles` with three numeric
UIDs under `sudo --preserve-env=... unshare --net`, creating no accounts. The role proof proves
only the operator account may capture a release request and trigger its preflight, the approver
cannot capture, the operator cannot import, and the approver queue shows scheme, profile,
destination and evidence digest while hiding a request whose live profile advertisement no longer
matches; the approver imports the signed decision without supplying destination credentials, and
the operator observes the issued capability. A local `tests/release.py` run without `--roles`
still prints SKIP for the two-account proof. Real destination reachability and write
qualification, a real NFS server/export/mount, and hardware or production-appliance provisioning
and human approver signing remain operator-run checks outside CI.

 - Deferrals (v1 does not do these): no background/periodic re-preflight or caching across requests;
 no retry loop; no Option B secret ingress socket; true mount-and-unmount of the NFS export is
 deferred because the uploader has no mount privilege (it only validates the existing
 deployment-provided mount via `statx(STATX_MNT_ID)` and `/proc/self/mounts` before statting;
mount/automount is deployment config); no
 port-2049 probe or real-NFS test in CI; no
 OCI/S3 write dry-run; no preflight for waiver or device-allowlist flows; no approver-supplied
 credentials, profile hot reload, multi-destination requests or proxy support; no real-destination
 qualification beyond the fixtures.

### Destination scheme policy

The item 3 decisions of 2026-12-17 (chief decisions the owner can override) are implemented as
follows. OCI is the default destination scheme; S3 and NFS approvals require an explicit,
per-request approver acknowledgement. The signed decision format is
`portstamp-release-decision/2`, which requires both the `scheme` key and the `acknowledged_scheme`
key to be present (`acknowledged_scheme` is equal to `scheme` for an approved `s3`/`nfs` decision
and `null` for an approved `oci` decision or any denial; the signer emits null explicitly and
omitting the key is refused even where null is the only permitted value). Stored `/1` decisions
and pending requests predating the request `scheme` field remain valid and readable as they were;
a legacy request's scheme is derived from its destination. A `/1` decision never counts as a
scheme acknowledgement for `s3` or `nfs`: a pending `s3`/`nfs` request decided under `/1` is
refused at import and again by the verification worker, and must be re-decided under `/2`. A `/1`
OCI decision remains valid. A `/2` decision with a missing or mismatched `scheme`, a missing
`acknowledged_scheme` key, a missing or wrong `acknowledged_scheme` on an S3/NFS approval, a
spurious acknowledgement on an OCI approval or denial, or an unknown format is refused.

The pinned release trust keeps its exact destination list with no per-scheme policy fields; the
scheme is derived from each destination by the parser, and an unknown or mismatched scheme is
refused. jobd computes the request's `scheme` from the validated destination (not supplied by the
operator) and records it inside the request digest; it must match the destination and the
preflight scheme. The scheme and acknowledgement are checked at trust verification, at decision
import against the stored request, and again by the verification worker before any capability
issues.

In the release approver console the queue shows `scheme <scheme>` beside the destination and the
review screen shows `destination: <dest> / scheme: <scheme>`. For S3/NFS approval, after the
reason screen the confirmation screen requires the approver to type the exact scheme (`s3` or
`nfs`) before `y` signs; a missing or wrong typed scheme refuses locally and imports nothing.
OCI approval needs no extra acknowledgement, and denial never requires one. The signed decision
bytes carry both fields in the existing `release_decisions` row, and the receipt carries
`release.scheme` and, when present, `release.acknowledged_scheme`; no new mutable table is added.

Evidence (CI-run): `tests/release.py` proves OCI approval needs no acknowledgement and rejects a
spurious one; a `/2` decision missing or mismatching `scheme` is refused; a stored `/1` OCI
decision remains valid while a `/1` S3 decision is refused at import and by the worker even when
inserted durably; NFS approval requires `acknowledged_scheme: nfs` and carries it into the
decision and receipt; S3 approval requires `acknowledged_scheme: s3`, refuses missing, wrong,
mismatched, spurious and `/1` decisions, and carries both fields into the decision and receipt.
The same tests prove an omitted `acknowledged_scheme` key is refused for S3/NFS approval, OCI
approval and denial; the worker accepts a durably inserted `/2` OCI decision with explicit null,
refuses one with the key omitted, refuses a `/1` decision carrying explicit null scheme fields,
and accepts a `/1` OCI decision with both keys absent.
`tests/approval.py` drives the real release approver console in an 80x24 tmux pane against a
protocol-faithful peer and proves the scheme beside the destination in queue and review, local
refusal of `y` before typing the exact scheme, local refusal of a wrong typed scheme, exact
`portstamp-release-decision/2` bytes signed with the pinned key when `s3` is typed, NFS accepting
the typed letters `nfs`, OCI approval signing with no typed prompt, and denial signing with no
typed prompt and null acknowledgement. `src/release.rs`
unit tests cover the scheme/acknowledgement matrix and legacy request scheme derivation, and
`src/bin/jobd/release.rs` covers decision binding. CI runs `tests/release.py --roles` with three
numeric UIDs under `sudo --preserve-env=... unshare --net` and proves the two-account queue shows
`scheme: s3` and the approver imports `/2`.

Deferrals: no standing or global scheme acknowledgements, no per-scheme policy fields in the trust
file, no warning wizard, no changes to preflight or uploader transport, no scheme-specific
destination qualification, no ack revocation, no change to denial semantics, no acknowledgement in
waiver or device-allowlist flows, and no rewrite of stored `/1` records.

`oci://` destinations require TLS; `oci+http://` is accepted only for a loopback test registry.

A local mock registry exercise lives in `tests/oci.py`; the real-Nexus proof is gated behind
`PORTSTAMP_NEXUS_URL`, `PORTSTAMP_NEXUS_USER` and `PORTSTAMP_NEXUS_PASSWORD` (never production).
The real proof ran against a disposable `sonatype/nexus3:latest` (Community Edition, 3.99.0)
container with an OCI hosted repository on a dedicated `httpPort` connector and the
`OciBearerToken` realm active. Two deployment facts it surfaced: the Community Edition blocks
all uploads until an administrator accepts the EULA
(`GET`/`POST /service/rest/v1/system/eula`), and the OCI connector's port is set through the
`oci.httpPort` attribute — `http.connector.port` does not bind a connector for OCI repositories.
The community container has no User Token realm, so the proof used ordinary administrator
Basic credentials; Nexus user tokens are a licensed feature and their acceptance in the
`/v2/` Bearer handshake remains a production-side prerequisite to confirm on the licensed
installation before the first real release.

## Root-folder intake and job-boundary capacity gate

With `portstamp-jobd --intake-mode root-folders`, the intake root is a container of first-level
subfolders instead of flat files. Each selected first-level subfolder becomes one child job and
one delivery milestone in a durable root run; a loose first-level file, symlink or other
non-directory makes jobd refuse startup rather than skipping it, and hidden dotfiles are ignored
as in flat intake. A first-level folder whose contents are empty, hidden-only, or only nested
non-regular entries contains no regular files and also makes jobd refuse startup; inside a child
folder, nested symlinks, special files and unreadable entries are skipped by the recursive
collector just as in flat intake. Folders are ordered by sorted folder name, independent of token
selection order. The operator console lists folders, reviews them (`review root folders`), asks
`Start the root run for the selected folders? y/n`, and opens the first child on the active
screen; `h` history follows the run as each child starts.

Child sequencing is durable in the additive `root_runs` and `root_children` tables. A child is
finished and the run advances only on a reaping pass after the engine has observed the previous
worker's control done; a worker that records a terminal job state while still holding an open
media grant release keeps the next child from starting until the engine reaps it. A child whose
release request is denied, refused or expires before delivery, or that is resolved by an
approved or denied waiver without delivery, is also terminal and the run advances, recording
`delivered`, `denied`, `refused`, `expired`, `waived_approved`, `waived_denied`, `failed` or
`cancelled` for that child. A reported child waits only while its release request is pending,
verifying, issued with a retryable failed delivery, or awaiting a waiver decision. A capacity
hold is the only stop; there is no skip-to-next, forecasting or automatic retry. A child that
reaches a terminal outcome has its own job state; the run completes when no child remains
nonterminal.

The job-boundary capacity gate uses one strict formula for both root child boundaries and the
existing flat-intake `Start`: free space must be **strictly greater than**
`original_size + expanded_limit + audit_reserve + margin`. `audit_reserve` is the existing
64 MiB headroom (`AUDIT_RESERVE`) and `margin` is one scan scratch chunk (`chunk_size`, default
`min(64 MiB, --scan-limit)`, `SCAN_SCRATCH_MARGIN_CHUNKS = 1`); both are named code constants,
not new CLI options. For a given configured `expanded_limit` the mapping equals the previously
reported reserve; changing the default changes `Intake.reserve_bytes` for new default-configured
daemons. Flat `Start` was tightened from admitting `free >= need` to requiring `free > need`, and
the TUI preview uses the same strict comparison. Root child admission runs before that child's
bytes are staged.

The jobd default for `--expanded-limit` is **12 GiB** (`12 * 1024^3` = 12,884,901,888 bytes), an
operator-overridable policy default (chief decision 2026-12-17, owner can override). It is an
absolute job-wide derived-byte cap shared across all originals in one job and includes nested
containers and decompressed streams; it is not an expansion ratio, a per-file limit, or a bound
on staged originals, and it does not raise the 1.5 GB `--scan-limit` ceiling. With the default
64 MiB `audit_reserve` and 64 MiB `margin`, the non-original admission reserve per job is
13,019,119,616 bytes (12.125 GiB / ~13.02 GB), 0.65% of a 2 TB decimal disk; raising or lowering
`--expanded-limit` changes that reserve one-for-one. The shared library
`ExtractLimits::default()` remains 512 MiB for non-policy records; only the jobd CLI option
default is 12 GiB. The 400 GiB bulk-transport qualification was raw-object transport with
`MockJobd` and did not run jobd staging or extraction, so it does not establish archive expansion
sizes; batch-scale archive expansion remains unqualified.

When the gate fails at a child boundary, jobd records a durable job with processing
`capacity_held` and a detail holding the observed free bytes, the required bytes and the four
formula components, and stops the root run at that child. The held job has no worker and no
custody job directory, so no bytes were staged. It is operator-visible (the active screen shows
`processing  capacity_held` and the reason) and operator-retryable with `t`/`Retry`, which
rechecks the same strict formula; a still-insufficient retry updates the held reason and leaves
it held. It needs no ST signature (the audit hold remains the only ST-signed hold). `c`/`Cancel`
closes a held job and records its child outcome `cancelled`, after which the run can advance. A
jobd restart keeps the run and any held child durable and never retries it automatically.

After a job's delivery receipt is committed, only that job's expanded derived output files
(`state/jobs/<id>/output`; the empty output directory remains) are deleted as derived artifacts;
this applies to each delivered root child and to a delivered flat-intake job. A committed
`Delivered` delivery result atomically records an additive `derived_cleanup_obligations` row, and
only deliveries with that obligation are cleaned automatically by the delivery worker, root
advance, or the reaping pass. A late `Delivered` result that arrives at or after capability expiry
is recorded as `Failed` with no registry digest (and acknowledged to the uploader so the uploader
knows the durable result), and it creates no cleanup obligation; its expanded output stays
intact. The staged originals, frozen manifest, ledger object rows
(hashes and ancestry) and receipt evidence are retained; the deletion is recorded in the additive
`derived_cleanups` table (`job`, `run` naming the root run or NULL for a flat job, `request_id`,
file count, bytes, `manifest_sha256` over the compact frozen manifest, detail, deletion time). A
later receipt export for that job reports `derived.status = "deleted_after_delivery"` with the
frozen files, manifest digest and deletion time, while its objects and originals are unchanged.
Intermediates are not compressed, and no other job's expanded tree is deleted.

Startup, reaping and root advancement do not delete expanded outputs of delivered jobs from an
earlier version: those rows have no `derived_cleanup_obligations` entry. If a root child is still
pending advancement with a committed `Delivered` result but no obligation, root advance records
its child outcome `delivered` and starts the next child without deleting that output; the explicit
operator command remains the only deletion path. Instead the explicit operator command
`portstamp-cleanup --socket <jobd.sock>` is a report-only dry run that lists every delivered job
whose cleanup row is missing, including its output tree path, frozen derived file count, bytes and
manifest digest. `portstamp-cleanup --socket <jobd.sock> --apply` performs the deletion for that
report's candidates. The daemon verifies the delivery for each exact job and request is committed
`Delivered` before clearing its output. Cleanup failures are recorded per job in the additive
`derived_cleanup_failures` table and surfaced in the command report and stderr; later candidates
still clean, and a later successful cleanup clears that job's failure row. If candidate
preparation fails for one job (for example its custody directory, output directory or
`frozen.json` is missing or unreadable), that job's failure is recorded, the dry-run report still
lists the candidate with `unreadable` set to the reason with zero files/bytes and an empty manifest
digest, and the command continues to list and, on `--apply`, clean the remaining valid candidates.

Evidence (CI-run unless noted): `tests/root.py` runs the real jobd on root-folder fixtures and
proves that a loose first-level file refuses startup (`prove_loose_file_refused`); flat `Start`
reports the mapped reserve and refuses with the strict formula without creating a job
(`prove_flat_gate_formula`); a child whose formula fails is a durable `capacity_held` job with no
custody directory and stops the run, Retry rechecks and leaves it held while insufficient, Cancel
closes it and the next sorted child then becomes held on its own gate, and cancelling that closes
the run (`prove_capacity_hold_retry_cancel`); a held child stays held across a daemon restart with
no automatic retry and an operator Retry moves it once the formula passes
(`prove_capacity_retry_after_restart`); a restart reconciles a `capacity_held` child whose job
was already cancelled in a simulated split commit, advances the run, and a fresh held Cancel
updates both rows atomically (`prove_cancel_split_state_reconciled`); a denied release advances
the run to the next child, records `denied`, and completes with no delivery or capability
(`prove_release_denied_advances`); a refused release verification and an expired capability both
advance to the next child and record `refused` or `expired` without delivery
(`prove_release_refused_advances`, `prove_release_expired_advances`); an approved or denied
waiver advances without delivery, recording `waived_approved` then `waived_denied`
(`prove_waiver_resolved_advances`); and a worker blocked releasing an open media grant keeps the
next child from starting until the engine reaps it, after which cancellation advances the run
(`prove_active_worker_blocks_advance`).
`tests/oci.py` (`prove_flat_delivery_cleanup` and `prove_root_run_delivery_cleanup`) runs the
real jobd, uploader and mock OCI registry and proves that delivering a flat job or the first root
child deletes that job's expanded output tree, records the `derived_cleanups` row with the frozen
manifest digest (`run` NULL for flat, the run id for a root child), keeps
originals/frozen manifest/object rows, exports a later receipt with `deleted_after_delivery` and
unchanged objects/originals, and leaves the next child's output tree intact after it starts; the
root proof also shows no cleanup row exists for the undelivered child.
`prove_late_delivery_result_after_expiry_keeps_output` holds the real uploader's final manifest
confirmation past capability expiry so the uploader sends `Delivered` after expiry, and proves
jobd acknowledges the durable result but records `Failed` with no digest, the uploader's
checkpoint is cleared by the acknowledgement, the output tree and receipt stay verified, and no
cleanup row or obligation is created. `prove_explicit_cleanup_of_pre_upgrade_delivery` simulates
a pre-upgrade delivered row (delivery present, cleanup/obligation rows absent, output restored),
proves startup and reap leave its output intact, the report-only command lists that job, output
path and byte count without deleting, and `--apply` deletes only the output while originals,
frozen manifest, ledger rows and receipt survive. `prove_cleanup_failure_does_not_stop_later_jobs`
makes one delivered job's output undeletable, proves its failure is recorded per job while the
later delivered job still cleans and the report surfaces the failure, and then proves a later
successful cleanup clears the failure row. `prove_explicit_cleanup_handles_unreadable_candidate`
removes one candidate's `frozen.json`, proves the report lists that candidate as `unreadable`
with its per-job failure while the valid earlier candidate is still reported, and proves
`--apply` still cleans the valid candidate and leaves the unreadable candidate's output intact. `prove_pending_delivered_root_child_without_obligation_keeps_output`
restarts with a pending delivered root child whose cleanup/obligation rows were removed, proves
root advance marks the child delivered and starts the next child without deleting its output,
and proves only the explicit dry run and `--apply` delete that first child's output while the next
child's output stays intact. `src/bin/jobd/intake.rs` unit tests cover strict equality refused,
formula saturation, root intake loose-file and loose-symlink refusal, recursive child file
collection that skips nested symlinks, and empty-folder refusal, and
`src/bin/jobd/ledger.rs` proves root-child cancellation rolls back on a mismatched child link
and commits the job and child rows together on the valid link. The verify-portstamp
`root-folders` feature recipe covers the operator TUI screens as an operator/verify-run check,
not a CI gate.

Deferrals (v1 does not do these): no capacity forecasting or reservation across future children,
no background retry or skip-to-next, no automatic retry after restart, no partial resume of a
boundary-held child other than operator Retry, no new CLI options for reserve or margin, no
cleanup of expanded trees for jobs or children that were denied, waived, failed or cancelled
without a delivery receipt, no deletion of originals, frozen manifests, ledger rows or receipts, no
compression of intermediates, no nested folder grouping beyond first-level subfolders, and no
dedicated root-run summary TUI screen beyond history and the active child screen.

## USB media broker (phase 2)

`portstamp-mediad` is a separate, privileged media broker. It ships in the release archive
and runs as its own service alongside jobd. jobd defaults its socket to
`/run/portstamp/mediad/mediad.sock` and never touches USBGuard itself.

The broker verifies a signed `portstamp-device-allowlist/1` body against a pinned Ed25519 trust
file, selects the one attached mass-storage device by physical port and descriptor hash, authorizes
exactly that device through USBGuard, and mounts it read-only (`ro,nodev,nosuid,noexec`) in a
private mount namespace. It refuses hubs, devices behind a hub, composites, network interfaces and
anything that is not a single mass-storage interface. Without a provisioned allowlist it starts but
refuses every mount. The trust file, signed allowlist and signature are runtime files under
`/etc/portstamp`; none is part of the repository or an image.

The operator requests and ends grants through jobd (`DeviceMount`, `DeviceRelease`, `DeviceGrants`
on the jobd protocol); only the job's submitting account is admitted. Each grant is recorded in the
additive `device_grants` ledger table and appears in the receipt's `intake.device_grants` section
with the device evidence, mount options and window. The broker's own deployment (account, unit,
capability limits, USBGuard baseline) lives in the `portstamp-bootc` repository.

### Allowlist request and approve

A request records what the broker reported about the one attached device that is not allowlisted
yet — port, descriptor hash, vendor and product ids, serial and, when the broker can see one, the
block device — bound to the pinned policy and approver key it was captured under, plus the exact
entry JSON an approver may sign. A device the USBGuard baseline blocks has no block child until it
is authorized, so the block device is normally absent for exactly the device this flow exists for;
it is evidence only, no signed entry carries it, and the capture never authorizes a device to make
it enumerate. The operator captures it with `w` on the job screen or
`portstamp-device-allowlist request --job N`. A capture authorizes nothing and mounts nothing.

The approver — a different account in the two-account workflow — reads the queue
(`portstamp-device-allowlist queue`, or `show --id ID`), signs a complete
`portstamp-device-allowlist/1` body off this host with the pinned key, and runs
`portstamp-device-allowlist import --request ID --allowlist FILE --signature FILE`; `--out-dir DIR`
writes `device-allowlist.json` and `device-allowlist.sig` (0644) for the ST to install beside the
broker's trust file. jobd verifies the detached signature with `--device-trust` (the same trust file
the broker loads), requires the body to name the pinned policy and carry an entry for the requested
port and descriptor hash, requires it to be active now, and records the exact signed bytes, their
digest, the pinned approver label and the importing uid. Re-importing identical bytes is
idempotent; a different body is refused. A body may carry further entries beyond the requested
one: the decision stores the exact signed bytes and records their digest and entry count, not the
entries themselves. Neither capability signs or holds a private key: jobd only verifies, signing an
allowlist body is operator-run off this host (unlike the waiver and release flows, which sign in
the approver console), and installing the allowlist is ST provisioning. The broker still verifies
the installed body itself before it authorizes or mounts anything.

A decision admits that port and descriptor hash deployment-wide, not only for the observing job;
the request keeps the observing job and its request id as evidence. A captured request expires
seven days after the observation — ratified by the owner on 2026-12-16, defined once in
`REQUEST_TTL_SECS` — and an expired request is not queued and cannot be decided; the device must be
captured again. The signed body's own `issued_unix`/`expires_unix` window belongs to the approver,
and the broker enforces it.

Evidence: `tests/usb.py` proves the capture refusals (no attached device, two unlisted devices, a
device the broker reports as rejected, and a port the pinned policy does not permit), that a
capture records no grant and asks the broker for no mount, that a body naming the wrong device, a
different port the policy permits (1-4), a port it does not permit (1-3), an impostor key or an
expired window is refused and nothing is recorded, idempotent re-import and the refusal of a
different body, the receipt's `intake.device_allowlist_requests` evidence with the request's
`policy_sha256` and `approver_key_sha256`, the refusal of both capabilities without
`--device-trust`, that a signed body built from the broker's own device view admits that device,
that a real broker's `Devices` answer for a blocked device with no block child is captured as a
request with `block_device` null and the device is not authorized, that the broker's device view
classifies out a composite interface, a network interface, HID and a device behind a hub, and the
operator console's `w` key in an 80×24 tmux pane. `tests/approval.py --roles` proves with three
numeric UIDs that the operator captures,
the approver sees the queue, the operator cannot import a valid signed body and the approver cannot
capture one, and that the approver's CLI import records the exact bytes with `imported_by_uid` the
approver, while no mount is requested. It also restarts the daemon with the two accounts swapped
and proves the former operator — now in the approver seat — cannot decide its own request by ID,
and that the new operator still cannot import, so the two-party scope is re-checked at import and
not only in the queue. Whether a real approver holds and uses the pinned key, and the installation
of the allowlist, are operational steps on the appliance, not automated gates.

## Linux release

[GitHub Releases](https://github.com/nephilus/portstamp/releases) publishes an application-only tarball for x86-64 Linux, built on Ubuntu 24.04. It contains jobd, the operator and approver TUI, the media broker, the release uploader, the extraction worker, the waiver CLI, the definitions importer, and license notices. It does not include an OS image, scanner, definitions, account setup, or service units.

Verify and unpack the two downloaded assets together:

```sh
sha256sum --check portstamp-0.1.4-linux-x86_64.tar.gz.sha256
tar -xzf portstamp-0.1.4-linux-x86_64.tar.gz
```

The checksum detects corruption; it does not authenticate an offline update. Establish the source of the expected checksum before moving the package to a disconnected host.

### Runtime requirements

- Linux x86-64 with glibc compatible with Ubuntu 24.04, user namespaces, and `/usr/bin/bwrap`.
- `libarchive.so.13` and ClamAV 1.5.4. jobd uses `clamscan` and defaults to the `clamd` backend. Use `--clamscan`, `--clamd` and `--lib-dir` if the pinned scanner is installed outside the system paths.
- `/usr/bin/openssl` for signed definitions and waiver or release operations. Bring a compatible definitions set separately; Portstamp does not download it. `portstamp-import-definitions --help` describes the signed offline import.
- An 80×24 or larger terminal. Launch the operator console with `portstamp-tui --socket PATH`; the `l` key on a reported job opens the masked release-request screen. For a two-account test, configure jobd with `--operator-uid`, `--approver-uid` and `--waiver-trust`, and launch the approver console as the separate account with `portstamp-tui --socket PATH --approver-key PATH`. Add `--release-trust PATH` to enable release authorization records; the release approver console is `portstamp-tui --socket PATH --release-approver-key PATH`, and only the approver account may import a release decision in the two-account workflow. See `portstamp-jobd --help` for the socket directory and intake permissions.

## Audit health and holds

The appliance's audit publisher writes one atomically replaced record to
`/run/portstamp/audit/health.json` (root-owned, not group- or world-writable) with exactly
`schema`, `boot_id`, `state` (`ok`, `warning` or `critical`), `reason`, `checked_unix`,
`free_bytes`, `log_bytes` and `last_record_unix`. `portstamp-jobd --audit-health PATH` consumes it.
The packaged launcher must pass that absolute path unconditionally; omitting it is a development
shape that is labelled in the console and never a production mode.

- A `warning` (early low space) is shown persistently in the console with free space and the
  required ST action, and work continues.
- A `critical` record, a missing or unreadable file, a wrong `boot_id`, or a `checked_unix` older
  than 90 seconds records a durable hold. Staging, extraction, scanning, receipt export, release
  capture, delivery and media mounts stop at safe boundaries; an in-flight scan unit is
  interrupted rather than recorded as inspected, and completed records plus staged originals are
  preserved. The console stays up. A hold survives a jobd restart and a reboot.
- Recovery never clears a hold automatically. `portstamp-audit status` shows the open hold and the
  live recovery values; `portstamp-audit template` prints the exact unsigned clearance JSON. The
  ST signs those bytes off this host with its pinned Ed25519 key and `portstamp-audit import
  --clearance FILE --signature FILE` records it. Clearing additionally requires a fresh live probe
  whose `last_record_unix` is newer than the hold, and each clearance closes exactly one hold.

Provision the ST trust file with `--audit-trust PATH` (JSON `{"st": "...",
"public_key_pem": "..."}`, root-owned 0644) and, in the packaged two-account service,
`--st-uid UID` naming a dedicated ST login account. Only that account may import a clearance; the
pinned signature is required in every mode. `--audit-trust` requires `--audit-health`, and
`--st-uid` must differ from the operator, approver, uploader and daemon accounts.

## Develop and test

Use Rust 1.88 or newer, Python 3.10 or newer, and tmux. Run with synthetic fixtures only. `just dev` opens the development console; `just check`, `just test-fast` and `just test-integration` run the local checks. The integration tests read `PORTSTAMP_CLAMSCAN`, `PORTSTAMP_CLAMD` and `PORTSTAMP_LIB_DIR` when the pinned scanner is not at the default paths.

Before the first build on a host, run the host preflight. It checks rustc/cargo (>= 1.88), Python 3, bubblewrap at `/usr/bin/bwrap`, `libarchive.so.13` and a ClamAV 1.5.4, prints the exact install command for anything missing, and never installs system packages or uses sudo:

```sh
bash scripts/preflight.sh --check   # read-only check, no network or files written
bash scripts/preflight.sh           # same check, and fetch pinned ClamAV 1.5.4 if it is missing
```

With no flag, when ClamAV 1.5.4 is missing the preflight verifies the pinned release checksum and installs the pinned upstream build into `~/.local/share/portstamp-clamav` (`PORTSTAMP_PREFLIGHT_ROOT` overrides the directory), then prints the `PORTSTAMP_CLAMSCAN`, `PORTSTAMP_CLAMD` and `PORTSTAMP_LIB_DIR` exports. `just dev` and `dev-harness/run.sh` find that cached build automatically, so no exports are needed for the development console. `--fix` is accepted as an explicit alias of the default download. On a host with internet access the setup is one command, with or without a checkout:

```sh
curl -fsSL https://raw.githubusercontent.com/nephilus/portstamp/main/scripts/preflight.sh | bash
```

Run `dev-harness/run.sh` from a real terminal; it needs a tty for the TUI and bubblewrap, which cannot run inside an unprivileged container sandbox.

On a disposable Linux test host with root access, `sudo --preserve-env=PORTSTAMP_CLAMSCAN,PORTSTAMP_LIB_DIR unshare --net python3 -B tests/approval.py --roles` runs the synthetic waiver flow under three distinct numeric UIDs. Build debug binaries first. The proof does not create accounts or configure login services. It is not a substitute for testing the actual laptop.

`python3 -B tests/usb.py` proves the media broker with a fake sysfs tree, a fake USBGuard CLI and a
protocol-faithful jobd fixture broker: signed-allowlist refusal and expiry, port-authority refusal,
hub/composite/NIC classification, grant rollback when a mount is refused, the operator RPCs, the
additive ledger table and the receipt evidence. It needs no real USB device, no root and no
scanner. The successful privileged mount path is covered by the broker's unit tests with an
explicit fake mount backend; an actual mount still requires the appliance deployment.

## Build and publish

Install [cargo-about 0.9.3](https://github.com/EmbarkStudios/cargo-about/releases/tag/0.9.3), then run:

```sh
cargo fetch --locked
cargo build --locked --release --bins
scripts/package-release.sh 0.1.4 target dist
```

`cargo fetch --locked` resolves the whole lockfile, including packages that are not built on Linux, because the offline license collection reads every locked package. Use the version in `Cargo.toml`. The script packages the seven executables and notices, then checks the archive and runs the extracted binaries without requiring a scanner. For GitHub publishing, push an annotated tag such as `v0.1.4` on a commit reachable from `main`. The release workflow checks the tag and `Cargo.lock` against `Cargo.toml`, runs CI, and publishes the archive and checksum only after the checks pass.

Portstamp is licensed under [Apache-2.0](LICENSE). The archive also includes notices for bundled dependencies.
