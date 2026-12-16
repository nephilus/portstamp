# Portstamp: local quarantine intake pilot, proposed revision

**Status:** revised implementation plan for review, not authorization to build, deploy, install or process real data. Implementation commands, paths and APIs describe future work. Scope is one laptop, one intake path and one active job. The existing Comet/Coder/Zscaler route stays untouched. No Cyber, DBA or service-owner approval is assumed.

## 1. Recommended v1

Build **portstamp as a portable Rust application first**. The same TUI runs in an Omarchy or Fedora terminal, an isolated Linux VM, or a Qubes disposable frontend. The application has no desktop dependency; a chosen isolation platform may have one. Headless WSL is out of scope. Leave the appliance OS undecided.

- `portstamp-tui`: unprivileged Ratatui/Crossterm console, 80x24, ASCII and keyboard only. Local development runs in the existing terminal without privileged installation. A later single-kernel appliance uses a dedicated systemd tty1 service, never an auto-login shell.
- `portstamp-jobd`: durable job service owning the SQLite ledger, the quarantine spool, policy interpretation and, later, the release authority.
- `portstamp-worker-extract` and `portstamp-worker-scan`: isolated, unprivileged workers invoked by jobd.

The pipeline is real from the first milestone:

`operator selects from an approved local intake directory -> jobd stages an immutable, hashed original into the encrypted quarantine volume -> isolated extraction worker unpacks allowlisted formats into a bounded per-job tree -> isolated ClamAV worker inspects originals and derived files under a pinned, captured configuration -> jobd records coverage, disposition and a receipt`

The first milestone produces a real **report only**, with no upload or release. The production pilot later adds release authority and an approved destination under Cyber policy. "No detections" is never "clean".

The first executable milestone runs on small synthetic fixtures with configured limits and named edge cases, including an oversized leaf that exceeds the **configured** scanner limit. It is not a fixture-only product: the dev harness is a separate package with deterministic scenarios, labelled dev, never shipped, and never able to substitute for production authorization.

Deferred from the first milestone: USB automation, network delivery, release execution, appliance image, TPM integration and Qubes orchestration. A DB migration lane is conditional on the required file classes. Fleet management, concurrent jobs, extra intake ports and an internal registry remain outside v1.

### Revision of the previous plan

The previous first slice targeted the remote raw-to-clean contract before OS work. This revision replaces that dependency with local staging, extraction and coverage evidence. The laptop is now the proposed quarantine landing zone. That boundary still requires Cyber approval before production use; neither the room's location nor a local scanner establishes approval.

| Previous position | Superseded by |
|---|---|
| Stream from USB; no local spool | Retained immutable staged original in the encrypted quarantine volume (section 3) |
| Remote service is the only authoritative inspector | Local workers produce coverage evidence; jobd interprets it; a remote inspector is optional if Cyber policy requires one |
| No archive extraction on the kiosk | Bounded, allowlisted recursive extraction by an isolated worker (section 4) |
| Remote commit and inspection establish the first receipt | Local custody and coverage establish the first receipt; delivery is a separate later result |
| Provisional Fedora bootc recommendation | No selected OS; portable application first, hardware feasibility in parallel |

## 2. Architecture and trust boundaries

| Component | Authority | Must not possess |
|---|---|---|
| TUI | Display sanitized state; send typed commands through the platform transport | Root, payload parsing, scanner invocation, policy authorship, approval rights, shell escape |
| jobd | Ledger, staging, scheduling, policy evaluation, receipt issuance, later release authorization | Authority to invent Cyber approval; parsing of untrusted archives in-process |
| Extraction worker | Read one immutable original; write one bounded per-job tree | Network, secrets, ledger access, release authority |
| Scanner worker | Read one staged file or chunk; return structured engine evidence | Network, ledger, policy authorship, release authority |
| Policy store | Hold authentic Cyber policy records and approver evidence | Writable by the operator UI or by workers |

Core rules:

- **Typed, versioned, bounded protocol.** Messages carry job IDs, never arbitrary paths or commands. Length-prefixed framing with a maximum frame size; unknown versions are refused.
- **Durable jobd.** SQLite on the encrypted volume. Record durable intent before an effect and durable checkpoints before recoverable acknowledgements. Throttle transient progress instead of fsyncing every byte counter. A TUI restart never cancels work. After a jobd restart, reconcile the ledger and staged outputs, fence old workers and rerun incomplete scan units from their beginning.
- **Platform adapters.** On one Linux host, use restricted Unix sockets with `SO_PEERCRED`, read-only descriptor passing and `openat2` containment with no symlinks or mount crossing. Verify regular-file type. Unix descriptors do not cross VM boundaries. A Qubes adapter implements the same bounded application messages over narrowly permitted qrexec services; the TUI never receives general Qubes management rights.
- **Workers are untrusted.** A compromised worker cannot write the ledger, policy records, staged originals, or a frozen extraction output. jobd re-validates manifests and rehashes at release; this detects corruption and accidental drift, not a malicious concurrent mutation of the same privileged storage.
- **Local development is not malware containment.** Synthetic benign fixtures only; EICAR only inside a disposable VM.

## 3. Intake, staging and custody

1. The operator selects entries from a configured intake root. The TUI sends a selection identifier; jobd resolves it inside the root and refuses symlinks, non-regular files and paths outside it.
2. jobd records staging intent, copies the file while computing SHA-256, and durably publishes the completed original and descriptor. Workers and operators cannot write this service-owned revision. Separate worker identities and storage permissions enforce that boundary; a read-only flag alone does not.
3. **The digest binds the captured bytes only.** It is not proof that the source was authentic or unchanged. A malicious or concurrently changing source cannot be proven consistent by re-reading it; if atomic source snapshotting is required, a trusted immutable source or a pre-hash/snapshot protocol is an additional requirement.
4. Capacity is a pilot gate: retained originals plus expanded trees, bounded scratch, update payloads and reserve for the agreed retention period. A 300 GB original needs at least that much staging capacity before expansion. Disk full holds the job without deleting evidence to make room. ST owns explicit retention and deletion procedures.
5. Once staging is durable and all source readers close, the source is no longer needed for scanning. For USB, show safe-to-unplug only after the separate unmount and revocation checks in section 7.

## 4. Extraction worker

The extractor is a separate isolated process, never inside the TUI or jobd, using libarchive with an explicit format and compression-method allowlist. Recognize content rather than trusting extensions. Initial qualification targets ZIP, tar and supported standalone compression streams, including supported nested combinations. 7z and RAR require separate qualification. Required formats are qualified or escalated as scope changes, not silently dropped.

- Recursively expand into a per-job tree preserving paths and archive ancestry. Reject duplicate output paths, absolute paths, traversal, symlinks, hardlinks and special nodes. Never restore source ownership, executable permissions, ACLs or xattrs.
- "To root" means the job's quarantine tree, never `/`. Enforce job-wide expanded-byte, file-count, depth, path-length, CPU, memory, wall-time and disk limits. Count actual output and sparse logical size, not just archive-declared sizes.
- Suspected unsupported containers, encrypted members, corrupt or truncated archives, unsupported methods and exhausted limits produce incomplete coverage and a held disposition. An ordinary supported non-archive file is a leaf. A worker crash is a processing failure, never successful inspection.
- The worker runs in a fresh restricted root with no secrets or network, read-only input and bounded output. Secure extraction flags do not sandbox the parser. Use distinct worker identities and a qualified isolation adapter.
- **Freeze before scanning.** Stop the extraction worker and its descendants, revoke their write access, and publish a controller-owned read-only revision before opening it for scanning. Prefer a qualified snapshot or ownership/volume handover over another full payload copy. If the storage backend cannot enforce the boundary, copy into protected storage and budget that capacity. Validate and hash only the frozen revision. Incomplete extraction output may be retained as evidence, never published for release.
- The tree is a derived artifact. Originals are retained unchanged; the tree, its ancestry map and its hashes live in a separate derived namespace. Portstamp never flattens, rewrites or re-archives and claims the same bytes.

## 5. Scanning, coverage and the oversized path

Scan originals where supported and derived files, recording evidence per object. Avoid rescanning identical standalone leaves. Capture engine version, config digest, definitions identity and hash, effective `MaxFileSize`, `MaxScanSize`, `MaxFiles`, `MaxRecursion`, parser limits and `StreamMaxLength` where applicable. `AlertExceedsMax` helps detect incomplete inspection; a zero exit or "OK" alone is insufficient. Unknown coverage or an observed skipped item prevents a complete result.

ClamAV has a current technical file-size ceiling of about 2 GB that raising `MaxScanSize` does not remove, and files beyond the configured limit can be skipped while the tool exits successfully. See [ClamAV scanning documentation](https://docs.clamav.net/manual/Usage/Scanning.html) and the [sample clamd.conf](https://raw.githubusercontent.com/Cisco-Talos/clamav/main/etc/clamd.conf.sample).

### Coverage and disposition are separate

**Coverage:** `COMPLETE_CONFIGURED_INSPECTION`, `PARTIAL`, `OPAQUE`, `UNPROCESSED`.
**Disposition:** `HELD`, `AWAITING_AUTHORIZATION`, `AUTHORIZED` (release authority only, later).

`COMPLETE_CONFIGURED_INSPECTION` means everything in scope was analysed under the captured configuration; it does not imply universal analysis. A policy-accepted partial result remains `PARTIAL`. A partial result that no policy covers is held.

### Oversized leaf

- Generate bounded temporary chunks with a reusable buffer or scratch file, below the pinned engine and configured limits. Record the intended offsets, lengths, overlap, chunk hashes and original SHA-256.
- Overlap reduces some boundary-signature gaps. It cannot restore archive indexes, executable structure, document relationships or whole-file hash signatures. Reassembly restores bytes, not scanner context.
- Retain the original and release those exact bytes only after authorization. Do not split and physically reassemble 300 GB merely to run the scanner.
- If transport requires reassembly, use canonical non-overlapping payload ranges. Reject gaps, duplicates, wrong order, missing ranges and corrupt bytes; verify the final size and whole-file hash. Scan-only overlap is not duplicated in the reconstructed payload.
- Even when every range is accounted for, the original's coverage remains `PARTIAL`. Findings in any chunk hold the whole job.

### Policy scope

Cyber approves a risk-acceptance policy scoped to permitted file classes, maximum size, chunk size, overlap, residual risks, evidence requirements, maximum definitions age and expiry. A job-specific authorization binds that policy and its authenticated approver evidence to the manifest, engine and configuration digests. A standing policy is not itself a job-specific content signature.

The chunk policy covers only intentional oversized-leaf partial coverage. It cannot waive unrelated extraction limits, hidden or skipped content, corruption, parser failures, malware detections, integrity mismatches, stale definitions or scanner errors. Those jobs remain held. Operators cannot author or approve policy. No Cyber approval exists yet.

Scanning and analysis are not contingent on approval; release is. Unapproved partial results are analysed, recorded and held.

### Definitions

Ship definitions separately from application and OS releases. A connected trusted staging workstation obtains upstream updates; the offline laptop imports a signed bundle, verifies content and available upstream database authentication, and checks compatibility with the pinned engine.

Activate a validated definitions set atomically and freeze one snapshot per job. Retain the last known-good set for recovery, but never use it outside the freshness policy. Check age at the release decision; if the snapshot has expired, hold and rescan with an eligible set. Define the disconnected import cadence and trusted time source with Cyber. OS rebuilds are not required for each definitions update, and one laptop does not require an internal mirror.

Both retained application versions enforce current signing trust, revocations and update sequence high-water marks. Rolling back the application does not authorize older definitions or a revoked bundle.

### Scanner invocation

The scanner worker may use a restricted private Unix socket to a dedicated clamd instance with descriptor passing. It has no external network and no other IPC authority.

### DB migration lane

Oversized or proprietary database backups without an approved inspection or risk-acceptance path stay held. If required, Cyber and the DBA approve a separate digest-bound migration lane: named request and DB owner, isolated restore environment, vendor integrity and restore checks, controls for executable DB content and an explicit destination. Its result says "approved DB migration under policy X", never "AV-clean". The TUI cannot select a bypass.

## 6. Reports, receipts and release authority

Operator flow: select source files and review staging capacity; follow staging, extraction and scan progress; inspect an expandable content tree with archive ancestry and per-object findings; review coverage and disposition; export an evidence receipt.

Keep processing, coverage and disposition independent. Later add separate media-safety and delivery states. A completed progress bar or an `AUTHORIZED` disposition does not mean bytes were delivered.

A receipt records request and job IDs, operator attribution, application and platform release IDs, original and derived manifests, hashes, scanner configuration and definitions, chunk evidence and coverage gaps, disposition, reason codes, timestamps and policy/evidence IDs. Stale observations carry their last-checked time. If offline verification is required, sign the exported receipt with a protected key. A compromised trusted controller can falsify local evidence; a receipt does not remove that trust assumption.

Sanitize filenames, errors and scanner messages for terminal controls. Page long lists, support resize and confirm cancellation. Show the local-development versus isolated environment clearly. The UI cannot author policy or provide a shell. Fullscreen is not access control.

jobd is the trusted local release controller under authentic Cyber policy; workers never authorize. Revalidate the authenticated request, policy scope, expiry and revocation, definitions freshness and exact manifest before issuing a short-lived destination-bound release capability. Keep the protected content revision frozen through delivery. Rehash detects drift and corruption, not malicious concurrent mutation by a privileged process. A changed member creates a new manifest revision and invalidates prior eligibility.

## 7. Later: USB broker

When USB intake arrives, the media broker is a narrow privileged service with no object-store or release credentials:

- Commission the designated connector and controller topology. Test boot-present devices as well as new arrivals under default-deny policy. Built-in input devices and any fixed dock have a separate allowlist; disable desktop automounting.
- Hubs and composite HID or network devices on the intake path are rejected. The actual block-device ancestry is verified before mounting.
- A temporary grant binds the authenticated job and current attachment. Only jobd calls the broker through restricted IPC; no caller-supplied device paths or mount commands. Mount in the broker's private namespace with block-device read-only plus `ro,nodev,nosuid,noexec`, no journal replay and no repair.
- exFAT first for cross-platform media above 4 GB; ext4 and NTFS read-only after dirty-volume and journal handling qualification. FAT32 cannot carry a 300 GB file. Descriptors and serial numbers identify candidates, not cryptographic device identity.
- Detach, reboot, cancellation, completion or authorization revocation ends the grant. Broker, USBGuard or jobd restart fences reads and reconciles orphan grants before fresh authorization. TUI restart alone preserves the job. Revoke the attachment grant rather than restarting USBGuard to end a session.
- Safe to unplug requires all readers closed, a normal unmount and grant revocation. Lazy unmount is not proof.
- ST maintenance uses a separate local authenticated grant while intake is disabled. Signature-verified import needs no request service or network and creates no permanent device allow rule.
- Development never mutates the host's USBGuard, automount, login or boot policy.

## 8. Later: destination, delivery and remote service

Any remote destination needs a Cyber-approved egress target and segregation proof. The existing S3 Falcon Sync service is reported to sit in the wrong network zone without proper segregation; that is accepted as reported and is not assumed to be a raw landing path.

An uploader receives only a bound release capability: exact manifest, objects, expiry and destination. No blanket clean-bucket or destination credentials. Delivery is not a malware-free certification. The transport may be a bounded streaming protocol or an S3-style adapter; its rules are:

- Idempotent multipart with provisional 128 MiB parts and two concurrent parts, bounded buffers and backpressure. These are transport parts, not AV chunks. Use exact-part short-lived URLs without logging them; renewal stays bound to the same authorized job. Test ListParts pagination beyond 1000 parts using small fixtures.
- Durable intent, immutable source hash, part checksums, ETag never treated as whole-file SHA-256, completion errors inside HTTP 200 parsed via the SDK.
- Unknown completion reconciled against the same job, never duplicated; cancellation and completion serialized with in-flight fencing and abort cleanup.
- Empty files, last short part and size boundaries covered.
- Native S3 has no atomic multi-object commit. Upload immutable members into an inaccessible pending namespace and expose the set through a manifest commit only after every member verifies. Require consumers to enforce that visibility convention. If the destination cannot prevent partial-set visibility, do not claim atomic delivery; the adapter contract must change before release.
- Exact immutable version or write-once key with independent digest verification; release eligibility cannot be satisfied by byte substitution.
- A downstream scanner is optional and only if Cyber policy requires it.

The later service contract covers authenticated job authorization, scoped permissions, exact immutable commit identity, independent stored-byte integrity verification, idempotent reconciliation and cancellation, authenticated status polling, receipts, revocation and destination scope. These are logical operations, not invented endpoint names. Add a narrow adapter only where the approved service lacks them. Source-side scan evidence is an additional digest-bound attachment, never a replacement for local policy. AWS references: [multipart overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html), [object integrity](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html).

## 9. OS options and boot integrity

No OS is selected. Compare the candidates against isolation, boot, operator restrictions and maintenance requirements. Hardware feasibility can run in parallel with portable application work; a failed Qubes experiment never silently authorizes weaker isolation.

| Option | Advantage | Cost or risk |
|---|---|---|
| Standard Fedora bootc | Normal kernel and storage tooling, direct bootc lifecycle, plain Containerfile | Community lifecycle; broker and applications share a kernel unless explicitly separated |
| uCore | Familiar provisioning and Ignition experience | Not proven on the Dell; lifecycle and update mechanism must be validated |
| Qubes | Xen-isolated USB controller and disposable parser | Not a physical air gap, not an approved network; Secure Boot unsupported out of the box; unattended TPM unlock unqualified, not impossible; restricted operator with no dom0 or admin escape must be built and tested |
| Fedora bootc with disposable KVM workers | Guest isolation with the bootc host lifecycle | Custom device and RPC lifecycle; USB-device passthrough still exposes the host USB stack, unlike qualified whole-controller assignment |

No minimal custom base, debloat fork or Secureblue fork is assumed. BlueBuild is a composition tool, not a base. Pin image and package versions and name an ST owner for security updates and major-version qualification. On Fedora keep SELinux enforcing, normal drivers and required filesystem tools; disable unnecessary listeners and unused wireless interfaces.

For Qubes, propose `sys-usb` with the intake controller, separate disposable parser and scanner roles, persistent quarantine and jobd outside disposables, a restricted UI frontend and a separate uploader with approved egress. Persistent application data uses private volumes or explicitly configured bind directories; ordinary AppVM root changes are not durable. dom0 handles device and RPC policy, never payload parsing or destination credentials.

Qualify actual Dell IOMMU groups, controller reset, input routing and NIC behavior before whole-controller assignment. Hide the intake controller from dom0 at boot and expose only the selected read-only block partition to the parser. Restrict qrexec by caller, target and service; validate all byte counts and attachment/job IDs. No broad shell, clipboard, file-copy or admin route. Use bounded, backpressured transfer into the intended persistent spool, not an extra full-size `qvm-copy` spool. Hashes bind captured bytes, not the honesty of a compromised USB backend.

Qubes VM boundaries are not physical network segregation or a physical air gap. Its usual desktop session is separate from the portable TUI's lack of GUI dependencies. If desktop-free tty1 operation is mandatory for the appliance, resolve that conflict explicitly. Never grant the operator dom0 administration or enable permissive/reset workarounds just to make hardware pass. Discarding a disposable is not secure erasure.

### Boot and encryption (all options)

Unattended TPM-backed encrypted boot with an ST recovery key remains a pilot gate; protection is not disabled to make it pass. Use LUKS2 with AES for persistent application data, credentials, swap and secrets; ESP and boot content hold no secrets. Use an explicit PCR policy with a pinned systemd version. PCR 7 measures Secure Boot policy, not the full userspace image, and a signed alternative boot environment remains a threat for Cyber review; a qualified UKI or signed-PCR policy is a possible answer. Reuse the intent of the existing uCore Ignition (partitioning, encryption, recovery, ownership) as a reference; it is not tested on the Dell and is not interchangeable with Kickstart. The TPM recovery slot is retained until the new enrollment succeeds and both retained deployments are proven to unlock across update, rollback and recovery; key rotation and anti-downgrade trust are separate concerns and are not conflated. See [systemd-cryptenroll](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html).

Commission TPM enrollment against the installed boot path, initially using the ST recovery credential, not against installer measurements. Prove unattended normal boot, update, rollback and deliberate-policy-mismatch recovery on the actual laptop. Stock Qubes Secure Boot and an unattended TPM recipe do not presently satisfy these gates without qualification.

### Operator and maintenance access

For the single-kernel console candidate, tty1 runs the TUI as a dedicated systemd unit with the competing getty masked. A separate ST-authenticated maintenance console has no unauthenticated operator shell. Qubes needs an equivalent restricted session with tested escape and admin-denial controls. Authenticate operator and request through an existing authority; a typed name or request number is not authorization.

## 10. Offline maintenance and updates

Keep the proposed operator experience: insert marked maintenance media, select a release in the TUI, verify, enter authenticated ST maintenance, apply and check health. A media label is discovery only. The TUI cannot execute privileged switches or commands supplied by the bundle.

Use one signed delivery tarball per approved application/platform release and a separate bootable installation/recovery artifact. The signed manifest binds architecture, sequence, exact component identities, file hashes and sizes, schema/config compatibility and qualification evidence. Retain SBOM and build provenance. Provision the verification key independently of the bundle.

The installed trusted importer safely unpacks bounded content, rejects paths, links and unexpected members, verifies the manifest and every referenced artifact, and places them in protected versioned storage. It runs no scripts supplied by the bundle. Preserve upstream signatures as well as Portstamp release authorization. Shared protected trust state retains current keys, revocations and the sequence high-water mark across N and N-1; an ineligible old verifier is not a rollback target.

Maintenance is exclusive and idle, with intake disabled, capacity checked and a consistent ledger backup. It works without the request network. Never restore an old ledger over newer committed jobs merely to roll back an application.

**bootc path, if chosen.** Runtime OCI directory switched with `bootc switch --download-only --transport oci /var/lib/portstamp-updates/releases/R/image.oci`, inspecting staged digest and download-only state, then `bootc switch --from-downloaded --apply`. Offline boot never pulls from an external registry. The pinned v1.17.1 OSTree-backed behaviour is documented evidence, not verified on an installed image. `image-builder` generic ISO uses a separate installer with the embedded runtime at the same exact digest and supported filesystem; the runtime is not rebuilt after qualification. See [bootc switch](https://raw.githubusercontent.com/bootc-dev/bootc/v1.17.1/docs/src/man/bootc-switch.8.md), [offline guide](https://raw.githubusercontent.com/bootc-dev/bootc/v1.17.1/docs/src/bootc-registries-and-offline.7.md), [image-builder ISOs](https://osbuild.org/docs/developer-guide/projects/image-builder/advanced/bootc/isos/), [ostree set-default](https://ostreedev.github.io/ostree/man/ostree-admin-set-default.html).

**Qubes path, if chosen.** Build a custom offline bundle containing pinned dom0 packages and dependencies, locally installable template artifacts, application and policy. Preserve upstream signatures and the separation between untrusted package processing and dom0 verification/install. Qualified local template RPM installation is an upstream primitive, not a turnkey appliance updater. Management VMs can use the Admin API where supported; not every management tool must run in dom0. See [dom0 software](https://doc.qubes-os.org/en/latest/user/advanced-topics/how-to-install-software-in-dom0.html) and [template manager](https://doc.qubes-os.org/en/latest/developer/system/template-manager.html).

Install application/scanner templates side by side, retain the old template, test health and state compatibility, then switch dependent qubes and restart them. AppVMs do not adopt template changes until restarted. Private `/rw` persists; switching templates does not roll it back. Dom0 and templates update separately, so there is no bootc-equivalent atomic whole-appliance rollback. Qualify recovery for each layer. See [templates](https://doc.qubes-os.org/en/latest/user/templates/templates.html).

Treat a major Qubes release upgrade as separate ST maintenance with verified recovery media, supported-data backup and a rehearsed upgrade or clean-install/restore procedure. It is not an ordinary one-click component update. A template distro upgrade also needs separate qualification. The [Qubes 4.3 upgrade procedure](https://doc.qubes-os.org/en/r4.3/user/downloading-installing-upgrading/upgrade/4_3.html) is not itself a validated disconnected Portstamp recipe.

Disable competing automatic updates before appliance commissioning. After update or recovery, keep intake closed until the expected release, boot integrity, encryption unlock, database, policy, definitions, device restrictions and credentials pass local health checks. Network loss may leave intake closed; it must not trigger an OS rollback loop.

Both retained application versions must read persistent state without destructive migrations and enforce current trust policy. A bootc manual old-entry selection may last one boot only; inspect digests and map current OSTree indices before persisting the intended default, never hardcode indices. Rehearse failed stage, failed boot/unlock and post-boot health failure. Do not claim automatic rollback unless configured and tested.

## 11. Repository, development loop and test matrix

Proposed Cargo workspace: `protocol`, `core`, `tui`, `jobd`, `worker/extract`, `worker/scan`, `platform`, `dev-harness`; `mediad` later; `schemas/` for receipts, manifests and policy. SQLite holds reliable metadata; production payload lives in a separate spool. All `just` commands are proposed and have not been run.

Keep state transitions separate from filesystem, scanner, clock and transport effects. The dev harness uses the real ledger and state machine with explicit fixture adapters, not a second workflow. Production packages exclude fixture dependencies and do not expose fake-approval flags or environment overrides. Missing required production configuration fails closed.

Document a native toolchain and minimum runtime target compatible with supported Fedora and Omarchy environments. A Fedora build alone does not establish Omarchy compatibility. Keep privileged setup separate from terminal development.

`just dev`, `just check`, `just test-fast`, worker-scoped integration, VM tests, and a separate `just acceptance-large` that is slow and never part of routine cycles. Routine tests use tens of MiB and seconds. Local S3 (SeaweedFS) is optional and only for the later delivery phase; it is not the default first-UI stack, and MinIO community is not a default.

The first milestone covers nested archives, standalone compression, duplicate paths, traversal, symlinks and hardlinks, special nodes, encrypted members, corrupt and truncated archives, unsupported methods, actual expansion and recursion limits, worker crashes, disk full, interrupted staging, scanner errors and expiry at decision time. Chunk tests cover zero-length and last-short ranges, exact boundaries, gaps, duplicates, reorder, corruption and signatures spanning chunk boundaries. Run benign scanner-signature fixtures only in an isolated VM.

Test TUI reconnect, jobd restart, cancellation and ledger-write failure around durable checkpoints. Exercise absent, expired and mismatched policy and a clearly labelled development-only authorization scenario. That scenario is not Cyber approval and never ships as an override. Production without an authentic matching authorization remains held, even if no detection was reported.

| Area | Routine proof | Later proof |
|---|---|---|
| TUI | 80x24, resize, name escapes, restart and reconnect | VM console |
| Real scan | Benign fixture end to end | EICAR in disposable VM |
| Archives | All edge cases above | VM integration |
| Chunks | Boundary and overlap limitation cases | VM integration |
| Policy | Absent, mismatched, expired, valid | Real Cyber record |
| Bypass | Malware, stale DB, scanner error cannot use chunk policy | VM integration |
| Definitions | Frozen snapshot, expiry at decision time | VM integration |
| Jobd | Restart reconciliation, no false completion | VM integration |
| Engine cap | Reduced configured limits exercise oversized behavior without huge fixtures | Pin deployed-engine constraints; the current 2 GB ceiling is documented, not removed by chunking |
| USB | Not in first milestone | VM and Dell, no host policy edits |
| Network | Not in first milestone | Real store conformance, lost completion |
| Hardware | Not in first milestone | Dell boot, TPM, offline update and rollback, 300 GB measured once on non-sparse real bytes |

Later adapter qualification retains negative permission tests, wrong checksums, immutable-object substitution, empty and short multipart boundaries, paginated resume, lost completion response, HTTP-200 error bodies, expired URLs, revocation and cancellation/completion races. An emulator proves only the tested local behavior; the approved destination must pass its own conformance checks.

Hardware qualification includes boot-present and wrong-port devices, rejected hubs/composites, read-only filesystem verification, hot removal and fresh authorization, real safe-unplug state, power loss, lid/suspend policy, SSD/UAS stability, NIC/dock, thermals and actual console escape denial. Test signed import failures, wrong architecture/schema, downgrade and revocation, interrupted update and offline recovery. Physical evidence, not virtual TPM or nested Qubes results, qualifies the Dell.

## 12. Phases, dependencies and evidence status

| Phase | Work | Exit criteria |
|---|---|---|
| 1. Portable pipeline | Real intake, staging, bounded recursive extraction, ClamAV and chunk evidence, TUI report and receipt | Small supported nested archive plus oversized leaf above a reduced configured limit; named failure paths hold honestly; same frontend exercised on Omarchy and Fedora |
| 2. Isolation and policy | Isolated VM tests, worker containment, Cyber review of local boundary and residual chunk risk | No worker access to ledger, policy or credentials; isolation experiment recorded; required formats and policy agreed before production data |
| 3. Release and destination | Local release controller, authenticated request and approved destination adapter | Genuine policy-bound authorization, exact-byte delivery and destination conformance; no partial-set visibility or bypass |
| 4. Appliance | Select OS against hardware gates; integrate USB, restricted operator session, offline install and updates | Designated port, encrypted unattended boot, disconnected installation/update/recovery and current trust enforcement |
| 5. Physical pilot | Approved operator walkthrough and representative non-sensitive 300 GB input | Capacity, coverage, integrity, interruption/recovery, hold/release and maintenance evidence accepted by named owners |

Phases may overlap where dependencies allow; hardware feasibility may be investigated in parallel. No commitment is made now.

### Dependencies and open decisions

The portable synthetic-data milestone does not depend on internal APIs, Cyber accepting chunk risk, a selected OS or a Dell installation. It does need a pinned scanner/library pair, small fixtures, configured resource limits and an encrypted local workspace. Development mode must not claim production isolation.

| Production-pilot dependency | Working assumption | Owner and verification |
|---|---|---|
| Local quarantine boundary and parser isolation | Laptop staging is proposed; no production approval exists | Cyber/ST: approve storage, host/network boundary and same-kernel versus VM isolation; demonstrate denied paths |
| Oversized-file acceptance | Chunk coverage remains partial, never a clean original | Cyber and data owner: approve permitted classes, residual risks and manifest-bound authorization, or keep those classes held |
| Archive and compression support | Initial allowlist is a qualification target | Data owners/ST: provide representative benign formats and methods; qualify each required class |
| Operator/request identity and evidence custody | Existing authenticated authority can be integrated | Identity owner/Cyber: prove issuance, expiry, revocation, attribution and receipt verification needs |
| Capacity and retention | Local payload storage replaces the former metadata-only model | Storage owner/ST: size originals, expansion, scratch, updates and reserve; agree retention and rehearse disk-full recovery |
| Network boundary and destination | Falcon Sync is not an approved raw landing path as reported | Cyber/network and destination owners: approve egress, consumer visibility and exact-content delivery; pass adapter conformance |
| Hardware and boot policy | Actual Dell and prior uCore configuration remain unvalidated here | ST/Cyber: inventory controllers/firmware, review the reference configuration, qualify Secure Boot, unattended TPM unlock and recovery |
| USB and operator restrictions | One commissioned intake connector and approved media/filesystem | ST/removable-media owner: test grants, boot-present policy, input routing, unmount/revoke and no shell/admin escape |
| Disconnected maintenance | One signed delivery bundle with a trusted installed importer | ST/release owner: establish signing/recovery custody and cadence; rehearse component updates, key revocation and N/N-1 compatibility |

Can wait without blocking the portable milestone: OS choice and platform-specific integration. They cannot remain unresolved at production acceptance. A separate DB migration lane is required only if needed classes lack an approved inspection/risk-acceptance path. A downstream scanner is conditional on Cyber policy. Additional formats beyond the required pilot set, an internal registry and fleet features are deferred.

### Job state machine

Processing follows `selected -> staging -> staged -> extracting -> extracted -> frozen -> scanning -> reported`; non-archives skip extraction explicitly. Interrupted work reconciles from a durable checkpoint. Failure and cancellation remain recorded; a retry creates a traceable new attempt. `HELD` is a separate disposition, not a processing state, so analysis can continue without release approval.

jobd validates transitions centrally. Record durable intent before effects and durable checkpoints before recoverable acknowledgements. Startup reconciliation fences prior workers and identifies incomplete or orphaned output; it never adopts an unverified result. A report does not itself authorize release.

### Failure injection points

Inject staging interruption, extraction crash mid-tree, scanner timeout, a definitions update during a frozen-snapshot scan, snapshot expiry, disk full, ledger failure after an effect and TUI disconnect mid-command. The expected results are retryable incomplete work or a recorded hold/failure, never false completion or release.

### Retained pilot gates

Unattended TPM-backed encrypted boot with an ST recovery key and a Cyber-reviewed physical-access threat model; Secure Boot with restricted firmware and alternate boot access; offline signed anti-rollback update and recovery with N/N-1 state compatibility; least-privilege separation between UI, ledger, workers and any future uploader or delivery adapter; truthful coverage reporting with no clean claim for partial, held, stale or failed inspection; a Cyber-approved boundary for any data leaving the laptop; authenticated operator and request identity; capacity and retention sufficient for originals, trees, scratch, updates and reserve; physical qualification on the actual Dell.

**Evidence status:** documentation and design only. No code written, no image built or booted, no hardware or TPM tested, no scanner run, no service tested, no policy approved. ClamAV, libarchive, Qubes, bootc, image-builder, OSTree, systemd and AWS claims cite upstream documentation; libarchive behaviour from [Debian manpages](https://manpages.debian.org/unstable/libarchive-dev/archive_write_disk.3.en.html), Qubes containment and boot caveats from [device handling](https://doc.qubes-os.org/en/latest/user/security-in-qubes/device-handling-security.html) and the [Secure Boot FAQ](https://doc.qubes-os.org/en/latest/introduction/faq.html#is-secure-boot-supported). Plan approval and build permission remain separate decisions.
