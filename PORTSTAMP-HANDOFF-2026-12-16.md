# Portstamp handoff — 2026-12-16

Target: a fresh agent on another host continuing portstamp development.
Primary repo: https://github.com/nephilus/portstamp (private). Clone and read `README.md` first — it is the authoritative, honest record of capability and qualification status.

## 1. State of the repo

- `main` @ `4db1b94`, everything pushed, CI green (every commit below was watched to `success`).
- Working tree clean except `build/offline-benchmark/benchmark.pyz` (untracked, regenerable from `dev-harness/package_benchmark.py`; not committed by design).
- The full implementation plan is committed at `docs/portstamp-implementation-plan.md` in this repo — read it after `README.md`.

## 2. What just finished: 400 GiB bulk transport qualification

README section "Bulk transport qualification (2026-12-16...)" records it precisely. Summary:

| Transport | Upload | Interruption evidence | Readback |
|---|---|---|---|
| NFS loopback v3 | 222 MiB/s | kill offset/phase NOT recorded (watcher bug) — evidenced by restart + readback only | verified |
| S3 SeaweedFS | 200 MiB/s | kill after part 2/3200 (durable counter); ListParts resume | verified |
| OCI zot | 276 MiB/s | kill at 256 MiB confirmed (durable counter); blob-session resume | verified via operator-run ranged readback (harness code, not shipped) |

Fixture was 400 GiB, sha256 `09d424d5d26808aaf3ffc0c8711b84598ba5d850e348ac471f1835ac6f831e32`. Key commits: `31eb830` (record), `69d94ca` (honest gates), `fb9376a` (drop NFS phase inference), `25ea0e3` (kill gate refuses false interruptions), `4db1b94` (OCI-default direction).

Critical honesty rules that are now baked into README and must not regress:
- NFS leg's kill point is *unknown* — `NfsProgress` writes total `bytes` from the first chunk sync; only restart+readback evidence it.
- OCI ranged readback is qualification-harness code (`tests/bulk-qual.py`), NOT a shipped consumer feature; the shipped uploader only pushes.
- zot's full-stream GET timeout is a per-endpoint property, not a universal OCI constraint.
- The bulk-harness Nexus container's 403 was its own misconfig; the earlier disposable Nexus CE proof (admin Basic + OciBearerToken realm) succeeded.
- Qualification was against disposable loopback endpoints at single-object scale. Batch scale (4–40 TB) and production pilot targets are unqualified.

## 3. Egress default decision (user-directed, 2026-12-16)

App teams get Nexus repo access by default, so `oci://` needs no per-consumer bootstrap while NFS needs export+mount+credentials per team. README (`4db1b94`) records: flipping the operational default to OCI is warranted by this asymmetry but gated on:
1. The 400 GiB run repeated against the production pilot registry.
2. Batch-scale evidence (4–40 TB, many originals per job).
3. The pilot's actual pull client tested against a multi-hundred-GB blob (no shipped pull path exists).
4. Licensed-Nexus credential-path confirmation (user-token/Bearer handshake on production).

## 4. Next work (agreed with user, in order)

From the 2026-12-16 user-journey discussion. Gaps marked NOT BUILT:

0. **USB whitelist request-and-approve flow** (NOT BUILT): TUI flow where an unknown device generates a pending request and an approver signs the allowlist decision. The signing/trust-file format is proven (`tests/usb.py`, `portstamp-device-allowlist/1`); the in-app conversation is new. Model it on the waiver two-party pattern (capture request / import signed decision — two distinct capabilities, never one combined flow).
1. **Connection preflight on release requests** (NOT BUILT): a NON-MUTATING check that runs BEFORE the approval request is presented, so approvers never see unexecutable requests. Constraints: the destination must already be policy-allowed (listed in approved egress policy — preflight never grants eligibility); the check itself must not write to the target. Per scheme: OCI = auth handshake + unauthenticated-scope HEAD/GET of the manifest or a repo ping; S3 = credential-verified read/list (e.g. ListObjectsV2 or HEAD on a known key) — NOT multipart-init, which creates state; NFS = mount + stat/read probe of the export root — a WRITE probe (or any write/multipart-init) is only valid inside an explicitly authorized test scope, never in preapproval preflight.
2. **Root-folder → per-child-job intake mode** + job-boundary space gate: each first-level subfolder under the chosen root = one job = one delivery milestone. Preflight per job: `free > original_size + expanded_limit + audit_reserve + margin`, else hold with reason BEFORE bytes move. Delete expanded tree after each job's delivery receipt (derived artifact; hashes/ancestry live in ledger+receipt). Do NOT compress intermediates. This is a gate at job boundaries, not a forecasting subsystem.
3. **Destination scheme policy**: OCI recommended default; S3/NFS require explicit approver ack in the release authorization schema (scheme field checked against policy).
4. Raise `expanded_limit` default for bulk deployments (currently 512 MiB, `src/bin/jobd/options.rs`; policy setting, not code change).

Existing built flows to model against: `DeviceMount`/`DeviceRelease`/`DeviceGrants` (jobd protocol, `src/protocol.rs:102+`), release authorization binding request+policy+destination+digest (`src/release.rs`, `src/bin/jobd/release.rs`, `release_trust.rs`), waiver two-party flow (`src/bin/jobd/waiver.rs`, `waiver_trust.rs`).

## 5. Environment notes

- Development host was `aorus1` (SSH alias; core user). Qualification data was CLEANED UP on 2026-12-16: `/var/tmp/bulk-qual/` deleted (~800 GB reclaimed, /var at 48%), evidence JSONLs preserved at `/var/tmp/bulk-qual-evidence/` (24K). Disposable endpoints stopped (zot/nexus podman containers removed, weed killed). `/var/tmp/minio-test` (2.5G) remains, trivial.
- aorus1 was rebooted 2026-12-15 via SysRq after PID1 wedged; no fs errors after; guests autostarted. `gcc` was installed via `dnf --transient` (lost on next reboot — reinstall if building on host).
- The laptop hardware target is 2TB disk; whole-file AV cutoff is 1.5 GB (product decision, `--scan-limit`).
- Test credentials/secrets never live in the repo; qualification secrets were under `/var/tmp/bulk-qual/.secrets/` (0600) on aorus1 — now deleted with the tree.

## 6. Working conventions (user's standing rules)

- Every claim in docs/README must state exactly what evidence supports it; never present an operator-run verification as an automated gate, and never infer a kill point/phase that wasn't recorded. Reviewers will (correctly) call this out.
- Commit via the eval `commit` namespace, push, and watch CI to green before declaring done.
- Plans lead with the recommended v1 and list what is deferred. Deliverables are reviewable documents.
- Product decisions are in the user's persistent decision memory (sharpshooter) — the new host's agent will have its own; the README carries the ones that matter.
- Credentials never on command lines; harnesses read from 0600 config files. EICAR only encoded, decoded inside disposable guests.

## 7. Suggested skills

- `owner-review` — when handing the next-phase designs (connection preflight, intake mode) to the user for approval.
- `handoff` — when this host's work wraps in turn.
- `diagnose` — for any regression in the delivery/scan pipeline.
- No other special tooling needed: standard Rust workspace (`cargo`), Python test harnesses under `tests/` (run per-file, e.g. `python3 -B tests/bulk-qual.py nfs` with `PORTSTAMP_BULK_QUAL_*` env), `just` commands per the plan.

## 8. First steps for the new host

1. Clone the repo, read `README.md` end to end (it doubles as the capability/qualification ledger).
2. Validate the toolchain: `cargo build --locked --bins` (tests launch the debug binaries; `cargo check` emits none), then one targeted proof — `python3 -B tests/oci.py --only prove_happy_path` — with `PORTSTAMP_CLAMSCAN`, `PORTSTAMP_LIB_DIR` and `PORTSTAMP_CLAMD` pointing at the pinned tools.
3. Pick up item 0 or 1 from section 4 with the user — both are scoped and independent.
