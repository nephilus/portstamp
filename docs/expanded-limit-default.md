# Expanded limit default for bulk deployments — proposal

Status: proposal for the owner. No code, help text, tests or README changed. The value is a policy
setting with a real capacity cost and the 400 GiB bulk-transport qualification does not establish
archive expansion sizes, so this note puts the recommendation and tradeoff up for decision.

## Recommended v1, in one paragraph

If the default should let the documented ten-GB bulk database workload run without an operator
flag, raise `--expanded-limit`'s default from 512 MiB to **12 GiB** (`12 * 1024^3` =
12,884,901,888 bytes). The repository's offline benchmark recipe explicitly needs 11,000,000,000
bytes for its ten-GB `sql-csv` corpus, and the options unit test already treats 12 GiB as the
accepted large-budget case for that benchmark. That raises the non-original admission reserve for
every job from 640 MiB to 13,019,119,616 bytes (about 12.13 GiB / 13.02 GB), roughly 0.65% of a
2 TB disk. This is an operator-overridable default, not a policy guarantee and not a bulk archive
qualification. If the owner prefers the smallest exact documented quota instead, 11,000,000,000
bytes is the alternative; if the owner wants the default to stay small and have bulk operators
opt in with `--expanded-limit`, keep 512 MiB. I did not change the default because that choice
sets the per-job capacity reserve on every deployment.

## What `expanded_limit` actually bounds

`--expanded-limit` is an **absolute job-wide derived-bytes cap**, not an expansion ratio and not a
per-file cap:

- `src/lib.rs::ExtractLimits::default` sets `bytes` to 512 MiB; `src/bin/jobd/options.rs` exposes
  `--expanded-limit` with `default_value_t = ExtractLimits::default().bytes` (the 512 MiB value
  handoff item 4 attributed to `options.rs` actually lives in `ExtractLimits::default`).
- `src/bin/jobd/worker.rs` starts one `budget = config.limits` per job and subtracts each source's
  used derived bytes, so several selected originals share the same allowance.
- `src/bin/extractor/mod.rs` charges every byte written for a member (`write_member_bytes`) before
  writing it, and `copy_member`/`expand_stream` charge nested containers and decompressed streams,
  not only final leaf payloads. A member also checks its declared size against the remaining
  budget before copying. Exhaustion records an extraction `Limit` issue and produces incomplete
  coverage and a held disposition.
- `src/bin/jobd/extract.rs` sets the extraction worker's per-file kernel write limit to the
  remaining job budget (`SandboxLimits::with_file_limit(limits.bytes)`). The reported extraction
  manifest limit (`src/lib.rs::manifest_limit`) is derived from file count, depth and path length,
  not from the byte allowance.
- `src/bin/jobd/intake.rs` uses the whole configured allowance as the `expanded_limit` term in the
  admission gate: `free > original_size + expanded_limit + audit_reserve + margin`, where
  `audit_reserve` is 64 MiB (`AUDIT_RESERVE`) and `margin` is one scan-scratch chunk (`chunk_size`,
  default `min(64 MiB, --scan-limit)`, so 64 MiB with the default 1.5 GB `--scan-limit`). The
  reserve is charged at flat `Start` and at each root-child boundary whether or not the job
  actually expands to the cap.
- It does not bound staged original sizes; those are the separate `original_size` term. It also
  does not raise the whole-file AV cutoff `--scan-limit` (capped at 1.5 GB), and derived leaves
  above that cutoff still take the chunked partial-coverage path. There is no documented upper
  ceiling for `--expanded-limit`: validation in `src/bin/jobd/options.rs::Options::validate` only
  requires it to be positive, and `src/bin/jobd/options.rs` has a unit test accepting 12 GiB
  (`a_twelve_gigabyte_expansion_budget_is_accepted`).

## What the 400 GiB bulk-transport qualification implies

The README bulk qualification is one **400 GiB non-sparse raw original** per transport, delivered
by `portstamp-uploader` and read back with its whole-file SHA-256 verified. `tests/bulk-qual.py`
drives the uploader against a `MockJobd` with one fixture descriptor; it does not run jobd,
extraction, or archive expansion. A raw leaf has no derived-tree expansion, so approximately zero
of that 400 GiB is `expanded_limit` usage. The qualification therefore proves original staging and
transport at multi-hundred-GB scale, not a bulk archive expansion size. The handoff and README both
record that batch-scale evidence (4–40 TB, many originals per job) and production pilot targets are
still unqualified, so there is no real bulk archive-expanded measurement to set the default from.

The one concrete archive-expansion workload in the repository is the offline `sql-csv` benchmark:
`dev-harness/package_benchmark.py` prepares a corpus of 10,000,000,000 bytes of unpacked payload
and its reproducible run command passes `--expanded-limit 11000000000`, stating that the quota
admits the payload plus the intermediate archive framing/content the extractor also charges. The
options unit test's 12 GiB case describes the same ten-GB benchmark. That is synthetic evidence
for a ten-GB workload, not for a 40 TB batch.

What the 400 GiB run does affect is the reserve's relative weight on a large raw original: with a
400 GiB original (429,496,729,600 bytes), changing the default from 512 MiB to 12 GiB changes the
required free space from 430,167,818,240 bytes (400.625 GiB) to 442,515,849,216 bytes (412.125 GiB),
2.9% more. Both fit comfortably in the 2 TB laptop target; the increase is driven by the fixed
default reserve, not by expansion of that raw object.

## Capacity cost

`non_original_reserve = expanded_limit + audit_reserve + margin`; with default `chunk_size`, the
last two terms are 64 MiB + 64 MiB = 134,217,728 bytes.

| `--expanded-limit` | Non-original reserve | Increase over 512 MiB | Share of 2 TB decimal disk |
|---|---:|---:|---:|
| 512 MiB (current) | 671,088,640 B (640 MiB) | — | 0.03% |
| 11,000,000,000 B (benchmark recipe exact) | 11,134,217,728 B (10.37 GiB) | +10,463,129,088 B | 0.56% |
| 12 GiB (12,884,901,888 B, recommended) | 13,019,119,616 B (12.13 GiB) | +12,348,030,976 B (11.5 GiB) | 0.65% |

The reserve is per admitted job, not a forecast of all future children; each root child is gated
when its turn starts. A 2 TB disk is the recorded laptop hardware target
(`PORTSTAMP-HANDOFF-2026-12-16.md`), so 12.13 GiB is under 1% of the target disk, but it is still
reserved even for a job whose archives expand to almost nothing. Jobs that fail the strict gate
become capacity-held with the formula values and wait for the operator.

## Recommendation and alternatives

1. **Recommended: 12 GiB default, operator-overridable.** It admits the repository's documented
   ten-GB bulk `sql-csv` workload (recipe needs 11,000,000,000 bytes) with 1,884,901,888 bytes of
   headroom for intermediate archive copies, and matches the existing 12 GiB accepted-budget unit
   test. It is not justified by the 400 GiB transport run and does not claim batch-scale
   qualification; a real 4–40 TB archive workload will still need an operator override.
2. **Exact lower bound: 11,000,000,000 bytes.** This is the literal quota in the offline benchmark
   recipe and costs 11,134,217,728 B reserve. It has no margin above the recipe; 12 GiB is the same
   decision rounded up to a conventional binary value with modest headroom.
3. **Keep 512 MiB and require bulk operators to set `--expanded-limit`.** This keeps the reserve at
   640 MiB by default and keeps the policy explicit in deployment configuration (matching the
   handoff's description of item 4 as a policy setting, not a code change). The cost is that a
   default deployment holds the documented ten-GB `sql-csv` job unless the operator knows to raise
   the flag.
4. **16 GiB or larger.** No repository evidence needs it; it raises the per-job reserve to ~16.13
   GiB and should wait for real archive-size evidence.

The owner decision is whether the default should cover the ten-GB synthetic bulk workload at the
cost of a ~12.13 GiB reserve on every job, or remain a 640 MiB reserve with bulk operators opting
in via `--expanded-limit`.

## Places to change if approved

- **Constant/default:** `src/lib.rs`: add a named constant (for example
  `pub const DEFAULT_EXPANDED_LIMIT: u64 = 12 * 1024 * 1024 * 1024;`) and use it for
  `ExtractLimits::default().bytes`; keep `files`, `depth` and `path_bytes` unchanged.
- **CLI help/default:** `src/bin/jobd/options.rs`: give `expanded_limit` a help comment stating it
  is the job-wide total extracted derived bytes (not a ratio), the default, and that raising it
  raises the admission reserve by the same amount; `default_value_t` follows the constant. Add a
  unit test that the default `Options`/`ExtractLimits` value is the chosen constant and that
  `Intake.reserve_bytes` reflects it.
- **README:** document the default and semantics near the root-folder capacity-gate section (or a
  small resource-limits paragraph): `--expanded-limit` is an absolute job-wide derived-byte cap
  across all archives in one job; it is a default an operator can override; changing it changes
  the formula's reserve; it does not raise `--scan-limit` or bound originals. Amend the item 2
  sentence that says `Intake.reserve_bytes` is unchanged to say that was for the mapping at a
  given `expanded_limit`; a default change changes the reported value. State explicitly that the
  400 GiB qualification was raw-object transport and does not establish archive expansion sizes.
- **Tests:** update `src/bin/jobd/options.rs` tests (assert default value and keep/rename the
  12 GiB acceptance test), `src/bin/jobd/intake.rs` reserve tests if they should pin the default
  reserve, and check fixtures using `ExtractLimits::default()` (waiver/worker/ledger session
  records); integration tests already pass explicit `--expanded-limit` values
  (`tests/pipeline.py` defaults to 262144, `tests/root.py` passes a huge value, verify-portstamp
  passes 262144 or a forced value), so none currently assert the 512 MiB default.
- **Verify skill:** no new flow; if implemented, add a one-line note in
  `.agents/skills/verify-portstamp/features/root-folders.md` that the default reserve includes the
  new default `expanded_limit` and that launchers pass an explicit override. No new feature recipe
  is needed for a default constant change alone.
- **Ceiling/behavior check:** no documented `expanded_limit` ceiling is raised; `--scan-limit`
  remains capped at 1.5 GB; the extractor's per-file kernel write cap follows the remaining
  expanded budget (so a single derived member may now be written up to 12 GiB before scanning,
  with chunked partial coverage above 1.5 GB). Confirm that is acceptable as part of approving the
  value.

## Deferrals

No change to per-archive expansion ratios, per-file derived limits, adaptive/forecasting defaults,
`--file-limit` or `--depth-limit`, the 1.5 GB `--scan-limit` ceiling, staging/retention policy, or
uploader transport. No real 4–40 TB archive-expansion qualification is added. No trust/config file
binding for `expanded_limit` is proposed.

## Evidence inspected

- `src/lib.rs` (`ExtractLimits`, `DEFAULT_SCAN_LIMIT`, `DEFAULT_CHUNK_SIZE`, `manifest_limit`)
- `src/bin/jobd/options.rs` (`expanded_limit` default at line 82; positive-only validation;
  `a_twelve_gigabyte_expansion_budget_is_accepted`)
- `src/bin/jobd/worker.rs` (job-wide expansion budget shared across sources)
- `src/bin/extractor/mod.rs` (byte charging, declared-size checks, intermediate container/stream
  writes)
- `src/bin/jobd/extract.rs` (worker output bounds and `SandboxLimits::with_file_limit`)
- `src/bin/jobd/intake.rs` (`AUDIT_RESERVE`, `SCAN_SCRATCH_MARGIN_CHUNKS`, `non_original_reserve`,
  `capacity`)
- `README.md` "Bulk transport qualification (2026-12-16...)" and root-folder capacity gate
- `PORTSTAMP-HANDOFF-2026-12-16.md` §4 item 2/4, §5 laptop 2 TB target, §2/3 qualification and
  unqualified batch scale
- `tests/bulk-qual.py` (single raw fixture through `MockJobd`/uploader, no jobd extraction)
- `dev-harness/package_benchmark.py` (10,000,000,000-byte `sql-csv` recipe and
  `--expanded-limit 11000000000`)
