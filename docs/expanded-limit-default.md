# Expanded limit default for bulk deployments — decision record

Status: implemented on 2026-12-17 as a chief decision the owner can override. The jobd
`--expanded-limit` default is **12 GiB** (`12 * 1024^3` = 12,884,901,888 bytes). The
11,000,000,000-byte recipe alternative is not chosen. The change is scoped to the jobd CLI option;
the shared library `ExtractLimits::default()` remains 512 MiB.

## Decision and scope

- **Default:** `src/bin/jobd/options.rs::DEFAULT_EXPANDED_LIMIT` is 12 GiB and is used as
  `default_value_t` for `--expanded-limit`. It is an operator-overridable policy default, not a
  policy guarantee, not a trust/config-file binding, and not a bulk archive qualification.
- **Why 12 GiB:** the repository's offline `sql-csv` benchmark recipe configures
  `--expanded-limit 11000000000` for its 10,000,000,000-byte unpacked corpus; 12 GiB covers that
  configured allowance with 1,884,901,888 bytes of headroom for intermediate framing that the
  extractor also charges. The 11,000,000,000 value is the recipe's configured allowance, not a
  measured lower bound, and the recipe also overrides file count, depth and timeouts; it is not
  chosen. The 12 GiB value matches the existing `a_twelve_gigabyte_expansion_budget_is_accepted`
  unit test. The owner chose 12 GiB as a chief decision that can be overridden.
- **Why jobd-only:** `ExtractLimits::default()` in `src/lib.rs` is a shared library default used
  beyond the jobd policy option: `options.rs` uses its `files`, `depth` and `path_bytes` fields,
  and jobd records `ExtractLimits::default()` in fallback summaries for failed/cancelled jobs
  (`worker.rs::summary_outcome`) and in ledger/waiver tests. Changing the library default would
  silently change unrelated extraction-record defaults. Only the jobd `--expanded-limit` option
  default changes; `ExtractLimits::default().bytes` stays 512 MiB.
- **Capacity cost:** with default `chunk_size` (64 MiB), `audit_reserve` (64 MiB) and `margin`
  (64 MiB), the per-job non-original reserve rises from 671,088,640 bytes (640 MiB) to
  13,019,119,616 bytes (12.125 GiB / ~13.02 GB), an increase of 12,348,030,976 bytes (~0.65% of a
  2 TB decimal disk). The reserve is charged at flat `Start` and at each root-child boundary even
  when a job expands much less; raising or lowering `--expanded-limit` changes it one-for-one.
- **Not established:** the 400 GiB bulk-transport qualification does not establish archive
  expansion sizes, and batch-scale 4–40 TB archive expansion remains unqualified. A real 4–40 TB
  workload will still need an operator override.

## What `expanded_limit` actually bounds

`--expanded-limit` is an **absolute job-wide derived-bytes cap**, not an expansion ratio and not a
per-file cap:

- `src/lib.rs::ExtractLimits::default` keeps `bytes` at 512 MiB; `src/bin/jobd/options.rs` now
  exposes `--expanded-limit` with `default_value_t = DEFAULT_EXPANDED_LIMIT` (12 GiB).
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
  actually expands to the cap. A flat `Start` refusal creates no job; at a root-child boundary a
  failed gate records a durable `capacity_held` child and stops the root run.
- It does not bound staged original sizes; those are the separate `original_size` term. It also
  does not raise the whole-file AV cutoff `--scan-limit` (capped at 1.5 GB), and derived leaves
  above that cutoff still take the chunked partial-coverage path. There is no documented upper
  ceiling for `--expanded-limit`: validation in `src/bin/jobd/options.rs::Options::validate` only
  requires it to be positive, and the existing unit test accepts 12 GiB.

## What the 400 GiB bulk-transport qualification implies

The README bulk qualification is one **400 GiB non-sparse raw original** per transport, delivered
by `portstamp-uploader` and read back with its whole-file SHA-256 verified. `tests/bulk-qual.py`
drives the uploader against a `MockJobd` with one fixture descriptor; it does not run jobd staging
or extraction. It therefore proves uploader transport and payload readback only, not jobd staging,
and it measures no extraction usage at all — neither a raw-leaf zero nor an archive-expanded size.
The handoff and README both record that batch-scale evidence (4–40 TB, many originals per job) and
production pilot targets are still unqualified, so there is no real bulk archive-expanded
measurement to set the default from.

The one concrete archive-expansion workload in the repository is the offline `sql-csv` benchmark:
`dev-harness/package_benchmark.py` prepares a corpus of 10,000,000,000 bytes of unpacked payload
and its reproducible run command passes `--expanded-limit 11000000000`, stating that the quota
admits the payload plus the intermediate archive framing/content the extractor also charges. That
command is a configured allowance, not a measured lower bound; it also passes
`--file-limit 4096 --depth-limit 6 --worker-timeout-secs 1800 --max-job-secs 86400
--definitions-max-age-secs 31536000`. The options unit test's 12 GiB case describes the same
ten-GB benchmark. That is synthetic evidence for a ten-GB workload, not for a 40 TB batch.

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
| 512 MiB (library fallback / previous jobd default) | 671,088,640 B (640 MiB) | — | 0.03% |
| 11,000,000,000 B (benchmark recipe configured allowance, not chosen) | 11,134,217,728 B (10.37 GiB) | +10,463,129,088 B | 0.56% |
| 12 GiB (12,884,901,888 B, implemented default) | 13,019,119,616 B (12.13 GiB) | +12,348,030,976 B (11.5 GiB) | 0.65% |

The reserve is per admitted job, not a forecast of all future children; each root child is gated
when its turn starts. A 2 TB disk is the recorded laptop hardware target
(`PORTSTAMP-HANDOFF-2026-12-16.md`), so 12.13 GiB is under 1% of the target disk, but it is still
reserved even for a job whose archives expand to almost nothing. At a root-child boundary a
failed strict gate becomes a durable capacity-held child with the formula values and stops the run
until the operator retries or cancels; a flat `Start` refusal creates no job.

## Decision and alternatives

1. **Implemented: 12 GiB jobd default, operator-overridable.** Covers the documented ten-GB bulk
   `sql-csv` recipe allowance (11,000,000,000 bytes) with 1,884,901,888 bytes of headroom for
   intermediate archive copies. Not justified by the 400 GiB transport run and does not claim
   batch-scale qualification.
2. **Not chosen: 11,000,000,000 bytes.** This is the configured quota in the offline benchmark
   recipe, not a measured lower bound; it has no headroom above the recipe and the recipe also
   overrides file count, depth and timeouts.
3. **Not chosen: keep the jobd default at 512 MiB and require bulk operators to set
   `--expanded-limit`.** That would keep the default reserve at 640 MiB, but a default deployment
   would hold the documented ten-GB `sql-csv` job unless the operator raised the flag. The shared
   library fallback remains 512 MiB only for non-policy records.
4. **Not chosen: 16 GiB or larger.** No repository evidence needs it; it raises the per-job
   reserve to ~16.13 GiB and should wait for real archive-size evidence.

## Implemented changes

- **Constant/default:** `src/bin/jobd/options.rs` adds `pub const DEFAULT_EXPANDED_LIMIT: u64 = 12
  * 1024 * 1024 * 1024` and uses it only for the `--expanded-limit` CLI default; the field help
  says it is the job-wide extracted derived-byte cap, defaults to 12 GiB, and is
  operator-overridable with the reserve moving one-for-one. `ExtractLimits::default().bytes` in
  `src/lib.rs` remains 512 MiB.
- **Tests:** `src/bin/jobd/options.rs` adds a test that the default jobd option is
  `DEFAULT_EXPANDED_LIMIT` (12 GiB), `ExtractLimits::default().bytes` stays 512 MiB, the default
  `non_original_reserve` is 13,019,119,616 bytes, and an explicit
  `--expanded-limit 11000000000` override is accepted. The existing 12 GiB benchmark
  acceptance test stays. Integration fixtures already pass explicit `--expanded-limit` values
  (`tests/pipeline.py` defaults to 262144, `tests/root.py` passes a forced value, verify-portstamp
  passes 262144 or a forced value), so none assumed the 512 MiB jobd default.
- **README:** documents the 12 GiB jobd default, operator override, absolute job-wide semantics,
  the resulting 13,019,119,616-byte per-job reserve and its 0.65% share of a 2 TB disk; amends the
  item-2 "reserve unchanged" sentence to say that was for a given `expanded_limit` and a default
  change changes `Intake.reserve_bytes`; states that the 400 GiB qualification was raw-object
  transport and does not establish archive expansion sizes.
- **Verify skill:** `.agents/skills/verify-portstamp/features/root-folders.md` gotcha now notes
  the 12 GiB jobd default and that launchers pass an explicit `--expanded-limit` override. The
  intake feature entry does not name the default, so no new feature recipe is added.
- **Ceiling/behavior check:** no documented `expanded_limit` ceiling is raised; `--scan-limit`
  remains capped at 1.5 GB; the extractor's per-file kernel write cap follows the remaining
  expanded budget (so a single derived member may now be written up to 12 GiB before scanning,
  with chunked partial coverage above 1.5 GB). This is accepted with the default.

## Deferrals

No change to per-archive expansion ratios, per-file derived limits, adaptive/forecasting defaults,
`--file-limit` or `--depth-limit`, the 1.5 GB `--scan-limit` ceiling, staging/retention policy, or
uploader transport. No real 4–40 TB archive-expansion qualification is added. No trust/config file
binding for `expanded_limit` is proposed.

## Evidence inspected

- `src/lib.rs` (`ExtractLimits`, `DEFAULT_SCAN_LIMIT`, `DEFAULT_CHUNK_SIZE`, `manifest_limit`)
- `src/bin/jobd/options.rs` (`DEFAULT_EXPANDED_LIMIT`, help text, new default/override test;
  positive-only validation; `a_twelve_gigabyte_expansion_budget_is_accepted`)
- `src/bin/jobd/worker.rs` (job-wide expansion budget shared across sources;
  `summary_outcome` fallback summary using `ExtractLimits::default()`)
- `src/bin/extractor/mod.rs` (byte charging, declared-size checks, intermediate container/stream
  writes)
- `src/bin/jobd/extract.rs` (worker output bounds and `SandboxLimits::with_file_limit`)
- `src/bin/jobd/intake.rs` (`AUDIT_RESERVE`, `SCAN_SCRATCH_MARGIN_CHUNKS`, `non_original_reserve`,
  `capacity`)
- `README.md` "Bulk transport qualification (2026-12-16...)" and root-folder capacity gate
- `PORTSTAMP-HANDOFF-2026-12-16.md` §4 item 2/4, §5 laptop 2 TB target, §2/3 qualification and
  unqualified batch scale
- `tests/bulk-qual.py` (single raw fixture through `MockJobd`/uploader; no jobd staging or
  extraction)
- `dev-harness/package_benchmark.py` (10,000,000,000-byte `sql-csv` recipe, `--expanded-limit
  11000000000`, plus file/depth/timeouts overrides)
