# Fresh independent verifier report — P0.7 evidence gate refresh (portstamp)

verifier: pi:01a2a948-6342-7603-92ad-50f068ff60ae
independence: fresh verifier, not the author (separate clone)
verdict: PASS
Verified head: 2bbb0c9149bdd2eb8708328344abd06d2db8ae12

Work unit: verify PR "chore(enforce): refresh evidence-check.mjs to the global pstack copy
(17307 B)" on branch `chore/refresh-evidence-check`, clone at
`/home/donomarchym/.herdr/worktrees/p07-verify-portstamp`. Read-only except this report-only commit.

## Summary

The swap is byte-identical to the global pstack checker, the old blob is the stale 11545 B copy,
strict commit evidence resolves, the repo's non-sandboxed-blocked tests pass, `doctor.sh` and
`tests/audit.py` pass, and the new PR gate behaves as documented (rejects non-media `visual:` and
missing `## Visual proof`, accepts a real PNG, and accepts the filled verifier section). Defects
found are documentation/artifact completeness issues, listed at the end; none changes runtime
behaviour or blocks a user.

## 1. Checker identity — PASS

```text
$ sha256sum enforce/evidence-check.mjs
e2eeec5db1acbf71238d03bd891cea860df771cd31ceebb9d50f7dc1f923477a  enforce/evidence-check.mjs
$ wc -c enforce/evidence-check.mjs
17307 enforce/evidence-check.mjs
$ cmp enforce/evidence-check.mjs ~/.agents/pstack/enforce/evidence-check.mjs; echo cmp=$?
cmp=0
$ grep -c visual enforce/evidence-check.mjs
18
$ git show HEAD~1:enforce/evidence-check.mjs | sha256sum
a1a53fd4bad69aea475d53aea465e0a6193447a09feac252c1691d4bf8e62af1  -
$ git show HEAD~1:enforce/evidence-check.mjs | wc -c
11545
$ git show HEAD~1:enforce/evidence-check.mjs | grep -c visual
0
$ git show HEAD:enforce/evidence-check.mjs | sha256sum
e2eeec5db1acbf71238d03bd891cea860df771cd31ceebb9d50f7dc1f923477a  -
```

## 2. Strict commit evidence — PASS

```text
$ git rev-parse HEAD
2bbb0c9149bdd2eb8708328344abd06d2db8ae12
$ node enforce/evidence-check.mjs commits --repo . --range HEAD~1..HEAD --strict
evidence OK
exit=0
$ git log -1 --format='%B' HEAD | grep 'Evidence:'
Evidence: artifact: verification/artifacts/20261225-evidence-gate-refresh/repo-assertions.log
Evidence: artifact: verification/artifacts/20261225-evidence-gate-refresh/report.md
```

Both referenced artifact paths exist in HEAD (`git cat-file -e HEAD:<path>` succeeded for each).

## 3. Repo tests and checks — PASS (with sandbox limit)

```text
$ cargo build --locked --bins
exit=0
$ timeout 120 bash .agents/skills/verify-portstamp/scripts/doctor.sh
PASS [doctor] ... (17 PASS lines, including bwrap=/usr/bin/bwrap, tmux-session=ok,
                      clamscan/clamd ClamAV 1.5.4, all five debug binaries)
DOCTOR OK
exit=0
$ python3 -B tests/audit.py
PASS: audit hold is durable, fail-closed, and cleared only by a signed fresh proof
exit=0
```

`cargo test --locked --lib --bins` was run twice. A full run hangs in this sandbox on three
`extract::tests` that spawn `bwrap --unshare-all`; `bwrap --unshare-all ... /bin/true` itself fails
here with `bwrap: open /proc/<pid>/ns/ns failed: Operation not permitted` (nested user namespaces
denied by nono). This is a sandbox limit, not a property of this change (the change does not touch
Rust code). Result with those three skipped, plus each remaining `extract::tests` run individually:

```text
$ cargo test --locked --lib --bins -- --skip extract::tests
lib              29 passed
portstamp-audit   0
portstamp-jobd  100 passed (6 filtered out)
portstamp-mediad 20 passed
portstamp-uploader 41 passed
other bins        0
exit=0
$ cargo test --locked --bin portstamp-jobd extract::tests::manifest
2 passed (manifest_outside_the_limits_is_rejected, manifest_is_adopted_only_when_it_matches_the_tree)
exit=0
$ cargo test --locked --bin portstamp-jobd extract::tests::a_hard_linked
1 passed (a_hard_linked_slot_is_not_a_single_regular_file)
exit=0
```

Totals: 193 tests pass, 0 fail; 3 extract tests (a_report_within_the_envelope_is_adopted,
a_report_beyond_the_envelope_is_rejected_without_adoption,
a_worker_that_dies_mid_extraction_leaves_nothing_adoptable) could not run in this sandbox because
they require `bwrap` user namespaces. Repo CI runs them under `cargo test --locked --all-targets`.

## 4. PR-body gate behaviour — PASS

Committed `pr-body.md` fails only on the intentional verifier placeholders:

```text
$ node enforce/evidence-check.mjs pr --repo . --body verification/artifacts/20261225-evidence-gate-refresh/pr-body.md
FAIL: verifier section must name agent/session: <fresh agent that did not write the change>
FAIL: verifier verdict is not pass: `<pass|fail>` — artifact it relied on
exit=1
```

Temp copy `/tmp/p07-verify-20261225/pr-filled.md` with
`agent/session: pi:01a2a948-6342-7603-92ad-50f068ff60ae`,
`verdict: PASS — verification/artifacts/20261225-evidence-gate-refresh/verifier-report.md`,
`Verified head: 2bbb0c9149bdd2eb8708328344abd06d2db8ae12 — verification/artifacts/20261225-evidence-gate-refresh/verifier-report.md`:

```text
$ node enforce/evidence-check.mjs pr --repo . --body /tmp/p07-verify-20261225/pr-filled.md
evidence OK
exit=0
```

Note on the verdict format: a backticked verdict value (`` `pass` ``) fails with
`FAIL: verifier verdict is not pass: `pass` — ...` because the regex reads the literal backtick as
the first character; unquoted `PASS` passes. Recorded as a checker quirk rather than a defect of this
PR; the filled value uses unquoted `PASS`.

Fixture repo `/tmp/p07-verify-20261225/repo` (global checker at `enforce/evidence-check.mjs`,
`foo.txt`, and the committed PNG at the artifact path), with a valid verifier section in each body:

```text
=== pr2-png (visual: verification/artifacts/20261225-evidence-gate-refresh/visual-proof/proof.png) ===
evidence OK
exit=0
=== pr2-txt (visual: foo.txt) ===
FAIL: visual artifact must be a PNG/JPG/JPEG/WebP/GIF/MP4/WebM file (got .txt): foo.txt
FAIL: "## Visual proof" must include at least one local visual: file (PNG/JPG/WebP/GIF/MP4/WebM) that resolves
exit=1
=== pr2-md (visual: verification/artifacts/20261225-evidence-gate-refresh/report.md) ===
FAIL: visual artifact must be a PNG/JPG/JPEG/WebP/GIF/MP4/WebM file (got .md): verification/artifacts/20261225-evidence-gate-refresh/report.md
FAIL: "## Visual proof" must include at least one local visual: file (PNG/JPG/WebP/GIF/MP4/WebM) that resolves
exit=1
=== pr2-no-visual (no ## Visual proof section) ===
FAIL: missing or empty "## Visual proof" section
exit=1
```

Old checker contrast (`diffs/old-evidence-check.mjs`, sha256 `a1a53fd…`): accepts both `pr2-txt` and
`pr2-no-visual` with `evidence OK`, exit=0, confirming the behaviour change is the swap.

## 5. Artifact checks — mostly PASS, defects below

- `visual-proof/proof.png`: 82755 bytes, magic `89 50 4e 47 0d 0a 1a 0a`, valid IHDR (1136x767),
  14 chunks, small enough (under 100 KB).
- `visual-proof/index.md`: names `proof.png`, the capture command
  (`~/.agents/pstack/enforce/capture-proof terminal --input visual-proof/proof.txt --out visual-proof/proof.png --title "P0.7 evidence-check refresh — chief-ops"`),
  and says the PNG is the chief-ops run output (limits: it is not a portstamp-specific capture).
- `repo-assertions.log` for portstamp records the sha/cmp/grep lines, `cargo test --locked --lib --bins`,
  `doctor.sh`, `tests/audit.py`, and the template change.
- `git diff --name-status HEAD~1..HEAD`: `M .github/pull_request_template.md`,
  `M enforce/evidence-check.mjs`, and the 12 added artifact files; template now contains `## Visual proof`
  with a `visual:` example line.

## Defects and limits

1. `report.md` per-repo table row for portstamp still reads
   `run repo's own test command (record result)` / `prepared by Chief; commands below`, even though
   `repo-assertions.log` for portstamp is committed. Documentation inconsistency only; commands and
   results are in `repo-assertions.log`.
2. `repo-assertions.log` describes `cargo test --locked --lib --bins` as
   `exit 0 (29 passed in the audit unit binary; other bins 0 tests)`. Observed here: 193 passing
   tests across `lib` (29), `portstamp-jobd` (103 non-bwrap), `portstamp-mediad` (20),
   `portstamp-uploader` (41); 3 `extract::tests` hang in this sandbox on `bwrap` user namespaces.
   The pass/fail result holds; the parenthetical test count is inaccurate.
3. `report.md` and `assertions.log` reference `test-parity.sh` and `check-repo-ready.after.sh`
   (host `check-repo-ready.sh` parity fixture) that are not committed in this artifact directory.
   `diffs/check-repo-ready.diff` is committed and applies to the current host script
   (`ab4190b9…`, 6177 B); the parity fixture could not be re-run from the committed files here.
4. `visual-proof/proof.png` is rendered from the chief-ops run, not portstamp; its table shows
   portstamp as `pending`. `visual-proof/index.md` states this explicitly.
5. The three `extract::tests` requiring `bwrap` could not be executed in this sandbox; repo CI runs
   them via `cargo test --locked --all-targets`.
