# P0.7 evidence-check refresh — report

Goal: replace the stale `enforce/evidence-check.mjs` (11545 B, sha256 `a1a53fd…`) with the global
pstack copy (17307 B, sha256 `e2eeec5…`) in five repos, and make `check-repo-ready.sh` fail a repo
whose copy drifts from the global one.

Chief-ops (this clone) is swapped, tested, and committed. The other four clones were prepared by the
Chief with the same swap; this artifact gives the shared commands and per-repo table, and the Chief
runs the commands there after this report.

## Per-repo table

| repo | branch | before sha256 / bytes | after sha256 / bytes | tests | status |
| --- | --- | --- | --- | --- | --- |
| chief-ops | `chore/refresh-evidence-check` | `a1a53fd4bad69aea475d53aea465e0a6193447a09feac252c1691d4bf8e62af1` / 11545 | `e2eeec5db1acbf71238d03bd891cea860df771cd31ceebb9d50f7dc1f923477a` / 17307 | `node --test` 167/167 pass, exit 0 | verified here |
| agent-sandbox | `chore/refresh-evidence-check` | `a1a53fd…` / 11545 | `e2eeec5…` / 17307 | run repo's own test command (record result) | prepared by Chief; commands below |
| hc-tidy | `chore/refresh-evidence-check` | `a1a53fd…` / 11545 | `e2eeec5…` / 17307 | run repo's own test command (record result) | prepared by Chief; commands below |
| portstamp | `chore/refresh-evidence-check` | `a1a53fd…` / 11545 | `e2eeec5…` / 17307 | run repo's own test command (record result) | prepared by Chief; commands below |
| portstamp-bootc | `chore/refresh-evidence-check` | `a1a53fd…` / 11545 | `e2eeec5…` / 17307 | run repo's own test command (record result) | prepared by Chief; commands below |

The before sha/bytes come from `git show HEAD:enforce/evidence-check.mjs` in this clone (the same
stale 11545 B copy the work unit names) and were confirmed here. The after sha matches the global
copy byte for byte (`cmp` exit 0).

## Exact commands

### Per repo (run in each clone, cwd = repo root)

```sh
# (a) byte-identical to the global pstack copy
sha256sum enforce/evidence-check.mjs
# expect e2eeec5db1acbf71238d03bd891cea860df771cd31ceebb9d50f7dc1f923477a
wc -c enforce/evidence-check.mjs
# expect 17307
sha256sum ~/.agents/pstack/enforce/evidence-check.mjs
cmp enforce/evidence-check.mjs ~/.agents/pstack/enforce/evidence-check.mjs
# expect exit 0

# (b) visual support present
grep -c visual enforce/evidence-check.mjs
# expect > 0 (18 in the 17307 B copy)

# (c) repo's own tests
node --test
# chief-ops: 167 tests / 167 pass / 0 fail, exit 0

# (d) PR-CI-shaped fixture run: body with a local PNG visual passes; plain-text visual rejected
node enforce/evidence-check.mjs pr --repo . --body <fixture-body>
```

### PR-CI-shaped fixtures (chief-ops, run here)

Scratch repo at `/tmp/evfx/repo` with the global checker at `enforce/evidence-check.mjs`, a
non-media `foo.txt`, and a valid PNG at
`verification/artifacts/20261225-evidence-gate-refresh/visual-proof/proof.png`.

| fixture body | result | exit |
| --- | --- | --- |
| `pr-visual-png.md`: `visual:` pointing at the PNG under `## Verification` and `## Visual proof` | `evidence OK` | 0 |
| `pr-visual-txt.md`: `visual: foo.txt` (plain text, non-media) | `FAIL: visual artifact must be a PNG/JPG/JPEG/WebP/GIF/MP4/WebM file (got .txt): foo.txt` + `FAIL: "## Visual proof" must include at least one local visual: file (PNG/JPG/WebP/GIF/MP4/WebM) that resolves` | 1 |
| `pr-no-visual.md`: no `## Visual proof` section | `FAIL: missing or empty "## Visual proof" section` | 1 |

Behaviour of the global 17307 B checker, confirmed by those runs (it is what CI will run):

- A `visual:` item must be a repo-relative PNG/JPG/JPEG/WebP/GIF/MP4/WebM whose magic bytes match.
  Plain-text paths are rejected; `visual: foo.txt` fails with exit 1.
- `## Visual proof` is now mandatory on every PR body, with at least one resolving local media file.
  A body without a visual is **not** acceptable under the global checker (exit 1), even though the old
  11545 B checker accepted all three fixtures (exit 0). This is the behaviour change the refresh brings.
- A `visual:` line inside `## Verification` is also validated; putting the media file only there and
  omitting the `## Visual proof` section still fails (exit 1).

Because of that, `drive gates` and the PR template in chief-ops needed two repo-owned fixes (below).

### Repo-owned fixes the swap required in chief-ops

1. `.github/pull_request_template.md` had no `## Visual proof` section, so a PR written from the
   template would fail the new gate. Added the mandatory section with an example `visual:` line.
   Diff: `diffs/pull-request-template.diff`.
2. `.agents/skills/verify-chief-ops/scripts/verify.sh` `drive gates` fixtures `pr-good.md` and
   `pr-bad-artifact.md` had no visual proof, so `gates-pr-accept` failed (exit 1, observed) and the
   accept fixture stopped testing acceptance. Added one local `visual:` line (an existing committed
   PNG) to both. `drive gates` then passed 6/6, exit 0. Diff:
   `diffs/verify-sh-gates-fixture.diff`.

These two are needed in each sibling repo too if it carries the same template and verify skill. Run
the sibling fixture command to find out; the same two edits apply.

## Verification outputs (chief-ops)

- `sha256sum enforce/evidence-check.mjs` → `e2eeec5db1acbf71238d03bd891cea860df771cd31ceebb9d50f7dc1f923477a`
- `cmp enforce/evidence-check.mjs ~/.agents/pstack/enforce/evidence-check.mjs` → exit 0
- `grep -c visual enforce/evidence-check.mjs` → 18 (old copy: 0)
- `node --test` → `tests 167 / pass 167 / fail 0`, exit 0
- `VERIFY_RUN_ID=20261225-evidence-gate-refresh bash .agents/skills/verify-chief-ops/scripts/verify.sh launch|doctor|drive gates` → exit 0, 6/6 PASS
- Fixture gates table above (0 / 1 / 1)
- Parity fixture test: all PASS (next section)

Full logs: `assertions.log`.

## Copy-parity check for `check-repo-ready.sh` (host file, delivered as a diff)

The host script is read-only in this sandbox, so the intended edit is delivered as
`diffs/check-repo-ready.diff`, against the current host file
(`~/.agents/skills/chief-dispatch/scripts/check-repo-ready.sh`, 140 lines, 5300 B). The full patched
copy is `check-repo-ready.after.sh` for reference.

Design:

- After the existing executability check, read `enforce/evidence-check.mjs` and the global checker at
  `${PSTACK_EVIDENCE_GLOBAL:-$HOME/.agents/pstack/enforce/evidence-check.mjs}`.
- Compare sha256 (helper `sha_file`, `sha256sum` with `shasum -a 256` fallback).
- If the global file is missing, `fail "global pstack evidence checker not found: $EVIDENCE_GLOBAL"`
  (fail closed, names the path).
- If the repo copy differs, `fail "enforce/evidence-check.mjs is stale (sha LOCAL != global sha GLOBAL); copy <global path> to enforce/evidence-check.mjs"`, which increments `FAILURES` so the
  ready gate exits 1.
- If they match, `pass "enforce/evidence-check.mjs matches the global pstack copy"`.
- All existing checks and `--ship` mode are untouched.

Apply it on the host:

```sh
cd ~/.agents/skills/chief-dispatch/scripts
patch -p1 < /path/to/diffs/check-repo-ready.diff   # or apply check-repo-ready.after.sh
git -C ~/.agents/skills/chief-dispatch diff -- scripts/check-repo-ready.sh   # if tracked
```

### Parity fixture test (`test-parity.sh`)

Because the patched host script cannot be run in place, `test-parity.sh` copies the current host
script into a scratch dir, applies `diffs/check-repo-ready.diff` with `patch`, builds minimal ready
fixture repos, and runs the patched copy. Real output in `assertions.log` section 6:

| fixture | expected | actual | exit |
| --- | --- | --- | --- |
| stale repo (OLD 11545 B `a1a53fd…` copy) | FAIL stale, NOT READY | `FAIL: enforce/evidence-check.mjs is stale (sha a1a53fd4… != global sha e2eeec5d…); copy ~/.agents/pstack/enforce/evidence-check.mjs to enforce/evidence-check.mjs`, `NOT READY: … has 1 failure(s)` | 1 |
| global repo (17307 B `e2eeec5…` copy) | PASS parity, READY | `PASS: enforce/evidence-check.mjs matches the global pstack copy`, `READY` | 0 |
| stale repo with default global path (no env override) | FAIL stale | FAIL line naming `~/.agents/pstack/enforce/evidence-check.mjs` | 1 |
| global repo with `PSTACK_EVIDENCE_GLOBAL` pointing at a missing file | fail closed | `FAIL: global pstack evidence checker not found: …/does-not-exist.mjs` | 1 |
| `--ship` on global repo (clean, branch ahead, evidence, artifact) | READY (ship mode) | `PASS: ship branch`, `PASS: strict commit evidence resolves`, `READY (ship mode)` | 0 |
| `--ship` on dirty global repo | FAIL uncommitted | `FAIL: uncommitted tracked changes present` | 1 |

`RESULT: all parity fixtures PASS`.

## Five-repo rollout (for the Chief)

All five branches already exist as `chore/refresh-evidence-check` in the sibling clones. After this
report, in each sibling clone (cwd = clone root):

```sh
# 1. confirm the swap is in place
sha256sum enforce/evidence-check.mjs                 # e2eeec5db1acbf71238d03bd891cea860df771cd31ceebb9d50f7dc1f923477a
wc -c enforce/evidence-check.mjs                     # 17307
cmp enforce/evidence-check.mjs ~/.agents/pstack/enforce/evidence-check.mjs   # exit 0
grep -c visual enforce/evidence-check.mjs            # > 0
# 2. run repo tests
node --test                                          # record pass count
# 3. if the repo carries .github/pull_request_template.md or the verify skill,
#    apply the same two repo-owned fixes from diffs/pull-request-template.diff and
#    diffs/verify-sh-gates-fixture.diff (paths are repo-relative; check each repo) and re-run
#    its fixture gate command.
# 4. commit the swap + artifact on chore/refresh-evidence-check:
git add enforce/evidence-check.mjs .github/pull_request_template.md \
        .agents/skills/verify-*/scripts/verify.sh \
        verification/artifacts/20261225-evidence-gate-refresh
git commit -F <commit message with Evidence: lines>   # e.g. Evidence: artifact: verification/artifacts/20261225-evidence-gate-refresh/report.md
```

Commit message shape for the four siblings (strict evidence needs a resolvable `Evidence:` line):

```
chore(enforce): refresh evidence-check.mjs to the global pstack copy (17307 B)

Evidence: artifact: verification/artifacts/20261225-evidence-gate-refresh/report.md
Evidence: command: node --test
```

## PRs the Chief will open (all ready for review, not draft)

Branch name in all five: `chore/refresh-evidence-check`.
Title in all five: `chore(enforce): refresh evidence-check.mjs to the global pstack copy (17307 B)`.
Body: this artifact's `pr-body.md`, with the per-repo row filled in each repo. Each repo's branch
commits this same artifact dir with its own repo name in the table; keep it small (report, assertions,
PNG, diffs).

| repo | PR head branch | PR title |
| --- | --- | --- |
| chief-ops | `chore/refresh-evidence-check` | `chore(enforce): refresh evidence-check.mjs to the global pstack copy (17307 B)` |
| agent-sandbox | `chore/refresh-evidence-check` | same |
| hc-tidy | `chore/refresh-evidence-check` | same |
| portstamp | `chore/refresh-evidence-check` | same |
| portstamp-bootc | `chore/refresh-evidence-check` | same |

## Not verified / deferrals

- The other four repos' own tests and fixture gates are not run here (sandbox forbids reading or
  writing sibling clones). The Chief runs the commands above in each after this report.
- The host `check-repo-ready.sh` was not edited or run in place. The patch was verified on a
  scratch copy built from the current host script; applying it on the host is left to the Chief.
- Real `gh`, real CI, and network are not used. Independent verification is pending a fresh verifier.
