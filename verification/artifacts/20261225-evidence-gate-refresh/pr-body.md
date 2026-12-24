## Finish condition

All five repos carry `enforce/evidence-check.mjs` byte-identical to the global pstack copy (17307 B,
sha256 `e2eeec5db1acbf71238d03bd891cea860df771cd31ceebb9d50f7dc1f923477a`), `grep -c visual` > 0, each
repo's own tests pass, and `check-repo-ready.sh` fails a stale copy with a named global path.

## Why

The five repos shipped a stale 11545 B evidence checker that predates pstack's `visual:` proof
support and the mandatory `## Visual proof` section. CI runs the repo copy, so PR bodies written to
the current pstack template were accepted or rejected on different rules than the global gate.

## What changed

- `enforce/evidence-check.mjs`: whole-file copy of `~/.agents/pstack/enforce/evidence-check.mjs`
  (11545 B `a1a53fd…` → 17307 B `e2eeec5…`); adds `visual:` evidence items with media-signature
  validation and the mandatory `## Visual proof` section.
- `.github/pull_request_template.md`: adds the mandatory `## Visual proof` template section.
- `.agents/skills/verify-chief-ops/scripts/verify.sh` `drive gates`: `pr-good.md` and
  `pr-bad-artifact.md` fixtures gain a local `visual:` line so the accept and reject-by-artifact
  fixtures still exercise their own assertion under the new checker.
- `verification/artifacts/20261225-evidence-gate-refresh/`: report, assertions, parity diff, parity
  fixture test, PR body, visual proof PNG.

## Scope

No change to the commit-evidence path, `.pstack/evidence.yml`, the workflow file, or any chief-ops
runtime module. The host `check-repo-ready.sh` parity check is delivered as a diff plus fixture test
only; the host file is not edited from this sandbox.

## Tradeoffs

Old PR bodies and templates without `## Visual proof` now fail the PR gate. That is the global
checker's behaviour, and this PR aligns the repo with it rather than patching the checker. The
`drive gates` fixtures were updated to keep testing what they name instead of being weakened.

## Blast Radius

`enforce/evidence-check.mjs` is executed by `.github/workflows/evidence.yml` on every pull request and
push, and by `chief-ops dispatch check` as an executability check only. `node --test` passes 167/167;
`verify.sh drive gates` passes 6/6; parity fixtures pass for stale, global, missing-global and
`--ship` cases.

## Verification

- artifact: `verification/artifacts/20261225-evidence-gate-refresh/report.md` — per-repo table, commands, parity diff design
- artifact: `verification/artifacts/20261225-evidence-gate-refresh/assertions.log` — sha256sum, cmp, grep -c visual, node --test, gate fixtures, parity fixtures
- artifact: `verification/artifacts/20261225-evidence-gate-refresh/diffs/check-repo-ready.diff` — host script copy-parity check
- command: `node --test` — 167 pass, 0 fail (exit 0)
- command: `bash .agents/skills/verify-chief-ops/scripts/verify.sh drive gates` — 6/6 PASS (exit 0)
- visual: `verification/artifacts/20261225-evidence-gate-refresh/visual-proof/proof.png` — diff table and sha match

## Independent verifier

- agent/session: `<fresh agent or session that did not write this change>`
- verdict: `<pass|fail>` — artifact it relied on
- Verified head: `<40-hex sha> — verification/artifacts/20261225-evidence-gate-refresh/verifier-report.md`

## Deferrals

Independent verification is pending a fresh verifier. The other four repos are swapped by the Chief
from the same branch artifact; their per-repo commands are in `report.md`. The host
`check-repo-ready.sh` edit is applied by the Chief from `diffs/check-repo-ready.diff`, not here.

## Visual proof

- visual: `verification/artifacts/20261225-evidence-gate-refresh/visual-proof/proof.png` — assertions table and sha match
- index: `verification/artifacts/20261225-evidence-gate-refresh/visual-proof/index.md`
