# Visual proof — P0.7 evidence-check refresh

`proof.png` is rendered with `~/.agents/pstack/enforce/capture-proof terminal` from the real run
output of this repo (`assertions.log`, `verify.sh drive gates`, `node --test`).

It shows:

- The per-repo before/after table (chief-ops swapped and verified; the four sibling repos pending
  the Chief's identical swap and push).
- `sha256sum enforce/evidence-check.mjs` == `e2eeec5db1acbf71238d03bd891cea860df771cd31ceebb9d50f7dc1f923477a`,
  equal to `~/.agents/pstack/enforce/evidence-check.mjs`.
- `cmp` exit 0 against the global copy, `grep -c visual` = 18.
- `node --test`: 167 tests, 167 pass, 0 fail, exit 0.
- `verify.sh launch` / `doctor` / `drive gates` exit 0 with 6/6 gate-fixture assertions.
- Parity fixture result: stale fixture exit 1, global fixture exit 0, missing global exit 1,
  `--ship` mode exit 0.

Regenerate:

```sh
~/.agents/pstack/enforce/capture-proof terminal \
  --input visual-proof/proof.txt \
  --out visual-proof/proof.png \
  --title "P0.7 evidence-check refresh — chief-ops"
```
