<!-- pstack PR template. Every section marked mandatory is checked by enforce/evidence-check.mjs.
     Headings follow pstack's own Opening a PR playbook, plus the machine-wide pstack gates. -->
## Finish condition

<the observable state that ends this unit, written before work started>

## Why

<the user-visible problem, one paragraph>

## What changed

<one paragraph; link the key files>

## Scope

<what this PR deliberately does not touch>

## Tradeoffs

<only rejected alternatives a reviewer would otherwise ask about>

## Blast Radius

<what else can break, and how that was checked>

## Verification

<!-- Mandatory. One item per line. The checker rejects this section if it has no artifact:/command: item.
     CI alone is not evidence: keep at least one artifact: or command: that runs outside CI. -->
- artifact: `<path in repo or https URL>` — what it shows (before/after, screenshot, trace)
- command: `<exact command you ran>` — its result, and the failing run it replaced
- ci: `<workflow run or job>` — only as a supplement, never the only item

## Visual proof

<!-- Mandatory. At least one local visual: file (PNG/JPG/WebP/GIF/MP4/WebM) that resolves and matches
     its media signature, checked by enforce/evidence-check.mjs. -->
- visual: `verification/artifacts/<run-id>/visual-proof/proof.png` — what it shows

## Independent verifier

<!-- Mandatory. A fresh agent that did not write the change. Independence is prose; its presence is checked. -->
- agent/session: `<fresh agent or session that did not write this change>`
- verdict: `<pass|fail>` — artifact it relied on

## Deferrals

<!-- Mandatory. Write "none — <reason>" if nothing is deferred. -->
<deferred items and why>

## Layer

<which layer this change lives in: 1 = context loaded every turn, 2 = mechanical gate, 3 = prose skill/playbook>
