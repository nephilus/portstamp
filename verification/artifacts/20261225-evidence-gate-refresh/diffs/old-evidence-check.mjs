#!/usr/bin/env node
// pstack evidence gate. No dependencies.
//   node evidence-check.mjs pr --repo DIR --body FILE
//   node evidence-check.mjs commits --repo DIR --range A..B [--strict]
// Exit 0 = evidence present and resolvable, 1 = rejected, 2 = usage error.

import { existsSync, readFileSync, statSync, accessSync, constants } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve, isAbsolute, join } from "node:path";

const USAGE = `usage:
  evidence-check pr --repo DIR --body FILE
  evidence-check commits --repo DIR --range A..B [--strict]`;

function parseArgs(argv) {
  const out = { mode: argv[0], flags: {} };
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) throw new Error(`unexpected argument: ${a}`);
    const key = a.slice(2);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      if (key === "strict") { out.flags.strict = "true"; continue; }
      throw new Error(`missing value for ${a}`);
    }
    out.flags[key] = val;
    i++;
  }
  return out;
}

function git(repo, args, allowFail = false) {
  const r = spawnSync("git", ["-C", repo, ...args], { encoding: "utf8" });
  if (r.status !== 0) {
    if (allowFail) return null;
    throw new Error(`git ${args.join(" ")} failed: ${(r.stderr || "").trim()}`);
  }
  return r.stdout;
}

function pathLookup(name) {
  const dirs = (process.env.PATH || "").split(":");
  for (const d of dirs) {
    if (!d) continue;
    const p = join(d, name);
    try {
      accessSync(p, constants.X_OK);
      return true;
    } catch {}
  }
  return false;
}

function tokenize(line) {
  const tokens = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(line))) tokens.push(m[1] ?? m[2] ?? m[3]);
  return tokens;
}

// Pull the primary value out of an evidence line: prefer `backticks`, else
// text before an em/en dash used as a description separator.
function primaryValue(rest) {
  const b = rest.match(/`([^`]+)`/);
  if (b) return b[1].trim();
  const dash = rest.split(/\s+[—–]\s+|\s+--\s+/)[0];
  return dash.trim();
}

function readAt(repo, rev, path) {
  if (!rev) {
    try {
      return readFileSync(resolve(repo, path), "utf8");
    } catch {
      return null;
    }
  }
  return git(repo, ["show", `${rev}:${path}`], true);
}

function existsAt(repo, rev, path) {
  const p = path.replace(/^\.\//, "");
  if (isAbsolute(p)) {
    const ok = existsSync(p);
    return { ok, why: ok ? "" : `absolute path does not exist: ${p}` };
  }
  if (!rev) {
    const ok = existsSync(resolve(repo, p));
    return { ok, why: ok ? "" : `path does not exist in the working tree: ${p}` };
  }
  const r = spawnSync("git", ["-C", repo, "cat-file", "-e", `${rev}:${p}`], { encoding: "utf8" });
  return { ok: r.status === 0, why: r.status === 0 ? "" : `path does not exist at ${rev}: ${p}` };
}

function commandResolves(repo, rev, cmd) {
  const t = tokenize(cmd);
  if (!t.length) return { ok: false, why: "empty command" };
  const [a, b, c] = t;
  const pkgText = readAt(repo, rev, "package.json");
  const pkg = pkgText ? JSON.parse(pkgText) : null;

  if (a === "npm" || a === "pnpm" || a === "yarn" || a === "bun") {
    let script;
    if (a === "bun" && b === "run") script = c;
    else if (b === "run") script = c;
    else if (a === "npm" && (b === "test" || b === "start")) script = b;
    else script = b;
    if (!script) return { ok: false, why: `no script named in: ${cmd}` };
    if (!pkg || !pkg.scripts || !pkg.scripts[script]) {
      return { ok: false, why: `package.json has no script "${script}" for: ${cmd}` };
    }
    return { ok: true };
  }

  if (a === "make") {
    if (!b) return { ok: false, why: `make with no target: ${cmd}` };
    const mk = readAt(repo, rev, "Makefile");
    if (!mk) return { ok: false, why: `no Makefile for: ${cmd}` };
    const hit = mk.split("\n").some((l) => new RegExp(`^${b.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*:`).test(l));
    return { ok: hit, why: hit ? "" : `Makefile has no target "${b}" for: ${cmd}` };
  }

  if (a === "node" || a === "bun") {
    if (b && !b.startsWith("-") && /\//.test(b)) {
      const e = existsAt(repo, rev, b);
      return { ok: e.ok, why: e.why };
    }
    return { ok: pathLookup(a), why: pathLookup(a) ? "" : `${a} is not on PATH` };
  }

  if (a.startsWith("./") || a.startsWith("/") || a.includes("/")) {
    const e = existsAt(repo, rev, a);
    if (!e.ok) return e;
    if (!rev) {
      try {
        if (!statSync(resolve(repo, a)).isDirectory()) accessSync(resolve(repo, a), constants.X_OK);
      } catch {
        return { ok: false, why: `not executable: ${a}` };
      }
    }
    return { ok: true };
  }

  const ok = pathLookup(a);
  return { ok, why: ok ? "" : `command not found on PATH: ${a}` };
}

const EVIDENCE_RE = /^\s*(?:[-*]\s*)?(?:evidence\s*:\s*)?(artifact|command|ci)\s*:\s*(.+?)\s*$/i;
const PLACEHOLDER_RE = /^<.*>$/;
const PLACEHOLDER_VALUE_RE = /^[`\s]*<[\s\S]*>[`\s]*$/;

function collectEvidence(sectionText) {
  const items = [];
  for (const raw of sectionText.split("\n")) {
    const line = raw.replace(/<!--.*?-->/g, "").trimEnd();
    const m = line.match(EVIDENCE_RE);
    if (!m) continue;
    items.push({ kind: m[1].toLowerCase(), value: primaryValue(m[2]), raw: line.trim() });
  }
  return items;
}

function validateEvidence(repo, rev, items, errors) {
  let independent = 0;
  let nonCi = 0;
  for (const it of items) {
    if (!it.value || PLACEHOLDER_RE.test(it.value)) {
      errors.push(`evidence item has no value: ${it.raw}`);
      continue;
    }
    if (it.kind === "ci") continue;
    nonCi++;
    if (it.kind === "artifact") {
      if (/^https?:\/\//i.test(it.value)) {
        independent++;
        continue;
      }
      const e = existsAt(repo, rev, it.value);
      if (!e.ok) errors.push(e.why);
      else independent++;
    } else if (it.kind === "command") {
      const r = commandResolves(repo, rev, it.value);
      if (!r.ok) errors.push(r.why);
      else independent++;
    }
  }
  return { independent, nonCi };
}

function stripComments(text) {
  return text.replace(/<!--[\s\S]*?-->/g, "");
}

function section(body, name) {
  const names = Array.isArray(name) ? name : [name];
  const lines = body.split("\n");
  const startRe = new RegExp(
    `^#{1,6}\\s+(?:${names.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})\\s*$`,
    "i",
  );
  let start = -1;
  let level = 6;
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(#{1,6})\s+/);
    if (!m) continue;
    if (start === -1 && startRe.test(lines[i])) {
      start = i;
      level = m[1].length;
    } else if (start !== -1 && m[1].length <= level) {
      return lines.slice(start + 1, i).join("\n");
    }
  }
  return start === -1 ? null : lines.slice(start + 1).join("\n");
}

function meaningful(text) {
  const cleaned = stripComments(text)
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !PLACEHOLDER_RE.test(l) && !/^[-*]?\s*$/.test(l));
  return cleaned.join("\n").trim();
}

function checkPr(repo, body) {
  const errors = [];
  const finish = section(body, "Finish condition");
  if (finish === null || !meaningful(finish)) {
    errors.push('missing or empty "## Finish condition" section');
  }

  const ev = section(body, ["Evidence", "Verification"]);
  if (ev === null || !meaningful(ev)) {
    errors.push('missing or empty "## Evidence" (or "## Verification") section');
  } else {
    const items = collectEvidence(ev);
    if (!items.length) errors.push('"## Evidence" (or "## Verification") has no artifact:, command:, or ci: item');
    const { independent, nonCi } = validateEvidence(repo, null, items, errors);
    if (items.length && nonCi === 0) {
      errors.push("evidence is CI-only: add at least one artifact: file/URL or a command: that runs outside CI");
    } else if (nonCi > 0 && independent === 0) {
      errors.push("no evidence item resolved");
    }
  }

  const ver = section(body, "Independent verifier");
  if (ver === null || !meaningful(ver)) {
    errors.push('missing or empty "## Independent verifier" section');
  } else {
    const agent = ver.match(/agent(?:\/session)?\s*:\s*(.+)/i);
    const verdict = ver.match(/verdict\s*:\s*(.+)/i);
    const filled = (v) => {
      const t = meaningful(v || "");
      return t && !PLACEHOLDER_VALUE_RE.test(t) ? t : "";
    };
    if (!agent || !filled(agent[1])) errors.push("verifier section must name agent/session: <fresh agent that did not write the change>");
    const verdictText = verdict ? filled(verdict[1]) : "";
    if (!verdictText) errors.push("verifier section must state verdict: <pass|fail>");
    else if (!/^pass\b/i.test(verdictText)) errors.push(`verifier verdict is not pass: ${verdictText}`);
  }

  const def = section(body, "Deferrals");
  if (def === null || !meaningful(def)) {
    errors.push('missing or empty "## Deferrals" section (write "none — <reason>" if nothing is deferred)');
  }

  return errors;
}

const CLAIM_RE = /^\s*(?:status|result|outcome|state)\s*:\s*(?:done|complete|completed|green|passing|passes|verified)\b/im;
const DONE_LINE_RE = /^\s*(?:done|green|verified)\s*[.!]?\s*$/im;

function checkCommits(repo, { range, shasFile }, strict) {
  const errors = [];
  let shas;
  if (shasFile) {
    shas = readFileSync(shasFile, "utf8").split("\n").map((s) => s.trim()).filter(Boolean);
  } else {
    const out = git(repo, ["rev-list", "--no-merges", range], true);
    if (out === null) return [`cannot resolve commit range: ${range}`];
    shas = out.split("\n").filter(Boolean);
  }
  if (!shas.length) return [];
  for (const sha of shas) {
    const msg = git(repo, ["log", "-1", "--format=%B", sha]);
    const subject = git(repo, ["log", "-1", "--format=%s", sha]).trim();
    const claim = CLAIM_RE.test(msg) || DONE_LINE_RE.test(msg);
    const items = collectEvidence(msg);
    if (claim && !items.length) {
      errors.push(`${sha.slice(0, 12)} (${subject}): claims done/green/verified with no Evidence: line`);
      continue;
    }
    if (strict && !items.length) {
      errors.push(`${sha.slice(0, 12)} (${subject}): strict mode requires an Evidence: line`);
      continue;
    }
    if (items.length) {
      const before = errors.length;
      const { independent, nonCi } = validateEvidence(repo, sha, items, errors);
      if (nonCi === 0) {
        errors.push(`${sha.slice(0, 12)} (${subject}): evidence is CI-only`);
      } else if (independent === 0 && errors.length === before) {
        errors.push(`${sha.slice(0, 12)} (${subject}): no evidence item resolved`);
      }
    }
  }
  return errors;
}

function main() {
  if (process.argv.length < 3) {
    console.error(USAGE);
    return 2;
  }
  const { mode, flags } = parseArgs(process.argv.slice(2));
  const repo = resolve(flags.repo || process.cwd());
  let errors;
  if (mode === "pr") {
    if (!flags.body) {
      console.error(USAGE);
      return 2;
    }
    errors = checkPr(repo, readFileSync(flags.body, "utf8"));
  } else if (mode === "commits") {
    if (!flags.range && !flags["shas-file"]) {
      console.error(USAGE);
      return 2;
    }
    errors = checkCommits(repo, { range: flags.range, shasFile: flags["shas-file"] }, flags.strict === "true" || flags.strict === "1");
  } else {
    console.error(USAGE);
    return 2;
  }
  if (errors.length) {
    for (const e of errors) console.error(`FAIL: ${e}`);
    return 1;
  }
  console.log("evidence OK");
  return 0;
}

process.exit(main());
