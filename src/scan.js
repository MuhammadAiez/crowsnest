// @ts-check
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, lstatSync, existsSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { checkSecrets } from "./rules/secrets.js";
import { checkWorkflow } from "./rules/workflows.js";
import { checkAgentFile } from "./rules/agents.js";
import { checkCode } from "./rules/code.js";
import { checkDeps } from "./rules/deps.js";
import { checkHygiene } from "./rules/hygiene.js";
import { scanHistory } from "./history.js";
import { checkGitHub, detectRepo } from "./github.js";
import { applyPolicy, loadPolicy } from "./policy.js";
import { matcher } from "./util.js";

export const ALWAYS_IGNORE = [".git/", "node_modules/", ".crowsnest/", ".venv/", "venv/", "__pycache__/", ".tox/", ".terraform/"];

/**
 * Files to scan. In a git work tree: tracked files plus untracked files that
 * are not gitignored (i.e. what `git add .` would commit). Elsewhere: a walk
 * that never follows symlinks.
 * @param {string} root
 * @param {(p:string)=>boolean} ignored
 */
export function listFiles(root, ignored) {
  try {
    const out = execFileSync("git", ["-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], { maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
    const files = out.toString("utf8").split("\0").filter(Boolean);
    return [...new Set(files)].filter((p) => !ignored(p) && existsSync(join(root, p)) && lstatSync(join(root, p)).isFile());
  } catch {
    /** @type {string[]} */
    const files = [];
    /** @param {string} dir */
    const walk = (dir) => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const abs = join(dir, e.name);
        const rel = relative(root, abs).split(sep).join("/");
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) { if (!ignored(rel + "/")) walk(abs); }
        else if (e.isFile() && !ignored(rel)) files.push(rel);
      }
    };
    walk(root);
    return files;
  }
}

/**
 * Paths staged for the next commit (added, copied, modified, renamed).
 * @param {string} root
 * @param {(p:string)=>boolean} ignored
 */
export function listStaged(root, ignored) {
  const out = execFileSync("git", ["-C", root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"], { maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  return out.toString("utf8").split("\0").filter((p) => p && !ignored(p));
}

/**
 * @param {string} root
 * @param {{staged?:boolean, policyFile?:string, history?:boolean, maxCommits?:number, github?:string|boolean, baseline?:Set<string>, now?:Date, fetchImpl?:typeof fetch}} [opts]
 */
export async function scan(root, opts = {}) {
  const started = Date.now();
  const policy = loadPolicy(root, opts.policyFile);
  const ignored = matcher([...ALWAYS_IGNORE, ...policy.ignorePaths]);
  // In --staged mode (pre-commit hook) only staged files are checked, and
  // their content is read from the index: what will be committed, not what
  // happens to be on disk.
  const all = listFiles(root, ignored);
  const paths = opts.staged ? listStaged(root, ignored) : all;
  const fileSet = new Set(all);
  /** @type {any[]} */
  const raw = [];
  let bytes = 0;
  let skipped = 0;

  /** @param {string} p */
  const readText = (p) => {
    try {
      const buf = opts.staged
        ? execFileSync("git", ["-C", root, "show", `:${p}`], { maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] })
        : readFileSync(join(root, p));
      if (buf.length > policy.maxFileBytes) { skipped++; return null; }
      bytes += buf.length;
      if (buf.subarray(0, 8000).includes(0)) return null;
      return buf.toString("utf8");
    } catch { return null; }
  };

  for (const p of paths) {
    const file = { path: p, text: readText(p) };
    raw.push(...checkSecrets(file));
    raw.push(...checkWorkflow(file, policy.actions));
    raw.push(...checkAgentFile(file));
    raw.push(...checkCode(file));
    raw.push(...checkDeps(file, fileSet));
  }
  if (!opts.staged) raw.push(...checkHygiene(fileSet, (p) => (fileSet.has(p) ? readText(p) : null)));

  /** @type {string[]} */
  const notes = [];
  if (opts.history) {
    try {
      const headHashes = new Set(raw.map((f) => f.secretHash).filter(Boolean));
      const hist = await scanHistory(root, { maxCommits: opts.maxCommits, ignore: ignored });
      for (const h of hist) if (!headHashes.has(h.hash)) raw.push(h.f);
    } catch (e) {
      notes.push(`History scan skipped: ${/** @type {Error} */ (e).message}`);
    }
  }
  if (opts.github) {
    const repo = typeof opts.github === "string" ? opts.github : detectRepo(root);
    if (!repo) notes.push("No GitHub remote found; pass --github owner/repo.");
    else {
      try {
        const gh = await checkGitHub(repo, { fetchImpl: opts.fetchImpl });
        raw.push(...gh.findings);
        notes.push(...gh.notes);
      } catch (e) {
        notes.push(`GitHub checks failed: ${/** @type {Error} */ (e).message}`);
      }
    }
  }

  const result = applyPolicy(raw, policy, { now: opts.now, baseline: opts.baseline });
  return {
    root,
    policy,
    ...result,
    notes,
    stats: { files: paths.length, bytes, skippedLarge: skipped, ms: Date.now() - started },
  };
}
