// @ts-check
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { secretsInLine } from "./rules/secrets.js";
import { finding, redact, sha256 } from "./util.js";

/**
 * Stream `git log -p` and report credentials that were ever added, even if a
 * later commit deleted them. Only shaped provider credentials and private keys
 * are reported here: the generic entropy rule is too noisy across history.
 * @param {string} root
 * @param {{maxCommits?:number, ignore?:(p:string)=>boolean}} [opts]
 * @returns {Promise<{hash:string, f:ReturnType<typeof finding>}[]>}
 */
export function scanHistory(root, opts = {}) {
  const args = ["-C", root, "log", "--all", "-p", "--no-color", "--no-ext-diff", "-U0", "--format=commit %H"];
  if (opts.maxCommits) args.push(`--max-count=${opts.maxCommits}`);
  return new Promise((resolve, reject) => {
    const git = spawn("git", args, { stdio: ["ignore", "pipe", "pipe"] });
    /** @type {Map<string, {hash:string, f:any}>} */
    const seen = new Map();
    let commit = "";
    let path = "";
    let err = "";
    git.stderr.on("data", (d) => (err += d));
    const rl = createInterface({ input: git.stdout, crlfDelay: Infinity });
    rl.on("line", (line) => {
      if (line.startsWith("commit ")) { commit = line.slice(7, 47); return; }
      if (line.startsWith("+++ ")) { path = line.startsWith("+++ b/") ? line.slice(6) : ""; return; }
      if (!path || !line.startsWith("+") || line.length > 4000) return;
      if (opts.ignore?.(path)) return;
      for (const s of secretsInLine(line.slice(1), { generic: false })) {
        const hash = sha256(s.value);
        if (seen.has(hash)) continue; // git log is newest first; keep overwriting would give oldest. First seen = newest commit holding it.
        seen.set(hash, {
          hash,
          f: finding({
            ruleId: "SEC005", path, line: 1,
            message: `${s.kind} was added in commit ${commit.slice(0, 12)}. Anyone with a clone still has it.`,
            evidence: s.ruleId === "SEC001" ? "-----BEGIN ... PRIVATE KEY-----" : redact(s.value),
            key: hash,
          }),
        });
      }
    });
    git.on("error", reject);
    git.on("close", (code) => {
      if (code !== 0) reject(new Error(`git log failed: ${err.trim() || code}`));
      else resolve([...seen.values()]);
    });
  });
}
