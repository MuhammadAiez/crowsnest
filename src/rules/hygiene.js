// @ts-check
import { finding } from "../util.js";

/**
 * Repository-level checks, run once per scan.
 * @param {Set<string>} files every scanned path
 * @param {(p:string)=>string|null} read read a file's text, null when absent
 */
export function checkHygiene(files, read) {
  const out = [];
  const has = (/** @type {string} */ p) => files.has(p);

  if (!["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", "SECURITY.txt", "SECURITY.rst"].some(has)) {
    out.push(finding({ ruleId: "HYG001", path: "SECURITY.md", line: 1, message: "Nobody outside the team knows how to report a vulnerability privately, so reports arrive as public issues.", key: "nosecuritymd" }));
  }

  const gi = read(".gitignore");
  if (!gi || !gi.split("\n").some((l) => /^\s*(?:\*\*\/)?\/?(?:\.env(?:\*|\.\*)?|\*\.env|\.env\*)\s*$/.test(l))) {
    out.push(finding({ ruleId: "HYG002", path: ".gitignore", line: 1, message: "Nothing stops a local .env from being committed by `git add .`.", key: "env-not-ignored" }));
  }

  const sensitive = [...files].filter((p) => p.startsWith(".github/workflows/"));
  if (sensitive.length) {
    const co = read("CODEOWNERS") ?? read(".github/CODEOWNERS") ?? read("docs/CODEOWNERS") ?? "";
    const covered = co.split("\n").some((l) => /^\s*(?:\*|\/?\.github\/?(?:\*\*?|workflows\/?\S*)?)\s+@/.test(l));
    if (!covered) {
      out.push(finding({ ruleId: "HYG003", path: "CODEOWNERS", line: 1, message: "Changes to .github/workflows/ (which hold your secrets' blast radius) need no specific reviewer.", key: "codeowners-workflows" }));
    }
  }
  return out;
}
