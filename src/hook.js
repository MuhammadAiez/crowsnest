// @ts-check
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync, unlinkSync, chmodSync, mkdirSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { VERSION } from "./report.js";

const MARKER = "# crowsnest-hook";

/** @param {string} root */
function hookPath(root) {
  const p = execFileSync("git", ["-C", root, "rev-parse", "--git-path", "hooks/pre-commit"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  return isAbsolute(p) ? p : join(root, p);
}

/**
 * The hook prefers an installed `crowsnest`, else runs this exact version
 * through npx: pinned, never `@latest` (the same rule Crow's Nest enforces).
 */
export function hookScript() {
  return `#!/bin/sh
${MARKER} v${VERSION}: blocks commits that add secrets or other risky changes.
# Skip once (not recommended): git commit --no-verify
if command -v crowsnest >/dev/null 2>&1; then
  exec crowsnest scan --staged --no-audit
else
  exec npx --yes @muhammadaiez/crowsnest@${VERSION} scan --staged --no-audit
fi
`;
}

/**
 * @param {string} root
 * @param {{force?:boolean}} [o]
 * @returns {{ok:boolean, path:string, message:string}}
 */
export function installHook(root, o = {}) {
  const path = hookPath(root);
  if (existsSync(path) && !readFileSync(path, "utf8").includes(MARKER) && !o.force) {
    return { ok: false, path, message: `A pre-commit hook already exists at ${path}. Add \`crowsnest scan --staged\` to it, or rerun with --force to replace it.` };
  }
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, hookScript());
  chmodSync(path, 0o755);
  return { ok: true, path, message: `Installed pre-commit hook at ${path}. Staged files are scanned before every commit.` };
}

/** @param {string} root */
export function uninstallHook(root) {
  const path = hookPath(root);
  if (!existsSync(path)) return { ok: true, path, message: "No pre-commit hook installed." };
  if (!readFileSync(path, "utf8").includes(MARKER)) return { ok: false, path, message: `${path} was not installed by Crow's Nest; left untouched.` };
  unlinkSync(path);
  return { ok: true, path, message: `Removed ${path}.` };
}
