// @ts-check
import { createHash } from "node:crypto";

export const SEVERITIES = ["info", "low", "medium", "high", "critical"];

/** @param {string} s */
export function sevRank(s) {
  const i = SEVERITIES.indexOf(s);
  return i < 0 ? -1 : i;
}

/** @param {string} s */
export function sha256(s) {
  return createHash("sha256").update(s).digest("hex");
}

/**
 * Turn a glob (`**`, `*`, `?`) into a RegExp matched against a POSIX relative path.
 * A pattern with no slash matches the basename anywhere (like .gitignore).
 * @param {string} glob
 */
export function globToRegExp(glob) {
  let g = glob.replace(/^\.\//, "");
  const anchored = g.includes("/");
  if (g.endsWith("/")) g += "**";
  let re = "";
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === "*") {
      if (g[i + 1] === "*") {
        i++;
        if (g[i + 1] === "/") { i++; re += "(?:.*/)?"; } else re += ".*";
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(anchored ? `^${re}$` : `(?:^|/)${re}$`);
}

/** @param {string[]} globs */
export function matcher(globs) {
  const res = globs.map(globToRegExp);
  /** @param {string} p */
  return (p) => res.some((r) => r.test(p));
}

/**
 * Never print a secret. Keep a short prefix so a human can recognise the kind,
 * and the length, nothing more.
 * @param {string} s
 */
export function redact(s) {
  if (s.length <= 8) return "*".repeat(s.length);
  return `${s.slice(0, 4)}${"*".repeat(Math.min(12, s.length - 4))} (${s.length} chars)`;
}

/** Shannon entropy in bits per char. @param {string} s */
export function entropy(s) {
  if (!s) return 0;
  /** @type {Record<string, number>} */
  const f = {};
  for (const ch of s) f[ch] = (f[ch] || 0) + 1;
  let h = 0;
  for (const k in f) {
    const p = f[k] / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Build a finding. The fingerprint is line-independent so baselines and
 * suppressions survive unrelated edits.
 * @param {object} o
 * @param {string} o.ruleId
 * @param {string} o.path
 * @param {number} [o.line]
 * @param {string} o.message
 * @param {string} [o.evidence]
 * @param {string} [o.key] stable identity of the thing found (hashed)
 */
export function finding({ ruleId, path, line = 1, message, evidence = "", key = "" }) {
  return {
    ruleId,
    path,
    line,
    message,
    evidence,
    fingerprint: sha256(`${ruleId}\u0000${path}\u0000${key || message}`).slice(0, 24),
  };
}
