// @ts-check
import { finding } from "../util.js";

const NPM_LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"];
const LIFECYCLE = ["preinstall", "install", "postinstall", "prepare"];

/** @param {string} p */
const dirOf = (p) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");

/**
 * Which kind of risky version spec is this, if any.
 * @param {string} spec
 * @returns {"DEP002"|"DEP003"|null}
 */
export function classifySpec(spec) {
  const s = spec.trim();
  if (/^(?:file|link|workspace|portal|npm):/.test(s)) return null;
  if (/^(?:git(?:\+[a-z]+)?:|https?:|github:|gitlab:|bitbucket:)|^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(s)) {
    return /#[0-9a-f]{40}$/.test(s) ? null : "DEP002";
  }
  if (s === "" || s === "*" || s === "latest" || s === "x" || s === "next") return "DEP003";
  if (/^>=?\s*\d/.test(s) && !/<|\|\|/.test(s)) return "DEP003";
  return null;
}

/**
 * @param {{path:string, text:string|null}} file
 * @param {Set<string>} allFiles
 */
export function checkDeps(file, allFiles) {
  if (file.text == null) return [];
  const base = file.path.split("/").pop();
  if (base === "package.json") return checkPackageJson(file.path, file.text, allFiles);
  if (base === "package-lock.json" || base === "npm-shrinkwrap.json" || base === "yarn.lock" || base === "pnpm-lock.yaml") return checkLock(file.path, file.text);
  if (/^requirements[^/]*\.txt$/.test(base || "")) return checkRequirements(file.path, file.text);
  return [];
}

/**
 * @param {string} path
 * @param {string} text
 * @param {Set<string>} allFiles
 */
function checkPackageJson(path, text, allFiles) {
  let pkg;
  try { pkg = JSON.parse(text); } catch { return []; }
  const out = [];
  const lines = text.split("\n");
  /** @param {string} needle */
  const lineOf = (needle) => lines.findIndex((l) => l.includes(needle)) + 1 || 1;
  let count = 0;
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const deps = pkg[field] || {};
    for (const [name, spec] of Object.entries(deps)) {
      count++;
      const kind = classifySpec(String(spec));
      if (kind) {
        out.push(finding({
          ruleId: kind, path, line: lineOf(`"${name}"`),
          message: kind === "DEP002" ? `${name} is installed from ${spec}, outside the registry's immutability guarantees.` : `${name}@"${spec}" accepts any future release, including a malicious one.`,
          evidence: `"${name}": "${spec}"`, key: `${field}:${name}`,
        }));
      }
    }
  }
  if (count > 0) {
    let dir = dirOf(path);
    let found = false;
    for (;;) {
      if (NPM_LOCKS.some((l) => allFiles.has(dir ? `${dir}/${l}` : l))) { found = true; break; }
      if (!dir) break;
      dir = dirOf(dir);
    }
    if (!found) out.push(finding({ ruleId: "DEP001", path, line: 1, message: `${count} dependencies declared and no lockfile found; every install can resolve different code.`, key: "nolock" }));
  }
  for (const s of LIFECYCLE) {
    if (pkg.scripts && typeof pkg.scripts[s] === "string") {
      out.push(finding({ ruleId: "DEP005", path, line: lineOf(`"${s}"`), message: `"${s}" runs on install: ${pkg.scripts[s]}`.slice(0, 200), key: s }));
    }
  }
  return out;
}

/**
 * @param {string} path
 * @param {string} text
 */
function checkLock(path, text) {
  const out = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/(?:"resolved"\s*:\s*"|resolved\s+"|tarball:\s*)(http:\/\/[^"\s]+)/);
    if (m && !/^http:\/\/(?:localhost|127\.0\.0\.1)/.test(m[1])) {
      out.push(finding({ ruleId: "DEP004", path, line: i + 1, message: "Package downloaded over unencrypted HTTP; anyone on the network path can swap it.", evidence: m[1].slice(0, 160), key: m[1] }));
    }
  }
  return out;
}

/**
 * @param {string} path
 * @param {string} text
 */
function checkRequirements(path, text) {
  const out = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i].replace(/\s+#.*$/, "").trim();
    if (!l || l.startsWith("#") || l.startsWith("-")) continue;
    if (/^(?:git\+|https?:)/.test(l) || / @ (?:git\+|https?:)/.test(l)) {
      if (!/@[0-9a-f]{40}\b/.test(l)) out.push(finding({ ruleId: "DEP002", path, line: i + 1, message: "Requirement installed from a URL or git ref without a commit pin.", evidence: l, key: l }));
      continue;
    }
    if (!/(?:==|===|~=|<|<=)/.test(l)) {
      out.push(finding({ ruleId: "DEP003", path, line: i + 1, message: `${l} is not pinned; pip installs whatever is newest.`, evidence: l, key: l.split(/[\s=<>!~\[;]/)[0].toLowerCase() }));
    }
  }
  return out;
}
