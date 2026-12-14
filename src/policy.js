// @ts-check
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { RULE_MAP } from "./rules/catalog.js";
import { SEVERITIES, sevRank, sha256, globToRegExp, finding } from "./util.js";

export const POLICY_FILE = ".crowsnest.json";

/**
 * Policy profiles. A profile changes default severities and the fail threshold;
 * the policy file can then override any single rule.
 * @type {Record<string, {description:string, failOn:string, overrides:Record<string,string>}>}
 */
export const PROFILES = {
  baseline: {
    description: "Adoption mode for an existing codebase: fail only on critical issues, quiet the hygiene checks.",
    failOn: "critical",
    overrides: { GHA003: "low", GHA004: "low", CTR001: "info", CTR002: "info", HYG001: "info", HYG002: "info", DEP003: "low", DEP001: "low" },
  },
  hardened: {
    description: "The default. Fails on high and critical. What we recommend for any repo that ships to users.",
    failOn: "high",
    overrides: {},
  },
  strict: {
    description: "For regulated or high-value repos: fail on medium, escalate supply-chain and CI hygiene.",
    failOn: "medium",
    overrides: { GHA003: "high", GHA004: "high", GHA005: "medium", HYG001: "medium", HYG002: "medium", HYG003: "low", CTR001: "medium", CTR002: "medium", DEP001: "high", DEP003: "high", AGT002: "high", AGT003: "high", GH002: "high", GH003: "high", GH004: "medium" },
  },
};

export const DEFAULT_POLICY = Object.freeze({
  version: 1,
  profile: "hardened",
  failOn: /** @type {string|undefined} */ (undefined),
  rules: /** @type {Record<string, string>} */ ({}),
  ignorePaths: /** @type {string[]} */ ([]),
  suppressions: /** @type {Suppression[]} */ ([]),
  maxSuppressionDays: 90,
  maxFileBytes: 1_048_576,
  actions: { allowUnpinnedOwners: /** @type {string[]} */ ([]) },
});

/**
 * @typedef {{fingerprint?:string, rule?:string, path?:string, reason:string, owner:string, expires:string}} Suppression
 * @typedef {typeof DEFAULT_POLICY & {source:string|null, digest:string}} Policy
 */

const KNOWN_KEYS = new Set(["$schema", "version", "profile", "failOn", "rules", "ignorePaths", "suppressions", "maxSuppressionDays", "maxFileBytes", "actions"]);

export class PolicyError extends Error {}

/**
 * Load and validate the policy. Unknown keys and bad values are errors, not
 * warnings: a typo in a security policy must not silently weaken it.
 * @param {string} root
 * @param {string} [file]
 * @returns {Policy}
 */
export function loadPolicy(root, file) {
  const path = file || join(root, POLICY_FILE);
  if (!existsSync(path)) {
    if (file) throw new PolicyError(`Policy file not found: ${file}`);
    return { ...structuredClone(DEFAULT_POLICY), source: null, digest: sha256(JSON.stringify(DEFAULT_POLICY)).slice(0, 16) };
  }
  const raw = readFileSync(path, "utf8");
  /** @type {any} */
  let p;
  try { p = JSON.parse(raw); } catch (e) { throw new PolicyError(`${path}: not valid JSON (${/** @type {Error} */ (e).message})`); }
  if (!p || typeof p !== "object" || Array.isArray(p)) throw new PolicyError(`${path}: must be a JSON object`);
  for (const k of Object.keys(p)) if (!KNOWN_KEYS.has(k)) throw new PolicyError(`${path}: unknown key "${k}"`);
  if (p.version !== undefined && p.version !== 1) throw new PolicyError(`${path}: unsupported version ${p.version}`);
  if (p.profile !== undefined && !PROFILES[p.profile]) throw new PolicyError(`${path}: profile must be one of ${Object.keys(PROFILES).join(", ")}`);
  if (p.failOn !== undefined && p.failOn !== "never" && sevRank(p.failOn) < 0) throw new PolicyError(`${path}: failOn must be one of ${SEVERITIES.join(", ")}, never`);
  for (const [id, v] of Object.entries(p.rules || {})) {
    if (!RULE_MAP.has(id)) throw new PolicyError(`${path}: unknown rule "${id}" (see \`crowsnest rules\`)`);
    if (v !== "off" && sevRank(String(v)) < 0) throw new PolicyError(`${path}: rule ${id} must be "off" or a severity`);
  }
  if (p.ignorePaths && (!Array.isArray(p.ignorePaths) || p.ignorePaths.some((/** @type {any} */ g) => typeof g !== "string"))) throw new PolicyError(`${path}: ignorePaths must be an array of globs`);
  if (p.suppressions && !Array.isArray(p.suppressions)) throw new PolicyError(`${path}: suppressions must be an array`);
  const merged = { ...structuredClone(DEFAULT_POLICY), ...p, actions: { ...DEFAULT_POLICY.actions, ...(p.actions || {}) } };
  return { ...merged, source: path, digest: sha256(raw).slice(0, 16) };
}

/**
 * @param {Policy} policy
 * @param {string} ruleId
 * @returns {string} severity or "off"
 */
export function effectiveSeverity(policy, ruleId) {
  const base = RULE_MAP.get(ruleId)?.severity || "medium";
  const prof = PROFILES[policy.profile]?.overrides[ruleId];
  return policy.rules[ruleId] || prof || base;
}

/** @param {Policy} policy */
export function failThreshold(policy) {
  return policy.failOn || PROFILES[policy.profile].failOn;
}

/**
 * @param {Suppression} s
 * @param {Policy} policy
 * @param {Date} now
 * @returns {string|null} why it is invalid, or null
 */
export function suppressionProblem(s, policy, now) {
  if (!s || typeof s !== "object") return "not an object";
  if (!s.fingerprint && !s.rule) return "needs a fingerprint or a rule";
  if (!s.reason || String(s.reason).trim().length < 8) return "needs a reason of at least 8 characters";
  if (!s.owner) return "needs an owner (who answers for this risk)";
  const exp = Date.parse(s.expires);
  if (!s.expires || Number.isNaN(exp)) return "needs an expires date (YYYY-MM-DD)";
  if (exp < now.getTime()) return `expired on ${s.expires}`;
  if (exp - now.getTime() > policy.maxSuppressionDays * 86_400_000) return `expires more than ${policy.maxSuppressionDays} days ahead`;
  return null;
}

/**
 * Apply severities, suppressions and baseline. Returns the three buckets.
 * @param {ReturnType<typeof finding>[]} raw
 * @param {Policy} policy
 * @param {{now?:Date, baseline?:Set<string>}} [opts]
 */
export function applyPolicy(raw, policy, opts = {}) {
  const now = opts.now || new Date();
  const findings = [];
  const suppressed = [];
  const baselined = [];
  const sups = (policy.suppressions || []).map((s, i) => ({ s, i, problem: suppressionProblem(s, policy, now), pathRe: s?.path ? globToRegExp(s.path) : null }));

  for (const s of sups) {
    if (s.problem) {
      findings.push({
        ...finding({ ruleId: "POL001", path: policy.source ? POLICY_FILE : POLICY_FILE, line: 1, message: `suppressions[${s.i}] ${s.problem}; it is ignored, so the finding it covered is active again.`, evidence: JSON.stringify(s.s).slice(0, 160), key: `sup:${s.i}:${JSON.stringify(s.s)}` }),
        severity: effectiveSeverity(policy, "POL001"),
      });
    }
  }

  for (const f of raw) {
    const sev = effectiveSeverity(policy, f.ruleId);
    if (sev === "off") continue;
    const withSev = { ...f, severity: sev };
    const hit = sups.find(({ s, problem, pathRe }) => !problem && (s.fingerprint ? s.fingerprint === f.fingerprint : s.rule === f.ruleId && (!pathRe || pathRe.test(f.path))));
    if (hit) { suppressed.push({ ...withSev, suppression: { reason: hit.s.reason, owner: hit.s.owner, expires: hit.s.expires } }); continue; }
    if (opts.baseline?.has(f.fingerprint)) { baselined.push(withSev); continue; }
    findings.push(withSev);
  }
  findings.sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || a.path.localeCompare(b.path) || a.line - b.line);
  return { findings, suppressed, baselined };
}
