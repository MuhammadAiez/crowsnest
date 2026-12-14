// @ts-check
import { execFileSync } from "node:child_process";
import { finding } from "./util.js";

/**
 * owner/repo from the origin remote, or null.
 * @param {string} root
 */
export function detectRepo(root) {
  try {
    const url = execFileSync("git", ["-C", root, "remote", "get-url", "origin"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    const m = url.match(/github\.com[:/]([^/]+)\/([^/]+?)(?:\.git)?$/);
    return m ? `${m[1]}/${m[2]}` : null;
  } catch {
    return null;
  }
}

/**
 * Read-only checks of the repository's GitHub settings. Only GET requests are
 * made. Settings the token cannot see are reported as notes, never guessed.
 * @param {string} repo owner/name
 * @param {{token?:string, fetchImpl?:typeof fetch, apiBase?:string}} [opts]
 */
export async function checkGitHub(repo, opts = {}) {
  const { token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN, fetchImpl = fetch, apiBase = "https://api.github.com" } = opts;
  const findings = [];
  /** @type {string[]} */
  const notes = [];
  const path = `github:${repo}`;
  /** @param {string} p */
  const get = async (p) => {
    const res = await fetchImpl(`${apiBase}${p}`, {
      method: "GET",
      headers: { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", "user-agent": "crowsnest", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    });
    if (!res.ok) return { status: res.status, body: null };
    return { status: res.status, body: await res.json() };
  };

  const r = await get(`/repos/${repo}`);
  if (!r.body) {
    notes.push(`GitHub API returned ${r.status} for ${repo}; remote checks skipped.`);
    return { findings, notes };
  }
  const branch = r.body.default_branch;

  const prot = await get(`/repos/${repo}/branches/${encodeURIComponent(branch)}`);
  const rules = await get(`/repos/${repo}/rules/branches/${encodeURIComponent(branch)}`);
  const ruleTypes = Array.isArray(rules.body) ? rules.body.map((/** @type {any} */ x) => x.type) : [];
  const protectedByRules = ruleTypes.includes("pull_request") || ruleTypes.includes("non_fast_forward");
  if (prot.body && !prot.body.protected && !protectedByRules) {
    findings.push(finding({ ruleId: "GH001", path, message: `Default branch "${branch}" accepts direct pushes and force pushes.`, key: `branch:${branch}` }));
  }

  const sa = r.body.security_and_analysis;
  if (!sa) {
    notes.push("Security settings are visible only to repository admins; secret scanning and Dependabot checks skipped.");
  } else {
    if (sa.secret_scanning?.status !== "enabled" || sa.secret_scanning_push_protection?.status !== "enabled") {
      findings.push(finding({ ruleId: "GH002", path, message: `Secret scanning: ${sa.secret_scanning?.status ?? "unknown"}; push protection: ${sa.secret_scanning_push_protection?.status ?? "unknown"}.`, key: "secret-scanning" }));
    }
    if (sa.dependabot_security_updates?.status !== "enabled") {
      findings.push(finding({ ruleId: "GH004", path, message: `Dependabot security updates: ${sa.dependabot_security_updates?.status ?? "unknown"}.`, key: "dependabot" }));
    }
  }

  const wf = await get(`/repos/${repo}/actions/permissions/workflow`);
  if (wf.body) {
    if (wf.body.default_workflow_permissions === "write") {
      findings.push(finding({ ruleId: "GH003", path, message: "GITHUB_TOKEN gets write access by default in every workflow that does not restrict it.", key: "workflow-default-write" }));
    }
  } else {
    notes.push("Default workflow token permissions need admin access to read; check skipped.");
  }
  return { findings, notes };
}
