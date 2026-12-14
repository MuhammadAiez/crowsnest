// @ts-check
import { finding } from "../util.js";

export const WORKFLOW_FILE = /^\.github\/workflows\/[^/]+\.ya?ml$/;
export const ACTION_FILE = /(?:^|\/)action\.ya?ml$/;

/** Contexts an outside contributor controls (GitHub security hardening guide). */
const UNTRUSTED = [
  /github\.event\.(?:issue|pull_request|discussion)\.(?:title|body)/,
  /github\.event\.(?:comment|review|review_comment|discussion_comment)\.body/,
  /github\.event\.pages\.[^}]*\.page_name/,
  /github\.event\.commits\.[^}]*\.(?:message|author\.(?:email|name))/,
  /github\.event\.head_commit\.(?:message|author\.(?:email|name))/,
  /github\.event\.pull_request\.head\.(?:ref|label|repo\.default_branch)/,
  /github\.event\.workflow_run\.(?:head_branch|head_commit\.(?:message|author\.(?:email|name)))/,
  /github\.head_ref/,
];

const PR_HEAD_REF = /github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs\/pull\/|github\.event\.pull_request\.number/;

/** @param {string} line */
const indentOf = (line) => line.length - line.trimStart().length;

/**
 * @param {{path:string, text:string|null}} file
 * @param {{allowUnpinnedOwners?: string[]}} [opts]
 */
export function checkWorkflow(file, opts = {}) {
  const isWorkflow = WORKFLOW_FILE.test(file.path);
  if (file.text == null || (!isWorkflow && !ACTION_FILE.test(file.path))) return [];
  const allow = new Set((opts.allowUnpinnedOwners || []).map((s) => s.toLowerCase()));
  const out = [];
  const lines = file.text.split(/\r?\n/);
  const text = file.text;
  const prTarget = /\bpull_request_target\b/.test(text);
  const prTrigger = /(^|[\s\[,{])pull_request(?:_target)?\b/m.test(text);

  /** inside a run:/script: block: indentation of its key, or -1 */
  let blockIndent = -1;
  let hasTopPermissions = false;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const line = raw.replace(/\s+#.*$/, "");
    const trimmed = line.trim();
    const ind = indentOf(raw);
    const n = i + 1;
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    if (blockIndent >= 0 && ind <= blockIndent) blockIndent = -1;

    const key = trimmed.match(/^(?:-\s+)?(run|script)\s*:\s*(.*)$/);
    let scriptText = null;
    if (key) {
      scriptText = key[2];
      if (/^[|>][-+]?\d*$/.test(key[2])) {
        blockIndent = ind + (trimmed.startsWith("-") ? 2 : 0);
        scriptText = "";
      }
    } else if (blockIndent >= 0) {
      scriptText = raw;
    }

    if (scriptText) {
      for (const m of scriptText.matchAll(/\$\{\{\s*([^}]*?)\s*\}\}/g)) {
        if (UNTRUSTED.some((re) => re.test(m[1]))) {
          out.push(finding({
            ruleId: "GHA002", path: file.path, line: n,
            message: `\${{ ${m[1]} }} is expanded straight into a script; an attacker who controls it can run commands.`,
            evidence: trimmed.slice(0, 160), key: `${m[1]}@${trimmed}`,
          }));
        }
      }
      if (prTarget && /\bgh\s+pr\s+checkout\b/.test(scriptText)) {
        out.push(finding({ ruleId: "GHA001", path: file.path, line: n, message: "pull_request_target job checks out the PR with `gh pr checkout`.", evidence: trimmed, key: trimmed }));
      }
      continue;
    }

    if (isWorkflow && ind === 0 && /^permissions\s*:/.test(trimmed)) hasTopPermissions = true;
    if (/^permissions\s*:\s*write-all\b/.test(trimmed)) {
      out.push(finding({ ruleId: "GHA004", path: file.path, line: n, message: "`permissions: write-all` gives every step a token that can push code and create releases.", evidence: trimmed, key: `write-all@${n}` }));
    }

    if (prTarget && /^(?:-\s+)?ref\s*:/.test(trimmed) && PR_HEAD_REF.test(trimmed)) {
      out.push(finding({
        ruleId: "GHA001", path: file.path, line: n,
        message: "pull_request_target runs with secrets and a write token, and this step checks out the pull request's own code.",
        evidence: trimmed, key: trimmed,
      }));
    }

    const uses = trimmed.match(/^(?:-\s+)?uses\s*:\s*["']?([^\s"']+)/);
    if (uses) {
      const ref = uses[1];
      if (!ref.startsWith("./") && !(ref.startsWith("docker://") && ref.includes("@sha256:"))) {
        const [name, version = ""] = ref.replace(/^docker:\/\//, "").split("@");
        const owner = name.split("/")[0].toLowerCase();
        if (!/^[0-9a-f]{40}$/.test(version) && !allow.has(owner)) {
          out.push(finding({
            ruleId: "GHA003", path: file.path, line: n,
            message: `${name}@${version || "(no ref)"} can change under you; a moved tag runs new code with this job's secrets.`,
            evidence: trimmed, key: ref,
          }));
        }
      }
    }

    if (/^secrets\s*:\s*inherit\b/.test(trimmed)) {
      out.push(finding({ ruleId: "GHA005", path: file.path, line: n, message: "The called workflow receives every secret this repository has.", evidence: trimmed, key: `inherit@${n}` }));
    }

    if (isWorkflow && prTrigger && /^runs-on\s*:.*self-hosted/.test(trimmed)) {
      out.push(finding({ ruleId: "GHA006", path: file.path, line: n, message: "A self-hosted runner executes code from pull requests; a fork PR can persist on the machine.", evidence: trimmed, key: `self-hosted@${trimmed}` }));
    }
  }

  if (isWorkflow && !hasTopPermissions) {
    out.push(finding({ ruleId: "GHA004", path: file.path, line: 1, message: "No top-level `permissions:` block; the job token gets the repository default, which may allow writes.", key: "no-top-permissions" }));
  }
  return out;
}
