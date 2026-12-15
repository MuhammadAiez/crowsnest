// @ts-check
import { RULES, RULE_MAP } from "./rules/catalog.js";
import { SEVERITIES, sevRank } from "./util.js";
import { failThreshold } from "./policy.js";

export const VERSION = "0.1.1";
const INFO_URI = "https://github.com/MuhammadAiez/crowsnest";

/** @typedef {Awaited<ReturnType<typeof import("./scan.js").scan>>} ScanResult */

/** @param {ScanResult} r */
export function summarize(r) {
  /** @type {Record<string, number>} */
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of r.findings) counts[f.severity]++;
  const threshold = failThreshold(r.policy);
  const failing = threshold === "never" ? 0 : r.findings.filter((f) => sevRank(f.severity) >= sevRank(threshold)).length;
  return { counts, total: r.findings.length, suppressed: r.suppressed.length, baselined: r.baselined.length, failOn: threshold, failing, passed: failing === 0 };
}

const C = {
  critical: "\x1b[1;41;97m", high: "\x1b[1;31m", medium: "\x1b[33m", low: "\x1b[36m", info: "\x1b[2m",
  dim: "\x1b[2m", bold: "\x1b[1m", green: "\x1b[32m", red: "\x1b[31m", reset: "\x1b[0m",
};

/**
 * @param {ScanResult} r
 * @param {{color?:boolean}} [o]
 */
export function toText(r, o = {}) {
  const c = o.color ? C : Object.fromEntries(Object.keys(C).map((k) => [k, ""]));
  const s = summarize(r);
  const lines = [];
  lines.push(`${c.bold}Crow's Nest ${VERSION}${c.reset}  ${c.dim}${r.stats.files} files · policy ${r.policy.profile}${r.policy.source ? "" : " (default)"} · ${r.stats.ms} ms${c.reset}`);
  lines.push("");
  for (const f of r.findings) {
    const rule = RULE_MAP.get(f.ruleId);
    lines.push(`${c[f.severity]}${f.severity.toUpperCase().padEnd(8)}${c.reset} ${c.bold}${f.ruleId}${c.reset} ${rule?.title ?? ""}`);
    lines.push(`         ${f.path}${f.path.startsWith("github:") || f.ruleId.startsWith("HYG") ? "" : `:${f.line}`}  ${c.dim}${f.fingerprint}${c.reset}`);
    lines.push(`         ${f.message}`);
    if (f.evidence) lines.push(`         ${c.dim}${f.evidence}${c.reset}`);
    if (rule?.fix) lines.push(`         ${c.green}fix:${c.reset} ${rule.fix}`);
    lines.push("");
  }
  for (const n of r.notes) lines.push(`${c.dim}note: ${n}${c.reset}`);
  const parts = SEVERITIES.slice().reverse().filter((k) => s.counts[k]).map((k) => `${s.counts[k]} ${k}`);
  lines.push(`${parts.length ? parts.join(", ") : "No findings"}${s.suppressed ? ` · ${s.suppressed} suppressed` : ""}${s.baselined ? ` · ${s.baselined} in baseline` : ""}`);
  lines.push(s.passed ? `${c.green}PASS${c.reset} (fails on ${s.failOn} and above)` : `${c.red}FAIL${c.reset}: ${s.failing} finding(s) at ${s.failOn} or above`);
  return lines.join("\n");
}

/** @param {ScanResult} r */
export function toJson(r) {
  return JSON.stringify({
    tool: { name: "crowsnest", version: VERSION },
    scannedAt: new Date().toISOString(),
    policy: { profile: r.policy.profile, failOn: failThreshold(r.policy), source: r.policy.source ? ".crowsnest.json" : null, digest: r.policy.digest },
    summary: summarize(r),
    stats: r.stats,
    notes: r.notes,
    findings: r.findings,
    suppressed: r.suppressed,
  }, null, 2);
}

const SECURITY_SEVERITY = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0", info: "1.0" };
const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };

/** SARIF 2.1.0 for GitHub code scanning and other SAST dashboards. @param {ScanResult} r */
export function toSarif(r) {
  const used = new Set([...r.findings, ...r.suppressed].map((f) => f.ruleId));
  const rules = RULES.filter((x) => used.has(x.id));
  const index = new Map(rules.map((x, i) => [x.id, i]));
  /** @param {any} f @param {boolean} sup */
  const result = (f, sup) => ({
    ruleId: f.ruleId,
    ruleIndex: index.get(f.ruleId),
    level: LEVEL[/** @type {keyof typeof LEVEL} */ (f.severity)],
    message: { text: f.evidence ? `${f.message} (${f.evidence})` : f.message },
    locations: [{ physicalLocation: { artifactLocation: { uri: f.path.startsWith("github:") ? ".github" : f.path }, region: { startLine: Math.max(1, f.line) } } }],
    partialFingerprints: { "crowsnest/v1": f.fingerprint },
    properties: { severity: f.severity },
    ...(sup ? { suppressions: [{ kind: "external", justification: `${f.suppression.reason} (owner ${f.suppression.owner}, expires ${f.suppression.expires})` }] } : {}),
  });
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "crowsnest",
          fullName: "Crow's Nest repository guard",
          version: VERSION,
          semanticVersion: VERSION,
          informationUri: INFO_URI,
          rules: rules.map((x) => ({
            id: x.id,
            name: x.title.replace(/[^A-Za-z0-9]+(.)?/g, (_, ch) => (ch ? ch.toUpperCase() : "")),
            shortDescription: { text: x.title },
            help: { text: x.fix, markdown: `**Fix:** ${x.fix}` },
            helpUri: `${INFO_URI}/blob/main/docs/RULES.md#${x.id.toLowerCase()}`,
            defaultConfiguration: { level: LEVEL[/** @type {keyof typeof LEVEL} */ (x.severity)] },
            properties: { tags: ["security", x.area, ...(x.cwe ? [x.cwe] : [])], "security-severity": SECURITY_SEVERITY[/** @type {keyof typeof SECURITY_SEVERITY} */ (x.severity)], precision: "high" },
          })),
        },
      },
      results: [...r.findings.map((f) => result(f, false)), ...r.suppressed.map((f) => result(f, true))],
    }],
  }, null, 2);
}

/** @param {string} s */
const mdCell = (s) => String(s).replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/</g, "&lt;");
const ICON = { critical: "🟥", high: "🟧", medium: "🟨", low: "🟦", info: "⬜" };

/**
 * GitHub-flavoured Markdown, for job summaries and PR comments.
 * @param {ScanResult} r
 * @param {{max?:number}} [o]
 */
export function toMarkdown(r, o = {}) {
  const s = summarize(r);
  const max = o.max ?? 50;
  const lines = [];
  lines.push(`### ${s.passed ? "✅" : "❌"} Crow's Nest: ${s.passed ? "passed" : `${s.failing} finding(s) at ${s.failOn} or above`}`);
  lines.push("");
  lines.push(`Policy **${r.policy.profile}** · ${r.stats.files} files · ${s.total} finding(s)${s.suppressed ? ` · ${s.suppressed} suppressed` : ""}${s.baselined ? ` · ${s.baselined} in baseline` : ""}`);
  lines.push("");
  if (r.findings.length) {
    lines.push("| | Rule | Where | Finding |", "| --- | --- | --- | --- |");
    for (const f of r.findings.slice(0, max)) {
      const rule = RULE_MAP.get(f.ruleId);
      lines.push(`| ${ICON[/** @type {keyof typeof ICON} */ (f.severity)]} ${f.severity} | \`${f.ruleId}\` ${mdCell(rule?.title ?? "")} | \`${mdCell(f.path)}${f.line > 1 ? `:${f.line}` : ""}\` | ${mdCell(f.message)} |`);
    }
    if (r.findings.length > max) lines.push("", `…and ${r.findings.length - max} more. Download the SARIF report for the full list.`);
    lines.push("", "<details><summary>How to fix</summary>", "");
    for (const id of [...new Set(r.findings.map((f) => f.ruleId))]) lines.push(`- **${id}**: ${mdCell(RULE_MAP.get(id)?.fix ?? "")}`);
    lines.push("", "</details>");
  }
  for (const n of r.notes) lines.push("", `> ${mdCell(n)}`);
  return lines.join("\n");
}
