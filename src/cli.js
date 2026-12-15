// @ts-check
import { existsSync, readFileSync, writeFileSync, mkdirSync, appendFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { scan } from "./scan.js";
import { toJson, toSarif, toText, toMarkdown, summarize, VERSION } from "./report.js";
import { installHook, uninstallHook } from "./hook.js";
import { appendAudit, verifyAudit } from "./audit.js";
import { watch } from "./watch.js";
import { RULES } from "./rules/catalog.js";
import { PROFILES, POLICY_FILE, PolicyError, loadPolicy, effectiveSeverity } from "./policy.js";
import { sha256 } from "./util.js";

export const BASELINE_FILE = ".crowsnest-baseline.json";

const HELP = `Crow's Nest ${VERSION}: a security lookout for your repository

Usage
  crowsnest scan [dir]        Scan once (default command)
  crowsnest watch [dir]       Re-scan on every change; print new and resolved findings
  crowsnest init [dir]        Write a policy, SECURITY.md and a CI workflow (never overwrites)
  crowsnest hook install|uninstall [dir]   Scan staged files before every git commit
  crowsnest baseline [dir]    Accept today's findings; later scans fail only on new ones
  crowsnest suppress <fingerprint|RULE> --reason "..." --owner @you [--days 30] [--path glob]
  crowsnest verify-log [dir]  Check the audit log has not been edited
  crowsnest rules             List every rule with its effective severity
  crowsnest profiles          List policy profiles

Scan options
  --format text|json|sarif|markdown   Output format (default text)
  --summary <file>            Also append a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)
  --staged                    Only files staged for commit, read from the index
  --output <file>             Write the report to a file
  --fail-on <severity|never>  Override the policy threshold
  --history                   Also search git history for leaked credentials
  --max-commits <n>           Limit the history search
  --github [owner/repo]       Check GitHub settings (read-only; uses GITHUB_TOKEN)
  --policy <file>             Policy file (default ./.crowsnest.json)
  --no-baseline               Ignore ${BASELINE_FILE}
  --no-audit                  Do not append to the audit log

Exit codes: 0 pass · 1 findings at or above the threshold · 2 usage or policy error · 3 audit log tampered`;

/** @param {string[]} argv */
export function parseArgs(argv) {
  /** @type {Record<string, string|boolean>} */
  const flags = {};
  /** @type {string[]} */
  const pos = [];
  const valued = new Set(["format", "output", "fail-on", "max-commits", "policy", "summary", "reason", "owner", "days", "path", "profile"]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split(/=(.*)/s);
      if (v !== undefined) flags[k] = v;
      else if (valued.has(k)) {
        if (argv[i + 1] === undefined) throw new UsageError(`--${k} needs a value`);
        flags[k] = argv[++i];
      } else if (k === "github" && argv[i + 1] && /^[\w.-]+\/[\w.-]+$/.test(argv[i + 1])) flags[k] = argv[++i];
      else flags[k] = true;
    } else if (a === "-h") flags.help = true;
    else pos.push(a);
  }
  return { flags, pos };
}

class UsageError extends Error {}

/** @param {string} root */
function loadBaseline(root) {
  const p = join(root, BASELINE_FILE);
  if (!existsSync(p)) return undefined;
  const b = JSON.parse(readFileSync(p, "utf8"));
  return new Set(Array.isArray(b.fingerprints) ? b.fingerprints : []);
}

/**
 * @param {string[]} argv
 * @param {{out?:(s:string)=>void, err?:(s:string)=>void}} [io]
 * @returns {Promise<number>} exit code
 */
export async function main(argv, io = {}) {
  const out = io.out || ((s) => process.stdout.write(s + "\n"));
  const err = io.err || ((s) => process.stderr.write(s + "\n"));
  try {
    const { flags, pos } = parseArgs(argv);
    if (flags.help) { out(HELP); return 0; }
    if (flags.version) { out(VERSION); return 0; }
    const known = ["scan", "watch", "hook", "init", "baseline", "suppress", "verify-log", "rules", "profiles", "help"];
    const cmd = known.includes(pos[0]) ? /** @type {string} */ (pos.shift()) : "scan";
    if (cmd === "help") { out(HELP); return 0; }

    if (cmd === "rules") {
      const policy = loadPolicy(resolve(pos[0] || "."), /** @type {string|undefined} */ (flags.policy));
      for (const r of RULES) out(`${r.id.padEnd(7)} ${effectiveSeverity(policy, r.id).padEnd(9)} ${r.area.padEnd(13)} ${r.title}`);
      return 0;
    }
    if (cmd === "profiles") {
      for (const [k, p] of Object.entries(PROFILES)) out(`${k.padEnd(9)} fail on ${p.failOn.padEnd(9)} ${p.description}`);
      return 0;
    }

    if (cmd === "hook") {
      const action = pos.shift();
      const dir = resolve(pos[0] || ".");
      if (action !== "install" && action !== "uninstall") throw new UsageError("usage: crowsnest hook install|uninstall [dir]");
      let r;
      try { r = action === "install" ? installHook(dir, { force: !!flags.force }) : uninstallHook(dir); }
      catch { throw new UsageError(`${dir} is not a git repository`); }
      (r.ok ? out : err)(r.message);
      return r.ok ? 0 : 2;
    }

    const root = resolve(pos[0] || ".");
    if (!existsSync(root)) throw new UsageError(`No such directory: ${root}`);

    if (cmd === "verify-log") {
      const v = verifyAudit(root);
      if (v.ok) { out(`Audit log intact: ${v.entries} entries.`); return 0; }
      err(`Audit log TAMPERED at entry ${v.brokenAt}: ${v.reason}`);
      return 3;
    }

    if (cmd === "init") return init(root, String(flags.profile || "hardened"), out);

    if (cmd === "suppress") {
      const target = pos[0] && !existsSync(pos[0]) ? pos[0] : pos[1];
      const rootDir = pos[0] && !existsSync(pos[0]) ? resolve(".") : root;
      if (!target) throw new UsageError("suppress needs a fingerprint or a rule id");
      if (typeof flags.reason !== "string" || typeof flags.owner !== "string") throw new UsageError("suppress needs --reason and --owner");
      const policyPath = join(rootDir, POLICY_FILE);
      const policy = existsSync(policyPath) ? JSON.parse(readFileSync(policyPath, "utf8")) : { version: 1, profile: "hardened" };
      const days = Number(flags.days || 30);
      const max = policy.maxSuppressionDays || 90;
      if (!(days > 0 && days <= max)) throw new UsageError(`--days must be between 1 and ${max}`);
      const expires = new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
      const isRule = /^[A-Z]{2,3}\d{3}$/.test(target);
      const entry = { ...(isRule ? { rule: target } : { fingerprint: target }), ...(typeof flags.path === "string" ? { path: flags.path } : {}), reason: flags.reason, owner: flags.owner, expires };
      policy.suppressions = [...(policy.suppressions || []), entry];
      writeFileSync(policyPath, JSON.stringify(policy, null, 2) + "\n");
      if (!flags["no-audit"]) appendAudit(rootDir, "suppress", entry);
      out(`Suppressed ${target} until ${expires} (owner ${flags.owner}). Commit ${POLICY_FILE} so the decision is reviewed.`);
      return 0;
    }

    if (cmd === "watch") {
      const w = await watch(root, { policyFile: /** @type {string|undefined} */ (flags.policy), audit: !flags["no-audit"] });
      process.on("SIGINT", () => { w.close(); process.exit(0); });
      return await new Promise(() => {});
    }

    const fmt = String(flags.format || "text");
    if (!["text", "json", "sarif", "markdown"].includes(fmt)) throw new UsageError(`Unknown format ${fmt}`);
    const result = await scan(root, {
      policyFile: /** @type {string|undefined} */ (flags.policy),
      history: !!flags.history,
      staged: !!flags.staged,
      maxCommits: flags["max-commits"] ? Number(flags["max-commits"]) : undefined,
      github: /** @type {string|boolean|undefined} */ (flags.github),
      baseline: cmd === "baseline" || flags["no-baseline"] ? undefined : loadBaseline(root),
    });
    if (typeof flags["fail-on"] === "string") result.policy.failOn = flags["fail-on"];

    if (cmd === "baseline") {
      const fps = result.findings.map((f) => f.fingerprint).sort();
      writeFileSync(join(root, BASELINE_FILE), JSON.stringify({ version: 1, created: new Date().toISOString().slice(0, 10), note: "Accepted findings. Scans fail only on findings not listed here. Shrink this file over time.", fingerprints: fps }, null, 2) + "\n");
      if (!flags["no-audit"]) appendAudit(root, "baseline", { count: fps.length, digest: sha256(fps.join(",")).slice(0, 16) });
      out(`Baseline written: ${fps.length} finding(s) accepted in ${BASELINE_FILE}. Commit it; new findings will still fail.`);
      return 0;
    }

    if (typeof flags.summary === "string") appendFileSync(flags.summary, toMarkdown(result) + "\n");
    const report = fmt === "json" ? toJson(result) : fmt === "sarif" ? toSarif(result) : fmt === "markdown" ? toMarkdown(result) : toText(result, { color: !flags.output && process.stdout.isTTY && !process.env.NO_COLOR });
    if (typeof flags.output === "string") {
      mkdirSync(dirname(resolve(flags.output)), { recursive: true });
      writeFileSync(flags.output, report + "\n");
    } else out(report);

    const s = summarize(result);
    if (!flags["no-audit"]) {
      appendAudit(root, "scan", { counts: s.counts, suppressed: s.suppressed, baselined: s.baselined, failOn: s.failOn, passed: s.passed, policy: result.policy.digest, findings: result.findings.map((f) => f.fingerprint) });
    }
    if (typeof flags.output === "string") err(`${s.passed ? "PASS" : "FAIL"}: ${s.total} finding(s), ${s.failing} at ${s.failOn} or above → ${flags.output}`);
    return s.passed ? 0 : 1;
  } catch (e) {
    if (e instanceof UsageError || e instanceof PolicyError) { err(`crowsnest: ${e.message}`); return 2; }
    throw e;
  }
}

/**
 * @param {string} root
 * @param {string} profile
 * @param {(s:string)=>void} out
 */
function init(root, profile, out) {
  if (!PROFILES[profile]) throw new UsageError(`Unknown profile ${profile}`);
  const wrote = [];
  const put = (/** @type {string} */ rel, /** @type {string} */ body) => {
    const p = join(root, rel);
    if (existsSync(p)) { out(`kept     ${rel} (exists)`); return; }
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, body);
    wrote.push(rel);
    out(`created  ${rel}`);
  };
  put(POLICY_FILE, JSON.stringify({ version: 1, profile, rules: {}, ignorePaths: [], suppressions: [], maxSuppressionDays: 90 }, null, 2) + "\n");
  put("SECURITY.md", SECURITY_TEMPLATE);
  put(".github/workflows/crowsnest.yml", WORKFLOW_TEMPLATE);
  out(`\nNext: run \`crowsnest scan\`, fix or baseline what it finds, and commit these files.`);
  return 0;
}

const SECURITY_TEMPLATE = `# Security policy

## Reporting a vulnerability

Please do **not** open a public issue. Use GitHub's private reporting
(Security → Report a vulnerability) on this repository.

We acknowledge reports within 3 business days and aim to ship a fix within
90 days, coordinating disclosure with you. We do not take legal action against
good-faith research that respects users' privacy and stays within scope.

## Supported versions

Only the latest release receives security fixes.
`;

const WORKFLOW_TEMPLATE = `name: crowsnest
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "17 4 * * 1"
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: "22"
      - name: Crow's Nest
        run: npx --yes @muhammadaiez/crowsnest@${VERSION} scan --history --format sarif --output crowsnest.sarif
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always()
        with:
          sarif_file: crowsnest.sarif
`;
