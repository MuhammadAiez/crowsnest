// @ts-check
import { watch as fsWatch } from "node:fs";
import { scan } from "./scan.js";
import { appendAudit } from "./audit.js";
import { RULE_MAP } from "./rules/catalog.js";

const QUIET = /(?:^|[\\/])(?:\.git|node_modules|\.crowsnest)(?:[\\/]|$)/;

/**
 * Watch a working tree and report findings as they appear and disappear.
 * Re-scans the whole tree on change (debounced); scans are fast because the
 * rules are linear passes over text.
 * @param {string} root
 * @param {{policyFile?:string, audit?:boolean, debounceMs?:number, log?:(s:string)=>void, onScan?:(r:any)=>void}} [o]
 */
export async function watch(root, o = {}) {
  const log = o.log || ((s) => process.stdout.write(s + "\n"));
  const audit = o.audit !== false;
  /** @type {Map<string, any>} */
  let known = new Map();
  let timer = /** @type {NodeJS.Timeout|null} */ (null);
  let running = false;
  let again = false;

  const run = async (first = false) => {
    if (running) { again = true; return; }
    running = true;
    try {
      const r = await scan(root, { policyFile: o.policyFile });
      const now = new Map(r.findings.map((f) => [f.fingerprint, f]));
      const added = [...now.values()].filter((f) => !known.has(f.fingerprint));
      const resolved = [...known.values()].filter((f) => !now.has(f.fingerprint));
      const stamp = new Date().toLocaleTimeString();
      if (first) log(`[${stamp}] watching ${root} · ${r.stats.files} files · ${now.size} open finding(s)`);
      for (const f of first ? [] : added) log(`[${stamp}] NEW      ${f.severity.toUpperCase().padEnd(8)} ${f.ruleId} ${f.path}:${f.line}  ${RULE_MAP.get(f.ruleId)?.title ?? ""}`);
      for (const f of resolved) log(`[${stamp}] RESOLVED ${f.ruleId} ${f.path}`);
      if (audit && (first || added.length || resolved.length)) {
        appendAudit(root, first ? "watch-start" : "watch-change", {
          open: now.size,
          added: added.map((f) => ({ rule: f.ruleId, path: f.path, fp: f.fingerprint, sev: f.severity })),
          resolved: resolved.map((f) => f.fingerprint),
          policy: r.policy.digest,
        });
      }
      known = now;
      o.onScan?.(r);
    } catch (e) {
      log(`scan failed: ${/** @type {Error} */ (e).message}`);
    } finally {
      running = false;
      if (again) { again = false; run(); }
    }
  };

  await run(true);
  const w = fsWatch(root, { recursive: true }, (_ev, name) => {
    if (name && QUIET.test(String(name))) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => run(), o.debounceMs ?? 400);
  });
  return { close: () => { if (timer) clearTimeout(timer); w.close(); } };
}
