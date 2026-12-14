import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, readFileSync, appendFileSync } from "node:fs";
import { join } from "node:path";
import { scan, appendAudit, verifyAudit, toSarif, summarize } from "../src/index.js";
import { main } from "../src/cli.js";
import { makeRepo, insecure } from "./fixture.js";

const day = (n) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
const quiet = { out: () => {}, err: () => {} };
// Assembled at runtime so this file does not itself contain a pipe-to-shell line.
const PIPE = (cmd, sh) => `${cmd} ` + "|" + ` ${sh}\n`;

test("unknown policy keys and rules are errors, not silent", async () => {
  const root = makeRepo({ ".crowsnest.json": JSON.stringify({ profle: "strict" }) });
  await assert.rejects(scan(root), /unknown key "profle"/);
  const root2 = makeRepo({ ".crowsnest.json": JSON.stringify({ rules: { NOPE01: "off" } }) });
  await assert.rejects(scan(root2), /unknown rule/);
  assert.equal(await main(["scan", root], quiet), 2);
});

test("profiles change severity and threshold", async () => {
  const files = insecure();
  const hardened = await scan(makeRepo(files));
  files[".crowsnest.json"] = JSON.stringify({ profile: "strict" });
  const strict = await scan(makeRepo(files));
  const sev = (r, id) => r.findings.find((f) => f.ruleId === id)?.severity;
  assert.equal(sev(hardened, "GHA003"), "medium");
  assert.equal(sev(strict, "GHA003"), "high");
  assert.equal(summarize(strict).failOn, "medium");
});

test("rules can be turned off", async () => {
  const files = insecure();
  files[".crowsnest.json"] = JSON.stringify({ rules: { CTR001: "off", CTR002: "info" } });
  const r = await scan(makeRepo(files));
  assert.ok(!r.findings.some((f) => f.ruleId === "CTR001"));
  assert.equal(r.findings.find((f) => f.ruleId === "CTR002").severity, "info");
});

test("suppressions need reason, owner and a bounded expiry; expired ones re-activate", async () => {
  const base = await scan(makeRepo(insecure()));
  const fp = base.findings.find((f) => f.ruleId === "SUP001").fingerprint;
  const files = insecure();
  files[".crowsnest.json"] = JSON.stringify({
    suppressions: [
      { fingerprint: fp, reason: "vendor installer, checksum verified upstream", owner: "@ops", expires: day(30) },
      { rule: "CTR001", reason: "base image pinned by Renovate", owner: "@ops", expires: day(-1) },
      { rule: "CTR002", reason: "short", owner: "@ops", expires: day(10) },
      { rule: "HYG001", reason: "long enough reason", owner: "@ops", expires: day(400) },
    ],
  });
  const r = await scan(makeRepo(files));
  assert.ok(r.suppressed.some((f) => f.fingerprint === fp));
  assert.ok(!r.findings.some((f) => f.fingerprint === fp));
  assert.ok(r.findings.some((f) => f.ruleId === "CTR001"), "expired suppression must not apply");
  const pol = r.findings.filter((f) => f.ruleId === "POL001").map((f) => f.message).join("\n");
  assert.match(pol, /expired/);
  assert.match(pol, /reason/);
  assert.match(pol, /more than 90 days/);
});

test("baseline: old findings pass, new ones fail", async () => {
  const root = makeRepo({ "SECURITY.md": "x", ".gitignore": ".env\n", "a.sh": PIPE("curl https://x.example/i", "sh") });
  assert.equal(await main(["scan", root, "--no-audit", "--fail-on", "medium"], quiet), 1);
  assert.equal(await main(["baseline", root, "--no-audit"], quiet), 0);
  assert.equal(await main(["scan", root, "--no-audit", "--fail-on", "medium"], quiet), 0);
  writeFileSync(join(root, "b.sh"), PIPE("wget -qO- https://y.example/i", "bash"));
  assert.equal(await main(["scan", root, "--no-audit", "--fail-on", "medium"], quiet), 1);
});

test("audit log is hash-chained and detects edits, deletions and downgrades", () => {
  const root = makeRepo({});
  appendAudit(root, "scan", { n: 1 });
  appendAudit(root, "scan", { n: 2 });
  appendAudit(root, "scan", { n: 3 });
  assert.deepEqual(verifyAudit(root), { ok: true, entries: 3 });
  const p = join(root, ".crowsnest", "audit.jsonl");
  const original = readFileSync(p, "utf8");
  writeFileSync(p, original.replace('"n":2', '"n":0'));
  assert.equal(verifyAudit(root).ok, false);
  writeFileSync(p, original.split("\n").filter((_, i) => i !== 1).join("\n"));
  assert.equal(verifyAudit(root).ok, false);
  writeFileSync(p, original);
  assert.equal(verifyAudit(root, { key: "k" }).ok, false, "unsigned entries must fail when a key is required");
});

test("HMAC audit log cannot be rewritten without the key", () => {
  const root = makeRepo({});
  appendAudit(root, "scan", { n: 1 }, { key: "secret-key" });
  assert.equal(verifyAudit(root, { key: "secret-key" }).ok, true);
  assert.equal(verifyAudit(root, { key: "wrong" }).ok, false);
  appendFileSync(join(root, ".crowsnest", "audit.jsonl"), "");
});

test("SARIF output is valid-shaped and carries fingerprints", async () => {
  const r = await scan(makeRepo(insecure()));
  const s = JSON.parse(toSarif(r));
  assert.equal(s.version, "2.1.0");
  const run = s.runs[0];
  assert.ok(run.tool.driver.rules.length > 10);
  for (const res of run.results) {
    assert.ok(res.partialFingerprints["crowsnest/v1"]);
    assert.equal(run.tool.driver.rules[res.ruleIndex].id, res.ruleId);
    assert.ok(res.locations[0].physicalLocation.region.startLine >= 1);
  }
});

test("init writes files once and never overwrites", async () => {
  const root = makeRepo({ "SECURITY.md": "mine\n" });
  assert.equal(await main(["init", root], quiet), 0);
  assert.equal(readFileSync(join(root, "SECURITY.md"), "utf8"), "mine\n");
  const wf = readFileSync(join(root, ".github/workflows/crowsnest.yml"), "utf8");
  assert.match(wf, /permissions:/);
  const r = await scan(root);
  assert.ok(!r.findings.some((f) => f.path.includes("crowsnest.yml")), "our own workflow template must pass our own rules");
});

test("suppress command writes a bounded, owned suppression", async () => {
  const root = makeRepo({ "a.sh": PIPE("curl https://x.example/i", "sh") });
  assert.equal(await main(["suppress", root, "SUP001", "--reason", "reviewed installer", "--owner", "@me", "--days", "14", "--no-audit"], quiet), 0);
  const pol = JSON.parse(readFileSync(join(root, ".crowsnest.json"), "utf8"));
  assert.equal(pol.suppressions[0].rule, "SUP001");
  assert.equal(await main(["suppress", root, "SUP001", "--reason", "x", "--owner", "@me", "--days", "365"], quiet), 2);
});
