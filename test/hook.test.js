import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, readFileSync, existsSync, statSync } from "node:fs";
import { join } from "node:path";
import { scan, toMarkdown, installHook, uninstallHook, VERSION } from "../src/index.js";
import { main } from "../src/cli.js";
import { makeRepo, fake, git, insecure } from "./fixture.js";

const quiet = { out: () => {}, err: () => {} };

test("--staged scans what will be committed, read from the index", async () => {
  const root = makeRepo({ "README.md": "hi\n", ".gitignore": ".env\n" }, { git: true });
  writeFileSync(join(root, "a.js"), `const t = "${fake.github}";\n`);
  git(root, "add", "a.js");
  writeFileSync(join(root, "a.js"), "const t = process.env.T;\n"); // fixed on disk, but not staged
  writeFileSync(join(root, "b.js"), `const u = "${fake.aws}";\n`); // on disk, not staged
  const r = await scan(root, { staged: true });
  assert.deepEqual(r.findings.map((f) => `${f.ruleId} ${f.path}`), ["SEC002 a.js"]);
  assert.equal(await main(["scan", root, "--staged", "--no-audit"], quiet), 1);
});

test("--staged with nothing staged passes and skips repo-level hygiene", async () => {
  const root = makeRepo({ "x.txt": "x\n" }, { git: true });
  const r = await scan(root, { staged: true });
  assert.deepEqual(r.findings, []);
});

test("hook install writes a pinned, executable hook and never clobbers a foreign one", () => {
  const root = makeRepo({ "x.txt": "x\n" }, { git: true });
  const r = installHook(root);
  assert.ok(r.ok);
  const body = readFileSync(r.path, "utf8");
  assert.match(body, new RegExp(`@muhammadaiez/crowsnest@${VERSION.replace(/\./g, "\\.")} scan --staged`));
  assert.doesNotMatch(body, /@latest/);
  assert.ok(statSync(r.path).mode & 0o100);
  assert.ok(uninstallHook(root).ok);
  assert.ok(!existsSync(r.path));
  writeFileSync(r.path, "#!/bin/sh\necho mine\n");
  assert.equal(installHook(root).ok, false);
  assert.equal(uninstallHook(root).ok, false);
  assert.equal(readFileSync(r.path, "utf8"), "#!/bin/sh\necho mine\n");
});

test("markdown summary lists findings, never secrets, and escapes table cells", async () => {
  const r = await scan(makeRepo(insecure()));
  const md = toMarkdown(r);
  assert.match(md, /^### ❌ Crow's Nest/);
  assert.match(md, /\| `GHA001`/);
  for (const v of Object.values(fake)) assert.ok(!md.includes(v));
  const summary = join(makeRepo({}), "summary.md");
  await main(["scan", makeRepo(insecure()), "--no-audit", "--summary", summary, "--format", "json", "--output", summary + ".json"], quiet);
  assert.match(readFileSync(summary, "utf8"), /Crow's Nest/);
});
