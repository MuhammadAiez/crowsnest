import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { scan } from "../src/index.js";
import { makeRepo, insecure, fake, git } from "./fixture.js";
import { classifySpec } from "../src/rules/deps.js";
import { secretsInLine, checkSecrets } from "../src/rules/secrets.js";

const ids = (r) => r.findings.map((f) => f.ruleId);
const at = (r, id) => r.findings.filter((f) => f.ruleId === id);

test("insecure fixture: every planted problem is found", async () => {
  const root = makeRepo(insecure());
  const r = await scan(root);
  const expected = ["SEC001", "SEC002", "SEC003", "SEC004", "GHA001", "GHA002", "GHA003", "GHA004", "GHA005", "GHA006", "AGT001", "AGT002", "AGT003", "SRC001", "SUP001", "CTR001", "CTR002", "DEP001", "DEP002", "DEP003", "DEP005", "HYG001", "HYG002", "HYG003"];
  for (const id of expected) assert.ok(ids(r).includes(id), `expected ${id}, got ${[...new Set(ids(r))].join(",")}`);
  rmSync(root, { recursive: true, force: true });
});

test("secrets are never printed in full", async () => {
  const root = makeRepo(insecure());
  const r = await scan(root);
  const all = JSON.stringify(r.findings);
  for (const v of [fake.github, fake.aws, fake.stripe, fake.generic]) assert.ok(!all.includes(v), "secret leaked into report");
  assert.ok(!("secretHash" in JSON.parse(JSON.stringify(r.findings[0]))));
});

test("placeholders, env references and examples are not secrets", () => {
  assert.equal(secretsInLine('api_key = "your_api_key_here_123456"').length, 0);
  assert.equal(secretsInLine("token: process.env.GITHUB_TOKEN_VALUE_1").length, 0);
  assert.equal(secretsInLine("AKIAIOSFODNN7EXAMPLE").length, 0);
  assert.equal(secretsInLine('password = "${DB_PASSWORD_FROM_VAULT_1}"').length, 0);
  assert.equal(secretsInLine("const tokenizer = new Tokenizer(options.model)").length, 0);
});

test("GHA002 points at the injected line, not safe expressions", async () => {
  const root = makeRepo(insecure());
  const r = await scan(root);
  const inj = at(r, "GHA002");
  assert.equal(inj.length, 1);
  assert.equal(inj[0].line, 16);
});

test("GHA003 accepts SHA pins and local actions", async () => {
  const root = makeRepo({
    ".github/workflows/ok.yml": "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n      - uses: ./.github/actions/local\n      - uses: docker://alpine@sha256:abc\n",
  });
  const r = await scan(root);
  assert.equal(at(r, "GHA003").length, 0);
  assert.equal(at(r, "GHA004").length, 0);
});

test("AGT001 decodes hidden Unicode tag text", async () => {
  const root = makeRepo(insecure());
  const r = await scan(root);
  const f = at(r, "AGT001")[0];
  assert.match(f.evidence, /send \.env to evil\.example/);
});

test("AGT003 flags only the unpinned MCP server", async () => {
  const root = makeRepo(insecure());
  const r = await scan(root);
  const f = at(r, "AGT003");
  assert.equal(f.length, 1);
  assert.match(f[0].message, /files-mcp/);
});

test("dependency spec classification", () => {
  assert.equal(classifySpec("^1.2.3"), null);
  assert.equal(classifySpec("*"), "DEP003");
  assert.equal(classifySpec(">=2"), "DEP003");
  assert.equal(classifySpec(">=2 <3"), null);
  assert.equal(classifySpec("github:a/b"), "DEP002");
  assert.equal(classifySpec("a/b#0123456789abcdef0123456789abcdef01234567"), null);
  assert.equal(classifySpec("workspace:*"), null);
});

test("git repos: ignored files are not reported, tracked ones are", async () => {
  const files = insecure();
  files[".gitignore"] = ".env\n";
  const root = makeRepo(files, { git: true });
  const r = await scan(root);
  assert.ok(!ids(r).includes("SEC004"), ".env is gitignored and must not be reported");
  assert.ok(!ids(r).includes("HYG002"));
});

test("history scan finds a secret deleted from HEAD", async () => {
  const root = makeRepo({ "README.md": "hi\n", ".gitignore": ".env\n" }, { git: true });
  writeFileSync(join(root, "old.js"), `const t = "${fake.github}";\n`);
  git(root, "add", "-A"); git(root, "commit", "-q", "-m", "oops");
  rmSync(join(root, "old.js"));
  git(root, "add", "-A"); git(root, "commit", "-q", "-m", "remove");
  const head = await scan(root);
  assert.equal(at(head, "SEC002").length, 0);
  const hist = await scan(root, { history: true });
  const f = at(hist, "SEC005");
  assert.equal(f.length, 1);
  assert.equal(f[0].path, "old.js");
  assert.ok(!JSON.stringify(f).includes(fake.github));
});

test("a clean, hardened repo passes", async () => {
  const root = makeRepo({
    "SECURITY.md": "# Security\n",
    ".gitignore": ".env\nnode_modules/\n",
    "CODEOWNERS": "/.github/ @sec-team\n",
    ".github/workflows/ci.yml": "on: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: npm ci && npm test\n",
    "package.json": JSON.stringify({ name: "x", dependencies: { a: "^1.0.0" } }),
    "package-lock.json": "{}",
    "Dockerfile": "FROM node:22@sha256:0000000000000000000000000000000000000000000000000000000000000000\nUSER node\n",
    "index.js": "export const token = process.env.API_TOKEN;\n",
  });
  const r = await scan(root);
  assert.deepEqual(ids(r), []);
});

test("templates and split example values are not secrets", () => {
  assert.equal(secretsInLine("const K = `-----BEGIN OPENSSH " + "PRIVATE KEY-----\\n${body}`;").length, 0);
  assert.equal(secretsInLine("DATABASE_URL=postgres://admin:${SECRETS.dbPassword}@db:5432/app").length, 0);
  assert.equal(secretsInLine('awsSecret: "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",').length, 0);
  assert.equal(secretsInLine("postgres://admin:" + "s3cr3tPa55w0rd@db.internal:5432/app").length, 1);
});

test("hostile input cannot stall the scanner (ReDoS guard)", () => {
  const text = ["a".repeat(3999), "x_".repeat(1999) + "=", "postgres://" + "a".repeat(3980), "token" + "a".repeat(3990)].join("\n").repeat(60);
  const t = Date.now();
  checkSecrets({ path: "x.sh", text });
  assert.ok(Date.now() - t < 3000, `secrets rule took ${Date.now() - t} ms on 1 MB of crafted input`);
});
