import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { scan } from "../src/index.js";

test("Crow's Nest's own repository passes its strict policy", async () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const r = await scan(root);
  assert.equal(r.policy.profile, "strict");
  assert.deepEqual(r.findings.map((f) => `${f.ruleId} ${f.path}:${f.line}`), []);
});
