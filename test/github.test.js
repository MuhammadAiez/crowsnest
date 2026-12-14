import { test } from "node:test";
import assert from "node:assert/strict";
import { checkGitHub } from "../src/github.js";

const fakeFetch = (routes) => async (url, init) => {
  assert.equal(init.method, "GET", "remote checks must be read-only");
  const path = new URL(url).pathname;
  const body = routes[path];
  return body === undefined ? { ok: false, status: 404, json: async () => null } : { ok: true, status: 200, json: async () => body };
};

test("flags unprotected branch, secret scanning off and write-by-default token", async () => {
  const { findings } = await checkGitHub("o/r", {
    token: "t",
    fetchImpl: fakeFetch({
      "/repos/o/r": { default_branch: "main", security_and_analysis: { secret_scanning: { status: "disabled" }, secret_scanning_push_protection: { status: "disabled" }, dependabot_security_updates: { status: "disabled" } } },
      "/repos/o/r/branches/main": { protected: false },
      "/repos/o/r/rules/branches/main": [],
      "/repos/o/r/actions/permissions/workflow": { default_workflow_permissions: "write" },
    }),
  });
  assert.deepEqual(findings.map((f) => f.ruleId).sort(), ["GH001", "GH002", "GH003", "GH004"]);
});

test("rulesets count as protection; missing admin access becomes a note", async () => {
  const { findings, notes } = await checkGitHub("o/r", {
    fetchImpl: fakeFetch({
      "/repos/o/r": { default_branch: "main" },
      "/repos/o/r/branches/main": { protected: false },
      "/repos/o/r/rules/branches/main": [{ type: "pull_request" }],
    }),
  });
  assert.deepEqual(findings, []);
  assert.equal(notes.length, 2);
});
