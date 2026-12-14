// @ts-check
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHmac } from "node:crypto";
import { join } from "node:path";
import { sha256 } from "./util.js";

export const AUDIT_DIR = ".crowsnest";
export const AUDIT_FILE = "audit.jsonl";
const GENESIS = "0".repeat(64);

/**
 * Hash of an entry: SHA-256 over prev + body, or HMAC-SHA-256 when
 * CROWSNEST_AUDIT_KEY is set. A plain chain detects edits to past entries;
 * the HMAC also stops someone rewriting the whole chain, as long as the key
 * is kept outside the repository (a CI secret).
 * @param {string} prev
 * @param {object} body
 * @param {string|undefined} key
 */
function digest(prev, body, key) {
  const msg = prev + JSON.stringify(body);
  return key ? createHmac("sha256", key).update(msg).digest("hex") : sha256(msg);
}

/** @param {string} root */
function logPath(root) {
  return join(root, AUDIT_DIR, AUDIT_FILE);
}

/** @param {string} root */
function readEntries(root) {
  const p = logPath(root);
  if (!existsSync(p)) return [];
  return readFileSync(p, "utf8").split("\n").filter(Boolean);
}

/**
 * Append one event to the tamper-evident log.
 * @param {string} root
 * @param {string} event
 * @param {object} data never put secrets here; callers pass counts and fingerprints
 * @param {{key?:string, now?:Date}} [o]
 */
export function appendAudit(root, event, data, o = {}) {
  const key = o.key ?? process.env.CROWSNEST_AUDIT_KEY;
  const dir = join(root, AUDIT_DIR);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, ".gitignore"), "# Crow's Nest local audit log. Keep it out of git; ship it to CI artifacts or your SIEM instead.\n*\n");
  }
  const lines = readEntries(root);
  let prev = GENESIS;
  let seq = 0;
  if (lines.length) {
    const last = JSON.parse(lines[lines.length - 1]);
    prev = last.hash;
    seq = last.seq + 1;
  }
  const body = { seq, ts: (o.now || new Date()).toISOString(), event, data, mac: key ? "hmac-sha256" : "sha256" };
  const entry = { ...body, prev, hash: digest(prev, body, key) };
  appendFileSync(logPath(root), JSON.stringify(entry) + "\n");
  return entry;
}

/**
 * @param {string} root
 * @param {{key?:string}} [o]
 * @returns {{ok:boolean, entries:number, brokenAt?:number, reason?:string}}
 */
export function verifyAudit(root, o = {}) {
  const key = o.key ?? process.env.CROWSNEST_AUDIT_KEY;
  const lines = readEntries(root);
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let e;
    try { e = JSON.parse(lines[i]); } catch { return { ok: false, entries: lines.length, brokenAt: i, reason: "line is not valid JSON" }; }
    const { prev: p, hash, ...body } = e;
    if (body.seq !== i) return { ok: false, entries: lines.length, brokenAt: i, reason: `sequence ${body.seq}, expected ${i} (entry removed or reordered)` };
    if (p !== prev) return { ok: false, entries: lines.length, brokenAt: i, reason: "prev hash does not match the entry before it" };
    if (key && body.mac !== "hmac-sha256") return { ok: false, entries: lines.length, brokenAt: i, reason: "entry is unsigned but CROWSNEST_AUDIT_KEY is set (possible downgrade)" };
    if (body.mac === "hmac-sha256" && !key) return { ok: false, entries: lines.length, brokenAt: i, reason: "entry is HMAC-signed; set CROWSNEST_AUDIT_KEY to verify" };
    if (digest(prev, body, body.mac === "hmac-sha256" ? key : undefined) !== hash) return { ok: false, entries: lines.length, brokenAt: i, reason: "content does not match its hash (entry edited)" };
    prev = hash;
  }
  return { ok: true, entries: lines.length };
}
