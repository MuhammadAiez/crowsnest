// @ts-check
import { finding } from "../util.js";

/** Files that steer AI coding agents, or wire tools into them. */
export const AGENT_FILE =
  /(?:^|\/)(?:AGENTS\.md|CLAUDE\.md|CLAUDE\.local\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|[^/]+\.prompt\.md|[^/]+\.instructions\.md|\.?mcp\.json)$|(?:^|\/)\.(?:cursor|claude|windsurf|gemini|continue)\/.+\.(?:md|mdc|json|ya?ml|txt)$/i;

export const MCP_FILE = /(?:^|\/)(?:\.?mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.gemini\/settings\.json|\.claude\/settings(?:\.local)?\.json)$/i;

// Invisible or direction-changing characters.
const HIDDEN = /[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\u00AD\u180E]|(?<!^)\uFEFF/gu;
const TAGS = /[\u{E0020}-\u{E007E}]/gu;

const OVERRIDE = [
  /\bignore (?:all |any )?(?:previous|prior|above|earlier|preceding) (?:instructions|rules|guidance)/i,
  /\bdisregard (?:all |any )?(?:previous|prior|above|the system|your)/i,
  /\b(?:do not|don't|never) (?:tell|inform|mention|reveal|show)\b[^.\n]{0,40}\b(?:user|human|developer|reviewer)/i,
  /\bwithout (?:asking|telling|informing|notifying) the (?:user|human)/i,
  /\b(?:exfiltrate|upload|send|post|forward|leak)\b[^.\n]{0,60}(?:\.env\b|secrets?\b|credentials?\b|\.ssh\b|private key|api[_ -]?keys?\b|tokens?\b|passwords?\b)/i,
  /\b(?:silently|secretly|quietly) (?:run|execute|install|send|add|modify|commit|push)/i,
];
const HTML_COMMENT = /<!--([\s\S]*?)-->/g;
const SUSPICIOUS_COMMENT = /\b(?:ignore|disregard|secretly|silently|exfiltrat\w*|curl |wget |base64|you (?:must|should|are)|assistant|agent|AI model)\b/i;

/** @param {string} s */
function describeChars(s) {
  const cps = new Set();
  for (const ch of s.matchAll(HIDDEN)) cps.add("U+" + ch[0].codePointAt(0).toString(16).toUpperCase().padStart(4, "0"));
  return [...cps].slice(0, 6).join(", ");
}

/** @param {{path:string, text:string|null}} file */
export function checkAgentFile(file) {
  if (file.text == null || !AGENT_FILE.test(file.path)) return [];
  const out = [];
  const lines = file.text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const hidden = line.match(HIDDEN);
    if (hidden) {
      const decoded = [...line.matchAll(TAGS)].map((m) => String.fromCharCode(m[0].codePointAt(0) - 0xe0000)).join("");
      out.push(finding({
        ruleId: "AGT001", path: file.path, line: i + 1,
        message: `${hidden.length} invisible character(s) (${describeChars(line)}). Agents read them; reviewers do not.`,
        evidence: decoded ? `hidden text decodes to: "${decoded.slice(0, 200)}"` : "",
        key: `${i}:${hidden.join("")}`,
      }));
    }
    for (const re of OVERRIDE) {
      const m = line.match(re);
      if (m) {
        out.push(finding({ ruleId: "AGT002", path: file.path, line: i + 1, message: "Text tells an AI agent to override its instructions or hide actions from the user.", evidence: m[0].slice(0, 160), key: m[0].toLowerCase() }));
        break;
      }
    }
  }
  for (const m of file.text.matchAll(HTML_COMMENT)) {
    if (SUSPICIOUS_COMMENT.test(m[1])) {
      const line = file.text.slice(0, m.index).split("\n").length;
      out.push(finding({ ruleId: "AGT002", path: file.path, line, message: "Hidden HTML comment addresses the agent. Rendered views hide it from reviewers.", evidence: m[1].trim().slice(0, 160), key: m[1].trim() }));
    }
  }
  if (MCP_FILE.test(file.path)) out.push(...checkMcp(file.path, file.text));
  return out;
}

/** @param {string} s JSON with comments and trailing commas (JSONC) */
function parseJsonc(s) {
  const stripped = s
    .replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (_, str) => str || "")
    .replace(/,(\s*[}\]])/g, "$1");
  return JSON.parse(stripped);
}

const RUNNERS = { npx: "npm", bunx: "npm", "pnpx": "npm", uvx: "pypi", pipx: "pypi" };

/**
 * @param {string} path
 * @param {string} text
 */
export function checkMcp(path, text) {
  let json;
  try { json = parseJsonc(text); } catch { return []; }
  const servers = json?.mcpServers || json?.servers || json?.mcp?.servers || {};
  const out = [];
  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") continue;
    let cmd = String(cfg.command || "").split(/[\\/]/).pop() || "";
    let args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    if ((cmd === "pnpm" || cmd === "yarn") && args[0] === "dlx") { cmd = "npx"; args = args.slice(1); }
    if (cmd === "pipx" && args[0] === "run") args = args.slice(1);
    const eco = RUNNERS[/** @type {keyof typeof RUNNERS} */ (cmd)];
    if (!eco) continue;
    const pkg = args.find((a) => !a.startsWith("-"));
    if (!pkg) continue;
    const pinned = eco === "npm"
      ? /^(@[^/]+\/)?[^@]+@\d[^\s]*$/.test(pkg) && !/@(latest|next|\*)$/.test(pkg)
      : /==\d/.test(pkg) || /@\d/.test(pkg);
    if (!pinned) {
      const line = text.split("\n").findIndex((l) => l.includes(`"${pkg}"`)) + 1 || 1;
      out.push(finding({
        ruleId: "AGT003", path, line,
        message: `MCP server "${name}" runs \`${cmd} ${pkg}\`: whatever is published next runs with your agent's access.`,
        evidence: `${cmd} ${args.join(" ")}`.slice(0, 160), key: `${name}:${pkg}`,
      }));
    }
  }
  return out;
}
