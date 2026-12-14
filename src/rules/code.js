// @ts-check
import { finding } from "../util.js";
import { AGENT_FILE } from "./agents.js";

const BIDI = /[\u202A-\u202E\u2066-\u2069]/g;
const CODE_EXT = /\.(?:[cm]?[jt]sx?|py|rb|go|rs|java|kt|kts|swift|c|cc|cpp|h|hpp|cs|php|scala|sh|bash|zsh|ps1|lua|dart|ex|exs|sql|ya?ml|toml|json|tf|hcl)$|(?:^|\/)(?:Dockerfile[^/]*|Containerfile|Makefile|Justfile)$/i;
const PIPE_TO_SHELL = /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:-E\s+)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?python3?\b|\biex\s*\(\s*(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|New-Object\s+Net\.WebClient)/i;
const DOCKERFILE = /(?:^|\/)(?:[^/]*\.)?(?:Dockerfile|Containerfile)(?:\.[^/]+)?$/i;

/** @param {{path:string, text:string|null}} file */
export function checkCode(file) {
  if (file.text == null) return [];
  const out = [];
  const isCode = CODE_EXT.test(file.path);
  const lines = file.text.split(/\r?\n/);

  if (isCode && !AGENT_FILE.test(file.path)) {
    let n = 0;
    for (let i = 0; i < lines.length && n < 5; i++) {
      const m = lines[i].match(BIDI);
      if (m) {
        n++;
        const cps = [...new Set(m.map((c) => "U+" + c.codePointAt(0).toString(16).toUpperCase()))].join(", ");
        out.push(finding({ ruleId: "SRC001", path: file.path, line: i + 1, message: `Bidirectional control character(s) ${cps}: the code may run differently from how it reads.`, key: `${i}:${cps}` }));
      }
    }
  }

  // JSON is data, not code, except package.json whose scripts run on install.
  if (isCode && (!/\.json$/i.test(file.path) || /(?:^|\/)package\.json$/.test(file.path))) {
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (/^\s*(?:#|\/\/)/.test(l) && !/^\s*#!/.test(l)) continue;
      const m = l.match(PIPE_TO_SHELL);
      if (m) out.push(finding({ ruleId: "SUP001", path: file.path, line: i + 1, message: "Remote code runs without any integrity check; whoever controls that URL controls this step.", evidence: l.trim().slice(0, 160), key: l.trim() }));
    }
  }

  if (DOCKERFILE.test(file.path)) out.push(...checkDockerfile(file.path, lines));
  return out;
}

/**
 * @param {string} path
 * @param {string[]} lines
 */
function checkDockerfile(path, lines) {
  const out = [];
  const stages = new Set();
  let lastFrom = 0;
  /** @type {{user:string,line:number}|null} */
  let lastUser = null;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    const from = t.match(/^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i);
    if (from) {
      lastFrom = i + 1;
      lastUser = null;
      const img = from[1];
      if (from[2]) stages.add(from[2].toLowerCase());
      if (img !== "scratch" && !stages.has(img.toLowerCase()) && !img.includes("$") && !img.includes("@sha256:")) {
        out.push(finding({ ruleId: "CTR001", path, line: i + 1, message: `Base image ${img} is a moving tag; builds are not reproducible and can pull a compromised image.`, evidence: t, key: img }));
      }
    }
    const user = t.match(/^USER\s+(\S+)/i);
    if (user) lastUser = { user: user[1], line: i + 1 };
  }
  if (lastFrom && (!lastUser || /^(?:root|0)(?::|$)/.test(lastUser.user))) {
    out.push(finding({ ruleId: "CTR002", path, line: lastUser ? lastUser.line : lastFrom, message: "The final image runs as root.", key: "root" }));
  }
  return out;
}
