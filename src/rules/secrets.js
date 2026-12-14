// @ts-check
import { entropy, finding, redact, sha256 } from "../util.js";

/** Provider credentials with a recognisable shape. */
export const PROVIDER_PATTERNS = [
  { name: "AWS access key ID", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: "GitHub token", re: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g },
  { name: "GitHub fine-grained token", re: /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/g },
  { name: "GitLab token", re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { name: "Slack token", re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g },
  { name: "Slack webhook", re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g },
  { name: "Discord webhook", re: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{50,}/g },
  { name: "Stripe live key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g },
  { name: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "Anthropic API key", re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}/g },
  { name: "OpenAI API key", re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}/g },
  { name: "OpenAI project key", re: /\bsk-proj-[A-Za-z0-9_-]{80,}/g },
  { name: "Hugging Face token", re: /\bhf_[A-Za-z]{34}\b/g },
  { name: "npm token", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { name: "PyPI token", re: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/g },
  { name: "SendGrid key", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  { name: "Twilio key", re: /\bSK[0-9a-f]{32}\b/g },
  { name: "Database URL with password", re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:@/"']{1,128}:[^\s@/"']{6,128}@[^\s"']{1,256}/g },
];

const PRIVATE_KEY = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/;
const KEY_FILE = /(?:^|\/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$|\.(?:p12|pfx|jks|keystore|ppk)$/i;
const ENV_FILE = /(?:^|\/)\.env(?:\.[^/]+)?$/;
const ENV_OK = /\.(?:example|sample|template|dist|defaults?)$/i;

const ASSIGN =
  /([A-Za-z0-9_.-]{0,40}(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|apikey|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?key|credential)[A-Za-z0-9_.-]{0,40})["']?\s{0,8}(?::=|=>|[:=])\s{0,8}["'`]?([^\s"'`,;)}\]]{16,512})/gi;

const PLACEHOLDER = /example|placeholder|dummy|sample|changeme|change_me|your[_-]|xxxx|\*\*\*|<[^>]*>|\$\{|\{\{|redacted|test|fake|mock|todo|^0+$/i;
const INDIRECT = /^(?:process\.env|os\.environ|env\.|secrets\.|vars\.|import\.meta|getenv|\$)/;
const DOTTED_IDENT = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/;

/** @param {string} v */
function isPlaceholder(v) {
  return PLACEHOLDER.test(v) || INDIRECT.test(v) || DOTTED_IDENT.test(v) || v.includes("(");
}

/**
 * Secret candidates in one line of text: [{kind, value, col}]
 * @param {string} line
 * @param {{generic?: boolean}} [opts]
 */
export function secretsInLine(line, opts = { generic: true }) {
  /** @type {{kind:string, value:string, ruleId:string}[]} */
  const out = [];
  const pk = line.match(PRIVATE_KEY);
  // A header whose body is interpolated (`...KEY-----\n${body}`) is a template, not a key.
  if (pk && !/\$\{|\{\{/.test(line.slice((pk.index || 0) + pk[0].length))) out.push({ kind: "Private key", value: line.trim(), ruleId: "SEC001" });
  for (const p of PROVIDER_PATTERNS) {
    for (const m of line.matchAll(p.re)) {
      if (isPlaceholder(m[0]) && !p.name.startsWith("Database")) continue;
      if (p.name.startsWith("Database") && /:(?:password|pass|\$\{[^}]*\}|\$\w+|\{\{[^}]*\}\}|\*+|<[^>]*>)@/i.test(m[0])) continue;
      out.push({ kind: p.name, value: m[0], ruleId: "SEC002" });
    }
  }
  if (opts.generic !== false && out.length === 0) {
    for (const m of line.matchAll(ASSIGN)) {
      const v = m[2];
      if (v.length < 16 || isPlaceholder(v)) continue;
      // The value may be split ("abc" + "EXAMPLE"); look a little further along the line.
      if (/example|placeholder|dummy|fake/i.test(line.slice(m.index, (m.index || 0) + m[0].length + 40))) continue;
      if (entropy(v) < 3.6) continue;
      if (!/\d/.test(v) || !/[A-Za-z]/.test(v)) continue;
      out.push({ kind: `Secret assigned to "${m[1]}"`, value: v, ruleId: "SEC003" });
    }
  }
  return out;
}

const LOCKFILE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|go\.sum|poetry\.lock|composer\.lock|Gemfile\.lock)$/;

/**
 * @param {{path:string, text:string|null}} file
 */
export function checkSecrets(file) {
  const out = [];
  if (KEY_FILE.test(file.path)) {
    out.push(finding({ ruleId: "SEC001", path: file.path, message: "Private key file committed to the repository.", key: "keyfile" }));
  }
  if (ENV_FILE.test(file.path) && !ENV_OK.test(file.path)) {
    out.push(finding({ ruleId: "SEC004", path: file.path, message: `Environment file ${file.path} is tracked; these usually hold live credentials.`, key: "envfile" }));
  }
  if (file.text == null || LOCKFILE.test(file.path)) return out;
  const lines = file.text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 4000) continue; // minified blobs: provider shapes only would be noisy
    for (const s of secretsInLine(line)) {
      const hash = sha256(s.value);
      const f = finding({
        ruleId: s.ruleId,
        path: file.path,
        line: i + 1,
        message: `${s.kind} found.`,
        evidence: s.ruleId === "SEC001" ? "-----BEGIN ... PRIVATE KEY-----" : redact(s.value),
        key: hash,
      });
      // Kept off the serialised finding: used only to de-duplicate against history.
      Object.defineProperty(f, "secretHash", { value: hash, enumerable: false });
      out.push(f);
    }
  }
  return out;
}
