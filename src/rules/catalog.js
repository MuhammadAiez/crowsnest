// @ts-check
/**
 * Every rule Crow's Nest knows. Severity here is the default; a policy can
 * raise it, lower it, or turn the rule off.
 * @typedef {{id:string, severity:string, title:string, cwe?:string, fix:string, area:string}} Rule
 */

/** @type {Rule[]} */
export const RULES = [
  // Secrets
  { id: "SEC001", area: "secrets", severity: "critical", cwe: "CWE-321", title: "Private key committed", fix: "Remove the key, rotate it at the issuer, and purge it from history (git filter-repo)." },
  { id: "SEC002", area: "secrets", severity: "critical", cwe: "CWE-798", title: "Provider credential committed", fix: "Revoke the credential at the provider now, then remove it and load it from a secret store." },
  { id: "SEC003", area: "secrets", severity: "high", cwe: "CWE-798", title: "High-entropy secret assigned in code or config", fix: "Move the value to a secret store or environment variable; rotate it if it was real." },
  { id: "SEC004", area: "secrets", severity: "high", cwe: "CWE-538", title: "Environment file committed", fix: "Delete the file from the repo, add it to .gitignore, commit a .env.example with placeholders." },
  { id: "SEC005", area: "secrets", severity: "high", cwe: "CWE-798", title: "Secret present in git history", fix: "Rotate the credential. Removing it from HEAD does not remove it from clones; rewrite history if the repo is private and rotate regardless." },
  // GitHub Actions
  { id: "GHA001", area: "ci", severity: "critical", cwe: "CWE-829", title: "pull_request_target runs untrusted PR code", fix: "Use pull_request, or never check out the PR head in a pull_request_target job that has secrets or a write token." },
  { id: "GHA002", area: "ci", severity: "high", cwe: "CWE-78", title: "Script injection from attacker-controlled context", fix: "Pass the value through env: (FOO: ${{ github.event.issue.title }}) and use \"$FOO\" in the script." },
  { id: "GHA003", area: "ci", severity: "medium", cwe: "CWE-829", title: "Third-party action not pinned to a commit SHA", fix: "Pin to the full 40-character commit SHA and keep the tag in a comment: uses: owner/repo@<sha> # v4.2.2" },
  { id: "GHA004", area: "ci", severity: "medium", cwe: "CWE-250", title: "Workflow token permissions not restricted", fix: "Add a top-level `permissions: contents: read` and grant more only per job." },
  { id: "GHA005", area: "ci", severity: "low", cwe: "CWE-250", title: "Reusable workflow inherits all secrets", fix: "Pass only the secrets the called workflow needs instead of `secrets: inherit`." },
  { id: "GHA006", area: "ci", severity: "high", cwe: "CWE-829", title: "Self-hosted runner reachable from pull requests", fix: "Use GitHub-hosted runners for untrusted PRs, or require approval for outside contributors." },
  // AI agents
  { id: "AGT001", area: "agents", severity: "high", cwe: "CWE-1007", title: "Hidden Unicode in an AI agent instruction file", fix: "Remove invisible tag, zero-width and bidi characters; review the file in a hex view." },
  { id: "AGT002", area: "agents", severity: "medium", cwe: "CWE-1427", title: "Instruction-override text in an AI agent file", fix: "Review who added it. Agent instruction files must be reviewed like code (add them to CODEOWNERS)." },
  { id: "AGT003", area: "agents", severity: "medium", cwe: "CWE-1104", title: "MCP server launched from an unpinned package", fix: "Pin the package version (npx -y pkg@1.2.3) or vendor the server." },
  // Source integrity
  { id: "SRC001", area: "source", severity: "high", cwe: "CWE-1007", title: "Bidirectional control character in source (Trojan Source)", fix: "Remove the bidi override; code must read the same to humans and compilers." },
  // Dependencies
  { id: "DEP001", area: "deps", severity: "medium", cwe: "CWE-1104", title: "No lockfile for declared dependencies", fix: "Commit the lockfile so installs are reproducible and reviewable." },
  { id: "DEP002", area: "deps", severity: "medium", cwe: "CWE-829", title: "Dependency fetched from a URL or git ref", fix: "Depend on a published, versioned package, or pin the git dependency to a full commit SHA." },
  { id: "DEP003", area: "deps", severity: "medium", cwe: "CWE-1104", title: "Unbounded dependency version", fix: "Replace *, latest or empty ranges with a bounded range and rely on the lockfile." },
  { id: "DEP004", area: "deps", severity: "high", cwe: "CWE-319", title: "Lockfile resolves a package over plain HTTP", fix: "Use an https registry and regenerate the lockfile." },
  { id: "DEP005", area: "deps", severity: "info", title: "Package runs an install lifecycle script", fix: "Make sure the script is necessary; consumers run it with their own privileges." },
  // Supply chain / containers
  { id: "SUP001", area: "supply-chain", severity: "medium", cwe: "CWE-494", title: "Remote script piped straight into a shell", fix: "Download, verify a checksum or signature, then execute." },
  { id: "CTR001", area: "containers", severity: "low", cwe: "CWE-1104", title: "Container base image not pinned", fix: "Pin by digest: FROM node:22@sha256:..." },
  { id: "CTR002", area: "containers", severity: "low", cwe: "CWE-250", title: "Container runs as root", fix: "Add a USER instruction with an unprivileged user." },
  // Hygiene
  { id: "HYG001", area: "hygiene", severity: "low", title: "No security policy (SECURITY.md)", fix: "Add SECURITY.md telling reporters how to reach you privately (crowsnest init writes one)." },
  { id: "HYG002", area: "hygiene", severity: "low", title: ".env files not ignored by git", fix: "Add `.env` and `.env.*` (with `!.env.example`) to .gitignore." },
  { id: "HYG003", area: "hygiene", severity: "info", title: "Sensitive paths have no code owner", fix: "Add CODEOWNERS entries for .github/workflows/ and agent instruction files so changes need review." },
  // Remote (GitHub settings, read-only API)
  { id: "GH001", area: "github", severity: "high", title: "Default branch is not protected", fix: "Add a branch ruleset: require pull requests, reviews and status checks; block force pushes." },
  { id: "GH002", area: "github", severity: "medium", title: "Secret scanning or push protection is off", fix: "Settings → Code security: enable secret scanning and push protection." },
  { id: "GH003", area: "github", severity: "medium", title: "Default workflow token can write", fix: "Settings → Actions → Workflow permissions: read repository contents only." },
  { id: "GH004", area: "github", severity: "low", title: "Dependabot security updates are off", fix: "Settings → Code security: enable Dependabot alerts and security updates." },
  // Meta
  { id: "POL001", area: "policy", severity: "medium", title: "Suppression expired or invalid", fix: "Fix the finding, or renew the suppression with a reason, an owner and a new expiry date." },
];

/** @type {Map<string, Rule>} */
export const RULE_MAP = new Map(RULES.map((r) => [r.id, r]));
