# Threat model

What Crow's Nest defends against, what it does not, and the trust it asks for.

## Assets

1. **Credentials** in the repository or its history (cloud keys, tokens, private keys).
2. **The CI pipeline**: the job token, repository secrets, self-hosted runners.
3. **AI coding agents** working in the repository, and what they can reach.
4. **The dependency graph**: what code is pulled in at install and build time.
5. **The audit trail**: evidence of what was found, accepted and when.

## Adversaries and what we detect

| Adversary | Technique | Rule(s) |
| --- | --- | --- |
| Careless insider | Commits a key, `.env`, or private key | SEC001–SEC004 |
| Anyone with a clone | Mines history for keys deleted from HEAD | SEC005 (`--history`) |
| Outside contributor | Opens a PR that runs under `pull_request_target` with secrets | GHA001 |
| Outside contributor | Puts `$(curl ...)` in an issue title expanded into `run:` | GHA002 |
| Compromised action maintainer | Moves a tag to malicious code | GHA003 |
| Any compromised step | Uses a write-capable job token | GHA004, GH003 |
| Fork PR | Persists on a self-hosted runner | GHA006 |
| Prompt injector | Hides instructions in `AGENTS.md`/`CLAUDE.md` with invisible Unicode or HTML comments | AGT001, AGT002 |
| Malicious package publisher | Ships a new version of an unpinned MCP server or dependency | AGT003, DEP001–DEP003 |
| Network attacker | Swaps a package fetched over HTTP | DEP004 |
| Underhanded contributor | Trojan Source bidi characters | SRC001 |
| Script host compromise | `curl \| sh` installers | SUP001 |
| Direct push | Bypasses review on the default branch | GH001 |

## Out of scope (stated so nobody is misled)

- **Live secret validation.** We do not test whether a key works; that would
  mean using a credential that is not ours. Treat every hit as live.
- **Vulnerable dependency versions (CVEs).** Use Dependabot, `npm audit`,
  OSV-Scanner. Crow's Nest checks *how* you depend, not *which* versions are
  vulnerable.
- **Application logic bugs** (SQL injection, XSS). Use a SAST tool.
- **Obfuscated or encrypted secrets.** A base64-encoded key in a binary blob
  will be missed.
- **A malicious maintainer with admin rights** can disable the workflow. Branch
  rulesets with required status checks (GH001) are the mitigation.

## Trust boundaries of Crow's Nest itself

- **Input is hostile.** The scanned repository may be crafted to attack the
  scanner. We never execute repository content, never follow symlinks, cap
  file size (1 MiB) and line length for regex work, and parse JSON with the
  platform parser only.
- **Output is sensitive.** Reports never contain secret values. SARIF uploaded
  to GitHub is visible to anyone with security-alert access.
- **Audit log.** A plain SHA-256 chain detects editing, deleting or reordering
  entries. It does **not** stop someone who can rewrite the whole file from
  rebuilding a valid chain. Set `CROWSNEST_AUDIT_KEY` (a CI secret, never
  committed) to HMAC-sign entries; then rewriting requires the key. Ship the
  log to CI artifacts or your SIEM for retention.
- **Policy file.** It can weaken checks, so it must be code-reviewed (it is in
  our CODEOWNERS template), unknown keys are rejected, and every suppression
  is time-boxed and owned.
