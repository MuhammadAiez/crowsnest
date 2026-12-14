# Rules

Every rule, its default severity under the `hardened` profile, and how to fix what it finds. `crowsnest rules` shows severities under your own policy.

| ID | Severity | Area | Title |
| --- | --- | --- | --- |
| [SEC001](#sec001) | critical | secrets | Private key committed |
| [SEC002](#sec002) | critical | secrets | Provider credential committed |
| [SEC003](#sec003) | high | secrets | High-entropy secret assigned in code or config |
| [SEC004](#sec004) | high | secrets | Environment file committed |
| [SEC005](#sec005) | high | secrets | Secret present in git history |
| [GHA001](#gha001) | critical | ci | pull_request_target runs untrusted PR code |
| [GHA002](#gha002) | high | ci | Script injection from attacker-controlled context |
| [GHA003](#gha003) | medium | ci | Third-party action not pinned to a commit SHA |
| [GHA004](#gha004) | medium | ci | Workflow token permissions not restricted |
| [GHA005](#gha005) | low | ci | Reusable workflow inherits all secrets |
| [GHA006](#gha006) | high | ci | Self-hosted runner reachable from pull requests |
| [AGT001](#agt001) | high | agents | Hidden Unicode in an AI agent instruction file |
| [AGT002](#agt002) | medium | agents | Instruction-override text in an AI agent file |
| [AGT003](#agt003) | medium | agents | MCP server launched from an unpinned package |
| [SRC001](#src001) | high | source | Bidirectional control character in source (Trojan Source) |
| [DEP001](#dep001) | medium | deps | No lockfile for declared dependencies |
| [DEP002](#dep002) | medium | deps | Dependency fetched from a URL or git ref |
| [DEP003](#dep003) | medium | deps | Unbounded dependency version |
| [DEP004](#dep004) | high | deps | Lockfile resolves a package over plain HTTP |
| [DEP005](#dep005) | info | deps | Package runs an install lifecycle script |
| [SUP001](#sup001) | medium | supply-chain | Remote script piped straight into a shell |
| [CTR001](#ctr001) | low | containers | Container base image not pinned |
| [CTR002](#ctr002) | low | containers | Container runs as root |
| [HYG001](#hyg001) | low | hygiene | No security policy (SECURITY.md) |
| [HYG002](#hyg002) | low | hygiene | .env files not ignored by git |
| [HYG003](#hyg003) | info | hygiene | Sensitive paths have no code owner |
| [GH001](#gh001) | high | github | Default branch is not protected |
| [GH002](#gh002) | medium | github | Secret scanning or push protection is off |
| [GH003](#gh003) | medium | github | Default workflow token can write |
| [GH004](#gh004) | low | github | Dependabot security updates are off |
| [POL001](#pol001) | medium | policy | Suppression expired or invalid |

## SEC001

**Private key committed** · critical · CWE-321

**Fix:** Remove the key, rotate it at the issuer, and purge it from history (git filter-repo).

## SEC002

**Provider credential committed** · critical · CWE-798

**Fix:** Revoke the credential at the provider now, then remove it and load it from a secret store.

## SEC003

**High-entropy secret assigned in code or config** · high · CWE-798

**Fix:** Move the value to a secret store or environment variable; rotate it if it was real.

## SEC004

**Environment file committed** · high · CWE-538

**Fix:** Delete the file from the repo, add it to .gitignore, commit a .env.example with placeholders.

## SEC005

**Secret present in git history** · high · CWE-798

**Fix:** Rotate the credential. Removing it from HEAD does not remove it from clones; rewrite history if the repo is private and rotate regardless.

## GHA001

**pull_request_target runs untrusted PR code** · critical · CWE-829

**Fix:** Use pull_request, or never check out the PR head in a pull_request_target job that has secrets or a write token.

## GHA002

**Script injection from attacker-controlled context** · high · CWE-78

**Fix:** Pass the value through env: (FOO: ${{ github.event.issue.title }}) and use "$FOO" in the script.

## GHA003

**Third-party action not pinned to a commit SHA** · medium · CWE-829

**Fix:** Pin to the full 40-character commit SHA and keep the tag in a comment: uses: owner/repo@<sha> # v4.2.2

## GHA004

**Workflow token permissions not restricted** · medium · CWE-250

**Fix:** Add a top-level `permissions: contents: read` and grant more only per job.

## GHA005

**Reusable workflow inherits all secrets** · low · CWE-250

**Fix:** Pass only the secrets the called workflow needs instead of `secrets: inherit`.

## GHA006

**Self-hosted runner reachable from pull requests** · high · CWE-829

**Fix:** Use GitHub-hosted runners for untrusted PRs, or require approval for outside contributors.

## AGT001

**Hidden Unicode in an AI agent instruction file** · high · CWE-1007

**Fix:** Remove invisible tag, zero-width and bidi characters; review the file in a hex view.

## AGT002

**Instruction-override text in an AI agent file** · medium · CWE-1427

**Fix:** Review who added it. Agent instruction files must be reviewed like code (add them to CODEOWNERS).

## AGT003

**MCP server launched from an unpinned package** · medium · CWE-1104

**Fix:** Pin the package version (npx -y pkg@1.2.3) or vendor the server.

## SRC001

**Bidirectional control character in source (Trojan Source)** · high · CWE-1007

**Fix:** Remove the bidi override; code must read the same to humans and compilers.

## DEP001

**No lockfile for declared dependencies** · medium · CWE-1104

**Fix:** Commit the lockfile so installs are reproducible and reviewable.

## DEP002

**Dependency fetched from a URL or git ref** · medium · CWE-829

**Fix:** Depend on a published, versioned package, or pin the git dependency to a full commit SHA.

## DEP003

**Unbounded dependency version** · medium · CWE-1104

**Fix:** Replace *, latest or empty ranges with a bounded range and rely on the lockfile.

## DEP004

**Lockfile resolves a package over plain HTTP** · high · CWE-319

**Fix:** Use an https registry and regenerate the lockfile.

## DEP005

**Package runs an install lifecycle script** · info

**Fix:** Make sure the script is necessary; consumers run it with their own privileges.

## SUP001

**Remote script piped straight into a shell** · medium · CWE-494

**Fix:** Download, verify a checksum or signature, then execute.

## CTR001

**Container base image not pinned** · low · CWE-1104

**Fix:** Pin by digest: FROM node:22@sha256:...

## CTR002

**Container runs as root** · low · CWE-250

**Fix:** Add a USER instruction with an unprivileged user.

## HYG001

**No security policy (SECURITY.md)** · low

**Fix:** Add SECURITY.md telling reporters how to reach you privately (crowsnest init writes one).

## HYG002

**.env files not ignored by git** · low

**Fix:** Add `.env` and `.env.*` (with `!.env.example`) to .gitignore.

## HYG003

**Sensitive paths have no code owner** · info

**Fix:** Add CODEOWNERS entries for .github/workflows/ and agent instruction files so changes need review.

## GH001

**Default branch is not protected** · high

**Fix:** Add a branch ruleset: require pull requests, reviews and status checks; block force pushes.

## GH002

**Secret scanning or push protection is off** · medium

**Fix:** Settings → Code security: enable secret scanning and push protection.

## GH003

**Default workflow token can write** · medium

**Fix:** Settings → Actions → Workflow permissions: read repository contents only.

## GH004

**Dependabot security updates are off** · low

**Fix:** Settings → Code security: enable Dependabot alerts and security updates.

## POL001

**Suppression expired or invalid** · medium

**Fix:** Fix the finding, or renew the suppression with a reason, an owner and a new expiry date.
