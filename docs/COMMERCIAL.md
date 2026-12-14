# Commercial plan

How Crow's Nest is positioned and sold. This file is internal strategy kept in the
open on purpose: buyers of security tools reward vendors who explain themselves.

## The problem buyers have now

1. **AI agents now write code.** Agents read `AGENTS.md`, `CLAUDE.md`,
   `.cursorrules` and MCP configs and act on them with a developer's access.
   These files are a new attack surface: invisible Unicode, hidden HTML
   comments and unpinned MCP servers. Classic secret scanners ignore them.
2. **CI is the softest target.** `pull_request_target` misuse, script
   injection and moved action tags behind the tj-actions, Ultralytics and
   similar incidents keep recurring. Teams want a gate, not a blog post.
3. **Audits ask for evidence.** SOC 2, ISO 27001 and the EU Cyber Resilience Act
   ask "how do you know?". Teams need policy-as-code, owned exceptions and a
   tamper-evident record, not a dashboard screenshot.

## Positioning

> **Crow's Nest is the repository guard for teams that build with AI agents.**
> One zero-dependency scanner covers leaked secrets, poisoned CI, agent prompt
> injection and supply-chain drift. It enforces an owned, expiring policy and
> keeps a signed audit trail. Your code never leaves your machine.

| | Crow's Nest | Secret scanners (gitleaks, TruffleHog) | Platform features (GitHub Advanced Security) | Workflow linters (zizmor, actionlint) |
| --- | --- | --- | --- | --- |
| Secrets in tree + history | ✓ | ✓ | ✓ | |
| GitHub Actions attack patterns | ✓ | | ✓ (CodeQL) | ✓ |
| AI agent files and MCP configs | ✓ | | | |
| Policy profiles, owned expiring exceptions | ✓ | allowlists | | |
| Tamper-evident (HMAC) audit log | ✓ | | | |
| Runs fully offline, zero deps | ✓ | ✓ | | ✓ |
| Price | free core | free / enterprise | per committer, high | free |

We complement CVE scanners (Dependabot, OSV) rather than compete with them.

## Editions (open core)

| | **Community** (MIT) | **Team** | **Enterprise** |
| --- | --- | --- | --- |
| All detection rules, CLI, watch mode, GitHub Action, SARIF | ✓ | ✓ | ✓ |
| Policy profiles, suppressions, baselines, audit log | ✓ | ✓ | ✓ |
| Org-wide policy packs (one policy, many repos) | | ✓ | ✓ |
| Fleet dashboard: every repo's posture, trend, overdue suppressions | | ✓ | ✓ |
| Slack/Teams/webhook alerts on new critical findings | | ✓ | ✓ |
| Compliance evidence export (SOC 2 / ISO 27001 control mapping) | | | ✓ |
| Audit log shipping to SIEM (Splunk, Datadog, Elastic) | | | ✓ |
| Self-hosted, air-gapped deployment; SSO/SCIM | | | ✓ |
| Support | community | business hours | 24×7, named engineer |
| Indicative price | free | $15 / active committer / month | from $18k / year |

Rule: **detection never moves to a paid tier** (see [ETHICS.md](../ETHICS.md)).
Paid tiers sell aggregation, workflow, compliance and support.

## Go to market

1. **Developer adoption.** Free CLI and GitHub Action, `npx @muhammadaiez/crowsnest`,
   GitHub Marketplace listing and SARIF in the Security tab. Publish "we scanned the
   top 1,000 agent-enabled repos" research *in aggregate, after disclosure*,
   never naming projects that have not fixed.
2. **Content that earns trust.** Monthly write-ups of real attack patterns, with
   the rule that catches them.
3. **Land with platform/security teams.** A 30-day Team pilot on an org: run
   `--github` across repos, deliver a posture report.
4. **Expand with compliance.** Evidence export turns the tool into audit
   savings: the budget line that pays for Enterprise.

## Roadmap

- v0.2: GitLab CI and Bitbucket Pipelines rules; pre-commit hook; `--changed-only` for PRs.
- v0.3: policy packs fetched from an org repository with signature verification.
- v0.4: Team fleet service (separate repository, separate licence).
- Continuous: new agent-file formats as tools appear; rule precision measured
  against a public corpus with published false-positive rates.

## Metrics we commit to publish

Detection rate and false-positive rate per rule on a public benchmark corpus,
updated each release. If a number gets worse, the release notes say so.
