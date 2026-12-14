# Changelog

## 0.1.0 (2026-12-14)

First release.

- 31 rules across secrets (tree and git history), GitHub Actions, AI agent files and MCP configs, Trojan Source, dependencies, containers, repository hygiene and GitHub settings.
- Policy engine: `baseline` / `hardened` / `strict` profiles, per-rule severities, owned and expiring suppressions, baselines. Invalid policy fails closed.
- Hash-chained audit log with optional HMAC signing; `verify-log`.
- `watch` mode for live findings while you work.
- Text, JSON and SARIF 2.1.0 output; composite GitHub Action; `init` scaffolding.
- Zero runtime dependencies; Node.js 20.11+.
