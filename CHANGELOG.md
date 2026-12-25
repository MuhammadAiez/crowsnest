# Changelog

## 0.1.3 (2026-12-25)

- **SLSA provenance file:** releases also carry `<file>.tgz.intoto.jsonl`, the same Sigstore-signed SLSA v1 provenance as a DSSE envelope in the in-toto form that SLSA verifiers and OpenSSF Scorecard recognise.

## 0.1.2 (2026-12-16)

- **Signed releases:** every GitHub release now carries the npm tarball, its SHA-256 checksum and a Sigstore-signed SLSA build-provenance bundle (`.sigstore.json`). The tarball attached to the release is byte-for-byte the one published to npm. Verify with `gh attestation verify <file>.tgz --repo MuhammadAiez/crowsnest`.

## 0.1.1 (2026-12-16)

- **Pre-commit hook:** `crowsnest hook install` blocks commits that add secrets or risky changes. It scans the staged content from the index, never overwrites a hook it did not write, and runs a pinned version.
- **`--staged`:** scan only what will be committed.
- **Markdown output:** `--format markdown`, and `--summary <file>` to append a summary (the GitHub Action now writes one to the job page).
- **Trust:** releases carry npm provenance; OpenSSF Scorecard runs weekly; contribution guide, code of conduct, and issue templates for false positives and missed risks.

## 0.1.0 (2026-12-14)

First release.

- 31 rules across secrets (tree and git history), GitHub Actions, AI agent files and MCP configs, Trojan Source, dependencies, containers, repository hygiene and GitHub settings.
- Policy engine: `baseline` / `hardened` / `strict` profiles, per-rule severities, owned and expiring suppressions, baselines. Invalid policy fails closed.
- Hash-chained audit log with optional HMAC signing; `verify-log`.
- `watch` mode for live findings while you work.
- Text, JSON and SARIF 2.1.0 output; composite GitHub Action; `init` scaffolding.
- Zero runtime dependencies; Node.js 20.11+.
