# Policy reference

Crow's Nest is configured by one reviewed file, `.crowsnest.json`, at the root of
the repository. `crowsnest init` writes a starter. The design rule: **a policy
can make Crow's Nest quieter only in ways that are visible, owned and temporary.**

```json
{
  "version": 1,
  "profile": "hardened",
  "failOn": "high",
  "rules": { "CTR001": "low", "HYG003": "off" },
  "ignorePaths": ["fixtures/**", "**/*.min.js"],
  "suppressions": [
    {
      "fingerprint": "6015216d9ff143bffdee5cb3",
      "reason": "Vendor installer; checksum verified in the next step",
      "owner": "@platform-team",
      "expires": "2027-02-01"
    }
  ],
  "maxSuppressionDays": 90,
  "maxFileBytes": 1048576,
  "actions": { "allowUnpinnedOwners": [] }
}
```

| Key | Meaning |
| --- | --- |
| `profile` | `baseline`, `hardened` (default) or `strict`. Sets default severities and the fail threshold. |
| `failOn` | Override the profile threshold: `critical`, `high`, `medium`, `low`, `info` or `never`. |
| `rules` | Per-rule severity, or `"off"`. Unknown rule IDs are an error. |
| `ignorePaths` | Globs never scanned. `.git/`, `node_modules/` and gitignored files are always skipped. |
| `suppressions` | Accepted risks: see below. |
| `maxSuppressionDays` | Longest allowed suppression (default 90). |
| `maxFileBytes` | Larger files are skipped (default 1 MiB). |
| `actions.allowUnpinnedOwners` | Action owners exempt from SHA pinning (e.g. `["actions"]`). Empty by default. |

Unknown keys, unknown rules and invalid severities **fail the scan** (exit 2).
A typo in a security policy must never weaken it silently.

## Profiles

| Profile | Fails on | Use it for |
| --- | --- | --- |
| `baseline` | critical | Adopting Crow's Nest on a large existing codebase. Pair it with a baseline file. |
| `hardened` | high | The default. Any repository that ships to users. |
| `strict` | medium | Regulated, high-value or security-tooling repositories. Escalates pinning, permissions, lockfiles and agent-file rules. |

`crowsnest profiles` lists them; `crowsnest rules` shows each rule's effective severity under your policy.

## Suppressions

A suppression matches a single finding by `fingerprint`, or a whole rule
(`rule`), optionally limited to `path` (a glob). Every suppression **must** have:

- `reason`: at least 8 characters of why the risk is acceptable;
- `owner`: the person or team who answers for it;
- `expires`: a date no more than `maxSuppressionDays` ahead.

An invalid or expired suppression is **ignored** (the finding comes back) and
raises `POL001`. Add one from the CLI:

```bash
crowsnest suppress 6015216d9ff143bffdee5cb3 --reason "Vendor installer, checksum verified" --owner @platform --days 30
```

Fingerprints do not depend on line numbers, so a suppression survives edits
elsewhere in the file.

## Baselines

For an existing codebase, `crowsnest baseline` records today's findings in
`.crowsnest-baseline.json`. Later scans list those findings separately and
fail only on **new** ones. Commit the baseline and shrink it over time; it is
a debt register, not an allowlist. Use `--no-baseline` to see everything.

## Recommended organisation policy

1. Run `crowsnest init` in every repository; keep `.crowsnest.json` in CODEOWNERS.
2. Use `hardened` everywhere, `strict` for anything holding production credentials.
3. Require the Crow's Nest check in branch rulesets so it cannot be skipped.
4. Run `--history` on a schedule and `--github` with an admin-scoped token weekly.
5. Set `CROWSNEST_AUDIT_KEY` as an organisation secret and archive audit logs.
6. Review suppressions monthly; nothing lives longer than 90 days without a new decision.
