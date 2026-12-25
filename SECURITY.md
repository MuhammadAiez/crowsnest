# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub's
private vulnerability reporting:

**https://github.com/MuhammadAiez/crowsnest/security/advisories/new**

(or **Security → Report a vulnerability** on the repository page). Only the
maintainer can see the report. If that form is unavailable, open an issue
that says only "security contact requested", with no details, and we will
reach out privately.

Include what you found, how to reproduce it and the impact you expect. We will:

- acknowledge your report within **3 business days**,
- give you an assessment within **10 business days**,
- fix confirmed issues within **90 days** (critical issues much sooner) and
  agree a disclosure date with you,
- credit you in the release notes unless you ask us not to.

We will not pursue legal action against good-faith research that respects user
privacy, avoids data destruction and stays within the scope below.

## Scope

In scope: this repository's code: the scanner, rules, policy engine, audit
log, GitHub Action and CLI. Of special interest:

- a way to make Crow's Nest **print, log or transmit** a secret it found,
- a crafted repository that makes the scanner **execute code**, follow a
  symlink outside the scanned tree, or hang (ReDoS),
- a way to **forge or silently edit** an audit log that `verify-log` accepts,
- a policy file that **weakens** checks without producing a finding,
- a **false negative** class: a common, real credential or attack pattern we
  miss entirely (please report these, they are valuable).

Out of scope: findings in your own repositories (that is the product working),
and denial of service through repositories larger than the documented limits.

## Disclosure process

1. You report privately; we confirm receipt within 3 business days.
2. We reproduce, assess severity (CVSS) and agree a fix timeline with you.
3. We prepare the fix in a private security advisory and request a CVE where
   warranted.
4. We release the fix, publish the advisory with credit to you, and note it in
   the [CHANGELOG](CHANGELOG.md).
5. Default embargo: 90 days from the report, shorter if the issue is being
   exploited, longer only by mutual agreement.

## Verifying a release

Every npm release is built and published by GitHub Actions with
[npm provenance](https://docs.npmjs.com/generating-provenance-statements).
Verify what you installed:

```bash
npm audit signatures
```

Each GitHub release also carries the same tarball, its SHA-256 checksum and a
Sigstore-signed build-provenance bundle (`*.sigstore.json`), and the same signed
SLSA provenance as an in-toto DSSE envelope (`*.intoto.jsonl`). To verify a
download came from this repository's release workflow:

```bash
gh attestation verify muhammadaiez-crowsnest-<version>.tgz --repo MuhammadAiez/crowsnest
sha256sum -c muhammadaiez-crowsnest-<version>.tgz.sha256
```

The repository's security practices are graded weekly by
[OpenSSF Scorecard](https://securityscorecards.dev/viewer/?uri=github.com/MuhammadAiez/crowsnest).

## Supported versions

Only the latest minor release receives security fixes.

## How we harden Crow's Nest itself

- Zero runtime dependencies; CI actions pinned to commit SHAs.
- The repository is scanned by Crow's Nest under the **strict** profile on
  every push, including its git history.
- Symlinks are never followed; files over 1 MiB and binaries are skipped;
  regular expressions are linear and run on bounded line lengths.
- Remote checks are read-only (`GET`) and opt-in.
