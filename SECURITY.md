# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub:
**Security → Report a vulnerability** on this repository.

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

## Supported versions

Only the latest minor release receives security fixes.

## How we harden Crow's Nest itself

- Zero runtime dependencies; CI actions pinned to commit SHAs.
- The repository is scanned by Crow's Nest under the **strict** profile on
  every push, including its git history.
- Symlinks are never followed; files over 1 MiB and binaries are skipped;
  regular expressions are linear and run on bounded line lengths.
- Remote checks are read-only (`GET`) and opt-in.
