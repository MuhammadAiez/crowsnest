# Ethics charter

Security tools see everything in a codebase: credentials, customer data in
fixtures, unreleased work. That access is a responsibility. These are the
commitments Crow's Nest makes, and each one is enforced in code or in tests, not
only in this document.

## 1. Your code never leaves your machine

- The scanner makes **no network calls** unless you pass `--github`, and then
  only `GET` requests to the GitHub API for your own repository's settings.
  A test asserts that every remote call is a `GET`.
- **No telemetry, no analytics, no "phone home"**, not even anonymous usage
  counts. A paid tier will never be a reason to add one.
- **Zero runtime dependencies.** Nothing installed with Crow's Nest can collect
  data on our behalf, and you can read every line it runs in an afternoon.

## 2. We never repeat your secrets

- A detected credential is shown as a 4-character prefix and its length.
  It is never written to reports, SARIF, the audit log or the terminal.
  A test asserts this for every format.
- Fingerprints are one-way hashes. The audit log records counts and
  fingerprints, never file contents.

## 3. Defensive only

- Crow's Nest finds weaknesses in **repositories you own or are authorised to
  assess**. It does not validate whether a found credential is live (that would
  mean using someone else's credential), it does not exploit what it finds, and
  it does not scan other people's repositories in bulk.
- We will not add features whose main use is offense: credential validation
  against third-party APIs, mass scanning of public code to harvest secrets, or
  evasion of other security tools.

## 4. Honest results

- Every finding names the rule, the line, why it matters and how to fix it. No
  scary numbers without evidence.
- We publish what the scanner **cannot** do (see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)).
  A clean scan is evidence, not a guarantee, and we never market it as one.
- Detection rules are open source in every edition. You can audit what is
  flagged and why. Commercial editions sell convenience, scale and support, not
  secret detection logic you are asked to trust blindly.

## 5. Accountable exceptions

- Every suppression needs a reason, a named owner and an expiry date (90 days
  at most by default). Expired suppressions switch the finding back on and
  raise a policy finding of their own. Risk is accepted by a person, for a
  time, in writing, in a file that is code-reviewed.

## 6. Responsible disclosure

- We follow coordinated disclosure for vulnerabilities **in** Crow's Nest (see
  [SECURITY.md](SECURITY.md)) and we credit reporters.
- If Crow's Nest finds a credential belonging to a third party in your code,
  the right action is to rotate or report it. Never use it.

## 7. Fair commercial terms

- The core scanner is MIT-licensed and stays that way. No feature that is free
  today will be moved behind a paywall.
- No dark patterns: no forced accounts to run a local scan, no "trial" that
  expires a CLI, and prices are published.

If Crow's Nest ever breaks one of these commitments, that is a security bug:
report it as one.
