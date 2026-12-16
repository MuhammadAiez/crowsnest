# Contributing

Crow's Nest earns trust by being small, readable and precise. Contributions
that keep it that way are very welcome.

## Ground rules

- **Zero runtime dependencies.** Node's standard library only.
- **Every rule needs two tests:** one that fires on the risk, and one near-miss
  that must stay quiet. False positives cost users' trust faster than misses.
- **No real secrets, ever,** not in tests, issues or commits. Build
  credential-shaped test values at runtime (`"gh" + "p_" + ...`), as
  `test/fixture.js` does, so the source never contains one.
- **Regexes must be bounded.** Repositories are hostile input; see the ReDoS
  test in `test/rules.test.js`.
- **The repo must pass its own strict policy:** `node bin/crowsnest.js scan --history`.
- Read [ETHICS.md](ETHICS.md). Features whose main use is offense are declined.

## Adding a rule

1. Add it to `src/rules/catalog.js` (ID, severity, CWE, one-sentence fix).
2. Implement it in the matching `src/rules/*.js` file.
3. Add tests, then regenerate `docs/RULES.md`.
4. Explain in the PR what real-world attack or incident it covers.

## Development

```bash
npm test
node bin/crowsnest.js scan --history
npm run demo
```

By contributing you agree your work is released under the MIT licence and you
will follow the [Code of Conduct](CODE_OF_CONDUCT.md).
