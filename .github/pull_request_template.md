## What and why

## Checklist

- [ ] `npm test` passes
- [ ] `node bin/crowsnest.js scan --history` is clean (strict profile)
- [ ] New or changed rules have a test for a true positive **and** a near-miss that must not fire
- [ ] No real credentials anywhere (build test values at runtime, see `test/fixture.js`)
- [ ] No new runtime dependencies
