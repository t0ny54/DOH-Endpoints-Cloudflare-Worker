# Changelog

## 0.4.57

### Changed

- `test-helpers.mjs` (new): the DNS packet builders (`buildQuery`, `encodeName`) and cache-key helpers (`localKey`, `edgeKey`) were defined twice, in `test.mjs` and `integration.mjs`. They now live in one file that both suites import. The packets they build are byte-identical to the old definitions, and both suites pass unchanged.
- `README.md`: the Testing section describes `test-helpers.mjs`.
- Version 0.4.57 in `package.json`, both version fields of `package-lock.json`, `Worker.js`, the README and this file.

### Audit

- All 13 project files were read in full: `Worker.js`, `test.mjs`, `integration.mjs`, `dashboard-browser.mjs`, `wrangler-smoke.mjs`, `test-helpers.mjs`, `README.md`, `CHANGELOG.md`, `package.json`, `package-lock.json`, `wrangler.toml`, `.gitignore`, `LICENSE`.
- Dead code: every top-level function, constant and `CONFIG` key in `Worker.js` is referenced, and every `__internals` export is used by a test. The lenient mode of `validateDNSResponse()` is reached only by tests and is kept deliberately. The duplicate test helpers were the only redundancy found, and they are removed in this release.
- Bugs: no functional defect was found. The three wire parsers (`parseDNSQuestion`, `validateDNSResponse`, `patchDNSResponseForAge`) were fuzzed with 300,000 randomly mutated and truncated packets and threw no exception.
- Conflicts: the README, this changelog and the code agree on the cache TTL rules, the upstream scoring, the rate-limit headers, the request-size limits and the dashboard CSP. No conflict was found.
- Optimization: no runtime change. The request path already avoids redundant work (coalescing is race-free because the in-flight check and registration run in one synchronous step), and no measured hot spot was identified that would justify a change.

### Tests

- Unit suite (`node --test test.mjs`): 70 of 70 passing on Node 22.23.5.
- Integration suite (`node integration.mjs`): passing, including the version check across `package.json`, the lockfile and `/health`.
- Not run in this release: `npm run test:wrangler` and `npm run test:dashboard`. The build environment has no network access, so Wrangler and Playwright could not be installed. Run both before deploying.
