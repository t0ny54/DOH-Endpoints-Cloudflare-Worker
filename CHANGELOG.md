# Changelog

## 0.4.97 — review pass (24 December 2026; version unchanged)

No code, package, lockfile, or version changes. `Worker.js`, `package.json`, `package-lock.json`, and the README version line remain at `0.4.97`.

### Review

- **Scope:** all 13 project files read and checked: `Worker.js` (complete), `test.mjs`, `integration.mjs`, `test-helpers.mjs`, `wrangler-smoke.mjs`, `dashboard-browser.mjs`, `README.md`, `CHANGELOG.md`, `package.json`, `wrangler.toml`, `.gitignore`, `LICENSE`, and `package-lock.json`. The lockfile was verified by script rather than line by line: 92 entries, every dependency resolves, every package has an integrity hash, and every source is the npm registry.
- **Dead and redundant code:** a static scan found no unused top-level functions, constants, or `CONFIG` keys. Every inline dashboard CSS class is used by the markup or the script. Test-only exports (`clearLocalCache`, lenient `validateDNSResponse`, default arguments on `isBetterDegraded`) are documented test seams, so they were kept.
- **Conflicts:** every numeric and behavioural claim in the README was checked against the code: cache sizes and TTLs, timeouts, scoring deltas, rate-limit values, body and message limits, header behaviour, `405`/`415`/`413` ordering, and the wrangler smoke-test limits. All match, so the README is unchanged.
- **Bugs:** no confirmed defects. A fuzz run of 300,000 mutated DNS packets through the response validator, the query parser, TTL aging, and cache-key derivation produced no exceptions and no inconsistent results. IPv6 rate-limit grouping was probed with 20 unusual spellings and behaved as documented. Client-supplied addresses from `CF-Connecting-IP` are canonical, so the non-canonical forms it returns unchanged are not reachable.
- **Optimization:** the hot path already avoids redundant work (single-pass response validation and TTL computation, copy-free key derivation, cached UI HTML and CSP hashes, bounded LRU maps). No change was judged to be a worthwhile gain against the risk of regression, so none was made.

### Verification

- `npm test`: 88/88 unit tests passed; integration suite passed.
- Fuzzing: 300,000 iterations, 0 exceptions, 0 inconsistent results (run outside the repository).
- Not run: `npm run test:wrangler` (the project-local Wrangler CLI is not installed and the package registry is unreachable from this environment) and `npm run test:dashboard` (Playwright is not installed).
- Wrangler `[[ratelimits]]` syntax in `wrangler.toml` was not validated against Wrangler 4.143.0 for the same reason.
- Dependency vulnerability status remains unverified because the npm registry was unreachable.
