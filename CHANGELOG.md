# Changelog

## 0.4.52

### Fixed

- **A stalled Cache API lookup could hold a request indefinitely.** The L2 read (`caches.default.match()` and the body read) had no time limit. A lookup that threw already fell through to upstream resolution, but one that never settled blocked the cold request until the platform stopped it, contrary to the documented fall-through behavior. Each L2 read is now bounded by `CONFIG.EDGE_CACHE_LOOKUP_TIMEOUT_MS` (250 ms). A lookup that exceeds it is abandoned and the query resolves upstream. A regression test covers it in `integration.mjs`.

### Changed

- `README.md`: documents that the L1 byte budget counts response bytes only. Each L1 entry's key (at most 4 KiB) sits outside the 8 MiB count, so the worst case adds about 2 MiB.

### Review (latest pass, no code changes)

- Read every project file in full: `Worker.js`, `test.mjs`, `integration.mjs`, `dashboard-browser.mjs`, `wrangler-smoke.mjs`, `README.md`, `CHANGELOG.md`, `package.json`, `wrangler.toml`, `.gitignore`, `LICENSE`. `package-lock.json` was checked entry by entry (91 packages: every `resolved` URL is on registry.npmjs.org, every entry has an `integrity` hash, and every required dependency resolves) rather than read as text.
- Dead code: a scripted scan of all 101 top-level declarations in `Worker.js` and all 24 `CONFIG` keys found nothing unused. Every `__internals` export is used by a test.
- Bugs: none reproduced. Beyond the existing suites, a 200,000-case mutation fuzz of `parseDNSQuestion`, `validateDNSResponse` and `patchDNSResponseForAge` produced no exceptions and no length-changing output. A compressed QNAME in a client query is rejected with `400` (the compression context refuses any pointer at or after offset 12), so it cannot reach the cache keys or the upstreams.
- Conflicts: none. The README's TTL, limit, timeout, scoring and header claims match the code and the tests. The version is `0.4.52` in `package.json`, `package-lock.json` (both fields), `Worker.js`, the README and this file.
- Optimization: none applied. The hot paths are already single-pass (one normalization per request, one validation pass per cold response, and record-boundary-only aging on cache hits), and the remaining costs are far below network latency and the Workers CPU budget. Changing working code would add risk without a measurable gain.
- Documentation: `README.md` was checked claim by claim and needed no change.

### Verified

- Unit suite (`node --test test.mjs`): 66 of 66 passing on Node 22.23.5, rerun in this pass.
- Integration suite (`node integration.mjs`): passing, rerun in this pass.
- Not run in this pass: `npm run test:dashboard` (needs Playwright and Chromium) and `npm run test:wrangler` (needs the local Wrangler install). The network is disabled here, so `npm install` was not possible.
- Version 0.4.52 is unchanged, because no code changed.
