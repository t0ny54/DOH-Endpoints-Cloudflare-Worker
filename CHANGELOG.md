# Changelog

## 0.4.54

### Fixed

- **README overstated the RFC 2181 top-bit TTL rule.** It said any answer carrying such a TTL was not cached. The code, and its tests, apply the rule to answer-section records and to the authority section of an answer that carries an SOA record. An additional-section record such as glue is returned with TTL 0, but it does not stop the answer being cached. The README now describes the rule the code implements. Runtime behavior is unchanged.
- **Dashboard heading hierarchy skipped a level.** The page went from `h1` straight to `h3` and `h4`, which assistive technology reports as broken structure. The section titles are now `h2`, and the heading reset rule was updated to match. Visual styling is unchanged.

### Changed

- `Worker.js`: every DNS header offset now uses `DNS_HEADER_BYTES` instead of ten separate literal `12` values. The values are unchanged.
- Version 0.4.54 in `package.json`, both version fields of `package-lock.json`, `Worker.js`, the README and this file.

### Tests

- `test.mjs`: new regression test confirming that a top-bit TTL on an additional-section record does not prevent caching.
- `test.mjs`: the L1 eviction test now restores `MAX_CACHE_ENTRIES` in a `finally` block, so a failing assertion can no longer leak its setting into later tests.
- Unit suite (`node --test test.mjs`): 70 of 70 passing on Node 22.23.5.
- Integration suite (`node integration.mjs`): passing, including the version-consistency check across `package.json`, the lockfile and `/health`.
- Not run in this release: `npm run test:dashboard` (Playwright is not installed and the network is unavailable) and `npm run test:wrangler` (Wrangler is not installed). Run both before deploying.
