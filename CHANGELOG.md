# Changelog

## 0.5.0 — review pass (24 December 2026)

Version unchanged at 0.5.0. This entry records the latest review only.

### Scope

All 13 project files were read in full: `Worker.js`, `test.mjs`, `integration.mjs`, `test-helpers.mjs`, `wrangler-smoke.mjs`, `dashboard-browser.mjs`, `README.md`, `CHANGELOG.md`, `package.json`, `package-lock.json`, `wrangler.toml`, `.gitignore` and `LICENSE`. `package-lock.json` is generated, so it was checked structurally: all 92 entries carry a version, a registry URL and an integrity hash, no package appears at two versions, and the root `wrangler` pin (4.143.0) matches `package.json`.

### Findings

- **Dead and redundant code:** none found. All 117 top-level declarations in `Worker.js` are referenced from production code, all 23 `CONFIG` keys are read, and all 21 `__internals` exports are exercised by a test. Two test-only paths are intentionally kept: the default parameters of `isBetterDegraded` and the lenient mode of `validateDNSResponse`.
- **Bugs and conflicts:** none confirmed. Random and mutated input was fuzzed: 150,000 DNS packets through `parseDNSQuestion`, `validateDNSResponse`, `patchDNSResponseForAge` and `normalizeQueryForKey`; 20,000 strings through `rateLimitKey`; 20,000 through `decodeBase64Url`. None raised an exception other than the intended 400-class client errors.
- **Documentation:** every numeric and behavioural claim in `README.md` was checked against the code and the tests, and none conflicts with them. The Cloudflare Workers limits it quotes (Free and Paid request, CPU, memory and subrequest limits) match Cloudflare's current published documentation.
- **Optimization:** the hot path was re-evaluated. The buffer copy on every cache hit is required, because cached bodies must never be mutated. The L1 re-check after the asynchronous L2 lookup is required for correctness. The remaining per-request work is small, so no change was judged worth the regression risk.

### Changes

- `CHANGELOG.md`: rewritten to contain only this entry.
- `README.md`, `Worker.js`, `test.mjs`, `integration.mjs`, `test-helpers.mjs`, `wrangler-smoke.mjs`, `dashboard-browser.mjs`, `package.json`, `package-lock.json`, `wrangler.toml`, `LICENSE` and `.gitignore`: unchanged.

### Verification

- `node --test test.mjs`: 88/88 passed (Node.js 22.24.0).
- `node integration.mjs`: passed.
- `node --check`: passed for all six JavaScript modules.
- `npm ci` followed by `node wrangler-smoke.mjs`: passed against the real `workerd` runtime of the locked `wrangler@4.143.0`.
- `dashboard-browser.mjs` with Playwright 1.63.0 and Chromium 1243: passed, with the Content-Security-Policy enforced by the browser.
- Not run: `npm audit`.
