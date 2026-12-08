# Changelog

## 0.4.59

Review release. One factual error in the setup dashboard was corrected, and the version was bumped to match.

### Fixed

- **Dashboard setup copy (English, Persian and Chinese).** The "Why browser-level DoH" section said that Windows and Apple systems natively expect DoT. That is not accurate. Windows 11 supports DNS over HTTPS natively through a DoH template, and Apple devices can use DoH through configuration profiles. Only Android's Private DNS setting expects a DoT hostname. The copy now says this, and the mobile copy was narrowed to match. The heading "Why ONLY Browser-level DoH?" was reworded to "Why Browser-level DoH First?", since DoH is not limited to browsers.

### Changed

- Version `0.4.58` to `0.4.59` in `package.json`, both version fields in `package-lock.json`, the `VERSION` constant in `Worker.js`, and the README.
- This CHANGELOG now holds only the latest entry. The earlier review logs were removed.

### Review results

- **Files read:** every project file was read in full: `Worker.js`, `test.mjs`, `integration.mjs`, `test-helpers.mjs`, `wrangler-smoke.mjs`, `dashboard-browser.mjs`, `README.md`, `CHANGELOG.md`, `package.json`, `wrangler.toml`, `.gitignore` and `LICENSE`. `package-lock.json` was checked for its version fields and the pinned Wrangler version.
- **Bugs:** no functional bugs were found in the Worker's DNS, cache, rate-limit, upstream or routing logic. The integration suite exercises these paths directly.
- **Fuzzing:** 300,000 random and mutated DNS packets (bit flips, truncation, random bytes) were run through the parser, validator, response patcher and key normalizer. No exceptions were thrown.
- **Dead code:** none. Every top-level declaration in `Worker.js` is referenced. Every `CONFIG` key is read. Every CSS class in the dashboard styles is used by its markup or script.
- **Conflicts:** apart from the dashboard copy above, `README.md`, `package.json`, `package-lock.json`, `wrangler.toml` and the code agree on limits, TTL rules, headers, scoring and rate-limit settings.
- **Optimization:** none applied. The hot-path helpers were already measured in earlier passes, and nothing in this pass showed a cost worth changing the code for.

### Verification run

- Environment: Node v22.23.5, dependencies installed with `npm ci` from the lockfile.
- `npm test` (unit suite, 70 of 70 passing, plus the integration suite): pass.
- `npm run test:wrangler` (real `wrangler dev` runtime): pass.

### Not verified

- `npm run test:dashboard`. Playwright's Chromium download is blocked in the review environment, so the browser test did not run. The copy change is covered by the integration suite, which checks the CSP hashes, the three-language key parity and the rendered English markup.
- Live Cloudflare deployment, which needs an account. The rate-limit binding was exercised only in the local `workerd` simulation.
- The Cache API on a custom domain. The integration suite uses a stub, and `wrangler dev` does not provide a production Cache API.
- The OS-level claims in the corrected dashboard copy were checked against Microsoft's and vendors' published documentation, not tested on physical devices.
