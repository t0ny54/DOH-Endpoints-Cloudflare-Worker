# Changelog

## Unreleased: full review of 0.4.97 (no functional change)

No version bump. `VERSION`, `package.json`, `package-lock.json` and the README version line stay at 0.4.97, because this entry changes no runtime code.

### Changed
- **CHANGELOG.md** now holds only this entry. The stale `Worker.js` line count (1,884) is corrected to the actual 1,891 lines.

### Review
- **Read in full:** `Worker.js` (1,891 lines), `test.mjs` (1,443), `integration.mjs` (705), `dashboard-browser.mjs` (156), `wrangler-smoke.mjs` (168), `test-helpers.mjs` (30), `README.md` (190), `CHANGELOG.md`, `package.json`, `wrangler.toml`, `.gitignore` and `LICENSE`.
- **`package-lock.json` (1,548 lines):** checked by script, not read line by line. It has 92 entries including the root, each with a registry URL and an integrity hash. Its top-level and root version fields match `package.json` (0.4.97), and its `wrangler` pin matches the dev dependency (4.143.0).
- **Dead and redundant code:** every top-level function and constant in `Worker.js`, every `CONFIG` key, every CSS class and every ID the script looks up was checked for a reference, and so were the imports and helpers in the test files. Nothing is unused. The `__internals` exports are all used by the suites.
- **Bugs and conflicts:** no defect was confirmed. The README's limits, header rules, cache rules, RFC references and dashboard behaviour match the code and the tests. The version strings agree across `Worker.js`, `package.json`, the lockfile and the README.
- **Robustness:** 30,000 mixed requests (valid queries with random mutations, truncations and random upstream replies) went through `fetch()`. No exception escaped, and every status was 200, 400 or 502.
- **Optimization:** measured in Node with a mocked upstream. Normalizing a query and building its cache key takes about 235 ns. An L1 hit takes about 42 µs end to end, including Request and Response construction. A cold miss takes about 209 µs excluding network time. That cost is platform overhead, not avoidable logic, so no change was made.

### Verified
- `node --check` passed for all six JavaScript modules.
- `node --test test.mjs`: 88 of 88 passed.
- `node integration.mjs`: passed.
- `dashboard-browser.mjs` in Chromium 1243 with Playwright, with the Content-Security-Policy enforced: passed.
- Not run: `wrangler-smoke.mjs`. Wrangler is not installed in this environment and the npm registry was unreachable, so `npm ci` could not run.

### Open items for maintainers (not changed)
- **Caching of OPT-bearing answers.** Stripping the OPT record before caching, and rebuilding it per client, would let EDNS queries such as padded ones benefit from L1 and L2. This changes cache behaviour and the tests that lock it in, so it needs a design decision.
- **LICENSE.** It reads `Copyright (c) 2026` with no copyright holder. The README credits an MIT-licensed upstream project, whose notice should be kept if this code is derived from it. The owner should confirm the holder name.
- **Failed copy gives no feedback.** When the clipboard is unavailable, the button stays unchanged. This is deliberate (see the comment in `copyURL`).
