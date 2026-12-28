# Changelog

## 0.5.1 — maintenance review (28 December 2026)

The version stays at `0.5.1`. This is the only entry kept in this file.

### Removed

- **Dashboard `lang-fa` body class.** The class and its `body.lang-fa{direction:rtl}` rule duplicated what `<html dir>` already does. The body inherits the direction from `<html dir>`, which the language switch sets, so the class had no effect. Confirmed in Chromium: the Persian body computes `direction: rtl` with the class removed.

### Fixed

- **Stale copy confirmation after a language switch.** If the language changed during the two-second "link captured" confirmation, the button switched to the new language while the screen-reader live region (`role="status"`) kept the previous language's text. Changing language now cancels the pending confirmation and clears the live region, so both always agree.

### Tests

- `dashboard-browser.mjs` now asserts that the body's computed direction follows `<html dir>` for each language, and that a language switch clears the copy confirmation in both the button and the live region. The live-region assertion fails on the previous `Worker.js` and passes on this one.

### Review findings with no change made

- **Dead or redundant code:** only the `lang-fa` class above. Every top-level declaration, `CONFIG` key, `__internals` export and CSS class selector is referenced. No import is unused.
- **Bugs:** no other functional defect was found in DNS parsing and validation, the cache layers, the parallel race, TTL ageing, the rate limiter, HTTP routing or the dashboard script. A fuzz run of 240,000 parser and validator calls on mutated and truncated packets raised no exception.
- **Conflicts:** the version agrees in `package.json`, both `package-lock.json` version fields, `Worker.js` and the README. The README, comments and tests agree with the code.
- **Optimization:** no change with a clear and safe benefit was identified. The cache-hit path copies a buffer only where the transaction ID or TTLs must change. Full revalidation of L2 entries is deliberate, because cache contents are not trusted.

### Verification

Run on Node.js v22.24.0. The browser check ran in Chromium with Playwright 1.63.0.

- `node --check` passed for all six JavaScript modules.
- `node --test test.mjs`: 92 of 92 passed.
- `node integration.mjs`: passed.
- `dashboard-browser.mjs`: passed on the modified code, and fails on the previous `Worker.js`.

Not verified: `npm run test:wrangler` (Wrangler is not installed and the npm registry is unreachable from this environment), `npm audit`, a live `wrangler deploy`, and the external Cloudflare and IANA statements quoted in the README.

Files changed: `Worker.js`, `dashboard-browser.mjs`, `README.md`, `CHANGELOG.md`.
