# Changelog

## 0.4.87

### Fixed

- **Dashboard tabs follow the WAI-ARIA tabs keyboard pattern.** The tab buttons declared `role="tab"`, but all three stayed in the Tab sequence and the arrow, Home and End keys did nothing. Only the selected tab is now in the Tab sequence (roving `tabindex`). Left and Right move between tabs and wrap around, Home and End jump to the ends, and selection follows focus.
- **The language control no longer announces a menu.** The toggle declared `aria-haspopup="true"`, which promises menu keyboard behaviour that the disclosure never implemented. It now uses `aria-controls` with `aria-expanded`.
- Release metadata bumped to 0.4.87 in `Worker.js`, `package.json`, both version fields in `package-lock.json`, and the README.

### Tests

- `dashboard-browser.mjs` now drives the keyboard tab behaviour in Chromium and checks the disclosure semantics. It fails on 0.4.86 and passes on 0.4.87.
- `integration.mjs` asserts the roving `tabindex`, the absence of `aria-haspopup`, and the `aria-controls` link on the language toggle.

### Reviewed, no change

- Every project file was read in full. README claims about limits, cache rules, RFC handling, resolver scoring and rate limiting were checked against the code and agree with it.
- No dead code. Every top-level declaration and `CONFIG` key is referenced, and every `__internals` export is used by a test.
- No functional defect found in DNS parsing, compression-pointer handling, TTL and negative caching, the upstream race, degraded-answer selection, rate limiting, L2-to-L1 promotion, or the dashboard script. 200,000 random packets passed through the DNS parsers without an exception.
- Optimization candidates considered and rejected: moving the question parse after the L2 lookup (it currently avoids a wasted Cache API call for malformed queries), and sharing one buffer between the cache and client responses (that would corrupt cached entries).

### Verified

- `node --test test.mjs`: 87 of 87 passed.
- `node integration.mjs`: passed.
- `dashboard-browser.mjs` in Chromium (Playwright 1.63.0): passed.
- `node --check` passed for every JavaScript file.
- Not run in this environment: `npm run test:wrangler`, because Wrangler is not installed and network access is unavailable.
