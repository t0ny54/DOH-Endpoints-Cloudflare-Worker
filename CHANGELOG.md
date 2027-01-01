# Changelog

## 0.5.1 — review and cleanup pass (1 January 2027)

The version stays at `0.5.1`. This log contains only the latest release and its current modification/review record.

### Changed

- **Optimization: GET `dns` parameter decoding is about 2x faster.** `decodeBase64Url()` decodes with a 64-entry lookup table in one pass, instead of calling `atob()` and then building the bytes one character at a time. The checks are unchanged and run in the same order: the character set, the canonical unused-pad-bit rule, and the 5,462-character limit. The supplied benchmark measured on Node.js v22.24.0 reported about 366 ns to 200 ns for a 40-byte query and about 26.8 µs to 18.5 µs for a 4 KiB message.
- **Duplicate NSEC3 test builder removed.** The identical NSEC3 RDATA literal that `test.mjs` and `integration.mjs` each wrote by hand now lives once in `test-helpers.mjs` as `nsec3RData()`.
- **Integration regression check hardened.** The default integration suite extracts the dashboard's actual `nextTabIndex` dispatcher and independently requires `ArrowRight`, `ArrowLeft`, `Home` and `End`. The previous broad alternation could pass when only one of the four keys was present.
- **README** now describes the exact source-level assertion and distinguishes it from real keyboard navigation in the optional Playwright suite.

### Review findings

- **Scope:** re-read the complete 13-file base project and all three files in the supplied audit patch. The patch changes only `integration.mjs`, `README.md` and `CHANGELOG.md`; there are no added or deleted project paths.
- **Dead/redundant code:** no additional dead production declarations, unused shared test helpers or safely removable test code were confirmed. Test-only internals and shared packet builders are used by the test suites.
- **Conflicts:** no version mismatch or dependency declaration conflict was found. `package.json`, both lockfile version fields, `Worker.js`, README and this changelog consistently identify version `0.5.1`; Wrangler `4.177.0` and the `ws` `8.23.4` override match the lockfile.
- **Production bugs:** no new Worker runtime defect was established. DNS parsing, cache bounds/aging, resolver cancellation/racing, request coalescing, rate limiting and dashboard safeguards were retained because they enforce correctness or resource limits.
- **Further optimization:** no additional safe production-code optimization was justified. No speculative code was removed or changed.
- **This re-audit:** no further Worker or test implementation change was warranted beyond the existing integration assertion. README and this latest-release log were refreshed to record the precise check and current verification.

### Verification

Run with Node.js v22.16.0 and npm 10.9.2. The README documents Node.js v22.0.0 as the test-level minimum; `package.json` declares Node.js v22.19.0 or newer for the full package/Wrangler toolchain.

- `npm test`: all 98 unit tests passed; `integration.mjs` passed.
- `node --check` passed for all six JavaScript modules.
- `npm ls --all --package-lock-only` passed. The parsed npm v3 lockfile contains 102 package entries; the tree reports only expected unmet optional peers.
- App/package version remains `0.5.1`; no version bump was made.

Not run: `npm run test:wrangler` (the project-local Wrangler binary is absent), `npm run test:dashboard` (Playwright and its matching Chromium build are absent), a live deployment, and `npm audit`. No dependencies were installed or changed.

### Files changed relative to the supplied base archive

`integration.mjs`, `README.md`, `CHANGELOG.md`.
