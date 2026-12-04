# Changelog

## 0.4.58

Review pass. No code, configuration, or documentation change was needed, so the version is unchanged.

### Changed

- **CHANGELOG.md** now holds only the latest entry, as requested.

### Review results

- **Files read:** all 13 project files were read in full, with one exception. `package-lock.json` is 1,548 lines of generated data, so it was checked structurally instead: the root entry matches `package.json` (`0.4.58`, Wrangler `4.143.0`, Node `>=22.0.0`), all 92 packages carry integrity hashes, and the integration suite asserts the version fields.
- **Bugs:** none reproduced. Probes against the exported `fetch()` handler confirmed:
  - 50 concurrent identical queries produced exactly 3 upstream calls, with 1 `MISS` and 49 `COALESCED`, and each client got its own transaction ID back.
  - Four concurrent queries that differed only in ASCII letter case each received a response whose question section matched their own bytes exactly, so DNS 0x20 validation still passes for coalesced joiners.
  - An NXDOMAIN answer with an SOA record was cached and then served as NXDOMAIN from L1.
- **Fuzzing:** 300,000 mutated and truncated DNS packets, plus 100,000 random strings, were run through the parsers, response validator, TTL patcher, name skipper, rate-limit key builder and base64url decoder. None threw an exception.
- **Dead code:** a static scan found no unreferenced top-level declaration and no unused `CONFIG` key.
- **Conflicts:** README, CHANGELOG and code agree on the cache TTL rules, scoring, rate-limit headers, size limits, and dashboard CSP. The dashboard's inline script parses cleanly, its markup is balanced, and its CSP hashes match the served text.
- **Optimization:** the hot paths already avoid redundant parsing and allocation. The L1 hit path does one copy and one record walk. Cold misses are dominated by upstream latency. No change was justified.

### Not verified

- `npm run test:wrangler` and `npm run test:dashboard` were not run. The build environment cannot reach the npm registry (`ENOTFOUND`), and no Chromium is installed. Run both before deploying.

### Tests

- Unit suite (`node --test test.mjs`): 70 of 70 passing on Node 22.23.5.
- Integration suite (`node integration.mjs`): passing.
