# Changelog

## 0.4.79

### Removed

- **Unreachable guard in `patchDNSResponseForAge()` (`Worker.js`).** The `copy.length < DNS_HEADER_BYTES` early return could never run: every caller passes a message that `relay()`, `lookupEdgeCache()` or the L1 cache has already validated, and validation rejects anything shorter than a DNS header. The function's comment now states this input contract.

### Changed

- Version bumped to 0.4.79 in `Worker.js`, `package.json`, `package-lock.json` (both version fields) and `README.md`.
- `CHANGELOG.md` now holds only the latest release entry.

### Verified

- Every project file was read in full. Static checks found no unused identifiers, undefined references or unreachable code, and every CSS selector in the dashboard is used by its markup or script. Every helper exported for the tests is used by them.
- All suites pass on this release: `npm test` (84 of 84 unit tests and the integration suite), `npm run test:wrangler` (against a real `wrangler dev` runtime), and `npm run test:dashboard` (in a real Chromium browser, with no page errors or CSP violations).
- Fuzzing with 60,000 mutated DNS packets and 50,000 malformed client addresses raised no exceptions.
- Cache lifetimes were checked against an independent implementation of the RFC 2181 and RFC 2308 rules on 20,000 randomized responses, including top-bit TTLs, NXDOMAIN/NODATA with and without SOA records, and multiple SOA records. All matched.
- Hot-path helpers were benchmarked. All run in under 1 µs, except rate-limit key derivation for IPv6 clients (about 1.6 µs per request). That cost is negligible against the 10 ms CPU budget, so it was left unchanged.
- Reviewed and deliberately left unchanged: EDNS responses (those carrying an OPT record) bypass both caches, as documented in the README. Caching them would require stripping or regenerating the OPT record for each client, which is a behavior change that needs a decision.
