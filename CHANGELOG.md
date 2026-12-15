# Changelog

## 0.4.78

### Removed

- **Dead `EDGE_CACHE_ENABLED` switch in `Worker.js`.** The constant was always `true`, so its `DISABLED` branches could never run: the `x-edge-cache` header's `DISABLED` value and the `"disabled"` value of `/health` `cache.l2`. The Cache API (L2) is now always on, and the code no longer checks the switch.

### Changed

- README: `x-edge-cache` lists only the values the Worker can send (`HIT`, `MISS`, `SKIP`). It previously also listed `DISABLED`, which the code could not produce.
- Version bumped to 0.4.78 in `Worker.js`, `package.json`, `package-lock.json` (both version fields) and `README.md`.

### Added

- Integration test asserting that a cold miss reports `x-edge-cache: MISS`, so the header's value set stays covered after the switch was removed.

### Verified

- Full read of every project file before changing anything. Checked for dead code (no unreferenced top-level functions, constants or test helpers), bugs and conflicts between the README and the code.
- Fuzzed the DNS parser, response validator, cache-key derivation, base64url decoder and rate-limit key helper with 200,000 mutated packets and 50,000 malformed client addresses. No exceptions were raised.
- `node --test test.mjs`: 84 of 84 pass. `node integration.mjs`: passes, including the new assertion.
- Not run in this pass: `npm run test:wrangler` (requires `npm ci`) and `npm run test:dashboard` (requires Playwright). The dashboard CSP hashes are unchanged, and the integration suite checks them.
