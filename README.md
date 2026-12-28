# 🛡️ DoH — Cloudflare Worker

**Version 0.5.1** · see [`CHANGELOG.md`](CHANGELOG.md)

A lightweight Cloudflare Worker that exposes a standard **DNS-over-HTTPS** endpoint, races three configured DoH upstreams in parallel, and keeps a two-level DNS cache:

```txt
L1: per-isolate memory cache
L2: Cloudflare Cache API (data-center-local)
```

The three configured DoH upstreams are listed in [Configured upstreams](#-configured-dns-over-https-upstreams).

## Cloudflare limits and how this build uses them

Cloudflare's Workers Limits page (last updated 22 December 2026) lists Workers Free limits of 100,000 requests/day, 10 ms CPU time/invocation, 128 MB memory, 50 external subrequests/invocation, 1,000 subrequests to Cloudflare internal services/invocation, and 6 connections per invocation simultaneously waiting for response headers. Workers Paid has a default general subrequest limit of 10,000/invocation (configurable up to 10 million); internal-service subrequests match the configured limit, defaulting to 10,000. Cache API `match()`, `put()`, and `delete()` calls have a per-request cap of 50 on Workers Free and 1,000 on Workers Paid; these calls share the same subrequest quota as `fetch()` and are not an extra allowance. They also count toward the six-connection limit while waiting for response headers. The six-connection ceiling is shared across outbound `fetch()` calls and supported service operations, including Cache API, KV, R2, Queues, and TCP connection establishment. An operation stops counting as soon as its response headers arrive, so this is not a cap on the number of response bodies that may remain open. Free requests reset at midnight UTC. See the [Cloudflare Workers Limits documentation](https://developers.cloudflare.com/workers/platform/limits/), the [simultaneous-connection limit change](https://developers.cloudflare.com/changelog/post/2026-04-09-relaxed-connection-limiting/), and the [subrequest-limit changelog](https://developers.cloudflare.com/changelog/post/2026-02-11-subrequests-limit/).

This Worker deliberately stays far below those ceilings on ordinary DNS traffic:

| Path | Cache API | configured DoH upstreams |
|---|---:|---:|
| L1 cache hit | 0 | 0 |
| Coalesced (joins a lookup already in flight) | 0, or 1 match if the lookup started while the L2 check was pending | 0 |
| L2 cache hit | 1 | 0 |
| Cold cache miss | 1 match + 1 async put (cacheable answers only) | 3 in parallel |
| Degraded upstream fallback | 1 match | 3 in parallel |
| Total upstream failure | 1 match | 3 in parallel; returns 502 |

The resolver logic launches all three configured upstreams immediately on every cold-cache lookup (`UPSTREAM_TIMEOUT_MS`, 1200 ms per upstream). The first complete `NOERROR` response wins, and the other in-flight upstream requests are aborted. A truncated (TC) answer is incomplete, so it never wins while another upstream can still return a complete answer; it is relayed only if no complete answer arrives. If the first usable answer is `NXDOMAIN`, the Worker keeps racing for a short grace period (`NXDOMAIN_GRACE_MS`, 200 ms) so a single stale or filtered upstream cannot cause false negatives. If no complete answer arrives but a truncated answer does, the truncated answer is returned, which takes precedence over any degraded response. If every upstream returns a syntactically valid degraded response such as `SERVFAIL` or `REFUSED`, the best degraded response is chosen by a fixed rule: SERVFAIL is preferred, then the upstream with the higher score when its answer arrives, then the lower latency, and an exact tie on both goes to the upstream listed first in the resolver sequence passed to the race (the configured `DOH_UPSTREAMS` order in production). Attempt bookkeeping uses each list position rather than the node object as a key, so repeated references in a custom resolver list cannot overwrite an active attempt or leave an untracked request running. Scores and latencies are live values shared across requests, so when several requests run at once the choice can depend on their timing; configuration order breaks only exact ties; if all three requests fail or return invalid DNS data, the Worker returns `502`. In-flight duplicate work is bounded at 128 entries (new cold resolutions are rejected with 503 when the map is full; live jobs are never evicted, so request coalescing is never broken mid-flight), and upstream response buffering is capped at 65,535 bytes. At most three DoH fetches are started in parallel. The L2 `match()` completes before this race begins; one best-effort L2 `put()` may start after a winner is selected while losing fetches are being cancelled. Even counting that overlap, this path uses no more than four of Cloudflare's six response-header wait slots.

## Two-level DNS cache

The Worker intentionally does **not** enable the global Workers Cache feature in `wrangler.toml`. That feature can return a cached response without executing the Worker, which would put the cache in front of the `/dns-query` rate limiter. Instead, the Worker uses the Cache API after rate limiting, so every valid `/dns-query` request still reaches the rate-limit check. Requests with a disallowed method are rejected with `405` before the limiter is consulted.

The Cache API is data-center-local and does not replicate entries automatically between data centers. It is also generally not effective on `*.workers.dev` hostnames, so deploy on a custom domain/route to get L2 hits; on `workers.dev` the Worker still works and simply relies on L1 plus upstream resolution. That is still useful for hot DNS traffic because repeated queries at the same edge location can avoid an upstream lookup entirely.

Both DoH GET and POST requests are keyed on the normalized DNS wire query: the transaction ID is ignored, and ASCII QNAME case is folded when the question name is uncompressed, so `example.com`, `EXAMPLE.com`, and mixed-case variants can share a cache entry, and the same question can share an entry across GET and POST. The isolate-local L1 cache and in-flight coalescing use those normalized bytes directly as their key, so two different questions can never collide and no hashing runs on the hot path. Those lookups run before the full DNS parse, which is safe because a key is only stored for a packet that already passed the parse, and normalization keeps the flags and structure, so a malformed or response packet can never match a stored key. The data-center-local L2 Cache API key is the first 128 bits of the SHA-256 of the same bytes. Each L1 entry keeps its key, which is bounded by the 4 KiB message limit and is typically a few dozen bytes. When a cached answer is served, the question section is rewritten to the exact letter case the requesting client sent, so DNS 0x20-style case randomization still validates.

Only DNS answers that are safe to reuse are cached: `NOERROR` and `NXDOMAIN` responses that are not truncated (TC) and are at most 65,535 bytes. `NXDOMAIN` and `NODATA` answers (a `NOERROR` response with no answer records) are cached only when they carry an SOA record. A `NOERROR` answer that carries answer records is cached by its lowest answer TTL. If that answer also carries an SOA record (for example a CNAME that ends in `NODATA`), the SOA negative TTL caps it as well, so the entry is never longer than the negative TTL allows. The SOA-derived negative TTL is `min(SOA TTL, SOA MINIMUM)` under RFC 2308. When an SOA is present in the authority section, the packet-wide cache lifetime is additionally capped by the lowest TTL among all authority-section records. For a positive answer without an SOA, authority-section TTLs do not shorten the packet-wide cache lifetime; the lowest answer-section TTL remains the bound. On replay, the Worker ages each resource-record TTL by the cache age. If the answer section is not empty (for example the CNAME chain in front of an `NXDOMAIN`, or a CNAME that ends in `NODATA`), the lowest answer TTL bounds the cache lifetime as well, so a cached CNAME is never served past its own TTL. For an ordinary positive answer the TTL is the lowest answer-section TTL. Following RFC 2181 §8, a TTL with the most significant bit set (above 2,147,483,647) is treated as 0. In the answer section, or in the authority section of an answer that carries an SOA record, such a TTL lowers the cache lifetime to zero, so that answer is relayed but not cached. An additional-section record (glue, for example) with that TTL does not prevent caching, because additional records do not set the answer's lifetime. The same rule applies whenever a response is emitted, even when its age is zero: a record whose TTL has the top bit set (for example a CNAME in an NXDOMAIN answer, or an additional-section record) is returned with TTL 0 instead of being counted down from about 136 years. `SERVFAIL`, `REFUSED` and similar responses are relayed to the client (marked `x-dns-degraded: 1`) but never cached.

L1 is checked again after the (asynchronous) L2 lookup, and so is the in-flight map, so a request that overlapped with another one finishing never repeats upstream work that was just completed.

Responses cached internally use DNS TTL-derived expiration. The response transaction ID is rewritten for each client, and cached DNS record TTLs are reduced by cache age before being returned. Cache age is counted from the moment the upstream race starts, not when it ends. The first `MISS` response is aged by the same elapsed whole seconds as later L1 and coalesced responses, and an answer whose TTL has already elapsed is not persisted, so a slow winning answer cannot extend the upstream TTL. `Cache-Control: no-store` remains on the client-facing response so the Worker controls the DNS cache instead of creating an uncontrolled browser/HTTP cache layer.

## Rate limiting

`/dns-query` is limited to **100 requests per 60 seconds per IP-derived client key** through the native `DNS_RATE_LIMITER` binding in `wrangler.toml`. A lightweight per-isolate fallback limiter (bounded to 2048 IPs, evicting the least recently seen) is used when the binding is missing, throws, or returns an invalid response (the request is then limited locally rather than rejected or allowed unconditionally). The key is derived from `CF-Connecting-IP`: IPv6 addresses are grouped by their /64 prefix (the block a single IPv6 subscriber normally controls), while IPv4 addresses are used as-is. IPv4-mapped IPv6 forms are normalized to the embedded IPv4 address so alternate spellings of the same mapped client share one bucket. Both the native binding and local fallback use this key. Because this public DoH endpoint does not authenticate individual users, the IP-derived key is only a coarse abuse-control bucket, not an identity check or a per-person quota. Clients behind the same NAT, mobile-carrier gateway, VPN, or proxy can therefore share a bucket and affect one another. Cloudflare also advises against IP-based keys when a stable user or API identity is available, because one address may represent many legitimate users. If authentication is added in a future deployment, prefer a stable user, tenant, or API-key identifier for per-user limiting. If `CF-Connecting-IP` is absent (for example under `wrangler dev`, which does not set it), every such request shares one `unknown` key, so the limit applies to all of those requests together rather than to each client. Rejected requests get `429` with `Retry-After` set to the window length (60 seconds with the shipped settings). Both limiter paths send the same `Retry-After` (the full window length), because the native binding does not expose a reset time. The Workers Rate Limiting API is approximate and applies separately at each Cloudflare location; requests can exceed the configured threshold while counts synchronize in the background. It is not a strict cross-location limit. For one strict limit across locations in a Worker, Cloudflare documents using a Durable Object to coordinate each key. The native binding's `simple.period` accepts only `10` or `60` seconds; this deployment uses `60`, as described in the [Rate Limiting API documentation](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/).

## Request-size protection

DoH DNS messages are normally tiny, so this Worker rejects client messages larger than 4 KiB. It checks `Content-Length` before reading a POST when available and also stream-limits chunked/unknown-length bodies. A POST whose `Content-Type` is not `application/dns-message` is refused with `415` before its body is read, and a body over the limit is refused with `413`. Upstream resolver responses are independently capped at **65,535 bytes** (the DNS wire-format maximum) and are stream-limited before buffering. These limits avoid spending memory/CPU on oversized abuse traffic while still allowing large legitimate DNSSEC/EDNS answers. A message shorter than the 12-byte DNS header is refused with `400 DNS message too short` before any cache lookup or upstream work. Each upstream's 1,200 ms deadline covers both the fetch and the streamed response-body read; if a body stalls after headers arrive, its reader is cancelled at the deadline and the attempt is classified as a timeout. Client-facing error text is limited to deliberate, fixed messages: an unexpected failure while reading a request body is reported as a generic `Invalid DNS query` (`400`) rather than echoing internal error text.

## Deploy with Wrangler

The repository includes `wrangler.toml` with the service name `dns`, `compatibility_date = "2026-09-01"` and a `DNS_RATE_LIMITER` binding configured for **100 requests / 60 seconds**. With Wrangler, deploy from the folder containing `Worker.js` and `wrangler.toml` so the binding is created/used. Keep the rate-limit namespace unique if this service must not share counters with another deployment. The `limit`/`period` in `wrangler.toml` and `RATE_LIMIT_MAX_REQUESTS`/`RATE_LIMIT_WINDOW_MS` in `Worker.js` (used only by the fallback limiter) are separate settings: change them together so both limiters agree. If the Worker is uploaded through a method that does not apply the Wrangler binding, the script falls back to an in-memory per-isolate limiter.

The 100 / 60-second setting is approximate and applies per Cloudflare location, as explained under [Rate limiting](#rate-limiting); see the [Cloudflare Rate Limiting documentation](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/) for the locality, accuracy, and strict-limit guidance.

```bash
npx wrangler deploy
```

## Endpoint

After deployment:

```txt
https://YOUR-DOMAIN.example/dns-query
```

The Worker also serves a small English/Persian/Chinese setup dashboard at `/` (also reachable as `/index.html`; it is fully self-contained, with its styles and script inlined and no third-party requests; the resolver has no third-party runtime packages, but forwards cold lookups to the configured upstream DoH services; the endpoint it displays is built from the origin that served the page, so a plain-HTTP development server such as `wrangler dev` shows an `http://` URL; choosing a language also updates the page's `lang` and `dir` attributes (Persian is right-to-left) and an explicit choice is remembered in `localStorage` (loading the page alone stores nothing; a stored value that is not one of the table's languages, including names such as `constructor` that JavaScript objects inherit, falls back to English); the page title, the copy and the language menu labels live in one language table (the browser tab title changes with the language too), which the script receives as JSON and which also renders the static English markup, so the English first paint is exactly the table's English copy, and the copy cannot drift between two places; a visitor with a saved non-English language sees the page switch to it once the script runs) and a JSON status page at `/health`. The dashboard is served with a `Content-Security-Policy` of `default-src 'none'` in which its one inline script and its one inline stylesheet are allowed by their SHA-256 hashes (no `'unsafe-inline'` and no third-party hosts). The hashes are computed from the shipped text when the policy is first built, so they stay in step with the page. The dashboard also sends `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: public, max-age=300`. The tabs follow the [WAI-ARIA Authoring Practices tabs pattern](https://www.w3.org/WAI/ARIA/apg/patterns/tabs/): the tab list has a localized accessible name; only the selected tab is in the Tab sequence (a roving `tabindex`); Left and Right arrows move between tabs and wrap around; Home and End jump to the first and last tab; and selection follows focus. Because the panels contain no interactive controls, each tab panel is keyboard-focusable: pressing Tab from the selected tab moves focus into its panel, with a visible focus indicator. The language control is a disclosure button (`aria-expanded` with `aria-controls`), not a menu, so it does not announce `aria-haspopup`. Choosing a language or pressing Escape while the menu is open returns keyboard focus to that button, so the next Tab continues from the same place instead of restarting at the top of the page. Its animations and transitions are effectively disabled when the visitor requests reduced motion (`prefers-reduced-motion: reduce`). Copying the endpoint shows the confirmation on the button and also in a visually hidden `role="status"` region, so screen readers announce it; a repeat copy is announced again once the confirmation clears after two seconds. Choosing another language cancels a pending confirmation in both places at once, so the button and the live region never show different languages. Every other response (DNS, `/health`, errors) is sent with `X-Content-Type-Options: nosniff`. The dashboard and `/health` accept only `GET` and `HEAD`; `HEAD` returns the same response headers as `GET` without a body, and any other method gets `405` with `Allow: GET, HEAD`.

## DoH methods

### GET

Standard RFC 8484-style GET requests use the `dns` base64url query parameter. The value must be canonical and unpadded (no trailing `=` or non-zero unused pad bits) and at most 5,462 characters (the longest unpadded base64url string that decodes to 4,096 bytes); padded or otherwise invalid values are rejected with `400`, oversized ones with `413`:

```txt
/dns-query?dns=BASE64URL_DNS_PACKET
```

### POST

Send the raw DNS wire-format packet with:

```txt
Content-Type: application/dns-message
```

## Cloudflare Worker notes

The L1 cache is a per-isolate LRU bounded by both 512 entries and 8 MiB of stored response bytes, whichever limit is reached first. Each entry also keeps its lookup key (the normalized query, at most 4 KiB), and those key bytes are not part of the 8 MiB count, so the worst case adds about 2 MiB on top of the response budget. An answer larger than the whole byte budget is not cached, so it cannot flush the rest of the cache. Entry TTLs are capped at 300 s. L2 Cache API entries can honor authoritative TTLs up to 24 hours, reducing unnecessary upstream resolutions for long-lived DNS records. An L2 hit is promoted to L1 for at most its remaining DNS lifetime (capped at 300 s from the moment of promotion, and never beyond the entry's true DNS expiry), so old L2 entries still warm L1. Correctness never depends on the Cache API: if L2 is unavailable, misses, fails, or does not answer within `EDGE_CACHE_LOOKUP_TIMEOUT_MS` (250 ms, the bound on each L2 read), requests fall through to the upstream resolvers. L2 writes are also best-effort: a cache-write failure or a synchronous failure in the optional `ctx.waitUntil` lifetime hook never changes a successful DNS response. Expired isolate-local cache and throttle entries are swept periodically so `/health` does not retain stale bounded state indefinitely.

For a production deployment, attach the Worker to a custom domain and use:

```txt
https://dns.yourdomain.com/dns-query
```

`/health` is public, unauthenticated, and accepts only `GET` and `HEAD`. It exposes resolver scores and cache counters but no client data; restrict it with a WAF rule if you prefer not to publish it.

## Hardening coverage

This build treats upstream DNS as untrusted input. Every resource-record owner name is parsed, and when a compression context is available, a pointer must target a previously observed name boundary (including a prior compression pointer) rather than a forward/header offset; pointer chains are bounded to prevent excessive traversal. Expanded names are capped at the DNS 255-octet limit.

The question section of every upstream response must match the client's query byte for byte on the wire, ignoring only ASCII letter case (so 0x20 randomization still validates) and including the exact label structure, QTYPE and QCLASS.

Queries and upstream responses with the reserved DNS header Z bit set are rejected. The DNSSEC AD and CD flags are not part of that reserved bit and remain accepted.

The response RCODE is the full 12-bit value: the top 8 bits carried in the OPT record's TTL (RFC 6891 section 6.1.3) are combined with the 4-bit header RCODE, so an extended error such as BADVERS (16) is never treated as a usable NOERROR answer and is never cached.

Known name-bearing RDATA is validated within each RR's `RDLENGTH`. In particular, SOA requires both domain names plus exactly 20 octets of numeric fields, and the parser rejects SOA names that cross their RDATA boundary. Three further known types are checked structurally: TXT must be one or more complete length-prefixed character-strings (RFC 1035), OPT must be a sequence of complete options (RFC 6891 section 6.1.2), and CAA tags must be 1 to 255 ASCII alphanumeric octets (RFC 8659 section 4.1). Common DNSSEC and modern record formats (AAAA, DS, DNSKEY, RRSIG, NSEC, NSEC3, SVCB/HTTPS, MX, SRV, NAPTR and related name-bearing types) receive structural checks. SVCB and HTTPS records are accepted only in the Internet (`IN`) class, as required by RFC 9460. SVCB/HTTPS ServiceMode records validate the currently assigned [IANA Service Parameter keys 0–12](https://www.iana.org/assignments/dns-svcb/) (registry last updated 3 December 2026): the RFC 9460 `mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, and `ipv6hint` keys; `ech` (RFC 9848/9849); `dohpath` (RFC 9461, with RFC 6570 URI-template syntax and literal Unicode ranges checked, a leading slash guaranteed for the expanded HTTP `:path`, and raw square brackets rejected in path/query components—use `%5B` and `%5D` for bracket data); `ohttp` (RFC 9540); `tls-supported-groups` (IANA registration referencing an Internet-Draft); `docpath` (RFC 9953); `pvd` (RFC 10088); and `oots` (IANA registration referencing an Internet-Draft). The `oots` parser follows the currently registered draft wire format; a receiver encountering a weight octet above 100 must interpret it as 100 rather than reject the record. The `tls-supported-groups` and `oots` formats are draft-backed and may need revision if their reference specifications change; the `oots` draft expired on 17 December 2026 even though the key remains assigned in the IANA registry. AliasMode parameter semantics are ignored as required by RFC 9460 section 2.4.2, while the common wire framing (complete key/length/value fields and strictly increasing keys) is still checked; unassigned and private-use extension keys remain opaque, and the reserved invalid key 65535 is rejected. Compression is rejected in DNAME Target (RFC 6672 section 2.5), SRV Target (RFC 2782), NAPTR Replacement (RFC 3403), RRSIG Signer's Name and NSEC Next Domain Name (RFC 4034), and SVCB/HTTPS TargetName (RFC 9460); legacy SIG retains the compression allowance specified by RFC 2535. NSEC and NSEC3 type-bitmap windows must use canonical lengths and omit trailing zero octets (RFC 4034 section 4.1.2 and RFC 5155 section 3.2). NSEC3 permits only its defined least-significant Opt-Out flag, requires a 1–255-octet next-hash field, and NSEC3PARAM requires all flags to be zero (RFC 5155 sections 3.1.2, 3.1.6 and 4.1.2); unknown/private types remain opaque after their owner name and RDATA length have been proven valid.

Upstream failure handling classifies every failure as `timeout`, `http` (HTTP status), `content-type` (missing or incompatible media type; normal media-type parameters are allowed), `response-too-large`, `dns-invalid` or `network` (connection-level `fetch()` errors and body-stream errors). Rejected values are summarized without being mutated, including frozen error objects, so failure accounting still runs when the runtime supplies an immutable rejection. Discarding an unusable response body is best-effort: both synchronous and asynchronous cancellation failures are ignored so they cannot mask the original HTTP or content-type classification. `/health` reports the last kind per upstream as `lastErrorKind` (a degraded SERVFAIL/REFUSED answer records `lastError` as `DNS RCODE n` with no kind). For scoring, a timeout costs 8 points and is counted in `timeout` rather than `fail`; every other failure, including a degraded RCODE answer, costs 12 and is counted in `fail`; a usable NOERROR/NXDOMAIN answer earns 1 point (score range 0-100).

Cache behavior is defensive at both levels: expired L1 entries are removed before use, L1 is a true LRU bounded by entries and bytes, live in-flight resolutions are never evicted, and expired L2 entries fall through to resolution. L2 reads are stream-limited before buffering and are checked for the expected media type, normalized transaction ID, matching DNS question, valid DNS record structure, cacheable DNS TTL, and consistent timestamp/TTL metadata; malformed entries fall through to upstream resolution. Exceptions from `caches.default.match()` / `put()` or malformed/throwing rate-limit bindings do not break DNS resolution, and an L2 read that stalls is abandoned at the 250 ms lookup timeout rather than holding the request; a stalled response-body read is cancelled, and a Cache API match that resolves after the deadline has its body discarded. On a cold miss, response validation and cache-TTL computation share one wire-format pass in `relay()`, so relaying and cache writes never re-parse the packet. An L2 hit validates the stored packet once before use, then ages its TTLs with a lightweight record-boundary walk that does not revalidate RDATA.
EDNS OPT pseudo-records are handled separately from ordinary resource records. Queries and upstream responses may contain at most one OPT, with its literal root owner name; an upstream OPT must be in the additional section. A valid upstream response containing OPT is relayed to the client with its transaction ID and question case restored, but is deliberately excluded from both the L1 and L2 caches. [RFC 6891 section 6.2.1](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.2.1) requires that the OPT pseudo-RR itself never be cached; this build is stricter and skips the whole response, because caching the answer records safely would mean stripping the OPT record and rebuilding it for each client, which this build does not do. Consequently, every query whose answer carries an OPT record (for example, one using EDNS padding) is resolved upstream on each request.

## Testing

Run the included unit and Worker-level integration tests with Node.js >= 22:

```bash
npm test
```

`npm test` first runs the Node test runner against `test.mjs`, then runs `integration.mjs` as a separate Worker-level integration process. It uses Node's built-in test/runtime APIs and does not require installing project dependencies, starting Wrangler, or contacting the public DoH upstreams. These tests verify runtime behavior; they are not a dependency-vulnerability audit. Run `npm audit` separately in an environment that can reach the npm registry, and treat a registry/network error as an unverified advisory result rather than a clean audit. To syntax-check every shipped JavaScript module without running the tests, use:

```bash
node --check Worker.js
node --check dashboard-browser.mjs
node --check integration.mjs
node --check test-helpers.mjs
node --check test.mjs
node --check wrangler-smoke.mjs
```

To run the real local `wrangler dev` smoke test, first install the exact locked dependency tree, then run the smoke test:

```bash
npm ci
npm run test:wrangler
# or, to run both suites and the smoke test:
npm run test:all
```

`npm run test:all` runs both the unit/integration suites and the Wrangler smoke test. The optional Playwright dashboard check (`npm run test:dashboard`) is separate and is not included in either command; it additionally requires Playwright and a matching Chromium installation, as described below.

`package-lock.json` currently pins `wrangler@4.177.0` and the complete lockfile-resolved dependency tree; `npm ci` installs the applicable locked packages reproducibly for the current platform. Some transitive packages declare optional peer dependencies, so `npm ls` may show entries such as `UNMET OPTIONAL DEPENDENCY` when those optional peers are not installed. This is expected and does not indicate a missing required dependency. To inspect the lockfile-resolved tree without installing packages, run `npm ls --all --package-lock-only`. A successful exit confirms npm can resolve the declared lockfile dependency tree; it does not check security advisories or prove that platform-specific tools can launch. To update the local Wrangler CLI, use `npm install --save-dev --save-exact wrangler@<version>` (for example `wrangler@4.177.0`). The project pins Wrangler to an exact version, and `--save-exact` keeps that pin instead of writing a caret range. npm then refreshes both `package.json` and the complete lockfile together; do not edit the lockfile by hand. `.gitignore` excludes `node_modules/`, Wrangler's local `.wrangler/` state and `.dev.vars` (local development secrets). `test-helpers.mjs` is not a test file: it holds the shared query builder (`buildQuery`), the domain-name encoder (`encodeName`), and the cache-key helpers (`localKey`, `edgeKey`). `test.mjs` uses all four, and `integration.mjs` uses `buildQuery`, `localKey` and `edgeKey`, so both suites build queries and keys the same way. Response builders are local to the suite that needs them, because the integration suite deliberately echoes the query's OPT record in its responses.

`npm run test:dashboard` is an optional end-to-end check that loads the dashboard in a real Chromium browser through Playwright, switches languages and checks the localized accessible name of the tab list, checks that keyboard focus stays on the language toggle after a keyboard language choice or Escape, checks the copy feedback in a non-English language, uses the tabs with the mouse and the keyboard (including Tab from the selected tab into the focusable text panel), checks that unusual stored language values fall back to English, and fails on any page error or Content-Security-Policy violation. Playwright is not a project dependency, so install it and its matching Chromium build first (`npm install --no-save playwright && npx playwright install chromium`). The browser check imports Playwright from the project and calls `chromium.launch()` without an `executablePath`, so it uses the browser binary managed by the installed Playwright version; it does not automatically detect or use a system Chromium found on `PATH`. If the browsers are stored outside Playwright's default location, set `PLAYWRIGHT_BROWSERS_PATH` to that directory; the installed Playwright version must still match the browser revision stored there. Re-run `npx playwright install chromium` after changing Playwright versions so the expected browser revision is present; see the [Playwright browser installation guide](https://playwright.dev/docs/browsers). A missing or mismatched managed browser fails at launch, before any dashboard check runs. It is deliberately not part of `npm test`, because the CSP can only be checked by a browser. The browser check bounds its dashboard preflight request and closes its local HTTP server on every post-startup exit path, including failed preflight assertions and Chromium launch errors.

The integration and smoke tests read the expected version from `package.json` and compare it with `/health`. A release therefore bumps the version in `package.json`, both version fields in `package-lock.json` (the top-level one and the root package entry), the `VERSION` constant in `Worker.js`, the version line at the top of this README, and `CHANGELOG.md` together. The integration suite fails if the lockfile's version fields disagree with `package.json`.

The unit suite covers DNS wire parsing, compression-pointer validation and the 255-octet expanded-name limit for both compressed and uncompressed names, record-specific no-compression rules for DNAME, SRV, NAPTR, RRSIG, NSEC and SVCB/HTTPS (while retaining legacy SIG compatibility), SVCB/HTTPS currently assigned ServiceMode parameter formats (RFC 9460 keys, ECH, dohpath (RFC 6570 literal-character boundaries, absolute `:path` shape, and raw-versus-percent-encoded square brackets), ohttp, tls-supported-groups, docpath, pvd and draft-backed oots), mandatory-key consistency and AliasMode's ignored parameter semantics with shared framing/order checks for both RR types (the AliasMode path also skips allocation of the ServiceMode-only key-membership set), and later pointers into previously validated uncompressed RDATA names; query and response OPT placement/uniqueness/root-owner checks and OPT cache exclusion; the strict-mode contract of response validation (expected ID and query checked independently); transaction-ID and question matching; every RR section and name-bearing RDATA (including the MINFO, RP, PX, NAPTR, CAA, URI, TLSA, SVCB/HTTPS, NSEC3 and NSEC3PARAM validators); SOA structure; NSEC/NSEC3 type-bitmap canonicalization; TTL and cacheability rules (negative-cache TTL, CNAME bounds, RFC 2181 top-bit TTLs); the OPT extended RCODE; response patching; L1 expiry, LRU eviction and the byte budget; resolver scoring, custom-list tie-breaking and repeated-reference attempt tracking; upstream failure classification; the NXDOMAIN grace race; L2-to-L1 promotion; the local rate limiter; IPv6 /64 grouping; cache-key normalization; base64url decoding (checked to round-trip the original bytes exactly for every length up to 4 KiB, and to reject non-canonical unused pad bits); and the byte-budget counter reset. The L1 key builder and the L2 edge-key encoder are checked for exactly the same output as their reference forms (`String.fromCharCode` over the bytes, and the first 128 bits of SHA-256 as hex), the inline-script JSON escaping is checked to round-trip text that contains `</` and `<!--`; and first-response DNS TTL aging is checked across a simulated slow upstream race, including suppression of already-expired L1/L2 writes.

The integration suite exercises the exported `fetch()` handler end to end: routing, GET and POST DoH, the L1-before-parse ordering (a response packet and a truncated copy of a cached question are rejected, while the same question with another ID and letter case still hits), a Cache API lookup that never settles and a response-body stream that stalls (the request resolves upstream within the lookup timeout and the abandoned body is cancelled), request and body size limits (including the exact GET boundary and the short-packet rejection before any cache lookup), a GET without the `dns` parameter, a POST whose additional record is cut off, and a streamed POST body containing an empty chunk, generic handling of body-stream errors even when they carry a `status` property, EDNS responses bypassing both caches, L1 and L2 caching and expiry (the initial MISS response and L1 lifetime both age from the upstream race start), request coalescing, the in-flight saturation path, native and local rate limiting (including throwing binding and method getters), upstream failure modes, degraded answers, cache API failures, and the endpoint, security-header checks, and dashboard self-containment and accessibility markup (no external resources or inline event handlers, CSP hashes that match the served inline script and style, every element the script looks up, every ARIA reference resolving to an element, a named tab list, and keyboard-focusable tab panels). Actual keyboard navigation and browser-enforced CSP behavior are exercised by the separate Playwright dashboard suite. Its copy checks confirm that every language defines the same keys as English, that the static English markup renders the table's text, and that the language menu labels come from the table.

`wrangler-smoke.mjs` refuses to run if its port already answers HTTP, so it can never pass against a process it did not start. Every request it makes has a timeout, so a port that accepts a connection but never answers fails the run instead of hanging it. It then starts the actual local Wrangler `dev` runtime (Cloudflare's `workerd` through Wrangler/Miniflare), then probes `/health`, `/` (including that the dashboard endpoint matches the plain-HTTP origin), an invalid DoH request, and an unsupported method without contacting the public DoH upstreams. The smoke-test host must be an unscoped IPv4 or IPv6 address literal because Wrangler’s `--ip` option expects an IP address; scoped IPv6 values are rejected because they are not valid unescaped URL hosts, IPv6 literals are bracketed in the probe URL, and the port is validated before launch. When it finishes, the script signals the whole Wrangler process group (Linux/macOS), checks the group rather than only its leader, and escalates from SIGTERM to SIGKILL if descendants remain; on Windows it terminates the process tree via `taskkill /T /F`. Each cleanup path uses bounded waits and fails rather than leaving a known-live process group behind. The script checks for the project-local Wrangler binary first and prints an install instruction immediately if it is missing. If Wrangler exits early after launch, the script prints its output instead of waiting for the 20-second startup timeout. Wrangler's output is kept in a bounded buffer of its most recent 65,536 characters, so a chatty or looping process cannot grow the script's memory during the run, and a failure message still shows the output that explains it. The Rate Limiting binding is locally simulated during `wrangler dev`; it is not a test of production-wide Cloudflare counters. See the [Cloudflare local-development documentation](https://developers.cloudflare.com/workers/local-development/) and [Rate Limiting API documentation](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/).

A healthy request should return:

```txt
HTTP 200
Content-Type: application/dns-message
```

Useful response headers include:

```txt
x-cache: L1-HIT / L2-HIT / COALESCED / MISS
x-edge-cache: HIT / MISS / SKIP
x-upstreams: 0 (cache/coalesced) or 3 (every cold lookup races all three)
x-winner: <upstream-url>          (MISS and COALESCED)
x-winner-lat: <latency>           (MISS and COALESCED)
x-dns-degraded: 1   (only when the answer is SERVFAIL/REFUSED/etc.)
```

The `/health` endpoint (compact JSON) reports the version, the three configured resolver scores, counters and last error (`lastError`, `lastErrorKind`), the parallel-race strategy, rate-limit settings, plus L1 entry and byte counts (against their configured maxima), L2 cache settings and in-flight state. Resolver scores are informational and used only to break ties between degraded (SERVFAIL/REFUSED) answers; they do not change which upstreams are queried.

## Important limitation

This is **DNS encryption**, not a VPN. It protects DNS traffic between the client and this Worker, but it does not hide destination IP addresses or guarantee bypass of IP, SNI, TLS, QUIC, or other network-level filtering.

## Credits

Based on [Secure DNS over HTTPS Cloudflare Worker](https://github.com/TheGreatAzizi/Secure-DNS-over-HTTPS-Cloudflare-Worker) by M.M.Azizi (MIT).

## 🌐 Configured DNS-over-HTTPS Upstreams

The Worker uses these three DoH endpoints simultaneously for each uncached DNS lookup:

| # | DNS-over-HTTPS (DoH) upstream |
| :---: | :--- |
| 1 | `https://freedns.koyeb.app/dns-query` |
| 2 | `https://dns-pi.vercel.app/api/doh/dns-query` |
| 3 | `https://dns.mydoh.workers.dev/dns-query` |

## Supporting the Project

If you find this project useful, donations are appreciated:

- **Bitcoin**: `1HntwKxyqGCfnSGvGLMUTRAqLnTvLarAQP`

## License

See [`LICENSE`](LICENSE).
