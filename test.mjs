import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { __internals as dns } from './Worker.js';
import { buildQuery, encodeName, localKey, edgeKey, aRecord, soaRecord, rrsigRData, nsec3RData, readAuthorityRecords, rr, compressedOwner } from './test-helpers.mjs';
test('Wrangler smoke test rejects hostname and malformed IP overrides before launch', () => {
  const scriptPath = fileURLToPath(new URL('./wrangler-smoke.mjs', import.meta.url));
  for (const host of ['example.test', '999.999.999.999', '127.0.0.1;echo injected', 'fe80::1%eth0']) {
    const result = spawnSync(process.execPath, [scriptPath], {
      env: { ...process.env, WRANGLER_SMOKE_HOST: host, WRANGLER_SMOKE_PORT: '8798' },
      encoding: 'utf8',
      timeout: 3_000
    });
    assert.equal(result.status, 1, `host ${JSON.stringify(host)} must fail validation`);
    assert.match(result.stderr, /Invalid smoke-test host or port/);
    assert.doesNotMatch(result.stderr, /Wrangler is not installed/);
  }
});

// Test nodes come from the production factory, so their shape cannot drift from RESOLVER_NODES.
function optRecord() {
  return [0x00, 0x00, 0x29, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
}
function cacheTTL(responseBuffer) {
  return dns.validateDNSResponse(responseBuffer, null, null).cacheTTL;
}
function buildResponse(query, { rcode = 0, answers = [], authority = [], additional = [] } = {}) {
  const header = [
    query[0], query[1], 0x80, 0x80 | rcode,
    0x00, 0x01,
    answers.length >> 8, answers.length & 0xff,
    authority.length >> 8, authority.length & 0xff,
    additional.length >> 8, additional.length & 0xff
  ];
  const question = [...query.slice(12)];
  return Uint8Array.from([...header, ...question, ...answers.flat(), ...authority.flat(), ...additional.flat()]);
}
test('parseDNSQuestion accepts a valid query', () => {
  const r = dns.parseDNSQuestion(buildQuery(0x1234));
  assert.equal(r.ok, true);
  assert.equal(r.error, undefined, 'a valid query carries no error');
});
test('parseDNSQuestion rejects responses, garbage trailing data', () => {
  const q = buildQuery(1);
  q[2] = 0x80;
  assert.equal(dns.parseDNSQuestion(q).ok, false);
  const trailing = Uint8Array.from([...buildQuery(1), 0xde, 0xad, 0xbe]);
  assert.equal(dns.parseDNSQuestion(trailing).ok, false);
});
test('parseDNSQuestion accepts only one root-owned EDNS OPT record', () => {
  const valid = buildQuery(1, 'example.com', 1, 1, optRecord());
  assert.equal(dns.parseDNSQuestion(valid).ok, true);

  const duplicate = Uint8Array.from([...valid, ...optRecord()]);
  duplicate[11] = 2;
  assert.equal(dns.parseDNSQuestion(duplicate).ok, false, 'duplicate OPT records are rejected');

  const nonRoot = buildQuery(1, 'example.com', 1, 1, [...encodeName('bad.example'), ...optRecord().slice(1)]);
  assert.equal(dns.parseDNSQuestion(nonRoot).ok, false, 'OPT owner must be the literal root name');
});
test('skipDNSName follows backward pointers, rejects out-of-bounds pointers and loops', () => {
  assert.equal(dns.skipDNSName(Uint8Array.from([0x00, 1, 0x61, 0x00, 0xc0, 0x00]), 4), 6);
  assert.equal(dns.skipDNSName(Uint8Array.from([1, 0x61, 0xc0, 0x3f, 1, 0x62, 0x00]), 0), -1);
  assert.equal(dns.skipDNSName(Uint8Array.from([0xc0, 0x00]), 0), -1);
  assert.equal(dns.skipDNSName(Uint8Array.from([1, 0x61, 0xc0, 0x02, 0x00]), 0), -1);
});
test('validateDNSResponse rejects a header-only fake and a response to a different question', () => {
  const query = buildQuery(0x1234);
  const fake = Uint8Array.from([0x12, 0x34, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
  assert.equal(dns.validateDNSResponse(fake.buffer, 0x1234, query).ok, false);
  const wrong = buildResponse(buildQuery(9, 'other.org'));
  assert.equal(dns.validateDNSResponse(wrong.buffer, 9, query).ok, false);
});
test('validateDNSResponse accepts but never caches a correctly placed OPT record', () => {
  const query = buildQuery(0x7070);
  const opt = rr([0], 41, [], 0, 1232);
  const response = buildResponse(query, {
    answers: [aRecord('1.2.3.4', 300)],
    additional: [opt]
  });
  const validation = dns.validateDNSResponse(response.buffer, 0x7070, query);
  assert.equal(validation.ok, true);
  // A TTL of 0 here is only reachable when the OPT record was seen, so it also proves the OPT placement was recognised.
  assert.equal(validation.cacheTTL, 0, 'responses containing OPT must bypass both caches');
});
test('validateDNSResponse rejects duplicate, non-root and misplaced OPT pseudo-RRs', () => {
  const query = buildQuery(0x7171);
  const opt = rr([0], 41, [], 0, 1232);
  const nonRootOpt = rr(encodeName('bad.example'), 41, [], 0, 1232);
  const cases = [
    ['answer section', { answers: [opt] }],
    ['authority section', { authority: [opt] }],
    ['non-root owner', { additional: [nonRootOpt] }],
    ['duplicate OPT records', { additional: [opt, opt] }]
  ];
  for (const [label, sections] of cases) {
    assert.equal(dns.validateDNSResponse(buildResponse(query, sections).buffer, 0x7171, query).ok, false, label);
  }
});
test('validateDNSResponse accepts a valid NOERROR answer, rejects trailing bytes', () => {
  const query = buildQuery(7);
  const good = buildResponse(query, { answers: [aRecord('93.184.216.34')] });
  const v = dns.validateDNSResponse(good.buffer, 7, query);
  assert.equal(v.ok, true);
  assert.equal(v.rcode, 0);
  const padded = Uint8Array.from([...good, 0x00]);
  assert.equal(dns.validateDNSResponse(padded.buffer, 7, query).ok, false);
});
test('validateDNSResponse accepts NXDOMAIN and rejects non-zero opcodes', () => {
  const query = buildQuery(5);
  const nx = buildResponse(query, { rcode: 3 });
  assert.equal(dns.validateDNSResponse(nx.buffer, 5, query).ok, true);
  const badOp = Uint8Array.from(nx);
  badOp[2] = 0x88;
  assert.equal(dns.validateDNSResponse(badOp.buffer, 5, query).ok, false);
});
test('lenient cacheTTL honors min answer TTL', () => {
  const query = buildQuery(7);
  const res = buildResponse(query, { answers: [aRecord('1.2.3.4', 120)] });
  assert.equal(cacheTTL(res.buffer), 120);
});
test('lenient cacheTTL caches NXDOMAIN only with SOA, using the lowest authority TTL capped by SOA MINIMUM', () => {
  const query = buildQuery(7);
  const bare = buildResponse(query, { rcode: 3 });
  assert.equal(cacheTTL(bare.buffer), 0);
  const withSoa = buildResponse(query, { rcode: 3, authority: [soaRecord(60, 30)] });
  assert.equal(cacheTTL(withSoa.buffer), 30);
  const shortSoaTTL = buildResponse(query, { rcode: 3, authority: [soaRecord(20, 500)] });
  assert.equal(cacheTTL(shortSoaTTL.buffer), 20);
  const shortOtherAuthority = buildResponse(query, {
    rcode: 3,
    authority: [soaRecord(60, 30), rr(compressedOwner(), 47, nsecRData(), 10)]
  });
  assert.equal(cacheTTL(shortOtherAuthority.buffer), 10);
});
test('lenient cacheTTL treats top-bit TTLs as zero (RFC 2181 section 8)', () => {
  const query = buildQuery(7);
  assert.equal(cacheTTL(buildResponse(query, { answers: [aRecord('1.2.3.4', 0x7fffffff)] }).buffer), 86_400);
  assert.equal(cacheTTL(buildResponse(query, { answers: [aRecord('1.2.3.4', 0x80000000)] }).buffer), 0);
  assert.equal(cacheTTL(buildResponse(query, { answers: [aRecord('1.2.3.4', 0xffffffff)] }).buffer), 0);
  const badMinimum = buildResponse(query, { rcode: 3, authority: [soaRecord(60, 0x80000000)] });
  assert.equal(cacheTTL(badMinimum.buffer), 0);
});
test('patchDNSResponseForAge rewrites the ID, ages record TTLs, restores question case and leaves OPT alone', () => {
  const stored = buildResponse(buildQuery(0, 'example.com'), {
    answers: [aRecord('1.2.3.4', 300)],
    additional: [optRecord()]
  });
  const clientQuery = buildQuery(0xbeef, 'ExAmPlE.CoM');
  const aged = new Uint8Array(dns.patchDNSResponseForAge(stored.buffer, 0xbeef, 100_000, clientQuery));
  assert.equal((aged[0] << 8) | aged[1], 0xbeef);
  assert.deepEqual([...aged.slice(12, 12 + 13)], [...clientQuery.slice(12, 12 + 13)]);
  const ttlAt = (bytes) => {
    const end = dns.skipDNSName(bytes, 12) + 4;
    const record = dns.readResourceRecord(bytes, end);
    return (bytes[record.rdataOffset - 6] * 0x1000000) + (bytes[record.rdataOffset - 5] << 16)
      + (bytes[record.rdataOffset - 4] << 8) + bytes[record.rdataOffset - 3];
  };
  assert.equal(ttlAt(aged), 200);
  const expired = new Uint8Array(dns.patchDNSResponseForAge(stored.buffer, 1, 10_000_000, clientQuery));
  assert.equal(ttlAt(expired), 0);
  assert.deepEqual([...aged.slice(-11)], optRecord());
  const fresh = new Uint8Array(dns.patchDNSResponseForAge(stored.buffer, 1, 0, null));
  assert.equal(ttlAt(fresh), 300);
});
test('lenient cacheTTL refuses SERVFAIL and truncated answers', () => {
  const query = buildQuery(7);
  assert.equal(cacheTTL(buildResponse(query, { rcode: 2 }).buffer), 0);
  const tc = buildResponse(query, { answers: [aRecord('1.2.3.4')] });
  tc[2] |= 0x02;
  assert.equal(cacheTTL(tc.buffer), 0);
});
test('isBetterDegraded prefers SERVFAIL, then score, then latency', () => {
  const mk = (rcode, latencyMs) => ({ rcode, latencyMs });
  const A = { score: 90 }, B = { score: 50 };
  assert.equal(dns.isBetterDegraded(mk(2, 500), B, mk(5, 10), A), true);
  assert.equal(dns.isBetterDegraded(mk(5, 10), A, mk(5, 10), B), true);
  assert.equal(dns.isBetterDegraded(mk(5, 5), A, mk(5, 10), A), true);
  assert.equal(dns.isBetterDegraded(mk(5, 50), B, mk(5, 10), A), false);
});
test('edge cache keys ignore case and transaction ID', async () => {
  const a = await edgeKey(buildQuery(1, 'example.com'));
  const b = await edgeKey(buildQuery(999, 'EXAMPLE.COM'));
  assert.equal(a, b);
});
function aaaaRData() {
  return [
    0x20,0x01,0x0d,0xb8,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01
  ];
}
function dnskeyRData() {
  return [0x01,0x00,0x03,0x0d,0xaa,0xbb,0xcc,0xdd];
}
function dsRData() {
  return [0x12,0x34,0x08,0x02,0xaa,0xbb,0xcc,0xdd];
}
function nsecRData() {
  return [...encodeName('example.com'), 0x00,0x01,0x40];
}
function mxRData() {
  return [0x00,0x0a,0xc0,0x0c];
}
function srvRData() {
  return [0x00,0x00,0x00,0x05,0x01,0xbb, ...encodeName('example.com')];
}
test('validateDNSResponse handles compressed owner names across answer, authority, and additional sections', () => {
  const query = buildQuery(0x1010);
  const owner = compressedOwner();
  const a = rr(owner, 1, [1,2,3,4]);
  const ns = rr(owner, 2, [0xc0,0x0c]);
  const response = buildResponse(query, {
    answers: [a],
    authority: [ns],
    additional: [rr(owner, 28, aaaaRData())]
  });
  const result = dns.validateDNSResponse(response.buffer, 0x1010, query);
  assert.equal(result.ok, true);
});
test('validateDNSResponse rejects malformed compression pointers in every RR section', () => {
  const query = buildQuery(0x1111);
  const malformedOwner = [0xc0, 0xff];
  const malformed = rr(malformedOwner, 1, [1,2,3,4]);
  for (const section of ['answers', 'authority', 'additional']) {
    const opts = { answers: [], authority: [], additional: [] };
    opts[section] = [malformed];
    const response = buildResponse(query, opts);
    assert.equal(
      dns.validateDNSResponse(response.buffer, 0x1111, query).ok,
      false,
      `malformed owner should fail in ${section}`
    );
  }
});
test('compression pointers must target prior parsed label boundaries', () => {
  const query = buildQuery(0x1212);
  const header = [
    query[0], query[1], 0x81, 0x80,
    0x00,0x01,0x00,0x01,0x00,0x00,0x00,0x00
  ];
  const forwardOwner = [0xc0,0x28];
  const response = Uint8Array.from([
    ...header,
    ...query.slice(12),
    ...rr(forwardOwner, 1, [1,2,3,4])
  ]);
  assert.equal(dns.validateDNSResponse(response.buffer, 0x1212, query).ok, false);
});
test('compression pointers may target a previously parsed compression pointer', () => {
  const query = buildQuery(0x1213);
  const firstOwnerOffset = dns.skipDNSName(query, 12) + 4;
  const first = rr([0xc0, 0x0c], 1, [1, 2, 3, 4]);
  const second = rr([0xc0 | ((firstOwnerOffset >> 8) & 0x3f), firstOwnerOffset & 0xff], 1, [5, 6, 7, 8]);
  const response = buildResponse(query, { answers: [first, second] });
  assert.equal(dns.validateDNSResponse(response.buffer, 0x1213, query).ok, true);
});
test('malformed and boundary-crossing SOA records are rejected', () => {
  const query = buildQuery(0x1313);
  const validSoa = rr(compressedOwner(), 6, [
    0xc0,0x0c,
    0xc0,0x0c,
    0,0,0,1,  0,0,0,2,  0,0,0,3,  0,0,0,4,  0,0,0,30
  ]);
  assert.equal(dns.validateDNSResponse(
    buildResponse(query, { rcode: 3, authority: [validSoa] }).buffer,
    0x1313,
    query
  ).ok, true);
  const truncatedSoa = rr(compressedOwner(), 6, [
    0xc0,0x0c,
    0xc0,0x0c,
    0,0,0,1,  0,0,0,2, 0,0,0,3
  ]);
  assert.equal(dns.validateDNSResponse(
    buildResponse(query, { rcode: 3, authority: [truncatedSoa] }).buffer,
    0x1313,
    query
  ).ok, false);
  const malformedSoa = rr(compressedOwner(), 6, [
    0xc0,0x0c,
    0xc0,0x4a,
    ...new Array(20).fill(0)
  ]);
  assert.equal(dns.validateDNSResponse(
    buildResponse(query, { rcode: 3, authority: [malformedSoa] }).buffer,
    0x1313,
    query
  ).ok, false);
});
test('malformed compressed names inside name-bearing RDATA are rejected in every RR section', () => {
  const query = buildQuery(0x1a1a);
  const badCname = rr(compressedOwner(), 5, [0xc0,0xff]);
  for (const section of ['answers', 'authority', 'additional']) {
    const opts = { answers: [], authority: [], additional: [] };
    opts[section] = [badCname];
    const response = buildResponse(query, opts);
    assert.equal(
      dns.validateDNSResponse(response.buffer, 0x1a1a, query).ok,
      false,
      `malformed RDATA name should fail in ${section}`
    );
  }
});
test('DNSSEC-heavy and IPv6/other-type responses remain valid and cacheable', () => {
  const query = buildQuery(0x1414, 'example.com', 28);
  const owner = compressedOwner();
  const response = buildResponse(query, {
    answers: [
      rr(owner, 28, aaaaRData(), 120),
      rr(owner, 15, mxRData(), 180),
      rr(owner, 33, srvRData(), 240),
      rr(owner, 43, dsRData(), 300),
      rr(owner, 46, rrsigRData(), 300),
      rr(owner, 48, dnskeyRData(), 300),
      rr(owner, 47, nsecRData(), 300)
    ]
  });
  const validated = dns.validateDNSResponse(response.buffer, 0x1414, query);
  assert.equal(validated.ok, true);
  assert.equal(cacheTTL(response.buffer), 120);
});
test('uncompressed names longer than the DNS 255-octet limit are rejected', () => {
  const labels = new Array(4).fill(null).map(() => 'a'.repeat(63));
  const longName = encodeName(labels.join('.'));
  const bytes = Uint8Array.from(longName);
  assert.equal(dns.skipDNSName(bytes, 0), -1);
});

test('compressed names are rejected when their expansion exceeds 255 octets', () => {
  const label = (s) => [s.length, ...Buffer.from(s, 'ascii')];
  // Labels start after a 12-byte header so every pointer targets a valid offset (>= 12).
  const threeLabels = [...label('a'.repeat(63)), ...label('b'.repeat(63)), ...label('c'.repeat(63)), 0];
  const fitsStart = 12 + threeLabels.length;
  // Expands to 61 + 193 = 254 octets: within the limit.
  const fits = [...label('d'.repeat(60)), 0xc0, 12];
  const overflowsStart = fitsStart + fits.length;
  // Expands to 63 + 254 = 317 octets: must be rejected.
  const overflows = [...label('e'.repeat(62)), 0xc0, fitsStart];
  const bytes = Uint8Array.from([...new Array(12).fill(0), ...threeLabels, ...fits, ...overflows]);
  const ctx = { nameOffsets: new Set() };
  assert.equal(dns.skipDNSName(bytes, 12, ctx), fitsStart);
  assert.equal(dns.skipDNSName(bytes, fitsStart, ctx), overflowsStart);
  assert.equal(dns.skipDNSName(bytes, overflowsStart, ctx), -1);
  assert.equal(dns.skipDNSName(bytes, overflowsStart), -1, 'the length limit also applies without a context');
});

test('strict validation checks whichever of expected ID or query is given, without throwing', () => {
  const query = buildQuery(0x3434, 'example.com');
  const good = buildResponse(query, { answers: [aRecord('1.2.3.4')] });
  // Expected ID alone: the ID is pinned, the question is not compared, trailing bytes still fail.
  assert.equal(dns.validateDNSResponse(good.buffer, 0x3434, null).ok, true);
  assert.match(dns.validateDNSResponse(good.buffer, 0x3435, null).error, /ID mismatch/);
  assert.equal(dns.validateDNSResponse(Uint8Array.from([...good, 0]).buffer, 0x3434, null).ok, false);
  // Query alone: the question is compared, the ID is not pinned.
  assert.equal(dns.validateDNSResponse(good.buffer, null, query).ok, true);
  const otherName = buildResponse(buildQuery(0x3434, 'other.org'));
  assert.equal(dns.validateDNSResponse(otherName.buffer, null, query).ok, false);
});
test('L1 cache expires entries and evicts the least-recently-used item', () => {
  const previousMax = dns.CONFIG.MAX_CACHE_ENTRIES;
  dns.CONFIG.MAX_CACHE_ENTRIES = 2;
  try {
    dns.clearLocalCache();
    dns.setCache('expired', new ArrayBuffer(0), 10, Date.now() - 11_000);
    assert.equal(dns.getCache('expired'), null);
    dns.setCache('a', new ArrayBuffer(1), 60);
    dns.setCache('b', new ArrayBuffer(1), 60);
    assert.ok(dns.getCache('a'));
    dns.setCache('c', new ArrayBuffer(1), 60);
    assert.ok(dns.getCache('a'));
    assert.equal(dns.getCache('b'), null);
    assert.ok(dns.getCache('c'));
  } finally {
    dns.clearLocalCache();
    dns.CONFIG.MAX_CACHE_ENTRIES = previousMax;
  }
});
test('HTTP errors and content-type failures are classified distinctly from DNS-invalid payloads', async () => {
  const realFetch = globalThis.fetch;
  try {
    let node = dns.createResolverNode('https://http.test/dns-query');
    globalThis.fetch = async () => new Response('bad gateway', { status: 503 });
    await assert.rejects(() => dns.relay(node, buildQuery(0x1616), 0x1616, null));
    assert.match(node.lastError, /^Upstream HTTP 503/);
    assert.equal(node.lastErrorKind, 'http');
    node = dns.createResolverNode('https://content-type.test/dns-query');
    globalThis.fetch = async () => new Response('<html>oops</html>', {
      status: 200,
      headers: { 'content-type': 'text/html' }
    });
    await assert.rejects(() => dns.relay(node, buildQuery(0x1717), 0x1717, null));
    assert.equal(node.lastError, 'Upstream returned an invalid content type');
    assert.equal(node.lastErrorKind, 'content-type');
    node = dns.createResolverNode('https://oversized.test/dns-query');
    globalThis.fetch = async () => new Response(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array(60_000));
          controller.enqueue(new Uint8Array(6_000));
          controller.close();
        }
      }),
      { status: 200, headers: { 'content-type': 'application/dns-message' } }
    );
    await assert.rejects(() => dns.relay(node, buildQuery(0x1818), 0x1818, null));
    assert.equal(node.lastError, 'Upstream DNS response too large');
    assert.equal(node.lastErrorKind, 'response-too-large');
  } finally {
    globalThis.fetch = realFetch;
  }
});
test('synchronous upstream body-cancellation failures do not mask HTTP classification', async () => {
  const realFetch = globalThis.fetch;
  const node = dns.createResolverNode('https://locked-body.test/dns-query');
  globalThis.fetch = async () => ({
    ok: false,
    status: 503,
    body: { cancel() { throw new TypeError('body stream is locked'); } }
  });
  try {
    await assert.rejects(() => dns.relay(node, buildQuery(0x1617), 0x1617, null), /Upstream HTTP 503/);
    assert.equal(node.lastErrorKind, 'http', 'a synchronous cancellation failure must not mask the HTTP status');
    assert.equal(node.fail, 1);
  } finally {
    globalThis.fetch = realFetch;
  }
});
test('relay requires the exact DNS media type token and permits valid parameters', async () => {
  const realFetch = globalThis.fetch;
  const query = buildQuery(0x1819);
  const validBody = buildResponse(query, { answers: [aRecord('1.2.3.4')] });
  try {
    const goodNode = dns.createResolverNode('https://content-type-parameters.test/dns-query');
    globalThis.fetch = async () => new Response(validBody, {
      status: 200,
      headers: { 'content-type': ' Application/DNS-Message ; charset=binary' }
    });
    const good = await dns.relay(goodNode, query, 0x1819, null);
    assert.equal(good.rcode, 0);

    const badNode = dns.createResolverNode('https://content-type-prefix.test/dns-query');
    globalThis.fetch = async () => new Response(validBody, {
      status: 200,
      headers: { 'content-type': 'application/dns-message-fake' }
    });
    await assert.rejects(() => dns.relay(badNode, query, 0x1819, null));
    assert.equal(badNode.lastErrorKind, 'content-type');

    const missingNode = dns.createResolverNode('https://content-type-missing.test/dns-query');
    globalThis.fetch = async () => new Response(validBody, { status: 200 });
    await assert.rejects(() => dns.relay(missingNode, query, 0x1819, null));
    assert.equal(missingNode.lastErrorKind, 'content-type');
  } finally {
    globalThis.fetch = realFetch;
  }
});
test('NXDOMAIN vs NOERROR race timing respects the grace window', async () => {
  const realFetch = globalThis.fetch;
  const previousGrace = dns.CONFIG.NXDOMAIN_GRACE_MS;
  const previousTimeout = dns.CONFIG.UPSTREAM_TIMEOUT_MS;
  dns.CONFIG.NXDOMAIN_GRACE_MS = 60;
  dns.CONFIG.UPSTREAM_TIMEOUT_MS = 500;
  const nodes = [
    dns.createResolverNode('https://race/nxdomain'),
    dns.createResolverNode('https://race/noerror-fast'),
    dns.createResolverNode('https://race/noerror-slow')
  ];
  const query = buildQuery(0x1919);
  try {
    globalThis.fetch = async (url, { signal } = {}) => {
      const slow = String(url).endsWith('noerror-slow');
      const nx = String(url).endsWith('nxdomain');
      const delay = nx ? 0 : (slow ? 140 : 20);
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, delay);
        signal?.addEventListener('abort', () => {
          clearTimeout(timer);
          reject(new DOMException('Aborted', 'AbortError'));
        }, { once: true });
      });
      if (nx) {
        const body = buildResponse(query, { rcode: 3 });
        return new Response(body, {
          status: 200,
          headers: { 'content-type': 'application/dns-message' }
        });
      }
      const body = buildResponse(query, { answers: [aRecord('1.2.3.4')] });
      return new Response(body, {
        status: 200,
        headers: { 'content-type': 'application/dns-message' }
      });
    };
    const early = await dns.resolveWithParallelRace(nodes, query, 0x1919);
    assert.equal(early.rcode, 0);
    const lateNodes = [
      dns.createResolverNode('https://race/nxdomain'),
      dns.createResolverNode('https://race/noerror-slow-a'),
      dns.createResolverNode('https://race/noerror-slow-b')
    ];
    globalThis.fetch = async (url, { signal } = {}) => {
      const nx = String(url).endsWith('nxdomain');
      const delay = nx ? 0 : 140;
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, delay);
        signal?.addEventListener('abort', () => {
          clearTimeout(timer);
          reject(new DOMException('Aborted', 'AbortError'));
        }, { once: true });
      });
      const body = buildResponse(query, nx ? { rcode: 3 } : {
        answers: [aRecord('9.9.9.9')]
      });
      return new Response(body, {
        status: 200,
        headers: { 'content-type': 'application/dns-message' }
      });
    };
    const late = await dns.resolveWithParallelRace(lateNodes, query, 0x1919);
    assert.equal(late.rcode, 3);
  } finally {
    globalThis.fetch = realFetch;
    dns.CONFIG.NXDOMAIN_GRACE_MS = previousGrace;
    dns.CONFIG.UPSTREAM_TIMEOUT_MS = previousTimeout;
  }
});
test('setCache honors an explicit expiry independent of storedAt (L2 -> L1 promotion)', () => {
  dns.clearLocalCache();
  const storedAt = Date.now() - 3_600_000;
  dns.setCache('promoted', new ArrayBuffer(1), 300, storedAt, Date.now() + 60_000);
  const hit = dns.getCache('promoted');
  assert.ok(hit, 'promoted entry must be served from L1');
  assert.equal(hit.storedAt, storedAt);
  dns.clearLocalCache();
});
test('skipDNSName returns the end offset of a mixed-case name, with or without a compression context', () => {
  const query = buildQuery(1, 'ExAmPle.COM');
  const end = 12 + 1 + 7 + 1 + 3 + 1;
  assert.equal(dns.skipDNSName(query, 12), end);
  assert.equal(dns.skipDNSName(query, 12, { nameOffsets: new Set() }), end);
});
test('skipDNSName rejects pointer loops and forward pointers without a visited-set', () => {
  const loop = Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x61, 0xc0, 0x0c, 0, 0]);
  assert.equal(dns.skipDNSName(loop, 12), -1);
  const forward = Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0x20, 0, 0]);
  assert.equal(dns.skipDNSName(forward, 12), -1);
});
test('localRateLimit evicts the least recently used IP, not an actively limited one', () => {
  const previousMax = dns.CONFIG.MAX_THROTTLE_ENTRIES;
  dns.APP_STATE.throttle.clear();
  dns.CONFIG.MAX_THROTTLE_ENTRIES = 2;
  try {
    dns.localRateLimit('busy');
    dns.localRateLimit('idle');
    dns.localRateLimit('busy');
    dns.localRateLimit('newcomer');
    assert.ok(dns.APP_STATE.throttle.has('busy'), 'active IP must keep its counter');
    assert.equal(dns.APP_STATE.throttle.get('busy').count, 2);
    assert.ok(!dns.APP_STATE.throttle.has('idle'));
  } finally {
    dns.CONFIG.MAX_THROTTLE_ENTRIES = previousMax;
    dns.APP_STATE.throttle.clear();
  }
});
test('validateDNSResponse compares the question on the wire (case-insensitive, label structure must match)', () => {
  const query = buildQuery(0x2020, 'example.com');
  const mixedCase = buildResponse(buildQuery(0x2020, 'ExAmPlE.CoM'));
  assert.equal(dns.validateDNSResponse(mixedCase.buffer, 0x2020, query).ok, true);
  const sameTextOtherLabels = buildQuery(0x2020, 'a.b');
  const oneLabel = Uint8Array.from([
    ...buildQuery(0x2020, 'a.b').slice(0, 12), 3, 0x61, 0x2e, 0x62, 0x00, 0, 1, 0, 1
  ]);
  oneLabel[2] = 0x80;
  assert.equal(dns.validateDNSResponse(oneLabel.buffer, 0x2020, sameTextOtherLabels).ok, false);
  const otherType = buildResponse(buildQuery(0x2020, 'example.com', 28));
  assert.equal(dns.validateDNSResponse(otherType.buffer, 0x2020, query).ok, false);
});
test('isBetterDegraded falls back to score when rcodes differ and neither is SERVFAIL', () => {
  const mk = (rcode, latencyMs) => ({ rcode, latencyMs });
  const A = { score: 90 }, B = { score: 10 };
  assert.equal(dns.isBetterDegraded(mk(5, 50), A, mk(4, 10), B), true);
  assert.equal(dns.isBetterDegraded(mk(5, 10), B, mk(4, 50), A), false);
  assert.equal(dns.isBetterDegraded(mk(2, 500), B, mk(4, 10), A), true);
  assert.equal(dns.isBetterDegraded(mk(4, 10), A, mk(2, 500), B), false);
});
test('patchDNSResponseForAge clamps authority SOA TTLs to SOA MINIMUM before aging', () => {
  const query = buildQuery(0x2527, 'negative.example');
  const negative = buildResponse(query, { rcode: 3, authority: [soaRecord(60, 30)] });
  const soaOffset = dns.skipDNSName(negative, 12) + 4;
  const soaTTLAt = (packet) => dns.readResourceRecord(packet, soaOffset).ttl;
  const fresh = new Uint8Array(dns.patchDNSResponseForAge(negative.buffer, 0x2527, 0, query));
  assert.equal(soaTTLAt(fresh), 30, 'the forwarded negative SOA TTL is capped by SOA.MINIMUM');
  const fractional = new Uint8Array(dns.patchDNSResponseForAge(negative.buffer, 0x2527, 5_500, query));
  assert.equal(soaTTLAt(fractional), 24, 'the capped negative TTL is then aged from exact milliseconds');

  const lowerSOA = buildResponse(query, { rcode: 3, authority: [soaRecord(20, 60)] });
  const lowerOffset = dns.skipDNSName(lowerSOA, 12) + 4;
  const lowerFresh = new Uint8Array(dns.patchDNSResponseForAge(lowerSOA.buffer, 0x2527, 0, query));
  assert.equal(dns.readResourceRecord(lowerFresh, lowerOffset).ttl, 20, 'a lower SOA RR TTL remains the limiting value');

  const soaQuery = buildQuery(0x2528, 'negative.example', 6);
  const soaAnswer = buildResponse(soaQuery, { answers: [soaRecord(60, 30)] });
  const soaAnswerOffset = dns.skipDNSName(soaAnswer, 12) + 4;
  const positiveSOA = new Uint8Array(dns.patchDNSResponseForAge(soaAnswer.buffer, 0x2528, 0, soaQuery));
  assert.equal(dns.readResourceRecord(positiveSOA, soaAnswerOffset).ttl, 60,
    'an SOA queried as ordinary answer data is not treated as a negative-cache SOA');
});

test('readAuthorityRecords returns only the authority section, not answers or additional records', () => {
  const query = buildQuery(0x2530, 'scope.example');
  const response = buildResponse(query, {
    rcode: 3,
    answers: [rr(compressedOwner(), 5, [0xc0, 0x0c], 77)],
    authority: [soaRecord(60, 30)],
    additional: [optRecord()]
  });
  assert.deepEqual(readAuthorityRecords(response), [{ type: 6, ttl: 60 }]);
});

test('patchDNSResponseForAge caps authority denial proofs and matches signatures to each RRset', () => {
  const query = buildQuery(0x2529, 'dnssec-negative.example');
  const response = buildResponse(query, {
    rcode: 3,
    authority: [
      soaRecord(900, 86_400),
      rr(compressedOwner(), 47, nsecRData(), 86_400),
      rr(compressedOwner(), 50, nsec3RData(), 86_400),
      rr(compressedOwner(), 46, rrsigRData(6, 86_400), 86_400),
      rr(compressedOwner(), 46, rrsigRData(47, 86_400), 86_400),
      rr(compressedOwner(), 46, rrsigRData(50, 86_400), 86_400)
    ]
  });
  const fresh = new Uint8Array(dns.patchDNSResponseForAge(response.buffer, 0x2529, 0, query));
  assert.deepEqual(readAuthorityRecords(fresh), [
    { type: 6, ttl: 900 },
    { type: 47, ttl: 900 },
    { type: 50, ttl: 900 },
    { type: 46, ttl: 900 },
    { type: 46, ttl: 900 },
    { type: 46, ttl: 900 }
  ], 'SOA, NSEC, NSEC3 and signatures covering them share the RFC 2308/9077 negative lifetime');

  const aged = new Uint8Array(dns.patchDNSResponseForAge(response.buffer, 0x2529, 5_500, query));
  assert.deepEqual(readAuthorityRecords(aged), [
    { type: 6, ttl: 894 },
    { type: 47, ttl: 894 },
    { type: 50, ttl: 894 },
    { type: 46, ttl: 894 },
    { type: 46, ttl: 894 },
    { type: 46, ttl: 894 }
  ], 'proof and signature TTLs age from the same race-start timestamp');

});
test('patchDNSResponseForAge keeps each denial RRset and its signatures at the same conservative TTL', () => {
  const query = buildQuery(0x252a, 'dnssec-negative.example');
  const mismatchedProofTTLs = buildResponse(query, {
    rcode: 3,
    authority: [
      soaRecord(900, 86_400),
      rr(compressedOwner(), 47, nsecRData(), 120),
      rr(compressedOwner(), 50, nsec3RData(), 180),
      rr(compressedOwner(), 46, rrsigRData(6, 86_400), 86_400),
      rr(compressedOwner(), 46, rrsigRData(47, 86_400), 86_400),
      rr(compressedOwner(), 46, rrsigRData(50, 86_400), 60)
    ]
  });
  const fresh = new Uint8Array(dns.patchDNSResponseForAge(mismatchedProofTTLs.buffer, 0x252a, 0, query));
  assert.deepEqual(readAuthorityRecords(fresh), [
    { type: 6, ttl: 900 },
    { type: 47, ttl: 120 },
    { type: 50, ttl: 60 },
    { type: 46, ttl: 900 },
    { type: 46, ttl: 120 },
    { type: 46, ttl: 60 }
  ], 'each covering signature must match its own RRset, preserving the shorter side of a mismatch');
  const aged = new Uint8Array(dns.patchDNSResponseForAge(mismatchedProofTTLs.buffer, 0x252a, 5_500, query));
  assert.deepEqual(readAuthorityRecords(aged), [
    { type: 6, ttl: 894 },
    { type: 47, ttl: 114 },
    { type: 50, ttl: 54 },
    { type: 46, ttl: 894 },
    { type: 46, ttl: 114 },
    { type: 46, ttl: 54 }
  ], 'paired proof/signature TTLs remain equal after fractional ageing');
});
test('RRSIG pairs with its RRset by canonical owner name, ignoring ASCII case (RFC 4034)', () => {
  // The NSEC owner and the RRSIG covering it differ only in letter case: they name the same RRset, so the
  // signature must take the NSEC's shorter TTL. A signature for a different owner keeps its own TTL.
  const query = buildQuery(0x2531, 'foo.example.com');
  const response = buildResponse(query, {
    rcode: 3,
    authority: [
      soaRecord(900, 900),
      rr(encodeName('Foo.Example.COM'), 47, nsecRData(), 120),
      rr(encodeName('foo.example.com'), 46, rrsigRData(47, 900), 900),
      rr(encodeName('other.example.com'), 46, rrsigRData(47, 900), 900)
    ]
  });
  const fresh = new Uint8Array(dns.patchDNSResponseForAge(response.buffer, 0x2531, 0, query));
  assert.deepEqual(readAuthorityRecords(fresh), [
    { type: 6, ttl: 900 },
    { type: 47, ttl: 120 },
    { type: 46, ttl: 120 },
    { type: 46, ttl: 900 }
  ], 'a case-only difference in owner names must still pair the signature with its RRset');
});

test('patchDNSResponseForAge rounds fractional elapsed milliseconds down from the remaining TTL', () => {
  const query = buildQuery(0x2525, 'fractional-age.example');
  const stored = buildResponse(query, {
    answers: [aRecord('1.2.3.4', 60)],
    authority: [soaRecord(60, 60)],
    additional: [optRecord()]
  });
  const answerTTL = (ageMs) => {
    const aged = new Uint8Array(dns.patchDNSResponseForAge(stored.buffer, 0x2525, ageMs, query));
    const answer = dns.readResourceRecord(aged, dns.skipDNSName(aged, 12) + 4);
    return answer.ttl;
  };
  assert.equal(answerTTL(5_000), 55, 'an exact five-second age leaves 55 seconds');
  assert.equal(answerTTL(5_500), 54, 'a fractional age rounds the remaining TTL down');
  assert.equal(answerTTL(59_000), 1, 'a full remaining second is preserved');
  assert.equal(answerTTL(59_500), 0, 'less than one second remaining is advertised as zero');
  assert.equal(answerTTL(60_000), 0, 'an expired record remains at zero');
});
test('patchDNSResponseForAge normalizes top-bit TTLs even when age is zero', () => {
  const query = buildQuery(0x2526, 'example.com');
  const topBitCname = [0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff, 0x00, 0x02, 0xc0, 0x0c];
  const stored = buildResponse(query, {
    rcode: 3,
    answers: [topBitCname],
    authority: [soaRecord(60, 30)],
    additional: [aRecord('8.8.8.8', 0xffffffff)]
  });
  const fresh = new Uint8Array(dns.patchDNSResponseForAge(stored.buffer, 0x2526, 0, query));
  const questionEnd = dns.skipDNSName(fresh, 12) + 4;
  const answer = dns.readResourceRecord(fresh, questionEnd);
  assert.deepEqual([...fresh.slice(answer.rdataOffset - 6, answer.rdataOffset - 2)], [0, 0, 0, 0]);
  const authority = dns.readResourceRecord(fresh, answer.rdEnd);
  const additional = dns.readResourceRecord(fresh, authority.rdEnd);
  assert.deepEqual([...fresh.slice(additional.rdataOffset - 6, additional.rdataOffset - 2)], [0, 0, 0, 0]);
});
test('connection-level fetch failures are classified as network failures and count as failures', async () => {
  const realFetch = globalThis.fetch;
  const node = dns.createResolverNode('https://network.test/dns-query');
  globalThis.fetch = async () => { throw new TypeError('fetch failed'); };
  try {
    await assert.rejects(() => dns.relay(node, buildQuery(0x2121), 0x2121, null));
    assert.equal(node.lastErrorKind, 'network');
    assert.equal(node.lastError, 'fetch failed');
    assert.equal(node.fail, 1);
    assert.equal(node.timeout, 0);
    assert.equal(node.score, 88);
  } finally {
    globalThis.fetch = realFetch;
  }
});
test('frozen upstream errors are classified without mutating the rejection value', async () => {
  const realFetch = globalThis.fetch;
  const node = dns.createResolverNode('https://immutable-error.test/dns-query');
  const rejection = Object.freeze(new TypeError('immutable fetch failure'));
  globalThis.fetch = async () => { throw rejection; };
  try {
    await assert.rejects(
      () => dns.relay(node, buildQuery(0x2122), 0x2122, null),
      (error) => error === rejection
    );
    assert.equal(Object.hasOwn(rejection, 'kind'), false, 'the original error must remain unchanged');
    assert.deepEqual(
      [node.lastErrorKind, node.lastError, node.fail, node.timeout, node.score],
      ['network', 'immutable fetch failure', 1, 0, 88]
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('lenient cacheTTL bounds a negative answer by its answer-section CNAME chain as well as the SOA', () => {
  const query = buildQuery(0, 'example.com');
  const cname = (ttl) => [0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01,
    ttl >>> 24, (ttl >>> 16) & 0xff, (ttl >>> 8) & 0xff, ttl & 0xff, 0x00, 0x02, 0xc0, 0x0c];
  const shortCname = buildResponse(query, { rcode: 3, answers: [cname(10)], authority: [soaRecord(60, 30)] });
  assert.equal(cacheTTL(shortCname.buffer), 10);
  const longCname = buildResponse(query, { rcode: 3, answers: [cname(900)], authority: [soaRecord(60, 30)] });
  assert.equal(cacheTTL(longCname.buffer), 30);
  const topBitCname = buildResponse(query, { rcode: 3, answers: [cname(0xffffffff)], authority: [soaRecord(60, 30)] });
  assert.equal(cacheTTL(topBitCname.buffer), 0);
  const cnameToNodata = buildResponse(query, { answers: [cname(10)], authority: [soaRecord(60, 30)] });
  assert.equal(cacheTTL(cnameToNodata.buffer), 10);
  const cnameToNodataShortSoa = buildResponse(query, { answers: [cname(900)], authority: [soaRecord(60, 30)] });
  assert.equal(cacheTTL(cnameToNodataShortSoa.buffer), 30);
});
test('a timeout records lastError and lastErrorKind through penalize() alone and scores 8 points', async () => {
  const realFetch = globalThis.fetch;
  const previousTimeout = dns.CONFIG.UPSTREAM_TIMEOUT_MS;
  dns.CONFIG.UPSTREAM_TIMEOUT_MS = 15;
  const node = dns.createResolverNode('https://timeout2.test/dns-query');
  globalThis.fetch = (_url, { signal } = {}) => new Promise((_resolve, reject) => {
    signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true });
  });
  try {
    await assert.rejects(() => dns.relay(node, buildQuery(0x2222), 0x2222, null));
    assert.deepEqual([node.timeout, node.fail, node.score], [1, 0, 92]);
    assert.deepEqual([node.lastError, node.lastErrorKind], ['timeout', 'timeout']);
  } finally {
    globalThis.fetch = realFetch;
    dns.CONFIG.UPSTREAM_TIMEOUT_MS = previousTimeout;
  }
});
test('a cold-miss race reports one attempt per upstream, and a winner does not penalize aborted losers', async () => {
  const realFetch = globalThis.fetch;
  const query = buildQuery(0x2323);
  const nodes = [dns.createResolverNode('https://w/fast'), dns.createResolverNode('https://w/slow-a'), dns.createResolverNode('https://w/slow-b')];
  globalThis.fetch = (url, { signal } = {}) => new Promise((resolve, reject) => {
    const fast = String(url).endsWith('fast');
    const timer = setTimeout(() => resolve(new Response(buildResponse(query, { answers: [aRecord('1.2.3.4')] }), {
      status: 200, headers: { 'content-type': 'application/dns-message' } })), fast ? 0 : 300);
    signal?.addEventListener('abort', () => { clearTimeout(timer); reject(new DOMException('Aborted', 'AbortError')); }, { once: true });
  });
  try {
    const result = await dns.resolveWithParallelRace(nodes, query, 0x2323);
    assert.equal(result.attempts, 3);
    assert.equal(result.url, 'https://w/fast');
    await new Promise((resolve) => setTimeout(resolve, 20));
    for (const slow of nodes.slice(1)) {
      assert.deepEqual([slow.fail, slow.timeout, slow.score, slow.lastError], [0, 0, 100, null]);
    }
    await assert.rejects(() => dns.resolveWithParallelRace([], query, 0x2323), /No upstreams configured/);
  } finally {
    globalThis.fetch = realFetch;
  }
});
test('localRateLimit opens a fresh window exactly when the previous one has expired', () => {
  const realNow = Date.now;
  let now = 1_000_000;
  Date.now = () => now;
  dns.APP_STATE.throttle.clear();
  try {
    for (let i = 0; i < dns.CONFIG.RATE_LIMIT_MAX_REQUESTS; i++) {
      assert.equal(dns.localRateLimit('window-ip'), true);
    }
    assert.equal(dns.localRateLimit('window-ip'), false);
    now += dns.CONFIG.RATE_LIMIT_WINDOW_MS - 1;
    assert.equal(dns.localRateLimit('window-ip'), false);
    now += 1;
    assert.equal(dns.localRateLimit('window-ip'), true);
    assert.equal(dns.APP_STATE.throttle.get('window-ip').count, 1);
  } finally {
    Date.now = realNow;
    dns.APP_STATE.throttle.clear();
  }
});
test('cache-key derivation and patchDNSResponseForAge never mutate their input buffers', async () => {
  const packet = buildQuery(0x2424, 'MiXeD.Example.COM');
  const before = [...packet];
  await edgeKey(packet);
  assert.deepEqual([...packet], before);
  const stored = buildResponse(buildQuery(0, 'example.com'), { answers: [aRecord('1.2.3.4', 300)] });
  const storedBefore = [...stored];
  const patched = new Uint8Array(dns.patchDNSResponseForAge(stored.buffer, 0xabcd, 50_000, buildQuery(1, 'EXAMPLE.com')));
  assert.deepEqual([...stored], storedBefore);
  assert.notEqual(patched.buffer, stored.buffer);
  assert.equal((patched[0] << 8) | patched[1], 0xabcd);
});
test('rateLimitKey groups IPv6 clients by /64 and leaves IPv4 and non-IP values alone', () => {
  const key = dns.rateLimitKey;
  assert.equal(key('203.0.113.7'), '203.0.113.7');
  assert.equal(key('unknown'), 'unknown');
  const base = key('2001:db8:1:2:aaaa:bbbb:cccc:dddd');
  assert.equal(base, '2001:db8:1:2::/64');
  assert.equal(key('2001:0DB8:0001:0002::1'), base);
  assert.equal(key('2001:db8:1:2::'), base);
  assert.notEqual(key('2001:db8:1:3::1'), base);
  assert.equal(key('::1'), '0:0:0:0::/64');
  assert.equal(key('fe80::1%eth0'), 'fe80:0:0:0::/64');
  for (const odd of ['1:2:3', '1::2::3', '1:2:3:4:5:6:7:8:9', 'zzzz::1', '::ffff:999.2.3.4']) {
    assert.equal(key(odd), odd, `${odd} must be returned unchanged`);
  }
});

test('rateLimitKey normalizes IPv4-mapped IPv6 addresses to the same IPv4 bucket', () => {
  const key = dns.rateLimitKey;
  for (const mapped of ['::ffff:192.0.2.1', '::ffff:c000:201', '0:0:0:0:0:ffff:c000:0201']) {
    assert.equal(key(mapped), '192.0.2.1', `${mapped} must map to the embedded IPv4 identity`);
    assert.equal(key(mapped), key('192.0.2.1'));
  }
  assert.equal(key('2001:db8::192.0.2.1'), '2001:db8:0:0::/64');
});

test('patchDNSResponseForAge ages every record of a DNSSEC-heavy answer and leaves all RDATA bytes unchanged', () => {
  const query = buildQuery(0x2727, 'example.com', 28);
  const owner = compressedOwner();
  const stored = buildResponse(query, {
    answers: [
      rr(owner, 28, aaaaRData(), 120),
      rr(owner, 15, mxRData(), 180),
      rr(owner, 33, srvRData(), 240),
      rr(owner, 43, dsRData(), 300),
      rr(owner, 46, rrsigRData(), 300),
      rr(owner, 48, dnskeyRData(), 300),
      rr(owner, 47, nsecRData(), 300)
    ],
    authority: [soaRecord(60, 30)],
    additional: [optRecord()]
  });
  const ageMs = 25_000;
  const wholeElapsedSeconds = 25;
  const aged = new Uint8Array(dns.patchDNSResponseForAge(stored.buffer, 0x2727, ageMs, query));
  // Lengths never change, so both buffers share record offsets.
  const records = (bytes) => {
    const out = [];
    let offset = dns.skipDNSName(bytes, 12) + 4;
    for (let i = 0; i < 9; i++) {
      const rec = dns.readResourceRecord(bytes, offset);
      out.push({
        type: rec.type,
        ttl: rec.ttl,
        rdata: [...bytes.slice(rec.rdataOffset, rec.rdEnd)]
      });
      offset = rec.rdEnd;
    }
    return out;
  };
  const before = records(stored);
  const after = records(aged);
  assert.equal(after.length, before.length);
  for (let i = 0; i < before.length; i++) {
    assert.deepEqual(after[i].rdata, before[i].rdata, `RDATA of record ${i} (type ${before[i].type}) changed`);
    if (before[i].type === 41) {
      assert.equal(after[i].ttl, before[i].ttl, 'OPT record flags must not be aged');
    } else {
      const sourceTTL = before[i].type === 6 ? Math.min(before[i].ttl, 30) : before[i].ttl;
      assert.equal(after[i].ttl, Math.max(0, sourceTTL - wholeElapsedSeconds), `TTL of record ${i} (type ${before[i].type})`);
    }
  }
  assert.deepEqual([...aged.slice(0, 2)], [0x27, 0x27]);
  assert.deepEqual([...aged.slice(4, 12)], [...stored.slice(4, 12)]);
});

test('local cache key ignores transaction ID and ASCII case, but separates distinct questions exactly', () => {
  const key = localKey;
  assert.equal(key(buildQuery(1, 'example.com')), key(buildQuery(999, 'EXAMPLE.COM')));
  assert.notEqual(key(buildQuery(1, 'a.bc')), key(buildQuery(1, 'ab.c')));
  assert.notEqual(key(buildQuery(1, 'example.com', 1)), key(buildQuery(1, 'example.com', 28)));
  assert.notEqual(key(buildQuery(1, 'example.com', 1, 1)), key(buildQuery(1, 'example.com', 1, 3)));
});


test('OPT extended RCODE is combined with the header RCODE (RFC 6891 section 6.1.3)', async () => {
  const query = buildQuery(0x4242);
  // OPT with TTL high byte 0x01: extended RCODE 1 << 4 | 0 = 16 (BADVERS).
  const badVersOpt = [0x00, 0x00, 0x29, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
  const noAnswer = buildResponse(query, { additional: [badVersOpt] });
  const v = dns.validateDNSResponse(noAnswer.buffer, 0x4242, query);
  assert.equal(v.ok, true);
  assert.equal(v.rcode, 16);
  assert.equal(v.cacheTTL, 0);
  // A BADVERS answer that still carries records must not be cached as a NOERROR answer.
  const withAnswer = buildResponse(query, { answers: [aRecord('1.2.3.4', 300)], additional: [badVersOpt] });
  const va = dns.validateDNSResponse(withAnswer.buffer, 0x4242, query);
  assert.equal(va.rcode, 16);
  assert.equal(va.cacheTTL, 0);
  // Extended bits of zero leave the header RCODE untouched (NXDOMAIN stays 3).
  const plainOpt = [0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
  assert.equal(dns.validateDNSResponse(buildResponse(query, { rcode: 3, additional: [plainOpt] }).buffer, 0x4242, query).rcode, 3);
  // Relay treats the extended RCODE as a degraded answer, not a usable one.
  const realFetch = globalThis.fetch;
  const node = dns.createResolverNode('https://badvers.test/dns-query');
  globalThis.fetch = async () => new Response(noAnswer, {
    status: 200,
    headers: { 'content-type': 'application/dns-message' }
  });
  try {
    const result = await dns.relay(node, query, 0x4242, null);
    assert.equal(result.rcode, 16);
    assert.equal(result.usable, false);
    assert.equal(result.degraded, true);
    assert.equal(node.fail, 1);
    assert.equal(node.lastError, 'DNS RCODE 16');
  } finally {
    globalThis.fetch = realFetch;
  }
});

// Coverage for documented checks that the earlier tests did not reach.

test('strict validation pins the transaction ID and rejects a query posing as a response', () => {
  const query = buildQuery(0x3131, 'example.com');
  const good = buildResponse(query, { answers: [aRecord('1.2.3.4')] });
  assert.equal(dns.validateDNSResponse(good.buffer, 0x3131, query).ok, true);
  assert.match(dns.validateDNSResponse(good.buffer, 0x3132, query).error, /ID mismatch/);
  const asQuery = Uint8Array.from(good);
  asQuery[2] &= 0x7f;
  assert.match(dns.validateDNSResponse(asQuery.buffer, 0x3131, query).error, /not response/);
});

test('responses shorter than a DNS header or with a cut-off question are rejected', () => {
  const query = buildQuery(0x4141, 'example.com');
  assert.match(dns.validateDNSResponse(new Uint8Array(11).buffer, 0x4141, query).error, /short DNS response/);
  const truncated = Uint8Array.from([0x41, 0x41, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 7, 0x65, 0x78]);
  assert.match(dns.validateDNSResponse(truncated.buffer, 0x4141, query).error, /Malformed question/);
});

test('parseDNSQuestion rejects non-query opcodes, wrong section counts and cut-off questions', () => {
  const opcode = buildQuery(1);
  opcode[2] = 0x08;
  assert.equal(dns.parseDNSQuestion(opcode).error, 'Unsupported DNS opcode');
  const counts = buildQuery(2);
  counts[5] = 2;
  assert.equal(dns.parseDNSQuestion(counts).error, 'Invalid DNS query section counts');
  assert.equal(dns.parseDNSQuestion(buildQuery(3).slice(0, 15)).error, 'Incomplete DNS question');
});

test('relay classifies a wrong-ID answer as dns-invalid and penalizes that upstream', async () => {
  const realFetch = globalThis.fetch;
  const query = buildQuery(0x4141);
  const forged = buildResponse(buildQuery(0x4142), { answers: [aRecord('6.6.6.6')] });
  const node = dns.createResolverNode('https://forged.test/dns-query');
  globalThis.fetch = async () => new Response(forged, {
    status: 200,
    headers: { 'content-type': 'application/dns-message' }
  });
  try {
    await assert.rejects(() => dns.relay(node, query, 0x4141, null));
    assert.deepEqual([node.fail, node.score, node.lastErrorKind], [1, 88, 'dns-invalid']);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('relay refuses an upstream whose declared length exceeds the DNS maximum', async () => {
  const realFetch = globalThis.fetch;
  const node = dns.createResolverNode('https://declared-large.test/dns-query');
  globalThis.fetch = async () => new Response(new Uint8Array(8), {
    status: 200,
    headers: { 'content-type': 'application/dns-message', 'content-length': '70000' }
  });
  try {
    await assert.rejects(() => dns.relay(node, buildQuery(0x4343), 0x4343, null));
    assert.equal(node.lastErrorKind, 'response-too-large');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('a body-stream failure during an upstream read is classified as a network failure', async () => {
  const realFetch = globalThis.fetch;
  const node = dns.createResolverNode('https://reset.test/dns-query');
  globalThis.fetch = async () => new Response(new ReadableStream({
    start(controller) { controller.error(new Error('connection reset')); }
  }), { status: 200, headers: { 'content-type': 'application/dns-message' } });
  try {
    await assert.rejects(() => dns.relay(node, buildQuery(0x4444), 0x4444, null));
    assert.deepEqual([node.lastErrorKind, node.lastError], ['network', 'connection reset']);
  } finally {
    globalThis.fetch = realFetch;
  }
});

const wwwName = [3, 0x77, 0x77, 0x77, 0];
const charString = (s) => [s.length, ...Buffer.from(s, 'ascii')];
function answerAccepted(type, rdata, rrClass = 1) {
  const query = buildQuery(0x5151);
  const response = buildResponse(query, { answers: [rr(compressedOwner(), type, rdata, 60, rrClass)] });
  return dns.validateDNSResponse(response.buffer, 0x5151, query).ok;
}
const svcParam = (key, value = []) => [key >> 8, key & 0xff, value.length >> 8, value.length & 0xff, ...value];
const svcbRdata = (priority = 1, ...params) => [priority >> 8, priority & 0xff, ...wwwName, ...params.flat()];

test('relay timeout also cancels a stalled upstream response-body stream', async () => {
  const realFetch = globalThis.fetch;
  const previousTimeout = dns.CONFIG.UPSTREAM_TIMEOUT_MS;
  dns.CONFIG.UPSTREAM_TIMEOUT_MS = 20;
  let bodyCancelled = false;
  const node = dns.createResolverNode('https://stalled-body.test/dns-query');
  globalThis.fetch = async () => new Response(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array([1, 2, 3])); },
    cancel() { bodyCancelled = true; }
  }), {
    status: 200,
    headers: { 'content-type': 'application/dns-message' }
  });
  try {
    await assert.rejects(() => dns.relay(node, buildQuery(0x4545), 0x4545, null));
    assert.equal(bodyCancelled, true, 'the response body reader must be cancelled at the upstream deadline');
    assert.deepEqual([node.timeout, node.fail, node.lastErrorKind], [1, 0, 'timeout']);
  } finally {
    globalThis.fetch = realFetch;
    dns.CONFIG.UPSTREAM_TIMEOUT_MS = previousTimeout;
  }
});

test('record-type validators accept well-formed RDATA and reject truncated or inconsistent RDATA', () => {
  const cases = [
    ['MINFO (14)', 14, [...wwwName, ...wwwName], [...wwwName]],
    ['RP (17)', 17, [...wwwName, ...wwwName], [...wwwName]],
    ['PX (26)', 26, [0, 10, ...wwwName, ...wwwName], [0, 10, ...wwwName]],
    ['NAPTR (35)', 35,
      [0, 10, 0, 20, ...charString('u'), ...charString('E2U+sip'), ...charString('!^.*$!sip:x!'), ...wwwName],
      [0, 10, 0, 20, ...charString('u')]],
    ['CAA (257)', 257, [0, 5, ...Buffer.from('issue'), ...Buffer.from('ca.test')], [0, 9, ...Buffer.from('issue')]],
    ['URI (256)', 256, [0, 1, 0, 2, ...Buffer.from('ftp://x')], [0, 1]],
    ['TLSA (52)', 52, [3, 1, 1, 0xaa, 0xbb], [3, 1]],
    ['SVCB (64)', 64, [0, 1, ...wwwName, 0, 1, 0, 3, 2, 104, 50, 0, 3, 0, 2, 1, 0xbb], [0, 1, ...wwwName, 0, 3, 0, 0, 0, 1, 0, 0]],
    ['HTTPS (65)', 65, [0, 1, ...wwwName], [0, 1]],
    ['NSEC3 (50)', 50, [1, 0, 0, 1, 0, 1, 0xaa, 0, 1, 0x40], [1, 0, 0, 1, 0, 1, 0xaa, 0, 5, 0x40]],
    ['NSEC3PARAM (51)', 51, [1, 0, 0, 1, 0], [1, 0, 0, 1, 0, 0xff]],
    ['DS (43)', 43, [0x12, 0x34, 0x08, 0x02, 0xaa, 0xbb], [0x12, 0x34, 0x08]]
  ];
  for (const [label, type, valid, invalid] of cases) {
    assert.equal(answerAccepted(type, valid), true, `${label}: well-formed RDATA must validate`);
    assert.equal(answerAccepted(type, invalid), false, `${label}: malformed RDATA must be rejected`);
  }
});

test('DNAME Target names reject DNS compression but remain valid targets for later pointers', () => {
  assert.equal(answerAccepted(39, [...wwwName]), true, 'DNAME accepts an uncompressed Target');
  assert.equal(answerAccepted(39, [0xc0, 0x0c]), false, 'DNAME rejects a compressed Target');

  const query = buildQuery(0x5353);
  const targetName = encodeName('alias.example');
  const dname = rr(compressedOwner(), 39, targetName);
  // The Target begins after the question, the DNAME owner, and its fixed RR header.
  const targetOffset = query.length + 2 + 10;
  const targetPointer = [0xc0 | ((targetOffset >> 8) & 0x3f), targetOffset & 0xff];
  const laterA = rr(targetPointer, 1, [192, 0, 2, 53]);
  const response = buildResponse(query, { answers: [dname, laterA] });
  assert.equal(dns.validateDNSResponse(response.buffer, 0x5353, query).ok, true);
});

test('SRV Target and NAPTR Replacement fields reject DNS compression', () => {
  const srvPrefix = [0x00, 0x00, 0x00, 0x05, 0x01, 0xbb];
  assert.equal(
    answerAccepted(33, [...srvPrefix, ...wwwName]),
    true,
    'SRV accepts an uncompressed Target'
  );
  assert.equal(
    answerAccepted(33, [...srvPrefix, 0xc0, 0x0c]),
    false,
    'SRV rejects a compressed Target'
  );

  const naptrPrefix = [
    0x00, 0x0a, 0x00, 0x14,
    ...charString('u'),
    ...charString('E2U+sip'),
    ...charString('!^.*$!sip:x!')
  ];
  assert.equal(
    answerAccepted(35, [...naptrPrefix, ...wwwName]),
    true,
    'NAPTR accepts an uncompressed Replacement'
  );
  assert.equal(
    answerAccepted(35, [...naptrPrefix, 0xc0, 0x0c]),
    false,
    'NAPTR rejects a compressed Replacement'
  );
});

test('RRSIG and NSEC RDATA names reject DNS compression', () => {
  const rrsigPrefix = rrsigRData().slice(0, 18);
  assert.equal(answerAccepted(46, rrsigRData()), true, 'RRSIG accepts an uncompressed signer name');
  assert.equal(
    answerAccepted(46, [...rrsigPrefix, 0xc0, 0x0c, 0xaa]),
    false,
    'RRSIG rejects a compressed signer name'
  );
  assert.equal(
    answerAccepted(24, [...rrsigPrefix, 0xc0, 0x0c, 0xaa]),
    true,
    'legacy SIG retains the compression permitted by RFC 2535'
  );
  assert.equal(answerAccepted(47, nsecRData()), true, 'NSEC accepts an uncompressed next-domain name');
  assert.equal(
    answerAccepted(47, [0xc0, 0x0c, 0x00, 0x01, 0x40]),
    false,
    'NSEC rejects a compressed next-domain name'
  );
});

test('SVCB and HTTPS records are restricted to the IN class (RFC 9460)', () => {
  for (const type of [64, 65]) {
    const validRdata = svcbRdata(1);
    assert.equal(answerAccepted(type, validRdata, 1), true, 'IN-class records remain valid');
    assert.equal(answerAccepted(type, validRdata, 3), false, 'CHAOS-class records are rejected');
    assert.equal(answerAccepted(type, validRdata, 4), false, 'HESIOD-class records are rejected');
  }
});

test('SVCB and HTTPS validate registered ServiceMode parameter wire formats', () => {
  const validAlpn = svcParam(1, [2, 0x68, 0x32]); // h2
  const validPort = svcParam(3, [0x01, 0xbb]);
  const validIPv4 = svcParam(4, [192, 0, 2, 1]);
  const validIPv6 = svcParam(6, Array(16).fill(0x20));
  const validMandatory = svcParam(0, [0, 1, 0, 3]); // alpn and port

  for (const type of [64, 65]) {
    assert.equal(answerAccepted(type, svcbRdata(1, validAlpn, validPort, validIPv4, validIPv6)), true);
    assert.equal(answerAccepted(type, svcbRdata(1, validMandatory, validAlpn, validPort)), true);
    assert.equal(answerAccepted(type, svcbRdata(1, validAlpn, svcParam(2))), true);
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(0xffff))), false, 'the reserved invalid SvcParamKey must be rejected');

    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(1))), false, 'alpn must contain at least one ID');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(1, [0]))), false, 'alpn IDs must not be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(1, [2, 0x68]))), false, 'alpn IDs must fit their value');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(2, [1]))), false, 'no-default-alpn must be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(2))), false, 'no-default-alpn requires alpn');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(3, [0x01]))), false, 'port must be exactly two octets');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(4))), false, 'ipv4hint must not be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(4, [192, 0, 2]))), false, 'ipv4hint must contain complete addresses');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(6, Array(15).fill(0x20)))), false, 'ipv6hint must contain complete addresses');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(0))), false, 'mandatory must not be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(0, [0, 3, 0]))), false, 'mandatory must contain whole 16-bit keys');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(0, [0, 3]))), false, 'mandatory keys must be present');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(0, [0, 0]), validAlpn)), false, 'mandatory must not list itself');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(0, [0, 3, 0, 1]), validAlpn, validPort)), false, 'mandatory keys must be strictly increasing');
  }

  // AliasMode ignores SvcParam semantics for both RR types, but retains the
  // common wire-format requirements: complete TLVs and strictly increasing keys.
  for (const type of [64, 65]) {
    assert.equal(
      answerAccepted(type, svcbRdata(0, svcParam(2, [1]), svcParam(3, [0x01]))),
      true,
      'AliasMode ignores registered parameter value semantics'
    );
    assert.equal(
      answerAccepted(type, svcbRdata(0, [0, 3, 0])),
      false,
      'AliasMode still requires a complete SvcParam header'
    );
    assert.equal(
      answerAccepted(type, svcbRdata(0, [0, 3, 0, 2, 1])),
      false,
      'AliasMode still requires the declared SvcParam value bytes'
    );
    assert.equal(
      answerAccepted(type, svcbRdata(0, svcParam(3, [0x01]), svcParam(2, [1]))),
      false,
      'AliasMode still requires strictly increasing SvcParam keys'
    );
  }
  // Unassigned extension keys remain opaque and forward-compatible.
  assert.equal(answerAccepted(64, svcbRdata(1, svcParam(65400, [1, 2, 3]))), true);
});

test('SVCB and HTTPS validate the newer IANA-registered ServiceMode parameters', () => {
  const knownEchContents = [
    1, 0x00, 0x20, // config_id and kem_id
    0, 1, 0xaa, // one-byte public key
    0, 4, 0, 1, 0, 1, // one HPKE cipher suite (KDF 1, AEAD 1)
    0, // maximum_name_length
    11, ...Buffer.from('example.com'), // public_name
    0, 0 // empty extensions vector
  ];
  const knownEchConfig = [
    0xfe, 0x0d, knownEchContents.length >> 8, knownEchContents.length & 0xff,
    ...knownEchContents
  ];
  const validEch = svcParam(5, [
    (knownEchConfig.length >> 8), knownEchConfig.length & 0xff, ...knownEchConfig
  ]);
  // An unknown ECHConfig version is opaque but still length-delimited.
  const futureEchConfig = [0x12, 0x34, 0, 0];
  const validFutureEch = svcParam(5, [0, futureEchConfig.length, ...futureEchConfig]);
  const validDohPath = svcParam(7, [...Buffer.from('/dns-query{?dns}')]);
  const validGroups = svcParam(9, [0, 29, 0, 23]);
  const validDocPath = svcParam(10, [3, 0x66, 0x6f, 0x6f, 2, 0x61, 0x62]);
  const validOots = svcParam(12, [4, 0x64, 0x6f, 0x35, 0x33, 100, 3, 0x64, 0x6f, 0x74, 50]);

  for (const type of [64, 65]) {
    assert.equal(answerAccepted(type, svcbRdata(1, validEch)), true, 'ech validates a complete known-version ECHConfig');
    assert.equal(answerAccepted(type, svcbRdata(1, validFutureEch)), true, 'unknown ECHConfig versions remain opaque');
    assert.equal(answerAccepted(type, svcbRdata(1, validDohPath)), true, 'dohpath accepts an absolute-path UTF-8 template containing dns');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-query%5B%5D{?dns}')]))), true, 'dohpath accepts percent-encoded square brackets as path data');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-query[bad]{?dns}')]))), false, 'dohpath rejects a raw left square bracket outside authority syntax');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-query]{?dns}')]))), false, 'dohpath rejects a raw right square bracket outside authority syntax');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-query{?dns}[bad]')]))), false, 'dohpath rejects raw square brackets in the query component');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('{/dns}')]))), true, 'dohpath accepts a leading slash expansion operator for its required dns variable');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('{/other}{?dns}')]))), false, 'an unrelated optional slash expansion cannot guarantee an absolute :path');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-查询{?dns}')] ))), true, 'dohpath accepts RFC 6570 IRI literal characters');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-\u{E1000}{?dns}')] ))), true, 'dohpath accepts the upper-plane RFC 6570 ucschar range');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from("/dns-query'{?dns}")] ))), false, 'dohpath rejects raw apostrophes outside RFC 6570 literal grammar');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-query{?dns}\ufdd0')] ))), false, 'dohpath rejects Unicode noncharacters outside RFC 6570 literal ranges');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-query{?dns}\u{E0000}')] ))), false, 'dohpath rejects the excluded U+E0000-E0FFF gap');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/\ufeffdns-query{?dns}')] ))), true, 'dohpath preserves a leading BOM that falls within RFC 6570 ucschar');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(8))), true, 'ohttp is a presence-only empty parameter');
    assert.equal(answerAccepted(type, svcbRdata(1, validGroups)), true, 'tls-supported-groups accepts unique 16-bit values');
    assert.equal(answerAccepted(type, svcbRdata(1, validDocPath)), true, 'docpath accepts length-prefixed path segments');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(10))), true, 'docpath permits the root path');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(11))), true, 'pvd is a presence-only empty parameter');
    assert.equal(answerAccepted(type, svcbRdata(1, validOots)), true, 'oots accepts unique ASCII transport identifiers and weights');

    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(5, [0, 4, 0xfe, 0x0d, 0, 0]))), false, 'known ECH version requires a valid ECHConfigContents');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(5, [0, 5, 0x12, 0x34, 0, 0]))), false, 'ECHConfigList length must match its contents');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(5, [0, 3, 0x12, 0x34, 0]))), false, 'ECHConfigList must contain a complete ECHConfig header');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, []))), false, 'dohpath cannot be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-query{?name}')]))), false, 'dohpath must contain the dns variable');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('https://example.test/{?dns}')]))), false, 'dohpath must be relative');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('dns-query{?dns}')]))), false, 'dohpath expansion must produce an absolute HTTP :path');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('{?dns}')]))), false, 'query-only dohpath templates do not produce an absolute HTTP :path');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [...Buffer.from('/dns-query{?dns')]))), false, 'dohpath URI-template expressions must close');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(7, [0xff]))), false, 'dohpath must be valid UTF-8');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(8, [1]))), false, 'ohttp must be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(9))), false, 'tls-supported-groups cannot be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(9, [0, 29, 0]))), false, 'tls-supported-groups must contain whole 16-bit values');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(9, [0, 29, 0, 29]))), false, 'tls-supported-groups cannot contain duplicates');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(10, [0]))), false, 'docpath segments cannot be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(10, [2, 0x61]))), false, 'docpath segments must fit their length octet');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(11, [1]))), false, 'pvd must be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(12))), false, 'oots must contain at least one entry');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(12, [0]))), false, 'oots protocol identifiers cannot be empty');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(12, [4, 0x64, 0x6f, 0x35, 0x33, 101]))), true, 'oots weights above 100 are clamped by receivers, not treated as malformed');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(12, [4, 0x64, 0x6f, 0x35, 0x33, 255]))), true, 'the full one-octet weight range remains structurally valid');
    assert.equal(answerAccepted(type, svcbRdata(1, svcParam(12, [1, 0x78, 1, 1, 0x78, 2]))), false, 'oots protocol identifiers cannot be duplicated');
  }

  // AliasMode ignores the semantics of every SvcParam, including the newer keys.
  for (const type of [64, 65]) {
    assert.equal(
      answerAccepted(type, svcbRdata(0, svcParam(5, [1]), svcParam(7, [0xff]), svcParam(8, [1]))),
      true,
      'AliasMode does not apply ServiceMode parameter validators'
    );
  }
});

test('SVCB and HTTPS TargetName fields reject DNS compression', () => {
  assert.equal(answerAccepted(64, [0x00, 0x01, ...wwwName]), true, 'SVCB accepts an uncompressed TargetName');
  assert.equal(answerAccepted(65, [0x00, 0x01, ...wwwName]), true, 'HTTPS accepts an uncompressed TargetName');
  assert.equal(answerAccepted(64, [0x00, 0x01, 0xc0, 0x0c]), false, 'SVCB rejects a compressed TargetName');
  assert.equal(answerAccepted(65, [0x00, 0x01, 0xc0, 0x0c]), false, 'HTTPS rejects a compressed TargetName');
});

test('uncompressed RDATA names remain valid compression targets for later records', () => {
  const query = buildQuery(0x5252);
  const targetName = encodeName('www.example.com');
  const svcb = rr(compressedOwner(), 64, [0x00, 0x01, ...targetName]);
  // Header + question + first RR owner + RR header + SvcPriority.
  const targetOffset = query.length + 2 + 10 + 2;
  const targetPointer = [0xc0 | (targetOffset >> 8), targetOffset & 0xff];
  const laterA = rr(targetPointer, 1, [192, 0, 2, 1]);
  const response = buildResponse(query, { answers: [svcb, laterA] });
  assert.equal(dns.validateDNSResponse(response.buffer, 0x5252, query).ok, true);
});

test('NSEC3 permits an empty type bitmap for empty non-terminals, while NSEC does not', () => {
  assert.equal(answerAccepted(47, [...wwwName]), false, 'NSEC requires at least one bitmap window');
  assert.equal(answerAccepted(50, [1, 0, 0, 1, 0, 1, 0xaa]), true,
    'RFC 6840 permits an empty NSEC3 bitmap for an empty non-terminal');
});

test('NSEC3 and NSEC3PARAM enforce defined flags and a non-empty next hash', () => {
  const nsec3 = (flags, hashLength = 1) => [1, flags, 0, 1, 0, hashLength, ...Array(hashLength).fill(0xaa)];
  assert.equal(answerAccepted(50, nsec3(0)), true, 'NSEC3 accepts zero flags');
  assert.equal(answerAccepted(50, nsec3(1)), true, 'NSEC3 accepts the Opt-Out flag');
  for (const flags of [0x02, 0x80, 0xff]) {
    assert.equal(answerAccepted(50, nsec3(flags)), false, `NSEC3 rejects reserved flag bits 0x${flags.toString(16)}`);
  }
  assert.equal(answerAccepted(50, nsec3(0, 0)), false, 'NSEC3 requires a 1-255-octet next hash');

  assert.equal(answerAccepted(51, [1, 0, 0, 1, 0]), true, 'NSEC3PARAM accepts zero flags');
  assert.equal(answerAccepted(51, [1, 1, 0, 1, 0]), false, 'NSEC3PARAM rejects the unused Opt-Out flag');
  assert.equal(answerAccepted(51, [1, 0x80, 0, 1, 0]), false, 'NSEC3PARAM rejects reserved flag bits');
});

test('NSEC and NSEC3 type bitmaps reject trailing zero octets', () => {
  assert.equal(answerAccepted(47, [...wwwName, 0, 1, 0x40]), true, 'NSEC accepts a canonical bitmap');
  assert.equal(answerAccepted(47, [...wwwName, 0, 1, 0]), false, 'NSEC rejects a zero final octet');
  assert.equal(answerAccepted(47, [...wwwName, 0, 2, 0x40, 0]), false, 'NSEC omits trailing zero octets');

  const nsec3 = (bitmap) => [1, 0, 0, 1, 0, 1, 0xaa, ...bitmap];
  assert.equal(answerAccepted(50, nsec3([0, 1, 0x40])), true, 'NSEC3 accepts a canonical bitmap');
  assert.equal(answerAccepted(50, nsec3([0, 1, 0])), false, 'NSEC3 rejects a zero final octet');
  assert.equal(answerAccepted(50, nsec3([0, 2, 0x40, 0])), false, 'NSEC3 omits trailing zero octets');
});

test('unknown record types stay opaque once their owner name and RDATA length are proven', () => {
  assert.equal(answerAccepted(65280, [1, 2, 3]), true);
});

test('CAA tags follow RFC 8659: 1-255 ASCII alphanumeric octets', () => {
  const caa = (tagBytes) => [0, tagBytes.length, ...tagBytes, 0x62];
  const ascii = (value) => [...Buffer.from(value, 'ascii')];
  assert.equal(answerAccepted(257, caa(ascii('i'))), true);
  assert.equal(answerAccepted(257, caa(ascii('a'.repeat(16)))), true, 'a 16-octet tag is valid');
  assert.equal(answerAccepted(257, caa(new Array(255).fill(0x61))), true, 'the one-octet length permits 255 octets');
  assert.equal(answerAccepted(257, caa([])), false, 'an empty tag is rejected');
  assert.equal(answerAccepted(257, caa(ascii('bad-tag'))), false, 'hyphens are not valid in the CAA RR tag field');
  assert.equal(answerAccepted(257, caa([0x69, 0x80])), false, 'non-ASCII tag octets are rejected');
});

test('DNS queries and upstream responses reject the reserved header Z bit', () => {
  const query = buildQuery(0x6161);
  const badQuery = Uint8Array.from(query);
  badQuery[3] |= 0x40;
  assert.equal(dns.parseDNSQuestion(badQuery).error, 'Reserved DNS flag bit is set');

  const goodResponse = buildResponse(query, { answers: [aRecord('1.2.3.4')] });
  const badResponse = Uint8Array.from(goodResponse);
  badResponse[3] |= 0x40;
  const validation = dns.validateDNSResponse(badResponse.buffer, 0x6161, query);
  assert.equal(validation.ok, false);
  assert.equal(validation.error, 'Reserved DNS flag bit is set');

  // The AD and CD flags are not the reserved Z bit and remain accepted.
  const dnssecFlags = Uint8Array.from(query);
  dnssecFlags[3] |= 0x30;
  assert.equal(dns.parseDNSQuestion(dnssecFlags).ok, true);
});

test('TXT RDATA must be one or more length-prefixed character-strings (RFC 1035 section 3.3.14)', () => {
  const txt = (...strings) => strings.flatMap((s) => [s.length, ...Buffer.from(s, 'ascii')]);
  assert.equal(answerAccepted(16, txt('v=spf1 -all')), true);
  assert.equal(answerAccepted(16, [...txt('a'), ...txt('')]), true, 'an empty character-string is valid');
  assert.equal(answerAccepted(16, []), false, 'RDATA with no character-string is rejected');
  assert.equal(answerAccepted(16, [5, 0x61, 0x62]), false, 'a string longer than RDATA is rejected');
});

test('OPT RDATA must be a sequence of complete options (RFC 6891 section 6.1.2)', () => {
  const query = buildQuery(0x5252);
  const withOpt = (rdata) => {
    const opt = [0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, rdata.length >> 8, rdata.length & 0xff, ...rdata];
    return dns.validateDNSResponse(buildResponse(query, { additional: [opt] }).buffer, 0x5252, query).ok;
  };
  assert.equal(withOpt([]), true);
  assert.equal(withOpt([0x00, 0x0c, 0x00, 0x02, 0x01, 0x02]), true, 'one complete option');
  assert.equal(withOpt([0x00, 0x0c, 0x00, 0x09, 0x01, 0x02]), false, 'an option length that overruns RDATA is rejected');
  assert.equal(withOpt([0x00, 0x0c, 0x00, 0x02, 0x01, 0x02, 0x00, 0x0c, 0x00]), false, 'a partial option header is rejected');
});

test('skipDNSName rejects a name cut off before its terminator and reserved label-length bits', () => {
  assert.equal(dns.skipDNSName(Uint8Array.from([1, 0x61]), 0), -1);
  assert.equal(dns.skipDNSName(Uint8Array.from([5, 0x61]), 0), -1);
  assert.equal(dns.skipDNSName(Uint8Array.from([0x40, 0x00]), 0), -1);
});

test('a truncated answer never beats a complete answer from a slower upstream', async () => {
  const realFetch = globalThis.fetch;
  const query = buildQuery(0x2828);
  const nodes = [dns.createResolverNode('https://tc/fast'), dns.createResolverNode('https://tc/full')];
  globalThis.fetch = async (url) => {
    const fast = String(url).endsWith('fast');
    await new Promise((resolve) => setTimeout(resolve, fast ? 0 : 40));
    const body = buildResponse(query, { answers: [aRecord(fast ? '1.1.1.1' : '2.2.2.2')] });
    if (fast) body[2] |= 0x02;
    return new Response(body, { status: 200, headers: { 'content-type': 'application/dns-message' } });
  };
  try {
    const result = await dns.resolveWithParallelRace(nodes, query, 0x2828);
    assert.equal(result.url, 'https://tc/full');
    assert.equal(new Uint8Array(result.body)[2] & 0x02, 0, 'the returned answer must not be truncated');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('a truncated answer is relayed only when no complete answer arrives', async () => {
  const realFetch = globalThis.fetch;
  const query = buildQuery(0x2929);
  const nodes = [dns.createResolverNode('https://tc-only/a'), dns.createResolverNode('https://tc-only/b')];
  globalThis.fetch = async () => {
    const body = buildResponse(query, { answers: [aRecord('3.3.3.3')] });
    body[2] |= 0x02;
    return new Response(body, { status: 200, headers: { 'content-type': 'application/dns-message' } });
  };
  try {
    const result = await dns.resolveWithParallelRace(nodes, query, 0x2929);
    assert.equal(result.rcode, 0);
    assert.equal(new Uint8Array(result.body)[2] & 0x02, 0x02);
    assert.equal(result.usable, true);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('degraded-answer ties are broken by upstream configuration order, not arrival order', () => {
  const [first, second] = dns.RESOLVER_NODES;
  const tied = () => ({ rcode: 5, latencyMs: 10 });
  assert.equal(dns.isBetterDegraded(tied(), first, tied(), second), true);
  assert.equal(dns.isBetterDegraded(tied(), second, tied(), first), false);
});

test('degraded-answer ties follow the supplied race order for custom upstreams', async () => {
  const realFetch = globalThis.fetch;
  const realNow = Date.now;
  const query = buildQuery(0x2a2a);
  const first = dns.createResolverNode('https://custom-race.test/first');
  const second = dns.createResolverNode('https://custom-race.test/second');
  Date.now = () => 1_000;
  globalThis.fetch = async (url) => {
    const firstConfigured = String(url).endsWith('/first');
    await new Promise((resolve) => setTimeout(resolve, firstConfigured ? 25 : 0));
    return new Response(buildResponse(query, { rcode: 5 }), {
      status: 200,
      headers: { 'content-type': 'application/dns-message' }
    });
  };
  try {
    const result = await dns.resolveWithParallelRace([first, second], query, 0x2a2a);
    assert.equal(result.url, first.url, 'the first configured upstream wins an exact tie even when it replies later');
  } finally {
    globalThis.fetch = realFetch;
    Date.now = realNow;
  }
});
test('parallel races track repeated resolver object references as separate attempts', async () => {
  const realFetch = globalThis.fetch;
  const realNow = Date.now;
  const query = buildQuery(0x2b2b);
  const repeatedNode = dns.createResolverNode('https://custom-race.test/repeated');
  let calls = 0;
  let completed = 0;
  Date.now = () => 1_000;
  globalThis.fetch = async () => {
    const attempt = calls++;
    await new Promise((resolve) => setTimeout(resolve, attempt === 0 ? 25 : 0));
    completed += 1;
    return new Response(buildResponse(query, { rcode: 5 }), {
      status: 200,
      headers: { 'content-type': 'application/dns-message' }
    });
  };
  try {
    const result = await dns.resolveWithParallelRace(
      [repeatedNode, repeatedNode], query, 0x2b2b
    );
    assert.equal(result.attempts, 2);
    assert.equal(calls, 2);
    assert.equal(completed, 2, 'the race must settle both attempts before selecting a degraded answer');
  } finally {
    globalThis.fetch = realFetch;
    Date.now = realNow;
  }
});

// Negative-caching rules as documented in README ("Two-level DNS cache").
test('a NOERROR answer with records and no SOA ignores authority NS TTLs (positive answers keep their answer TTL)', () => {
  const query = buildQuery(7);
  const nsAuthority = rr(compressedOwner(), 2, [0xc0, 0x0c], 10);
  const positive = buildResponse(query, { answers: [aRecord('1.2.3.4', 300)], authority: [nsAuthority] });
  assert.equal(cacheTTL(positive.buffer), 300);
  // NODATA without an SOA record cannot be negatively cached, whatever its authority TTLs are.
  const nodataNoSoa = buildResponse(query, { authority: [nsAuthority] });
  assert.equal(cacheTTL(nodataNoSoa.buffer), 0);
});

test('a top-bit TTL on an additional-section record is output as 0 but does not stop the answer being cached', () => {
  const query = buildQuery(7);
  const glue = aRecord('5.6.7.8', 0xffffffff);
  const response = buildResponse(query, { answers: [aRecord('1.2.3.4', 300)], additional: [glue] });
  assert.equal(cacheTTL(response.buffer), 300);
});

test('a NOERROR answer that also carries an SOA is capped by the SOA negative TTL', () => {
  const query = buildQuery(7);
  const withSoa = buildResponse(query, { answers: [aRecord('1.2.3.4', 300)], authority: [soaRecord(60, 30)] });
  assert.equal(cacheTTL(withSoa.buffer), 30);
});

// Equivalence of the optimized hot-path helpers with their reference forms, and the script-escaping round trip.

function seededBytes(seed, length) {
  let x = seed >>> 0;
  return Uint8Array.from({ length }, () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x >>> 24;
  });
}

test('localKeyFromNormalized is byte-for-byte the same key as String.fromCharCode.apply', () => {
  for (const length of [0, 1, 7, 8, 9, 15, 16, 17, 40, 255, 1000, 4096]) {
    const bytes = seededBytes(length + 1, length);
    assert.equal(dns.localKeyFromNormalized(bytes), String.fromCharCode.apply(null, bytes), `length ${length}`);
  }
});

test('edgeKeyFromNormalized is the first 128 bits of SHA-256 as lower-case hex', async () => {
  const { createHash } = await import('node:crypto');
  for (const length of [12, 33, 4096]) {
    const bytes = seededBytes(7 * length + 3, length);
    const expected = createHash('sha256').update(bytes).digest('hex').slice(0, 32);
    assert.equal(await dns.edgeKeyFromNormalized(bytes), expected, `length ${length}`);
  }
});

test('serializeForScript round-trips text that could close or open an inline script', () => {
  const value = {
    s: 'a</script><script>alert(1)</script>',
    c: 'x<!--y-->z',
    q: 'quote " and \' and \\ backslash',
    u: 'emoji 🛡️ and فارسی and 中文'
  };
  const text = dns.serializeForScript(value);
  assert.doesNotMatch(text, /<\//, 'no raw closing-tag sequence may reach the page');
  assert.doesNotMatch(text, /<!--/, 'no raw script-comment opener may reach the page');
  assert.deepEqual(JSON.parse(text), value);
});


test('setCache keeps stored bytes within MAX_CACHE_BYTES, evicts LRU, and never admits one oversized answer', () => {
  const previousBytes = dns.CONFIG.MAX_CACHE_BYTES;
  const previousEntries = dns.CONFIG.MAX_CACHE_ENTRIES;
  dns.clearLocalCache();
  dns.CONFIG.MAX_CACHE_BYTES = 100;
  dns.CONFIG.MAX_CACHE_ENTRIES = 512;
  try {
    dns.setCache('a', new ArrayBuffer(40), 60);
    dns.setCache('b', new ArrayBuffer(40), 60);
    assert.ok(dns.getCache('a'), 'a is the most recently used entry after this lookup');
    dns.setCache('c', new ArrayBuffer(40), 60);
    assert.equal(dns.getCache('b'), null, 'the least recently used entry is evicted first');
    assert.ok(dns.getCache('a'));
    assert.ok(dns.getCache('c'));
    assert.equal(dns.APP_STATE.cacheBytes, 80);
    dns.setCache('huge', new ArrayBuffer(101), 60);
    assert.equal(dns.getCache('huge'), null, 'an answer over the whole budget is not cached');
    assert.equal(dns.getCache('a').body.byteLength, 40, 'and it does not flush existing entries');
    assert.equal(dns.APP_STATE.cacheBytes, 80);
    dns.setCache('a', new ArrayBuffer(40), 60);
    assert.equal(dns.APP_STATE.cacheBytes, 80, 'replacing an entry must not double-count its bytes');
    dns.setCache('gone', new ArrayBuffer(10), 10, Date.now() - 11_000);
    assert.equal(dns.getCache('gone'), null);
    assert.equal(dns.APP_STATE.cacheBytes, 80, 'an expired entry releases its bytes');
  } finally {
    dns.clearLocalCache();
    dns.CONFIG.MAX_CACHE_BYTES = previousBytes;
    dns.CONFIG.MAX_CACHE_ENTRIES = previousEntries;
  }
});

// Regression tests: the byte counter stays in step with the cache, and the optimized base64url
// decoder returns exactly the bytes the reference decoder returns.

test('clearLocalCache empties the L1 cache and resets its byte counter together', () => {
  dns.clearLocalCache();
  dns.setCache('one', new ArrayBuffer(300), 60);
  dns.setCache('two', new ArrayBuffer(200), 60);
  assert.equal(dns.APP_STATE.cacheBytes, 500);
  dns.clearLocalCache();
  assert.equal(dns.APP_STATE.cache.size, 0);
  assert.equal(dns.APP_STATE.cacheBytes, 0, 'clearing must release the byte budget too');
});

test('decodeBase64Url round-trips the original bytes exactly for every length up to 4096 bytes', () => {
  for (let length = 1; length <= 4096; length++) {
    const bytes = seededBytes(length * 31 + 5, length);
    const encoded = Buffer.from(bytes).toString('base64url');
    const decoded = dns.decodeBase64Url(encoded);
    assert.equal(decoded.length, length, `length ${length}`);
    assert.deepEqual(decoded, bytes, `length ${length}`);
  }
});

test('decodeBase64Url rejects padding, impossible lengths and foreign characters with 400', () => {
  for (const bad of ['A', 'AB=', 'AAAA=', 'AB+/', 'A B', 'AAA*', 'A===']) {
    let caught = null;
    try { dns.decodeBase64Url(bad); } catch (err) { caught = err; }
    assert.ok(caught, `${JSON.stringify(bad)} must be rejected`);
    assert.equal(caught.status, 400, `${JSON.stringify(bad)} must carry status 400`);
  }
});

test('decodeBase64Url rejects non-zero unused pad bits instead of accepting aliases', () => {
  assert.deepEqual(dns.decodeBase64Url('AA'), Uint8Array.of(0));
  assert.deepEqual(dns.decodeBase64Url('AAA'), Uint8Array.of(0, 0));
  for (const bad of ['AB', 'AAC']) {
    assert.throws(() => dns.decodeBase64Url(bad), (err) => err?.status === 400, bad);
  }
});
