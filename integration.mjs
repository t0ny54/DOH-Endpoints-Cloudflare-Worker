import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import worker, { __internals as dns } from './Worker.js';
import { buildQuery as query, localKey, edgeKey, aRecord, soaRecord, rrsigRData, nsec3RData, readAuthorityRecords, rr, compressedOwner } from './test-helpers.mjs';
const PKG = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
const PKG_VERSION = PKG.version;
// package-lock.json repeats the version at the top level and on its root package entry; a release must bump both.
const LOCK = JSON.parse(readFileSync(new URL('./package-lock.json', import.meta.url), 'utf8'));
assert.equal(LOCK.version, PKG_VERSION, 'package-lock.json top-level version must match package.json');
assert.equal(LOCK.packages[''].version, PKG_VERSION, 'package-lock.json root package version must match package.json');
assert.equal(LOCK.packages[''].engines?.node, PKG.engines?.node, 'package-lock.json root Node.js engine must match package.json');
assert.equal(LOCK.packages['node_modules/wrangler']?.engines?.node, PKG.engines?.node, 'package.json Node.js engine must meet the locked Wrangler requirement');
// package.json pins ws through an override so the dev-only Wrangler toolchain resolves a patched release; the lock must agree.
assert.equal(LOCK.packages['node_modules/ws']?.version, PKG.overrides?.ws, 'the locked ws version must match its package.json override');
// A valid query padded to an exact size with an EDNS OPT record (RFC 7830 padding option).
function paddedQuery(id, name, total) {
  const base = [...query(id, name)];
  base[11] = 1;                             // one additional record
  const padLen = total - base.length - 15;  // OPT header (11 bytes) + option header (4 bytes)
  return Uint8Array.from([
    ...base,
    0, 0, 41, 0x10, 0x00, 0, 0, 0, 0,       // root owner, type OPT, class 4096, TTL 0
    ((padLen + 4) >> 8) & 255, (padLen + 4) & 255,
    0, 12, (padLen >> 8) & 255, padLen & 255, // option code 12 (padding), length
    ...new Array(padLen).fill(0)
  ]);
}
function nodataAnswerFor(q, soaTTL = 60, minimum = 30) {
  const questionEnd = dns.skipDNSName(q, 12) + 4;
  const b = [...q.slice(0, questionEnd)];
  b[2] = 0x81; b[3] = 0x80; // QR + RD + RA, NOERROR with no answer records.
  b[6] = 0; b[7] = 0;
  b[8] = 0; b[9] = 1; // one SOA in the authority section
  return Uint8Array.from([...b, ...soaRecord(soaTTL, minimum), ...q.slice(questionEnd)]);
}
function dnssecNodataAnswerFor(q) {
  const questionEnd = dns.skipDNSName(q, 12) + 4;
  const b = [...q.slice(0, questionEnd)];
  b[2] = 0x81; b[3] = 0x80; // QR + RD + RA, NOERROR with no answer records.
  b[6] = 0; b[7] = 0;
  const nsecRdata = [0x02, 0x6e, 0x73, 0x00, 0x00, 0x01, 0x40];
  const authority = [
    soaRecord(900, 86_400),
    rr(compressedOwner(), 47, nsecRdata, 120),
    rr(compressedOwner(), 50, nsec3RData(), 180),
    rr(compressedOwner(), 46, rrsigRData(6, 86_400), 86_400),
    rr(compressedOwner(), 46, rrsigRData(47, 86_400), 86_400),
    rr(compressedOwner(), 46, rrsigRData(50, 86_400), 60)
  ];
  b[8] = (authority.length >> 8) & 0xff;
  b[9] = authority.length & 0xff;
  return Uint8Array.from([...b, ...authority.flat(), ...q.slice(questionEnd)]);
}
function answerFor(q, ip='1.2.3.4', ttl=60, rcode=0) {
  // Queries may carry OPT in the additional section. A response must place its answer
  // records before that section, rather than blindly appending them after the query bytes.
  const questionEnd = dns.skipDNSName(q, 12) + 4;
  const b = [...q.slice(0, questionEnd)];
  b[2]=0x81; b[3]=rcode;
  const answers = rcode === 0 ? aRecord(ip, ttl) : [];
  b[6] = 0;
  b[7] = answers.length ? 1 : 0;
  return Uint8Array.from([...b, ...answers, ...q.slice(questionEnd)]);
}
let upstreamCalls = 0;
let upstreamTTL = 60;
let mode = 'ok';
const cacheStore = new Map();
globalThis.caches = { default: {
  async match(req) { return cacheStore.get(req.url)?.clone(); },
  async put(req, res) { cacheStore.set(req.url, res.clone()); }
}};
globalThis.fetch = async (_url, opts={}) => {
  upstreamCalls++;
  const body = new Uint8Array(opts.body);
  if (mode === 'fail') throw new Error('upstream down');
  if (mode === 'timeout') {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(resolve, 5_000);
      opts.signal?.addEventListener('abort', () => {
        clearTimeout(timer);
        reject(new DOMException('Aborted', 'AbortError'));
      }, { once: true });
    });
  }
  if (mode === 'slow') await new Promise(r=>setTimeout(r,80));
  if (mode === 'http-error') {
    return new Response('upstream error page', {
      status: 503,
      headers: {'content-type':'text/plain; charset=utf-8'}
    });
  }
  if (mode === 'bad-content-type') {
    return new Response('<html>not dns</html>', {
      status: 200,
      headers: {'content-type':'text/html'}
    });
  }
  if (mode === 'oversized-chunked') {
    return new Response(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array(60_000));
          controller.enqueue(new Uint8Array(6_000));
          controller.close();
        }
      }),
      {status:200, headers:{'content-type':'application/dns-message'}}
    );
  }
  const response = mode === 'nodata'
    ? nodataAnswerFor(body, 60, 30)
    : mode === 'dnssec-nodata'
      ? dnssecNodataAnswerFor(body)
      : answerFor(body, '1.2.3.4', upstreamTTL, mode === 'servfail' ? 2 : 0);
  return new Response(response, {status:200, headers:{'content-type':'application/dns-message'}});
};
const rateOK = { DNS_RATE_LIMITER: { limit: async()=>({success:true}) } };
const req = (path, opts={}) => new Request('https://dns.example.test'+path, opts);
let r = await worker.fetch(req('/')); assert.equal(r.status,200); const rootHtml = await r.text(); assert.match(rootHtml, /DNS over HTTPS/);
assert.match(rootHtml, /id="linkInp" value="https:\/\/dns\.example\.test\/dns-query"/);
// Plain-HTTP origins (wrangler dev) must advertise http, not a broken https URL.
assert.match(await (await worker.fetch(new Request('http://127.0.0.1:8797/'))).text(), /id="linkInp" value="http:\/\/127\.0\.0\.1:8797\/dns-query"/);
r = await worker.fetch(req('/health')); assert.equal(r.status,200); const healthBody = await r.json(); assert.equal(healthBody.version,PKG_VERSION);
assert.equal(typeof healthBody.cacheBytes,'number'); assert.ok(healthBody.cacheBytes<=healthBody.cache.localMaxBytes);
r = await worker.fetch(req('/missing')); assert.equal(r.status,404);
// Read-only endpoints reject every method except GET and HEAD, and advertise the allowed set.
for (const [path, method] of [['/health','POST'],['/','PUT'],['/index.html','DELETE']]) {
  r = await worker.fetch(req(path,{method})); assert.equal(r.status,405,`${method} ${path}`);
  assert.equal(r.headers.get('allow'),'GET, HEAD',`${method} ${path}`);
  assert.equal(r.headers.get('x-content-type-options'),'nosniff',`${method} ${path}`);
}
r = await worker.fetch(req('/health',{method:'HEAD'}));
assert.equal(r.status,200); assert.equal(r.body,null,'HEAD /health must not return a body');
assert.equal(r.headers.get('content-type'),'application/json; charset=utf-8');
assert.equal(r.headers.get('cache-control'),'no-store');
r = await worker.fetch(req('/',{method:'HEAD'}));
assert.equal(r.status,200); assert.equal(r.body,null,'HEAD / must not return a body');
assert.match(r.headers.get('content-type') || '', /^text\/html/i);
assert.ok(r.headers.get('content-security-policy'),'HEAD / must retain the GET security headers');
r = await worker.fetch(req('/index.html',{method:'HEAD'}));
assert.equal(r.status,200); assert.equal(r.body,null,'HEAD /index.html must not return a body');
// Disallowed methods are rejected before the rate-limit binding is consulted; a parsed-but-invalid POST still is.
{
  let limiterCalls=0;
  const countingEnv={DNS_RATE_LIMITER:{limit:async()=>{limiterCalls++; return {success:true};}}};
  r=await worker.fetch(req('/dns-query',{method:'PUT',headers:{'CF-Connecting-IP':'method-first'}}),countingEnv);
  assert.equal(r.status,405); assert.equal(limiterCalls,0);
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'method-first','content-type':'text/plain'},body:query(0x1234,'example.com')}),countingEnv);
  assert.equal(r.status,415); assert.equal(limiterCalls,1);
}
const q1 = query(0x1234,'example.com');
r = await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'3','content-type':'application/dns-message'},body:new Uint8Array([1,2])}), rateOK); assert.equal(r.status,400);
upstreamCalls=0; mode='ok';
const ctx = { jobs: [], waitUntil(p){ this.jobs.push(p); } };
r = await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'4','content-type':'application/dns-message'},body:q1}), rateOK, ctx);
await Promise.all(ctx.jobs); assert.equal(r.status,200); assert.equal(r.headers.get('content-type'),'application/dns-message');
let out = new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x1234); assert.equal(upstreamCalls,3); assert.equal(r.headers.get('x-edge-cache'),'MISS');
r = await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'5','content-type':'application/dns-message'},body:query(0x5678,'EXAMPLE.COM')}), rateOK); assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'L1-HIT'); assert.equal(upstreamCalls,3);
out=new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x5678);
const b64=Buffer.from(query(0x9abc,'example.com')).toString('base64url');
r = await worker.fetch(req('/dns-query?dns='+b64,{method:'GET',headers:{'CF-Connecting-IP':'6'}}), rateOK); assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'L1-HIT');
out=new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x9abc);
assert.ok(cacheStore.size >= 1);
// RFC 2308 negative responses must advertise min(SOA RR TTL, SOA.MINIMUM) on the wire.
{
  const realNow = Date.now;
  const realFetch = globalThis.fetch;
  const baseNow = realNow();
  let advanced = false;
  Date.now = () => baseNow + (advanced ? 5_500 : 0);
  globalThis.fetch = async (...args) => {
    advanced = true;
    return realFetch(...args);
  };
  try {
    mode = 'nodata'; upstreamCalls = 0;
    dns.clearLocalCache(); cacheStore.clear();
    const negativeQuery = query(0x5680, 'negative-ttl.example');
    const negativeCtx = { jobs: [], waitUntil(p) { this.jobs.push(p); } };
    const miss = await worker.fetch(req('/dns-query', {
      method: 'POST',
      headers: { 'CF-Connecting-IP': 'negative-ttl-miss', 'content-type': 'application/dns-message' },
      body: negativeQuery
    }), rateOK, negativeCtx);
    await Promise.all(negativeCtx.jobs);
    assert.equal(miss.status, 200);
    const missBytes = new Uint8Array(await miss.arrayBuffer());
    const questionEnd = dns.skipDNSName(missBytes, 12) + 4;
    const missSOA = dns.readResourceRecord(missBytes, questionEnd);
    assert.equal(missSOA.type, 6);
    assert.equal(missSOA.ttl, 24,
      'MISS must clamp SOA TTL 60 to MINIMUM 30, then age 5.5 seconds');
    assert.equal(cacheStore.size, 1, 'the SOA-backed NODATA response should be eligible for L2');

    dns.clearLocalCache();
    const replay = await worker.fetch(req('/dns-query', {
      method: 'POST',
      headers: { 'CF-Connecting-IP': 'negative-ttl-l2', 'content-type': 'application/dns-message' },
      body: query(0x5681, 'negative-ttl.example')
    }), rateOK);
    assert.equal(replay.headers.get('x-cache'), 'L2-HIT');
    const replayBytes = new Uint8Array(await replay.arrayBuffer());
    const replaySOA = dns.readResourceRecord(replayBytes, dns.skipDNSName(replayBytes, 12) + 4);
    assert.equal(replaySOA.ttl, 24,
      'L2 replay must preserve the SOA negative TTL cap and original response age');
  } finally {
    Date.now = realNow;
    globalThis.fetch = realFetch;
    mode = 'ok';
    dns.clearLocalCache(); cacheStore.clear();
  }
}
// RFC 9077 caps negative NSEC/NSEC3 proof TTLs to min(SOA TTL, SOA.MINIMUM).
// RFC 4034 requires each covering RRSIG TTL to match the covered RRset.
{
  const realNow = Date.now;
  const realFetch = globalThis.fetch;
  const baseNow = realNow();
  let advanced = false;
  Date.now = () => baseNow + (advanced ? 5_500 : 0);
  globalThis.fetch = async (...args) => {
    advanced = true;
    return realFetch(...args);
  };
  try {
    mode = 'dnssec-nodata'; upstreamCalls = 0;
    dns.clearLocalCache(); cacheStore.clear();
    const proofQuery = query(0x5682, 'dnssec-negative-ttl.example');
    const proofCtx = { jobs: [], waitUntil(p) { this.jobs.push(p); } };
    const miss = await worker.fetch(req('/dns-query', {
      method: 'POST',
      headers: { 'CF-Connecting-IP': 'dnssec-negative-miss', 'content-type': 'application/dns-message' },
      body: proofQuery
    }), rateOK, proofCtx);
    await Promise.all(proofCtx.jobs);
    assert.equal(miss.status, 200);
    const readAuthority = async (response) => readAuthorityRecords(new Uint8Array(await response.arrayBuffer()));
    const expected = [
      { type: 6, ttl: 894 },
      { type: 47, ttl: 114 },
      { type: 50, ttl: 54 },
      { type: 46, ttl: 894 },
      { type: 46, ttl: 114 },
      { type: 46, ttl: 54 }
    ];
    assert.deepEqual(await readAuthority(miss), expected,
      'MISS must cap negative proofs, match each covering RRSIG to its RRset, and age by 5.5 seconds');
    assert.equal(cacheStore.size, 1, 'DNSSEC-backed NODATA should remain eligible for L2');

    dns.clearLocalCache();
    const replay = await worker.fetch(req('/dns-query', {
      method: 'POST',
      headers: { 'CF-Connecting-IP': 'dnssec-negative-l2', 'content-type': 'application/dns-message' },
      body: query(0x5683, 'dnssec-negative-ttl.example')
    }), rateOK);
    assert.equal(replay.headers.get('x-cache'), 'L2-HIT');
    assert.deepEqual(await readAuthority(replay), expected,
      'L2 replay must preserve per-RRset proof/signature TTL equality and the original age');
  } finally {
    Date.now = realNow;
    globalThis.fetch = realFetch;
    mode = 'ok';
    dns.clearLocalCache(); cacheStore.clear();
  }
}
// L2 Cache-Control counts down from the upstream-race start, including fractional seconds.
{
  const realNow = Date.now;
  const realFetch = globalThis.fetch;
  const baseNow = realNow();
  let clockOffset = 0;
  let advanced = false;
  Date.now = () => baseNow + clockOffset;
  try {
    for (const [elapsedMs, expectedMaxAge, suffix] of [
      [5_000, 55, 'whole'],
      [5_500, 54, 'fractional']
    ]) {
      clockOffset = 0;
      advanced = false;
      globalThis.fetch = async (...args) => {
        if (!advanced) {
          advanced = true;
          clockOffset = elapsedMs;
        }
        return realFetch(...args);
      };
      mode='ok'; upstreamTTL=60; upstreamCalls=0;
      dns.clearLocalCache(); cacheStore.clear();
      const ttlCtx={jobs:[],waitUntil(p){this.jobs.push(p)}};
      const ttlQuery=query(0x1235,`aged-l2-${suffix}.example`);
      const ttlResponse=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':`aged-l2-${suffix}`,'content-type':'application/dns-message'},body:ttlQuery}),rateOK,ttlCtx);
      await Promise.all(ttlCtx.jobs);
      assert.equal(ttlResponse.status,200);
      const missBytes=new Uint8Array(await ttlResponse.arrayBuffer());
      const missAnswerStart=dns.skipDNSName(missBytes,12)+4;
      assert.equal(new DataView(missBytes.buffer,missBytes.byteOffset,missBytes.byteLength).getUint32(missAnswerStart+6),expectedMaxAge,
        'the initial MISS response must advertise only the exact whole seconds remaining');
      assert.equal(cacheStore.size,1);
      const storedL2=[...cacheStore.values()][0];
      assert.equal(storedL2.headers.get('cache-control'),`public, s-maxage=${expectedMaxAge}`);
      assert.equal(storedL2.headers.get('x-doh-ttl'),'60','metadata must retain the original DNS TTL');
      dns.clearLocalCache();
      const l2Query=query(0x1236,`aged-l2-${suffix}.example`);
      const l2Response=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':`aged-l2-${suffix}-replay`,'content-type':'application/dns-message'},body:l2Query}),rateOK);
      assert.equal(l2Response.headers.get('x-cache'),'L2-HIT','clearing L1 must exercise the L2 aging path');
      const l2Bytes=new Uint8Array(await l2Response.arrayBuffer());
      const l2AnswerStart=dns.skipDNSName(l2Bytes,12)+4;
      assert.equal(new DataView(l2Bytes.buffer,l2Bytes.byteOffset,l2Bytes.byteLength).getUint32(l2AnswerStart+6),expectedMaxAge,
        'L2 replay must advertise the same exact remaining TTL as the MISS response');
    }
  } finally {
    Date.now = realNow;
    globalThis.fetch = realFetch;
    dns.clearLocalCache(); cacheStore.clear();
  }
}
const limiterIP='rate-test';
let saw429=false;
for(let i=0;i<101;i++) {
  const rr=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':limiterIP,'content-type':'application/dns-message'},body:q1}));
  if(i===100) saw429=rr.status===429;
}
assert.equal(saw429,true);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'native','content-type':'application/dns-message'},body:q1}),{DNS_RATE_LIMITER:{limit:async()=>({success:false})}}); assert.equal(r.status,429);
mode='fail';
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'fail1','content-type':'application/dns-message'},body:query(0x2222,'failure.example')})); assert.equal(r.status,502); assert.equal(r.headers.get('x-upstreams'),'3');
const healthAfterFail=await (await worker.fetch(req('/health'))).json();
assert.ok(healthAfterFail.upstreams.every(u=>u.lastErrorKind==='network'));
const huge='A'.repeat(5463); r=await worker.fetch(req('/dns-query?dns='+huge,{method:'GET',headers:{'CF-Connecting-IP':'huge'}}), rateOK); assert.equal(r.status,413);
r=await worker.fetch(req('/dns-query?dns=%%%',{method:'GET',headers:{'CF-Connecting-IP':'badb64'}}), rateOK); assert.equal(r.status,400);
// GET size boundary: the longest accepted payload is 4,096 bytes (5,462 characters); one byte more is rejected.
{
  // Run the accepted case against a healthy upstream so it proves a full resolve, not just the absence of 413/400.
  mode='ok'; upstreamCalls=0; dns.clearLocalCache(); cacheStore.clear();
  const maxB64 = Buffer.from(paddedQuery(0x7790, 'boundary.example', 4096)).toString('base64url');
  assert.equal(maxB64.length, 5462);
  r = await worker.fetch(req('/dns-query?dns='+maxB64,{method:'GET',headers:{'CF-Connecting-IP':'max-get'}}), rateOK);
  assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'MISS');
  out=new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x7790);
  assert.equal(cacheStore.size,0,'a response with OPT must not be written to the L2 Cache API');
  assert.equal(dns.APP_STATE.cache.size,0,'a response with OPT must not enter the L1 cache');
  const repeatB64 = Buffer.from(paddedQuery(0x7792, 'boundary.example', 4096)).toString('base64url');
  r = await worker.fetch(req('/dns-query?dns='+repeatB64,{method:'GET',headers:{'CF-Connecting-IP':'max-get-repeat'}}), rateOK);
  assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'MISS');
  assert.equal(upstreamCalls,6,'a repeat OPT query must resolve upstream instead of hitting either cache');
  const overB64 = Buffer.from(paddedQuery(0x7791, 'boundary.example', 4097)).toString('base64url');
  r = await worker.fetch(req('/dns-query?dns='+overB64,{method:'GET',headers:{'CF-Connecting-IP':'over-get'}}), rateOK);
  assert.equal(r.status,413);
}
mode='slow'; upstreamCalls=0;
const coalesceQ=query(0x3333,'coalesce.example');
const p1=worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'c1','content-type':'application/dns-message'},body:coalesceQ}),rateOK);
const p2=worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'c2','content-type':'application/dns-message'},body:coalesceQ}),rateOK);
const [c1,c2]=await Promise.all([p1,p2]);
assert.equal(c1.status,200); assert.equal(c2.status,200);
assert.ok([c1.headers.get('x-cache'),c2.headers.get('x-cache')].includes('COALESCED'));
assert.equal(upstreamCalls,3);
mode='ok'; upstreamCalls=0;
const previousCacheEntries=dns.CONFIG.MAX_CACHE_ENTRIES; dns.CONFIG.MAX_CACHE_ENTRIES=1;
const evictQ=query(0x4444,'evict.example');
const evictCtx={jobs:[],waitUntil(p){this.jobs.push(p)}};
let er=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'e1','content-type':'application/dns-message'},body:evictQ}),rateOK,evictCtx);
await Promise.all(evictCtx.jobs); assert.equal(er.status,200);
const l2Ctx={jobs:[],waitUntil(p){this.jobs.push(p)}};
er=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'e2','content-type':'application/dns-message'},body:query(0x5555,'another.example')}),rateOK,l2Ctx);
await Promise.all(l2Ctx.jobs); assert.equal(er.status,200);
const beforeL2=upstreamCalls;
er=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'e3','content-type':'application/dns-message'},body:query(0x6666,'evict.example')}),rateOK);
assert.equal(er.status,200); assert.equal(er.headers.get('x-cache'),'L2-HIT'); assert.equal(upstreamCalls,beforeL2);
dns.CONFIG.MAX_CACHE_ENTRIES=previousCacheEntries;
mode='http-error'; upstreamCalls=0;
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'http-error','content-type':'application/dns-message'},body:query(0x7777,'http-error.example')}),rateOK);
assert.equal(r.status,502); assert.equal(r.headers.get('x-upstreams'),'3');
const healthAfterHttp=await (await worker.fetch(req('/health'))).json();
assert.ok(healthAfterHttp.upstreams.every(u=>u.lastErrorKind==='http'));
mode='bad-content-type'; upstreamCalls=0;
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'content-type','content-type':'application/dns-message'},body:query(0x7778,'content-type.example')}),rateOK);
assert.equal(r.status,502); assert.equal(r.headers.get('x-upstreams'),'3');
mode='oversized-chunked'; upstreamCalls=0;
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'chunked-large','content-type':'application/dns-message'},body:query(0x7779,'chunked-large.example')}),rateOK);
assert.equal(r.status,502); assert.equal(r.headers.get('x-upstreams'),'3');
const previousTimeout= dns.CONFIG.UPSTREAM_TIMEOUT_MS;
dns.CONFIG.UPSTREAM_TIMEOUT_MS=25;
mode='timeout'; upstreamCalls=0;
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'timeout-class','content-type':'application/dns-message'},body:query(0x7780,'timeout-class.example')}),rateOK);
assert.equal(r.status,502); assert.equal(r.headers.get('x-upstreams'),'3');
assert.ok(dns.APP_STATE.inflight.size === 0);
dns.CONFIG.UPSTREAM_TIMEOUT_MS=previousTimeout;
mode='ok'; dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0;
const expiredQuery=query(0x7781,'expired-l2.example');
const expiredKey=await edgeKey(expiredQuery);
const expiredBody = answerFor(expiredQuery,'8.8.8.8',60);
expiredBody[0]=0; expiredBody[1]=0;
cacheStore.set(`https://dns.example.test/__doh-cache/v1/${expiredKey}`, new Response(
  expiredBody,
  {
    status:200,
    headers:{
      'content-type':'application/dns-message',
      'x-doh-stored-at':String(Date.now()-120_000),
      'x-doh-ttl':'30'
    }
  }
));
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'expired-l2','content-type':'application/dns-message'},body:expiredQuery}),rateOK);
assert.equal(r.status,200); assert.notEqual(r.headers.get('x-cache'),'L2-HIT'); assert.equal(upstreamCalls,3);
const realCacheGlobal=globalThis.caches;
globalThis.caches={default:{
  async match(){throw new Error('Cache match failed');},
  async put(){throw new Error('Cache put failed');}
}};
dns.clearLocalCache(); upstreamCalls=0; mode='ok';
const cacheFailQ=query(0x7782,'cache-failure.example');
const cacheFailCtx={jobs:[],waitUntil(p){this.jobs.push(p)}};
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'cache-failure','content-type':'application/dns-message'},body:cacheFailQ}),rateOK,cacheFailCtx);
assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'MISS');
await Promise.all(cacheFailCtx.jobs);
globalThis.caches=realCacheGlobal;
// L2 persistence is optional: a malformed execution-context waitUntil hook must not
// convert a valid upstream DNS response into a 502 after resolution has succeeded.
for (const [label, brokenCtx] of [
  ['throwing method', { waitUntil() { throw new Error('waitUntil failed'); } }],
  ['throwing getter', Object.defineProperty({}, 'waitUntil', {
    get() { throw new Error('waitUntil getter failed'); }
  })]
]) {
  dns.clearLocalCache();
  const waitUntilQuery=query(label === 'throwing method' ? 0x7787 : 0x7788, `${label.replaceAll(' ', '-')}.example`);
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':`waituntil-${label}`,'content-type':'application/dns-message'},body:waitUntilQuery}),rateOK,brokenCtx);
  assert.equal(r.status,200,`${label} must not fail an otherwise successful DNS request`);
  const waitUntilResponse=new Uint8Array(await r.arrayBuffer());
  assert.equal((waitUntilResponse[0]<<8)|waitUntilResponse[1],(waitUntilQuery[0]<<8)|waitUntilQuery[1]);
}
const previousRateMax=dns.CONFIG.RATE_LIMIT_MAX_REQUESTS;
dns.CONFIG.RATE_LIMIT_MAX_REQUESTS=1;
dns.APP_STATE.throttle.clear();
const malformedLimiter={DNS_RATE_LIMITER:{limit:async()=>({})}};
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'malformed-limiter','content-type':'application/dns-message'},body:query(0x7783,'limiter-malformed.example')}),malformedLimiter);
assert.equal(r.status,200);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'malformed-limiter','content-type':'application/dns-message'},body:query(0x7784,'limiter-malformed.example')}),malformedLimiter);
assert.equal(r.status,429);
const throwingLimiter={DNS_RATE_LIMITER:{limit:async()=>{throw new Error('binding exploded')}}};
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'throw-limiter','content-type':'application/dns-message'},body:query(0x7785,'limiter-throw.example')}),throwingLimiter);
assert.equal(r.status,200);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'throw-limiter','content-type':'application/dns-message'},body:query(0x7786,'limiter-throw.example')}),throwingLimiter);
assert.equal(r.status,429);
const throwingBindingGetter={get DNS_RATE_LIMITER(){throw new Error('binding getter exploded')}};
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'getter-limiter','content-type':'application/dns-message'},body:query(0x7789,'limiter-getter.example')}),throwingBindingGetter);
assert.equal(r.status,200);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'getter-limiter','content-type':'application/dns-message'},body:query(0x778a,'limiter-getter.example')}),throwingBindingGetter);
assert.equal(r.status,429);
const throwingLimitGetter={DNS_RATE_LIMITER:Object.defineProperty({},'limit',{get(){throw new Error('limit getter exploded')}})};
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'limit-getter','content-type':'application/dns-message'},body:query(0x778b,'limiter-limit-getter.example')}),throwingLimitGetter);
assert.equal(r.status,200);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'limit-getter','content-type':'application/dns-message'},body:query(0x778c,'limiter-limit-getter.example')}),throwingLimitGetter);
assert.equal(r.status,429);
dns.CONFIG.RATE_LIMIT_MAX_REQUESTS=previousRateMax;
dns.APP_STATE.throttle.clear();
const previousInflightMax=dns.CONFIG.MAX_INFLIGHT_ENTRIES;
dns.CONFIG.MAX_INFLIGHT_ENTRIES=1;
dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0; mode='slow';
const inflightQ=query(0x7787,'inflight-full-a.example');
const firstP=worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'inflight-a','content-type':'application/dns-message'},body:inflightQ}),rateOK);
for(let waited=0;waited<2000 && dns.APP_STATE.inflight.size===0;waited+=5) await new Promise(resolve=>setTimeout(resolve,5));
assert.equal(dns.APP_STATE.inflight.size,1);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'inflight-b','content-type':'application/dns-message'},body:query(0x7788,'inflight-full-b.example')}),rateOK);
assert.equal(r.status,503);
const firstResult=await firstP;
assert.equal(firstResult.status,200);
assert.equal(dns.APP_STATE.inflight.size,0);
dns.CONFIG.MAX_INFLIGHT_ENTRIES=previousInflightMax;
dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0; mode='servfail';
const degradedQ=query(0x7789,'degraded.example');
for (const run of [1,2]) {
  const degradedCtx={jobs:[],waitUntil(p){this.jobs.push(p)}};
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'degraded','content-type':'application/dns-message'},body:degradedQ}),rateOK,degradedCtx);
  await Promise.all(degradedCtx.jobs);
  assert.equal(r.status,200);
  assert.equal(r.headers.get('x-dns-degraded'),'1');
  assert.equal(r.headers.get('x-cache'),'MISS');
  assert.equal(r.headers.get('x-upstreams'),'3');
  out=new Uint8Array(await r.arrayBuffer());
  assert.equal((out[0]<<8)|out[1],0x7789);
  assert.equal(out[3]&0x0f,2);
  assert.equal(upstreamCalls,3*run);
}
assert.equal(dns.APP_STATE.cache.size,0);
assert.equal(cacheStore.size,0);
assert.equal(dns.APP_STATE.inflight.size,0);
mode='ok'; dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0;
const chunkedBody=new ReadableStream({start(controller){controller.enqueue(new Uint8Array(3000));controller.enqueue(new Uint8Array(3000));controller.close();}});
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'client-chunked','content-type':'application/dns-message'},body:chunkedBody,duplex:'half'}),rateOK);
assert.equal(r.status,413);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'client-length','content-type':'application/dns-message','content-length':'4097'},body:new Uint8Array(10)}),rateOK);
assert.equal(r.status,413);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'client-empty','content-type':'application/dns-message'}}),rateOK);
assert.equal(r.status,400); assert.equal(upstreamCalls,0);
// A message shorter than the DNS header is refused before any cache lookup or upstream work.
upstreamCalls=0;
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'short-packet','content-type':'application/dns-message'},body:new Uint8Array(11)}),rateOK);
assert.equal(r.status,400); assert.equal(await r.text(),'DNS message too short'); assert.equal(upstreamCalls,0);
const malformedL2Q=query(0x778a,'malformed-l2.example');
const malformedL2Key=await edgeKey(malformedL2Q);
cacheStore.set(`https://dns.example.test/__doh-cache/v1/${malformedL2Key}`, new Response(answerFor(malformedL2Q,'8.8.4.4',60),{status:200,headers:{'content-type':'application/dns-message'}}));
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'malformed-l2','content-type':'application/dns-message'},body:malformedL2Q}),rateOK);
assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'MISS'); assert.equal(upstreamCalls,3);
// Valid-looking L2 metadata must not make a response for another question cacheable.
dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0; mode='ok';
const expectedL2Q=query(0x778d,'expected-l2.example');
const wrongQuestion= query(0,'wrong-question.example');
const wrongQuestionBody=answerFor(wrongQuestion,'8.8.4.4',60);
wrongQuestionBody[0]=0; wrongQuestionBody[1]=0;
const expectedL2Key=await edgeKey(expectedL2Q);
cacheStore.set(`https://dns.example.test/__doh-cache/v1/${expectedL2Key}`,new Response(wrongQuestionBody,{
  status:200,
  headers:{
    'content-type':'application/dns-message',
    'x-doh-stored-at':String(Date.now()),
    'x-doh-ttl':'60'
  }
}));
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'wrong-question-l2','content-type':'application/dns-message'},body:expectedL2Q}),rateOK);
assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'MISS'); assert.equal(upstreamCalls,3);
out=new Uint8Array(await r.arrayBuffer());
assert.equal(dns.validateDNSResponse(out.buffer,(out[0]<<8)|out[1],expectedL2Q).ok,true);
dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0; mode='slow';
const sharedQ=query(0x778b,'coalesced-headers.example');
const sharedCalls=[0,1].map((n)=>worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'shared'+n,'content-type':'application/dns-message'},body:sharedQ}),rateOK));
const sharedResponses=await Promise.all(sharedCalls);
const coalesced=sharedResponses.find((x)=>x.headers.get('x-cache')==='COALESCED');
assert.ok(coalesced);
assert.equal(coalesced.headers.get('x-upstreams'),'0');
assert.equal(coalesced.headers.get('x-edge-cache'),'SKIP');
assert.ok(coalesced.headers.get('x-winner'));
assert.match(coalesced.headers.get('x-winner-lat'),/^\d+ms$/);
mode='ok'; dns.clearLocalCache(); cacheStore.clear();
dns.APP_STATE.cache.set('sweep-expired',{body:new ArrayBuffer(0),storedAt:0,expiresAt:1});
dns.APP_STATE.cache.set('sweep-live',{body:new ArrayBuffer(0),storedAt:Date.now(),expiresAt:Date.now()+60_000});
dns.APP_STATE.throttle.set('sweep-expired-ip',{count:1,resetAt:1});
dns.APP_STATE.throttle.set('sweep-live-ip',{count:1,resetAt:Date.now()+60_000});
dns.APP_STATE.lastSweepAt=0;
await worker.fetch(req('/health'));
assert.equal(dns.APP_STATE.cache.has('sweep-expired'),false); assert.equal(dns.APP_STATE.cache.has('sweep-live'),true);
assert.equal(dns.APP_STATE.throttle.has('sweep-expired-ip'),false); assert.equal(dns.APP_STATE.throttle.has('sweep-live-ip'),true);
dns.clearLocalCache(); dns.APP_STATE.throttle.clear();
r=await worker.fetch(req('/index.html')); assert.equal(r.status,200);
const uiHtml = await r.text();
assert.match(uiHtml,/document\.documentElement\.lang = c;/);
// A combining mark glued onto a Latin word is a typo (it corrupted "DNS" in the Persian copy).
assert.doesNotMatch(uiHtml, /[A-Za-z][\u064B-\u065F\u0670]/);
// The copy has one source: the language table is sent to the script as JSON, and the static English
// markup is rendered from it. Every language must define the same keys, and the first paint must
// contain the English copy exactly as the table holds it.
assert.doesNotMatch(uiHtml, /\$\{/, 'no template placeholder may leak into the page');
const uiScript = uiHtml.match(/<script>([\s\S]*?)<\/script>/)[1];
const table = JSON.parse(uiScript.match(/^const I18N = (.*);$/m)[1]);
const en = table.en;
for (const lang of ['fa', 'zh']) {
  assert.deepEqual(Object.keys(table[lang]).sort(), Object.keys(en).sort(), `${lang} must define exactly the English keys`);
}
for (const [lang, copy] of Object.entries(table)) {
  for (const [key, value] of Object.entries(copy)) {
    assert.equal(typeof value, 'string', `${lang}.${key}`);
    assert.ok(value.length > 0, `${lang}.${key} must not be empty`);
  }
}
const escapeText = (v) => v.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
for (const key of ['pageTitle', 'main', 'sub', 'urlL', 'cpT', 'tabsLabel', 'tabC', 'tabF', 'tabM', 'cH', 'fH', 'mH', 'mD', 'whyH', 'curL']) {
  assert.ok(uiHtml.includes(escapeText(en[key])), `static markup must render the English ${key}`);
}
// The language menu is generated from the same table, so its labels match the button text for each language.
const menuLabels = [...uiHtml.matchAll(/data-lang="([a-z]+)"[^>]*>([^<]*)<\/button>/g)].map((m) => [m[1], m[2]]);
assert.deepEqual(menuLabels, Object.keys(table).map((lang) => [lang, escapeText(table[lang].curL)]), 'language menu labels must come from the table');
assert.ok(uiHtml.includes(`<title>${escapeText(en.pageTitle)}</title>`), 'the document title must render the English pageTitle');
assert.match(uiScript, /document\.title = l\.pageTitle;/, 'changing language must also change the document title');
assert.match(uiScript, /document\.documentElement\.dir = c === 'fa' \? 'rtl' : 'ltr';/, 'changing language must also set the document direction');
assert.match(uiScript, /if \(!open && \$\('langMenu'\)\.contains\(document\.activeElement\)\) \$\('langToggle'\)\.focus\(\);/, 'closing the language menu must keep focus on its toggle');
assert.match(uiScript, /changeLang\(getStoredLanguage\(\), false\);/, 'loading the page must not store a language choice');
assert.match(uiScript, /if \(persist\) \{ try \{ localStorage\.setItem/, 'only an explicit choice may be stored');
for (const key of ['cL', 'fL', 'mL', 'whyT']) {
  assert.ok(uiHtml.includes(en[key]), `static markup must render the English ${key} HTML`);
}
// Rate-limit rejections advertise the configured window.
dns.APP_STATE.throttle.clear();
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'retry','content-type':'application/dns-message'},body:q1}),{DNS_RATE_LIMITER:{limit:async()=>({success:false})}});
assert.equal(r.status,429); assert.equal(r.headers.get('retry-after'),String(dns.CONFIG.RATE_LIMIT_WINDOW_MS/1000));
// L1 filled by another request while this one waits for the (asynchronous) L2 lookup: no upstream work.
dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0; mode='ok';
const lateQ=query(0x778c,'late-l1.example');
const lateKey=localKey(lateQ);
const lateBody=answerFor(lateQ,'5.6.7.8',60); lateBody[0]=0; lateBody[1]=0;
const realCaches=globalThis.caches;
globalThis.caches={default:{
  async match(){ await new Promise(resolve=>setTimeout(resolve,5)); dns.setCache(lateKey,lateBody.buffer,60); return undefined; },
  async put(){}
}};
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'late-l1','content-type':'application/dns-message'},body:lateQ}),rateOK);
globalThis.caches=realCaches;
assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'L1-HIT'); assert.equal(upstreamCalls,0);
out=new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x778c);
dns.clearLocalCache();
// A failing client body stream must not leak its internal error text.
const streamError=new Error('internal-secret-boom'); streamError.status=418;
const brokenBody=new ReadableStream({start(controller){controller.error(streamError);}});
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'broken-body','content-type':'application/dns-message'},body:brokenBody,duplex:'half'}),rateOK);
assert.equal(r.status,400); assert.equal(await r.text(),'Invalid DNS query');
// Every non-dashboard response carries nosniff.
for (const path of ['/health','/missing']) {
  r=await worker.fetch(req(path)); assert.equal(r.headers.get('x-content-type-options'),'nosniff',path);
}
r=await worker.fetch(req('/dns-query',{method:'PUT',headers:{'CF-Connecting-IP':'nosniff-405'}}),rateOK);
assert.equal(r.headers.get('x-content-type-options'),'nosniff');
// Addresses inside one IPv6 /64 share a single local rate-limit bucket.
dns.APP_STATE.throttle.clear(); mode='ok';
const prevMax=dns.CONFIG.RATE_LIMIT_MAX_REQUESTS; dns.CONFIG.RATE_LIMIT_MAX_REQUESTS=2;
const v6=(n)=>worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':`2001:db8:9:9::${n}`,'content-type':'application/dns-message'},body:q1}));
assert.equal((await v6(1)).status,200); assert.equal((await v6(2)).status,200); assert.equal((await v6(3)).status,429);
assert.equal(dns.APP_STATE.throttle.size,1);
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'2001:db8:9:a::1','content-type':'application/dns-message'},body:q1}));
assert.equal(r.status,200);
// IPv4-mapped IPv6 spellings share the ordinary IPv4 bucket instead of creating aliases.
dns.APP_STATE.throttle.clear();
const mappedV4=(ip)=>worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':ip,'content-type':'application/dns-message'},body:q1}));
assert.equal((await mappedV4('192.0.2.1')).status,200);
assert.equal((await mappedV4('::ffff:192.0.2.1')).status,200);
assert.equal((await mappedV4('0:0:0:0:0:ffff:c000:201')).status,429);
assert.equal(dns.APP_STATE.throttle.size,1);
assert.equal((await mappedV4('192.0.2.2')).status,200,'a different mapped IPv4 client gets its own bucket');
dns.CONFIG.RATE_LIMIT_MAX_REQUESTS=prevMax; dns.APP_STATE.throttle.clear(); dns.clearLocalCache();
// ---- Paths the earlier scenarios did not reach ----
// A base64url value of an impossible length is a client error, not a crash.
r = await worker.fetch(req('/dns-query?dns=A',{method:'GET',headers:{'CF-Connecting-IP':'b64-length'}}), rateOK);
assert.equal(r.status,400); assert.equal(await r.text(),'Invalid base64url DNS query');
// Non-zero unused pad bits create a second string for the same wire packet; reject the alias.
{
  const canonical = Buffer.from(query(0x7799,'example.com')).toString('base64url');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const last = alphabet.indexOf(canonical.at(-1));
  assert.equal(last & 3, 0, 'the chosen query ends in two unused pad bits');
  const alias = canonical.slice(0, -1) + alphabet[last | 1];
  assert.deepEqual(Buffer.from(alias, 'base64url'), Buffer.from(canonical, 'base64url'));
  upstreamCalls=0;
  r=await worker.fetch(req('/dns-query?dns='+alias,{method:'GET',headers:{'CF-Connecting-IP':'b64-pad-bits'}}),rateOK);
  assert.equal(r.status,400); assert.equal(await r.text(),'Invalid base64url DNS query'); assert.equal(upstreamCalls,0);
}
// A GET without the dns parameter is a client error, not a crash or an upstream call.
upstreamCalls=0;
r = await worker.fetch(req('/dns-query',{method:'GET',headers:{'CF-Connecting-IP':'b64-missing'}}), rateOK);
assert.equal(r.status,400); assert.equal(await r.text(),'Missing dns query parameter'); assert.equal(upstreamCalls,0);
// A query whose ARCOUNT promises an additional record that is cut off is refused before any cache or upstream work.
{
  const cutAdditional=Uint8Array.from([...query(0x7797,'cut-additional.example'),0,1]);
  cutAdditional[11]=1;
  upstreamCalls=0;
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'cut-additional','content-type':'application/dns-message'},body:cutAdditional}),rateOK);
  assert.equal(r.status,400); assert.equal(await r.text(),'Malformed additional record in DNS query'); assert.equal(upstreamCalls,0);
}
// An empty chunk inside a streamed POST body is skipped, and the query still resolves.
{
  mode='ok'; upstreamCalls=0; dns.clearLocalCache(); cacheStore.clear();
  const emptyChunkQ=query(0x7798,'empty-chunk.example');
  const emptyChunkBody=new ReadableStream({start(controller){
    controller.enqueue(emptyChunkQ.slice(0,7));
    controller.enqueue(new Uint8Array(0));
    controller.enqueue(emptyChunkQ.slice(7));
    controller.close();
  }});
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'empty-chunk','content-type':'application/dns-message'},body:emptyChunkBody,duplex:'half'}),rateOK);
  assert.equal(r.status,200); out=new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x7798); assert.equal(upstreamCalls,3);
}
// A POST split into several chunks (still under the limit) is reassembled before parsing.
mode='ok'; upstreamCalls=0; dns.clearLocalCache(); cacheStore.clear();
const splitQ=query(0x7790,'split-body.example');
const splitBody=new ReadableStream({start(controller){ for (const part of [splitQ.slice(0,5),splitQ.slice(5,20),splitQ.slice(20)]) controller.enqueue(part); controller.close(); }});
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'split-body','content-type':'application/dns-message'},body:splitBody,duplex:'half'}),rateOK);
assert.equal(r.status,200); out=new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x7790); assert.equal(upstreamCalls,3);
// A joiner of a failed shared lookup receives 502 without starting its own upstream work.
{
  const integrationUpstream=globalThis.fetch;
  let slowFailures=0;
  globalThis.fetch=async()=>{ slowFailures++; await new Promise(resolve=>setTimeout(resolve,30)); throw new Error('down'); };
  dns.clearLocalCache(); cacheStore.clear();
  const joinQ=query(0x7791,'joiner-failure.example');
  const joinPost=(ip)=>worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':ip,'content-type':'application/dns-message'},body:joinQ}),rateOK);
  const [j1,j2]=await Promise.all([joinPost('join-a'),joinPost('join-b')]);
  globalThis.fetch=integrationUpstream;
  assert.equal(j1.status,502); assert.equal(j2.status,502); assert.equal(j2.headers.get('x-upstreams'),'3');
  assert.equal(slowFailures,3);
  assert.equal(dns.APP_STATE.inflight.size,0);
}
// Oversized and mistyped L2 entries are ignored, and the query resolves upstream.
for (const [label, entry, ttlHeaders] of [
  ['oversized', new Uint8Array(70_000), { 'content-type':'application/dns-message' }],
  ['mistyped', null, { 'content-type':'text/html' }]
]) {
  dns.clearLocalCache(); cacheStore.clear(); mode='ok'; upstreamCalls=0;
  const badQ=query(0x7792,`${label}-l2.example`);
  const badKey=await edgeKey(badQ);
  const badBody=entry ?? answerFor(badQ,'8.8.8.8',60);
  cacheStore.set(`https://dns.example.test/__doh-cache/v1/${badKey}`, new Response(badBody, {
    status:200,
    headers:{...ttlHeaders,'x-doh-stored-at':String(Date.now()),'x-doh-ttl':'60'}
  }));
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':`${label}-l2`,'content-type':'application/dns-message'},body:badQ}),rateOK);
  assert.equal(r.status,200, label); assert.equal(r.headers.get('x-cache'),'MISS', label); assert.equal(upstreamCalls,3, label);
}
// L2 writes are attempted even when the handler runs without an execution context.
dns.clearLocalCache(); cacheStore.clear(); mode='ok'; upstreamCalls=0;
r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'no-ctx','content-type':'application/dns-message'},body:query(0x7794,'no-context-write.example')}),rateOK);
assert.equal(r.status,200);
for(let waited=0; cacheStore.size===0 && waited<200; waited+=5) await new Promise(resolve=>setTimeout(resolve,5));
assert.equal(cacheStore.size,1);
dns.clearLocalCache(); cacheStore.clear();
// The L1 lookup runs before the full parse. A response packet or a truncated copy of a cached
// question must still be rejected, while the same question with a different ID and letter case hits.
{
  dns.clearLocalCache(); cacheStore.clear(); mode='ok'; upstreamCalls=0;
  const cachedQ=query(0x7795,'fast-path.example');
  const warmCtx={jobs:[],waitUntil(p){this.jobs.push(p);}};
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'fast-path-warm','content-type':'application/dns-message'},body:cachedQ}),rateOK,warmCtx);
  await Promise.all(warmCtx.jobs); assert.equal(r.status,200);
  const responsePacket=Uint8Array.from(cachedQ); responsePacket[2]|=0x80;
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'fast-path-response','content-type':'application/dns-message'},body:responsePacket}),rateOK);
  assert.equal(r.status,400); assert.equal(await r.text(),'DNS query expected, got response');
  const truncatedPacket=cachedQ.slice(0,cachedQ.length-2);
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'fast-path-truncated','content-type':'application/dns-message'},body:truncatedPacket}),rateOK);
  assert.equal(r.status,400); assert.equal(await r.text(),'Incomplete DNS question');
  const callsBefore=upstreamCalls;
  r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'fast-path-case','content-type':'application/dns-message'},body:query(0x7796,'FAST-PATH.example')}),rateOK);
  assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'L1-HIT'); assert.equal(upstreamCalls,callsBefore);
  out=new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x7796);
  dns.clearLocalCache(); cacheStore.clear();
}
// A Cache API lookup that never settles is abandoned after EDGE_CACHE_LOOKUP_TIMEOUT_MS, and the query resolves upstream.
{
  dns.clearLocalCache(); cacheStore.clear(); mode='ok'; upstreamCalls=0;
  const previousLookupTimeout=dns.CONFIG.EDGE_CACHE_LOOKUP_TIMEOUT_MS;
  const realCachesForHang=globalThis.caches;
  dns.CONFIG.EDGE_CACHE_LOOKUP_TIMEOUT_MS=20;
  globalThis.caches={default:{ match(){ return new Promise(()=>{}); }, async put(){} }};
  try {
    const started=Date.now();
    r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'hung-l2','content-type':'application/dns-message'},body:query(0x779a,'hung-l2.example')}),rateOK);
    assert.ok(Date.now()-started<1000,'a stalled L2 lookup must not hold the request');
    assert.equal(r.status,200); assert.equal(r.headers.get('x-cache'),'MISS'); assert.equal(upstreamCalls,3);
    out=new Uint8Array(await r.arrayBuffer()); assert.equal((out[0]<<8)|out[1],0x779a);
  } finally {
    globalThis.caches=realCachesForHang;
    dns.CONFIG.EDGE_CACHE_LOOKUP_TIMEOUT_MS=previousLookupTimeout;
  }
  dns.clearLocalCache(); cacheStore.clear();
}
// A stalled Cache API response-body read must be cancelled when the L2 lookup deadline expires.
{
  dns.clearLocalCache(); cacheStore.clear(); mode='ok'; upstreamCalls=0;
  const previousLookupTimeout=dns.CONFIG.EDGE_CACHE_LOOKUP_TIMEOUT_MS;
  const realCachesForStalledBody=globalThis.caches;
  let bodyCancelled=false;
  dns.CONFIG.EDGE_CACHE_LOOKUP_TIMEOUT_MS=20;
  globalThis.caches={default:{
    match:async()=>new Response(new ReadableStream({
      start(controller){controller.enqueue(new Uint8Array([1,2,3,4]));},
      cancel(){bodyCancelled=true;}
    }),{
      status:200,
      headers:{
        'content-type':'application/dns-message',
        'x-doh-stored-at':String(Date.now()),
        'x-doh-ttl':'60'
      }
    }),
    async put(){}
  }};
  try {
    r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'stalled-l2-body','content-type':'application/dns-message'},body:query(0x779b,'stalled-l2-body.example')}),rateOK);
    assert.equal(r.status,200);
    assert.equal(r.headers.get('x-cache'),'MISS');
    assert.equal(upstreamCalls,3,'a stalled L2 body must fall through to upstream resolution');
    for(let waited=0;!bodyCancelled && waited<200;waited+=5) await new Promise(resolve=>setTimeout(resolve,5));
    assert.equal(bodyCancelled,true,'the abandoned L2 response body must be cancelled');
  } finally {
    globalThis.caches=realCachesForStalledBody;
    dns.CONFIG.EDGE_CACHE_LOOKUP_TIMEOUT_MS=previousLookupTimeout;
  }
  dns.clearLocalCache(); cacheStore.clear();
}

// Both the first MISS response and subsequent cache hits age DNS TTLs from the upstream-race start.
// Simulate a 1.5-second resolution; the exact remaining TTL is 58.5 s, rounded down to 58.
{
  dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0; upstreamTTL=60; mode='ok';
  const ttlQ=query(0x779c,'ttl-from-race-start.example');
  const delayedUpstream=globalThis.fetch;
  const realDateNow=Date.now;
  let fakeNow=realDateNow();
  let advanced=false;
  Date.now=()=>fakeNow;
  globalThis.fetch=async(url,opts)=>{
    if (!advanced) { fakeNow+=1500; advanced=true; }
    await new Promise(resolve=>setTimeout(resolve,300));
    return delayedUpstream(url,opts);
  };
  const sentAt=fakeNow;
  try {
    r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'ttl-origin','content-type':'application/dns-message'},body:ttlQ}),rateOK);
    assert.equal(r.status,200);
    out=new Uint8Array(await r.arrayBuffer());
    const answerStart=dns.skipDNSName(out,12)+4;
    const firstAnswerTTL=new DataView(out.buffer,out.byteOffset,out.byteLength).getUint32(answerStart+6);
    assert.equal(firstAnswerTTL,58,'the initial MISS response must round the 58.5 seconds remaining down');
    globalThis.fetch=delayedUpstream;
    const l1Query=query(0x779e,'ttl-from-race-start.example');
    const l1Response=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'ttl-l1-replay','content-type':'application/dns-message'},body:l1Query}),rateOK);
    assert.equal(l1Response.headers.get('x-cache'),'L1-HIT');
    const l1Bytes=new Uint8Array(await l1Response.arrayBuffer());
    const l1AnswerStart=dns.skipDNSName(l1Bytes,12)+4;
    assert.equal(new DataView(l1Bytes.buffer,l1Bytes.byteOffset,l1Bytes.byteLength).getUint32(l1AnswerStart+6),58,
      'L1 replay must retain the exact millisecond age');
    fakeNow=sentAt+59_500;
    const nearExpiryQuery=query(0x779f,'ttl-from-race-start.example');
    const nearExpiryResponse=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'ttl-l1-near-expiry','content-type':'application/dns-message'},body:nearExpiryQuery}),rateOK);
    assert.equal(nearExpiryResponse.headers.get('x-cache'),'L1-HIT','L1 remains live until its exact expiry');
    const nearExpiryBytes=new Uint8Array(await nearExpiryResponse.arrayBuffer());
    const nearExpiryAnswerStart=dns.skipDNSName(nearExpiryBytes,12)+4;
    assert.equal(new DataView(nearExpiryBytes.buffer,nearExpiryBytes.byteOffset,nearExpiryBytes.byteLength).getUint32(nearExpiryAnswerStart+6),0,
      'less than one second before true expiry, L1 must not advertise a one-second TTL');
  } finally {
    globalThis.fetch=delayedUpstream;
    Date.now=realDateNow;
  }
  const ttlEntry=dns.APP_STATE.cache.get(localKey(ttlQ));
  assert.ok(ttlEntry,'the answer must be cached in L1');
  const overrunMs=ttlEntry.expiresAt-sentAt-60_000;
  assert.ok(overrunMs<=150,`cached lifetime overran the 60 s TTL by ${overrunMs} ms`);

  // If a short TTL expires before a slow upstream answer arrives, do not persist an already-dead entry.
  dns.clearLocalCache(); cacheStore.clear(); upstreamCalls=0; upstreamTTL=1;
  const expiredQ=query(0x779d,'expired-during-race.example');
  fakeNow=realDateNow(); advanced=false;
  Date.now=()=>fakeNow;
  globalThis.fetch=async(url,opts)=>{
    if (!advanced) { fakeNow+=1500; advanced=true; }
    await new Promise(resolve=>setTimeout(resolve,300));
    return delayedUpstream(url,opts);
  };
  try {
    r=await worker.fetch(req('/dns-query',{method:'POST',headers:{'CF-Connecting-IP':'ttl-expired','content-type':'application/dns-message'},body:expiredQ}),rateOK);
  } finally {
    globalThis.fetch=delayedUpstream;
    Date.now=realDateNow;
    upstreamTTL=60;
  }
  assert.equal(r.status,200);
  out=new Uint8Array(await r.arrayBuffer());
  const expiredAnswerStart=dns.skipDNSName(out,12)+4;
  const expiredAnswerTTL=new DataView(out.buffer,out.byteOffset,out.byteLength).getUint32(expiredAnswerStart+6);
  assert.equal(expiredAnswerTTL,0,'an answer whose TTL elapsed during resolution must be returned with TTL zero');
  assert.equal(dns.APP_STATE.cache.has(localKey(expiredQ)),false,'an already-expired answer must not enter L1');
  assert.equal(cacheStore.size,0,'an already-expired answer must not be written to L2');
  dns.clearLocalCache(); cacheStore.clear();
}

// ---- Dashboard: self-contained, hash-pinned CSP, and every element the script reaches exists ----
{
  const page = await worker.fetch(req('/'));
  const csp = page.headers.get('content-security-policy');
  assert.ok(csp, 'dashboard must send a Content-Security-Policy');
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval|tailwind|https?:/, 'CSP must not allow inline wildcards or third-party hosts');
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  const html = await page.text();
  assert.doesNotMatch(html, /<script\s[^>]*src=/i, 'dashboard must not load external scripts');
  assert.doesNotMatch(html, /<link[^>]*rel="stylesheet"/i, 'dashboard must not load external stylesheets');
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'dashboard must not use inline event-handler attributes');
  const sha256Source = async (text) => `'sha256-${Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))).toString('base64')}'`;
  const inlineScript = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  const inlineStyle = html.match(/<style>([\s\S]*?)<\/style>/)[1];
  assert.ok(csp.includes(`script-src ${await sha256Source(inlineScript)}`), 'script-src must pin the inline script hash');
  assert.ok(csp.includes(`style-src ${await sha256Source(inlineStyle)}`), 'style-src must pin the inline style hash');
  // Every element the script reaches by id must exist, or the first click would throw in the browser.
  const scriptIds = new Set([...inlineScript.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));
  assert.ok(scriptIds.size >= 20, 'expected the script to look up the dashboard elements');
  // Copy feedback is shown on the button; a blocking alert() must not come back.
  assert.doesNotMatch(inlineScript, /\balert\(/, 'dashboard must not use alert()');
  // Every ARIA reference from a tab or panel must point at an element that exists.
  for (const [, target] of html.matchAll(/aria-(?:controls|labelledby)="([^"]+)"/g)) {
    assert.match(html, new RegExp(`id="${target}"`), `aria reference to missing #${target}`);
  }
  for (const id of scriptIds) assert.match(html, new RegExp(`id="${id}"`), `script needs #${id}`);
  // Panels, tabs and language options carry the exact class tokens the script queries.
  const classLists = [...html.matchAll(/class="([^"]*)"/g)].map((m) => m[1].split(' '));
  for (const cls of ['panel', 'tab-btn', 'lang-option']) {
    assert.ok(classLists.some((tokens) => tokens.includes(cls)), `missing class .${cls}`);
  }
  assert.equal(classLists.filter((tokens) => tokens.includes('panel')).length, 3, 'exactly three tab panels');
  assert.match(html, /id="tabList"[^>]*role="tablist"[^>]*aria-label="[^"]+"/, 'the tab list must have an accessible name');
  const tabPanels = [...html.matchAll(/<div\b(?=[^>]*\brole="tabpanel")([^>]*)>/g)];
  assert.equal(tabPanels.length, 3, 'exactly three tab panels must be present');
  for (const [, attributes] of tabPanels) assert.match(attributes, /\btabindex="0"/, 'each text-only tab panel must be keyboard-focusable');
  assert.match(html, /id="langMenu"[^>]*\shidden>/, 'language menu starts hidden');
  // The copy confirmation is announced through a status live region, not only by changing the button text.
  assert.match(html, /id="copyStatus"[^>]*role="status"/, 'copy confirmation needs a status live region');
  assert.match(html, /id="firefox"[^>]*\shidden>/, 'only the Chromium panel starts visible');
  // Roving tabindex: only the selected tab is in the Tab sequence, and arrow keys reach the others.
  assert.match(html, /id="btnC"[^>]*class="tab-btn is-active"[^>]*role="tab"/, 'the Chromium tab starts selected');
  assert.match(html, /id="btnF"[^>]*tabindex="-1"/, 'a non-selected tab starts outside the Tab sequence');
  assert.match(html, /id="btnM"[^>]*tabindex="-1"/, 'a non-selected tab starts outside the Tab sequence');
  assert.match(inlineStyle, /\.panel:focus-visible\{outline:2px solid #38bdf8;outline-offset:4px\}/, 'focused tab panels need a visible keyboard focus indicator');
  // The language control is a disclosure button, not a menu, so it must not announce aria-haspopup.
  assert.doesNotMatch(html, /aria-haspopup/, 'aria-haspopup would promise menu keyboard behaviour that is not implemented');
  assert.match(html, /id="langToggle"[^>]*aria-controls="langMenu"/, 'the language toggle must name the list it controls');
  const tabKeyDispatch = inlineScript.match(/const nextTabIndex = \(key, index\) => \{([\s\S]*?)\n\};/);
  assert.ok(tabKeyDispatch, 'the tab navigation key dispatcher must exist');
  for (const key of ['ArrowRight', 'ArrowLeft', 'Home', 'End']) {
    assert.ok(tabKeyDispatch[1].includes(`'${key}'`), `the tab navigation key dispatcher must handle ${key}`);
  }
}
console.log('INTEGRATION TESTS: PASS');
