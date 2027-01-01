const VERSION = '0.5.1';
const MAX_DNS_MESSAGE_BYTES = 4096;
const DNS_HEADER_BYTES = 12;
const DNS_TOO_SHORT = 'DNS message too short';
const CLIENT_ERRORS = new WeakSet();
const MALFORMED_ADDITIONAL_RECORD = 'Malformed additional record in DNS query';
// Shared by the query parser and the response validator, which both reject the reserved Z bit.
const RESERVED_BIT_ERROR = 'Reserved DNS flag bit is set';
// Allowed methods per endpoint. The Allow header is derived from these lists, so it cannot drift.
const DNS_METHODS = ['GET', 'POST'];
const READ_METHODS = ['GET', 'HEAD'];
// Response header sets shared by every route, so each header is written once.
const NO_STORE = { 'cache-control': 'no-store' };
const NOSNIFF = { 'x-content-type-options': 'nosniff' };
const JSON_HEADERS = { 'content-type': 'application/json; charset=utf-8', ...NOSNIFF };
const DNS_MEDIA_TYPE = 'application/dns-message';
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const CONFIG = {
  DNS_PATH: '/dns-query',
  EDGE_CACHE_PATH: '/__doh-cache/v1',
  LOCAL_CACHE_MAX_TTL_SECONDS: 300,
  EDGE_CACHE_MAX_TTL_SECONDS: 86_400,
  EDGE_CACHE_MIN_TTL_SECONDS: 1,
  // Upper bound on one L2 (Cache API) lookup. A lookup that stalls is abandoned and the query
  // resolves upstream, so a slow Cache API can never hold a request past this limit.
  EDGE_CACHE_LOOKUP_TIMEOUT_MS: 250,
  MAX_CACHE_ENTRIES: 512,
  // Total response bytes the L1 cache may hold. Entry count alone allowed 512 x 64 KiB (about 32 MiB).
  MAX_CACHE_BYTES: 8_388_608,
  MAX_INFLIGHT_ENTRIES: 128,
  RATE_LIMIT_WINDOW_MS: 60_000,
  RATE_LIMIT_MAX_REQUESTS: 100,
  MAX_THROTTLE_ENTRIES: 2048,
  STATE_SWEEP_INTERVAL_MS: 60_000,
  MAX_DNS_MESSAGE_BYTES,
  // Longest unpadded base64url string whose decoded length is at most MAX_DNS_MESSAGE_BYTES
  // (5,462 characters for 4,096 bytes). Derived, so the two limits cannot drift apart.
  MAX_GET_DNS_CHARS: Math.ceil((4 * (MAX_DNS_MESSAGE_BYTES + 1)) / 3) - 1,
  MAX_UPSTREAM_DNS_MESSAGE_BYTES: 65_535,
  UPSTREAM_TIMEOUT_MS: 1200,
  NXDOMAIN_GRACE_MS: 200,
  SCORE_START: 100,
  SCORE_MIN: 0,
  SCORE_MAX: 100,
  SCORE_SUCCESS_DELTA: 1,
  SCORE_FAILURE_DELTA: 12,
  SCORE_TIMEOUT_DELTA: 8
};
const DOH_UPSTREAMS = [
  'https://freedns.koyeb.app/dns-query',
  'https://dns-pi.vercel.app/api/doh/dns-query',
  'https://dns.mydoh.workers.dev/dns-query'
];
function createResolverNode(url) {
  return {
    url,
    score: CONFIG.SCORE_START,
    ok: 0,
    fail: 0,
    timeout: 0,
    lastLatencyMs: null,
    ewmaLatencyMs: null,
    lastError: null,
    lastErrorKind: null
  };
}
const RESOLVER_NODES = DOH_UPSTREAMS.map(createResolverNode);
const APP_STATE = {
  cache: new Map(),
  cacheBytes: 0,
  throttle: new Map(),
  inflight: new Map(),
  lastSweepAt: 0
};
export default {
  async fetch(req, env, ctx) {
    maybeSweepState();
    const url = new URL(req.url);
    if (url.pathname === CONFIG.DNS_PATH) {
      // Reject disallowed methods before the rate-limit binding is consulted, so they cost nothing.
      const methodError = validateMethod(req.method, DNS_METHODS);
      if (methodError) return methodError;
      if (!(await allowDNSRequest(getClientIP(req), env))) {
        return textResponse('Rate limit exceeded', 429, {
          ...NO_STORE,
          'retry-after': String(Math.ceil(CONFIG.RATE_LIMIT_WINDOW_MS / 1000))
        });
      }
      return handleDNS(req, url, ctx);
    }
    if (url.pathname === '/health' || url.pathname === '/' || url.pathname === '/index.html') {
      const methodError = validateMethod(req.method, READ_METHODS);
      if (methodError) return methodError;
      if (url.pathname === '/health') {
        if (req.method === 'HEAD') {
          return new Response(null, { headers: { ...JSON_HEADERS, ...NO_STORE } });
        }
        return jsonResponse(getHealthSnapshot(), NO_STORE);
      }
      if (req.method === 'HEAD') {
        return new Response(null, { headers: await uiHeaders() });
      }
      return renderUI(url.origin);
    }
    return textResponse('Not found', 404, NO_STORE);
  }
};
async function handleDNS(req, url, ctx) {
  let payload;
  try {
    payload = await readDNSPayload(req, url);
  } catch (err) {
    // Only errors created by our own input validation are safe to show. A request-body stream
    // can reject with an arbitrary object (including one with a `status` property), so status
    // alone must never make an internal error message client-visible.
    const isClientError = CLIENT_ERRORS.has(err);
    return textResponse(isClientError ? err.message : 'Invalid DNS query', isClientError ? err.status : 400, {
      ...NO_STORE
    });
  }
  // L1 and in-flight state use the exact normalized query bytes (no hash on the hot path, and
  // distinct questions can never share an entry). The L2 Cache API key is derived from the same
  // normalized buffer, so the query is normalized once per request.
  // A key is only ever stored for a packet that passed parseDNSQuestion(). Normalization keeps
  // the flags, counts and structure and changes only the ID and ASCII letter case, so a malformed
  // or response packet can never produce the same key. A hit therefore needs no full parse.
  // Shorter than the header: no valid query can match, so skip key derivation and cache lookups.
  if (payload.byteLength < DNS_HEADER_BYTES) return textResponse(DNS_TOO_SHORT, 400, NO_STORE);
  const normalized = normalizeQueryForKey(payload);
  const localKey = localKeyFromNormalized(normalized);
  const id = (payload[0] << 8) | payload[1];
  const local = serveLocal(localKey, id, payload);
  if (local) return local;
  const parsed = parseDNSQuestion(payload);
  if (!parsed.ok) {
    return textResponse(parsed.error, 400, NO_STORE);
  }
  const edgeKey = await edgeKeyFromNormalized(normalized);
  const edgeHit = await getEdgeCache(edgeKey, id, url.origin, payload);
  if (edgeHit) {
    const promotedTTL = cappedTTL(
      remainingTTLSeconds(edgeHit.ttlSeconds, edgeHit.ageMs),
      CONFIG.LOCAL_CACHE_MAX_TTL_SECONDS
    );
    setCache(
      localKey,
      edgeHit.body,
      promotedTTL,
      edgeHit.storedAt,
      Math.min(
        edgeHit.storedAt + edgeHit.ttlSeconds * 1000,
        Date.now() + promotedTTL * 1000
      )
    );
    return dnsResponse(edgeHit.responseBody, {
      'x-cache': 'L2-HIT',
      'x-edge-cache': 'HIT',
      'x-upstreams': '0'
    });
  }
  // The L2 lookup above is asynchronous: another request may have finished (L1 filled,
  // in-flight entry removed) or started a lookup in the meantime.
  const raced = serveLocal(localKey, id, payload);
  if (raced) return raced;
  if (APP_STATE.inflight.size >= CONFIG.MAX_INFLIGHT_ENTRIES) {
    return textResponse('Resolver busy, please retry', 503, {
      ...NO_STORE,
      'retry-after': '1'
    });
  }
  const job = (async () => {
    // The upstream answer was generated after the query was sent, so counting its age from the
    // start of the race is never shorter than the true age. Counting from the end of the race
    // (the winner's arrival) overstated the cached lifetime by the race duration.
    const storedAt = Date.now();
    const result = await resolveWithParallelRace(RESOLVER_NODES, payload, id);
    // relay() already computed the cache TTL during its single-pass analysis.
    const ttlSeconds = result.cacheTTL;
    if (ttlSeconds > 0 && ageMillisecondsSince(storedAt) < ttlSeconds * 1000) {
      // The buffer is private to this job (fresh from relay()), so zero the ID in place.
      new Uint8Array(result.body).fill(0, 0, 2);
      const localTTL = cappedTTL(ttlSeconds, CONFIG.LOCAL_CACHE_MAX_TTL_SECONDS);
      setCache(
        localKey,
        result.body,
        localTTL,
        storedAt
      );
      // putEdgeCache() never rejects. waitUntil() only keeps it alive after the response is sent.
      // A broken optional execution-context hook must not turn a successful DNS answer into a 502.
      const write = putEdgeCache(
        edgeKey,
        result.body,
        ttlSeconds, // already clamped to EDGE_CACHE_MIN/MAX_TTL_SECONDS during analysis
        storedAt,
        url.origin
      );
      try {
        ctx?.waitUntil?.(write);
      } catch (_) {
        // L2 persistence is best-effort even when the lifetime-extension hook throws synchronously.
      }
    }
    return { ...result, storedAt };
  })();
  APP_STATE.inflight.set(localKey, job);
  try {
    const result = await job;
    // The first response must age TTLs from the same race-start timestamp as future cache hits.
    const responseBody = patchDNSResponseForAge(
      result.body,
      id,
      ageMillisecondsSince(result.storedAt),
      payload
    );
    return dnsResponse(responseBody, winnerHeaders(result, {
      'x-cache': 'MISS',
      'x-edge-cache': 'MISS',
      'x-upstreams': String(result.attempts)
    }));
  } catch (err) {
    return upstreamFailureResponse(err);
  } finally {
    if (APP_STATE.inflight.get(localKey) === job) APP_STATE.inflight.delete(localKey);
  }
}
function serveLocal(key, id, queryBytes) {
  const hit = getCache(key);
  if (hit) return replayCachedResponse(hit, id, queryBytes, {
    'x-cache': 'L1-HIT',
    'x-edge-cache': 'SKIP',
    'x-upstreams': '0'
  });
  const job = APP_STATE.inflight.get(key);
  return job ? joinInflight(job, id, queryBytes) : null;
}
function winnerHeaders(result, headers) {
  headers['x-winner'] = sanitizeHeaderValue(result.url);
  headers['x-winner-lat'] = `${result.latencyMs}ms`;
  if (result.degraded) headers['x-dns-degraded'] = '1';
  return headers;
}
// Exact elapsed milliseconds since storedAt. A backwards clock step gives 0, never a negative age.
function ageMillisecondsSince(storedAt) {
  return Math.max(0, Date.now() - storedAt);
}
function remainingTTLSeconds(ttlSeconds, ageMs) {
  return Math.max(0, Math.floor((ttlSeconds * 1000 - Math.max(0, ageMs)) / 1000));
}
// Serves a stored answer (an L1 entry or an in-flight result) with this client's ID and question case.
function replayCachedResponse(entry, id, queryBytes, headers) {
  const ageMs = ageMillisecondsSince(entry.storedAt);
  return dnsResponse(patchDNSResponseForAge(entry.body, id, ageMs, queryBytes), headers);
}
async function joinInflight(job, id, queryBytes) {
  try {
    const shared = await job;
    return replayCachedResponse(shared, id, queryBytes, winnerHeaders(shared, {
      'x-cache': 'COALESCED',
      'x-edge-cache': 'SKIP',
      'x-upstreams': '0'
    }));
  } catch (err) {
    return upstreamFailureResponse(err);
  }
}
function upstreamFailureResponse(err) {
  return textResponse('Global resolving failed', 502, {
    ...NO_STORE,
    'x-upstreams': String(err?.attempts ?? RESOLVER_NODES.length)
  });
}
// Returns a 405 response for any method outside `allowed`, or null when the method is accepted.
function validateMethod(method, allowed) {
  if (allowed.includes(method)) return null;
  return textResponse('Method not allowed', 405, {
    allow: allowed.join(', '),
    ...NO_STORE
  });
}
async function readDNSPayload(req, url) {
  if (req.method === 'GET') {
    const q = url.searchParams.get('dns');
    if (!q) throw taggedError('Missing dns query parameter', { status: 400 });
    if (q.length > CONFIG.MAX_GET_DNS_CHARS) {
      throw taggedError('DNS query too large', { status: 413 });
    }
    return decodeBase64Url(q);
  }
  if (!isDNSMessageContentType(req.headers.get('content-type'))) {
    throw taggedError('POST requires content-type: application/dns-message', { status: 415 });
  }
  const contentLength = req.headers.get('content-length');
  if (contentLength !== null) {
    const n = Number(contentLength);
    if (Number.isFinite(n) && n > CONFIG.MAX_DNS_MESSAGE_BYTES) {
      throw dnsMessageTooLarge();
    }
  }
  return readCappedBody(
    req,
    CONFIG.MAX_DNS_MESSAGE_BYTES,
    dnsMessageTooLarge
  );
}
// Throws the signal's abort reason as an Error. Abort reasons are often bare strings such as
// 'timeout'; throwing a primitive loses the stack and breaks any code that reads err.message.
function abortReason(signal) {
  const reason = signal.reason;
  if (reason instanceof Error) return reason;
  return new DOMException(typeof reason === 'string' ? reason : 'Aborted', 'AbortError');
}
// makeTooLarge() supplies the error to throw when the body exceeds maxBytes, so each caller
// keeps its own classification without a second try/catch.
async function readCappedBody(source, maxBytes, makeTooLarge, signal = null) {
  const reader = source.body?.getReader();
  // Without a body there is no message to cap: an empty buffer is the whole answer.
  if (!reader) {
    if (signal?.aborted) throw abortReason(signal);
    return new Uint8Array(0);
  }
  const chunks = [];
  let total = 0;
  const cancelReader = (reason) => {
    try { reader.cancel(reason).catch(() => {}); } catch (_) {}
  };
  const onAbort = () => cancelReader(signal.reason);
  if (signal?.aborted) {
    cancelReader(signal.reason);
    try { reader.releaseLock(); } catch (_) {}
    throw abortReason(signal);
  }
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    while (true) {
      const { value, done } = await reader.read();
      // reader.cancel() resolves pending reads; check the signal before treating that as EOF.
      // This is also the only check inside the loop: nothing awaits between it and the next read,
      // so an abort cannot land in between.
      if (signal?.aborted) throw abortReason(signal);
      if (done) break;
      if (value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        // Release the stream without waiting on it: cancel() on a shared (tee'd) body settles
        // only after every branch is cancelled, and this request fails either way.
        cancelReader('message-too-large');
        throw makeTooLarge();
      }
      chunks.push(value);
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    try { reader.releaseLock(); } catch (_) {}
  }
  // Copy so the returned buffer is exactly message-sized (a pooled chunk may be a
  // subarray view of a larger buffer, and callers use `.buffer` downstream).
  if (chunks.length === 1) {
    const only = chunks[0];
    // A chunk that already spans its whole buffer needs no copy; the callers read `.buffer`.
    return only.byteOffset === 0 && only.byteLength === only.buffer.byteLength ? only : only.slice();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}
// Reverse lookup for BASE64URL_ALPHABET: ASCII code to 6-bit value, or -1 for any other code.
const BASE64URL_VALUES = (() => {
  const table = new Int8Array(128).fill(-1);
  for (let i = 0; i < BASE64URL_ALPHABET.length; i++) table[BASE64URL_ALPHABET.charCodeAt(i)] = i;
  return table;
})();
// Callers cap the input at CONFIG.MAX_GET_DNS_CHARS first, which bounds the decoded length at
// MAX_DNS_MESSAGE_BYTES, so no separate size check is needed here. The input is already known to
// match BASE64URL_RE, so every character maps to a 6-bit value.
function decodeBase64Url(input) {
  if (typeof input !== 'string' || !BASE64URL_RE.test(input)) {
    throw invalidBase64urlQuery();
  }
  // Unpadded Base64URL still has canonical pad-bit requirements: with two trailing
  // characters the final sextet's low four bits must be zero; with three, its low two.
  // Reject aliases rather than accepting several URL strings for the same DNS packet.
  const length = input.length;
  const remainder = length & 3;
  const lastValue = BASE64URL_VALUES[input.charCodeAt(length - 1)];
  if (
    remainder === 1
    || (remainder === 2 && (lastValue & 0x0f) !== 0)
    || (remainder === 3 && (lastValue & 0x03) !== 0)
  ) {
    throw invalidBase64urlQuery();
  }
  // Four characters make three bytes; a trailing pair makes one byte and a trailing triple makes two.
  const full = length - remainder;
  const bytes = new Uint8Array((full / 4) * 3 + (remainder === 0 ? 0 : remainder - 1));
  let o = 0;
  for (let i = 0; i < full; i += 4) {
    const a = BASE64URL_VALUES[input.charCodeAt(i)];
    const b = BASE64URL_VALUES[input.charCodeAt(i + 1)];
    const c = BASE64URL_VALUES[input.charCodeAt(i + 2)];
    const d = BASE64URL_VALUES[input.charCodeAt(i + 3)];
    bytes[o++] = (a << 2) | (b >> 4);
    bytes[o++] = ((b & 0x0f) << 4) | (c >> 2);
    bytes[o++] = ((c & 0x03) << 6) | d;
  }
  if (remainder >= 2) {
    const a = BASE64URL_VALUES[input.charCodeAt(full)];
    const b = BASE64URL_VALUES[input.charCodeAt(full + 1)];
    bytes[o++] = (a << 2) | (b >> 4);
    if (remainder === 3) {
      const c = BASE64URL_VALUES[input.charCodeAt(full + 2)];
      bytes[o++] = ((b & 0x0f) << 4) | (c >> 2);
    }
  }
  return bytes;
}
function parseDNSQuestion(bytes) {
  if (bytes.byteLength < DNS_HEADER_BYTES) {
    return { ok: false, error: DNS_TOO_SHORT };
  }
  const flags = (bytes[2] << 8) | bytes[3];
  const qdcount = (bytes[4] << 8) | bytes[5];
  const ancount = (bytes[6] << 8) | bytes[7];
  const nscount = (bytes[8] << 8) | bytes[9];
  const arcount = (bytes[10] << 8) | bytes[11];
  if ((flags & 0x8000) !== 0) {
    return { ok: false, error: 'DNS query expected, got response' };
  }
  if ((flags & 0x7800) !== 0) {
    return { ok: false, error: 'Unsupported DNS opcode' };
  }
  // RFC 1035 reserves the Z bit; it must be zero in every DNS query.
  if ((flags & 0x0040) !== 0) {
    return { ok: false, error: RESERVED_BIT_ERROR };
  }
  if (qdcount !== 1 || ancount !== 0 || nscount !== 0) {
    return { ok: false, error: 'Invalid DNS query section counts' };
  }
  const nameContext = createDNSNameContext();
  const questionEnd = skipDNSName(bytes, DNS_HEADER_BYTES, nameContext);
  if (questionEnd < 0 || questionEnd + 4 > bytes.length) {
    return { ok: false, error: 'Incomplete DNS question' };
  }
  let offset = questionEnd + 4;
  let sawOPT = false;
  for (let i = 0; i < arcount; i++) {
    const rr = readResourceRecord(bytes, offset, nameContext);
    if (!rr) return { ok: false, error: MALFORMED_ADDITIONAL_RECORD };
    // RFC 6891: an OPT pseudo-RR has the literal root owner and must be unique.
    if (rr.type === 41) {
      if (sawOPT || !rr.ownerIsRoot) {
        return { ok: false, error: MALFORMED_ADDITIONAL_RECORD };
      }
      sawOPT = true;
    }
    offset = rr.rdEnd;
  }
  if (offset !== bytes.length) {
    return { ok: false, error: 'Unexpected trailing data in DNS query' };
  }
  return { ok: true };
}
async function resolveWithParallelRace(nodes, packet, expectedID) {
  if (!nodes.length) throw new Error('No upstreams configured');
  // Use the configured list position as the attempt identity. A resolver object may
  // appear more than once in a custom list, so using the node itself as a Map key can
  // overwrite an in-flight attempt and let the race finish before every attempt settles.
  const controllers = new Map();
  const active = new Map();
  let fallback = null;
  let fallbackNode = null;
  let fallbackIndex = -1;
  let nxdomain = null;
  let nxdomainDeadline = 0;
  // A truncated (TC) answer is incomplete. It is kept only if no complete answer arrives.
  let partial = null;
  const startAttempt = (node, index) => {
    const controller = new AbortController();
    controllers.set(index, controller);
    const promise = relay(node, packet, expectedID, controller)
      .then((value) => ({ ok: true, node, index, value }))
      .catch((error) => ({ ok: false, node, index, error }));
    active.set(index, promise);
  };
  nodes.forEach(startAttempt);
  let graceTimer = null;
  const clearGrace = () => { if (graceTimer !== null) { clearTimeout(graceTimer); graceTimer = null; } };
  try {
    while (active.size) {
      let result;
      if (nxdomain) {
        const remainingMs = nxdomainDeadline - Date.now();
        if (remainingMs <= 0) break;
        const grace = new Promise((resolve) => { graceTimer = setTimeout(resolve, remainingMs); });
        result = await Promise.race([...active.values(), grace]);
        clearGrace();
      } else {
        result = await Promise.race(active.values());
      }
      if (!result) break; // grace window elapsed
      active.delete(result.index);
      if (result.ok) {
        const value = result.value;
        if (value.usable && value.truncated) {
          partial = partial || value;
          continue;
        }
        if (value.usable && value.rcode === 0) {
          return { ...value, attempts: nodes.length };
        }
        if (value.usable && value.rcode === 3) {
          if (!nxdomain) {
            nxdomain = value;
            nxdomainDeadline = Date.now() + CONFIG.NXDOMAIN_GRACE_MS;
          }
          continue;
        }
        if (!fallback || isBetterDegraded(
          value, result.node, fallback, fallbackNode, nodes, result.index, fallbackIndex
        )) {
          fallback = value;
          fallbackNode = result.node;
          fallbackIndex = result.index;
        }
      }
    }
    const best = nxdomain || partial || fallback;
    if (best) return { ...best, attempts: nodes.length };
    const err = new Error('All DNS upstreams failed');
    err.attempts = nodes.length;
    throw err;
  } finally {
    clearGrace();
    abortAttempts(controllers, active);
  }
}
function isBetterDegraded(
  value,
  node,
  bestValue,
  bestNode,
  nodes = RESOLVER_NODES,
  nodeIndex = nodes.indexOf(node),
  bestNodeIndex = nodes.indexOf(bestNode)
) {
  if (value.rcode !== bestValue.rcode) {
    if (value.rcode === 2) return true;
    if (bestValue.rcode === 2) return false;
  }
  if (node.score !== bestNode.score) return node.score > bestNode.score;
  if (value.latencyMs !== bestValue.latencyMs) return value.latencyMs < bestValue.latencyMs;
  // Exact tie: the earlier-configured upstream wins, independent of response arrival order.
  return nodeIndex < bestNodeIndex;
}
function abortAttempts(controllers, active) {
  for (const index of active.keys()) controllers.get(index)?.abort('winner-selected');
}
async function relay(node, packet, expectedID, attemptController = null) {
  const started = Date.now();
  // Standalone callers (the unit tests) pass null and get a private controller. The race always
  // passes one, so the deadline and a winner's abort share a single signal without AbortSignal.any().
  const controller = attemptController ?? new AbortController();
  const timeout = setTimeout(() => controller.abort('timeout'), CONFIG.UPSTREAM_TIMEOUT_MS);
  const signal = controller.signal;
  try {
    const res = await fetch(node.url, {
      method: 'POST',
      headers: {
        accept: DNS_MEDIA_TYPE,
        'content-type': DNS_MEDIA_TYPE
      },
      body: packet,
      signal
    });
    if (!res.ok) {
      discardBody(res);
      throw taggedError(`Upstream HTTP ${res.status}`, { kind: 'http' });
    }
    if (!isDNSMessageContentType(res.headers.get('content-type'))) {
      discardBody(res);
      throw taggedError('Upstream returned an invalid content type', { kind: 'content-type' });
    }
    const declaredLength = Number(res.headers.get('content-length'));
    if (
      Number.isFinite(declaredLength)
      && declaredLength > CONFIG.MAX_UPSTREAM_DNS_MESSAGE_BYTES
    ) {
      discardBody(res);
      throw upstreamResponseTooLarge();
    }
    const bodyBytes = await readCappedBody(
      res,
      CONFIG.MAX_UPSTREAM_DNS_MESSAGE_BYTES,
      upstreamResponseTooLarge,
      signal
    );
    const body = bodyBytes.buffer;
    const validation = validateDNSResponse(body, expectedID, packet);
    if (!validation.ok) {
      throw taggedError(validation.error, { kind: 'dns-invalid' });
    }
    const latencyMs = Date.now() - started;
    const rcode = validation.rcode;
    const usable = rcode === 0 || rcode === 3;
    if (usable) {
      reward(node, latencyMs);
    } else {
      penalize(node, CONFIG.SCORE_FAILURE_DELTA, `DNS RCODE ${rcode}`);
    }
    return {
      url: node.url,
      body,
      latencyMs,
      rcode,
      usable,
      truncated: (bodyBytes[2] & 0x02) !== 0,
      degraded: !usable,
      cacheTTL: validation.cacheTTL
    };
  } catch (err) {
    // A losing attempt is cancelled by the race. It is not an upstream fault, so it is not scored.
    if (signal.aborted && signal.reason === 'winner-selected') throw err;
    if (signal.aborted && signal.reason === 'timeout') {
      node.timeout += 1;
      penalize(node, CONFIG.SCORE_TIMEOUT_DELTA, 'timeout', false);
    } else {
      penalize(node, CONFIG.SCORE_FAILURE_DELTA, upstreamFailureDetails(err));
    }
    throw err;
  } finally {
    clearTimeout(timeout);
  }
}
// Normalize arbitrary upstream rejection values without mutating the original error.
function upstreamFailureDetails(error) {
  // Fetch and stream implementations may reject with frozen objects or hostile getters. Never
  // mutate or repeatedly inspect the original value while recording an upstream failure.
  let message = 'Network failure';
  let kind = 'network';
  try {
    if (typeof error === 'string' && error) {
      message = error;
    } else if (error instanceof Error && error.message) {
      message = error.message;
    } else if (error && typeof error === 'object') {
      if (typeof error.message === 'string' && error.message) message = error.message;
    }
    if (error && typeof error === 'object' && typeof error.kind === 'string' && error.kind) {
      kind = error.kind;
    }
  } catch (_) {
    // A hostile proxy/getter is still a network failure; preserve a safe generic description.
  }
  return taggedError(message, { kind });
}
function discardBody(res) {
  // Cancellation is best-effort and must never replace the HTTP/content-type error
  // that caused the response to be discarded. Streams can throw synchronously when locked.
  try { res.body?.cancel().catch(() => {}); } catch (_) {}
}
function isDNSMessageContentType(value) {
  return String(value || '').split(';', 1)[0].trim().toLowerCase() === DNS_MEDIA_TYPE;
}
// Single-pass DNS response validation and cache-TTL computation. Strict mode is entered when
// either expectedID or queryBytes is given. A non-null expectedID pins the transaction ID, and
// non-null queryBytes requires the question to match the query on the wire. Strict mode also
// requires exactly one question and rejects trailing bytes. Lenient mode (both null) only walks
// the wire format without checking the ID or question; the unit tests use it to exercise the TTL
// rules in isolation. Every production caller (relay() and lookupEdgeCache()) passes both an expected
// ID and the query, so production always runs strict. relay() analyses each upstream packet in
// this one pass, and the cache TTL it computes is reused for the cache writes.
function validateDNSResponse(responseBuffer, expectedID, queryBytes) {
  const bytes = new Uint8Array(responseBuffer);
  const strict = expectedID !== null || queryBytes !== null;
  const checkID = expectedID !== null;
  const checkQuestion = queryBytes !== null;
  if (bytes.length < DNS_HEADER_BYTES) {
    return { ok: false, error: 'Upstream returned short DNS response', rcode: 0, cacheTTL: 0 };
  }
  const id = (bytes[0] << 8) | bytes[1];
  const flags = (bytes[2] << 8) | bytes[3];
  const rcode = flags & 0x000f;
  if (checkID && id !== expectedID) {
    return { ok: false, error: 'Upstream response ID mismatch', rcode, cacheTTL: 0 };
  }
  if ((flags & 0x8000) === 0) {
    return { ok: false, error: 'Upstream returned a DNS query, not response', rcode, cacheTTL: 0 };
  }
  // Do not relay/cache responses that set the reserved DNS header Z bit.
  if ((flags & 0x0040) !== 0) {
    return { ok: false, error: RESERVED_BIT_ERROR, rcode, cacheTTL: 0 };
  }
  if (strict && (flags & 0x7800) !== 0) {
    return { ok: false, error: 'Unexpected DNS opcode in upstream response', rcode, cacheTTL: 0 };
  }
  const qdcount = (bytes[4] << 8) | bytes[5];
  const ancount = (bytes[6] << 8) | bytes[7];
  const nscount = (bytes[8] << 8) | bytes[9];
  const arcount = (bytes[10] << 8) | bytes[11];
  if (strict && qdcount !== 1) {
    return { ok: false, error: 'Unexpected question count in upstream response', rcode, cacheTTL: 0 };
  }
  const nameContext = createDNSNameContext();
  let offset = DNS_HEADER_BYTES;
  for (let i = 0; i < qdcount; i++) {
    offset = skipDNSName(bytes, offset, nameContext);
    if (offset < 0 || offset + 4 > bytes.length) {
      return { ok: false, error: 'Malformed question in upstream response', rcode, cacheTTL: 0 };
    }
    if (checkQuestion && !questionMatchesQuery(bytes, offset, queryBytes)) {
      return { ok: false, error: 'Upstream response question does not match the query', rcode, cacheTTL: 0 };
    }
    offset += 4;
  }
  let answerMin = Infinity;
  let authorityMin = Infinity;
  let soaNegativeMin = Infinity;
  // RFC 6891 section 6.1.3: the top 8 bits of the OPT record's TTL extend the 4-bit header
  // RCODE. A valid message has at most one OPT in the additional section.
  let extendedRcode = 0;
  let sawOPT = false;
  const authorityEnd = ancount + nscount;
  const rrTotal = authorityEnd + arcount;
  for (let i = 0; i < rrTotal; i++) {
    const rr = readResourceRecord(bytes, offset, nameContext);
    if (!rr) {
      return { ok: false, error: 'Malformed resource record in upstream response', rcode, cacheTTL: 0 };
    }
    offset = rr.rdEnd;
    if (rr.type === 41) {
      // RFC 6891: OPT is a single pseudo-RR in the additional section, with a literal
      // root owner. Reject invalid placement/duplicates instead of misreading its RCODE.
      if (i < authorityEnd || sawOPT || !rr.ownerIsRoot) {
        return { ok: false, error: 'Malformed OPT record in upstream response', rcode, cacheTTL: 0 };
      }
      sawOPT = true;
      extendedRcode = rr.ttl >>> 24;
      continue;
    }
    if (i >= authorityEnd) continue;
    const rrTTL = effectiveTTL(rr.ttl);
    if (i < ancount) {
      answerMin = Math.min(answerMin, rrTTL);
    } else {
      authorityMin = Math.min(authorityMin, rrTTL);
      if (rr.type === 6) {
        // readResourceRecord() already proved the SOA RDATA ends with its 20 numeric octets.
        soaNegativeMin = Math.min(soaNegativeMin, effectiveTTL(readUint32(bytes, rr.rdEnd - 4)));
      }
    }
  }
  if (strict && offset !== bytes.length) {
    return { ok: false, error: 'Trailing bytes in upstream response', rcode, cacheTTL: 0 };
  }
  const fullRcode = rcode | (extendedRcode << 4);
  let cacheTTL = 0;
  // Truncated (TC) answers and non-NOERROR/NXDOMAIN rcodes are relayed but never cached.
  // RFC 6891 section 6.2.1: OPT pseudo-RRs are transaction metadata and must not be cached.
  if (!sawOPT && (flags & 0x0200) === 0 && (fullRcode === 0 || fullRcode === 3)) {
    const negativeTTL = soaNegativeMin === Infinity ? Infinity : Math.min(authorityMin, soaNegativeMin);
    // A negative answer (NXDOMAIN/NODATA) needs an SOA; any answer-section records
    // (for example the CNAME chain in front of an NXDOMAIN) bound the lifetime too.
    if (!(negativeTTL === Infinity && (fullRcode === 3 || ancount === 0))) {
      const ttl = Math.min(answerMin, negativeTTL);
      if (Number.isFinite(ttl) && ttl > 0) {
        cacheTTL = clamp(
          Math.floor(ttl),
          CONFIG.EDGE_CACHE_MIN_TTL_SECONDS,
          CONFIG.EDGE_CACHE_MAX_TTL_SECONDS
        );
      }
    }
  }
  return { ok: true, error: null, rcode: fullRcode, cacheTTL };
}
function createDNSNameContext() {
  return { nameOffsets: new Set() };
}
// Walks one wire-format domain name starting at `offset` and returns the offset just past it, or -1
// when the name is malformed. `limit` bounds every read. Compression pointers are followed only when
// `allowPointers` is set; each pointer must target a prior name boundary when a `context` is given.
// The expanded length is capped at the DNS 255-octet limit, including across pointer jumps.
function walkDNSName(bytes, offset, limit, context, allowPointers) {
  let pos = offset;
  let end = -1;
  let jumps = 0;
  let expandedWireLength = 1;
  while (pos < limit) {
    const len = bytes[pos];
    if (len === 0) {
      if (context) context.nameOffsets.add(pos);
      return end < 0 ? pos + 1 : end;
    }
    if (allowPointers && (len & 0xc0) === 0xc0) {
      if (pos + 1 >= limit) return -1;
      const pointer = ((len & 0x3f) << 8) | bytes[pos + 1];
      if (pointer >= pos) return -1;
      if (context && (pointer < DNS_HEADER_BYTES || !context.nameOffsets.has(pointer))) return -1;
      // A compression pointer is itself the start of a prior name suffix and may
      // legally be the target of a later pointer. Mark it after validating its target.
      if (context) context.nameOffsets.add(pos);
      if (++jumps > 127) return -1;
      if (end < 0) end = pos + 2;
      pos = pointer;
      continue;
    }
    if ((len & 0xc0) !== 0 || pos + 1 + len > limit) return -1;
    if (expandedWireLength + len + 1 > 255) return -1;
    expandedWireLength += len + 1;
    if (context) context.nameOffsets.add(pos);
    pos += 1 + len;
  }
  return -1;
}
// Name that may use compression (question names, most RDATA names).
function skipDNSName(bytes, offset, context = null) {
  return walkDNSName(bytes, offset, bytes.length, context, true);
}
// Some RDATA name fields explicitly prohibit DNS compression. Keep their
// boundaries in the shared context so later, otherwise-valid names can point to them.
function skipUncompressedDNSName(bytes, offset, limit, context = null) {
  return walkDNSName(bytes, offset, limit, context, false);
}
// Two consecutive domain names filling RDATA from `pos` (MINFO, RP, PX, and the SOA names).
// Returns the offset after the second name, or -1.
function skipNamePair(bytes, pos, rdEnd, context) {
  const first = skipDNSName(bytes, pos, context);
  if (first < 0 || first > rdEnd) return -1;
  return skipDNSName(bytes, first, context);
}
function questionMatchesQuery(responseBytes, responseNameEnd, queryBytes) {
  const queryNameEnd = skipDNSName(queryBytes, DNS_HEADER_BYTES);
  if (queryNameEnd < 0 || queryNameEnd !== responseNameEnd) return false;
  // QTYPE and QCLASS (4 bytes) must exist in both packets. Checked explicitly: an out-of-range read is
  // undefined, and undefined === undefined would otherwise count as a match.
  if (responseNameEnd + 4 > responseBytes.length || queryNameEnd + 4 > queryBytes.length) return false;
  for (let i = DNS_HEADER_BYTES; i < responseNameEnd; i++) {
    let r = responseBytes[i];
    let q = queryBytes[i];
    if (r >= 65 && r <= 90) r += 32;
    if (q >= 65 && q <= 90) q += 32;
    if (r !== q) return false;
  }
  for (let i = 0; i < 4; i++) {
    if (responseBytes[responseNameEnd + i] !== queryBytes[queryNameEnd + i]) return false;
  }
  return true;
}
function reward(node, latencyMs) {
  node.ok += 1;
  node.lastLatencyMs = latencyMs;
  node.ewmaLatencyMs = node.ewmaLatencyMs == null
    ? latencyMs
    : Math.round(node.ewmaLatencyMs * 0.8 + latencyMs * 0.2);
  node.lastError = null;
  node.lastErrorKind = null;
  node.score = clamp(node.score + CONFIG.SCORE_SUCCESS_DELTA, CONFIG.SCORE_MIN, CONFIG.SCORE_MAX);
}
function penalize(node, amount, error, countFailure = true) {
  if (countFailure) node.fail += 1;
  node.lastError = String(error?.message || error || 'unknown').slice(0, 80);
  node.lastErrorKind = typeof error === 'object' && error?.kind
    ? String(error.kind).slice(0, 32)
    : (String(error || '').toLowerCase() === 'timeout' ? 'timeout' : null);
  node.score = clamp(node.score - amount, CONFIG.SCORE_MIN, CONFIG.SCORE_MAX);
}
function normalizeUncompressedQuestionName(bytes) {
  let offset = DNS_HEADER_BYTES;
  while (offset < bytes.length) {
    const len = bytes[offset];
    if (len === 0) return;
    if ((len & 0xc0) !== 0 || offset + 1 + len > bytes.length) return;
    for (let i = offset + 1; i <= offset + len; i++) {
      const value = bytes[i];
      if (value >= 65 && value <= 90) bytes[i] = value + 32;
    }
    offset += 1 + len;
  }
}
// Wire bytes used for cache identity: transaction ID zeroed and ASCII letters in an
// uncompressed question name folded to lower case. Always returns a fresh buffer.
function normalizeQueryForKey(packet) {
  const normalized = packet.slice();
  normalized[0] = 0;
  normalized[1] = 0;
  normalizeUncompressedQuestionName(normalized);
  return normalized;
}
// Exact key for the isolate-local maps (L1 cache and in-flight jobs): the normalized bytes
// themselves. Two different questions can never collide, and no async digest is needed.
function localKeyFromNormalized(normalized) {
  // Chunked: one fromCharCode call per 8 bytes, with no argument list as long as the message.
  // The result equals String.fromCharCode.apply(null, normalized) for every input.
  let key = '';
  let i = 0;
  const bulkEnd = normalized.length - (normalized.length % 8);
  for (; i < bulkEnd; i += 8) {
    key += String.fromCharCode(
      normalized[i], normalized[i + 1], normalized[i + 2], normalized[i + 3],
      normalized[i + 4], normalized[i + 5], normalized[i + 6], normalized[i + 7]
    );
  }
  for (; i < normalized.length; i++) key += String.fromCharCode(normalized[i]);
  return key;
}
const HEX_BYTE = Array.from({ length: 256 }, (_, n) => n.toString(16).padStart(2, '0'));
// Key for the data-center-local L2 Cache API entry: the first 128 bits of SHA-256 over the
// normalized bytes, rendered as 32 hex characters.
async function edgeKeyFromNormalized(normalized) {
  const digest = await crypto.subtle.digest('SHA-256', normalized);
  const view = new Uint8Array(digest, 0, 16);
  let out = '';
  for (let i = 0; i < 16; i++) out += HEX_BYTE[view[i]];
  return out;
}
function getCache(key) {
  const item = APP_STATE.cache.get(key);
  if (!item) return null;
  if (Date.now() >= item.expiresAt) {
    removeCacheEntry(key);
    return null;
  }
  APP_STATE.cache.delete(key);
  APP_STATE.cache.set(key, item);
  return item;
}
function setCache(key, body, ttlSeconds, storedAt = Date.now(), expiresAtMs = null) {
  const ttl = Math.max(1, Math.floor(ttlSeconds));
  const bytes = body.byteLength;
  removeCacheEntry(key);
  // An answer larger than the whole byte budget is never admitted, so it cannot flush every other entry.
  if (bytes > CONFIG.MAX_CACHE_BYTES) return;
  APP_STATE.cache.set(key, {
    body,
    bytes,
    storedAt,
    expiresAt: expiresAtMs ?? storedAt + ttl * 1000
  });
  APP_STATE.cacheBytes += bytes;
  trimCache();
}
// Empties the L1 cache and resets its byte counter in the same step. Clearing APP_STATE.cache
// directly would leave cacheBytes overstated, so use this instead.
function clearLocalCache() {
  APP_STATE.cache.clear();
  APP_STATE.cacheBytes = 0;
}
// Removes one L1 entry and releases its bytes from the budget. Missing keys are a no-op.
function removeCacheEntry(key) {
  const item = APP_STATE.cache.get(key);
  if (!item) return;
  APP_STATE.cache.delete(key);
  APP_STATE.cacheBytes -= item.bytes ?? 0;
}
// Evicts least-recently-used entries until both the entry count and the byte budget are within limits.
function trimCache() {
  while (APP_STATE.cache.size > CONFIG.MAX_CACHE_ENTRIES || APP_STATE.cacheBytes > CONFIG.MAX_CACHE_BYTES) {
    // Loop guard: with no entries left there is nothing to evict, so stop rather than spin.
    if (APP_STATE.cache.size === 0) {
      APP_STATE.cacheBytes = 0;
      break;
    }
    removeCacheEntry(APP_STATE.cache.keys().next().value);
  }
}
function cappedTTL(ttlSeconds, maxSeconds) {
  if (!Number.isFinite(ttlSeconds)) return 0;
  return clamp(Math.floor(ttlSeconds), CONFIG.EDGE_CACHE_MIN_TTL_SECONDS, maxSeconds);
}
function readResourceRecord(bytes, offset, context = null) {
  const nameEnd = skipDNSName(bytes, offset, context);
  if (nameEnd < 0 || nameEnd + 10 > bytes.length) return null;
  const type = (bytes[nameEnd] << 8) | bytes[nameEnd + 1];
  const rrClass = (bytes[nameEnd + 2] << 8) | bytes[nameEnd + 3];
  const ttl = readUint32(bytes, nameEnd + 4);
  const rdLength = (bytes[nameEnd + 8] << 8) | bytes[nameEnd + 9];
  const rdataOffset = nameEnd + 10;
  const rdEnd = rdataOffset + rdLength;
  if (rdEnd > bytes.length) return null;
  if (!validateRData(bytes, type, rrClass, rdataOffset, rdEnd, context)) return null;
  return {
    type,
    ttl,
    rdataOffset,
    rdEnd,
    ownerIsRoot: bytes[offset] === 0 && nameEnd === offset + 1
  };
}
const SINGLE_NAME_TYPES = new Set([2, 3, 4, 5, 7, 8, 9, 12]);
const PREF_NAME_TYPES = new Set([15, 18, 21, 36]);
// RFC 9848 carries a TLS ECHConfigList inside the SVCB parameter. Check the
// redundant vector length and every version/length-delimited ECHConfig, while
// leaving unknown ECHConfig versions opaque as RFC 9849 requires.
function validateECHConfigContents(bytes, offset, end) {
  let pos = offset;
  if (pos + 5 > end) return false; // config_id, kem_id, and public-key length.
  pos += 3; // config_id and kem_id.
  const publicKeyLength = (bytes[pos] << 8) | bytes[pos + 1];
  pos += 2;
  if (publicKeyLength === 0 || pos + publicKeyLength + 2 > end) return false;
  pos += publicKeyLength;

  const cipherSuitesLength = (bytes[pos] << 8) | bytes[pos + 1];
  pos += 2;
  if (cipherSuitesLength < 4 || (cipherSuitesLength & 3) !== 0 || pos + cipherSuitesLength + 1 > end) return false;
  pos += cipherSuitesLength + 1; // Cipher suites and maximum_name_length.

  if (pos >= end) return false;
  const publicNameLength = bytes[pos++];
  if (publicNameLength === 0 || pos + publicNameLength + 2 > end) return false;
  pos += publicNameLength;

  const extensionsLength = (bytes[pos] << 8) | bytes[pos + 1];
  pos += 2;
  if (pos + extensionsLength !== end) return false;
  const extensionTypes = new Set();
  while (pos < end) {
    if (pos + 4 > end) return false;
    const extensionType = (bytes[pos] << 8) | bytes[pos + 1];
    const extensionLength = (bytes[pos + 2] << 8) | bytes[pos + 3];
    pos += 4;
    if (extensionTypes.has(extensionType) || pos + extensionLength > end) return false;
    extensionTypes.add(extensionType);
    pos += extensionLength;
  }
  return pos === end;
}

function validateECHConfigList(bytes, offset, length) {
  if (length < 6) return false; // 2-byte vector length plus one 4-byte ECHConfig header.
  const end = offset + length;
  const listLength = (bytes[offset] << 8) | bytes[offset + 1];
  if (listLength !== length - 2 || listLength < 4) return false;
  let pos = offset + 2;
  while (pos < end) {
    if (pos + 4 > end) return false;
    const version = (bytes[pos] << 8) | bytes[pos + 1];
    const configLength = (bytes[pos + 2] << 8) | bytes[pos + 3];
    pos += 4;
    if (pos + configLength > end) return false;
    // Unsupported future versions are skipped by clients. Validate the full
    // contents only for the ECH version defined by RFC 9849.
    if (version === 0xfe0d && !validateECHConfigContents(bytes, pos, pos + configLength)) return false;
    pos += configLength;
  }
  return pos === end;
}

// ASCII literals of RFC 6570 section 2.1, minus '[' and ']'. validateDohPath() rejects those two
// before calling this function, because RFC 3986 reserves them for IP-literal authority syntax.
function isUriTemplateLiteralCodePoint(codePoint) {
  if (codePoint < 0x80) {
    return codePoint === 0x21 || codePoint === 0x24 || codePoint === 0x26 ||
      (codePoint >= 0x28 && codePoint <= 0x3b) || codePoint === 0x3d ||
      (codePoint >= 0x3f && codePoint <= 0x5a) ||
      codePoint === 0x5f || (codePoint >= 0x61 && codePoint <= 0x7a) || codePoint === 0x7e;
  }
  // RFC 6570's ucschar and iprivate ranges; other Unicode code points are
  // not valid raw URI-template literals even when they are valid UTF-8.
  return (codePoint >= 0x00a0 && codePoint <= 0xd7ff) ||
    (codePoint >= 0xe000 && codePoint <= 0xf8ff) ||
    (codePoint >= 0xf900 && codePoint <= 0xfdcf) ||
    (codePoint >= 0xfdf0 && codePoint <= 0xffef) ||
    (codePoint >= 0x10000 && codePoint <= 0x1fffd) ||
    (codePoint >= 0x20000 && codePoint <= 0x2fffd) ||
    (codePoint >= 0x30000 && codePoint <= 0x3fffd) ||
    (codePoint >= 0x40000 && codePoint <= 0x4fffd) ||
    (codePoint >= 0x50000 && codePoint <= 0x5fffd) ||
    (codePoint >= 0x60000 && codePoint <= 0x6fffd) ||
    (codePoint >= 0x70000 && codePoint <= 0x7fffd) ||
    (codePoint >= 0x80000 && codePoint <= 0x8fffd) ||
    (codePoint >= 0x90000 && codePoint <= 0x9fffd) ||
    (codePoint >= 0xa0000 && codePoint <= 0xafffd) ||
    (codePoint >= 0xb0000 && codePoint <= 0xbfffd) ||
    (codePoint >= 0xc0000 && codePoint <= 0xcfffd) ||
    (codePoint >= 0xd0000 && codePoint <= 0xdfffd) ||
    (codePoint >= 0xe1000 && codePoint <= 0xefffd) ||
    (codePoint >= 0xf0000 && codePoint <= 0xffffd) ||
    (codePoint >= 0x100000 && codePoint <= 0x10fffd);
}

function isUriTemplateVarName(name) {
  const parts = name.split('.');
  if (parts.some((part) => part.length === 0)) return false;
  for (const part of parts) {
    for (let i = 0; i < part.length; i++) {
      const ch = part[i];
      if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
          (ch >= '0' && ch <= '9') || ch === '_') continue;
      if (ch === '%' && i + 2 < part.length && /^[0-9a-fA-F]{2}$/.test(part.slice(i + 1, i + 3))) {
        i += 2;
        continue;
      }
      return false;
    }
  }
  return true;
}

// RFC 9461 requires dohpath to be a relative RFC 6570 URI Template containing
// the literal `dns` variable. This validates the template grammar and UTF-8;
// it does not expand the template or decide whether a deployment's final path works.
function validateDohPath(bytes, offset, end) {
  let template;
  try {
    template = UTF8_DECODER.decode(bytes.subarray(offset, end));
  } catch {
    return false;
  }
  if (!template || template.startsWith('//') || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(template)) return false;
  // RFC 9113 :path carries an absolute-path (or '*', which is not a DoH
  // request target). A leading slash operator guarantees that prefix only
  // when its expansion includes the required, non-empty `dns` variable.
  let hasAbsolutePathPrefix = template.startsWith('/');
  if (!hasAbsolutePathPrefix && template.startsWith('{/')) {
    const close = template.indexOf('}', 2);
    if (close !== -1) {
      hasAbsolutePathPrefix = template.slice(2, close).split(',').some((specifier) => {
        let name = specifier;
        if (name.endsWith('*')) name = name.slice(0, -1);
        else {
          const modifier = name.lastIndexOf(':');
          if (modifier !== -1) name = name.slice(0, modifier);
        }
        return name === 'dns';
      });
    }
  }
  if (!hasAbsolutePathPrefix) return false;

  let hasDnsVariable = false;
  for (let i = 0; i < template.length;) {
    const ch = template[i];
    if (ch === '}') return false;
    if (ch !== '{') {
      const codePoint = template.codePointAt(i);
      // Fragments and raw square brackets cannot appear in an HTTP path/query.
      // RFC 3986 reserves brackets for IP-literal authority syntax; encode them
      // as %5B/%5D when they are intended as path data.
      if (ch === '#' || ch === '[' || ch === ']') return false;
      if (ch === '%') {
        if (!/^[0-9a-fA-F]{2}$/.test(template.slice(i + 1, i + 3))) return false;
        i += 3;
        continue;
      }
      if (!isUriTemplateLiteralCodePoint(codePoint)) return false;
      i += codePoint > 0xffff ? 2 : 1;
      continue;
    }

    const close = template.indexOf('}', i + 1);
    if (close < 0) return false;
    let expression = template.slice(i + 1, close);
    if (!expression || expression.includes('{')) return false;
    // Fragment expansion cannot form an HTTP :path value.
    if (expression[0] === '#') return false;
    if ('+./;?&'.includes(expression[0])) expression = expression.slice(1);
    if (!expression) return false;

    for (let variable of expression.split(',')) {
      if (!variable) return false;
      if (variable.endsWith('*')) {
        variable = variable.slice(0, -1);
      } else {
        const modifier = variable.lastIndexOf(':');
        if (modifier !== -1) {
          const prefixLength = variable.slice(modifier + 1);
          if (!/^[1-9][0-9]{0,3}$/.test(prefixLength)) return false;
          variable = variable.slice(0, modifier);
        }
      }
      if (!isUriTemplateVarName(variable)) return false;
      if (variable === 'dns') hasDnsVariable = true;
    }
    i = close + 1;
  }
  return hasDnsVariable;
}

function validateTLSGroupList(bytes, offset, end) {
  if (offset === end || ((end - offset) & 1) !== 0) return false;
  const groups = new Set();
  for (let pos = offset; pos < end; pos += 2) {
    const group = (bytes[pos] << 8) | bytes[pos + 1];
    if (groups.has(group)) return false;
    groups.add(group);
  }
  return true;
}

function validateDocPath(bytes, offset, end) {
  let pos = offset;
  while (pos < end) {
    const segmentLength = bytes[pos++];
    if (segmentLength === 0 || pos + segmentLength > end) return false;
    pos += segmentLength;
  }
  return true; // An empty value represents the root path.
}

// The current IANA `oots` entry points to an Internet-Draft. Keep this small
// wire-format check separate so it can be revised if that draft is replaced.
function validateOots(bytes, offset, end) {
  if (offset === end) return false;
  const protocols = new Set();
  let pos = offset;
  while (pos < end) {
    const idLength = bytes[pos++];
    if (idLength === 0 || pos + idLength + 1 > end) return false;
    let protocol = '';
    for (let i = 0; i < idLength; i++) {
      const octet = bytes[pos + i];
      if (octet > 0x7f) return false;
      protocol += String.fromCharCode(octet);
    }
    if (protocols.has(protocol)) return false;
    protocols.add(protocol);
    pos += idLength;
    // RFC draft-johani-dnsop-svcb-oots-00 requires receivers to clamp
    // values above 100 to 100, not reject the enclosing SVCB record.
    pos++;
  }
  return pos === end;
}

function validateRData(bytes, type, rrClass, rdataOffset, rdEnd, context) {
  if (rrClass === 1 && type === 1) return rdEnd - rdataOffset === 4;
  if (rrClass === 1 && type === 28) return rdEnd - rdataOffset === 16;
  if (SINGLE_NAME_TYPES.has(type)) {
    const end = skipDNSName(bytes, rdataOffset, context);
    return end >= 0 && end === rdEnd;
  }
  if (type === 39) {
    // RFC 6672 section 2.5: a DNAME Target name MUST NOT be compressed.
    const end = skipUncompressedDNSName(bytes, rdataOffset, rdEnd, context);
    return end >= 0 && end === rdEnd;
  }
  if (type === 14 || type === 17) {
    return skipNamePair(bytes, rdataOffset, rdEnd, context) === rdEnd;
  }
  if (type === 6) {
    // SOA: two names, then exactly five 32-bit numbers (20 octets) filling the rest of RDATA.
    const end = skipNamePair(bytes, rdataOffset, rdEnd, context);
    return end >= 0 && end + 20 === rdEnd;
  }
  if (PREF_NAME_TYPES.has(type)) {
    if (rdataOffset + 2 > rdEnd) return false;
    const end = skipDNSName(bytes, rdataOffset + 2, context);
    return end >= 0 && end === rdEnd;
  }
  if (type === 33) {
    if (rdataOffset + 6 > rdEnd) return false;
    // RFC 2782 prohibits compression in the SRV Target field.
    const end = skipUncompressedDNSName(bytes, rdataOffset + 6, rdEnd, context);
    return end >= 0 && end === rdEnd;
  }
  if (type === 26) {
    if (rdataOffset + 2 > rdEnd) return false;
    return skipNamePair(bytes, rdataOffset + 2, rdEnd, context) === rdEnd;
  }
  if (type === 35) {
    let pos = rdataOffset;
    if (pos + 4 > rdEnd) return false;
    pos += 4;
    for (let i = 0; i < 3; i++) {
      if (pos >= rdEnd) return false;
      const length = bytes[pos++];
      if (pos + length > rdEnd) return false;
      pos += length;
    }
    // RFC 3403 prohibits compression in the NAPTR Replacement field.
    const end = skipUncompressedDNSName(bytes, pos, rdEnd, context);
    return end >= 0 && end === rdEnd;
  }
  if (type === 24 || type === 46) {
    const fixed = 18;
    if (rdataOffset + fixed > rdEnd) return false;
    const signerStart = rdataOffset + fixed;
    // Legacy SIG (24) permits compression (RFC 2535); RRSIG (46) forbids it (RFC 4034).
    const end = type === 46
      ? skipUncompressedDNSName(bytes, signerStart, rdEnd, context)
      : skipDNSName(bytes, signerStart, context);
    return end >= 0 && end < rdEnd;
  }
  // KEY (25), DS (43), DNSKEY (48) and URI (256) all need at least their 4-byte fixed header.
  if (type === 25 || type === 43 || type === 48 || type === 256) {
    return rdEnd - rdataOffset >= 4;
  }
  if (type === 47) {
    const pos = skipUncompressedDNSName(bytes, rdataOffset, rdEnd, context);
    return pos >= 0 && pos < rdEnd && validateTypeBitmap(bytes, pos, rdEnd);
  }
  if (type === 50) {
    if (rdataOffset + 5 > rdEnd) return false;
    // RFC 5155 defines only the least-significant Opt-Out flag; all other
    // NSEC3 flag bits are reserved and must be zero.
    if ((bytes[rdataOffset + 1] & 0xfe) !== 0) return false;
    let pos = rdataOffset + 5;
    const saltLength = bytes[rdataOffset + 4];
    if (pos + saltLength + 1 > rdEnd) return false;
    pos += saltLength;
    const hashLength = bytes[pos++];
    // RFC 5155 requires a 1-255-octet Next Hashed Owner Name.
    if (hashLength === 0 || pos + hashLength > rdEnd) return false;
    pos += hashLength;
    return pos < rdEnd
      ? validateTypeBitmap(bytes, pos, rdEnd)
      : true;
  }
  if (type === 51) {
    if (rdataOffset + 5 > rdEnd || bytes[rdataOffset + 1] !== 0) return false;
    const saltLength = bytes[rdataOffset + 4];
    return rdataOffset + 5 + saltLength === rdEnd;
  }
  if (type === 64 || type === 65) {
    // RFC 9460 defines SVCB and HTTPS only in the Internet (IN) class.
    if (rrClass !== 1 || rdataOffset + 2 > rdEnd) return false;
    const svcPriority = (bytes[rdataOffset] << 8) | bytes[rdataOffset + 1];
    let pos = skipUncompressedDNSName(bytes, rdataOffset + 2, rdEnd, context);
    if (pos < 0 || pos > rdEnd) return false;
    let lastKey = -1;
    // AliasMode ignores SvcParams, so it does not need ServiceMode's key set.
    const svcParamKeys = svcPriority === 0 ? null : new Set();
    let mandatoryValueOffset = -1;
    let mandatoryValueLength = 0;
    let hasNoDefaultAlpn = false;

    while (pos < rdEnd) {
      if (pos + 4 > rdEnd) return false;
      const key = (bytes[pos] << 8) | bytes[pos + 1];
      const valueLength = (bytes[pos + 2] << 8) | bytes[pos + 3];
      pos += 4;
      const valueOffset = pos;
      const valueEnd = valueOffset + valueLength;
      if (key === 0xffff || key <= lastKey || valueEnd > rdEnd) return false;
      lastKey = key;

      // AliasMode recipients ignore SvcParams. In ServiceMode, validate the
      // registered wire formats defined by RFC 9460 while leaving unknown
      // extension keys opaque and forward-compatible.
      if (svcPriority !== 0) {
        svcParamKeys.add(key);
        if (key === 0) {
          // mandatory is a non-empty list of strictly increasing 16-bit keys.
          if (valueLength === 0 || (valueLength & 1) !== 0) return false;
          mandatoryValueOffset = valueOffset;
          mandatoryValueLength = valueLength;
        } else if (key === 1) {
          // alpn is one or more non-empty length-prefixed protocol IDs.
          if (valueLength === 0) return false;
          let itemOffset = valueOffset;
          while (itemOffset < valueEnd) {
            const itemLength = bytes[itemOffset++];
            if (itemLength === 0 || itemOffset + itemLength > valueEnd) return false;
            itemOffset += itemLength;
          }
          if (itemOffset !== valueEnd) return false;
        } else if (key === 2) {
          // no-default-alpn is empty and requires an alpn parameter.
          if (valueLength !== 0) return false;
          hasNoDefaultAlpn = true;
        } else if (key === 3) {
          // port is a single 16-bit unsigned integer.
          if (valueLength !== 2) return false;
        } else if (key === 4) {
          // ipv4hint is a non-empty sequence of four-octet addresses.
          if (valueLength === 0 || (valueLength & 3) !== 0) return false;
        } else if (key === 5) {
          // ech is an ECHConfigList, including its redundant 16-bit length prefix.
          if (!validateECHConfigList(bytes, valueOffset, valueLength)) return false;
        } else if (key === 6) {
          // ipv6hint is a non-empty sequence of sixteen-octet addresses.
          if (valueLength === 0 || (valueLength & 15) !== 0) return false;
        } else if (key === 7) {
          if (!validateDohPath(bytes, valueOffset, valueEnd)) return false;
        } else if (key === 8 || key === 11) {
          // ohttp and pvd are presence-only parameters with empty values.
          if (valueLength !== 0) return false;
        } else if (key === 9) {
          if (!validateTLSGroupList(bytes, valueOffset, valueEnd)) return false;
        } else if (key === 10) {
          if (!validateDocPath(bytes, valueOffset, valueEnd)) return false;
        } else if (key === 12) {
          if (!validateOots(bytes, valueOffset, valueEnd)) return false;
        }
      }

      pos = valueEnd;
    }

    if (svcPriority !== 0) {
      if (hasNoDefaultAlpn && !svcParamKeys.has(1)) return false;
      if (mandatoryValueOffset !== -1) {
        let previousMandatoryKey = -1;
        const mandatoryValueEnd = mandatoryValueOffset + mandatoryValueLength;
        for (let offset = mandatoryValueOffset; offset < mandatoryValueEnd; offset += 2) {
          const mandatoryKey = (bytes[offset] << 8) | bytes[offset + 1];
          if (mandatoryKey === 0 || mandatoryKey <= previousMandatoryKey || !svcParamKeys.has(mandatoryKey)) return false;
          previousMandatoryKey = mandatoryKey;
        }
      }
    }
    return true;
  }
  if (type === 257) {
    if (rdataOffset + 2 > rdEnd) return false;
    // RFC 8659 section 4.1: Tag Length is one octet (1-255); tags are ASCII letters/digits.
    const tagLength = bytes[rdataOffset + 1];
    const tagEnd = rdataOffset + 2 + tagLength;
    if (tagLength === 0 || tagEnd > rdEnd) return false;
    for (let pos = rdataOffset + 2; pos < tagEnd; pos++) {
      const ch = bytes[pos];
      if (!((ch >= 0x30 && ch <= 0x39) || (ch >= 0x41 && ch <= 0x5a) || (ch >= 0x61 && ch <= 0x7a))) {
        return false;
      }
    }
    return true;
  }
  if (type === 52 || type === 53) {
    return rdEnd - rdataOffset >= 3;
  }
  if (type === 16) {
    // RFC 1035 section 3.3.14: one or more character-strings, each a length octet followed by that many octets.
    if (rdataOffset >= rdEnd) return false;
    let pos = rdataOffset;
    while (pos < rdEnd) pos += 1 + bytes[pos];
    return pos === rdEnd;
  }
  if (type === 41) {
    // RFC 6891 section 6.1.2: RDATA is a sequence of options, each a 2-byte code, a 2-byte length and that many octets.
    let pos = rdataOffset;
    while (pos < rdEnd) {
      if (pos + 4 > rdEnd) return false;
      pos += 4 + ((bytes[pos + 2] << 8) | bytes[pos + 3]);
    }
    return pos === rdEnd;
  }
  return true;
}
function validateTypeBitmap(bytes, offset, end) {
  let pos = offset;
  let previousWindow = -1;
  while (pos < end) {
    if (pos + 2 > end) return false;
    const window = bytes[pos++];
    const length = bytes[pos++];
    if (window <= previousWindow || length < 1 || length > 32 || pos + length > end) return false;
    // RFC 4034 section 4.1.2 (also used by NSEC3) requires trailing zero octets to be omitted.
    if (bytes[pos + length - 1] === 0) return false;
    previousWindow = window;
    pos += length;
  }
  return pos === end;
}
function effectiveTTL(ttl) {
  return ttl > 0x7fffffff ? 0 : ttl;
}
function readUint32(bytes, offset) {
  return (((bytes[offset] * 0x100 + bytes[offset + 1]) * 0x100 + bytes[offset + 2]) * 0x100 + bytes[offset + 3]) >>> 0;
}
function writeUint32(bytes, offset, value) {
  bytes[offset] = (value >>> 24) & 0xff;
  bytes[offset + 1] = (value >>> 16) & 0xff;
  bytes[offset + 2] = (value >>> 8) & 0xff;
  bytes[offset + 3] = value & 0xff;
}
function restoreQuestionCase(target, query) {
  const maxLen = Math.min(query.length, target.length);
  let offset = DNS_HEADER_BYTES;
  while (offset < maxLen) {
    const len = query[offset];
    if (len === 0) return;
    if ((len & 0xc0) !== 0 || target[offset] !== len) return;
    if (offset + 1 + len > maxLen) return;
    for (let i = offset + 1; i <= offset + len; i++) {
      const q = query[i];
      const t = target[i];
      if ((q >= 65 && q <= 90 ? q + 32 : q) !== (t >= 65 && t <= 90 ? t + 32 : t)) return;
    }
    for (let i = offset + 1; i <= offset + len; i++) target[i] = query[i];
    offset += 1 + len;
  }
}
// Returns an expanded, ASCII-case-folded wire name for use in DNS RRset identity keys.
// The packet has already passed compression validation, but this local walk remains bounded.
// Bytes go into one reusable buffer that is turned into a string once per name, rather than one
// string concatenation per byte: the walk runs for every authority record on each cache hit.
const CANON_NAME_SCRATCH = new Uint8Array(256);
function canonicalDNSNameKey(bytes, offset) {
  let pos = offset;
  let jumps = 0;
  let expandedLength = 1;
  let n = 0;
  while (pos < bytes.length) {
    const len = bytes[pos];
    if (len === 0) {
      CANON_NAME_SCRATCH[n++] = 0;
      return String.fromCharCode.apply(null, CANON_NAME_SCRATCH.subarray(0, n));
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= bytes.length) return null;
      const pointer = ((len & 0x3f) << 8) | bytes[pos + 1];
      if (pointer >= pos || ++jumps > 127) return null;
      pos = pointer;
      continue;
    }
    if ((len & 0xc0) !== 0 || pos + 1 + len > bytes.length) return null;
    if (expandedLength + len + 1 > 255) return null;
    CANON_NAME_SCRATCH[n++] = len;
    for (let i = pos + 1; i <= pos + len; i++) {
      const value = bytes[i];
      CANON_NAME_SCRATCH[n++] = value >= 65 && value <= 90 ? value + 32 : value;
    }
    expandedLength += len + 1;
    pos += len + 1;
  }
  return null;
}
function dnsRRsetKey(ownerKey, rrClass, type) {
  return ownerKey + String.fromCharCode(
    (rrClass >>> 8) & 0xff, rrClass & 0xff, (type >>> 8) & 0xff, type & 0xff
  );
}
// Cache hits re-walk the stored packet to age its TTLs. Every packet reaches either cache
// only after relay() has fully validated it, and an L2 read revalidates it before use, so
// this pass only needs record boundaries: it skips RDATA revalidation and allocates no
// name-offset set, which matters because it runs on every cache hit.
// Callers pass only messages that relay(), lookupEdgeCache() or the L1 cache have already validated,
// so the message always holds at least a full DNS header. ageMs is the exact non-negative elapsed age.
function patchDNSResponseForAge(responseBuffer, queryID, ageMs, queryBytes) {
  const copy = new Uint8Array(responseBuffer).slice();
  copy[0] = (queryID >> 8) & 0xff;
  copy[1] = queryID & 0xff;
  if (queryBytes) restoreQuestionCase(copy, queryBytes);
  // Normalize RFC 2181 top-bit TTLs even for a fresh MISS or cache hit. Round the remaining TTL
  // down from milliseconds so a fractional second can never extend the upstream's advertised lifetime.
  const qdcount = (copy[4] << 8) | copy[5];
  const ancount = (copy[6] << 8) | copy[7];
  const nscount = (copy[8] << 8) | copy[9];
  const arcount = (copy[10] << 8) | copy[11];
  const authorityEnd = ancount + nscount;
  let offset = DNS_HEADER_BYTES;
  for (let i = 0; i < qdcount; i++) {
    offset = skipDNSName(copy, offset);
    if (offset < 0 || offset + 4 > copy.length) return copy.buffer;
    offset += 4;
  }

  // Discover the negative TTL before patching the records: NSEC/NSEC3 proofs and their
  // signatures can appear before or after the SOA in the authority section.
  const rrStart = offset;
  let negativeTTL = Infinity;
  const negativeRRsetTTLs = nscount > 0 ? new Map() : null;
  // Canonical owner key of each authority record, filled by the discovery pass (null when the record
  // names no RRset) and read back by the replay pass, so each owner name is walked once per hit.
  const authorityOwnerKeys = nscount > 0 ? new Array(nscount) : null;
  // Most positive answers have no authority records. Skip the discovery pass entirely in that
  // common case; only authority data can introduce the SOA-backed negative TTL cap.
  if (nscount > 0) {
    let scanOffset = rrStart;
    for (let i = 0; i < authorityEnd; i++) {
      const nameEnd = skipDNSName(copy, scanOffset);
      if (nameEnd < 0 || nameEnd + 10 > copy.length) return copy.buffer;
      const type = (copy[nameEnd] << 8) | copy[nameEnd + 1];
      const rrClass = (copy[nameEnd + 2] << 8) | copy[nameEnd + 3];
      const ttl = effectiveTTL(readUint32(copy, nameEnd + 4));
      const rdataOffset = nameEnd + 10;
      const rdEnd = rdataOffset + ((copy[nameEnd + 8] << 8) | copy[nameEnd + 9]);
      if (rdEnd > copy.length) return copy.buffer;
      if (i >= ancount) {
        let coveredType = 0;
        if ((type === 24 || type === 46) && rdEnd - rdataOffset >= 2) {
          coveredType = (copy[rdataOffset] << 8) | copy[rdataOffset + 1];
        }
        const rrsetType = type === 6 || type === 47 || type === 50
          ? type
          : ((type === 24 || type === 46) && (coveredType === 6 || coveredType === 47 || coveredType === 50)
            ? coveredType
            : 0);
        if (type === 6) {
          // Validated SOA RDATA ends in the 32-bit MINIMUM field.
          const minimum = effectiveTTL(readUint32(copy, rdEnd - 4));
          negativeTTL = Math.min(negativeTTL, ttl, minimum);
        }
        if (rrsetType !== 0) {
          const ownerKey = canonicalDNSNameKey(copy, scanOffset);
          authorityOwnerKeys[i - ancount] = ownerKey;
          if (ownerKey !== null) {
            const key = dnsRRsetKey(ownerKey, rrClass, rrsetType);
            // RFC 4034 requires each RRSIG TTL to match its covered RRset. If malformed
            // input disagrees, use the shortest observed TTL for the RRset and all signatures.
            const candidateTTL = type === 6
              ? Math.min(ttl, effectiveTTL(readUint32(copy, rdEnd - 4)))
              : ttl;
            const priorTTL = negativeRRsetTTLs.get(key);
            if (priorTTL === undefined || candidateTTL < priorTTL) {
              negativeRRsetTTLs.set(key, candidateTTL);
            }
          }
        }
      }
      scanOffset = rdEnd;
    }
  }

  const rrTotal = authorityEnd + arcount;
  offset = rrStart;
  for (let i = 0; i < rrTotal; i++) {
    const nameEnd = skipDNSName(copy, offset);
    if (nameEnd < 0 || nameEnd + 10 > copy.length) return copy.buffer;
    const type = (copy[nameEnd] << 8) | copy[nameEnd + 1];
    const rdLength = (copy[nameEnd + 8] << 8) | copy[nameEnd + 9];
    const rdataOffset = nameEnd + 10;
    const rdEnd = rdataOffset + rdLength;
    if (rdEnd > copy.length) return copy.buffer;
    if (type !== 41) {
      let ttl = effectiveTTL(readUint32(copy, nameEnd + 4));
      const inAuthority = i >= ancount && i < authorityEnd;
      if (inAuthority && negativeTTL !== Infinity) {
        let rrsetType = 0;
        if (type === 6 || type === 47 || type === 50) {
          rrsetType = type;
          if (type === 6) {
            // RFC 2308: an authority SOA carries min(SOA RR TTL, SOA.MINIMUM).
            ttl = Math.min(ttl, effectiveTTL(readUint32(copy, rdEnd - 4)));
          } else {
            // RFC 9077: returned NSEC and NSEC3 proof TTLs MUST use the SOA negative
            // lifetime bound, or aggressive denial can outlive the SOA-backed denial.
            ttl = Math.min(ttl, negativeTTL);
          }
        } else if ((type === 24 || type === 46) && rdLength >= 2) {
          const coveredType = (copy[rdataOffset] << 8) | copy[rdataOffset + 1];
          if (coveredType === 6 || coveredType === 47 || coveredType === 50) {
            // SIG/RRSIG TTLs are paired by owner, class and covered type, not merely by
            // the global SOA cap: one owner can have NSEC and NSEC3 signatures with
            // different TTLs. An orphan signature still receives the SOA safety bound.
            rrsetType = coveredType;
            ttl = Math.min(ttl, negativeTTL);
          }
        }
        if (rrsetType !== 0) {
          const ownerKey = authorityOwnerKeys[i - ancount];
          if (ownerKey !== null) {
            const rrsetTTL = negativeRRsetTTLs?.get(
              dnsRRsetKey(ownerKey, (copy[nameEnd + 2] << 8) | copy[nameEnd + 3], rrsetType)
            );
            if (rrsetTTL !== undefined) ttl = Math.min(ttl, rrsetTTL);
          }
        }
      }
      writeUint32(copy, nameEnd + 4, remainingTTLSeconds(ttl, ageMs));
    }
    offset = rdEnd;
  }
  return copy.buffer;
}
function makeEdgeCacheRequest(origin, key) {
  return new Request(`${origin}${CONFIG.EDGE_CACHE_PATH}/${key}`, { method: 'GET' });
}
const EDGE_LOOKUP_TIMED_OUT = Symbol('edge-lookup-timed-out');
// Bounds the whole L2 read (match and body) by EDGE_CACHE_LOOKUP_TIMEOUT_MS. A lookup that settles
// late is dropped: its result is a plain object, so nothing needs releasing.
async function getEdgeCache(key, queryID, origin, queryBytes) {
  let timer = null;
  const controller = new AbortController();
  const timedOut = new Promise((resolve) => {
    timer = setTimeout(() => {
      controller.abort('edge-lookup-timeout');
      resolve(EDGE_LOOKUP_TIMED_OUT);
    }, CONFIG.EDGE_CACHE_LOOKUP_TIMEOUT_MS);
  });
  try {
    const hit = await Promise.race([
      lookupEdgeCache(key, queryID, origin, queryBytes, controller.signal),
      timedOut
    ]);
    return hit === EDGE_LOOKUP_TIMED_OUT ? null : hit;
  } finally {
    clearTimeout(timer);
  }
}
async function lookupEdgeCache(key, queryID, origin, queryBytes, signal = null) {
  try {
    const cache = caches.default;
    const cacheKey = makeEdgeCacheRequest(origin, key);
    const hit = await cache.match(cacheKey);
    if (!hit) return null;
    // Cache.match() itself has no AbortSignal parameter. If it resolves after the overall
    // lookup deadline, cancel its body immediately instead of starting a late read.
    if (signal?.aborted) {
      discardBody(hit);
      return null;
    }
    if (hit.status !== 200 || !isDNSMessageContentType(hit.headers.get('content-type'))) {
      discardBody(hit);
      return null;
    }
    // Cache entries are an optimization, not trusted resolver output. Validate the
    // cheap metadata headers before paying for the (stream-limited) body read, so
    // expired or malformed entries are discarded without buffering their payload.
    const storedHeader = hit.headers.get('x-doh-stored-at');
    const ttlHeader = hit.headers.get('x-doh-ttl');
    const storedAt = storedHeader ? Number(storedHeader) : NaN;
    const ttlSeconds = ttlHeader ? Number(ttlHeader) : NaN;
    const now = Date.now();
    if (
      !Number.isSafeInteger(storedAt)
      || storedAt <= 0
      || storedAt > now
      || !Number.isSafeInteger(ttlSeconds)
      || ttlSeconds <= 0
      || ttlSeconds > CONFIG.EDGE_CACHE_MAX_TTL_SECONDS
    ) {
      discardBody(hit);
      return null;
    }
    const body = (await readCappedBody(
      hit,
      CONFIG.MAX_UPSTREAM_DNS_MESSAGE_BYTES,
      () => new Error('L2 cache entry too large'),
      signal
    )).buffer;
    // Cache values are stored with their DNS transaction ID zeroed. Recheck the full
    // DNS structure, matching question, and effective DNS TTL to avoid serving corrupt
    // or mismatched cache content even when its metadata looks plausible.
    const analysis = validateDNSResponse(body, 0, queryBytes);
    if (!analysis.ok) return null;
    if (analysis.cacheTTL <= 0 || ttlSeconds > analysis.cacheTTL) return null;
    const ageMs = ageMillisecondsSince(storedAt);
    if (ageMs >= ttlSeconds * 1000) return null;
    return {
      body,
      storedAt,
      ttlSeconds,
      ageMs,
      responseBody: patchDNSResponseForAge(body, queryID, ageMs, queryBytes)
    };
  } catch (_) {
    return null;
  }
}
async function putEdgeCache(key, body, ttlSeconds, storedAt, origin) {
  try {
    // Cache API max-age starts at write time, while the DNS TTL started with the upstream race.
    // Round the exact remaining milliseconds down so s-maxage cannot outlive the DNS TTL.
    const remainingTTL = remainingTTLSeconds(ttlSeconds, ageMillisecondsSince(storedAt));
    if (remainingTTL <= 0) return;
    const cache = caches.default;
    const cacheKey = makeEdgeCacheRequest(origin, key);
    const response = new Response(body, {
      status: 200,
      headers: {
        'content-type': DNS_MEDIA_TYPE,
        'cache-control': `public, s-maxage=${remainingTTL}`,
        'x-doh-stored-at': String(storedAt),
        'x-doh-ttl': String(ttlSeconds)
      }
    });
    await cache.put(cacheKey, response);
  } catch (_) {
    // L2 is best-effort: a failed put never affects the client response.
  }
}
function maybeSweepState() {
  const now = Date.now();
  if (now - APP_STATE.lastSweepAt < CONFIG.STATE_SWEEP_INTERVAL_MS) return;
  for (const [key, item] of APP_STATE.cache) {
    if (now >= item.expiresAt) removeCacheEntry(key);
  }
  for (const [ip, stats] of APP_STATE.throttle) {
    if (now >= stats.resetAt) APP_STATE.throttle.delete(ip);
  }
  APP_STATE.lastSweepAt = now;
}
async function allowDNSRequest(ip, env) {
  const key = rateLimitKey(ip);
  try {
    // Keep both binding and method property access inside the guard: a malformed
    // environment object can expose throwing getters before the call is reached.
    const limiter = env?.DNS_RATE_LIMITER;
    const limit = limiter?.limit;
    if (typeof limit === 'function') {
      const result = await limit.call(limiter, { key });
      if (typeof result?.success === 'boolean') return result.success;
    }
  } catch (_) {
    // Missing/throwing/malformed binding: fall through to the local limiter.
  }
  return localRateLimit(key);
}
// An IPv6 client normally controls a whole /64, so limit per /64 instead of per address;
// otherwise rotating addresses inside one prefix would bypass the limiter. IPv4 and
// non-IP values are returned unchanged.
function rateLimitKey(ip) {
  if (!ip.includes(':')) return ip;
  let address = ip.split('%', 1)[0];

  // IPv4-mapped IPv6 addresses have the same client identity as their embedded IPv4 address.
  // Convert a dotted-decimal tail to two 16-bit groups before expanding the IPv6 address.
  const lastColon = address.lastIndexOf(':');
  const dottedTail = address.slice(lastColon + 1);
  if (dottedTail.includes('.')) {
    const octets = dottedTail.split('.');
    if (
      octets.length !== 4
      || !octets.every((part) => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
    ) return ip;
    const [a, b, c, d] = octets.map(Number);
    const high = ((a << 8) | b).toString(16);
    const low = ((c << 8) | d).toString(16);
    address = `${address.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const halves = address.split('::');
  if (halves.length > 2) return ip;
  const head = halves[0] ? halves[0].split(':') : [];
  let groups = head;
  if (halves.length === 2) {
    const tail = halves[1] ? halves[1].split(':') : [];
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return ip;
    groups = [...head, ...new Array(fill).fill('0'), ...tail];
  }
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return ip;
  const words = groups.map((group) => Number.parseInt(group, 16));

  // Keep IPv4-mapped addresses in the same bucket as their ordinary IPv4 spelling. Grouping
  // them by /64 would collapse every mapped IPv4 client into the same all-zero /64 bucket.
  if (words.slice(0, 5).every((word) => word === 0) && words[5] === 0xffff) {
    return [words[6] >>> 8, words[6] & 0xff, words[7] >>> 8, words[7] & 0xff].join('.');
  }
  return `${words.slice(0, 4).map((word) => word.toString(16)).join(':')}::/64`;
}
function localRateLimit(ip) {
  const now = Date.now();
  const current = APP_STATE.throttle.get(ip);
  let stats = current || { count: 0, resetAt: now + CONFIG.RATE_LIMIT_WINDOW_MS };
  if (now >= stats.resetAt) {
    stats = { count: 0, resetAt: now + CONFIG.RATE_LIMIT_WINDOW_MS };
  }
  stats.count += 1;
  if (current) APP_STATE.throttle.delete(ip);
  APP_STATE.throttle.set(ip, stats);
  trimMap(APP_STATE.throttle, CONFIG.MAX_THROTTLE_ENTRIES);
  return stats.count <= CONFIG.RATE_LIMIT_MAX_REQUESTS;
}
function trimMap(map, maxEntries) {
  while (map.size > maxEntries) {
    const oldestKey = map.keys().next().value;
    map.delete(oldestKey);
  }
}
function getClientIP(req) {
  return req.headers.get('CF-Connecting-IP') || 'unknown';
}
function getHealthSnapshot() {
  return {
    version: VERSION,
    upstreams: RESOLVER_NODES.map((node) => ({
      url: node.url,
      score: node.score,
      ok: node.ok,
      fail: node.fail,
      timeout: node.timeout,
      ewmaLatencyMs: node.ewmaLatencyMs,
      lastLatencyMs: node.lastLatencyMs,
      lastError: node.lastError,
      lastErrorKind: node.lastErrorKind
    })),
    cacheEntries: APP_STATE.cache.size,
    cacheBytes: APP_STATE.cacheBytes,
    inflightEntries: APP_STATE.inflight.size,
    throttleEntries: APP_STATE.throttle.size,
    rateLimit: {
      maxRequests: CONFIG.RATE_LIMIT_MAX_REQUESTS,
      windowSeconds: CONFIG.RATE_LIMIT_WINDOW_MS / 1000,
      preferredBinding: 'DNS_RATE_LIMITER',
      invalidBindingFallback: 'per-isolate local limiter'
    },
    maxUpstreamDNSMessageBytes: CONFIG.MAX_UPSTREAM_DNS_MESSAGE_BYTES,
    stateSweepIntervalSeconds: CONFIG.STATE_SWEEP_INTERVAL_MS / 1000,
    maxSimultaneousUpstreams: RESOLVER_NODES.length,
    upstreamStrategy: 'parallel-race',
    cache: {
      l1: 'in-memory LRU',
      l2: 'Cloudflare Cache API (data-center-local)',
      localMaxEntries: CONFIG.MAX_CACHE_ENTRIES,
      localMaxBytes: CONFIG.MAX_CACHE_BYTES,
      localMaxTTLSeconds: CONFIG.LOCAL_CACHE_MAX_TTL_SECONDS,
      edgeMaxTTLSeconds: CONFIG.EDGE_CACHE_MAX_TTL_SECONDS
    }
  };
}
function dnsResponse(body, extraHeaders = {}) {
  return new Response(body, {
    status: 200,
    headers: {
      'content-type': DNS_MEDIA_TYPE,
      ...NO_STORE,
      ...NOSNIFF,
      ...extraHeaders
    }
  });
}
function textResponse(text, status, headers = {}) {
  return new Response(text, {
    status,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      ...NOSNIFF,
      ...headers
    }
  });
}
function jsonResponse(data, headers = {}) {
  return new Response(JSON.stringify(data), {
    status: 200,
    headers: { ...JSON_HEADERS, ...headers }
  });
}
// Factories for the errors raised at more than one call site, so each message is written once.
function dnsMessageTooLarge() {
  return taggedError('DNS message too large', { status: 413 });
}
function upstreamResponseTooLarge() {
  return taggedError('Upstream DNS response too large', { kind: 'response-too-large' });
}
function invalidBase64urlQuery() {
  return taggedError('Invalid base64url DNS query', { status: 400 });
}
function taggedError(message, props) {
  const error = Object.assign(new Error(message), props);
  if (Number.isInteger(props?.status)) {
    CLIENT_ERRORS.add(error);
  }
  return error;
}
function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}
function sanitizeHeaderValue(value) {
  return String(value).replace(/[\r\n]/g, '').slice(0, 200);
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[ch]));
}
export const __internals = {
  CONFIG,
  parseDNSQuestion,
  validateDNSResponse,
  skipDNSName,
  readResourceRecord,
  normalizeQueryForKey,
  localKeyFromNormalized,
  edgeKeyFromNormalized,
  serializeForScript,
  patchDNSResponseForAge,
  localRateLimit,
  rateLimitKey,
  decodeBase64Url,
  clearLocalCache,
  resolveWithParallelRace,
  isBetterDegraded,
  RESOLVER_NODES,
  createResolverNode,
  relay,
  getCache,
  setCache,
  APP_STATE
};
const UI_RESPONSE_CACHE = new Map();
const UI_RESPONSE_CACHE_MAX_ENTRIES = 16;
const UI_STATIC_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'public, max-age=300',
  ...NOSNIFF,
  'referrer-policy': 'no-referrer'
};
// The dashboard is fully self-contained: its only script and style are the inline blocks below.
// The CSP pins each one by SHA-256 hash, so no 'unsafe-inline' and no third-party origin is needed.
const UI_STYLE = `
*,*::before,*::after{box-sizing:border-box;border:0 solid}
[hidden]{display:none!important}
body{margin:0;min-height:100vh;padding:1rem;background:#020617;color:#cbd5e1;font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;line-height:1.5;overflow-x:hidden}
@media (min-width:768px){body{padding:3rem}}
button,input{font:inherit;color:inherit;margin:0;background:none}
button{cursor:pointer}
h1,h2,p{margin:0}
b{font-weight:700}
code{color:#22d3ee;background:#000;padding:3px 7px;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
a{color:inherit;text-decoration:none}
button:focus-visible,a:focus-visible{outline:2px solid #22d3ee;outline-offset:2px}
.wrap{max-width:56rem;margin:0 auto}
.glass{background:rgba(15,23,42,.7);-webkit-backdrop-filter:blur(15px);backdrop-filter:blur(15px);border:1px solid rgba(0,243,255,.08)}
.stack>*+*{margin-top:1.5rem}
.label{display:block;margin-bottom:1rem;font-size:11px;font-weight:900;letter-spacing:.1em;text-transform:uppercase;color:#06b6d4}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.lang-switch{position:fixed;top:1.5rem;right:1.5rem;z-index:50}
.lang-btn{display:flex;align-items:center;gap:1rem;padding:.75rem 1.5rem;border-radius:1rem;border-color:rgba(6,182,212,.2);font-size:.75rem;font-weight:700;transition:transform .2s}
.lang-btn:hover{transform:scale(1.02)}
.lang-menu{position:absolute;right:0;width:11rem;margin-top:.75rem;padding:.5rem;border-radius:1rem;border-color:#1e293b;box-shadow:0 25px 50px -12px rgba(0,0,0,.5)}
.lang-option{display:block;width:100%;margin-bottom:.25rem;padding:.75rem;border-radius:.75rem;font-size:.75rem;text-align:left;transition:background-color .2s}
.lang-option:last-child{margin-bottom:0}
.lang-option[lang="fa"]{text-align:right}
.lang-option:hover{color:#fff}
.lang-option[data-lang="en"]:hover{background:#0284c7}
.lang-option[data-lang="fa"]:hover{background:#059669}
.lang-option[data-lang="zh"]:hover{background:#0d9488}
.hero{padding:4rem 0;text-align:center}
@media (min-width:768px){.hero{padding:6rem 0}}
.hero h1{font-size:3rem;font-weight:900;line-height:1.1;background-image:linear-gradient(to right,#22d3ee,#7dd3fc,#34d399);-webkit-background-clip:text;background-clip:text;color:transparent}
@media (min-width:768px){.hero h1{font-size:4.5rem}}
.tagline{margin-top:2rem;font-size:10px;font-weight:700;letter-spacing:.3em;text-transform:uppercase;color:#64748b}
@media (min-width:768px){.tagline{font-size:12px}}
.card{margin-bottom:2.5rem;padding:2rem;border-radius:3rem;text-align:center}
@media (min-width:768px){.card{padding:3.5rem}}
.endpoint-field{margin-bottom:1.5rem}
.endpoint-input{width:100%;padding:1.25rem;border:1px solid #1e293b;border-radius:1rem;background:rgba(0,0,0,.4);color:#67e8f9;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.875rem;text-align:center;outline:none}
.endpoint-input:focus{border-color:rgba(6,182,212,.6)}
.copy-btn{padding:1.25rem 3rem;border-radius:1rem;background:#0891b2;color:#000;font-weight:900;box-shadow:0 20px 25px -5px rgba(0,0,0,.4);transition:all .2s}
.copy-btn:hover{background:#22d3ee}
.copy-btn:active{transform:scale(.95)}
.tabs-wrap{margin-bottom:4rem}
.tabs{display:flex;flex-wrap:wrap;justify-content:center;gap:.75rem;margin-bottom:2rem}
.tab-btn{padding:.75rem 1.5rem;border:1px solid #1e293b;border-radius:1rem;font-size:11px;font-weight:900;text-transform:uppercase;color:#94a3b8;transition:all .25s cubic-bezier(.4,0,.2,1)}
.tab-btn.is-active{background:#0ea5e9;color:#fff;border-color:#38bdf8;box-shadow:0 0 15px rgba(14,165,233,.3)}
.panels{min-height:300px}
.panel{padding:2.5rem;border-radius:3rem}
.panel:focus-visible{outline:2px solid #38bdf8;outline-offset:4px}
@media (min-width:768px){.panel{padding:3.5rem}}
.panel:not([hidden]){animation:fadeInUp .3s ease-out}
.panel-title{margin-bottom:2rem;font-size:1.5rem;font-weight:900}
.t-cyan{color:#cffafe}
.t-emerald{color:#d1fae5}
.t-teal{color:#ccfbf1}
.panel-desc{margin-bottom:1.5rem;font-size:.875rem;font-style:italic;color:#64748b}
.body-text{font-size:.875rem;line-height:1.625;color:#94a3b8}
.card-why{margin-bottom:5rem;padding:2rem;border-radius:3.5rem;border-color:rgba(12,74,110,.4);position:relative}
@media (min-width:768px){.card-why{padding:3rem}}
.why-title{display:flex;align-items:center;gap:.75rem;margin-bottom:1.5rem;font-size:1rem;font-weight:900;color:#38bdf8}
@media (min-width:768px){.why-title{font-size:1.125rem}}
.why-body{font-size:13px;line-height:2;color:#94a3b8}
@media (min-width:768px){.why-body{font-size:14px}}
.footer{display:flex;flex-direction:column;align-items:center;justify-content:space-between;gap:2rem;margin-top:8rem;padding-bottom:5rem;border-top:1px solid #0f172a;opacity:.6}
@media (min-width:768px){.footer{flex-direction:row}}
.footer-version{display:block;margin-bottom:.25rem;font-size:10px;font-weight:900;letter-spacing:.1em;color:#0891b2}
.footer-note{font-size:9px;text-transform:uppercase}
.footer-links{display:flex;gap:2.5rem;font-size:10px;font-weight:700;text-transform:uppercase}
.footer-links a:hover{color:#22d3ee}
@keyframes fadeInUp{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important;scroll-behavior:auto!important}}
`;

// Serialises a value as JSON that is safe inside an inline <script>. Only "</" (which could close
// the tag early) and "<!--" (which opens a script comment) need escaping; both stay valid JSON.
function serializeForScript(value) {
  return JSON.stringify(value)
    .replace(/<\//g, '<\\/')
    .replace(/<!--/g, '\\u003c!--');
}

const DASHBOARD_I18N = {
  en: {
      pageTitle: 'Secure DNS over HTTPS (DoH) Pro', main: 'Secure DNS over HTTPS', sub: 'Edge Resolve Network • Parallel DoH Resolution',
      urlL: 'Endpoint URL', cpT: 'COPY ENDPOINT', copied: 'LINK CAPTURED!', tabsLabel: 'Browser setup options', tabC: 'Chrome / Brave / Edge', tabF: 'Firefox', tabM: 'Android / iOS',
      cH: 'Setup for Chromium Browsers', cL: '<p>1. Open Browser <b>Settings</b> and type "DNS" in the search box.</p><p>2. Select <b>Security</b> &gt; Scroll to <b>Use Secure DNS</b>.</p><p>3. Choose <b>"With Custom"</b> provider.</p><p>4. Paste your DoH endpoint URL from the copy-box above.</p><p>5. Test by visiting a DNS-restricted website.</p>',
      fH: 'Setup for Firefox', fL: '<p>1. Open Firefox <code>Settings</code> and scroll down to <b>Network Settings</b>.</p><p>2. Click <b>Settings...</b> and check <b>"Enable DNS over HTTPS"</b> at the bottom.</p><p>3. Set provider to <b>Custom</b> and paste your unique URL.</p><p>4. Select <b>"Max Protection"</b> for stronger browser-level DNS privacy.</p>',
      mH: 'Android / iOS Logic', mD: 'This resolver is a DoH (HTTPS-based) service, which modern phones handle differently than system-wide settings.',
      mL: '<p><b>A) For Mobile Browsers:</b> Open Browser settings (Chrome/Firefox/Edge) on your phone and follow the desktop steps. <b>This is the best and fastest way.</b></p><p><b>B) For System-wide Apps:</b> We recommend using <b>RethinkDNS</b> or <b>Intra</b> apps. In these apps, set the DNS type to DoH and provide your unique DoH endpoint link.</p>',
      whyH: 'Why Browser-level DoH First? (Crucial Tip)',
      whyT: '<p>Browsers (Chrome, Edge, Firefox) have their own built-in DoH clients. They work with this Port 443 endpoint, so browser setup is the simplest and most reliable route.</p><p><b>System-wide settings vary:</b> the Private DNS option on Android expects a DoT hostname on Port 853, not an <code>https://</code> URL. Windows 11 and Apple devices can also use DoH, through a DoH template or a configuration profile, but those setups are more advanced.</p>',
      curL: 'ENGLISH'
  },
  fa: {
      pageTitle: 'سرویس امن DNS بر روی HTTPS (DoH) Pro', main: 'سرویس امن DNS بر روی HTTPS', sub: 'پاسخگویی همزمان با سه سرور DNS و انتخاب اولین پاسخ معتبر',
      urlL: 'آدرس مستقیم سرور شما (DoH)', cpT: 'کپی آدرس هوشمند', copied: 'لینک کپی شد!', tabsLabel: 'گزینه‌های راه‌اندازی مرورگر', tabC: 'خانواده کروم', tabF: 'فایرفاکس', tabM: 'اندروید / آیفون',
      cH: 'تنظیمات در کروم، اج و بریو', cL: '<p>۱. در تنظیمات مرورگر کلمه DNS را جستجو کنید.</p><p>۲. وارد بخش Security شوید.</p><p>۳. گزینه «Use Secure DNS» را انتخاب کنید.</p><p>۴. آدرس سرور را در فیلد Custom وارد کنید.</p><p>۵. با جستجوی یک سایت محدود، نتیجه را تست کنید.</p>',
      fH: 'تنظیمات در مرورگر فایرفاکس', fL: '<p>۱. در فایرفاکس وارد Settings شوید و DNS over HTTPS را جستجو کنید.</p><p>۲. گزینه Custom را انتخاب کنید.</p><p>۳. URL سرویس DoH را وارد کنید.</p><p>۴. برای حداکثر محافظت، گزینه Max Protection را فعال کنید.</p>',
      mH: 'استراتژی راه‌اندازی در موبایل', mD: 'اندروید برای Private DNS معمولاً hostname از نوع DoT می‌خواهد؛ برای این سرویس DoH، بهترین روش در مرورگر است:',
      mL: '<p><b>داخل مرورگر:</b> بهترین راه تنظیم مستقیم در بخش Secure DNS کروم یا فایرفاکس است.</p><p><b>برای اپ‌ها:</b> از اپ‌های <b>Intra</b> یا <b>RethinkDNS</b> کمک بگیرید و نوع DNS را DoH تنظیم کنید.</p>',
      whyH: 'چرا ابتدا در مرورگر؟',
      whyT: '<p>مرورگرهای Chrome، Edge و Firefox کلاینت DoH داخلی دارند و با این آدرس روی Port 443 کار می‌کنند؛ بنابراین ساده‌ترین و مطمئن‌ترین راه، تنظیم در مرورگر است.</p><p><b>تنظیمات سیستمی فرق دارند:</b> گزینه Private DNS در اندروید معمولاً hostname از نوع DoT روی پورت ۸۵۳ می‌خواهد و آدرس کامل https:// را نمی‌پذیرد. ویندوز ۱۱ و دستگاه‌های اپل هم می‌توانند از DoH استفاده کنند، اما با قالب DoH یا پروفایل تنظیمات، که روش‌های پیشرفته‌تری هستند.</p>',
      curL: 'فارسی (FA)'
  },
  zh: {
      pageTitle: 'Secure DoH 安全加密中心', main: 'Secure DoH 安全加密中心', sub: '基于边缘节点的三路并行 DNS 解析',
      urlL: 'DoH 配置终端', cpT: '复制配置地址', copied: '已复制!', tabsLabel: '浏览器设置选项', tabC: 'Chromium 引擎', tabF: 'Firefox 火狐', tabM: '安卓与 iOS',
      cH: 'Chromium 浏览器设置', cL: '<p>1. 进入浏览器“设置”，搜索“安全 DNS”。</p><p>2. 进入“使用安全 DNS”选项。</p><p>3. 选择“自定义 (Custom)”。</p><p>4. 把当前 Worker 的 URL 粘贴进去。</p><p>5. 访问被拦截的网站做功能验证。</p>',
      fH: '火狐浏览器配置指南', fL: '<p>1. 在火狐“设置”中搜索 DNS over HTTPS。</p><p>2. 选择“自定义提供商”。</p><p>3. 输入 DoH 服务地址。</p><p>4. 选择“Max Protection”提升增强隐私。</p>',
      mH: '移动端解析说明', mD: '安卓的 Private DNS 通常需要 DoT 主机名；若要使用此 DoH 服务器，请参考以下方式：',
      mL: '<p><b>浏览器设置：</b> 直接在安卓或苹果手机的浏览器中配置最稳定。</p><p><b>应用设置：</b> 推荐使用 <b>Intra</b> 或 <b>RethinkDNS</b>，并将 DNS 类型切换为 DoH。</p>',
      whyH: '为什么建议先在浏览器配置?',
      whyT: '<p>Chromium 系列浏览器和 Firefox 内置了自己的 DoH 客户端，可直接使用本项目基于 <b>Port 443</b> 的地址，因此浏览器端配置最简单、最可靠。</p><p><b>系统级设置各不相同：</b> 安卓的 Private DNS 选项需要 <b>DoT / 853 端口</b> 的主机名，而不接受完整 HTTPS 地址。Windows 11 与苹果设备也能通过 DoH 模板或描述文件使用 DoH，但设置较为复杂。</p>',
      curL: '简体中文'
  }
};

const UI_SCRIPT = `
const I18N = ${serializeForScript(DASHBOARD_I18N)};
const LANG_KEY = 'doc_v6';
const $ = (id) => document.getElementById(id);
// Own properties only: a stored value such as "constructor" must not resolve to an inherited member.
const isLanguage = (code) => Object.prototype.hasOwnProperty.call(I18N, code);
let activeLang = 'en';
function getStoredLanguage() {
    let stored = 'en';
    try { stored = localStorage.getItem(LANG_KEY) || 'en'; } catch (_) {}
    return isLanguage(stored) ? stored : 'en';
}
function setLangMenu(open) {
    // Hiding the menu drops focus from any option inside it, so keep keyboard focus on the toggle.
    if (!open && $('langMenu').contains(document.activeElement)) $('langToggle').focus();
    $('langMenu').hidden = !open;
    $('langToggle').setAttribute('aria-expanded', String(open));
}
function changeLang(c, persist = true) {
    if (!isLanguage(c)) c = 'en';
    activeLang = c;
    if (persist) { try { localStorage.setItem(LANG_KEY, c); } catch (_) {} }
    const l = I18N[c];
    document.documentElement.lang = c;
    // Layout and assistive technology both take the direction from <html dir>; the body inherits it.
    document.documentElement.dir = c === 'fa' ? 'rtl' : 'ltr';
    document.title = l.pageTitle;
    $('currentLang').innerText = l.curL;
    $('mainTitle').innerText = l.main;
    $('subTag').innerText = l.sub;
    $('labelUrl').innerText = l.urlL;
    $('txtCopy').innerText = l.cpT;
    // A pending confirmation belongs to the previous language: cancel it so the button and live region agree.
    clearTimeout(copyTimer);
    $('copyStatus').innerText = '';
    $('tabList').setAttribute('aria-label', l.tabsLabel);
    $('btnC').innerText = l.tabC;
    $('btnF').innerText = l.tabF;
    $('btnM').innerText = l.tabM;
    $('cH').innerText = l.cH;
    $('cL').innerHTML = l.cL;
    $('fH').innerText = l.fH;
    $('fL').innerHTML = l.fL;
    $('mH').innerText = l.mH;
    $('mD').innerText = l.mD;
    $('mL').innerHTML = l.mL;
    $('whyH').innerText = l.whyH;
    $('whyT').innerHTML = l.whyT;
    setLangMenu(false);
}
function tab(id, btn) {
    document.querySelectorAll('.panel').forEach((p) => { p.hidden = p.id !== id; });
    document.querySelectorAll('.tab-btn').forEach((b) => {
        const on = b === btn;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-selected', String(on));
        // Roving tabindex: only the selected tab is in the Tab sequence; arrow keys reach the others.
        b.tabIndex = on ? 0 : -1;
    });
}
let copyTimer = null;
async function copyURL() {
    let ok = false;
    try {
        await navigator.clipboard.writeText($('linkInp').value);
        ok = true;
    } catch (_) {
        // The legacy path can throw on some embedded browsers. Failing quietly keeps the click from
        // ending in an unhandled rejection with no feedback; the button then simply stays unchanged.
        try {
            $('linkInp').select();
            ok = document.execCommand('copy');
        } catch (_fallbackError) {
            ok = false;
        }
    }
    if (!ok) return;
    $('txtCopy').innerText = I18N[activeLang].copied;
    // Screen readers announce the live region; it is emptied with the button so a repeat copy is announced again.
    $('copyStatus').innerText = I18N[activeLang].copied;
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
        $('txtCopy').innerText = I18N[activeLang].cpT;
        $('copyStatus').innerText = '';
    }, 2000);
}
// WAI-ARIA tabs pattern: Left/Right wrap around, Home and End jump to the ends, and selection follows focus.
const tabButtons = [...document.querySelectorAll('.tab-btn')];
const nextTabIndex = (key, index) => {
    const last = tabButtons.length - 1;
    if (key === 'ArrowRight') return index === last ? 0 : index + 1;
    if (key === 'ArrowLeft') return index === 0 ? last : index - 1;
    if (key === 'Home') return 0;
    if (key === 'End') return last;
    return -1;
};
tabButtons.forEach((btn, index) => {
    btn.addEventListener('click', () => tab(btn.dataset.tab, btn));
    btn.addEventListener('keydown', (e) => {
        const next = nextTabIndex(e.key, index);
        if (next < 0) return;
        e.preventDefault();
        tabButtons[next].focus();
        tab(tabButtons[next].dataset.tab, tabButtons[next]);
    });
});
document.querySelectorAll('.lang-option').forEach((btn) => {
    btn.addEventListener('click', () => changeLang(btn.dataset.lang));
});
$('langToggle').addEventListener('click', () => setLangMenu($('langMenu').hidden));
document.addEventListener('click', (e) => {
    if (!e.target.closest('.lang-switch')) setLangMenu(false);
});
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') setLangMenu(false);
});
$('copyBtn').addEventListener('click', copyURL);
changeLang(getStoredLanguage(), false);
`;
let uiHeadersPromise = null;
async function sha256Source(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return `'sha256-${btoa(String.fromCharCode(...new Uint8Array(digest)))}'`;
}
function uiHeaders() {
  uiHeadersPromise ??= Promise.all([sha256Source(UI_STYLE), sha256Source(UI_SCRIPT)]).then(([style, script]) => ({
    ...UI_STATIC_HEADERS,
    'content-security-policy': [
      "default-src 'none'",
      `script-src ${script}`,
      `style-src ${style}`,
      "img-src data:",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'"
    ].join('; ')
  })).catch((err) => {
    uiHeadersPromise = null; // let a later request retry instead of failing for the isolate's lifetime
    throw err;
  });
  return uiHeadersPromise;
}
async function renderUI(origin) {
  const headers = await uiHeaders();
  let html = UI_RESPONSE_CACHE.get(origin);
  if (html) {
    UI_RESPONSE_CACHE.delete(origin);
    UI_RESPONSE_CACHE.set(origin, html);
  } else {
    html = buildUIHtml(origin);
    UI_RESPONSE_CACHE.set(origin, html);
    trimMap(UI_RESPONSE_CACHE, UI_RESPONSE_CACHE_MAX_ENTRIES);
  }
  return new Response(html, { headers });
}
function buildUIHtml(origin) {
  const endpoint = `${escapeHtml(origin)}${CONFIG.DNS_PATH}`;
  // The static markup is the English row of the language table, so the first paint matches the
  // copy the script writes on load, and the English text exists in exactly one place.
  const en = DASHBOARD_I18N.en;
  return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${escapeHtml(en.pageTitle)}</title>
    <link rel="icon" href="data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><text y=%22.9em%22 font-size=%2290%22>🛡️</text></svg>">
    <style>${UI_STYLE}</style>
</head>
<body>
    <div class="lang-switch">
        <button type="button" id="langToggle" class="glass lang-btn" aria-controls="langMenu" aria-expanded="false">
            🌐 <span id="currentLang">${escapeHtml(en.curL)}</span>
        </button>
        <div id="langMenu" class="glass lang-menu" hidden>
            ${Object.keys(DASHBOARD_I18N).map((lang) => `<button type="button" class="lang-option" data-lang="${lang}"${lang === 'fa' ? ' lang="fa"' : ''}>${escapeHtml(DASHBOARD_I18N[lang].curL)}</button>`).join('\n            ')}
        </div>
    </div>
    <div class="wrap">
        <header class="hero">
            <h1 id="mainTitle">${escapeHtml(en.main)}</h1>
            <p id="subTag" class="tagline">${escapeHtml(en.sub)}</p>
        </header>
        <section class="glass card">
            <div class="endpoint-field">
                <label class="label" id="labelUrl" for="linkInp">${escapeHtml(en.urlL)}</label>
                <input id="linkInp" value="${endpoint}" readonly class="endpoint-input">
            </div>
            <button type="button" id="copyBtn" class="copy-btn"><span id="txtCopy">${escapeHtml(en.cpT)}</span></button>
            <p id="copyStatus" class="sr-only" role="status"></p>
        </section>
        <div class="tabs-wrap">
            <nav id="tabList" class="tabs" role="tablist" aria-label="${escapeHtml(en.tabsLabel)}">
                <button type="button" id="btnC" class="tab-btn is-active" role="tab" aria-selected="true" aria-controls="chrome" data-tab="chrome">${escapeHtml(en.tabC)}</button>
                <button type="button" id="btnF" class="tab-btn" role="tab" tabindex="-1" aria-selected="false" aria-controls="firefox" data-tab="firefox">${escapeHtml(en.tabF)}</button>
                <button type="button" id="btnM" class="tab-btn" role="tab" tabindex="-1" aria-selected="false" aria-controls="mobile" data-tab="mobile">${escapeHtml(en.tabM)}</button>
            </nav>
            <section class="panels">
                <div id="chrome" class="glass panel" role="tabpanel" tabindex="0" aria-labelledby="btnC">
                    <h2 id="cH" class="panel-title t-cyan">${escapeHtml(en.cH)}</h2>
                    <div id="cL" class="body-text stack">${en.cL}</div>
                </div>
                <div id="firefox" class="glass panel" role="tabpanel" tabindex="0" aria-labelledby="btnF" hidden>
                    <h2 id="fH" class="panel-title t-emerald">${escapeHtml(en.fH)}</h2>
                    <div id="fL" class="body-text stack">${en.fL}</div>
                </div>
                <div id="mobile" class="glass panel" role="tabpanel" tabindex="0" aria-labelledby="btnM" hidden>
                    <h2 id="mH" class="panel-title t-teal">${escapeHtml(en.mH)}</h2>
                    <p id="mD" class="panel-desc">${escapeHtml(en.mD)}</p>
                    <div id="mL" class="body-text stack">${en.mL}</div>
                </div>
            </section>
        </div>
        <div class="glass card-why">
            <h2 class="why-title">⭐ <span id="whyH">${escapeHtml(en.whyH)}</span></h2>
            <div id="whyT" class="why-body stack">${en.whyT}</div>
        </div>
        <footer class="footer">
            <div>
                <span class="footer-version">Secure DNS over HTTPS v${VERSION}</span>
                <p class="footer-note">Built with Edge-Computing Infrastructure</p>
            </div>
            <nav class="footer-links">
                <a href="https://github.com/t0ny54/DOH-Endpoints-Cloudflare-Worker" target="_blank" rel="noreferrer">GitHub</a>
            </nav>
        </footer>
    </div>
    <script>${UI_SCRIPT}</script>
</body>
</html>`;
}
