// Shared helpers for the Node test suites (test.mjs and integration.mjs). They build DNS wire
// packets and derive cache keys exactly as production does, so both suites use one definition.
// This file holds no tests and is not run by `node --test`.
import { __internals as dns } from './Worker.js';

// Cache keys are derived exactly as production derives them: normalize once, then key.
export const localKey = (packet) => dns.localKeyFromNormalized(dns.normalizeQueryForKey(packet));
export const edgeKey = (packet) => dns.edgeKeyFromNormalized(dns.normalizeQueryForKey(packet));

export function encodeName(name) {
  if (!name) return [0];
  const out = [];
  for (const label of name.split('.')) {
    out.push(label.length, ...Buffer.from(label, 'ascii'));
  }
  out.push(0);
  return out;
}

// One question, RD clear. ARCOUNT is 1 only when `extra` (for example an OPT record) is supplied.
export function buildQuery(id, name = 'example.com', qtype = 1, qclass = 1, extra = []) {
  return Uint8Array.from([
    id >> 8, id & 0xff, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, extra.length ? 0x01 : 0x00,
    ...encodeName(name),
    qtype >> 8, qtype & 0xff, qclass >> 8, qclass & 0xff,
    ...extra
  ]);
}
