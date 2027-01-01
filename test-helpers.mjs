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

// Shared record builders used by both suites. Each returns the RDATA or RR bytes as a plain array.
export function soaRecord(ttl = 60, minimum = 30) {
  return [
    0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01,
    ttl >>> 24, (ttl >>> 16) & 0xff, (ttl >>> 8) & 0xff, ttl & 0xff,
    0x00, 0x24,
    0x02, 0x6e, 0x73, 0x00,
    0x0a, 0x68, 0x6f, 0x73, 0x74, 0x6d, 0x61, 0x73, 0x74, 0x65, 0x72, 0x00,
    0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x0e, 0x10,
    0x00, 0x00, 0x01, 0x2c,
    0x00, 0x09, 0x3a, 0x80,
    minimum >>> 24, (minimum >>> 16) & 0xff, (minimum >>> 8) & 0xff, minimum & 0xff
  ];
}

// NSEC3 RDATA: SHA-1, no Opt-Out, one iteration, no salt, a one-octet next hash, and a bitmap for type A.
export function nsec3RData() {
  return [0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0xaa, 0x00, 0x01, 0x40];
}

// RRSIG RDATA covering `coveredType`, signed by example.com, with the given original TTL.
export function rrsigRData(coveredType = 1, originalTTL = 60) {
  return [
    (coveredType >> 8) & 0xff, coveredType & 0xff,
    0x08,
    0x03,
    (originalTTL >>> 24) & 0xff, (originalTTL >>> 16) & 0xff,
    (originalTTL >>> 8) & 0xff, originalTTL & 0xff,
    0x65, 0x53, 0x12, 0x34,
    0x65, 0x52, 0x12, 0x34,
    0x12, 0x34,
    ...encodeName('example.com'),
    0xaa, 0xbb
  ];
}

// A compressed-owner IN A record for `ip`, as a plain array of bytes.
export function aRecord(ip, ttl = 300) {
  return rr(compressedOwner(), 1, ip.split('.').map(Number), ttl);
}

// Generic resource record: owner bytes, TYPE, CLASS, TTL and RDATA, as a plain array.
export function rr(owner, type, rdata, ttl = 60, rrClass = 1) {
  return [
    ...owner,
    type >> 8, type & 0xff,
    rrClass >> 8, rrClass & 0xff,
    ttl >>> 24, (ttl >>> 16) & 0xff, (ttl >>> 8) & 0xff, ttl & 0xff,
    rdata.length >> 8, rdata.length & 0xff,
    ...rdata
  ];
}

// A two-byte compression pointer to the first name in the packet, which is the question name.
export function compressedOwner() {
  return [0xc0, 0x0c];
}

// Returns { type, ttl } for each record in the authority section: the NSCOUNT records that follow
// the ANCOUNT answer records. Answer and additional records are skipped, and the TTL is the raw
// wire value, before any DNS-level normalisation.
export function readAuthorityRecords(packet) {
  const ancount = (packet[6] << 8) | packet[7];
  const nscount = (packet[8] << 8) | packet[9];
  let offset = dns.skipDNSName(packet, 12) + 4;
  for (let i = 0; i < ancount; i++) {
    const answer = dns.readResourceRecord(packet, offset);
    if (!answer) throw new Error('malformed answer record in test packet');
    offset = answer.rdEnd;
  }
  const records = [];
  for (let i = 0; i < nscount; i++) {
    const record = dns.readResourceRecord(packet, offset);
    if (!record) throw new Error('malformed authority record in test packet');
    records.push({ type: record.type, ttl: record.ttl });
    offset = record.rdEnd;
  }
  return records;
}
