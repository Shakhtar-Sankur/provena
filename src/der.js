// Minimal DER encoder and an X.509 certificate builder for P-256 keys held in WebCrypto.
const te = new TextEncoder();

function tlv(tag, body) {
  const n = body.length;
  const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 255] : [0x83, n >> 16, (n >> 8) & 255, n & 255];
  const out = new Uint8Array(1 + len.length + n);
  out[0] = tag; out.set(len, 1); out.set(body, 1 + len.length);
  return out;
}
const cat = parts => { const n = parts.reduce((s, p) => s + p.length, 0); const o = new Uint8Array(n); let k = 0; for (const p of parts) { o.set(p, k); k += p.length; } return o; };

export const seq = (...xs) => tlv(0x30, cat(xs));
export const set = (...xs) => tlv(0x31, cat(xs));
export const ctx = (n, ...xs) => tlv(0xa0 | n, cat(xs));            // [n] EXPLICIT, constructed
export const ctxPrim = (n, bytes) => tlv(0x80 | n, bytes);          // [n] IMPLICIT, primitive
export const octets = b => tlv(0x04, b);
export const bits = (b, unused = 0) => tlv(0x03, cat([Uint8Array.of(unused), b]));
export const utf8 = s => tlv(0x0c, te.encode(s));
export const bool = v => tlv(0x01, Uint8Array.of(v ? 0xff : 0));
export function uint(bytes) {                                       // unsigned big-endian integer
  let b = bytes; while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.slice(1);
  if (b[0] & 0x80) b = cat([Uint8Array.of(0), b]);
  return tlv(0x02, b);
}
export const small = n => uint(Uint8Array.of(n));
export function oid(s) {
  const p = s.split('.').map(Number), out = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) { const enc = [v & 127]; let x = v >>> 7; while (x) { enc.unshift(128 | (x & 127)); x >>>= 7; } out.push(...enc); }
  return tlv(0x06, Uint8Array.from(out));
}
export function time(d) {                                           // UTCTime before 2050, else GeneralizedTime
  const z = d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  return d.getUTCFullYear() < 2050 ? tlv(0x17, te.encode(z.slice(2))) : tlv(0x18, te.encode(z));
}

// WebCrypto gives ECDSA signatures as raw r||s; X.509 wants DER SEQUENCE { r INTEGER, s INTEGER }.
export const ecdsaDer = raw => seq(uint(raw.slice(0, 32)), uint(raw.slice(32)));

const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));
const name = (cn, o) => seq(set(seq(oid('2.5.4.3'), utf8(cn))), set(seq(oid('2.5.4.10'), utf8(o))));
const ext = (id, critical, value) => critical ? seq(oid(id), bool(true), octets(value)) : seq(oid(id), octets(value));

// Build and sign a certificate. pub: uncompressed P-256 point (65 bytes). sign(tbsBytes) -> raw r||s.
export async function certificate({ subject, issuer, pub, issuerPub, sign, ca, notBefore, notAfter, subtle }) {
  const serial = crypto.getRandomValues(new Uint8Array(16)); serial[0] &= 0x7f; serial[0] |= 0x01;
  const keyId = async p => new Uint8Array(await subtle.digest('SHA-1', p));
  const spki = seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(pub));
  const exts = [
    ext('2.5.29.19', true, ca ? seq(bool(true)) : seq()),                                   // basicConstraints
    ext('2.5.29.15', true, ca ? bits(Uint8Array.of(0x06), 1) : bits(Uint8Array.of(0x80), 7)),  // keyUsage
    ext('2.5.29.14', false, octets(await keyId(pub))),                                     // subjectKeyIdentifier
    ext('2.5.29.35', false, seq(ctxPrim(0, await keyId(issuerPub)))),                       // authorityKeyIdentifier
  ];
  if (!ca) exts.push(ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.4'))));             // EKU: emailProtection
  const tbs = seq(ctx(0, small(2)), uint(serial), ECDSA_SHA256, name(issuer, 'Provena'),
    seq(time(notBefore), time(notAfter)), name(subject, 'Provena'), spki, ctx(3, seq(...exts)));
  return seq(tbs, ECDSA_SHA256, bits(ecdsaDer(await sign(tbs))));
}
