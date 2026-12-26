// X.509 certificates: parse, verify a signature with the issuer's key, and walk a chain to a pinned key.
import { parse, parseAll, oid, intHex, time, bitString, equalBytes, hex } from './asn1.js';

const subtle = globalThis.crypto.subtle;

const HASH = { '1.2.840.113549.1.1.11': 'SHA-256', '1.2.840.113549.1.1.12': 'SHA-384', '1.2.840.113549.1.1.13': 'SHA-512',
  '1.2.840.10045.4.3.2': 'SHA-256', '1.2.840.10045.4.3.3': 'SHA-384', '1.2.840.10045.4.3.4': 'SHA-512' };
const DIGEST = { '2.16.840.1.101.3.4.2.1': 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384', '2.16.840.1.101.3.4.2.3': 'SHA-512' };
const CURVE = { '1.2.840.10045.3.1.7': ['P-256', 32], '1.3.132.0.34': ['P-384', 48], '1.3.132.0.35': ['P-521', 66] };
export const OID_RSA = '1.2.840.113549.1.1.1', OID_EC = '1.2.840.10045.2.1';
export { DIGEST };

export async function sha256hex(bytes) { return hex(new Uint8Array(await subtle.digest('SHA-256', bytes))); }

export function parseCert(der) {
  const cert = parseAll(der instanceof Uint8Array ? der : new Uint8Array(der));
  const [tbs, sigAlg, sigVal] = cert.children;
  const f = tbs.children; let i = 0;
  if (f[0].isContext(0)) i++;                             // version
  const serial = intHex(f[i++]);
  i++;                                                    // inner signature algorithm
  const issuer = f[i++], validity = f[i++], subject = f[i++], spki = f[i++];
  const spkiAlg = spki.children[0].children;
  const extensions = new Map();
  for (; i < f.length; i++) {
    if (f[i].isContext(3)) {
      for (const ext of f[i].children[0].children) {
        const c = ext.children;
        const critical = c.length === 3 && c[1].value[0] !== 0;
        extensions.set(oid(c[0]), { critical, value: c[c.length - 1].value });
      }
    }
  }
  return {
    der: cert.bytes, tbs: tbs.bytes, sigAlg: oid(sigAlg.children[0]), signature: bitString(sigVal),
    serial, issuer: issuer.bytes, subject: subject.bytes,
    notBefore: time(validity.children[0]), notAfter: time(validity.children[1]),
    spki: spki.bytes, keyAlg: oid(spkiAlg[0]), curve: spkiAlg[1] && spkiAlg[1].tagNumber === 6 ? oid(spkiAlg[1]) : null,
    publicKey: bitString(spki.children[1]), extensions,
  };
}

export function commonName(nameDer) {
  for (const rdn of parse(nameDer).children) for (const atv of rdn.children) {
    const [t, v] = atv.children;
    if (oid(t) === '2.5.4.3') return new TextDecoder().decode(v.value);
  }
  return '';
}

function derSigToRaw(der, size) {
  const seq = parse(der); const [r, s] = seq.children;
  const fix = v => { let b = v.value; while (b.length > size && b[0] === 0) b = b.subarray(1); const o = new Uint8Array(size); o.set(b, size - b.length); return o; };
  const out = new Uint8Array(2 * size); out.set(fix(r)); out.set(fix(s), size); return out;
}

/** Verify `signature` over `data` with the key in `issuer` (a parsed certificate). hashName overrides the algorithm's hash. */
export async function verifyWithKey(issuer, sigAlg, data, signature, hashName) {
  if (issuer.keyAlg === OID_RSA) {
    const hash = hashName || HASH[sigAlg];
    if (!hash) throw new Error('unsupported RSA signature algorithm ' + sigAlg);
    const key = await subtle.importKey('spki', issuer.spki, { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify']);
    return subtle.verify('RSASSA-PKCS1-v1_5', key, signature, data);
  }
  if (issuer.keyAlg === OID_EC) {
    const c = CURVE[issuer.curve]; const hash = hashName || HASH[sigAlg];
    if (!c || !hash) throw new Error('unsupported EC key or signature algorithm');
    const key = await subtle.importKey('spki', issuer.spki, { name: 'ECDSA', namedCurve: c[0] }, false, ['verify']);
    return subtle.verify({ name: 'ECDSA', hash }, key, derSigToRaw(signature, c[1]), data);
  }
  throw new Error('unsupported key algorithm ' + issuer.keyAlg);
}

/**
 * Walk a chain (leaf first). Each certificate must be signed by the next and name it as issuer.
 * The chain is trusted when it reaches a certificate whose public key hash (SHA-256 of its SPKI) is pinned.
 * at: the time the leaf and intermediates must be valid (the pinned anchor's own dates are not checked,
 * because a root key can be re-issued under new certificates with new dates).
 */
export async function verifyChain(input, pinnedSpkiSha256, at) {
  if (!input.length) return { ok: false, reason: 'no certificates' };
  // build the path from the leaf by issuer name, so certificates supplied out of order still chain
  const certs = [input[0]], pool = input.slice(1);
  for (let k = 0; k < 8; k++) {
    const last = certs[certs.length - 1];
    const idx = pool.findIndex(c => equalBytes(c.subject, last.issuer));
    if (idx < 0) break;
    certs.push(pool.splice(idx, 1)[0]);
  }
  for (let i = 0; i < certs.length; i++) {
    const c = certs[i];
    const pin = await sha256hex(c.spki);
    if (pinnedSpkiSha256.includes(pin)) return { ok: true, anchor: pin, depth: i };
    if (at && (at < c.notBefore || at > c.notAfter)) return { ok: false, reason: `certificate ${i} was not valid at ${at.toISOString()}` };
    const issuer = certs[i + 1];
    if (!issuer) return { ok: false, reason: 'the chain does not reach a trusted root' };
    if (!equalBytes(c.issuer, issuer.subject)) return { ok: false, reason: `certificate ${i} is not issued by certificate ${i + 1}` };
    let good = false;
    try { good = await verifyWithKey(issuer, c.sigAlg, c.tbs, c.signature); } catch (e) { return { ok: false, reason: e.message }; }
    if (!good) return { ok: false, reason: `certificate ${i} has a bad signature` };
  }
  return { ok: false, reason: 'the chain does not reach a trusted root' };
}

export function b64ToBytes(b64) {
  const s = atob(b64.replace(/-/g, '+').replace(/_/g, '/'));
  const o = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i); return o;
}
