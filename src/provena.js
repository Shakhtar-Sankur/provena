// Provena core: sign a photo on the device and check it anywhere.
// Runs unchanged in browsers and in Node (both provide WebCrypto as globalThis.crypto).
//
// A proof says: these exact image bytes were signed by this device key, with this capture time and
// (optionally) this coarse place. Any change to the bytes or to a signed field makes the check fail.
// What a proof does NOT say on its own is that the device key belongs to a real camera; that needs
// hardware attestation (see README, "Trust levels").

export const FORMAT = 'provena/0.1';
const SIG_ALG = { name: 'ECDSA', hash: 'SHA-256' };
const KEY_ALG = { name: 'ECDSA', namedCurve: 'P-256' };

const subtle = globalThis.crypto.subtle;

export function b64url(bytes) {
  let s = '';
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function unb64url(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('bad base64url');
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// Canonical JSON: object keys sorted, no whitespace, so the same fields always give the same bytes.
export function canonical(v) {
  if (v === null || typeof v !== 'object') {
    if (typeof v === 'number' && !Number.isFinite(v)) throw new Error('non-finite number');
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
}

const enc = new TextEncoder();

export async function sha256(bytes) {
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}

// Key id = SHA-256 of the canonical public JWK (only the fields that define the key).
export async function keyId(jwk) {
  const core = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
  return b64url(await sha256(enc.encode(canonical(core))));
}

// A device key. The private half is created non-extractable: the page can use it to sign but can never
// read it out, so it cannot be copied off the device by script.
export async function createDeviceKey() {
  const pair = await subtle.generateKey(KEY_ALG, false, ['sign', 'verify']);
  const jwk = await subtle.exportKey('jwk', pair.publicKey);
  const pub = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
  return { privateKey: pair.privateKey, publicJwk: pub, keyId: await keyId(pub) };
}

// Round a place to about 1 km (0.01 degree) so a proof never reveals an exact home address.
export function coarsePlace(lat, lon) {
  if (lat == null || lon == null) return null;
  if (!(Math.abs(lat) <= 90 && Math.abs(lon) <= 180)) throw new Error('place out of range');
  return { lat: Math.round(lat * 100) / 100, lon: Math.round(lon * 100) / 100 };
}

function claimOf(fields) {
  return {
    format: FORMAT,
    image_sha256: fields.image_sha256,
    captured_at: fields.captured_at,
    place: fields.place ?? null,
    key_id: fields.key_id,
    public_key: fields.public_key,
  };
}

export async function signPhoto(imageBytes, device, { capturedAt = new Date(), place = null } = {}) {
  const claim = claimOf({
    image_sha256: b64url(await sha256(imageBytes)),
    captured_at: new Date(capturedAt).toISOString(),
    place,
    key_id: device.keyId,
    public_key: device.publicJwk,
  });
  const sig = await subtle.sign(SIG_ALG, device.privateKey, enc.encode(canonical(claim)));
  return { ...claim, signature: b64url(sig) };
}

// Returns { valid, reason, claim }. reason is a short, user-facing explanation when invalid.
export async function verifyPhoto(imageBytes, proof) {
  const fail = reason => ({ valid: false, reason });
  if (!proof || typeof proof !== 'object') return fail('No proof was supplied.');
  if (proof.format !== FORMAT) return fail('Unknown proof format.');
  for (const k of ['image_sha256', 'captured_at', 'key_id', 'public_key', 'signature']) {
    if (proof[k] == null) return fail(`The proof is missing "${k}".`);
  }
  if (Number.isNaN(Date.parse(proof.captured_at))) return fail('The capture time is not a valid date.');
  const pk = proof.public_key;
  if (pk.kty !== 'EC' || pk.crv !== 'P-256') return fail('Unsupported key type.');
  if ((await keyId(pk)) !== proof.key_id) return fail('The key id does not match the public key.');
  let key, sig;
  try {
    key = await subtle.importKey('jwk', { kty: pk.kty, crv: pk.crv, x: pk.x, y: pk.y, ext: true }, KEY_ALG, true, ['verify']);
    sig = unb64url(proof.signature);
  } catch {
    return fail('The public key or signature is malformed.');
  }
  const claim = claimOf(proof);
  const ok = await subtle.verify(SIG_ALG, key, sig, enc.encode(canonical(claim)));
  if (!ok) return fail('The signature does not match: the proof was altered or signed by another key.');
  const actual = b64url(await sha256(imageBytes));
  if (actual !== proof.image_sha256) return fail('The image has been changed since it was signed.');
  return { valid: true, reason: 'Unchanged since it was signed on this device at the stated time.', claim };
}
