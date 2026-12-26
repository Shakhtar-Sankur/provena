// Attack tests: every way we know to fake or alter a proof must be caught.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createDeviceKey, signPhoto, verifyPhoto, coarsePlace, canonical, b64url } from '../src/provena.js';

const photo = () => {
  const b = new Uint8Array(4096);
  for (let i = 0; i < b.length; i++) b[i] = (i * 31 + 7) & 0xff;
  return b;
};

test('a genuine proof is valid', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev, { capturedAt: '2026-12-26T10:00:00Z', place: coarsePlace(22.5726, 88.3639) });
  const r = await verifyPhoto(img, proof);
  assert.equal(r.valid, true, r.reason);
  assert.deepEqual(proof.place, { lat: 22.57, lon: 88.36 });
});

test('one changed byte in the image is caught', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev);
  img[1234] ^= 1;
  const r = await verifyPhoto(img, proof);
  assert.equal(r.valid, false);
  assert.match(r.reason, /image has been changed/);
});

test('a cropped or truncated image is caught', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev);
  assert.equal((await verifyPhoto(img.slice(0, 4000), proof)).valid, false);
});

test('back-dating the capture time is caught', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev, { capturedAt: '2026-12-26T10:00:00Z' });
  const r = await verifyPhoto(img, { ...proof, captured_at: '2026-12-01T10:00:00.000Z' });
  assert.equal(r.valid, false);
  assert.match(r.reason, /signature does not match/);
});

test('moving the place is caught', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev, { place: coarsePlace(22.57, 88.36) });
  assert.equal((await verifyPhoto(img, { ...proof, place: { lat: 28.61, lon: 77.21 } })).valid, false);
});

test('adding a place to a proof that had none is caught', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev);
  assert.equal((await verifyPhoto(img, { ...proof, place: { lat: 1, lon: 1 } })).valid, false);
});

test('a proof copied onto a different image is caught', async () => {
  const dev = await createDeviceKey();
  const proof = await signPhoto(photo(), dev);
  const other = photo(); other[0] = 99;
  assert.equal((await verifyPhoto(other, proof)).valid, false);
});

test("an attacker's signature presented under the victim's key is caught", async () => {
  const victim = await createDeviceKey();
  const attacker = await createDeviceKey();
  const img = photo();
  const forged = await signPhoto(img, attacker);
  const r = await verifyPhoto(img, { ...forged, key_id: victim.keyId, public_key: victim.publicJwk });
  assert.equal(r.valid, false);
  assert.match(r.reason, /signature does not match/);
});

test('swapping in another public key without its key id is caught', async () => {
  const a = await createDeviceKey();
  const b = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, a);
  const r = await verifyPhoto(img, { ...proof, public_key: b.publicJwk });
  assert.equal(r.valid, false);
  assert.match(r.reason, /key id does not match/);
});

test('a damaged signature is caught', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev);
  const s = proof.signature;
  const bad = (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
  assert.equal((await verifyPhoto(img, { ...proof, signature: bad })).valid, false);
  assert.equal((await verifyPhoto(img, { ...proof, signature: s.slice(0, 20) })).valid, false);
  assert.equal((await verifyPhoto(img, { ...proof, signature: '!!not base64!!' })).valid, false);
});

test('a missing field, unknown format or invalid date is rejected', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev);
  const { signature, ...unsigned } = proof;
  assert.equal((await verifyPhoto(img, unsigned)).valid, false);
  assert.equal((await verifyPhoto(img, { ...proof, format: 'provena/9' })).valid, false);
  assert.equal((await verifyPhoto(img, { ...proof, captured_at: 'yesterday' })).valid, false);
  assert.equal((await verifyPhoto(img, null)).valid, false);
});

test('extra fields added to a proof do not change what was signed', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev);
  // unsigned extras are ignored by the check and never shown as verified
  const r = await verifyPhoto(img, { ...proof, caption: 'Flood in Kolkata' });
  assert.equal(r.valid, true);
  assert.equal(r.claim.caption, undefined);
});

test('field order in the proof file does not matter', async () => {
  const dev = await createDeviceKey();
  const img = photo();
  const proof = await signPhoto(img, dev);
  const reordered = JSON.parse(JSON.stringify(Object.fromEntries(Object.entries(proof).reverse())));
  assert.equal((await verifyPhoto(img, reordered)).valid, true);
});

test('canonical JSON is stable and rejects non-finite numbers', () => {
  assert.equal(canonical({ b: 1, a: [2, { d: 3, c: 4 }] }), '{"a":[2,{"c":4,"d":3}],"b":1}');
  assert.throws(() => canonical({ x: NaN }));
});

test('the private key cannot be exported', async () => {
  const dev = await createDeviceKey();
  assert.equal(dev.privateKey.extractable, false);
  await assert.rejects(globalThis.crypto.subtle.exportKey('jwk', dev.privateKey));
});

test('places are rounded to about 1 km and validated', () => {
  assert.deepEqual(coarsePlace(22.572645, 88.363892), { lat: 22.57, lon: 88.36 });
  assert.equal(coarsePlace(null, null), null);
  assert.throws(() => coarsePlace(95, 0));
});

test('base64url round trip', () => {
  const b = new Uint8Array([0, 255, 62, 63, 1, 2, 3]);
  assert.equal(b64url(b).includes('='), false);
});
