import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createDeviceKey, signPhoto, verifyPhoto } from '../src/provena.js';
import { makeDeviceChain, embedC2pa, readC2pa, PROOF_LABEL } from '../src/c2pa.js';
import { encode, decode, Tag } from '../src/cbor.js';
import { parseCert, verifyWithKey } from '../src/x509.js';

const jpeg = new Uint8Array(readFileSync(new URL('./fixtures/plain.jpg', import.meta.url)));
const device = await createDeviceKey();
const chain = await makeDeviceChain(device);
const proof = await signPhoto(jpeg, device);
const sealed = await embedC2pa(jpeg, proof, device, chain);

test('CBOR round trip', () => {
  const v = { a: 1, b: -7, c: new Uint8Array([1, 2]), d: ['x', null, true], e: new Tag(18, [1]) };
  const back = decode(encode(v));
  assert.equal(back.a, 1); assert.equal(back.b, -7); assert.deepEqual([...back.c], [1, 2]); assert.deepEqual(back.d, ['x', null, true]);
  assert.equal(back.e.tag, 18);
  assert.equal(decode(encode(new Map([[1, -7], [33, 'z']]))).get(33), 'z');
  assert.deepEqual([...encode(65536)], [0x1a, 0, 1, 0, 0]);
});

test('device chain: leaf certifies the device key, issued by the one-time issuer', async () => {
  const [leaf, ca] = chain.map(parseCert);
  assert.equal(await verifyWithKey(ca, leaf.sigAlg, leaf.tbs, leaf.signature), true);
  assert.equal(await verifyWithKey(ca, ca.sigAlg, ca.tbs, ca.signature), true);
  const devRaw = new Uint8Array(await crypto.subtle.exportKey('raw', await crypto.subtle.importKey('jwk', { ...device.publicJwk, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])));
  assert.deepEqual([...leaf.publicKey], [...devRaw]);
  assert.equal(leaf.extensions.get('2.5.29.19').critical, true);
  assert.ok(leaf.extensions.has('2.5.29.37') && leaf.extensions.has('2.5.29.35'));
});

test('embedded C2PA reads back, and the original bytes verify against the proof', async () => {
  const r = await readC2pa(sealed);
  assert.equal(r.found, true); assert.equal(r.ok, true, r.reason);
  assert.deepEqual([...r.original], [...jpeg]);
  assert.equal(r.proof.signature, proof.signature);
  assert.equal((await verifyPhoto(r.original, r.proof)).valid, true);
});

test('a JPEG without C2PA is reported as such', async () => {
  assert.equal((await readC2pa(jpeg)).found, false);
});

test('changing one image byte after sealing is caught', async () => {
  const t = sealed.slice(); t[t.length - 10] ^= 1;
  const r = await readC2pa(t);
  assert.equal(r.ok, false); assert.match(r.reason, /image was changed/);
});

test('editing the embedded proof is caught', async () => {
  const t = sealed.slice();
  const s = new TextDecoder('latin1').decode(t), i = s.indexOf('"captured_at":"') + 15;
  t[i + 3] = t[i + 3] === 0x31 ? 0x32 : 0x31;                     // change a digit of the year
  const r = await readC2pa(t);
  assert.equal(r.ok, false); assert.match(r.reason, /assertion was changed|malformed/);
});

test('moving the manifest onto another photo is caught', async () => {
  const other = jpeg.slice(); other[other.length - 20] ^= 0xff;
  const seg = sealed.subarray(20, 20 + (sealed.length - jpeg.length));
  const moved = new Uint8Array(other.length + seg.length);
  moved.set(other.subarray(0, 20)); moved.set(seg, 20); moved.set(other.subarray(20), 20 + seg.length);
  const r = await readC2pa(moved);
  assert.equal(r.ok, false); assert.match(r.reason, /image was changed/);
});

test('a C2PA manifest signed by a different key than the proof is rejected', async () => {
  const thief = await createDeviceKey();
  const forged = await embedC2pa(jpeg, proof, thief, await makeDeviceChain(thief));
  const r = await readC2pa(forged);
  assert.equal(r.ok, false); assert.match(r.reason, /not the key that signed the Provena proof/);
});

test('re-signing the claim without the device key fails', async () => {
  const t = sealed.slice();
  const s = new TextDecoder('latin1').decode(t), i = s.indexOf('dc:title');
  t[i + 12] ^= 1;                                                  // change the signed title
  const r = await readC2pa(t);
  assert.equal(r.ok, false); assert.match(r.reason, /signature does not match|malformed/);
});
