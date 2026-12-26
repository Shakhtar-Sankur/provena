// Level 2 (time-stamp) and Level 3 (hardware attestation) tests, including attacks.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyTimestamp } from '../src/timestamp.js';
import { verifyAttestation, parseKeyDescription } from '../src/attestation.js';
import { parseCert, b64ToBytes } from '../src/x509.js';

const fx = name => new URL(`./fixtures/${name}`, import.meta.url);
const token = new Uint8Array(readFileSync(fx('digicert-token.der')));
const stamped = new Uint8Array(readFileSync(fx('digicert-token-data.bin')));
const syn = JSON.parse(readFileSync(fx('synthetic-attestation.json')));
const synRoots = [syn.root_spki_sha256];
const realChain = n => JSON.parse(readFileSync(fx(`${n}.json`))).chain;

// ---------- Level 2: RFC 3161 time-stamps ----------

test('a real DigiCert time-stamp verifies to DigiCert Trusted Root G4', async () => {
  const r = await verifyTimestamp(token, stamped);
  assert.equal(r.valid, true, r.reason);
  assert.equal(r.time.toISOString(), '2026-12-26T04:05:19.000Z');
  assert.match(r.tsa, /DigiCert/);
});

test('a time-stamp shown with different data is rejected', async () => {
  const r = await verifyTimestamp(token, new TextEncoder().encode('something else'));
  assert.equal(r.valid, false);
  assert.match(r.reason, /different data/);
});

test('changing any byte of the signed time-stamp content is caught', async () => {
  // find the GeneralizedTime "2026..." inside the token and change one digit
  const s = Buffer.from(token).indexOf(Buffer.from('20261226040519'));
  assert.ok(s > 0);
  const t = new Uint8Array(token); t[s + 11] ^= 1;
  assert.equal((await verifyTimestamp(t, stamped)).valid, false);
});

test("changing the authority's signature is caught", async () => {
  const t = new Uint8Array(token); t[t.length - 20] ^= 0xff;
  assert.equal((await verifyTimestamp(t, stamped)).valid, false);
});

test('a time-stamp from an authority we do not trust is rejected', async () => {
  const r = await verifyTimestamp(token, stamped, ['00'.repeat(32)]);
  assert.equal(r.valid, false);
  assert.match(r.reason, /not trusted/);
});

test('garbage instead of a time-stamp is rejected cleanly', async () => {
  assert.equal((await verifyTimestamp(new Uint8Array([1, 2, 3]), stamped)).valid, false);
  assert.equal((await verifyTimestamp(new Uint8Array(0), stamped)).valid, false);
});

// ---------- Level 3: Android key attestation ----------

test('real phone chain (TEE) is signed up to Google\u2019s root and read correctly', async () => {
  const chain = realChain('algorithm_EC_SecurityLevel_TEE');
  const r = await verifyAttestation(chain, null, { at: new Date('2020-01-01T00:00:00Z') });
  const byName = Object.fromEntries(r.checks.map(c => [c.name, c]));
  assert.equal(byName['Chain signed up to Google\u2019s attestation root'].ok, true);
  assert.equal(byName['Key held in secure hardware'].detail, 'TrustedEnvironment');
  // a developer phone (unlocked) running system apps: correctly NOT level 3
  assert.equal(r.level3, false);
  assert.equal(byName['Phone boots verified software and is locked'].ok, false);
});

test('real RSA phone chain (TEE) also reaches Google\u2019s root', async () => {
  const r = await verifyAttestation(realChain('algorithm_RSA_SecurityLevel_TEE'), null, { at: new Date('2020-01-01T00:00:00Z') });
  assert.equal(r.checks[0].ok, true);
});

test('sample StrongBox chain with a broken leaf signature is rejected (OpenSSL agrees)', async () => {
  const r = await verifyAttestation(realChain('algorithm_EC_SecurityLevel_StrongBox'), null, { at: new Date('2020-01-01T00:00:00Z') });
  assert.equal(r.checks[0].ok, false);
  assert.equal(r.level3, false);
});

test('a genuine Provena chain (StrongBox, locked phone) passes every check', async () => {
  const c = syn.cases.good;
  const r = await verifyAttestation(c.chain, c.public_key, { roots: synRoots });
  assert.equal(r.level3, true, JSON.stringify(r.checks.filter(x => !x.ok)));
  assert.equal(r.key.securityLevel, 'StrongBox');
});

for (const [name, expectFail] of [
  ['software_key', 'Key held in secure hardware'],
  ['other_app', 'Created by the Provena app'],
  ['unlocked', 'Phone boots verified software and is locked'],
  ['imported_key', 'Key created inside the hardware'],
]) {
  test(`attestation attack: ${name.replace('_', ' ')} is refused level 3`, async () => {
    const c = syn.cases[name];
    const r = await verifyAttestation(c.chain, c.public_key, { roots: synRoots });
    assert.equal(r.level3, false);
    assert.deepEqual(r.checks.filter(x => !x.ok).map(x => x.name), [expectFail]);
  });
}

test('attestation for one key cannot vouch for a photo signed by another key', async () => {
  const r = await verifyAttestation(syn.cases.good.chain, syn.cases.other_app.public_key, { roots: synRoots });
  assert.equal(r.level3, false);
  assert.ok(r.checks.some(x => x.name === 'Attested key is the key that signed the photo' && !x.ok));
});

test('a chain from any root other than Google\u2019s is refused', async () => {
  const c = syn.cases.good;
  const r = await verifyAttestation(c.chain, c.public_key);     // default roots = Google's
  assert.equal(r.level3, false);
  assert.equal(r.checks[0].ok, false);
});

test('a tampered leaf certificate is refused', async () => {
  const c = syn.cases.good;
  const leaf = b64ToBytes(c.chain[0]);
  const i = Buffer.from(leaf).indexOf(Buffer.from('io.github.shakhtarsankur.provena'));
  leaf[i] ^= 1;                                   // rename the app inside the signed certificate
  const tampered = [Buffer.from(leaf).toString('base64'), c.chain[1]];
  const r = await verifyAttestation(tampered, c.public_key, { roots: synRoots });
  assert.equal(r.level3, false);
  assert.equal(r.checks[0].ok, false);
});

test('key description fields are decoded', () => {
  const leaf = parseCert(b64ToBytes(syn.cases.good.chain[0]));
  const kd = parseKeyDescription(leaf.extensions.get('1.3.6.1.4.1.11129.2.1.17').value);
  assert.equal(kd.packages[0].name, 'io.github.shakhtarsankur.provena');
  assert.deepEqual(kd.rootOfTrust, { deviceLocked: true, verifiedBootState: 'Verified' });
  assert.equal(kd.generatedInHardware, true);
});
