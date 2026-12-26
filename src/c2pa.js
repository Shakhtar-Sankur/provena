// C2PA (Content Credentials) for Provena photos.
//
// embedC2pa() writes a C2PA manifest into a JPEG: a claim with three assertions (the capture action, a hash of
// the image bytes, and the Provena proof itself), signed with COSE_Sign1 (ES256) by the same device key that
// signed the Provena proof. The manifest sits in one APP11 segment inserted after SOI/APP0, so removing that
// segment gives back the exact bytes the Provena proof covers. readC2pa() does the reverse and checks the
// manifest: the COSE signature, the assertion hashes, the image hash, and that the C2PA signing key is the
// Provena proof's key.
//
// C2PA validators need an X.509 chain for the signing key. makeDeviceChain() builds one in the browser: a leaf
// certificate for the device key, issued by a one-time issuer key that is discarded after signing. The chain
// proves nothing about who the device is: C2PA tools will report the signer as untrusted unless the issuer is on
// the C2PA trust list. Provena's own trust levels (time-stamp, hardware attestation) carry the trust.
import { encode, decode, Tag } from './cbor.js';
import { certificate } from './der.js';
import { canonical, sha256 } from './provena.js';
import { parse } from './asn1.js';

const subtle = globalThis.crypto.subtle;
const te = new TextEncoder(), td = new TextDecoder();
const SIG = { name: 'ECDSA', hash: 'SHA-256' }, KEY = { name: 'ECDSA', namedCurve: 'P-256' };
export const PROOF_LABEL = 'io.github.shakhtarsankur.provena.proof';
const UUID_TAIL = Uint8Array.from([0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71]);

const cat = (...ps) => { const n = ps.reduce((s, p) => s + p.length, 0); const o = new Uint8Array(n); let k = 0; for (const p of ps) { o.set(p, k); k += p.length; } return o; };
const u32 = n => Uint8Array.of(n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255);
const box = (type, body) => cat(u32(8 + body.length), te.encode(type), body);
const uuid4 = () => { const b = crypto.getRandomValues(new Uint8Array(16)); b[6] = b[6] & 15 | 64; b[8] = b[8] & 63 | 128;
  const h = [...b].map(x => x.toString(16).padStart(2, '0')).join(''); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`; };

// JUMBF superbox: description box (type, toggles, label, optional salt) + content boxes.
function jumb(type4, label, contents, salt) {
  const toggles = salt ? 0x13 : 0x03;
  const desc = cat(te.encode(type4), UUID_TAIL, Uint8Array.of(toggles), te.encode(label), Uint8Array.of(0), salt ? box('c2sh', salt) : new Uint8Array());
  return box('jumb', cat(box('jumd', desc), ...contents));
}
const cborAssertion = (label, value) => jumb('cbor', label, [box('cbor', encode(value))], crypto.getRandomValues(new Uint8Array(16)));
const body = superbox => superbox.subarray(8);                     // hashed-URI hashes cover the box contents

async function rawPublicKey(publicJwk) {
  const k = await subtle.importKey('jwk', { ...publicJwk, ext: true }, KEY, true, ['verify']);
  return new Uint8Array(await subtle.exportKey('raw', k));
}

// Leaf certificate for the device key, issued by a one-time issuer key that is thrown away afterwards.
export async function makeDeviceChain(device, { now = new Date(), years = 10 } = {}) {
  const issuer = await subtle.generateKey(KEY, false, ['sign']);
  const issuerPub = new Uint8Array(await subtle.exportKey('raw', issuer.publicKey));
  const pub = await rawPublicKey(device.publicJwk);
  const notBefore = new Date(now.getTime() - 86400e3), notAfter = new Date(now.getTime() + years * 365.25 * 86400e3);
  const signWith = key => async tbs => new Uint8Array(await subtle.sign(SIG, key, tbs));
  const ca = await certificate({ subject: 'Provena device issuer', issuer: 'Provena device issuer', pub: issuerPub, issuerPub,
    sign: signWith(issuer.privateKey), ca: true, notBefore, notAfter, subtle });
  const leaf = await certificate({ subject: 'Provena device ' + device.keyId.slice(0, 16), issuer: 'Provena device issuer', pub,
    issuerPub, sign: signWith(issuer.privateKey), ca: false, notBefore, notAfter, subtle });
  return [leaf, ca];
}

// Offset just after SOI and a leading APP0 (JFIF) segment.
function insertionPoint(jpeg) {
  if (jpeg[0] !== 0xff || jpeg[1] !== 0xd8) throw new Error('not a JPEG');
  let i = 2;
  if (jpeg[i] === 0xff && jpeg[i + 1] === 0xe0) i += 2 + (jpeg[i + 2] << 8 | jpeg[i + 3]);
  return i;
}

export async function embedC2pa(jpeg, proof, device, chain, { title = 'photo.jpg', version = '0.2' } = {}) {
  const at = insertionPoint(jpeg);
  const urn = 'urn:c2pa:' + uuid4();
  const imageHash = await sha256(jpeg);                             // = hash of the final file minus the APP11 segment
  const actions = cborAssertion('c2pa.actions.v2', { actions: [{ action: 'c2pa.created',
    digitalSourceType: 'http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture', when: proof.captured_at }] });
  const proofA = cborAssertion(PROOF_LABEL, { format: proof.format, proof: canonical(proof) });
  const build = async exclusionLength => {
    const hashA = cborAssertion('c2pa.hash.data', { exclusions: [{ start: at, length: exclusionLength }], name: 'jumbf manifest',
      alg: 'sha256', hash: imageHash, pad: new Uint8Array(0) });
    const assertions = [['c2pa.actions.v2', actions], [PROOF_LABEL, proofA], ['c2pa.hash.data', hashA]];
    const created = [];
    for (const [label, a] of assertions) created.push({ url: 'self#jumbf=c2pa.assertions/' + label, hash: await sha256(body(a)) });
    const claim = encode({ instanceID: 'xmp:iid:' + uuid4(), claim_generator_info: { name: 'Provena', version },
      signature: `self#jumbf=/c2pa/${urn}/c2pa.signature`, created_assertions: created, 'dc:title': title, alg: 'sha256' });
    const protectedHdr = encode(new Map([[1, -7], [33, chain]]));
    const toSign = encode(['Signature1', protectedHdr, new Uint8Array(0), claim]);
    const sig = new Uint8Array(await subtle.sign(SIG, device.privateKey, toSign));
    const cose = encode(new Tag(18, [protectedHdr, { pad: new Uint8Array(0) }, null, sig]));
    const manifest = jumb('c2ma', urn, [
      jumb('c2as', 'c2pa.assertions', assertions.map(([, a]) => a)),
      jumb('c2cl', 'c2pa.claim.v2', [box('cbor', claim)]),
      jumb('c2cs', 'c2pa.signature', [box('cbor', cose)]),
    ]);
    const store = jumb('c2pa', 'c2pa', [manifest]);
    const payload = cat(te.encode('JP'), Uint8Array.of(0, 1), u32(1), store);
    if (payload.length + 2 > 0xffff) throw new Error('manifest too large for one APP11 segment');
    return cat(Uint8Array.of(0xff, 0xeb, (payload.length + 2) >> 8, (payload.length + 2) & 255), payload);
  };
  // The exclusion length is part of the hashed data; iterate until the segment length is self-consistent.
  let len = 0, seg;
  for (let k = 0; k < 4; k++) { seg = await build(len); if (seg.length === len) break; len = seg.length; }
  if (seg.length !== len) throw new Error('could not fix the manifest size');
  return cat(jpeg.subarray(0, at), seg, jpeg.subarray(at));
}

// --- reading ---------------------------------------------------------------------------------------------
function boxes(b) {
  const out = []; let i = 0;
  while (i + 8 <= b.length) {
    const n = (b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3]) >>> 0;
    if (n < 8 || i + n > b.length) throw new Error('bad JUMBF box');
    out.push({ type: td.decode(b.subarray(i + 4, i + 8)), full: b.subarray(i, i + n), body: b.subarray(i + 8, i + n) }); i += n;
  }
  return out;
}
function superbox(b) {
  const [desc, ...rest] = boxes(b.body);
  if (desc.type !== 'jumd') throw new Error('missing JUMBF description');
  const label = td.decode(desc.body.subarray(17, desc.body.indexOf(0, 17)));
  return { type: td.decode(desc.body.subarray(0, 4)), label, contents: rest, box: b };
}

// Returns { found:false } for a JPEG without a C2PA segment, else
// { found:true, ok, reason, proof, original, manifestLabel }. original = the JPEG with the C2PA segment removed.
export async function readC2pa(jpeg) {
  let i = 2, seg = null;
  while (i + 4 <= jpeg.length && jpeg[i] === 0xff && jpeg[i + 1] !== 0xda) {
    const L = jpeg[i + 2] << 8 | jpeg[i + 3];
    if (jpeg[i + 1] === 0xeb && jpeg[i + 4] === 0x4a && jpeg[i + 5] === 0x50) { seg = { start: i, end: i + 2 + L }; break; }
    i += 2 + L;
  }
  if (!seg) return { found: false };
  const bad = reason => ({ found: true, ok: false, reason });
  try {
    const store = superbox(boxes(jpeg.subarray(seg.start + 12, seg.end))[0]);
    if (store.type !== 'c2pa') return bad('Not a C2PA manifest store.');
    const man = superbox(store.contents.at(-1));
    const parts = Object.fromEntries(man.contents.map(superbox).map(s => [s.type, s]));
    const claimBytes = parts.c2cl.contents[0].body, claim = decode(claimBytes);
    const assertions = Object.fromEntries(parts.c2as.contents.map(superbox).map(s => [s.label, s]));
    for (const ref of claim.created_assertions) {
      const a = assertions[ref.url.split('/').pop()];
      if (!a) return bad('A signed assertion is missing.');
      const h = await sha256(a.box.body);
      if (h.some((v, k) => v !== ref.hash[k])) return bad('An assertion was changed after signing.');
    }
    const cose = decode(parts.c2cs.contents[0].body);
    if (!(cose instanceof Tag) || cose.tag !== 18) return bad('The C2PA signature is not COSE_Sign1.');
    const [prot, , , sig] = cose.value, hdr = decode(prot);
    if (hdr.get(1) !== -7) return bad('Unsupported C2PA signature algorithm.');
    const x5 = hdr.get(33), leaf = Array.isArray(x5) ? x5[0] : x5;
    const spki = parse(leaf).children[0].children[6];               // tbsCertificate.subjectPublicKeyInfo
    const pub = spki.children[1].value.subarray(1);
    const key = await subtle.importKey('raw', pub, KEY, true, ['verify']);
    const okSig = await subtle.verify(SIG, key, sig, encode(['Signature1', prot, new Uint8Array(0), claimBytes]));
    if (!okSig) return bad('The C2PA signature does not match the claim.');
    const original = new Uint8Array(jpeg.length - (seg.end - seg.start));
    original.set(jpeg.subarray(0, seg.start)); original.set(jpeg.subarray(seg.end), seg.start);
    const hd = decode(superbox(assertions['c2pa.hash.data'].box).contents[0].body);
    const ex = hd.exclusions[0];
    if (ex.start !== seg.start || ex.length !== seg.end - seg.start) return bad('The C2PA hash does not cover the image correctly.');
    const ih = await sha256(original);
    if (ih.some((v, k) => v !== hd.hash[k])) return bad('The image was changed after the C2PA manifest was written.');
    const pa = assertions[PROOF_LABEL];
    if (!pa) return bad('This C2PA manifest carries no Provena proof.');
    const proof = JSON.parse(decode(superbox(pa.box).contents[0].body).proof);
    const proofPub = await subtle.exportKey('raw', await subtle.importKey('jwk', { ...proof.public_key, ext: true }, KEY, true, ['verify']));
    if (new Uint8Array(proofPub).some((v, k) => v !== pub[k])) return bad('The C2PA signer is not the key that signed the Provena proof.');
    return { found: true, ok: true, reason: 'C2PA manifest intact and signed by the Provena key.', proof, original, manifestLabel: man.label };
  } catch (e) {
    return bad('The C2PA manifest is malformed: ' + e.message);
  }
}
