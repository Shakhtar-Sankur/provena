// Level 2: RFC 3161 time-stamp tokens. A token from an independent time-stamping authority proves that the
// proof's signature existed no later than the authority's time, so a photo cannot be back-dated.
import { parse, parseAll, oid, int, intHex, time, equalBytes, hex } from './asn1.js';
import { parseCert, verifyWithKey, verifyChain, commonName, DIGEST } from './x509.js';
import { TIMESTAMP_ROOTS } from './trust.js';

const subtle = globalThis.crypto.subtle;
const OID_SIGNED_DATA = '1.2.840.113549.1.7.2', OID_TSTINFO = '1.2.840.113549.1.9.16.1.4';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4', OID_CONTENT_TYPE = '1.2.840.113549.1.9.3';
const OID_EKU = '2.5.29.37', OID_TIMESTAMPING = '1.3.6.1.5.5.7.3.8';

function hasTimestampingEku(cert) {
  const e = cert.extensions.get(OID_EKU);
  if (!e) return false;
  return parse(e.value).children.some(n => oid(n) === OID_TIMESTAMPING);
}

/** Parse a TimeStampToken (CMS SignedData holding a TSTInfo). */
export function parseToken(der) {
  const ci = parseAll(der);
  const [ctype, wrapped] = ci.children;
  if (oid(ctype) !== OID_SIGNED_DATA) throw new Error('not a CMS signed-data token');
  const sd = wrapped.children[0].children;
  let i = 0; i++;                                     // version
  i++;                                                // digestAlgorithms
  const encap = sd[i++].children;
  if (oid(encap[0]) !== OID_TSTINFO) throw new Error('not a time-stamp token');
  const eContent = encap[1].children[0].value;
  const certs = [];
  if (sd[i] && sd[i].isContext(0)) { for (const c of sd[i].children) certs.push(parseCert(c.bytes)); i++; }
  if (sd[i] && sd[i].isContext(1)) i++;               // crls
  const signerInfos = sd[i].children;
  if (signerInfos.length !== 1) throw new Error('expected one signer');
  const si = signerInfos[0].children;
  let j = 1;
  const sid = si[j++];
  const digestAlg = oid(si[j++].children[0]);
  let signedAttrs = null;
  if (si[j].isContext(0)) signedAttrs = si[j++];
  const sigAlg = oid(si[j++].children[0]);
  const signature = si[j++].value;

  const tst = parse(eContent).children;
  const imprint = tst[2].children;
  return {
    eContent, certs, sid, digestAlg, signedAttrs, sigAlg, signature,
    policy: oid(tst[1]), imprintAlg: oid(imprint[0].children[0]), imprint: imprint[1].value,
    serial: intHex(tst[3]), genTime: time(tst[4]),
  };
}

/**
 * Check a token against the bytes it should stamp (here: the proof's raw signature).
 * Returns { valid, reason, time, tsa }.
 */
export async function verifyTimestamp(tokenDer, stampedBytes, roots = TIMESTAMP_ROOTS) {
  const fail = reason => ({ valid: false, reason });
  let t;
  try { t = parseToken(tokenDer); } catch (e) { return fail('The time-stamp is malformed: ' + e.message); }
  const imprintHash = DIGEST[t.imprintAlg];
  if (!imprintHash) return fail('Unsupported time-stamp hash.');
  const expect = new Uint8Array(await subtle.digest(imprintHash, stampedBytes));
  if (!equalBytes(expect, t.imprint)) return fail('The time-stamp is for different data (it does not match this proof).');
  if (!t.signedAttrs) return fail('The time-stamp has no signed attributes.');
  // messageDigest attribute must equal the digest of the TSTInfo
  const dAlg = DIGEST[t.digestAlg];
  if (!dAlg) return fail('Unsupported time-stamp digest.');
  let md = null, ct = null;
  for (const a of t.signedAttrs.children) {
    const [aoid, vals] = a.children;
    if (oid(aoid) === OID_MESSAGE_DIGEST) md = vals.children[0].value;
    if (oid(aoid) === OID_CONTENT_TYPE) ct = oid(vals.children[0]);
  }
  if (ct !== OID_TSTINFO) return fail('The time-stamp has the wrong content type.');
  const contentDigest = new Uint8Array(await subtle.digest(dAlg, t.eContent));
  if (!md || !equalBytes(md, contentDigest)) return fail('The time-stamp content was altered.');
  // the signer: match issuer + serial
  const [sidIssuer, sidSerial] = t.sid.children;
  const serialHex = intHex(sidSerial);
  const signer = t.certs.find(c => equalBytes(c.issuer, sidIssuer.bytes) && c.serial === serialHex);
  if (!signer) return fail('The time-stamp signer certificate is missing.');
  // signature over the DER of the signed attributes, re-tagged as a SET
  const attrs = new Uint8Array(t.signedAttrs.bytes); attrs[0] = 0x31;
  let ok = false;
  try { ok = await verifyWithKey(signer, t.sigAlg, attrs, t.signature, dAlg); } catch (e) { return fail(e.message); }
  if (!ok) return fail('The time-stamp signature is not valid.');
  if (!hasTimestampingEku(signer)) return fail('The signer is not allowed to issue time-stamps.');
  // chain from the signer to a pinned root, valid at the stamped time
  const chain = [signer];
  for (let k = 0; k < 6; k++) {
    const last = chain[chain.length - 1];
    const up = t.certs.find(c => equalBytes(c.subject, last.issuer) && c !== last);
    if (!up) break;
    chain.push(up);
  }
  const ch = await verifyChain(chain, roots, t.genTime);
  if (!ch.ok) return fail('The time-stamping authority is not trusted: ' + ch.reason);
  return { valid: true, reason: 'Time-stamped by an independent authority.', time: t.genTime, tsa: commonName(signer.subject), serial: t.serial };
}

export { hex };
