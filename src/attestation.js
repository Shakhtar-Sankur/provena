// Level 3: Android key attestation. The phone's secure hardware signs a certificate for the photo key,
// chained to Google's root, stating where the key lives (TEE or StrongBox), which app created it, and the
// state of the phone's boot. This proves the photo key is held in genuine secure hardware.
import { parse, oid, int, equalBytes, hex } from './asn1.js';
import { parseCert, verifyChain, b64ToBytes, OID_EC } from './x509.js';
import { GOOGLE_ATTESTATION_ROOTS, PROVENA_APP } from './trust.js';

const OID_KEY_DESCRIPTION = '1.3.6.1.4.1.11129.2.1.17';
const LEVELS = ['Software', 'TrustedEnvironment', 'StrongBox'];
const BOOT = ['Verified', 'SelfSigned', 'Unverified', 'Failed'];

/** Find a tagged field [n] in an AuthorizationList (a SEQUENCE of explicitly tagged fields). */
function field(authList, n) {
  const f = authList.children.find(c => c.tagClass === 2 && c.tagNumber === n);
  return f ? f.children[0] : null;
}

export function parseKeyDescription(extValue) {
  const kd = parse(extValue).children;
  const sw = kd[6], hw = kd[7];
  const out = {
    attestationVersion: int(kd[0]), securityLevel: LEVELS[int(kd[1])] || 'Unknown',
    keymintVersion: int(kd[2]), keymintSecurityLevel: LEVELS[int(kd[3])] || 'Unknown',
    challenge: kd[4].value, packages: [], signingDigests: [], rootOfTrust: null,
  };
  const appId = field(sw, 709) || field(hw, 709);
  if (appId) {
    const a = parse(appId.value).children;
    for (const p of a[0].children) out.packages.push({ name: new TextDecoder().decode(p.children[0].value), version: int(p.children[1]) });
    for (const d of a[1].children) out.signingDigests.push(hex(d.value));
  }
  const rot = field(hw, 704) || field(sw, 704);
  if (rot) {
    const r = rot.children;
    out.rootOfTrust = { deviceLocked: r[1].value[0] !== 0, verifiedBootState: BOOT[int(r[2])] || 'Unknown' };
  }
  const origin = field(hw, 702) || field(sw, 702);
  out.generatedInHardware = origin ? int(origin) === 0 : false;
  return out;
}

/** Raw EC point x||y (32+32 bytes) from a parsed P-256 certificate. */
function ecPoint(cert) {
  if (cert.keyAlg !== OID_EC || cert.publicKey[0] !== 0x04 || cert.publicKey.length !== 65) return null;
  return cert.publicKey.subarray(1);
}

/**
 * Check an attestation chain (base64 DER, leaf first) for a proof's public key (JWK x, y).
 * Returns { level3, checks: [{name, ok, detail}], key } where level3 is true only if every check passes.
 */
export async function verifyAttestation(chainB64, publicJwk, { at = new Date(), app = PROVENA_APP, roots = GOOGLE_ATTESTATION_ROOTS } = {}) {
  const checks = [];
  const add = (name, ok, detail) => { checks.push({ name, ok, detail }); return ok; };
  let certs;
  try { certs = chainB64.map(c => parseCert(b64ToBytes(c))); }
  catch (e) { add('Attestation chain readable', false, e.message); return { level3: false, checks }; }

  const chain = await verifyChain(certs, roots, at);
  add('Chain signed up to Google\u2019s attestation root', chain.ok, chain.ok ? 'trusted root reached' : chain.reason);

  const ext = certs[0].extensions.get(OID_KEY_DESCRIPTION);
  if (!add('Hardware key description present', !!ext, ext ? '' : 'no attestation extension in the leaf certificate')) return { level3: false, checks };
  let kd;
  try { kd = parseKeyDescription(ext.value); } catch (e) { add('Key description readable', false, e.message); return { level3: false, checks }; }

  add('Key held in secure hardware', kd.securityLevel === 'TrustedEnvironment' || kd.securityLevel === 'StrongBox', kd.securityLevel);
  add('Key created inside the hardware', kd.generatedInHardware, kd.generatedInHardware ? 'generated' : 'imported or unknown');

  if (publicJwk) {
    const pt = ecPoint(certs[0]);
    const want = (() => { try { const x = b64ToBytes(publicJwk.x), y = b64ToBytes(publicJwk.y); const o = new Uint8Array(64); o.set(x); o.set(y, 32); return o; } catch { return null; } })();
    add('Attested key is the key that signed the photo', !!pt && !!want && equalBytes(pt, want), pt ? '' : 'leaf key is not P-256');
  }

  const pkgOk = kd.packages.some(p => p.name === app.packageName);
  add('Created by the Provena app', pkgOk, kd.packages.map(p => p.name).join(', ') || 'no app id');
  if (app.signingDigests.length) add('App signed with the Provena release key', kd.signingDigests.some(d => app.signingDigests.includes(d)), kd.signingDigests.join(', '));

  const rot = kd.rootOfTrust;
  add('Phone boots verified software and is locked', !!rot && rot.verifiedBootState === 'Verified' && rot.deviceLocked,
    rot ? `${rot.verifiedBootState}, ${rot.deviceLocked ? 'locked' : 'unlocked'}` : 'no root of trust');

  return { level3: checks.every(c => c.ok), checks, key: kd };
}

/** Optional online check: Google's attestation revocation list (serial numbers in hex). */
export function revokedSerials(chainB64, statusJson) {
  const entries = (statusJson && statusJson.entries) || {};
  return chainB64.map(c => parseCert(b64ToBytes(c)).serial).filter(s => entries[s] || entries[s.replace(/^0+/, '')]);
}
