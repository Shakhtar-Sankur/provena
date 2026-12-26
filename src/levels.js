// One call that says which trust levels a photo and its proof reach.
import { verifyPhoto, unb64url } from './provena.js';
import { verifyTimestamp } from './timestamp.js';
import { verifyAttestation } from './attestation.js';
import { b64ToBytes } from './x509.js';

/**
 * Returns {
 *   level1: { valid, reason }                 the photo is unchanged since this device key signed it
 *   level2: { valid, reason, time, tsa }       an independent authority time-stamped the signature
 *   level3: { valid, checks }                  the key lives in genuine phone hardware, in the Provena app
 *   level: 0..3                                the highest level reached with every level below it
 * }
 */
export async function checkLevels(imageBytes, proof, opts = {}) {
  const level1 = await verifyPhoto(imageBytes, proof);
  const out = { level1, level2: { valid: false, reason: 'No time-stamp in this proof.' }, level3: { valid: false, checks: [], reason: 'No hardware attestation in this proof.' }, level: 0 };
  if (!level1.valid) return out;
  out.level = 1;

  if (proof.timestamp) {
    try { out.level2 = await verifyTimestamp(b64ToBytes(proof.timestamp), unb64url(proof.signature), opts.timestampRoots); }
    catch (e) { out.level2 = { valid: false, reason: 'The time-stamp could not be read: ' + e.message }; }
    if (out.level2.valid) {
      const claimed = Date.parse(proof.captured_at);
      const stamped = out.level2.time.getTime();
      // the stamp must come after the stated capture time, and soon after it
      const maxLag = opts.maxTimestampLagMs ?? 10 * 60 * 1000;
      if (stamped < claimed - 2 * 60 * 1000) out.level2 = { valid: false, reason: 'The time-stamp is earlier than the stated capture time.' };
      else if (stamped - claimed > maxLag) out.level2 = { valid: false, reason: 'The time-stamp came too long after the stated capture time.', time: out.level2.time };
    }
  }
  if (out.level2.valid) out.level = 2;

  if (Array.isArray(proof.attestation) && proof.attestation.length) {
    const at = out.level2.valid ? out.level2.time : new Date();
    const r = await verifyAttestation(proof.attestation, proof.public_key, { at, roots: opts.attestationRoots, app: opts.app });
    out.level3 = { valid: r.level3, checks: r.checks, reason: r.level3 ? 'Held in genuine phone hardware by the Provena app.' : 'Hardware attestation did not pass every check.' };
  }
  if (out.level === 2 && out.level3.valid) out.level = 3;
  return out;
}
