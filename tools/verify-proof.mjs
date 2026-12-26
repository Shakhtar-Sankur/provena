// Check a photo and its proof with the same code the web check page uses.
// Usage: node tools/verify-proof.mjs PHOTO PROOF.json   (exit code 0 = valid, 1 = not valid)
import { readFileSync } from 'node:fs';
import { verifyPhoto } from '../src/provena.js';

const [photo, proofFile] = process.argv.slice(2);
if (!photo || !proofFile) { console.error('usage: node tools/verify-proof.mjs PHOTO PROOF.json'); process.exit(2); }
const proof = JSON.parse(readFileSync(proofFile, 'utf8'));
const r = await verifyPhoto(new Uint8Array(readFileSync(photo)), proof);
console.log(`${r.valid ? 'VALID' : 'NOT VALID'}: ${r.reason}`);
if (proof.attestation) console.log(`attestation chain: ${proof.attestation.length} certificate(s)`);
process.exit(r.valid ? 0 : 1);
