// Check a photo and its proof with the same code the web check page uses, and report its trust level.
// Usage: node tools/verify-proof.mjs PHOTO PROOF.json [--require-level N]   (exit 0 when the level is reached)
import { readFileSync } from 'node:fs';
import { checkLevels } from '../src/levels.js';

const args = process.argv.slice(2);
const req = args.includes('--require-level') ? Number(args[args.indexOf('--require-level') + 1]) : 1;
const [photo, proofFile] = args.filter(a => !a.startsWith('--') && !/^\d+$/.test(a));
if (!photo || !proofFile) { console.error('usage: node tools/verify-proof.mjs PHOTO PROOF.json [--require-level N]'); process.exit(2); }
const proof = JSON.parse(readFileSync(proofFile, 'utf8'));
const r = await checkLevels(new Uint8Array(readFileSync(photo)), proof);
console.log(`Level 1 ${r.level1.valid ? 'VALID' : 'NOT VALID'}: ${r.level1.reason}`);
console.log(`Level 2 ${r.level2.valid ? 'VALID' : 'no'}: ${r.level2.reason}${r.level2.time ? ' (' + r.level2.time.toISOString() + ', ' + (r.level2.tsa || '') + ')' : ''}`);
console.log(`Level 3 ${r.level3.valid ? 'VALID' : 'no'}: ${r.level3.reason}`);
for (const c of r.level3.checks || []) console.log(`   ${c.ok ? 'ok ' : 'no '} ${c.name}${c.detail ? ' - ' + c.detail : ''}`);
console.log(`Trust level reached: ${r.level} (required ${req})`);
process.exit(r.level >= req ? 0 : 1);
