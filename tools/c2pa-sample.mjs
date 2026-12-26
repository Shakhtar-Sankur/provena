// Writes a sealed photo with an embedded C2PA manifest, for checking with the official C2PA reader.
// node tools/c2pa-sample.mjs input.jpg output.jpg
import { readFileSync, writeFileSync } from 'node:fs';
import { createDeviceKey, signPhoto } from '../src/provena.js';
import { makeDeviceChain, embedC2pa, readC2pa } from '../src/c2pa.js';
const [src, out] = process.argv.slice(2);
const jpeg = new Uint8Array(readFileSync(src));
const device = await createDeviceKey();
const proof = await signPhoto(jpeg, device, { capturedAt: new Date() });
const chain = await makeDeviceChain(device);
const sealed = await embedC2pa(jpeg, proof, device, chain, { title: 'provena-sample.jpg' });
writeFileSync(out, sealed);
const r = await readC2pa(sealed);
console.log(JSON.stringify({ bytes_in: jpeg.length, bytes_out: sealed.length, own_check: r.ok, reason: r.reason }));
