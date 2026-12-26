// Minimal CBOR (RFC 8949) encoder and decoder: unsigned and negative integers, byte and text strings, arrays,
// maps (text or integer keys), tags, null, booleans. Enough for C2PA claims, assertions and COSE_Sign1.
const te = new TextEncoder(), td = new TextDecoder();

export class Tag { constructor(tag, value) { this.tag = tag; this.value = value; } }

function head(major, n) {
  if (n < 24) return [major << 5 | n];
  if (n < 0x100) return [major << 5 | 24, n];
  if (n < 0x10000) return [major << 5 | 25, n >> 8, n & 255];
  if (n < 0x100000000) return [major << 5 | 26, n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255];
  throw new Error('integer too large');
}

export function encode(v) {
  const out = [];
  const put = x => {
    if (x === null || x === undefined) out.push(0xf6);
    else if (x === false) out.push(0xf4);
    else if (x === true) out.push(0xf5);
    else if (typeof x === 'number') {
      if (!Number.isInteger(x)) throw new Error('floats not supported');
      out.push(...(x >= 0 ? head(0, x) : head(1, -1 - x)));
    } else if (x instanceof Uint8Array) { out.push(...head(2, x.length)); for (const b of x) out.push(b); }
    else if (typeof x === 'string') { const b = te.encode(x); out.push(...head(3, b.length)); for (const c of b) out.push(c); }
    else if (Array.isArray(x)) { out.push(...head(4, x.length)); x.forEach(put); }
    else if (x instanceof Tag) { out.push(...head(6, x.tag)); put(x.value); }
    else if (x instanceof Map) { out.push(...head(5, x.size)); for (const [k, val] of x) { put(k); put(val); } }
    else if (typeof x === 'object') { const e = Object.entries(x); out.push(...head(5, e.length)); for (const [k, val] of e) { put(k); put(val); } }
    else throw new Error('cannot encode ' + typeof x);
  };
  put(v);
  return Uint8Array.from(out);
}

// Decodes one item. Maps with any non-string key come back as Map; all-string maps as plain objects.
export function decode(buf) {
  let i = 0;
  const len = info => {
    if (info < 24) return info;
    const n = [1, 2, 4, 8][info - 24]; if (!n) throw new Error('bad length');
    let v = 0; for (let k = 0; k < n; k++) v = v * 256 + buf[i++];
    return v;
  };
  const item = () => {
    const b = buf[i++], major = b >> 5, info = b & 31;
    if (major === 7) { if (info === 20) return false; if (info === 21) return true; if (info === 22 || info === 23) return null; throw new Error('unsupported simple value'); }
    const n = len(info);
    switch (major) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: { const v = buf.slice(i, i + n); i += n; return v; }
      case 3: { const v = td.decode(buf.subarray(i, i + n)); i += n; return v; }
      case 4: { const a = []; for (let k = 0; k < n; k++) a.push(item()); return a; }
      case 5: {
        const m = new Map(); for (let k = 0; k < n; k++) { const key = item(); m.set(key, item()); }
        return [...m.keys()].every(k => typeof k === 'string') ? Object.fromEntries(m) : m;
      }
      case 6: return new Tag(n, item());
    }
  };
  const v = item();
  if (i !== buf.length) throw new Error('trailing bytes after CBOR item');
  return v;
}
