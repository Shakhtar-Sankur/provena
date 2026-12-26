// Minimal DER (ASN.1) reader: enough for X.509 certificates, CMS time-stamp tokens and Android key attestation.
// Strict DER only (definite lengths). Runs in browsers and Node.

export class Node {
  constructor(buf, start, tagClass, constructed, tagNumber, hdrLen, len) {
    Object.assign(this, { buf, start, tagClass, constructed, tagNumber, hdrLen, len });
    this.valStart = start + hdrLen;
    this.end = this.valStart + len;
    this._children = null;
  }
  get bytes() { return this.buf.subarray(this.start, this.end); }        // whole TLV
  get value() { return this.buf.subarray(this.valStart, this.end); }     // contents only
  get children() {
    if (!this.constructed) throw new Error('not a constructed element');
    if (!this._children) {
      const out = []; let o = this.valStart;
      while (o < this.end) { const n = parse(this.buf, o); out.push(n); o = n.end; }
      if (o !== this.end) throw new Error('child overruns parent');
      this._children = out;
    }
    return this._children;
  }
  // universal tags
  get isSequence() { return this.tagClass === 0 && this.tagNumber === 16; }
  get isSet() { return this.tagClass === 0 && this.tagNumber === 17; }
  isContext(n) { return this.tagClass === 2 && this.tagNumber === n; }
}

export function parse(buf, off = 0) {
  if (!(buf instanceof Uint8Array)) buf = new Uint8Array(buf);
  if (off >= buf.length) throw new Error('truncated DER');
  const b0 = buf[off];
  const tagClass = b0 >> 6, constructed = (b0 & 0x20) !== 0;
  let tagNumber = b0 & 0x1f, p = off + 1;
  if (tagNumber === 0x1f) {                       // high tag number form (base-128)
    tagNumber = 0;
    for (let i = 0; ; i++) {
      if (p >= buf.length || i > 4) throw new Error('bad tag');
      const b = buf[p++]; tagNumber = tagNumber * 128 + (b & 0x7f);
      if (!(b & 0x80)) break;
    }
  }
  if (p >= buf.length) throw new Error('truncated DER');
  let len = buf[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('unsupported length');
    len = 0;
    for (let i = 0; i < n; i++) { if (p >= buf.length) throw new Error('truncated DER'); len = len * 256 + buf[p++]; }
  }
  const node = new Node(buf, off, tagClass, constructed, tagNumber, p - off, len);
  if (node.end > buf.length) throw new Error('truncated DER');
  return node;
}

export function parseAll(buf) {
  const n = parse(buf, 0);
  if (n.end !== n.buf.length) throw new Error('trailing bytes after DER');
  return n;
}

export function oid(node) {
  const v = node.value; const parts = [];
  let x = 0;
  for (let i = 0; i < v.length; i++) {
    x = x * 128 + (v[i] & 0x7f);
    if (!(v[i] & 0x80)) {
      if (parts.length === 0) { const a = x < 80 ? Math.floor(x / 40) : 2; parts.push(a, x - 40 * a); }
      else parts.push(x);
      x = 0;
    }
  }
  return parts.join('.');
}

export function int(node) {           // small non-negative integers (versions, enums)
  let x = 0; for (const b of node.value) x = x * 256 + b; return x;
}

export function hex(bytes) { return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(''); }

export function intHex(node) {        // integer as unsigned hex (serial numbers)
  let v = node.value; while (v.length > 1 && v[0] === 0) v = v.subarray(1);
  return hex(v);
}

export function time(node) {           // UTCTime or GeneralizedTime -> Date
  const s = new TextDecoder().decode(node.value);
  const m = node.tagNumber === 23
    ? s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/)
    : s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/);
  if (!m) throw new Error('bad time ' + s);
  let y = +m[1]; if (node.tagNumber === 23) y += y < 50 ? 2000 : 1900;
  const ms = m[7] ? Math.round(+('0.' + m[7]) * 1000) : 0;
  return new Date(Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +m[6], ms));
}

export function bitString(node) {      // drop the unused-bits byte
  if (node.value[0] !== 0) throw new Error('unsupported bit string');
  return node.value.subarray(1);
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
