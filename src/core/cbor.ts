// Deterministic CBOR subset (RFC 8949 §4.2.1) per council decision 01 §2.
// Encoding only — not cryptography. Strict decoding blocks malleability:
// decode exactly one item, then require encode(decoded) === input.

import { compare, concat, equal, isBytes, td, te, wipe } from './bytes.ts';

export type CborValue =
  | number
  | string
  | boolean
  | null
  | Uint8Array
  | CborValue[]
  | CborMap;
export type CborMap = { [k: string]: CborValue };

export const LIMITS = {
  transfer: 262144,
  depth: 16,
  mapEntries: 64,
  arrayItems: 256,
  textBytes: 16384,
  items: 8192,
};

const MAX_SAFE = Number.MAX_SAFE_INTEGER; // 2^53-1

export class CborError extends Error {}

function head(major: number, n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new CborError('length/int out of range');
  const m = major << 5;
  if (n < 24) return Uint8Array.of(m | n);
  if (n < 0x100) return Uint8Array.of(m | 24, n);
  if (n < 0x10000) return Uint8Array.of(m | 25, n >> 8, n & 0xff);
  if (n < 0x100000000) return Uint8Array.of(m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  const hi = Math.floor(n / 0x100000000);
  const lo = n >>> 0;
  return Uint8Array.of(m | 27, (hi >>> 24) & 0xff, (hi >>> 16) & 0xff, (hi >>> 8) & 0xff, hi & 0xff, (lo >>> 24) & 0xff, (lo >>> 16) & 0xff, (lo >>> 8) & 0xff, lo & 0xff);
}

function isWellFormedUtf16(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}

function enc(v: CborValue, depth: number): Uint8Array {
  if (depth > LIMITS.depth) throw new CborError('depth');
  if (v === null) return Uint8Array.of(0xf6);
  if (v === true) return Uint8Array.of(0xf5);
  if (v === false) return Uint8Array.of(0xf4);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new CborError('only safe integers allowed (no floats)');
    return v >= 0 ? head(0, v) : head(1, -1 - v);
  }
  if (typeof v === 'string') {
    if (!isWellFormedUtf16(v)) throw new CborError('ill-formed string');
    const b = te.encode(v);
    return concat(head(3, b.length), b);
  }
  if (isBytes(v)) return concat(head(2, v.length), v);
  if (Array.isArray(v)) {
    const h = head(4, v.length);
    const parts: Uint8Array[] = [];
    try {
      for (const x of v) parts.push(enc(x, depth + 1));
      return concat(h, ...parts);
    } finally {
      wipe(h, ...parts);
    }
  }
  if (typeof v === 'object') {
    const entries: [Uint8Array, Uint8Array][] = [];
    let h: Uint8Array | undefined;
    try {
      for (const k of Object.keys(v)) {
        const val = (v as CborMap)[k];
        if (val === undefined) throw new CborError(`undefined value for key ${k}`);
        entries.push([enc(k, depth + 1), enc(val, depth + 1)]);
      }
      entries.sort((a, b) => compare(a[0], b[0]));
      h = head(5, entries.length);
      return concat(h, ...entries.flat());
    } finally {
      wipe(h);
      for (const [kb, vb] of entries) wipe(kb, vb);
    }
  }
  throw new CborError('unsupported type');
}

/** C(x): canonical encoding. */
export function encode(v: CborValue): Uint8Array {
  return enc(v, 0);
}

class Reader {
  pos = 0;
  items = 0;
  b: Uint8Array;
  constructor(b: Uint8Array) {
    this.b = b;
  }
  need(n: number) {
    if (n < 0 || this.pos + n > this.b.length) throw new CborError('truncated');
  }
  u8() {
    this.need(1);
    return this.b[this.pos++];
  }
  arg(ai: number): number {
    if (ai < 24) return ai;
    let len: number;
    if (ai === 24) len = 1;
    else if (ai === 25) len = 2;
    else if (ai === 26) len = 4;
    else if (ai === 27) len = 8;
    else throw new CborError('indefinite/reserved length');
    this.need(len);
    let n = 0;
    for (let i = 0; i < len; i++) {
      n = n * 256 + this.b[this.pos++];
      if (n > MAX_SAFE) throw new CborError('integer exceeds 2^53-1');
    }
    // shortest form check
    const min = len === 1 ? 24 : len === 2 ? 0x100 : len === 4 ? 0x10000 : 0x100000000;
    if (n < min) throw new CborError('non-shortest integer');
    return n;
  }
}

function dec(r: Reader, depth: number): CborValue {
  if (depth > LIMITS.depth) throw new CborError('depth');
  if (++r.items > LIMITS.items) throw new CborError('too many items');
  const ib = r.u8();
  const major = ib >> 5;
  const ai = ib & 31;
  switch (major) {
    case 0:
      return r.arg(ai);
    case 1:
      return -1 - r.arg(ai);
    case 2: {
      const n = r.arg(ai);
      r.need(n);
      const out = r.b.slice(r.pos, r.pos + n);
      r.pos += n;
      return out;
    }
    case 3: {
      const n = r.arg(ai);
      if (n > LIMITS.textBytes) throw new CborError('text too long');
      r.need(n);
      const s = td.decode(r.b.subarray(r.pos, r.pos + n)); // fatal on invalid UTF-8
      r.pos += n;
      return s;
    }
    case 4: {
      const n = r.arg(ai);
      if (n > LIMITS.arrayItems) throw new CborError('array too long');
      if (n > r.b.length - r.pos) throw new CborError('truncated');
      const out: CborValue[] = [];
      for (let i = 0; i < n; i++) out.push(dec(r, depth + 1));
      return out;
    }
    case 5: {
      const n = r.arg(ai);
      if (n > LIMITS.mapEntries) throw new CborError('map too large');
      if (n * 2 > r.b.length - r.pos) throw new CborError('truncated');
      const out: CborMap = Object.create(null);
      let prevKey: Uint8Array | null = null;
      for (let i = 0; i < n; i++) {
        const kStart = r.pos;
        const k = dec(r, depth + 1);
        if (typeof k !== 'string') throw new CborError('map keys must be text');
        const kBytes = r.b.subarray(kStart, r.pos);
        if (prevKey && compare(prevKey, kBytes) >= 0) throw new CborError('map keys out of order or duplicate');
        prevKey = kBytes;
        out[k] = dec(r, depth + 1);
      }
      return out;
    }
    case 7:
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      throw new CborError('disallowed simple/float');
    default:
      throw new CborError('tags not allowed');
  }
}

/** Strict decode: exactly one item, limits enforced, canonical round-trip required. */
export function decode(b: Uint8Array, maxLen = LIMITS.transfer): CborValue {
  if (b.length > maxLen) throw new CborError('transfer too large');
  const r = new Reader(b);
  const v = dec(r, 0);
  if (r.pos !== b.length) throw new CborError('trailing bytes');
  const reencoded = encode(v);
  let ok = false;
  try {
    ok = equal(reencoded, b);
  } finally {
    wipe(reencoded);
  }
  if (!ok) throw new CborError('non-canonical encoding');
  return v;
}

/** Recursively wipe all Uint8Array buffers inside a decoded CBOR value. */
export function wipeCborBytes(v: unknown): void {
  if (isBytes(v)) {
    wipe(v);
  } else if (Array.isArray(v)) {
    for (const x of v) wipeCborBytes(x);
  } else if (typeof v === 'object' && v !== null) {
    for (const val of Object.values(v as Record<string, unknown>)) wipeCborBytes(val);
  }
}

export function isMap(v: unknown): v is CborMap {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && !isBytes(v);
}
