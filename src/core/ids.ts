// Identifier text encodings (council §2). Encoding only, not cryptography.
// identity: "rt1" + "b" + base32lower(32 bytes) (52 chars, no padding, zero spare bits)
// record:   "rr1" + "b" + base32lower(32 bytes)

const ALPHA = 'abcdefghijklmnopqrstuvwxyz234567';

export function b32encode(b: Uint8Array): string {
  let out = '';
  let bits = 0;
  let val = 0;
  for (const x of b) {
    val = (val << 8) | x;
    bits += 8;
    while (bits >= 5) {
      out += ALPHA[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
    val &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHA[(val << (5 - bits)) & 31];
  return out;
}

export function b32decode(s: string, expectBytes: number): Uint8Array {
  if (s.length !== Math.ceil((expectBytes * 8) / 5)) throw new Error('base32 length');
  const out = new Uint8Array(expectBytes);
  let bits = 0;
  let val = 0;
  let o = 0;
  for (const ch of s) {
    const i = ALPHA.indexOf(ch);
    if (i < 0) throw new Error('base32 alphabet (lowercase, no padding)');
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out[o++] = (val >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
    val &= (1 << bits) - 1;
  }
  if (val !== 0) throw new Error('nonzero spare bits');
  return out;
}

export function idText(d: Uint8Array): string {
  if (d.length !== 32) throw new Error('identity digest length');
  return 'rt1b' + b32encode(d);
}
export function recText(d: Uint8Array): string {
  if (d.length !== 32) throw new Error('record digest length');
  return 'rr1b' + b32encode(d);
}
export function parseId(s: string): Uint8Array {
  if (!s.startsWith('rt1b')) throw new Error('not an identity id');
  return b32decode(s.slice(4), 32);
}
export function parseRec(s: string): Uint8Array {
  if (!s.startsWith('rr1b')) throw new Error('not a record id');
  return b32decode(s.slice(4), 32);
}
/** Generic multibase base32lower for debug views of other digests. */
export function mb(d: Uint8Array): string {
  return 'b' + b32encode(d);
}
export function short(s: string): string {
  return s.slice(0, 10) + '…';
}
