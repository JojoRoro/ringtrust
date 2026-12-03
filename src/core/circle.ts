// Circle sealing (council §4): X-Wing per recipient device, XChaCha20-Poly1305
// content encryption, HKDF-SHA-384 per-slot wrap keys. All primitives from crypto.ts.

import { compare, wipe } from './bytes.ts';
import { type CborMap, type CborValue, decode, encode, isMap } from './cbor.ts';
import { H48, aeadOpen, aeadSeal, hkdfSha384, randomBytes, xwingDecapsulate, xwingEncapsulate, xwingEncapsulateForTest } from './crypto.ts';
import { type Envelope, envValue } from './protocol.ts';
import { exactKeys, recIdSet, validatePayload } from './schema.ts';

export const MAX_RECIPIENT_DEVICES = 32;

/** A = unsigned envelope with body omitted. */
export function transcriptBase(e: Envelope): CborMap {
  const m = envValue(e, false);
  delete m.body;
  return m;
}

export interface SealResult {
  payload: CborMap;
}

interface CircleTestCoins {
  K: Uint8Array;
  n: Uint8Array;
  encapCoins: Uint8Array[];
  wrapNonces: Uint8Array[];
}

function sealCircleImpl(e: Envelope, logical: CborMap, innerRefs: Uint8Array[], recipientEncKeys: Uint8Array[], coins?: CircleTestCoins) {
  if (e.visibility !== 'circle') throw new Error('sealCircle requires circle visibility');
  const uniq = new Map<string, Uint8Array>();
  for (const k of recipientEncKeys) uniq.set(Array.from(k).join(','), k);
  if (uniq.size < 1 || uniq.size > MAX_RECIPIENT_DEVICES) throw new Error('circle needs 1–32 distinct recipient devices');
  const recipients = [...uniq.values()];
  if (coins && (coins.K.length !== 32 || coins.n.length !== 24 || coins.encapCoins.length !== recipients.length || coins.wrapNonces.length !== recipients.length)) {
    throw new Error('invalid circle test coins');
  }
  let K: Uint8Array | undefined;
  let plaintext: Uint8Array | undefined;
  const pairs: { cipherText: Uint8Array; sharedSecret: Uint8Array; origIdx: number }[] = [];
  const wraps: { W: Uint8Array; wk: Uint8Array; ss: Uint8Array }[] = [];
  try {
    K = coins ? new Uint8Array(coins.K) : randomBytes(32);
    const n = coins ? new Uint8Array(coins.n) : randomBytes(24);
    for (let idx = 0; idx < recipients.length; idx++) {
      const r = coins ? xwingEncapsulateForTest(recipients[idx], coins.encapCoins[idx]) : xwingEncapsulate(recipients[idx]);
      pairs.push({ ...r, origIdx: idx });
    }
    pairs.sort((a, b) => compare(a.cipherText, b.cipherText));
    for (let i = 1; i < pairs.length; i++) if (compare(pairs[i - 1].cipherText, pairs[i].cipherText) === 0) throw new Error('duplicate encapsulation');
    const E = pairs.map((p) => p.cipherText);
    const A = transcriptBase(e);
    const T = encode(['ringtrust/v1/circle', 1, A, n, E]);
    plaintext = encode({ data: logical, refs: innerRefs });
    const c = aeadSeal(K, n, plaintext, T);
    const hT = H48(T);
    const hc = H48(c);
    const slots: CborValue[] = pairs.map((p, i) => {
      const w = coins ? new Uint8Array(coins.wrapNonces[i]) : randomBytes(24);
      const W = encode(['ringtrust/v1/circle/wrap', 1, hT, hc, i, E[i], w]);
      let wk: Uint8Array | undefined;
      try {
        wk = hkdfSha384(p.sharedSecret, hT, W, 32);
        const wrapped = aeadSeal(wk, w, K!, W);
        if (coins) wraps.push({ W, wk: new Uint8Array(wk), ss: new Uint8Array(p.sharedSecret) });
        return { enc: E[i], nonce: w, wrapped };
      } finally {
        wipe(wk);
      }
    });
    return { payload: { suite: 1, nonce: n, ciphertext: c, slots } as CborMap, T, hT, hc, wraps };
  } finally {
    wipe(K, plaintext);
    for (const p of pairs) wipe(p.sharedSecret);
  }
}

export function sealCircle(e: Envelope, logical: CborMap, innerRefs: Uint8Array[], recipientEncKeys: Uint8Array[]): CborMap {
  return sealCircleImpl(e, logical, innerRefs, recipientEncKeys).payload;
}

/** Test-only deterministic circle seal returning transcript intermediates for independent vector verification. */
export function sealCircleForTest(
  e: Envelope,
  logical: CborMap,
  innerRefs: Uint8Array[],
  recipientEncKeys: Uint8Array[],
  coins: CircleTestCoins,
) {
  return sealCircleImpl(e, logical, innerRefs, recipientEncKeys, coins);
}

export interface OpenedCircle {
  data: CborMap;
  refs: Uint8Array[];
}

/** Try to open a sealed payload with this device's X-Wing secret. Failures normalize to null. */
export function openCircle(e: Envelope, sealed: CborMap, xwingSecret: Uint8Array): OpenedCircle | null {
  let K: Uint8Array | null = null;
  let pt: Uint8Array | undefined;
  try {
    const n = sealed.nonce as Uint8Array;
    const c = sealed.ciphertext as Uint8Array;
    const slots = sealed.slots as CborMap[];
    const E = slots.map((s) => s.enc as Uint8Array);
    const T = encode(['ringtrust/v1/circle', 1, transcriptBase(e), n, E]);
    const hT = H48(T);
    const hc = H48(c);
    for (let i = 0; i < slots.length && !K; i++) {
      const s = slots[i];
      const W = encode(['ringtrust/v1/circle/wrap', 1, hT, hc, i, E[i], s.nonce as Uint8Array]);
      let ss: Uint8Array | undefined, wk: Uint8Array | undefined;
      try {
        ss = xwingDecapsulate(E[i], xwingSecret);
        wk = hkdfSha384(ss, hT, W, 32);
        K = aeadOpen(wk, s.nonce as Uint8Array, s.wrapped as Uint8Array, W);
      } catch {
        K = null;
      } finally {
        wipe(ss, wk);
      }
    }
    if (!K || K.length !== 32) return null;
    pt = aeadOpen(K, n, c, T);
    const v = decode(pt);
    if (!isMap(v)) return null;
    exactKeys(v, ['data', 'refs']);
    const refs = recIdSet(v.refs, 'inner refs', 64);
    const data = validatePayload(e.type, v.data, 'circle');
    return { data, refs };
  } catch {
    return null;
  } finally {
    wipe(K, pt);
  }
}
