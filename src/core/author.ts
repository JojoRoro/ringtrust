// Authoring helpers: key generation, KEL events and device log writing.
// Used by the browser client and the fixture generator. Crypto via crypto.ts only.

import { hex, wipe } from './bytes.ts';
import { type CborMap, type CborValue } from './cbor.ts';
import { sealCircle } from './circle.ts';
import { type SigningKeys, randomBytes, signingKeysFromSeeds, xwingKeygen } from './crypto.ts';
import {
  type DeviceDescriptor,
  type Envelope,
  type Packet,
  type RecoveryPolicy,
  type Stream,
  type Visibility,
  bundleOf,
  bundleValue,
  descriptorValue,
  deviceKeyId,
  encodePacket,
  identityIdOf,
  nextRootCommitment,
  payloadDigest,
  recordId,
  signEnvelope,
} from './protocol.ts';
import { DEVICE_TYPES, checkVisibility, sortSet, validatePayload } from './schema.ts';

export interface DeviceKeys {
  sign: SigningKeys;
  encSeed: Uint8Array;
  encPublic: Uint8Array;
  storeKey: Uint8Array;
  id: Uint8Array; // 48-byte device key id
  desc: DeviceDescriptor;
}

export const ALL_CAPS: string[] = sortSet([...DEVICE_TYPES]);
const YEAR = 365 * 24 * 3600 * 1000;

export function newSigningKeys(): SigningKeys {
  let ed: Uint8Array | undefined;
  let ml: Uint8Array | undefined;
  try {
    ed = randomBytes(32);
    ml = randomBytes(32);
    return signingKeysFromSeeds(ed, ml);
  } catch (e) {
    wipe(ed, ml);
    throw e;
  }
}

export function deviceFromSeeds(ed: Uint8Array, ml: Uint8Array, enc: Uint8Array, storeKey: Uint8Array, label: string, caps: string[], expires_at: number): DeviceKeys {
  const sign = signingKeysFromSeeds(ed, ml);
  let x: { publicKey: Uint8Array; secretKey: Uint8Array } | undefined;
  try {
    x = xwingKeygen(enc);
    const desc: DeviceDescriptor = { sign: bundleOf(sign), enc: x.publicKey, label, caps: sortSet([...caps]), expires_at };
    return { sign, encSeed: enc, encPublic: x.publicKey, storeKey, id: deviceKeyId(desc.sign), desc };
  } catch (e) {
    wipe(sign.mlSecret);
    throw e;
  } finally {
    wipe(x?.secretKey);
  }
}

export function newDevice(label: string, caps: string[] = ALL_CAPS, now = Date.now(), lifetime = 2 * YEAR): DeviceKeys {
  let ed: Uint8Array | undefined;
  let ml: Uint8Array | undefined;
  let enc: Uint8Array | undefined;
  let storeKey: Uint8Array | undefined;
  try {
    ed = randomBytes(32);
    ml = randomBytes(32);
    enc = randomBytes(32);
    storeKey = randomBytes(32);
    return deviceFromSeeds(ed, ml, enc, storeKey, label, caps, now + lifetime);
  } catch (e) {
    wipe(ed, ml, enc, storeKey);
    throw e;
  }
}

export interface Head {
  id: Uint8Array;
  seq: number;
  ts: number;
}

export function signedPacket(env: Envelope, keys: SigningKeys, payload: CborValue): { env: Envelope; id: Uint8Array; packet: Uint8Array } {
  const s = signEnvelope(env, keys);
  return { env: s, id: recordId(s), packet: encodePacket({ envelope: s, payload } as Packet) };
}

export function inception(root: SigningKeys, next: SigningKeys, recovery: RecoveryPolicy | null, now: number) {
  const body: CborMap = {
    root: bundleValue(bundleOf(root)),
    next: nextRootCommitment(bundleOf(next)),
    created_at: now,
    recovery: recovery ? { m: recovery.m, guardians: recovery.guardians } : null,
  };
  const env: Envelope = { v: 1, type: 'kel.inception', author: null, device: null, seq: 1, prev: null, ts: now, kel: null, stream: 'kel', visibility: 'public', body, refs: [] };
  const identity = identityIdOf(env);
  const r = signedPacket(env, root, null);
  return { ...r, identity };
}

export function kelEvent(identity: Uint8Array, head: Head, type: string, body: CborMap, signer: SigningKeys, now: number) {
  const env: Envelope = {
    v: 1,
    type,
    author: identity,
    device: null,
    seq: head.seq + 1,
    prev: head.id,
    ts: Math.max(now, head.ts),
    kel: null,
    stream: 'kel',
    visibility: 'public',
    body,
    refs: [],
  };
  return signedPacket(env, signer, null);
}

export const deviceAddBody = (d: DeviceKeys): CborMap => ({ device: descriptorValue(d.desc) });

/** One signing identity with its KEL head and device log heads (in memory). */
export class Author {
  identity: Uint8Array;
  kelHead: Head;
  genesis: Uint8Array; // inception record id
  heads = new Map<string, Head>(); // `${deviceHex}|${stream}` -> head
  constructor(identity: Uint8Array, kelHead: Head, genesis: Uint8Array) {
    this.identity = identity;
    this.kelHead = kelHead;
    this.genesis = genesis;
  }
  get idHex() {
    return hex(this.identity);
  }

  static create(now: number, recovery: RecoveryPolicy | null = null) {
    const root = newSigningKeys();
    const next = newSigningKeys();
    const inc = inception(root, next, recovery, now);
    const a = new Author(inc.identity, { id: inc.id, seq: 1, ts: now }, inc.id);
    return { author: a, root, next, packets: [inc.packet] };
  }

  kel(type: string, body: CborMap, signer: SigningKeys, now: number) {
    const r = kelEvent(this.identity, this.kelHead, type, body, signer, now);
    this.kelHead = { id: r.id, seq: r.env.seq, ts: r.env.ts };
    return r;
  }

  /**
   * Write a device record. visibility public: payload inline; circle: payload sealed to
   * recipientEncKeys; private: local stream (never published).
   */
  write(
    dev: DeviceKeys,
    type: string,
    logical: CborMap,
    opts: { visibility?: Visibility; refs?: Uint8Array[]; recipients?: Uint8Array[]; innerRefs?: Uint8Array[]; now: number },
  ) {
    const visibility = opts.visibility ?? 'public';
    const stream: Stream = visibility === 'private' ? 'local' : 'relay';
    checkVisibility(type, visibility, stream);
    validatePayload(type, logical, visibility);
    const key = `${hex(dev.id)}|${stream}`;
    const h = this.heads.get(key);
    const env: Envelope = {
      v: 1,
      type,
      author: this.identity,
      device: dev.id,
      seq: h ? h.seq + 1 : 1,
      prev: h ? h.id : null,
      ts: Math.max(opts.now, h ? h.ts : 0),
      kel: this.kelHead.id,
      stream,
      visibility,
      body: { digest: new Uint8Array(48) },
      refs: opts.refs ?? [],
    };
    let payload: CborMap = logical;
    if (visibility === 'circle') {
      payload = sealCircle(env, logical, opts.innerRefs ?? [], opts.recipients ?? []);
    }
    env.body = { digest: payloadDigest(payload) };
    const r = signedPacket(env, dev.sign, payload);
    this.heads.set(key, { id: r.id, seq: env.seq, ts: env.ts });
    return { ...r, logical, payload };
  }
}
