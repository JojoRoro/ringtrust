// Envelopes, identifiers and signing per council decision 01 §§2–3.

import { concat, hex, isBytes } from './bytes.ts';
import { type CborMap, type CborValue, decode, encode, isMap } from './cbor.ts';
import {
  D,
  H32,
  H48,
  ML_PUB,
  ED_PUB,
  type SigningKeys,
  SUITE1_SIG,
  VerifyCacheMissError,
  isCacheOnly,
  suite1Sign,
  suite1Verify,
  validSigningPublics,
  XWING_PUB,
} from './crypto.ts';
import { arr, bstr, DEVICE_TYPES, exactKeys, int, KEL_TYPES, map, oneOf, SchemaError, sortedSet, text, uint } from './schema.ts';

export const PROFILE = 'rt-poc-1';
export const V = 1;
export const SIG_SUITE_LABEL = 'sig/ed25519+ml-dsa-65';

export type Stream = 'kel' | 'relay' | 'local';
export type Visibility = 'public' | 'circle' | 'private';

export interface Envelope {
  v: number;
  type: string;
  author: Uint8Array | null;
  device: Uint8Array | null;
  seq: number;
  prev: Uint8Array | null;
  ts: number;
  kel: Uint8Array | null;
  stream: Stream;
  visibility: Visibility;
  body: CborMap;
  refs: Uint8Array[];
  sig?: Uint8Array;
}

export interface PublicBundle {
  ed: Uint8Array;
  ml: Uint8Array;
}

export function bundleValue(b: PublicBundle): CborValue {
  return [1, b.ed, b.ml];
}
export function parseBundle(v: CborValue, skipPointCheck = false): PublicBundle {
  const a = arr(v, 'publicBundle', 3, 3);
  if (a[0] !== 1) throw new SchemaError('bundle suite id');
  const ed = bstr(a[1], 'bundle.ed', ED_PUB);
  const ml = bstr(a[2], 'bundle.ml', ML_PUB);
  if (!skipPointCheck && !validSigningPublics(ed, ml)) throw new SchemaError('invalid public key');
  return { ed, ml };
}
export function bundleOf(k: SigningKeys): PublicBundle {
  return { ed: k.edPublic, ml: k.mlPublic };
}

export function envValue(e: Envelope, withSig: boolean): CborMap {
  const m: CborMap = {
    v: e.v,
    type: e.type,
    author: e.author,
    device: e.device,
    seq: e.seq,
    prev: e.prev,
    ts: e.ts,
    kel: e.kel,
    stream: e.stream,
    visibility: e.visibility,
    body: e.body,
    refs: e.refs,
  };
  if (withSig) {
    if (!e.sig) throw new Error('missing sig');
    m.sig = e.sig;
  }
  return m;
}

export const unsignedBytes = (e: Envelope) => encode(envValue(e, false));
export const signedBytes = (e: Envelope) => encode(envValue(e, true));

/** M = D(type) || D("sig/ed25519+ml-dsa-65") || C(publicBundle) || C(unsignedEnvelope) */
export function signingMessage(e: Envelope, bundle: PublicBundle): Uint8Array {
  return concat(D(e.type), D(SIG_SUITE_LABEL), encode(bundleValue(bundle)), unsignedBytes(e));
}
export function signEnvelope(e: Envelope, keys: SigningKeys): Envelope {
  const sig = suite1Sign(keys, signingMessage(e, bundleOf(keys)));
  return { ...e, sig };
}
/**
 * Optional cache of signatures already verified off the event loop (relay worker pool).
 * Keyed by H32(M || sig || ed || ml); only positive results from a full Suite-1 verification are inserted.
 */
let verifiedCache: { has(k: string): boolean } | null = null;
export function setVerifiedCache(c: { has(k: string): boolean } | null) {
  verifiedCache = c;
}
export function verificationKey(M: Uint8Array, sig: Uint8Array, bundle: PublicBundle): string {
  return hex(H32(concat(M, sig, bundle.ed, bundle.ml)));
}
export function verifyEnvelope(e: Envelope, bundle: PublicBundle): boolean {
  if (!e.sig) return false;
  const M = signingMessage(e, bundle);
  if (verifiedCache && verifiedCache.has(verificationKey(M, e.sig, bundle))) return true;
  if (isCacheOnly()) throw new VerifyCacheMissError({ kind: 'sig', ed: bundle.ed, ml: bundle.ml, M, sig: e.sig });
  return suite1Verify(bundle.ed, bundle.ml, M, e.sig);
}

export const recordId = (e: Envelope) => H32(signedBytes(e));
export const identityIdOf = (inceptionUnsigned: Envelope) => H32(unsignedBytes(inceptionUnsigned));
export const nextRootCommitment = (b: PublicBundle) => H48(concat(D('next-root'), encode([1, bundleValue(b)])));
export const deviceKeyId = (b: PublicBundle) => H48(concat(D('device-key'), encode(bundleValue(b))));
export const payloadDigest = (p: CborValue) => H48(concat(D('body'), encode(p)));
export const mediaDigest = (raw: Uint8Array) => H48(concat(D('media'), raw));

// ---------- envelope parsing ----------
function nullOr<T>(v: CborValue, f: (v: CborValue) => T): T | null {
  return v === null ? null : f(v);
}

export function parseEnvelope(v: CborValue, opts?: { skipPointCheck?: boolean }): Envelope {
  const skipPointCheck = opts?.skipPointCheck ?? false;
  const m = map(v, 'envelope');
  exactKeys(m, ['v', 'type', 'author', 'device', 'seq', 'prev', 'ts', 'kel', 'stream', 'visibility', 'body', 'refs', 'sig']);
  if (m.v !== V) throw new SchemaError('unsupported envelope version');
  const type = text(m.type, 'type', 64);
  const isKel = (KEL_TYPES as readonly string[]).includes(type);
  if (!isKel && !(DEVICE_TYPES as readonly string[]).includes(type)) throw new SchemaError(`unknown type ${type}`);
  const refs = arr(m.refs, 'refs', 64);
  for (const r of refs) bstr(r, 'refs', 32);
  sortedSet(refs, 'refs');
  const e: Envelope = {
    v: 1,
    type,
    author: nullOr(m.author, (x) => bstr(x, 'author', 32)),
    device: nullOr(m.device, (x) => bstr(x, 'device', 48)),
    seq: uint(m.seq, 'seq'),
    prev: nullOr(m.prev, (x) => bstr(x, 'prev', 32)),
    ts: uint(m.ts, 'ts'),
    kel: nullOr(m.kel, (x) => bstr(x, 'kel', 32)),
    stream: oneOf(m.stream, 'stream', ['kel', 'relay', 'local']) as Stream,
    visibility: oneOf(m.visibility, 'visibility', ['public', 'circle', 'private']) as Visibility,
    body: map(m.body, 'body'),
    refs: refs as Uint8Array[],
    sig: bstr(m.sig, 'sig', SUITE1_SIG),
  };
  if (e.seq < 1) throw new SchemaError('seq starts at 1');
  if ((e.prev === null) !== (e.seq === 1)) throw new SchemaError('prev must be null iff seq = 1');
  if (isKel) {
    if (e.stream !== 'kel' || e.visibility !== 'public' || e.device !== null || e.kel !== null || e.refs.length) throw new SchemaError('KEL envelope fixed fields');
    if ((e.author === null) !== (type === 'kel.inception')) throw new SchemaError('author null only on inception');
    if (type === 'kel.inception' && e.seq !== 1) throw new SchemaError('inception seq 1');
    if (type !== 'kel.inception' && e.seq === 1) throw new SchemaError('only inception at seq 1');
    validateKelBody(type, e.body, skipPointCheck);
  } else {
    if (e.stream === 'kel') throw new SchemaError('device record cannot use kel stream');
    if (e.author === null || e.device === null || e.kel === null) throw new SchemaError('device envelope requires author, device, kel');
    exactKeys(e.body, ['digest']);
    bstr(e.body.digest, 'body.digest', 48);
    if (e.stream === 'local' && e.visibility !== 'private') throw new SchemaError('local stream is private');
    if (e.stream === 'relay' && e.visibility === 'private') throw new SchemaError('relay stream cannot carry private');
  }
  return e;
}

// ---------- KEL bodies ----------
export interface DeviceDescriptor {
  sign: PublicBundle;
  enc: Uint8Array;
  label: string;
  caps: string[];
  expires_at: number;
}
export function descriptorValue(d: DeviceDescriptor): CborMap {
  return { sign: bundleValue(d.sign), enc: d.enc, label: d.label, caps: d.caps, expires_at: d.expires_at };
}
export function parseDescriptor(v: CborValue, skipPointCheck = false): DeviceDescriptor {
  const m = map(v, 'descriptor');
  exactKeys(m, ['sign', 'enc', 'label', 'caps', 'expires_at']);
  const caps = arr(m.caps, 'caps', DEVICE_TYPES.length, 1);
  for (const c of caps) if (typeof c !== 'string' || !(DEVICE_TYPES as readonly string[]).includes(c)) throw new SchemaError(`bad capability ${String(c)}`);
  sortedSet(caps, 'caps');
  return {
    sign: parseBundle(m.sign, skipPointCheck),
    enc: bstr(m.enc, 'enc', XWING_PUB),
    label: text(m.label, 'label', 80),
    caps: caps as string[],
    expires_at: uint(m.expires_at, 'expires_at'),
  };
}
export interface RecoveryPolicy {
  m: number;
  guardians: Uint8Array[];
}
export function parsePolicy(v: CborValue): RecoveryPolicy | null {
  if (v === null) return null;
  const m = map(v, 'recovery');
  exactKeys(m, ['m', 'guardians']);
  const g = arr(m.guardians, 'guardians', 8, 2);
  for (const x of g) bstr(x, 'guardian', 32);
  sortedSet(g, 'guardians');
  const mm = int(m.m, 'm', 2, g.length);
  return { m: mm, guardians: g as Uint8Array[] };
}
export interface Closure {
  device: Uint8Array;
  valid_until_seq: number;
  head: Uint8Array | null;
}
export function parseClosure(v: CborValue): Closure {
  const m = map(v, 'closure');
  exactKeys(m, ['device', 'valid_until_seq', 'head']);
  const c: Closure = {
    device: bstr(m.device, 'device', 48),
    valid_until_seq: uint(m.valid_until_seq, 'valid_until_seq'),
    head: m.head === null ? null : bstr(m.head, 'head', 32),
  };
  if ((c.valid_until_seq === 0) !== (c.head === null)) throw new SchemaError('N=0 iff head=null');
  return c;
}

function validateKelBody(type: string, b: CborMap, skipPointCheck = false): void {
  switch (type) {
    case 'kel.inception':
      exactKeys(b, ['root', 'next', 'created_at', 'recovery']);
      parseBundle(b.root, skipPointCheck);
      bstr(b.next, 'next', 48);
      uint(b.created_at, 'created_at');
      parsePolicy(b.recovery);
      return;
    case 'kel.device_add':
      exactKeys(b, ['device']);
      parseDescriptor(b.device, skipPointCheck);
      return;
    case 'kel.device_revoke':
      exactKeys(b, ['device', 'valid_until_seq', 'head']);
      parseClosure(b);
      return;
    case 'kel.rotation': {
      exactKeys(b, ['root', 'next', 'devices', 'closed', 'recovery']);
      parseBundle(b.root, skipPointCheck);
      bstr(b.next, 'next', 48);
      const devs = arr(b.devices, 'devices', 16);
      const ids = devs.map((d) => deviceKeyId(parseDescriptor(d, skipPointCheck).sign));
      for (let i = 1; i < ids.length; i++) if (cmpBytes(ids[i - 1], ids[i]) >= 0) throw new SchemaError('devices sorted by device key ID');
      const closed = arr(b.closed, 'closed', 64);
      const cids = closed.map((c) => parseClosure(c).device);
      for (let i = 1; i < cids.length; i++) if (cmpBytes(cids[i - 1], cids[i]) >= 0) throw new SchemaError('closed sorted by device ID');
      parsePolicy(b.recovery);
      return;
    }
  }
}
function cmpBytes(a: Uint8Array, b: Uint8Array) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

// ---------- transfer packet ----------
export interface Packet {
  envelope: Envelope;
  payload: CborValue; // null for KEL events / pruned
}
export function encodePacket(p: Packet): Uint8Array {
  return encode({ envelope: envValue(p.envelope, true), payload: p.payload });
}
/** Bounded structural read of the outer envelope type before semantic or cryptographic validation (ruling d). */
export function peekPacketType(bytes: Uint8Array): string {
  const v = decode(bytes);
  const m = map(v, 'packet');
  exactKeys(m, ['envelope', 'payload']);
  const env = map(m.envelope, 'envelope');
  return text(env.type, 'type', 64);
}
export function decodePacket(bytes: Uint8Array, opts?: { skipPointCheck?: boolean }): Packet {
  const v = decode(bytes);
  const m = map(v, 'packet');
  exactKeys(m, ['envelope', 'payload']);
  const envelope = parseEnvelope(m.envelope, opts);
  if (envelope.stream === 'kel' && m.payload !== null) throw new SchemaError('KEL packet payload must be null');
  if (m.payload !== null && !isMap(m.payload)) throw new SchemaError('payload must be a map or null');
  return { envelope, payload: m.payload };
}
/** Extract public bundles from a KEL envelope for off-loop key validation. */
export function extractEnvelopeBundles(env: Envelope): PublicBundle[] {
  const out: PublicBundle[] = [];
  if (env.type === 'kel.inception') out.push(parseBundle(env.body.root, true));
  else if (env.type === 'kel.device_add') out.push(parseDescriptor(env.body.device, true).sign);
  else if (env.type === 'kel.rotation') {
    out.push(parseBundle(env.body.root, true));
    for (const d of env.body.devices as CborValue[]) out.push(parseDescriptor(d, true).sign);
  }
  return out;
}

export function isBytesEq(a: CborValue, b: CborValue) {
  return isBytes(a) && isBytes(b) && a.length === b.length && a.every((x, i) => x === b[i]);
}
