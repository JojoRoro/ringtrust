// Record schemas and strict validation (council §§3, 6, 8). Not cryptography.

import { isBytes } from './bytes.ts';
import { type CborMap, type CborValue, encode, isMap } from './cbor.ts';
import { compare } from './bytes.ts';

export class SchemaError extends Error {}
const fail = (m: string): never => {
  throw new SchemaError(m);
};

export const KEL_TYPES = ['kel.inception', 'kel.device_add', 'kel.device_revoke', 'kel.rotation'] as const;
export const DEVICE_TYPES = [
  'trust.edge',
  'trust.flag',
  'trust.witness',
  'trust.observation',
  'trust.equivocation',
  'trust.alias',
  'trust.alias_accept',
  'identity.succession',
  'identity.recovery_vote',
  'identity.profile',
  'content.subject',
  'content.same_as',
  'content.review',
  'content.post',
  'content.endorse',
  'content.corroborate',
  'content.correction',
  'content.retraction',
  'record.tombstone',
] as const;
export type DeviceType = (typeof DEVICE_TYPES)[number];

/** Allowed visibilities per device record type (review 02 finding 11). Enforced at signing and admission. */
export const TYPE_VISIBILITY: Record<string, readonly string[]> = {
  'trust.edge': ['public', 'circle', 'private'],
  'trust.flag': ['public', 'circle', 'private'],
  'trust.witness': ['public'],
  'trust.observation': ['circle', 'private'],
  'trust.equivocation': ['public'],
  'trust.alias': ['circle'],
  'trust.alias_accept': ['circle'],
  'identity.succession': ['public'],
  'identity.recovery_vote': ['public'],
  'identity.profile': ['public'],
  'content.subject': ['public', 'circle'],
  'content.same_as': ['public', 'circle'],
  'content.review': ['public', 'circle'],
  'content.post': ['public', 'circle'],
  'content.endorse': ['public', 'circle'],
  'content.corroborate': ['public', 'circle'],
  'content.correction': ['public', 'circle'],
  'content.retraction': ['public', 'circle'],
  'record.tombstone': ['public', 'circle'],
};
export function checkVisibility(type: string, visibility: string, stream: string): void {
  const allowed = TYPE_VISIBILITY[type];
  if (!allowed || !allowed.includes(visibility)) fail(`${type} may not be published with visibility ${visibility}`);
  if ((visibility === 'private') !== (stream === 'local')) fail('private records live only in the local stream');
}
/** Types allowed in each visibility. */
export const VISIBILITIES = ['public', 'circle', 'private'] as const;

export const FLAG_REASONS = ['spam', 'false_info', 'harassment', 'impersonation', 'sybil', 'scam', 'off_topic', 'illegal'];
export const POST_KINDS = ['news', 'event', 'alert', 'question', 'lost-found'];
const GEO = /^[0123456789bcdefghjkmnpqrstuvwxyz]+$/;
const SCOPE_WORD = /^[a-z][a-z0-9-]{0,47}$/;
const TOKEN = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const EXT_SUBJECT = /^(osm:(node|way|relation)\/[0-9]{1,20}|wikidata:Q[0-9]{1,20}|isbn:[0-9X]{10,13}|gtin:[0-9]{8,14})$/;

// ---------- field helpers ----------
export function exactKeys(m: CborMap, required: string[], optional: string[] = []): void {
  for (const k of required) if (!(k in m)) fail(`missing field ${k}`);
  for (const k of Object.keys(m)) if (!required.includes(k) && !optional.includes(k)) fail(`unknown field ${k}`);
}
export function uint(v: CborValue, name: string, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0 || v > max) fail(`${name}: expected uint ≤ ${max}`);
  return v as number;
}
export function int(v: CborValue, name: string, min: number, max: number): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min || v > max) fail(`${name}: expected int in [${min},${max}]`);
  return v as number;
}
export function bstr(v: CborValue, name: string, len?: number): Uint8Array {
  if (!isBytes(v)) fail(`${name}: expected bytes`);
  if (len !== undefined && (v as Uint8Array).length !== len) fail(`${name}: expected ${len} bytes`);
  return v as Uint8Array;
}
export function text(v: CborValue, name: string, maxBytes: number, min = 0): string {
  if (typeof v !== 'string') fail(`${name}: expected text`);
  const n = new TextEncoder().encode(v as string).length;
  if (n > maxBytes || n < min) fail(`${name}: text length`);
  return v as string;
}
export function oneOf(v: CborValue, name: string, allowed: readonly string[]): string {
  if (typeof v !== 'string' || !allowed.includes(v)) fail(`${name}: expected one of ${allowed.join('|')}`);
  return v as string;
}
export function bool(v: CborValue, name: string): boolean {
  if (typeof v !== 'boolean') fail(`${name}: expected bool`);
  return v as boolean;
}
export function arr(v: CborValue, name: string, max: number, min = 0): CborValue[] {
  if (!Array.isArray(v) || v.length > max || v.length < min) fail(`${name}: expected array (${min}..${max})`);
  return v as CborValue[];
}
/** A set-valued array: strictly sorted by encoded bytes, no duplicates. */
export function sortedSet(v: CborValue[], name: string): void {
  for (let i = 1; i < v.length; i++) if (compare(encode(v[i - 1]), encode(v[i])) >= 0) fail(`${name}: must be a strictly sorted set`);
}
export function sortSet<T extends CborValue>(v: T[]): T[] {
  const enc = v.map((x) => [encode(x), x] as const);
  enc.sort((a, b) => compare(a[0], b[0]));
  const out: T[] = [];
  for (let i = 0; i < enc.length; i++) if (i === 0 || compare(enc[i - 1][0], enc[i][0]) !== 0) out.push(enc[i][1]);
  return out;
}
export function map(v: CborValue, name: string): CborMap {
  if (!isMap(v)) fail(`${name}: expected map`);
  return v as CborMap;
}

export function isScope(s: string): boolean {
  if (s === '*') return true;
  if (s.startsWith('geo:')) return s.length >= 5 && s.length <= 10 && GEO.test(s.slice(4));
  return SCOPE_WORD.test(s);
}
export function scopes(v: CborValue, name = 'scopes'): string[] {
  const a = arr(v, name, 16, 1);
  for (const s of a) if (typeof s !== 'string' || !isScope(s)) fail(`${name}: invalid scope ${String(s)}`);
  sortedSet(a, name);
  return a as string[];
}
export function geohash(v: CborValue, name: string, min: number, max: number): string {
  const s = text(v, name, max, min);
  if (!GEO.test(s)) fail(`${name}: geohash alphabet`);
  return s;
}
/** Subject reference: namespaced external id (text) or content.subject record id (32 bytes). */
export function subjectRef(v: CborValue, name = 'subject'): CborValue {
  if (isBytes(v)) return bstr(v, name, 32);
  if (typeof v === 'string' && EXT_SUBJECT.test(v)) return v;
  return fail(`${name}: invalid subject reference`);
}
export function claimRef(v: CborValue, name: string): [Uint8Array, string] {
  const a = arr(v, name, 2, 2);
  const id = bstr(a[0], name + '[0]', 32);
  const local = text(a[1], name + '[1]', 32, 1);
  if (!TOKEN.test(local)) fail(`${name}: claim id token`);
  return [id, local];
}
function recIdSet(v: CborValue, name: string, max: number): Uint8Array[] {
  const a = arr(v, name, max);
  for (const x of a) bstr(x, name, 32);
  sortedSet(a, name);
  return a as Uint8Array[];
}
function freeText(v: CborValue, name: string, max = 16384): string {
  return text(v, name, max);
}

// ---------- logical payload validation per type ----------
export function validatePayload(type: string, p: CborValue, visibility: string): CborMap {
  const m = map(p, 'payload');
  switch (type) {
    case 'trust.edge': {
      exactKeys(m, ['subject', 'source', 'introduce', 'depth', 'scopes', 'visibility'], ['expires_at', 'note']);
      bstr(m.subject, 'subject', 32);
      int(m.source, 'source', -10000, 10000);
      int(m.introduce, 'introduce', 0, 10000);
      int(m.depth, 'depth', 0, 4);
      scopes(m.scopes);
      if (oneOf(m.visibility, 'visibility', VISIBILITIES) !== visibility) fail('inner visibility must equal envelope visibility');
      if ('expires_at' in m) uint(m.expires_at, 'expires_at');
      if ('note' in m) {
        if (visibility === 'public') fail('note not allowed on public edges');
        freeText(m.note, 'note', 1024);
      }
      return m;
    }
    case 'trust.flag': {
      exactKeys(m, ['target_kind', 'target', 'stance', 'reason', 'severity', 'scope', 'evidence']);
      oneOf(m.target_kind, 'target_kind', ['identity', 'record']);
      bstr(m.target, 'target', 32);
      oneOf(m.stance, 'stance', ['against', 'for']);
      oneOf(m.reason, 'reason', FLAG_REASONS);
      int(m.severity, 'severity', 1, 3);
      const sc = text(m.scope, 'scope', 64);
      if (!isScope(sc)) fail('scope');
      recIdSet(m.evidence, 'evidence', 16);
      return m;
    }
    case 'trust.witness':
    case 'trust.observation':
      exactKeys(m, ['record', 'seen_at']);
      bstr(m.record, 'record', 32);
      uint(m.seen_at, 'seen_at');
      return m;
    case 'trust.equivocation':
      exactKeys(m, ['left', 'right']);
      map(m.left, 'left');
      map(m.right, 'right');
      return m; // deep verification happens in the store
    case 'trust.alias':
      exactKeys(m, ['alias', 'scope']);
      bstr(m.alias, 'alias', 32);
      if (!isScope(text(m.scope, 'scope', 64))) fail('scope');
      return m;
    case 'trust.alias_accept':
      exactKeys(m, ['link']);
      bstr(m.link, 'link', 32);
      return m;
    case 'identity.succession':
      exactKeys(m, ['old', 'new', 'old_est', 'new_genesis', 'challenge']);
      bstr(m.old, 'old', 32);
      bstr(m.new, 'new', 32);
      bstr(m.old_est, 'old_est', 32);
      bstr(m.new_genesis, 'new_genesis', 32);
      bstr(m.challenge, 'challenge', 32);
      return m;
    case 'identity.recovery_vote':
      exactKeys(m, ['request']);
      bstr(m.request, 'request', 32);
      return m;
    case 'identity.profile':
      exactKeys(m, ['name']);
      text(m.name, 'name', 64, 1);
      return m;
    case 'content.subject':
      exactKeys(m, ['name', 'kind', 'geohash']);
      text(m.name, 'name', 256, 1);
      if (!TOKEN.test(text(m.kind, 'kind', 32, 1))) fail('kind token');
      if (m.geohash !== null) geohash(m.geohash, 'geohash', 5, 6);
      return m;
    case 'content.same_as': {
      exactKeys(m, ['left', 'right']);
      subjectRef(m.left, 'left');
      subjectRef(m.right, 'right');
      if (compare(encode(m.left), encode(m.right)) === 0) fail('same_as requires distinct subjects');
      return m;
    }
    case 'content.review':
      if ('withdrawn' in m) {
        exactKeys(m, ['subject', 'scopes', 'withdrawn']);
        subjectRef(m.subject);
        scopes(m.scopes);
        if (m.withdrawn !== true) fail('withdrawn must be true');
        return m;
      }
      exactKeys(m, ['subject', 'rating', 'text', 'media', 'scopes']);
      subjectRef(m.subject);
      int(m.rating, 'rating', 0, 10000);
      freeText(m.text, 'text');
      { const md = arr(m.media, 'media', 16); for (const x of md) bstr(x, 'media', 48); sortedSet(md, 'media'); }
      scopes(m.scopes);
      return m;
    case 'content.post': {
      exactKeys(m, ['text', 'media', 'geo', 'kind', 'tags', 'expires_at', 'claims']);
      freeText(m.text, 'text');
      { const md = arr(m.media, 'media', 16); for (const x of md) bstr(x, 'media', 48); sortedSet(md, 'media'); }
      geohash(m.geo, 'geo', 5, 6);
      oneOf(m.kind, 'kind', POST_KINDS);
      { const tg = arr(m.tags, 'tags', 16); for (const t of tg) if (!TOKEN.test(text(t, 'tag', 32))) fail('tag token'); sortedSet(tg, 'tags'); }
      uint(m.expires_at, 'expires_at');
      const claims = arr(m.claims, 'claims', 32);
      const seen = new Set<string>();
      for (const c of claims) {
        const cm = map(c, 'claim');
        exactKeys(cm, ['id', 'text']);
        const id = text(cm.id, 'claim.id', 32, 1);
        if (!TOKEN.test(id) || seen.has(id)) fail('claim id must be unique token');
        seen.add(id);
        text(cm.text, 'claim.text', 4096, 1);
      }
      return m;
    }
    case 'content.endorse':
      exactKeys(m, ['post', 'active']);
      bstr(m.post, 'post', 32);
      bool(m.active, 'active');
      return m;
    case 'content.corroborate':
      exactKeys(m, ['target', 'stance', 'basis', 'evidence']);
      claimRef(m.target, 'target');
      oneOf(m.stance, 'stance', ['confirm', 'dispute', 'context']);
      oneOf(m.basis, 'basis', ['witnessed', 'documents', 'secondhand']);
      recIdSet(m.evidence, 'evidence', 16);
      return m;
    case 'content.correction':
      exactKeys(m, ['target', 'new_text', 'reason']);
      claimRef(m.target, 'target');
      text(m.new_text, 'new_text', 4096, 1);
      text(m.reason, 'reason', 1024);
      return m;
    case 'content.retraction':
      exactKeys(m, ['target', 'reason']);
      claimRef(m.target, 'target');
      text(m.reason, 'reason', 1024);
      return m;
    case 'record.tombstone':
      exactKeys(m, ['target']);
      bstr(m.target, 'target', 32);
      return m;
    default:
      return fail(`unknown type ${type}`);
  }
}

/** Outer payload of a circle-sealed record (validated by the relay without decryption). */
export function validateSealedPayload(p: CborValue): CborMap {
  const m = map(p, 'sealed');
  exactKeys(m, ['suite', 'nonce', 'ciphertext', 'slots']);
  if (m.suite !== 1) fail('sealed suite');
  bstr(m.nonce, 'nonce', 24);
  const ct = bstr(m.ciphertext, 'ciphertext');
  if (ct.length < 16) fail('ciphertext too short');
  const slots = arr(m.slots, 'slots', 32, 1);
  let prev: Uint8Array | null = null;
  for (const s of slots) {
    const sm = map(s, 'slot');
    exactKeys(sm, ['enc', 'nonce', 'wrapped']);
    const e = bstr(sm.enc, 'slot.enc', 1120);
    bstr(sm.nonce, 'slot.nonce', 24);
    bstr(sm.wrapped, 'slot.wrapped', 48);
    if (prev && compare(prev, e) >= 0) fail('slots must be sorted by encapsulation bytes, no duplicates');
    prev = e;
  }
  return m;
}

export { recIdSet };
