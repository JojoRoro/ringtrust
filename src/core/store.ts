// Verifying record store shared by relay and client (council §§3, 9; review 02 & 03).
// Accepts only records whose signatures, device authorization and chains check out.
// Side effects that depend on authority (pruning, incidents) are derived from eligibility.

import { equal, hex } from './bytes.ts';
import { type CborMap, type CborValue, CborError } from './cbor.ts';
import { Kel, KelError, type DeviceState } from './kel.ts';
import {
  type Closure,
  type Envelope,
  type Packet,
  decodePacket,
  encodePacket,
  identityIdOf,
  payloadDigest,
  recordId,
  unsignedBytes,
  verifyEnvelope,
} from './protocol.ts';
import { SchemaError, checkVisibility, validatePayload, validateSealedPayload } from './schema.ts';

export interface StoredRecord {
  id: Uint8Array;
  idHex: string;
  env: Envelope;
  payload: CborValue | null;
  packet: Uint8Array;
  firstSeen: number;
  firstSeenAuth: boolean; // false only for migrated unauthenticated legacy v1 local timestamps
  unsignedHex: string;
  author: string;
  device: string;
  anchorSeq: number;
  pruned: boolean; // body absent (header-only sync, or pruned after an eligible tombstone)
  order: number;
}

export interface AliasEntry {
  primary: string;
  env: Envelope;
  packet: Uint8Array;
  firstSeen: number;
  pruned: boolean;
  order: number;
}

export interface EquivocationIncident {
  key: string; // author|device
  author: string;
  device: string;
  f: number;
  left: string;
  right: string;
  anchors: [string, string];
  observedAt: number; // first-seen of the earliest observation of this incident
  forensic: boolean; // first observed above an already finalized cutoff below the fork
}

interface EquivocationPair {
  author: string;
  device: string;
  seq: number;
  leftId: string;
  rightId: string;
  leftEnv: Envelope;
  rightEnv: Envelope;
  leftFirstSeen: number;
  rightFirstSeen: number;
  leftFirstSeenAuth: boolean;
  rightFirstSeenAuth: boolean;
  observedAt: number;
  cutoffAtObservation: { closureEventId: string; validUntilSeq: number } | null;
  closedBeforeObservation: boolean;
}

interface SlotEvidenceMember {
  id: string;
  env: Envelope;
  unsignedHex: string;
  firstSeen: number;
  firstSeenAuth: boolean;
}

export type AdmitResult =
  | {
      status: 'accepted';
      id: string;
      kind: 'kel' | 'record' | 'alias' | 'refill';
      note?: string;
      updated?: { id: string; packet: Uint8Array }[];
      refilled?: boolean;
    }
  | { status: 'duplicate'; id: string; note?: string }
  | { status: 'pending'; id: string; missing: { records: string[]; identities: string[] } }
  | { status: 'rejected'; id?: string; reason: string };

export const PRUNABLE = new Set(['trust.edge', 'content.review', 'content.post', 'content.subject', 'content.endorse', 'content.corroborate', 'identity.profile']);

export interface AdmitOptions {
  allowLocal?: boolean; // accept this device's own private (local stream) records
  replay?: boolean; // re-admitting previously authenticated local records (e.g. after unlock)
  sync?: boolean; // sync path: header-only (pruned) prunable records may be staged
  skipPointCheck?: boolean; // caller pre-verified bundles off-loop
  firstSeenAuth?: boolean; // false only for migrated unauthenticated legacy v1 local timestamps
}

type Missing = { records: string[]; identities: string[] };

export class Store {
  kels = new Map<string, Kel>(); // identity hex -> KEL
  kelIndex = new Map<string, string>(); // KEL record id hex -> identity hex
  kelPackets = new Map<string, { packet: Uint8Array; firstSeen: number; order: number }>();
  records = new Map<string, StoredRecord>();
  aliases = new Map<string, AliasEntry>();
  slots = new Map<string, string[]>(); // author|device|stream|seq -> candidate ids
  private slotProofMembers = new Map<string, SlotEvidenceMember[]>(); // author|device|relay|seq -> verified proof members
  incidents = new Map<string, EquivocationIncident>(); // author|device -> active canonical-filtered incident
  private equivocationPairs = new Map<string, EquivocationPair[]>(); // author|device -> verified evidence pairs
  tombstones = new Map<string, string[]>(); // target primary id -> tombstone record ids
  firstSeenKel = new Map<string, number>(); // identity -> first seen of inception
  private counter = 0;

  resolve(id: string): string {
    return this.aliases.get(id)?.primary ?? id;
  }
  resolveKel(id: string): string {
    const ident = this.kelIndex.get(id);
    return ident ? (this.kels.get(ident)?.resolveAlias(id) ?? id) : id;
  }
  resolveAny(id: string): string {
    const r = this.aliases.get(id)?.primary;
    return r ?? this.resolveKel(id);
  }
  get(id: string): StoredRecord | undefined {
    return this.records.get(this.resolve(id));
  }
  aliasesOf(primaryId: string): [string, AliasEntry][] {
    const p = this.resolve(primaryId);
    const out: [string, AliasEntry][] = [];
    for (const entry of this.aliases.entries()) if (entry[1].primary === p) out.push(entry);
    return out;
  }

  admit(bytes: Uint8Array, firstSeen: number, opts: AdmitOptions = {}): AdmitResult {
    let p: Packet;
    try {
      p = decodePacket(bytes, { skipPointCheck: opts.skipPointCheck });
    } catch (e) {
      return { status: 'rejected', reason: errMsg(e) };
    }
    let r: AdmitResult;
    try {
      r = p.envelope.stream === 'kel' ? this.admitKel(p, bytes, firstSeen) : this.admitRecord(p, bytes, firstSeen, opts);
    } catch (e) {
      if (e instanceof KelError || e instanceof SchemaError || e instanceof CborError) r = { status: 'rejected', reason: e.message };
      else throw e;
    }
    this.chainCache.clear();
    if (r.status === 'accepted') this.recomputeIncidents();
    return r;
  }

  private admitKel(p: Packet, bytes: Uint8Array, firstSeen: number): AdmitResult {
    const env = p.envelope;
    const rid = recordId(env);
    const id = hex(rid);
    if (this.kelIndex.has(id)) return { status: 'duplicate', id };
    if (env.type === 'kel.inception') {
      const ident = hex(identityIdOf(env));
      const kel0 = Kel.fromInception(env, rid); // verifies the self-signature
      const existing = this.kels.get(ident);
      if (existing) {
        existing.aliases.set(id, existing.genesis);
        this.kelIndex.set(id, ident);
        this.kelPackets.set(id, { packet: bytes, firstSeen, order: this.counter++ });
        return { status: 'accepted', id, kind: 'alias', note: 'verified alias of genesis' };
      }
      this.kels.set(ident, kel0);
      this.kelIndex.set(id, ident);
      this.kelPackets.set(id, { packet: bytes, firstSeen, order: this.counter++ });
      this.firstSeenKel.set(ident, firstSeen);
      return { status: 'accepted', id, kind: 'kel', note: 'identity ' + ident };
    }
    const ident = hex(env.author!);
    const kel = this.kels.get(ident);
    if (!kel) return { status: 'pending', id, missing: { records: [], identities: [ident] } };
    if (!kel.has(hex(env.prev!))) return { status: 'pending', id, missing: { records: [hex(env.prev!)], identities: [] } };
    const res = kel.add(env, rid); // verifies signatures, including for aliases
    this.kelIndex.set(id, ident);
    this.kelPackets.set(id, { packet: bytes, firstSeen, order: this.counter++ });
    return res === 'alias' ? { status: 'accepted', id, kind: 'alias', note: 'verified alias KEL statement' } : { status: 'accepted', id, kind: 'kel' };
  }

  /** Authorization of a device envelope at its anchor (no side effects). */
  private authorize(env: Envelope): { ok: true; anchorSeq: number; dev: DeviceState } | { ok: false; pending?: Missing; reason?: string } {
    const author = hex(env.author!);
    const kel = this.kels.get(author);
    if (!kel) return { ok: false, pending: { records: [], identities: [author] } };
    const anchorHex = hex(env.kel!);
    if (!kel.has(anchorHex)) return { ok: false, pending: { records: [anchorHex], identities: [] } };
    if (!kel.isCanonical(anchorHex)) return { ok: false, reason: 'KEL anchor is not on the canonical (or unfrozen) KEL path' };
    const st = kel.stateAt(anchorHex)!;
    const dev = st.devices.get(hex(env.device!));
    if (!dev || !dev.active) return { ok: false, reason: 'device not active at anchored KEL state' };
    if (!dev.desc.caps.includes(env.type)) return { ok: false, reason: `device lacks capability ${env.type}` };
    if ((env.type === 'content.correction' || env.type === 'content.retraction') && !dev.desc.caps.includes('content.post'))
      return { ok: false, reason: 'corrections/retractions also need content.post capability' };
    if (!verifyEnvelope(env, dev.desc.sign)) return { ok: false, reason: 'signature invalid (Ed25519 AND ML-DSA-65 required)' };
    return { ok: true, anchorSeq: st.seq, dev };
  }

  /** Authenticated ancestry: the predecessor chain back to seq 1 must exist and still hold canonical KEL authority. */
  private ancestry(env: Envelope): { ok: true } | { ok: false; pending?: Missing; reason?: string } {
    if (env.seq === 1) return { ok: true };
    const prevHex = hex(env.prev!);
    const prev = this.get(prevHex);
    if (!prev) return { ok: false, pending: { records: [prevHex], identities: [] } };
    const author = hex(env.author!);
    const device = hex(env.device!);
    if (prev.author !== author || prev.device !== device || prev.env.stream !== env.stream) return { ok: false, reason: 'prev must be in the same device log' };
    if (prev.env.seq !== env.seq - 1) return { ok: false, reason: 'seq must increment by one' };
    if (env.ts < prev.env.ts) return { ok: false, reason: 'ts must be nondecreasing along the log' };
    const kel = this.kels.get(author);
    if (!kel) return { ok: false, pending: { records: [], identities: [author] } };
    let cur: StoredRecord | undefined = prev;
    while (cur) {
      if (!kel.isCanonical(hex(cur.env.kel!))) return { ok: false, reason: 'predecessor KEL anchor is no longer canonical' };
      if (cur.env.seq === 1) break;
      const pHex = hex(cur.env.prev!);
      const next = this.get(pHex);
      if (!next) return { ok: false, pending: { records: [pHex], identities: [] } };
      cur = next;
    }
    return { ok: true };
  }

  /** Verify a single closure head and its complete canonical prefix, returning the primary IDs on that prefix or null. */
  private closurePrefixValid(kel: Kel, author: string, device: string, c: Closure): Set<string> | null {
    if (c.head === null) return null;
    const h = this.get(hex(c.head));
    if (!h) return null;
    if (h.author !== author || h.device !== device || h.env.stream !== 'relay' || h.env.seq !== c.valid_until_seq) return null;
    const prefix = this.prefixSet(h.idHex);
    if (prefix.size !== c.valid_until_seq) return null;
    for (const pid of prefix) {
      const pr = this.records.get(pid);
      if (!pr || !kel.isCanonical(hex(pr.env.kel!))) return null;
    }
    return prefix;
  }

  /** Whether idHex is a verified member of a canonical root-signed closure prefix observed before grant expiry. */
  private isPinnedByTimelyClosure(kel: Kel, author: string, device: string, idHex: string, env: Envelope, expiresAt: number): boolean {
    if (env.stream !== 'relay') return false;
    const tipDev = kel.tipState.devices.get(device);
    if (!tipDev?.closures.length) return false;
    const resolvedId = this.resolve(idHex);
    const uh = hex(unsignedBytes(env));
    for (let idx = 0; idx < tipDev.closures.length; idx++) {
      const c = tipDev.closures[idx];
      const closedById = tipDev.closedBy[idx];
      if (!kel.isCanonical(closedById)) continue;
      const closedAt = this.kelPackets.get(closedById)?.firstSeen ?? Infinity;
      if (closedAt > expiresAt) continue;
      const prefix = this.closurePrefixValid(kel, author, device, c);
      if (prefix && prefix.has(resolvedId)) {
        const rec = this.records.get(resolvedId);
        if (rec && rec.unsignedHex === uh) return true;
      }
    }
    return false;
  }

  /** Pending timely closure heads that could still authenticate a historical relay record upon arrival. */
  private pendingTimelyClosureHeads(kel: Kel, author: string, device: string, env: Envelope, expiresAt: number): string[] {
    if (env.stream !== 'relay') return [];
    const tipDev = kel.tipState.devices.get(device);
    if (!tipDev?.closures.length) return [];
    const missing: string[] = [];
    for (let idx = 0; idx < tipDev.closures.length; idx++) {
      const c = tipDev.closures[idx];
      const closedById = tipDev.closedBy[idx];
      if (!kel.isCanonical(closedById)) continue;
      const closedAt = this.kelPackets.get(closedById)?.firstSeen ?? Infinity;
      if (closedAt > expiresAt || c.head === null || env.seq > c.valid_until_seq) continue;
      if (!this.closurePrefixValid(kel, author, device, c)) {
        const headHex = hex(c.head);
        if (!this.get(headHex)) missing.push(headHex);
      }
    }
    return missing;
  }

  /** Whether a historical relay record may be staged pending a timely canonical closure head. */
  private canStageForPendingTimelyClosure(kel: Kel, author: string, device: string, idHex: string, env: Envelope, expiresAt: number): boolean {
    if (env.stream !== 'relay') return false;
    const tipDev = kel.tipState.devices.get(device);
    if (!tipDev?.closures.length) return false;
    for (let idx = 0; idx < tipDev.closures.length; idx++) {
      const c = tipDev.closures[idx];
      const closedById = tipDev.closedBy[idx];
      if (!kel.isCanonical(closedById)) continue;
      const closedAt = this.kelPackets.get(closedById)?.firstSeen ?? Infinity;
      if (closedAt > expiresAt || c.head === null || env.seq > c.valid_until_seq) continue;
      if (this.closurePrefixValid(kel, author, device, c)) continue;
      if (env.seq === c.valid_until_seq) {
        if (idHex === hex(c.head)) return true;
      } else {
        return true;
      }
    }
    return false;
  }

  /** Re-evaluable time-authority check: either timely authenticated firstSeen, or verified membership in a timely canonical closure prefix. */
  private envelopeHasTimeAuthority(kel: Kel, author: string, device: string, idHex: string, env: Envelope, firstSeen: number, firstSeenAuth: boolean): boolean {
    const dev = kel.stateAt(hex(env.kel!))?.devices.get(device);
    if (!dev) return false;
    if (firstSeenAuth && firstSeen <= dev.desc.expires_at) return true;
    return this.isPinnedByTimelyClosure(kel, author, device, idHex, env, dev.desc.expires_at);
  }

  /** Complete historic-header rules shared by normal admission and equivocation proof verification. */
  private validateHistoricHeader(
    env: Envelope,
    idHex: string,
    firstSeen: number,
    firstSeenAuth: boolean,
    opts: { existingFirstSeen?: number; existingFirstSeenAuth?: boolean; allowPendingClosureStaging?: boolean; allowUnauthenticatedLocalReplay?: boolean } = {},
  ): { ok: true; anchorSeq: number; dev: DeviceState } | { ok: false; pending?: Missing; reason?: string } {
    try {
      checkVisibility(env.type, env.visibility, env.stream);
    } catch (e) {
      return { ok: false, reason: errMsg(e) };
    }
    if (env.type === 'record.tombstone') {
      if (env.refs.length !== 1) return { ok: false, reason: 'tombstone refs must be exactly [target]' };
    } else if (env.visibility === 'circle' && env.refs.length) {
      return { ok: false, reason: 'circle records carry no clear refs' };
    }
    const auth = this.authorize(env);
    if (!auth.ok) return auth;
    const obsTime = opts.existingFirstSeen ?? firstSeen;
    const obsAuth = opts.existingFirstSeenAuth ?? firstSeenAuth;
    const author = hex(env.author!);
    const device = hex(env.device!);
    const kel = this.kels.get(author)!;
    const timelyOwn = obsAuth && obsTime <= auth.dev.desc.expires_at;
    if (!timelyOwn) {
      const legacyLocalReplay = !!opts.allowUnauthenticatedLocalReplay && !obsAuth && env.stream === 'local';
      const pinnedVerified = this.isPinnedByTimelyClosure(kel, author, device, idHex, env, auth.dev.desc.expires_at);
      const pendingStaging = !!opts.allowPendingClosureStaging && this.canStageForPendingTimelyClosure(kel, author, device, idHex, env, auth.dev.desc.expires_at);
      if (!legacyLocalReplay && !pinnedVerified && !pendingStaging) {
        if (!opts.allowPendingClosureStaging && env.stream === 'relay') {
          const missingHeads = this.pendingTimelyClosureHeads(kel, author, device, env, auth.dev.desc.expires_at);
          if (missingHeads.length) return { ok: false, pending: { records: missingHeads, identities: [] } };
        }
        return { ok: false, reason: 'device grant expired (by verifier first-seen time)' };
      }
    }
    const anc = this.ancestry(env);
    if (!anc.ok) return anc;
    if (env.seq > 1 && auth.anchorSeq < this.get(hex(env.prev!))!.anchorSeq) {
      return { ok: false, reason: 'KEL anchor sequence cannot decrease along a log' };
    }
    return { ok: true, anchorSeq: auth.anchorSeq, dev: auth.dev };
  }

  private recordOrd(r: StoredRecord): [number, number, string, number] {
    const grantSeq = this.kels.get(r.author)?.stateAt(hex(r.env.kel!))?.devices.get(r.device)?.addedKelSeq ?? 0;
    return [r.anchorSeq, grantSeq, r.device, r.env.seq];
  }

  private cmpOrd(a: [number, number, string, number], b: [number, number, string, number]): number {
    for (let i = 0; i < 4; i++) {
      if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
  }

  private refillStatement(existing: StoredRecord, payload: CborValue): { id: string; packet: Uint8Array }[] {
    existing.payload = payload;
    existing.pruned = false;
    existing.packet = encodePacket({ envelope: existing.env, payload });
    const updated: { id: string; packet: Uint8Array }[] = [{ id: existing.idHex, packet: existing.packet }];
    for (const [aid, al] of this.aliasesOf(existing.idHex)) {
      al.packet = encodePacket({ envelope: al.env, payload });
      al.pruned = false;
      updated.push({ id: aid, packet: al.packet });
    }
    return updated;
  }

  private admitRecord(p: Packet, bytes: Uint8Array, firstSeen: number, opts: AdmitOptions): AdmitResult {
    const env = p.envelope;
    const firstSeenAuth = opts.firstSeenAuth ?? true;
    if (env.stream === 'local' && !opts.allowLocal) return { status: 'rejected', reason: 'private/local stream records never leave the device' };
    const rid = recordId(env);
    const id = hex(rid);
    checkVisibility(env.type, env.visibility, env.stream);

    // Body refill for a previously staged header-only statement (via primary or any verified alias ID).
    const existing = this.get(id);
    if (existing) {
      if (existing.payload === null && p.payload !== null && !this.eligibleTombstone(existing.idHex)) {
        if (!equal(payloadDigest(p.payload), env.body.digest as Uint8Array)) return { status: 'rejected', id, reason: 'payload digest mismatch' };
        if (env.visibility === 'circle') validateSealedPayload(p.payload);
        else validatePayload(env.type, p.payload, env.visibility);
        const updated = this.refillStatement(existing, p.payload);
        return { status: 'accepted', id, kind: 'refill', refilled: true, updated };
      }
      return { status: 'duplicate', id };
    }

    const author = hex(env.author!);
    const devHex = hex(env.device!);
    const hdr = this.validateHistoricHeader(env, id, firstSeen, firstSeenAuth, {
      allowPendingClosureStaging: true,
      allowUnauthenticatedLocalReplay: !!opts.replay,
    });
    if (!hdr.ok) return hdr.pending ? { status: 'pending', id, missing: hdr.pending } : { status: 'rejected', id, reason: hdr.reason! };
    const kel = this.kels.get(author)!;
    const tipDev = kel.tipState.devices.get(devHex);
    if (tipDev?.closure) {
      if (env.stream === 'relay' && env.seq > tipDev.closure.valid_until_seq) {
        // Accept missing historical headers needed to authenticate an earlier unverified closure in closures history.
        const maxPendingSeq =
          this.closureHeadsValid(author, devHex) === 'revocation anchor pending'
            ? Math.max(...tipDev.closures.map((c) => c.valid_until_seq))
            : -1;
        if (env.seq > maxPendingSeq) return { status: 'rejected', id, reason: 'record beyond device revocation cutoff' };
      }
      if (env.stream === 'local' && !opts.replay) return { status: 'rejected', id, reason: 'device closed: no new private entries' };
    }

    // Payload: complete bodies on the write path; header-only only for prunable types on sync.
    if (p.payload === null) {
      if (!opts.sync || !PRUNABLE.has(env.type)) return { status: 'rejected', id, reason: 'record body required' };
    } else {
      if (!equal(payloadDigest(p.payload), env.body.digest as Uint8Array)) return { status: 'rejected', id, reason: 'payload digest mismatch' };
      if (env.visibility === 'circle') validateSealedPayload(p.payload);
      else validatePayload(env.type, p.payload, env.visibility);
    }
    if (env.type === 'record.tombstone' && env.visibility === 'public' && p.payload !== null && !equal((p.payload as CborMap).target as Uint8Array, env.refs[0])) {
      return { status: 'rejected', id, reason: 'tombstone payload target must equal refs[0]' };
    }

    // Slot (scoped by author, device and stream)
    const slotKey = `${author}|${devHex}|${env.stream}|${env.seq}`;
    const uh = hex(unsignedBytes(env));
    const cands = this.slots.get(slotKey) ?? [];
    for (const c of cands) {
      const primary = this.records.get(c)!;
      if (primary.unsignedHex === uh) {
        const isPruned = !!this.eligibleTombstone(c);
        const storedPacket = isPruned && p.payload !== null ? encodePacket({ envelope: env, payload: null }) : bytes;
        const aliasPruned = isPruned || p.payload === null;
        this.aliases.set(id, { primary: c, env, packet: storedPacket, firstSeen, pruned: aliasPruned, order: this.counter++ });
        const updated: { id: string; packet: Uint8Array }[] = [];
        let refilled = false;
        if (!isPruned && primary.payload === null && p.payload !== null) {
          updated.push(...this.refillStatement(primary, p.payload));
          refilled = true;
        } else if (isPruned && p.payload !== null) {
          updated.push({ id, packet: storedPacket });
        }
        return {
          status: 'accepted',
          id,
          kind: 'alias',
          note: 'second signature over identical statement (alias, not equivocation)',
          updated: updated.length ? updated : undefined,
          refilled,
        };
      }
    }
    // Tombstone target checks (authorization + signed ordering; pruning is derived from eligibility)
    if (env.type === 'record.tombstone') {
      const target = this.get(hex(env.refs[0]));
      if (!target) return { status: 'pending', id, missing: { records: [hex(env.refs[0])], identities: [] } };
      if (target.author !== author || target.env.visibility !== env.visibility) return { status: 'rejected', id, reason: 'tombstone must match target author and visibility' };
      if (!PRUNABLE.has(target.env.type)) return { status: 'rejected', id, reason: 'target type is not prunable' };
      if (!hdr.dev.desc.caps.includes(target.env.type)) return { status: 'rejected', id, reason: 'tombstone requires target type capability' };
      if (this.cmpOrd([hdr.anchorSeq, hdr.dev.addedKelSeq, devHex, env.seq], this.recordOrd(target)) <= 0) {
        return { status: 'rejected', id, reason: 'tombstone must follow target in signed order' };
      }
    }
    // Transferable equivocation evidence: verify completely before any side effect
    let proof: ReturnType<Store['checkEquivocationProof']> | null = null;
    if (env.type === 'trust.equivocation') {
      proof = this.checkEquivocationProof(p.payload as CborMap, firstSeen);
      if (proof.status === 'pending') return { status: 'pending', id, missing: proof.missing };
      if (proof.status === 'bad') return { status: 'rejected', id, reason: proof.reason };
    }

    const rec: StoredRecord = {
      id: rid,
      idHex: id,
      env,
      payload: p.payload,
      packet: bytes,
      firstSeen,
      firstSeenAuth,
      unsignedHex: uh,
      author,
      device: devHex,
      anchorSeq: hdr.anchorSeq,
      pruned: p.payload === null,
      order: this.counter++,
    };
    this.records.set(id, rec);
    let note: string | undefined;
    if (env.stream === 'relay') {
      // Pair rec against EVERY distinct prior candidate and verified proof member at this slot (finding 1).
      for (const cid of cands) {
        const a = this.records.get(cid)!;
        this.recordEquivocationPair(author, devHex, env.seq, a.idHex, rec.idHex, a.env, rec.env, a.firstSeen, rec.firstSeen, a.firstSeenAuth, rec.firstSeenAuth, firstSeen);
        note = 'equivocation detected: conflicting records at same (device, seq)';
      }
      for (const pm of this.slotProofMembers.get(slotKey) ?? []) {
        if (pm.unsignedHex !== rec.unsignedHex) {
          this.recordEquivocationPair(author, devHex, env.seq, pm.id, rec.idHex, pm.env, rec.env, pm.firstSeen, rec.firstSeen, pm.firstSeenAuth, rec.firstSeenAuth, firstSeen);
          note = 'equivocation detected: conflicting records at same (device, seq)';
        }
      }
    }
    cands.push(id);
    this.slots.set(slotKey, cands);
    if (proof?.status === 'ok') {
      const pSlotKey = `${proof.author}|${proof.device}|relay|${proof.seq}`;
      const pMembers = this.slotProofMembers.get(pSlotKey) ?? [];
      const addMember = (m: SlotEvidenceMember) => {
        if (!pMembers.some((x) => x.id === m.id)) pMembers.push(m);
      };
      const leftMember: SlotEvidenceMember = {
        id: proof.left.id,
        env: proof.left.env,
        unsignedHex: hex(unsignedBytes(proof.left.env)),
        firstSeen: proof.left.firstSeen,
        firstSeenAuth: proof.left.firstSeenAuth,
      };
      const rightMember: SlotEvidenceMember = {
        id: proof.right.id,
        env: proof.right.env,
        unsignedHex: hex(unsignedBytes(proof.right.env)),
        firstSeen: proof.right.firstSeen,
        firstSeenAuth: proof.right.firstSeenAuth,
      };
      this.recordEquivocationPair(
        proof.author,
        proof.device,
        proof.seq,
        leftMember.id,
        rightMember.id,
        leftMember.env,
        rightMember.env,
        leftMember.firstSeen,
        rightMember.firstSeen,
        leftMember.firstSeenAuth,
        rightMember.firstSeenAuth,
        firstSeen,
      );
      for (const m of [leftMember, rightMember]) {
        for (const cid of this.slots.get(pSlotKey) ?? []) {
          const a = this.records.get(cid)!;
          if (a.unsignedHex !== m.unsignedHex) {
            this.recordEquivocationPair(proof.author, proof.device, proof.seq, a.idHex, m.id, a.env, m.env, a.firstSeen, m.firstSeen, a.firstSeenAuth, m.firstSeenAuth, firstSeen);
          }
        }
        for (const prev of pMembers) {
          if (prev.unsignedHex !== m.unsignedHex) {
            this.recordEquivocationPair(proof.author, proof.device, proof.seq, prev.id, m.id, prev.env, m.env, prev.firstSeen, m.firstSeen, prev.firstSeenAuth, m.firstSeenAuth, firstSeen);
          }
        }
        addMember(m);
      }
      this.slotProofMembers.set(pSlotKey, pMembers);
    }
    if (env.type === 'record.tombstone') {
      const t = this.resolve(hex(env.refs[0]));
      this.tombstones.set(t, [...(this.tombstones.get(t) ?? []), id]);
    }
    return { status: 'accepted', id, kind: 'record', note };
  }

  private recordEquivocationPair(
    author: string,
    device: string,
    seq: number,
    ida: string,
    idb: string,
    enva: Envelope,
    envb: Envelope,
    fsa: number,
    fsb: number,
    autha: boolean,
    authb: boolean,
    observedAt: number,
  ) {
    const key = `${author}|${device}`;
    const [leftId, rightId, leftEnv, rightEnv, leftFirstSeen, rightFirstSeen, leftFirstSeenAuth, rightFirstSeenAuth] =
      ida < idb ? [ida, idb, enva, envb, fsa, fsb, autha, authb] : [idb, ida, envb, enva, fsb, fsa, authb, autha];
    const list = this.equivocationPairs.get(key) ?? [];
    if (list.some((p) => p.leftId === leftId && p.rightId === rightId)) return; // idempotent; preserve earliest observedAt
    const tipDev = this.kels.get(author)?.tipState.devices.get(device);
    let cutoffAtObservation: { closureEventId: string; validUntilSeq: number } | null = null;
    if (tipDev?.closure && tipDev.closure.valid_until_seq < seq) {
      cutoffAtObservation = {
        closureEventId: tipDev.closedBy[tipDev.closedBy.length - 1],
        validUntilSeq: tipDev.closure.valid_until_seq,
      };
    }
    list.push({
      author,
      device,
      seq,
      leftId,
      rightId,
      leftEnv,
      rightEnv,
      leftFirstSeen,
      rightFirstSeen,
      leftFirstSeenAuth,
      rightFirstSeenAuth,
      observedAt,
      cutoffAtObservation,
      closedBeforeObservation: !!tipDev?.closure,
    });
    this.equivocationPairs.set(key, list);
  }

  /** Derive currently valid active equivocation incidents from canonical-verified evidence sets (findings 1 & 2). */
  private recomputeIncidents() {
    this.incidents.clear();
    for (const [key, pairs] of this.equivocationPairs) {
      const [author, device] = key.split('|');
      const kel = this.kels.get(author);
      if (!kel) continue;
      const tipDev = kel.tipState.devices.get(device);
      const closureBad = tipDev?.closure ? this.closureHeadsValid(author, device) !== null : false;
      const validNonForensic: EquivocationPair[] = [];
      for (const p of pairs) {
        if (!kel.isCanonical(hex(p.leftEnv.kel!)) || !kel.isCanonical(hex(p.rightEnv.kel!))) continue;
        if (!this.ancestry(p.leftEnv).ok || !this.ancestry(p.rightEnv).ok) continue;
        // Re-evaluate time authority for BOTH members against current canonical KEL and validated closure prefixes (finding 2).
        if (!this.envelopeHasTimeAuthority(kel, author, device, p.leftId, p.leftEnv, p.leftFirstSeen, p.leftFirstSeenAuth)) continue;
        if (!this.envelopeHasTimeAuthority(kel, author, device, p.rightId, p.rightEnv, p.rightFirstSeen, p.rightFirstSeenAuth)) continue;
        const forensic =
          !!p.cutoffAtObservation &&
          kel.isCanonical(p.cutoffAtObservation.closureEventId) &&
          p.cutoffAtObservation.validUntilSeq < p.seq &&
          !closureBad;
        if (forensic) continue;
        // Gate side effects on verified prefix eligibility when a closure is present and still pending/invalid.
        if (p.closedBeforeObservation && closureBad) continue;
        validNonForensic.push(p);
      }
      if (!validNonForensic.length) continue;
      let earliestSeq = validNonForensic[0].seq;
      let rep = validNonForensic[0];
      let firstOnset = validNonForensic[0].observedAt;
      for (const p of validNonForensic) {
        if (p.observedAt < firstOnset) firstOnset = p.observedAt;
        if (p.seq < earliestSeq || (p.seq === earliestSeq && (p.leftId < rep.leftId || (p.leftId === rep.leftId && p.rightId < rep.rightId)))) {
          earliestSeq = p.seq;
          rep = p;
        }
      }
      this.incidents.set(key, {
        key,
        author,
        device,
        f: earliestSeq,
        left: rep.leftId,
        right: rep.rightId,
        anchors: [hex(rep.leftEnv.kel!), hex(rep.rightEnv.kel!)],
        observedAt: firstOnset,
        forensic: false,
      });
    }
  }

  /** Verify a transferable equivocation proof {left, right} using the complete historic-header rules. */
  checkEquivocationProof(
    m: CborMap,
    observedAt = Date.now(),
  ):
    | {
        status: 'ok';
        author: string;
        device: string;
        seq: number;
        left: { id: string; env: Envelope; firstSeen: number; firstSeenAuth: boolean };
        right: { id: string; env: Envelope; firstSeen: number; firstSeenAuth: boolean };
      }
    | { status: 'pending'; missing: Missing }
    | { status: 'bad'; reason: string } {
    let L: Envelope, R: Envelope;
    try {
      L = parseEnvelopeStub(m.left);
      R = parseEnvelopeStub(m.right);
    } catch (e) {
      return { status: 'bad', reason: 'proof envelopes malformed: ' + errMsg(e) };
    }
    const lid = hex(recordId(L));
    const rid = hex(recordId(R));
    if (lid >= rid) return { status: 'bad', reason: 'proof must be ordered by record id' };
    if (L.stream !== 'relay' || R.stream !== 'relay') return { status: 'bad', reason: 'proof requires relay envelopes' };
    if (!equal(L.author!, R.author!) || !equal(L.device!, R.device!) || L.seq !== R.seq) return { status: 'bad', reason: 'proof must share author, device, stream, seq' };
    if (hex(unsignedBytes(L)) === hex(unsignedBytes(R))) return { status: 'bad', reason: 'identical statements are aliases, not equivocation' };
    const meta: { firstSeen: number; firstSeenAuth: boolean }[] = [];
    for (const [eid, e] of [
      [lid, L],
      [rid, R],
    ] as const) {
      const existing = this.get(eid);
      const fs = existing?.firstSeen ?? observedAt;
      const fsAuth = existing?.firstSeenAuth ?? true;
      const h = this.validateHistoricHeader(e, eid, observedAt, true, {
        existingFirstSeen: existing?.firstSeen,
        existingFirstSeenAuth: existing?.firstSeenAuth,
        allowPendingClosureStaging: false,
      });
      if (!h.ok) return h.pending ? { status: 'pending', missing: h.pending } : { status: 'bad', reason: 'proof member: ' + h.reason };
      meta.push({ firstSeen: fs, firstSeenAuth: fsAuth });
    }
    return {
      status: 'ok',
      author: hex(L.author!),
      device: hex(L.device!),
      seq: L.seq,
      left: { id: lid, env: L, firstSeen: meta[0].firstSeen, firstSeenAuth: meta[0].firstSeenAuth },
      right: { id: rid, env: R, firstSeen: meta[1].firstSeen, firstSeenAuth: meta[1].firstSeenAuth },
    };
  }

  /** Which public bundle would verify this envelope, if resolvable now (no point checks, no side effects; finding 8). */
  signerFor(env: Envelope): import('./protocol.ts').PublicBundle | null {
    try {
      if (env.type === 'kel.inception' || env.type === 'kel.rotation') return parseBundleStub(env.body.root, true);
      const kel = this.kels.get(hex(env.author!));
      if (!kel) return null;
      if (env.stream === 'kel') return kel.stateAt(hex(env.prev!))?.root ?? null;
      return kel.stateAt(hex(env.kel!))?.devices.get(hex(env.device!))?.desc.sign ?? null;
    } catch {
      return null;
    }
  }

  // ---------- eligibility ----------
  private chainCache = new Map<string, Set<string>>();

  /** Records on the anchored prefix ending at a head. */
  prefixSet(head: string): Set<string> {
    const h = this.resolve(head);
    let s = this.chainCache.get(h);
    if (s) return s;
    s = new Set();
    let cur = this.records.get(h);
    while (cur) {
      s.add(cur.idHex);
      if (!cur.env.prev) break;
      cur = this.get(hex(cur.env.prev));
    }
    this.chainCache.set(h, s);
    return s;
  }

  /** Authenticate every closure head of a device: canonical KEL anchors, exact author/device/relay/seq, and tightening on-prefix. */
  closureHeadsValid(author: string, device: string): string | null {
    const kel = this.kels.get(author);
    const d = kel?.tipState.devices.get(device);
    if (!kel || !d?.closures.length) return null;
    let prevHead: string | null = null;
    for (const c of d.closures) {
      if (c.head === null) {
        prevHead = null;
        continue;
      }
      const h = this.get(hex(c.head));
      if (!h) return 'revocation anchor pending';
      if (h.author !== author || h.device !== device || h.env.stream !== 'relay' || h.env.seq !== c.valid_until_seq) return 'invalid revocation head';
      const prefix = this.prefixSet(h.idHex);
      if (prefix.size !== c.valid_until_seq) return 'revocation anchor pending';
      for (const pid of prefix) {
        const pr = this.records.get(pid);
        if (!pr || !kel.isCanonical(hex(pr.env.kel!))) return 'revocation head has non-canonical KEL anchor';
      }
      if (prevHead && !this.prefixSet(prevHead).has(h.idHex)) return 'tightened cutoff is not on the earlier prefix';
      prevHead = h.idHex;
    }
    return null;
  }

  eligibleTombstone(target: string): string | null {
    const tRec = this.get(target);
    if (!tRec) return null;
    const tOrd = this.recordOrd(tRec);
    for (const t of this.tombstones.get(tRec.idHex) ?? []) {
      const r = this.records.get(t);
      if (r && this.ineligibility(r, true) === null && this.cmpOrd(this.recordOrd(r), tOrd) > 0) return t;
    }
    return null;
  }
  tombstonesOf(target: string): StoredRecord[] {
    return (this.tombstones.get(this.resolve(target)) ?? []).map((t) => this.records.get(t)!).filter(Boolean);
  }

  /** Shared qualifying-closure check used by both Store and View to clear equivocation lockout (finding 2). */
  isEquivocationCleared(author: string, device: string, incident: EquivocationIncident): boolean {
    const kel = this.kels.get(author);
    const c = kel?.tipState.devices.get(device)?.closure;
    return !!c && c.valid_until_seq < incident.f && this.closureHeadsValid(author, device) === null;
  }

  /** Why a stored record may not count for trust (null = eligible). */
  ineligibility(r: StoredRecord, skipTombstone = false): string | null {
    const kel = this.kels.get(r.author);
    if (!kel) return 'unknown author';
    if (!kel.isCanonical(hex(r.env.kel!))) return 'anchor no longer canonical';
    if (!r.firstSeenAuth) return 'unauthenticated legacy observation timestamp';
    if (!this.envelopeHasTimeAuthority(kel, r.author, r.device, r.idHex, r.env, r.firstSeen, r.firstSeenAuth)) {
      return 'device grant expired (no authenticated pre-expiry time authority)';
    }
    const tipDev = kel.tipState.devices.get(r.device);
    const incident = this.incidents.get(`${r.author}|${r.device}`);
    if (tipDev?.closure) {
      const c = tipDev.closure;
      if (r.env.stream === 'relay') {
        if (r.env.seq > c.valid_until_seq) return 'beyond revocation cutoff';
        if (c.head === null) return 'device closed at 0';
        const bad = this.closureHeadsValid(r.author, r.device);
        if (bad) return bad;
        if (!this.prefixSet(hex(c.head)).has(r.idHex)) return 'not on anchored prefix';
      } else {
        // local stream: keep only entries with authenticated observation before the first closure was observed
        const closedAt = this.kelPackets.get(tipDev.closedBy[0])?.firstSeen ?? -1;
        if (r.firstSeen > closedAt) return 'private entry after device closure';
      }
    }
    // Apply the same qualifying-closure test to both relay and local streams when clearing equivocation lockout (finding 2).
    if (incident && !this.isEquivocationCleared(r.author, r.device, incident)) return 'equivocation lockout';
    if (!skipTombstone && PRUNABLE.has(r.env.type) && this.eligibleTombstone(r.idHex)) return 'tombstoned';
    if (r.payload === null) return 'body unavailable';
    return null;
  }

  /** Retained private local history for viewer inspection, separate from positive trust contribution (findings 2 & 4). */
  retainedPrivateRecords(author: string, device?: string): StoredRecord[] {
    const kel = this.kels.get(author);
    if (!kel) return [];
    const out: StoredRecord[] = [];
    for (const r of this.records.values()) {
      if (r.author !== author || r.env.stream !== 'local') continue;
      if (device && r.device !== device) continue;
      if (!kel.isCanonical(hex(r.env.kel!))) continue;
      out.push(r);
    }
    return out.sort((a, b) => a.env.seq - b.env.seq || a.order - b.order);
  }

  isEligible(r: StoredRecord): boolean {
    return this.ineligibility(r) === null;
  }

  /** Relay-side pruning for a statement (primary + all verified aliases), including legacy volumes with already-pruned primaries (finding 6). */
  pruneStatement(target: string): { id: string; packet: Uint8Array }[] {
    const t = this.get(target);
    if (!t || !this.eligibleTombstone(t.idHex)) return [];
    const out: { id: string; packet: Uint8Array }[] = [];
    if (t.payload !== null || !t.pruned) {
      t.payload = null;
      t.pruned = true;
      t.packet = encodePacket({ envelope: t.env, payload: null });
      out.push({ id: t.idHex, packet: t.packet });
    }
    for (const [aid, al] of this.aliasesOf(t.idHex)) {
      if (!al.pruned) {
        al.packet = encodePacket({ envelope: al.env, payload: null });
        al.pruned = true;
        out.push({ id: aid, packet: al.packet });
      }
    }
    return out;
  }

  /** Legacy helper returning the pruned primary packet (or null). */
  prune(target: string): Uint8Array | null {
    const res = this.pruneStatement(target);
    return res.length ? res[0].packet : null;
  }

  /** Recompute pruning across all tombstoned targets whenever canonical eligibility changes. */
  recomputePruning(): { id: string; packet: Uint8Array }[] {
    const out: { id: string; packet: Uint8Array }[] = [];
    for (const targetId of this.tombstones.keys()) out.push(...this.pruneStatement(targetId));
    return out;
  }

  /** Select the unique verified head strictly by (author, device, stream); detect forks/ambiguity. */
  headInfo(author: string, device: string, stream: string): { head: StoredRecord | null; ambiguous: boolean; reason?: string } {
    const recs: StoredRecord[] = [];
    for (const r of this.records.values()) {
      if (r.author === author && r.device === device && r.env.stream === stream) recs.push(r);
    }
    for (const r of recs) {
      const cands = this.slots.get(`${author}|${device}|${stream}|${r.env.seq}`);
      if (cands && cands.length > 1) return { head: null, ambiguous: true, reason: `fork detected at seq ${r.env.seq}` };
    }
    if (!recs.length) return { head: null, ambiguous: false };
    const referenced = new Set<string>();
    for (const r of recs) if (r.env.prev) referenced.add(this.resolve(hex(r.env.prev)));
    const tips = recs.filter((r) => !referenced.has(r.idHex));
    if (tips.length !== 1) return { head: null, ambiguous: true, reason: 'multiple log tips detected' };
    return { head: tips[0], ambiguous: false };
  }

  head(author: string, device: string, stream: string): StoredRecord | null {
    const info = this.headInfo(author, device, stream);
    if (info.ambiguous) throw new Error(info.reason ?? 'ambiguous log head');
    return info.head;
  }
}

import { parseBundle as parseBundleStub, parseEnvelope as parseEnvelopeStub } from './protocol.ts';

export function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
