// Testable client core logic: bounded sync, refill/change polling, atomic head CAS + outbox,
// v1->v2 local private store migration & dependency-order replay, offline KEL export/import,
// and legacy clock reconciliation (review 02 & 03).

import { equal, fromHex, hex } from '../core/bytes.ts';
import { decode, encode, isMap, type CborMap, type CborValue } from '../core/cbor.ts';
import { decodePacket, identityIdOf, peekPacketType, recordId, type Envelope } from '../core/protocol.ts';
import { exactKeys, isScope } from '../core/schema.ts';
import { Store } from '../core/store.ts';
import type { ClientStorage, HeadRecord, OutboxEntry } from './idb.ts';

export const SYNC_PAGE_MAX = 4 * 1024 * 1024;
export const MAX_PACKET_BYTES = 262144;
export const MAX_KEL_CONTEXT_BYTES = 2 * 1024 * 1024;
export const MAX_SYNC_PAGES = 100;
export const MAX_PENDING_RECORDS = 512;
export const CLOCK_SKEW_GRACE_MS = 60_000;

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** Read an HTTP response incrementally, enforcing a hard decoded byte bound BEFORE buffering/decoding (ruling a). */
export async function readBoundedResponse(res: Response, maxBytes: number): Promise<Uint8Array> {
  const clHeader = res.headers.get('content-length');
  if (clHeader !== null) {
    const cl = Number(clHeader);
    if (!Number.isFinite(cl) || cl < 0 || cl > maxBytes) {
      throw new Error(`response content-length (${clHeader}) exceeds limit ${maxBytes}`);
    }
  }
  if (!res.body) {
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) throw new Error(`response exceeded byte limit ${maxBytes}`);
    return buf;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error(`response stream exceeded byte limit ${maxBytes}`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export interface ParsedSyncPage {
  next: number;
  more: boolean;
  items: [number, Uint8Array][];
}

/** Validate the complete sync/refill page schema and strict cursor contract before applying any item (ruling a). */
export function parseSyncPage(raw: Uint8Array, afterCursor: number): ParsedSyncPage {
  const v = decode(raw, SYNC_PAGE_MAX);
  if (!isMap(v)) throw new Error('sync page is not a CBOR map');
  exactKeys(v, ['items', 'more', 'next']);
  if (typeof v.more !== 'boolean') throw new Error('malformed sync page: more');
  if (typeof v.next !== 'number' || !Number.isSafeInteger(v.next) || v.next < afterCursor) {
    throw new Error('malformed sync page: next cursor');
  }
  if (!Array.isArray(v.items) || v.items.length > 64) throw new Error('malformed sync page: items');

  let prevSeq = afterCursor;
  const items: [number, Uint8Array][] = [];
  for (const it of v.items) {
    if (!Array.isArray(it) || it.length !== 2) throw new Error('malformed sync item');
    const seq = it[0];
    const pkt = it[1];
    if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq <= prevSeq) {
      throw new Error('non-monotonic wire sequence in sync page');
    }
    if (!(pkt instanceof Uint8Array) || pkt.length === 0 || pkt.length > MAX_PACKET_BYTES) {
      throw new Error('sync item packet missing or exceeds 256 KiB bound');
    }
    prevSeq = seq;
    items.push([seq, pkt]);
  }
  if (items.length > 0) {
    if (v.next !== items[items.length - 1][0]) throw new Error('sync cursor contract violated: next !== lastItem.seq');
  } else {
    if (v.next !== afterCursor || v.more) throw new Error('empty sync page has invalid cursor or more=true');
  }
  return { next: v.next, more: v.more, items };
}

export interface SyncState {
  store: Store;
  storage: ClientStorage;
  cursor: number;
  refillCursor: number;
  pending: Map<number, Uint8Array>; // wire seq -> packet bytes (deduplicated & bounded)
  rejected?: Map<number, { packet: Uint8Array; reason: string }>; // unresolved rejected rows on primary stream
  refillPending?: Map<number, Uint8Array>;
  refillRejected?: Map<number, { packet: Uint8Array; reason: string }>;
  durableIds?: Set<string>; // record IDs confirmed durably persisted in storage
  refillScanOffset?: number; // rotating offset for exact-ID unavailable-body retries (finding 6)
  now: () => number;
  fetcher?: FetchLike;
}

export interface SyncOutcome {
  caughtUp: boolean;
  refilledIds: string[];
  unresolvedCount?: number;
  error?: string;
}

async function admitSyncItem(
  state: SyncState,
  bytes: Uint8Array,
  persistMode: 'add' | 'upsert',
): Promise<{ status: 'ok'; id: string; refilled: boolean } | { status: 'pending' } | { status: 'rejected'; reason: string }> {
  const t = state.now();
  const res = state.store.admit(bytes, t, { sync: true });
  if (res.status === 'pending') return { status: 'pending' };
  if (res.status === 'rejected') return { status: 'rejected', reason: res.reason };
  if (res.status === 'accepted') {
    const id = res.id;
    if (res.updated?.length) {
      for (const u of res.updated) {
        await state.storage.upsertPacket(u.id, u.packet, t);
        state.durableIds?.add(u.id);
      }
    } else if (persistMode === 'upsert' || res.kind === 'refill' || res.refilled) {
      await state.storage.upsertPacket(id, bytes, t);
      state.durableIds?.add(id);
    } else {
      await state.storage.upsertPacket(id, bytes, t);
      state.durableIds?.add(id);
    }
    return { status: 'ok', id, refilled: res.kind === 'refill' || !!res.refilled };
  }
  // Duplicate in in-memory Store: still guarantee durable persistence if not yet confirmed durable (finding 3a).
  if (!state.durableIds || !state.durableIds.has(res.id)) {
    await state.storage.upsertPacket(res.id, bytes, t);
    state.durableIds?.add(res.id);
  }
  return { status: 'ok', id: res.id, refilled: false };
}

function advanceDurableCursor(
  startCursor: number,
  fetchCursor: number,
  pending: Map<number, Uint8Array>,
  rejected: Map<number, { packet: Uint8Array; reason: string }>,
): number {
  let minUnresolved = Infinity;
  for (const s of pending.keys()) if (s < minUnresolved) minUnresolved = s;
  for (const s of rejected.keys()) if (s < minUnresolved) minUnresolved = s;
  if (minUnresolved === Infinity) return fetchCursor;
  return Math.max(startCursor, minUnresolved - 1);
}

/** Sync main stream, refill feed, and exact-ID fetches for newly un-tombstoned unavailable bodies (ruling a, NF5, findings 3 & 6). */
export async function syncWithRelay(state: SyncState): Promise<SyncOutcome> {
  const fetchFn = state.fetcher ?? ((u, i) => fetch(u, i));
  const refilledIds: string[] = [];
  const rejected = (state.rejected ??= new Map());
  const refillPending = (state.refillPending ??= new Map());
  const refillRejected = (state.refillRejected ??= new Map());
  state.durableIds ??= new Set();
  try {
    // 1. Primary record stream with separated fetchCursor vs durably verified state.cursor
    let fetchCursor = state.cursor;
    let more = false;
    let pages = 0;
    for (; pages < MAX_SYNC_PAGES; pages++) {
      const r = await fetchFn(`/api/sync?after=${fetchCursor}`, { credentials: 'omit' });
      if (!r.ok) throw new Error(`sync HTTP ${r.status}`);
      const raw = await readBoundedResponse(r, SYNC_PAGE_MAX);
      const page = parseSyncPage(raw, fetchCursor);

      // Drain previously pending records in ascending wire-seq order first
      await drainPending(state, refilledIds, rejected);

      for (const [seq, pkt] of page.items) {
        const outcome = await admitSyncItem(state, pkt, 'add');
        if (outcome.status === 'pending') {
          if (!state.pending.has(seq)) {
            if (state.pending.size >= MAX_PENDING_RECORDS) throw new Error('sync pending dependency buffer full');
            state.pending.set(seq, pkt);
          }
          rejected.delete(seq);
        } else if (outcome.status === 'rejected') {
          state.pending.delete(seq);
          if (!rejected.has(seq) && rejected.size >= MAX_PENDING_RECORDS) throw new Error('sync rejected buffer full');
          rejected.set(seq, { packet: pkt, reason: outcome.reason });
        } else {
          state.pending.delete(seq);
          rejected.delete(seq);
          if (outcome.refilled) refilledIds.push(state.store.resolve(outcome.id));
        }
        await drainPending(state, refilledIds, rejected);
      }

      fetchCursor = page.next;
      more = page.more;
      state.cursor = advanceDurableCursor(state.cursor, fetchCursor, state.pending, rejected);
      await state.storage.kvSet('cursor', state.cursor);
      if (!more) break;
    }

    if (more) {
      return {
        caughtUp: false,
        refilledIds,
        unresolvedCount: state.pending.size + rejected.size,
        error: `sync page limit (${MAX_SYNC_PAGES}) reached with more records remaining`,
      };
    }

    // 2. Refill feed (bounded CBOR paging, same durable cursor contract — never skips pending/rejected rows)
    let refillFetch = state.refillCursor;
    let refillMore = false;
    for (let rp = 0; rp < MAX_SYNC_PAGES; rp++) {
      const r = await fetchFn(`/api/refills?after=${refillFetch}`, { credentials: 'omit' });
      if (!r.ok) {
        if (r.status === 404) break; // backwards-compat with older relay if any
        throw new Error(`refill sync HTTP ${r.status}`);
      }
      const raw = await readBoundedResponse(r, SYNC_PAGE_MAX);
      const page = parseSyncPage(raw, refillFetch);
      for (const [seq, pkt] of page.items) {
        const outcome = await admitSyncItem(state, pkt, 'upsert');
        if (outcome.status === 'pending') {
          if (!refillPending.has(seq)) {
            if (refillPending.size >= MAX_PENDING_RECORDS) throw new Error('refill pending buffer full');
            refillPending.set(seq, pkt);
          }
          refillRejected.delete(seq);
        } else if (outcome.status === 'rejected') {
          refillPending.delete(seq);
          if (!refillRejected.has(seq) && refillRejected.size >= MAX_PENDING_RECORDS) throw new Error('refill rejected buffer full');
          refillRejected.set(seq, { packet: pkt, reason: outcome.reason });
        } else {
          refillPending.delete(seq);
          refillRejected.delete(seq);
          if (outcome.refilled) refilledIds.push(state.store.resolve(outcome.id));
        }
      }
      refillFetch = page.next;
      refillMore = page.more;
      state.refillCursor = advanceDurableCursor(state.refillCursor, refillFetch, refillPending, refillRejected);
      await state.storage.kvSet('refillCursor', state.refillCursor);
      if (!refillMore) break;
    }
    if (refillMore) {
      return {
        caughtUp: false,
        refilledIds,
        unresolvedCount: state.pending.size + rejected.size + refillPending.size + refillRejected.size,
        error: 'refill feed page limit reached with more items remaining',
      };
    }

    // 3. Eligibility transition check: round-robin exact-ID fetch so 64 unfillable entries never starve later retries (finding 6).
    const unavailable = [...state.store.records.values()]
      .filter((rec) => rec.payload === null && !state.store.eligibleTombstone(rec.idHex))
      .sort((a, b) => (a.idHex < b.idHex ? -1 : 1));
    if (unavailable.length > 0) {
      const start = (state.refillScanOffset ?? 0) % unavailable.length;
      const batchLen = Math.min(64, unavailable.length);
      for (let i = 0; i < batchLen; i++) {
        const rec = unavailable[(start + i) % unavailable.length];
        const r = await fetchFn(`/api/record?id=${rec.idHex}`, { credentials: 'omit' });
        if (r.status === 404) continue;
        if (!r.ok) throw new Error(`record fetch HTTP ${r.status}`);
        const pkt = await readBoundedResponse(r, MAX_PACKET_BYTES);
        const env = decodePacket(pkt).envelope;
        if (state.store.resolve(hex(recordId(env))) !== rec.idHex) throw new Error('fetched record ID mismatch');
        const adm = state.store.admit(pkt, state.now(), { sync: true });
        if (adm.status === 'accepted' && (adm.kind === 'refill' || adm.refilled)) {
          refilledIds.push(rec.idHex);
          const tsNow = state.now();
          for (const u of adm.updated ?? [{ id: rec.idHex, packet: pkt }]) {
            await state.storage.upsertPacket(u.id, u.packet, tsNow);
            state.durableIds.add(u.id);
          }
        }
      }
      state.refillScanOffset = (start + batchLen) % unavailable.length;
    } else {
      state.refillScanOffset = 0;
    }

    const unresolvedCount = state.pending.size + rejected.size + refillPending.size + refillRejected.size;
    return { caughtUp: unresolvedCount === 0 && !more && !refillMore, refilledIds, unresolvedCount };
  } catch (e) {
    return {
      caughtUp: false,
      refilledIds,
      unresolvedCount: state.pending.size + rejected.size + refillPending.size + refillRejected.size,
      error: e instanceof Error ? e.message : String(e),
    };
  }
}

async function drainPending(
  state: SyncState,
  refilledIds: string[],
  rejected: Map<number, { packet: Uint8Array; reason: string }>,
) {
  for (;;) {
    let progressed = false;
    const seqs = [...state.pending.keys()].sort((a, b) => a - b);
    for (const seq of seqs) {
      const pkt = state.pending.get(seq)!;
      const outcome = await admitSyncItem(state, pkt, 'add');
      if (outcome.status === 'ok') {
        state.pending.delete(seq);
        rejected.delete(seq);
        progressed = true;
        if (outcome.refilled) refilledIds.push(state.store.resolve(outcome.id));
      } else if (outcome.status === 'rejected') {
        state.pending.delete(seq);
        if (!rejected.has(seq) && rejected.size >= MAX_PENDING_RECORDS) throw new Error('sync rejected buffer full');
        rejected.set(seq, { packet: pkt, reason: outcome.reason });
        progressed = true;
      }
    }
    if (!progressed) break;
  }
}

/** Fixed-point boot replay of durable packets coupled with cursor ownership (finding 3d). */
export async function replayDurablePackets(
  storage: ClientStorage,
  store: Store,
): Promise<{ replayed: number; unresolved: number; cursorReset: boolean; durableIds: Set<string> }> {
  const rows = await storage.allPackets();
  const durableIds = new Set<string>();
  let remaining = rows.map((r) => ({ bytes: r.bytes, firstSeen: r.firstSeen }));
  const deferredFull: { bytes: Uint8Array; firstSeen: number }[] = [];
  let replayed = 0;
  let rejectedCount = 0;

  for (;;) {
    let progressed = false;
    const nextRemaining: { bytes: Uint8Array; firstSeen: number }[] = [];
    for (const row of remaining) {
      const res = store.admit(row.bytes, row.firstSeen, { sync: true });
      if (res.status === 'accepted') {
        replayed++;
        durableIds.add(res.id);
        if (res.updated) for (const u of res.updated) durableIds.add(u.id);
        progressed = true;
      } else if (res.status === 'duplicate') {
        durableIds.add(res.id);
        try {
          if (decodePacket(row.bytes).payload !== null) deferredFull.push(row);
        } catch {
          /* ignore */
        }
        progressed = true;
      } else if (res.status === 'pending') {
        nextRemaining.push(row);
      } else {
        rejectedCount++;
      }
    }
    remaining = nextRemaining;
    if (!progressed || !remaining.length) break;
  }
  for (const row of deferredFull) {
    const res = store.admit(row.bytes, row.firstSeen, { sync: true });
    if (res.status === 'accepted') {
      durableIds.add(res.id);
      if (res.updated) for (const u of res.updated) durableIds.add(u.id);
    }
  }
  store.recomputePruning();

  const unresolved = remaining.length + rejectedCount;
  const cursor = (await storage.kvGet<number>('cursor')) ?? 0;
  const refillCursor = (await storage.kvGet<number>('refillCursor')) ?? 0;
  let cursorReset = false;
  if (unresolved > 0 || (rows.length === 0 && (cursor > 0 || refillCursor > 0))) {
    await storage.kvSet('cursor', 0);
    await storage.kvSet('refillCursor', 0);
    cursorReset = true;
  }
  return { replayed, unresolved, cursorReset, durableIds };
}

/** Backfill authenticated durable heads after pre-v3 upgrade and normalize legacy outbox rows (finding 3b). */
export async function reconcileDurableState(
  storage: ClientStorage,
  store: Store,
  author: string,
  device: string,
  now: () => number = () => Date.now(),
): Promise<void> {
  const rawOutbox = await storage.outboxAll();
  const outboxKeys = new Set<string>();
  for (const e of rawOutbox) {
    let entry = e;
    if (!entry.author || !entry.stream || typeof entry.seq !== 'number') {
      entry = buildOutboxEntry(entry.packet, entry.createdAt ?? now(), entry.expectedPrevTs);
      await storage.outboxUpdate(entry);
    }
    outboxKeys.add(`${entry.author}|${entry.device}|${entry.stream}`);
  }

  const kel = store.kels.get(author);
  const kelKey = `${author}||kel`;
  if (kel && kel.fork.kind !== 'frozen' && !outboxKeys.has(kelKey)) {
    const h = await storage.headGet(kelKey);
    if (!h || h.seq < kel.tip.env.seq) {
      await storage.headPut({ key: kelKey, id: kel.tip.id, seq: kel.tip.env.seq, ts: kel.tip.env.ts });
    }
  }

  for (const stream of ['relay', 'local'] as const) {
    const key = `${author}|${device}|${stream}`;
    if (outboxKeys.has(key)) continue;
    const info = store.headInfo(author, device, stream);
    if (!info.ambiguous && info.head) {
      const h = await storage.headGet(key);
      if (!h || h.seq < info.head.env.seq) {
        await storage.headPut({ key, id: info.head.idHex, seq: info.head.env.seq, ts: info.head.env.ts });
      }
    }
  }
}

// ---------------- NF1: Private-log migration & topological replay ----------------
export interface LocalReplayResult {
  count: number;
  migratedV1: number;
  migratedV15: number;
  unauthenticatedLegacyCount: number;
}

function collectAllKelPackets(store: Store, identityHex: string): { id: string; packet: Uint8Array; firstSeen: number; order: number }[] {
  const out: { id: string; packet: Uint8Array; firstSeen: number; order: number }[] = [];
  for (const [kid, ident] of store.kelIndex) {
    if (ident !== identityHex) continue;
    const kp = store.kelPackets.get(kid);
    if (kp) out.push({ id: kid, packet: kp.packet, firstSeen: kp.firstSeen, order: kp.order });
  }
  out.sort((a, b) => a.order - b.order);
  return out;
}

export async function migrateAndReplayLocals(
  storage: ClientStorage,
  store: Store,
  openLocalRpc: (pk: string, sealed: Uint8Array) => Promise<Uint8Array>,
  sealLocalRpc: (pk: string, value: Uint8Array) => Promise<Uint8Array>,
  now: () => number,
): Promise<LocalReplayResult> {
  const rows = await storage.allLocal();
  const decoded: {
    pk: string;
    packet: Uint8Array;
    env: Envelope;
    firstSeen: number;
    firstSeenAuth: boolean;
    migrateKind: 'none' | 'v1' | 'v15';
    legacyOuterFirstSeen?: number | null;
  }[] = [];
  let migratedV1 = 0;
  let migratedV15 = 0;
  let unauthenticatedLegacyCount = 0;

  // Phase 1: Decode and validate ALL rows in memory without mutating storage (finding 4).
  for (const row of rows) {
    const plain = await openLocalRpc(row.pk, row.sealed);
    const val = decode(plain);
    if (!isMap(val)) throw new Error(`corrupted local record ${row.pk}`);

    let packet: Uint8Array;
    let firstSeen: number;
    let firstSeenAuth: boolean;
    let migrateKind: 'none' | 'v1' | 'v15' = 'none';
    let legacyOuterFirstSeen: number | null | undefined;

    if (row.v === 2) {
      const allowedKeys = 'legacyOuterFirstSeen' in val ? ['v', 'packet', 'firstSeen', 'firstSeenAuth', 'legacyOuterFirstSeen'] : ['v', 'packet', 'firstSeen', 'firstSeenAuth'];
      exactKeys(val, allowedKeys);
      if (val.v !== 2 || !(val.packet instanceof Uint8Array) || typeof val.firstSeen !== 'number' || !Number.isSafeInteger(val.firstSeen) || val.firstSeen < 0 || typeof val.firstSeenAuth !== 'boolean') {
        throw new Error(`malformed v2 local record ${row.pk}`);
      }
      packet = val.packet;
      firstSeen = val.firstSeen;
      firstSeenAuth = val.firstSeenAuth;
      if (!firstSeenAuth) unauthenticatedLegacyCount++;
    } else if ('envelope' in val && 'payload' in val) {
      // Legacy v1 bare-packet ciphertext: archive original outer provenance and mark firstSeenAuth=false.
      packet = plain;
      const validOuter = typeof row.firstSeen === 'number' && Number.isSafeInteger(row.firstSeen) && row.firstSeen >= 0;
      legacyOuterFirstSeen = validOuter ? row.firstSeen! : null;
      firstSeen = validOuter ? Math.min(row.firstSeen!, now()) : now();
      firstSeenAuth = false;
      migrateKind = 'v1';
      migratedV1++;
      unauthenticatedLegacyCount++;
    } else if ('packet' in val && 'firstSeen' in val) {
      // Unversioned intermediate { packet, firstSeen } wrapper -> upgrade to v2
      exactKeys(val, ['packet', 'firstSeen']);
      if (!(val.packet instanceof Uint8Array) || typeof val.firstSeen !== 'number' || !Number.isSafeInteger(val.firstSeen) || val.firstSeen < 0) {
        throw new Error(`malformed intermediate local record ${row.pk}`);
      }
      packet = val.packet;
      firstSeen = val.firstSeen;
      firstSeenAuth = true;
      migrateKind = 'v15';
      migratedV15++;
    } else {
      throw new Error(`unknown local record format for ${row.pk}`);
    }

    const pkt = decodePacket(packet);
    if (hex(recordId(pkt.envelope)) !== row.pk) throw new Error(`local record hash mismatch for ${row.pk}`);
    if (pkt.envelope.stream !== 'local') throw new Error(`non-local stream in local store: ${row.pk}`);
    decoded.push({ pk: row.pk, packet, env: pkt.envelope, firstSeen, firstSeenAuth, migrateKind, legacyOuterFirstSeen });
  }

  // Replay strictly in dependency / sequence order (author, device, stream, seq), NOT primary-key hash order.
  decoded.sort((a, b) => {
    const ka = `${hex(a.env.author!)}|${hex(a.env.device!)}|${a.env.stream}`;
    const kb = `${hex(b.env.author!)}|${hex(b.env.device!)}|${b.env.stream}`;
    if (ka !== kb) return ka < kb ? -1 : 1;
    if (a.env.seq !== b.env.seq) return a.env.seq - b.env.seq;
    return a.pk < b.pk ? -1 : 1;
  });

  // Phase 2: Validate complete replay on an isolated Store clone (including ALL KEL aliases) BEFORE persisting any migrated rows or heads!
  const authors = new Set(decoded.map((d) => hex(d.env.author!)));
  const temp = new Store();
  for (const author of authors) {
    for (const kp of collectAllKelPackets(store, author)) {
      temp.admit(kp.packet, kp.firstSeen);
    }
  }
  for (const item of decoded) {
    const res = temp.admit(item.packet, item.firstSeen, { allowLocal: true, replay: true, firstSeenAuth: item.firstSeenAuth });
    if (res.status === 'pending') {
      throw new Error(`incomplete local private log at seq ${item.env.seq}: missing ${res.missing.records.concat(res.missing.identities).join(', ')}`);
    }
    if (res.status === 'rejected') {
      throw new Error(`local private record ${item.pk} (seq ${item.env.seq}) failed replay: ${res.reason}`);
    }
  }

  // Phase 3: Commit migrated rows and reconstructed heads atomically AFTER full replay validation succeeds.
  const toWrite: { pk: string; sealed: Uint8Array; v: number }[] = [];
  for (const item of decoded) {
    if (item.migrateKind === 'v1') {
      const payload: CborMap = {
        v: 2,
        packet: item.packet,
        firstSeen: item.firstSeen,
        firstSeenAuth: false,
        legacyOuterFirstSeen: item.legacyOuterFirstSeen ?? null,
      };
      toWrite.push({ pk: item.pk, sealed: await sealLocalRpc(item.pk, encode(payload)), v: 2 });
    } else if (item.migrateKind === 'v15') {
      toWrite.push({
        pk: item.pk,
        sealed: await sealLocalRpc(item.pk, encode({ v: 2, packet: item.packet, firstSeen: item.firstSeen, firstSeenAuth: true })),
        v: 2,
      });
    }
  }
  const headsByKey = new Map<string, HeadRecord>();
  for (const item of decoded) {
    const key = `${hex(item.env.author!)}|${hex(item.env.device!)}|local`;
    const prev = headsByKey.get(key) ?? (await storage.headGet(key));
    if (!prev || item.env.seq > prev.seq) {
      headsByKey.set(key, { key, id: item.pk, seq: item.env.seq, ts: item.env.ts });
    }
  }
  const newHeads = [...headsByKey.values()];
  if (toWrite.length || newHeads.length) {
    await storage.putLocals(toWrite, newHeads);
  }

  // Phase 4: Admit validated items into the live store with exact firstSeenAuth provenance.
  for (const item of decoded) {
    const res = store.admit(item.packet, item.firstSeen, { allowLocal: true, replay: true, firstSeenAuth: item.firstSeenAuth });
    if (res.status !== 'accepted' && res.status !== 'duplicate') {
      throw new Error(`local private record ${item.pk} failed live admission: ${JSON.stringify(res)}`);
    }
  }

  return { count: decoded.length, migratedV1, migratedV15, unauthenticatedLegacyCount };
}

// ---------------- F4 & NF7: Durable authoring, outbox & head reconciliation ----------------
export class TransientPostError extends Error {
  transient = true;
}
export class PendingDependencyError extends TransientPostError {
  pending = true;
}

export function buildOutboxEntry(packet: Uint8Array, createdAt: number, expectedPrevTs?: number): OutboxEntry {
  const env = decodePacket(packet).envelope;
  const id = hex(recordId(env));
  const author = env.type === 'kel.inception' ? hex(identityIdOf(env)) : hex(env.author!);
  return {
    id,
    author,
    device: env.device ? hex(env.device) : '',
    stream: env.stream === 'kel' ? 'kel' : 'relay',
    seq: env.seq,
    ts: env.ts,
    expectedPrev: env.prev ? hex(env.prev) : null,
    expectedPrevTs,
    packet,
    createdAt,
  };
}

export async function postAndSettleEntry(
  entry: OutboxEntry,
  storage: ClientStorage,
  store: Store,
  now: () => number,
  fetcher: FetchLike = (u, i) => fetch(u, i),
): Promise<string> {
  const expectedId = hex(recordId(decodePacket(entry.packet).envelope));
  if (expectedId !== entry.id) throw new Error('outbox entry ID mismatch');

  let r: Response;
  try {
    r = await fetcher('/api/records', {
      method: 'POST',
      body: entry.packet as BodyInit,
      headers: { 'Content-Type': 'application/cbor' },
      credentials: 'omit',
    });
  } catch (e) {
    await storage.outboxUpdate({ ...entry, uncertain: true, lastError: (e as Error).message });
    throw new TransientPostError('network error during publish: ' + (e as Error).message);
  }

  let j: { status?: string; id?: string; reason?: string; error?: string; missing?: unknown };
  try {
    j = (await r.json()) as typeof j;
  } catch {
    await storage.outboxUpdate({ ...entry, uncertain: true, lastError: `malformed acknowledgment (HTTP ${r.status})` });
    throw new TransientPostError(`malformed server acknowledgment (HTTP ${r.status}); retained in outbox`);
  }

  if (r.status === 429 || r.status === 503 || r.status >= 500) {
    await storage.outboxUpdate({ ...entry, uncertain: true, lastError: j.error ?? `HTTP ${r.status}` });
    throw new TransientPostError(j.error ?? `relay HTTP ${r.status}; retained in outbox`);
  }

  if (r.status === 409) {
    await storage.outboxUpdate({ ...entry, uncertain: true, lastError: `409 pending: ${JSON.stringify(j.missing ?? {})}` });
    throw new PendingDependencyError(`relay returned 409 pending dependencies; retained in outbox`);
  }

  if (!r.ok) {
    // Only a definitive 400 with status === 'rejected' rolls back the outbox and head atomically.
    // All other HTTP errors (403, 413, 415, 421, etc.) retain the outbox entry as uncertain.
    if (r.status === 400 && j.status === 'rejected') {
      await storage.rollbackRelayWrite(entry);
      throw new Error(j.reason ?? j.error ?? 'rejected by relay');
    }
    await storage.outboxUpdate({ ...entry, uncertain: true, lastError: j.reason ?? j.error ?? `HTTP ${r.status}` });
    throw new TransientPostError(j.reason ?? j.error ?? `HTTP ${r.status}; retained in outbox`);
  }

  if ((j.status !== 'accepted' && j.status !== 'duplicate') || j.id !== expectedId) {
    await storage.outboxUpdate({ ...entry, uncertain: true, lastError: `ack mismatch: expected ${expectedId}, got ${String(j.id)}` });
    throw new TransientPostError(`server acknowledgment ID mismatch; retained in outbox`);
  }

  const t = now();
  const res = store.admit(entry.packet, t);
  if (res.status === 'pending') {
    await storage.outboxUpdate({ ...entry, uncertain: true, lastError: 'local store pending dependencies' });
    throw new PendingDependencyError('local store missing dependencies after relay ack; retained in outbox');
  }
  if (res.status === 'rejected') {
    await storage.outboxUpdate({ ...entry, uncertain: true, lastError: `local verification rejected: ${res.reason}` });
    throw new Error(`local verification failed: ${res.reason}`);
  }
  // Always persist durably on BOTH accepted AND duplicate before deleting the outbox entry (finding 3a).
  if (res.status === 'accepted' && res.updated?.length) {
    for (const u of res.updated) await storage.upsertPacket(u.id, u.packet, t);
  } else {
    await storage.upsertPacket(expectedId, entry.packet, t);
  }
  await storage.outboxDelete(entry.id);
  return expectedId;
}

export async function flushOutboxEntries(
  storage: ClientStorage,
  store: Store,
  now: () => number,
  fetcher?: FetchLike,
  opts?: { onPending?: () => Promise<boolean> },
): Promise<void> {
  const raw = await storage.outboxAll();
  const normalized: OutboxEntry[] = [];
  for (const e of raw) {
    if (!e.author || !e.stream || typeof e.seq !== 'number') {
      const n = buildOutboxEntry(e.packet, e.createdAt ?? now(), e.expectedPrevTs);
      await storage.outboxUpdate(n);
      normalized.push(n);
    } else {
      normalized.push(e);
    }
  }
  const entries = normalized.sort(
    (a, b) => (a.stream === 'kel' ? 0 : 1) - (b.stream === 'kel' ? 0 : 1) || a.seq - b.seq || a.createdAt - b.createdAt,
  );
  let syncedForDeps = false;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    try {
      await postAndSettleEntry(e, storage, store, now, fetcher);
    } catch (err) {
      if (err instanceof PendingDependencyError && opts?.onPending && !syncedForDeps) {
        syncedForDeps = true;
        await opts.onPending();
        i--; // retry this entry once after fetching missing dependencies
        continue;
      }
      throw err;
    }
  }
}

/** Reconcile durable heads vs verified Store heads (NF7, F4, finding 5) before allowing any new signature. */
export async function assertDurableHeadConsistent(
  storage: ClientStorage,
  store: Store,
  author: string,
  device: string,
  stream: 'kel' | 'relay' | 'local',
  opts?: { allowRecoveryRotation?: boolean },
): Promise<void> {
  if (stream === 'kel') {
    const kel = store.kels.get(author);
    if (!kel) throw new Error('identity KEL missing from verified store');
    if (kel.fork.kind === 'frozen' && !opts?.allowRecoveryRotation) {
      throw new Error('KEL fork is frozen; resolve with rotation before authoring');
    }
    if (opts?.allowRecoveryRotation) {
      const unsentKel = (await storage.outboxAll()).some((e) => e.author === author && e.stream === 'kel');
      if (unsentKel) throw new Error('an unsent KEL event is still in the outbox; flush before recovery rotation');
      return;
    }
    const h = await storage.headGet(`${author}||kel`);
    if (h && (h.seq > kel.tip.env.seq || (h.seq === kel.tip.env.seq && h.id !== kel.tip.id))) {
      throw new Error('durable KEL head is ahead of verified store; flush outbox / sync before signing');
    }
    return;
  }
  const info = store.headInfo(author, device, stream);
  if (info.ambiguous) throw new Error(`refusing to sign: ${info.reason ?? 'ambiguous log head'}`);
  const h = await storage.headGet(`${author}|${device}|${stream}`);
  const storeSeq = info.head?.env.seq ?? 0;
  const storeId = info.head?.idHex ?? null;
  if (h && (h.seq > storeSeq || (h.seq === storeSeq && h.id !== storeId))) {
    throw new Error(`durable ${stream} head (#${h.seq}) diverges from verified store (#${storeSeq}); reconcile before signing`);
  }
}

/** Validate a newly signed private record against Store (including ALL KEL aliases) before persisting to IDB (NF1, finding 4). */
export function validateLocalWriteOnClone(store: Store, packet: Uint8Array, firstSeen: number): void {
  const env = decodePacket(packet).envelope;
  const author = hex(env.author!);
  const device = hex(env.device!);
  const temp = new Store();
  if (!store.kels.has(author)) throw new Error('author KEL missing');
  for (const kp of collectAllKelPackets(store, author)) {
    temp.admit(kp.packet, kp.firstSeen);
  }
  const locals: { seq: number; packet: Uint8Array; firstSeen: number; firstSeenAuth: boolean }[] = [];
  for (const r of store.records.values()) {
    if (r.author === author && r.device === device && r.env.stream === 'local') {
      locals.push({ seq: r.env.seq, packet: r.packet, firstSeen: r.firstSeen, firstSeenAuth: r.firstSeenAuth });
    }
  }
  locals.sort((a, b) => a.seq - b.seq);
  for (const l of locals) temp.admit(l.packet, l.firstSeen, { allowLocal: true, replay: true, firstSeenAuth: l.firstSeenAuth });
  const res = temp.admit(packet, firstSeen, { allowLocal: true });
  if (res.status !== 'accepted') throw new Error('local write failed verification: ' + JSON.stringify(res));
}

// ---------------- F8 & Finding 5: Offline KEL context export (with aliases & fork evidence) & online import verification ----------------
export function exportCanonicalKelContext(store: Store, identityHex: string): Uint8Array {
  const kel = store.kels.get(identityHex);
  if (!kel) throw new Error('identity KEL not found');
  const all = collectAllKelPackets(store, identityHex);
  if (!all.length) throw new Error('missing KEL packets for identity');
  return encode({ v: 1, kind: 'ringtrust/v1/kel-context', identity: fromHex(identityHex), kelPackets: all.map((k) => k.packet) });
}

export function decodeImportedKelPacket(raw: Uint8Array): Uint8Array {
  const v = decode(raw);
  if (isMap(v) && 'kind' in v && v.kind === 'ringtrust/v1/signed-kel') {
    exactKeys(v, ['v', 'kind', 'packet']);
    if (v.v !== 1 || !(v.packet instanceof Uint8Array)) throw new Error('malformed signed KEL bundle');
    return v.packet;
  }
  return raw;
}

export function verifyImportedKelPacket(
  store: Store,
  identityHex: string,
  packet: Uint8Array,
): { env: Envelope; id: string; parentTip: string; isRecovery: boolean } {
  const type = peekPacketType(packet);
  if (type !== 'kel.device_add' && type !== 'kel.device_revoke' && type !== 'kel.rotation') {
    throw new Error(`imported packet type ${type} is not a KEL management event`);
  }
  const p = decodePacket(packet);
  const env = p.envelope;
  if (!env.author || hex(env.author) !== identityHex) throw new Error('imported KEL event belongs to a different identity');
  const kel = store.kels.get(identityHex);
  if (!kel) throw new Error('identity KEL missing from verified store');
  const prevHex = hex(env.prev!);
  const resolvedPrev = kel.resolveAlias(prevHex);
  if (!kel.isCanonical(resolvedPrev)) throw new Error('imported KEL event parent is not on the canonical KEL path');
  if (env.type !== 'kel.rotation') {
    if (kel.fork.kind === 'frozen') throw new Error('KEL fork is frozen; only a pre-committed rotation can resolve it');
    if (resolvedPrev !== kel.tip.id) throw new Error('imported non-rotation KEL event does not build on the current canonical tip');
  }
  // Verify full cryptographic and semantic admissibility on an isolated replay of ALL known KEL packets (nodes, aliases, fork branches).
  const sim = new Store();
  for (const kp of collectAllKelPackets(store, identityHex)) {
    sim.admit(kp.packet, kp.firstSeen);
  }
  const r = sim.admit(packet, Date.now());
  if (r.status !== 'accepted') throw new Error('imported KEL event failed verification: ' + JSON.stringify(r));
  const id = hex(recordId(env));
  const simKel = sim.kels.get(identityHex)!;
  if (!simKel.isCanonical(id) || simKel.fork.kind === 'frozen') {
    throw new Error('imported KEL rotation did not resolve the KEL cleanly to a canonical unfrozen tip');
  }
  const isRecovery = env.type === 'kel.rotation' && (kel.fork.kind === 'frozen' || resolvedPrev !== kel.tip.id);
  return { env, id, parentTip: resolvedPrev, isRecovery };
}

// ---------------- F13: Legacy high-water mark clock reconciliation ----------------
export interface ClockState {
  offset: number;
  last: number;
}
export interface ClockReconciliation {
  storedLast: number;
  wallNow: number;
  offset: number;
}

export function inspectLoadedClock(clock: ClockState | undefined, wallNow = Date.now()): {
  lastClock: number;
  clockOffset: number;
  needsReconciliation: ClockReconciliation | null;
} {
  if (!clock) return { lastClock: wallNow, clockOffset: 0, needsReconciliation: null };
  if (clock.last > wallNow + CLOCK_SKEW_GRACE_MS) {
    return {
      lastClock: wallNow,
      clockOffset: clock.offset,
      needsReconciliation: { storedLast: clock.last, wallNow, offset: clock.offset },
    };
  }
  return { lastClock: clock.last, clockOffset: clock.offset, needsReconciliation: null };
}

void equal;
void isScope;
void encode({} as CborValue);
