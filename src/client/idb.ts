// IndexedDB storage wrapper (v3).
// Private records are stored sealed with device storeKey (no plaintext firstSeen on v2 rows).
// Durable head CAS + outbox/local commits run inside single readwrite transactions.

export interface HeadRecord {
  key: string; // `${author}|${device}|${stream}`
  id: string; // hex record id
  seq: number;
  ts: number;
}

export interface OutboxEntry {
  id: string;
  author: string;
  device: string;
  stream: 'kel' | 'relay';
  seq: number;
  ts: number;
  expectedPrev: string | null;
  expectedPrevTs?: number;
  recovery?: boolean;
  prevHeadId?: string | null;
  prevHeadSeq?: number;
  prevHeadTs?: number;
  packet: Uint8Array;
  createdAt: number;
  uncertain?: boolean;
  lastError?: string;
}

export interface LocalRow {
  pk: string;
  v?: number;
  sealed: Uint8Array;
  firstSeen?: number; // legacy v1 only; never written on v2
}

export interface PacketRow {
  id?: string;
  bytes: Uint8Array;
  firstSeen: number;
}

export interface ClientStorage {
  kvGet<T>(k: string): Promise<T | undefined>;
  kvSet(k: string, v: unknown): Promise<void>;
  kvDelete(k: string): Promise<void>;
  addPacket(bytes: Uint8Array, firstSeen: number, id?: string): Promise<void>;
  upsertPacket(id: string, bytes: Uint8Array, firstSeen: number): Promise<void>;
  allPackets(): Promise<PacketRow[]>;
  putLocal(pk: string, sealed: Uint8Array, v?: number): Promise<void>;
  putLocals(rows: { pk: string; sealed: Uint8Array; v: number }[], heads: HeadRecord[]): Promise<void>;
  allLocal(): Promise<LocalRow[]>;
  headGet(key: string): Promise<HeadRecord | undefined>;
  headPut(h: HeadRecord): Promise<void>;
  headsAll(): Promise<HeadRecord[]>;
  outboxAll(): Promise<OutboxEntry[]>;
  outboxUpdate(entry: OutboxEntry): Promise<void>;
  outboxDelete(id: string): Promise<void>;
  commitRelayWrite(
    entry: OutboxEntry,
    expectedPrev: string | null,
    opts?: { recovery?: boolean; expectedHeadId?: string | null; expectedHeadSeq?: number },
  ): Promise<void>;
  rollbackRelayWrite(entry: OutboxEntry): Promise<void>;
  commitLocalWrite(
    pk: string,
    sealed: Uint8Array,
    head: { author: string; device: string; seq: number; ts: number },
    expectedPrev: string | null,
  ): Promise<void>;
  promoteCreation(me: unknown, entries: OutboxEntry[], pendingCreation: { identity: string; stage: string }): Promise<void>;
}

let dbp: Promise<IDBDatabase> | null = null;

function db(): Promise<IDBDatabase> {
  if (!dbp)
    dbp = new Promise((resolve, reject) => {
      const r = indexedDB.open('ringtrust-rt-poc-1', 3);
      r.onupgradeneeded = () => {
        const d = r.result;
        if (!d.objectStoreNames.contains('kv')) d.createObjectStore('kv');
        if (!d.objectStoreNames.contains('packets')) d.createObjectStore('packets', { autoIncrement: true });
        if (!d.objectStoreNames.contains('local')) d.createObjectStore('local', { keyPath: 'pk' });
        if (!d.objectStoreNames.contains('outbox')) d.createObjectStore('outbox', { keyPath: 'id' });
        if (!d.objectStoreNames.contains('heads')) d.createObjectStore('heads', { keyPath: 'key' });
      };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  return dbp;
}

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

function done(t: IDBTransaction, f: (t: IDBTransaction) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    let aborted = false;
    t.oncomplete = () => resolve();
    t.onerror = () => {
      if (!aborted) reject(t.error ?? new Error('IDB transaction error'));
    };
    t.onabort = () => {
      if (!aborted) reject(t.error ?? new Error('IDB transaction aborted'));
    };
    try {
      f(t);
    } catch (e) {
      aborted = true;
      try {
        t.abort();
      } catch {
        /* ignore */
      }
      reject(e);
    }
  });
}

export async function kvGet<T>(k: string): Promise<T | undefined> {
  return req((await db()).transaction('kv').objectStore('kv').get(k)) as Promise<T | undefined>;
}
export async function kvSet(k: string, v: unknown): Promise<void> {
  await done((await db()).transaction('kv', 'readwrite'), (t) => t.objectStore('kv').put(v, k));
}
export async function kvDelete(k: string): Promise<void> {
  await done((await db()).transaction('kv', 'readwrite'), (t) => t.objectStore('kv').delete(k));
}
export async function addPacket(bytes: Uint8Array, firstSeen: number, id?: string): Promise<void> {
  await done((await db()).transaction('packets', 'readwrite'), (t) => t.objectStore('packets').add(id ? { id, bytes, firstSeen } : { bytes, firstSeen }));
}
export async function upsertPacket(id: string, bytes: Uint8Array, firstSeen: number): Promise<void> {
  const d = await db();
  await done(d.transaction('packets', 'readwrite'), (t) => {
    const os = t.objectStore('packets');
    const curReq = os.openCursor();
    let updated = false;
    curReq.onsuccess = () => {
      const c = curReq.result;
      if (c) {
        const val = c.value as PacketRow;
        if (val.id === id) {
          c.update({ id, bytes, firstSeen: val.firstSeen });
          updated = true;
        }
        c.continue();
      } else if (!updated) {
        os.add({ id, bytes, firstSeen });
      }
    };
  });
}
export async function allPackets(): Promise<PacketRow[]> {
  return req((await db()).transaction('packets').objectStore('packets').getAll());
}
export async function putLocal(pk: string, sealed: Uint8Array, v = 2): Promise<void> {
  await done((await db()).transaction('local', 'readwrite'), (t) => t.objectStore('local').put({ pk, v, sealed }));
}
export async function putLocals(rows: { pk: string; sealed: Uint8Array; v: number }[], heads: HeadRecord[]): Promise<void> {
  const d = await db();
  await done(d.transaction(['local', 'heads'], 'readwrite'), (t) => {
    const loc = t.objectStore('local');
    const hd = t.objectStore('heads');
    for (const r of rows) loc.put(r);
    for (const h of heads) hd.put(h);
  });
}
export async function allLocal(): Promise<LocalRow[]> {
  return req((await db()).transaction('local').objectStore('local').getAll());
}
export async function headGet(key: string): Promise<HeadRecord | undefined> {
  return req((await db()).transaction('heads').objectStore('heads').get(key)) as Promise<HeadRecord | undefined>;
}
export async function headPut(h: HeadRecord): Promise<void> {
  await done((await db()).transaction('heads', 'readwrite'), (t) => t.objectStore('heads').put(h));
}
export async function headsAll(): Promise<HeadRecord[]> {
  return req((await db()).transaction('heads').objectStore('heads').getAll());
}
export async function outboxPut(id: string, packet: Uint8Array): Promise<void> {
  await done((await db()).transaction('outbox', 'readwrite'), (t) => t.objectStore('outbox').put({ id, packet }));
}
export async function outboxUpdate(entry: OutboxEntry): Promise<void> {
  await done((await db()).transaction('outbox', 'readwrite'), (t) => t.objectStore('outbox').put(entry));
}
export async function outboxDelete(id: string): Promise<void> {
  await done((await db()).transaction('outbox', 'readwrite'), (t) => t.objectStore('outbox').delete(id));
}
export async function outboxAll(): Promise<OutboxEntry[]> {
  return req((await db()).transaction('outbox').objectStore('outbox').getAll());
}

/** Atomic head CAS + outbox commit in one transaction before POST (supports normal append and explicit KEL recovery rotation). */
export async function commitRelayWrite(
  entry: OutboxEntry,
  expectedPrev: string | null,
  opts?: { recovery?: boolean; expectedHeadId?: string | null; expectedHeadSeq?: number },
): Promise<void> {
  const d = await db();
  const key = `${entry.author}|${entry.device}|${entry.stream}`;
  await new Promise<void>((resolve, reject) => {
    const t = d.transaction(['heads', 'outbox'], 'readwrite');
    let aborted = false;
    t.oncomplete = () => resolve();
    t.onerror = () => {
      if (!aborted) reject(t.error ?? new Error('IDB commit failed'));
    };
    t.onabort = () => {
      if (!aborted) reject(t.error ?? new Error('durable head CAS failed'));
    };
    const heads = t.objectStore('heads');
    const getReq = heads.get(key);
    getReq.onsuccess = () => {
      const cur = getReq.result as HeadRecord | undefined;
      const curId = cur?.id ?? null;
      const curSeq = cur?.seq ?? 0;
      if (opts?.recovery && entry.stream === 'kel') {
        const expId = opts.expectedHeadId !== undefined ? opts.expectedHeadId : curId;
        const expSeq = opts.expectedHeadSeq !== undefined ? opts.expectedHeadSeq : curSeq;
        if (curId !== expId || curSeq !== expSeq) {
          aborted = true;
          t.abort();
          reject(new Error(`durable recovery head mismatch for ${key}: expected ${expId ?? 'null'}#${expSeq}, got ${curId ?? 'null'}#${curSeq}`));
          return;
        }
        const storedEntry: OutboxEntry = {
          ...entry,
          recovery: true,
          prevHeadId: curId,
          prevHeadSeq: curSeq,
          prevHeadTs: cur?.ts ?? 0,
        };
        heads.put({ key, id: entry.id, seq: entry.seq, ts: entry.ts });
        t.objectStore('outbox').put(storedEntry);
        return;
      }
      if (curId !== expectedPrev || entry.seq !== curSeq + 1) {
        aborted = true;
        t.abort();
        reject(new Error(`durable head mismatch for ${key}: expected ${expectedPrev ?? 'null'}#${curSeq}, got ${curId ?? 'null'}#${curSeq}`));
        return;
      }
      heads.put({ key, id: entry.id, seq: entry.seq, ts: entry.ts });
      t.objectStore('outbox').put(entry);
    };
  });
}

/** Atomic rollback of a definitively rejected outbox entry + its durable head in one transaction. */
export async function rollbackRelayWrite(entry: OutboxEntry): Promise<void> {
  const d = await db();
  const key = `${entry.author}|${entry.device}|${entry.stream}`;
  await new Promise<void>((resolve, reject) => {
    const t = d.transaction(['heads', 'outbox'], 'readwrite');
    let aborted = false;
    t.oncomplete = () => resolve();
    t.onerror = () => {
      if (!aborted) reject(t.error ?? new Error('IDB rollback failed'));
    };
    t.onabort = () => {
      if (!aborted) reject(t.error ?? new Error('IDB rollback aborted'));
    };
    t.objectStore('outbox').delete(entry.id);
    const heads = t.objectStore('heads');
    const getReq = heads.get(key);
    getReq.onsuccess = () => {
      const cur = getReq.result as HeadRecord | undefined;
      if (cur && cur.id === entry.id) {
        if (entry.recovery) {
          if (!entry.prevHeadId) heads.delete(key);
          else heads.put({ key, id: entry.prevHeadId, seq: entry.prevHeadSeq ?? 0, ts: entry.prevHeadTs ?? 0 });
        } else if (entry.expectedPrev === null) {
          heads.delete(key);
        } else {
          heads.put({ key, id: entry.expectedPrev, seq: entry.seq - 1, ts: entry.expectedPrevTs ?? 0 });
        }
      }
    };
  });
}

/** Atomic head CAS + sealed private local record commit in one transaction. */
export async function commitLocalWrite(
  pk: string,
  sealed: Uint8Array,
  head: { author: string; device: string; seq: number; ts: number },
  expectedPrev: string | null,
): Promise<void> {
  const d = await db();
  const key = `${head.author}|${head.device}|local`;
  await new Promise<void>((resolve, reject) => {
    const t = d.transaction(['heads', 'local'], 'readwrite');
    let aborted = false;
    t.oncomplete = () => resolve();
    t.onerror = () => {
      if (!aborted) reject(t.error ?? new Error('IDB local commit failed'));
    };
    t.onabort = () => {
      if (!aborted) reject(t.error ?? new Error('durable local head CAS failed'));
    };
    const heads = t.objectStore('heads');
    const getReq = heads.get(key);
    getReq.onsuccess = () => {
      const cur = getReq.result as HeadRecord | undefined;
      const curId = cur?.id ?? null;
      const curSeq = cur?.seq ?? 0;
      if (curId !== expectedPrev || head.seq !== curSeq + 1) {
        aborted = true;
        t.abort();
        reject(new Error(`durable local head mismatch: expected ${expectedPrev ?? 'null'}, got ${curId ?? 'null'}`));
        return;
      }
      heads.put({ key, id: pk, seq: head.seq, ts: head.ts });
      t.objectStore('local').put({ pk, v: 2, sealed });
    };
  });
}

/** Atomically compare & transition persisted creation stage + `me` + initial KEL head + outbox before first POST (NF2, finding 3c). */
export async function promoteCreation(
  me: unknown,
  entries: OutboxEntry[],
  pendingCreation: { identity: string; stage: string },
): Promise<void> {
  const d = await db();
  const last = entries[entries.length - 1];
  const kelKey = `${last.author}||kel`;
  await new Promise<void>((resolve, reject) => {
    const t = d.transaction(['kv', 'heads', 'outbox'], 'readwrite');
    let aborted = false;
    t.oncomplete = () => resolve();
    t.onerror = () => {
      if (!aborted) reject(t.error ?? new Error('IDB creation promotion failed'));
    };
    t.onabort = () => {
      if (!aborted) reject(t.error ?? new Error('creation promotion aborted'));
    };
    const kv = t.objectStore('kv');
    const heads = t.objectStore('heads');
    const meReq = kv.get('me');
    const pcReq = kv.get('pendingCreation');
    const hdReq = heads.get(kelKey);
    let existingMe: unknown = undefined;
    let existingPc: { identity?: string; stage?: string } | undefined = undefined;
    let existingHd: HeadRecord | undefined = undefined;
    let doneCount = 0;
    const finishCheck = () => {
      if (++doneCount < 3) return;
      if (existingMe !== undefined || existingHd !== undefined) {
        aborted = true;
        t.abort();
        reject(new Error('identity creation already promoted; refusing stale tab overwrite'));
        return;
      }
      if (!existingPc || existingPc.stage !== 'awaiting_backup_confirm' || existingPc.identity !== pendingCreation.identity) {
        aborted = true;
        t.abort();
        reject(new Error('persisted creation state does not match awaiting_backup_confirm for this identity'));
        return;
      }
      kv.put(me, 'me');
      kv.put(pendingCreation, 'pendingCreation');
      heads.put({ key: kelKey, id: last.id, seq: last.seq, ts: last.ts });
      for (const e of entries) t.objectStore('outbox').put(e);
    };
    meReq.onsuccess = () => {
      existingMe = meReq.result;
      finishCheck();
    };
    pcReq.onsuccess = () => {
      existingPc = pcReq.result as typeof existingPc;
      finishCheck();
    };
    hdReq.onsuccess = () => {
      existingHd = hdReq.result as HeadRecord | undefined;
      finishCheck();
    };
  });
}

export const idbStorage: ClientStorage = {
  kvGet,
  kvSet,
  kvDelete,
  addPacket,
  upsertPacket,
  allPackets,
  putLocal,
  putLocals,
  allLocal,
  headGet,
  headPut,
  headsAll,
  outboxAll,
  outboxUpdate,
  outboxDelete,
  commitRelayWrite,
  rollbackRelayWrite,
  commitLocalWrite,
  promoteCreation,
};

export async function wipeAll(): Promise<void> {
  const d = await db();
  d.close();
  dbp = null;
  await req(indexedDB.deleteDatabase('ringtrust-rt-poc-1'));
}
