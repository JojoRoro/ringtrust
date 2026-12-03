// In-browser verifying relay for static deployments (e.g. GitHub Pages).
// Implements the exact /api/* contract of src/server/main.ts using Store + IndexedDB,
// and seeds the simulated town locally on first boot so the full PoC works with no backend.

import { equal } from '../core/bytes.ts';
import { encode } from '../core/cbor.ts';
import { generateTown } from '../core/fixtures.ts';
import { PROFILE } from '../core/protocol.ts';
import { Store } from '../core/store.ts';
import type { FetchLike } from './client-core.ts';

const MAX_BODY = 256 * 1024;
const PAGE = 64;
const PAGE_BYTES = 3 * 1024 * 1024;
const RELAY_DB_NAME = 'ringtrust-rt-poc-1-relay';

export interface StoredRelayPacket {
  seq: number;
  id: string;
  packet: Uint8Array;
  firstSeen: number;
}

export interface StoredRelayRefill {
  seq: number;
  id: string;
}

export interface DirectoryEntry {
  name: string;
  id: string;
  role: string;
}

export interface RelayPersistence {
  loadAll(): Promise<{
    packets: StoredRelayPacket[];
    refills: StoredRelayRefill[];
    directory: DirectoryEntry[];
  }>;
  saveDelta(
    packets: StoredRelayPacket[],
    refills: StoredRelayRefill[],
    directory?: DirectoryEntry[],
  ): Promise<void>;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function cborResponse(status: number, body: Uint8Array): Response {
  const bytes = new Uint8Array(body);
  return new Response(bytes, {
    status,
    headers: { 'content-type': 'application/cbor' },
  });
}

export class LocalRelay {
  readonly store = new Store();
  private packets: StoredRelayPacket[] = [];
  private byId = new Map<string, number>();
  private refills: StoredRelayRefill[] = [];
  private directory: DirectoryEntry[] = [];
  private nextSeq = 1;
  private nextRefillSeq = 1;
  private persistence: RelayPersistence | null;

  constructor(persistence: RelayPersistence | null = null) {
    this.persistence = persistence;
  }

  async init(now = Date.now(), seedIfEmpty = true): Promise<boolean> {
    if (this.persistence) {
      const loaded = await this.persistence.loadAll();
      this.packets = loaded.packets.sort((a, b) => a.seq - b.seq);
      this.refills = loaded.refills.sort((a, b) => a.seq - b.seq);
      this.directory = loaded.directory;
      for (let i = 0; i < this.packets.length; i++) {
        const row = this.packets[i];
        this.byId.set(row.id, i);
        if (row.seq >= this.nextSeq) this.nextSeq = row.seq + 1;
        this.store.admit(row.packet, row.firstSeen, { sync: true });
      }
      for (const r of this.refills) {
        if (r.seq >= this.nextRefillSeq) this.nextRefillSeq = r.seq + 1;
      }
      this.store.recomputePruning();
      const updated: StoredRelayPacket[] = [];
      for (const row of this.packets) {
        const authPkt = this.store.records.get(row.id)?.packet ?? this.store.aliases.get(row.id)?.packet;
        if (authPkt && !equal(row.packet, authPkt)) {
          row.packet = authPkt;
          updated.push(row);
        }
      }
      if (updated.length) await this.persistence.saveDelta(updated, []);
    }

    if (seedIfEmpty && this.packets.length === 0) {
      await this.seedDemoTown(now);
      return true;
    }
    return false;
  }

  async seedDemoTown(now = Date.now()): Promise<void> {
    const town = generateTown(now);
    const changedPackets = new Map<number, StoredRelayPacket>();
    const addedRefills: StoredRelayRefill[] = [];
    for (const pkt of town.packets) {
      const delta = this.admitInMemory(pkt, now);
      if (delta) {
        for (const p of delta.packets) changedPackets.set(p.seq, p);
        addedRefills.push(...delta.refills);
      }
    }
    this.directory = town.directory;
    if (this.persistence) {
      await this.persistence.saveDelta([...changedPackets.values()], addedRefills, this.directory);
    }
  }

  private upsertRow(id: string, packet: Uint8Array, firstSeen: number, op: 'insert' | 'update'): StoredRelayPacket {
    const existingIdx = this.byId.get(id);
    if (existingIdx !== undefined) {
      const row = this.packets[existingIdx];
      if (op === 'update') {
        row.packet = packet;
      }
      return row;
    }
    const row: StoredRelayPacket = { seq: this.nextSeq++, id, packet, firstSeen };
    this.byId.set(id, this.packets.length);
    this.packets.push(row);
    return row;
  }

  private admitInMemory(packet: Uint8Array, firstSeen: number): {
    result: ReturnType<Store['admit']>;
    packets: StoredRelayPacket[];
    refills: StoredRelayRefill[];
  } | null {
    const r = this.store.admit(packet, firstSeen);
    if (r.status !== 'accepted') {
      return { result: r, packets: [], refills: [] };
    }
    const changed = new Map<number, StoredRelayPacket>();
    const recordChange = (row: StoredRelayPacket) => changed.set(row.seq, row);
    const addedRefills: StoredRelayRefill[] = [];
    const pushRefill = (id: string) => {
      const entry: StoredRelayRefill = { seq: this.nextRefillSeq++, id };
      this.refills.push(entry);
      addedRefills.push(entry);
    };

    if (r.kind === 'refill') {
      for (const u of r.updated ?? [{ id: r.id, packet }]) {
        recordChange(this.upsertRow(u.id, u.packet, firstSeen, 'update'));
      }
      pushRefill(this.store.resolve(r.id));
    } else if (r.kind === 'alias' && r.updated?.length) {
      let insertedSelf = false;
      for (const u of r.updated) {
        if (u.id === r.id) {
          recordChange(this.upsertRow(u.id, u.packet, firstSeen, 'insert'));
          insertedSelf = true;
        } else {
          recordChange(this.upsertRow(u.id, u.packet, firstSeen, 'update'));
        }
      }
      if (!insertedSelf) recordChange(this.upsertRow(r.id, packet, firstSeen, 'insert'));
      if (r.refilled) pushRefill(this.store.resolve(r.id));
    } else {
      recordChange(this.upsertRow(r.id, packet, firstSeen, 'insert'));
    }

    for (const pruned of this.store.recomputePruning()) {
      recordChange(this.upsertRow(pruned.id, pruned.packet, firstSeen, 'update'));
    }

    return { result: r, packets: [...changed.values()], refills: addedRefills };
  }

  private servePaged(afterParam: string | null, rows: { seq: number; packet: Uint8Array }[]): Response {
    const after = Number(afterParam ?? '0');
    if (!Number.isSafeInteger(after) || after < 0) return jsonResponse(400, { error: 'bad cursor' });
    const items: [number, Uint8Array][] = [];
    let bytes = 64;
    let more = false;
    for (const row of rows) {
      if (row.seq <= after) continue;
      const cost = row.packet.length + 16;
      if (items.length === PAGE || (items.length && bytes + cost > PAGE_BYTES)) {
        more = true;
        break;
      }
      items.push([row.seq, row.packet]);
      bytes += cost;
    }
    const next = items.length ? items[items.length - 1][0] : after;
    return cborResponse(200, encode({ next, more, items }));
  }

  readonly fetcher: FetchLike = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = new URL(input, 'https://local-relay.invalid');
    const method = (init?.method ?? 'GET').toUpperCase();

    if (method === 'POST' && url.pathname === '/api/records') {
      const headers = new Headers(init?.headers);
      if ((headers.get('content-type') ?? '') !== 'application/cbor') {
        return jsonResponse(415, { error: 'application/cbor required' });
      }
      const raw = init?.body;
      let body: Uint8Array;
      if (raw instanceof Uint8Array) {
        body = raw;
      } else if (raw instanceof ArrayBuffer) {
        body = new Uint8Array(raw);
      } else if (ArrayBuffer.isView(raw)) {
        body = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
      } else {
        return jsonResponse(400, { status: 'rejected', reason: 'missing binary body' });
      }
      if (body.byteLength > MAX_BODY) {
        return jsonResponse(413, { error: 'body too large (max 256 KiB)' });
      }
      const delta = this.admitInMemory(body, Date.now())!;
      if (this.persistence && (delta.packets.length || delta.refills.length)) {
        await this.persistence.saveDelta(delta.packets, delta.refills);
      }
      const r = delta.result;
      const code = r.status === 'accepted' || r.status === 'duplicate' ? 200 : r.status === 'pending' ? 409 : 400;
      const out: Record<string, unknown> = { status: r.status };
      if ('id' in r) out.id = r.id;
      if (r.status === 'pending') {
        out.missing = { records: r.missing.records.slice(0, 16), identities: r.missing.identities.slice(0, 16) };
      }
      if (r.status === 'rejected') out.reason = String(r.reason).slice(0, 200);
      if ('note' in r && r.note) out.note = String(r.note).slice(0, 200);
      return jsonResponse(code, out);
    }

    if (method !== 'GET' && method !== 'HEAD') {
      return jsonResponse(405, { error: 'method not allowed' });
    }

    if (url.pathname === '/api/sync') {
      return this.servePaged(url.searchParams.get('after'), this.packets);
    }
    if (url.pathname === '/api/refills') {
      const refillRows: { seq: number; packet: Uint8Array }[] = [];
      for (const rf of this.refills) {
        const idx = this.byId.get(rf.id);
        if (idx !== undefined) refillRows.push({ seq: rf.seq, packet: this.packets[idx].packet });
      }
      return this.servePaged(url.searchParams.get('after'), refillRows);
    }
    if (url.pathname === '/api/record') {
      const id = url.searchParams.get('id') ?? '';
      if (!/^[0-9a-f]{64}$/.test(id)) return jsonResponse(400, { error: 'bad record id' });
      const idx = this.byId.get(id);
      if (idx === undefined) return jsonResponse(404, { error: 'not found' });
      return cborResponse(200, method === 'HEAD' ? new Uint8Array(0) : this.packets[idx].packet);
    }
    if (url.pathname === '/api/fixtures') {
      return jsonResponse(200, {
        simulated: true,
        note: 'browser-generated demo identities (ids are authoritative; names are self-asserted)',
        directory: this.directory,
      });
    }
    if (url.pathname === '/api/status') {
      return jsonResponse(200, {
        profile: PROFILE,
        records: this.packets.length,
        identities: this.store.kels.size,
        equivocations: this.store.incidents.size,
        transport: {
          tls: typeof location !== 'undefined' ? location.protocol === 'https:' : true,
          mode: 'static-in-browser-relay',
          note: 'Static demo build: verifying relay runs locally in your browser (IndexedDB); records are not shared with other users',
        },
      });
    }
    return jsonResponse(404, { error: 'not found' });
  };
}

let relayDbPromise: Promise<IDBDatabase> | null = null;

function openRelayDb(): Promise<IDBDatabase> {
  if (!relayDbPromise) {
    relayDbPromise = new Promise((resolve, reject) => {
      const r = indexedDB.open(RELAY_DB_NAME, 1);
      r.onupgradeneeded = () => {
        const d = r.result;
        if (!d.objectStoreNames.contains('packets')) d.createObjectStore('packets', { keyPath: 'seq' });
        if (!d.objectStoreNames.contains('refills')) d.createObjectStore('refills', { keyPath: 'seq' });
        if (!d.objectStoreNames.contains('meta')) d.createObjectStore('meta');
      };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  }
  return relayDbPromise;
}

function idbReq<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

function idbTx(t: IDBTransaction, f: (t: IDBTransaction) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    t.oncomplete = () => resolve();
    t.onerror = () => reject(t.error ?? new Error('relay IDB transaction failed'));
    t.onabort = () => reject(t.error ?? new Error('relay IDB transaction aborted'));
    f(t);
  });
}

const idbRelayPersistence: RelayPersistence = {
  async loadAll() {
    const d = await openRelayDb();
    const tx = d.transaction(['packets', 'refills', 'meta'], 'readonly');
    const [packets, refills, directory] = await Promise.all([
      idbReq(tx.objectStore('packets').getAll()) as Promise<StoredRelayPacket[]>,
      idbReq(tx.objectStore('refills').getAll()) as Promise<StoredRelayRefill[]>,
      idbReq(tx.objectStore('meta').get('directory')) as Promise<DirectoryEntry[] | undefined>,
    ]);
    return { packets, refills, directory: directory ?? [] };
  },
  async saveDelta(packets, refills, directory) {
    const d = await openRelayDb();
    await idbTx(d.transaction(['packets', 'refills', 'meta'], 'readwrite'), (t) => {
      const pStore = t.objectStore('packets');
      const rStore = t.objectStore('refills');
      for (const p of packets) pStore.put(p);
      for (const r of refills) rStore.put(r);
      if (directory !== undefined) t.objectStore('meta').put(directory, 'directory');
    });
  },
};

export async function createBrowserRelay(): Promise<LocalRelay> {
  const relay = new LocalRelay(idbRelayPersistence);
  await relay.init(Date.now(), true);
  return relay;
}

export async function wipeBrowserRelay(): Promise<void> {
  if (relayDbPromise) {
    const d = await relayDbPromise;
    d.close();
    relayDbPromise = null;
  }
  await idbReq(indexedDB.deleteDatabase(RELAY_DB_NAME));
}
