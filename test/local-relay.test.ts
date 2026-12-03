import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LocalRelay, type DirectoryEntry, type RelayPersistence, type StoredRelayPacket, type StoredRelayRefill } from '../src/client/local-relay.ts';
import { syncWithRelay, type SyncState } from '../src/client/client-core.ts';
import { Author, deviceAddBody, newDevice } from '../src/core/author.ts';
import { Store } from '../src/core/store.ts';
import { hex } from '../src/core/bytes.ts';
import { decodePacket, recordId } from '../src/core/protocol.ts';
import type { ClientStorage, HeadRecord, LocalRow, OutboxEntry, PacketRow } from '../src/client/idb.ts';

function memoryClientStorage(): ClientStorage {
  const kv = new Map<string, unknown>();
  const packets: PacketRow[] = [];
  const locals = new Map<string, LocalRow>();
  const heads = new Map<string, HeadRecord>();
  const outbox = new Map<string, OutboxEntry>();
  return {
    async kvGet<T>(k: string) {
      return kv.get(k) as T | undefined;
    },
    async kvSet(k: string, v: unknown) {
      kv.set(k, v);
    },
    async kvDelete(k: string) {
      kv.delete(k);
    },
    async addPacket(bytes: Uint8Array, firstSeen: number, id?: string) {
      packets.push({ id, bytes, firstSeen });
    },
    async upsertPacket(id: string, bytes: Uint8Array, firstSeen: number) {
      const idx = packets.findIndex((p) => p.id === id);
      if (idx >= 0) packets[idx] = { id, bytes, firstSeen: packets[idx].firstSeen };
      else packets.push({ id, bytes, firstSeen });
    },
    async allPackets() {
      return [...packets];
    },
    async putLocal(pk: string, sealed: Uint8Array, v = 2) {
      locals.set(pk, { pk, v, sealed });
    },
    async putLocals(rows, hs) {
      for (const r of rows) locals.set(r.pk, r);
      for (const h of hs) heads.set(h.key, h);
    },
    async allLocal() {
      return [...locals.values()];
    },
    async headGet(key: string) {
      return heads.get(key);
    },
    async headPut(h: HeadRecord) {
      heads.set(h.key, h);
    },
    async headsAll() {
      return [...heads.values()];
    },
    async outboxAll() {
      return [...outbox.values()];
    },
    async outboxUpdate(entry: OutboxEntry) {
      outbox.set(entry.id, entry);
    },
    async outboxDelete(id: string) {
      outbox.delete(id);
    },
    async commitRelayWrite() {},
    async rollbackRelayWrite() {},
    async commitLocalWrite() {},
    async promoteCreation() {},
  };
}

function memoryRelayPersistence(): RelayPersistence {
  const packets = new Map<number, StoredRelayPacket>();
  const refills = new Map<number, StoredRelayRefill>();
  let directory: DirectoryEntry[] = [];
  return {
    async loadAll() {
      return {
        packets: [...packets.values()],
        refills: [...refills.values()],
        directory: [...directory],
      };
    },
    async saveDelta(ps, rs, dir) {
      for (const p of ps) packets.set(p.seq, { ...p });
      for (const r of rs) refills.set(r.seq, { ...r });
      if (dir !== undefined) directory = [...dir];
    },
  };
}

test('LocalRelay: seeds demo town, serves /api/* endpoints, accepts POSTed records, and reloads from persistence', async () => {
  const now = Date.now();
  const persistence = memoryRelayPersistence();
  const relay = new LocalRelay(persistence);
  const seeded = await relay.init(now, true);
  assert.equal(seeded, true);

  // /api/status and /api/fixtures
  const statusRes = await relay.fetcher('/api/status');
  assert.equal(statusRes.status, 200);
  const status = (await statusRes.json()) as { profile: string; records: number; identities: number; transport: { mode: string } };
  assert.equal(status.profile, 'rt-poc-1');
  assert.ok(status.records > 200);
  assert.ok(status.identities >= 40);
  assert.equal(status.transport.mode, 'static-in-browser-relay');

  const fixRes = await relay.fetcher('/api/fixtures');
  assert.equal(fixRes.status, 200);
  const fix = (await fixRes.json()) as { simulated: boolean; directory: DirectoryEntry[] };
  assert.equal(fix.simulated, true);
  assert.ok(fix.directory.some((d) => d.name === 'Ana Ito'));

  // Sync a fresh client against LocalRelay via syncWithRelay
  const clientStore = new Store();
  const clientStorage = memoryClientStorage();
  const syncState: SyncState = {
    store: clientStore,
    storage: clientStorage,
    cursor: 0,
    refillCursor: 0,
    pending: new Map(),
    now: () => now,
    fetcher: relay.fetcher,
  };
  const out = await syncWithRelay(syncState);
  assert.equal(out.error, undefined);
  assert.equal(out.caughtUp, true);
  assert.equal(clientStore.kels.size, relay.store.kels.size);
  assert.ok(syncState.cursor > 200);

  // POST a new identity + device + profile record
  const { author, root, packets: incPackets } = Author.create(now);
  const dev = newDevice('browser', undefined, now);
  const devPkt = author.kel('kel.device_add', deviceAddBody(dev), root, now + 1).packet;
  const profPkt = author.write(dev, 'identity.profile', { name: 'Pages Visitor' }, { now: now + 2 }).packet;

  for (const pkt of [...incPackets, devPkt, profPkt]) {
    const r = await relay.fetcher('/api/records', {
      method: 'POST',
      headers: { 'content-type': 'application/cbor' },
      body: new Uint8Array(pkt),
    });
    assert.equal(r.status, 200);
    const body = (await r.json()) as { status: string };
    assert.equal(body.status, 'accepted');
  }

  // Exact-ID fetch works
  const profId = hex(recordId(decodePacket(profPkt).envelope));
  const recRes = await relay.fetcher(`/api/record?id=${profId}`);
  assert.equal(recRes.status, 200);
  assert.equal((await recRes.arrayBuffer()).byteLength, profPkt.byteLength);

  // Incremental sync picks up the new records
  const out2 = await syncWithRelay(syncState);
  assert.equal(out2.caughtUp, true);
  assert.ok(clientStore.kels.has(author.idHex));

  // Reloading from persistence does NOT re-seed and preserves all records + directory
  const relay2 = new LocalRelay(persistence);
  const seededAgain = await relay2.init(now + 1000, true);
  assert.equal(seededAgain, false);
  assert.ok(relay2.store.kels.has(author.idHex));
  const fix2 = (await (await relay2.fetcher('/api/fixtures')).json()) as { directory: DirectoryEntry[] };
  assert.equal(fix2.directory.length, fix.directory.length);
});
