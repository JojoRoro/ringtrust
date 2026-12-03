// Comprehensive audit verification suite covering council decision 03 findings & rulings.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { Author, deviceAddBody, newDevice, newSigningKeys } from '../src/core/author.ts';
import { fromHex, hex } from '../src/core/bytes.ts';
import { encode, decode } from '../src/core/cbor.ts';
import { Content } from '../src/core/content.ts';
import { runCacheOnly, setBundleCache } from '../src/core/crypto.ts';
import { DAY, Engine } from '../src/core/engine.ts';
import { decodePacket, encodePacket, nextRootCommitment, bundleOf, bundleValue, peekPacketType, recordId, signEnvelope, type Envelope } from '../src/core/protocol.ts';
import { Store } from '../src/core/store.ts';
import { localAad, localSeal } from '../src/core/vault.ts';
import { CircleCache, buildViewInput, successions } from '../src/core/view.ts';
import { validateTlsCredentials } from '../src/server/tls.ts';
import { handleWorkerMessage } from '../src/client/worker.ts';
import type { ClientStorage, HeadRecord, LocalRow, OutboxEntry, PacketRow } from '../src/client/idb.ts';
import {
  assertDurableHeadConsistent,
  buildOutboxEntry,
  exportCanonicalKelContext,
  flushOutboxEntries,
  inspectLoadedClock,
  migrateAndReplayLocals,
  parseSyncPage,
  postAndSettleEntry,
  readBoundedResponse,
  reconcileDurableState,
  replayDurablePackets,
  syncWithRelay,
  validateLocalWriteOnClone,
  verifyImportedKelPacket,
} from '../src/client/client-core.ts';

const NOW = 1_800_000_000_000;

class MemoryClientStorage implements ClientStorage {
  kv = new Map<string, unknown>();
  packets: PacketRow[] = [];
  local = new Map<string, LocalRow>();
  heads = new Map<string, HeadRecord>();
  outbox = new Map<string, OutboxEntry>();
  failNextPacketWrite = false;

  async kvGet<T>(k: string) { return this.kv.get(k) as T | undefined; }
  async kvSet(k: string, v: unknown) { this.kv.set(k, v); }
  async kvDelete(k: string) { this.kv.delete(k); }
  async addPacket(bytes: Uint8Array, firstSeen: number, id?: string) {
    if (this.failNextPacketWrite) { this.failNextPacketWrite = false; throw new Error('simulated IDB write failure'); }
    this.packets.push(id ? { id, bytes, firstSeen } : { bytes, firstSeen });
  }
  async upsertPacket(id: string, bytes: Uint8Array, firstSeen: number) {
    if (this.failNextPacketWrite) { this.failNextPacketWrite = false; throw new Error('simulated IDB write failure'); }
    const existing = this.packets.find((p) => p.id === id);
    if (existing) existing.bytes = bytes;
    else this.packets.push({ id, bytes, firstSeen });
  }
  async allPackets() { return [...this.packets]; }
  async putLocal(pk: string, sealed: Uint8Array, v = 2) { this.local.set(pk, { pk, v, sealed }); }
  async putLocals(rows: { pk: string; sealed: Uint8Array; v: number }[], heads: HeadRecord[]) {
    for (const r of rows) this.local.set(r.pk, r);
    for (const h of heads) this.heads.set(h.key, h);
  }
  async allLocal() { return [...this.local.values()].sort((a, b) => (a.pk < b.pk ? -1 : 1)); }
  async headGet(key: string) { return this.heads.get(key); }
  async headPut(h: HeadRecord) { this.heads.set(h.key, h); }
  async headsAll() { return [...this.heads.values()]; }
  async outboxAll() { return [...this.outbox.values()]; }
  async outboxUpdate(entry: OutboxEntry) { this.outbox.set(entry.id, entry); }
  async outboxDelete(id: string) { this.outbox.delete(id); }
  async commitRelayWrite(
    entry: OutboxEntry,
    expectedPrev: string | null,
    opts?: { recovery?: boolean; expectedHeadId?: string | null; expectedHeadSeq?: number },
  ) {
    const key = `${entry.author}|${entry.device}|${entry.stream}`;
    const cur = this.heads.get(key);
    const curId = cur?.id ?? null;
    const curSeq = cur?.seq ?? 0;
    if (opts?.recovery && entry.stream === 'kel') {
      const expId = opts.expectedHeadId !== undefined ? opts.expectedHeadId : curId;
      const expSeq = opts.expectedHeadSeq !== undefined ? opts.expectedHeadSeq : curSeq;
      if (curId !== expId || curSeq !== expSeq) throw new Error('durable recovery head CAS mismatch');
      this.heads.set(key, { key, id: entry.id, seq: entry.seq, ts: entry.ts });
      this.outbox.set(entry.id, { ...entry, recovery: true, prevHeadId: curId, prevHeadSeq: curSeq, prevHeadTs: cur?.ts ?? 0 });
      return;
    }
    if (curId !== expectedPrev || entry.seq !== curSeq + 1) throw new Error('durable head CAS mismatch');
    this.heads.set(key, { key, id: entry.id, seq: entry.seq, ts: entry.ts });
    this.outbox.set(entry.id, entry);
  }
  async rollbackRelayWrite(entry: OutboxEntry) {
    this.outbox.delete(entry.id);
    const key = `${entry.author}|${entry.device}|${entry.stream}`;
    const cur = this.heads.get(key);
    if (cur && cur.id === entry.id) {
      if (entry.recovery) {
        if (!entry.prevHeadId) this.heads.delete(key);
        else this.heads.set(key, { key, id: entry.prevHeadId, seq: entry.prevHeadSeq ?? 0, ts: entry.prevHeadTs ?? 0 });
      } else if (entry.expectedPrev === null) {
        this.heads.delete(key);
      } else {
        this.heads.set(key, { key, id: entry.expectedPrev, seq: entry.seq - 1, ts: entry.expectedPrevTs ?? 0 });
      }
    }
  }
  async commitLocalWrite(pk: string, sealed: Uint8Array, head: { author: string; device: string; seq: number; ts: number }, expectedPrev: string | null) {
    const key = `${head.author}|${head.device}|local`;
    const cur = this.heads.get(key);
    if ((cur?.id ?? null) !== expectedPrev || head.seq !== (cur?.seq ?? 0) + 1) throw new Error('durable local CAS mismatch');
    this.heads.set(key, { key, id: pk, seq: head.seq, ts: head.ts });
    this.local.set(pk, { pk, v: 2, sealed });
  }
  async promoteCreation(me: unknown, entries: OutboxEntry[], pendingCreation: { identity: string; stage: string }) {
    const last = entries[entries.length - 1];
    const kelKey = `${last.author}||kel`;
    const existingMe = this.kv.get('me');
    const existingPc = this.kv.get('pendingCreation') as { identity?: string; stage?: string } | undefined;
    if (existingMe !== undefined || this.heads.has(kelKey)) throw new Error('identity creation already promoted');
    if (!existingPc || existingPc.stage !== 'awaiting_backup_confirm' || existingPc.identity !== pendingCreation.identity) {
      throw new Error('persisted creation state does not match awaiting_backup_confirm');
    }
    this.kv.set('me', me);
    this.kv.set('pendingCreation', pendingCreation);
    this.heads.set(kelKey, { key: kelKey, id: last.id, seq: last.seq, ts: last.ts });
    for (const e of entries) this.outbox.set(e.id, e);
  }
}

function makeSignedIdentity() {
  const store = new Store();
  const { author, root, next, packets } = Author.create(NOW);
  for (const p of packets) assert.equal(store.admit(p, NOW).status, 'accepted');
  const dev = newDevice('main', undefined, NOW);
  const add = author.kel('kel.device_add', deviceAddBody(dev), root, NOW + 1);
  assert.equal(store.admit(add.packet, NOW).status, 'accepted');
  return { store, author, root, next, dev, kelPackets: [...packets, add.packet] };
}

function resign(packet: Uint8Array, signer: ReturnType<typeof newSigningKeys>) {
  const p = decodePacket(packet);
  const env = signEnvelope({ ...p.envelope, sig: undefined }, signer);
  return { env, id: recordId(env), packet: encodePacket({ envelope: env, payload: p.payload }) };
}

test('NF3 & F5: alias-aware prune/refill, tombstone signed ordering, and circle inner refs[0] check', () => {
  const { store, author, root, dev } = makeSignedIdentity();
  const friend = newDevice('friend', undefined, NOW);
  // Public statement with verified alias
  const r1 = author.write(dev, 'content.review', { subject: 'osm:node/10', rating: 8000, text: 'good', media: [], scopes: ['food'] }, { now: NOW + 2 });
  const r2 = resign(r1.packet, dev.sign);
  assert.equal(store.admit(r1.packet, NOW).status, 'accepted');
  assert.equal((store.admit(r2.packet, NOW) as any).kind, 'alias');

  // Signed ordering: cross-device earlier device or same-device earlier seq cannot tombstone newer record;
  // check by creating a second device added earlier at KEL seq 3 vs device added at KEL seq 4
  const olderDev = newDevice('older', undefined, NOW);
  store.admit(author.kel('kel.device_add', deviceAddBody(olderDev), root, NOW + 3).packet, NOW);
  const newerDev = newDevice('newer', undefined, NOW);
  store.admit(author.kel('kel.device_add', deviceAddBody(newerDev), root, NOW + 4).packet, NOW);
  const targetNew = author.write(newerDev, 'identity.profile', { name: 'Bob' }, { now: NOW + 5 });
  assert.equal(store.admit(targetNew.packet, NOW).status, 'accepted');
  // olderDev (grantSeq 3 < 4) tries to tombstone newerDev's record -> rejected due to signed ordering!
  const badTomb = author.write(olderDev, 'record.tombstone', { target: targetNew.id }, { refs: [targetNew.id], now: NOW + 6 });
  assert.match((store.admit(badTomb.packet, NOW) as any).reason, /signed order/);

  // Tombstone r1 -> pruneStatement strips BOTH r1 and r2!
  const tomb = author.write(dev, 'record.tombstone', { target: r1.id }, { refs: [r1.id], now: NOW + 7 });
  assert.equal(store.admit(tomb.packet, NOW).status, 'accepted');
  const pruned = store.pruneStatement(hex(r1.id));
  assert.equal(pruned.length, 2);
  for (const row of pruned) assert.equal(decodePacket(row.packet).payload, null);
  assert.equal(decodePacket(store.aliases.get(hex(r2.id))!.packet).payload, null);

  // New alias r3 arriving while tombstoned is stored header-only (never leaks withdrawn body)
  const r3 = resign(r1.packet, dev.sign);
  const adm3 = store.admit(r3.packet, NOW) as any;
  assert.equal(adm3.kind, 'alias');
  assert.equal(decodePacket(store.aliases.get(hex(r3.id))!.packet).payload, null);

  // Revoke tombstoning device below tombstone -> tombstone loses eligibility; refill via alias r2 refills primary + all aliases!
  assert.equal(store.admit(author.kel('kel.device_revoke', { device: dev.id, valid_until_seq: 1, head: r1.id }, root, NOW + 8).packet, NOW).status, 'accepted');
  assert.equal(store.ineligibility(store.get(hex(r1.id))!), 'body unavailable');
  const refill = store.admit(r2.packet, NOW + 9) as any;
  assert.equal(refill.status, 'accepted');
  assert.equal(refill.kind, 'refill');
  assert.ok(refill.updated.length >= 3);
  assert.notEqual(store.get(hex(r1.id))!.payload, null);
  assert.notEqual(decodePacket(store.aliases.get(hex(r2.id))!.packet).payload, null);

  // Circle tombstone inner target check against exact outer refs[0], then resolve alias -> target statement
  const { store: cs, author: ca, dev: cd } = makeSignedIdentity();
  const c1 = ca.write(cd, 'trust.edge', { subject: new Uint8Array(32).fill(5), source: 7000, introduce: 0, depth: 0, scopes: ['food'], visibility: 'circle' }, { visibility: 'circle', recipients: [friend.encPublic, cd.encPublic], now: NOW + 10 });
  const c1Alias = resign(c1.packet, cd.sign);
  assert.equal(cs.admit(c1.packet, NOW).status, 'accepted');
  assert.equal((cs.admit(c1Alias.packet, NOW) as any).kind, 'alias');
  // Circle tombstone targeting c1Alias.id in both outer refs[0] and inner payload.target
  const tc = ca.write(cd, 'record.tombstone', { target: c1Alias.id }, { visibility: 'circle', refs: [c1Alias.id], recipients: [friend.encPublic, cd.encPublic], now: NOW + 11 });
  assert.equal(cs.admit(tc.packet, NOW).status, 'accepted');
  const viewWithFriend = buildViewInput(cs, { viewer: ca.idHex, encSecrets: [friend.encSeed] }, NOW + 12);
  assert.ok(!viewWithFriend.records.some((x) => x.id === hex(c1.id)), 'circle tombstone targeting alias removes target statement');

  // Mismatched inner target vs outer refs[0] does NOT confirm removal
  const { store: cs2, author: ca2, dev: cd2 } = makeSignedIdentity();
  const m1 = ca2.write(cd2, 'trust.edge', { subject: new Uint8Array(32).fill(6), source: 7000, introduce: 0, depth: 0, scopes: ['food'], visibility: 'circle' }, { visibility: 'circle', recipients: [friend.encPublic, cd2.encPublic], now: NOW + 10 });
  assert.equal(cs2.admit(m1.packet, NOW).status, 'accepted');
  const badTc = ca2.write(cd2, 'record.tombstone', { target: new Uint8Array(32).fill(99) }, { visibility: 'circle', refs: [m1.id], recipients: [friend.encPublic, cd2.encPublic], now: NOW + 11 });
  assert.equal(cs2.admit(badTc.packet, NOW).status, 'accepted');
  const viewMismatched = buildViewInput(cs2, { viewer: ca2.idHex, encSecrets: [friend.encSeed] }, NOW + 12);
  assert.ok(viewMismatched.records.some((x) => x.id === hex(m1.id)), 'mismatched inner tombstone target must not remove circle record');
});

test('NF4 & F11: equivalent signed IDs in recovery votes, alias links, flag targets (both orders) & immutable alias chains', () => {
  // Build old (2-of-2 guardians G1, G2), newA, newB, plus aliases of old genesis, newA genesis, and succession request
  const g1 = Author.create(NOW); const g1Dev = newDevice('g1', undefined, NOW);
  const g2 = Author.create(NOW); const g2Dev = newDevice('g2', undefined, NOW);
  const old = Author.create(NOW, { m: 2, guardians: [g1.author.identity, g2.author.identity].sort((a, b) => Buffer.compare(a, b)) });
  const oldGen1 = old.packets[0];
  const oldGen2 = resign(oldGen1, old.root);

  const newA = Author.create(NOW); const newADev = newDevice('na', undefined, NOW);
  const newAGen1 = newA.packets[0];
  const newAGen2 = resign(newAGen1, newA.root);

  const addG1 = g1.author.kel('kel.device_add', deviceAddBody(g1Dev), g1.root, NOW + 1);
  const addG2 = g2.author.kel('kel.device_add', deviceAddBody(g2Dev), g2.root, NOW + 1);
  const addNewA = newA.author.kel('kel.device_add', deviceAddBody(newADev), newA.root, NOW + 1);

  const succ1 = newA.author.write(newADev, 'identity.succession', {
    old: old.author.identity, new: newA.author.identity, old_est: old.author.genesis, new_genesis: newAGen1 ? recordId(decodePacket(newAGen1).envelope) : newA.author.genesis, challenge: new Uint8Array(32).fill(1),
  }, { now: NOW + 2 });
  const succ2 = resign(succ1.packet, newADev.sign);

  // G1 votes referencing succ1; G2 votes referencing succ2 (alias of succ1)
  const v1 = g1.author.write(g1Dev, 'identity.recovery_vote', { request: succ1.id }, { now: NOW + 3 });
  const v2 = g2.author.write(g2Dev, 'identity.recovery_vote', { request: succ2.id }, { now: NOW + 4 });

  // Invalid succession request (stale/wrong author) trying to attract a superseding vote from G1
  const fakeSucc = g2.author.write(g2Dev, 'identity.succession', {
    old: old.author.identity, new: newA.author.identity, old_est: old.author.genesis, new_genesis: newA.author.genesis, challenge: new Uint8Array(32).fill(9),
  }, { now: NOW + 5 });
  const fakeVote = g1.author.write(g1Dev, 'identity.recovery_vote', { request: fakeSucc.id }, { now: NOW + 6 });

  // Order A vs Order B (opposite alias arrival orders)
  const storeA = new Store();
  for (const p of [oldGen1, oldGen2.packet, g1.packets[0], addG1.packet, g2.packets[0], addG2.packet, newAGen1, newAGen2.packet, addNewA.packet, succ1.packet, succ2.packet, v1.packet, v2.packet, fakeSucc.packet, fakeVote.packet]) {
    assert.notEqual(storeA.admit(p, NOW).status, 'rejected');
  }
  const storeB = new Store();
  for (const p of [oldGen2.packet, oldGen1, g1.packets[0], addG1.packet, g2.packets[0], addG2.packet, newAGen2.packet, newAGen1, addNewA.packet, succ2.packet, succ1.packet, v1.packet, v2.packet, fakeSucc.packet, fakeVote.packet]) {
    assert.notEqual(storeB.admit(p, NOW).status, 'rejected');
  }

  const resA = successions(storeA, buildViewInput(storeA, { viewer: g1.author.idHex, encSecrets: [] }, NOW + 10).records).filter((x) => !x.problem);
  const resB = successions(storeB, buildViewInput(storeB, { viewer: g1.author.idHex, encSecrets: [] }, NOW + 10).records).filter((x) => !x.problem);
  assert.equal(resA.length, 1);
  assert.equal(resB.length, 1);
  assert.equal(resA[0].certified, true);
  assert.equal(resB[0].certified, true);
  assert.deepEqual(resA[0].votes, resB[0].votes);
  assert.equal(resA[0].votes.length, 2);

  // Competing valid request from newB causes dispute; invalid vote cannot supersede live vote across alias old_est
  const newB = Author.create(NOW); const newBDev = newDevice('nb', undefined, NOW);
  const addNewB = newB.author.kel('kel.device_add', deviceAddBody(newBDev), newB.root, NOW + 1);
  const succB = newB.author.write(newBDev, 'identity.succession', {
    old: old.author.identity, new: newB.author.identity, old_est: oldGen2.id, new_genesis: newB.author.genesis, challenge: new Uint8Array(32).fill(2),
  }, { now: NOW + 7 });
  // G1 votes for succB (referencing oldGen2 alias of same old_est!) -> supersedes G1's vote for succ1!
  const v1Switch = g1.author.write(g1Dev, 'identity.recovery_vote', { request: succB.id }, { now: NOW + 8 });
  for (const p of [newB.packets[0], addNewB.packet, succB.packet, v1Switch.packet]) storeA.admit(p, NOW);
  const afterSwitch = successions(storeA, buildViewInput(storeA, { viewer: g1.author.idHex, encSecrets: [] }, NOW + 10).records).filter((x) => !x.problem);
  // Neither succ1 (now 1/2 votes) nor succB (1/2 votes) is certified because G1's single epoch vote moved!
  assert.ok(afterSwitch.every((s) => !s.certified));
  // If G2 also votes for succB -> succB certified, while succ1 has 0 votes; if G2 kept separate vote -> wait: if G2 stayed on succ1, neither has 2.
  const v2Switch = g2.author.write(g2Dev, 'identity.recovery_vote', { request: succB.id }, { now: NOW + 9 });
  storeA.admit(v2Switch.packet, NOW);
  const certB = successions(storeA, buildViewInput(storeA, { viewer: g1.author.idHex, encSecrets: [] }, NOW + 10).records).find((s) => s.new === newB.author.idHex)!;
  assert.equal(certB.certified, true);

  // Alias link + flag target resolution in both orders & expiry check (F11)
  const viewer = makeSignedIdentity();
  const prin = makeSignedIdentity();
  const alias = makeSignedIdentity();
  const post = viewer.author.write(viewer.dev, 'content.post', { text: 'p', media: [], geo: 'u4pruy', kind: 'news', tags: [], expires_at: NOW + 30 * DAY, claims: [] }, { now: NOW + 1 });
  const postAlias = resign(post.packet, viewer.dev.sign);
  const edgeToPrin = viewer.author.write(viewer.dev, 'trust.edge', { subject: prin.author.identity, source: 9000, introduce: 5000, depth: 2, scopes: ['*'], visibility: 'public' }, { now: NOW + 2 });
  // Principal -> alias circle edge (expires at NOW + 10 * DAY), trust.alias (with alias sig!), trust.alias_accept pointing to alias sig
  const edgePrinAlias = prin.author.write(prin.dev, 'trust.edge', { subject: alias.author.identity, source: 8000, introduce: 0, depth: 0, scopes: ['local-news'], visibility: 'circle', expires_at: NOW + 10 * DAY }, { visibility: 'circle', recipients: [viewer.dev.encPublic, prin.dev.encPublic], now: NOW + 3 });
  const link1 = prin.author.write(prin.dev, 'trust.alias', { alias: alias.author.identity, scope: 'local-news' }, { visibility: 'circle', recipients: [viewer.dev.encPublic, prin.dev.encPublic], now: NOW + 4 });
  const link2 = resign(link1.packet, prin.dev.sign);
  const acc = alias.author.write(alias.dev, 'trust.alias_accept', { link: link2.id }, { visibility: 'circle', recipients: [viewer.dev.encPublic, alias.dev.encPublic], now: NOW + 5 });
  const flagViaAlias = alias.author.write(alias.dev, 'trust.flag', { target_kind: 'record', target: postAlias.id, stance: 'against', reason: 'spam', severity: 3, scope: 'local-news', evidence: [] }, { now: NOW + 6 });

  const s1 = new Store();
  const s2 = new Store();
  for (const p of [...viewer.kelPackets, ...prin.kelPackets, ...alias.kelPackets, post.packet, postAlias.packet, edgeToPrin.packet, edgePrinAlias.packet, link1.packet, link2.packet, acc.packet, flagViaAlias.packet]) s1.admit(p, NOW);
  for (const p of [...viewer.kelPackets, ...prin.kelPackets, ...alias.kelPackets, postAlias.packet, post.packet, edgeToPrin.packet, edgePrinAlias.packet, link2.packet, link1.packet, acc.packet, flagViaAlias.packet]) s2.admit(p, NOW);

  const e1 = new Engine(buildViewInput(s1, { viewer: viewer.author.idHex, encSecrets: [viewer.dev.encSeed] }, NOW + 5 * DAY));
  const e2 = new Engine(buildViewInput(s2, { viewer: viewer.author.idHex, encSecrets: [viewer.dev.encSeed] }, NOW + 5 * DAY));
  assert.equal(e1.flagger(alias.author.idHex, 'local-news'), prin.author.idHex);
  assert.equal(e2.flagger(alias.author.idHex, 'local-news'), prin.author.idHex);
  assert.equal(e1.flagScore('record', hex(post.id), 'local-news').F, e2.flagScore('record', hex(postAlias.id), 'local-news').F);
  assert.ok(e1.flagScore('record', hex(post.id), 'local-news').F > 0);
  // After edgePrinAlias expires (> 10 days), alias attribution must stop!
  const eExpired = new Engine(buildViewInput(s1, { viewer: viewer.author.idHex, encSecrets: [viewer.dev.encSeed] }, NOW + 12 * DAY));
  assert.equal(eExpired.flagger(alias.author.idHex, 'local-news'), alias.author.idHex);
  assert.equal(eExpired.flagScore('record', hex(post.id), 'local-news').F, 0);
});

test('F2 & F3: equivocation onset preservation, fork re-eval, closure ancestor auth, missing heads above N, and gated side effects', () => {
  const { store, author, root, next, dev } = makeSignedIdentity();
  const forkPoint = { ...author.kelHead };
  const badDev = newDevice('bad', undefined, NOW);
  const kBad = author.kel('kel.device_add', deviceAddBody(badDev), root, NOW + 2);
  store.admit(kBad.packet, NOW);

  // Branch 1 (will lose fork): badDev equivocates at seq 1
  const b1 = author.write(badDev, 'identity.profile', { name: 'b1' }, { now: NOW + 3 });
  author.heads.delete(`${hex(badDev.id)}|relay`);
  const b1Alt = author.write(badDev, 'identity.profile', { name: 'b1-alt' }, { now: NOW + 3 });
  store.admit(b1.packet, NOW + 10);
  store.admit(b1Alt.packet, NOW + 10);
  assert.equal(store.incidents.size, 1);

  // Canonical dev equivocates first at seq 3 (observedAt NOW + 20), then smaller fork seq 2 discovered later (NOW + 50)
  // Anchor dev on forkPoint (the surviving canonical branch) while badDev is anchored on kBad (the losing branch).
  author.kelHead = forkPoint;
  const r1 = author.write(dev, 'identity.profile', { name: '1' }, { now: NOW + 4 });
  const r2 = author.write(dev, 'identity.profile', { name: '2' }, { now: NOW + 5 });
  const savedH = new Map(author.heads);
  const r3 = author.write(dev, 'identity.profile', { name: '3' }, { now: NOW + 6 });
  author.heads = new Map(savedH);
  const r3Alt = author.write(dev, 'identity.profile', { name: '3b' }, { now: NOW + 6 });
  author.heads = new Map([[`${hex(dev.id)}|relay`, { id: r1.id, seq: 1, ts: r1.env.ts }]]);
  const r2Alt = author.write(dev, 'identity.profile', { name: '2b' }, { now: NOW + 6 });

  store.admit(r1.packet, NOW + 20);
  store.admit(r2.packet, NOW + 20);
  store.admit(r3.packet, NOW + 20);
  store.admit(r3Alt.packet, NOW + 20);
  const incBefore = store.incidents.get(`${author.idHex}|${hex(dev.id)}`)!;
  assert.equal(incBefore.f, 3);
  assert.equal(incBefore.observedAt, NOW + 20);

  // Discovering smaller fork seq 2 at NOW + 50 updates f -> 2 while preserving original onset NOW + 20!
  store.admit(r2Alt.packet, NOW + 50);
  const incAfter = store.incidents.get(`${author.idHex}|${hex(dev.id)}`)!;
  assert.equal(incAfter.f, 2);
  assert.equal(incAfter.observedAt, NOW + 20);

  // Pre-committed rotation resolves fork away from kBad: badDev's incident drops out without suppressing dev's valid incident!
  author.kelHead = forkPoint;
  const newNext = newSigningKeys();
  const rot = author.kel('kel.rotation', { root: bundleValue(bundleOf(next)), next: nextRootCommitment(bundleOf(newNext)), devices: [deviceAddBody(dev).device], closed: [], recovery: null }, next, NOW + 60);
  assert.equal(store.admit(rot.packet, NOW + 60).status, 'accepted');
  assert.ok(!store.incidents.has(`${author.idHex}|${hex(badDev.id)}`));
  assert.ok(store.incidents.has(`${author.idHex}|${hex(dev.id)}`));

  // Tightened revocation (N=3 then N=1) synced KEL-first: missing historical headers r2, r3 are admitted as evidence!
  const sFresh = new Store();
  const id2 = Author.create(NOW);
  const d2 = newDevice('d2', undefined, NOW);
  const kAdd = id2.author.kel('kel.device_add', deviceAddBody(d2), id2.root, NOW + 1);
  const p1 = id2.author.write(d2, 'identity.profile', { name: 'p1' }, { now: NOW + 2 });
  const p2 = id2.author.write(d2, 'identity.profile', { name: 'p2' }, { now: NOW + 3 });
  const p3 = id2.author.write(d2, 'identity.profile', { name: 'p3' }, { now: NOW + 4 });
  const rev3 = id2.author.kel('kel.device_revoke', { device: d2.id, valid_until_seq: 3, head: p3.id }, id2.root, NOW + 5);
  const rev1 = id2.author.kel('kel.device_revoke', { device: d2.id, valid_until_seq: 1, head: p1.id }, id2.root, NOW + 6);
  for (const k of [id2.packets[0], kAdd.packet, rev3.packet, rev1.packet]) assert.equal(sFresh.admit(k, NOW).status, 'accepted');
  assert.equal(sFresh.admit(p1.packet, NOW).status, 'accepted');
  assert.equal(sFresh.ineligibility(sFresh.get(hex(p1.id))!), 'revocation anchor pending');
  // p2 and p3 are above N=1, yet needed to verify earlier N=3 closure -> accepted as evidence, ineligible for positive trust!
  assert.equal(sFresh.admit(p2.packet, NOW).status, 'accepted');
  assert.equal(sFresh.admit(p3.packet, NOW).status, 'accepted');
  assert.equal(sFresh.ineligibility(sFresh.get(hex(p1.id))!), null);
  assert.equal(sFresh.ineligibility(sFresh.get(hex(p3.id))!), 'beyond revocation cutoff');

  // Closure ancestor on losing KEL branch fails closureHeadsValid
  const f2 = new Store();
  const a4 = Author.create(NOW);
  const d4 = newDevice('d4', undefined, NOW);
  const k4Add = a4.author.kel('kel.device_add', deviceAddBody(d4), a4.root, NOW + 1);
  const fp4 = { ...a4.author.kelHead };
  const k4Lose = a4.author.kel('kel.device_add', deviceAddBody(newDevice('lose', undefined, NOW)), a4.root, NOW + 2);
  f2.admit(a4.packets[0], NOW); f2.admit(k4Add.packet, NOW); f2.admit(k4Lose.packet, NOW);
  const hLose = a4.author.write(d4, 'identity.profile', { name: 'anchored-on-losing' }, { now: NOW + 3 });
  f2.admit(hLose.packet, NOW);
  a4.author.kelHead = fp4;
  const rot4 = a4.author.kel('kel.rotation', { root: bundleValue(bundleOf(a4.next)), next: nextRootCommitment(bundleOf(newSigningKeys())), devices: [deviceAddBody(d4).device], closed: [], recovery: null }, a4.next, NOW + 4);
  f2.admit(rot4.packet, NOW);
  const rev4 = a4.author.kel('kel.device_revoke', { device: d4.id, valid_until_seq: 1, head: hLose.id }, a4.next, NOW + 5);
  f2.admit(rev4.packet, NOW);
  assert.equal(f2.closureHeadsValid(a4.author.idHex, hex(d4.id)), 'revocation head has non-canonical KEL anchor');

  // Pending closure at N=2 followed by tightening to N=1 (H2 missing), then q2a & q2b arrive:
  // seq 2 pair was first observed after N=1 closure -> forensic once H2 validates (no active sanction)!
  const sPend = new Store();
  const ap2 = Author.create(NOW);
  const dp2 = newDevice('dp2', undefined, NOW);
  const k2a = ap2.author.kel('kel.device_add', deviceAddBody(dp2), ap2.root, NOW + 1);
  const q1 = ap2.author.write(dp2, 'identity.profile', { name: 'q1' }, { now: NOW + 2 });
  const sv2 = new Map(ap2.author.heads);
  const q2a = ap2.author.write(dp2, 'identity.profile', { name: 'q2a' }, { now: NOW + 3 });
  ap2.author.heads = new Map(sv2);
  const q2b = ap2.author.write(dp2, 'identity.profile', { name: 'q2b' }, { now: NOW + 3 });
  const rClose2 = ap2.author.kel('kel.device_revoke', { device: dp2.id, valid_until_seq: 2, head: q2a.id }, ap2.root, NOW + 4);
  const rClose1 = ap2.author.kel('kel.device_revoke', { device: dp2.id, valid_until_seq: 1, head: q1.id }, ap2.root, NOW + 5);
  for (const p of [ap2.packets[0], k2a.packet, rClose2.packet, rClose1.packet, q1.packet]) assert.equal(sPend.admit(p, NOW).status, 'accepted');
  assert.equal(sPend.closureHeadsValid(ap2.author.idHex, hex(dp2.id)), 'revocation anchor pending');
  assert.equal(sPend.admit(q2b.packet, NOW + 10).status, 'accepted');
  assert.equal(sPend.admit(q2a.packet, NOW + 10).status, 'accepted');
  assert.equal(sPend.closureHeadsValid(ap2.author.idHex, hex(dp2.id)), null);
  assert.ok(!sPend.incidents.has(`${ap2.author.idHex}|${hex(dp2.id)}`));
});

test('NF7 & F15: Store.headInfo scopes by author+device+stream and refuses forks; CircleCache invalidates on key change', () => {
  const store = new Store();
  const devBundle = newDevice('shared', undefined, NOW);
  const a1 = Author.create(NOW); const a2 = Author.create(NOW);
  for (const p of [...a1.packets, ...a2.packets]) store.admit(p, NOW);
  store.admit(a1.author.kel('kel.device_add', deviceAddBody(devBundle), a1.root, NOW + 1).packet, NOW);
  store.admit(a2.author.kel('kel.device_add', deviceAddBody(devBundle), a2.root, NOW + 1).packet, NOW);
  const rA = a1.author.write(devBundle, 'identity.profile', { name: 'Alice' }, { now: NOW + 2 });
  const rB = a2.author.write(devBundle, 'identity.profile', { name: 'Bob' }, { now: NOW + 2 });
  store.admit(rA.packet, NOW);
  store.admit(rB.packet, NOW);
  assert.equal(store.head(a1.author.idHex, hex(devBundle.id), 'relay')!.idHex, hex(rA.id));
  assert.equal(store.head(a2.author.idHex, hex(devBundle.id), 'relay')!.idHex, hex(rB.id));
  // Fork on a1 -> ambiguous
  a1.author.heads.delete(`${hex(devBundle.id)}|relay`);
  const rAAlt = a1.author.write(devBundle, 'identity.profile', { name: 'Alice2' }, { now: NOW + 3 });
  store.admit(rAAlt.packet, NOW);
  assert.equal(store.headInfo(a1.author.idHex, hex(devBundle.id), 'relay').ambiguous, true);
  assert.throws(() => store.head(a1.author.idHex, hex(devBundle.id), 'relay'));

  // F15: CircleCache invalidation on key change
  const cache = new CircleCache();
  const cEdge = a2.author.write(devBundle, 'trust.edge', { subject: a1.author.identity, source: 8000, introduce: 0, depth: 0, scopes: ['*'], visibility: 'circle' }, { visibility: 'circle', recipients: [devBundle.encPublic], now: NOW + 4 });
  store.admit(cEdge.packet, NOW);
  const wrongKey = new Uint8Array(32).fill(0xaa);
  const vWrong = buildViewInput(store, { viewer: a2.author.idHex, encSecrets: [wrongKey] }, NOW + 5, cache);
  assert.equal(vWrong.records.filter((r) => r.visibility === 'circle').length, 0);
  const vRight = buildViewInput(store, { viewer: a2.author.idHex, encSecrets: [devBundle.encSeed] }, NOW + 5, cache);
  assert.equal(vRight.records.filter((r) => r.visibility === 'circle').length, 1);
});

test('NF1, NF2, F3, F4, F7, F8, F13: v1->v2 migration, dependency-order replay, crash/retry, interrupted creation, read-only unlock, offline KEL, clock check', async () => {
  // 1. Worker identity creation + interrupted creation persistence + resume exact bytes (NF2)
  const storage = new MemoryClientStorage();
  const res = (await handleWorkerMessage({
    id: 1, op: 'createIdentity', devicePass: 'device-passphrase-1234', rootPass: 'root-passphrase-12345', nextPass: 'next-passphrase-12345', label: 'tab1', now: NOW,
  })) as any;
  const entries = (res.packets as Uint8Array[]).map((p) => buildOutboxEntry(p, NOW));
  const me = { id: res.identity, genesis: res.genesis, deviceId: res.deviceId, descriptor: res.descriptor, deviceVault: res.deviceVault };
  await storage.kvSet('pendingCreation', { identity: res.identity, stage: 'awaiting_backup_confirm' });
  await storage.promoteCreation(me, entries, { identity: res.identity, stage: 'publishing' });
  // Stale second tab repeating promoteCreation must fail atomically (finding 3c)!
  await assert.rejects(storage.promoteCreation(me, entries, { identity: res.identity, stage: 'publishing' }), /already promoted/);

  // Simulate crash after inception POST succeeds, before device_add finishes
  let calls = 0;
  const mockFetch = async (_u: string, init?: RequestInit) => {
    calls++;
    const body = init!.body as Uint8Array;
    const id = hex(recordId(decodePacket(body).envelope));
    if (calls === 2) return new Response(JSON.stringify({ error: 'temporary 500' }), { status: 500 });
    return new Response(JSON.stringify({ status: 'accepted', id }), { status: 200 });
  };
  const store1 = new Store();
  await assert.rejects(flushOutboxEntries(storage, store1, () => NOW, mockFetch), /temporary 500/);
  // Exact device_add packet retained in outbox after 500!
  assert.equal((await storage.outboxAll()).length, 1);
  assert.equal(hex((await storage.outboxAll())[0].packet), hex(res.packets[1]));

  // Uncertain outcomes: 409, malformed ack, ID mismatch, local IDB persistence failure must retain outbox!
  const remaining = (await storage.outboxAll())[0];
  await assert.rejects(postAndSettleEntry(remaining, storage, store1, () => NOW, async () => new Response(JSON.stringify({ status: 'pending', missing: {} }), { status: 409 })), /409 pending/);
  assert.equal((await storage.outboxAll()).length, 1);
  await assert.rejects(postAndSettleEntry(remaining, storage, store1, () => NOW, async () => new Response('not-json', { status: 200 })), /malformed/);
  assert.equal((await storage.outboxAll()).length, 1);
  await assert.rejects(postAndSettleEntry(remaining, storage, store1, () => NOW, async () => new Response(JSON.stringify({ status: 'accepted', id: '00'.repeat(32) }), { status: 200 })), /mismatch/);
  assert.equal((await storage.outboxAll()).length, 1);
  storage.failNextPacketWrite = true;
  await assert.rejects(postAndSettleEntry(remaining, storage, store1, () => NOW, async () => new Response(JSON.stringify({ status: 'accepted', id: remaining.id }), { status: 200 })), /IDB write failure/);
  assert.equal((await storage.outboxAll()).length, 1);

  // Successful retry clears outbox AND durably persists packet even when Store already admitted it on attempt 1 (finding 3a)!
  await flushOutboxEntries(storage, store1, () => NOW, async (_u, init) => {
    const id = hex(recordId(decodePacket(init!.body as Uint8Array).envelope));
    return new Response(JSON.stringify({ status: 'accepted', id }), { status: 200 });
  });
  assert.equal((await storage.outboxAll()).length, 0);
  assert.ok((await storage.allPackets()).some((p) => p.id === remaining.id));

  // Two-tab CAS conflict check: Tab 2 cannot sign while durable head ahead or CAS mismatched
  await assert.rejects(
    storage.commitRelayWrite(buildOutboxEntry(res.packets[1], NOW), 'ff'.repeat(32)),
    /durable head CAS mismatch/,
  );

  // Uncertain HTTP 403 retains outbox; definitive 400 status=rejected atomically rolls back seq=1 head!
  const tempSt = new MemoryClientStorage();
  const incEntry = buildOutboxEntry(res.packets[0], NOW);
  await tempSt.commitRelayWrite(incEntry, null);
  await assert.rejects(
    postAndSettleEntry(incEntry, tempSt, new Store(), () => NOW, async () => new Response(JSON.stringify({ error: 'forbidden' }), { status: 403 })),
    /forbidden/,
  );
  assert.equal((await tempSt.outboxAll()).length, 1);
  assert.ok(await tempSt.headGet(`${incEntry.author}||kel`));
  await assert.rejects(
    postAndSettleEntry(incEntry, tempSt, new Store(), () => NOW, async () => new Response(JSON.stringify({ status: 'rejected', reason: 'bad sig' }), { status: 400 })),
    /bad sig/,
  );
  assert.equal((await tempSt.outboxAll()).length, 0);
  assert.equal(await tempSt.headGet(`${incEntry.author}||kel`), undefined);

  // 2. Legacy v1 bare-packet migration & reverse-hash dependency replay (NF1)
  const kel = store1.kels.get(res.identity)!;
  const grant = kel.tipState.devices.get(res.deviceId)!;
  await handleWorkerMessage({ id: 2, op: 'unlock', vault: res.deviceVault, pass: 'device-passphrase-1234', owner: fromHex(res.identity), deviceId: res.deviceId, descriptor: res.descriptor });
  const privPkts: { id: string; packet: Uint8Array }[] = [];
  let prevHead: { id: Uint8Array; seq: number; ts: number } | undefined;
  for (let i = 1; i <= 3; i++) {
    const heads: Record<string, { id: Uint8Array; seq: number; ts: number }> = prevHead ? { [`${res.deviceId}|local`]: prevHead } : {};
    const w = (await handleWorkerMessage({
      id: 10 + i, op: 'write', type: 'trust.edge',
      logical: { subject: new Uint8Array(32).fill(i), source: -5000, introduce: 0, depth: 0, scopes: ['*'], visibility: 'private' },
      visibility: 'private', refs: [], recipients: [], innerRefs: [],
      kelHead: { id: fromHex(kel.tip.id), seq: kel.tip.env.seq, ts: kel.tip.env.ts }, heads, now: NOW + i,
    })) as { packet: Uint8Array; id: string; seq: number; ts: number };
    privPkts.push(w);
    prevHead = { id: fromHex(w.id), seq: w.seq, ts: w.ts };
  }
  // Seed storage with v1 bare packets (no v: 2, outer unauthenticated firstSeen)
  const v1Storage = new MemoryClientStorage();
  for (let i = 0; i < 3; i++) {
    const sealed = (await handleWorkerMessage({ id: 20 + i, op: 'sealLocal', pk: privPkts[i].id, value: privPkts[i].packet })) as Uint8Array;
    v1Storage.local.set(privPkts[i].id, { pk: privPkts[i].id, sealed, firstSeen: NOW + 10 + i });
  }
  const replayStore = new Store();
  for (const p of res.packets) replayStore.admit(p, NOW);
  const mig = await migrateAndReplayLocals(
    v1Storage,
    replayStore,
    (pk, sealed) => handleWorkerMessage({ id: 30, op: 'openLocal', pk, sealed }) as Promise<Uint8Array>,
    (pk, value) => handleWorkerMessage({ id: 31, op: 'sealLocal', pk, value }) as Promise<Uint8Array>,
    () => NOW + 100,
  );
  assert.equal(mig.count, 3);
  assert.equal(mig.migratedV1, 3);
  assert.equal(mig.unauthenticatedLegacyCount, 3);
  // Migrated v2 rows have no plaintext firstSeen on the IDB row and decrypt with firstSeenAuth=false
  for (const row of await v1Storage.allLocal()) {
    assert.equal(row.v, 2);
    assert.equal(row.firstSeen, undefined);
  }
  // Corrupting seq 2 (removing it) causes replay of seq 3 to surface an error rather than silently dropping!
  v1Storage.local.delete(privPkts[1].id);
  const brokenStore = new Store();
  for (const p of res.packets) brokenStore.admit(p, NOW);
  await assert.rejects(
    migrateAndReplayLocals(
      v1Storage,
      brokenStore,
      (pk, sealed) => handleWorkerMessage({ id: 32, op: 'openLocal', pk, sealed }) as Promise<Uint8Array>,
      (pk, value) => handleWorkerMessage({ id: 33, op: 'sealLocal', pk, value }) as Promise<Uint8Array>,
      () => NOW + 100,
    ),
    /incomplete local private log/,
  );

  // 3. Disconnected offline KEL export / sign / import (F8) + Read-only unlock after device closure (F3)
  const ctxBytes = exportCanonicalKelContext(store1, res.identity);
  // Offline sign kel.device_add (zero network calls!)
  const offAdd = (await handleWorkerMessage({
    id: 40, op: 'offlineKelOp', contextBytes: ctxBytes, action: 'device_add',
    rootVault: res.rootVault, rootPass: 'root-passphrase-12345', label: 'offline-dev', newDevicePass: 'offline-dev-passphrase-1234', now: NOW + 200,
  })) as { packet: Uint8Array; id: string; deviceVault: Uint8Array; deviceId: string };
  verifyImportedKelPacket(store1, res.identity, offAdd.packet);
  assert.equal(store1.admit(offAdd.packet, NOW + 200).status, 'accepted');

  // Offline sign kel.device_revoke of original device
  const ctx2 = exportCanonicalKelContext(store1, res.identity);
  const offRev = (await handleWorkerMessage({
    id: 41, op: 'offlineKelOp', contextBytes: ctx2, action: 'device_revoke',
    rootVault: res.rootVault, rootPass: 'root-passphrase-12345', body: { device: fromHex(res.deviceId), valid_until_seq: 0, head: null }, now: NOW + 201,
  })) as { packet: Uint8Array; id: string };
  verifyImportedKelPacket(store1, res.identity, offRev.packet);
  assert.equal(store1.admit(offRev.packet, NOW + 201).status, 'accepted');
  // Also admit revocation in replayStore: read-only unlock still succeeds, retained private history is readable,
  // while unauthenticated migrated v1 timestamps do NOT qualify for positive trust (finding 4)!
  replayStore.admit(offAdd.packet, NOW + 200);
  replayStore.admit(offRev.packet, NOW + 201);
  const closedGrant = replayStore.kels.get(res.identity)!.tipState.devices.get(res.deviceId)!;
  assert.equal(closedGrant.active, false);
  await handleWorkerMessage({ id: 42, op: 'unlock', vault: res.deviceVault, pass: 'device-passphrase-1234', owner: fromHex(res.identity), deviceId: res.deviceId, descriptor: res.descriptor });
  assert.match(replayStore.ineligibility(replayStore.get(privPkts[0].id)!) ?? '', /unauthenticated legacy/);
  assert.equal(replayStore.retainedPrivateRecords(res.identity, res.deviceId).length, 3);
  assert.throws(() => validateLocalWriteOnClone(replayStore, privPkts[0].packet, NOW + 300));

  // Offline sign kel.rotation
  const ctx3 = exportCanonicalKelContext(store1, res.identity);
  const offRot = (await handleWorkerMessage({
    id: 43, op: 'offlineKelOp', contextBytes: ctx3, action: 'rotation',
    nextVault: res.nextVault, nextPass: 'next-passphrase-12345', newRootPass: 'new-root-passphrase-1234', newNextPass: 'new-next-passphrase-1234', now: NOW + 202,
  })) as { packet: Uint8Array; id: string; rootVault: Uint8Array; nextVault: Uint8Array };
  verifyImportedKelPacket(store1, res.identity, offRot.packet);
  assert.equal(store1.admit(offRot.packet, NOW + 202).status, 'accepted');
  void grant;

  // 4. Legacy future clock detection (F13)
  const clk = inspectLoadedClock({ offset: 30 * DAY, last: NOW + 30 * DAY }, NOW);
  assert.ok(clk.needsReconciliation);
});

test('Ruling a, Ruling d, & NF5: streaming bounded sync, parent-on-page-2, refill feed for synced & fresh clients', async () => {
  // Ruling d: post containing "kel.inception" text has outer type "content.post", not "kel.inception"
  const { author, dev } = makeSignedIdentity();
  const post = author.write(dev, 'content.post', { text: 'talking about kel.inception here', media: [], geo: 'u4pruy', kind: 'news', tags: [], expires_at: NOW + DAY, claims: [] }, { now: NOW + 2 });
  assert.equal(peekPacketType(post.packet), 'content.post');

  // Ruling a: readBoundedResponse enforces hard decoded byte bound on streaming body without Content-Length
  const bigStream = new ReadableStream({
    start(c) {
      c.enqueue(new Uint8Array(200_000));
      c.enqueue(new Uint8Array(200_000));
      c.close();
    },
  });
  await assert.rejects(readBoundedResponse(new Response(bigStream), 300_000), /exceeded byte limit/);

  // Cursor contract validation
  assert.throws(() => parseSyncPage(encode({ next: 99, more: false, items: [[1, post.packet]] }), 0), /next !== lastItem\.seq/);
  assert.throws(() => parseSyncPage(encode({ next: 1, more: false, items: [[2, post.packet], [2, post.packet]] }), 0), /non-monotonic/);

  // NF5 + Ruling a multi-page out-of-order sync against an HTTP relay mock
  const { store: relayStore, author: a, root, dev: d } = makeSignedIdentity();
  const r1 = a.write(d, 'content.review', { subject: 'osm:node/1', rating: 7000, text: 'review 1', media: [], scopes: ['food'] }, { now: NOW + 2 });
  const r1Alias = resign(r1.packet, d.sign);
  const tomb = a.write(d, 'record.tombstone', { target: r1.id }, { refs: [r1.id], now: NOW + 3 });
  const r2Child = a.write(d, 'identity.profile', { name: 'after-tomb' }, { now: NOW + 4 });
  for (const p of [r1.packet, r1Alias.packet, tomb.packet, r2Child.packet]) assert.equal(relayStore.admit(p, NOW).status, 'accepted');

  // Put child on page 1 (seq 1..2) BEFORE parent on page 2 (seq 3..5) to verify separated fetchCursor vs verifiedCursor!
  const wireLog: { seq: number; id: string; packet: Uint8Array }[] = [
    { seq: 1, id: hex(recordId(decodePacket(r2Child.packet).envelope)), packet: r2Child.packet }, // out-of-order child on page 1!
    { seq: 2, id: hex(recordId(decodePacket(a.kel('kel.device_add', deviceAddBody(newDevice('x', undefined, NOW)), root, NOW + 5).packet).envelope)), packet: new Uint8Array(0) },
  ];
  wireLog.length = 0;
  // Build clean wireLog: [r2Child, ...kelPackets, r1, r1Alias, tomb]
  const idX = makeSignedIdentity();
  const p1 = idX.author.write(idX.dev, 'content.review', { subject: 'osm:node/5', rating: 8000, text: 'hello', media: [], scopes: ['food'] }, { now: NOW + 2 });
  const p1Alias = resign(p1.packet, idX.dev.sign);
  const p2 = idX.author.write(idX.dev, 'identity.profile', { name: 'child-of-p1' }, { now: NOW + 3 });
  const pTomb = idX.author.write(idX.dev, 'record.tombstone', { target: p1.id }, { refs: [p1.id], now: NOW + 4 });
  const serverStore = new Store();
  for (const p of [...idX.kelPackets, p1.packet, p1Alias.packet, p2.packet, pTomb.packet]) serverStore.admit(p, NOW);
  const serverPruned = serverStore.pruneStatement(hex(p1.id));
  assert.equal(serverPruned.length, 2);
  const serverPackets = new Map<string, Uint8Array>();
  const wireRows: { seq: number; id: string }[] = [
    { seq: 1, id: hex(p2.id) }, // child on page 1!
    { seq: 2, id: hex(recordId(decodePacket(idX.kelPackets[0]).envelope)) },
    { seq: 3, id: hex(recordId(decodePacket(idX.kelPackets[1]).envelope)) },
    { seq: 4, id: hex(p1.id) }, // parent on page 2!
    { seq: 5, id: hex(p1Alias.id) },
    { seq: 6, id: hex(pTomb.id) },
  ];
  serverPackets.set(hex(p2.id), p2.packet);
  serverPackets.set(hex(recordId(decodePacket(idX.kelPackets[0]).envelope)), idX.kelPackets[0]);
  serverPackets.set(hex(recordId(decodePacket(idX.kelPackets[1]).envelope)), idX.kelPackets[1]);
  serverPackets.set(hex(p1.id), serverStore.get(hex(p1.id))!.packet); // pruned!
  serverPackets.set(hex(p1Alias.id), serverStore.aliases.get(hex(p1Alias.id))!.packet); // pruned!
  serverPackets.set(hex(pTomb.id), pTomb.packet);
  const refillRows: { seq: number; id: string }[] = [];

  const srv = http.createServer((req, res) => {
    const u = new URL(req.url!, 'http://127.0.0.1');
    if (u.pathname === '/api/sync') {
      const after = Number(u.searchParams.get('after') ?? '0');
      const slice = wireRows.filter((r) => r.seq > after).slice(0, 2); // 2 items per page
      const next = slice.length ? slice[slice.length - 1].seq : after;
      const more = wireRows.some((r) => r.seq > next);
      res.setHeader('Content-Type', 'application/cbor');
      res.end(encode({ next, more, items: slice.map((r) => [r.seq, serverPackets.get(r.id)!]) }));
      return;
    }
    if (u.pathname === '/api/refills') {
      const after = Number(u.searchParams.get('after') ?? '0');
      const slice = refillRows.filter((r) => r.seq > after).slice(0, 2);
      const next = slice.length ? slice[slice.length - 1].seq : after;
      const more = refillRows.some((r) => r.seq > next);
      res.setHeader('Content-Type', 'application/cbor');
      res.end(encode({ next, more, items: slice.map((r) => [r.seq, serverPackets.get(r.id)!]) }));
      return;
    }
    if (u.pathname === '/api/record') {
      const id = u.searchParams.get('id')!;
      const pkt = serverPackets.get(id);
      res.statusCode = pkt ? 200 : 404;
      res.end(pkt ?? '');
      return;
    }
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as any).port;
  const fetcher = (u: string, init?: RequestInit) => fetch(`http://127.0.0.1:${port}${u}`, init);

  try {
    // Sync Client A (already-synced) across 3 pages where child was on page 1 and parent on page 2
    const cA = { store: new Store(), storage: new MemoryClientStorage(), cursor: 0, refillCursor: 0, pending: new Map(), now: () => NOW + 10, fetcher };
    const outA1 = await syncWithRelay(cA);
    assert.equal(outA1.caughtUp, true);
    assert.equal(cA.cursor, 6);
    assert.equal(cA.store.get(hex(p1.id))!.payload, null); // pruned!

    // Now revoke tombstoning device below tombstone AND refill via alias p1Alias!
    const rev = idX.author.kel('kel.device_revoke', { device: idX.dev.id, valid_until_seq: 1, head: p1.id }, idX.root, NOW + 5);
    assert.equal(serverStore.admit(rev.packet, NOW).status, 'accepted');
    const revId = hex(rev.id);
    serverPackets.set(revId, rev.packet);
    wireRows.push({ seq: 7, id: revId });
    const refRes = serverStore.admit(p1Alias.packet, NOW + 6) as any;
    assert.equal(refRes.kind, 'refill');
    for (const u of refRes.updated) serverPackets.set(u.id, u.packet);
    refillRows.push({ seq: 1, id: hex(p1.id) });

    // Already-synced Client A syncs again and MUST receive the restored body!
    const outA2 = await syncWithRelay(cA);
    assert.equal(outA2.caughtUp, true);
    assert.notEqual(cA.store.get(hex(p1.id))!.payload, null);
    assert.equal((cA.store.get(hex(p1.id))!.payload as any).text, 'hello');

    // Fresh Client B syncs from scratch and ALSO receives the restored body!
    const cB = { store: new Store(), storage: new MemoryClientStorage(), cursor: 0, refillCursor: 0, pending: new Map(), now: () => NOW + 20, fetcher };
    const outB = await syncWithRelay(cB);
    assert.equal(outB.caughtUp, true);
    assert.notEqual(cB.store.get(hex(p1.id))!.payload, null);
    assert.equal((cB.store.get(hex(p1.id))!.payload as any).text, 'hello');
  } finally {
    srv.close();
  }
});

test('F9 & NF6: production-shaped TLS chain (Root -> Inter -> P-256 leaf), SAN-only DNS/IP, validity bounds, non-P-256 rejection, TLS 1.3 handshake & health check', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-tls-test-'));
  const ossl = (...args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
  try {
    // 1. Independent P-256 Root CA -> Intermediate CA -> Leaf (DNS:localhost, IP:127.0.0.1)
    ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'root.key');
    ossl('req', '-x509', '-new', '-key', 'root.key', '-sha256', '-days', '30', '-subj', '/CN=Ringtrust Test Root', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-out', 'root.crt');

    ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'inter.key');
    ossl('req', '-new', '-key', 'inter.key', '-subj', '/CN=Ringtrust Test Intermediate', '-out', 'inter.csr');
    fs.writeFileSync(path.join(dir, 'inter.ext'), 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n');
    ossl('x509', '-req', '-in', 'inter.csr', '-CA', 'root.crt', '-CAkey', 'root.key', '-CAcreateserial', '-sha256', '-days', '30', '-extfile', 'inter.ext', '-out', 'inter.crt');

    ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf.key');
    ossl('req', '-new', '-key', 'leaf.key', '-subj', '/CN=wrong.example.com', '-out', 'leaf.csr');
    fs.writeFileSync(path.join(dir, 'leaf.ext'), 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n');
    ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'inter.crt', '-CAkey', 'inter.key', '-CAcreateserial', '-sha256', '-days', '30', '-extfile', 'leaf.ext', '-out', 'leaf.crt');

    const chainPem = Buffer.concat([fs.readFileSync(path.join(dir, 'leaf.crt')), fs.readFileSync(path.join(dir, 'inter.crt'))]);
    const leafKey = fs.readFileSync(path.join(dir, 'leaf.key'));
    const rootPem = fs.readFileSync(path.join(dir, 'root.crt'));

    // Production chain passes DNS SAN, IP SAN, P-256/SHA-256, and chain verification
    const valid = validateTlsCredentials({ certBuf: chainPem, keyBuf: leafKey, origin: 'https://localhost:8443', caBuf: rootPem });
    assert.equal(valid.info.chainLength, 2);
    assert.equal(valid.info.curve, 'prime256v1');
    assert.equal(valid.info.signatureAlgorithm, 'ecdsa-with-SHA256');
    validateTlsCredentials({ certBuf: chainPem, keyBuf: leafKey, origin: 'https://127.0.0.1:8443', caBuf: rootPem });

    // SAN mismatch (even if CN were matched, SAN-only refuses)
    assert.throws(() => validateTlsCredentials({ certBuf: chainPem, keyBuf: leafKey, origin: 'https://wrong.example.com:8443' }), /SAN does not cover/);

    // CN-only cert (no SAN) must fail!
    ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'nosan.key');
    ossl('req', '-x509', '-new', '-key', 'nosan.key', '-sha256', '-days', '5', '-subj', '/CN=localhost', '-out', 'nosan.crt');
    assert.throws(() => validateTlsCredentials({ certBuf: fs.readFileSync(path.join(dir, 'nosan.crt')), keyBuf: fs.readFileSync(path.join(dir, 'nosan.key')), origin: 'https://localhost:8443' }), /SAN/);

    // Non-P-256 (P-384) must fail closed (both as served leaf and as external RT_TLS_CA)!
    ossl('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'p384.key');
    ossl('req', '-x509', '-new', '-key', 'p384.key', '-sha384', '-days', '5', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-out', 'p384.crt');
    assert.throws(() => validateTlsCredentials({ certBuf: fs.readFileSync(path.join(dir, 'p384.crt')), keyBuf: fs.readFileSync(path.join(dir, 'p384.key')), origin: 'https://localhost:8443' }), /prime256v1/);
    // External RT_TLS_CA with P-384 signing a P-256 leaf must fail profile check (finding 7)!
    ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'p384leaf.key');
    ossl('req', '-new', '-key', 'p384leaf.key', '-subj', '/CN=localhost', '-out', 'p384leaf.csr');
    ossl('x509', '-req', '-in', 'p384leaf.csr', '-CA', 'p384.crt', '-CAkey', 'p384.key', '-CAcreateserial', '-sha256', '-days', '5', '-extfile', 'leaf.ext', '-out', 'p384leaf.crt');
    assert.throws(
      () => validateTlsCredentials({ certBuf: fs.readFileSync(path.join(dir, 'p384leaf.crt')), keyBuf: fs.readFileSync(path.join(dir, 'p384leaf.key')), origin: 'https://localhost:8443', caBuf: fs.readFileSync(path.join(dir, 'p384.crt')) }),
      /CA certificate key is ec:secp384r1/,
    );
    // Self-issued served top cert must NOT skip RT_TLS_CA verification (finding 7)!
    ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'self.key');
    ossl('req', '-x509', '-new', '-key', 'self.key', '-sha256', '-days', '5', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-out', 'self.crt');
    assert.throws(
      () => validateTlsCredentials({ certBuf: fs.readFileSync(path.join(dir, 'self.crt')), keyBuf: fs.readFileSync(path.join(dir, 'self.key')), origin: 'https://localhost:8443', caBuf: rootPem }),
      /failed verification against RT_TLS_CA/,
    );

    // Not-before check (validFrom in future) and not-after check (expired)
    const futureNow = Date.now() - 10 * DAY * 365; // before validFrom
    assert.throws(() => validateTlsCredentials({ certBuf: chainPem, keyBuf: leafKey, origin: 'https://localhost:8443', nowMs: futureNow }), /not yet valid/);
    const pastNow = Date.now() + 365 * DAY; // after validTo
    assert.throws(() => validateTlsCredentials({ certBuf: chainPem, keyBuf: leafKey, origin: 'https://localhost:8443', nowMs: pastNow }), /expired/);

    // Broken intermediate chain signature rejected
    const badChain = Buffer.concat([fs.readFileSync(path.join(dir, 'leaf.crt')), fs.readFileSync(path.join(dir, 'nosan.crt'))]);
    assert.throws(() => validateTlsCredentials({ certBuf: badChain, keyBuf: leafKey, origin: 'https://localhost:8443' }), /issuer|signature/);

    // Live HTTPS server with leaf+intermediate + independent CA healthcheck + TLS 1.3 X25519MLKEM768/X25519/TLS 1.2 refusal
    const srv = https.createServer(
      { cert: chainPem, key: leafKey, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ciphers: 'TLS_AES_256_GCM_SHA384', ecdhCurve: 'X25519MLKEM768:X25519', sigalgs: 'ecdsa_secp256r1_sha256' },
      (_req, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true}'); },
    );
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const port = (srv.address() as any).port;
    try {
      const runHc = (extraEnv: Record<string, string>) =>
        new Promise<number>((resolve, reject) => {
          const ch = spawn(process.execPath, ['src/server/healthcheck.ts'], { env: { ...process.env, ...extraEnv } });
          ch.on('error', reject);
          ch.on('exit', (code) => resolve(code ?? 1));
        });
      // Health check with RT_TLS_CA=root.crt (and RT_TLS_CERT=leaf+inter) MUST pass (exit 0)
      assert.equal(await runHc({ RT_PORT: String(port), RT_ORIGIN: `https://localhost:${port}`, RT_TLS_CERT: path.join(dir, 'leaf.crt'), RT_TLS_CA: path.join(dir, 'root.crt') }), 0);

      // Health check WITHOUT RT_TLS_CA (untrusted root) MUST fail (exit 1)
      assert.equal(await runHc({ RT_PORT: String(port), RT_ORIGIN: `https://localhost:${port}`, RT_TLS_CERT: path.join(dir, 'leaf.crt') }), 1);

      // TLS 1.3 X25519 check and TLS 1.2 refusal
      await new Promise<void>((resolve, reject) => {
        const s = tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca: rootPem, ecdhCurve: 'X25519' }, () => {
          try {
            assert.equal(s.getProtocol(), 'TLSv1.3');
            assert.equal(s.getCipher().name, 'TLS_AES_256_GCM_SHA384');
            s.destroy();
            resolve();
          } catch (e) { s.destroy(); reject(e); }
        });
        s.on('error', reject);
      });
      await assert.rejects(
        new Promise((resolve, reject) => {
          const s = tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca: rootPem, maxVersion: 'TLSv1.2' }, () => resolve(s));
          s.on('error', reject);
        }),
      );
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Decision 04 F1 & F2: 3-candidate KEL reorg equivocation survival, closure-prefix expiry membership, and consistent Store/View lockout', () => {
  // 1. Finding 1: 3-candidate equivocation (a, b, c) where a loses its KEL anchor -> (b, c) MUST survive with exact onset!
  const { store, author, root, next, dev } = makeSignedIdentity();
  const baseTip = author.kelHead;
  // Branch 1 (compromised root adds dummy device -> seq 3a); candidate a anchored to seq 3a
  const dummy = newDevice('dummy', undefined, NOW);
  const b1 = author.kel('kel.device_add', deviceAddBody(dummy), root, NOW + 2);
  assert.equal(store.admit(b1.packet, NOW + 2).status, 'accepted');
  const a1 = author.write(dev, 'identity.profile', { name: 'cand-A' }, { now: NOW + 3 });
  assert.equal(store.admit(a1.packet, NOW + 10).status, 'accepted');

  // Candidates b and c anchored to undisputed seq 2 (baseTip)
  const devId = hex(dev.id);
  const authorB = new Author(author.identity, baseTip, fromHex(hex(author.kelHead.id)));
  const bRec = authorB.write(dev, 'identity.profile', { name: 'cand-B' }, { now: NOW + 4 });
  const authorC = new Author(author.identity, baseTip, fromHex(hex(author.kelHead.id)));
  const cRec = authorC.write(dev, 'identity.profile', { name: 'cand-C' }, { now: NOW + 5 });
  assert.equal(store.admit(bRec.packet, NOW + 20).status, 'accepted');
  assert.equal(store.admit(cRec.packet, NOW + 30).status, 'accepted');
  assert.ok(store.incidents.has(`${hex(author.identity)}|${devId}`));

  // Now root rotates from baseTip (seq 2), resolving fork and making b1 (a1's anchor) non-canonical!
  const next2 = newSigningKeys();
  const rotAuthor = new Author(author.identity, baseTip, baseTip.id);
  const rot = rotAuthor.kel(
    'kel.rotation',
    { root: bundleValue(bundleOf(next)), next: nextRootCommitment(bundleOf(next2)), devices: [store.kels.get(hex(author.identity))!.nodes.get(hex(baseTip.id))!.state.devices.get(devId)!.desc].map((d) => ({ sign: bundleValue(d.sign), enc: d.enc, label: d.label, caps: d.caps, expires_at: d.expires_at })), closed: [], recovery: null },
    next,
    NOW + 40,
  );
  assert.equal(store.admit(rot.packet, NOW + 40).status, 'accepted');
  assert.equal(store.kels.get(hex(author.identity))!.isCanonical(hex(b1.id)), false);
  // (b, c) MUST still produce an active incident with observedAt = NOW + 30!
  const surviving = store.incidents.get(`${hex(author.identity)}|${devId}`);
  assert.ok(surviving, 'surviving canonical conflict (b, c) must not disappear after KEL reorg');
  assert.equal(surviving!.observedAt, NOW + 30);
  assert.deepEqual([surviving!.left, surviving!.right].sort(), [hex(bRec.id), hex(cRec.id)].sort());

  // 2. Finding 2: Post-expiry header NOT on a timely closure prefix cannot qualify for trust or equivocation;
  //    post-expiry header ON a timely closure prefix qualifies only while that closure remains canonical!
  const s2 = new Store();
  const { author: a2, root: r2, next: n2, packets: p2 } = Author.create(NOW);
  for (const p of p2) assert.equal(s2.admit(p, NOW).status, 'accepted');
  const expAt = NOW + 1000;
  const d2 = newDevice('short', undefined, NOW, 1000);
  const add2 = a2.kel('kel.device_add', deviceAddBody(d2), r2, NOW + 1);
  assert.equal(s2.admit(add2.packet, NOW + 1).status, 'accepted');
  const tipBeforeClose = a2.kelHead;

  const good1 = a2.write(d2, 'identity.profile', { name: 'good-1' }, { now: NOW + 2 });
  const good2 = a2.write(d2, 'identity.profile', { name: 'good-2' }, { now: NOW + 3 });
  // Alternate rogue seq 1 NOT on good2's prefix
  const altAuthor = new Author(a2.identity, tipBeforeClose, tipBeforeClose.id);
  const rogue1 = altAuthor.write(d2, 'identity.profile', { name: 'rogue-1' }, { now: NOW + 4 });

  // Closure observed BEFORE expiry (NOW + 50 <= expAt), pinning good2 (seq 2)
  const closeEv = a2.kel('kel.device_revoke', { device: d2.id, valid_until_seq: 2, head: good2.id }, r2, NOW + 50);
  assert.equal(s2.admit(closeEv.packet, NOW + 50).status, 'accepted');

  // Now AFTER expiry (NOW + 5000 > expAt), admit good1 -> staged pending closure head, not yet eligible
  assert.equal(s2.admit(good1.packet, NOW + 5000).status, 'accepted');
  assert.match(s2.ineligibility(s2.get(hex(good1.id))!) ?? '', /expired/);

  // Rogue post-expiry record at seq 1 arrives while closure head is pending -> staged, NOT eligible, NOT equivocation!
  assert.equal(s2.admit(rogue1.packet, NOW + 5001).status, 'accepted');
  assert.equal(s2.incidents.size, 0);

  // Now good2 (exact closure head) arrives post-expiry -> good1 & good2 become eligible, rogue1 remains ineligible & zero incident!
  assert.equal(s2.admit(good2.packet, NOW + 5002).status, 'accepted');
  assert.equal(s2.ineligibility(s2.get(hex(good1.id))!), null);
  assert.equal(s2.ineligibility(s2.get(hex(good2.id))!), null);
  assert.match(s2.ineligibility(s2.get(hex(rogue1.id))!) ?? '', /expired|not on anchored prefix/);
  assert.equal(s2.incidents.size, 0);

  // If a subsequent rotation from tipBeforeClose removes closeEv from canonical KEL, good1 & good2 lose their time authority immediately!
  const n2b = newSigningKeys();
  const rot2Author = new Author(a2.identity, tipBeforeClose, tipBeforeClose.id);
  const rot2 = rot2Author.kel(
    'kel.rotation',
    { root: bundleValue(bundleOf(n2)), next: nextRootCommitment(bundleOf(n2b)), devices: [{ sign: bundleValue(d2.desc.sign), enc: d2.desc.enc, label: d2.desc.label, caps: d2.desc.caps, expires_at: d2.desc.expires_at }], closed: [], recovery: null },
    n2,
    NOW + 5100,
  );
  assert.equal(s2.admit(rot2.packet, NOW + 5100).status, 'accepted');
  assert.match(s2.ineligibility(s2.get(hex(good1.id))!) ?? '', /expired/);
  assert.match(s2.ineligibility(s2.get(hex(good2.id))!) ?? '', /expired/);

  // 3. Finding 2: Equivocation lockout applies consistently to BOTH relay and local streams until a validated N < f closure clears it.
  const s3 = new Store();
  const { author: a3, root: r3, packets: p3 } = Author.create(NOW);
  for (const p of p3) s3.admit(p, NOW);
  const d3 = newDevice('eqdev', undefined, NOW);
  s3.admit(a3.kel('kel.device_add', deviceAddBody(d3), r3, NOW + 1).packet, NOW + 1);
  const priv = a3.write(d3, 'trust.edge', { subject: new Uint8Array(32).fill(9), source: 8000, introduce: 0, depth: 0, scopes: ['*'], visibility: 'private' }, { visibility: 'private', now: NOW + 2 });
  assert.equal(s3.admit(priv.packet, NOW + 2, { allowLocal: true }).status, 'accepted');
  const eq1 = a3.write(d3, 'identity.profile', { name: 'v1' }, { now: NOW + 3 });
  const a3b = new Author(a3.identity, a3.kelHead, a3.kelHead.id);
  const eq2 = a3b.write(d3, 'identity.profile', { name: 'v2' }, { now: NOW + 4 });
  s3.admit(eq1.packet, NOW + 3);
  s3.admit(eq2.packet, NOW + 4);
  // Open equivocation locks out local stream for positive trust too, while retainedPrivateRecords still exposes history!
  assert.equal(s3.ineligibility(s3.get(hex(priv.id))!), 'equivocation lockout');
  assert.equal(s3.retainedPrivateRecords(hex(a3.identity), hex(d3.id)).length, 1);
  const viOpen = buildViewInput(s3, { viewer: hex(a3.identity), encSecrets: [] }, NOW + 10);
  assert.equal(viOpen.equivocations[0].open, true);
  // Closing with N=0 (< f=1) clears lockout in BOTH Store and View!
  s3.admit(a3.kel('kel.device_revoke', { device: d3.id, valid_until_seq: 0, head: null }, r3, NOW + 5).packet, NOW + 5);
  assert.equal(s3.ineligibility(s3.get(hex(priv.id))!), null);
  const viClosed = buildViewInput(s3, { viewer: hex(a3.identity), encSecrets: [] }, NOW + 10);
  assert.equal(viClosed.equivocations[0].open, false);
});

test('Decision 04 F3, F4, F5, F6, F8, F10: pre-v3 head backfill, 409 sync recovery, rejected cursor, frozen-KEL recovery rotation, alias pruning upgrade, preflight no-point-check, delivery-order-independent content', async () => {
  // 1. Finding 3b & 3d: Pre-v3 upgrade head backfill + fixed-point boot replay + 409 triggers onPending sync + rejected row holds cursor!
  const { store: s, author, root, next, dev, kelPackets } = makeSignedIdentity();
  const identHex = hex(author.identity);
  const devHex = hex(dev.id);
  const storage = new MemoryClientStorage();
  // Store packets out-of-order in IDB (device_add BEFORE inception) with stale cursor!
  await storage.addPacket(kelPackets[1], NOW + 1, hex(recordId(decodePacket(kelPackets[1]).envelope)));
  await storage.addPacket(kelPackets[0], NOW, hex(recordId(decodePacket(kelPackets[0]).envelope)));
  await storage.kvSet('cursor', 10);
  const bootStore = new Store();
  const rep = await replayDurablePackets(storage, bootStore);
  assert.equal(rep.unresolved, 0);
  assert.equal(bootStore.kels.get(identHex)!.canonical.length, 2);
  // Pre-v3 storage has empty heads table -> reconcileDurableState backfills KEL head so CAS succeeds!
  assert.equal(await storage.headGet(`${identHex}||kel`), undefined);
  await reconcileDurableState(storage, bootStore, identHex, devHex, () => NOW + 2);
  assert.equal((await storage.headGet(`${identHex}||kel`))?.seq, 2);

  // Sync with a rejected row at seq 2 must NOT advance cursor past seq 1!
  const syncSt = new MemoryClientStorage();
  const badBytes = encode({ envelope: {}, payload: null });
  const syncObj = {
    store: new Store(),
    storage: syncSt,
    cursor: 0,
    refillCursor: 0,
    pending: new Map<number, Uint8Array>(),
    rejected: new Map<number, { packet: Uint8Array; reason: string }>(),
    now: () => NOW,
    fetcher: async (url: string) => {
      if (url.startsWith('/api/sync')) {
        return new Response(encode({ next: 2, more: false, items: [[1, kelPackets[0]], [2, badBytes]] }) as BodyInit, { status: 200 });
      }
      return new Response(encode({ next: 0, more: false, items: [] }) as BodyInit, { status: 200 });
    },
  };
  const syncOut = await syncWithRelay(syncObj);
  assert.equal(syncOut.caughtUp, false);
  assert.equal(syncObj.cursor, 1);
  assert.equal(syncObj.rejected.size, 1);

  // 409 pending during flushOutboxEntries invokes onPending sync callback and retries cleanly!
  let flushed409 = 0;
  let onPendingCalled = 0;
  const postRec = author.write(dev, 'identity.profile', { name: 'alice' }, { now: NOW + 5 });
  const entry = buildOutboxEntry(postRec.packet, NOW + 5);
  await storage.commitRelayWrite(entry, null);
  await flushOutboxEntries(
    storage,
    bootStore,
    () => NOW + 5,
    async () => {
      flushed409++;
      if (flushed409 === 1) return new Response(JSON.stringify({ status: 'pending', missing: {} }), { status: 409 });
      return new Response(JSON.stringify({ status: 'accepted', id: entry.id }), { status: 200 });
    },
    { onPending: async () => { onPendingCalled++; return true; } },
  );
  assert.equal(onPendingCalled, 1);
  assert.equal((await storage.outboxAll()).length, 0);

  // 2. Finding 4: Failed local replay leaves legacy storage UNMODIFIED, and validateLocalWriteOnClone handles KEL aliases!
  const kelAddAlias = resign(kelPackets[1], root);
  assert.equal((bootStore.admit(kelAddAlias.packet, NOW + 3) as any).kind, 'alias');
  const aliasAuthor = new Author(author.identity, { id: kelAddAlias.id, seq: 2, ts: NOW + 1 }, kelAddAlias.id);
  const privOnAlias = aliasAuthor.write(dev, 'trust.edge', { subject: new Uint8Array(32).fill(7), source: 5000, introduce: 0, depth: 0, scopes: ['*'], visibility: 'private' }, { visibility: 'private', now: NOW + 6 });
  validateLocalWriteOnClone(bootStore, privOnAlias.packet, NOW + 6); // must succeed using exact KEL alias!

  const brokenV1 = new MemoryClientStorage();
  const sealedOnlySeq2 = localSeal(dev.storeKey, localAad(author.identity, dev.id, 'local', hex(privOnAlias.id)), privOnAlias.packet);
  // Make seq=2 without seq=1
  const privSeq2 = aliasAuthor.write(dev, 'trust.edge', { subject: new Uint8Array(32).fill(8), source: 5000, introduce: 0, depth: 0, scopes: ['*'], visibility: 'private' }, { visibility: 'private', now: NOW + 7 });
  const sealedSeq2 = localSeal(dev.storeKey, localAad(author.identity, dev.id, 'local', hex(privSeq2.id)), privSeq2.packet);
  brokenV1.local.set(hex(privSeq2.id), { pk: hex(privSeq2.id), sealed: sealedSeq2, firstSeen: NOW + 7 });
  await assert.rejects(
    migrateAndReplayLocals(
      brokenV1,
      bootStore,
      async (pk, sealed) => {
        const { localOpen } = await import('../src/core/vault.ts');
        return localOpen(dev.storeKey, localAad(author.identity, dev.id, 'local', pk), sealed);
      },
      async (pk, val) => localSeal(dev.storeKey, localAad(author.identity, dev.id, 'local', pk), val),
      () => NOW + 100,
    ),
    /incomplete local private log/,
  );
  // Legacy row must NOT have been mutated to v2 before validation failed!
  assert.equal(brokenV1.local.get(hex(privSeq2.id))!.v, undefined);
  void sealedOnlySeq2;

  // 3. Finding 5: Recovery rotation from a FROZEN KEL (export includes aliases & fork branches; worker signs & confirms; import & recovery CAS succeed)!
  const workerRes = (await handleWorkerMessage({
    id: 100, op: 'createIdentity', devicePass: 'dev-pass-123456', rootPass: 'root-pass-123456', nextPass: 'next-pass-123456', label: 'main', now: NOW,
  })) as any;
  const fStore = new Store();
  for (const p of workerRes.packets as Uint8Array[]) assert.equal(fStore.admit(p, NOW).status, 'accepted');
  const fCtxLinear = exportCanonicalKelContext(fStore, workerRes.identity);
  // Create two competing branches from seq 2 using root key -> FROZEN KEL!
  const fBranchA = (await handleWorkerMessage({
    id: 101, op: 'offlineKelOp', contextBytes: fCtxLinear, action: 'device_add',
    rootVault: workerRes.rootVault, rootPass: 'root-pass-123456', label: 'branch-A', newDevicePass: 'branch-a-pass-1234', now: NOW + 10,
  })) as any;
  const fBranchB = (await handleWorkerMessage({
    id: 102, op: 'offlineKelOp', contextBytes: fCtxLinear, action: 'device_add',
    rootVault: workerRes.rootVault, rootPass: 'root-pass-123456', label: 'branch-B', newDevicePass: 'branch-b-pass-1234', now: NOW + 11,
  })) as any;
  assert.equal(fStore.admit(fBranchA.packet, NOW + 10).status, 'accepted');
  assert.equal(fStore.admit(fBranchB.packet, NOW + 11).status, 'accepted');
  assert.equal(fStore.kels.get(workerRes.identity)!.fork.kind, 'frozen');

  // Export frozen KEL context -> MUST include fork branches so offline signer sees frozen state & refuses device_add, while allowing rotation!
  const frozenCtx = exportCanonicalKelContext(fStore, workerRes.identity);
  await assert.rejects(
    handleWorkerMessage({
      id: 103, op: 'offlineKelOp', contextBytes: frozenCtx, action: 'device_add',
      rootVault: workerRes.rootVault, rootPass: 'root-pass-123456', label: 'blocked', newDevicePass: 'blocked-pass-1234', now: NOW + 12,
    }),
    /frozen/,
  );
  const offRecovery = (await handleWorkerMessage({
    id: 104, op: 'offlineKelOp', contextBytes: frozenCtx, action: 'rotation',
    nextVault: workerRes.nextVault, nextPass: 'next-pass-123456', newRootPass: 'new-root-pass-1234', newNextPass: 'new-next-pass-1234', now: NOW + 13,
  })) as any;
  // Backup confirmation works offline (with explicit owner, no unlocked device required)
  await handleWorkerMessage({ id: 105, op: 'lock' });
  assert.equal(
    await handleWorkerMessage({
      id: 106, op: 'confirmRotation', owner: fromHex(workerRes.identity), packet: offRecovery.packet,
      rootVault: offRecovery.rootVault, rootPass: 'new-root-pass-1234', nextVault: offRecovery.nextVault, nextPass: 'new-next-pass-1234',
    }),
    true,
  );
  // Import verification + durable recovery head CAS succeed on the frozen KEL!
  const impInfo = verifyImportedKelPacket(fStore, workerRes.identity, offRecovery.packet);
  assert.equal(impInfo.isRecovery, true);
  const fStorage = new MemoryClientStorage();
  await fStorage.headPut({ key: `${workerRes.identity}||kel`, id: fBranchA.id, seq: 3, ts: NOW + 10 });
  await assertDurableHeadConsistent(fStorage, fStore, workerRes.identity, '', 'kel', { allowRecoveryRotation: true });
  const recEntry = buildOutboxEntry(offRecovery.packet, NOW + 13);
  await fStorage.commitRelayWrite(recEntry, recEntry.expectedPrev, { recovery: true, expectedHeadId: fBranchA.id, expectedHeadSeq: 3 });
  assert.equal((await fStorage.headGet(`${workerRes.identity}||kel`))!.id, offRecovery.id);
  assert.equal(fStore.admit(offRecovery.packet, NOW + 13).status, 'accepted');
  assert.equal(fStore.kels.get(workerRes.identity)!.fork.kind, 'resolved');

  // 4. Finding 6: Legacy Decision 03 DB with already-pruned primary + full alias -> pruneStatement strips alias; refill returns submitted exact ID!
  const upgStore = new Store();
  for (const p of kelPackets) upgStore.admit(p, NOW);
  assert.equal(upgStore.admit(postRec.packet, NOW + 5).status, 'accepted');
  const subj = author.write(dev, 'content.review', { subject: 'osm:node/99', rating: 9000, text: 'secret', media: [], scopes: ['food'] }, { now: NOW + 20 });
  const subjAlias = resign(subj.packet, dev.sign);
  const subjPruned = encodePacket({ envelope: decodePacket(subj.packet).envelope, payload: null });
  const subjTomb = author.write(dev, 'record.tombstone', { target: subj.id }, { refs: [subj.id], now: NOW + 21 });
  assert.equal(upgStore.admit(subjPruned, NOW + 20, { sync: true }).status, 'accepted');
  assert.equal(upgStore.admit(subjAlias.packet, NOW + 20, { sync: true }).status, 'accepted');
  assert.equal(upgStore.admit(subjTomb.packet, NOW + 21, { sync: true }).status, 'accepted');
  const reconciled = upgStore.recomputePruning();
  assert.ok(reconciled.some((u) => u.id === hex(subjAlias.id) && decodePacket(u.packet).payload === null));
  assert.equal(decodePacket(upgStore.aliases.get(hex(subjAlias.id))!.packet).payload, null);
  // Revoke tombstone -> refill via alias ID returns submitted exact alias ID!
  const cut = author.kel('kel.device_revoke', { device: dev.id, valid_until_seq: subj.env.seq, head: subj.id }, root, NOW + 22);
  assert.equal(upgStore.admit(cut.packet, NOW + 22).status, 'accepted');
  const refillRes = upgStore.admit(subjAlias.packet, NOW + 23) as any;
  assert.equal(refillRes.status, 'accepted');
  assert.equal(refillRes.kind, 'refill');
  assert.equal(refillRes.id, hex(subjAlias.id)); // exact submitted alias ID, NOT primary ID!

  // Round-robin exact-ID scan: 64 unfillable (404) records must NOT starve record #65 on the next sync (finding 6)!
  const rrStore = new Store();
  const { author: rra, dev: rrd, kelPackets: rrkp } = makeSignedIdentity();
  for (const p of rrkp) rrStore.admit(p, NOW);
  const fullById = new Map<string, Uint8Array>();
  for (let i = 0; i < 66; i++) {
    const rec = rra.write(rrd, 'identity.profile', { name: `p-${i}` }, { now: NOW + 10 + i });
    const prunedPkt = encodePacket({ envelope: decodePacket(rec.packet).envelope, payload: null });
    assert.equal(rrStore.admit(prunedPkt, NOW + 10 + i, { sync: true }).status, 'accepted');
    fullById.set(hex(rec.id), rec.packet);
  }
  const sortedIds = [...fullById.keys()].sort();
  const target65 = sortedIds[65]; // beyond first 64!
  const rrSync = {
    store: rrStore,
    storage: new MemoryClientStorage(),
    cursor: 0,
    refillCursor: 0,
    pending: new Map<number, Uint8Array>(),
    refillScanOffset: 0,
    now: () => NOW + 1000,
    fetcher: async (url: string) => {
      if (url.startsWith('/api/record?id=')) {
        const id = url.slice('/api/record?id='.length);
        if (id === target65) return new Response(fullById.get(id)! as BodyInit, { status: 200 });
        return new Response(JSON.stringify({ error: 'not found' }), { status: 404 });
      }
      return new Response(encode({ next: 0, more: false, items: [] }) as BodyInit, { status: 200 });
    },
  };
  await syncWithRelay(rrSync); // scans 0..63
  assert.equal(rrStore.get(target65)!.payload, null);
  await syncWithRelay(rrSync); // wraps around and reaches 64..65 -> refills target65!
  assert.notEqual(rrStore.get(target65)!.payload, null);

  // 5. Finding 8: store.signerFor does ZERO Ed25519 point checks (succeeds inside runCacheOnly with empty bundle cache!)
  setBundleCache({ has: () => false });
  try {
    const incEnv = decodePacket(kelPackets[0], { skipPointCheck: true }).envelope;
    const b = runCacheOnly(() => s.signerFor(incEnv));
    assert.ok(b && b.ed.length === 32 && b.ml.length === 1952);
  } finally {
    setBundleCache(null);
  }

  // 6. Finding 10: Content.mergedGroups representative is independent of which subject alias arrived first,
  //    AND buildViewInput resolveId resolves KEL genesis aliases for witnesses/observations!
  const sA = new Store();
  const sB = new Store();
  const { author: auth10, root: root10, dev: dev10, kelPackets: kp10 } = makeSignedIdentity();
  const incAlias = resign(kp10[0], root10);
  for (const st of [sA, sB]) {
    for (const p of kp10) st.admit(p, NOW);
    st.admit(incAlias.packet, NOW);
  }
  const sub1 = auth10.write(dev10, 'content.subject', { name: 'Cafe A', kind: 'place', geohash: 'u4pruy' }, { now: NOW + 2 });
  const sub1Alias = resign(sub1.packet, dev10.sign);
  const sub2 = auth10.write(dev10, 'content.subject', { name: 'Cafe B', kind: 'place', geohash: 'u4pruy' }, { now: NOW + 3 });
  const sameAs = auth10.write(dev10, 'content.same_as', { left: sub1.id, right: sub2.id }, { now: NOW + 4 });
  const obsOnAlias = auth10.write(dev10, 'trust.observation', { record: incAlias.id, seen_at: NOW - 5000 }, { visibility: 'private', now: NOW + 5 });
  // sA admits sub1 first; sB admits sub1Alias first!
  sA.admit(sub1.packet, NOW + 2);
  sA.admit(sub1Alias.packet, NOW + 2);
  sB.admit(sub1Alias.packet, NOW + 2);
  sB.admit(sub1.packet, NOW + 2);
  for (const st of [sA, sB]) {
    st.admit(sub2.packet, NOW + 3);
    st.admit(sameAs.packet, NOW + 4);
    st.admit(obsOnAlias.packet, NOW + 5, { allowLocal: true });
  }
  const engA = new Engine(buildViewInput(sA, { viewer: hex(auth10.identity), encSecrets: [] }, NOW + 10));
  const engB = new Engine(buildViewInput(sB, { viewer: hex(auth10.identity), encSecrets: [] }, NOW + 10));
  // Both engines resolve KEL genesis alias in trust.observation!
  assert.equal(engA.identityFirstSeen(hex(auth10.identity)), NOW - 5000);
  assert.equal(engB.identityFirstSeen(hex(auth10.identity)), NOW - 5000);
  // Both Content projections pick the SAME logical subject (Cafe A vs Cafe B) regardless of alias arrival order!
  const cA = new Content(engA);
  const cB = new Content(engB);
  const repA = cA.mergedGroups('food').get('rec:' + hex(sub2.id))!;
  const repB = cB.mergedGroups('food').get('rec:' + hex(sub2.id))!;
  assert.equal(cA.subjects().get(repA)!.name, cB.subjects().get(repB)!.name);
});
