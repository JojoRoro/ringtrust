// Ringtrust browser client. Holds the verifying Store and the viewer-local engine.
// Secrets live only in the key worker. All user content is rendered with textContent.

import { Store } from '../core/store.ts';
import { decode, encode, type CborMap, type CborValue } from '../core/cbor.ts';
import { hex, fromHex } from '../core/bytes.ts';
import { idText, recText, short, b32encode } from '../core/ids.ts';
import { CircleCache, buildViewInput, successions } from '../core/view.ts';
import { DAY, Engine, DEFAULT_POLICY, type NodeView, type Query } from '../core/engine.ts';
import { Content, subjectKey } from '../core/content.ts';
import { FLAG_REASONS, POST_KINDS, sortSet, isScope } from '../core/schema.ts';
import { decodePacket, descriptorValue, nextRootCommitment, recordId } from '../core/protocol.ts';
import { H32, randomBytes } from '../core/crypto.ts';
import { TOWN_GEO } from '../core/fixtures.ts';
import * as idb from './idb.ts';
import { createBrowserRelay, wipeBrowserRelay } from './local-relay.ts';
import {
  MAX_KEL_CONTEXT_BYTES,
  assertDurableHeadConsistent,
  buildOutboxEntry,
  decodeImportedKelPacket,
  exportCanonicalKelContext,
  flushOutboxEntries,
  inspectLoadedClock,
  migrateAndReplayLocals,
  reconcileDurableState,
  replayDurablePackets,
  syncWithRelay,
  validateLocalWriteOnClone,
  verifyImportedKelPacket,
  type ClockReconciliation,
  type FetchLike,
} from './client-core.ts';

declare const __WORKER_URL__: string;
declare const __STATIC_RELAY__: boolean;
let apiFetch: FetchLike = (u, i) => fetch(u, i);
const MAX_VAULT_FILE = 4096;
const MAX_PACKET_FILE = 262144;

const recordIdOfPacket = (p: Uint8Array) => recordId(decodePacket(p).envelope);

// ---------------- state ----------------
interface Me {
  id: string;
  genesis: string;
  deviceId: string;
  descriptor: CborMap;
  deviceVault: Uint8Array;
}
interface PendingCreation {
  identity: string;
  genesis: string;
  deviceId: string;
  descriptor: CborMap;
  deviceVault: Uint8Array;
  packets: [Uint8Array, Uint8Array];
  rootVaultHash: string;
  nextVaultHash: string;
  stage: 'awaiting_backup_confirm' | 'publishing';
}
const S = {
  store: new Store(),
  cursor: 0,
  refillCursor: 0,
  syncPending: new Map<number, Uint8Array>(),
  syncRejected: new Map<number, { packet: Uint8Array; reason: string }>(),
  syncRefillPending: new Map<number, Uint8Array>(),
  syncRefillRejected: new Map<number, { packet: Uint8Array; reason: string }>(),
  durableIds: new Set<string>(),
  refillScanOffset: 0,
  me: null as Me | null,
  worker: null as Worker | null,
  unlocked: false,
  readOnly: false,
  readOnlyReason: '' as string,
  localHeadValid: false,
  clockOffset: 0,
  lastClock: 0,
  clockNeedsReconciliation: null as ClockReconciliation | null,
  cache: new CircleCache(),
  engine: null as Engine | null,
  content: null as Content | null,
  tab: 'trust',
  topic: '*',
  geo: TOWN_GEO,
  feedTab: 'main' as 'main' | 'beyond',
  status: null as null | Record<string, unknown>,
  flash: '' as string,
  flashBad: false,
  busy: '' as string,
  selectedSubject: '' as string,
  explain: '' as string,
};

// ---------------- worker RPC ----------------
let rpcId = 0;
const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
function startWorker() {
  S.worker = new Worker(new URL(__WORKER_URL__, import.meta.url), { type: 'module' });
  S.worker.onmessage = (ev) => {
    const p = pending.get(ev.data.id);
    if (!p) return;
    pending.delete(ev.data.id);
    ev.data.ok ? p.resolve(ev.data.result) : p.reject(new Error(ev.data.error));
  };
}
function rpc<T>(op: string, args: Record<string, unknown> = {}): Promise<T> {
  if (!S.worker) startWorker();
  const id = ++rpcId;
  return new Promise<T>((resolve, reject) => {
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    S.worker!.postMessage({ id, op, ...args });
  });
}

// ---------------- clocks ----------------
// Real, nondecreasing clock: signed timestamps, first-seen, grant expiry, durable state.
function now(): number {
  const t = Math.max(S.lastClock, Date.now());
  S.lastClock = t;
  return t;
}
// Demo-only projection clock (review 02 ruling f): used ONLY to evaluate the trust view.
function viewNow(): number {
  return now() + S.clockOffset;
}
async function saveClock() {
  if (S.clockNeedsReconciliation) return; // never persist an unreconciled simulated clock
  await idb.kvSet('clock', { offset: S.clockOffset, last: S.lastClock });
}

// ---------------- DOM helper ----------------
type Child = Node | string | number | null | undefined | false | Child[];
function h(tag: string, attrs: Record<string, unknown> = {}, ...children: Child[]): HTMLElement {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v as EventListener);
    else if (k === 'class') el.className = String(v);
    else if (k === 'value') (el as HTMLInputElement).value = String(v);
    else if (k === 'checked') (el as HTMLInputElement).checked = Boolean(v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  const add = (c: Child) => {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) c.forEach(add);
    else el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  };
  children.forEach(add);
  return el;
}
const pct = (x: number) => `${Math.round(x * 100)}%`;
const val = (id: string) => (document.getElementById(id) as HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement).value;
function setFlash(m: string, bad = false) {
  S.flash = m;
  S.flashBad = bad;
  render();
}

// ---------------- names ----------------
function name(id: string): string {
  if (S.me && id === S.me.id) return 'You';
  const n = S.content?.names().get(id);
  return n ?? short(idText(fromHex(id)));
}
function nameEl(id: string) {
  return h('span', { class: 'who', title: idText(fromHex(id)) + ' (names are self-asserted)' }, name(id));
}

// ---------------- locks, store, sync & outbox ----------------
async function withIdentityLock<T>(identityId: string, f: () => Promise<T>): Promise<T> {
  const locks = (navigator as Navigator & { locks?: LockManager }).locks;
  if (!locks) throw new Error('Web Locks API unavailable: refusing unserialized operation');
  return locks.request(`ringtrust-write-${identityId}`, { mode: 'exclusive' }, f) as Promise<T>;
}

let created: null | {
  identity: string;
  genesis: string;
  packets: [Uint8Array, Uint8Array];
  deviceVault: Uint8Array;
  rootVault?: Uint8Array;
  nextVault?: Uint8Array;
  rootVaultHash: string;
  nextVaultHash: string;
  deviceId: string;
  descriptor: CborMap;
} = null;

async function loadLocalState() {
  const bootReplay = async () => {
    const clock = await idb.kvGet<{ offset: number; last: number }>('clock');
    const clk = inspectLoadedClock(clock, Date.now());
    S.clockOffset = clk.clockOffset;
    S.lastClock = clk.lastClock;
    S.clockNeedsReconciliation = clk.needsReconciliation;

    S.me = (await idb.kvGet<Me>('me')) ?? null;

    const pc = await idb.kvGet<PendingCreation>('pendingCreation');
    if (pc && pc.stage === 'awaiting_backup_confirm' && !S.me) {
      created = {
        identity: pc.identity,
        genesis: pc.genesis,
        packets: pc.packets,
        deviceVault: pc.deviceVault,
        rootVaultHash: pc.rootVaultHash,
        nextVaultHash: pc.nextVaultHash,
        deviceId: pc.deviceId,
        descriptor: pc.descriptor,
      };
    }

    S.busy = 'verifying stored records…';
    render();
    const rep = await replayDurablePackets(idb.idbStorage, S.store);
    S.durableIds = rep.durableIds;
    S.cursor = (await idb.kvGet<number>('cursor')) ?? 0;
    S.refillCursor = (await idb.kvGet<number>('refillCursor')) ?? 0;
    if (S.me) {
      await reconcileDurableState(idb.idbStorage, S.store, S.me.id, S.me.deviceId, now);
    }
    S.busy = '';
  };
  const mePeek = await idb.kvGet<Me>('me');
  await withIdentityLock(mePeek ? mePeek.id : '__boot__', bootReplay);
}

async function sync(): Promise<boolean> {
  if (S.clockNeedsReconciliation) {
    setFlash('Clock requires explicit reconciliation before syncing or signing', true);
    return false;
  }
  const syncState = {
    store: S.store,
    storage: idb.idbStorage,
    cursor: S.cursor,
    refillCursor: S.refillCursor,
    pending: S.syncPending,
    rejected: S.syncRejected,
    refillPending: S.syncRefillPending,
    refillRejected: S.syncRefillRejected,
    durableIds: S.durableIds,
    refillScanOffset: S.refillScanOffset,
    now,
    fetcher: apiFetch,
  };
  const out = await syncWithRelay(syncState);
  S.refillScanOffset = syncState.refillScanOffset;
  S.cursor = (await idb.kvGet<number>('cursor')) ?? S.cursor;
  S.refillCursor = (await idb.kvGet<number>('refillCursor')) ?? S.refillCursor;
  if (S.me) {
    await reconcileDurableState(idb.idbStorage, S.store, S.me.id, S.me.deviceId, now);
  }
  if (out.error) {
    setFlash('Sync failed: ' + out.error, true);
    return false;
  }
  if (!out.caughtUp) {
    setFlash('Sync incomplete: pending/rejected records or page limit reached', true);
    return false;
  }
  await saveClock();
  return true;
}

async function flushOutbox(): Promise<void> {
  await flushOutboxEntries(idb.idbStorage, S.store, now, apiFetch, { onPending: () => sync() });
}

async function loadLocals(): Promise<void> {
  const res = await migrateAndReplayLocals(
    idb.idbStorage,
    S.store,
    (pk, sealed) => rpc<Uint8Array>('openLocal', { pk, sealed }),
    (pk, value) => rpc<Uint8Array>('sealLocal', { pk, value }),
    now,
  );
  S.localHeadValid = true;
  if (res.migratedV1 > 0) {
    setFlash(`Migrated ${res.migratedV1} legacy v1 local record(s) to authenticated v2 storage (legacy observation timestamps retained conservatively without AEAD claim).`);
  }
}

function myKelHead() {
  const kel = S.store.kels.get(S.me!.id)!;
  const tip = kel.tip;
  return { id: fromHex(tip.id), seq: tip.env.seq, ts: tip.env.ts };
}

function myHeads() {
  const out: Record<string, { id: Uint8Array; seq: number; ts: number }> = {};
  for (const stream of ['relay', 'local'] as const) {
    const info = S.store.headInfo(S.me!.id, S.me!.deviceId, stream);
    if (info.ambiguous) throw new Error(`cannot author on ${stream}: ${info.reason}`);
    if (info.head) out[`${S.me!.deviceId}|${stream}`] = { id: info.head.id, seq: info.head.env.seq, ts: info.head.env.ts };
  }
  return out;
}

/** Run an authoring step under the per-identity exclusive lock after full state reconciliation (F4, NF1, NF7). */
async function withWriteLock<T>(f: () => Promise<T>): Promise<T> {
  if (!S.me) throw new Error('no identity');
  return withIdentityLock(S.me.id, async () => {
    if (S.clockNeedsReconciliation) throw new Error('clock requires explicit reconciliation before signing');
    await reconcileDurableState(idb.idbStorage, S.store, S.me!.id, S.me!.deviceId, now);
    await flushOutbox();
    if ((await idb.outboxAll()).length) throw new Error('an earlier signed record is still unsent; not signing a new one until it is delivered');
    if (!(await sync())) throw new Error('could not confirm your latest log heads with the relay; not signing (prevents an accidental fork)');
    await reconcileDurableState(idb.idbStorage, S.store, S.me!.id, S.me!.deviceId, now);
    if (S.unlocked) await loadLocals();
    if (S.unlocked && !S.localHeadValid) throw new Error('complete durable local private log head could not be reconstructed');
    return f();
  });
}

async function commitAndPublishRelayPacket(packet: Uint8Array, opts?: { recovery?: boolean }): Promise<string> {
  const env = decodePacket(packet).envelope;
  const author = env.type === 'kel.inception' ? hex(recordId(env)) : hex(env.author!);
  const prevTs =
    env.stream === 'kel'
      ? (S.store.kels.get(author)?.nodes.get(S.store.kels.get(author)!.resolveAlias(hex(env.prev!)))?.env.ts ?? S.store.kels.get(author)?.tip.env.ts)
      : S.store.head(author, hex(env.device!), 'relay')?.env.ts;
  const entry = buildOutboxEntry(packet, now(), prevTs);
  await assertDurableHeadConsistent(idb.idbStorage, S.store, entry.author, entry.device, entry.stream, { allowRecoveryRotation: !!opts?.recovery });
  if (opts?.recovery && entry.stream === 'kel') {
    const curHead = await idb.headGet(`${entry.author}||kel`);
    await idb.commitRelayWrite(entry, entry.expectedPrev, {
      recovery: true,
      expectedHeadId: curHead?.id ?? null,
      expectedHeadSeq: curHead?.seq ?? 0,
    });
  } else {
    await idb.commitRelayWrite(entry, entry.expectedPrev);
  }
  await flushOutbox();
  return entry.id;
}

/** Sign (in the worker) and publish/store one device record. */
async function write(type: string, logical: CborMap, opts: { visibility?: 'public' | 'circle' | 'private'; recipients?: string[]; refs?: Uint8Array[] } = {}) {
  if (!S.unlocked || !S.me) throw new Error('unlock first');
  return withWriteLock(async () => {
    const kel = S.store.kels.get(S.me!.id);
    const grant = kel?.tipState.devices.get(S.me!.deviceId);
    if (!kel || !grant || !grant.active || grant.desc.expires_at <= now() || kel.fork.kind === 'frozen') {
      throw new Error(`device cannot sign in read-only state (${S.readOnlyReason || 'inactive or expired grant'})`);
    }
    if (!grant.desc.caps.includes(type)) throw new Error(`device lacks capability ${type}`);
    if ((type === 'content.correction' || type === 'content.retraction') && !grant.desc.caps.includes('content.post')) {
      throw new Error('device lacks content.post capability');
    }
    const visibility = opts.visibility ?? 'public';
    const stream = visibility === 'private' ? 'local' : 'relay';
    await assertDurableHeadConsistent(idb.idbStorage, S.store, S.me!.id, S.me!.deviceId, stream);

    const recipients: Uint8Array[] = [];
    if (visibility === 'circle') {
      for (const ident of [...(opts.recipients ?? []), S.me!.id]) {
        const rk = S.store.kels.get(ident);
        for (const d of rk?.activeDevices() ?? []) if (d.desc.expires_at > now()) recipients.push(d.desc.enc);
      }
      if (recipients.length < 2) throw new Error('circle needs at least one recipient with an active device');
    }

    const r = await rpc<{ packet: Uint8Array; id: string; seq: number; ts: number }>('write', {
      type,
      logical,
      visibility,
      recipients,
      refs: opts.refs ?? [],
      kelHead: myKelHead(),
      heads: myHeads(),
      now: now(),
    });

    if (visibility === 'private') {
      const t = now();
      validateLocalWriteOnClone(S.store, r.packet, t); // validate BEFORE persisting to IDB (NF1)
      const sealed = await rpc<Uint8Array>('sealLocal', { pk: r.id, value: encode({ v: 2, packet: r.packet, firstSeen: t, firstSeenAuth: true }) });
      const prevHead = S.store.head(S.me!.id, S.me!.deviceId, 'local');
      await idb.commitLocalWrite(r.id, sealed, { author: S.me!.id, device: S.me!.deviceId, seq: r.seq, ts: r.ts }, prevHead?.idHex ?? null);
      const res = S.store.admit(r.packet, t, { allowLocal: true });
      if (res.status !== 'accepted') throw new Error('local record rejected: ' + JSON.stringify(res));
      return r.id;
    }

    return commitAndPublishRelayPacket(r.packet);
  });
}

async function openCircles() {
  if (!S.unlocked || !S.me) return;
  // Install the worker key-set tag BEFORE filling the cache so recompute() does not clear freshly opened circles (F15).
  S.cache.syncKeys(`${S.me.id}|worker:${S.me.deviceId}`);
  const items: Record<string, Uint8Array> = {};
  let n = 0;
  for (const r of S.store.records.values()) {
    if (r.env.visibility !== 'circle' || S.cache.m.has(r.idHex) || r.payload === null) continue;
    items[r.idHex] = r.packet;
    if (++n >= 200) break;
  }
  if (!n) return;
  const out = await rpc<Record<string, { data: CborMap; refs: Uint8Array[] } | null>>('open', { items });
  for (const [id, o] of Object.entries(out)) S.cache.m.set(id, o);
  if (n >= 200) await openCircles();
}

function updateDeviceAuthStatus() {
  if (!S.me) return;
  const kel = S.store.kels.get(S.me.id);
  const grant = kel?.tipState.devices.get(S.me.deviceId);
  if (!kel || !grant) {
    S.readOnly = true;
    S.readOnlyReason = 'device grant not found';
  } else if (kel.fork.kind === 'frozen') {
    S.readOnly = true;
    S.readOnlyReason = 'KEL fork unresolved/frozen';
  } else if (!grant.active) {
    S.readOnly = true;
    S.readOnlyReason = 'device revoked/closed';
  } else if (grant.desc.expires_at <= now()) {
    S.readOnly = true;
    S.readOnlyReason = 'device grant expired';
  } else {
    S.readOnly = false;
    S.readOnlyReason = '';
  }
}

function recompute() {
  if (!S.me || !S.store.kels.has(S.me.id)) {
    S.engine = null;
    S.content = null;
    return;
  }
  updateDeviceAuthStatus();
  const keySetId = S.unlocked ? `worker:${S.me.deviceId}` : 'locked';
  const input = buildViewInput(S.store, { viewer: S.me.id, encSecrets: [], keySetId }, viewNow(), S.cache, DEFAULT_POLICY);
  S.engine = new Engine(input);
  S.content = new Content(S.engine);
}

async function refresh() {
  if (S.me) {
    await withIdentityLock(S.me.id, async () => {
      let flushErr: Error | null = null;
      try {
        await flushOutbox();
      } catch (e) {
        flushErr = e as Error;
      }
      await sync();
      if (flushErr && (await idb.outboxAll()).length) {
        await flushOutbox().catch((e) => setFlash('Outbox flush deferred: ' + (e as Error).message, true));
      }
      if (S.unlocked) await openCircles();
      recompute();
    });
  } else {
    await sync();
  }
  render();
}

// ---------------- identity lifecycle ----------------
function download(name: string, bytes: Uint8Array) {
  const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type: 'application/octet-stream' }));
  const a = h('a', { href: url, download: name }) as HTMLAnchorElement;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
function genPass(): string {
  const s = b32encode(randomBytes(20)); // 160 bits
  return s.match(/.{1,4}/g)!.join('-');
}
async function readBoundedFile(f: File | undefined, maxBytes: number, label: string): Promise<Uint8Array | null> {
  if (!f) return null;
  if (f.size > maxBytes) throw new Error(`${label} too large (max ${maxBytes} bytes)`);
  return new Uint8Array(await f.arrayBuffer());
}
const readVaultFile = (f: File | undefined) => readBoundedFile(f, MAX_VAULT_FILE, 'vault file');

async function createIdentity() {
  if (S.clockNeedsReconciliation) return setFlash('Resolve the clock discrepancy before creating an identity', true);
  const dp = val('dp'),
    dp2 = val('dp2'),
    rp = val('rp'),
    rp2 = val('rp2'),
    np = val('np'),
    np2 = val('np2'),
    label = val('dlabel') || 'browser';
  if (dp !== dp2 || rp !== rp2 || np !== np2) return setFlash('Passphrase confirmations differ', true);
  for (const p of [dp, rp, np]) if (p.length < 12) return setFlash('Passphrases must be at least 12 characters (use the generator)', true);
  if (new Set([dp, rp, np]).size !== 3) return setFlash('Use three different passphrases', true);
  S.busy = 'Generating Ed25519 + ML-DSA-65 keys and Argon2id vaults (takes a few seconds)…';
  render();
  try {
    await withIdentityLock('__creation__', async () => {
      if ((await idb.kvGet('me')) || (await idb.kvGet('pendingCreation'))) {
        throw new Error('an identity creation or installation is already in progress in this browser');
      }
      const res = await rpc<{
        identity: string;
        genesis: string;
        packets: [Uint8Array, Uint8Array];
        deviceVault: Uint8Array;
        rootVault: Uint8Array;
        nextVault: Uint8Array;
        deviceId: string;
        descriptor: CborMap;
      }>('createIdentity', { devicePass: dp, rootPass: rp, nextPass: np, label, now: now() });
      const rootVaultHash = hex(H32(res.rootVault));
      const nextVaultHash = hex(H32(res.nextVault));
      // Persist resumable creation state + device vault + signed KEL packets BEFORE download/POST (NF2).
      const pc: PendingCreation = {
        identity: res.identity,
        genesis: res.genesis,
        deviceId: res.deviceId,
        descriptor: res.descriptor,
        deviceVault: res.deviceVault,
        packets: res.packets,
        rootVaultHash,
        nextVaultHash,
        stage: 'awaiting_backup_confirm',
      };
      await idb.kvSet('pendingCreation', pc);
      created = { ...res, rootVaultHash, nextVaultHash };
      S.unlocked = true;
      S.localHeadValid = true;
      bumpIdle();
      download(`ringtrust-root-${created.identity.slice(0, 8)}.rtvault`, res.rootVault);
      download(`ringtrust-next-root-${created.identity.slice(0, 8)}.rtvault`, res.nextVault);
    });
    S.busy = '';
    S.flash = 'Vaults generated, re-opened, and device state saved locally. Confirm both saved backup files below before publishing.';
  } catch (e) {
    S.busy = '';
    S.flash = 'Failed: ' + (e as Error).message;
    S.flashBad = true;
  }
  render();
}

let savedRoot: Uint8Array | null = null;
let savedNext: Uint8Array | null = null;
async function publishIdentity() {
  if (!created) return;
  if (S.clockNeedsReconciliation) return setFlash('Resolve the clock discrepancy before publishing an identity', true);
  const pname = val('pname') || 'Anonymous';
  const ok = (document.getElementById('saved') as HTMLInputElement).checked;
  if (!ok) return setFlash('Confirm that both root vault files are saved separately', true);
  if (!savedRoot || !savedNext || hex(H32(savedRoot)) !== created.rootVaultHash || hex(H32(savedNext)) !== created.nextVaultHash) {
    return setFlash('Select the two saved vault files (root and next-root) so they can be checked before publishing', true);
  }
  try {
    const c = created;
    await withIdentityLock('__creation__', () =>
      withIdentityLock(c.identity, async () => {
        const me: Me = { id: c.identity, genesis: c.genesis, deviceId: c.deviceId, descriptor: c.descriptor, deviceVault: c.deviceVault };
        const entries = c.packets.map((p) => buildOutboxEntry(p, now()));
        const pc: PendingCreation = {
          identity: c.identity,
          genesis: c.genesis,
          deviceId: c.deviceId,
          descriptor: c.descriptor,
          deviceVault: c.deviceVault,
          packets: c.packets,
          rootVaultHash: c.rootVaultHash,
          nextVaultHash: c.nextVaultHash,
          stage: 'publishing',
        };
        // Atomic commit of `me`, KEL head, creation outbox entries, and state BEFORE first POST (NF2).
        await idb.promoteCreation(me, entries, pc);
        S.me = me;
        await flushOutbox();
        await idb.kvDelete('pendingCreation');
        created = null;
      }),
    );
    if (S.unlocked) {
      await write('identity.profile', { name: pname });
      S.tab = 'demo';
    }
    await refresh();
    setFlash(
      S.unlocked
        ? 'Identity published. Your root keys are not stored in this browser.'
        : 'Identity published from saved creation state. Unlock your device vault to continue.',
    );
  } catch (e) {
    setFlash('Publish failed (creation state and signed packets preserved for retry): ' + (e as Error).message, true);
  }
}

async function abortPendingCreation() {
  if (!confirm('Discard this unpublished identity creation and start over? Any downloaded vault files for it will not be published.')) return;
  try {
    await withIdentityLock('__creation__', async () => {
      const existingMe = await idb.kvGet('me');
      if (existingMe) throw new Error('identity was already promoted; reload instead');
      await idb.kvDelete('pendingCreation');
      created = null;
      savedRoot = null;
      savedNext = null;
      S.unlocked = false;
      await Promise.race([rpc('lock'), new Promise((r) => setTimeout(r, 300))]).catch(() => undefined);
      S.worker?.terminate();
      S.worker = null;
    });
    setFlash('Unpublished identity creation cancelled. You can start fresh.');
  } catch (e) {
    setFlash((e as Error).message, true);
  }
}

let unlocking = false;
async function unlock() {
  const pass = val('up'); // capture before re-render
  if (unlocking || !S.me) return;
  unlocking = true;
  S.busy = 'Unlocking (Argon2id)…';
  render();
  try {
    await withIdentityLock(S.me.id, async () => {
      // Ensure any interrupted creation/outbox entries are flushed and synced before checking KEL grant.
      await flushOutbox().catch(() => undefined);
      if (!S.clockNeedsReconciliation) await sync();
      const kel = S.store.kels.get(S.me!.id);
      const grant = kel?.tipState.devices.get(S.me!.deviceId);
      if (!kel || !grant) throw new Error('this device grant is not present in your verified KEL');
      // Authenticate vault against verified KEL grant regardless of active/closure state (F3 read-only unlock).
      await rpc('unlock', { vault: S.me!.deviceVault, pass, owner: fromHex(S.me!.id), deviceId: S.me!.deviceId, descriptor: descriptorValue(grant.desc) });
      S.unlocked = true;
      S.cache.syncKeys(`${S.me!.id}|worker:${S.me!.deviceId}`); // set tag BEFORE openCircles (F15)
      bumpIdle();
      await loadLocals();
      await openCircles();
      recompute();
    });
    S.busy = '';
    render();
    if (S.readOnly) {
      setFlash(`Unlocked in READ-ONLY mode (${S.readOnlyReason}). Retained private history and historical circles remain readable; new signing is disabled.`);
    }
  } catch (e) {
    S.busy = '';
    setFlash((e as Error).message, true);
  } finally {
    unlocking = false;
  }
}

async function lock() {
  if (S.worker) {
    // Explicitly invoke worker device-key wipe before terminating the worker (finding 9).
    await Promise.race([rpc('lock'), new Promise((r) => setTimeout(r, 300))]).catch(() => undefined);
    S.worker.terminate();
    S.worker = null;
  }
  S.cache.m.clear();
  S.cache.keyTag = null;
  location.reload(); // drops decrypted circles, private records and all key references
}

let idleTimer: ReturnType<typeof setTimeout> | null = null;
function bumpIdle() {
  if (idleTimer) clearTimeout(idleTimer);
  if (S.unlocked) idleTimer = setTimeout(lock, 5 * 60 * 1000);
}
['click', 'keydown'].forEach((e) => document.addEventListener(e, bumpIdle));

/** Run an action. f must read all form values synchronously before its first await (they are captured before re-render). */
async function act(label: string, f: () => Promise<unknown>) {
  try {
    S.busy = label;
    const p = f(); // synchronous prefix reads the current form values
    render();
    await p;
    S.busy = '';
    await refresh();
  } catch (e) {
    S.busy = '';
    setFlash((e as Error).message, true);
  }
}

// ---------------- views ----------------
function identities(): string[] {
  return [...S.store.kels.keys()].filter((i) => i !== S.me?.id).sort((a, b) => name(a).localeCompare(name(b)));
}
function identitySelect(id: string, opts: { multiple?: boolean } = {}) {
  return h('select', { id, multiple: opts.multiple, size: opts.multiple ? 6 : undefined }, identities().map((i) => h('option', { value: i }, `${name(i)} · ${short(idText(fromHex(i)))}`)));
}
function selectedValues(id: string): string[] {
  return [...(document.getElementById(id) as HTMLSelectElement).selectedOptions].map((o) => o.value);
}
const query = (): Query => (S.topic.startsWith('geo:') ? { topic: '*', geo: S.topic.slice(4) } : { topic: S.topic, geo: S.topic === 'local-news' ? S.geo : undefined });

function pathText(n: NodeView): string[] {
  return n.paths.map((p) => ['You', ...p.nodes.map(name)].join(' → ') + `  (path score ${p.score.toFixed(2)})`);
}

function viewTrust() {
  const e = S.engine!;
  const v = e.view(query());
  const rows = [...v.nodes.values()].filter((n) => n.ring > 0).sort((a, b) => a.ring - b.ring || b.T - a.T);
  const myEdges = S.engine!.records('trust.edge').filter((r) => r.author === S.me!.id);
  const liab = e.liability.get(S.me!.id);
  return h(
    'div',
    {},
    liab ? h('div', { class: 'notice' }, `${liab.reasons.length} identit${liab.reasons.length === 1 ? 'y' : 'ies'} you vouched for ${liab.reasons.length === 1 ? 'was' : 'were'} sanctioned: ${liab.reasons.map(name).join(', ')}. Your introducing budget is ×${e.liabilityFactor(S.me!.id).toFixed(2)} (recovers over 90 days).`) : null,
    h('div', { class: 'row' },
      h('label', {}, 'Scope ', h('select', { onchange: (ev: Event) => { S.topic = (ev.target as HTMLSelectElement).value; render(); } }, ['*', 'food', 'local-news', 'journalism', 'geo:' + S.geo.slice(0, 4)].map((s) => h('option', { value: s, selected: s === S.topic ? true : undefined }, s)))),
      h('span', { class: 'muted' }, `Ring 0 is you. ${rows.length} people reached. D=${e.policy.D}, δ=${e.policy.delta}, Q₂/Q₃=${e.policy.Q[2]}/${e.policy.Q[3]}, B=${e.policy.B}`),
    ),
    h('table', {},
      h('tr', {}, ['Ring', 'Identity', 'T (believe)', 'P (pass on)', 'Lineages', 'Why you see them'].map((x) => h('th', {}, x))),
      rows.map((n) =>
        h('tr', {},
          h('td', {}, n.ring),
          h('td', {}, nameEl(n.id)),
          h('td', {}, h('meter', { min: 0, max: 1, value: n.T }), ' ', pct(n.T)),
          h('td', {}, pct(n.P)),
          h('td', {}, [...n.lineages].map(name).join(', ')),
          h('td', { class: 'small' }, pathText(n).map((t) => h('div', {}, t)), n.notes.map((t) => h('div', { class: 'warn' }, '⚠ ' + t))),
        ),
      ),
    ),
    v.excluded.size ? h('p', { class: 'muted' }, 'Collapsed by your own distrust: ', [...v.excluded.keys()].map(name).join(', ')) : null,
    h('h3', {}, 'Vouch / distrust'),
    h('div', { class: 'form' },
      h('label', {}, 'Subject ', identitySelect('es')),
      h('label', {}, 'Source (believe) % ', h('input', { id: 'esrc', type: 'number', min: -100, max: 100, value: 80 })),
      h('label', {}, 'Introduce % ', h('input', { id: 'eint', type: 'number', min: 0, max: 100, value: 60 })),
      h('label', {}, 'Depth ', h('input', { id: 'edep', type: 'number', min: 0, max: 4, value: 2 })),
      h('label', {}, 'Scopes ', h('input', { id: 'esc', value: '*' })),
      h('label', {}, 'Visibility ', h('select', { id: 'evis' }, ['public', 'circle', 'private'].map((x) => h('option', { value: x }, x)))),
      h('label', {}, 'Circle recipients (circle only) ', identitySelect('erc', { multiple: true })),
      h('label', {}, 'Private note (circle/private only) ', h('input', { id: 'enote', maxlength: 200 })),
      h('button', {
        disabled: S.readOnly,
        onclick: () =>
          act('Signing edge…', async () => {
            const source = Math.round(Number(val('esrc')) * 100);
            const vis = val('evis') as 'public' | 'circle' | 'private';
            if (source < 0 && vis === 'public' && !confirm('Public distrust invites retaliation. Publish anyway?')) return;
            const scopes = sortSet(val('esc').split(',').map((s) => s.trim()).filter(Boolean));
            if (!scopes.length || !scopes.every(isScope)) throw new Error('invalid scopes');
            const logical: CborMap = { subject: fromHex(val('es')), source, introduce: source < 0 ? 0 : Math.round(Number(val('eint')) * 100), depth: Number(val('edep')), scopes, visibility: vis };
            if (val('enote') && vis !== 'public') logical.note = val('enote');
            await write('trust.edge', logical, { visibility: vis, recipients: selectedValues('erc') });
          }),
      }, 'Sign & publish edge'),
      h('p', { class: 'muted' }, 'Revoke = source 0 and introduce 0. New/strengthened edges warm up over 7 days; weakening applies immediately. Distrust defaults should be private.'),
    ),
    h('h3', {}, 'Your edges'),
    h('ul', {}, myEdges.map((r) => h('li', {}, `${r.visibility.toUpperCase()} → `, nameEl(hex(r.payload.subject as Uint8Array)), ` source ${(r.payload.source as number) / 100}% introduce ${(r.payload.introduce as number) / 100}% depth ${r.payload.depth} scopes ${(r.payload.scopes as string[]).join(',')}`))),
  );
}

function flagButton(kind: 'identity' | 'record', target: string, scope: string) {
  const sel = h('select', {}, FLAG_REASONS.map((r) => h('option', { value: r }, r))) as HTMLSelectElement;
  return h('span', { class: 'flag' }, sel,
    h('button', { class: 'small', disabled: S.readOnly, onclick: () => act('Flagging…', () => write('trust.flag', { target_kind: kind, target: fromHex(target), stance: 'against', reason: sel.value, severity: 2, scope, evidence: [] })) }, 'Flag'),
    h('button', { class: 'small', disabled: S.readOnly, onclick: () => act('Disputing…', () => write('trust.flag', { target_kind: kind, target: fromHex(target), stance: 'for', reason: sel.value, severity: 2, scope, evidence: [] })) }, 'This is fine'),
  );
}

function viewReviews() {
  const c = S.content!;
  const subjects = new Map<string, string>();
  for (const s of c.subjects().values()) subjects.set(s.key, s.name);
  for (const r of S.engine!.records('content.review')) {
    const k = subjectKey(r.payload.subject);
    if (!subjects.has(k)) subjects.set(k, k.slice(4));
  }
  const merged = c.mergedGroups('food');
  const reps = [...new Set([...subjects.keys()].map((k) => merged.get(k) ?? k))];
  if (!S.selectedSubject && reps.length) S.selectedSubject = reps[0];
  const r = S.selectedSubject ? c.reviews(S.selectedSubject, 'food') : null;
  return h('div', {},
    h('div', { class: 'row' }, reps.map((k) => h('button', { class: k === S.selectedSubject ? 'tab on' : 'tab', onclick: () => { S.selectedSubject = k; render(); } }, subjects.get(k) ?? k))),
    r && h('div', {},
      h('h3', {}, r.score === null ? 'No reviews from your web yet' : `${(r.score * 5).toFixed(1)} / 5 from ${r.people} people in your web, ${r.ring1} of them people you know`),
      h('p', { class: 'muted' }, `Counted by lineage (${r.lineages}); each lineage's weight capped at 1.0. Merged subjects: ${[...merged.entries()].filter(([, v]) => v === r.representative).map(([k]) => subjects.get(k) ?? k).join(' = ') || '—'}`),
      r.inWeb.map((x) =>
        h('div', { class: 'card' + (x.flags.level === 'hide' ? ' hidden' : '') },
          h('b', {}, nameEl(x.rec.author)), ` ${(x.rating * 5).toFixed(1)}★ `, x.node ? h('span', { class: 'muted' }, `ring ${x.node.ring}, weight ${x.weight.toFixed(2)}`) : null,
          h('div', {}, x.flags.level === 'hide' ? '[collapsed: flagged by multiple lineages in your web]' : x.text),
          x.flags.level === 'label' ? h('div', { class: 'warn' }, `Flagged by people in your web: ${x.flags.reasons.join(', ')}`) : null,
          flagButton('record', x.rec.id, 'food'),
        ),
      ),
      r.outside.length ? h('details', {}, h('summary', {}, `${r.outside.length} reviews from outside your web (not counted)`), r.outside.map((x) => h('div', { class: 'card dim' }, nameEl(x.rec.author), ` ${(x.rating * 5).toFixed(1)}★ — ${x.text}`))) : null,
    ),
    h('h3', {}, 'Write a review'),
    h('div', { class: 'form' },
      h('label', {}, 'Subject ', h('select', { id: 'rsub' }, [...subjects.entries()].map(([k, n]) => h('option', { value: k }, n)))),
      h('label', {}, '…or external id (osm:node/…, wikidata:Q…, isbn:…) ', h('input', { id: 'rext' })),
      h('label', {}, 'Rating (0–5) ', h('input', { id: 'rrat', type: 'number', min: 0, max: 5, step: 0.5, value: 4 })),
      h('label', {}, 'Text ', h('textarea', { id: 'rtxt', maxlength: 2000 })),
      h('button', {
        disabled: S.readOnly,
        onclick: () => act('Signing review…', async () => {
          const ext = val('rext').trim();
          const k = val('rsub');
          const subject: CborValue = ext ? ext : k.startsWith('rec:') ? fromHex(k.slice(4)) : k.slice(4);
          await write('content.review', { subject, rating: Math.round((Number(val('rrat')) / 5) * 10000), text: val('rtxt'), media: [], scopes: ['food'] });
        }),
      }, 'Sign & publish review'),
    ),
  );
}

function viewFeed() {
  const c = S.content!;
  const f = c.feed(S.geo);
  const list = S.feedTab === 'main' ? f.main : f.beyond;
  return h('div', {},
    h('div', { class: 'row' },
      h('button', { class: S.feedTab === 'main' ? 'tab on' : 'tab', onclick: () => { S.feedTab = 'main'; render(); } }, `Your web (${f.main.length})`),
      h('button', { class: S.feedTab === 'beyond' ? 'tab on' : 'tab', onclick: () => { S.feedTab = 'beyond'; render(); } }, `Beyond your web (${f.beyond.length})`),
      h('label', {}, ' Your area geohash ', h('input', { value: S.geo, size: 7, onchange: (ev: Event) => { S.geo = (ev.target as HTMLInputElement).value.slice(0, 6); render(); } })),
    ),
    list.map((r) => {
      const p = r.rec.payload;
      const hidden = r.flags.level === 'hide' || r.flags.level === 'sanction';
      return h('div', { class: 'card' + (hidden ? ' hidden' : '') },
        h('div', { class: 'meta' }, h('span', { class: 'kind' }, String(p.kind)), ' ', nameEl(r.rec.author), r.node ? ` · ring ${r.node.ring}` : '', ` · rank ${r.rank.toFixed(3)} (T ${r.T.toFixed(2)} × decay ${r.decay.toFixed(2)} × locality ${r.locality} × (1+${r.endorse.toFixed(2)}) × flags)`),
        h('div', { class: 'text' }, hidden ? '[collapsed: flagged by multiple independent lineages in your web]' : String(p.text)),
        r.flags.level === 'label' ? h('div', { class: 'warn' }, 'Flagged by people in your web: ' + r.flags.reasons.join(', ')) : null,
        r.claims.map((cl) =>
          h('div', { class: 'claim' + (cl.retracted ? ' retracted' : '') },
            h('b', {}, `Claim ${cl.id}: `), cl.text,
            cl.versions.length > 1 ? h('div', { class: 'small muted' }, 'Corrected. Previous: ', cl.versions.slice(0, -1).map((v) => `“${v.text}”`).join(' → '), ` (${cl.versions[cl.versions.length - 1].reason ?? ''})`) : null,
            cl.retracted ? h('div', { class: 'warn' }, 'RETRACTED: ' + cl.retracted) : h('div', { class: 'small' }, `confidence ${cl.confidence.toFixed(2)} · confirmed by ${cl.confirmLineages} independent lineages (${cl.witnesses} eyewitness${cl.witnesses === 1 ? '' : 'es'}), disputed by ${cl.disputeLineages}${cl.context ? `, ${cl.context} context/out-of-web notes` : ''}`),
            !cl.retracted && h('span', {},
              h('button', { class: 'small', disabled: S.readOnly, onclick: () => act('Corroborating…', () => write('content.corroborate', { target: [fromHex(cl.currentRef), cl.id], stance: 'confirm', basis: 'witnessed', evidence: [] })) }, 'I witnessed this'),
              h('button', { class: 'small', disabled: S.readOnly, onclick: () => act('Disputing…', () => write('content.corroborate', { target: [fromHex(cl.currentRef), cl.id], stance: 'dispute', basis: 'secondhand', evidence: [] })) }, 'Dispute'),
            ),
          ),
        ),
        h('div', {},
          h('button', { class: 'small', disabled: S.readOnly, onclick: () => act('Endorsing…', () => write('content.endorse', { post: fromHex(r.rec.id), active: true })) }, 'Endorse'),
          flagButton('record', r.rec.id, 'local-news'),
        ),
      );
    }),
    h('h3', {}, 'Post to the local feed'),
    h('div', { class: 'form' },
      h('label', {}, 'Kind ', h('select', { id: 'pk' }, POST_KINDS.map((k) => h('option', { value: k }, k)))),
      h('label', {}, 'Text ', h('textarea', { id: 'ptxt', maxlength: 2000 })),
      h('label', {}, 'Claims (one per line, optional) ', h('textarea', { id: 'pcl' })),
      h('label', {}, 'Geohash (5–6 chars; coarser is more private) ', h('input', { id: 'pgeo', value: S.geo.slice(0, 5) })),
      h('button', {
        disabled: S.readOnly,
        onclick: () => act('Signing post…', async () => {
          const claims = val('pcl').split('\n').map((s) => s.trim()).filter(Boolean).map((t, i) => ({ id: 'c' + (i + 1), text: t }));
          await write('content.post', { text: val('ptxt'), media: [], geo: val('pgeo'), kind: val('pk'), tags: [], expires_at: now() + 7 * DAY, claims });
        }),
      }, 'Sign & publish'),
    ),
  );
}

function viewIntegrity() {
  const e = S.engine!;
  const st = S.store;
  const succ = successions(st, e.input.records);
  const forks = [...st.kels.values()].filter((k) => k.fork.kind !== 'none');
  const revoked: [string, string, number][] = [];
  for (const k of st.kels.values()) for (const d of k.tipState.devices.values()) if (d.closure) revoked.push([k.idHex, d.desc.label, d.closure.valid_until_seq]);
  const live = e.liveFlags().filter((f) => f.payload.target_kind === 'identity');
  const targets = [...new Set(live.map((f) => hex(f.payload.target as Uint8Array)))];
  return h('div', {},
    h('h3', {}, 'Sanctions in your view'),
    e.sanctions.length
      ? h('ul', {}, e.sanctions.map((s) => h('li', {}, nameEl(s.identity), ` — ${s.kind}${s.open ? ' (lockout open until a cutoff below the fork)' : ''}: ${s.evidence}. Onset ${new Date(s.onset).toISOString().slice(0, 10)}.`, (() => { const sh = e.sanctionShares.get(s.identity); return sh ? h('div', { class: 'small muted' }, 'Vouch liability: ', [...sh.entries()].map(([u, x]) => `${name(u)} ${(x * 100).toFixed(0)}% share`).join(', ')) : null; })())))
      : h('p', { class: 'muted' }, 'None.'),
    h('h3', {}, 'Identity flags (counted by lineage, weighted by your trust)'),
    h('ul', {}, targets.map((t) => { const s = e.flagScore('identity', t); return h('li', {}, nameEl(t), ` F=${s.F.toFixed(2)} from ${s.againstLineages} lineage(s) → ${s.level}`, h('span', { class: 'small muted' }, ` (${live.filter((f) => hex(f.payload.target as Uint8Array) === t).length} flag records total; outsiders have no vote)`)); })),
    h('h3', {}, 'Equivocation proofs'),
    st.incidents.size ? h('ul', {}, [...st.incidents.values()].map((i) => h('li', {}, nameEl(i.author), ` device double-signed sequence ${i.f}: ${short(recText(fromHex(i.left)))} vs ${short(recText(fromHex(i.right)))}`))) : h('p', { class: 'muted' }, 'None.'),
    h('h3', {}, 'Key event log forks'),
    forks.length ? h('ul', {}, forks.map((k) => h('li', {}, nameEl(k.idHex), ` ${k.fork.kind}${k.fork.kind === 'frozen' ? ': ' + k.fork.reason : ' in favour of the pre-committed rotation'}`))) : h('p', { class: 'muted' }, 'None.'),
    h('h3', {}, 'Revoked devices'),
    h('ul', {}, revoked.map(([i, l, n]) => h('li', {}, nameEl(i), ` “${l}” valid through seq ${n}; later records rejected`))),
    h('h3', {}, 'Successions & social recovery'),
    h('ul', {}, succ.map((s) => h('li', {}, nameEl(s.old), ' → ', nameEl(s.new), s.certified ? ` certified by ${s.votes.length} of ${s.guardians.length} guardians (m=${s.m}): ${s.votes.map(name).join(', ')}` : s.disputed ? ' DISPUTED (two successors)' : ` self-claim (${s.problem ?? `${s.votes.length}/${s.m} votes`})`, h('div', { class: 'small muted' }, 'A certificate is evidence; to carry trust over, issue a fresh edge to the new identity.')))),
  );
}

let pendingRotation: { packet: Uint8Array; id: string } | null = null;
let pendingOfflineRotation: { packet: Uint8Array; id: string; identity: string; rootVaultHash: string; nextVaultHash: string } | null = null;

function offlineKelSignerBox(defaultContext?: Uint8Array) {
  let ctxFile: Uint8Array | null = defaultContext ?? null;
  let vaultFile: Uint8Array | null = null;
  let confirmOffRoot: Uint8Array | null = null;
  let confirmOffNext: Uint8Array | null = null;
  const fileInput = (max: number, label: string, setter: (b: Uint8Array) => void) =>
    h('input', {
      type: 'file',
      onchange: async (ev: Event) => {
        try {
          const b = await readBoundedFile((ev.target as HTMLInputElement).files?.[0], max, label);
          if (b) setter(b);
        } catch (e) {
          setFlash((e as Error).message, true);
        }
      },
    });
  if (pendingOfflineRotation) {
    const por = pendingOfflineRotation;
    return h('div', { class: 'form' },
      h('b', {}, 'Confirm offline rotation vault backups before exporting .rtkel'),
      h('p', {}, 'Both rotated vault files were downloaded. Re-select the saved copies and re-enter their passphrases; the signed .rtkel rotation event is released only after backup confirmation.'),
      h('label', {}, 'Saved new root vault ', fileInput(MAX_VAULT_FILE, 'new root vault', (b) => (confirmOffRoot = b))),
      h('label', {}, 'New root passphrase ', h('input', { id: 'okcrp', type: 'password' })),
      h('label', {}, 'Saved new next-root vault ', fileInput(MAX_VAULT_FILE, 'new next-root vault', (b) => (confirmOffNext = b))),
      h('label', {}, 'New next-root passphrase ', h('input', { id: 'okcnp', type: 'password' })),
      h('button', {
        onclick: async () => {
          const rp = val('okcrp'), np = val('okcnp'), rf = confirmOffRoot, nf = confirmOffNext;
          try {
            if (!rf || !nf) throw new Error('select both saved vault files');
            if (hex(H32(rf)) !== por.rootVaultHash || hex(H32(nf)) !== por.nextVaultHash) {
              throw new Error('selected vault files do not match the downloaded backups');
            }
            await rpc('confirmRotation', { owner: fromHex(por.identity), packet: por.packet, rootVault: rf, rootPass: rp, nextVault: nf, nextPass: np });
            download(`ringtrust-kel-rotation-${por.id.slice(0, 8)}.rtkel`, por.packet);
            pendingOfflineRotation = null;
            setFlash(`Offline rotation backups confirmed. Downloaded signed .rtkel (${por.id.slice(0, 12)}…) for online import.`);
          } catch (e) {
            setFlash((e as Error).message, true);
          }
        },
      }, 'Confirm saved vaults & download signed .rtkel'),
      h('button', { class: 'small', onclick: () => { pendingOfflineRotation = null; render(); } }, 'Cancel'),
    );
  }
  return h('div', { class: 'form' },
    h('b', {}, 'Disconnected offline KEL signer (zero network calls)'),
    h('p', { class: 'muted' }, 'Sign a KEL event on an offline machine using an exported KEL context (.rtkelctx) and your root or next-root vault file.'),
    h('label', {}, 'KEL context file (.rtkelctx) ', fileInput(MAX_KEL_CONTEXT_BYTES, 'KEL context', (b) => (ctxFile = b))),
    h('label', {}, 'Action ', h('select', { id: 'okact' }, [
      ['device_revoke', 'Revoke a device (root vault)'],
      ['device_add', 'Add a new device (root vault)'],
      ['rotation', 'Rotate root key (next-root vault; also resolves frozen forks)'],
    ].map(([k, l]) => h('option', { value: k }, l)))),
    h('label', {}, 'Root or next-root vault file ', fileInput(MAX_VAULT_FILE, 'vault', (b) => (vaultFile = b))),
    h('label', {}, 'Vault passphrase ', h('input', { id: 'okpass', type: 'password' })),
    h('label', {}, 'Optional parent KEL event ID hex (rotation recovery; blank = canonical tip / fork ancestor) ', h('input', { id: 'okparent' })),
    h('label', {}, 'Device ID hex (revoke) or Device label (add) ', h('input', { id: 'okdev' })),
    h('label', {}, 'Cutoff seq N (revoke, 0=none) ', h('input', { id: 'okseq', type: 'number', min: 0, value: 0 })),
    h('label', {}, 'Cutoff head ID hex (revoke, if N>0) ', h('input', { id: 'okhead' })),
    h('label', {}, 'New vault passphrase (for device_add or rotation new root) ', h('input', { id: 'oknp1', type: 'password' })),
    h('label', {}, 'Repeat new passphrase ', h('input', { id: 'oknp1b', type: 'password' })),
    h('label', {}, 'New next-root passphrase (rotation only) ', h('input', { id: 'oknp2', type: 'password' })),
    h('label', {}, 'Repeat new next-root passphrase ', h('input', { id: 'oknp2b', type: 'password' })),
    h('button', {
      onclick: async () => {
        const action = val('okact') as 'device_revoke' | 'device_add' | 'rotation';
        const pass = val('okpass');
        const parentId = val('okparent').trim() || undefined;
        const dev = val('okdev').trim();
        const seqN = Number(val('okseq'));
        const headHex = val('okhead').trim();
        const np1 = val('oknp1'), np1b = val('oknp1b'), np2 = val('oknp2'), np2b = val('oknp2b');
        const ctx = ctxFile, vf = vaultFile;
        try {
          if (S.clockNeedsReconciliation) throw new Error('resolve the clock discrepancy before offline signing');
          if (!ctx) throw new Error('select a KEL context file');
          if (!vf) throw new Error('select the root or next-root vault file');
          if (action === 'device_add') {
            if (np1 !== np1b || np1.length < 12) throw new Error('new device passphrase confirmation mismatch or <12 chars');
            const r = await rpc<{ packet: Uint8Array; id: string; deviceVault: Uint8Array }>('offlineKelOp', {
              contextBytes: ctx, action: 'device_add', rootVault: vf, rootPass: pass, label: dev || 'offline-device', newDevicePass: np1, now: now(),
            });
            download(`ringtrust-device-${r.id.slice(0, 8)}.rtvault`, r.deviceVault);
            download(`ringtrust-kel-device_add-${r.id.slice(0, 8)}.rtkel`, r.packet);
            setFlash(`Offline kel.device_add signed (${r.id.slice(0, 12)}…). Save the device vault and import the .rtkel file online.`);
          } else if (action === 'device_revoke') {
            if (!/^[0-9a-f]{96}$/.test(dev)) throw new Error('enter the 96-hex-char device ID to revoke');
            const head = seqN > 0 ? fromHex(headHex) : null;
            const r = await rpc<{ packet: Uint8Array; id: string }>('offlineKelOp', {
              contextBytes: ctx, action: 'device_revoke', rootVault: vf, rootPass: pass, body: { device: fromHex(dev), valid_until_seq: seqN, head }, now: now(),
            });
            download(`ringtrust-kel-revoke-${r.id.slice(0, 8)}.rtkel`, r.packet);
            setFlash(`Offline kel.device_revoke signed (${r.id.slice(0, 12)}…). Import the .rtkel file online to publish.`);
          } else {
            if (np1 !== np1b || np2 !== np2b || np1.length < 12 || np2.length < 12 || np1 === np2) {
              throw new Error('two distinct confirmed passphrases (≥12 chars) required for rotated vaults');
            }
            const r = await rpc<{ packet: Uint8Array; id: string; identity: string; rootVault: Uint8Array; nextVault: Uint8Array }>('offlineKelOp', {
              contextBytes: ctx, action: 'rotation', parentId, nextVault: vf, nextPass: pass, newRootPass: np1, newNextPass: np2, now: now(),
            });
            // Download ONLY the rotated vaults first; gate release of the signed .rtkel on backup confirmation (finding 5).
            download(`ringtrust-root-rotated-${r.id.slice(0, 8)}.rtvault`, r.rootVault);
            download(`ringtrust-next-root-rotated-${r.id.slice(0, 8)}.rtvault`, r.nextVault);
            pendingOfflineRotation = {
              packet: r.packet,
              id: r.id,
              identity: r.identity,
              rootVaultHash: hex(H32(r.rootVault)),
              nextVaultHash: hex(H32(r.nextVault)),
            };
            setFlash('Offline rotation vaults downloaded. Confirm both saved vault files below before exporting the signed .rtkel event.');
          }
        } catch (e) {
          setFlash((e as Error).message, true);
        }
      },
    }, 'Sign KEL event offline'),
  );
}

function viewIdentity() {
  const kel = S.store.kels.get(S.me!.id);
  if (!kel) return h('p', {}, 'Your identity is not yet on the relay.');
  const st = kel.tipState;
  let rootFile: Uint8Array | null = null;
  let addRootFile: Uint8Array | null = null;
  let nextFile: Uint8Array | null = null;
  let savedNewRoot: Uint8Array | null = null;
  let savedNewNext: Uint8Array | null = null;
  let importKelFile: Uint8Array | null = null;
  const fileInput = (setter: (b: Uint8Array) => void, max = MAX_VAULT_FILE, label = 'file') =>
    h('input', { type: 'file', onchange: async (ev: Event) => { try { const b = await readBoundedFile((ev.target as HTMLInputElement).files?.[0], max, label); if (b) setter(b); } catch (e) { setFlash((e as Error).message, true); } } });
  const recovery = st.recovery ? { m: st.recovery.m, guardians: st.recovery.guardians } : null;

  /** Read ONE canonical post-sync snapshot inside the lock for every root action (F7, finding 5). */
  function canonicalSnapshot(opts?: { allowFrozenForRotation?: boolean; parentId?: string }) {
    const k = S.store.kels.get(S.me!.id);
    if (!k) throw new Error('identity KEL missing');
    if (k.fork.kind === 'frozen' && !opts?.allowFrozenForRotation) {
      throw new Error('KEL fork is frozen; resolve with rotation first');
    }
    const baseNode = opts?.parentId ? k.nodes.get(k.resolveAlias(opts.parentId)) : k.tip;
    if (!baseNode || !k.isCanonical(baseNode.id)) throw new Error('selected rotation parent is not on the canonical KEL path');
    const tipState = baseNode.state;
    return {
      kel: k,
      kelHead: { id: fromHex(baseNode.id), seq: baseNode.env.seq, ts: baseNode.env.ts },
      expectedRoot: hex(nextRootCommitment(tipState.root)),
      expectedNext: hex(tipState.next),
      devices: [...tipState.devices.values()].filter((d) => d.active).sort((a, b) => (a.id < b.id ? -1 : 1)).map((d) => descriptorValue(d.desc)),
      recovery: tipState.recovery ? { m: tipState.recovery.m, guardians: tipState.recovery.guardians } : null,
      isRecovery: k.fork.kind === 'frozen' || baseNode.id !== k.tip.id,
    };
  }

  return h('div', {},
    h('p', {}, 'Identity ', h('code', {}, idText(fromHex(S.me!.id)))),
    h('p', { class: 'muted' }, `Key event log: ${kel.canonical.length} events, fork status ${kel.fork.kind}. Current root and next-root keys are held offline in your vault files.`),
    h('table', {}, h('tr', {}, ['seq', 'event', 'record'].map((x) => h('th', {}, x))), kel.canonical.map((id) => { const n = kel.nodes.get(id)!; return h('tr', {}, h('td', {}, n.env.seq), h('td', {}, n.env.type), h('td', { class: 'small' }, short(recText(fromHex(id))))); })),
    h('h3', {}, 'Devices'),
    h('ul', {}, [...st.devices.values()].map((d) => h('li', {}, `${d.desc.label} (${d.id.slice(0, 12)}…) ${d.id === S.me!.deviceId ? '(this browser)' : ''} — ${d.active ? 'active' : `closed at seq ${d.closure?.valid_until_seq}`}, caps: ${d.desc.caps.length}`))),
    h('h3', {}, 'Root operations (need your offline vault files)'),
    h('div', { class: 'form' },
      h('b', {}, 'Revoke a device'),
      h('label', {}, 'Root vault file ', fileInput((b) => (rootFile = b))),
      h('label', {}, 'Root passphrase ', h('input', { id: 'rpp', type: 'password' })),
      h('label', {}, 'Device ', h('select', { id: 'rvd' }, [...st.devices.values()].filter((d) => d.active).map((d) => h('option', { value: d.id }, d.desc.label)))),
      h('label', {}, 'Last genuine sequence number (0 = none) ', h('input', { id: 'rvn', type: 'number', min: 0, value: 0 })),
      h('label', {}, 'Exact genuine head ID hex (required if sequence N is disputed) ', h('input', { id: 'rvhead' })),
      h('button', {
        onclick: () => {
          const dev = val('rvd'), n = Number(val('rvn')), headInput = val('rvhead').trim().toLowerCase(), pass = val('rpp'), file = rootFile;
          return act('Signing revocation with root key…', async () => {
            if (!file) throw new Error('choose the root vault file');
            await withWriteLock(async () => {
              const snap = canonicalSnapshot();
              await assertDurableHeadConsistent(idb.idbStorage, S.store, S.me!.id, '', 'kel');
              const devState = snap.kel.tipState.devices.get(dev);
              if (!devState || !devState.active) throw new Error('target device is no longer active in canonical KEL');
              let head: Uint8Array | null = null;
              if (n > 0) {
                const matches = [...S.store.records.values()].filter((x) => x.author === S.me!.id && x.device === dev && x.env.stream === 'relay' && x.env.seq === n);
                if (matches.length === 0) throw new Error('no record of that device at that sequence');
                if (matches.length > 1) {
                  if (!/^[0-9a-f]{64}$/.test(headInput)) {
                    throw new Error(`sequence ${n} has ${matches.length} conflicting records; enter the exact 64-hex-char genuine record ID`);
                  }
                  const picked = matches.find((m) => m.idHex === S.store.resolve(headInput));
                  if (!picked) throw new Error('entered head ID does not match any record at that sequence');
                  head = fromHex(headInput);
                } else {
                  if (headInput && S.store.resolve(headInput) !== matches[0].idHex) {
                    throw new Error('entered head ID does not match the record at that sequence');
                  }
                  head = headInput ? fromHex(headInput) : matches[0].id;
                }
              }
              const r = await rpc<{ packet: Uint8Array }>('rootOp', {
                action: 'device_revoke', rootVault: file, rootPass: pass, expectedRoot: snap.expectedRoot,
                body: { device: fromHex(dev), valid_until_seq: n, head }, kelHead: snap.kelHead, now: now(),
              });
              await commitAndPublishRelayPacket(r.packet);
            });
          });
        },
      }, 'Revoke'),
    ),
    h('div', { class: 'form' },
      h('b', {}, 'Add a new device'),
      h('label', {}, 'Root vault file ', fileInput((b) => (addRootFile = b))),
      h('label', {}, 'Root passphrase ', h('input', { id: 'adpp', type: 'password' })),
      h('label', {}, 'New device label ', h('input', { id: 'adlbl', value: 'second-device' })),
      h('label', {}, 'New device vault passphrase ', h('input', { id: 'adnp', type: 'password' })),
      h('label', {}, 'Repeat new device passphrase ', h('input', { id: 'adnp2', type: 'password' })),
      h('button', {
        onclick: () => {
          const pass = val('adpp'), lbl = val('adlbl') || 'device', np = val('adnp'), np2 = val('adnp2'), file = addRootFile;
          return act('Adding device with root key…', async () => {
            if (!file) throw new Error('choose the root vault file');
            if (np !== np2 || np.length < 12) throw new Error('new device passphrase confirmation mismatch or <12 chars');
            await withWriteLock(async () => {
              const snap = canonicalSnapshot();
              await assertDurableHeadConsistent(idb.idbStorage, S.store, S.me!.id, '', 'kel');
              const r = await rpc<{ packet: Uint8Array; deviceVault: Uint8Array; deviceId: string }>('rootOp', {
                action: 'device_add', rootVault: file, rootPass: pass, expectedRoot: snap.expectedRoot,
                label: lbl, newDevicePass: np, kelHead: snap.kelHead, now: now(),
              });
              download(`ringtrust-device-${r.deviceId.slice(0, 8)}.rtvault`, r.deviceVault);
              await commitAndPublishRelayPacket(r.packet);
            });
          });
        },
      }, 'Add device & download vault'),
    ),
    h('div', { class: 'form' },
      h('b', {}, 'Rotate root key (pre-committed next key becomes root)'),
      pendingRotation
        ? h('div', {},
            h('p', {}, 'Two new vault files were downloaded. Select the saved copies and re-enter their passphrases; nothing is published until they open and match the signed rotation.'),
            h('label', {}, 'Saved new root vault ', fileInput((b) => (savedNewRoot = b))),
            h('label', {}, 'New root passphrase ', h('input', { id: 'cnrp', type: 'password' })),
            h('label', {}, 'Saved new next-root vault ', fileInput((b) => (savedNewNext = b))),
            h('label', {}, 'New next-root passphrase ', h('input', { id: 'cnnp', type: 'password' })),
            h('button', {
              onclick: () => {
                const rp = val('cnrp'), np = val('cnnp'), rf = savedNewRoot, nf = savedNewNext, pr = pendingRotation!;
                return act('Checking saved vaults, then publishing rotation…', async () => {
                  if (!rf || !nf) throw new Error('select both saved files');
                  await rpc('confirmRotation', { packet: pr.packet, rootVault: rf, rootPass: rp, nextVault: nf, nextPass: np });
                  await withWriteLock(async () => {
                    const prev = hex(decodePacket(pr.packet).envelope.prev!);
                    const snap = canonicalSnapshot({ allowFrozenForRotation: true, parentId: prev });
                    await assertDurableHeadConsistent(idb.idbStorage, S.store, S.me!.id, '', 'kel', { allowRecoveryRotation: snap.isRecovery });
                    if (!snap.isRecovery && snap.kel.tip.id !== snap.kel.resolveAlias(prev)) {
                      pendingRotation = null;
                      throw new Error('your key event log changed since this rotation was prepared; prepare it again (the old one was not published)');
                    }
                    await commitAndPublishRelayPacket(pr.packet, { recovery: snap.isRecovery });
                  });
                  pendingRotation = null;
                });
              },
            }, 'Confirm saved files and publish'),
            h('button', { class: 'small', onclick: () => { pendingRotation = null; render(); } }, 'Cancel'),
          )
        : h('div', {},
            h('label', {}, 'Current next-root vault file ', fileInput((b) => (nextFile = b))),
            h('label', {}, 'Next-root passphrase ', h('input', { id: 'npp', type: 'password' })),
            h('label', {}, 'Optional recovery parent KEL event ID hex (blank = canonical tip / fork ancestor) ', h('input', { id: 'rpar' })),
            h('label', {}, 'New root vault passphrase ', h('input', { id: 'nrp', type: 'password' })),
            h('label', {}, 'Repeat new root vault passphrase ', h('input', { id: 'nrp2', type: 'password' })),
            h('label', {}, 'New next-root vault passphrase ', h('input', { id: 'nnp', type: 'password' })),
            h('label', {}, 'Repeat new next-root vault passphrase ', h('input', { id: 'nnp2', type: 'password' })),
            h('p', { class: 'muted' }, recovery ? `Your social-recovery policy (${recovery.m} of ${recovery.guardians.length} guardians) is carried over unchanged.` : 'No social-recovery policy is set.'),
            h('button', {
              onclick: () => {
                const np = val('npp'), parentId = val('rpar').trim() || undefined, nrp = val('nrp'), nrp2 = val('nrp2'), nnp = val('nnp'), nnp2 = val('nnp2'), file = nextFile;
                return act('Preparing rotation (pre-rotation)…', async () => {
                  if (!file) throw new Error('choose the next-root vault file');
                  if (nrp !== nrp2 || nnp !== nnp2) throw new Error('new passphrase confirmations differ');
                  if (nrp.length < 12 || nnp.length < 12 || nrp === nnp) throw new Error('two different new passphrases (≥12 chars) required');
                  const r = await withWriteLock(async () => {
                    const snap = canonicalSnapshot({ allowFrozenForRotation: true, parentId });
                    return rpc<{ packet: Uint8Array; rootVault: Uint8Array; nextVault: Uint8Array }>('rootOp', {
                      action: 'rotation', nextVault: file, nextPass: np, expectedNext: snap.expectedNext,
                      newRootPass: nrp, newNextPass: nnp, devices: snap.devices, closed: [], recovery: snap.recovery,
                      kelHead: snap.kelHead, now: now(),
                    });
                  });
                  download(`ringtrust-root-${S.me!.id.slice(0, 8)}-rotated.rtvault`, r.rootVault);
                  download(`ringtrust-next-root-${S.me!.id.slice(0, 8)}-rotated.rtvault`, r.nextVault);
                  pendingRotation = { packet: r.packet, id: hex(recordIdOfPacket(r.packet)) };
                });
              },
            }, 'Prepare rotation'),
          ),
    ),
    h('h3', {}, 'Offline custody (disconnected KEL export / sign / import)'),
    h('div', { class: 'form' },
      h('button', {
        onclick: () => act('Exporting KEL context…', async () => {
          await withWriteLock(async () => {
            const ctx = exportCanonicalKelContext(S.store, S.me!.id);
            download(`ringtrust-kel-context-${S.me!.id.slice(0, 8)}.rtkelctx`, ctx);
            setFlash('Exported KEL context (.rtkelctx, including aliases and fork evidence). Transfer to an offline session to sign KEL events.');
          });
        }),
      }, 'Export KEL context (.rtkelctx)'),
      h('label', {}, 'Import signed KEL packet (.rtkel) ', fileInput((b) => (importKelFile = b), MAX_PACKET_FILE, 'signed KEL packet')),
      h('button', {
        onclick: () => {
          const f = importKelFile;
          return act('Verifying and publishing signed KEL event…', async () => {
            if (!f) throw new Error('select a signed .rtkel packet file');
            const pkt = decodeImportedKelPacket(f);
            await withWriteLock(async () => {
              const info = verifyImportedKelPacket(S.store, S.me!.id, pkt);
              await assertDurableHeadConsistent(idb.idbStorage, S.store, S.me!.id, '', 'kel', { allowRecoveryRotation: info.isRecovery });
              await commitAndPublishRelayPacket(pkt, { recovery: info.isRecovery });
            });
          });
        },
      }, 'Verify & publish signed KEL packet'),
    ),
    offlineKelSignerBox(),
  );
}

let fixtures: { name: string; id: string; role: string }[] = [];
function viewDemo() {
  const quick = [['Ana Ito', 9000, 8000], ['Ben Okafor', 8000, 7000], ['Eva Lind', 8500, 7000], ['Town Library', 6000, 2000]] as const;
  const picks = quick.map(([n, s, i]) => ({ f: fixtures.filter((x) => x.name === n), s, i, n }));
  const clockDays = S.clockOffset / DAY;
  return h('div', {},
    h('p', {}, 'The relay can seed a simulated town (RT_SEED=1). Every simulated person has real Ed25519 + ML-DSA-65 keys; every record was verified by the relay and again by your browser.'),
    h('h3', {}, '1. Join the town'),
    h('p', { class: 'muted' }, 'Vouch for four residents, chosen by their identity id from the relay’s fixture directory (display names are self-asserted and never used to pick who you sign for).'),
    h('ul', { class: 'small' }, picks.map((p) => h('li', {}, `${p.n}: `, p.f.length === 1 ? h('code', {}, idText(fromHex(p.f[0].id))) : h('span', { class: 'warn' }, p.f.length ? 'ambiguous — refused' : 'not available')))),
    h('button', {
      disabled: S.readOnly,
      onclick: () => {
        const ok = picks.filter((p) => p.f.length === 1 && S.store.kels.has(p.f[0].id));
        if (!ok.length) return setFlash('No fixture identities available on this relay', true);
        if (!confirm('Sign trust edges for these identity ids?\n\n' + ok.map((p) => `${p.n}\n${idText(fromHex(p.f[0].id))}`).join('\n\n'))) return;
        return act('Signing edges…', async () => {
          for (const p of ok) await write('trust.edge', { subject: fromHex(p.f[0].id), source: p.s, introduce: p.i, depth: 3, scopes: ['*'], visibility: 'public' });
        });
      },
    }, 'Vouch for Ana, Ben, Eva and the Library'),
    h('h3', {}, '2. Let time pass (viewer clock)'),
    h('p', { class: 'muted' }, `Every timing rule uses the time your node first saw a record. Brand-new edges count 0 and new identities are on probation, so advance your local clock to watch trust warm up. Projection offset: +${clockDays.toFixed(1)} days (it only moves forward).`),
    h('div', { class: 'row' }, [1, 7, 15, 30].map((d) => h('button', { onclick: async () => { S.clockOffset += d * DAY; await saveClock(); recompute(); render(); } }, `+${d} day${d > 1 ? 's' : ''}`))),
    h('p', { class: 'small muted' }, 'The offset only changes how your trust view is projected. Signed timestamps, first-seen times and grant expiry always use the real clock.'),
    h('h3', {}, '3. What to look for'),
    h('ul', {},
      h('li', {}, 'Web of trust: 24 “Fan” sybils behind compromised Victor share one lineage; brigaders outside your web are not reachable.'),
      h('li', {}, 'Local feed: the bridge story is flagged by the 24 sybils but stays visible (one lineage); the correction and the retracted rumour are shown inline; Ines’ thief post is cut off by her revocation.'),
      h('li', {}, 'Reviews: Café Lumen merges with its duplicate; brigaders’ zero ratings are not counted.'),
      h('li', {}, 'Integrity: Sam Promo is sanctioned by three lineages and Dan pays vouch liability; Zed is caught equivocating; Kai’s root theft resolves in favour of his pre-committed rotation; Lea’s succession is certified by her guardians.'),
    ),
  );
}

function viewCrypto() {
  return h('div', {},
    h('p', {}, `Profile rt-poc-1. Secure context: ${isSecureContext ? 'yes' : 'NO'}. Transport: ${S.status ? JSON.stringify(S.status.transport) : '…'}.`),
    h('table', {},
      h('tr', {}, ['Function', 'Algorithm', 'PQ'].map((x) => h('th', {}, x))),
      [
        ['Record signatures', 'Ed25519 AND ML-DSA-65 (both must verify)', 'hybrid'],
        ['Circle sealing', 'X-Wing (ML-KEM-768 + X25519) → HKDF-SHA-384 → XChaCha20-Poly1305', 'hybrid'],
        ['Identifiers', 'BLAKE2b-256 (records, identities), BLAKE2b-384 (commitments, key ids, payloads)', 'symmetric'],
        ['Key vaults', 'Argon2id (64 MiB, t=3, p=4) → XChaCha20-Poly1305', 'symmetric'],
        ['Randomness', 'Web Crypto getRandomValues (OS CSPRNG)', '—'],
      ].map((r) => h('tr', {}, r.map((c) => h('td', {}, c)))),
    ),
    h('p', { class: 'muted' }, `Verified locally: ${S.store.kels.size} identities, ${S.store.records.size} records. Full list: CRYPTOGRAPHY.md in the repository.`),
  );
}

// ---------------- render ----------------
const app = document.getElementById('app')!;
function render() {
  app.replaceChildren();
  const header = h('header', {},
    h('h1', {}, 'Ringtrust'),
    h('span', { class: 'muted' }, 'decentralized web of trust · post-quantum hybrid signatures'),
    S.me && S.unlocked ? h('button', { class: 'right', onclick: lock }, 'Lock') : null,
    S.me ? h('button', { class: 'right', onclick: () => refresh() }, 'Sync') : null,
  );
  app.append(header);
  if (!isSecureContext) {
    app.append(h('div', { class: 'error' }, 'This page is not a secure context. Serve it over HTTPS (or plain HTTP on localhost only). Refusing to handle keys.'));
    return;
  }
  if (S.clockNeedsReconciliation) {
    const cr = S.clockNeedsReconciliation;
    app.append(h('div', { class: 'error' },
      `Stored high-water clock (${new Date(cr.storedLast).toISOString()}) is ahead of wall clock (${new Date(cr.wallNow).toISOString()}). Reconcile before syncing or signing: `,
      h('button', { class: 'small', onclick: async () => { S.lastClock = Date.now(); S.clockNeedsReconciliation = null; await saveClock(); await refresh(); } }, 'Reset signing clock to wall time'),
      ' ',
      h('button', { class: 'small', onclick: async () => { S.lastClock = cr.storedLast; S.clockNeedsReconciliation = null; await saveClock(); await refresh(); } }, 'Confirm stored high-water mark'),
    ));
  }
  if (S.readOnly) {
    app.append(h('div', { class: 'notice' }, `Read-only mode (${S.readOnlyReason}): retained private history and circle records remain accessible; authoring is disabled.`));
  }
  if (S.flash) app.append(h('div', { class: S.flashBad ? 'error' : 'notice', onclick: () => { S.flash = ''; render(); } }, S.flash, h('span', { class: 'muted' }, '  (click to dismiss)')));
  if (S.busy) app.append(h('div', { class: 'busy' }, S.busy));
  if (!S.me) {
    app.append(
      created
        ? h('div', { class: 'form' },
            h('h2', {}, 'Save your root vault files'),
            h('p', {}, 'Two files were downloaded: your current root key and your pre-committed next root key, each under its own passphrase. Keep them apart and offline. Losing both means the identity cannot be recovered; a thief holding only the current root key cannot rotate.'),
            h('label', {}, 'Display name (self-asserted) ', h('input', { id: 'pname', maxlength: 64 })),
            h('label', {}, 'Select the saved root vault file ', h('input', { type: 'file', onchange: async (ev: Event) => { try { savedRoot = await readVaultFile((ev.target as HTMLInputElement).files?.[0]); } catch (e) { setFlash((e as Error).message, true); } } })),
            h('label', {}, 'Select the saved next-root vault file ', h('input', { type: 'file', onchange: async (ev: Event) => { try { savedNext = await readVaultFile((ev.target as HTMLInputElement).files?.[0]); } catch (e) { setFlash((e as Error).message, true); } } })),
            h('label', {}, h('input', { type: 'checkbox', id: 'saved' }), ' I saved both files in separate places'),
            h('button', { onclick: publishIdentity }, 'Publish identity'),
            h('button', { class: 'small', onclick: abortPendingCreation }, 'Cancel / restart identity creation'),
          )
        : h('div', { class: 'form' },
            h('h2', {}, 'Create your identity'),
            h('p', { class: 'muted' }, 'Keys are generated in this browser and never leave it unencrypted. Your identity is the hash of its first key event, so keys can rotate without losing trust.'),
            h('label', {}, 'Device label ', h('input', { id: 'dlabel', value: 'browser' })),
            h('label', {}, 'Device passphrase (unlocks this browser) ', h('input', { id: 'dp', type: 'password' })),
            h('label', {}, 'Repeat device passphrase ', h('input', { id: 'dp2', type: 'password' })),
            h('label', {}, 'Root vault passphrase ', h('input', { id: 'rp', type: 'password' })),
            h('label', {}, 'Repeat root vault passphrase ', h('input', { id: 'rp2', type: 'password' })),
            h('label', {}, 'Next-root vault passphrase ', h('input', { id: 'np', type: 'password' })),
            h('label', {}, 'Repeat next-root vault passphrase ', h('input', { id: 'np2', type: 'password' })),
            h('button', { onclick: () => { const g = [genPass(), genPass(), genPass()]; (document.getElementById('dp') as HTMLInputElement).value = g[0]; (document.getElementById('dp2') as HTMLInputElement).value = g[0]; (document.getElementById('rp') as HTMLInputElement).value = g[1]; (document.getElementById('rp2') as HTMLInputElement).value = g[1]; (document.getElementById('np') as HTMLInputElement).value = g[2]; (document.getElementById('np2') as HTMLInputElement).value = g[2]; for (const id of ['dp', 'dp2', 'rp', 'rp2', 'np', 'np2']) (document.getElementById(id) as HTMLInputElement).type = 'text'; } }, 'Generate strong passphrases (write them down)'),
            h('button', { onclick: createIdentity }, 'Generate keys and vaults'),
          ),
      offlineKelSignerBox(),
    );
    return;
  }
  if (!S.unlocked) {
    app.append(h('div', { class: 'form' }, h('h2', {}, 'Unlock'), h('p', { class: 'muted' }, idText(fromHex(S.me.id))), h('label', {}, 'Device passphrase ', h('input', { id: 'up', type: 'password', onkeydown: (e: KeyboardEvent) => e.key === 'Enter' && unlock() })), h('button', { onclick: unlock }, 'Unlock'),
      h('button', { class: 'small', onclick: async () => { if (confirm('Delete all local data, including this device key? Your identity survives only if you keep the root vault files.')) { await idb.wipeAll(); if (__STATIC_RELAY__) await wipeBrowserRelay(); location.reload(); } } }, 'Reset this browser')));
    app.append(offlineKelSignerBox());
    return;
  }
  const tabs: [string, string][] = [['trust', 'Web of trust'], ['feed', 'Local feed'], ['reviews', 'Reviews'], ['integrity', 'Integrity'], ['identity', 'Identity & keys'], ['demo', 'Demo'], ['crypto', 'Crypto']];
  app.append(h('nav', {}, tabs.map(([k, l]) => h('button', { class: S.tab === k ? 'tab on' : 'tab', onclick: () => { S.tab = k; render(); } }, l))));
  if (!S.engine) {
    app.append(h('p', {}, 'Waiting for your identity to sync…'));
    return;
  }
  const views: Record<string, () => HTMLElement> = { trust: viewTrust, feed: viewFeed, reviews: viewReviews, integrity: viewIntegrity, identity: viewIdentity, demo: viewDemo, crypto: viewCrypto };
  try {
    app.append(h('main', {}, views[S.tab]()));
  } catch (e) {
    app.append(h('div', { class: 'error' }, 'View error: ' + (e as Error).message));
  }
  app.append(h('footer', { class: 'muted' }, `Clock ${new Date(now()).toISOString().slice(0, 16)}Z${S.clockOffset ? ` · trust view projected +${(S.clockOffset / DAY).toFixed(1)}d (demo)` : ''} · ${S.store.records.size} verified records`));
}

// ---------------- boot ----------------
(async () => {
  render();
  if (!isSecureContext) return;
  if (__STATIC_RELAY__) {
    S.busy = 'Initializing local demo relay (seeding simulated town on first visit)…';
    render();
    await new Promise((r) => setTimeout(r, 0));
    const relay = await createBrowserRelay();
    apiFetch = relay.fetcher;
    S.busy = '';
  }
  try {
    S.status = await (await apiFetch('/api/status', { credentials: 'omit' })).json();
    fixtures = ((await (await apiFetch('/api/fixtures', { credentials: 'omit' })).json()) as { directory: typeof fixtures }).directory ?? [];
  } catch {
    /* offline */
  }
  await loadLocalState();
  if (!S.clockNeedsReconciliation) {
    if (S.me) {
      await withIdentityLock(S.me.id, async () => {
        await flushOutbox().catch(() => undefined);
        const pc = await idb.kvGet<PendingCreation>('pendingCreation');
        if (pc && pc.stage === 'publishing' && !(await idb.outboxAll()).length) {
          await idb.kvDelete('pendingCreation');
        }
        await sync();
      });
    } else {
      await sync();
    }
  }
  render();
  setInterval(() => S.unlocked && refresh(), 30000);
})();
