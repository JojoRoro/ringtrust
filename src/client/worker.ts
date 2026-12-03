// Key worker: the only place in the browser where private keys exist (council §5).
// Terminated on lock; the main thread never receives secret material.
// Every owned writable secret buffer is wiped in a finally block covering its full lifetime (finding 16).

import { Author, ALL_CAPS, type DeviceKeys, deviceFromSeeds, deviceAddBody, inception } from '../core/author.ts';
import { equal, fromHex, hex, wipe } from '../core/bytes.ts';
import { decode, isMap, type CborMap, type CborValue } from '../core/cbor.ts';
import { openCircle } from '../core/circle.ts';
import { randomBytes, signingKeysFromSeeds, type SigningKeys } from '../core/crypto.ts';
import {
  bundleOf,
  bundleValue,
  decodePacket,
  descriptorValue,
  nextRootCommitment,
  parseBundle as parseBundleFrom,
  parseDescriptor,
} from '../core/protocol.ts';
import { bstr, exactKeys } from '../core/schema.ts';
import { Store } from '../core/store.ts';
import { type DeviceSecrets, type RootSecrets, localAad, localOpen, localSeal, openVault, sealVault } from '../core/vault.ts';

let device: { keys: DeviceKeys; owner: Uint8Array } | null = null;

const YEAR = 365 * 24 * 3600 * 1000;

function wipeDeviceKeys(k: DeviceKeys | undefined | null) {
  if (!k) return;
  wipe(k.sign.edSeed, k.sign.mlSeed, k.sign.mlSecret, k.encSeed, k.storeKey);
}

function wipeSecrets(s: DeviceSecrets | RootSecrets | undefined | null) {
  if (!s) return;
  wipe(s.ed, s.ml);
  if ('enc' in s) wipe(s.enc, s.storeKey);
}

function need() {
  if (!device) throw new Error('locked');
  return device;
}

function deviceFromSecrets(s: DeviceSecrets, label: string, expires: number): DeviceKeys {
  return deviceFromSeeds(s.ed, s.ml, s.enc, s.storeKey, label, ALL_CAPS, expires);
}

const MAX_KEL_CONTEXT_BYTES = 2 * 1024 * 1024;
const MAX_PACKET_BYTES = 262144;

function drawRootSecrets(): RootSecrets {
  let ed: Uint8Array | undefined;
  let ml: Uint8Array | undefined;
  try {
    ed = randomBytes(32);
    ml = randomBytes(32);
    return { ed, ml };
  } catch (e) {
    wipe(ed, ml);
    throw e;
  }
}

function drawDeviceSecrets(): DeviceSecrets {
  let ed: Uint8Array | undefined;
  let ml: Uint8Array | undefined;
  let enc: Uint8Array | undefined;
  let storeKey: Uint8Array | undefined;
  try {
    ed = randomBytes(32);
    ml = randomBytes(32);
    enc = randomBytes(32);
    storeKey = randomBytes(32);
    return { ed, ml, enc, storeKey };
  } catch (e) {
    wipe(ed, ml, enc, storeKey);
    throw e;
  }
}

function parseOfflineKelContext(contextBytes: Uint8Array) {
  const v = decode(contextBytes, MAX_KEL_CONTEXT_BYTES);
  if (!isMap(v)) throw new Error('invalid KEL context');
  exactKeys(v, ['v', 'kind', 'identity', 'kelPackets']);
  if (v.v !== 1 || v.kind !== 'ringtrust/v1/kel-context') throw new Error('unsupported KEL context format');
  const identity = bstr(v.identity, 'identity', 32);
  if (!Array.isArray(v.kelPackets) || v.kelPackets.length === 0) throw new Error('empty KEL context');
  const store = new Store();
  for (const raw of v.kelPackets) {
    const pk = bstr(raw as CborValue, 'kelPacket');
    if (pk.length > MAX_PACKET_BYTES) throw new Error('KEL packet in context exceeds 256 KiB bound');
    const r = store.admit(pk, 0);
    if (r.status !== 'accepted' && r.status !== 'duplicate') throw new Error('KEL context failed verification: ' + JSON.stringify(r));
  }
  const kel = store.kels.get(hex(identity));
  if (!kel) throw new Error('identity not found in KEL context');
  return { identity, kel };
}

export type WorkerMsg = { id: number; op: string; [k: string]: unknown };

export const ops: Record<string, (m: WorkerMsg) => Promise<unknown> | unknown> = {
  async createIdentity(m) {
    const now = m.now as number;
    let rootS: RootSecrets | undefined;
    let nextS: RootSecrets | undefined;
    let devS: DeviceSecrets | undefined;
    let root: SigningKeys | undefined;
    let next: SigningKeys | undefined;
    let dev: DeviceKeys | undefined;
    let promoted = false;
    try {
      rootS = drawRootSecrets();
      nextS = drawRootSecrets();
      devS = drawDeviceSecrets();
      root = signingKeysFromSeeds(rootS.ed, rootS.ml);
      next = signingKeysFromSeeds(nextS.ed, nextS.ml);
      const inc = inception(root, next, null, now);
      const author = new Author(inc.identity, { id: inc.id, seq: 1, ts: now }, inc.id);
      dev = deviceFromSecrets(devS, (m.label as string) || 'browser', now + 2 * YEAR);
      const add = author.kel('kel.device_add', deviceAddBody(dev), root, now);
      // Vaults (separate passphrases), then re-open verification before returning.
      const deviceVault = await sealVault('device', inc.identity, devS, m.devicePass as string);
      const rootVault = await sealVault('root', inc.identity, rootS, m.rootPass as string);
      const nextVault = await sealVault('next-root', inc.identity, nextS, m.nextPass as string);
      const rOpen = await openVault(rootVault, m.rootPass as string, { role: 'root', owner: inc.identity });
      wipeSecrets(rOpen.secrets);
      const nOpen = await openVault(nextVault, m.nextPass as string, { role: 'next-root', owner: inc.identity });
      wipeSecrets(nOpen.secrets);
      const dOpen = await openVault(deviceVault, m.devicePass as string, { role: 'device', owner: inc.identity });
      wipeSecrets(dOpen.secrets);

      wipeDeviceKeys(device?.keys);
      device = { keys: dev, owner: inc.identity };
      promoted = true;
      return {
        identity: hex(inc.identity),
        genesis: hex(inc.id),
        packets: [inc.packet, add.packet],
        deviceVault,
        rootVault,
        nextVault,
        deviceId: hex(dev.id),
        descriptor: descriptorValue(dev.desc),
      };
    } finally {
      wipeSecrets(rootS);
      wipeSecrets(nextS);
      wipe(root?.mlSecret, next?.mlSecret);
      if (!promoted) {
        wipeSecrets(devS);
        wipeDeviceKeys(dev);
      }
    }
  },

  /** Unlock against the externally verified grant (identity, device id, descriptor from the canonical KEL). */
  async unlock(m) {
    const owner = m.owner as Uint8Array;
    let secrets: DeviceSecrets | undefined;
    let keys: DeviceKeys | undefined;
    let committed = false;
    try {
      const opened = await openVault(m.vault as Uint8Array, m.pass as string, { role: 'device', owner });
      secrets = opened.secrets as DeviceSecrets;
      const desc = parseDescriptor(m.descriptor as CborMap); // from the verified KEL, not from local storage
      keys = deviceFromSecrets(secrets, desc.label, desc.expires_at);
      if (hex(keys.id) !== (m.deviceId as string)) throw new Error('vault is for a different device');
      if (hex(keys.sign.edPublic) !== hex(desc.sign.ed) || hex(keys.sign.mlPublic) !== hex(desc.sign.ml)) {
        throw new Error('vault signing keys do not match the granted device');
      }
      if (hex(keys.encPublic) !== hex(desc.enc)) throw new Error('vault encryption key does not match the granted device');
      wipeDeviceKeys(device?.keys);
      device = { keys, owner };
      committed = true;
      return { identity: hex(owner), deviceId: hex(keys.id) };
    } finally {
      if (!committed) {
        wipeSecrets(secrets);
        wipeDeviceKeys(keys);
      }
    }
  },

  lock() {
    wipeDeviceKeys(device?.keys);
    device = null;
    return true;
  },

  write(m) {
    const d = need();
    const a = new Author(d.owner, m.kelHead as { id: Uint8Array; seq: number; ts: number }, new Uint8Array(32));
    const heads = m.heads as Record<string, { id: Uint8Array; seq: number; ts: number }>;
    for (const [k, v] of Object.entries(heads)) a.heads.set(k, v);
    const r = a.write(d.keys, m.type as string, m.logical as CborMap, {
      visibility: m.visibility as 'public' | 'circle' | 'private',
      refs: (m.refs as Uint8Array[]) ?? [],
      recipients: (m.recipients as Uint8Array[]) ?? [],
      innerRefs: (m.innerRefs as Uint8Array[]) ?? [],
      now: m.now as number,
    });
    return { packet: r.packet, id: hex(r.id), seq: r.env.seq, ts: r.env.ts };
  },

  open(m) {
    const d = need();
    const out: Record<string, CborMap | null> = {};
    for (const [id, packet] of Object.entries(m.items as Record<string, Uint8Array>)) {
      const p = decodePacket(packet);
      const o = openCircle(p.envelope, p.payload as CborMap, d.keys.encSeed);
      out[id] = o ? { data: o.data, refs: o.refs } : null;
    }
    return out;
  },

  sealLocal(m) {
    const d = need();
    return localSeal(d.keys.storeKey, localAad(d.owner, d.keys.id, 'local', m.pk as string), m.value as Uint8Array);
  },
  openLocal(m) {
    const d = need();
    return localOpen(d.keys.storeKey, localAad(d.owner, d.keys.id, 'local', m.pk as string), m.sealed as Uint8Array);
  },

  /** Online root-signed KEL operation. Root secrets are wiped on every exit path. */
  async rootOp(m) {
    const d = need();
    const kelHead = m.kelHead as { id: Uint8Array; seq: number; ts: number };
    const a = new Author(d.owner, kelHead, new Uint8Array(32));
    const now = m.now as number;
    if (m.action === 'rotation') {
      let nextSecrets: RootSecrets | undefined;
      let incoming: SigningKeys | undefined;
      let newNextS: RootSecrets | undefined;
      let newNext: SigningKeys | undefined;
      try {
        const opened = await openVault(m.nextVault as Uint8Array, m.nextPass as string, { role: 'next-root', owner: d.owner });
        nextSecrets = opened.secrets as RootSecrets;
        if (hex(opened.header.key as Uint8Array) !== (m.expectedNext as string)) {
          throw new Error('this next-root vault does not match the commitment in your current KEL');
        }
        incoming = signingKeysFromSeeds(nextSecrets.ed, nextSecrets.ml);
        if (hex(nextRootCommitment(bundleOf(incoming))) !== (m.expectedNext as string)) {
          throw new Error('next-root keys do not match the KEL commitment');
        }
        newNextS = drawRootSecrets();
        newNext = signingKeysFromSeeds(newNextS.ed, newNextS.ml);
        const body: CborMap = {
          root: bundleValue(bundleOf(incoming)),
          next: nextRootCommitment(bundleOf(newNext)),
          devices: m.devices as CborMap[],
          closed: m.closed as CborMap[],
          recovery: (m.recovery as CborMap | null) ?? null,
        };
        const r = a.kel('kel.rotation', body, incoming, now);
        const rootVault = await sealVault('root', d.owner, nextSecrets, m.newRootPass as string);
        const nextVault = await sealVault('next-root', d.owner, newNextS, m.newNextPass as string);
        const rOpen = await openVault(rootVault, m.newRootPass as string, { role: 'root', owner: d.owner });
        wipeSecrets(rOpen.secrets);
        const nOpen = await openVault(nextVault, m.newNextPass as string, { role: 'next-root', owner: d.owner });
        wipeSecrets(nOpen.secrets);
        return { packet: r.packet, rootVault, nextVault };
      } finally {
        wipeSecrets(nextSecrets);
        wipeSecrets(newNextS);
        wipe(incoming?.mlSecret, newNext?.mlSecret);
      }
    }

    let rootSecrets: RootSecrets | undefined;
    let root: SigningKeys | undefined;
    let devSecrets: DeviceSecrets | undefined;
    let newDev: DeviceKeys | undefined;
    try {
      const opened = await openVault(m.rootVault as Uint8Array, m.rootPass as string, { role: 'root', owner: d.owner });
      rootSecrets = opened.secrets as RootSecrets;
      root = signingKeysFromSeeds(rootSecrets.ed, rootSecrets.ml);
      if (hex(opened.header.key as Uint8Array) !== (m.expectedRoot as string) || hex(nextRootCommitment(bundleOf(root))) !== (m.expectedRoot as string)) {
        throw new Error('this root vault is not the current root of your KEL');
      }
      if (m.action === 'device_revoke') {
        const r = a.kel('kel.device_revoke', m.body as CborMap, root, now);
        return { packet: r.packet };
      }
      if (m.action === 'device_add') {
        devSecrets = drawDeviceSecrets();
        newDev = deviceFromSecrets(devSecrets, (m.label as string) || 'device', now + 2 * YEAR);
        const deviceVault = await sealVault('device', d.owner, devSecrets, m.newDevicePass as string);
        const dOpen = await openVault(deviceVault, m.newDevicePass as string, { role: 'device', owner: d.owner });
        wipeSecrets(dOpen.secrets);
        const r = a.kel('kel.device_add', deviceAddBody(newDev), root, now);
        return { packet: r.packet, deviceVault, deviceId: hex(newDev.id), descriptor: descriptorValue(newDev.desc) };
      }
      throw new Error('unknown root action');
    } finally {
      wipeSecrets(rootSecrets);
      wipeSecrets(devSecrets);
      wipe(root?.mlSecret);
      wipeDeviceKeys(newDev);
    }
  },

  /** Re-open the saved rotated vault files and check them against the signed rotation before publishing or exporting. */
  async confirmRotation(m) {
    const owner = (m.owner as Uint8Array | undefined) ?? need().owner;
    const env = decodePacket(m.packet as Uint8Array).envelope;
    const incomingCommit = hex(nextRootCommitment(parseBundleFrom(env.body.root)));
    let r: Awaited<ReturnType<typeof openVault>> | undefined;
    let n: Awaited<ReturnType<typeof openVault>> | undefined;
    try {
      r = await openVault(m.rootVault as Uint8Array, m.rootPass as string, { role: 'root', owner });
      n = await openVault(m.nextVault as Uint8Array, m.nextPass as string, { role: 'next-root', owner });
      if (hex(r.header.key as Uint8Array) !== incomingCommit) throw new Error('saved root vault does not hold the new root key');
      if (hex(n.header.key as Uint8Array) !== hex(env.body.next as Uint8Array)) throw new Error('saved next-root vault does not match the new commitment');
      return true;
    } finally {
      wipeSecrets(r?.secrets);
      wipeSecrets(n?.secrets);
    }
  },

  /**
   * Disconnected offline KEL signing (review 03 F8). Zero network calls; works without
   * unlocking a device vault. Independently verifies the exported canonical KEL context first.
   */
  async offlineKelOp(m) {
    const { identity, kel } = parseOfflineKelContext(m.contextBytes as Uint8Array);
    const parentId = typeof m.parentId === 'string' && m.parentId ? m.parentId : kel.tip.id;
    const parentNode = kel.nodes.get(kel.resolveAlias(parentId));
    if (!parentNode || !kel.isCanonical(parentNode.id)) throw new Error('selected KEL parent is not on the canonical KEL path');
    if (m.action !== 'rotation' && parentNode.id !== kel.tip.id) throw new Error('non-rotation offline KEL events must build on the canonical KEL tip');
    if (kel.fork.kind === 'frozen' && m.action !== 'rotation') throw new Error('KEL fork is frozen; only a pre-committed rotation can resolve it');

    const st = parentNode.state;
    const author = new Author(identity, { id: fromHex(parentNode.id), seq: parentNode.env.seq, ts: parentNode.env.ts }, new Uint8Array(32));
    const expectedRoot = hex(nextRootCommitment(st.root));
    const expectedNext = hex(st.next);
    const now = m.now as number;

    if (m.action === 'rotation') {
      let nextSecrets: RootSecrets | undefined;
      let incoming: SigningKeys | undefined;
      let newNextS: RootSecrets | undefined;
      let newNext: SigningKeys | undefined;
      try {
        const opened = await openVault(m.nextVault as Uint8Array, m.nextPass as string, { role: 'next-root', owner: identity });
        nextSecrets = opened.secrets as RootSecrets;
        if (hex(opened.header.key as Uint8Array) !== expectedNext) throw new Error('next-root vault does not match KEL commitment');
        incoming = signingKeysFromSeeds(nextSecrets.ed, nextSecrets.ml);
        if (hex(nextRootCommitment(bundleOf(incoming))) !== expectedNext) throw new Error('next-root keys do not match KEL commitment');
        newNextS = drawRootSecrets();
        newNext = signingKeysFromSeeds(newNextS.ed, newNextS.ml);
        const closed = (m.closed as CborMap[] | undefined) ?? [];
        const closedIds = new Set(closed.map((c) => hex(c.device as Uint8Array)));
        const devices = [...st.devices.values()]
          .filter((d) => d.active && !closedIds.has(d.id))
          .sort((x, y) => (x.id < y.id ? -1 : 1))
          .map((d) => descriptorValue(d.desc));
        const recovery = st.recovery ? { m: st.recovery.m, guardians: st.recovery.guardians } : null;
        const body: CborMap = {
          root: bundleValue(bundleOf(incoming)),
          next: nextRootCommitment(bundleOf(newNext)),
          devices,
          closed,
          recovery,
        };
        const r = author.kel('kel.rotation', body, incoming, now);
        const rootVault = await sealVault('root', identity, nextSecrets, m.newRootPass as string);
        const nextVault = await sealVault('next-root', identity, newNextS, m.newNextPass as string);
        const rOpen = await openVault(rootVault, m.newRootPass as string, { role: 'root', owner: identity });
        wipeSecrets(rOpen.secrets);
        const nOpen = await openVault(nextVault, m.newNextPass as string, { role: 'next-root', owner: identity });
        wipeSecrets(nOpen.secrets);
        return { packet: r.packet, id: hex(r.id), identity: hex(identity), rootVault, nextVault };
      } finally {
        wipeSecrets(nextSecrets);
        wipeSecrets(newNextS);
        wipe(incoming?.mlSecret, newNext?.mlSecret);
      }
    }

    let rootSecrets: RootSecrets | undefined;
    let root: SigningKeys | undefined;
    let devSecrets: DeviceSecrets | undefined;
    let newDev: DeviceKeys | undefined;
    try {
      const opened = await openVault(m.rootVault as Uint8Array, m.rootPass as string, { role: 'root', owner: identity });
      rootSecrets = opened.secrets as RootSecrets;
      root = signingKeysFromSeeds(rootSecrets.ed, rootSecrets.ml);
      if (hex(opened.header.key as Uint8Array) !== expectedRoot || hex(nextRootCommitment(bundleOf(root))) !== expectedRoot) {
        throw new Error('root vault does not match current canonical root in KEL context');
      }
      if (m.action === 'device_revoke') {
        const body = m.body as CborMap;
        const devId = hex(body.device as Uint8Array);
        const devEntry = st.devices.get(devId);
        if (!devEntry) throw new Error('target device is unknown in KEL context');
        if (!devEntry.active && (!devEntry.closure || (body.valid_until_seq as number) >= devEntry.closure.valid_until_seq)) {
          throw new Error('target device is already closed and cutoff does not tighten');
        }
        const r = author.kel('kel.device_revoke', body, root, now);
        return { packet: r.packet, id: hex(r.id) };
      }
      if (m.action === 'device_add') {
        devSecrets = drawDeviceSecrets();
        newDev = deviceFromSecrets(devSecrets, (m.label as string) || 'offline-added-device', now + 2 * YEAR);
        const deviceVault = await sealVault('device', identity, devSecrets, m.newDevicePass as string);
        const dOpen = await openVault(deviceVault, m.newDevicePass as string, { role: 'device', owner: identity });
        wipeSecrets(dOpen.secrets);
        const r = author.kel('kel.device_add', deviceAddBody(newDev), root, now);
        return { packet: r.packet, id: hex(r.id), deviceVault, deviceId: hex(newDev.id), descriptor: descriptorValue(newDev.desc) };
      }
      throw new Error('unknown offline KEL action');
    } finally {
      wipeSecrets(rootSecrets);
      wipeSecrets(devSecrets);
      wipe(root?.mlSecret);
      wipeDeviceKeys(newDev);
    }
  },
};

export async function handleWorkerMessage(m: WorkerMsg): Promise<unknown> {
  const fn = ops[m.op];
  if (!fn) throw new Error('unknown op');
  return fn(m);
}

if (typeof self !== 'undefined' && typeof self.postMessage === 'function') {
  self.onmessage = async (ev: MessageEvent<WorkerMsg>) => {
    const m = ev.data;
    try {
      const result = await handleWorkerMessage(m);
      (self as unknown as Worker).postMessage({ id: m.id, ok: true, result });
    } catch (e) {
      (self as unknown as Worker).postMessage({ id: m.id, ok: false, error: e instanceof Error ? e.message : 'worker error' });
    }
  };
}
void equal;
