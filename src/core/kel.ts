// Key event log resolution (council §3): pre-rotation, device grants/revocations,
// fork handling. Signature checks go through protocol.verifyEnvelope (Suite 1).

import { equal, hex } from './bytes.ts';
import { encode } from './cbor.ts';
import {
  type Closure,
  type DeviceDescriptor,
  type Envelope,
  type PublicBundle,
  type RecoveryPolicy,
  bundleValue,
  descriptorValue,
  deviceKeyId,
  identityIdOf,
  nextRootCommitment,
  parseBundle,
  parseClosure,
  parseDescriptor,
  parsePolicy,
  unsignedBytes,
  verifyEnvelope,
} from './protocol.ts';

export const MAX_ACTIVE_DEVICES = 16;

export interface DeviceState {
  id: string; // hex of device key id
  desc: DeviceDescriptor;
  addedKelSeq: number;
  active: boolean;
  closure: Closure | null;
  closures: Closure[]; // history: each later closure must tighten onto the earlier prefix (store checks heads)
  closedBy: string[]; // KEL record ids of the closing events (parallel to closures)
}

export interface KelState {
  seq: number;
  ts: number;
  root: PublicBundle;
  next: Uint8Array;
  devices: Map<string, DeviceState>;
  recovery: RecoveryPolicy | null;
  usedRoots: Set<string>; // hex of encoded bundles used as root on this path
  rootBundles: PublicBundle[]; // bundles used as root on this path (for commitment checks)
  usedCommits: Set<string>;
  encKeys: Map<string, string>; // enc key hex -> device id
  establishment: string; // record id hex of last inception/rotation
}

export interface KelNode {
  id: string;
  env: Envelope;
  parent: string | null;
  children: string[];
  state: KelState;
  unsignedHex: string;
}

export type ForkStatus = { kind: 'none' } | { kind: 'resolved'; at: string } | { kind: 'frozen'; at: string; reason: string };

export class KelError extends Error {}

function cloneState(s: KelState): KelState {
  const devices = new Map<string, DeviceState>();
  for (const [k, d] of s.devices) devices.set(k, { ...d, closures: [...d.closures], closedBy: [...d.closedBy] });
  return { ...s, devices, usedRoots: new Set(s.usedRoots), rootBundles: [...s.rootBundles], usedCommits: new Set(s.usedCommits), encKeys: new Map(s.encKeys) };
}
const bundleHex = (b: PublicBundle) => hex(encode(bundleValue(b)));

export class Kel {
  identity: Uint8Array;
  idHex: string;
  nodes = new Map<string, KelNode>();
  aliases = new Map<string, string>(); // alias record id -> primary id (identical unsigned statement)
  canonical: string[] = [];
  canonicalSet = new Set<string>();
  fork: ForkStatus = { kind: 'none' };
  genesis: string;

  private constructor(identity: Uint8Array, genesis: KelNode) {
    this.identity = identity;
    this.idHex = hex(identity);
    this.genesis = genesis.id;
    this.nodes.set(genesis.id, genesis);
    this.resolve();
  }

  /** Validate and create a KEL from a signed inception envelope. */
  static fromInception(env: Envelope, recId: Uint8Array): Kel {
    if (env.type !== 'kel.inception') throw new KelError('not an inception');
    const b = env.body;
    const root = parseBundle(b.root);
    if (env.ts !== b.created_at) throw new KelError('inception ts must equal created_at');
    if (!verifyEnvelope(env, root)) throw new KelError('inception signature invalid');
    const next = b.next as Uint8Array;
    if (equal(next, nextRootCommitment(root))) throw new KelError('next must differ from current root commitment');
    const id = hex(recId);
    const state: KelState = {
      seq: 1,
      ts: env.ts,
      root,
      next,
      devices: new Map(),
      recovery: parsePolicy(b.recovery),
      usedRoots: new Set([bundleHex(root)]),
      rootBundles: [root],
      usedCommits: new Set([hex(next)]),
      encKeys: new Map(),
      establishment: id,
    };
    const identity = identityIdOf(env);
    if (state.recovery && state.recovery.guardians.some((g) => equal(g, identity))) throw new KelError('guardian cannot be owner');
    return new Kel(identity, { id, env, parent: null, children: [], state, unsignedHex: hex(unsignedBytes(env)) });
  }

  resolveAlias(id: string): string {
    return this.aliases.get(id) ?? id;
  }
  has(id: string): boolean {
    return this.nodes.has(id) || this.aliases.has(id);
  }
  get tip(): KelNode {
    return this.nodes.get(this.canonical[this.canonical.length - 1])!;
  }
  get tipState(): KelState {
    return this.tip.state;
  }

  /** Add a non-inception KEL event. Returns 'added' | 'alias'. Throws on invalid. Parent must exist. */
  add(env: Envelope, recId: Uint8Array): 'added' | 'alias' {
    if (!env.author || !equal(env.author, this.identity)) throw new KelError('author mismatch');
    const parentId = this.resolveAlias(hex(env.prev!));
    const parent = this.nodes.get(parentId);
    if (!parent) throw new KelError('missing parent');
    const id = hex(recId);
    if (this.nodes.has(id) || this.aliases.has(id)) return 'alias';
    const uh = hex(unsignedBytes(env));
    for (const c of parent.children) {
      if (this.nodes.get(c)!.unsignedHex === uh) {
        // An alias is a second signature over an identical statement: it must verify
        // against that statement's authorized signer before it is indexed.
        const signer = env.type === 'kel.rotation' ? parseBundle(env.body.root) : parent.state.root;
        if (!verifyEnvelope(env, signer)) throw new KelError('alias signature invalid');
        this.aliases.set(id, c);
        return 'alias';
      }
    }
    if (env.seq !== parent.state.seq + 1) throw new KelError('KEL seq must increment by one');
    if (env.ts < parent.state.ts) throw new KelError('KEL ts must be nondecreasing');
    const state = this.apply(parent.state, env, id);
    const node: KelNode = { id, env, parent: parentId, children: [], state, unsignedHex: uh };
    this.nodes.set(id, node);
    parent.children.push(id);
    this.resolve();
    return 'added';
  }

  private apply(ps: KelState, env: Envelope, id: string): KelState {
    const s = cloneState(ps);
    s.seq = env.seq;
    s.ts = env.ts;
    const b = env.body;
    if (env.type === 'kel.rotation') {
      const root = parseBundle(b.root);
      if (!equal(nextRootCommitment(root), ps.next)) throw new KelError('rotation key does not match pre-committed next root');
      if (ps.usedRoots.has(bundleHex(root))) throw new KelError('root bundle already used');
      if (!verifyEnvelope(env, root)) throw new KelError('rotation signature invalid');
      const next = b.next as Uint8Array;
      if (ps.usedCommits.has(hex(next))) throw new KelError('next commitment repeats a previous commitment');
      if (equal(next, nextRootCommitment(root))) throw new KelError('next commitment matches current root');
      // Path-local checks only (independent of arrival order of competing suffixes).
      for (const rb of ps.rootBundles) if (equal(next, nextRootCommitment(rb))) throw new KelError('next commitment matches a past root');
      for (const d of ps.devices.values()) {
        if (bundleHex(d.desc.sign) === bundleHex(root)) throw new KelError('incoming root equals an operational device key');
        if (equal(next, nextRootCommitment(d.desc.sign))) throw new KelError('next commitment matches an operational device key');
      }
      const listed = (b.devices as unknown[]).map((d) => parseDescriptor(d as never));
      const closed = (b.closed as unknown[]).map((c) => parseClosure(c as never));
      const listedIds = new Set<string>();
      for (const d of listed) {
        const did = hex(deviceKeyId(d.sign));
        listedIds.add(did);
        const existing = s.devices.get(did);
        if (existing) {
          if (!existing.active) throw new KelError('cannot re-list a retired device key');
          if (hex(encode(descriptorValue(existing.desc))) !== hex(encode(descriptorValue(d)))) throw new KelError('retained descriptor must be byte-identical');
        } else {
          if (bundleHex(d.sign) === bundleHex(root)) throw new KelError('device key equals the incoming root');
          if (equal(nextRootCommitment(d.sign), next)) throw new KelError('device key equals the committed next root');
          this.admitNewDevice(s, d, did, env.seq);
        }
      }
      const prevActive = [...ps.devices.values()].filter((d) => d.active).map((d) => d.id);
      const omitted = prevActive.filter((d) => !listedIds.has(d)).sort();
      const closedIds = closed.map((c) => hex(c.device));
      if (omitted.length !== closedIds.length || omitted.some((d, i) => d !== closedIds[i])) throw new KelError('rotation must close exactly every omitted active device');
      for (const c of closed) this.closeDevice(s, c, true, id);
      if ([...s.devices.values()].filter((d) => d.active).length > MAX_ACTIVE_DEVICES) throw new KelError('too many devices');
      s.root = root;
      s.next = next;
      s.usedRoots.add(bundleHex(root));
      s.rootBundles.push(root);
      s.usedCommits.add(hex(next));
      s.recovery = parsePolicy(b.recovery);
      if (s.recovery && s.recovery.guardians.some((g) => equal(g, this.identity))) throw new KelError('guardian cannot be owner');
      s.establishment = id;
      return s;
    }
    // Other root events are signed by the current root at the parent.
    if (!verifyEnvelope(env, ps.root)) throw new KelError('root signature invalid');
    if (env.type === 'kel.device_add') {
      const d = parseDescriptor(b.device);
      const did = hex(deviceKeyId(d.sign));
      if (equal(nextRootCommitment(d.sign), ps.next)) throw new KelError('device key equals the committed next root');
      this.admitNewDevice(s, d, did, env.seq);
      if ([...s.devices.values()].filter((x) => x.active).length > MAX_ACTIVE_DEVICES) throw new KelError('too many devices');
      return s;
    }
    if (env.type === 'kel.device_revoke') {
      this.closeDevice(s, parseClosure(b), false, id);
      return s;
    }
    throw new KelError('unexpected KEL type');
  }

  private admitNewDevice(s: KelState, d: DeviceDescriptor, did: string, kelSeq: number) {
    if (s.devices.has(did)) throw new KelError('device signing key reuse');
    if (s.usedRoots.has(bundleHex(d.sign))) throw new KelError('device key equals a root key');
    for (const x of s.devices.values()) if (bundleHex(x.desc.sign) === bundleHex(d.sign)) throw new KelError('device signing key reuse');
    const eh = hex(d.enc);
    if (s.encKeys.has(eh)) throw new KelError('encryption key reused by a different device');
    s.encKeys.set(eh, did);
    s.devices.set(did, { id: did, desc: d, addedKelSeq: kelSeq, active: true, closure: null, closures: [], closedBy: [] });
  }

  private closeDevice(s: KelState, c: Closure, fromRotation: boolean, eventId: string) {
    const did = hex(c.device);
    const d = s.devices.get(did);
    if (!d) throw new KelError('revoking unknown device');
    if (d.closure) {
      // may only tighten to an earlier prefix, never extend/switch
      if (fromRotation) throw new KelError('device already closed');
      if (c.valid_until_seq >= d.closure.valid_until_seq) throw new KelError('revocation may only tighten an existing cutoff');
    }
    d.active = false;
    d.closure = c;
    d.closures.push(c);
    d.closedBy.push(eventId);
  }

  /** Canonical path resolution per council §3 "Forks". */
  private resolve() {
    const path: string[] = [];
    let cur = this.nodes.get(this.genesis)!;
    let fork: ForkStatus = { kind: 'none' };
    for (;;) {
      path.push(cur.id);
      const kids = cur.children;
      if (kids.length === 0) break;
      if (kids.length === 1) {
        cur = this.nodes.get(kids[0])!;
        continue;
      }
      // Divergence: find branches containing a rotation consuming the outstanding commitment.
      const commit = hex(cur.state.next);
      const rotations: string[] = [];
      const winners: string[] = [];
      for (const k of kids) {
        const found = this.findConsumingRotations(k, commit);
        if (found.length) winners.push(k);
        rotations.push(...found);
      }
      const distinct = new Set(rotations.map((r) => this.nodes.get(r)!.unsignedHex));
      if (winners.length === 1 && distinct.size === 1) {
        fork = { kind: 'resolved', at: cur.id };
        cur = this.nodes.get(winners[0])!;
        continue;
      }
      fork = { kind: 'frozen', at: cur.id, reason: winners.length === 0 ? 'fork without committed rotation' : 'competing committed rotations' };
      break;
    }
    this.canonical = path;
    this.canonicalSet = new Set(path);
    this.fork = fork;
  }

  /** First rotations (per path) in subtree rooted at `id` that consume commitment `commit`. */
  private findConsumingRotations(id: string, commit: string): string[] {
    const n = this.nodes.get(id)!;
    const parent = this.nodes.get(n.parent!)!;
    if (n.env.type === 'kel.rotation' && hex(parent.state.next) === commit) return [id];
    if (hex(n.state.next) !== commit) return [];
    return n.children.flatMap((c) => this.findConsumingRotations(c, commit));
  }

  isCanonical(id: string): boolean {
    return this.canonicalSet.has(this.resolveAlias(id));
  }

  /** State at an anchor (record id), or null if unknown. */
  stateAt(id: string): KelState | null {
    return this.nodes.get(this.resolveAlias(id))?.state ?? null;
  }

  /** Active, unexpired encryption keys of this identity at the canonical tip. */
  activeDevices(): DeviceState[] {
    return [...this.tipState.devices.values()].filter((d) => d.active);
  }
}
