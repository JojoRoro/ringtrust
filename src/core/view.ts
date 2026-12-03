// Bridge: verified Store (+ viewer's decryption keys) -> engine ViewInput.

import { equal, hex } from './bytes.ts';
import type { CborMap } from './cbor.ts';
import { openCircle } from './circle.ts';
import { H32 } from './crypto.ts';
import { DEFAULT_POLICY, type Incident, type LRecord, type Policy, type ViewInput, computeEdgeSlots, resolveAliasPrincipals } from './engine.ts';
import type { Store, StoredRecord } from './store.ts';

export interface ViewerKeys {
  viewer: string;
  encSecrets: Uint8Array[]; // viewer's device X-Wing secret seeds
  keySetId?: string; // optional explicit key-set identifier when decryption runs in a worker
}

export class CircleCache {
  m = new Map<string, { data: CborMap; refs: Uint8Array[] } | null>();
  keyTag: string | null = null;

  /** Invalidate cached open attempts whenever the active viewer or decryption key set changes (finding 15). */
  syncKeys(tag: string) {
    if (this.keyTag !== tag) {
      this.m.clear();
      this.keyTag = tag;
    }
  }
}

function keyTagFor(keys: ViewerKeys): string {
  if (keys.keySetId !== undefined) return keys.viewer + '|' + keys.keySetId;
  if (!keys.encSecrets.length) return keys.viewer + '|none';
  return keys.viewer + '|' + keys.encSecrets.map((s) => hex(H32(s))).sort().join(',');
}

function openWith(r: StoredRecord, keys: ViewerKeys, cache: CircleCache): { data: CborMap; refs: Uint8Array[] } | null | undefined {
  if (r.payload === null) return null;
  cache.syncKeys(keyTagFor(keys));
  const cached = cache.m.get(r.idHex);
  if (cached !== undefined) return cached;
  // "never tried" (no keys yet) is distinct from "failed with this key": only cache attempts.
  if (!keys.encSecrets.length) return undefined;
  let o: { data: CborMap; refs: Uint8Array[] } | null = null;
  for (const s of keys.encSecrets) {
    o = openCircle(r.env, r.payload as CborMap, s);
    if (o) break;
  }
  cache.m.set(r.idHex, o);
  return o;
}

export function logicalRecord(store: Store, r: StoredRecord, keys: ViewerKeys, cache: CircleCache): LRecord | null {
  let why = store.ineligibility(r);
  // Circle targets: check decrypted inner target against exact outer refs[0], then resolve to statement.
  if (why === 'tombstoned' && r.env.visibility === 'circle') {
    const confirmed = store.tombstonesOf(r.idHex).some((t) => {
      if (store.ineligibility(t) !== null) return false;
      if (t.env.refs.length !== 1 || store.resolve(hex(t.env.refs[0])) !== r.idHex) return false;
      const o = openWith(t, keys, cache);
      return !!o && equal(o.data.target as Uint8Array, t.env.refs[0]);
    });
    if (!confirmed) why = store.ineligibility(r, true);
  }
  if (why !== null) return null;
  let payload: CborMap | null = null;
  if (r.env.visibility === 'public') payload = r.payload as CborMap;
  else if (r.env.visibility === 'private') payload = r.author === keys.viewer ? (r.payload as CborMap) : null;
  else {
    const o = openWith(r, keys, cache);
    if (o) {
      payload = o.data;
      if (r.env.type === 'record.tombstone' && (r.env.refs.length !== 1 || !equal(o.data.target as Uint8Array, r.env.refs[0]))) payload = null;
    }
  }
  if (!payload) return null;
  const kel = store.kels.get(r.author)!;
  const grant = kel.stateAt(hex(r.env.kel!))?.devices.get(r.device)?.addedKelSeq ?? 0;
  return {
    id: r.idHex,
    unsignedHex: r.unsignedHex,
    author: r.author,
    type: r.env.type,
    payload,
    localSeen: r.firstSeen,
    ord: [r.anchorSeq, grant, r.device, r.env.seq],
    stream: r.env.stream === 'local' ? 'local' : 'relay',
    visibility: r.env.visibility,
  };
}

const ordCmp = (a: LRecord, b: LRecord) => {
  for (let i = 0; i < 4; i++) if (a.ord[i] !== b.ord[i]) return a.ord[i] < b.ord[i] ? -1 : 1;
  return a.id < b.id ? -1 : 1;
};

export function buildViewInput(store: Store, keys: ViewerKeys, now: number, cache = new CircleCache(), policy?: Policy): ViewInput {
  cache.syncKeys(keyTagFor(keys));
  const records: LRecord[] = [];
  for (const r of store.records.values()) {
    const l = logicalRecord(store, r, keys, cache);
    if (l) records.push(l);
  }
  const inceptions = new Map<string, { id: string; localSeen: number }>();
  const frozen = new Set<string>();
  for (const [id, kel] of store.kels) {
    inceptions.set(id, { id: kel.genesis, localSeen: store.firstSeenKel.get(id) ?? now });
    if (kel.fork.kind === 'frozen') frozen.add(id);
  }
  // Derived from the exact same canonical-filtered evidence set and qualifying-closure test as Store.ineligibility.
  const equivocations: Incident[] = [];
  for (const inc of store.incidents.values()) {
    if (inc.forensic) continue;
    if (!store.kels.has(inc.author)) continue;
    const closed = store.isEquivocationCleared(inc.author, inc.device, inc);
    equivocations.push({ identity: inc.author, onset: inc.observedAt, kind: 'equivocation', open: !closed, evidence: `device ${inc.device.slice(0, 12)} double-signed seq ${inc.f}` });
  }
  const P = policy ?? DEFAULT_POLICY;
  // Resolve both device-record aliases and KEL aliases (finding 10).
  const resolveId = (id: string) => store.resolveAny(id);
  const timeById = new Map(records.map((r) => [r.id, r.localSeen]));
  const slots = computeEdgeSlots(
    records.filter((r) => r.type === 'trust.edge'),
    (id) => timeById.get(id) ?? now,
    P,
  );
  const aliasPrincipal = resolveAliasPrincipals(records, slots, now, P.warmupMs, resolveId);
  return { viewer: keys.viewer, now, records, inceptions, equivocations, frozen, aliasPrincipal, resolveId, policy };
}

// ---------- succession & social recovery (council §6) ----------
export interface SuccessionInfo {
  request: string; // primary record id
  canonicalEstablishment: string | null; // canonical old_est KEL node id
  old: string;
  new: string;
  m: number | null;
  guardians: string[];
  votes: string[]; // sorted distinct guardian identities
  voteIds: string[]; // original signed vote record IDs for audit
  certified: boolean;
  disputed: boolean;
  problem: string | null;
}

export function successions(store: Store, records: LRecord[]): SuccessionInfo[] {
  const out: SuccessionInfo[] = [];
  const validSucc = new Map<string, { info: SuccessionInfo; canonicalOldEst: string }>();

  // Step 1: validate every succession request first (resolving verified KEL aliases).
  for (const s of records.filter((r) => r.type === 'identity.succession')) {
    const p = s.payload;
    const oldId = hex(p.old as Uint8Array);
    const newId = hex(p.new as Uint8Array);
    const info: SuccessionInfo = {
      request: s.id,
      canonicalEstablishment: null,
      old: oldId,
      new: newId,
      m: null,
      guardians: [],
      votes: [],
      voteIds: [],
      certified: false,
      disputed: false,
      problem: null,
    };
    out.push(info);
    if (s.author !== newId || oldId === newId) {
      info.problem = 'succession must be authored by the new identity';
      continue;
    }
    const newKel = store.kels.get(newId);
    const newGen = hex(p.new_genesis as Uint8Array);
    if (!newKel || !newKel.has(newGen) || newKel.resolveAlias(newGen) !== newKel.genesis) {
      info.problem = 'new genesis mismatch';
      continue;
    }
    const oldKel = store.kels.get(oldId);
    const est = hex(p.old_est as Uint8Array);
    const canonicalEst = oldKel?.resolveAlias(est);
    const node = canonicalEst ? oldKel?.nodes.get(canonicalEst) : undefined;
    if (!oldKel || !oldKel.has(est) || !node || !oldKel.isCanonical(est) || !['kel.inception', 'kel.rotation'].includes(node.env.type)) {
      info.problem = 'old establishment event not on canonical old KEL';
      continue;
    }
    info.canonicalEstablishment = node.id;
    // Policy of the *current* canonical establishment must be the referenced one.
    if (oldKel.tipState.establishment !== node.id) {
      info.problem = 'a newer establishment event exists; request is stale';
      continue;
    }
    const pol = node.state.recovery;
    if (!pol) {
      info.problem = 'no recovery policy: unendorsed self-claim';
      continue;
    }
    info.m = pol.m;
    info.guardians = pol.guardians.map(hex);
    validSucc.set(s.id, { info, canonicalOldEst: node.id });
  }

  // Step 2: only validated succession requests may accept/supersede a guardian's live vote.
  // Key by (guardian, old identity, canonical old_est) and resolve request aliases via store.resolve.
  const liveVote = new Map<string, { vote: LRecord; reqId: string }>();
  for (const v of records.filter((r) => r.type === 'identity.recovery_vote').sort(ordCmp)) {
    const reqId = store.resolve(hex(v.payload.request as Uint8Array));
    const target = validSucc.get(reqId);
    if (!target || !target.info.guardians.includes(v.author)) continue;
    liveVote.set(`${v.author}|${target.info.old}|${target.canonicalOldEst}`, { vote: v, reqId });
  }

  for (const [reqId, { info }] of validSucc) {
    const latest = new Map<string, LRecord>();
    for (const lv of liveVote.values()) {
      if (lv.reqId === reqId) latest.set(lv.vote.author, lv.vote);
    }
    info.votes = [...latest.keys()].sort();
    info.voteIds = info.votes.map((g) => latest.get(g)!.id);
    info.certified = info.votes.length >= info.m!;
  }

  // Step 3: two qualifying successors for the same old identity -> dispute
  const byOld = new Map<string, SuccessionInfo[]>();
  for (const i of out) if (i.certified) byOld.set(i.old, [...(byOld.get(i.old) ?? []), i]);
  for (const list of byOld.values())
    if (new Set(list.map((l) => l.new)).size > 1)
      for (const l of list) {
        l.disputed = true;
        l.certified = false;
      }
  return out;
}
