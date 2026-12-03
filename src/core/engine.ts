// Viewer-local trust engine (spec "Trust computation", "Distrust and flags",
// "Cooldowns"; council §7). Pure policy — no cryptography in this file.

import type { CborMap } from './cbor.ts';
import { hex } from './bytes.ts';

export const DAY = 24 * 3600 * 1000;

export interface Policy {
  D: number;
  delta: number;
  Q: number[]; // quota into ring k (index k)
  B: number;
  gamma: number;
  flagLabel: number;
  flagHide: number;
  hideLineages: number;
  sanctionF: number;
  sanctionLineages: number;
  warmupMs: number;
  probationMs: number;
  probationCap: number;
  edgesPerDay: number;
  edgesPerWeek: number;
  sanctionMs: number;
  sanctionRecoveryMs: number;
  lambda: number;
  liabilityRecoveryMs: number;
  edgeExpiryMs: number;
  flagsPerDay: number;
  credDeduction: number;
  credRecoveryMs: number;
  witnessMinT: number;
  witnessMinLineages: number;
  witnessMaxBackdateMs: number;
}

export const DEFAULT_POLICY: Policy = {
  D: 3,
  delta: 0.7,
  Q: [0, Infinity, 150, 40],
  B: 20,
  gamma: 0.5,
  flagLabel: 0.5,
  flagHide: 1.0,
  hideLineages: 2,
  sanctionF: 2.0,
  sanctionLineages: 3,
  warmupMs: 7 * DAY,
  probationMs: 14 * DAY,
  probationCap: 0.25,
  edgesPerDay: 10,
  edgesPerWeek: 50,
  sanctionMs: 30 * DAY,
  sanctionRecoveryMs: 30 * DAY,
  lambda: 0.5,
  liabilityRecoveryMs: 90 * DAY,
  edgeExpiryMs: 365 * DAY,
  flagsPerDay: 20,
  credDeduction: 0.25,
  credRecoveryMs: 30 * DAY,
  witnessMinT: 0.5,
  witnessMinLineages: 3,
  witnessMaxBackdateMs: DAY,
};

/** A record the viewer can read (public, opened circle, or own private), already verified. */
export interface LRecord {
  id: string; // hex (primary signed record id for audit)
  unsignedHex?: string; // delivery-order-independent canonical unsigned envelope hex
  author: string; // identity hex
  type: string;
  payload: CborMap;
  localSeen: number; // local first verified observation
  ord: [number, number, string, number]; // anchorSeq, grantSeq, device, seq (supersession)
  stream: 'relay' | 'local';
  visibility: 'public' | 'circle' | 'private';
}

export interface Incident {
  identity: string;
  onset: number;
  kind: 'equivocation' | 'flags';
  open?: boolean; // equivocation not yet closed by a cutoff below the fork
  evidence: string;
}

export interface ViewInput {
  viewer: string;
  now: number;
  records: LRecord[];
  inceptions: Map<string, { id: string; localSeen: number }>; // identity -> inception record
  equivocations: Incident[];
  frozen: Set<string>; // identities with unresolved KEL forks
  aliasPrincipal?: Map<string, { principal: string; scope: string }>; // validated flag alias -> principal, per scope
  resolveId?: (id: string) => string; // alias -> canonical primary statement id
  policy?: Policy;
}

export interface Query {
  topic: string; // '*' matches only wildcard edges
  geo?: string;
}

export interface PathInfo {
  nodes: string[]; // ring-1 contact first ... node
  pass: number;
  score: number;
}

export interface NodeView {
  id: string;
  ring: number;
  T: number;
  P: number;
  Pge: number[];
  lineages: Set<string>;
  primary: string;
  paths: PathInfo[];
  cP: Map<string, number>; // introducer -> c_P contribution (pre-multiplier)
  notes: string[];
}

export interface TrustView {
  query: Query;
  nodes: Map<string, NodeView>;
  excluded: Map<string, string>; // identity -> reason (e.g. own distrust)
}

// ---------------- helpers ----------------
const noisyOr = (xs: number[]) => 1 - xs.reduce((a, x) => a * (1 - x), 1);
const bp = (x: unknown) => (typeof x === 'number' ? x / 10000 : 0);
const cmpOrd = (a: LRecord, b: LRecord) => {
  // private (local) records of the viewer act as an explicit override → sort last
  if (a.stream !== b.stream) return a.stream === 'local' ? 1 : -1;
  for (let i = 0; i < 4; i++) {
    const x = a.ord[i];
    const y = b.ord[i];
    if (x !== y) return x < y ? -1 : 1;
  }
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
};
const subjHex = (p: CborMap) => hex(p.subject as Uint8Array);

export function scopeMatches(s: string, q: Query): boolean {
  if (s === '*') return true;
  if (s.startsWith('geo:')) {
    if (!q.geo) return false;
    const g = s.slice(4);
    return g.startsWith(q.geo) || q.geo.startsWith(g);
  }
  return q.topic !== '*' && s === q.topic;
}
function specificity(s: string): number {
  if (s === '*') return 0;
  if (s.startsWith('geo:')) return 10 + s.length;
  return 100;
}

export interface Edit {
  rec: LRecord;
  t: number; // effective time (after queue release)
  source: number;
  introduce: number;
  depth: number;
  expires: number;
}
export interface Slot {
  author: string;
  subject: string;
  scope: string;
  edits: Edit[];
}

export function computeEdgeSlots(edgesInput: LRecord[], timeOf: (id: string) => number, P: Policy): Map<string, Slot> {
  const slots = new Map<string, Slot>();
  const edges = edgesInput.slice().sort((a, b) => timeOf(a.id) - timeOf(b.id) || cmpOrd(a, b));
  const release = new Map<string, number>();
  const byAuthor = new Map<string, LRecord[]>();
  for (const e of edges) {
    const a = byAuthor.get(e.author) ?? [];
    a.push(e);
    byAuthor.set(e.author, a);
  }
  for (const [, list] of byAuthor) {
    const live = new Map<string, Set<string>>();
    const subjectRelease = new Map<string, number>();
    const releases: number[] = [];
    for (const e of list) {
      const s = subjHex(e.payload);
      const nonzero = (e.payload.source as number) !== 0 || (e.payload.introduce as number) !== 0;
      const scopes = e.payload.scopes as string[];
      const set = live.get(s) ?? new Set<string>();
      const wasLive = set.size > 0;
      for (const sc of scopes) nonzero ? set.add(sc) : set.delete(sc);
      live.set(s, set);
      const t0 = timeOf(e.id);
      const positive = (e.payload.source as number) > 0 || (e.payload.introduce as number) > 0;
      if (!wasLive && positive) {
        let t = t0;
        for (;;) {
          const d = releases.filter((r) => r > t - DAY && r <= t);
          const w = releases.filter((r) => r > t - 7 * DAY && r <= t);
          if (d.length >= P.edgesPerDay) {
            t = d.sort((a, b) => a - b)[d.length - P.edgesPerDay] + DAY;
            continue;
          }
          if (w.length >= P.edgesPerWeek) {
            t = w.sort((a, b) => a - b)[w.length - P.edgesPerWeek] + 7 * DAY;
            continue;
          }
          break;
        }
        releases.push(t);
        subjectRelease.set(s, t);
        release.set(e.id, t);
      } else {
        const sr = subjectRelease.get(s) ?? t0;
        release.set(e.id, positive ? Math.max(t0, sr) : t0);
      }
    }
  }
  for (const e of edges.slice().sort(cmpOrd)) {
    const p = e.payload;
    const s = subjHex(p);
    const t = release.get(e.id)!;
    const firstSeen = timeOf(e.id);
    const explicit = typeof p.expires_at === 'number' ? (p.expires_at as number) : Infinity;
    const expires = Math.min(explicit, firstSeen + P.edgeExpiryMs);
    for (const sc of p.scopes as string[]) {
      const key = `${e.author}|${s}|${sc}`;
      let slot = slots.get(key);
      if (!slot) {
        slot = { author: e.author, subject: s, scope: sc, edits: [] };
        slots.set(key, slot);
      }
      slot.edits.push({ rec: e, t, source: p.source as number, introduce: p.introduce as number, depth: p.depth as number, expires });
    }
  }
  return slots;
}

export function projectedSlotState(
  slot: Slot,
  now: number,
  warmupMs: number,
): { source: number; introduce: number; depth: number; since: number; last: Edit; recs: string[] } | null {
  const edits = slot.edits.filter((e) => e.t <= now);
  if (!edits.length) return null;
  const last = edits[edits.length - 1];
  if (now >= last.expires) return null;
  const source = last.source < 0 ? last.source / 10000 : warmValue(edits.map((e) => ({ t: e.t, v: Math.max(0, e.source) / 10000 })), now, warmupMs);
  const introduce = last.source < 0 ? 0 : warmValue(edits.map((e) => ({ t: e.t, v: e.introduce / 10000 })), now, warmupMs);
  if (source === 0 && introduce === 0) return null;
  let since = last.t;
  for (let i = edits.length - 1; i >= 0 && (edits[i].source !== 0 || edits[i].introduce !== 0); i--) since = edits[i].t;
  return { source, introduce, depth: last.depth, since, last, recs: edits.map((e) => e.rec.id) };
}

export function resolveAliasPrincipals(
  records: LRecord[],
  slots: Map<string, Slot>,
  now: number,
  warmupMs: number,
  resolveId: (id: string) => string = (x) => x,
): Map<string, { principal: string; scope: string }> {
  const byId = new Map(records.map((r) => [r.id, r]));
  const aliasPrincipal = new Map<string, { principal: string; scope: string }>();
  const conflicted = new Set<string>();
  for (const acc of records.filter((r) => r.type === 'trust.alias_accept')) {
    const link = byId.get(resolveId(hex(acc.payload.link as Uint8Array)));
    if (!link || link.type !== 'trust.alias' || link.visibility !== 'circle' || acc.visibility !== 'circle') continue;
    const alias = hex(link.payload.alias as Uint8Array);
    if (alias !== acc.author || link.author === alias) continue;
    const scope = link.payload.scope as string;
    const slot = slots.get(`${link.author}|${alias}|${scope}`);
    const eff = slot ? projectedSlotState(slot, now, warmupMs) : null;
    if (
      !eff ||
      eff.last.rec.visibility !== 'circle' ||
      eff.source <= 0 ||
      eff.depth !== 0 ||
      eff.introduce !== 0 ||
      (eff.last.rec.payload.scopes as string[]).length !== 1
    ) {
      continue;
    }
    const cur = aliasPrincipal.get(alias);
    if ((cur && (cur.principal !== link.author || cur.scope !== scope)) || conflicted.has(alias)) {
      aliasPrincipal.delete(alias);
      conflicted.add(alias);
      continue;
    }
    aliasPrincipal.set(alias, { principal: link.author, scope });
  }
  const snapshot = new Map(aliasPrincipal);
  for (const [alias, { principal }] of snapshot) if (snapshot.has(principal)) aliasPrincipal.delete(alias);
  return aliasPrincipal;
}

/** Piecewise warm-up: increases ramp linearly over warmupMs, decreases apply immediately. */
export function warmValue(points: { t: number; v: number }[], now: number, warmupMs: number): number {
  let eff = 0;
  let segStart = 0,
    segFrom = 0,
    segTo = 0,
    ramp = false;
  const at = (t: number) => (ramp ? (t >= segStart + warmupMs ? segTo : segFrom + ((segTo - segFrom) * (t - segStart)) / warmupMs) : segTo);
  for (const p of points) {
    if (p.t > now) break;
    eff = at(p.t);
    segStart = p.t;
    segFrom = eff;
    segTo = p.v;
    ramp = p.v > eff && p.v > 0;
  }
  return points.length && points[0].t <= now ? at(now) : 0;
}

// ---------------- the engine ----------------
export class Engine {
  input: ViewInput;
  policy: Policy;
  resolve: (id: string) => string;
  times = new Map<string, number>(); // record id -> effective first-seen
  byType = new Map<string, LRecord[]>();
  slots = new Map<string, Slot>(); // author|subject|scope
  aliasMap = new Map<string, { principal: string; scope: string }>();
  sanctions: Incident[] = [];
  liability = new Map<string, { factor: (now: number) => number; reasons: string[] }>();
  credibility = new Map<string, number>();
  private cache = new Map<string, TrustView>();
  private flagSanctionsOn = false;
  witnessNotes = new Map<string, string>();
  sanctionShares = new Map<string, Map<string, number>>();

  constructor(input: ViewInput) {
    this.input = input;
    this.policy = input.policy ?? DEFAULT_POLICY;
    this.resolve = input.resolveId ?? ((id) => id);
    for (const r of input.records) {
      const a = this.byType.get(r.type) ?? [];
      a.push(r);
      this.byType.set(r.type, a);
    }
    for (const r of input.records) this.times.set(r.id, r.localSeen);
    for (const inc of input.inceptions.values()) this.times.set(inc.id, inc.localSeen);
    // Pass A: local times, equivocation sanctions only.
    this.sanctions = [...input.equivocations];
    this.applyObservations();
    this.buildSlots();
    // Settled view → witness time adjustment.
    this.applyWitnesses(this.view({ topic: '*' }));
    this.cache.clear();
    this.buildSlots();
    this.aliasMap = this.records('trust.alias_accept').length
      ? resolveAliasPrincipals(input.records, this.slots, this.now, this.policy.warmupMs, this.resolve)
      : (input.aliasPrincipal ?? new Map());
    // Pass B: flags evaluated against the pre-flag-sanction view.
    this.computeCredibility();
    this.computeFlagSanctions();
    this.flagSanctionsOn = true;
    this.cache.clear();
  }

  get now() {
    return this.input.now;
  }
  time(id: string) {
    return this.times.get(id) ?? Infinity;
  }
  records(type: string) {
    return this.byType.get(type) ?? [];
  }
  identityFirstSeen(identity: string): number {
    const inc = this.input.inceptions.get(identity);
    return inc ? this.time(inc.id) : this.now;
  }

  // ----- time evidence -----
  private applyObservations() {
    for (const o of this.records('trust.observation')) {
      if (o.author !== this.input.viewer) continue;
      const target = this.resolve(hex(o.payload.record as Uint8Array));
      const seen = o.payload.seen_at as number;
      if (seen > this.now) continue;
      const cur = this.times.get(target);
      if (cur !== undefined && seen < cur) this.times.set(target, seen);
    }
  }

  private applyWitnesses(settled: TrustView) {
    const P = this.policy;
    const receipts = new Map<string, LRecord[]>();
    for (const w of this.records('trust.witness')) {
      const t = this.resolve(hex(w.payload.record as Uint8Array));
      const a = receipts.get(t) ?? [];
      a.push(w);
      receipts.set(t, a);
    }
    const authorOf = new Map<string, string>();
    for (const r of this.input.records) authorOf.set(r.id, r.author);
    for (const [ident, inc] of this.input.inceptions) authorOf.set(inc.id, ident);
    for (const [target, ws] of receipts) {
      const local = this.times.get(target);
      if (local === undefined) continue;
      const perLineage = new Map<string, number>();
      for (const w of ws) {
        if (w.author === authorOf.get(target) || w.author === this.input.viewer) continue;
        if (w.id === target) continue;
        const n = settled.nodes.get(w.author);
        if (!n || n.T < P.witnessMinT) continue;
        const seen = w.payload.seen_at as number;
        if (seen > this.now) continue;
        const cur = perLineage.get(n.primary);
        if (cur === undefined || seen < cur) perLineage.set(n.primary, seen);
      }
      if (perLineage.size < P.witnessMinLineages) continue;
      const vals = [...perLineage.values()].sort((a, b) => a - b);
      const m = vals.length;
      const median = m % 2 ? vals[(m - 1) / 2] : Math.floor((vals[m / 2 - 1] + vals[m / 2]) / 2);
      const clipped = Math.min(local, Math.max(Math.max(0, local - P.witnessMaxBackdateMs), median));
      if (clipped < local) {
        this.times.set(target, clipped);
        this.witnessNotes.set(target, `backdated by ${perLineage.size} witness lineages`);
      }
    }
  }

  // ----- edge slots, queue release, warm-up -----
  private buildSlots() {
    this.slots = computeEdgeSlots(this.records('trust.edge'), (id) => this.time(id), this.policy);
  }

  /** Effective edge author→subject for a query: most specific matching scope slot. */
  private edgesFor(q: Query): Map<string, Map<string, { source: number; introduce: number; depth: number; since: number; recs: string[] }>> {
    const best = new Map<string, { spec: number; slot: Slot }>();
    for (const slot of this.slots.values()) {
      if (!scopeMatches(slot.scope, q)) continue;
      const key = slot.author + '|' + slot.subject;
      const sp = specificity(slot.scope);
      const cur = best.get(key);
      if (!cur || sp > cur.spec) best.set(key, { spec: sp, slot });
    }
    const out = new Map<string, Map<string, { source: number; introduce: number; depth: number; since: number; recs: string[] }>>();
    const W = this.policy.warmupMs;
    for (const { slot } of best.values()) {
      const eff = projectedSlotState(slot, this.now, W);
      if (!eff) continue;
      let m = out.get(slot.author);
      if (!m) out.set(slot.author, (m = new Map()));
      m.set(slot.subject, { source: eff.source, introduce: eff.introduce, depth: eff.depth, since: eff.since, recs: eff.recs });
    }
    return out;
  }

  // ----- sanctions & liability -----
  sanctionMultipliers(identity: string): { t: number; p: number; note?: string } {
    const P = this.policy;
    const list = this.sanctions.filter((s) => s.identity === identity && (s.kind === 'equivocation' || this.flagSanctionsOn)).sort((a, b) => a.onset - b.onset);
    let tm = 1,
      pm = 1;
    let note: string | undefined;
    list.forEach((s, i) => {
      const dur = P.sanctionMs * 2 ** Math.min(i, 2);
      const el = this.now - s.onset;
      let t = 1,
        p = 1;
      if (el < 0) return;
      if (s.open || el < dur) {
        t = 0.5;
        p = 0;
      } else if (el < dur + P.sanctionRecoveryMs) {
        const f = (el - dur) / P.sanctionRecoveryMs;
        t = 0.5 + 0.5 * f;
        p = f;
      }
      if (t < 1 || p < 1) note = `sanctioned (${s.kind}${s.open ? ', lockout open' : ''}), strike ${i + 1}`;
      tm = Math.min(tm, t);
      pm = Math.min(pm, p);
    });
    return { t: tm, p: pm, note };
  }

  liabilityFactor(u: string): number {
    const l = this.liability.get(u);
    return l ? l.factor(this.now) : 1;
  }

  // ----- core ring computation -----
  view(q: Query): TrustView {
    const key = q.topic + '|' + (q.geo ?? '');
    const c = this.cache.get(key);
    if (c) return c;
    const v = this.compute(q);
    this.cache.set(key, v);
    return v;
  }

  private compute(q: Query): TrustView {
    const P = this.policy;
    const viewer = this.input.viewer;
    const E = this.edgesFor(q);
    const nodes = new Map<string, NodeView>();
    const excluded = new Map<string, string>();
    const Dm = P.D;
    const root: NodeView = {
      id: viewer,
      ring: 0,
      T: 1,
      P: 1,
      Pge: Array.from({ length: Dm + 2 }, (_, s) => (s <= Dm ? 1 : 0)),
      lineages: new Set(),
      primary: '',
      paths: [],
      cP: new Map(),
      notes: [],
    };
    nodes.set(viewer, root);
    // Viewer's own distrust is absolute.
    const ownDistrust = new Set<string>();
    for (const [s, e] of E.get(viewer) ?? []) if (e.source < 0) ownDistrust.add(s);
    for (const s of ownDistrust) excluded.set(s, 'you distrust this identity');

    let frontier: NodeView[] = [root];
    const betaOf = new Map<string, number>();
    for (let k = 1; k <= Dm && frontier.length; k++) {
      const contributions = new Map<string, { u: NodeView; e: { source: number; introduce: number; depth: number; since: number }; beta: number }[]>();
      const quota = P.Q[k] ?? 0;
      for (const u of [...frontier].sort((a, b) => (a.id < b.id ? -1 : 1))) {
        if (!(u.Pge[1] > 0)) continue; // cannot traverse onward
        const out = E.get(u.id);
        if (!out) continue;
        const cands = [...out.entries()]
          .filter(([s, e]) => s !== viewer && !nodes.has(s) && e.source >= 0 && (e.source > 0 || e.introduce > 0))
          .sort(([sa, a], [sb, b]) => b.introduce - a.introduce || b.source - a.source || a.since - b.since || (sa < sb ? -1 : 1));
        const admitted = cands.slice(0, quota === Infinity ? cands.length : quota);
        const sum = admitted.reduce((a, [, e]) => a + e.introduce, 0);
        const beta = (sum > P.B ? P.B / sum : 1) * this.liabilityFactor(u.id);
        betaOf.set(u.id, beta);
        if (cands.length > admitted.length) u.notes.push(`quota: ${cands.length - admitted.length} introductions over Q${k}=${quota} ignored`);
        if (sum > P.B) u.notes.push(`budget: introductions scaled by ${(P.B / sum).toFixed(3)}`);
        for (const [s, e] of admitted) {
          const a = contributions.get(s) ?? [];
          a.push({ u, e, beta });
          contributions.set(s, a);
        }
      }
      const ring: NodeView[] = [];
      for (const [s, contribs] of [...contributions.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
        const cT = contribs.map((c) => c.u.Pge[1] * c.e.source);
        const Pge: number[] = [];
        for (let lvl = 0; lvl <= Dm + 1; lvl++) {
          const cs = contribs.map((c) => (c.e.depth >= lvl ? (c.u.Pge[lvl + 1] ?? 0) * c.e.introduce * c.beta : 0));
          Pge.push(P.delta * noisyOr(cs));
        }
        let T = noisyOr(cT);
        const cP = new Map<string, number>();
        for (const c of contribs) cP.set(c.u.id, (c.u.Pge[1] ?? 0) * c.e.introduce * c.beta);
        // lineage
        const lineages = new Set<string>();
        const paths: PathInfo[] = [];
        for (const c of contribs) {
          if (k === 1) {
            lineages.add(s);
            paths.push({ nodes: [s], pass: c.e.introduce * c.beta * P.delta, score: c.e.source });
          } else {
            for (const l of c.u.lineages) lineages.add(l);
            for (const up of c.u.paths) paths.push({ nodes: [...up.nodes, s], pass: up.pass * c.e.introduce * c.beta * P.delta, score: up.pass * c.e.source });
          }
        }
        paths.sort((a, b) => b.score - a.score || (a.nodes[0] < b.nodes[0] ? -1 : a.nodes[0] > b.nodes[0] ? 1 : a.nodes.join() < b.nodes.join() ? -1 : 1));
        const top = paths.slice(0, 3);
        const notes: string[] = [];
        // multipliers before onward use
        let tMul = 1,
          pMul = 1;
        if (ownDistrust.has(s)) {
          tMul = 0;
          pMul = 0;
          notes.push('you distrust this identity');
        }
        for (const [uid, out] of E) {
          const un = nodes.get(uid);
          if (!un || uid === viewer || un.ring >= k) continue;
          const e = out.get(s);
          if (e && e.source < 0) {
            const f = 1 - P.gamma * un.T * Math.abs(e.source);
            tMul *= f;
            pMul *= f;
            notes.push(`dampened by distrust from a closer ring (×${f.toFixed(2)})`);
          }
        }
        const age = this.now - this.identityFirstSeen(s);
        if (age < P.probationMs) {
          pMul *= P.probationCap;
          notes.push(`new identity probation (${Math.ceil((P.probationMs - age) / DAY)}d left): P capped at ${P.probationCap * 100}%`);
        }
        const sm = this.sanctionMultipliers(s);
        if (sm.note) notes.push(sm.note);
        tMul *= sm.t;
        pMul *= sm.p;
        if (this.input.frozen.has(s)) {
          tMul = 0;
          pMul = 0;
          notes.push('KEL fork unresolved: positive trust suspended');
        }
        T *= tMul;
        const PgeM = Pge.map((x) => x * pMul);
        const node: NodeView = { id: s, ring: k, T, P: PgeM[0], Pge: PgeM, lineages, primary: top[0]?.nodes[0] ?? s, paths: top, cP, notes };
        nodes.set(s, node);
        ring.push(node);
      }
      frontier = ring;
    }
    for (const s of ownDistrust) nodes.delete(s);
    return { query: q, nodes, excluded };
  }

  // ----- flags -----
  /** Effective flagger: a validated alias is attributed to its principal only within the alias scope. */
  flagger(id: string, scope?: unknown): string {
    const a = this.aliasMap.get(id);
    return a && a.scope === scope ? a.principal : id;
  }

  /** Latest eligible stance per (effective flagger, target kind, target, scope), rate-limited. */
  liveFlags(): LRecord[] {
    const P = this.policy;
    const flags = this.records('trust.flag')
      .slice()
      .sort((a, b) => this.time(a.id) - this.time(b.id) || cmpOrd(a, b));
    const perIdentity = new Map<string, number[]>();
    const accepted: LRecord[] = [];
    for (const f of flags) {
      const who = this.flagger(f.author, f.payload.scope);
      const t = this.time(f.id);
      const ts = (perIdentity.get(who) ?? []).filter((x) => x > t - DAY);
      if (ts.length >= P.flagsPerDay) continue; // extras contribute zero
      ts.push(t);
      perIdentity.set(who, ts);
      accepted.push(f);
    }
    const latest = new Map<string, LRecord>();
    for (const f of accepted.sort(cmpOrd)) {
      const p = f.payload;
      const tKey = p.target_kind === 'record' ? this.resolve(hex(p.target as Uint8Array)) : hex(p.target as Uint8Array);
      latest.set(`${this.flagger(f.author, p.scope)}|${p.target_kind}|${tKey}|${p.scope}`, f);
    }
    return [...latest.values()];
  }

  private computeCredibility() {
    const P = this.policy;
    const ring1 = this.view({ topic: '*' });
    const live = this.liveFlags();
    const flagById = new Map(this.records('trust.flag').map((f) => [f.id, f]));
    const counted = new Set<string>();
    const deductions = new Map<string, number>();
    for (const d of live) {
      const p = d.payload;
      if (p.stance !== 'for' || p.target_kind !== 'record') continue;
      const disputer = this.flagger(d.author, p.scope);
      const isRing1 = disputer === this.input.viewer || ring1.nodes.get(disputer)?.ring === 1;
      if (!isRing1) continue;
      const target = flagById.get(this.resolve(hex(p.target as Uint8Array)));
      if (!target || target.payload.stance !== 'against') continue;
      if (counted.has(target.id)) continue; // a new dispute cannot reset the clock
      counted.add(target.id);
      const el = this.now - this.time(d.id);
      const ded = P.credDeduction * Math.max(0, 1 - el / P.credRecoveryMs);
      const who = this.flagger(target.author, target.payload.scope);
      deductions.set(who, (deductions.get(who) ?? 0) + ded);
    }
    for (const [who, d] of deductions) this.credibility.set(who, Math.max(0, 1 - d));
  }

  flagScore(targetKind: 'identity' | 'record', target: string, scope?: string, upTo = Infinity): FlagScore {
    const want = targetKind === 'record' ? this.resolve(target) : target;
    const live = this.liveFlags().filter((f) => {
      const tk = f.payload.target_kind;
      const tid = tk === 'record' ? this.resolve(hex(f.payload.target as Uint8Array)) : hex(f.payload.target as Uint8Array);
      return tk === targetKind && tid === want && (!scope || f.payload.scope === scope || f.payload.scope === '*') && this.time(f.id) <= upTo;
    });
    const against = new Map<string, number>();
    const forw = new Map<string, number>();
    const reasons = new Set<string>();
    let own: 'against' | 'for' | null = null;
    const contributors: { flagger: string; lineage: string; w: number; stance: string; reason: string }[] = [];
    for (const f of live) {
      const p = f.payload;
      const who = this.flagger(f.author, p.scope);
      if (who === this.input.viewer) {
        own = p.stance as 'against' | 'for';
        continue;
      }
      const v = this.view({ topic: p.scope as string });
      const n = v.nodes.get(who);
      if (!n || n.ring === 0) continue;
      const w = (n.T * (p.severity as number)) / 3 * (this.credibility.get(who) ?? 1);
      if (w <= 0) continue;
      const m = p.stance === 'against' ? against : forw;
      m.set(n.primary, Math.max(m.get(n.primary) ?? 0, w));
      if (p.stance === 'against') reasons.add(p.reason as string);
      contributors.push({ flagger: who, lineage: n.primary, w, stance: p.stance as string, reason: p.reason as string });
    }
    const sum = (m: Map<string, number>) => [...m.values()].sort().reduce((a, x) => a + x, 0);
    const F = sum(against) - sum(forw);
    const againstLineages = [...against.values()].filter((x) => x > 0).length;
    const P = this.policy;
    let level: FlagScore['level'] = 'none';
    if (F >= P.flagLabel) level = 'label';
    if (F >= P.flagHide && againstLineages >= P.hideLineages) level = 'hide';
    if (targetKind === 'identity' && F >= P.sanctionF && againstLineages >= P.sanctionLineages) level = 'sanction';
    if (own === 'against') level = level === 'sanction' ? 'sanction' : 'hide';
    return { F, againstLineages, level, reasons: [...reasons], own, contributors };
  }

  private computeFlagSanctions() {
    const P = this.policy;
    const base = this.view({ topic: '*' });
    const targets = new Set<string>();
    for (const f of this.liveFlags()) if (f.payload.target_kind === 'identity' && f.payload.stance === 'against') targets.add(hex(f.payload.target as Uint8Array));
    for (const t of targets) {
      const s = this.flagScore('identity', t);
      if (!(s.F >= P.sanctionF && s.againstLineages >= P.sanctionLineages)) continue;
      // onset: when the condition first held, replaying flags by effective time
      const times = this.liveFlags()
        .filter((f) => f.payload.target_kind === 'identity' && hex(f.payload.target as Uint8Array) === t)
        .map((f) => this.time(f.id))
        .sort((a, b) => a - b);
      let onset = this.now;
      for (const tm of times) {
        const r = this.flagScore('identity', t, undefined, tm);
        if (r.F >= P.sanctionF && r.againstLineages >= P.sanctionLineages) {
          onset = tm;
          break;
        }
      }
      this.sanctions.push({ identity: t, onset, kind: 'flags', evidence: `F=${s.F.toFixed(2)} from ${s.againstLineages} lineages` });
    }
    // Vouch liability from the pre-sanction graph (one hop up only).
    for (const inc of this.sanctions) {
      const n = base.nodes.get(inc.identity);
      if (!n) continue;
      const total = [...n.cP.values()].reduce((a, x) => a + x, 0);
      if (total <= 0) continue;
      const shares = new Map<string, number>();
      for (const [u, c] of n.cP) {
        const share = c / total;
        shares.set(u, share);
        const prev = this.liability.get(u);
        const f0 = prev?.factor ?? (() => 1);
        const onset = inc.onset;
        const L = P.lambda;
        const R = P.liabilityRecoveryMs;
        this.liability.set(u, {
          factor: (now: number) => f0(now) * (1 - L * share * Math.max(0, Math.min(1, 1 - (now - onset) / R))),
          reasons: [...(prev?.reasons ?? []), inc.identity],
        });
      }
      this.sanctionShares.set(inc.identity, shares);
    }
  }
}

export interface FlagScore {
  F: number;
  againstLineages: number;
  level: 'none' | 'label' | 'hide' | 'sanction';
  reasons: string[];
  own: 'against' | 'for' | null;
  contributors: { flagger: string; lineage: string; w: number; stance: string; reason: string }[];
}
