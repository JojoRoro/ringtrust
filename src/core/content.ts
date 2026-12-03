// Content projections: reviews, local feed, journalism claims (spec "Content layer",
// council §8). Pure policy over verified records — no cryptography.

import { compare, fromHex, hex } from './bytes.ts';
import { encode } from './cbor.ts';
import { DAY, Engine, type LRecord, type NodeView, type FlagScore } from './engine.ts';

const HOUR = 3600 * 1000;
export const HALF_LIFE_H: Record<string, number> = { news: 24, event: 48, alert: 6, question: 72, 'lost-found': 72 };
export const BASIS: Record<string, number> = { witnessed: 1.0, documents: 0.8, secondhand: 0.3 };

const noisyOr = (xs: number[]) => 1 - xs.reduce((a, x) => a * (1 - x), 1);
export const subjectKey = (v: unknown) => (v instanceof Uint8Array ? 'rec:' + hex(v) : 'ext:' + String(v));

function latestBy<T extends LRecord>(recs: T[], key: (r: T) => string): Map<string, T> {
  const m = new Map<string, T>();
  const sorted = recs.slice().sort((a, b) => {
    for (let i = 0; i < 4; i++) if (a.ord[i] !== b.ord[i]) return a.ord[i] < b.ord[i] ? -1 : 1;
    return a.id < b.id ? -1 : 1;
  });
  for (const r of sorted) m.set(key(r), r);
  return m;
}

export class Content {
  e: Engine;
  constructor(e: Engine) {
    this.e = e;
  }

  private subjKey(v: unknown): string {
    return v instanceof Uint8Array ? 'rec:' + this.e.resolve(hex(v)) : 'ext:' + String(v);
  }

  names(): Map<string, string> {
    const m = new Map<string, string>();
    for (const [a, r] of latestBy(this.e.records('identity.profile'), (r) => r.author)) m.set(a, r.payload.name as string);
    return m;
  }

  // ---------- subjects & merges ----------
  subjects(): Map<string, { key: string; name: string; kind: string; geohash: string | null; id: string }> {
    const m = new Map<string, { key: string; name: string; kind: string; geohash: string | null; id: string }>();
    for (const r of this.e.records('content.subject')) {
      const key = 'rec:' + r.id;
      m.set(key, { key, id: r.id, name: r.payload.name as string, kind: r.payload.kind as string, geohash: (r.payload.geohash as string | null) ?? null });
    }
    return m;
  }

  /** Union-find over live same_as assertions whose author has T ≥ 0.5 in the query scope. */
  mergedGroups(topic: string): Map<string, string> {
    const v = this.e.view({ topic });
    const parent = new Map<string, string>();
    const find = (x: string): string => {
      const p = parent.get(x) ?? x;
      if (p === x) return x;
      const r = find(p);
      parent.set(x, r);
      return r;
    };
    const stmtByRec = new Map<string, string>();
    for (const sr of this.e.records('content.subject')) {
      if (sr.unsignedHex) stmtByRec.set('rec:' + sr.id, sr.unsignedHex);
    }
    // Delivery-order-independent canonical comparison key: uses canonical unsigned statement bytes for known subject records (finding 10).
    const cmpKey = (k: string, raw: unknown): Uint8Array => {
      if (k.startsWith('rec:')) {
        const uh = stmtByRec.get(k);
        return encode(fromHex(uh ?? k.slice(4)));
      }
      return encode(raw as string);
    };
    const enc = new Map<string, Uint8Array>();
    const live = latestBy(this.e.records('content.same_as'), (r) => r.author + '|' + [this.subjKey(r.payload.left), this.subjKey(r.payload.right)].sort().join('|'));
    for (const r of live.values()) {
      const author = r.author === this.e.input.viewer ? 1 : (v.nodes.get(r.author)?.T ?? 0);
      if (author < 0.5) continue;
      const a = this.subjKey(r.payload.left);
      const b = this.subjKey(r.payload.right);
      enc.set(a, cmpKey(a, r.payload.left));
      enc.set(b, cmpKey(b, r.payload.right));
      const ra = find(a);
      const rb = find(b);
      if (ra === rb) continue;
      // representative = least delivery-order-independent C-encoded member
      const ea = enc.get(ra) ?? new TextEncoder().encode(ra);
      const eb = enc.get(rb) ?? new TextEncoder().encode(rb);
      if (compare(ea, eb) <= 0) parent.set(rb, ra);
      else parent.set(ra, rb);
    }
    const out = new Map<string, string>();
    for (const k of new Set([...parent.keys(), ...enc.keys()])) out.set(k, find(k));
    return out;
  }

  // ---------- reviews ----------
  reviews(subject: string, topic: string) {
    const merged = this.mergedGroups(topic);
    const normSubj = subject.startsWith('rec:') ? 'rec:' + this.e.resolve(subject.slice(4)) : subject;
    const rep = merged.get(normSubj) ?? normSubj;
    const subj = this.subjects().get(rep) ?? this.subjects().get(normSubj);
    const geo = subj?.geohash ?? undefined;
    const v = this.e.view({ topic, geo: geo ?? undefined });
    const inGroup = (k: string) => (merged.get(k) ?? k) === rep;
    const recs = this.e.records('content.review').filter((r) => inGroup(this.subjKey(r.payload.subject)));
    const live = latestBy(recs, (r) => r.author);
    const inWeb: ReviewRow[] = [];
    const outside: ReviewRow[] = [];
    for (const r of live.values()) {
      if (r.payload.withdrawn) continue;
      const flags = this.e.flagScore('record', r.id);
      const n = v.nodes.get(r.author);
      const ageDays = Math.max(0, (this.e.now - this.e.time(r.id)) / DAY);
      const row: ReviewRow = {
        rec: r,
        rating: (r.payload.rating as number) / 10000,
        text: r.payload.text as string,
        node: n ?? null,
        weight: n && n.ring > 0 ? n.T * 2 ** (-ageDays / 365) : 0,
        flags,
        own: r.author === this.e.input.viewer,
      };
      if (row.own || (n && n.T > 0)) inWeb.push(row);
      else outside.push(row);
    }
    // lineage cap: scale weights within a lineage proportionally if their sum exceeds 1
    const counted = inWeb.filter((r) => !r.own && r.flags.level !== 'hide' && r.flags.level !== 'sanction' && r.weight > 0);
    const byLineage = new Map<string, ReviewRow[]>();
    for (const r of counted) {
      const l = r.node!.primary;
      byLineage.set(l, [...(byLineage.get(l) ?? []), r]);
    }
    let num = 0,
      den = 0;
    for (const [, rows] of byLineage) {
      const sum = rows.reduce((a, r) => a + r.weight, 0);
      const scale = sum > 1 ? 1 / sum : 1;
      for (const r of rows) {
        r.weight *= scale;
        num += r.weight * r.rating;
        den += r.weight;
      }
    }
    inWeb.sort((a, b) => (a.node?.ring === 1 ? 0 : 1) - (b.node?.ring === 1 ? 0 : 1) || b.weight - a.weight);
    return {
      subject: subj ?? null,
      representative: rep,
      score: den > 0 ? num / den : null,
      people: counted.length,
      ring1: counted.filter((r) => r.node?.ring === 1).length,
      lineages: byLineage.size,
      inWeb,
      outside,
    };
  }

  // ---------- local feed ----------
  feed(viewerGeo: string) {
    const main: FeedRow[] = [];
    const beyond: FeedRow[] = [];
    const endorsements = latestBy(this.e.records('content.endorse'), (r) => r.author + '|' + this.e.resolve(hex(r.payload.post as Uint8Array)));
    for (const r of this.e.records('content.post')) {
      const p = r.payload;
      if ((p.expires_at as number) <= this.e.now) continue;
      const geo = p.geo as string;
      const v = this.e.view({ topic: 'local-news', geo });
      const n = v.nodes.get(r.author);
      const own = r.author === this.e.input.viewer;
      const T = own ? 1 : (n?.T ?? 0);
      const ageH = Math.max(0, (this.e.now - this.e.time(r.id)) / HOUR);
      const decay = 2 ** (-ageH / (HALF_LIFE_H[p.kind as string] ?? 24));
      let match = 0;
      while (match < Math.min(geo.length, viewerGeo.length) && geo[match] === viewerGeo[match]) match++;
      const locality = match >= 5 ? 1 : match === 4 ? 0.5 : match === 3 ? 0.25 : 0;
      const perLineage = new Map<string, number>();
      for (const en of endorsements.values()) {
        if (this.e.resolve(hex(en.payload.post as Uint8Array)) !== r.id || !en.payload.active || en.author === r.author) continue;
        const en_n = v.nodes.get(en.author);
        if (!en_n || en_n.T <= 0) continue;
        perLineage.set(en_n.primary, Math.max(perLineage.get(en_n.primary) ?? 0, en_n.T));
      }
      const endorse = Math.min(1, [...perLineage.values()].reduce((a, x) => a + x, 0));
      const flags = this.e.flagScore('record', r.id, 'local-news');
      const flagpenalty = flags.level === 'hide' || flags.level === 'sanction' ? 0 : flags.level === 'label' ? 0.5 : 1;
      const rank = T * decay * locality * (1 + endorse) * flagpenalty;
      const row: FeedRow = { rec: r, node: n ?? null, T, decay, locality, endorse, flags, rank, own, claims: this.claims(r) };
      if (own || T > 0) main.push(row);
      else beyond.push(row);
    }
    const byRank = (a: FeedRow, b: FeedRow) => b.rank - a.rank || (a.rec.id < b.rec.id ? -1 : 1);
    return { main: main.sort(byRank), beyond: beyond.sort(byRank) };
  }

  // ---------- journalism ----------
  claims(post: LRecord): ClaimRow[] {
    const geo = post.payload.geo as string;
    const v = this.e.view({ topic: 'journalism', geo });
    const out: ClaimRow[] = [];
    const corrections = this.e.records('content.correction').filter((c) => c.author === post.author);
    const retractions = this.e.records('content.retraction').filter((c) => c.author === post.author);
    const corrob = latestBy(this.e.records('content.corroborate'), (r) => r.author + '|' + this.e.resolve(hex((r.payload.target as unknown[])[0] as Uint8Array)) + '|' + (r.payload.target as unknown[])[1]);
    for (const c of (post.payload.claims as { id: string; text: string }[]) ?? []) {
      // version chain: original, then each correction targeting the latest version
      const versions: { id: string; text: string; reason?: string }[] = [{ id: post.id, text: c.text }];
      for (;;) {
        const cur = versions[versions.length - 1].id;
        const next = corrections
          .filter((x) => this.e.resolve(hex((x.payload.target as unknown[])[0] as Uint8Array)) === cur && (x.payload.target as unknown[])[1] === c.id)
          .sort((a, b) => (a.ord[3] < b.ord[3] ? -1 : 1))[0];
        if (!next) break;
        versions.push({ id: next.id, text: next.payload.new_text as string, reason: next.payload.reason as string });
      }
      const current = versions[versions.length - 1];
      const retracted = retractions.find((x) => versions.some((vv) => vv.id === this.e.resolve(hex((x.payload.target as unknown[])[0] as Uint8Array))) && (x.payload.target as unknown[])[1] === c.id);
      const confirm = new Map<string, number>();
      const dispute = new Map<string, number>();
      let witnesses = 0;
      const context: LRecord[] = [];
      for (const r of corrob.values()) {
        const t = r.payload.target as unknown[];
        if (this.e.resolve(hex(t[0] as Uint8Array)) !== current.id || t[1] !== c.id || r.author === post.author) continue;
        const n = v.nodes.get(r.author);
        if (r.payload.stance === 'context' || !n || n.T <= 0) {
          context.push(r);
          continue;
        }
        const w = n.T * BASIS[r.payload.basis as string];
        const m = r.payload.stance === 'confirm' ? confirm : dispute;
        m.set(n.primary, Math.max(m.get(n.primary) ?? 0, w));
        if (r.payload.stance === 'confirm' && r.payload.basis === 'witnessed') witnesses++;
      }
      const conf = noisyOr([...confirm.values()]);
      const disp = noisyOr([...dispute.values()]);
      out.push({
        id: c.id,
        versions,
        text: current.text,
        currentRef: current.id,
        retracted: retracted ? (retracted.payload.reason as string) || 'retracted' : null,
        confidence: retracted ? 0 : conf - disp,
        confirmLineages: confirm.size,
        disputeLineages: dispute.size,
        witnesses,
        context: context.length,
      });
    }
    return out;
  }
}

export interface ReviewRow {
  rec: LRecord;
  rating: number;
  text: string;
  node: NodeView | null;
  weight: number;
  flags: FlagScore;
  own: boolean;
}
export interface FeedRow {
  rec: LRecord;
  node: NodeView | null;
  T: number;
  decay: number;
  locality: number;
  endorse: number;
  flags: FlagScore;
  rank: number;
  own: boolean;
  claims: ClaimRow[];
}
export interface ClaimRow {
  id: string;
  versions: { id: string; text: string; reason?: string }[];
  text: string;
  currentRef: string;
  retracted: string | null;
  confidence: number;
  confirmLineages: number;
  disputeLineages: number;
  witnesses: number;
  context: number;
}
