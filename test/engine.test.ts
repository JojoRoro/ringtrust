import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DAY, Engine, type LRecord, type ViewInput, warmValue } from '../src/core/engine.ts';
import { Content } from '../src/core/content.ts';
import { fromHex, hex } from '../src/core/bytes.ts';

const NOW = 1_900_000_000_000;
const OLD = NOW - 100 * DAY; // past warm-up and probation, before 12-month expiry
const id = (name: string) => hex(new Uint8Array(32).map((_, i) => (name.charCodeAt(i % name.length) * (i + 1)) & 0xff));
let ctr = 0;
const mkId = () => (++ctr).toString(16).padStart(64, '0');

function edge(author: string, subject: string, source: number, introduce: number, opts: { depth?: number; scopes?: string[]; seen?: number; seq?: number } = {}): LRecord {
  return {
    id: mkId(),
    author,
    type: 'trust.edge',
    payload: { subject: fromHex(subject), source, introduce, depth: opts.depth ?? 3, scopes: opts.scopes ?? ['*'], visibility: 'public' } as any,
    localSeen: opts.seen ?? OLD,
    ord: [2, 2, 'd' + author, opts.seq ?? ++ctr],
    stream: 'relay',
    visibility: 'public',
  };
}
function flag(author: string, target: string, kind: 'identity' | 'record', stance: 'against' | 'for', seen = NOW - DAY, severity = 3): LRecord {
  return {
    id: mkId(),
    author,
    type: 'trust.flag',
    payload: { target_kind: kind, target: fromHex(target), stance, reason: 'spam', severity, scope: '*', evidence: [] } as any,
    localSeen: seen,
    ord: [2, 2, 'd' + author, ++ctr],
    stream: 'relay',
    visibility: 'public',
  };
}
function input(viewer: string, records: LRecord[], extra: Partial<ViewInput> = {}): ViewInput {
  const ids = new Set<string>([viewer]);
  for (const r of records) {
    ids.add(r.author);
    if (r.payload.subject) ids.add(hex(r.payload.subject as Uint8Array));
  }
  const inceptions = new Map([...ids].map((i) => [i, { id: 'inc' + i, localSeen: OLD }]));
  return { viewer, now: NOW, records, inceptions, equivocations: [], frozen: new Set(), ...extra };
}

const you = id('you'), ana = id('ana'), ben = id('ben'), cleo = id('cleo'), dan = id('dan');

test('spec worked example (δ = 0.7)', () => {
  const recs = [edge(you, ana, 9000, 8000), edge(you, ben, 7000, 5000), edge(ana, cleo, 8000, 0)];
  let v = new Engine(input(you, recs)).view({ topic: 'food' });
  assert.equal(v.nodes.get(ana)!.T.toFixed(2), '0.90');
  assert.equal(v.nodes.get(ana)!.P.toFixed(2), '0.56');
  assert.equal(v.nodes.get(ben)!.T.toFixed(2), '0.70');
  assert.equal(v.nodes.get(ben)!.P.toFixed(2), '0.35');
  assert.equal(v.nodes.get(cleo)!.T.toFixed(2), '0.45');
  v = new Engine(input(you, [...recs, edge(ben, cleo, 8000, 0)])).view({ topic: 'food' });
  assert.equal(v.nodes.get(cleo)!.T.toFixed(2), '0.60');
  assert.deepEqual([...v.nodes.get(cleo)!.lineages].sort(), [ana, ben].sort());
  assert.equal(v.nodes.get(cleo)!.paths[0].nodes.join(), [ana, cleo].join());
});

test('scopes narrow along a path; geo prefixes', () => {
  const recs = [edge(you, ana, 9000, 8000, { scopes: ['food'] }), edge(ana, ben, 9000, 8000, { scopes: ['*'] })];
  const e = new Engine(input(you, recs));
  assert.ok(e.view({ topic: 'food' }).nodes.has(ben));
  assert.ok(!e.view({ topic: 'local-news' }).nodes.has(ben));
  const g = new Engine(input(you, [edge(you, ana, 9000, 8000, { scopes: ['geo:u4pr'] })]));
  assert.ok(g.view({ topic: 'local-news', geo: 'u4pruy' }).nodes.has(ana));
  assert.ok(!g.view({ topic: 'local-news', geo: 'u4x' }).nodes.has(ana));
});

test('depth limits compound; depth 0 = trust but do not follow', () => {
  const recs = [edge(you, ana, 9000, 8000, { depth: 0 }), edge(ana, ben, 9000, 8000)];
  const v = new Engine(input(you, recs)).view({ topic: '*' });
  assert.ok(v.nodes.get(ana)!.T > 0.8);
  assert.ok(!v.nodes.has(ben));
  // max ring depth D=3
  const chain = [edge(you, ana, 9000, 9000), edge(ana, ben, 9000, 9000), edge(ben, cleo, 9000, 9000), edge(cleo, dan, 9000, 9000)];
  const v2 = new Engine(input(you, chain)).view({ topic: '*' });
  assert.equal(v2.nodes.get(cleo)!.ring, 3);
  assert.ok(!v2.nodes.has(dan));
});

test('cycles/lateral edges cannot amplify', () => {
  const base = [edge(you, ana, 9000, 8000), edge(you, ben, 9000, 8000)];
  const a = new Engine(input(you, base)).view({ topic: '*' });
  const b = new Engine(input(you, [...base, edge(ana, ben, 10000, 10000), edge(ben, ana, 10000, 10000), edge(ana, you, 10000, 10000)])).view({ topic: '*' });
  assert.equal(a.nodes.get(ana)!.T, b.nodes.get(ana)!.T);
  assert.equal(a.nodes.get(ben)!.P, b.nodes.get(ben)!.P);
});

test('edge warm-up ramps over 7 days; weakening is immediate', () => {
  assert.equal(warmValue([{ t: 0, v: 1 }], 0, 7 * DAY), 0);
  assert.equal(warmValue([{ t: 0, v: 1 }], 3.5 * DAY, 7 * DAY), 0.5);
  assert.equal(warmValue([{ t: 0, v: 1 }, { t: 10 * DAY, v: 0.2 }], 10 * DAY, 7 * DAY), 0.2);
  const fresh = [edge(you, ana, 10000, 10000, { seen: NOW - 3.5 * DAY })];
  const v = new Engine(input(you, fresh)).view({ topic: '*' });
  assert.equal(v.nodes.get(ana)!.T.toFixed(2), '0.50');
});

test('new-identity probation caps P at 25% for 14 days', () => {
  const recs = [edge(you, ana, 9000, 10000)];
  const inp = input(you, recs);
  inp.inceptions.set(ana, { id: 'incana', localSeen: NOW - 2 * DAY });
  const v = new Engine(inp).view({ topic: '*' });
  assert.equal(v.nodes.get(ana)!.T.toFixed(2), '0.90');
  assert.equal(v.nodes.get(ana)!.P.toFixed(3), (0.7 * 0.25).toFixed(3));
});

test('edge rate limit: only 10 new subjects per day count', () => {
  const targets = Array.from({ length: 15 }, (_, i) => id('t' + i));
  const recs = [edge(you, ana, 9000, 10000), ...targets.map((t, i) => edge(ana, t, 9000, 0, { seen: NOW - 7.5 * DAY + i }))];
  const v = new Engine(input(you, recs)).view({ topic: '*' });
  const Ts = targets.map((t) => v.nodes.get(t)?.T ?? 0);
  const full = Math.max(...Ts);
  assert.equal(Ts.filter((t) => t === full).length, 10, 'first 10 fully warmed; the rest released a day later and still warming');
  assert.ok(Ts.every((t) => t > 0));
});

test('quota and budget bound one introducer', () => {
  const sybils = Array.from({ length: 300 }, (_, i) => id('s' + i));
  const recs = [edge(you, ana, 9000, 10000), ...sybils.map((s) => edge(ana, s, 9000, 10000))];
  // bypass the rate limit by making edges old and spread out
  recs.forEach((r, i) => (r.localSeen = OLD - i * 0.5 * DAY));
  const v = new Engine(input(you, recs)).view({ topic: '*' });
  const inRing2 = sybils.filter((s) => v.nodes.get(s)?.ring === 2);
  assert.equal(inRing2.length, 150);
  // budget: 150 * 1.0 introduce > B=20, scaled by 20/150
  const sP = v.nodes.get(inRing2[0])!.P;
  assert.ok(sP < 0.1, `sybil P ${sP} should be a sliver`);
});

test('distrust: own absolute; closer ring dampens; farther ignored', () => {
  const recs = [edge(you, ana, 9000, 8000), edge(you, ben, 9000, 8000), edge(ana, cleo, 9000, 8000), edge(ben, cleo, -10000, 0)];
  const v = new Engine(input(you, recs)).view({ topic: '*' });
  const plain = new Engine(input(you, recs.slice(0, 3))).view({ topic: '*' });
  assert.ok(v.nodes.get(cleo)!.T < plain.nodes.get(cleo)!.T);
  assert.equal((v.nodes.get(cleo)!.T / plain.nodes.get(cleo)!.T).toFixed(2), (1 - 0.5 * 0.9 * 1).toFixed(2));
  // cleo (ring 2) distrusting ana (ring 1) has no effect
  const v2 = new Engine(input(you, [...recs.slice(0, 3), edge(cleo, ana, -10000, 0)])).view({ topic: '*' });
  assert.equal(v2.nodes.get(ana)!.T, plain.nodes.get(ana)!.T);
  // own distrust
  const v3 = new Engine(input(you, [...recs.slice(0, 3), edge(you, cleo, -10000, 0)])).view({ topic: '*' });
  assert.ok(!v3.nodes.has(cleo));
});

test('brigading: 1000 sockpuppets behind one friend count as one lineage', () => {
  const victimPost = mkId();
  const puppets = Array.from({ length: 60 }, (_, i) => id('p' + i));
  const recs = [edge(you, ana, 9000, 10000), edge(you, ben, 9000, 5000), ...puppets.map((p, i) => ({ ...edge(ana, p, 9000, 0), localSeen: OLD - (i % 200) * 0.2 * DAY }))];
  const flags = puppets.map((p) => flag(p, victimPost, 'record', 'against'));
  const e = new Engine(input(you, [...recs, ...flags]));
  const s = e.flagScore('record', victimPost);
  assert.equal(s.againstLineages, 1);
  assert.ok(s.level !== 'hide');
});

test('flags from two lineages hide; sanction needs 3 lineages and triggers vouch liability', () => {
  const people = [ana, ben, cleo, dan];
  const bad = id('bad');
  const recs = people.map((p) => edge(you, p, 9000, 8000));
  recs.push(edge(dan, bad, 9000, 8000));
  const post = mkId();
  const e1 = new Engine(input(you, [...recs, flag(ana, post, 'record', 'against'), flag(ben, post, 'record', 'against')]));
  assert.equal(e1.flagScore('record', post).level, 'hide');
  const flags = [ana, ben, cleo].map((p) => flag(p, bad, 'identity', 'against', NOW - 2 * DAY));
  const e2 = new Engine(input(you, [...recs, ...flags]));
  const v = e2.view({ topic: '*' });
  assert.equal(v.nodes.get(bad)!.P, 0);
  assert.ok(v.nodes.get(bad)!.notes.some((n) => n.includes('sanctioned')));
  assert.ok(e2.liabilityFactor(dan) < 1, 'dan introduced the sanctioned identity');
  assert.ok(e2.liabilityFactor(dan) > 0.5);
});

test('disputed flags reduce flagger credibility', () => {
  const post = mkId();
  const f = flag(cleo, post, 'record', 'against');
  const recs = [edge(you, ana, 9000, 8000), edge(you, cleo, 9000, 8000), f, flag(ana, f.id, 'record', 'for')];
  const e = new Engine(input(you, recs));
  assert.ok((e.credibility.get(cleo) ?? 1) < 1);
});

test('equivocation incident sanctions identity while lockout is open', () => {
  const recs = [edge(you, ana, 9000, 8000)];
  const e = new Engine(input(you, recs, { equivocations: [{ identity: ana, onset: NOW - 100 * DAY, kind: 'equivocation', open: true, evidence: 'x' }] }));
  assert.equal(e.view({ topic: '*' }).nodes.get(ana)!.P, 0);
});

test('witness receipts backdate first-seen at most 24h, median of ≥3 lineages', () => {
  const ws = [ana, ben, cleo];
  const target = edge(you, dan, 10000, 10000, { seen: NOW - 1 * DAY });
  const recs = [...ws.map((w) => edge(you, w, 9000, 1000)), target];
  const receipts = ws.map((w, i) => ({
    id: mkId(), author: w, type: 'trust.witness', payload: { record: fromHex(target.id), seen_at: NOW - 300 * DAY - i } as any, localSeen: NOW, ord: [2, 2, 'd' + w, 1] as [number, number, string, number], stream: 'relay' as const, visibility: 'public' as const,
  }));
  const e = new Engine(input(you, [...recs, ...receipts]));
  assert.equal(e.time(target.id), NOW - 2 * DAY);
});

test('reviews: lineage cap and trust-weighted mean', () => {
  const subject = 'osm:node/42';
  const puppets = Array.from({ length: 20 }, (_, i) => id('q' + i));
  const recs = [edge(you, ana, 9000, 10000), edge(you, ben, 9000, 1000), ...puppets.map((p, i) => ({ ...edge(ana, p, 9000, 0), localSeen: OLD - (i % 200) * 0.2 * DAY }))];
  const review = (author: string, rating: number): LRecord => ({ id: mkId(), author, type: 'content.review', payload: { subject, rating, text: '', media: [], scopes: ['food'] } as any, localSeen: NOW, ord: [2, 2, 'd' + author, 1], stream: 'relay', visibility: 'public' });
  const all = [...recs, review(ben, 9000), ...puppets.map((p) => review(p, 0))];
  const c = new Content(new Engine(input(you, all)));
  const r = c.reviews('ext:' + subject, 'food');
  assert.equal(r.lineages, 2);
  assert.ok(r.score! > 0.4, `one real friend is not outvoted by 20 fakes (score ${r.score})`);
});
