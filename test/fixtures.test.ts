import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateTown } from '../src/core/fixtures.ts';
import { Store } from '../src/core/store.ts';
import { Author, newDevice, deviceAddBody } from '../src/core/author.ts';
import { buildViewInput, successions } from '../src/core/view.ts';
import { Engine, DAY } from '../src/core/engine.ts';
import { Content } from '../src/core/content.ts';
import { parseId } from '../src/core/ids.ts';
import { hex } from '../src/core/bytes.ts';

test('demo town: all fixture records verify; attacks are contained in a viewer view', () => {
  const now = Date.now();
  const town = generateTown(now);
  const store = new Store();
  const statuses: Record<string, number> = {};
  for (const p of town.packets) {
    const r = store.admit(p, now);
    statuses[r.status] = (statuses[r.status] ?? 0) + 1;
    if (r.status === 'rejected' || r.status === 'pending') assert.fail(JSON.stringify(r));
  }
  // viewer joins and trusts Ana, Ben, Eva and the Library
  const { author: me, root, packets } = Author.create(now);
  for (const p of packets) store.admit(p, now);
  const dev = newDevice('me', undefined, now);
  store.admit(me.kel('kel.device_add', deviceAddBody(dev), root, now).packet, now);
  const byName = new Map(town.directory.map((d) => [d.name, d.id]));
  const subj = (n: string) => Uint8Array.from(Buffer.from(byName.get(n)!, 'hex'));
  for (const [n, s, i] of [['Ana Ito', 9000, 8000], ['Ben Okafor', 8000, 7000], ['Eva Lind', 8500, 7000], ['Town Library', 6000, 2000]] as const)
    assert.equal(store.admit(me.write(dev, 'trust.edge', { subject: subj(n), source: s, introduce: i, depth: 3, scopes: ['*'], visibility: 'public' }, { now }).packet, now).status, 'accepted');
  const later = now + 20 * DAY;
  const e = new Engine(buildViewInput(store, { viewer: me.idHex, encSecrets: [dev.encSeed] }, later));
  const v = e.view({ topic: '*' });
  const T = (n: string) => v.nodes.get(byName.get(n)!)?.T ?? 0;
  assert.ok(T('Ana Ito') > 0.8);
  assert.ok(T('Cleo Marsh') > 0.3, 'Cleo reachable via Ana');
  assert.equal(T('Brigader1'), 0, 'clique outside the web');
  assert.ok(v.nodes.get(byName.get('Sam Promo')!)!.notes.some((n) => n.includes('sanction')));
  assert.ok(e.liabilityFactor(byName.get('Dan Weber')!) < 1);
  assert.equal(T('Zed Kade') > 0 ? v.nodes.get(byName.get('Zed Kade')!)!.P : 0, 0, 'equivocator sanctioned');
  // sybils behind Victor share one lineage
  const fans = town.directory.filter((d) => d.name.startsWith('Fan')).map((d) => v.nodes.get(d.id)).filter(Boolean);
  assert.ok(fans.length > 0);
  assert.equal(new Set(fans.map((f) => f!.primary)).size, 1);
  const c = new Content(e);
  const feed = c.feed('u4pruy');
  const bridge = feed.main.find((r) => (r.rec.payload.text as string).startsWith('Council'))!;
  assert.ok(bridge, 'bridge story in main feed');
  assert.notEqual(bridge.flags.level, 'hide', 'sybil flags count as one lineage');
  assert.ok(bridge.claims[0].confidence > 0.3);
  assert.equal(bridge.claims[1].text, 'Repairs will take about eight weeks.');
  const rumor = feed.main.find((r) => (r.rec.payload.text as string).startsWith('Heard'))!;
  assert.ok(rumor.claims[0].retracted);
  // Ines' thief post (beyond cutoff) is not visible
  assert.ok(!feed.main.concat(feed.beyond).some((r) => (r.rec.payload.text as string).includes('gift cards')));
  // Kai's KEL fork resolved in favour of the pre-committed rotation; thief edge ignored
  const kai = store.kels.get(byName.get('Kai Novak')!)!;
  assert.equal(kai.fork.kind, 'resolved');
  // Café merged with its duplicate; brigaders' zero ratings not counted
  const cafe = [...c.subjects().values()].find((s) => s.name === 'Café Lumen')!;
  const rv = c.reviews(cafe.key, 'food');
  assert.ok(rv.score! > 0.75, `cafe score ${rv.score}`);
  assert.ok(rv.inWeb.some((r) => r.text.includes('pricey')), 'merged duplicate subject review included');
  const succ = successions(store, e.input.records);
  assert.equal(succ.length, 1);
  assert.ok(succ[0].certified, JSON.stringify(succ[0]));
  assert.equal(succ[0].votes.length, 2);
  void parseId; void hex;
});
