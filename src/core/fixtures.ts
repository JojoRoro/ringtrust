// Demo town generator. Every participant gets real Suite-1 keys and every record is
// signed and later verified through the normal admission path. Fixture secrets are
// held only in memory during generation and never persisted.

import { hex } from './bytes.ts';
import type { CborMap } from './cbor.ts';
import { Author, type DeviceKeys, deviceAddBody, newDevice, newSigningKeys } from './author.ts';
import type { SigningKeys } from './crypto.ts';
import { randomBytes } from './crypto.ts';
import { bundleOf, bundleValue, decodePacket, descriptorValue, nextRootCommitment } from './protocol.ts';
import { sortSet } from './schema.ts';

export const TOWN_GEO = 'u4pruy';
const H = 3600 * 1000;
const DAYMS = 24 * H;

interface Peer {
  name: string;
  a: Author;
  root: SigningKeys;
  next: SigningKeys;
  dev: DeviceKeys;
}

export interface FixtureOutput {
  packets: Uint8Array[];
  directory: { name: string; id: string; role: string }[];
}

export function generateTown(now = Date.now()): FixtureOutput {
  const packets: Uint8Array[] = [];
  const directory: { name: string; id: string; role: string }[] = [];
  const emit = (p: Uint8Array) => packets.push(p);
  let t = now - 3 * H;
  const tick = () => (t += 1000);

  function peer(name: string, role: string, recovery: { m: number; guardians: Uint8Array[] } | null = null): Peer {
    const { author, root, next, packets: inc } = Author.create(tick(), recovery);
    inc.forEach(emit);
    const dev = newDevice(name.toLowerCase() + '-phone', undefined, t);
    emit(author.kel('kel.device_add', deviceAddBody(dev), root, tick()).packet);
    emit(author.write(dev, 'identity.profile', { name }, { now: tick() }).packet);
    directory.push({ name, id: author.idHex, role });
    return { name, a: author, root, next, dev };
  }
  const edge = (from: Peer, to: Peer, source: number, introduce: number, depth = 2, scopes = ['*'], visibility: 'public' | 'circle' = 'public', recipients: Peer[] = []) => {
    const logical: CborMap = { subject: to.a.identity, source, introduce, depth, scopes: sortSet(scopes), visibility };
    const r = from.a.write(from.dev, 'trust.edge', logical, { visibility, recipients: recipients.map((x) => x.dev.encPublic), now: tick() });
    emit(r.packet);
    return r;
  };
  const write = (p: Peer, type: string, logical: CborMap, refs: Uint8Array[] = []) => {
    const r = p.a.write(p.dev, type, logical, { now: tick(), refs });
    emit(r.packet);
    return r;
  };
  const ag = peer('Ana Ito', 'resident, teacher');
  const ben = peer('Ben Okafor', 'resident, baker');
  const cleo = peer('Cleo Marsh', 'local journalist');
  const dan = peer('Dan Weber', 'resident');
  const eva = peer('Eva Lind', 'resident, nurse');
  const finn = peer('Finn Roy', 'resident');
  const gia = peer('Gia Russo', 'restaurant owner');
  const hugo = peer('Hugo Brandt', 'resident');
  const ines = peer('Ines Duarte', 'resident (phone was stolen)');
  const kai = peer('Kai Novak', 'resident (root key was stolen)');
  const lib = peer('Town Library', 'institution, witness');
  const gaz = peer('Valley Gazette', 'newspaper, witness');
  const lea = peer('Lea Moreau', 'resident (lost both keys)', { m: 2, guardians: sortSet([ag.a.identity, ben.a.identity]) });
  const spam = peer('Sam Promo', 'spammer introduced by Dan');
  const zed = peer('Zed Kade', 'equivocating device');
  const victor = peer('Victor Hale', 'compromised account running a sybil farm');

  // --- honest web ---
  edge(ag, ben, 9000, 8000);
  edge(ag, cleo, 8000, 6000, 2, ['*']);
  edge(ag, lib, 7000, 3000, 1);
  edge(ag, eva, 8500, 7000);
  edge(ben, gia, 8000, 4000, 1, ['food']);
  edge(ben, dan, 7000, 6000);
  edge(ben, hugo, 7500, 5000);
  edge(eva, finn, 8000, 6000);
  edge(eva, ines, 8000, 5000);
  edge(eva, kai, 7000, 5000);
  edge(cleo, gaz, 9000, 5000, 1, ['journalism', 'local-news']);
  edge(dan, spam, 6000, 5000); // Dan vouches badly
  edge(eva, victor, 7000, 7000); // Victor later compromised
  edge(hugo, zed, 6000, 2000, 1);
  edge(lib, gaz, 8000, 3000, 1);
  edge(gia, ben, 7000, 4000, 1, ['food']);
  edge(ag, lea, 8000, 6000);
  edge(ben, lea, 8000, 6000);
  // A circle edge: Ana privately tells Eva she trusts Finn for local news (sealed to Eva + Ana).
  edge(ag, finn, 8000, 5000, 1, ['local-news'], 'circle', [eva, ag]);

  // --- subjects & reviews ---
  const cafe = write(gia, 'content.subject', { name: 'Café Lumen', kind: 'cafe', geohash: TOWN_GEO });
  const cafeDup = write(dan, 'content.subject', { name: 'Cafe Lumen (Main St)', kind: 'cafe', geohash: TOWN_GEO });
  write(ben, 'content.same_as', { left: cafe.id, right: cafeDup.id });
  const trattoria = 'osm:node/240117733';
  const review = (p: Peer, subject: Uint8Array | string, rating: number, text: string) => write(p, 'content.review', { subject, rating, text, media: [], scopes: ['food'] });
  review(ag, cafe.id, 8500, 'Great cardamom buns, slow on Saturdays.');
  review(ben, cafe.id, 9000, 'Best espresso in the valley.');
  review(eva, cafeDup.id, 7000, 'Nice, but pricey.');
  review(ag, trattoria, 6000, 'Pasta ok, pizza better.');
  review(hugo, trattoria, 7000, 'Friendly staff.');
  review(gia, trattoria, 3000, 'Competitor... honestly mediocre.');

  // --- local feed & journalism ---
  const post = (p: Peer, kind: string, text: string, claims: { id: string; text: string }[] = [], hours = 72) =>
    write(p, 'content.post', { text, media: [], geo: TOWN_GEO, kind, tags: [], expires_at: now + hours * H * 10, claims });
  const bridge = post(cleo, 'news', 'Council votes to close Old Mill bridge for repairs.', [
    { id: 'c1', text: 'The bridge closes on Monday.' },
    { id: 'c2', text: 'Repairs will take six weeks.' },
  ]);
  write(ag, 'content.corroborate', { target: [bridge.id, 'c1'], stance: 'confirm', basis: 'witnessed', evidence: [] });
  write(gaz, 'content.corroborate', { target: [bridge.id, 'c1'], stance: 'confirm', basis: 'documents', evidence: [] });
  write(dan, 'content.corroborate', { target: [bridge.id, 'c2'], stance: 'dispute', basis: 'secondhand', evidence: [] });
  const corr = write(cleo, 'content.correction', { target: [bridge.id, 'c2'], new_text: 'Repairs will take about eight weeks.', reason: 'Updated council minutes.' });
  write(gaz, 'content.corroborate', { target: [corr.id, 'c2'], stance: 'confirm', basis: 'documents', evidence: [] });
  post(eva, 'alert', 'Water main burst on Linden St, avoid the area.', [], 12);
  post(ben, 'event', 'Bakery open day Saturday, free samples!', [], 96);
  post(finn, 'lost-found', 'Found: grey cat with a blue collar near the park.', [], 96);
  const rumor = post(hugo, 'news', 'Heard the school will merge with the next town.', [{ id: 'r1', text: 'The school merges next year.' }]);
  write(hugo, 'content.retraction', { target: [rumor.id, 'r1'], reason: 'Turned out to be false, sorry.' });
  write(gaz, 'content.endorse', { post: bridge.id, active: true });
  write(lib, 'content.endorse', { post: bridge.id, active: true });

  // --- witnesses anchor time on a few records ---
  for (const w of [lib, gaz, ag]) write(w, 'trust.witness', { record: bridge.id, seen_at: t - 20 * H });

  // --- spammer: introduced by Dan, flagged by three independent lineages -> sanction + liability on Dan ---
  const spamPost = post(spam, 'news', 'AMAZING deals!!! visit promo-site now', []);
  review(spam, cafe.id, 0, 'Terrible, go to my shop instead!!!');
  for (const f of [ag, ben, eva]) write(f, 'trust.flag', { target_kind: 'identity', target: spam.a.identity, stance: 'against', reason: 'spam', severity: 3, scope: '*', evidence: [spamPost.id] });

  // --- sybil farm behind compromised Victor ---
  const sybils: Peer[] = [];
  for (let i = 0; i < 24; i++) sybils.push(peer(`Fan${i + 1}`, 'sybil (behind Victor)'));
  for (const s of sybils) edge(victor, s, 9000, 9000);
  for (const s of sybils) {
    review(s, trattoria, 10000, 'Best place ever!!!');
    write(s, 'trust.flag', { target_kind: 'record', target: bridge.id, stance: 'against', reason: 'false_info', severity: 3, scope: 'local-news', evidence: [] });
  }

  // --- brigade: a clique that vouches for each other but is not reachable ---
  const clique: Peer[] = [];
  for (let i = 0; i < 6; i++) clique.push(peer(`Brigader${i + 1}`, 'outside clique'));
  for (const x of clique) for (const y of clique) if (x !== y) edge(x, y, 10000, 10000);
  for (const x of clique) write(x, 'trust.flag', { target_kind: 'identity', target: cleo.a.identity, stance: 'against', reason: 'false_info', severity: 3, scope: '*', evidence: [] });
  for (const x of clique) review(x, cafe.id, 0, 'awful');

  // --- equivocation: Zed's device signs two different records with the same seq ---
  write(zed, 'content.review', { subject: trattoria, rating: 9000, text: 'Love it', media: [], scopes: ['food'] });
  const zheadsBefore = new Map(zed.a.heads);
  const z1 = write(zed, 'content.review', { subject: cafe.id, rating: 2000, text: 'Version shown to some readers', media: [], scopes: ['food'] });
  zed.a.heads = zheadsBefore;
  const z2 = write(zed, 'content.review', { subject: cafe.id, rating: 9500, text: 'Version shown to other readers', media: [], scopes: ['food'] });
  const [L, R] = [z1, z2].sort((x, y) => (hex(x.id) < hex(y.id) ? -1 : 1));
  write(hugo, 'trust.equivocation', { left: decodeEnv(L.packet), right: decodeEnv(R.packet) });

  // --- Ines: phone stolen; thief posts at seq N+1; root revokes with cutoff at last genuine record ---
  const genuine = write(ines, 'content.review', { subject: cafe.id, rating: 8000, text: 'Lovely staff.', media: [], scopes: ['food'] });
  write(ines, 'content.post', { text: 'Send me gift cards for the charity!!', media: [], geo: TOWN_GEO, kind: 'news', tags: [], expires_at: now + 30 * DAYMS, claims: [] }); // thief
  emit(ines.a.kel('kel.device_revoke', { device: ines.dev.id, valid_until_seq: genuine.env.seq, head: genuine.id }, ines.root, tick()).packet);
  const ines2 = newDevice('ines-new-phone', undefined, t);
  emit(ines.a.kel('kel.device_add', deviceAddBody(ines2), ines.root, tick()).packet);
  ines.dev = ines2;
  write(ines, 'content.post', { text: 'My old phone was stolen, ignore anything odd from it. New device is set up.', media: [], geo: TOWN_GEO, kind: 'news', tags: [], expires_at: now + 30 * DAYMS, claims: [] });

  // --- Hugo: routine pre-committed root rotation, keeps his device ---
  const hugoNewNext = newSigningKeys();
  emit(
    hugo.a.kel('kel.rotation', { root: bundleValue(bundleOf(hugo.next)), next: nextRootCommitment(bundleOf(hugoNewNext)), devices: [descriptorValue(hugo.dev.desc)], closed: [], recovery: null }, hugo.next, tick()).packet,
  );

  // --- Kai: root stolen; thief adds a device; Kai rotates from before the theft with the pre-committed key ---
  const forkPoint = { ...kai.a.kelHead };
  const thiefDev = newDevice('thief-laptop', undefined, t);
  emit(kai.a.kel('kel.device_add', deviceAddBody(thiefDev), kai.root, tick()).packet);
  const thiefHeads = new Map(kai.a.heads);
  write({ ...kai, dev: thiefDev }, 'trust.edge', { subject: victor.a.identity, source: 10000, introduce: 10000, depth: 3, scopes: ['*'], visibility: 'public' });
  kai.a.heads = thiefHeads;
  kai.a.kelHead = forkPoint;
  const kaiNewNext = newSigningKeys();
  emit(kai.a.kel('kel.rotation', { root: bundleValue(bundleOf(kai.next)), next: nextRootCommitment(bundleOf(kaiNewNext)), devices: [descriptorValue(kai.dev.desc)], closed: [], recovery: null }, kai.next, tick()).packet);
  write(kai, 'content.post', { text: 'Someone stole my root key; I rotated with my pre-committed key. All good now.', media: [], geo: TOWN_GEO, kind: 'news', tags: [], expires_at: now + 30 * DAYMS, claims: [] });

  // --- Lea: lost root and next key -> new identity + succession; guardians Ana & Ben vote ---
  const lea2 = peer('Lea Moreau (new)', 'successor identity of Lea');
  const succ = write(lea2, 'identity.succession', { old: lea.a.identity, new: lea2.a.identity, old_est: lea.a.genesis, new_genesis: lea2.a.genesis, challenge: randomBytes(32) });
  write(ag, 'identity.recovery_vote', { request: succ.id });
  write(ben, 'identity.recovery_vote', { request: succ.id });

  return { packets, directory };
}

function decodeEnv(packet: Uint8Array): CborMap {
  const p = decodePacket(packet);
  const e = p.envelope;
  return { v: e.v, type: e.type, author: e.author, device: e.device, seq: e.seq, prev: e.prev, ts: e.ts, kel: e.kel, stream: e.stream, visibility: e.visibility, body: e.body, refs: e.refs, sig: e.sig! };
}

