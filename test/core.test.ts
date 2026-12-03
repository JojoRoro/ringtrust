import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encode, decode } from '../src/core/cbor.ts';
import { b32decode, b32encode, idText, parseId } from '../src/core/ids.ts';
import { Author, deviceAddBody, newDevice, newSigningKeys } from '../src/core/author.ts';
import { Store } from '../src/core/store.ts';
import { decodePacket, encodePacket, nextRootCommitment, bundleOf, bundleValue, signEnvelope, recordId } from '../src/core/protocol.ts';
import { openCircle } from '../src/core/circle.ts';
import { hex } from '../src/core/bytes.ts';

const NOW = 1_800_000_000_000;

test('CBOR canonical encoding and strict decoding', () => {
  // RFC 8949 Appendix A vectors (subset)
  assert.equal(hex(encode(0)), '00');
  assert.equal(hex(encode(23)), '17');
  assert.equal(hex(encode(24)), '1818');
  assert.equal(hex(encode(1000000)), '1a000f4240');
  assert.equal(hex(encode(-1000)), '3903e7');
  assert.equal(hex(encode(1000000000000)), '1b000000e8d4a51000');
  assert.equal(hex(encode(Number.MAX_SAFE_INTEGER)), '1b001fffffffffffff');
  assert.equal(hex(encode('IETF')), '6449455446');
  assert.equal(hex(encode([1, [2, 3], [4, 5]])), '8301820203820405');
  // key order by encoded bytes: shorter first
  assert.equal(hex(encode({ aa: 1, b: 2 })), 'a261620262616101');
  assert.throws(() => encode(1.5));
  assert.throws(() => decode(Uint8Array.from([0x18, 0x05]))); // non-shortest
  assert.throws(() => decode(Uint8Array.from([0xa2, 0x62, 0x61, 0x61, 0x01, 0x61, 0x62, 0x02]))); // wrong key order
  assert.throws(() => decode(Uint8Array.from([0xf9, 0x3c, 0x00]))); // float16
  assert.throws(() => decode(Uint8Array.from([0xc1, 0x00]))); // tag
  assert.throws(() => decode(Uint8Array.from([0x9f, 0xff]))); // indefinite
  assert.throws(() => decode(Uint8Array.from([0x00, 0x00]))); // trailing
  assert.throws(() => decode(Uint8Array.from([0x61, 0xff]))); // invalid utf8
  assert.deepEqual(decode(encode({ a: [1, 'x', null, true] })), Object.assign(Object.create(null), { a: [1, 'x', null, true] }));
});

test('base32 identifiers round-trip and reject aliases', () => {
  const d = new Uint8Array(32).map((_, i) => i * 7);
  const s = idText(d);
  assert.equal(s.length, 4 + 52);
  assert.deepEqual(parseId(s), d);
  assert.throws(() => parseId(s.toUpperCase()));
  assert.throws(() => b32decode(b32encode(d).slice(0, -1) + 'b', 32)); // nonzero spare bits
});

function setup() {
  const store = new Store();
  const { author, root, next, packets } = Author.create(NOW);
  for (const p of packets) assert.equal(store.admit(p, NOW).status, 'accepted');
  const dev = newDevice('laptop', undefined, NOW);
  const add = author.kel('kel.device_add', deviceAddBody(dev), root, NOW + 1);
  assert.equal(store.admit(add.packet, NOW).status, 'accepted');
  return { store, author, root, next, dev };
}

test('identity, device grant, signed records and chain checks', () => {
  const { store, author, dev } = setup();
  const other = newSigningKeys();
  void other;
  const edge = author.write(dev, 'trust.edge', { subject: new Uint8Array(32).fill(9), source: 9000, introduce: 8000, depth: 2, scopes: ['*'], visibility: 'public' }, { now: NOW + 2 });

  // Tampered payload -> digest mismatch
  const p = decodePacket(edge.packet);
  (p.payload as any).source = 10000;
  assert.match((store.admit(encodePacket(p), NOW) as any).reason, /digest/);

  // Strip ML-DSA half of signature -> rejected
  const p2 = decodePacket(edge.packet);
  p2.envelope.sig = p2.envelope.sig!.slice(0, 64);
  assert.equal(store.admit(encodePacket(p2), NOW).status, 'rejected');

  // Flip a byte in ML-DSA signature -> rejected (both components must verify)
  const p3 = decodePacket(edge.packet);
  p3.envelope.sig![100] ^= 1;
  assert.equal(store.admit(encodePacket(p3), NOW).status, 'rejected');

  assert.equal(store.admit(edge.packet, NOW).status, 'accepted');
  assert.equal(store.admit(edge.packet, NOW).status, 'duplicate');

  // Out-of-order: seq 3 without seq 2 -> pending with missing prev
  const e2 = author.write(dev, 'identity.profile', { name: 'Ana' }, { now: NOW + 3 });
  const e3 = author.write(dev, 'identity.profile', { name: 'Ana B' }, { now: NOW + 4 });
  const r3 = store.admit(e3.packet, NOW);
  assert.equal(r3.status, 'pending');
  assert.equal(store.admit(e2.packet, NOW).status, 'accepted');
  assert.equal(store.admit(e3.packet, NOW).status, 'accepted');

  // Local stream never accepted by relay
  const priv = author.write(dev, 'trust.edge', { subject: new Uint8Array(32).fill(3), source: -5000, introduce: 0, depth: 0, scopes: ['*'], visibility: 'private' }, { visibility: 'private', now: NOW + 5 });
  assert.equal(store.admit(priv.packet, NOW).status, 'rejected');
});

test('capability restriction (kiosk device cannot vouch)', () => {
  const { store, author, root } = setup();
  const kiosk = newDevice('kiosk', ['content.post'], NOW);
  store.admit(author.kel('kel.device_add', deviceAddBody(kiosk), root, NOW + 2).packet, NOW);
  const edge = author.write(kiosk, 'trust.edge', { subject: new Uint8Array(32).fill(9), source: 9000, introduce: 8000, depth: 2, scopes: ['*'], visibility: 'public' }, { now: NOW + 3 });
  assert.match((store.admit(edge.packet, NOW) as any).reason, /capability/);
});

test('equivocation detection and lockout until cutoff below fork', () => {
  const { store, author, dev, root } = setup();
  const a1 = author.write(dev, 'identity.profile', { name: 'one' }, { now: NOW + 2 });
  store.admit(a1.packet, NOW);
  const saved = new Map(author.heads);
  const a2 = author.write(dev, 'identity.profile', { name: 'two' }, { now: NOW + 3 });
  author.heads = saved;
  const a2b = author.write(dev, 'identity.profile', { name: 'TWO (forked)' }, { now: NOW + 3 });
  assert.equal(store.admit(a2.packet, NOW).status, 'accepted');
  const r = store.admit(a2b.packet, NOW);
  assert.equal(r.status, 'accepted');
  assert.match((r as any).note, /equivocation/);
  const inc = store.incidents.get(`${author.idHex}|${hex(dev.id)}`)!;
  assert.equal(inc.f, 2);
  assert.equal(store.ineligibility(store.records.get(hex(a1.id))!), 'equivocation lockout');
  // Root revokes with cutoff before the fork (N=1, head=a1): prefix restored
  store.admit(author.kel('kel.device_revoke', { device: dev.id, valid_until_seq: 1, head: a1.id }, root, NOW + 4).packet, NOW);
  assert.equal(store.ineligibility(store.records.get(hex(a1.id))!), null);
  assert.equal(store.ineligibility(store.records.get(hex(a2.id))!), 'beyond revocation cutoff');
});

test('device revocation cutoff by sequence', () => {
  const { store, author, dev, root } = setup();
  const r1 = author.write(dev, 'identity.profile', { name: 'a' }, { now: NOW + 2 });
  const r2 = author.write(dev, 'identity.profile', { name: 'b' }, { now: NOW + 3 });
  store.admit(r1.packet, NOW);
  store.admit(r2.packet, NOW);
  store.admit(author.kel('kel.device_revoke', { device: dev.id, valid_until_seq: 1, head: r1.id }, root, NOW + 4).packet, NOW);
  assert.equal(store.ineligibility(store.records.get(hex(r1.id))!), null);
  assert.notEqual(store.ineligibility(store.records.get(hex(r2.id))!), null);
  // new records from the revoked device are rejected
  const r3 = author.write(dev, 'identity.profile', { name: 'c' }, { now: NOW + 5 });
  assert.equal(store.admit(r3.packet, NOW).status, 'rejected');
});

test('pre-rotation: thief with current root cannot rotate; owner rotation wins a fork', () => {
  const { store, author, root, next, dev } = setup();
  const forkPoint = { ...author.kelHead };
  // Thief (has current root) adds a device
  const thiefDev = newDevice('thief', undefined, NOW);
  const t1 = author.kel('kel.device_add', deviceAddBody(thiefDev), root, NOW + 10);
  assert.equal(store.admit(t1.packet, NOW).status, 'accepted');
  // Thief tries to rotate with a key of their own -> rejected (not pre-committed)
  const fakeNew = newSigningKeys();
  const bad = author.kel('kel.rotation', { root: bundleValue(bundleOf(fakeNew)), next: nextRootCommitment(bundleOf(newSigningKeys())), devices: [], closed: [], recovery: null }, fakeNew, NOW + 11);
  assert.equal(store.admit(bad.packet, NOW).status, 'rejected');
  // Owner rotates from the fork point with the committed next key, keeping only their device
  author.kelHead = forkPoint;
  const newNext = newSigningKeys();
  const rot = author.kel(
    'kel.rotation',
    { root: bundleValue(bundleOf(next)), next: nextRootCommitment(bundleOf(newNext)), devices: [deviceAddBody(dev).device], closed: [], recovery: null },
    next,
    NOW + 12,
  );
  const rr = store.admit(rot.packet, NOW);
  assert.equal(rr.status, 'accepted', JSON.stringify(rr));
  const kel = store.kels.get(author.idHex)!;
  assert.equal(kel.fork.kind, 'resolved');
  assert.ok(kel.isCanonical(hex(rot.id)));
  assert.ok(!kel.isCanonical(hex(t1.id)));
  // Thief device records anchored on the losing branch are rejected
  author.kelHead = { id: t1.id, seq: 3, ts: NOW + 10 };
  const tr = author.write(thiefDev, 'identity.profile', { name: 'evil' }, { now: NOW + 13 });
  assert.equal(store.admit(tr.packet, NOW).status, 'rejected');
});

test('circle sealing: only recipients can open, tampering fails', () => {
  const { store, author, dev } = setup();
  const friend = newDevice('friend', undefined, NOW);
  const outsider = newDevice('outsider', undefined, NOW);
  const w = author.write(dev, 'trust.edge', { subject: new Uint8Array(32).fill(5), source: 7000, introduce: 5000, depth: 1, scopes: ['food'], visibility: 'circle', note: 'neighbor' }, { visibility: 'circle', recipients: [friend.encPublic, dev.encPublic], now: NOW + 2 });
  assert.equal(store.admit(w.packet, NOW).status, 'accepted');
  const opened = openCircle(w.env, w.payload, friend.encSeed);
  assert.ok(opened);
  assert.equal(opened!.data.source, 7000);
  assert.equal(openCircle(w.env, w.payload, outsider.encSeed), null);
  const tampered = { ...w.payload, ciphertext: Uint8Array.from(w.payload.ciphertext as Uint8Array) };
  (tampered.ciphertext as Uint8Array)[0] ^= 1;
  assert.equal(openCircle(w.env, tampered, friend.encSeed), null);
  // header binding: change ts in envelope -> AAD mismatch
  assert.equal(openCircle({ ...w.env, ts: w.env.ts + 1 }, w.payload, friend.encSeed), null);
});

test('identical unsigned statement with second signature is an alias', () => {
  const { store, author, dev } = setup();
  const r = author.write(dev, 'identity.profile', { name: 'x' }, { now: NOW + 2 });
  store.admit(r.packet, NOW);
  const p = decodePacket(r.packet);
  const resigned = signEnvelope({ ...p.envelope, sig: undefined }, dev.sign);
  assert.notEqual(hex(recordId(resigned)), hex(r.id));
  const res = store.admit(encodePacket({ envelope: resigned, payload: p.payload }), NOW);
  assert.equal(res.status, 'accepted');
  assert.equal((res as any).kind, 'alias');
  assert.equal(store.incidents.size, 0);
  // an alias with an invalid signature is rejected, not indexed
  const forged = { ...resigned, sig: Uint8Array.from(resigned.sig!) };
  forged.sig[2000] ^= 1;
  assert.equal(store.admit(encodePacket({ envelope: forged, payload: p.payload }), NOW).status, 'rejected');
});

test('KEL alias must verify; header-only bodies only on sync for prunable types; tombstone pruning is eligibility-derived', () => {
  const { store, author, dev, root } = setup();
  // KEL alias with forged signature rejected
  const add2 = author.kel('kel.device_add', deviceAddBody(newDevice('second', undefined, NOW)), root, NOW + 2);
  assert.equal(store.admit(add2.packet, NOW).status, 'accepted');
  const kp = decodePacket(add2.packet);
  const forged = { ...kp.envelope, sig: Uint8Array.from(kp.envelope.sig!) };
  forged.sig[3000] ^= 1;
  assert.equal(store.admit(encodePacket({ envelope: forged, payload: null }), NOW).status, 'rejected');
  // header-only write rejected on the write path, staged on sync, refilled later
  const r = author.write(dev, 'content.review', { subject: 'osm:node/1', rating: 5000, text: 'x', media: [], scopes: ['food'] }, { now: NOW + 3 });
  const hdr = encodePacket({ envelope: decodePacket(r.packet).envelope, payload: null });
  assert.match((store.admit(hdr, NOW) as any).reason, /body required/);
  assert.equal(store.admit(hdr, NOW, { sync: true }).status, 'accepted');
  assert.equal(store.ineligibility(store.records.get(hex(r.id))!), 'body unavailable');
  assert.equal((store.admit(r.packet, NOW) as any).kind, 'refill');
  assert.equal(store.ineligibility(store.records.get(hex(r.id))!), null);
  // tombstone
  const t = author.write(dev, 'record.tombstone', { target: r.id }, { refs: [r.id], now: NOW + 4 });
  assert.equal(store.admit(t.packet, NOW).status, 'accepted');
  assert.equal(store.ineligibility(store.records.get(hex(r.id))!), 'tombstoned');
  assert.ok(store.prune(hex(r.id)));
  // revoking the tombstoning device below the tombstone restores eligibility semantics (body stays pruned)
  store.admit(author.kel('kel.device_revoke', { device: dev.id, valid_until_seq: 1, head: r.id }, root, NOW + 5).packet, NOW);
  assert.equal(store.ineligibility(store.records.get(hex(r.id))!), 'body unavailable');
});

test('revocation head must be the exact record at N of that device', () => {
  const { store, author, dev, root } = setup();
  const a = author.write(dev, 'identity.profile', { name: 'a' }, { now: NOW + 2 });
  const b = author.write(dev, 'identity.profile', { name: 'b' }, { now: NOW + 3 });
  store.admit(a.packet, NOW);
  store.admit(b.packet, NOW);
  // claims N=1 but names the record at seq 2
  store.admit(author.kel('kel.device_revoke', { device: dev.id, valid_until_seq: 1, head: b.id }, root, NOW + 4).packet, NOW);
  assert.equal(store.ineligibility(store.records.get(hex(a.id))!), 'invalid revocation head');
});

test('visibility rules enforced at signing and admission', () => {
  const { author, dev } = setup();
  assert.throws(() => author.write(dev, 'identity.profile', { name: 'x' }, { visibility: 'circle', recipients: [dev.encPublic], now: NOW }));
  assert.throws(() => author.write(dev, 'trust.alias', { alias: new Uint8Array(32), scope: 'food' }, { now: NOW }));
});

test('equivocation proof with missing ancestry stays pending', () => {
  const { store, author, dev } = setup();
  const w1 = author.write(dev, 'identity.profile', { name: 'p1' }, { now: NOW + 1 });
  const saved = new Map(author.heads);
  const a = author.write(dev, 'identity.profile', { name: 'A' }, { now: NOW + 2 });
  author.heads = saved;
  const b = author.write(dev, 'identity.profile', { name: 'B' }, { now: NOW + 2 });
  // the reporter is another identity
  const rep = Author.create(NOW);
  for (const p of rep.packets) store.admit(p, NOW);
  const rdev = newDevice('rep', undefined, NOW);
  store.admit(rep.author.kel('kel.device_add', deviceAddBody(rdev), rep.root, NOW).packet, NOW);
  const env = (pk: Uint8Array) => { const e = decodePacket(pk).envelope; return { v: e.v, type: e.type, author: e.author, device: e.device, seq: e.seq, prev: e.prev, ts: e.ts, kel: e.kel, stream: e.stream, visibility: e.visibility, body: e.body, refs: e.refs, sig: e.sig! }; };
  const [L, R] = hex(a.id) < hex(b.id) ? [a, b] : [b, a];
  const proof = rep.author.write(rdev, 'trust.equivocation', { left: env(L.packet), right: env(R.packet) } as any, { now: NOW + 3 });
  const res = store.admit(proof.packet, NOW);
  assert.equal(res.status, 'pending');
  assert.deepEqual((res as any).missing.records, [hex(w1.id)]);
  store.admit(w1.packet, NOW);
  assert.equal(store.admit(proof.packet, NOW).status, 'accepted');
  assert.equal(store.incidents.size, 1);
});

test('rotation/device role separation: committed next root cannot be enrolled as a device', () => {
  const { store, author, root, next } = setup();
  const sneaky = { sign: next, encSeed: new Uint8Array(32).fill(1) } as any;
  const d = newDevice('x', undefined, NOW);
  const body = deviceAddBody({ ...d, desc: { ...d.desc, sign: { ed: next.edPublic, ml: next.mlPublic } } } as any);
  void sneaky;
  const r = store.admit(author.kel('kel.device_add', body, root, NOW + 2).packet, NOW);
  assert.equal(r.status, 'rejected');
  assert.match((r as any).reason, /committed next root/);
});
