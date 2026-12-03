// Independent known-answer vectors (council §11, review 02 ruling g / finding 14).
// Provenance is recorded inside each JSON file under test/vectors/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { hkdfSync } from 'node:crypto'; // independent HKDF implementation (OpenSSL), test-only
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { concat, fromHex, hex, utf8 } from '../src/core/bytes.ts';
import { H32, H48, hkdfSha384, aeadSeal, signingKeysFromSeeds, suite1SignForTest, suite1Verify } from '../src/core/crypto.ts';
import { bundleOf, bundleValue, decodePacket, deviceKeyId, encodePacket, identityIdOf, nextRootCommitment, payloadDigest, recordId, signedBytes, signingMessage, type Envelope } from '../src/core/protocol.ts';
import { openCircle, sealCircleForTest } from '../src/core/circle.ts';
import { openVault, sealVaultForTest } from '../src/core/vault.ts';
import { Store } from '../src/core/store.ts';
import { encode } from '../src/core/cbor.ts';

const J = (f: string) => JSON.parse(fs.readFileSync(new URL('./vectors/' + f, import.meta.url), 'utf8'));
const acvp = J('acvp.json');
const xw = J('xwing.json');
const app = J('app.json');
const e2e = J('app_e2e.json');
const b = (s: string) => fromHex(s.toLowerCase());

test('ACVP ML-KEM-768 keyGen', () => {
  for (const t of acvp.mlkem768_keygen) {
    const k = ml_kem768.keygen(concat(b(t.d), b(t.z)));
    assert.equal(hex(k.publicKey), t.ek.toLowerCase(), `tc ${t.tcId}`);
    assert.equal(hex(k.secretKey), t.dk.toLowerCase(), `tc ${t.tcId}`);
  }
});
test('ACVP ML-KEM-768 encapsulation / decapsulation / ek check', () => {
  for (const t of acvp.mlkem768_encap) {
    const r = ml_kem768.encapsulate(b(t.ek), b(t.m));
    assert.equal(hex(r.cipherText), t.c.toLowerCase(), `tc ${t.tcId}`);
    assert.equal(hex(r.sharedSecret), t.k.toLowerCase(), `tc ${t.tcId}`);
  }
  for (const t of acvp.mlkem768_decap) assert.equal(hex(ml_kem768.decapsulate(b(t.c), b(t.dk))), t.k.toLowerCase(), `tc ${t.tcId} (${t.reason})`);
  for (const t of acvp.mlkem768_ekcheck) {
    let ok = true;
    try {
      ml_kem768.encapsulate(b(t.ek));
    } catch {
      ok = false;
    }
    assert.equal(ok, t.testPassed, `tc ${t.tcId} (${t.reason})`);
  }
});
test('ACVP ML-DSA-65 keyGen, sigGen (pure external, deterministic and hedged), sigVer', () => {
  for (const t of acvp.mldsa65_keygen) assert.equal(hex(ml_dsa65.keygen(b(t.seed)).publicKey), t.pk.toLowerCase(), `tc ${t.tcId}`);
  for (const t of acvp.mldsa65_siggen_external_pure_deterministic)
    assert.equal(hex(ml_dsa65.sign(b(t.message), b(t.sk), { context: b(t.context), extraEntropy: false })), t.signature.toLowerCase(), `tc ${t.tcId}`);
  for (const t of acvp.mldsa65_siggen_external_pure_hedged)
    assert.equal(hex(ml_dsa65.sign(b(t.message), b(t.sk), { context: b(t.context), extraEntropy: b(t.rnd) })), t.signature.toLowerCase(), `tc ${t.tcId}`);
  for (const t of acvp.mldsa65_sigver_external_pure) {
    let ok: boolean;
    try {
      ok = ml_dsa65.verify(b(t.signature), b(t.message), b(t.pk), { context: b(t.context) });
    } catch {
      ok = false;
    }
    assert.equal(ok, t.testPassed, `tc ${t.tcId} (${t.reason})`);
  }
});
test('X-Wing draft-11 Appendix C', () => {
  for (const v of xw.vectors) {
    const k = ml_kem768_x25519.keygen(b(v.seed));
    assert.equal(hex(k.publicKey), v.pk);
    const e = ml_kem768_x25519.encapsulate(b(v.pk), b(v.eseed));
    assert.equal(hex(e.cipherText), v.ct);
    assert.equal(hex(e.sharedSecret), v.ss);
    assert.equal(hex(ml_kem768_x25519.decapsulate(b(v.ct), b(v.sk))), v.ss);
  }
});
test('XChaCha20-Poly1305 draft-irtf-cfrg-xchacha-03 A.3.1', () => {
  const pt = b('4c616469657320616e642047656e746c656d656e206f662074686520636c6173' + '73206f66202739393a204966204920636f756c64206f6666657220796f75206f' + '6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73' + '637265656e20776f756c642062652069742e');
  const key = b('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
  const iv = b('404142434445464748494a4b4c4d4e4f5051525354555657');
  const aad = b('50515253c0c1c2c3c4c5c6c7');
  const expect = 'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb' + '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452' + '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9' + '21f9664c97637da9768812f615c68b13b52e' + 'c0875924c1c7987947deafd8780acf49';
  assert.equal(hex(xchacha20poly1305(key, iv, aad).encrypt(pt)), expect);
  assert.equal(hex(aeadSeal(key, iv, pt, aad)), expect, 'wrapper produces identical bytes');
});
test('HKDF-SHA-384 (profile wrap KDF) matches an independent implementation', () => {
  const ikm = utf8('x-wing shared secret............'),
    salt = H48(utf8('T')),
    info = utf8('W');
  const ours = hkdfSha384(ikm, salt, info, 32);
  const openssl = new Uint8Array(hkdfSync('sha384', ikm, salt, info, 32));
  assert.equal(hex(ours), hex(openssl));
});
test('application digests match independent computation (BLAKE2b-256/384, commitments, key id, body digest)', () => {
  assert.equal(hex(H32(utf8('abc'))), app.h32_abc);
  assert.equal(hex(H48(utf8('abc'))), app.h48_abc);
  const bundle = { ed: b('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'), ml: b(acvp.mldsa65_keygen[0].pk) };
  assert.equal(hex(nextRootCommitment(bundle)), app.next_root_commitment);
  assert.equal(hex(deviceKeyId(bundle)), app.device_key_id);
  assert.equal(hex(payloadDigest({ name: 'Ana' })), app.body_digest_name_Ana);
});

test('independent application inception ID, signed record ID, and full Suite 1 signed envelopes', () => {
  const incVec = e2e.inception;
  const root = signingKeysFromSeeds(b(incVec.edSeed), b(incVec.mlSeed));
  const next = signingKeysFromSeeds(b(incVec.nextEdSeed), b(incVec.nextMlSeed));
  assert.equal(hex(nextRootCommitment(bundleOf(next))), incVec.nextCommit);

  const incUnsigned: Envelope = {
    v: 1,
    type: 'kel.inception',
    author: null,
    device: null,
    seq: 1,
    prev: null,
    ts: incVec.createdAt,
    kel: null,
    stream: 'kel',
    visibility: 'public',
    body: { root: bundleValue(bundleOf(root)), next: nextRootCommitment(bundleOf(next)), created_at: incVec.createdAt, recovery: null },
    refs: [],
  };
  assert.equal(hex(identityIdOf(incUnsigned)), incVec.identityId);
  const M = signingMessage(incUnsigned, bundleOf(root));
  assert.equal(hex(M), incVec.signingMessage);
  const sig = suite1SignForTest(root, M, false);
  assert.equal(hex(sig), incVec.sig);
  const incSigned: Envelope = { ...incUnsigned, sig };
  assert.equal(hex(signedBytes(incSigned)), incVec.signedEnvelope);
  assert.equal(hex(recordId(incSigned)), incVec.recordId);
  const incPacket = encodePacket({ envelope: incSigned, payload: null });
  assert.equal(hex(incPacket), incVec.packet);
  assert.ok(suite1Verify(root.edPublic, root.mlPublic, M, sig));

  // Signed device record (identity.profile { name: "Ana" })
  const profVec = e2e.profileRecord;
  assert.equal(hex(deviceKeyId(bundleOf(root))), profVec.deviceId);
  const logical = { name: 'Ana' };
  const bodyDigest = payloadDigest(logical);
  assert.equal(hex(bodyDigest), profVec.bodyDigest);
  const profUnsigned: Envelope = {
    v: 1,
    type: 'identity.profile',
    author: b(incVec.identityId),
    device: b(profVec.deviceId),
    seq: 1,
    prev: null,
    ts: profVec.ts,
    kel: b(incVec.recordId),
    stream: 'relay',
    visibility: 'public',
    body: { digest: bodyDigest },
    refs: [],
  };
  const profM = signingMessage(profUnsigned, bundleOf(root));
  assert.equal(hex(profM), profVec.signingMessage);
  const profSig = suite1SignForTest(root, profM, false);
  assert.equal(hex(profSig), profVec.sig);
  const profSigned: Envelope = { ...profUnsigned, sig: profSig };
  assert.equal(hex(signedBytes(profSigned)), profVec.signedEnvelope);
  assert.equal(hex(recordId(profSigned)), profVec.recordId);
  assert.equal(hex(encodePacket({ envelope: profSigned, payload: logical })), profVec.packet);

  const st = new Store();
  assert.equal(st.admit(decodePacket(incPacket).envelope ? incPacket : incPacket, incVec.createdAt).status, 'accepted');
});

test('independent circle T, W, per-slot wrap, and unwrap transcript', () => {
  const cv = e2e.circle;
  const base = cv.envelopeBase;
  const env: Envelope = {
    v: 1,
    type: base.type,
    author: b(base.author),
    device: b(base.device),
    seq: base.seq,
    prev: b(base.prev),
    ts: base.ts,
    kel: b(base.kel),
    stream: base.stream,
    visibility: base.visibility,
    body: { digest: new Uint8Array(48) },
    refs: [],
  };
  const logical = {
    subject: b(cv.logical.subject),
    source: cv.logical.source,
    introduce: cv.logical.introduce,
    depth: cv.logical.depth,
    scopes: cv.logical.scopes,
    visibility: cv.logical.visibility,
  };
  const sealed = sealCircleForTest(env, logical, [], [b(cv.recipientPk)], {
    K: b(cv.K),
    n: b(cv.n),
    encapCoins: [b(cv.encapCoins)],
    wrapNonces: [b(cv.w)],
  });
  assert.equal(hex(sealed.T), cv.T);
  assert.equal(hex(sealed.hT), cv.hT);
  assert.equal(hex(sealed.payload.ciphertext as Uint8Array), cv.ciphertext);
  assert.equal(hex(sealed.hc), cv.hc);
  assert.equal(hex(sealed.wraps[0].W), cv.W);
  assert.equal(hex(sealed.wraps[0].wk), cv.wk);
  assert.equal(hex((sealed.payload.slots as any[])[0].wrapped), cv.wrapped);
  assert.equal(hex(encode(sealed.payload)), cv.sealedPayload);
  assert.equal(hex(payloadDigest(sealed.payload)), cv.bodyDigest);

  const opened = openCircle(env, sealed.payload, b(cv.recipientSk));
  assert.ok(opened);
  assert.equal(opened!.data.source, 8000);
  assert.deepEqual(opened!.refs, []);
});

test('independent fixed vault seal and restore', async () => {
  const vv = e2e.vault;
  const vaultBytes = await sealVaultForTest(
    vv.role,
    b(vv.owner),
    { ed: b(vv.edSeed), ml: b(vv.mlSeed) },
    vv.passphrase,
    { salt: b(vv.salt), nonce: b(vv.nonce) },
  );
  assert.equal(hex(vaultBytes), vv.vaultBytes);
  const restored = await openVault(vaultBytes, vv.passphrase, { role: vv.role, owner: b(vv.owner) });
  assert.equal(hex(restored.secrets.ed), vv.edSeed);
  assert.equal(hex(restored.secrets.ml), vv.mlSeed);
});
