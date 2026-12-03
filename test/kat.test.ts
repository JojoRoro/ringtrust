// Known-answer tests for the pinned primitive providers (council §11).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { fromHex, hex, utf8 } from '../src/core/bytes.ts';
import { H32, H48, suite1Sign, suite1Verify, signingKeysFromSeeds, aeadSeal, aeadOpen, xwingKeygen, xwingEncapsulate, xwingDecapsulate, validSigningPublics } from '../src/core/crypto.ts';

test('RFC 8032 Ed25519 test 1', () => {
  const sk = fromHex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  assert.equal(hex(ed25519.getPublicKey(sk)), 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
  assert.equal(hex(ed25519.sign(new Uint8Array(0), sk)), 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
});

test('RFC 7693 BLAKE2b-512("abc"); dkLen configured at init differs from truncation', () => {
  assert.equal(hex(blake2b(utf8('abc'))), 'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923');
  assert.notEqual(hex(H32(utf8('abc'))), hex(blake2b(utf8('abc'))).slice(0, 64));
  assert.equal(H48(utf8('abc')).length, 48);
});

test('RFC 5869 HKDF test case 1 (provider check)', () => {
  const okm = hkdf(sha256, new Uint8Array(22).fill(0x0b), fromHex('000102030405060708090a0b0c'), fromHex('f0f1f2f3f4f5f6f7f8f9'), 42);
  assert.equal(hex(okm), '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
});

test('RFC 9106 §5.3 Argon2id vector', () => {
  const tag = argon2id(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), { t: 3, m: 32, p: 4, dkLen: 32, key: new Uint8Array(8).fill(3), personalization: new Uint8Array(12).fill(4) } as any);
  assert.equal(hex(tag), '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
});

test('Suite 1 composite: both halves required, message binding', () => {
  const k = signingKeysFromSeeds(new Uint8Array(32).fill(7), new Uint8Array(32).fill(8));
  const m = utf8('ringtrust');
  const s = suite1Sign(k, m);
  assert.equal(s.length, 3373);
  assert.ok(suite1Verify(k.edPublic, k.mlPublic, m, s));
  const s2 = s.slice(); s2[10] ^= 1;
  assert.ok(!suite1Verify(k.edPublic, k.mlPublic, m, s2), 'Ed25519 half tampered');
  const s3 = s.slice(); s3[3000] ^= 1;
  assert.ok(!suite1Verify(k.edPublic, k.mlPublic, m, s3), 'ML-DSA half tampered');
  assert.ok(!suite1Verify(k.edPublic, k.mlPublic, utf8('other'), s));
  // deterministic keygen from seeds (fixture)
  assert.equal(k.mlPublic.length, 1952);
});

test('X-Wing round trip and implicit rejection; AEAD tag check', () => {
  const kp = xwingKeygen(new Uint8Array(32).fill(9));
  const { cipherText, sharedSecret } = xwingEncapsulate(kp.publicKey);
  assert.equal(hex(xwingDecapsulate(cipherText, kp.secretKey)), hex(sharedSecret));
  const bad = cipherText.slice(); bad[5] ^= 1;
  assert.notEqual(hex(xwingDecapsulate(bad, kp.secretKey)), hex(sharedSecret));
  const key = new Uint8Array(32).fill(1), n = new Uint8Array(24).fill(2);
  const c = aeadSeal(key, n, utf8('hi'), utf8('aad'));
  assert.equal(c.length, 2 + 16);
  assert.throws(() => aeadOpen(key, n, c, utf8('AAD')));
});

test('strict Ed25519 negative cases: non-canonical/identity/small-order public, non-canonical/small-order R, S >= L', () => {
  const k = signingKeysFromSeeds(new Uint8Array(32).fill(7), new Uint8Array(32).fill(8));
  const m = utf8('strict-ed25519-negative');
  const validSig = suite1Sign(k, m);
  assert.ok(suite1Verify(k.edPublic, k.mlPublic, m, validSig));

  // 1. Non-canonical public point (y = p = 2^255 - 19 in little-endian: ed ff ... ff 7f)
  const nonCanonY = fromHex('edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f');
  assert.equal(validSigningPublics(nonCanonY, k.mlPublic), false);
  assert.equal(suite1Verify(nonCanonY, k.mlPublic, m, validSig), false);

  // 2. Identity public point (0, 1) -> 0x01 followed by 31 zero bytes
  const identityPt = fromHex('01' + '00'.repeat(31));
  assert.equal(validSigningPublics(identityPt, k.mlPublic), false);
  assert.equal(suite1Verify(identityPt, k.mlPublic, m, validSig), false);

  // 3. Small-order / non-prime-subgroup public point (order 8 torsion point)
  const smallOrderPt = fromHex('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa');
  assert.equal(validSigningPublics(smallOrderPt, k.mlPublic), false);
  assert.equal(suite1Verify(smallOrderPt, k.mlPublic, m, validSig), false);

  // 4a. Non-canonical R (y = p in R field while ML-DSA signature remains valid)
  const sigBadRNonCanon = validSig.slice();
  sigBadRNonCanon.set(nonCanonY, 0);
  assert.equal(suite1Verify(k.edPublic, k.mlPublic, m, sigBadRNonCanon), false);

  // 4b. Small-order / non-subgroup R (while ML-DSA signature remains valid)
  const sigBadRSmallOrder = validSig.slice();
  sigBadRSmallOrder.set(smallOrderPt, 0);
  assert.equal(suite1Verify(k.edPublic, k.mlPublic, m, sigBadRSmallOrder), false);

  // 5. Non-canonical S >= L (S' = S + L when S + L < 2^256, or S = L; preserves group equation mod L!)
  const L = 2n ** 252n + 27742317777372353535851937790883648493n;
  const sBytes = validSig.subarray(32, 64);
  let sBig = 0n;
  for (let i = 31; i >= 0; i--) sBig = (sBig << 8n) | BigInt(sBytes[i]);
  const sPlusL = sBig + L;
  assert.ok(sPlusL < 2n ** 256n);
  const sigNonCanonS = validSig.slice();
  let tmp = sPlusL;
  for (let i = 0; i < 32; i++) {
    sigNonCanonS[32 + i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  assert.equal(suite1Verify(k.edPublic, k.mlPublic, m, sigNonCanonS), false);
});
