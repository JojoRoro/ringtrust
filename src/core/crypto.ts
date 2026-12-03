// THE ONLY module that imports cryptographic libraries. Every primitive used by
// Ringtrust is wrapped here and declared in /CRYPTOGRAPHY.md. Profile rt-poc-1.

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { concat, hex, utf8 } from './bytes.ts';

// ---------- randomness (OS-backed Web Crypto CSPRNG; fail closed) ----------
export function randomBytes(n: number): Uint8Array {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c || typeof c.getRandomValues !== 'function') throw new Error('CSPRNG unavailable: refusing to continue');
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65536) c.getRandomValues(out.subarray(o, Math.min(n, o + 65536)));
  return out;
}

// ---------- hashing ----------
/** D(s) = ASCII("ringtrust/v1/" || s) || 0x00 */
export function D(s: string): Uint8Array {
  if (/[^\x20-\x7e]/.test(s)) throw new Error('domain string must be printable ASCII');
  return concat(utf8('ringtrust/v1/' + s), Uint8Array.of(0));
}
/** H32: unkeyed BLAKE2b with 32-byte output configured at init. */
export function H32(m: Uint8Array): Uint8Array {
  return blake2b(m, { dkLen: 32 });
}
/** H48: unkeyed BLAKE2b with 48-byte output configured at init. */
export function H48(m: Uint8Array): Uint8Array {
  return blake2b(m, { dkLen: 48 });
}

// ---------- Suite 1: Ed25519 AND ML-DSA-65 ----------
export const ED_PUB = 32;
export const ML_PUB = 1952;
export const ED_SIG = 64;
export const ML_SIG = 3309;
export const SUITE1_SIG = ED_SIG + ML_SIG; // 3373

export interface SigningKeys {
  edSeed: Uint8Array; // 32
  mlSeed: Uint8Array; // 32
  edPublic: Uint8Array;
  mlPublic: Uint8Array;
  mlSecret: Uint8Array;
}

export function signingKeysFromSeeds(edSeed: Uint8Array, mlSeed: Uint8Array): SigningKeys {
  if (edSeed.length !== 32 || mlSeed.length !== 32) throw new Error('seed length');
  const edPublic = ed25519.getPublicKey(edSeed);
  const kp = ml_dsa65.keygen(mlSeed);
  return { edSeed, mlSeed, edPublic, mlPublic: kp.publicKey, mlSecret: kp.secretKey };
}

export function generateSigningSeeds(): { ed: Uint8Array; ml: Uint8Array } {
  return { ed: randomBytes(32), ml: randomBytes(32) };
}

/** Key admission: canonical, non-identity, prime-order-subgroup Ed25519 point; correct ML-DSA length. */
export function checkSigningPublicsRaw(edPublic: Uint8Array, mlPublic: Uint8Array): boolean {
  if (edPublic.length !== ED_PUB || mlPublic.length !== ML_PUB) return false;
  try {
    const P = ed25519.Point.fromBytes(edPublic, false);
    if (P.is0() || !P.isTorsionFree()) return false;
    // canonical encoding check: re-encode must match
    const re = P.toBytes();
    for (let i = 0; i < 32; i++) if (re[i] !== edPublic[i]) return false;
  } catch {
    return false;
  }
  return true;
}

export class VerifyCacheMissError extends Error {
  missing: { kind: 'bundle'; ed: Uint8Array; ml: Uint8Array } | { kind: 'sig'; ed: Uint8Array; ml: Uint8Array; M: Uint8Array; sig: Uint8Array };
  constructor(missing: VerifyCacheMissError['missing']) {
    super('verification cache miss');
    this.missing = missing;
  }
}

let bundleCache: { has(k: string): boolean } | null = null;
let cacheOnlyDepth = 0;
export function setBundleCache(c: { has(k: string): boolean } | null) {
  bundleCache = c;
}
export function bundleCacheKey(ed: Uint8Array, ml: Uint8Array): string {
  return hex(H32(concat(ed, ml)));
}
export function runCacheOnly<T>(fn: () => T): T {
  cacheOnlyDepth++;
  try {
    return fn();
  } finally {
    cacheOnlyDepth--;
  }
}
export function isCacheOnly(): boolean {
  return cacheOnlyDepth > 0;
}

export function validSigningPublics(edPublic: Uint8Array, mlPublic: Uint8Array): boolean {
  if (edPublic.length !== ED_PUB || mlPublic.length !== ML_PUB) return false;
  if (bundleCache && bundleCache.has(bundleCacheKey(edPublic, mlPublic))) return true;
  if (cacheOnlyDepth > 0) throw new VerifyCacheMissError({ kind: 'bundle', ed: edPublic, ml: mlPublic });
  return checkSigningPublicsRaw(edPublic, mlPublic);
}

/** Sign M with both components; output edSig[64] || mlSig[3309]. */
export function suite1Sign(keys: SigningKeys, M: Uint8Array): Uint8Array {
  const edSig = ed25519.sign(M, keys.edSeed);
  const mlSig = ml_dsa65.sign(M, keys.mlSecret, { extraEntropy: randomBytes(32) });
  if (edSig.length !== ED_SIG || mlSig.length !== ML_SIG) throw new Error('signature length');
  return concat(edSig, mlSig);
}

/** Test-only deterministic Suite 1 signing for independent known-answer vectors. */
export function suite1SignForTest(keys: SigningKeys, M: Uint8Array, mlExtraEntropy: Uint8Array | false): Uint8Array {
  const edSig = ed25519.sign(M, keys.edSeed);
  const mlSig = ml_dsa65.sign(M, keys.mlSecret, { extraEntropy: mlExtraEntropy });
  if (edSig.length !== ED_SIG || mlSig.length !== ML_SIG) throw new Error('signature length');
  return concat(edSig, mlSig);
}

/** Verify both components; reject if either fails or throws. */
export function suite1Verify(edPublic: Uint8Array, mlPublic: Uint8Array, M: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== SUITE1_SIG) return false;
  if (!checkSigningPublicsRaw(edPublic, mlPublic)) return false;
  const edSig = sig.subarray(0, ED_SIG);
  const mlSig = sig.subarray(ED_SIG);
  try {
    // Strict: canonical prime-subgroup R; noble enforces canonical S < L and zip215=false encodings.
    const rBytes = edSig.subarray(0, 32);
    const R = ed25519.Point.fromBytes(rBytes, false);
    if (!R.isTorsionFree()) return false;
    const reR = R.toBytes();
    for (let i = 0; i < 32; i++) if (reR[i] !== rBytes[i]) return false;
    if (!ed25519.verify(edSig, M, edPublic, { zip215: false })) return false;
    if (!ml_dsa65.verify(mlSig, M, mlPublic)) return false;
    return true;
  } catch {
    return false;
  }
}

// ---------- X-Wing (ML-KEM-768 + X25519) ----------
export const XWING_PUB = 1216;
export const XWING_CT = 1120;

export function xwingKeygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  if (seed.length !== 32) throw new Error('seed length');
  return ml_kem768_x25519.keygen(seed);
}
export function xwingEncapsulate(pub: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array } {
  if (pub.length !== XWING_PUB) throw new Error('X-Wing public key length');
  const r = ml_kem768_x25519.encapsulate(pub, randomBytes(64));
  if (r.cipherText.length !== XWING_CT || r.sharedSecret.length !== 32) throw new Error('X-Wing output length');
  return r;
}
/** Test-only deterministic encapsulation for independent circle transcript vectors. */
export function xwingEncapsulateForTest(pub: Uint8Array, coins64: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array } {
  if (pub.length !== XWING_PUB) throw new Error('X-Wing public key length');
  if (coins64.length !== 64) throw new Error('X-Wing coins length');
  const r = ml_kem768_x25519.encapsulate(pub, coins64);
  if (r.cipherText.length !== XWING_CT || r.sharedSecret.length !== 32) throw new Error('X-Wing output length');
  return r;
}
export function xwingDecapsulate(ct: Uint8Array, secretSeed: Uint8Array): Uint8Array {
  if (ct.length !== XWING_CT) throw new Error('X-Wing ciphertext length');
  return ml_kem768_x25519.decapsulate(ct, secretSeed);
}

// ---------- KDFs ----------
export function hkdfSha384(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, len: number): Uint8Array {
  return hkdf(sha384, ikm, salt, info, len);
}

export const ARGON2 = { m: 65536, t: 3, p: 4, dkLen: 32 } as const;
export async function argon2idDerive(passphrase: Uint8Array, salt: Uint8Array): Promise<Uint8Array> {
  if (salt.length !== 16) throw new Error('salt length');
  return argon2idAsync(passphrase, salt, { ...ARGON2, version: 0x13 });
}

// ---------- AEAD ----------
export function aeadSeal(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
  if (key.length !== 32 || nonce.length !== 24) throw new Error('AEAD key/nonce length');
  return xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
}
/** Throws on authentication failure. */
export function aeadOpen(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
  if (key.length !== 32 || nonce.length !== 24) throw new Error('AEAD key/nonce length');
  return xchacha20poly1305(key, nonce, aad).decrypt(ciphertext);
}
