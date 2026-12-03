// Encrypted key vaults and local-store sealing (council §5).
// Argon2id(m=65536 KiB, t=3, p=4) -> XChaCha20-Poly1305, AAD = D("vault") || C(header).

import { concat, equal, wipe } from './bytes.ts';
import { type CborMap, decode, encode, isMap, wipeCborBytes } from './cbor.ts';
import { ARGON2, D, aeadOpen, aeadSeal, argon2idDerive, randomBytes, signingKeysFromSeeds, xwingKeygen } from './crypto.ts';
import { deviceKeyId, nextRootCommitment } from './protocol.ts';
import { bstr, exactKeys, oneOf } from './schema.ts';

export type VaultRole = 'device' | 'root' | 'next-root';
export interface DeviceSecrets {
  ed: Uint8Array;
  ml: Uint8Array;
  enc: Uint8Array;
  storeKey: Uint8Array;
}
export interface RootSecrets {
  ed: Uint8Array;
  ml: Uint8Array;
}

export const MAX_VAULT_BYTES = 4096;

function passBytes(passphrase: string): Uint8Array {
  if (!(passphrase as string & { isWellFormed(): boolean }).isWellFormed()) throw new Error('passphrase contains ill-formed Unicode');
  return new TextEncoder().encode(passphrase); // exact scalar values, no trimming/normalization
}

/** The public key id a vault must match: device key id, or next-root commitment for root roles. */
export function expectedKeyId(role: VaultRole, s: DeviceSecrets | RootSecrets): Uint8Array {
  const k = signingKeysFromSeeds(s.ed, s.ml);
  try {
    const bundle = { ed: k.edPublic, ml: k.mlPublic };
    return role === 'device' ? deviceKeyId(bundle) : nextRootCommitment(bundle);
  } finally {
    wipe(k.mlSecret);
  }
}

async function sealVaultImpl(
  role: VaultRole,
  owner: Uint8Array,
  secrets: DeviceSecrets | RootSecrets,
  passphrase: string,
  coins?: { salt: Uint8Array; nonce: Uint8Array },
): Promise<Uint8Array> {
  if (coins && (coins.salt.length !== 16 || coins.nonce.length !== 24)) throw new Error('invalid vault test coins');
  let pass: Uint8Array | undefined, key: Uint8Array | undefined, pt: Uint8Array | undefined;
  try {
    const header: CborMap = {
      v: 1,
      role,
      owner,
      key: expectedKeyId(role, secrets),
      salt: coins ? new Uint8Array(coins.salt) : randomBytes(16),
      nonce: coins ? new Uint8Array(coins.nonce) : randomBytes(24),
      m: ARGON2.m,
      t: ARGON2.t,
      p: ARGON2.p,
    };
    pass = passBytes(passphrase);
    key = await argon2idDerive(pass, header.salt as Uint8Array);
    pt =
      role === 'device'
        ? encode({ ed: secrets.ed, ml: secrets.ml, enc: (secrets as DeviceSecrets).enc, storeKey: (secrets as DeviceSecrets).storeKey })
        : encode({ ed: secrets.ed, ml: secrets.ml });
    const ct = aeadSeal(key, header.nonce as Uint8Array, pt, concat(D('vault'), encode(header)));
    return encode({ header, ciphertext: ct });
  } finally {
    wipe(key, pt, pass);
  }
}

export async function sealVault(role: VaultRole, owner: Uint8Array, secrets: DeviceSecrets | RootSecrets, passphrase: string): Promise<Uint8Array> {
  return sealVaultImpl(role, owner, secrets, passphrase);
}

/** Test-only deterministic vault seal for fixed-salt/nonce vector verification. */
export async function sealVaultForTest(
  role: VaultRole,
  owner: Uint8Array,
  secrets: DeviceSecrets | RootSecrets,
  passphrase: string,
  coins: { salt: Uint8Array; nonce: Uint8Array },
): Promise<Uint8Array> {
  return sealVaultImpl(role, owner, secrets, passphrase, coins);
}

export class VaultError extends Error {}

export async function openVault(bytes: Uint8Array, passphrase: string, expect: { role: VaultRole; owner?: Uint8Array }): Promise<{ header: CborMap; secrets: DeviceSecrets | RootSecrets }> {
  if (bytes.length > MAX_VAULT_BYTES) throw new VaultError('vault too large');
  const v = decode(bytes);
  if (!isMap(v)) throw new VaultError('vault format');
  exactKeys(v, ['header', 'ciphertext']);
  const h = v.header as CborMap;
  if (!isMap(h)) throw new VaultError('vault header');
  exactKeys(h, ['v', 'role', 'owner', 'key', 'salt', 'nonce', 'm', 't', 'p']);
  // Reject unexpected parameters BEFORE running the KDF.
  if (h.v !== 1 || h.m !== ARGON2.m || h.t !== ARGON2.t || h.p !== ARGON2.p) throw new VaultError('unexpected vault parameters');
  const role = oneOf(h.role, 'role', ['device', 'root', 'next-root']) as VaultRole;
  if (role !== expect.role) throw new VaultError(`expected a ${expect.role} vault, got ${role}`);
  const owner = bstr(h.owner, 'owner', 32);
  if (expect.owner && !equal(owner, expect.owner)) throw new VaultError('vault belongs to a different identity');
  bstr(h.key, 'key', 48);
  bstr(h.salt, 'salt', 16);
  bstr(h.nonce, 'nonce', 24);
  const ctBytes = bstr(v.ciphertext, 'ciphertext');
  if (ctBytes.length !== (role === 'device' ? 172 : 91)) throw new VaultError('unexpected vault ciphertext size'); // C(plaintext map) + 16-byte tag
  let pass: Uint8Array | undefined, key: Uint8Array | undefined, pt: Uint8Array | undefined;
  try {
    pass = passBytes(passphrase);
    key = await argon2idDerive(pass, h.salt as Uint8Array);
    try {
      pt = aeadOpen(key, h.nonce as Uint8Array, ctBytes, concat(D('vault'), encode(h)));
    } catch {
      throw new VaultError('wrong passphrase or corrupted vault');
    }
  } finally {
    wipe(key, pass);
  }
  let s;
  try {
    s = decode(pt!);
  } finally {
    wipe(pt);
  }
  let secrets: DeviceSecrets | RootSecrets | undefined;
  let ed: Uint8Array | undefined;
  let ml: Uint8Array | undefined;
  let enc: Uint8Array | undefined;
  let storeKey: Uint8Array | undefined;
  try {
    if (!isMap(s)) throw new VaultError('vault plaintext');
    if (role === 'device') {
      exactKeys(s, ['ed', 'ml', 'enc', 'storeKey']);
      ed = bstr(s.ed, 'ed', 32);
      ml = bstr(s.ml, 'ml', 32);
      enc = bstr(s.enc, 'enc', 32);
      storeKey = bstr(s.storeKey, 'storeKey', 32);
      secrets = { ed, ml, enc, storeKey };
      const xk = xwingKeygen(enc); // must expand
      wipe(xk.secretKey);
    } else {
      exactKeys(s, ['ed', 'ml']);
      ed = bstr(s.ed, 'ed', 32);
      ml = bstr(s.ml, 'ml', 32);
      secrets = { ed, ml };
    }
    // Derived public keys must match the authenticated header key id.
    if (!equal(expectedKeyId(role, secrets), h.key as Uint8Array)) throw new VaultError('vault keys do not match header key id');
    return { header: h, secrets };
  } catch (e) {
    wipe(ed, ml, enc, storeKey);
    wipeCborBytes(s);
    throw e;
  }
}

// ---------- local store sealing (private records, decrypted circle cache, observations) ----------
export function localAad(owner: Uint8Array, deviceId: Uint8Array, table: string, pk: string): Uint8Array {
  return encode(['ringtrust/v1/local-store', owner, deviceId, table, pk]);
}
export function localSeal(storeKey: Uint8Array, aad: Uint8Array, value: Uint8Array): Uint8Array {
  const n = randomBytes(24);
  return concat(n, aeadSeal(storeKey, n, value, aad));
}
export function localOpen(storeKey: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Uint8Array {
  return aeadOpen(storeKey, sealed.subarray(0, 24), sealed.subarray(24), aad);
}
