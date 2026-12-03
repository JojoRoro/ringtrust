import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sealVault, openVault } from '../src/core/vault.ts';
import { decode, encode } from '../src/core/cbor.ts';
import { hex } from '../src/core/bytes.ts';

test('vault: Argon2id + XChaCha20-Poly1305 round trip, wrong passphrase, tampered header, param downgrade', async () => {
  const owner = new Uint8Array(32).fill(1);
  const secrets = { ed: new Uint8Array(32).fill(2), ml: new Uint8Array(32).fill(3), enc: new Uint8Array(32).fill(4), storeKey: new Uint8Array(32).fill(5) };
  const v = await sealVault('device', owner, secrets, 'correct horse battery');
  const o = await openVault(v, 'correct horse battery', { role: 'device', owner });
  assert.equal(hex((o.secrets as any).storeKey), hex(secrets.storeKey));
  await assert.rejects(openVault(v, 'wrong passphrase!!', { role: 'device' }), /wrong passphrase/);
  await assert.rejects(openVault(v, 'correct horse battery', { role: 'root' }), /expected a root vault/);
  const m = decode(v) as any;
  m.header.label = 'x';
  await assert.rejects(openVault(encode(m), 'correct horse battery', { role: 'device' }));
  const d = decode(v) as any;
  d.header.m = 8; // KDF downgrade attempt rejected before running the KDF
  await assert.rejects(openVault(encode(d), 'correct horse battery', { role: 'device' }), /unexpected vault parameters/);
  const r = decode(v) as any;
  r.header.owner = new Uint8Array(32).fill(9); // header is AAD-bound
  await assert.rejects(openVault(encode(r), 'correct horse battery', { role: 'device' }), /wrong passphrase or corrupted/);
});
