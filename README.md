<img src="assets/icon.svg" width="64" height="64" alt="">

# Ringtrust (PoC, profile rt-poc-1)

Ringtrust is a signed, append-only record layer plus a viewer-local trust engine. This proof of concept runs in one Docker container: a verifying relay and a browser client.

- Spec: [docs/SPEC.md](docs/SPEC.md)
- Binding crypto/wire decisions (Astra 6.2 council): [docs/council/01-design-decisions.md](docs/council/01-design-decisions.md)
- Every cryptographic function used: [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md)
- Networking options for after the PoC: [docs/networking-proposals.md](docs/networking-proposals.md)

## Run

```sh
docker compose up -d --build      # loopback only (RT_INSECURE_HTTP=1): http://localhost:8080
docker compose logs -f
```

`RT_SEED=1` seeds a simulated town of 47 identities and about 320 records. Every record has real Ed25519 + ML-DSA-65 signatures and is verified by the relay and again by the browser. In the browser: create an identity (save both root vault files), open **Demo**, vouch for the four residents, then advance the viewer clock by 15 days.

For anything other than isolated loopback, enable TLS 1.3. It prefers the hybrid X25519MLKEM768 key exchange:

```yaml
environment:
  RT_ORIGIN: "https://ringtrust.example:8443"
  RT_ALLOWED_HOSTS: "ringtrust.example:8443"
  RT_TLS_CERT: /run/secrets/tls.crt   # ECDSA P-256 certificate
  RT_TLS_KEY: /run/secrets/tls.key
  # and remove RT_INSECURE_HTTP
```

## Develop

```sh
npm ci
npm test            # 44 tests: CBOR, KEL/forks, equivocation, circles, vaults, NIST ACVP / X-Wing / RFC vectors, engine, demo town
npm run typecheck
npm run build && RT_INSECURE_HTTP=1 RT_SEED=1 RT_PUBLIC=dist/public node dist/server.mjs
```

## Layout

| Path | Role |
|---|---|
| `src/core/crypto.ts` | The only module that imports crypto libraries |
| `src/core/cbor.ts`, `ids.ts`, `schema.ts`, `protocol.ts` | Deterministic CBOR, identifiers, record schemas, envelopes and signing |
| `src/core/kel.ts`, `store.ts` | Key event logs (pre-rotation, revocation cutoffs, forks) and the verifying store (chains, equivocation, tombstones) |
| `src/core/circle.ts`, `vault.ts` | X-Wing circle sealing; Argon2id vaults and local sealing |
| `src/core/engine.ts`, `content.ts`, `view.ts` | Rings, T/P, quotas, budgets, lineage, distrust, flags, sanctions, liability, warm-up, witnesses; reviews, feed, claims; succession |
| `src/core/fixtures.ts` | Demo town, including attack scenarios |
| `src/server/main.ts` | Relay: SQLite, admission, security headers, rate limits, TLS |
| `src/client/` | Browser app plus key worker (secrets live only in the worker) |
