// Ringtrust relay: dumb, verifying record store + static client host (council §9, review 02 & 03).
// Records are self-authenticating; the relay holds no user keys and no accounts.

import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import fs from 'node:fs';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import Database from 'better-sqlite3';
import { Store } from '../core/store.ts';
import { equal, hex } from '../core/bytes.ts';
import { encode, isMap, type CborMap } from '../core/cbor.ts';
import { generateTown } from '../core/fixtures.ts';
import { VerifyCacheMissError, bundleCacheKey, runCacheOnly, setBundleCache } from '../core/crypto.ts';
import {
  PROFILE,
  decodePacket,
  extractEnvelopeBundles,
  parseEnvelope,
  peekPacketType,
  recordId,
  setVerifiedCache,
  signingMessage,
  unsignedBytes,
  verificationKey,
  type Envelope,
  type PublicBundle,
} from '../core/protocol.ts';
import { exactKeys } from '../core/schema.ts';
import { stripPort, validateTlsCredentials, type TlsValidationResult } from './tls.ts';

// ---------------- configuration (fail closed) ----------------
const env = process.env;
const PORT = Number(env.RT_PORT ?? 8080);
const BIND = env.RT_BIND ?? '0.0.0.0';
const ORIGIN = env.RT_ORIGIN ?? `http://localhost:${PORT}`;
let originUrl: URL;
try {
  originUrl = new URL(ORIGIN);
} catch {
  console.error('FATAL: invalid RT_ORIGIN');
  process.exit(1);
}
const ALLOWED_HOSTS = new Set((env.RT_ALLOWED_HOSTS ?? originUrl.host).split(',').map((s) => s.trim()).filter(Boolean));
const ALLOWED_SNI = new Set([...ALLOWED_HOSTS].map((h) => stripPort(h).replace(/^\[|\]$/g, '')));
const DATA = env.RT_DATA ?? './data';
const HERE = path.dirname(new URL(import.meta.url).pathname);
const PUBLIC = env.RT_PUBLIC ?? path.join(HERE, 'public');
const STORAGE_CAP = Number(env.RT_STORAGE_CAP ?? 1024 * 1024 * 1024);
const TLS_CERT = env.RT_TLS_CERT;
const TLS_KEY = env.RT_TLS_KEY;
const TLS_CA = env.RT_TLS_CA;
const INSECURE_HTTP = env.RT_INSECURE_HTTP === '1';
const SEED = env.RT_SEED === '1';
const MAX_BODY = 256 * 1024;
const PAGE = 64;
const PAGE_BYTES = 3 * 1024 * 1024; // whole encoded page, including framing
const VERIFY_WORKERS = 2;
const VERIFY_QUEUE = 16;

function die(m: string): never {
  log('FATAL: ' + m);
  process.exit(1);
}
if (!!TLS_CERT !== !!TLS_KEY) die('RT_TLS_CERT and RT_TLS_KEY must be set together');
const useTls = !!TLS_CERT;
if (useTls && originUrl.protocol !== 'https:') die('TLS enabled but RT_ORIGIN is not https://');
if (!useTls && originUrl.protocol !== 'http:') die('plain HTTP requires http:// RT_ORIGIN (and RT_INSECURE_HTTP=1)');
if (!useTls && !INSECURE_HTTP) die('refusing plain HTTP: configure TLS, or set RT_INSECURE_HTTP=1 for an isolated loopback-only publication');

let tlsCreds: TlsValidationResult | null = null;
if (useTls) {
  try {
    tlsCreds = validateTlsCredentials({
      certBuf: fs.readFileSync(TLS_CERT!),
      keyBuf: fs.readFileSync(TLS_KEY!),
      origin: ORIGIN,
      allowedHosts: [...ALLOWED_HOSTS],
      caBuf: TLS_CA ? fs.readFileSync(TLS_CA) : undefined,
    });
  } catch (e) {
    die(e instanceof Error ? e.message : String(e));
  }
}

// ---------------- persistence ----------------
fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
const db = new Database(path.join(DATA, 'ringtrust.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('synchronous = FULL');
db.exec(`CREATE TABLE IF NOT EXISTS packets (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  packet BLOB NOT NULL,
  first_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS refills (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);`);
const qInsert = db.prepare('INSERT OR IGNORE INTO packets (id, packet, first_seen) VALUES (?, ?, ?)');
const qUpdate = db.prepare('UPDATE packets SET packet = ? WHERE id = ?');
const qRefillInsert = db.prepare('INSERT INTO refills (id) VALUES (?)');
const qAll = db.prepare('SELECT id, packet, first_seen FROM packets ORDER BY seq');
const qPage = db.prepare('SELECT seq, packet FROM packets WHERE seq > ? ORDER BY seq LIMIT ?');
const qRefillPage = db.prepare('SELECT r.seq, p.packet FROM refills r JOIN packets p ON p.id = r.id WHERE r.seq > ? ORDER BY r.seq LIMIT ?');
const qById = db.prepare('SELECT packet FROM packets WHERE id = ?');
const qCount = db.prepare('SELECT COUNT(*) AS n FROM packets');
const qMetaGet = db.prepare('SELECT v FROM meta WHERE k = ?');
const qMetaSet = db.prepare('INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)');
const dbBytes = () => (db.pragma('page_count', { simple: true }) as number) * (db.pragma('page_size', { simple: true }) as number);

const store = new Store();
const persistTx = db.transaction((rows: { op: 'insert' | 'update'; id: string; packet: Uint8Array; firstSeen: number }[], refillIds: string[]) => {
  for (const r of rows) r.op === 'insert' ? qInsert.run(r.id, Buffer.from(r.packet), r.firstSeen) : qUpdate.run(Buffer.from(r.packet), r.id);
  for (const id of refillIds) qRefillInsert.run(id);
});

/** Admit, then persist atomically. On a failed commit the process fails stop (restart replays the DB). */
function admitAndPersist(packet: Uint8Array, firstSeen: number, opts: { skipPointCheck?: boolean } = {}) {
  const r = store.admit(packet, firstSeen, { skipPointCheck: opts.skipPointCheck });
  if (r.status !== 'accepted') return r;
  const rows: { op: 'insert' | 'update'; id: string; packet: Uint8Array; firstSeen: number }[] = [];
  const refillIds: string[] = [];
  if (r.kind === 'refill') {
    for (const u of r.updated ?? [{ id: r.id, packet }]) rows.push({ op: 'update', id: u.id, packet: u.packet, firstSeen });
    refillIds.push(store.resolve(r.id));
  } else if (r.kind === 'alias' && r.updated?.length) {
    let insertedSelf = false;
    for (const u of r.updated) {
      if (u.id === r.id) {
        rows.push({ op: 'insert', id: u.id, packet: u.packet, firstSeen });
        insertedSelf = true;
      } else {
        rows.push({ op: 'update', id: u.id, packet: u.packet, firstSeen });
      }
    }
    if (!insertedSelf) rows.push({ op: 'insert', id: r.id, packet, firstSeen });
    if (r.refilled) refillIds.push(store.resolve(r.id));
  } else {
    rows.push({ op: 'insert', id: r.id, packet, firstSeen });
  }
  for (const pruned of store.recomputePruning()) {
    rows.push({ op: 'update', id: pruned.id, packet: pruned.packet, firstSeen });
  }
  try {
    persistTx(rows, refillIds);
  } catch (e) {
    die('database commit failed after admission; stopping so state can be replayed: ' + (e instanceof Error ? e.message : ''));
  }
  return r;
}

let directory: unknown[] = [];
{
  const t0 = Date.now();
  let n = 0,
    bad = 0;
  const dbRows: { id: string; packet: Uint8Array; firstSeen: number }[] = [];
  for (const row of qAll.iterate() as Iterable<{ id: string; packet: Buffer; first_seen: number }>) {
    const pkt = new Uint8Array(row.packet);
    dbRows.push({ id: row.id, packet: pkt, firstSeen: row.first_seen });
    const r = store.admit(pkt, row.first_seen, { sync: true });
    n++;
    if (r.status !== 'accepted' && r.status !== 'duplicate') bad++;
  }
  // Reconcile all stored packet & alias representations with derived pruning state transactionally before serving (finding 6).
  store.recomputePruning();
  const reconcileRows: { op: 'insert' | 'update'; id: string; packet: Uint8Array; firstSeen: number }[] = [];
  for (const row of dbRows) {
    const authPkt = store.records.get(row.id)?.packet ?? store.aliases.get(row.id)?.packet;
    if (authPkt && !equal(row.packet, authPkt)) {
      reconcileRows.push({ op: 'update', id: row.id, packet: authPkt, firstSeen: row.firstSeen });
    }
  }
  if (reconcileRows.length) {
    try {
      persistTx(reconcileRows, []);
    } catch (e) {
      die('startup pruning reconciliation failed: ' + (e instanceof Error ? e.message : ''));
    }
  }
  log(`re-verified ${n} stored packets in ${Date.now() - t0} ms (${bad} no longer admissible, ${reconcileRows.length} reconciled)`);
  const dir = qMetaGet.get('fixtures') as { v: Buffer } | undefined;
  if (dir) directory = JSON.parse(dir.v.toString('utf8'));
  if (SEED && n === 0) {
    const t1 = Date.now();
    const town = generateTown(Date.now());
    let ok = 0;
    for (const p of town.packets) if (admitAndPersist(p, Date.now()).status === 'accepted') ok++;
    directory = town.directory;
    qMetaSet.run('fixtures', Buffer.from(JSON.stringify(directory)));
    log(`seeded demo town: ${ok}/${town.packets.length} records from ${town.directory.length} simulated identities in ${Date.now() - t1} ms (fixture key references discarded)`);
  }
}

// ---------------- verification worker pool (bounded) ----------------
class LruSet {
  m = new Map<string, true>();
  max: number;
  constructor(max: number) {
    this.max = max;
  }
  has(k: string) {
    if (!this.m.has(k)) return false;
    this.m.delete(k);
    this.m.set(k, true);
    return true;
  }
  add(k: string) {
    this.m.delete(k);
    this.m.set(k, true);
    if (this.m.size > this.max) this.m.delete(this.m.keys().next().value!);
  }
}
const verified = new LruSet(4096);
const verifiedBundles = new LruSet(4096);
setVerifiedCache(verified);
setBundleCache(verifiedBundles);

const workerFile = path.join(HERE, 'verify-worker.mjs');
const pool = Array.from({ length: VERIFY_WORKERS }, () => new Worker(workerFile));
const waiting = new Map<number, (ok: boolean) => void>();
let vid = 0,
  inFlight = 0,
  rr = 0;
for (const w of pool)
  w.on('message', (m: { id: number; ok: boolean }) => {
    inFlight--;
    waiting.get(m.id)?.(m.ok);
    waiting.delete(m.id);
  });

function dispatchWorker(msg: Record<string, unknown>, onOk: () => void): Promise<boolean> | null {
  if (inFlight >= VERIFY_WORKERS + VERIFY_QUEUE) return null; // overload
  inFlight++;
  const id = ++vid;
  return new Promise((resolve) => {
    waiting.set(id, (ok) => {
      if (ok) onOk();
      resolve(ok);
    });
    pool[rr++ % pool.length].postMessage({ id, ...msg });
  });
}

function verifySigOffLoop(ed: Uint8Array, ml: Uint8Array, M: Uint8Array, sig: Uint8Array): Promise<boolean> | null {
  const key = verificationKey(M, sig, { ed, ml });
  if (verified.has(key)) return Promise.resolve(true);
  return dispatchWorker({ op: 'verify', ed, ml, M, sig }, () => {
    verified.add(key);
    verifiedBundles.add(bundleCacheKey(ed, ml));
  });
}

function verifyBundleOffLoop(b: PublicBundle): Promise<boolean> | null {
  const key = bundleCacheKey(b.ed, b.ml);
  if (verifiedBundles.has(key)) return Promise.resolve(true);
  return dispatchWorker({ op: 'checkBundle', ed: b.ed, ml: b.ml }, () => verifiedBundles.add(key));
}

function preverifyEnvOffLoop(env: Envelope): Promise<boolean> | null {
  const bundle = store.signerFor(env);
  if (!bundle || !env.sig) return Promise.resolve(true); // unresolved signer: not cached; commit loop/admit checks it
  const M = signingMessage(env, bundle);
  return verifySigOffLoop(bundle.ed, bundle.ml, M, env.sig);
}

// ---------------- rate limiting ----------------
class Buckets {
  m = new Map<string, { tokens: number; at: number }>();
  perMin: number;
  burst: number;
  constructor(perMin: number, burst: number) {
    this.perMin = perMin;
    this.burst = burst;
  }
  take(key: string): boolean {
    const now = Date.now();
    if (!this.m.has(key) && this.m.size >= 4096) key = '__overflow__'; // bounded cardinality
    const b = this.m.get(key) ?? { tokens: this.burst, at: now };
    b.tokens = Math.min(this.burst, b.tokens + ((now - b.at) / 60000) * this.perMin);
    b.at = now;
    if (b.tokens < 1) {
      this.m.set(key, b);
      return false;
    }
    b.tokens -= 1;
    this.m.set(key, b);
    return true;
  }
}
const writes = new Buckets(30, 10);
const reads = new Buckets(240, 40);
const inceptions = new Buckets(3, 2);
const globalWrites = new Buckets(120, 16);
setInterval(() => {
  const cutoff = Date.now() - 10 * 60000;
  for (const b of [writes, reads, inceptions, globalWrites]) for (const [k, v] of b.m) if (v.at < cutoff) b.m.delete(k);
}, 60000).unref();

// ---------------- static assets (fixed manifest) ----------------
const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };
const assets = new Map<string, { body: Buffer; type: string; immutable: boolean }>();
for (const f of fs.existsSync(PUBLIC) ? fs.readdirSync(PUBLIC) : []) {
  const ext = path.extname(f);
  if (!TYPES[ext] || f.endsWith('.map')) continue;
  assets.set('/' + f, { body: fs.readFileSync(path.join(PUBLIC, f)), type: TYPES[ext], immutable: /\.[0-9a-f]{8,}\./.test(f) });
}
if (assets.has('/index.html')) assets.set('/', assets.get('/index.html')!);

// ---------------- HTTP ----------------
const CSP =
  "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' blob:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'";

function secHeaders(res: http.ServerResponse) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  if (useTls) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
}
function send(res: http.ServerResponse, code: number, body: unknown, type = 'application/json') {
  secHeaders(res);
  res.statusCode = code;
  res.setHeader('Content-Type', type);
  res.setHeader('Cache-Control', 'no-store');
  res.end(type === 'application/json' ? JSON.stringify(body) : (body as Uint8Array));
}

function readBody(req: http.IncomingMessage): Promise<Uint8Array | null> {
  return new Promise((resolve) => {
    const declared = Number(req.headers['content-length'] ?? '-1');
    if (declared > MAX_BODY) return resolve(null);
    const chunks: Buffer[] = [];
    let n = 0;
    req.on('data', (c: Buffer) => {
      n += c.length;
      if (n > MAX_BODY) {
        req.destroy();
        resolve(null);
      } else chunks.push(c);
    });
    req.on('end', () => resolve(new Uint8Array(Buffer.concat(chunks))));
    req.on('error', () => resolve(null));
  });
}

function servePagedCbor(res: http.ServerResponse, afterParam: string | null, stmt: { iterate(after: number, limit: number): IterableIterator<unknown> }) {
  const after = Number(afterParam ?? '0');
  if (!Number.isSafeInteger(after) || after < 0) return send(res, 400, { error: 'bad cursor' });
  const items: [number, Uint8Array][] = [];
  let bytes = 64; // outer map framing
  let more = false;
  for (const row of stmt.iterate(after, PAGE + 1) as Iterable<{ seq: number; packet: Buffer }>) {
    const cost = row.packet.length + 16;
    if (items.length === PAGE || (items.length && bytes + cost > PAGE_BYTES)) {
      more = true;
      break;
    }
    items.push([row.seq, new Uint8Array(row.packet)]);
    bytes += cost;
  }
  const next = items.length ? items[items.length - 1][0] : after;
  return send(res, 200, encode({ next, more, items }), 'application/cbor');
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse) {
  const ip = req.socket.remoteAddress ?? 'unknown'; // never trust forwarding headers
  const host = req.headers.host ?? '';
  if (!ALLOWED_HOSTS.has(host)) return send(res, 421, { error: 'unexpected Host' });
  const sock = req.socket as tls.TLSSocket;
  if (sock.encrypted && sock.servername && !ALLOWED_SNI.has(sock.servername)) return send(res, 421, { error: 'unexpected SNI' });
  const url = new URL(req.url ?? '/', ORIGIN);
  const method = req.method ?? 'GET';

  if (method === 'POST' && url.pathname === '/api/records') {
    const origin = req.headers.origin;
    if (origin !== undefined && origin !== ORIGIN) return send(res, 403, { error: 'cross-origin write refused' });
    const site = req.headers['sec-fetch-site'];
    if (site !== undefined && site !== 'same-origin' && site !== 'none') return send(res, 403, { error: 'cross-site write refused' });
    if (req.headers.cookie) return send(res, 400, { error: 'cookies not accepted' });
    if ((req.headers['content-type'] ?? '') !== 'application/cbor') return send(res, 415, { error: 'application/cbor required' });
    const ce = req.headers['content-encoding'];
    if (ce && ce !== 'identity') return send(res, 415, { error: 'compressed bodies refused' });
    if (!writes.take(ip) || !globalWrites.take('*')) {
      res.setHeader('Retry-After', '5');
      return send(res, 429, { error: 'write rate limit' });
    }
    if (dbBytes() > STORAGE_CAP) return send(res, 507, { error: 'storage capacity reached; reads remain available' });
    const body = await readBody(req);
    if (!body) return send(res, 413, { error: 'body too large (max 256 KiB)' });

    // Bounded structural read of the outer envelope type BEFORE any Ed25519 point checks or inception charge (ruling d).
    let outerType: string;
    try {
      outerType = peekPacketType(body);
    } catch (e) {
      return send(res, 400, { status: 'rejected', reason: (e instanceof Error ? e.message : 'malformed').slice(0, 200) });
    }
    if (outerType === 'kel.inception' && !inceptions.take(ip)) {
      res.setHeader('Retry-After', '20');
      return send(res, 429, { error: 'inception rate limit' });
    }

    let envs: Envelope[];
    let bundles: PublicBundle[];
    try {
      const p = decodePacket(body, { skipPointCheck: true });
      envs = [p.envelope];
      bundles = extractEnvelopeBundles(p.envelope);
      if (p.envelope.type === 'trust.equivocation' && p.payload) {
        if (!isMap(p.payload)) throw new Error('equivocation payload must be a map');
        const m = p.payload as CborMap;
        exactKeys(m, ['left', 'right']);
        const L = parseEnvelope(m.left, { skipPointCheck: true });
        const R = parseEnvelope(m.right, { skipPointCheck: true });
        if (L.stream !== 'relay' || R.stream !== 'relay') throw new Error('proof requires relay envelopes');
        if (!equal(L.author!, R.author!) || !equal(L.device!, R.device!) || L.seq !== R.seq) {
          throw new Error('proof must share author, device, stream, seq');
        }
        if (hex(recordId(L)) >= hex(recordId(R))) throw new Error('proof must be ordered by record id');
        if (hex(unsignedBytes(L)) === hex(unsignedBytes(R))) throw new Error('identical statements are aliases, not equivocation');
        envs.push(L, R);
      }
    } catch (e) {
      return send(res, 400, { status: 'rejected', reason: (e instanceof Error ? e.message : 'malformed').slice(0, 200) });
    }

    for (const b of bundles) {
      const vb = verifyBundleOffLoop(b);
      if (!vb) {
        res.setHeader('Retry-After', '2');
        return send(res, 503, { error: 'verification queue full' });
      }
      if (!(await vb)) return send(res, 400, { status: 'rejected', reason: 'invalid public key in KEL event' });
    }
    for (const e of envs) {
      const v = preverifyEnvOffLoop(e);
      if (!v) {
        res.setHeader('Retry-After', '2');
        return send(res, 503, { error: 'verification queue full' });
      }
      if (!(await v)) return send(res, 400, { status: 'rejected', reason: 'signature invalid (Ed25519 AND ML-DSA-65 required)' });
    }

    // Authoritative admission: dispatch any remaining/concurrent cache misses to the worker pool before commit.
    let r: ReturnType<typeof admitAndPersist>;
    for (let attempt = 0; ; attempt++) {
      try {
        r = runCacheOnly(() => admitAndPersist(body, Date.now(), { skipPointCheck: true }));
        break;
      } catch (e) {
        if (!(e instanceof VerifyCacheMissError) || attempt >= 24) throw e;
        const job =
          e.missing.kind === 'bundle'
            ? verifyBundleOffLoop({ ed: e.missing.ed, ml: e.missing.ml })
            : verifySigOffLoop(e.missing.ed, e.missing.ml, e.missing.M, e.missing.sig);
        if (!job) {
          res.setHeader('Retry-After', '2');
          return send(res, 503, { error: 'verification queue full' });
        }
        if (!(await job)) {
          return send(res, 400, {
            status: 'rejected',
            reason: e.missing.kind === 'bundle' ? 'invalid public key' : 'signature invalid (Ed25519 AND ML-DSA-65 required)',
          });
        }
      }
    }

    const code = r.status === 'accepted' || r.status === 'duplicate' ? 200 : r.status === 'pending' ? 409 : 400;
    const out: Record<string, unknown> = { status: r.status };
    if ('id' in r) out.id = r.id;
    if (r.status === 'pending') out.missing = { records: r.missing.records.slice(0, 16), identities: r.missing.identities.slice(0, 16) };
    if (r.status === 'rejected') out.reason = String(r.reason).slice(0, 200);
    if ('note' in r && r.note) out.note = String(r.note).slice(0, 200);
    return send(res, code, out);
  }

  if (method !== 'GET' && method !== 'HEAD') return send(res, 405, { error: 'method not allowed' });
  if (!reads.take(ip)) {
    res.setHeader('Retry-After', '2');
    return send(res, 429, { error: 'read rate limit' });
  }

  if (url.pathname === '/api/sync') return servePagedCbor(res, url.searchParams.get('after'), qPage);
  if (url.pathname === '/api/refills') return servePagedCbor(res, url.searchParams.get('after'), qRefillPage);
  if (url.pathname === '/api/record') {
    const id = url.searchParams.get('id') ?? '';
    if (!/^[0-9a-f]{64}$/.test(id)) return send(res, 400, { error: 'bad record id' });
    const row = qById.get(id) as { packet: Buffer } | undefined;
    if (!row) return send(res, 404, { error: 'not found' });
    return send(res, 200, method === 'HEAD' ? new Uint8Array(0) : new Uint8Array(row.packet), 'application/cbor');
  }
  if (url.pathname === '/api/fixtures') return send(res, 200, { simulated: true, note: 'relay-generated demo identities (ids are authoritative; names are self-asserted)', directory });
  if (url.pathname === '/api/status') {
    return send(res, 200, {
      profile: PROFILE,
      records: (qCount.get() as { n: number }).n,
      identities: store.kels.size,
      equivocations: store.incidents.size,
      transport: sock.encrypted
        ? { tls: true, protocol: sock.getProtocol?.(), cipher: sock.getCipher?.()?.name, configuredGroups: ['X25519MLKEM768', 'X25519'], negotiatedGroup: 'unknown (not exposed on the server socket)', certificate: tlsCreds?.info }
        : { tls: false, note: 'plain HTTP: isolated loopback development only (RT_INSECURE_HTTP=1)' },
    });
  }
  if (url.pathname === '/api/health') return send(res, 200, { ok: true });
  if (url.pathname === '/favicon.ico') {
    secHeaders(res);
    res.statusCode = 204;
    return res.end();
  }

  const a = assets.get(url.pathname);
  if (!a) return send(res, 404, { error: 'not found' });
  secHeaders(res);
  res.statusCode = 200;
  res.setHeader('Content-Type', a.type);
  res.setHeader('Cache-Control', a.immutable ? 'public, max-age=31536000, immutable' : 'no-cache');
  res.end(method === 'HEAD' ? undefined : a.body);
}

const handler = (req: http.IncomingMessage, res: http.ServerResponse) => {
  handle(req, res).catch((e) => {
    log('internal error: ' + (e instanceof Error ? e.message : 'unknown'));
    if (!res.headersSent) send(res, 500, { error: 'internal error' });
  });
};

const serverOpts = { maxHeaderSize: 16384, requestTimeout: 15000, headersTimeout: 5000, keepAliveTimeout: 5000 };
let server: http.Server;
if (tlsCreds) {
  server = https.createServer(
    { ...serverOpts, cert: tlsCreds.cert, key: tlsCreds.key, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ciphers: 'TLS_AES_256_GCM_SHA384', ecdhCurve: 'X25519MLKEM768:X25519', sigalgs: 'ecdsa_secp256r1_sha256' },
    handler,
  );
  log(`TLS 1.3 enabled; groups X25519MLKEM768 (preferred), X25519; OpenSSL ${process.versions.openssl}; cert ${JSON.stringify(tlsCreds.info)}`);
} else {
  server = http.createServer(serverOpts, handler);
  log('WARNING: plain HTTP (RT_INSECURE_HTTP=1). Publish only on isolated loopback (127.0.0.1).');
}
server.listen(PORT, BIND, () => log(`Ringtrust relay (${PROFILE}) on ${BIND}:${PORT}, origin ${ORIGIN}`));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => server.close(() => (db.close(), process.exit(0))));

function log(m: string) {
  process.stdout.write(`[${new Date().toISOString()}] ${m}\n`);
}
