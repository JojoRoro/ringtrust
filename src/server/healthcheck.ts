// Container health check: verifies TLS against the system trust store (invoked with
// `node --use-system-ca`) or an independently mounted CA bundle (RT_TLS_CA / NODE_EXTRA_CA_CERTS),
// never RT_TLS_CERT.
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';

const port = Number(process.env.RT_PORT ?? 8080);
const origin = new URL(process.env.RT_ORIGIN ?? `http://localhost:${port}`);
const useTls = Boolean(process.env.RT_TLS_CERT) || origin.protocol === 'https:';
const caPath = process.env.RT_TLS_CA;
const baseOpts = { host: '127.0.0.1', port, path: '/api/health', headers: { host: origin.host }, timeout: 2500 };

const req = useTls
  ? https.get({
      ...baseOpts,
      servername: origin.hostname,
      rejectUnauthorized: true,
      ...(caPath ? { ca: fs.readFileSync(caPath) } : {}),
    })
  : http.get(baseOpts);

req.on('response', (r) => process.exit(r.statusCode === 200 ? 0 : 1));
req.on('error', () => process.exit(1));
req.on('timeout', () => process.exit(1));
