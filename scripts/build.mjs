// Build: bundle client (app + key worker) with content-hashed names, bundle server.
// Pass --static (or RT_STATIC=1) to build a standalone static site (e.g. GitHub Pages)
// with an in-browser verifying relay and relative asset paths.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const staticMode = process.env.RT_STATIC === '1' || process.argv.includes('--static');
const out = 'dist';
const pub = path.join(out, 'public');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(pub, { recursive: true });
const h8 = (b) => createHash('sha256').update(b).digest('hex').slice(0, 16); // asset fingerprint only (not a security function)

const common = { bundle: true, format: 'esm', target: 'es2022', minify: true, sourcemap: false, legalComments: 'none', write: false };
const w = await build({ ...common, entryPoints: ['src/client/worker.ts'], platform: 'browser' });
const workerJs = w.outputFiles[0].contents;
const workerName = `worker.${h8(workerJs)}.js`;
fs.writeFileSync(path.join(pub, workerName), workerJs);

const a = await build({
  ...common,
  entryPoints: ['src/client/app.ts'],
  platform: 'browser',
  define: {
    __WORKER_URL__: JSON.stringify('./' + workerName),
    __STATIC_RELAY__: JSON.stringify(staticMode),
  },
});
const appJs = a.outputFiles[0].contents;
const appName = `app.${h8(appJs)}.js`;
fs.writeFileSync(path.join(pub, appName), appJs);

const css = fs.readFileSync('src/client/static/style.css');
const cssName = `style.${h8(css)}.css`;
fs.writeFileSync(path.join(pub, cssName), css);

let html = fs
  .readFileSync('src/client/static/index.html', 'utf8')
  .replace('__APP__', './' + appName)
  .replace('__STYLE__', './' + cssName);
if (staticMode) {
  const metaCsp =
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' blob:; font-src 'self'; base-uri 'none'; object-src 'none'; form-action 'none'">\n` +
    `<meta name="referrer" content="no-referrer">\n`;
  html = html.replace('<title>', metaCsp + '<title>');
  fs.writeFileSync(path.join(pub, '.nojekyll'), '');
}
fs.writeFileSync(path.join(pub, 'index.html'), html);

if (!staticMode) {
  const nodeCommon = {
    ...common,
    write: true,
    platform: 'node',
    target: 'node22',
    external: ['better-sqlite3'],
    minify: false,
    banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
  };
  await build({ ...nodeCommon, entryPoints: ['src/server/main.ts'], outfile: path.join(out, 'server.mjs') });
  await build({ ...nodeCommon, entryPoints: ['src/server/verify-worker.ts'], outfile: path.join(out, 'verify-worker.mjs') });
  await build({ ...nodeCommon, entryPoints: ['src/server/healthcheck.ts'], outfile: path.join(out, 'healthcheck.mjs') });
  console.log('built', appName, workerName, cssName, 'server.mjs');
} else {
  console.log('built static pages', appName, workerName, cssName);
}
