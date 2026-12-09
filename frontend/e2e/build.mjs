// Bundles the app (same entry as Vite) for the browser tests. Used only by `npm run e2e`.
import { build } from 'esbuild';
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const fe = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(fe, 'e2e', '.dist');
rmSync(dist, { recursive: true, force: true });
mkdirSync(join(dist, 'assets'), { recursive: true });
await build({
  entryPoints: [join(fe, 'src', 'main.tsx')], bundle: true, format: 'esm', target: 'es2022', minify: true, jsx: 'automatic',
  outdir: join(dist, 'assets'), entryNames: 'app', logLevel: 'error', external: ['/fonts/*'],
  define: { 'process.env.NODE_ENV': '"production"' },
});
cpSync(join(fe, 'public'), dist, { recursive: true });
const html = readFileSync(join(fe, 'index.html'), 'utf8').replace(
  '<script type="module" src="/src/main.tsx"></script>',
  '<link rel="stylesheet" href="/assets/app.css" />\n    <script type="module" src="/assets/app.js"></script>',
);
writeFileSync(join(dist, 'index.html'), html);
