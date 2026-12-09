// `npm run e2e`: build the app, start the stub server (real backend core, seeded data), run the browser tests.
// One-time setup: npm install && npx playwright install chromium
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const port = process.env.E2E_PORT ?? '8765';
const python = process.env.PYTHON ?? (process.platform === 'win32' ? 'python' : 'python3');
const run = (cmd, args, opts = {}) => new Promise((res) => spawn(cmd, args, { stdio: 'inherit', ...opts }).on('exit', (c) => res(c ?? 1)));

if ((await run(process.execPath, [join(here, 'build.mjs')])) !== 0) process.exit(1);
const server = spawn(python, [join(here, 'stub_server.py'), port, 'seed'], { stdio: ['ignore', 'ignore', 'inherit'] });
let up = false;
for (let i = 0; i < 60 && !up; i++) {
  await new Promise((r) => setTimeout(r, 500));
  up = await fetch(`http://127.0.0.1:${port}/api/v1/ready`).then((r) => r.ok, () => false);
}
if (!up) { server.kill(); console.error('The stub server did not start. Is Python on PATH? (set PYTHON=...)'); process.exit(1); }
const code = await run(process.execPath, [join(here, 'e2e.mjs')], { env: { ...process.env, E2E_PORT: port } });
server.kill();
process.exit(code);
