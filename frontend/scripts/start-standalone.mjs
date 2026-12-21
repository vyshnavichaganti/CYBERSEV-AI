import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const frontendDir = path.resolve(__dirname, '..');
const nextDir = path.join(frontendDir, '.next');
const standaloneDir = path.join(nextDir, 'standalone');
const serverJs = path.join(standaloneDir, 'server.js');

if (!fs.existsSync(serverJs)) {
  console.error(
    '[cybersev-frontend] Missing standalone build at .next/standalone/server.js. Run `npm run build` first.'
  );
  process.exit(1);
}

// Per Next.js output: "standalone" contract, static assets and public/ must be present inside .next/standalone
const staticSrc = path.join(nextDir, 'static');
const staticDst = path.join(standaloneDir, '.next', 'static');
if (fs.existsSync(staticSrc)) {
  fs.mkdirSync(path.dirname(staticDst), { recursive: true });
  fs.cpSync(staticSrc, staticDst, { recursive: true, force: true });
}

const publicSrc = path.join(frontendDir, 'public');
const publicDst = path.join(standaloneDir, 'public');
if (fs.existsSync(publicSrc)) {
  fs.cpSync(publicSrc, publicDst, { recursive: true, force: true });
}

const env = {
  ...process.env,
  NODE_ENV: process.env.NODE_ENV || 'production',
  PORT: process.env.PORT || '3000',
  HOSTNAME: process.env.HOSTNAME || '0.0.0.0',
  BACKEND_INTERNAL_URL: process.env.BACKEND_INTERNAL_URL || 'http://127.0.0.1:8000',
};

const child = spawn(process.execPath, [serverJs], {
  cwd: standaloneDir,
  env,
  stdio: 'inherit',
});

const shutdown = (signal) => {
  if (!child.killed) {
    child.kill(signal);
  }
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 0);
});
