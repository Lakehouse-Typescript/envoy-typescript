import { existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const candidates = [];
if (process.env.npm_execpath !== undefined) {
  candidates.push(resolve(dirname(process.env.npm_execpath), '..', 'node_modules', 'node-gyp', 'bin', 'node-gyp.js'));
}
const nodePrefix = dirname(dirname(process.execPath));
candidates.push(
  resolve(nodePrefix, 'lib', 'node_modules', 'npm', 'node_modules', 'node-gyp', 'bin', 'node-gyp.js'),
  resolve(nodePrefix, 'node_modules', 'npm', 'node_modules', 'node-gyp', 'bin', 'node-gyp.js'),
);
try {
  candidates.push(createRequire(import.meta.url).resolve('node-gyp/bin/node-gyp.js'));
} catch {
}

const availableCandidates = [...new Set(candidates)].filter((candidate) => existsSync(candidate));
if (availableCandidates.length === 0) {
  throw new Error('a Node.js installation with npm and node-gyp is required to build the native TLS support');
}

let lastResult;
for (const candidate of availableCandidates) {
  lastResult = spawnSync(process.execPath, [candidate, 'rebuild'], { cwd: root, stdio: 'inherit' });
  if (lastResult.status === 0) process.exit(0);
}

if (lastResult.error !== undefined) throw lastResult.error;
process.exit(lastResult.status ?? 1);
