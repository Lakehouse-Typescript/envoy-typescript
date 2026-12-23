import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer, request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { httpBootstrap } from './fixtures.mjs';

function sendHealthCheck(port) {
  return new Promise((resolve, reject) => {
    const pending = httpRequest({ hostname: '127.0.0.1', port, path: '/health', headers: { host: 'api.example.test' } }, (response) => {
      response.resume();
      response.once('end', () => resolve(response.statusCode));
    });
    pending.once('error', reject);
    pending.end();
  });
}

function sendAdminReady(port) {
  return new Promise((resolve, reject) => {
    const pending = httpRequest({ hostname: '127.0.0.1', port, path: '/ready' }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.once('end', () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    pending.once('error', reject);
    pending.end();
  });
}

function waitForOutput(child, marker) {
  return new Promise((resolve, reject) => {
    let output = '';
    const onData = (chunk) => {
      output += chunk.toString('utf8');
      if (output.includes(marker)) {
        child.stdout.off('data', onData);
        child.off('exit', onExit);
        resolve(output);
      }
    };
    const onExit = (code, signal) => {
      child.stdout.off('data', onData);
      reject(new Error(`proxy exited before startup with ${code ?? signal}`));
    };
    child.stdout.on('data', onData);
    child.once('exit', onExit);
  });
}

function sendBackendRequest(port) {
  return new Promise((resolve, reject) => {
    const pending = httpRequest({
      hostname: '127.0.0.1',
      port,
      method: 'POST',
      path: '/api/items?limit=2',
      headers: { host: 'api.example.test' },
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.once('end', () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    pending.once('error', reject);
    pending.end();
  });
}

async function listen(server) {
  await new Promise((resolve, reject) => server.listen(0, '127.0.0.1', resolve).once('error', reject));
  return server.address().port;
}

async function close(server) {
  if (server.listening) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

test('prints help when the npm executable is invoked through a symlink', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'envoy-typescript-bin-'));
  const executable = join(directory, 'envoy-typescript');
  try {
    await symlink(join(process.cwd(), 'dist/bin.js'), executable);
    const result = spawnSync(process.execPath, [executable, '--help'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Usage: envoy-typescript/u);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('starts from a bootstrap file and stops on SIGTERM', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'envoy-typescript-'));
  const configPath = join(directory, 'bootstrap.json');
  let child;
  let exited = false;
  try {
    await writeFile(configPath, JSON.stringify(httpBootstrap(8080)), 'utf8');
    child = spawn(process.execPath, ['dist/bin.js', '--config-path', configPath], {
      cwd: process.cwd(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const startup = Promise.race([
      once(child.stdout, 'data'),
      once(child, 'exit').then(([code, signal]) => { throw new Error(`proxy exited before startup with ${code ?? signal}`); }),
    ]);
    const [line] = await startup;
    const match = /http_listener listening on .*:(\d+)/.exec(line.toString('utf8'));
    assert.ok(match, line.toString('utf8'));
    assert.equal(await sendHealthCheck(Number(match[1])), 204);
    child.kill('SIGTERM');
    const [code, signal] = await once(child, 'exit');
    exited = true;
    assert.equal(signal, null);
    assert.equal(code, 0);
  } finally {
    if (child && !exited) {
      child.kill('SIGKILL');
      await once(child, 'exit');
    }
    await rm(directory, { recursive: true, force: true });
  }
});

test('prints the bound admin address and serves readiness from the CLI', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'envoy-typescript-admin-'));
  const configPath = join(directory, 'bootstrap.json');
  let child;
  let exited = false;
  try {
    const bootstrap = httpBootstrap(8080);
    bootstrap.admin = {
      address: { socket_address: { address: '127.0.0.1', port_value: 0 } },
      allow_paths: [{ exact: '/ready' }],
    };
    await writeFile(configPath, JSON.stringify(bootstrap), 'utf8');
    child = spawn(process.execPath, ['dist/bin.js', '--config-path', configPath], {
      cwd: process.cwd(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const output = await Promise.race([
      waitForOutput(child, 'admin listening on '),
      once(child, 'exit').then(([code, signal]) => { throw new Error(`proxy exited before startup with ${code ?? signal}`); }),
    ]);
    const match = /admin listening on .*:(\d+)/.exec(output);
    assert.ok(match, output);
    assert.deepEqual(await sendAdminReady(Number(match[1])), { status: 200, body: 'LIVE' });
    child.kill('SIGTERM');
    const [code, signal] = await once(child, 'exit');
    exited = true;
    assert.equal(signal, null);
    assert.equal(code, 0);
  } finally {
    if (child && !exited) {
      child.kill('SIGKILL');
      await once(child, 'exit');
    }
    await rm(directory, { recursive: true, force: true });
  }
});

test('uses the service zone CLI option for zone-aware upstream routing', async () => {
  const upstreamA = createServer((_request, response) => response.end('zone-a'));
  const upstreamB = createServer((_request, response) => response.end('zone-b'));
  const portA = await listen(upstreamA);
  const portB = await listen(upstreamB);
  const directory = await mkdtemp(join(tmpdir(), 'envoy-typescript-zone-'));
  const configPath = join(directory, 'bootstrap.json');
  let child;
  let exited = false;
  try {
    const bootstrap = httpBootstrap(portA);
    bootstrap.cluster_manager = { local_cluster_name: 'source-service' };
    bootstrap.static_resources.clusters[0].common_lb_config = {
      zone_aware_lb_config: { min_cluster_size: { value: 2 } },
    };
    bootstrap.static_resources.clusters[0].load_assignment.endpoints = [
      { locality: { zone: 'zone-a' }, lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: portA } } } }] },
      { locality: { zone: 'zone-b' }, lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: portB } } } }] },
    ];
    bootstrap.static_resources.clusters.push({
      name: 'source-service',
      type: 'STATIC',
      connect_timeout: '5s',
      load_assignment: {
        cluster_name: 'source-service',
        endpoints: [
          { locality: { zone: 'zone-a' }, lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: portA } } } }] },
          { locality: { zone: 'zone-b' }, lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: portB } } } }] },
        ],
      },
    });
    await writeFile(configPath, JSON.stringify(bootstrap), 'utf8');
    child = spawn(process.execPath, ['dist/bin.js', '--config-path', configPath, '--service-zone', 'zone-b'], {
      cwd: process.cwd(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const startup = Promise.race([
      once(child.stdout, 'data'),
      once(child, 'exit').then(([code, signal]) => { throw new Error(`proxy exited before startup with ${code ?? signal}`); }),
    ]);
    const [line] = await startup;
    const match = /http_listener listening on .*:(\d+)/.exec(line.toString('utf8'));
    assert.ok(match, line.toString('utf8'));
    assert.deepEqual(await sendBackendRequest(Number(match[1])), { status: 200, body: 'zone-b' });
    child.kill('SIGTERM');
    const [code, signal] = await once(child, 'exit');
    exited = true;
    assert.equal(signal, null);
    assert.equal(code, 0);
  } finally {
    if (child && !exited) {
      child.kill('SIGKILL');
      await once(child, 'exit');
    }
    await rm(directory, { recursive: true, force: true });
    await Promise.all([close(upstreamA), close(upstreamB)]);
  }
});
