import assert from 'node:assert/strict';
import { connect as connectHttp2, createServer as createHttp2Server } from 'node:http2';
import { spawn, spawnSync } from 'node:child_process';
import { createServer as createHttpServer } from 'node:http';
import { request as requestHttps } from 'node:https';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { once } from 'node:events';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { parseBootstrap } from '../dist/config.js';
import { EnvoyProxy } from '../dist/proxy.js';
import { encodeGrpcFrame } from '../dist/xds.js';

const rootDirectory = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const fixtureDirectory = join(rootDirectory, 'test', 'conformance');
const envoyBinary = process.env.ENVOY_BINARY;
const rdsTypeUrl = 'type.googleapis.com/envoy.config.route.v3.RouteConfiguration';
const cdsTypeUrl = 'type.googleapis.com/envoy.config.cluster.v3.Cluster';
const edsTypeUrl = 'type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment';
const adsStreamPath = '/envoy.service.discovery.v3.AggregatedDiscoveryService/StreamAggregatedResources';

function runEnvoyValidation(configPath) {
  const result = spawnSync(envoyBinary, ['--mode', 'validate', '--config-path', configPath, '-l', 'error'], {
    cwd: rootDirectory,
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
    timeout: 30_000,
  });
  if (result.error !== undefined) throw result.error;
  if (result.status !== 0) {
    throw new Error(`Envoy rejected the fixture configuration\n${result.stdout}${result.stderr}`);
  }
}

async function listenerPortFromEnvoy(processHandle, adminAddressPath, listenerName, getStderr, getSpawnError) {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (getSpawnError() !== undefined) throw getSpawnError();
    if (processHandle.exitCode !== null) {
      throw new Error(`Envoy exited with status ${processHandle.exitCode}\n${getStderr()}`);
    }
    try {
      const adminAddress = (await readFile(adminAddressPath, 'utf8')).trim();
      if (adminAddress !== '') {
        const response = await fetch(`http://${adminAddress}/listeners?format=json`, {
          signal: AbortSignal.timeout(500),
        });
        if (response.ok) {
          const dump = await response.json();
          const listener = dump.listener_statuses?.find((entry) => entry.name === listenerName);
          const port = listener?.local_address?.socket_address?.port_value;
          if (Number.isInteger(port) && port > 0) return port;
        }
      }
    } catch {
      // Envoy may still be initializing its admin listener.
    }
    await delay(50);
  }
  throw new Error(`Envoy did not bind fixture listener ${listenerName}\n${getStderr()}`);
}

async function stopEnvoy(processHandle) {
  if (processHandle.exitCode !== null || processHandle.signalCode !== null) return;
  const exited = once(processHandle, 'exit').then(() => true);
  if (!processHandle.kill('SIGTERM')) return;
  if (await Promise.race([exited, delay(2_000).then(() => false)])) return;
  if (processHandle.kill('SIGKILL')) await exited;
}

function requestedResponseHeaders(headers, request) {
  return Object.fromEntries(Object.keys(request.response_headers ?? {}).map((name) => {
    const value = typeof headers.get === 'function' ? headers.get(name) : headers[name.toLowerCase()];
    return [name, Array.isArray(value) ? value.join(',') : value ?? null];
  }));
}

async function requestHttp2Response(port, request) {
  const session = connectHttp2(`http://127.0.0.1:${port}`);
  try {
    return await new Promise((resolveResponse, rejectResponse) => {
      const stream = session.request({
        ':method': request.method,
        ':path': request.path,
        ...(request.headers ?? {}),
      });
      const chunks = [];
      let responseHeaders;
      let settled = false;
      const timer = setTimeout(() => {
        stream.close();
        fail(new Error(`HTTP/2 request timed out for ${request.method} ${request.path}`));
      }, 5_000);
      const fail = (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        rejectResponse(error);
      };
      session.once('error', fail);
      stream.once('error', fail);
      stream.once('response', (headers) => {
        responseHeaders = headers;
      });
      stream.on('data', (chunk) => chunks.push(chunk));
      stream.once('end', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolveResponse({
          status: Number(responseHeaders?.[':status']),
          body: Buffer.concat(chunks).toString('utf8'),
          responseHeaders: requestedResponseHeaders(responseHeaders ?? {}, request),
        });
      });
      stream.end();
    });
  } finally {
    if (!session.destroyed) session.close();
  }
}

async function requestResponse(port, request) {
  if (request.protocol === 'HTTP2') return requestHttp2Response(port, request);
  if (request.protocol === 'HTTPS') {
    return new Promise((resolveResponse, rejectResponse) => {
      const chunks = [];
      const client = requestHttps({
        hostname: '127.0.0.1',
        port,
        method: request.method,
        path: request.path,
        headers: request.headers,
        ...(request.servername === undefined ? {} : { servername: request.servername }),
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
      }, (response) => {
        response.on('data', (chunk) => chunks.push(chunk));
        response.once('error', rejectResponse);
        response.once('end', () => resolveResponse({
          status: response.statusCode,
          body: Buffer.concat(chunks).toString('utf8'),
          responseHeaders: requestedResponseHeaders(response.headers, request),
        }));
      });
      client.setTimeout(5_000, () => client.destroy(new Error(`HTTPS request timed out for ${request.method} ${request.path}`)));
      client.once('error', rejectResponse);
      client.end();
    });
  }
  const response = await fetch(`http://127.0.0.1:${port}${request.path}`, {
    method: request.method,
    headers: request.headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(5_000),
  });
  return {
    status: response.status,
    body: await response.text(),
    responseHeaders: requestedResponseHeaders(response.headers, request),
  };
}

function encodeProtoVarint(value) {
  const bytes = [];
  let current = BigInt(value);
  while (current > 0x7fn) {
    bytes.push(Number((current & 0x7fn) | 0x80n));
    current >>= 7n;
  }
  bytes.push(Number(current));
  return Buffer.from(bytes);
}

function encodeProtoVarintField(number, value) {
  return Buffer.concat([encodeProtoVarint(number << 3), encodeProtoVarint(value)]);
}

function encodeProtoBytesField(number, value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
  return Buffer.concat([
    encodeProtoVarint((number << 3) | 2),
    encodeProtoVarint(bytes.length),
    bytes,
  ]);
}

function encodeProtoStringField(number, value) {
  return encodeProtoBytesField(number, Buffer.from(value, 'utf8'));
}

function decodeProtoFields(bytes) {
  const fields = [];
  let offset = 0;
  const readVarint = () => {
    let value = 0n;
    let shift = 0n;
    while (offset < bytes.length) {
      const byte = bytes[offset++];
      value |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return value;
      shift += 7n;
    }
    throw new Error('truncated protobuf varint in ADS request');
  };
  while (offset < bytes.length) {
    const tag = readVarint();
    const number = Number(tag >> 3n);
    const wireType = Number(tag & 7n);
    if (number === 0) throw new Error('invalid protobuf field number in ADS request');
    if (wireType === 0) {
      fields.push({ number, wireType, value: readVarint() });
    } else if (wireType === 1 || wireType === 5) {
      const size = wireType === 1 ? 8 : 4;
      if (offset + size > bytes.length) throw new Error('truncated protobuf fixed field in ADS request');
      offset += size;
    } else if (wireType === 2) {
      const length = Number(readVarint());
      if (!Number.isSafeInteger(length) || length < 0 || offset + length > bytes.length) {
        throw new Error('invalid protobuf bytes field in ADS request');
      }
      fields.push({ number, wireType, bytes: bytes.subarray(offset, offset + length) });
      offset += length;
    } else {
      throw new Error(`unsupported protobuf wire type ${wireType} in ADS request`);
    }
  }
  return fields;
}

function protoString(fields, number) {
  return fields.filter((field) => field.number === number && field.wireType === 2)
    .at(-1)?.bytes.toString('utf8');
}

function encodeRouteConfiguration(resourceName, route) {
  const routeMatch = encodeProtoStringField(2, route.path);
  const routeAction = route.cluster === undefined
    ? Buffer.concat([
      encodeProtoVarintField(1, route.status),
      encodeProtoBytesField(2, encodeProtoStringField(3, route.body)),
    ])
    : encodeProtoStringField(1, route.cluster);
  const routeActionField = route.cluster === undefined ? 7 : 2;
  const envoyRoute = Buffer.concat([
    encodeProtoBytesField(1, routeMatch),
    encodeProtoBytesField(routeActionField, routeAction),
  ]);
  const virtualHost = Buffer.concat([
    encodeProtoStringField(1, 'conformance-vhost'),
    encodeProtoStringField(2, '*'),
    encodeProtoBytesField(3, envoyRoute),
  ]);
  return Buffer.concat([
    encodeProtoStringField(1, resourceName),
    encodeProtoBytesField(2, virtualHost),
  ]);
}

function encodeResourceDiscoveryResponse(typeUrl, resourceValue, versionInfo, nonce) {
  const resource = Buffer.concat([
    encodeProtoStringField(1, typeUrl),
    encodeProtoBytesField(2, resourceValue),
  ]);
  const response = Buffer.concat([
    encodeProtoStringField(1, versionInfo),
    encodeProtoBytesField(2, resource),
    encodeProtoStringField(4, typeUrl),
    encodeProtoStringField(5, nonce),
  ]);
  return encodeGrpcFrame(response);
}

function encodeRdsResponse(discovery, route, versionInfo, nonce) {
  return encodeResourceDiscoveryResponse(
    rdsTypeUrl,
    encodeRouteConfiguration(discovery.resource_name, route),
    versionInfo,
    nonce,
  );
}

function encodeEdsAssignment(assignment) {
  const socketAddress = Buffer.concat([
    encodeProtoStringField(2, assignment.host ?? '127.0.0.1'),
    encodeProtoVarintField(3, assignment.port),
  ]);
  const endpoint = encodeProtoBytesField(1, encodeProtoBytesField(1, socketAddress));
  const loadBalancingEndpoint = Buffer.concat([
    encodeProtoBytesField(1, endpoint),
    encodeProtoVarintField(2, 1),
  ]);
  return Buffer.concat([
    encodeProtoStringField(1, assignment.resource_name),
    encodeProtoBytesField(2, encodeProtoBytesField(2, loadBalancingEndpoint)),
  ]);
}

function encodeCdsCluster(cluster) {
  const connectTimeout = encodeProtoVarintField(1, 1);
  if (cluster.eds === true) {
    const configSource = Buffer.concat([
      encodeProtoBytesField(3, Buffer.alloc(0)),
      encodeProtoBytesField(4, encodeProtoVarintField(1, 5)),
      encodeProtoVarintField(6, 2),
    ]);
    const edsClusterConfig = Buffer.concat([
      encodeProtoBytesField(1, configSource),
      encodeProtoStringField(2, cluster.service_name ?? cluster.name),
    ]);
    return Buffer.concat([
      encodeProtoStringField(1, cluster.name),
      encodeProtoVarintField(2, 3),
      encodeProtoBytesField(3, edsClusterConfig),
      encodeProtoBytesField(4, connectTimeout),
    ]);
  }
  const socketAddress = Buffer.concat([
    encodeProtoStringField(2, cluster.host ?? '127.0.0.1'),
    encodeProtoVarintField(3, cluster.port),
  ]);
  const endpoint = encodeProtoBytesField(1, encodeProtoBytesField(1, socketAddress));
  const loadBalancingEndpoint = Buffer.concat([
    encodeProtoBytesField(1, endpoint),
    encodeProtoVarintField(2, 1),
  ]);
  const localityEndpoints = encodeProtoBytesField(2, loadBalancingEndpoint);
  const assignment = Buffer.concat([
    encodeProtoStringField(1, cluster.name),
    encodeProtoBytesField(2, localityEndpoints),
  ]);
  return Buffer.concat([
    encodeProtoStringField(1, cluster.name),
    encodeProtoVarintField(2, 0),
    encodeProtoBytesField(4, connectTimeout),
    encodeProtoBytesField(33, assignment),
  ]);
}

function encodeCdsResponse(cluster, versionInfo, nonce) {
  return encodeResourceDiscoveryResponse(
    cdsTypeUrl,
    encodeCdsCluster(cluster),
    versionInfo,
    nonce,
  );
}

function encodeEdsResponse(assignment, versionInfo, nonce) {
  return encodeResourceDiscoveryResponse(
    edsTypeUrl,
    encodeEdsAssignment(assignment),
    versionInfo,
    nonce,
  );
}

function encodeEdsEmptyAssignmentResponse(resourceName, versionInfo, nonce) {
  return encodeResourceDiscoveryResponse(
    edsTypeUrl,
    encodeProtoStringField(1, resourceName),
    versionInfo,
    nonce,
  );
}

function encodeCdsRemovalResponse(versionInfo, nonce) {
  const response = Buffer.concat([
    encodeProtoStringField(1, versionInfo),
    encodeProtoStringField(4, cdsTypeUrl),
    encodeProtoStringField(5, nonce),
  ]);
  return encodeGrpcFrame(response);
}

async function startRouteControlPlane(discovery) {
  const server = createHttp2Server();
  const streams = new Set();
  const acknowledgements = new Map();
  let controlError;
  let currentResponse = {
    route: discovery.initial,
    version: discovery.initial_version,
    nonce: discovery.initial_nonce,
  };
  const initialCluster = discovery.cluster;
  server.on('stream', (stream, headers) => {
    if (headers[':path'] !== adsStreamPath) {
      stream.respond({ ':status': 404 });
      stream.end();
      return;
    }
    stream.respond({ ':status': 200, 'content-type': 'application/grpc' });
    const state = {
      stream,
      initialResponsesSent: new Set(),
      acknowledgedNonces: new Set(),
      rdsRequested: false,
      pending: Buffer.alloc(0),
    };
    streams.add(state);
    stream.on('close', () => streams.delete(state));
    stream.on('error', () => {});
    const sendInitialRdsIfReady = () => {
      const cdsReady = discovery.cluster === undefined || state.acknowledgedNonces.has(discovery.cds_nonce);
      const edsReady = discovery.cluster?.eds !== true
        || state.acknowledgedNonces.has(discovery.eds_initial_nonce);
      if (!state.rdsRequested || !cdsReady || !edsReady || state.initialResponsesSent.has(rdsTypeUrl)) return;
      state.initialResponsesSent.add(rdsTypeUrl);
      state.stream.write(encodeRdsResponse(
        discovery,
        currentResponse.route,
        currentResponse.version,
        currentResponse.nonce,
      ));
    };
    stream.on('data', (chunk) => {
      try {
        state.pending = Buffer.concat([state.pending, chunk]);
        while (state.pending.length >= 5) {
          const compressed = state.pending[0] !== 0;
          const messageLength = state.pending.readUInt32BE(1);
          if (state.pending.length < messageLength + 5) return;
          if (compressed) throw new Error('compressed gRPC ADS requests are not supported by the fixture control plane');
          const request = decodeProtoFields(state.pending.subarray(5, messageLength + 5));
          state.pending = state.pending.subarray(messageLength + 5);
          const requestTypeUrl = protoString(request, 4);
          const responseNonce = protoString(request, 5);
          if (responseNonce === undefined || responseNonce === '') {
            if (requestTypeUrl === cdsTypeUrl && discovery.cluster !== undefined
              && !state.initialResponsesSent.has(cdsTypeUrl)) {
              state.initialResponsesSent.add(cdsTypeUrl);
              state.stream.write(encodeCdsResponse(initialCluster, discovery.cds_version, discovery.cds_nonce));
            } else if (requestTypeUrl === edsTypeUrl && discovery.eds_initial !== undefined
              && !state.initialResponsesSent.has(edsTypeUrl)) {
              state.initialResponsesSent.add(edsTypeUrl);
              state.stream.write(encodeEdsResponse(
                discovery.eds_initial,
                discovery.eds_initial_version,
                discovery.eds_initial_nonce,
              ));
            } else if (requestTypeUrl === rdsTypeUrl) {
              state.rdsRequested = true;
              sendInitialRdsIfReady();
            }
            continue;
          }
          const errorDetail = request.find((field) => field.number === 6 && field.wireType === 2);
          if (errorDetail !== undefined) {
            const status = decodeProtoFields(errorDetail.bytes);
            const errorCode = status.find((field) => field.number === 1)?.value ?? 0n;
            const errorMessage = protoString(status, 2);
            if (errorCode !== 0n || (errorMessage !== undefined && errorMessage !== '')) {
              throw new Error(`Envoy NACKed ${requestTypeUrl ?? 'an unknown resource type'} with code ${errorCode}: ${errorMessage ?? '(no message)'}`);
            }
          }
          const count = acknowledgements.get(responseNonce) ?? 0;
          acknowledgements.set(responseNonce, count + 1);
          state.acknowledgedNonces.add(responseNonce);
          sendInitialRdsIfReady();
        }
      } catch (error) {
        controlError = error;
        stream.destroy(error instanceof Error ? error : new Error(String(error)));
      }
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');

  return {
    port: server.address().port,
    async waitForAcknowledgements(nonce, count) {
      const deadline = Date.now() + 15_000;
      while ((acknowledgements.get(nonce) ?? 0) < count) {
        if (controlError !== undefined) throw controlError;
        if (Date.now() >= deadline) {
          throw new Error(`timed out waiting for ${count} ADS acknowledgements for ${nonce}, received ${acknowledgements.get(nonce) ?? 0}`);
        }
        await delay(25);
      }
    },
    sendUpdate() {
      currentResponse = {
        route: discovery.updated,
        version: discovery.updated_version,
        nonce: discovery.updated_nonce,
      };
      for (const state of streams) {
        if (state.initialResponsesSent.has(rdsTypeUrl)) {
          state.stream.write(encodeRdsResponse(
            discovery,
            currentResponse.route,
            currentResponse.version,
            currentResponse.nonce,
          ));
        }
      }
    },
    sendClusterUpdate() {
      const cluster = discovery.cluster_updated;
      for (const state of streams) {
        if (state.initialResponsesSent.has(cdsTypeUrl)) {
          state.stream.write(encodeCdsResponse(
            cluster,
            discovery.cds_updated_version,
            discovery.cds_updated_nonce,
          ));
        }
      }
    },
    sendEdsUpdate() {
      for (const state of streams) {
        if (state.initialResponsesSent.has(edsTypeUrl)) {
          state.stream.write(encodeEdsResponse(
            discovery.eds_updated,
            discovery.eds_updated_version,
            discovery.eds_updated_nonce,
          ));
        }
      }
    },
    sendEdsEmptyAssignment() {
      for (const state of streams) {
        if (state.initialResponsesSent.has(edsTypeUrl)) {
          state.stream.write(encodeEdsEmptyAssignmentResponse(
            discovery.eds_initial.resource_name,
            discovery.eds_empty_version,
            discovery.eds_empty_nonce,
          ));
        }
      }
    },
    sendClusterRemoval() {
      for (const state of streams) {
        if (state.initialResponsesSent.has(cdsTypeUrl)) {
          state.stream.write(encodeCdsRemovalResponse(
            discovery.cds_removed_version,
            discovery.cds_removed_nonce,
          ));
        }
      }
    },
    async close() {
      for (const state of streams) state.stream.close();
      await new Promise((resolveClose, rejectClose) => {
        server.close((error) => error === undefined ? resolveClose() : rejectClose(error));
      });
    },
  };
}

async function compareRequests(name, requests, envoyPort, localPort) {
  for (const request of requests) {
    const expected = {
      status: request.status,
      ...(request.body === undefined ? {} : { body: request.body }),
      responseHeaders: request.response_headers ?? {},
    };
    const envoyResponse = await requestResponse(envoyPort, request);
    const projectResponse = (response) => ({
      status: response.status,
      ...(request.body === undefined ? {} : { body: response.body }),
      responseHeaders: response.responseHeaders,
    });
    assert.deepEqual(projectResponse(envoyResponse), expected, `${name} against Envoy for ${request.method} ${request.path}`);

    const localResponse = await requestResponse(localPort, request);
    assert.deepEqual(projectResponse(localResponse), expected, `${name} against envoy-typescript for ${request.method} ${request.path}`);
    assert.deepEqual(projectResponse(localResponse), projectResponse(envoyResponse), `${name} differs between implementations for ${request.method} ${request.path}`);
  }
}

async function runFixture(fixturePath) {
  const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
  let bootstrap;
  let discovery;
  const upstreamServers = [];
  let controlPlane;
  let temporaryDirectory;
  let proxy;
  let envoy;
  let envoyStderr = '';
  let envoySpawnError;
  try {
    bootstrap = structuredClone(fixture.bootstrap);
    discovery = fixture.discovery === undefined ? undefined : structuredClone(fixture.discovery);
    const upstreamDefinitions = fixture.upstreams ?? (fixture.upstream === undefined ? [] : [fixture.upstream]);
    for (const upstreamDefinition of upstreamDefinitions) {
      const upstream = createHttpServer((_request, response) => response.end(upstreamDefinition.body));
      upstream.listen(0, '127.0.0.1');
      await once(upstream, 'listening');
      upstreamServers.push(upstream);
    }
    for (const cluster of [
      discovery?.cluster,
      discovery?.cluster_updated,
      discovery?.eds_initial,
      discovery?.eds_updated,
    ]) {
      if (cluster === undefined || upstreamServers.length === 0) continue;
      const upstream = upstreamServers[cluster.upstream_index ?? 0];
      assert.ok(upstream, `${fixture.name} references an upstream that was not started`);
      cluster.port = upstream.address().port;
    }
    controlPlane = discovery === undefined ? undefined : await startRouteControlPlane(discovery);
    if (controlPlane !== undefined) {
      const controlCluster = bootstrap.static_resources.clusters.find(({ name }) => name === discovery.cluster_name);
      assert.ok(controlCluster, `${fixture.name} has no static cluster for its ADS control plane`);
      controlCluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value = controlPlane.port;
    }
    const bootstrapText = JSON.stringify(bootstrap, null, 2);
    const parsedBootstrap = parseBootstrap(bootstrapText);
    temporaryDirectory = await mkdtemp(join(tmpdir(), 'envoy-typescript-conformance-'));
    const configPath = join(temporaryDirectory, 'bootstrap.json');
    const adminAddressPath = join(temporaryDirectory, 'admin-address');
    await writeFile(configPath, bootstrapText);
    runEnvoyValidation(configPath);

    proxy = new EnvoyProxy(parsedBootstrap);
    const localListeners = await proxy.start();
    const localListener = localListeners.find(({ name }) => name === bootstrap.static_resources.listeners[0].name);
    assert.ok(localListener, `${fixture.name} did not start its TypeScript listener`);

    envoy = spawn(envoyBinary, [
      '--config-path', configPath,
      '--concurrency', '1',
      '--admin-address-path', adminAddressPath,
      '-l', 'error',
    ], { cwd: rootDirectory, stdio: ['ignore', 'ignore', 'pipe'] });
    envoy.on('error', (error) => {
      envoySpawnError = error;
    });
    envoy.stderr.on('data', (chunk) => {
      envoyStderr = `${envoyStderr}${chunk}`.slice(-16_384);
    });
    const envoyListenerPort = await listenerPortFromEnvoy(
      envoy,
      adminAddressPath,
      bootstrap.static_resources.listeners[0].name,
      () => envoyStderr,
      () => envoySpawnError,
    );
    if (controlPlane === undefined) {
      await compareRequests(fixture.name, fixture.requests, envoyListenerPort, localListener.port);
    } else {
      if (discovery.cluster !== undefined) await controlPlane.waitForAcknowledgements(discovery.cds_nonce, 2);
      if (discovery.eds_initial !== undefined) {
        await controlPlane.waitForAcknowledgements(discovery.eds_initial_nonce, 2);
      }
      await controlPlane.waitForAcknowledgements(discovery.initial_nonce, 2);
      await compareRequests(fixture.name, fixture.initial_requests, envoyListenerPort, localListener.port);
      if (discovery.eds_updated !== undefined) {
        controlPlane.sendEdsUpdate();
        await controlPlane.waitForAcknowledgements(discovery.eds_updated_nonce, 2);
        await compareRequests(fixture.name, fixture.eds_updated_requests, envoyListenerPort, localListener.port);
      }
      if (discovery.eds_empty_nonce !== undefined) {
        controlPlane.sendEdsEmptyAssignment();
        await controlPlane.waitForAcknowledgements(discovery.eds_empty_nonce, 2);
        await compareRequests(fixture.name, fixture.eds_empty_requests, envoyListenerPort, localListener.port);
      }
      if (discovery.updated !== undefined) {
        controlPlane.sendUpdate();
        await controlPlane.waitForAcknowledgements(discovery.updated_nonce, 2);
        await compareRequests(fixture.name, fixture.updated_requests, envoyListenerPort, localListener.port);
      }
      if (discovery.cluster_updated !== undefined) {
        controlPlane.sendClusterUpdate();
        await controlPlane.waitForAcknowledgements(discovery.cds_updated_nonce, 2);
        await compareRequests(fixture.name, fixture.cluster_updated_requests, envoyListenerPort, localListener.port);
      }
      if (discovery.cds_removed_nonce !== undefined) {
        controlPlane.sendClusterRemoval();
        await controlPlane.waitForAcknowledgements(discovery.cds_removed_nonce, 2);
        await compareRequests(fixture.name, fixture.cluster_removed_requests, envoyListenerPort, localListener.port);
      }
    }
    process.stdout.write(`passed ${fixture.name}\n`);
  } finally {
    if (proxy !== undefined) await proxy.stop();
    if (envoy !== undefined) await stopEnvoy(envoy);
    if (controlPlane !== undefined) await controlPlane.close();
    await Promise.all(upstreamServers.map((upstream) => new Promise((resolveClose, rejectClose) => {
      upstream.close((error) => error === undefined ? resolveClose() : rejectClose(error));
    })));
    if (temporaryDirectory !== undefined) await rm(temporaryDirectory, { recursive: true, force: true });
  }
}

async function main() {
  if (envoyBinary === undefined || envoyBinary.length === 0) {
    throw new Error('Set ENVOY_BINARY to an Envoy v1.40.2 executable');
  }
  const version = spawnSync(envoyBinary, ['--version'], {
    cwd: rootDirectory,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
    timeout: 10_000,
  });
  if (version.error !== undefined) throw version.error;
  const versionText = `${version.stdout}${version.stderr}`;
  if (version.status !== 0 || !versionText.includes('1.40.2')) {
    throw new Error(`ENVOY_BINARY must report Envoy v1.40.2\n${versionText}`);
  }

  const fixtureNames = (await readdir(fixtureDirectory))
    .filter((name) => name.endsWith('.json'))
    .sort();
  if (fixtureNames.length === 0) throw new Error(`No conformance fixtures found in ${fixtureDirectory}`);
  for (const fixtureName of fixtureNames) {
    await runFixture(join(fixtureDirectory, fixtureName));
  }
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
  process.exitCode = 1;
});
