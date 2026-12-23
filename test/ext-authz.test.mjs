import assert from 'node:assert/strict';
import { once } from 'node:events';
import { request as httpRequest, createServer as createHttpServer } from 'node:http';
import { createServer as createHttp2Server } from 'node:http2';
import test from 'node:test';
import { gzipSync } from 'node:zlib';
import { normalizeBootstrap } from '../dist/config.js';
import { decodeExtAuthzCheckResponse } from '../dist/ext-authz.js';
import { EnvoyProxy } from '../dist/proxy.js';
import { encodeGrpcFrame } from '../dist/xds.js';
import { httpBootstrap } from './fixtures.mjs';

async function start(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

function sendHttp(port, path, { method = 'GET', headers = {}, body = '' } = {}) {
  return new Promise((resolve, reject) => {
    const request = httpRequest({
      hostname: '127.0.0.1',
      port,
      path,
      method,
      headers: { host: 'api.example.test', ...headers },
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({
        status: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    request.once('error', reject);
    request.end(body);
  });
}

function addCluster(bootstrap, name, port, http2 = false) {
  const cluster = structuredClone(bootstrap.static_resources.clusters[0]);
  cluster.name = name;
  cluster.load_assignment.cluster_name = name;
  cluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value = port;
  if (http2) cluster.http2_protocol_options = {};
  bootstrap.static_resources.clusters.push(cluster);
}

function extAuthzHttpFilter(authPort, overrides = {}) {
  return {
    name: 'envoy.filters.http.ext_authz',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz',
      http_service: {
        server_uri: { uri: `http://auth.example.test:${authPort}/check`, cluster: 'authz', timeout: '1s' },
        path_prefix: '/authorize',
        authorization_request: {
          allowed_headers: { patterns: [{ exact: 'x-tenant' }] },
          headers_to_add: [{ key: 'x-auth-source', value: 'gateway' }],
        },
        authorization_response: {
          allowed_upstream_headers: { patterns: [{ exact: 'x-user' }] },
          allowed_upstream_headers_to_append: { patterns: [{ exact: 'x-label' }] },
          allowed_client_headers: { patterns: [{ exact: 'x-deny-reason' }] },
          allowed_client_headers_on_success: { patterns: [{ exact: 'x-auth-check' }] },
          dynamic_metadata_from_headers: { patterns: [{ exact: 'x-authz-role' }] },
        },
      },
      with_request_body: { max_request_bytes: 3, allow_partial_message: true },
      failure_mode_allow: true,
      failure_mode_allow_header_add: true,
      stat_prefix: 'policy',
      ...overrides,
    },
  };
}

function gzipDecompressorFilter() {
  return {
    name: 'envoy.filters.http.decompressor',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.decompressor.v3.Decompressor',
      decompressor_library: {
        name: 'envoy.compression.gzip.decompressor',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.compression.gzip.decompressor.v3.Gzip',
        },
      },
    },
  };
}

function encodeVarint(value) {
  let remaining = BigInt(value);
  const bytes = [];
  while (remaining > 0x7fn) {
    bytes.push(Number(remaining & 0x7fn) | 0x80);
    remaining >>= 7n;
  }
  bytes.push(Number(remaining));
  return Buffer.from(bytes);
}

function encodeVarintField(number, value) {
  return Buffer.concat([encodeVarint(number << 3), encodeVarint(value)]);
}

function encodeBytesField(number, value) {
  return Buffer.concat([encodeVarint((number << 3) | 2), encodeVarint(value.length), value]);
}

function encodeStringField(number, value) {
  return encodeBytesField(number, Buffer.from(value));
}

function encodeHeaderOption(name, value, options = {}) {
  const header = Buffer.concat([encodeStringField(1, name), encodeStringField(2, value)]);
  return Buffer.concat([
    encodeBytesField(1, header),
    ...(options.append === undefined ? [] : [encodeBytesField(2, encodeVarintField(1, options.append ? 1 : 0))]),
    ...(options.appendAction === undefined ? [] : [encodeVarintField(3, options.appendAction)]),
  ]);
}

function encodeCheckResponse({
  allowed,
  body = '',
  headers = [],
  responseHeaders = [],
  queryParametersToSet = [],
  queryParametersToRemove = [],
}) {
  const statusCode = allowed ? 0 : 7;
  const status = encodeBytesField(1, encodeVarintField(1, statusCode));
  if (allowed) {
    const okResponse = Buffer.concat([
      ...headers.map(([name, value, options]) => encodeBytesField(2, encodeHeaderOption(name, value, options))),
      ...responseHeaders.map(([name, value, options]) => encodeBytesField(6, encodeHeaderOption(name, value, options))),
      ...queryParametersToSet.map(([key, value]) => encodeBytesField(7, Buffer.concat([
        encodeStringField(1, key),
        encodeStringField(2, value),
      ]))),
      ...queryParametersToRemove.map((key) => encodeStringField(8, key)),
    ]);
    return Buffer.concat([status, encodeBytesField(3, okResponse)]);
  }
  const deniedResponse = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 403)),
    ...headers.map(([name, value, options]) => encodeBytesField(2, encodeHeaderOption(name, value, options))),
    ...(body === '' ? [] : [encodeStringField(3, body)]),
  ]);
  return Buffer.concat([status, encodeBytesField(2, deniedResponse)]);
}

function decodeVarint(bytes, start) {
  let value = 0n;
  let shift = 0n;
  let offset = start;
  while (offset < bytes.length) {
    const byte = bytes[offset++];
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: Number(value), offset };
    shift += 7n;
  }
  throw new Error('truncated varint');
}

function decodeFields(bytes) {
  const fields = [];
  let offset = 0;
  while (offset < bytes.length) {
    const tag = decodeVarint(bytes, offset);
    offset = tag.offset;
    const number = tag.value >>> 3;
    const wire = tag.value & 7;
    if (wire === 0) {
      const value = decodeVarint(bytes, offset);
      fields.push({ number, integer: value.value });
      offset = value.offset;
    } else if (wire === 2) {
      const length = decodeVarint(bytes, offset);
      offset = length.offset;
      fields.push({ number, bytes: bytes.subarray(offset, offset + length.value) });
      offset += length.value;
    } else {
      throw new Error(`unsupported wire type ${wire}`);
    }
  }
  return fields;
}

function fieldBytes(fields, number) {
  return fields.findLast((field) => field.number === number)?.bytes;
}

function fieldString(fields, number) {
  return fieldBytes(fields, number)?.toString('utf8');
}

function decodeCheckRequest(frame) {
  assert.equal(frame[0], 0);
  assert.equal(frame.readUInt32BE(1), frame.length - 5);
  const check = decodeFields(frame.subarray(5));
  const attributes = decodeFields(fieldBytes(check, 1));
  const request = decodeFields(fieldBytes(attributes, 4));
  const http = decodeFields(fieldBytes(request, 2));
  const headers = {};
  for (const headerBytes of http.filter((field) => field.number === 3).map((field) => field.bytes)) {
    const entry = decodeFields(headerBytes);
    headers[fieldString(entry, 1)] = fieldString(entry, 2);
  }
  const extensions = {};
  for (const extensionBytes of attributes.filter((field) => field.number === 10).map((field) => field.bytes)) {
    const entry = decodeFields(extensionBytes);
    extensions[fieldString(entry, 1)] = fieldString(entry, 2);
  }
  return {
    method: fieldString(http, 2),
    path: fieldString(http, 4),
    body: fieldString(http, 11) ?? fieldBytes(http, 12)?.toString('utf8'),
    headers,
    extensions,
  };
}

test('HTTP external authorization applies request, response, body, denial, and failure-mode policies', async () => {
  const authRequests = [];
  const backendRequests = [];
  const auth = createHttpServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      authRequests.push({
        method: request.method,
        path: request.url,
        headers: request.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      if (request.headers['x-tenant'] === 'down') {
        response.writeHead(503);
        response.end('auth service unavailable');
      } else if (request.headers['x-tenant'] === 'blocked') {
        response.writeHead(401, {
          'www-authenticate': 'Bearer realm="private"',
          'x-deny-reason': 'policy',
          'x-private': 'hidden',
        });
        response.end('denied');
      } else {
        response.writeHead(200, {
          'x-user': 'alice',
          'x-label': 'authorized',
          'x-sneaky': 'hidden',
          'x-auth-check': 'complete',
          'x-authz-role': 'reader',
        });
        response.end();
      }
    });
  });
  const authPort = await start(auth);
  const backend = createHttpServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      backendRequests.push({ headers: request.headers, body: Buffer.concat(chunks).toString('utf8') });
      response.writeHead(200);
      response.end('backend');
    });
  });
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'authz', authPort);
  bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift(
    extAuthzHttpFilter(authPort),
  );
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const allowed = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-tenant': 'public', authorization: 'Bearer good' },
      body: 'hello',
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers['x-auth-check'], 'complete');
    assert.equal(authRequests[0].method, 'POST');
    assert.equal(authRequests[0].path, '/authorize/api?limit=2');
    assert.equal(authRequests[0].headers.host, 'api.example.test');
    assert.equal(authRequests[0].headers['x-auth-source'], 'gateway');
    assert.equal(authRequests[0].headers['x-envoy-auth-partial-body'], 'true');
    assert.equal(authRequests[0].body, 'hel');
    assert.equal(backendRequests[0].body, 'hello');
    assert.equal(backendRequests[0].headers['x-user'], 'alice');
    assert.equal(backendRequests[0].headers['x-label'], 'authorized');
    assert.equal(backendRequests[0].headers['x-sneaky'], undefined);

    const fullyBuffered = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-tenant': 'public' },
      body: 'ok',
    });
    assert.equal(fullyBuffered.status, 200);
    assert.equal(authRequests[1].headers['x-envoy-auth-partial-body'], 'false');
    assert.equal(authRequests[1].body, 'ok');

    const denied = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-tenant': 'blocked' },
      body: 'no',
    });
    assert.equal(denied.status, 401);
    assert.equal(denied.body, 'denied');
    assert.equal(denied.headers['x-deny-reason'], 'policy');
    assert.equal(denied.headers['www-authenticate'], 'Bearer realm="private"');
    assert.equal(denied.headers['x-private'], undefined);
    assert.equal(backendRequests.length, 2);

    const failureModeAllowed = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-tenant': 'down' },
      body: 'ok',
    });
    assert.equal(failureModeAllowed.status, 200);
    assert.equal(backendRequests[2].headers['x-envoy-auth-failure-mode-allowed'], 'true');
    assert.equal(proxy.counters.get('http.ingress.ext_authz.policy.ok'), 2);
    assert.equal(proxy.counters.get('http.ingress.ext_authz.policy.denied'), 1);
    assert.equal(proxy.counters.get('http.ingress.ext_authz.policy.error'), 1);
  } finally {
    await proxy.stop();
    await close(auth);
    await close(backend);
  }
});

test('gRPC response header options decode wrapped append values and append actions', () => {
  const response = decodeExtAuthzCheckResponse(encodeGrpcFrame(encodeCheckResponse({
    allowed: true,
    headers: [['x-append', 'value', { append: true }]],
    responseHeaders: [
      ['x-action-0', 'value', { appendAction: 0 }],
      ['x-action-1', 'value', { appendAction: 1 }],
      ['x-action-2', 'value', { appendAction: 2 }],
      ['x-action-3', 'value', { appendAction: 3 }],
    ],
  })));
  assert.equal(response.headers[0].append, true);
  assert.deepEqual(response.responseHeaders.map((header) => header.appendAction), [
    'APPEND_IF_EXISTS_OR_ADD',
    'ADD_IF_ABSENT',
    'OVERWRITE_IF_EXISTS_OR_ADD',
    'OVERWRITE_IF_EXISTS',
  ]);
});

test('gRPC response query parameter mutations decode from the successful response', () => {
  const response = decodeExtAuthzCheckResponse(encodeGrpcFrame(encodeCheckResponse({
    allowed: true,
    queryParametersToSet: [['tenant', 'private'], ['scope', 'read:api']],
    queryParametersToRemove: ['debug', 'trace'],
  })));
  assert.deepEqual(response.queryParametersToSet, [
    { key: 'tenant', value: 'private' },
    { key: 'scope', value: 'read:api' },
  ]);
  assert.deepEqual(response.queryParametersToRemove, ['debug', 'trace']);
});

test('HTTP external authorization continues transformed request bodies after a partial check', async () => {
  const authRequests = [];
  const auth = createHttpServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      authRequests.push({
        headers: request.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      response.writeHead(200);
      response.end();
    });
  });
  const authPort = await start(auth);
  const backendRequests = [];
  const backend = createHttpServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      backendRequests.push({
        headers: request.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      response.writeHead(200);
      response.end('backend');
    });
  });
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'authz', authPort);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(extAuthzHttpFilter(authPort));
  hcm.http_filters.unshift(gzipDecompressorFilter());
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-tenant': 'public', 'content-encoding': 'gzip' },
      body: gzipSync(Buffer.from('hello world')),
    });
    assert.equal(response.status, 200);
    assert.equal(authRequests[0].body, 'hel');
    assert.equal(authRequests[0].headers['x-envoy-auth-partial-body'], 'true');
    assert.equal(backendRequests[0].body, 'hello world');
    assert.equal(backendRequests[0].headers['content-encoding'], undefined);
  } finally {
    await proxy.stop();
    await close(auth);
    await close(backend);
  }
});

test('HTTP external authorization removes request headers named by an allow response', async () => {
  const auth = createHttpServer((_request, response) => {
    response.writeHead(200, {
      'x-envoy-auth-headers-to-remove': 'x-remove-me, X-REMOVE-ALSO',
      'x-user': 'alice',
    });
    response.end();
  });
  const authPort = await start(auth);
  const backendRequests = [];
  const backend = createHttpServer((request, response) => {
    backendRequests.push(request.headers);
    response.writeHead(200);
    response.end('backend');
  });
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'authz', authPort);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(extAuthzHttpFilter(authPort));
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const result = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-remove-me': 'first', 'x-remove-also': 'second' },
      body: 'ok',
    });
    assert.equal(result.status, 200);
    assert.equal(backendRequests[0]['x-remove-me'], undefined);
    assert.equal(backendRequests[0]['x-remove-also'], undefined);
    assert.equal(backendRequests[0]['x-user'], 'alice');
  } finally {
    await proxy.stop();
    await close(auth);
    await close(backend);
  }
});

test('gRPC external authorization sends a CheckRequest over HTTP/2 and applies allow and deny responses', async () => {
  const checks = [];
  const auth = createHttp2Server();
  auth.on('stream', (stream, headers) => {
    const chunks = [];
    stream.on('data', (chunk) => chunks.push(chunk));
    stream.on('end', () => {
      assert.equal(headers[':path'], '/envoy.service.auth.v3.Authorization/Check');
      const check = decodeCheckRequest(Buffer.concat(chunks));
      checks.push(check);
      const allowed = check.headers['x-deny'] !== 'true';
      const message = encodeCheckResponse({
        allowed,
        body: allowed ? '' : 'gRPC denied',
        headers: allowed
          ? [['x-authenticated-user', 'bob'], ['x-tenant', 'authorized', { append: true }]]
          : [['x-deny-reason', 'grpc-policy']],
        responseHeaders: allowed ? [['x-auth-check', 'authz', { appendAction: 1 }]] : [],
        queryParametersToSet: allowed ? [['tenant', 'authorized'], ['scope', 'read:api']] : [],
        queryParametersToRemove: allowed ? ['limit'] : [],
      });
      stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
      stream.on('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0' }));
      stream.end(encodeGrpcFrame(message));
    });
  });
  const authPort = await start(auth);
  const backendRequests = [];
  const backend = createHttpServer((request, response) => {
    backendRequests.push({ headers: request.headers, path: request.url });
    response.writeHead(200, { 'x-auth-check': 'backend' });
    response.end(request.headers['x-authenticated-user'] ?? 'none');
  });
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'authz', authPort, true);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.ext_authz',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz',
      grpc_service: {
        envoy_grpc: { cluster_name: 'authz', authority: 'authorization.example.test' },
        timeout: '1s',
      },
      with_request_body: { max_request_bytes: 1024, pack_as_bytes: true },
    },
  });
  const route = hcm.route_config.virtual_hosts[0].routes.find((entry) => entry.match.prefix === '/api');
  route.typed_per_filter_config = {
    'envoy.filters.http.ext_authz': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute',
      check_settings: { context_extensions: { tenant: 'api' } },
    },
  };
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const allowed = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-tenant': 'public', 'x-envoy-auth-partial-body': 'true' },
      body: 'payload',
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body, 'bob');
    assert.equal(allowed.headers['x-auth-check'], 'backend');
    assert.equal(backendRequests[0].headers['x-tenant'], 'public, authorized');
    assert.equal(backendRequests[0].path, '/service?tenant=authorized&scope=read%3Aapi');
    assert.equal(checks[0].method, 'POST');
    assert.equal(checks[0].path, '/api?limit=2');
    assert.equal(checks[0].body, 'payload');
    assert.equal(checks[0].headers['x-tenant'], 'public');
    assert.equal(checks[0].headers.host, 'api.example.test');
    assert.equal(checks[0].headers['x-envoy-auth-partial-body'], 'false');
    assert.equal(checks[0].extensions.tenant, 'api');

    const denied = await sendHttp(listener.port, '/api?limit=2', {
      headers: { 'x-deny': 'true' },
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.body, 'gRPC denied');
    assert.equal(denied.headers['x-deny-reason'], 'grpc-policy');
  } finally {
    await proxy.stop();
    await close(auth);
    await close(backend);
  }
});

test('gRPC query mutations refresh route selection when route-cache headers do not match', async () => {
  const auth = createHttp2Server();
  auth.on('stream', (stream) => {
    const chunks = [];
    stream.on('data', (chunk) => chunks.push(chunk));
    stream.on('end', () => {
      const response = encodeCheckResponse({
        allowed: true,
        queryParametersToSet: [['tenant', 'authorized']],
        queryParametersToRemove: ['limit'],
      });
      stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
      stream.on('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0' }));
      stream.end(encodeGrpcFrame(response));
    });
  });
  const authPort = await start(auth);
  const defaultRequests = [];
  const defaultBackend = createHttpServer((request, response) => {
    defaultRequests.push(request.url);
    response.writeHead(200);
    response.end('default');
  });
  const defaultPort = await start(defaultBackend);
  const authorizedRequests = [];
  const authorizedBackend = createHttpServer((request, response) => {
    authorizedRequests.push(request.url);
    response.writeHead(200);
    response.end('authorized');
  });
  const authorizedPort = await start(authorizedBackend);
  const bootstrap = httpBootstrap(defaultPort);
  addCluster(bootstrap, 'authz', authPort, true);
  addCluster(bootstrap, 'authorized', authorizedPort);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.ext_authz',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz',
      grpc_service: {
        envoy_grpc: { cluster_name: 'authz' },
        timeout: '1s',
      },
      clear_route_cache: true,
      clear_route_cache_headers: ['x-other'],
    },
  });
  hcm.route_config.virtual_hosts[0].routes = [
    {
      match: {
        prefix: '/api',
        query_parameters: [{ name: 'tenant', string_match: { exact: 'authorized' } }],
      },
      route: { cluster: 'authorized', prefix_rewrite: '/authorized' },
    },
    { match: { prefix: '/api' }, route: { cluster: 'backend', prefix_rewrite: '/default' } },
  ];
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp(listener.port, '/api?limit=2');
    assert.equal(response.status, 200);
    assert.equal(response.body, 'authorized');
    assert.deepEqual(defaultRequests, []);
    assert.deepEqual(authorizedRequests, ['/authorized?tenant=authorized']);
  } finally {
    await proxy.stop();
    await close(auth);
    await close(defaultBackend);
    await close(authorizedBackend);
  }
});

test('gRPC external authorization rejects a cluster that is not configured for HTTP/2', () => {
  const bootstrap = httpBootstrap(19000);
  addCluster(bootstrap, 'authz', 19001);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.ext_authz',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz',
      grpc_service: { envoy_grpc: { cluster_name: 'authz' } },
    },
  });
  assert.throws(() => normalizeBootstrap(bootstrap), /external authorization gRPC service cluster authz must use HTTP\/2/);
});

test('HTTP external authorization uses status_on_error for authorization service 5xx responses', async () => {
  const auth = createHttpServer((_request, response) => {
    response.writeHead(503);
    response.end('service unavailable');
  });
  const authPort = await start(auth);
  const backend = createHttpServer((_request, response) => {
    response.writeHead(200);
    response.end('backend');
  });
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'authz', authPort);
  bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift(
    extAuthzHttpFilter(authPort, { failure_mode_allow: false, status_on_error: { code: 418 } }),
  );
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp(listener.port, '/api');
    assert.equal(response.status, 418);
    assert.equal(response.body, '');
  } finally {
    await proxy.stop();
    await close(auth);
    await close(backend);
  }
});

test('per-route external authorization disablement skips the service call', async () => {
  let authorizationCalls = 0;
  const auth = createHttpServer((_request, response) => {
    authorizationCalls += 1;
    response.writeHead(403);
    response.end('denied');
  });
  const authPort = await start(auth);
  const backend = createHttpServer((_request, response) => {
    response.writeHead(200);
    response.end('backend');
  });
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'authz', authPort);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(extAuthzHttpFilter(authPort));
  const route = hcm.route_config.virtual_hosts[0].routes.find((entry) => entry.match.prefix === '/api');
  route.typed_per_filter_config = {
    'envoy.filters.http.ext_authz': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute',
      disabled: true,
    },
  };
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp(listener.port, '/api?limit=2', { method: 'POST', body: 'hello' });
    assert.equal(response.status, 200);
    assert.equal(response.body, 'backend');
    assert.equal(authorizationCalls, 0);
  } finally {
    await proxy.stop();
    await close(auth);
    await close(backend);
  }
});

test('external authorization clears the route cache for configured request-header mutations', async () => {
  const auth = createHttpServer((_request, response) => {
    response.writeHead(200, { 'x-route': 'authorized' });
    response.end();
  });
  const authPort = await start(auth);
  const defaultRequests = [];
  const defaultBackend = createHttpServer((request, response) => {
    defaultRequests.push(request.url);
    response.writeHead(200);
    response.end('default');
  });
  const defaultPort = await start(defaultBackend);
  const authorizedRequests = [];
  const authorizedBackend = createHttpServer((request, response) => {
    authorizedRequests.push(request.url);
    response.writeHead(200);
    response.end('authorized');
  });
  const authorizedPort = await start(authorizedBackend);
  const cases = [
    { clearRouteCache: false, clearRouteCacheHeaders: [], status: 403 },
    { clearRouteCache: true, clearRouteCacheHeaders: ['x-other'], status: 403 },
    { clearRouteCache: true, clearRouteCacheHeaders: ['X-Route'], status: 200 },
  ];

  try {
    for (const scenario of cases) {
      const bootstrap = httpBootstrap(defaultPort);
      addCluster(bootstrap, 'authz', authPort);
      addCluster(bootstrap, 'authorized', authorizedPort);
      const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
      const authFilter = extAuthzHttpFilter(authPort);
      authFilter.typed_config.clear_route_cache = scenario.clearRouteCache;
      authFilter.typed_config.clear_route_cache_headers = scenario.clearRouteCacheHeaders;
      authFilter.typed_config.http_service.authorization_response.allowed_upstream_headers = {
        patterns: [{ exact: 'x-route' }],
      };
      hcm.http_filters.unshift(authFilter);
      hcm.http_filters.splice(1, 0, {
        name: 'envoy.filters.http.rbac',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC',
          rules: {
            action: 'DENY',
            policies: { deny: { permissions: [{ any: true }], principals: [{ any: true }] } },
          },
        },
      });
      hcm.route_config.virtual_hosts[0].routes = [
        {
          match: {
            prefix: '/api',
            headers: [{ name: 'x-route', string_match: { exact: 'authorized' } }],
          },
          route: { cluster: 'authorized' },
          typed_per_filter_config: {
            'envoy.filters.http.rbac': {
              '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
              disabled: true,
            },
          },
        },
        { match: { prefix: '/api' }, route: { cluster: 'backend' } },
      ];
      const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
      try {
        const [listener] = await proxy.start();
        const response = await sendHttp(listener.port, '/api', { headers: { 'x-route': 'original' } });
        assert.equal(response.status, scenario.status);
        assert.equal(response.body, scenario.status === 200 ? 'authorized' : 'RBAC: access denied');
      } finally {
        await proxy.stop();
      }
    }
    assert.deepEqual(defaultRequests, []);
    assert.equal(authorizedRequests.length, 1);
  } finally {
    await close(auth);
    await close(defaultBackend);
    await close(authorizedBackend);
  }
});
