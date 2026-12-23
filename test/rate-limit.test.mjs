import assert from 'node:assert/strict';
import { once } from 'node:events';
import { request as httpRequest, createServer as createHttpServer } from 'node:http';
import { createServer as createHttp2Server } from 'node:http2';
import test from 'node:test';
import { normalizeBootstrap } from '../dist/config.js';
import { EnvoyProxy } from '../dist/proxy.js';
import { decodeRateLimitResponse } from '../dist/rate-limit.js';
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

function rateLimitFilter(config = {}) {
  return {
    name: 'envoy.filters.http.ratelimit',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit',
      domain: 'api',
      rate_limit_service: {
        grpc_service: { envoy_grpc: { cluster_name: 'ratelimit' } },
      },
      ...config,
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
  return Buffer.from([...bytes, Number(remaining)]);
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

function readVarint(bytes, start) {
  let value = 0n;
  let shift = 0n;
  let offset = start;
  while (offset < bytes.length) {
    const byte = bytes[offset++];
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: Number(value), offset };
    shift += 7n;
  }
  throw new Error('truncated protobuf varint');
}

function readFields(bytes) {
  const fields = [];
  let offset = 0;
  while (offset < bytes.length) {
    const tag = readVarint(bytes, offset);
    offset = tag.offset;
    const number = tag.value >>> 3;
    const wireType = tag.value & 7;
    if (wireType === 0) {
      const value = readVarint(bytes, offset);
      offset = value.offset;
      fields.push({ number, wireType, value: value.value });
    } else if (wireType === 2) {
      const length = readVarint(bytes, offset);
      offset = length.offset;
      const end = offset + length.value;
      fields.push({ number, wireType, bytes: bytes.subarray(offset, end) });
      offset = end;
    } else {
      throw new Error(`unsupported protobuf wire type ${wireType}`);
    }
  }
  return fields;
}

function decodeRateLimitRequest(frame) {
  assert.equal(frame[0], 0);
  assert.equal(frame.readUInt32BE(1), frame.length - 5);
  const fields = readFields(frame.subarray(5));
  const decodedDescriptors = fields.filter((field) => field.number === 2).map((field) => {
    const descriptorFields = readFields(field.bytes);
    const entries = descriptorFields.filter((entry) => entry.number === 1).map((entry) => {
      const entryFields = readFields(entry.bytes);
      return {
        key: entryFields.find((value) => value.number === 1).bytes.toString(),
        value: entryFields.find((value) => value.number === 2).bytes.toString(),
      };
    });
    const limitField = descriptorFields.find((entry) => entry.number === 2);
    const hitsAddendField = descriptorFields.find((entry) => entry.number === 3);
    const negativeHitsField = descriptorFields.find((entry) => entry.number === 4);
    const limit = limitField === undefined ? undefined : readFields(limitField.bytes);
    const hitsAddend = hitsAddendField === undefined ? undefined : readFields(hitsAddendField.bytes);
    const units = ['UNKNOWN', 'SECOND', 'MINUTE', 'HOUR', 'DAY', 'MONTH', 'YEAR'];
    return {
      entries,
      ...(limit === undefined ? {} : {
        limit: {
          requestsPerUnit: limit.find((entry) => entry.number === 1)?.value,
          unit: units[limit.find((entry) => entry.number === 2)?.value ?? 0],
        },
      }),
      ...(hitsAddend === undefined ? {} : { hitsAddend: hitsAddend.find((entry) => entry.number === 1)?.value }),
      ...(negativeHitsField?.value === 1 ? { isNegativeHits: true } : {}),
    };
  });
  return {
    domain: fields.find((field) => field.number === 1)?.bytes.toString(),
    descriptors: decodedDescriptors,
    hitsAddend: fields.find((field) => field.number === 3)?.value,
  };
}

function encodeHeader(name, value) {
  return Buffer.concat([encodeStringField(1, name), encodeStringField(2, value)]);
}

function encodeRateLimitStatus({ code = 1, remaining = 5, resetSeconds = 2, limit = 10, name = 'burst' } = {}) {
  const currentLimit = Buffer.concat([
    encodeVarintField(1, limit),
    encodeVarintField(2, 1),
    encodeStringField(3, name),
    encodeBytesField(4, encodeVarintField(1, 1)),
  ]);
  const duration = encodeVarintField(1, resetSeconds);
  return Buffer.concat([
    encodeVarintField(1, code),
    encodeBytesField(2, currentLimit),
    encodeVarintField(3, remaining),
    encodeBytesField(4, duration),
  ]);
}

function encodeStruct(values) {
  return Buffer.concat(Object.entries(values).map(([key, value]) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, key),
    encodeBytesField(2, encodeStringField(3, String(value))),
  ]))));
}

function encodeRateLimitResponse({
  code = 1,
  statuses = [],
  responseHeaders = [],
  requestHeaders = [],
  body = '',
  metadata,
} = {}) {
  const fields = [encodeVarintField(1, code)];
  fields.push(...statuses.map((status) => encodeBytesField(2, encodeRateLimitStatus(status))));
  fields.push(...responseHeaders.map(([name, value]) => encodeBytesField(3, encodeHeader(name, value))));
  fields.push(...requestHeaders.map(([name, value]) => encodeBytesField(4, encodeHeader(name, value))));
  if (body.length > 0) fields.push(encodeBytesField(5, Buffer.from(body)));
  if (metadata !== undefined) fields.push(encodeBytesField(6, encodeStruct(metadata)));
  return Buffer.concat(fields);
}

test('decodes the last duration field values in rate-limit status messages', () => {
  const duration = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(1, 2),
    encodeVarintField(2, 750_000_000),
    encodeVarintField(2, 1_000_000),
  ]);
  const status = encodeBytesField(4, duration);
  const response = decodeRateLimitResponse(encodeBytesField(2, status));
  assert.equal(response.statuses[0].durationUntilResetMs, 2_001);
});

function startRateLimitServer(handler) {
  const requests = [];
  const server = createHttp2Server();
  server.on('stream', (stream, headers) => {
    const chunks = [];
    stream.on('data', (chunk) => chunks.push(chunk));
    stream.on('end', () => {
      const request = decodeRateLimitRequest(Buffer.concat(chunks));
      requests.push({ request, headers });
      const result = handler(request, requests.length);
      stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
      stream.on('wantTrailers', () => stream.sendTrailers({ 'grpc-status': String(result.grpcStatus ?? 0) }));
      stream.end(encodeGrpcFrame(result.body ?? encodeRateLimitResponse()));
    });
  });
  return { server, requests };
}

async function waitFor(predicate, timeoutMs = 1_000) {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) throw new Error('condition did not become true before timeout');
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function routeDescriptor(value, { applyOnStreamDone = false, hitsAddend, limit, xRateLimitOption } = {}) {
  return {
    ...(applyOnStreamDone ? { apply_on_stream_done: true } : {}),
    actions: [{ generic_key: { descriptor_key: 'phase', descriptor_value: value } }],
    ...(hitsAddend === undefined ? {} : { hits_addend: hitsAddend }),
    ...(limit === undefined ? {} : { limit }),
    ...(xRateLimitOption === undefined ? {} : { x_ratelimit_option: xRateLimitOption }),
  };
}

function responseMetadataFilter() {
  return {
    name: 'envoy.filters.http.header_mutation',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation',
      mutations: {
        response_mutations: [{
          append: {
            header: {
              key: 'x-upstream-metadata',
              value: '%DYNAMIC_METADATA(envoy.filters.http.ratelimit:quota)%',
            },
          },
        }],
      },
    },
  };
}

test('calls the global gRPC rate-limit service and applies decisions, metadata, and headers', async () => {
  const rateLimit = startRateLimitServer((_request, index) => index === 1
    ? {
      body: encodeRateLimitResponse({
        code: 1,
        statuses: [{ code: 1, remaining: 4, resetSeconds: 2 }],
        responseHeaders: [['x-rate-service', 'ready']],
        requestHeaders: [['x-rate-identity', 'tenant-1']],
        metadata: { quota: 'gold' },
      }),
    }
    : {
      body: encodeRateLimitResponse({
        code: 2,
        statuses: [{ code: 2, remaining: 0, resetSeconds: 2 }],
        responseHeaders: [
          ['x-rate-service', 'limited'],
          ['content-type', 'application/problem+json'],
        ],
        body: 'slow down',
      }),
    });
  const rateLimitPort = await start(rateLimit.server);
  const backendRequests = [];
  const backend = createHttpServer((request, response) => {
    backendRequests.push(request.headers);
    response.writeHead(200, { 'x-backend': 'ok' });
    response.end('allowed');
  });
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'ratelimit', rateLimitPort, true);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(rateLimitFilter({
    timeout: '0.200s',
    enable_x_ratelimit_headers: 'DRAFT_VERSION_03',
    enable_retry_after_header: true,
    response_headers_to_add: [{ header: { key: 'x-rate-configured', value: 'yes' } }],
    rate_limit_service: {
      grpc_service: {
        envoy_grpc: { cluster_name: 'ratelimit' },
        initial_metadata: [
          { key: 'x-rate-client', value: 'first' },
          { key: 'x-rate-client', value: 'second' },
        ],
      },
    },
  }), responseMetadataFilter());
  const route = hcm.route_config.virtual_hosts[0].routes[1];
  route.route.rate_limits = [{
    actions: [{ request_headers: { header_name: 'x-tenant', descriptor_key: 'tenant' } }],
  }];
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const allowed = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-tenant': 'acme' },
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body, 'allowed');
    assert.equal(allowed.headers['x-rate-service'], 'ready');
    assert.equal(allowed.headers['x-rate-configured'], undefined);
    assert.equal(allowed.headers['x-ratelimit-limit'], '10, 10;w=1;name="burst"');
    assert.equal(allowed.headers['x-ratelimit-remaining'], '4');
    assert.equal(allowed.headers['x-ratelimit-reset'], '2');
    assert.equal(allowed.headers['x-upstream-metadata'], 'gold');
    assert.equal(backendRequests[0]['x-rate-identity'], 'tenant-1');
    assert.equal(rateLimit.requests[0].headers[':path'], '/envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit');
    assert.equal(rateLimit.requests[0].headers['x-rate-client'], 'first, second');
    assert.equal(rateLimit.requests[0].request.domain, 'api');
    assert.deepEqual(rateLimit.requests[0].request.descriptors, [{
      entries: [{ key: 'tenant', value: 'acme' }],
    }]);

    const limited = await sendHttp(listener.port, '/api?limit=2', {
      method: 'POST',
      headers: { 'x-tenant': 'acme' },
    });
    assert.equal(limited.status, 429);
    assert.equal(limited.body, 'slow down');
    assert.equal(limited.headers['x-envoy-ratelimited'], 'true');
    assert.equal(limited.headers['x-rate-service'], 'limited');
    assert.equal(limited.headers['content-type'], 'application/problem+json');
    assert.equal(limited.headers['x-rate-configured'], 'yes');
    assert.equal(limited.headers['retry-after'], '2');
    assert.equal(limited.headers['x-ratelimit-remaining'], '0');
    assert.equal(backendRequests.length, 1);
    assert.equal(proxy.counters.get('http.ingress.ratelimit.over_limit'), 1);
  } finally {
    await proxy.stop();
    await close(rateLimit.server);
    await close(backend);
  }
});

test('selects route and virtual-host policies and resolves per-route domain options', async () => {
  const rateLimit = startRateLimitServer(() => ({ body: encodeRateLimitResponse() }));
  const rateLimitPort = await start(rateLimit.server);
  const backend = createHttpServer((_request, response) => response.end('ok'));
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'ratelimit', rateLimitPort, true);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(rateLimitFilter());
  hcm.route_config.virtual_hosts[0].rate_limits = [routeDescriptor('vhost')];
  const route = hcm.route_config.virtual_hosts[0].routes[1];
  route.route.rate_limits = [routeDescriptor('route')];
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    await sendHttp(listener.port, '/api?limit=2', { method: 'POST' });
    route.typed_per_filter_config = {
      'envoy.filters.http.ratelimit': {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute',
        vh_rate_limits: 'INCLUDE',
        domain: 'per-route',
      },
    };
    await proxy.updateConfig(normalizeBootstrap(bootstrap));
    await sendHttp(listener.port, '/api?limit=2', { method: 'POST' });
    assert.equal(rateLimit.requests[0].request.domain, 'api');
    assert.deepEqual(rateLimit.requests[0].request.descriptors, [{ entries: [{ key: 'phase', value: 'route' }] }]);
    assert.equal(rateLimit.requests[1].request.domain, 'per-route');
    assert.deepEqual(rateLimit.requests[1].request.descriptors, [
      { entries: [{ key: 'phase', value: 'route' }] },
      { entries: [{ key: 'phase', value: 'vhost' }] },
    ]);
  } finally {
    await proxy.stop();
    await close(rateLimit.server);
    await close(backend);
  }
});

test('sends apply_on_stream_done policies with final response headers and formatted hits', async () => {
  const rateLimit = startRateLimitServer(() => ({ body: encodeRateLimitResponse() }));
  const rateLimitPort = await start(rateLimit.server);
  const backend = createHttpServer((_request, response) => {
    response.writeHead(200, { 'x-backend-count': '3' });
    response.end('done');
  });
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'ratelimit', rateLimitPort, true);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(rateLimitFilter());
  hcm.route_config.virtual_hosts[0].routes[1].typed_per_filter_config = {
    'envoy.filters.http.ratelimit': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute',
      rate_limits: [
        routeDescriptor('request'),
        routeDescriptor('response', { applyOnStreamDone: true, hitsAddend: { format: '%RESP(x-backend-count)%' } }),
      ],
    },
  };
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp(listener.port, '/api?limit=2', { method: 'POST' });
    assert.equal(response.status, 200);
    await waitFor(() => rateLimit.requests.length === 2);
    assert.deepEqual(rateLimit.requests.map(({ request }) => request.descriptors), [
      [{ entries: [{ key: 'phase', value: 'request' }] }],
      [{ entries: [{ key: 'phase', value: 'response' }], hitsAddend: 3 }],
    ]);
    assert.equal(rateLimit.requests[0].request.hitsAddend, undefined);
    assert.equal(rateLimit.requests[1].request.hitsAddend, undefined);
    assert.equal(rateLimit.requests[1].request.descriptors[0].hitsAddend, 3);
  } finally {
    await proxy.stop();
    await close(rateLimit.server);
    await close(backend);
  }
});

test('sends request and descriptor hits addends with static and metadata rate-limit overrides', async () => {
  const rateLimit = startRateLimitServer(() => ({
    body: encodeRateLimitResponse({
      statuses: [
        { code: 1, remaining: 5, limit: 10, name: 'burst' },
        { code: 1, remaining: 2, limit: 30, name: 'daily' },
      ],
    }),
  }));
  const rateLimitPort = await start(rateLimit.server);
  const backend = createHttpServer((_request, response) => response.end('ok'));
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'ratelimit', rateLimitPort, true);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(
    {
      name: 'envoy.filters.http.set_metadata',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.set_metadata.v3.Config',
        metadata: [{
          metadata_namespace: 'envoy.billing',
          value: { quota: { requests_per_unit: 7, unit: 'HOUR' } },
        }],
      },
    },
    {
      name: 'envoy.filters.http.set_filter_state',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config',
        on_request_headers: [{
          object_key: 'envoy.ratelimit.hits_addend',
          factory_key: 'envoy.string',
          format_string: { text_format_source: { inline_string: '7' } },
        }],
      },
    },
    rateLimitFilter({ timeout: '0.200s', enable_x_ratelimit_headers: 'OFF' }),
  );
  hcm.route_config.virtual_hosts[0].routes[1].typed_per_filter_config = {
    'envoy.filters.http.ratelimit': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute',
      rate_limits: [
        routeDescriptor('static', {
          hitsAddend: { number: { value: 3 }, is_negative_hits: true },
          limit: { rate_limit: { requests_per_unit: 20, unit: 'MINUTE' } },
          xRateLimitOption: 'OFF',
        }),
        routeDescriptor('dynamic', {
          limit: {
            dynamic_metadata: {
              metadata_key: { key: 'envoy.billing', path: [{ key: 'quota' }] },
            },
          },
          xRateLimitOption: 'DRAFT_VERSION_03',
        }),
      ],
    },
  };
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp(listener.port, '/api?limit=2', { method: 'POST' });
    assert.equal(response.status, 200);
    assert.equal(rateLimit.requests[0].request.hitsAddend, 7);
    assert.deepEqual(rateLimit.requests[0].request.descriptors, [
      {
        entries: [{ key: 'phase', value: 'static' }],
        limit: { requestsPerUnit: 20, unit: 'MINUTE' },
        hitsAddend: 3,
        isNegativeHits: true,
      },
      {
        entries: [{ key: 'phase', value: 'dynamic' }],
        limit: { requestsPerUnit: 7, unit: 'HOUR' },
      },
    ]);
    assert.equal(response.headers['x-ratelimit-limit'], '30, 30;w=1;name="daily"');
    assert.equal(response.headers['x-ratelimit-remaining'], '2');
  } finally {
    await proxy.stop();
    await close(rateLimit.server);
    await close(backend);
  }
});

test('treats malformed rate-limit service headers as service failures', async () => {
  const rateLimit = startRateLimitServer(() => ({
    body: encodeRateLimitResponse({ responseHeaders: [['x-invalid', 'line\nbreak']] }),
  }));
  const rateLimitPort = await start(rateLimit.server);
  let backendRequests = 0;
  const backend = createHttpServer((_request, response) => {
    backendRequests += 1;
    response.end('ok');
  });
  const backendPort = await start(backend);
  const proxies = [];
  try {
    const openBootstrap = httpBootstrap(backendPort);
    addCluster(openBootstrap, 'ratelimit', rateLimitPort, true);
    const openHcm = openBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    openHcm.http_filters.unshift(rateLimitFilter({ stat_prefix: 'bad-open' }));
    openHcm.route_config.virtual_hosts[0].routes[1].route.rate_limits = [routeDescriptor('request')];
    const openProxy = new EnvoyProxy(normalizeBootstrap(openBootstrap));
    proxies.push(openProxy);
    const [openListener] = await openProxy.start();
    const openResponse = await sendHttp(openListener.port, '/api?limit=2', { method: 'POST' });
    assert.equal(openResponse.status, 200);
    assert.equal(openResponse.headers['x-invalid'], undefined);
    assert.equal(openProxy.counters.get('http.ingress.ratelimit.bad-open.failure_mode_allowed'), 1);

    const closedBootstrap = httpBootstrap(backendPort);
    addCluster(closedBootstrap, 'ratelimit', rateLimitPort, true);
    const closedHcm = closedBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    closedHcm.http_filters.unshift(rateLimitFilter({
      stat_prefix: 'bad-closed',
      failure_mode_deny: true,
      status_on_error: { code: 503 },
    }));
    closedHcm.route_config.virtual_hosts[0].routes[1].route.rate_limits = [routeDescriptor('request')];
    const closedProxy = new EnvoyProxy(normalizeBootstrap(closedBootstrap));
    proxies.push(closedProxy);
    const [closedListener] = await closedProxy.start();
    const closedResponse = await sendHttp(closedListener.port, '/api?limit=2', { method: 'POST' });
    assert.equal(closedResponse.status, 503);
    assert.equal(backendRequests, 1);
    assert.equal(closedProxy.counters.get('http.ingress.ratelimit.bad-closed.error'), 1);
  } finally {
    for (const proxy of proxies) await proxy.stop();
    await close(rateLimit.server);
    await close(backend);
  }
});

test('adds x-envoy-ratelimited for shadow over-limit responses', async () => {
  const rateLimit = startRateLimitServer(() => ({
    body: encodeRateLimitResponse({ code: 2, statuses: [{ code: 2, remaining: 0 }] }),
  }));
  const rateLimitPort = await start(rateLimit.server);
  const backend = createHttpServer((_request, response) => response.end('upstream response'));
  const backendPort = await start(backend);
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'ratelimit', rateLimitPort, true);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(rateLimitFilter({
    timeout: '0.200s',
    filter_enforced: { default_value: { numerator: 0, denominator: 'HUNDRED' } },
  }));
  hcm.route_config.virtual_hosts[0].routes[1].route.rate_limits = [routeDescriptor('request')];
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp(listener.port, '/api?limit=2', { method: 'POST' });
    assert.equal(response.status, 200);
    assert.equal(response.body, 'upstream response');
    assert.equal(response.headers['x-envoy-ratelimited'], 'true');
    assert.equal(proxy.counters.get('http.ingress.ratelimit.shadow_over_limit'), 1);
  } finally {
    await proxy.stop();
    await close(rateLimit.server);
    await close(backend);
  }
});

test('honors failure mode allow and deny for rate-limit service errors', async () => {
  const rateLimit = startRateLimitServer(() => ({ grpcStatus: 13, body: Buffer.alloc(0) }));
  const rateLimitPort = await start(rateLimit.server);
  let backendRequests = 0;
  const backend = createHttpServer((_request, response) => {
    backendRequests += 1;
    response.end('ok');
  });
  const backendPort = await start(backend);
  const proxies = [];
  try {
    const openBootstrap = httpBootstrap(backendPort);
    addCluster(openBootstrap, 'ratelimit', rateLimitPort, true);
    const openHcm = openBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    openHcm.http_filters.unshift(rateLimitFilter({ stat_prefix: 'open' }));
    openHcm.route_config.virtual_hosts[0].routes[1].route.rate_limits = [routeDescriptor('request')];
    const openProxy = new EnvoyProxy(normalizeBootstrap(openBootstrap));
    proxies.push(openProxy);
    const [openListener] = await openProxy.start();
    const openResponse = await sendHttp(openListener.port, '/api?limit=2', { method: 'POST' });
    assert.equal(openResponse.status, 200);
    assert.equal(openProxy.counters.get('http.ingress.ratelimit.open.failure_mode_allowed'), 1);

    const closedBootstrap = httpBootstrap(backendPort);
    addCluster(closedBootstrap, 'ratelimit', rateLimitPort, true);
    const closedHcm = closedBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    closedHcm.http_filters.unshift(rateLimitFilter({
      stat_prefix: 'closed',
      failure_mode_deny: true,
      status_on_error: { code: 503 },
    }));
    closedHcm.route_config.virtual_hosts[0].routes[1].route.rate_limits = [routeDescriptor('request')];
    const closedProxy = new EnvoyProxy(normalizeBootstrap(closedBootstrap));
    proxies.push(closedProxy);
    const [closedListener] = await closedProxy.start();
    const closedResponse = await sendHttp(closedListener.port, '/api?limit=2', { method: 'POST' });
    assert.equal(closedResponse.status, 503);
    assert.equal(backendRequests, 1);
    assert.equal(closedProxy.counters.get('http.ingress.ratelimit.closed.error'), 1);
  } finally {
    for (const proxy of proxies) await proxy.stop();
    await close(rateLimit.server);
    await close(backend);
  }
});
