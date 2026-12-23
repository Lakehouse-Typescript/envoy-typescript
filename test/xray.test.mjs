import assert from 'node:assert/strict';
import test from 'node:test';
import { createHttpTraceContext } from '../dist/tracing.js';
import {
  createXRayTraceId,
  encodeXRayDaemonMessage,
  parseXRaySamplingManifest,
  parseXRayTraceContext,
  XRaySamplingStrategy,
  xRayTraceHeader,
} from '../dist/xray.js';

test('parses X-Ray local sampling manifests and applies first-match fixed targets', () => {
  const strategy = new XRaySamplingStrategy(parseXRaySamplingManifest(JSON.stringify({
    version: 2,
    default: { fixed_target: 0, rate: 0 },
    rules: [
      { host: 'api.*.test', http_method: 'GET', url_path: '/health?', fixed_target: 1, rate: 0 },
      { host: 'api.example.test', fixed_target: 0, rate: 0 },
    ],
  })));

  assert.equal(strategy.shouldSample('api.example.test', 'GET', '/healthz', 100), true);
  assert.equal(strategy.shouldSample('api.example.test', 'GET', '/healthz', 200), false);
  assert.equal(strategy.shouldSample('api.example.test', 'POST', '/healthz', 300), false);
  assert.equal(strategy.shouldSample('api.example.test', 'GET', '/healthz', 1_101), true);
});

test('uses the default X-Ray rule for manifests Envoy falls back from', () => {
  const manifest = parseXRaySamplingManifest('{"version":1}');
  assert.deepEqual(manifest, {
    defaultRule: { fixedTarget: 1, rate: 0.05 },
    rules: [],
  });
  const strategy = new XRaySamplingStrategy(manifest);
  assert.equal(strategy.shouldSample('api.example.test', 'GET', '/', 20), true);
});

test('parses and injects X-Ray trace context', () => {
  const traceId = '1-58406cf0-a006649127e371903a2de979';
  const parentId = '53995c3f42cd8ad8';
  const parsed = parseXRayTraceContext({ 'x-amzn-trace-id': `Root=${traceId};Parent=${parentId};Sampled=1;Lineage=ignored` });
  assert.ok(parsed);
  assert.equal(parsed.traceId.toString('hex'), '58406cf0a006649127e371903a2de979');
  assert.equal(parsed.parentSpanId.toString('hex'), parentId);
  assert.equal(parsed.sampled, true);
  assert.equal(parseXRayTraceContext({ 'x-amzn-trace-id': 'Root=invalid;Sampled=1' }), undefined);

  const context = createHttpTraceContext(undefined, undefined, false);
  context.traceId = parsed.traceId;
  context.parentSpanId = parsed.parentSpanId;
  context.sampled = parsed.sampled;
  assert.equal(xRayTraceHeader(context), `Root=${traceId};Parent=${context.spanId.toString('hex')};Sampled=1`);
  assert.match(createXRayTraceId(1_700_000_000_000).toString('hex'), /^6553f100[0-9a-f]{24}$/);
});

test('encodes an X-Ray daemon message with segment fields and typed annotations', () => {
  const context = createHttpTraceContext(undefined, undefined, true);
  context.traceId = Buffer.from('58406cf0a006649127e371903a2de979', 'hex');
  context.parentSpanId = Buffer.from('53995c3f42cd8ad8', 'hex');
  const message = encodeXRayDaemonMessage(context, {
    serviceName: 'edge-gateway',
    operation: 'ingress',
    spanKind: 'server',
    method: 'POST',
    path: '/orders',
    originalUrl: '/orders?expand=true',
    scheme: 'https',
    authority: 'api.example.test',
    protocol: '1.1',
    statusCode: 503,
    peerAddress: '192.0.2.10',
    userAgent: 'test-client',
    requestContentLength: 12,
    responseContentLength: 32,
    customTags: [
      { name: 'attempt', value: '2', valueType: 'int' },
      { name: 'cache_hit', value: 'false', valueType: 'bool' },
    ],
    durationNs: 2_000_000n,
  }, {
    segmentName: 'edge-gateway',
    origin: 'AWS::AppMesh::Proxy',
    aws: { region: 'eu-central-1' },
    forwardedFor: '198.51.100.8, 192.0.2.10',
  });
  const [header, json] = message.toString().split('\n');
  assert.deepEqual(JSON.parse(header), { format: 'json', version: 1 });
  const segment = JSON.parse(json);
  assert.equal(segment.trace_id, '1-58406cf0-a006649127e371903a2de979');
  assert.equal(segment.parent_id, '53995c3f42cd8ad8');
  assert.equal(segment.name, 'edge-gateway');
  assert.equal(segment.origin, 'AWS::AppMesh::Proxy');
  assert.equal(segment.fault, true);
  assert.deepEqual(segment.aws, { region: 'eu-central-1' });
  assert.equal(segment.http.request.url, 'https://api.example.test/orders?expand=true');
  assert.equal(segment.http.request.client_ip, '198.51.100.8');
  assert.equal(segment.http.request.x_forwarded_for, true);
  assert.equal(segment.http.request.content_length, 12);
  assert.equal(segment.http.response.content_length, 32);
  assert.equal(segment.annotations.attempt, 2);
  assert.equal(segment.annotations.cache_hit, false);
  assert.equal(segment.annotations.direction, 'ingress');
});

test('encodes upstream X-Ray spans as subsegments', () => {
  const context = createHttpTraceContext(undefined, undefined, true);
  context.parentSpanId = Buffer.from('53995c3f42cd8ad8', 'hex');
  const message = encodeXRayDaemonMessage(context, {
    serviceName: 'edge-gateway',
    operation: 'router backend egress',
    spanKind: 'client',
    method: 'GET',
    path: '/health',
    scheme: 'http',
    authority: 'backend.example.test',
    protocol: '1.1',
    statusCode: 200,
    durationNs: 1_000_000n,
  }, { segmentName: 'edge-gateway' });
  const segment = JSON.parse(message.toString().split('\n')[1]);
  assert.equal(segment.type, 'subsegment');
  assert.equal(segment.name, 'router backend egress');
  assert.equal(segment.parent_id, '53995c3f42cd8ad8');
  assert.equal(segment.annotations.direction, 'egress');
});
