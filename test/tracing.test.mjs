import assert from 'node:assert/strict';
import test from 'node:test';
import { b3TraceHeaders, createChildHttpTraceContext, createHttpTraceContext, datadogTraceHeaders, datadogTraceState, encodeDatadogTraceExportRequest, encodeOtlpTraceExportRequest, encodeZipkinTraceExportRequest, parseB3TraceContext, parseDatadogTraceContext, parseTraceParent, parseTraceState, traceParentHeader, traceSamplingValue } from '../dist/tracing.js';

function decodeWireVarint(bytes, start) {
  let value = 0n;
  let shift = 0n;
  let offset = start;
  while (offset < bytes.length) {
    const current = bytes[offset++];
    value |= BigInt(current & 0x7f) << shift;
    if ((current & 0x80) === 0) return { value, offset };
    shift += 7n;
  }
  throw new Error('truncated protobuf varint');
}

function decodeWireFields(bytes) {
  const fields = [];
  for (let offset = 0; offset < bytes.length;) {
    const tag = decodeWireVarint(bytes, offset);
    offset = tag.offset;
    const fieldNumber = Number(tag.value >> 3n);
    const wireType = Number(tag.value & 7n);
    if (wireType === 0) {
      const decoded = decodeWireVarint(bytes, offset);
      fields.push({ fieldNumber, wireType, value: decoded.value });
      offset = decoded.offset;
    } else if (wireType === 1) {
      fields.push({ fieldNumber, wireType, bytes: bytes.subarray(offset, offset + 8) });
      offset += 8;
    } else if (wireType === 2) {
      const length = decodeWireVarint(bytes, offset);
      offset = length.offset;
      const size = Number(length.value);
      fields.push({ fieldNumber, wireType, bytes: bytes.subarray(offset, offset + size) });
      offset += size;
    } else if (wireType === 5) {
      fields.push({ fieldNumber, wireType, bytes: bytes.subarray(offset, offset + 4) });
      offset += 4;
    } else {
      throw new Error(`unsupported protobuf wire type ${wireType}`);
    }
  }
  return fields;
}

function oneWireField(fields, fieldNumber) {
  return fields.find((field) => field.fieldNumber === fieldNumber);
}

function decodeMessagePack(payload) {
  let offset = 0;
  const take = (count) => {
    const value = payload.subarray(offset, offset + count);
    offset += count;
    if (value.length !== count) throw new Error('truncated MessagePack payload');
    return value;
  };
  const decode = () => {
    const tag = take(1)[0];
    if (tag <= 0x7f) return BigInt(tag);
    if (tag >= 0xe0) return BigInt(tag - 256);
    if ((tag & 0xe0) === 0xa0) return take(tag & 0x1f).toString();
    if ((tag & 0xf0) === 0x90) return Array.from({ length: tag & 0x0f }, decode);
    if ((tag & 0xf0) === 0x80) {
      const value = {};
      for (let index = 0; index < (tag & 0x0f); index += 1) value[decode()] = decode();
      return value;
    }
    if (tag === 0xc2) return false;
    if (tag === 0xc3) return true;
    if (tag === 0xca) return take(4).readFloatBE();
    if (tag === 0xcb) return take(8).readDoubleBE();
    if (tag === 0xcc) return BigInt(take(1).readUInt8());
    if (tag === 0xcd) return BigInt(take(2).readUInt16BE());
    if (tag === 0xce) return BigInt(take(4).readUInt32BE());
    if (tag === 0xcf) return take(8).readBigUInt64BE();
    if (tag === 0xd0) return BigInt(take(1).readInt8());
    if (tag === 0xd1) return BigInt(take(2).readInt16BE());
    if (tag === 0xd2) return BigInt(take(4).readInt32BE());
    if (tag === 0xd3) return take(8).readBigInt64BE();
    if (tag === 0xd9) return take(take(1).readUInt8()).toString();
    if (tag === 0xda) return take(take(2).readUInt16BE()).toString();
    if (tag === 0xdb) return take(take(4).readUInt32BE()).toString();
    if (tag === 0xdc || tag === 0xdd) {
      const length = tag === 0xdc ? take(2).readUInt16BE() : take(4).readUInt32BE();
      return Array.from({ length }, decode);
    }
    if (tag === 0xde || tag === 0xdf) {
      const length = tag === 0xde ? take(2).readUInt16BE() : take(4).readUInt32BE();
      const value = {};
      for (let index = 0; index < length; index += 1) value[decode()] = decode();
      return value;
    }
    throw new Error(`unsupported MessagePack tag 0x${tag.toString(16)}`);
  };
  const value = decode();
  assert.equal(offset, payload.length);
  return value;
}

function decodeOtlpSpanAttributes(payload) {
  const resourceSpans = oneWireField(decodeWireFields(payload), 1).bytes;
  const scopeSpans = oneWireField(decodeWireFields(resourceSpans), 2).bytes;
  const span = oneWireField(decodeWireFields(scopeSpans), 2).bytes;
  return decodeWireFields(span)
    .filter((field) => field.fieldNumber === 9)
    .map(({ bytes }) => {
      const keyValue = decodeWireFields(bytes);
      const name = oneWireField(keyValue, 1).bytes.toString();
      const anyValue = decodeWireFields(oneWireField(keyValue, 2).bytes);
      const value = anyValue[0];
      if (value.wireType === 2) return { name, kind: 'string', value: value.bytes.toString() };
      if (value.wireType === 1) return { name, kind: 'double', value: value.bytes.readDoubleLE(0) };
      if (value.fieldNumber === 2) return { name, kind: 'bool', value: value.value === 1n };
      return { name, kind: 'int', value: BigInt.asIntN(64, value.value) };
    });
}

test('parses W3C traceparent versions and normalizes forwarded context to version 00', () => {
  const traceId = '4bf92f3577b34da6a3ce929d0e0e4736';
  const parentSpanId = '00f067aa0ba902b7';
  const parent = parseTraceParent(`00-${traceId}-${parentSpanId}-09`);
  assert.equal(parent?.traceId.toString('hex'), traceId);
  assert.equal(parent?.parentSpanId.toString('hex'), parentSpanId);
  assert.equal(parent?.sampled, true);

  const futureParent = parseTraceParent(`01-${traceId}-${parentSpanId}-09-extra-fields`);
  assert.equal(futureParent?.traceId.toString('hex'), traceId);
  assert.equal(futureParent?.sampled, true);
  const context = createHttpTraceContext(`01-${traceId}-${parentSpanId}-09-extra-fields`, undefined, true);
  assert.match(traceParentHeader(context), new RegExp(`^00-${traceId}-[0-9a-f]{16}-01$`));

  assert.equal(parseTraceParent(`00-${traceId}-${parentSpanId}-01-extra`), undefined);
  assert.equal(parseTraceParent(`ff-${traceId}-${parentSpanId}-01`), undefined);
  assert.equal(parseTraceParent(`00-${traceId.toUpperCase()}-${parentSpanId}-01`), undefined);
  assert.equal(parseTraceParent(`00-${'0'.repeat(32)}-${parentSpanId}-01`), undefined);
  assert.equal(parseTraceParent(`00-${traceId}-${'0'.repeat(16)}-01`), undefined);
});

test('parses B3 multi and single trace contexts with sampling and debug flags', () => {
  const traceId = '4bf92f3577b34da6a3ce929d0e0e4736';
  const spanId = '00f067aa0ba902b7';
  const parentSpanId = 'b7ad6b7169203331';
  assert.deepEqual(parseB3TraceContext({
    'x-b3-traceid': traceId,
    'x-b3-spanid': spanId,
    'x-b3-parentspanid': parentSpanId,
    'x-b3-sampled': '1',
  }), {
    traceId: Buffer.from(traceId, 'hex'),
    spanId: Buffer.from(spanId, 'hex'),
    parentSpanId: Buffer.from(parentSpanId, 'hex'),
    sampled: true,
  });
  assert.deepEqual(parseB3TraceContext({ b3: `${traceId}-${spanId}-d-${parentSpanId}` }), {
    traceId: Buffer.from(traceId, 'hex'),
    spanId: Buffer.from(spanId, 'hex'),
    parentSpanId: Buffer.from(parentSpanId, 'hex'),
    sampled: true,
    debug: true,
  });
  assert.deepEqual(parseB3TraceContext({ b3: '0' }), { sampled: false });
  assert.deepEqual(parseB3TraceContext({ 'x-b3-flags': '1' }), { sampled: true, debug: true });
  assert.deepEqual(parseB3TraceContext({ 'x-b3-sampled': 'true' }), { sampled: true });
  assert.deepEqual(parseB3TraceContext({ 'x-b3-sampled': 'invalid' }), { sampled: false });
  assert.equal(parseB3TraceContext({ b3: `${traceId}-${spanId}-true` }), undefined);
  assert.equal(parseB3TraceContext({ b3: `${'0'.repeat(32)}-${spanId}-1` }), undefined);
  assert.equal(parseB3TraceContext({ b3: `${traceId}-${'0'.repeat(16)}-1` }), undefined);
  assert.equal(parseB3TraceContext({ 'x-b3-traceid': traceId, 'x-b3-spanid': 'bad' }), undefined);
});

test('parses Datadog decimal IDs, 128-bit tags, origin, and sampling priority', () => {
  const parsed = parseDatadogTraceContext({
    'x-datadog-trace-id': '18364758544493064720',
    'x-datadog-parent-id': '1311768467463790320',
    'x-datadog-sampling-priority': '2',
    'x-datadog-origin': 'rum',
    'x-datadog-tags': '_dd.p.tid=0123456789abcdef,env=prod,_dd.p.usr.id=alice=west,_dd.p.upstream_services=private',
  });
  assert.equal(parsed.traceId.toString('hex'), '0123456789abcdeffedcba9876543210');
  assert.equal(parsed.parentSpanId.toString('hex'), '123456789abcdef0');
  assert.equal(parsed.samplingPriority, 2);
  assert.equal(parsed.origin, 'rum');
  assert.deepEqual(parsed.tags, { '_dd.p.tid': '0123456789abcdef', '_dd.p.usr.id': 'alice=west' });
  const w3cDatadogState = parseDatadogTraceContext({}, 'dd=s:2;o:synthetics;p:0000000000000001;t.dm:-3;t.tid:0123456789abcdef;t.usr.id:alice~west,congo=t61rcWkgMzE');
  assert.equal(w3cDatadogState.samplingPriority, 2);
  assert.equal(w3cDatadogState.origin, 'synthetics');
  assert.deepEqual(w3cDatadogState.tags, {
    '_dd.p.dm': '-3',
    '_dd.p.tid': '0123456789abcdef',
    '_dd.p.usr.id': 'alice=west',
  });
  const rootContext = parseDatadogTraceContext({
    'x-datadog-trace-id': '1',
    'x-datadog-parent-id': '0',
  });
  assert.equal(rootContext.parentSpanId.toString('hex'), '0000000000000000');
  assert.equal(parseDatadogTraceContext({
    'x-datadog-trace-id': '0',
    'x-datadog-parent-id': '1',
  }), undefined);
  assert.equal(parseDatadogTraceContext({
    'x-datadog-trace-id': '18446744073709551616',
    'x-datadog-parent-id': '1',
  }), undefined);
  assert.equal(parseDatadogTraceContext({ 'x-datadog-origin': 'custom-proxy' }).origin, 'custom-proxy');
  assert.equal(parseDatadogTraceContext({}, 'dd=t.tid:0000000000000000'), undefined);
});

test('injects Datadog IDs and sampling metadata without losing 128-bit context', () => {
  const context = createHttpTraceContext(undefined, undefined, true);
  context.traceId = Buffer.from('0123456789abcdeffedcba9876543210', 'hex');
  context.spanId = Buffer.from('123456789abcdef0', 'hex');
  context.samplingPriority = 2;
  context.origin = 'rum';
  context.datadogTags = { env: 'prod', '_dd.p.dm': '-3', '_dd.p.usr.id': 'alice=west' };
  assert.deepEqual(datadogTraceHeaders(context), {
    'x-datadog-trace-id': '18364758544493064720',
    'x-datadog-parent-id': '1311768467463790320',
    'x-datadog-sampling-priority': '2',
    'x-datadog-origin': 'rum',
    'x-datadog-tags': '_dd.p.tid=0123456789abcdef,_dd.p.dm=-3,_dd.p.usr.id=alice=west',
  });
  context.traceState = 'congo=t61rcWkgMzE,dd=s:0;o:old';
  assert.equal(datadogTraceState(context), `dd=s:2;o:rum;p:${context.spanId.toString('hex')};t.dm:-3;t.usr.id:alice~west;t.tid:0123456789abcdef,congo=t61rcWkgMzE`);
});

test('keeps Datadog W3C state within the member limit and retains 128-bit identity', () => {
  const context = createHttpTraceContext(undefined, undefined, true);
  context.traceId = Buffer.from('0123456789abcdeffedcba9876543210', 'hex');
  context.datadogTags = Object.fromEntries(Array.from({ length: 10 }, (_unused, index) => [
    `_dd.p.tag${index}`,
    'x'.repeat(32),
  ]));
  const traceState = datadogTraceState(context);
  const ddMember = traceState.split(',')[0];
  assert.ok(ddMember.length <= 256);
  assert.match(ddMember, /t\.tid:0123456789abcdef/);
});

test('validates and normalizes W3C tracestate lists', () => {
  assert.equal(parseTraceState(' congo=t61rcWkgMzE , , rojo=00f067aa0ba902b7 '), 'congo=t61rcWkgMzE,rojo=00f067aa0ba902b7');
  assert.equal(parseTraceState('tenant@vendor=value'), 'tenant@vendor=value');
  assert.equal(parseTraceState(undefined), undefined);
  assert.equal(parseTraceState(''), undefined);
  assert.equal(parseTraceState('vendor=value, vendor=other'), undefined);
  assert.equal(parseTraceState('vendor=bad,value'), undefined);
  assert.equal(parseTraceState('vendor=bad=value'), undefined);
  assert.equal(parseTraceState('vendor=bad\tvalue'), undefined);
  assert.equal(parseTraceState(Array.from({ length: 33 }, (_, index) => `v${index}=x`).join(',')), undefined);
  assert.equal(parseTraceState(`vendor=${'x'.repeat(511)}`), undefined);
});

test('creates child contexts with a fresh span ID and the active parent context', () => {
  const traceId = '4bf92f3577b34da6a3ce929d0e0e4736';
  const parentSpanId = '00f067aa0ba902b7';
  const parent = createHttpTraceContext(`00-${traceId}-${parentSpanId}-01`, 'congo=t61rcWkgMzE', true);
  const child = createChildHttpTraceContext(parent);
  assert.equal(child.traceId.toString('hex'), traceId);
  assert.equal(child.parentSpanId.toString('hex'), parent.spanId.toString('hex'));
  assert.notEqual(child.spanId.toString('hex'), parent.spanId.toString('hex'));
  assert.equal(child.traceState, parent.traceState);
  assert.equal(child.sampled, parent.sampled);
  assert.equal(traceParentHeader(child), `00-${traceId}-${child.spanId.toString('hex')}-01`);
});

test('creates 64-bit timestamp-prefixed Zipkin trace IDs and propagates B3 headers', () => {
  const beforeSeconds = Math.floor(Date.now() / 1000);
  const context = createHttpTraceContext(undefined, undefined, true, { traceIdBytes: 8, timestampTraceIds: true });
  const afterSeconds = Math.floor(Date.now() / 1000);
  assert.equal(context.traceId.length, 8);
  const timestampSeconds = context.traceId.readUInt32BE(0);
  assert.ok(timestampSeconds >= beforeSeconds && timestampSeconds <= afterSeconds);
  assert.equal(context.spanId.length, 8);
  assert.equal(b3TraceHeaders(context)['x-b3-traceid'], context.traceId.toString('hex'));
  assert.equal(b3TraceHeaders(context)['x-b3-spanid'], context.spanId.toString('hex'));
  assert.equal(b3TraceHeaders(context)['x-b3-sampled'], '1');
  assert.match(traceParentHeader(context), /^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
});

test('uses Envoy-compatible Zipkin root trace and span ID relationships', () => {
  const trace64 = createHttpTraceContext(undefined, undefined, true, { traceIdBytes: 8 });
  assert.equal(trace64.traceId.toString('hex'), trace64.spanId.toString('hex'));

  const trace128 = createHttpTraceContext(undefined, undefined, true, { traceIdBytes: 16 });
  assert.equal(trace128.traceId.subarray(8).toString('hex'), trace128.spanId.toString('hex'));

  const beforeSeconds = Math.floor(Date.now() / 1000);
  const timestamp128 = createHttpTraceContext(undefined, undefined, true, {
    traceIdBytes: 16,
    timestampTraceIds: true,
  });
  const afterSeconds = Math.floor(Date.now() / 1000);
  const timestampSeconds = timestamp128.traceId.readUInt32BE(0);
  assert.ok(timestampSeconds >= beforeSeconds && timestampSeconds <= afterSeconds);
  assert.equal(timestamp128.traceId.subarray(8).toString('hex'), timestamp128.spanId.toString('hex'));
});

test('derives a stable sampling value from a valid request ID', () => {
  const requestId = 'f3a3dc2f-9365-4b7b-bf6d-53f59f9ab23e';
  assert.equal(traceSamplingValue(requestId), traceSamplingValue(requestId));
  assert.ok(traceSamplingValue(requestId) >= 0);
  assert.ok(traceSamplingValue(requestId) < 10_000);
  assert.equal(traceSamplingValue('00002710-9365-4b7b-bf6d-53f59f9ab23e'), 0);
  assert.equal(traceSamplingValue('0000000a-not-a-uuid'), 10);
  assert.equal(traceSamplingValue('not-a-request-id'), undefined);
  assert.equal(traceSamplingValue('0000000g-not-a-uuid'), undefined);
});

test('encodes custom OTLP span attributes with native value types and replacement semantics', () => {
  const context = createHttpTraceContext(undefined, undefined, true);
  const payload = encodeOtlpTraceExportRequest(context, {
    serviceName: 'edge',
    operation: 'ingress',
    method: 'GET',
    path: '/',
    scheme: 'http',
    protocol: '1.1',
    statusCode: 200,
    durationNs: 1n,
    customTags: [
      { name: 'custom.int', value: '-42', valueType: 'int' },
      { name: 'custom.double', value: '3.125', valueType: 'double' },
      { name: 'custom.bool', value: 'false', valueType: 'bool' },
      { name: 'custom.invalid_int', value: 'forty-two', valueType: 'int' },
      { name: 'http.response.status_code', value: 'override', valueType: 'string' },
      { name: 'custom.empty', value: '', valueType: 'string' },
    ],
  });
  const attributes = new Map(decodeOtlpSpanAttributes(payload).map((attribute) => [attribute.name, attribute]));
  assert.deepEqual(attributes.get('custom.int'), { name: 'custom.int', kind: 'int', value: -42n });
  assert.deepEqual(attributes.get('custom.double'), { name: 'custom.double', kind: 'double', value: 3.125 });
  assert.deepEqual(attributes.get('custom.bool'), { name: 'custom.bool', kind: 'bool', value: false });
  assert.deepEqual(attributes.get('custom.invalid_int'), { name: 'custom.invalid_int', kind: 'string', value: 'forty-two' });
  assert.deepEqual(attributes.get('http.response.status_code'), {
    name: 'http.response.status_code',
    kind: 'string',
    value: 'override',
  });
  assert.equal(attributes.has('custom.empty'), false);
});

test('encodes upstream spans as client spans and marks client HTTP errors', () => {
  const parent = createHttpTraceContext(undefined, undefined, true);
  const child = createChildHttpTraceContext(parent);
  const payload = encodeOtlpTraceExportRequest(child, {
    serviceName: 'edge',
    operation: 'router backend egress',
    spanKind: 'client',
    method: 'GET',
    path: '/items',
    scheme: 'http',
    protocol: '1.1',
    statusCode: 404,
    upstreamCluster: 'backend',
    peerAddress: '127.0.0.1:8080',
    retryCount: 1,
    durationNs: 10n,
  });
  const resourceSpans = oneWireField(decodeWireFields(payload), 1).bytes;
  const scopeSpans = oneWireField(decodeWireFields(resourceSpans), 2).bytes;
  const span = decodeWireFields(oneWireField(decodeWireFields(scopeSpans), 2).bytes);
  assert.equal(Number(oneWireField(span, 6).value), 3);
  assert.equal(oneWireField(span, 4).bytes.toString('hex'), parent.spanId.toString('hex'));
  assert.equal(oneWireField(span, 15).bytes !== undefined, true);
  const attributes = new Map(decodeOtlpSpanAttributes(payload).map((attribute) => [attribute.name, attribute]));
  assert.deepEqual(attributes.get('retry.count'), { name: 'retry.count', kind: 'string', value: '1' });
  assert.deepEqual(attributes.get('envoy.upstream_cluster'), {
    name: 'envoy.upstream_cluster',
    kind: 'string',
    value: 'backend',
  });
});

test('encodes Zipkin JSON spans with endpoints, tags, parent IDs, and status errors', () => {
  const context = createHttpTraceContext(undefined, undefined, true);
  context.traceId = Buffer.from('4bf92f3577b34da6a3ce929d0e0e4736', 'hex');
  context.spanId = Buffer.from('00f067aa0ba902b7', 'hex');
  context.parentSpanId = Buffer.from('b7ad6b7169203331', 'hex');
  context.startTimeUnixNano = 1_700_000_000_123_456_000n;
  context.shared = true;
  const payload = encodeZipkinTraceExportRequest(context, {
    serviceName: 'edge-gateway',
    operation: 'GET /items',
    method: 'GET',
    path: '/items',
    originalUrl: '/items?limit=2',
    scheme: 'https',
    authority: 'api.example.test',
    protocol: '1.1',
    statusCode: 503,
    localAddress: '127.0.0.1',
    localPort: 8080,
    remoteAddress: '2001:db8::1',
    peerPort: 55_000,
    durationNs: 1_500_000n,
    customTags: [{ name: 'tenant', value: 'blue', valueType: 'string' }],
  }, 'HTTP_JSON');
  const [span] = JSON.parse(payload.toString());
  assert.equal(span.traceId, context.traceId.toString('hex'));
  assert.equal(span.id, context.spanId.toString('hex'));
  assert.equal(span.parentId, context.parentSpanId.toString('hex'));
  assert.equal(span.kind, 'SERVER');
  assert.equal(span.name, 'get /items');
  assert.equal(span.timestamp, 1_700_000_000_123_456);
  assert.equal(span.duration, 1500);
  assert.deepEqual(span.localEndpoint, { serviceName: 'edge-gateway', ipv4: '127.0.0.1', port: 8080 });
  assert.deepEqual(span.remoteEndpoint, { ipv6: '2001:db8::1', port: 55_000 });
  assert.equal(span.shared, true);
  assert.equal(span.tags['http.url'], 'https://api.example.test/items?limit=2');
  assert.equal(span.tags['http.status_code'], '503');
  assert.equal(span.tags.error, 'true');
  assert.equal(span.tags.tenant, 'blue');
});

test('encodes Zipkin HTTP protobuf ListOfSpans payloads', () => {
  const context = createHttpTraceContext(undefined, undefined, true);
  context.traceId = Buffer.from('4bf92f3577b34da6a3ce929d0e0e4736', 'hex');
  context.spanId = Buffer.from('00f067aa0ba902b7', 'hex');
  const payload = encodeZipkinTraceExportRequest(context, {
    serviceName: 'edge-gateway',
    operation: 'ingress',
    method: 'GET',
    path: '/',
    scheme: 'http',
    protocol: '2.0',
    statusCode: 200,
    localAddress: '2001:db8::1',
    localPort: 8080,
    durationNs: 2_400n,
  }, 'HTTP_PROTO');
  const list = decodeWireFields(payload);
  const span = decodeWireFields(oneWireField(list, 1).bytes);
  assert.equal(oneWireField(span, 1).bytes.toString('hex'), context.traceId.toString('hex'));
  assert.equal(oneWireField(span, 3).bytes.toString('hex'), context.spanId.toString('hex'));
  assert.equal(oneWireField(span, 4).value, 2n);
  assert.equal(oneWireField(span, 5).bytes.toString(), 'ingress');
  const localEndpoint = decodeWireFields(oneWireField(span, 8).bytes);
  assert.equal(oneWireField(localEndpoint, 1).bytes.toString(), 'edge-gateway');
  assert.equal(oneWireField(localEndpoint, 3).bytes.toString('hex'), '20010db8000000000000000000000001');
});

test('encodes Datadog v0.4 MessagePack spans with 128-bit IDs and typed tags', () => {
  const context = createHttpTraceContext(undefined, undefined, true);
  context.traceId = Buffer.from('0123456789abcdeffedcba9876543210', 'hex');
  context.spanId = Buffer.from('123456789abcdef0', 'hex');
  context.parentSpanId = Buffer.from('0fedcba987654321', 'hex');
  context.samplingPriority = 2;
  context.origin = 'rum';
  context.startTimeUnixNano = 1_700_000_000_123_456_789n;
  const payload = encodeDatadogTraceExportRequest(context, {
    serviceName: 'edge-gateway',
    operation: 'GET /items',
    method: 'GET',
    path: '/items',
    originalUrl: '/items?limit=2',
    scheme: 'https',
    authority: 'api.example.test',
    protocol: '1.1',
    statusCode: 503,
    upstreamCluster: 'backend',
    peerAddress: '127.0.0.1:8080',
    retryCount: 1,
    durationNs: 1_500_000n,
    customTags: [
      { name: 'tenant', value: 'blue', valueType: 'string' },
      { name: 'attempt', value: '3', valueType: 'int' },
      { name: 'latency', value: '3.125', valueType: 'double' },
      { name: 'enabled', value: 'false', valueType: 'bool' },
    ],
  });
  const [[span]] = decodeMessagePack(payload);
  assert.equal(span.name, 'envoy.proxy');
  assert.equal(span.service, 'edge-gateway');
  assert.equal(span.resource, 'GET /items');
  assert.equal(span.type, 'web');
  assert.equal(span.start, 1_700_000_000_123_456_789n);
  assert.equal(span.duration, 1_500_000n);
  assert.equal(span.error, 1n);
  assert.equal(span.trace_id, 18_364_758_544_493_064_720n);
  assert.equal(span.span_id, 1_311_768_467_463_790_320n);
  assert.equal(span.parent_id, 1_147_797_409_030_816_545n);
  assert.equal(span.meta['_dd.p.tid'], '0123456789abcdef');
  assert.equal(span.meta['_dd.origin'], 'rum');
  assert.equal(span.meta['http.url'], 'https://api.example.test/items?limit=2');
  assert.equal(span.meta['envoy.upstream_cluster'], 'backend');
  assert.equal(span.meta.tenant, 'blue');
  assert.equal(span.meta.enabled, 'false');
  assert.equal(span.metrics._sampling_priority_v1, 2);
  assert.equal(span.metrics.attempt, 3);
  assert.equal(span.metrics.latency, 3.125);
});
