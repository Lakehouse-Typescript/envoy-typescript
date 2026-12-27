import assert from 'node:assert/strict';
import test from 'node:test';
import {
  calculateOrcaEndpointUtilization,
  calculateOrcaEndpointWeight,
  decodeOrcaLoadReport,
  decodeOrcaLoadReportBase64,
  parseOrcaLoadReportHeaders,
} from '../dist/orca.js';

function encodeVarint(value) {
  let remaining = BigInt(value);
  const output = [];
  while (remaining > 0x7fn) {
    output.push(Number((remaining & 0x7fn) | 0x80n));
    remaining >>= 7n;
  }
  output.push(Number(remaining));
  return Buffer.from(output);
}

function encodeTag(number, wireType) {
  return encodeVarint(BigInt((number << 3) | wireType));
}

function encodeVarintField(number, value) {
  return Buffer.concat([encodeTag(number, 0), encodeVarint(value)]);
}

function encodeDoubleField(number, value) {
  const bytes = Buffer.alloc(8);
  bytes.writeDoubleLE(value);
  return Buffer.concat([encodeTag(number, 1), bytes]);
}

function encodeBytesField(number, value) {
  return Buffer.concat([encodeTag(number, 2), encodeVarint(value.length), value]);
}

function encodeStringField(number, value) {
  return encodeBytesField(number, Buffer.from(value));
}

function encodeMapEntry(key, value) {
  return Buffer.concat([encodeStringField(1, key), encodeDoubleField(2, value)]);
}

function encodeReport(fields) {
  return Buffer.concat(fields);
}

test('decodes ORCA protobuf scalars, maps, uint64 values, and unknown fields', () => {
  const reportBytes = encodeReport([
    encodeDoubleField(1, 0.4),
    encodeDoubleField(2, 0.7),
    encodeVarintField(3, 9_007_199_254_740_999n),
    encodeBytesField(4, encodeMapEntry('storage', 23.5)),
    encodeBytesField(5, encodeMapEntry('cpu', 0.65)),
    encodeDoubleField(6, 125.25),
    encodeDoubleField(7, 2.5),
    encodeBytesField(8, encodeMapEntry('pool', 0.8)),
    encodeBytesField(8, encodeMapEntry('\uFEFFpool', 0.25)),
    encodeDoubleField(9, 0.55),
    encodeVarintField(20, 44),
    Buffer.concat([encodeTag(21, 3), encodeVarintField(1, 2), encodeTag(21, 4)]),
  ]);

  const report = decodeOrcaLoadReport(reportBytes);
  assert.equal(report.cpuUtilization, 0.4);
  assert.equal(report.memUtilization, 0.7);
  assert.equal(report.rps, 9_007_199_254_740_999n);
  assert.deepEqual({ ...report.requestCost }, { storage: 23.5 });
  assert.deepEqual({ ...report.utilization }, { cpu: 0.65 });
  assert.equal(report.rpsFractional, 125.25);
  assert.equal(report.eps, 2.5);
  assert.deepEqual({ ...report.namedMetrics }, { pool: 0.8, '\uFEFFpool': 0.25 });
  assert.equal(report.applicationUtilization, 0.55);
});

test('returns protobuf defaults for absent fields and allows duplicate map keys to update', () => {
  const report = decodeOrcaLoadReport(encodeReport([
    encodeBytesField(8, encodeMapEntry('pool', 0.25)),
    encodeBytesField(8, encodeMapEntry('pool', 0.75)),
  ]));
  assert.equal(report.cpuUtilization, 0);
  assert.equal(report.rps, 0n);
  assert.equal(report.rpsFractional, 0);
  assert.equal(report.namedMetrics.pool, 0.75);
});

test('rejects malformed protobuf wire data and invalid base64', () => {
  assert.throws(() => decodeOrcaLoadReport(Buffer.from([0x0a, 0x02, 0x01])), /truncated length-delimited/);
  assert.throws(() => decodeOrcaLoadReport(Buffer.from([0x09, 0x01])), /truncated fixed-width/);
  assert.throws(() => decodeOrcaLoadReport(Buffer.from([0x80])), /truncated protobuf varint/);
  assert.throws(() => decodeOrcaLoadReportBase64('not base64'), /base64/);
});

test('parses ORCA binary headers in padded and unpadded forms', () => {
  const reportBytes = encodeReport([encodeDoubleField(6, 10), encodeDoubleField(1, 0.5)]);
  const base64 = reportBytes.toString('base64');
  assert.equal(decodeOrcaLoadReportBase64(base64).rpsFractional, 10);
  assert.equal(parseOrcaLoadReportHeaders({ 'ENDPOINT-LOAD-METRICS-BIN': [base64.replace(/=+$/, '')] }).cpuUtilization, 0.5);
  assert.equal(parseOrcaLoadReportHeaders({ 'endpoint-load-metrics': `BIN ${base64}` }).rpsFractional, 10);
  assert.equal(parseOrcaLoadReportHeaders({}), undefined);
});

test('parses ORCA native-text and JSON headers', () => {
  const textReport = parseOrcaLoadReportHeaders({
    'endpoint-load-metrics': 'TEXT cpu_utilization:0.2,application_utilization=0.4,named_metrics.pool:0.7,utilization.db:0.6',
  });
  assert.equal(textReport.cpuUtilization, 0.2);
  assert.equal(textReport.applicationUtilization, 0.4);
  assert.equal(textReport.namedMetrics.pool, 0.7);
  assert.equal(textReport.utilization.db, 0.6);

  const jsonReport = parseOrcaLoadReportHeaders({
    'endpoint-load-metrics': 'JSON {"rpsFractional":12.5,"applicationUtilization":0.25,"namedMetrics":{"pool":0.8}}',
  });
  assert.equal(jsonReport.rpsFractional, 12.5);
  assert.equal(jsonReport.applicationUtilization, 0.25);
  assert.equal(jsonReport.namedMetrics.pool, 0.8);
});

test('rejects malformed native-text and JSON ORCA headers', () => {
  assert.throws(() => parseOrcaLoadReportHeaders({ 'endpoint-load-metrics': 'TEXT cpu_utilization:0.2,cpu_utilization:0.4' }), /duplicate metric/);
  assert.throws(() => parseOrcaLoadReportHeaders({ 'endpoint-load-metrics': 'TEXT named_metrics.:0.2' }), /unsupported metric name/);
  assert.throws(() => parseOrcaLoadReportHeaders({ 'endpoint-load-metrics': 'JSON []' }), /JSON object/);
  assert.throws(() => parseOrcaLoadReportHeaders({ 'endpoint-load-metrics': 'unknown' }), /BIN, TEXT, or JSON/);
});

test('calculates endpoint weight using named, application, CPU, and error utilization', () => {
  const report = {
    cpuUtilization: 0.25,
    memUtilization: 0,
    rps: 0n,
    requestCost: {},
    utilization: { disk: 0.3 },
    rpsFractional: 100,
    eps: 10,
    namedMetrics: { pool: 0.1 },
    applicationUtilization: 0.5,
  };
  assert.equal(calculateOrcaEndpointWeight(report, ['named_metrics.pool']), 500);
  assert.equal(calculateOrcaEndpointWeight(report, ['named_metrics.pool'], 1, false), 166);
  assert.equal(calculateOrcaEndpointWeight(report), 166);
  assert.equal(calculateOrcaEndpointWeight({ ...report, applicationUtilization: 0, eps: 0 }), 400);
  assert.equal(calculateOrcaEndpointWeight({ ...report, rpsFractional: 0 }), undefined);
  assert.equal(calculateOrcaEndpointWeight({ ...report, applicationUtilization: 0, cpuUtilization: 0, eps: 0 }), undefined);
  assert.equal(calculateOrcaEndpointWeight({ ...report, rpsFractional: 1e20, applicationUtilization: 1 }), 0xffff_ffff);
  assert.throws(() => calculateOrcaEndpointWeight(report, [], -1), /finite and non-negative/);
});

test('calculates bounded endpoint utilization using the configured ORCA metric order', () => {
  const report = {
    cpuUtilization: 0.25,
    memUtilization: 0,
    rps: 0n,
    requestCost: {},
    utilization: { disk: 0.3 },
    rpsFractional: 0,
    eps: 0,
    namedMetrics: { pool: 0.8 },
    applicationUtilization: 0.5,
  };
  assert.equal(calculateOrcaEndpointUtilization(report, ['named_metrics.pool']), 0.8);
  assert.equal(calculateOrcaEndpointUtilization(report, ['named_metrics.pool'], false), 0.5);
  assert.equal(calculateOrcaEndpointUtilization({ ...report, applicationUtilization: 0, namedMetrics: {} }), 0.25);
  assert.equal(calculateOrcaEndpointUtilization({
    ...report,
    cpuUtilization: 0,
    applicationUtilization: 0,
    namedMetrics: {},
  }), undefined);
  assert.equal(calculateOrcaEndpointUtilization({ ...report, applicationUtilization: 2 }), 1);
});
