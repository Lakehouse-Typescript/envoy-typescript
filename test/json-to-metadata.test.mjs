import assert from 'node:assert/strict';
import test from 'node:test';
import { applyJsonToMetadataRules } from '../dist/json-to-metadata.js';

function matchRules(rules, overrides = {}) {
  return {
    rules,
    allowContentTypes: ['application/json'],
    allowEmptyContentType: false,
    ...overrides,
  };
}

test('extracts nested JSON values with Envoy conversions and preserves existing metadata keys', () => {
  const existing = new Map([
    ['envoy.lb', { tenant: 'existing' }],
  ]);
  const result = applyJsonToMetadataRules({ 'content-type': 'application/json' }, Buffer.from(
    '{"tenant":"new","count":9223372036854775807,"enabled":true,"ratio":1.25,"nested":{"value":"café"},"empty":"","array":[1],"object":{"x":1},"nullable":null,"configured":"source"}',
  ), existing, matchRules([
    {
      selectors: ['tenant'],
      onPresent: { metadataNamespace: 'envoy.lb', key: 'tenant', type: 'STRING', preserveExistingMetadataValue: true },
      onMissing: { metadataNamespace: 'envoy.lb', key: 'tenant', value: 'missing', type: 'STRING', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['count'],
      onPresent: { key: 'count-text', type: 'STRING', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['enabled'],
      onPresent: { key: 'enabled-text', type: 'STRING', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['ratio'],
      onPresent: { key: 'ratio-text', type: 'STRING', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['nested', 'value'],
      onPresent: { key: 'nested-value', type: 'PROTOBUF_VALUE', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['empty'],
      onPresent: { key: 'empty', type: 'STRING', preserveExistingMetadataValue: false },
      onMissing: { key: 'empty', value: 'missing', type: 'STRING', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['array'],
      onPresent: { key: 'array', type: 'PROTOBUF_VALUE', preserveExistingMetadataValue: false },
      onMissing: { key: 'array', value: 'missing', type: 'STRING', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['object'],
      onPresent: { key: 'object', type: 'PROTOBUF_VALUE', preserveExistingMetadataValue: false },
      onMissing: { key: 'object', value: 'missing', type: 'STRING', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['nullable'],
      onPresent: { key: 'nullable', type: 'PROTOBUF_VALUE', preserveExistingMetadataValue: false },
      onMissing: { key: 'nullable', value: 'missing', type: 'STRING', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['absent'],
      onMissing: { key: 'absent', value: 7, type: 'NUMBER', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['configured'],
      onPresent: { key: 'configured', value: '', type: 'NUMBER', preserveExistingMetadataValue: false },
    },
  ]), 'request', 'edge');

  assert.equal(result.outcome, 'success');
  assert.deepEqual(result.dynamicMetadata.get('envoy.lb'), { tenant: 'existing' });
  assert.deepEqual(result.dynamicMetadata.get('envoy.filters.http.json_to_metadata'), {
    'count-text': '9223372036854775807',
    'enabled-text': '1',
    'ratio-text': '1.250000',
    'nested-value': 'café',
    empty: 'missing',
    array: 'missing',
    object: 'missing',
    nullable: 'missing',
    absent: 7,
    configured: '',
  });
});

test('applies missing rules for absent bodies and non-object JSON values', () => {
  const config = matchRules([{
    selectors: ['tenant'],
    onMissing: { key: 'tenant', value: 'public', type: 'STRING', preserveExistingMetadataValue: false },
  }]);
  for (const body of [undefined, Buffer.alloc(0), Buffer.from('null'), Buffer.from('[1,2]'), Buffer.from('"scalar"')]) {
    const result = applyJsonToMetadataRules({ 'content-type': 'application/json' }, body, new Map(), config, 'request', 'edge');
    assert.equal(result.outcome, body === undefined || body.byteLength === 0 ? 'no_body' : 'success');
    assert.deepEqual(result.dynamicMetadata.get('envoy.filters.http.json_to_metadata'), { tenant: 'public' });
  }
});

test('runs on_error rules for mismatched content types and invalid JSON', () => {
  const counters = new Map();
  const config = matchRules([{
    selectors: ['tenant'],
    onPresent: { key: 'tenant', type: 'STRING', preserveExistingMetadataValue: false },
    onMissing: { key: 'tenant', value: 'missing', type: 'STRING', preserveExistingMetadataValue: false },
    onError: { key: 'tenant', value: 'error', type: 'STRING', preserveExistingMetadataValue: false },
  }], {
    allowContentTypes: ['application/json'],
    allowContentTypesRegex: '^application/.+\\+json$',
  });

  const mismatch = applyJsonToMetadataRules(
    { 'content-type': 'application/json; charset=utf-8' }, Buffer.from('{"tenant":"blue"}'), new Map(), config, 'request', 'edge',
    (name, amount) => counters.set(name, (counters.get(name) ?? 0) + amount),
  );
  assert.equal(mismatch.outcome, 'mismatched_content_type');
  assert.deepEqual(mismatch.dynamicMetadata.get('envoy.filters.http.json_to_metadata'), { tenant: 'error' });

  const invalid = applyJsonToMetadataRules(
    { 'content-type': 'application/problem+json' }, Buffer.from('{invalid'), new Map(), config, 'response', 'edge',
    (name, amount) => counters.set(name, (counters.get(name) ?? 0) + amount),
  );
  assert.equal(invalid.outcome, 'invalid_json_body');
  assert.deepEqual(invalid.dynamicMetadata.get('envoy.filters.http.json_to_metadata'), { tenant: 'error' });

  const invalidUtf8 = applyJsonToMetadataRules(
    { 'content-type': 'application/json' },
    Buffer.from([0x7b, 0x22, 0x74, 0x65, 0x6e, 0x61, 0x6e, 0x74, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]),
    new Map(),
    config,
    'response',
    'edge',
  );
  assert.equal(invalidUtf8.outcome, 'invalid_json_body');
  assert.deepEqual(invalidUtf8.dynamicMetadata.get('envoy.filters.http.json_to_metadata'), { tenant: 'error' });

  assert.equal(counters.get('http.edge.json_to_metadata.rq.mismatched_content_type'), 1);
  assert.equal(counters.get('http.edge.json_to_metadata.resp.invalid_json_body'), 1);
});

test('uses on_missing when extraction or conversion fails and enforces the metadata value limit', () => {
  const result = applyJsonToMetadataRules({ 'content-type': 'application/json' }, Buffer.from(JSON.stringify({
    numeric: 'not-a-number',
    long: 'x'.repeat(8_193),
  })), new Map(), matchRules([
    {
      selectors: ['numeric'],
      onPresent: { key: 'numeric', type: 'NUMBER', preserveExistingMetadataValue: false },
      onMissing: { key: 'numeric', value: 4, type: 'NUMBER', preserveExistingMetadataValue: false },
    },
    {
      selectors: ['long'],
      onPresent: { key: 'long', type: 'STRING', preserveExistingMetadataValue: false },
      onMissing: { key: 'long', value: 'short', type: 'STRING', preserveExistingMetadataValue: false },
    },
  ]), 'request', 'edge');

  assert.deepEqual(result.dynamicMetadata.get('envoy.filters.http.json_to_metadata'), { numeric: 4, long: 'short' });
});
