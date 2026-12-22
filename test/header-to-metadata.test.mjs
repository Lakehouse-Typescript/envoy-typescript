import test from 'node:test';
import assert from 'node:assert/strict';
import { applyHeaderToMetadataRules } from '../dist/header-to-metadata.js';

test('converts base64 UTF-8, number, and protobuf values into dynamic metadata', () => {
  const counters = new Map();
  const result = applyHeaderToMetadataRules({
    'x-string': Buffer.from('café 🙂', 'utf8').toString('base64'),
    'x-number': Buffer.from('7', 'utf8').toString('base64'),
    'x-protobuf': Buffer.from([0x1a, 0x04, 0x62, 0x6c, 0x75, 0x65]).toString('base64'),
  }, new Map(), {
    statPrefix: 'encoding',
    requestRules: [
      { header: 'x-string', onHeaderPresent: { metadataNamespace: 'envoy.lb', key: 'text', type: 'STRING', encode: 'BASE64' }, remove: false },
      { header: 'x-number', onHeaderPresent: { metadataNamespace: 'envoy.lb', key: 'count', type: 'NUMBER', encode: 'BASE64' }, remove: false },
      { header: 'x-protobuf', onHeaderPresent: { metadataNamespace: 'envoy.lb', key: 'value', type: 'PROTOBUF_VALUE', encode: 'BASE64' }, remove: false },
    ],
    responseRules: [],
  }, 'request', (name) => counters.set(name, (counters.get(name) ?? 0) + 1));

  assert.deepEqual(result.dynamicMetadata.get('envoy.lb'), { text: 'café 🙂', count: 7, value: 'blue' });
  assert.equal(counters.get('http_filter_name.encoding.request_rules_processed'), 3);
  assert.equal(counters.get('http_filter_name.encoding.request_metadata_added'), 3);
});

test('rejects noncanonical and URL-safe base64 values', () => {
  const counters = new Map();
  const result = applyHeaderToMetadataRules({
    'x-invalid-padding': 'Zh==',
    'x-url-safe': '8J-YgA==',
  }, new Map(), {
    statPrefix: 'encoding',
    requestRules: [
      { header: 'x-invalid-padding', onHeaderPresent: { key: 'padding', type: 'STRING', encode: 'BASE64' }, remove: false },
      { header: 'x-url-safe', onHeaderPresent: { key: 'url', type: 'STRING', encode: 'BASE64' }, remove: false },
    ],
    responseRules: [],
  }, 'request', (name) => counters.set(name, (counters.get(name) ?? 0) + 1));

  assert.equal(result.dynamicMetadata.size, 0);
  assert.equal(counters.get('http_filter_name.encoding.request_base64_decode_failed'), 2);
});

test('preserves Envoy cookie value spaces and applies missing rules for empty values', () => {
  const result = applyHeaderToMetadataRules({
    cookie: 'tenant= blue ; quoted="green"; empty=; other=value',
  }, new Map(), {
    requestRules: [
      { cookie: 'tenant', onHeaderPresent: { key: 'tenant', type: 'STRING', encode: 'NONE' }, remove: false },
      { cookie: 'quoted', onHeaderPresent: { key: 'quoted', type: 'STRING', encode: 'NONE' }, remove: false },
      {
        cookie: 'empty',
        onHeaderPresent: { key: 'empty', type: 'STRING', encode: 'NONE' },
        onHeaderMissing: { key: 'empty', value: 'default', type: 'STRING', encode: 'NONE' },
        remove: false,
      },
    ],
    responseRules: [],
  }, 'request');

  assert.deepEqual(result.dynamicMetadata.get('envoy.filters.http.header_to_metadata'), {
    tenant: ' blue ',
    quoted: 'green',
    empty: 'default',
  });
});
