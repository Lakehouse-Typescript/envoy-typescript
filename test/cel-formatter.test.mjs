import assert from 'node:assert/strict';
import test from 'node:test';
import { CelFormatterRuntime, parseEnvoyCelExpression, toCelFormatterAttributes } from '../dist/cel-formatter.js';

const attributes = toCelFormatterAttributes(new Map([
  ['source', { address: '10.0.0.1', port: 53 }],
  ['destination', { address: '192.0.2.10', port: 8443 }],
  ['filter_state', new Map([['tenant', 'blue'], ['port', 53]])],
  ['metadata', {}],
]));

test('evaluates Envoy CEL connection attributes, maps, and RE2 regular expressions', () => {
  const formatter = new CelFormatterRuntime({
    enableStringConversion: false,
    enableStringConcat: false,
    enableStringFunctions: false,
  });
  assert.equal(formatter.evaluate("source.address.startsWith('10.') && filter_state['port'] == 53", attributes), 'true');
  assert.equal(formatter.evaluate("source.address.matches('10\\..*')", attributes), 'true');
  assert.equal(formatter.evaluate("source.address.matches('10')", attributes), 'true');
  assert.equal(formatter.evaluate("source.address.matches('^10$')", attributes), 'false');
  assert.equal(formatter.evaluate("filter_state['tenant']", attributes), 'blue');
  assert.equal(formatter.evaluate('source', attributes), 'CelMap value');
  assert.equal(formatter.evaluate('[1, 2]', attributes), 'CelList value');
});

test('applies the CEL formatter string-feature switches', () => {
  const defaults = new CelFormatterRuntime({
    enableStringConversion: false,
    enableStringConcat: false,
    enableStringFunctions: false,
  });
  assert.equal(defaults.evaluate("source.address + ':'", attributes), undefined);
  assert.equal(defaults.evaluate('string(destination.port)', attributes), undefined);
  assert.equal(defaults.evaluate('source.address.upperAscii()', attributes), undefined);

  const enabled = new CelFormatterRuntime({
    enableStringConversion: true,
    enableStringConcat: true,
    enableStringFunctions: true,
  });
  assert.equal(enabled.evaluate("source.address + ':' + string(destination.port)", attributes), '10.0.0.1:8443');
  assert.equal(enabled.evaluate("filter_state['tenant'].upperAscii()", attributes), 'BLUE');
  assert.equal(enabled.evaluate("source.address.replace('10.', '192.').split('.') [0]", attributes), '192');
});

test('returns the formatter fallback for unavailable or invalid CEL values', () => {
  const formatter = new CelFormatterRuntime({
    enableStringConversion: false,
    enableStringConcat: false,
    enableStringFunctions: false,
  });
  assert.equal(formatter.evaluate('request.url_path', attributes), undefined);
  assert.equal(formatter.evaluate('source.address.contains(', attributes), undefined);
  assert.equal(formatter.evaluate('[1] + [2]', attributes), undefined);
  assert.equal(formatter.evaluate('[1, 2].all(value, value > 0)', attributes), undefined);
  assert.equal(formatter.evaluate('[1, 2].exists(value, value == 2)', attributes), undefined);
});

test('limits CEL RE2 program size during expression parsing', () => {
  assert.doesNotThrow(() => parseEnvoyCelExpression(`source.address.matches('${'a'.repeat(98)}')`));
  assert.throws(() => parseEnvoyCelExpression(`source.address.matches('${'a'.repeat(99)}')`));
});
