import test from 'node:test';
import assert from 'node:assert/strict';
import { dynamicMetadataMatcherMatches } from '../dist/metadata-matcher.js';

const stringValue = (value) => ({ kind: 'string', matcher: { kind: 'exact', value, ignoreCase: false } });
const matcher = (valueMatcher, options = {}) => ({
  filter: options.filter ?? 'envoy.lb',
  path: options.path ?? ['tenant'],
  matcher: valueMatcher,
  invert: options.invert ?? false,
});

test('evaluates metadata presence using Envoy v1.40.2 matcher behavior', () => {
  const metadata = new Map([['envoy.lb', { tenant: 'blue' }]]);
  assert.equal(dynamicMetadataMatcherMatches(matcher({ kind: 'present', value: true }), metadata), true);
  assert.equal(dynamicMetadataMatcherMatches(matcher({ kind: 'present', value: false }), metadata), false);
  assert.equal(dynamicMetadataMatcherMatches(matcher({ kind: 'present', value: true }), new Map()), false);
  assert.equal(dynamicMetadataMatcherMatches(matcher({ kind: 'present', value: false }), new Map()), false);
  assert.equal(dynamicMetadataMatcherMatches(matcher({ kind: 'present', value: false }, { invert: true }), metadata), true);
});

test('matches primitive, list, alternative, and nested metadata values', () => {
  const metadata = new Map([['envoy.lb', {
    tenant: 'blue',
    enabled: true,
    score: 7,
    groups: ['ops', 'engineering'],
    nested: { region: 'west' },
  }]]);
  assert.equal(dynamicMetadataMatcherMatches(matcher(stringValue('blue')), metadata), true);
  assert.equal(dynamicMetadataMatcherMatches(matcher({ kind: 'bool', value: true }, { path: ['enabled'] }), metadata), true);
  assert.equal(dynamicMetadataMatcherMatches(matcher({ kind: 'double_range', start: 7, end: 8 }, { path: ['score'] }), metadata), true);
  assert.equal(dynamicMetadataMatcherMatches(matcher({ kind: 'list', matcher: stringValue('engineering') }, { path: ['groups'] }), metadata), true);
  assert.equal(dynamicMetadataMatcherMatches(matcher(stringValue('west'), { path: ['nested', 'region'] }), metadata), true);
  assert.equal(dynamicMetadataMatcherMatches(matcher({
    kind: 'or',
    matchers: [stringValue('green'), { kind: 'bool', value: true }],
  }, { path: ['enabled'] }), metadata), true);
});

test('does not match invalid paths or structured values with scalar matchers', () => {
  const metadata = new Map([['envoy.lb', { nested: { region: 'west' } }]]);
  assert.equal(dynamicMetadataMatcherMatches(matcher(stringValue('west'), { path: ['nested'] }), metadata), false);
  assert.equal(dynamicMetadataMatcherMatches(matcher(stringValue('west'), { path: ['missing'] }), metadata), false);
});

test('matches metadata values through key and list-index path segments', () => {
  const metadata = new Map([['envoy.lb', {
    destinations: [{ address: '127.0.0.1:8080' }, { address: '127.0.0.1:8081' }],
  }]]);
  const path = [
    { kind: 'key', key: 'destinations' },
    { kind: 'index', index: 1 },
    { kind: 'key', key: 'address' },
  ];
  assert.equal(dynamicMetadataMatcherMatches(matcher(stringValue('127.0.0.1:8081'), { path }), metadata), true);
  assert.equal(dynamicMetadataMatcherMatches(matcher(stringValue('127.0.0.1:8081'), {
    path: [{ kind: 'key', key: 'destinations' }, { kind: 'index', index: 2 }],
  }), metadata), false);
});
