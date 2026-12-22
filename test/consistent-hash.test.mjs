import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createMaglevTable,
  createRingHashTable,
  murmurHash2,
  selectConsistentHashEndpoint,
  xxHash64,
  xxHash64Sequence,
} from '../dist/consistent-hash.js';
import { generateRouteHash } from '../dist/hash-policy.js';

test('matches Envoy xxHash64 and MurmurHash2 hash vectors', () => {
  assert.equal(xxHash64('').toString(16), 'ef46db3751d8e999');
  assert.equal(xxHash64('a').toString(16), 'd24ec4f1a98c6e5b');
  assert.equal(xxHash64('abc').toString(16), '44bc2cf5ad770999');
  assert.equal(murmurHash2('').toString(16), '553e93901e462a6e');
  assert.equal(murmurHash2('a').toString(16), '454ddee488c1ed6b');
  assert.equal(murmurHash2('abc').toString(16), '32d82bf8ed3dba39');
});

test('builds stable weighted RingHash and Maglev tables', () => {
  const hosts = [
    { endpointIndex: 0, key: 'a', weight: 1 },
    { endpointIndex: 1, key: 'b', weight: 1 },
  ];
  const ring = createRingHashTable(hosts, 8, 8, 'XX_HASH');
  const repeatedRing = createRingHashTable(hosts, 8, 8, 'XX_HASH');
  assert.equal(ring.kind, 'ring');
  assert.deepEqual(ring.entries, repeatedRing.entries);
  assert.deepEqual(ring.entries.map((entry) => entry.endpointIndex), [1, 0, 1, 1, 1, 0, 0, 0]);
  assert.equal(selectConsistentHashEndpoint(ring, 0n), 1);

  const maglev = createMaglevTable(hosts, 7);
  const repeatedMaglev = createMaglevTable(hosts, 7);
  assert.equal(maglev.kind, 'maglev');
  assert.deepEqual(maglev.entries, [0, 0, 1, 1, 1, 0, 0]);
  assert.deepEqual(maglev.entries, repeatedMaglev.entries);
  assert.equal(selectConsistentHashEndpoint(maglev, 4n), 1);
});

test('preserves configured host weights in Maglev tables', () => {
  const table = createMaglevTable([
    { endpointIndex: 0, key: 'a', weight: 3 },
    { endpointIndex: 1, key: 'b', weight: 1 },
  ], 101);
  const counts = table.entries.reduce((result, endpointIndex) => {
    result[endpointIndex] += 1;
    return result;
  }, [0, 0]);
  assert.ok(counts[0] >= 74 && counts[0] <= 77);
  assert.ok(counts[1] >= 24 && counts[1] <= 27);
});

test('combines sorted header values and applies header regex rewrites', () => {
  const policies = [{
    kind: 'header',
    name: 'x-shard',
    regexRewrite: { pattern: '^tenant-(.*)$', substitution: '\\1' },
    terminal: false,
  }];
  const first = generateRouteHash(policies, {
    headers: { 'x-shard': 'tenant-z, tenant-a' },
    rawHeaders: ['X-Shard', 'tenant-z', 'x-shard', 'tenant-a'],
  });
  const second = generateRouteHash(policies, {
    headers: { 'x-shard': ['tenant-a', 'tenant-z'] },
  });
  assert.equal(first.hash, second.hash);
  assert.equal(first.hash, xxHash64Sequence(['a', 'z']));
});

test('sorts header values by UTF-8 bytes before hashing', () => {
  const values = ['\u{10000}', '\uE000'];
  const byteSorted = [...values].sort((left, right) => Buffer.compare(Buffer.from(left, 'utf8'), Buffer.from(right, 'utf8')));
  assert.notDeepEqual([...values].sort(), byteSorted);
  const result = generateRouteHash([
    { kind: 'header', name: 'x-key', terminal: true },
  ], { headers: { 'x-key': values } });
  assert.equal(result.hash, xxHash64Sequence(byteSorted));
});

test('uses raw query values, the first repeated parameter, and hashable filter state', () => {
  const queryHash = generateRouteHash([
    { kind: 'query_parameter', name: 'id', terminal: false },
  ], { headers: {}, url: '/items?id=a+b&id=second' });
  assert.equal(queryHash.hash, xxHash64('a+b'));

  const filterHash = generateRouteHash([
    { kind: 'filter_state', key: 'session.hash', terminal: false },
  ], { headers: {}, filterState: new Map([['session.hash', 0x1234n]]) });
  assert.equal(filterHash.hash, 0x1234n);
});

test('reads quoted passive cookies and returns generated cookies without mutating request headers', () => {
  const passive = generateRouteHash([
    { kind: 'cookie', name: 'session', terminal: true, attributes: [] },
  ], { headers: { cookie: 'other=x; session="sticky-value"' } });
  assert.equal(passive.hash, xxHash64('sticky-value'));

  const headers = { host: 'api.example.test' };
  let generated = 0;
  const created = generateRouteHash([
    {
      kind: 'cookie',
      name: 'session',
      terminal: true,
      ttlSeconds: 60,
      path: '/',
      attributes: [{ name: 'SameSite', value: 'Lax' }],
    },
  ], {
    headers,
    createCookie: () => {
      generated += 1;
      return { value: 'new-sticky-value', setCookie: 'session="new-sticky-value"; HttpOnly' };
    },
  });
  assert.equal(created.hash, xxHash64('new-sticky-value'));
  assert.deepEqual(created.generatedCookies, ['session="new-sticky-value"; HttpOnly']);
  assert.deepEqual(headers, { host: 'api.example.test' });
  assert.equal(generated, 1);
});

test('continues after unavailable hash policies and stops after a terminal hash', () => {
  const hash = generateRouteHash([
    { kind: 'source_ip', sourceIp: false, terminal: false },
    { kind: 'header', name: 'x-key', terminal: true },
    { kind: 'query_parameter', name: 'id', terminal: false },
  ], {
    headers: { 'x-key': 'selected', ':path': '/items?id=ignored' },
    url: '/items?id=ignored',
  });
  assert.equal(hash.hash, xxHash64('selected'));
});
