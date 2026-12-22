import assert from 'node:assert/strict';
import test from 'node:test';
import { applyIpTagging } from '../dist/ip-tagging.js';

test('tags matching addresses and writes configured tag headers', () => {
  const recordedCounters = [];
  const result = applyIpTagging({
    requestType: 'BOTH',
    tags: [
      { name: 'private', ipList: [{ addressPrefix: '10.0.0.0', prefixLength: 8 }] },
      { name: 'service', ipList: [{ addressPrefix: '10.2.0.0', prefixLength: 16 }] },
    ],
    header: 'x-network-tags',
    headerAction: 'SANITIZE',
  }, {
    'x-network-tags': 'client-value',
  }, '10.2.4.6', false, true, 'edge', (name, amount) => recordedCounters.push([name, amount]));

  assert.deepEqual(result.tags, ['private', 'service']);
  assert.equal(result.headers['x-network-tags'], 'private,service');
  assert.equal(result.headersChanged, true);
  assert.deepEqual(recordedCounters, [
    ['http.edge.ip_tagging.total', 1],
    ['http.edge.ip_tagging.private.hit', 1],
    ['http.edge.ip_tagging.service.hit', 1],
  ]);
});

test('sanitizes a custom tag header when no address matches', () => {
  const result = applyIpTagging({
    requestType: 'BOTH',
    tags: [{ name: 'trusted', ipList: [{ addressPrefix: '10.0.0.0', prefixLength: 8 }] }],
    header: 'x-network-tags',
    headerAction: 'SANITIZE',
  }, { 'x-network-tags': 'untrusted' }, '192.0.2.7', false, true, 'edge');

  assert.deepEqual(result.tags, []);
  assert.equal(result.headers['x-network-tags'], undefined);
  assert.equal(result.headersChanged, true);
});

test('appends tags for configured request types and preserves skipped requests', () => {
  const config = {
    requestType: 'INTERNAL',
    tags: [{ name: 'trusted', ipList: [{ addressPrefix: '10.0.0.0', prefixLength: 8 }] }],
    header: 'x-network-tags',
    headerAction: 'APPEND_IF_EXISTS_OR_ADD',
  };
  const appended = applyIpTagging(config, { 'x-network-tags': 'client' }, '10.1.2.3', true, true, 'edge');
  assert.equal(appended.headers['x-network-tags'], 'client,trusted');

  const skipped = applyIpTagging(config, { 'x-network-tags': 'client' }, '10.1.2.3', false, true, 'edge');
  assert.equal(skipped.headers['x-network-tags'], 'client');
  assert.equal(skipped.tags.length, 0);
  assert.equal(skipped.headersChanged, false);
});

test('appends default x-envoy-ip-tags values across filter instances', () => {
  const config = {
    requestType: 'BOTH',
    tags: [{ name: 'loopback', ipList: [{ addressPrefix: '127.0.0.0', prefixLength: 8 }] }],
    headerAction: 'APPEND_IF_EXISTS_OR_ADD',
  };
  const first = applyIpTagging(config, {}, '127.0.0.1', false, true, 'edge');
  const second = applyIpTagging(config, first.headers, '127.0.0.1', false, true, 'edge');

  assert.equal(second.headers['x-envoy-ip-tags'], 'loopback,loopback');
});
