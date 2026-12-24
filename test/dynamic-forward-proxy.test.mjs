import assert from 'node:assert/strict';
import test from 'node:test';
import { DynamicForwardProxyDnsCache } from '../dist/dynamic-forward-proxy.js';

function dnsCacheConfig(overrides = {}) {
  return {
    name: 'test-cache',
    dnsLookupFamily: 'AUTO',
    dnsRefreshRateMs: 60_000,
    dnsMinRefreshRateMs: 5_000,
    hostTtlMs: 300_000,
    maxHosts: 1_024,
    disableDnsRefreshOnFailure: false,
    dnsFailureRefreshBaseIntervalMs: 60_000,
    dnsFailureRefreshMaxIntervalMs: 60_000,
    dnsQueryTimeoutMs: 5_000,
    maxPendingRequests: 1_024,
    ...overrides,
  };
}

function nextTurn() {
  return new Promise((resolve) => setImmediate(resolve));
}

test('returns IP literals without creating a DNS lookup', async () => {
  let lookupCount = 0;
  const cache = new DynamicForwardProxyDnsCache(dnsCacheConfig(), async () => {
    lookupCount += 1;
    return ['192.0.2.2'];
  });

  assert.equal(await cache.resolveAddress('127.0.0.1'), '127.0.0.1');
  assert.equal(await cache.resolveAddress('[2001:db8::1]'), '2001:db8::1');
  assert.equal(lookupCount, 0);
});

test('coalesces concurrent DNS lookups and preserves configured address-family behavior', async () => {
  let lookupCount = 0;
  let completeLookup;
  const cache = new DynamicForwardProxyDnsCache(dnsCacheConfig({ dnsLookupFamily: 'V4_PREFERRED' }), () => {
    lookupCount += 1;
    return new Promise((resolve) => { completeLookup = resolve; });
  });

  const first = cache.resolveAddress('service.example.test');
  const second = cache.resolveAddress('SERVICE.example.test.');
  await nextTurn();
  assert.equal(lookupCount, 1);
  completeLookup(['2001:db8::1', '192.0.2.10', '192.0.2.11']);
  assert.deepEqual(await Promise.all([first, second]), ['192.0.2.10', '192.0.2.10']);

  const nextAddress = await cache.resolveAddress('service.example.test');
  assert.equal(nextAddress, '192.0.2.11');
});

test('AUTO follows resolver ordering and ALL rotates across every resolved address', async () => {
  const addresses = ['2001:db8::1', '192.0.2.10', '192.0.2.11'];
  const auto = new DynamicForwardProxyDnsCache(dnsCacheConfig({ dnsLookupFamily: 'AUTO' }), async () => addresses);
  const all = new DynamicForwardProxyDnsCache(dnsCacheConfig({ dnsLookupFamily: 'ALL' }), async () => addresses);

  assert.equal(await auto.resolveAddress('auto.example.test'), addresses[0]);
  assert.deepEqual([
    await all.resolveAddress('all.example.test'),
    await all.resolveAddress('all.example.test'),
    await all.resolveAddress('all.example.test'),
    await all.resolveAddress('all.example.test'),
  ], [addresses[0], addresses[1], addresses[2], addresses[0]]);
});

test('retains the last successful address during a failed background refresh', async () => {
  let lookupCount = 0;
  const cache = new DynamicForwardProxyDnsCache(dnsCacheConfig({
    dnsRefreshRateMs: 1,
    dnsMinRefreshRateMs: 1,
    dnsFailureRefreshBaseIntervalMs: 60_000,
    dnsFailureRefreshMaxIntervalMs: 60_000,
  }), async () => {
    lookupCount += 1;
    if (lookupCount === 1) return ['192.0.2.20'];
    throw new Error('resolver unavailable');
  });

  assert.equal(await cache.resolveAddress('refresh.example.test'), '192.0.2.20');
  await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(await cache.resolveAddress('refresh.example.test'), '192.0.2.20');
  await nextTurn();
  assert.equal(await cache.resolveAddress('refresh.example.test'), '192.0.2.20');
  assert.equal(lookupCount, 2);
});

test('refreshes active host entries in the background', async () => {
  let lookupCount = 0;
  const cache = new DynamicForwardProxyDnsCache(dnsCacheConfig({
    dnsRefreshRateMs: 5,
    dnsMinRefreshRateMs: 1,
    hostTtlMs: 250,
  }), async () => {
    lookupCount += 1;
    return [lookupCount === 1 ? '192.0.2.50' : '192.0.2.51'];
  });

  assert.equal(await cache.resolveAddress('background.example.test'), '192.0.2.50');
  const deadline = Date.now() + 200;
  while (lookupCount < 2 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 2));
  assert.equal(lookupCount, 2);
  assert.equal(await cache.resolveAddress('background.example.test'), '192.0.2.51');
});

test('respects the pending-request circuit breaker', async () => {
  let completeLookup;
  const cache = new DynamicForwardProxyDnsCache(dnsCacheConfig({ maxPendingRequests: 1 }), () =>
    new Promise((resolve) => { completeLookup = resolve; }));

  const first = cache.resolveAddress('first.example.test');
  await nextTurn();
  assert.equal(await cache.resolveAddress('second.example.test'), undefined);
  completeLookup(['192.0.2.30']);
  assert.equal(await first, '192.0.2.30');
});

test('expires least-recently-used cache entries at the configured host limit', async () => {
  const lookups = new Map();
  const cache = new DynamicForwardProxyDnsCache(dnsCacheConfig({ maxHosts: 1 }), async (host) => {
    lookups.set(host, (lookups.get(host) ?? 0) + 1);
    return [host === 'first.example.test' ? '192.0.2.40' : '192.0.2.41'];
  });

  assert.equal(await cache.resolveAddress('first.example.test'), '192.0.2.40');
  assert.equal(await cache.resolveAddress('second.example.test'), '192.0.2.41');
  assert.equal(await cache.resolveAddress('first.example.test'), '192.0.2.40');
  assert.equal(lookups.get('first.example.test'), 2);
});

test('accounts for distinct target ports as separate host-cache entries', async () => {
  const lookups = new Map();
  const cache = new DynamicForwardProxyDnsCache(dnsCacheConfig({ maxHosts: 1 }), async (host) => {
    lookups.set(host, (lookups.get(host) ?? 0) + 1);
    return ['192.0.2.60'];
  });

  assert.equal(await cache.resolveAddress('same.example.test', 53), '192.0.2.60');
  assert.equal(await cache.resolveAddress('same.example.test', 443), '192.0.2.60');
  assert.equal(await cache.resolveAddress('same.example.test', 53), '192.0.2.60');
  assert.equal(lookups.get('same.example.test'), 3);
});

test('disposes cache timers and pending lookups at shutdown', async () => {
  let completeLookup;
  const cache = new DynamicForwardProxyDnsCache(dnsCacheConfig({
    dnsRefreshRateMs: 5,
    dnsMinRefreshRateMs: 1,
  }), () => new Promise((resolve) => { completeLookup = resolve; }));
  const pending = cache.resolveAddress('shutdown.example.test');
  await nextTurn();
  cache.dispose();
  completeLookup(['192.0.2.70']);

  assert.equal(await pending, undefined);
  assert.equal(cache.resolveAddress('shutdown.example.test'), undefined);
});
