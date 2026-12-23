import assert from 'node:assert/strict';
import test from 'node:test';
import { ipAddressBytes, ipAddressIsEnvoyInternal, ipAddressIsLoopback, ipAddressMatchesPrefix, ipAddressesEqual, ipAddressWithoutPort, ipv4AddressFromMappedIpv6 } from '../dist/ip.js';

test('matches IPv4 and IPv6 prefixes, including IPv4-mapped IPv6 sockets', () => {
  assert.equal(ipAddressMatchesPrefix('192.0.2.42', { addressPrefix: '192.0.2.0', prefixLength: 24 }), true);
  assert.equal(ipAddressMatchesPrefix('192.0.3.42', { addressPrefix: '192.0.2.0', prefixLength: 24 }), false);
  assert.equal(ipAddressMatchesPrefix('2001:db8:1::42', { addressPrefix: '2001:db8:1::', prefixLength: 48 }), true);
  assert.equal(ipAddressMatchesPrefix('2001:db9::42', { addressPrefix: '2001:db8::', prefixLength: 32 }), false);
  assert.equal(ipAddressMatchesPrefix('::ffff:192.0.2.42', { addressPrefix: '192.0.2.0', prefixLength: 24 }), true);
  assert.equal(ipAddressMatchesPrefix('192.0.2.42', { addressPrefix: '::ffff:192.0.2.0', prefixLength: 120 }), true);
  assert.equal(ipAddressMatchesPrefix('192.0.2.42', { addressPrefix: '0.0.0.0', prefixLength: 0 }), true);
});

test('identifies local and loopback addresses across IPv4 representations', () => {
  assert.equal(ipAddressIsLoopback('127.4.3.2'), true);
  assert.equal(ipAddressIsLoopback('::1'), true);
  assert.equal(ipAddressIsLoopback('::ffff:127.0.0.1'), true);
  assert.equal(ipAddressIsLoopback('192.0.2.1'), false);
  assert.equal(ipAddressesEqual('::ffff:192.0.2.1', '192.0.2.1'), true);
  assert.equal(ipAddressesEqual('192.0.2.1', '192.0.2.2'), false);
});

test('converts IPv4-mapped IPv6 addresses to IPv4', () => {
  assert.equal(ipv4AddressFromMappedIpv6('::ffff:192.0.2.42'), '192.0.2.42');
  assert.equal(ipv4AddressFromMappedIpv6('::ffff:c000:22a'), '192.0.2.42');
  assert.equal(ipv4AddressFromMappedIpv6('2001:db8::1'), undefined);
  assert.equal(ipv4AddressFromMappedIpv6('192.0.2.42'), undefined);
  assert.equal(ipv4AddressFromMappedIpv6('invalid'), undefined);
});

test('matches Envoy default internal address ranges exactly', () => {
  for (const address of ['10.0.0.1', '172.16.0.1', '172.31.255.254', '192.168.1.1', '127.0.0.1', 'fd00::1', '::1']) {
    assert.equal(ipAddressIsEnvoyInternal(address), true, address);
  }
  for (const address of ['172.15.255.254', '172.32.0.1', '127.0.0.2', 'fc00::1', '::ffff:10.0.0.1', '::ffff:127.0.0.1', '198.51.100.1', 'invalid']) {
    assert.equal(ipAddressIsEnvoyInternal(address), false, address);
  }
});

test('formats IP addresses without ports and masks IPv4 and IPv6 prefixes', () => {
  assert.equal(ipAddressWithoutPort('192.0.2.42'), '192.0.2.42');
  assert.equal(ipAddressWithoutPort('192.0.2.42', 24), '192.0.2.0/24');
  assert.equal(ipAddressWithoutPort('192.0.2.42', 0), '0.0.0.0/0');
  assert.equal(ipAddressWithoutPort('2001:db8::1', 0), '::/0');
  assert.equal(ipAddressWithoutPort('2001:db8::1', 128), '2001:db8::1/128');
  assert.equal(ipAddressWithoutPort('2001:db8:1234:5678:9abc:def0:1234:5678', 64), '2001:db8:1234:5678::/64');
  assert.equal(ipAddressWithoutPort('::ffff:192.0.2.42', 120), '::ffff:192.0.2.0/120');
  assert.equal(ipAddressWithoutPort('192.0.2.42', 33), undefined);
  assert.equal(ipAddressWithoutPort('invalid', 24), undefined);
  assert.equal(ipAddressWithoutPort(undefined), undefined);
});

test('encodes IPv4 and IPv6 addresses as network-order bytes', () => {
  assert.deepEqual([...ipAddressBytes('192.0.2.1')], [192, 0, 2, 1]);
  assert.deepEqual([...ipAddressBytes('2001:db8::1')], [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 1,
  ]);
  assert.equal(ipAddressBytes('not-an-ip'), undefined);
});
