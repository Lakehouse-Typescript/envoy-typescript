import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import test from 'node:test';

let native;
try {
  native = createRequire(import.meta.url)('../build/Release/envoy_ticket_keys.node');
} catch {
  native = undefined;
}

test('sends IPv4 UDP datagrams with a per-packet source address', {
  skip: process.platform !== 'linux' || typeof native?.sendUdpDatagramWithSource !== 'function',
}, async () => {
  const upstream = createSocket('udp4');
  upstream.bind(0, '127.0.0.1');
  await once(upstream, 'listening');

  const sender = createSocket('udp4');
  sender.bind(0, '0.0.0.0');
  await once(sender, 'listening');

  try {
    const datagram = once(upstream, 'message');
    const message = Buffer.from('source-selected');
    native.sendUdpDatagramWithSource(
      sender._handle.fd,
      message,
      '127.0.0.1',
      upstream.address().port,
      '127.0.0.1',
    );
    const [received, remote] = await datagram;
    assert.deepEqual(received, message);
    assert.equal(remote.address, '127.0.0.1');
  } finally {
    await Promise.all([upstream, sender].map((socket) => new Promise((resolve) => socket.close(resolve))));
  }
});

test('sends IPv6 UDP datagrams with a per-packet source address', {
  skip: process.platform !== 'linux' || typeof native?.sendUdpDatagramWithSource !== 'function',
}, async () => {
  const upstream = createSocket('udp6');
  upstream.bind(0, '::1');
  await once(upstream, 'listening');

  const sender = createSocket('udp6');
  sender.bind(0, '::1');
  await once(sender, 'listening');

  try {
    const datagram = once(upstream, 'message');
    const message = Buffer.from('source-selected-v6');
    native.sendUdpDatagramWithSource(
      sender._handle.fd,
      message,
      '::1',
      upstream.address().port,
      '::1',
    );
    const [received, remote] = await datagram;
    assert.deepEqual(received, message);
    assert.equal(remote.address, '::1');
  } finally {
    await Promise.all([upstream, sender].map((socket) => new Promise((resolve) => socket.close(resolve))));
  }
});

test('rejects mismatched IPv4 and IPv6 source and destination addresses', {
  skip: process.platform !== 'linux' || typeof native?.sendUdpDatagramWithSource !== 'function',
}, async () => {
  const sender = createSocket('udp4');
  sender.bind(0, '127.0.0.1');
  await once(sender, 'listening');
  try {
    assert.throws(
      () => native.sendUdpDatagramWithSource(sender._handle.fd, Buffer.from('invalid'), '::1', 1, '127.0.0.1'),
      /source and destination IP addresses must have the same family/,
    );
  } finally {
    await new Promise((resolve) => sender.close(resolve));
  }
});
