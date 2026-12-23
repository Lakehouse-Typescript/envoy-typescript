import assert from 'node:assert/strict';
import { createServer, connect } from 'node:net';
import { once } from 'node:events';
import test from 'node:test';
import { readProxyProtocolHeader } from '../dist/proxy-protocol.js';

const proxyV2Signature = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);

function proxyV2Header({
  sourceAddress = [203, 0, 113, 7],
  destinationAddress = [198, 51, 100, 9],
  sourcePort = 41234,
  destinationPort = 443,
  tlvs = [],
} = {}) {
  const address = Buffer.alloc(12);
  Buffer.from(sourceAddress).copy(address, 0);
  Buffer.from(destinationAddress).copy(address, 4);
  address.writeUInt16BE(sourcePort, 8);
  address.writeUInt16BE(destinationPort, 10);
  const encodedTlvs = tlvs.map(({ type, value }) => {
    const output = Buffer.alloc(3 + value.length);
    output[0] = type;
    output.writeUInt16BE(value.length, 1);
    value.copy(output, 3);
    return output;
  });
  const payload = Buffer.concat([address, ...encodedTlvs]);
  const fixed = Buffer.alloc(4);
  fixed[0] = 0x21;
  fixed[1] = 0x11;
  fixed.writeUInt16BE(payload.length, 2);
  return Buffer.concat([proxyV2Signature, fixed, payload]);
}

async function readFromClient({ payload, payloadParts, options, writeReply = true }) {
  let resolveResult;
  let rejectResult;
  const result = new Promise((resolve, reject) => {
    resolveResult = resolve;
    rejectResult = reject;
  });
  const server = createServer({ pauseOnConnect: true }, (socket) => {
    void readProxyProtocolHeader(socket, options).then((header) => {
      socket.once('data', (remainder) => {
        if (writeReply) socket.end(remainder);
        resolveResult({ header, remainder });
      });
      socket.resume();
    }, (error) => {
      rejectResult(error);
      socket.destroy();
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const client = connect(server.address().port, '127.0.0.1');
  try {
    await once(client, 'connect');
    const parts = payloadParts ?? [payload];
    for (let index = 0; index < parts.length; index += 1) {
      await new Promise((resolve, reject) => client.write(parts[index], (error) => error ? reject(error) : resolve()));
      if (index + 1 < parts.length) await new Promise((resolve) => setTimeout(resolve, 5));
    }
    const value = await result;
    if (writeReply) {
      const [reply] = await once(client, 'data');
      assert.deepEqual(reply, value.remainder);
    }
    return value;
  } finally {
    client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

const defaultOptions = {
  allowRequestsWithoutProxyProtocol: false,
  disallowedVersions: new Set(),
  timeoutMs: 1_000,
  continueOnTimeout: false,
};

test('reads a fragmented PROXY v2 header, extracts TLVs, and restores payload bytes', async () => {
  const header = proxyV2Header({ tlvs: [{ type: 224, value: Buffer.from([0xa1, 0xb2]) }] });
  const value = await readFromClient({
    payloadParts: [header.subarray(0, 5), header.subarray(5, 12), Buffer.concat([header.subarray(12), Buffer.from('payload')])],
    options: defaultOptions,
  });
  assert.deepEqual(value.header, {
    version: 'V2',
    addresses: {
      sourceAddress: '203.0.113.7',
      sourcePort: 41234,
      destinationAddress: '198.51.100.9',
      destinationPort: 443,
    },
    tlvs: [{ type: 224, value: Buffer.from([0xa1, 0xb2]) }],
  });
  assert.equal(value.remainder.toString(), 'payload');
});

test('reads PROXY v1 addresses and preserves bytes after the line', async () => {
  const value = await readFromClient({
    payload: Buffer.from('PROXY TCP4 203.0.113.7 198.51.100.9 41234 443\r\npayload'),
    options: defaultOptions,
  });
  assert.deepEqual(value.header, {
    version: 'V1',
    addresses: {
      sourceAddress: '203.0.113.7',
      sourcePort: 41234,
      destinationAddress: '198.51.100.9',
      destinationPort: 443,
    },
    tlvs: [],
  });
  assert.equal(value.remainder.toString(), 'payload');
});

test('reads PROXY v2 IPv6 source and destination addresses', async () => {
  const source = Buffer.from('20010db8000000000000000000000001', 'hex');
  const destination = Buffer.from('20010db8000000000000000000000002', 'hex');
  const address = Buffer.alloc(36);
  source.copy(address, 0);
  destination.copy(address, 16);
  address.writeUInt16BE(12345, 32);
  address.writeUInt16BE(443, 34);
  const fixed = Buffer.alloc(4);
  fixed[0] = 0x21;
  fixed[1] = 0x21;
  fixed.writeUInt16BE(address.length, 2);
  const value = await readFromClient({
    payload: Buffer.concat([proxyV2Signature, fixed, address, Buffer.from('payload')]),
    options: defaultOptions,
  });
  assert.deepEqual(value.header, {
    version: 'V2',
    addresses: {
      sourceAddress: '2001:db8::1',
      sourcePort: 12345,
      destinationAddress: '2001:db8::2',
      destinationPort: 443,
    },
    tlvs: [],
  });
  assert.equal(value.remainder.toString(), 'payload');
});

test('allows ordinary traffic when the listener permits missing PROXY headers', async () => {
  const value = await readFromClient({
    payload: Buffer.from('ordinary traffic'),
    options: { ...defaultOptions, allowRequestsWithoutProxyProtocol: true },
  });
  assert.equal(value.header, undefined);
  assert.equal(value.remainder.toString(), 'ordinary traffic');
});

test('ignores configured disallowed versions when missing headers are allowed', async () => {
  const value = await readFromClient({
    payload: Buffer.from('PROXordinary traffic'),
    options: { ...defaultOptions, allowRequestsWithoutProxyProtocol: true, disallowedVersions: new Set(['V1']) },
  });
  assert.equal(value.header, undefined);
  assert.equal(value.remainder.toString(), 'PROXordinary traffic');
});

test('ignores TLV payloads on PROXY v2 LOCAL headers', async () => {
  const header = proxyV2Header({ tlvs: [{ type: 224, value: Buffer.from('local-tlv') }] });
  header[12] = 0x20;
  header[13] = 0x11;
  const value = await readFromClient({
    payload: Buffer.concat([header, Buffer.from('payload')]),
    options: defaultOptions,
  });
  assert.deepEqual(value.header, { version: 'V2', tlvs: [] });
  assert.equal(value.remainder.toString(), 'payload');
});

test('rejects ordinary traffic when the PROXY header is required', async () => {
  await assert.rejects(readFromClient({
    payload: Buffer.from('ordinary traffic'),
    options: defaultOptions,
    writeReply: false,
  }), /PROXY protocol header is required/);
});
