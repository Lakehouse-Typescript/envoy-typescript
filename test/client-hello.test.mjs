import assert from 'node:assert/strict';
import { connect, createServer } from 'node:net';
import { once } from 'node:events';
import test from 'node:test';
import { inspectClientHello } from '../dist/client-hello.js';

function clientHello(serverName, applicationProtocols, options = {}) {
  const cipherSuites = options.cipherSuites ?? [0x1301];
  const signatureAlgorithms = options.signatureAlgorithms ?? [0x0403, 0x0804];
  const supportedGroups = options.supportedGroups ?? [23, 24, 25];
  const supportedVersions = options.supportedVersions ?? [0x0304, 0x0303];
  const host = Buffer.from(serverName, 'ascii');
  const serverNameEntry = Buffer.concat([Buffer.from([0]), Buffer.from([host.length >> 8, host.length & 0xff]), host]);
  const serverNameList = Buffer.concat([Buffer.from([serverNameEntry.length >> 8, serverNameEntry.length & 0xff]), serverNameEntry]);
  const serverNameExtension = Buffer.concat([Buffer.from([0, 0, serverNameList.length >> 8, serverNameList.length & 0xff]), serverNameList]);
  const protocolValues = applicationProtocols.map((value) => {
    const bytes = Buffer.from(value, 'ascii');
    return Buffer.concat([Buffer.from([bytes.length]), bytes]);
  });
  const protocolList = Buffer.concat(protocolValues);
  const alpnBody = Buffer.concat([Buffer.from([protocolList.length >> 8, protocolList.length & 0xff]), protocolList]);
  const alpnExtension = Buffer.concat([Buffer.from([0, 16, alpnBody.length >> 8, alpnBody.length & 0xff]), alpnBody]);
  const uint16Extension = (type, values) => {
    const bytes = Buffer.alloc(values.length * 2);
    values.forEach((value, index) => bytes.writeUInt16BE(value, index * 2));
    const body = Buffer.concat([Buffer.from([bytes.length >> 8, bytes.length & 0xff]), bytes]);
    return Buffer.concat([Buffer.from([type >> 8, type & 0xff, body.length >> 8, body.length & 0xff]), body]);
  };
  const versionsBytes = Buffer.alloc(supportedVersions.length * 2);
  supportedVersions.forEach((version, index) => versionsBytes.writeUInt16BE(version, index * 2));
  const versionsBody = Buffer.concat([Buffer.from([versionsBytes.length]), versionsBytes]);
  const versionsExtension = Buffer.concat([
    Buffer.from([0, 43, versionsBody.length >> 8, versionsBody.length & 0xff]),
    versionsBody,
  ]);
  const extensions = Buffer.concat([
    serverNameExtension,
    alpnExtension,
    uint16Extension(13, signatureAlgorithms),
    uint16Extension(10, supportedGroups),
    versionsExtension,
  ]);
  const body = Buffer.concat([
    Buffer.from([3, 3]),
    Buffer.alloc(32, 7),
    Buffer.from([0]),
    Buffer.from([(cipherSuites.length * 2) >> 8, (cipherSuites.length * 2) & 0xff]),
    ...cipherSuites.flatMap((suite) => [Buffer.from([suite >> 8, suite & 0xff])]),
    Buffer.from([1, 0]),
    Buffer.from([extensions.length >> 8, extensions.length & 0xff]),
    extensions,
  ]);
  const handshake = Buffer.alloc(4 + body.length);
  handshake[0] = 1;
  handshake.writeUIntBE(body.length, 1, 3);
  body.copy(handshake, 4);
  const split = Math.floor(handshake.length / 2);
  return Buffer.concat([record(handshake.subarray(0, split)), record(handshake.subarray(split))]);
}

function record(body) {
  const header = Buffer.from([22, 3, 1, body.length >> 8, body.length & 0xff]);
  return Buffer.concat([header, body]);
}

async function inspectInput(input, options = { maxClientHelloSize: 16_384, timeoutMs: 1_000, continueOnTimeout: false }) {
  let resolveInspection;
  const inspected = new Promise((resolve) => { resolveInspection = resolve; });
  const server = createServer({ pauseOnConnect: true }, (socket) => {
    void inspectClientHello(socket, options).then(async (info) => {
      const chunks = [];
      let length = 0;
      const bytes = new Promise((resolve) => {
        socket.on('data', (chunk) => {
          chunks.push(chunk);
          length += chunk.length;
          if (length >= input.length) {
            socket.pause();
            resolve(Buffer.concat(chunks, length).subarray(0, input.length));
          }
        });
        socket.resume();
      });
      resolveInspection({ info, bytes: await bytes });
    }).catch((error) => resolveInspection({ error }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const client = connect(server.address().port, '127.0.0.1');
  try {
    await once(client, 'connect');
    client.write(input);
    return await inspected;
  } finally {
    client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

test('inspects fragmented TLS ClientHello SNI and ALPN while restoring input bytes', async () => {
  const input = clientHello('api.example.test', ['h2', 'http/1.1']);
  const result = await inspectInput(input);
  assert.deepEqual(result.info, {
    transportProtocol: 'tls',
    serverName: 'api.example.test',
    applicationProtocols: ['h2', 'http/1.1'],
    cipherSuites: [0x1301],
    signatureAlgorithms: [0x0403, 0x0804],
    supportedGroups: [23, 24, 25],
    supportedVersions: [0x0304, 0x0303],
    malformed: false,
  });
  assert.deepEqual(result.bytes, input);
});

test('recognizes plaintext and restores the first application bytes', async () => {
  const input = Buffer.from('GET /health HTTP/1.1\r\n');
  const result = await inspectInput(input);
  assert.deepEqual(result.info, { transportProtocol: 'raw_buffer', applicationProtocols: [], malformed: false });
  assert.deepEqual(result.bytes, input);
});

test('respects listener-filter timeout continuation behavior', async () => {
  let resolveResult;
  const inspected = new Promise((resolve) => { resolveResult = resolve; });
  const server = createServer({ pauseOnConnect: true }, (socket) => {
    void inspectClientHello(socket, { maxClientHelloSize: 16_384, timeoutMs: 20, continueOnTimeout: false })
      .then(resolveResult);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const client = connect(server.address().port, '127.0.0.1');
  try {
    await once(client, 'connect');
    assert.equal((await inspected).timedOut, true);
  } finally {
    client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
});
