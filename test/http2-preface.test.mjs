import assert from 'node:assert/strict';
import { connect, createServer } from 'node:net';
import { once } from 'node:events';
import test from 'node:test';
import { inspectHttp2Preface } from '../dist/http2-preface.js';

async function inspectSocketPayload(payload, cuts = []) {
  const server = createServer({ pauseOnConnect: true }, (socket) => {
    void inspectHttp2Preface(socket).then((isHttp2) => {
      const chunks = [];
      socket.on('data', (chunk) => chunks.push(chunk));
      socket.once('end', () => {
        socket.destroy();
        resolveResult({ isHttp2, bytes: Buffer.concat(chunks) });
      });
      socket.resume();
    }, rejectResult);
  });
  let resolveResult;
  let rejectResult;
  const result = new Promise((resolve, reject) => {
    resolveResult = resolve;
    rejectResult = reject;
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const client = connect(server.address().port, '127.0.0.1');
  await once(client, 'connect');
  let offset = 0;
  for (const cut of cuts) {
    client.write(payload.subarray(offset, cut));
    offset = cut;
    await new Promise((resolve) => setTimeout(resolve, 3));
  }
  client.end(payload.subarray(offset));
  try {
    return await result;
  } finally {
    client.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

test('recognizes a fragmented HTTP/2 prior-knowledge preface and restores every byte', async () => {
  const preface = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
  const payload = Buffer.concat([preface, Buffer.from('SETTINGS frame')]);
  const result = await inspectSocketPayload(payload, [5, 13, 21]);
  assert.equal(result.isHttp2, true);
  assert.deepEqual(result.bytes, payload);
});

test('selects HTTP/1.1 on the first mismatching byte and restores every byte', async () => {
  const payload = Buffer.from('POST /items HTTP/1.1\r\nHost: example.test\r\n\r\nbody');
  const result = await inspectSocketPayload(payload);
  assert.equal(result.isHttp2, false);
  assert.deepEqual(result.bytes, payload);
});

test('rejects an HTTP/2-looking prefix after the first mismatch', async () => {
  const payload = Buffer.from('PRI * HTTP/2.0\r\n\r\nSMXX');
  const result = await inspectSocketPayload(payload);
  assert.equal(result.isHttp2, false);
  assert.deepEqual(result.bytes, payload);
});
