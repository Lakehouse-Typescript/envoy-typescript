import assert from 'node:assert/strict';
import { createConnection, createServer } from 'node:net';
import { once } from 'node:events';
import test from 'node:test';
import { originalDestinationForSocket } from '../dist/original-destination.js';

test('uses the accepted socket destination when no transparent destination is present', async () => {
  const server = createServer((socket) => {
    const destination = originalDestinationForSocket(socket);
    socket.end();
    resolveDestination(destination);
  });
  let resolveDestination;
  let rejectDestination;
  const destinationPromise = new Promise((resolve, reject) => {
    resolveDestination = resolve;
    rejectDestination = reject;
  });
  server.once('error', rejectDestination);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  const client = createConnection(address.port, '127.0.0.1');
  await once(client, 'connect');
  const destination = await destinationPromise;
  assert.deepEqual(destination, { address: '127.0.0.1', port: address.port });
  await new Promise((resolve) => server.close(resolve));
});
