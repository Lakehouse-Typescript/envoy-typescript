import assert from 'node:assert/strict';
import test from 'node:test';
import { udpTunnelRetryDelayMs } from '../dist/udp-tunnel-retry.js';

test('uses full jitter for exponentially increasing UDP tunnel retry delays', () => {
  assert.equal(udpTunnelRetryDelayMs(10, 100, 1, () => 0), 0);
  assert.equal(udpTunnelRetryDelayMs(10, 100, 1, () => 0.999), 9);
  assert.equal(udpTunnelRetryDelayMs(10, 100, 2, () => 0.999), 19);
  assert.equal(udpTunnelRetryDelayMs(10, 25, 6, () => 0.999), 24);
});
