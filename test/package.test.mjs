import assert from 'node:assert/strict';
import test from 'node:test';
import { EnvoyProxy, parseBootstrap } from 'envoy-typescript';

test('exports the bootstrap parser and proxy from the package root', () => {
  assert.equal(typeof EnvoyProxy, 'function');
  assert.equal(typeof parseBootstrap, 'function');
});
