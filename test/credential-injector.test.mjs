import assert from 'node:assert/strict';
import test from 'node:test';
import { injectGenericCredential } from '../dist/credential-injector.js';

const config = (overrides = {}) => ({
  overwrite: false,
  allowRequestWithoutCredential: false,
  credential: {
    secret: { name: 'credential', source: 'static', initialFetchTimeoutMs: 15_000 },
    headerName: 'authorization',
    headerValuePrefix: 'Bearer ',
  },
  ...overrides,
});

test('injects a generic credential with its configured prefix', () => {
  const result = injectGenericCredential({}, config(), Buffer.from('token'));
  assert.equal(result.denied, false);
  assert.equal(result.headers.authorization, 'Bearer token');
});

test('preserves request headers unless overwrite is enabled', () => {
  const existing = { authorization: 'Bearer caller-token' };
  const preserved = injectGenericCredential(existing, config(), Buffer.from('proxy-token'));
  assert.equal(preserved.denied, false);
  assert.deepEqual(preserved.headers, existing);

  const replaced = injectGenericCredential(existing, config({ overwrite: true }), Buffer.from('proxy-token'));
  assert.equal(replaced.denied, false);
  assert.equal(replaced.headers.authorization, 'Bearer proxy-token');
});

test('fails closed when the secret is missing or cannot form a valid header', () => {
  const missing = injectGenericCredential({}, config(), undefined);
  assert.equal(missing.denied, true);

  const invalid = injectGenericCredential({}, config(), Buffer.from('token\r\ninjected: value'));
  assert.equal(invalid.denied, true);
});

test('allows the request through without a credential when configured', () => {
  const inputHeaders = { authorization: 'Bearer caller-token' };
  const allowed = config({ allowRequestWithoutCredential: true, overwrite: true });
  const missing = injectGenericCredential(inputHeaders, allowed, undefined);
  assert.equal(missing.denied, false);
  assert.deepEqual(missing.headers, inputHeaders);

  const invalid = injectGenericCredential({}, allowed, Buffer.from('token\r\ninjected: value'));
  assert.equal(invalid.denied, false);
  assert.deepEqual(invalid.headers, {});
});
