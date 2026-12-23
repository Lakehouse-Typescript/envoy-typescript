import assert from 'node:assert/strict';
import test from 'node:test';
import { authenticateApiKey } from '../dist/api-key-auth.js';

function credential(key, client = 'client') {
  return { key, client };
}

function source({ header = '', query = '', cookie = '' } = {}) {
  return { header, query, cookie };
}

test('extracts the first non-empty key source with Envoy source precedence', () => {
  const config = {
    credentials: [credential('header-key', 'header-client'), credential('cookie-key', 'cookie-client')],
    keySources: [source({ header: 'x-api-key', query: 'key', cookie: 'session' }), source({ cookie: 'fallback' })],
  };
  const headers = {
    'x-api-key': 'Bearer header-key',
    ':path': '/items?key=query-key',
    cookie: 'session=cookie-key',
  };

  assert.deepEqual(authenticateApiKey(config, undefined, headers), { kind: 'allowed', client: 'header-client' });
});

test('uses decoded query values, keeps plus signs, and checks only the first duplicate value', () => {
  const config = {
    credentials: [credential('client+key'), credential('second-key')],
    keySources: [source({ query: 'api key' })],
  };
  assert.deepEqual(authenticateApiKey(config, undefined, { ':path': '/items?api%20key=client%2Bkey&api%20key=second-key' }), {
    kind: 'allowed',
    client: 'client',
  });
  assert.deepEqual(authenticateApiKey({
    credentials: [credential('client+key')],
    keySources: [source({ query: 'token' })],
  }, undefined, { ':path': '/items?token=client+key' }), { kind: 'allowed', client: 'client' });
  assert.deepEqual(authenticateApiKey({
    credentials: [credential('\uFFFD')],
    keySources: [source({ query: 'token' })],
  }, undefined, { ':path': '/items?token=%FF' }), { kind: 'unknown_api_key' });
  assert.deepEqual(authenticateApiKey({
    credentials: [credential('\uFEFFclient-key')],
    keySources: [source({ query: 'token' })],
  }, undefined, { ':path': '/items?token=%EF%BB%BFclient-key' }), { kind: 'allowed', client: 'client' });

  const firstEmpty = {
    ...config,
    keySources: [source({ query: 'key' }), source({ cookie: 'fallback' })],
  };
  assert.deepEqual(authenticateApiKey(firstEmpty, undefined, {
    ':path': '/items?key=&key=second-key',
    cookie: 'fallback=client+key',
  }), { kind: 'allowed', client: 'client' });
});

test('uses the first matching cookie value across repeated Cookie fields', () => {
  const config = {
    credentials: [credential('cookie-key', 'cookie-client')],
    keySources: [source({ cookie: 'session' })],
  };
  assert.deepEqual(authenticateApiKey(config, undefined, {
    cookie: ['other=one; session="cookie-key"', 'session=ignored'],
  }), { kind: 'allowed', client: 'cookie-client' });
});

test('applies route credentials, source, client, and forwarding overrides', () => {
  const config = {
    credentials: [credential('base-key', 'base-client')],
    keySources: [source({ header: 'x-api-key' })],
    forwarding: { header: 'x-authenticated-client', hideCredentials: true },
  };
  const route = {
    disabled: false,
    config: {
      credentials: [credential('route-key', 'route-client')],
      keySources: [source({ header: 'x-route-key' })],
      allowedClients: ['route-client'],
    },
  };
  const headers = { 'x-api-key': 'base-key', 'x-route-key': 'route-key' };

  assert.deepEqual(authenticateApiKey(config, route, headers), { kind: 'allowed', client: 'route-client' });
  assert.equal(headers['x-authenticated-client'], 'route-client');
  assert.equal(headers['x-route-key'], undefined);
  assert.equal(headers['x-api-key'], 'base-key');

  const deniedRoute = {
    ...route,
    config: { ...route.config, allowedClients: ['another-client'] },
  };
  assert.deepEqual(authenticateApiKey(config, deniedRoute, { 'x-route-key': 'route-key' }), { kind: 'client_not_allowed' });
});

test('an explicit empty route forwarding message disables filter-level forwarding', () => {
  const config = {
    credentials: [credential('key')],
    keySources: [source({ header: 'x-api-key' })],
    forwarding: { header: 'x-client-id', hideCredentials: true },
  };
  const route = {
    disabled: false,
    config: {
      credentials: [],
      keySources: [],
      allowedClients: [],
      forwarding: { header: '', hideCredentials: false },
    },
  };
  const headers = { 'x-api-key': 'key' };
  assert.deepEqual(authenticateApiKey(config, route, headers), { kind: 'allowed', client: 'client' });
  assert.equal(headers['x-client-id'], undefined);
  assert.equal(headers['x-api-key'], 'key');
});

test('hides all effective key sources and leaves pathless CONNECT requests safe', () => {
  const config = {
    credentials: [credential('header-key')],
    keySources: [
      source({ header: 'x-api-key' }),
      source({ query: 'token' }),
      source({ cookie: 'session' }),
    ],
    forwarding: { header: 'x-client-id', hideCredentials: true },
  };
  const headers = {
    'x-api-key': 'header-key',
    ':path': '/items?limit=two%20words&token=first&token=second&other=value',
    cookie: ['session=one; theme=dark', 'session=two'],
  };
  assert.deepEqual(authenticateApiKey(config, undefined, headers), { kind: 'allowed', client: 'client' });
  assert.equal(headers['x-api-key'], undefined);
  assert.equal(headers[':path'], '/items?limit=two words&other=value');
  assert.equal(headers.cookie, 'theme=dark');

  const connectHeaders = { 'x-api-key': 'header-key' };
  assert.deepEqual(authenticateApiKey(config, undefined, connectHeaders), { kind: 'allowed', client: 'client' });
  assert.equal(connectHeaders['x-api-key'], undefined);
  assert.equal(Object.hasOwn(connectHeaders, ':path'), false);
});

test('reports missing source, credentials, key, unknown key, and forbidden client states', () => {
  assert.deepEqual(authenticateApiKey({ credentials: [], keySources: [] }, undefined, {}), { kind: 'missing_key_sources' });
  assert.deepEqual(authenticateApiKey({ credentials: [], keySources: [source({ header: 'x-key' })] }, undefined, {}), {
    kind: 'missing_credentials',
  });
  const config = {
    credentials: [credential('known-key', 'known-client')],
    keySources: [source({ header: 'x-key' })],
  };
  assert.deepEqual(authenticateApiKey(config, undefined, {}), { kind: 'missing_api_key' });
  assert.deepEqual(authenticateApiKey(config, undefined, { 'x-key': 'unknown' }), { kind: 'unknown_api_key' });
});
