import assert from 'node:assert/strict';
import {
  constants,
  createHmac,
  generateKeyPairSync,
  sign as signBytes,
} from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { request as httpRequest, createServer as createHttpServer } from 'node:http';
import { connect as connectTcp, createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { ConfigurationError, normalizeBootstrap } from '../dist/config.js';
import { extractJwtTokens, JwtTokenCache, loadJwtJwks, verifyJwtToken } from '../dist/jwt-authn.js';
import { EnvoyProxy } from '../dist/proxy.js';
import { httpBootstrap } from './fixtures.mjs';

async function start(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

async function startProxyProtocolV1Bridge(targetPort) {
  const headers = [];
  const sockets = new Set();
  const server = createTcpServer((client) => {
    sockets.add(client);
    client.once('close', () => sockets.delete(client));
    let buffer = Buffer.alloc(0);
    let headerReceived = false;
    let target;
    let pending = Buffer.alloc(0);
    client.on('data', (chunk) => {
      if (headerReceived) {
        if (target === undefined || target.connecting) pending = Buffer.concat([pending, chunk]);
        else if (!target.destroyed) target.write(chunk);
        return;
      }
      buffer = Buffer.concat([buffer, chunk]);
      const lineEnd = buffer.indexOf('\r\n');
      if (lineEnd === -1) return;
      headers.push(buffer.subarray(0, lineEnd + 2).toString());
      headerReceived = true;
      if (buffer.length > lineEnd + 2) pending = buffer.subarray(lineEnd + 2);
      buffer = Buffer.alloc(0);
      target = connectTcp(targetPort, '127.0.0.1');
      sockets.add(target);
      target.once('close', () => sockets.delete(target));
      target.once('connect', () => {
        if (pending.length > 0) target.write(pending);
        pending = Buffer.alloc(0);
      });
      target.on('data', (response) => {
        if (!client.destroyed && client.writable) client.write(response);
      });
      target.once('error', () => client.destroy());
      client.once('close', () => target.destroy());
    });
  });
  const port = await start(server);
  return {
    port,
    headers,
    close: () => new Promise((resolve) => {
      for (const socket of sockets) socket.destroy();
      server.close(resolve);
    }),
  };
}

function sendHttp(port, path, headers = {}, method = 'GET') {
  return new Promise((resolve, reject) => {
    const request = httpRequest({ hostname: '127.0.0.1', port, path, method, headers: { host: 'api.example.test', ...headers } }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({
        status: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    request.once('error', reject);
    request.end();
  });
}

function encodeJson(value) {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

function createJwt(payload, key, algorithm, extraHeader = {}) {
  const header = encodeJson({ alg: algorithm, kid: 'signing-key', ...extraHeader });
  const body = encodeJson(payload);
  const signingInput = `${header}.${body}`;
  const input = Buffer.from(signingInput, 'ascii');
  let signature;
  if (algorithm.startsWith('HS')) {
    signature = createHmac(`sha${algorithm.slice(2)}`, key).update(input).digest();
  } else if (algorithm.startsWith('PS')) {
    signature = signBytes(`sha${algorithm.slice(2)}`, input, {
      key: key.privateKey,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: Number(algorithm.slice(2)) / 8,
    });
  } else if (algorithm.startsWith('ES')) {
    signature = signBytes(`sha${algorithm.slice(2)}`, input, { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  } else if (algorithm === 'EdDSA') {
    signature = signBytes(null, input, key.privateKey);
  } else {
    signature = signBytes(`sha${algorithm.slice(2)}`, input, key.privateKey);
  }
  return `${signingInput}.${signature.toString('base64url')}`;
}

function rsaKeyPair() {
  return generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function publicJwk(keyPair, algorithm = 'RS256') {
  return { ...keyPair.publicKey.export({ format: 'jwk' }), kid: 'signing-key', alg: algorithm, use: 'sig' };
}

function jwtProvider(overrides = {}) {
  return {
    issuer: 'https://issuer.example.test',
    audiences: ['api.example.test'],
    localJwks: { kind: 'inline', value: Buffer.from('{}') },
    fromHeaders: [],
    fromParams: [],
    fromCookies: [],
    forward: false,
    forwardPayloadHeader: '',
    padForwardPayloadHeader: false,
    payloadInMetadata: '',
    clockSkewSeconds: 60,
    requireExpiration: false,
    ...overrides,
  };
}

async function loadJwks(keys) {
  return loadJwtJwks({ kind: 'inline', value: Buffer.from(JSON.stringify({ keys })) });
}

function addCluster(bootstrap, name, port) {
  const cluster = structuredClone(bootstrap.static_resources.clusters[0]);
  cluster.name = name;
  cluster.load_assignment.cluster_name = name;
  cluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value = port;
  bootstrap.static_resources.clusters.push(cluster);
}

function addRemoteJwtConfig(bootstrap, port, remoteOverrides = {}) {
  const hcm = addJwtFilter(bootstrap, {
    providers: {
      primary: {
        issuer: 'https://issuer.example.test',
        audiences: ['api.example.test'],
        remote_jwks: {
          http_uri: { uri: `http://keys.example.test:${port}/tenant/jwks?keyset=primary`, cluster: 'keys', timeout: '1s' },
          ...remoteOverrides,
        },
      },
    },
    rules: [{ match: { prefix: '/api' }, requires: { provider_name: 'primary' } }],
  });
  hcm.route_config.virtual_hosts[0].routes.unshift({ match: { prefix: '/api' }, route: { cluster: 'backend' } });
  return hcm;
}

function jwtFilter(config = {}) {
  return {
    name: 'envoy.filters.http.jwt_authn',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication',
      providers: {
        primary: {
          issuer: 'https://issuer.example.test',
          local_jwks: { inline_string: '{"keys":[]}' },
        },
      },
      ...config,
    },
  };
}

function addJwtFilter(bootstrap, config = {}) {
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(jwtFilter(config));
  return hcm;
}

test('verifies RSA, RSA-PSS, ECDSA, EdDSA, and HMAC JWT signatures', async () => {
  const claims = { iss: 'https://issuer.example.test', aud: 'api.example.test', exp: Math.floor(Date.now() / 1_000) + 60 };
  const algorithms = [
    ['RS256', rsaKeyPair()],
    ['PS256', rsaKeyPair()],
    ['ES256', generateKeyPairSync('ec', { namedCurve: 'P-256' })],
    ['ES512', generateKeyPairSync('ec', { namedCurve: 'secp521r1' })],
    ['EdDSA', generateKeyPairSync('ed25519')],
    ['HS256', Buffer.alloc(32, 7)],
  ];

  for (const [algorithm, key] of algorithms) {
    const jwk = typeof key === 'object' && 'publicKey' in key
      ? publicJwk(key, algorithm)
      : { kty: 'oct', k: key.toString('base64url'), kid: 'signing-key', alg: algorithm, use: 'sig' };
    const jwks = await loadJwks([jwk]);
    const token = createJwt(claims, key, algorithm);
    const result = verifyJwtToken(token, jwtProvider(), jwks);
    assert.equal(result.kind, 'allowed', `${algorithm} should verify`);
    assert.deepEqual(result.jwt.payload, claims);
  }
});

test('checks JWT issuer, audience, time, expiration policy, and key id', async () => {
  const keyPair = rsaKeyPair();
  const jwks = await loadJwks([publicJwk(keyPair)]);
  const current = Math.floor(Date.now() / 1_000);
  const token = createJwt({ iss: 'https://issuer.example.test', aud: ['other', 'api.example.test'], exp: current + 60 }, keyPair, 'RS256');
  assert.equal(verifyJwtToken(token, jwtProvider(), jwks).kind, 'allowed');

  const wrongAudience = verifyJwtToken(token, jwtProvider({ audiences: ['admin.example.test'] }), jwks);
  assert.equal(wrongAudience.kind, 'invalid');
  assert.equal(wrongAudience.audienceFailure, true);

  assert.equal(verifyJwtToken(token, jwtProvider({ issuer: 'https://other.example.test' }), jwks).kind, 'invalid');
  assert.equal(verifyJwtToken(createJwt({ iss: 'https://issuer.example.test', exp: current - 120 }, keyPair, 'RS256'), jwtProvider(), jwks).kind, 'invalid');
  assert.equal(verifyJwtToken(createJwt({ iss: 'https://issuer.example.test', exp: current + 120 }, keyPair, 'RS256'), jwtProvider({ maxLifetimeSeconds: 60 }), jwks).kind, 'invalid');
  assert.equal(verifyJwtToken(createJwt({ iss: 'https://issuer.example.test', nbf: current + 120 }, keyPair, 'RS256'), jwtProvider(), jwks).kind, 'invalid');
  assert.equal(verifyJwtToken(createJwt({ iss: 'https://issuer.example.test' }, keyPair, 'RS256'), jwtProvider({ requireExpiration: true }), jwks).kind, 'invalid');
  assert.equal(verifyJwtToken(createJwt({ iss: 'https://issuer.example.test' }, keyPair, 'RS256'), jwtProvider({ maxLifetimeSeconds: 60 }), jwks).kind, 'invalid');
  assert.equal(verifyJwtToken(createJwt({ iss: 'https://issuer.example.test', exp: current + 60 }, keyPair, 'RS256', { kid: 'other-key' }), jwtProvider(), jwks).kind, 'invalid');
  assert.equal(verifyJwtToken(createJwt({ iss: 'https://issuer.example.test', exp: current + 60 }, keyPair, 'RS256', { crit: ['b64'] }), jwtProvider(), jwks).kind, 'invalid');
});

test('restricts JWT subjects with Envoy string matchers', async () => {
  const keyPair = rsaKeyPair();
  const jwks = await loadJwks([publicJwk(keyPair)]);
  const subject = 'spiffe://example.test/workload/service-a';
  const token = createJwt({ iss: 'https://issuer.example.test', aud: 'api.example.test', sub: subject }, keyPair, 'RS256');
  const matchers = [
    { kind: 'exact', value: subject, ignoreCase: false },
    { kind: 'prefix', value: 'spiffe://example.test/workload/', ignoreCase: false },
    { kind: 'suffix', value: '/service-a', ignoreCase: false },
    { kind: 'contains', value: '/workload/', ignoreCase: false },
    { kind: 'regex', value: '', regex: '^spiffe://example\\.test/workload/service-[a-z]$', ignoreCase: false },
    { kind: 'prefix', value: 'SPIFFE://EXAMPLE.TEST/', ignoreCase: true },
  ];
  for (const subjectMatcher of matchers) {
    assert.equal(verifyJwtToken(token, jwtProvider({ subjectMatcher }), jwks).kind, 'allowed', subjectMatcher.kind);
  }
  assert.equal(verifyJwtToken(token, jwtProvider({ subjectMatcher: { kind: 'exact', value: 'other', ignoreCase: false } }), jwks).kind, 'invalid');
  assert.equal(verifyJwtToken(createJwt({ iss: 'https://issuer.example.test', sub: 42 }, keyPair, 'RS256'), jwtProvider(), jwks).kind, 'invalid');
});

test('caches valid JWTs with LRU eviction and rechecks current claims on hits', async () => {
  const keyPair = rsaKeyPair();
  const otherKeyPair = rsaKeyPair();
  const jwks = await loadJwks([publicJwk(keyPair)]);
  const otherJwks = await loadJwks([publicJwk(otherKeyPair)]);
  const now = Math.floor(Date.now() / 1_000);
  const provider = jwtProvider();
  const cache = new JwtTokenCache(2, 4_096);
  const tokenA = createJwt({ iss: provider.issuer, aud: provider.audiences[0], exp: now + 120, sub: 'a' }, keyPair, 'RS256');
  const tokenB = createJwt({ iss: provider.issuer, aud: provider.audiences[0], exp: now + 120, sub: 'b' }, keyPair, 'RS256');
  const tokenC = createJwt({ iss: provider.issuer, aud: provider.audiences[0], exp: now + 120, sub: 'c' }, keyPair, 'RS256');

  assert.equal(verifyJwtToken(tokenA, provider, jwks, undefined, Date.now(), undefined, undefined, cache).kind, 'allowed');
  assert.equal(verifyJwtToken(tokenB, provider, jwks, undefined, Date.now(), undefined, undefined, cache).kind, 'allowed');
  assert.equal(verifyJwtToken(tokenA, provider, otherJwks, undefined, Date.now(), undefined, undefined, cache).kind, 'allowed');
  assert.equal(verifyJwtToken(tokenC, provider, jwks, undefined, Date.now(), undefined, undefined, cache).kind, 'allowed');
  assert.equal(cache.size, 2);
  assert.equal(verifyJwtToken(tokenA, provider, otherJwks, undefined, Date.now(), undefined, undefined, cache).kind, 'allowed');
  assert.equal(verifyJwtToken(tokenB, provider, otherJwks, undefined, Date.now(), undefined, undefined, cache).kind, 'invalid');

  const wrongAudience = verifyJwtToken(tokenA, provider, otherJwks, ['admin.example.test'], Date.now(), undefined, undefined, cache);
  assert.equal(wrongAudience.kind, 'invalid');
  assert.equal(wrongAudience.audienceFailure, true);
  assert.equal(verifyJwtToken(tokenA, jwtProvider({ subjectMatcher: { kind: 'exact', value: 'other', ignoreCase: false } }), otherJwks,
    undefined, Date.now(), undefined, undefined, cache).kind, 'invalid');

  const expired = verifyJwtToken(tokenA, provider, otherJwks, undefined, (now + 181) * 1_000, undefined, undefined, cache);
  assert.equal(expired.kind, 'invalid');
  assert.match(expired.detail, /expired/);
});

test('caches only valid tokens up to the inclusive configured byte limit', async () => {
  const keyPair = rsaKeyPair();
  const otherKeyPair = rsaKeyPair();
  const jwks = await loadJwks([publicJwk(keyPair)]);
  const otherJwks = await loadJwks([publicJwk(otherKeyPair)]);
  const provider = jwtProvider();
  const token = createJwt({ iss: provider.issuer, aud: provider.audiences[0], exp: Math.floor(Date.now() / 1_000) + 120 }, keyPair, 'RS256');

  const inclusiveCache = new JwtTokenCache(2, Buffer.byteLength(token));
  assert.equal(verifyJwtToken(token, provider, jwks, undefined, Date.now(), undefined, undefined, inclusiveCache).kind, 'allowed');
  assert.equal(inclusiveCache.size, 1);

  const shortCache = new JwtTokenCache(2, Buffer.byteLength(token) - 1);
  assert.equal(verifyJwtToken(token, provider, jwks, undefined, Date.now(), undefined, undefined, shortCache).kind, 'allowed');
  assert.equal(shortCache.size, 0);

  const invalidTokenCache = new JwtTokenCache(2, 4_096);
  assert.equal(verifyJwtToken(token, provider, otherJwks, undefined, Date.now(), undefined, undefined, invalidTokenCache).kind, 'invalid');
  assert.equal(invalidTokenCache.size, 0);
});

test('extracts configured header, query, and cookie JWT locations', () => {
  const defaultProvider = jwtProvider();
  assert.deepEqual(extractJwtTokens(defaultProvider, { authorization: 'Bearer abc.def.ghi' }, '/items?access_token=q.r.s')
    .map(({ token }) => token), ['abc.def.ghi', 'q.r.s']);

  const customProvider = jwtProvider({
    fromHeaders: [{ name: 'x-access-token', valuePrefix: 'Token ' }],
    fromParams: ['jwt'],
    fromCookies: ['session'],
  });
  assert.deepEqual(extractJwtTokens(customProvider, {
    'x-access-token': 'other Token h.p.s',
    cookie: 'theme=dark; session=c.p.k',
  }, '/items?jwt=q.r.s&jwt=ignored.r.s').map(({ token }) => token), ['h.p.s', 'q.r.s', 'c.p.k']);
});

test('loads local JWKS from files and environment variables', async () => {
  const jwksText = JSON.stringify({ keys: [{ kty: 'oct', k: Buffer.alloc(32, 7).toString('base64url') }] });
  const directory = await mkdtemp(join(tmpdir(), 'envoy-jwt-authn-'));
  const file = join(directory, 'jwks.json');
  const variableName = `ENVOY_TYPESCRIPT_JWKS_${process.pid}_${Date.now()}`;
  const previousValue = process.env[variableName];
  await writeFile(file, jwksText);
  process.env[variableName] = jwksText;
  try {
    const fromFile = await loadJwtJwks({ kind: 'file', path: file });
    const fromEnvironment = await loadJwtJwks({ kind: 'environment_variable', name: variableName });
    assert.equal(fromFile.keys.length, 1);
    assert.equal(fromEnvironment.keys.length, 1);
  } finally {
    if (previousValue === undefined) delete process.env[variableName];
    else process.env[variableName] = previousValue;
    await rm(directory, { recursive: true, force: true });
  }
});

test('parses JWT providers, requirement rules, and route overrides', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = addJwtFilter(bootstrap, {
    rules: [
      { match: { prefix: '/public' } },
      { match: { prefix: '/api' }, requires: { provider_name: 'primary' } },
      { match: { path: '/optional' }, requires: {} },
    ],
    requirement_map: { optional: { allow_missing: {} } },
  });
  hcm.route_config.virtual_hosts[0].routes[1].typed_per_filter_config = {
    'envoy.filters.http.jwt_authn': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig',
      requirement_name: 'optional',
    },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  const filter = listener.httpFilters.find((entry) => entry.kind === 'jwt_authn');
  assert.equal(filter.enabled, true);
  assert.equal(filter.config.providers.primary.issuer, 'https://issuer.example.test');
  assert.equal(filter.config.providers.primary.clockSkewSeconds, 60);
  assert.equal(filter.config.providers.primary.headerInMetadata, '');
  assert.equal(filter.config.rules[2].requirement.kind, 'none');
  assert.deepEqual(listener.virtualHosts[0].routes[1].jwtAuthnPerRouteConfig, {
    disabled: false,
    requirementName: 'optional',
  });
});

test('parses JWT cache settings and applies Envoy defaults for zero values', () => {
  const cases = [
    [{ jwt_cache_config: {} }, { size: 100, maxTokenSize: 4_096 }],
    [{ jwt_cache_config: { jwt_cache_size: 3, jwt_max_token_size: 512 } }, { size: 3, maxTokenSize: 512 }],
    [{ jwt_cache_config: { jwt_cache_size: 0, jwt_max_token_size: 0 } }, { size: 100, maxTokenSize: 4_096 }],
  ];
  for (const [config, expected] of cases) {
    const bootstrap = httpBootstrap(8080);
    addJwtFilter(bootstrap, {
      providers: {
        primary: {
          issuer: 'https://issuer.example.test',
          local_jwks: { inline_string: '{"keys":[]}' },
          ...config,
        },
      },
    });
    const provider = normalizeBootstrap(bootstrap).listeners[0].httpFilters.find((filter) => filter.kind === 'jwt_authn')
      .config.providers.primary;
    assert.deepEqual(provider.jwtCache, expected);
  }
});

test('parses remote JWKS sources and rejects invalid source combinations and features', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters.push({
    ...bootstrap.static_resources.clusters[0],
    name: 'keys',
    load_assignment: {
      ...bootstrap.static_resources.clusters[0].load_assignment,
      cluster_name: 'keys',
    },
  });
  addJwtFilter(bootstrap, {
    providers: {
      primary: {
        issuer: 'https://issuer.example.test',
        remote_jwks: {
          http_uri: { uri: 'https://keys.example.test/.well-known/jwks.json?tenant=a', cluster: 'keys', timeout: '1s' },
          cache_duration: '45s',
          async_fetch: { fast_listener: true, failed_refetch_duration: '2s' },
        },
      },
    },
  });
  const remoteProvider = normalizeBootstrap(bootstrap).listeners[0].httpFilters.find((filter) => filter.kind === 'jwt_authn')
    .config.providers.primary;
  assert.equal(remoteProvider.localJwks, undefined);
  assert.equal(remoteProvider.remoteJwks.httpUri.requestPath, '/.well-known/jwks.json?tenant=a');
  assert.equal(remoteProvider.remoteJwks.httpUri.cluster, 'keys');
  assert.equal(remoteProvider.remoteJwks.cacheDurationMs, 45_000);
  assert.deepEqual(remoteProvider.remoteJwks.asyncFetch, { fastListener: true, failedRefetchDurationMs: 2_000 });

  const unknownCluster = httpBootstrap(8080);
  addJwtFilter(unknownCluster, {
    providers: {
      primary: {
        issuer: 'https://issuer.example.test',
        remote_jwks: { http_uri: { uri: 'https://keys.example.test/jwks', cluster: 'missing', timeout: '1s' } },
      },
    },
  });
  assert.throws(() => normalizeBootstrap(unknownCluster), /remote_jwks references unknown cluster/);

  const bothSources = httpBootstrap(8080);
  bothSources.static_resources.clusters.push({
    ...bothSources.static_resources.clusters[0],
    name: 'keys',
    load_assignment: { ...bothSources.static_resources.clusters[0].load_assignment, cluster_name: 'keys' },
  });
  addJwtFilter(bothSources, {
    providers: {
      primary: {
        issuer: 'https://issuer.example.test',
        local_jwks: { inline_string: '{"keys":[]}' },
        remote_jwks: { http_uri: { uri: 'https://keys.example.test/jwks', cluster: 'keys', timeout: '1s' } },
      },
    },
  });
  assert.throws(() => normalizeBootstrap(bothSources), /must specify exactly one of local_jwks or remote_jwks/);

  for (const [field, value] of [
    ['per_try_timeout', '100ms'],
    ['retriable_status_codes', [503]],
    ['retriable_headers', [{ name: 'x-retry', exact_match: 'yes' }]],
    ['retriable_request_headers', [{ name: 'x-retry', exact_match: 'yes' }]],
  ]) {
    const unsupportedRetryPolicy = httpBootstrap(8080);
    addCluster(unsupportedRetryPolicy, 'keys', 19091);
    addJwtFilter(unsupportedRetryPolicy, {
      providers: {
        primary: {
          issuer: 'https://issuer.example.test',
          remote_jwks: {
            http_uri: { uri: 'https://keys.example.test/jwks', cluster: 'keys', timeout: '1s' },
            retry_policy: { [field]: value },
          },
        },
      },
    });
    assert.throws(
      () => normalizeBootstrap(unsupportedRetryPolicy),
      new RegExp(`${field} is not supported by the remote JWKS retry policy`),
    );
  }

  const filterStateBootstrap = httpBootstrap(8080);
  addJwtFilter(filterStateBootstrap, { filter_state_rules: {} });
  assert.throws(() => normalizeBootstrap(filterStateBootstrap), /filter_state_rules requires JWT filter-state rules/);

  const claimHeaderBootstrap = httpBootstrap(8080);
  addJwtFilter(claimHeaderBootstrap, {
    providers: {
      primary: {
        issuer: 'https://issuer.example.test',
        local_jwks: { inline_string: '{"keys":[]}' },
        claim_to_headers: [
          { header_name: 'x-jwt-sub', claim_name: 'profile.subject' },
          { header_name: 'x-jwt-roles', claim_path: [{ key: 'roles' }] },
        ],
        header_in_metadata: 'verified_header',
        subjects: { prefix: 'spiffe://example.test/workload/' },
        payload_in_metadata: 'claims',
        normalize_payload_in_metadata: { space_delimited_claims: ['scope', 'permissions'] },
      },
    },
  });
  const claimHeaderProvider = normalizeBootstrap(claimHeaderBootstrap).listeners[0].httpFilters.find((filter) => filter.kind === 'jwt_authn')
    .config.providers.primary;
  assert.deepEqual(claimHeaderProvider.claimToHeaders, [
    { headerName: 'x-jwt-sub', claimPath: ['profile', 'subject'] },
    { headerName: 'x-jwt-roles', claimPath: ['roles'] },
  ]);
  assert.equal(claimHeaderProvider.headerInMetadata, 'verified_header');
  assert.deepEqual(claimHeaderProvider.subjectMatcher, {
    kind: 'prefix',
    value: 'spiffe://example.test/workload/',
    ignoreCase: false,
  });
  assert.deepEqual(claimHeaderProvider.spaceDelimitedClaims, ['scope', 'permissions']);
  const invalidClaimHeaderBootstrap = httpBootstrap(8080);
  addJwtFilter(invalidClaimHeaderBootstrap, {
    providers: {
      primary: {
        issuer: 'https://issuer.example.test',
        local_jwks: { inline_string: '{"keys":[]}' },
        claim_to_headers: [{ header_name: 'x-jwt-sub', claim_name: 'sub', claim_path: [{ key: 'sub' }] }],
      },
    },
  });
  assert.throws(() => normalizeBootstrap(invalidClaimHeaderBootstrap), /must specify exactly one of claim_name or non-empty claim_path/);
});

test('authenticates JWTs before routing, forwards metadata, removes tokens, and rejects unmatched requests', async () => {
  const keyPair = rsaKeyPair();
  const jwk = publicJwk(keyPair);
  const payload = {
    iss: 'https://issuer.example.test',
    aud: 'api.example.test',
    exp: Math.floor(Date.now() / 1_000) + 120,
    sub: 'alice',
    nested: { identity: { id: 'alice' } },
    roles: ['reader', 'writer'],
    scope: 'email profile',
    enabled: false,
    rank: 7,
    score: 1.5,
    'a.b': { 'c.d': 'literal key' },
  };
  const token = createJwt(payload, keyPair, 'RS256');
  const forwarded = [];
  const upstream = createHttpServer((request, response) => {
    request.once('end', () => {
      forwarded.push({
        path: request.url,
        tokenHeader: request.headers['x-access-token'],
        payloadHeader: request.headers['x-jwt-payload'],
        subjectHeader: request.headers['x-jwt-sub'],
        nestedIdHeader: request.headers['x-jwt-nested-id'],
        rolesHeader: request.headers['x-jwt-roles'],
        literalKeyHeader: request.headers['x-jwt-literal-key'],
        enabledHeader: request.headers['x-jwt-enabled'],
        rankHeader: request.headers['x-jwt-rank'],
        scoreHeader: request.headers['x-jwt-score'],
        routeHeader: request.headers['x-jwt-route'],
      });
      response.end('upstream');
    });
    request.resume();
  });
  const upstreamPort = await start(upstream);
  const bootstrap = httpBootstrap(upstreamPort);
  const hcm = addJwtFilter(bootstrap, {
    providers: {
      primary: {
        issuer: 'https://issuer.example.test',
        audiences: ['api.example.test'],
        local_jwks: { inline_string: JSON.stringify({ keys: [jwk] }) },
        from_headers: [{ name: 'x-access-token', value_prefix: 'Bearer ' }],
        from_params: ['jwt'],
        claim_to_headers: [
          { header_name: 'x-jwt-sub', claim_name: 'sub' },
          { header_name: 'x-jwt-nested-id', claim_name: 'nested.identity.id' },
          { header_name: 'x-jwt-roles', claim_path: [{ key: 'roles' }] },
          { header_name: 'x-jwt-literal-key', claim_path: [{ key: 'a.b' }, { key: 'c.d' }] },
          { header_name: 'x-jwt-enabled', claim_name: 'enabled' },
          { header_name: 'x-jwt-rank', claim_name: 'rank' },
          { header_name: 'x-jwt-score', claim_name: 'score' },
        ],
        forward_payload_header: 'x-jwt-payload',
        payload_in_metadata: 'claims',
        normalize_payload_in_metadata: { space_delimited_claims: ['scope'] },
        header_in_metadata: 'verified_header',
        require_expiration: true,
      },
    },
    rules: [
      { match: { prefix: '/api' }, requires: { provider_name: 'primary' } },
      { match: { prefix: '/secure' }, requires: { provider_name: 'primary' } },
    ],
  });
  hcm.route_config.virtual_hosts[0].routes.unshift({
    match: {
      prefix: '/api',
      headers: [{ name: 'x-jwt-sub', exact_match: 'alice' }],
      dynamic_metadata: [{
        filter: 'envoy.filters.http.jwt_authn',
        path: [{ key: 'claims' }, { key: 'sub' }],
        value: { string_match: { exact: 'alice' } },
      }, {
        filter: 'envoy.filters.http.jwt_authn',
        path: [{ key: 'verified_header' }, { key: 'alg' }],
        value: { string_match: { exact: 'RS256' } },
      }, {
        filter: 'envoy.filters.http.jwt_authn',
        path: [{ key: 'claims' }, { key: 'scope' }],
        value: { list_match: { one_of: { string_match: { exact: 'profile' } } } },
      }],
    },
    route: { cluster: 'backend' },
    request_headers_to_add: [{ header: { key: 'x-jwt-route', value: 'verified' } }],
  });
  hcm.route_config.virtual_hosts[0].routes.unshift({
    match: { prefix: '/public' },
    route: { cluster: 'backend' },
  });
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));

  try {
    const [listener] = await proxy.start();
    const accepted = await sendHttp(listener.port, '/api/items?limit=2', {
      'x-access-token': `Bearer ${token}`,
      'x-jwt-payload': 'caller-supplied',
      'x-jwt-sub': 'caller-supplied',
    });
    assert.equal(accepted.status, 200);
    assert.equal(forwarded[0].tokenHeader, undefined);
    assert.equal(forwarded[0].payloadHeader, token.split('.')[1]);
    assert.equal(forwarded[0].subjectHeader, 'alice');
    assert.equal(forwarded[0].nestedIdHeader, 'alice');
    assert.equal(forwarded[0].rolesHeader, Buffer.from(JSON.stringify(payload.roles)).toString('base64'));
    assert.equal(forwarded[0].literalKeyHeader, 'literal key');
    assert.equal(forwarded[0].enabledHeader, 'false');
    assert.equal(forwarded[0].rankHeader, '7');
    assert.equal(forwarded[0].scoreHeader, '1.500000');
    assert.equal(forwarded[0].routeHeader, 'verified');

    const queryAccepted = await sendHttp(listener.port, `/api/items?limit=2&jwt=${encodeURIComponent(token)}`);
    assert.equal(queryAccepted.status, 200);
    assert.equal(forwarded[1].path, '/api/items?limit=2');

    const invalid = token.slice(0, -1) + (token.endsWith('A') ? 'B' : 'A');
    const rejected = await sendHttp(listener.port, '/api/items?limit=2', { 'x-access-token': `Bearer ${invalid}` });
    assert.equal(rejected.status, 401);
    assert.match(rejected.headers['www-authenticate'], /^Bearer /);

    const wrongAudienceToken = createJwt({ ...payload, aud: 'admin.example.test' }, keyPair, 'RS256');
    const audienceRejected = await sendHttp(listener.port, '/api/items?limit=2', { 'x-access-token': `Bearer ${wrongAudienceToken}` });
    assert.equal(audienceRejected.status, 403);

    const unprotected = await sendHttp(listener.port, '/public/status', {
      'x-jwt-payload': 'caller-supplied',
      'x-jwt-sub': 'caller-supplied',
    });
    assert.equal(unprotected.status, 200);
    assert.equal(forwarded[2].payloadHeader, undefined);
    assert.equal(forwarded[2].subjectHeader, undefined);

    const unmatched = await sendHttp(listener.port, '/secure/no-route');
    assert.equal(unmatched.status, 401);
    assert.equal(forwarded.length, 3);
    assert.equal(proxy.counters.get('http.ingress.jwt_authn.ok'), 2);
    assert.equal(proxy.counters.get('http.ingress.jwt_authn.denied'), 3);
  } finally {
    await proxy.stop();
    await new Promise((resolve) => upstream.close(resolve));
  }
});

test('fetches remote JWKS through its configured cluster and caches it until expiry', async () => {
  const keyPair = rsaKeyPair();
  const payload = { iss: 'https://issuer.example.test', aud: 'api.example.test', exp: Math.floor(Date.now() / 1_000) + 120 };
  const token = createJwt(payload, keyPair, 'RS256');
  const jwksRequests = [];
  const jwksServer = createHttpServer((request, response) => {
    jwksRequests.push({ host: request.headers.host, path: request.url });
    response.setHeader('content-type', 'application/json');
    response.end(JSON.stringify({ keys: [publicJwk(keyPair)] }));
  });
  const jwksPort = await start(jwksServer);
  const bridge = await startProxyProtocolV1Bridge(jwksPort);
  const upstream = createHttpServer((_request, response) => response.end('upstream'));
  const upstreamPort = await start(upstream);
  const bootstrap = httpBootstrap(upstreamPort);
  addCluster(bootstrap, 'keys', bridge.port);
  bootstrap.static_resources.clusters.at(-1).transport_socket = {
    name: 'envoy.transport_sockets.upstream_proxy_protocol',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport',
      config: { version: 'V1' },
      transport_socket: {
        name: 'envoy.transport_sockets.raw_buffer',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer',
        },
      },
    },
  };
  addRemoteJwtConfig(bootstrap, jwksPort, { cache_duration: '2s' });
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));

  try {
    const [listener] = await proxy.start();
    const headers = { authorization: `Bearer ${token}` };
    assert.equal((await sendHttp(listener.port, '/api/resource', headers)).status, 200);
    assert.equal((await sendHttp(listener.port, '/api/resource', headers)).status, 200);
    assert.equal(jwksRequests.length, 1);
    assert.equal(bridge.headers.length, 1);
    const proxyHeader = bridge.headers[0].trim().split(' ');
    assert.deepEqual(proxyHeader.slice(0, 4), ['PROXY', 'TCP4', '127.0.0.1', '127.0.0.1']);
    assert.ok(Number(proxyHeader[4]) > 0);
    assert.equal(proxyHeader[5], String(bridge.port));
    assert.equal(jwksRequests[0].host, `keys.example.test:${jwksPort}`);
    assert.equal(jwksRequests[0].path, '/tenant/jwks?keyset=primary');

    await new Promise((resolve) => setTimeout(resolve, 2_050));
    assert.equal((await sendHttp(listener.port, '/api/resource', headers)).status, 200);
    assert.equal(jwksRequests.length, 2);
  } finally {
    await proxy.stop();
    await Promise.all([
      bridge.close(),
      new Promise((resolve) => jwksServer.close(resolve)),
      new Promise((resolve) => upstream.close(resolve)),
    ]);
  }
});

test('reuses verified JWTs after remote JWKS expiry with an isolated cache per proxy', async () => {
  const keyPair = rsaKeyPair();
  const payload = { iss: 'https://issuer.example.test', aud: 'api.example.test', exp: Math.floor(Date.now() / 1_000) + 120 };
  const token = createJwt(payload, keyPair, 'RS256');
  let jwksRequests = 0;
  const jwksServer = createHttpServer((_request, response) => {
    jwksRequests += 1;
    response.setHeader('content-type', 'application/json');
    response.end(JSON.stringify({ keys: [publicJwk(keyPair)] }));
  });
  const jwksPort = await start(jwksServer);
  const upstream = createHttpServer((_request, response) => response.end('upstream'));
  const upstreamPort = await start(upstream);
  const bootstrap = httpBootstrap(upstreamPort);
  addCluster(bootstrap, 'keys', jwksPort);
  const hcm = addRemoteJwtConfig(bootstrap, jwksPort, { cache_duration: '0.010s' });
  const jwtFilter = hcm.http_filters.find((filter) => filter.name === 'envoy.filters.http.jwt_authn');
  jwtFilter.typed_config.providers.primary.jwt_cache_config = { jwt_cache_size: 2, jwt_max_token_size: 4_096 };
  const config = normalizeBootstrap(bootstrap);
  const firstProxy = new EnvoyProxy(config);
  const secondProxy = new EnvoyProxy(config);

  try {
    const [firstListener] = await firstProxy.start();
    const [secondListener] = await secondProxy.start();
    const headers = { authorization: `Bearer ${token}` };
    assert.equal((await sendHttp(firstListener.port, '/api/resource', headers)).status, 200);
    assert.equal(jwksRequests, 1);

    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal((await sendHttp(firstListener.port, '/api/resource', headers)).status, 200);
    assert.equal(jwksRequests, 1);

    assert.equal((await sendHttp(secondListener.port, '/api/resource', headers)).status, 200);
    assert.equal(jwksRequests, 2);
  } finally {
    await Promise.all([firstProxy.stop(), secondProxy.stop()]);
    await Promise.all([
      new Promise((resolve) => jwksServer.close(resolve)),
      new Promise((resolve) => upstream.close(resolve)),
    ]);
  }
});

test('retries remote JWKS HTTP failures when configured', async () => {
  const keyPair = rsaKeyPair();
  const payload = { iss: 'https://issuer.example.test', aud: 'api.example.test', exp: Math.floor(Date.now() / 1_000) + 120 };
  const token = createJwt(payload, keyPair, 'RS256');
  let jwksRequests = 0;
  const jwksServer = createHttpServer((_request, response) => {
    jwksRequests += 1;
    if (jwksRequests === 1) {
      response.writeHead(503);
      response.end('try again');
      return;
    }
    response.end(JSON.stringify({ keys: [publicJwk(keyPair)] }));
  });
  const jwksPort = await start(jwksServer);
  const upstream = createHttpServer((_request, response) => response.end('upstream'));
  const upstreamPort = await start(upstream);
  const bootstrap = httpBootstrap(upstreamPort);
  addCluster(bootstrap, 'keys', jwksPort);
  addRemoteJwtConfig(bootstrap, jwksPort, {
    retry_policy: {
      num_retries: 1,
      retry_on: '5xx',
      retry_back_off: { base_interval: '0.080s', max_interval: '0.080s' },
    },
  });
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));
  const originalRandom = Math.random;

  try {
    Math.random = () => 0.999;
    const [listener] = await proxy.start();
    const startedAt = performance.now();
    const response = await sendHttp(listener.port, '/api/resource', { authorization: `Bearer ${token}` });
    const elapsedMs = performance.now() - startedAt;
    assert.equal(response.status, 200);
    assert.equal(jwksRequests, 2);
    assert.ok(elapsedMs >= 60, `expected the first retry backoff, got ${elapsedMs}ms`);
  } finally {
    Math.random = originalRandom;
    await proxy.stop();
    await Promise.all([
      new Promise((resolve) => jwksServer.close(resolve)),
      new Promise((resolve) => upstream.close(resolve)),
    ]);
  }
});

test('waits for the initial remote JWKS result when async fetch has no fast listener', async () => {
  const keyPair = rsaKeyPair();
  const token = createJwt({
    iss: 'https://issuer.example.test',
    aud: 'api.example.test',
    exp: Math.floor(Date.now() / 1_000) + 120,
  }, keyPair, 'RS256');
  let responded = false;
  const jwksServer = createHttpServer((_request, response) => {
    setTimeout(() => {
      responded = true;
      response.end(JSON.stringify({ keys: [publicJwk(keyPair)] }));
    }, 25);
  });
  const jwksPort = await start(jwksServer);
  const upstream = createHttpServer((_request, response) => response.end('upstream'));
  const upstreamPort = await start(upstream);
  const bootstrap = httpBootstrap(upstreamPort);
  addCluster(bootstrap, 'keys', jwksPort);
  addRemoteJwtConfig(bootstrap, jwksPort, { async_fetch: {} });
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));

  try {
    const [listener] = await proxy.start();
    assert.equal(responded, true);
    assert.equal((await sendHttp(listener.port, '/api/resource', { authorization: `Bearer ${token}` })).status, 200);
  } finally {
    await proxy.stop();
    await Promise.all([
      new Promise((resolve) => jwksServer.close(resolve)),
      new Promise((resolve) => upstream.close(resolve)),
    ]);
  }
});

test('supports gated and fast-listener asynchronous remote JWKS refresh', async () => {
  const keyPair = rsaKeyPair();
  const token = createJwt({
    iss: 'https://issuer.example.test',
    aud: 'api.example.test',
    exp: Math.floor(Date.now() / 1_000) + 120,
  }, keyPair, 'RS256');
  let requests = 0;
  let firstFetchResponded = false;
  const jwksServer = createHttpServer((_request, response) => {
    requests += 1;
    const respond = () => {
      if (requests === 2) {
        response.writeHead(503);
        response.end('retry in background');
        return;
      }
      response.end(JSON.stringify({ keys: [publicJwk(keyPair)] }));
      if (requests === 1) firstFetchResponded = true;
    };
    if (requests === 1) setTimeout(respond, 60);
    else respond();
  });
  const jwksPort = await start(jwksServer);
  const upstream = createHttpServer((_request, response) => response.end('upstream'));
  const upstreamPort = await start(upstream);
  const bootstrap = httpBootstrap(upstreamPort);
  addCluster(bootstrap, 'keys', jwksPort);
  addRemoteJwtConfig(bootstrap, jwksPort, {
    cache_duration: '0.030s',
    async_fetch: { fast_listener: true, failed_refetch_duration: '0.100s' },
  });
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));

  try {
    const starting = proxy.start();
    await once(jwksServer, 'request');
    const [listener] = await starting;
    assert.equal(firstFetchResponded, false);
    const accepted = await sendHttp(listener.port, '/api/resource', { authorization: `Bearer ${token}` });
    assert.equal(accepted.status, 200);
    assert.equal(firstFetchResponded, true);

    await new Promise((resolve) => setTimeout(resolve, 55));
    assert.equal(requests, 2);
    assert.equal((await sendHttp(listener.port, '/api/resource', { authorization: `Bearer ${token}` })).status, 200);
    assert.equal(requests, 2, 'a failed background refresh keeps the last valid JWKS available');
    await new Promise((resolve) => setTimeout(resolve, 120));
    assert.ok(requests >= 3, 'a failed background refresh is retried after failed_refetch_duration');
  } finally {
    await proxy.stop();
    await Promise.all([
      new Promise((resolve) => jwksServer.close(resolve)),
      new Promise((resolve) => upstream.close(resolve)),
    ]);
  }
});

test('applies named JWT requirements and route-level disablement', async () => {
  const keyPair = rsaKeyPair();
  const forwardedClaims = [];
  const upstream = createHttpServer((request, response) => {
    request.once('end', () => {
      forwardedClaims.push(request.headers['x-jwt-sub']);
      response.end('upstream');
    });
    request.resume();
  });
  const upstreamPort = await start(upstream);
  const bootstrap = httpBootstrap(upstreamPort);
  const hcm = addJwtFilter(bootstrap, {
    providers: {
      primary: {
        issuer: 'https://issuer.example.test',
        local_jwks: { inline_string: JSON.stringify({ keys: [publicJwk(keyPair)] }) },
        claim_to_headers: [{ header_name: 'x-jwt-sub', claim_name: 'sub' }],
      },
    },
    requirement_map: { optional: { allow_missing: {} } },
    rules: [
      { match: { prefix: '/api' }, requires: { provider_name: 'primary' } },
      { match: { prefix: '/required' }, requires: { provider_name: 'primary' } },
    ],
  });
  const virtualHost = hcm.route_config.virtual_hosts[0];
  const apiRoute = virtualHost.routes.find((route) => route.match.prefix === '/api');
  apiRoute.typed_per_filter_config = {
    'envoy.filters.http.jwt_authn': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig',
      requirement_name: 'optional',
    },
  };
  virtualHost.routes.unshift({
    match: { prefix: '/required' },
    route: { cluster: 'backend' },
  });
  virtualHost.routes.unshift({
    match: { prefix: '/public' },
    route: { cluster: 'backend' },
    typed_per_filter_config: {
      'envoy.filters.http.jwt_authn': {
        '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
        disabled: true,
      },
    },
  });
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));

  try {
    const [listener] = await proxy.start();
    const optional = await sendHttp(listener.port, '/api/items?limit=2', {}, 'POST');
    assert.equal(optional.status, 200);

    const invalidOptional = await sendHttp(listener.port, '/api/items?limit=2', {
      authorization: 'Bearer malformed',
    }, 'POST');
    assert.equal(invalidOptional.status, 401);

    const required = await sendHttp(listener.port, '/required/items');
    assert.equal(required.status, 401);

    const disabled = await sendHttp(listener.port, '/public/status', { 'x-jwt-sub': 'caller-supplied' });
    assert.equal(disabled.status, 200);
    assert.equal(forwardedClaims[1], undefined);
    assert.equal(proxy.counters.get('http.ingress.jwt_authn.ok'), 1);
    assert.equal(proxy.counters.get('http.ingress.jwt_authn.denied'), 2);
  } finally {
    await proxy.stop();
    await new Promise((resolve) => upstream.close(resolve));
  }
});

test('evaluates any, all, allow-missing, and allow-failed requirements across providers', async () => {
  const firstKey = rsaKeyPair();
  const secondKey = rsaKeyPair();
  const firstToken = createJwt({ iss: 'https://first.example.test', exp: Math.floor(Date.now() / 1_000) + 120 }, firstKey, 'RS256');
  const secondToken = createJwt({ iss: 'https://second.example.test', exp: Math.floor(Date.now() / 1_000) + 120 }, secondKey, 'RS256');
  const upstream = createHttpServer((_request, response) => response.end('upstream'));
  const upstreamPort = await start(upstream);
  const bootstrap = httpBootstrap(upstreamPort);
  const hcm = addJwtFilter(bootstrap, {
    providers: {
      first: {
        issuer: 'https://first.example.test',
        local_jwks: { inline_string: JSON.stringify({ keys: [publicJwk(firstKey)] }) },
        from_headers: [{ name: 'x-first-token', value_prefix: 'Bearer ' }],
      },
      second: {
        issuer: 'https://second.example.test',
        local_jwks: { inline_string: JSON.stringify({ keys: [publicJwk(secondKey)] }) },
        from_headers: [{ name: 'x-second-token', value_prefix: 'Bearer ' }],
      },
    },
    rules: [
      {
        match: { prefix: '/any' },
        requires: { requires_any: { requirements: [{ provider_name: 'first' }, { provider_name: 'second' }] } },
      },
      {
        match: { prefix: '/optional' },
        requires: { requires_any: { requirements: [{ provider_name: 'first' }, { allow_missing: {} }] } },
      },
      { match: { prefix: '/inspect' }, requires: { allow_missing_or_failed: {} } },
      {
        match: { prefix: '/all' },
        requires: { requires_all: { requirements: [{ provider_name: 'first' }, { provider_name: 'second' }] } },
      },
    ],
  });
  const virtualHost = hcm.route_config.virtual_hosts[0];
  for (const path of ['/any', '/optional', '/inspect', '/all']) {
    virtualHost.routes.unshift({ match: { prefix: path }, route: { cluster: 'backend' } });
  }
  const proxy = new EnvoyProxy(normalizeBootstrap(bootstrap));

  try {
    const [listener] = await proxy.start();
    const any = await sendHttp(listener.port, '/any/resource', { 'x-second-token': `Bearer ${secondToken}` });
    assert.equal(any.status, 200);

    const invalidAny = await sendHttp(listener.port, '/any/resource', { 'x-first-token': 'Bearer malformed' });
    assert.equal(invalidAny.status, 401);

    const missingOptional = await sendHttp(listener.port, '/optional/resource');
    assert.equal(missingOptional.status, 200);
    const invalidOptional = await sendHttp(listener.port, '/optional/resource', { 'x-first-token': 'Bearer malformed' });
    assert.equal(invalidOptional.status, 401);

    const allowFailed = await sendHttp(listener.port, '/inspect/resource', { 'x-first-token': 'Bearer malformed' });
    assert.equal(allowFailed.status, 200);

    const all = await sendHttp(listener.port, '/all/resource', {
      'x-first-token': `Bearer ${firstToken}`,
      'x-second-token': `Bearer ${secondToken}`,
    });
    assert.equal(all.status, 200);
    assert.equal(proxy.counters.get('http.ingress.jwt_authn.ok'), 4);
    assert.equal(proxy.counters.get('http.ingress.jwt_authn.denied'), 2);
  } finally {
    await proxy.stop();
    await new Promise((resolve) => upstream.close(resolve));
  }
});
