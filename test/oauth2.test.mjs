import assert from 'node:assert/strict';
import { createCipheriv, createHash, createHmac, generateKeyPairSync, verify as verifySignature } from 'node:crypto';
import { connect as connectHttp2 } from 'node:http2';
import { once } from 'node:events';
import { request as httpRequest, createServer as createHttpServer } from 'node:http';
import test from 'node:test';
import { normalizeBootstrap } from '../dist/config.js';
import {
  buildOAuth2TokenRequest,
  decodeOAuth2State,
  decryptOAuth2Token,
  encryptOAuth2Token,
  oauth2CookieHmac,
  oauth2HostAllowed,
  parseOAuth2Cookies,
  readOAuth2TokenCookie,
  removeOAuth2TokenCookie,
  validateOAuth2CookieHmac,
  writeOAuth2TokenCookies,
} from '../dist/oauth2.js';
import { EnvoyProxy } from '../dist/proxy.js';
import { httpBootstrap } from './fixtures.mjs';

async function start(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

function close(server) {
  return new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections?.();
  });
}

function sendHttp(port, path, { method = 'GET', headers = {} } = {}) {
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

function sendHttp2(port, requestHeaders = {}) {
  return new Promise((resolve, reject) => {
    const session = connectHttp2(`http://127.0.0.1:${port}`);
    let settled = false;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      session.destroy();
      reject(error);
    };
    session.once('error', fail);
    session.once('remoteSettings', () => {
      const request = session.request({
        ':method': 'GET',
        ':scheme': 'http',
        ':authority': 'api.example.test',
        ':path': '/api/private',
        ...requestHeaders,
      });
      let responseHeaders = {};
      const chunks = [];
      request.once('response', (headers) => { responseHeaders = headers; });
      request.on('data', (chunk) => chunks.push(chunk));
      request.once('error', fail);
      request.once('end', () => {
        if (settled) return;
        settled = true;
        session.close();
        resolve({ status: responseHeaders[':status'], headers: responseHeaders, body: Buffer.concat(chunks).toString('utf8') });
      });
      request.end();
    });
  });
}

function addCluster(bootstrap, name, port) {
  const cluster = structuredClone(bootstrap.static_resources.clusters[0]);
  cluster.name = name;
  cluster.load_assignment.cluster_name = name;
  cluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value = port;
  bootstrap.static_resources.clusters.push(cluster);
}

function tokenEndpointConfig(port, overrides = {}) {
  return {
    token_endpoint: { uri: `http://identity.example.test:${port}/token`, cluster: 'identity', timeout: '1s' },
    authorization_endpoint: 'https://identity.example.test/authorize?tenant=team',
    credentials: {
      client_id: 'edge-client',
      token_secret: { name: 'oauth-token' },
      hmac_secret: { name: 'oauth-hmac' },
    },
    redirect_uri: 'https://api.example.test/oauth/callback',
    redirect_path_matcher: { path: { prefix: '/oauth/callback' } },
    signout_path: { path: { exact: '/logout' } },
    forward_bearer_token: true,
    forward_id_token: { header: 'x-id-token' },
    auth_scopes: ['openid', 'profile'],
    resources: ['https://api.example.test/resource'],
    use_refresh_token: { value: true },
    default_expires_in: '3600s',
    default_refresh_token_expires_in: '86400s',
    allowed_redirect_domains: ['api.example.test'],
    ...overrides,
  };
}

function createOAuthBootstrap(backendPort, identityPort, configOverrides = {}) {
  const bootstrap = httpBootstrap(backendPort);
  addCluster(bootstrap, 'identity', identityPort);
  const listener = bootstrap.static_resources.listeners[0];
  const hcm = listener.filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.oauth2',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2',
      config: tokenEndpointConfig(identityPort, configOverrides),
    },
  });
  hcm.route_config.virtual_hosts[0].routes.push({ match: { prefix: '/' }, route: { cluster: 'backend' } });
  bootstrap.static_resources.secrets = [
    { name: 'oauth-token', generic_secret: { secret: { inline_string: 'client-secret' } } },
    { name: 'oauth-hmac', generic_secret: { secret: { inline_string: 'cookie-signing-secret' } } },
  ];
  return normalizeBootstrap(bootstrap);
}

function mergeCookieJar(jar, setCookieHeaders) {
  for (const header of setCookieHeaders ?? []) {
    const [pair, ...attributes] = header.split(';');
    const equals = pair.indexOf('=');
    if (equals < 0) continue;
    const name = pair.slice(0, equals);
    const value = pair.slice(equals + 1);
    const deletes = value === 'deleted' || attributes.some((attribute) => /^\s*max-age=0\s*$/i.test(attribute));
    if (deletes) jar.delete(name);
    else jar.set(name, value);
  }
}

test('encrypts token cookies with authenticated GCM and gates legacy CBC reads', () => {
  const secret = Buffer.from('cookie-signing-secret');
  const encrypted = encryptOAuth2Token('access-token', secret);
  assert.match(encrypted, /^gcm\./);
  assert.equal(decryptOAuth2Token(encrypted, secret), 'access-token');
  const changedCharacter = encrypted[20] === 'A' ? 'B' : 'A';
  const tampered = `${encrypted.slice(0, 20)}${changedCharacter}${encrypted.slice(21)}`;
  assert.equal(decryptOAuth2Token(tampered, secret), undefined);

  const iv = Buffer.alloc(16, 3);
  const cipher = createCipheriv('aes-256-cbc', createHash('sha256').update(secret).digest(), iv);
  const legacy = Buffer.concat([iv, cipher.update('old-token', 'utf8'), cipher.final()]).toString('base64url');
  assert.equal(decryptOAuth2Token(legacy, secret), undefined);
  assert.equal(decryptOAuth2Token(legacy, secret, true), 'old-token');
  const cbcDefault = encryptOAuth2Token('rolling-upgrade-token', secret, false);
  assert.doesNotMatch(cbcDefault, /^gcm\./);
  assert.equal(decryptOAuth2Token(cbcDefault, secret, true), 'rolling-upgrade-token');
});

test('reassembles chunked token cookies and includes complete cookie attributes in size limits', () => {
  const cookie = { sameSite: 'LAX', path: '/', partitioned: false };
  const headers = writeOAuth2TokenCookies('SessionToken', 'x'.repeat(1_300), cookie, '', 600, {
    maxCookieSize: 512,
    maxChunks: 8,
  });
  assert.ok(headers);
  const cookies = new Map(headers.map((header) => {
    const [pair] = header.split(';', 1);
    const index = pair.indexOf('=');
    return [pair.slice(0, index), pair.slice(index + 1)];
  }));
  assert.ok([...headers].every((header) => Buffer.byteLength(header, 'utf8') <= 512));
  assert.equal(readOAuth2TokenCookie(cookies, 'SessionToken').value, 'x'.repeat(1_300));
  assert.equal(readOAuth2TokenCookie(cookies, 'SessionToken').count, 3);
  cookies.set('SessionToken_01', 'stale-leading-zero');
  cookies.set('SessionToken_99', 'stale-extra');
  removeOAuth2TokenCookie(cookies, 'SessionToken', readOAuth2TokenCookie(cookies, 'SessionToken'));
  assert.equal([...cookies.keys()].some((name) => /^SessionToken(?:_chunks|_[0-9]+)$/.test(name)), false);
  const orphanChunks = new Map([['SessionToken_42', 'orphaned']]);
  removeOAuth2TokenCookie(orphanChunks, 'SessionToken', readOAuth2TokenCookie(orphanChunks, 'SessionToken'));
  assert.equal(orphanChunks.size, 0);
});

test('validates signed session expiry and safely encodes token endpoint fields', () => {
  const secret = 'cookie-signing-secret';
  const hmac = oauth2CookieHmac(secret, 'api.example.test', '2000', 'access', 'id', 'refresh');
  assert.equal(validateOAuth2CookieHmac(hmac, secret, 'api.example.test', '2000', 'access', 'id', 'refresh', 1999), true);
  assert.equal(validateOAuth2CookieHmac(hmac, secret, 'api.example.test', '2000', 'access', 'id', 'refresh', 2000), false);
  const legacyHmac = createHmac('sha256', secret)
    .update('api.example.test\n2000\naccess\nid\nrefresh')
    .digest('hex');
  assert.equal(validateOAuth2CookieHmac(Buffer.from(legacyHmac, 'ascii').toString('base64'), secret, 'api.example.test', '2000', 'access', 'id', 'refresh', 1999), true);
  assert.equal(oauth2HostAllowed('https://[2001:db8::1]/callback', ['2001:db8::1']), true);
  assert.equal(oauth2HostAllowed('https://untrusted.example.test/callback', ['api.example.test']), false);

  const config = {
    clientId: 'client&injected=true',
    authType: 'URL_ENCODED_BODY',
    tokenSecret: { name: 'client-secret', source: 'static', initialFetchTimeoutMs: 0 },
    tokenEndpoint: { uri: 'https://identity.example.test/token', cluster: 'identity', scheme: 'https', authority: 'identity.example.test', timeoutMs: 1_000 },
    privateKeyJwtConfig: { signingAlgorithm: 'RS256', assertionLifetimeMs: 60_000 },
  };
  const request = buildOAuth2TokenRequest(config, { secret: 'secret&refresh_token=forged' }, {
    kind: 'authorization_code',
    code: 'code&grant_type=refresh_token',
    redirectUri: 'https://api.example.test/callback?next=a&b=c',
    codeVerifier: 'verifier+value',
  });
  const parameters = new URLSearchParams(request.body.toString('utf8'));
  assert.equal(parameters.get('code'), 'code&grant_type=refresh_token');
  assert.equal(parameters.get('client_id'), 'client&injected=true');
  assert.equal(parameters.get('client_secret'), 'secret&refresh_token=forged');
  assert.equal(parameters.get('grant_type'), 'authorization_code');
  assert.equal(parameters.get('redirect_uri'), 'https://api.example.test/callback?next=a&b=c');
  assert.equal(parameters.get('refresh_token'), null);
});

test('builds OAuth token requests for Basic Auth and TLS client authentication', () => {
  const baseConfig = {
    clientId: 'edge-client',
    tokenEndpoint: { uri: 'https://identity.example.test/token', cluster: 'identity', scheme: 'https', authority: 'identity.example.test', timeoutMs: 1_000 },
    privateKeyJwtConfig: { signingAlgorithm: 'RS256', assertionLifetimeMs: 60_000 },
  };
  const grant = {
    kind: 'authorization_code',
    code: 'authorization-code',
    redirectUri: 'https://api.example.test/callback?tenant=blue',
    codeVerifier: 'verifier',
  };
  const basic = buildOAuth2TokenRequest({ ...baseConfig, authType: 'BASIC_AUTH' }, { secret: 'client-secret' }, grant);
  assert.equal(basic.headers.authorization, `Basic ${Buffer.from('edge-client:client-secret').toString('base64')}`);
  const basicParameters = new URLSearchParams(basic.body.toString('utf8'));
  assert.equal(basicParameters.get('client_id'), null);
  assert.equal(basicParameters.get('client_secret'), null);
  assert.equal(basicParameters.get('code'), 'authorization-code');

  const tls = buildOAuth2TokenRequest({ ...baseConfig, authType: 'TLS_CLIENT_AUTH' }, {}, grant);
  const tlsParameters = new URLSearchParams(tls.body.toString('utf8'));
  assert.equal(tlsParameters.get('client_id'), 'edge-client');
  assert.equal(tlsParameters.get('client_secret'), null);
  assert.equal(tlsParameters.get('code_verifier'), 'verifier');
});

test('signs PRIVATE_KEY_JWT assertions with the configured key and audience', () => {
  const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const config = {
    clientId: 'edge-client',
    authType: 'PRIVATE_KEY_JWT',
    tokenEndpoint: { uri: 'https://identity.example.test/oauth/token', cluster: 'identity', scheme: 'https', authority: 'identity.example.test', timeoutMs: 1_000 },
    privateKeyJwtConfig: { signingAlgorithm: 'RS256', assertionLifetimeMs: 60_000, assertionAudience: 'https://identity.example.test/issuer' },
  };
  const request = buildOAuth2TokenRequest(config, { privateKey: keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), keyId: 'active-key' }, {
    kind: 'refresh_token',
    refreshToken: 'refresh-value',
  }, 1_700_000_000);
  const parameters = new URLSearchParams(request.body.toString('utf8'));
  const assertion = parameters.get('client_assertion');
  assert.ok(assertion);
  const [header, payload, signature] = assertion.split('.');
  const decodedHeader = JSON.parse(Buffer.from(header, 'base64url').toString('utf8'));
  const decodedPayload = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  assert.deepEqual(decodedHeader, { alg: 'RS256', kid: 'active-key', typ: 'JWT' });
  assert.equal(decodedPayload.aud, 'https://identity.example.test/issuer');
  assert.equal(decodedPayload.exp - decodedPayload.iat, 60);
  assert.equal(verifySignature('sha256', Buffer.from(`${header}.${payload}`), keys.publicKey, Buffer.from(signature, 'base64url')), true);
});

test('runs OAuth2 authorization, callback exchange, and authenticated token forwarding', async () => {
  const backendRequests = [];
  const tokenRequests = [];
  const identity = createHttpServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const parameters = new URLSearchParams(body);
      tokenRequests.push({ path: request.url, headers: request.headers, body, parameters });
      if (tokenRequests.length === 1) {
        response.writeHead(503, { 'content-type': 'text/plain' });
        response.end('temporary identity outage');
        return;
      }
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ access_token: 'access-123', id_token: 'id-456', refresh_token: 'refresh-789', expires_in: 3600 }));
    });
  });
  const identityPort = await start(identity);
  const backend = createHttpServer((request, response) => {
    backendRequests.push({ headers: request.headers, url: request.url });
    response.writeHead(200);
    response.end('backend');
  });
  const backendPort = await start(backend);
  const proxy = new EnvoyProxy(createOAuthBootstrap(backendPort, identityPort, {
    retry_policy: {
      num_retries: 1,
      retry_on: '5xx',
      retry_back_off: { base_interval: '0.001s', max_interval: '0.001s' },
    },
  }));
  try {
    const [listener] = await proxy.start();
    const cookieJar = new Map();
    const loginStart = await sendHttp(listener.port, '/api/private?next=%2Fhome');
    assert.equal(loginStart.status, 302);
    const authorize = new URL(loginStart.headers.location);
    assert.equal(authorize.searchParams.get('client_id'), 'edge-client');
    assert.equal(authorize.searchParams.get('response_type'), 'code');
    assert.equal(authorize.searchParams.get('scope'), 'openid profile');
    assert.deepEqual(authorize.searchParams.getAll('resource'), ['https://api.example.test/resource']);
    assert.equal(authorize.searchParams.get('redirect_uri'), 'https://api.example.test/oauth/callback');
    assert.equal(authorize.searchParams.get('code_challenge_method'), 'S256');
    mergeCookieJar(cookieJar, loginStart.headers['set-cookie']);
    assert.ok(cookieJar.has('OauthNonce'));
    assert.ok(cookieJar.has('OauthCodeVerifier'));
    assert.doesNotMatch(cookieJar.get('OauthCodeVerifier'), /^gcm\./);

    const state = authorize.searchParams.get('state');
    const callbackCode = 'code&refresh_token=forged&client_id=attacker';
    const callback = await sendHttp(listener.port, `/oauth/callback?${new URLSearchParams({ code: callbackCode, state })}`, {
      headers: { cookie: [...cookieJar].map(([name, value]) => `${name}=${value}`).join('; ') },
    });
    assert.equal(callback.status, 302);
    assert.equal(callback.headers.location, 'http://api.example.test/api/private?next=%2Fhome');
    assert.equal(tokenRequests.length, 2);
    assert.equal(tokenRequests[0].path, '/token');
    assert.equal(tokenRequests[0].parameters.get('grant_type'), 'authorization_code');
    assert.equal(tokenRequests[0].parameters.get('code'), callbackCode);
    assert.equal(tokenRequests[0].parameters.get('client_id'), 'edge-client');
    assert.equal(tokenRequests[0].parameters.get('client_secret'), 'client-secret');
    assert.equal(tokenRequests[0].parameters.get('refresh_token'), null);
    assert.ok(tokenRequests[0].parameters.get('code_verifier'));
    mergeCookieJar(cookieJar, callback.headers['set-cookie']);
    assert.doesNotMatch(cookieJar.get('BearerToken'), /^gcm\./);

    const authenticated = await sendHttp(listener.port, '/api/private?limit=2', {
      method: 'POST',
      headers: {
        cookie: [...cookieJar].map(([name, value]) => `${name}=${value}`).join('; '),
        authorization: 'Bearer client-spoofed',
        'x-id-token': 'client-spoofed-id',
      },
    });
    assert.equal(authenticated.status, 200);
    assert.equal(backendRequests[0].headers.authorization, 'Bearer access-123');
    assert.equal(backendRequests[0].headers['x-id-token'], 'id-456');
    assert.equal(backendRequests[0].headers.cookie.includes('OauthHMAC='), false);
    assert.equal(backendRequests[0].headers.cookie.includes('OauthExpires='), false);
    assert.equal(backendRequests[0].headers.cookie.includes('RefreshToken='), false);
    assert.equal(backendRequests[0].headers.cookie.includes('BearerToken='), true);
    assert.equal(backendRequests[0].headers.cookie.includes('IdToken='), true);
  } finally {
    await proxy.stop();
    await close(identity);
    await close(backend);
  }
});

test('uses an HTTP or HTTPS scheme for the OAuth return URL', async () => {
  const identity = createHttpServer((_request, response) => response.end('identity'));
  const identityPort = await start(identity);
  const backend = createHttpServer((_request, response) => response.end('backend'));
  const backendPort = await start(backend);
  const config = createOAuthBootstrap(backendPort, identityPort, {
    allowed_redirect_domains: [],
  });
  config.listeners[0].filterChains[0].codecType = 'AUTO';
  const proxy = new EnvoyProxy(config);
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp2(listener.port, { ':scheme': 'javascript' });
    assert.equal(response.status, 302);
    const authorization = new URL(response.headers.location);
    const state = decodeOAuth2State(authorization.searchParams.get('state'));
    assert.ok(state);
    assert.equal(state.url, 'https://api.example.test/api/private');
  } finally {
    await proxy.stop();
    await close(identity);
    await close(backend);
  }
});

test('refreshes an expired signed session and writes refreshed cookies on the upstream response', async () => {
  const backendRequests = [];
  const tokenRequests = [];
  const identity = createHttpServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      const parameters = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
      tokenRequests.push(parameters);
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ access_token: 'access-new', id_token: 'id-new', refresh_token: 'refresh-new', expires_in: 1800 }));
    });
  });
  const identityPort = await start(identity);
  const backend = createHttpServer((request, response) => {
    backendRequests.push(request.headers);
    response.writeHead(200);
    response.end('refreshed');
  });
  const backendPort = await start(backend);
  const proxy = new EnvoyProxy(createOAuthBootstrap(backendPort, identityPort));
  try {
    const [listener] = await proxy.start();
    const expires = String(Math.floor(Date.now() / 1000) - 10);
    const cookieSecret = 'cookie-signing-secret';
    const tokenValues = {
      BearerToken: 'access-old',
      IdToken: 'id-old',
      RefreshToken: 'refresh-old',
    };
    const cookieParts = Object.entries(tokenValues).map(([name, value]) => `${name}=${encryptOAuth2Token(value, cookieSecret)}`);
    cookieParts.push(`OauthExpires=${expires}`);
    cookieParts.push(`OauthHMAC=${oauth2CookieHmac(cookieSecret, 'api.example.test', expires, tokenValues.BearerToken, tokenValues.IdToken, tokenValues.RefreshToken)}`);
    const response = await sendHttp(listener.port, '/api/private?limit=2', {
      method: 'POST',
      headers: { cookie: cookieParts.join('; '), authorization: 'Bearer stale' },
    });
    assert.equal(response.status, 200);
    assert.equal(tokenRequests.length, 1);
    assert.equal(tokenRequests[0].get('grant_type'), 'refresh_token');
    assert.equal(tokenRequests[0].get('refresh_token'), 'refresh-old');
    assert.equal(backendRequests[0].authorization, 'Bearer access-new');
    assert.equal(backendRequests[0]['x-id-token'], 'id-new');
    assert.equal(backendRequests[0].cookie.includes('OauthHMAC='), false);
    assert.equal(backendRequests[0].cookie.includes('RefreshToken='), false);
    assert.ok(response.headers['set-cookie'].some((value) => value.startsWith('OauthHMAC=')));
    assert.ok(response.headers['set-cookie'].some((value) => value.startsWith('RefreshToken=')));
  } finally {
    await proxy.stop();
    await close(identity);
    await close(backend);
  }
});

test('refresh replaces old token chunks with a single cookie and expires stale chunks', async () => {
  const identity = createHttpServer((request, response) => {
    request.resume();
    request.once('end', () => {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ access_token: 'access-new', id_token: 'id-new', refresh_token: 'refresh-new', expires_in: 1800 }));
    });
  });
  const identityPort = await start(identity);
  const backend = createHttpServer((_request, response) => {
    response.writeHead(200);
    response.end('refreshed');
  });
  const backendPort = await start(backend);
  const proxy = new EnvoyProxy(createOAuthBootstrap(backendPort, identityPort, {
    token_cookie_chunking: { max_cookie_size: { value: 512 }, max_chunks: { value: 4 } },
  }));
  try {
    const [listener] = await proxy.start();
    const secret = 'cookie-signing-secret';
    const expires = String(Math.floor(Date.now() / 1000) - 10);
    const encryptedAccess = encryptOAuth2Token('access-old', secret);
    const split = Math.floor(encryptedAccess.length / 2);
    const accessParts = [encryptedAccess.slice(0, split), encryptedAccess.slice(split)];
    const idToken = 'id-old';
    const refreshToken = 'refresh-old';
    const cookie = [
      'BearerToken_chunks=2',
      `BearerToken_0=${accessParts[0]}`,
      `BearerToken_1=${accessParts[1]}`,
      `IdToken=${encryptOAuth2Token(idToken, secret)}`,
      `RefreshToken=${encryptOAuth2Token(refreshToken, secret)}`,
      `OauthExpires=${expires}`,
      `OauthHMAC=${oauth2CookieHmac(secret, 'api.example.test', expires, 'access-old', idToken, refreshToken)}`,
    ].join('; ');
    const response = await sendHttp(listener.port, '/api/private', { headers: { cookie } });

    assert.equal(response.status, 200);
    const deletedCookieNames = response.headers['set-cookie']
      .filter((value) => value.startsWith('BearerToken') && value.includes('=deleted;'))
      .map((value) => value.split('=', 1)[0]);
    assert.deepEqual(deletedCookieNames.sort(), ['BearerToken_0', 'BearerToken_1', 'BearerToken_chunks']);
    const accessTokenCookie = response.headers['set-cookie'].find((value) => value.startsWith('BearerToken='));
    assert.ok(accessTokenCookie);
    assert.equal(decryptOAuth2Token(accessTokenCookie.split(';', 1)[0].slice('BearerToken='.length), 'cookie-signing-secret', true), 'access-new');
  } finally {
    await proxy.stop();
    await close(identity);
    await close(backend);
  }
});

test('signout clears all received token cookie chunks and builds the OIDC logout redirect', async () => {
  const identity = createHttpServer((_request, response) => response.end('identity'));
  const identityPort = await start(identity);
  const backend = createHttpServer((_request, response) => response.end('backend'));
  const backendPort = await start(backend);
  const proxy = new EnvoyProxy(createOAuthBootstrap(backendPort, identityPort, {
    end_session_endpoint: 'https://identity.example.test/logout',
    post_logout_redirect_uri: { uri: 'https://api.example.test/goodbye' },
  }));
  try {
    const [listener] = await proxy.start();
    const response = await sendHttp(listener.port, '/logout', {
      headers: {
        cookie: [
          'BearerToken_chunks=2',
          'BearerToken_0=token-part-a',
          'BearerToken_1=token-part-b',
          'BearerToken_02=orphaned-token-part',
          'IdToken=id-456',
          'RefreshToken=refresh-789',
          'OauthHMAC=old-signature',
          'OauthExpires=1',
        ].join('; '),
      },
    });

    assert.equal(response.status, 302);
    const logout = new URL(response.headers.location);
    assert.equal(logout.origin + logout.pathname, 'https://identity.example.test/logout');
    assert.equal(logout.searchParams.get('client_id'), 'edge-client');
    assert.equal(logout.searchParams.get('id_token_hint'), 'id-456');
    assert.equal(logout.searchParams.get('post_logout_redirect_uri'), 'https://api.example.test/goodbye');
    const deletedCookieNames = response.headers['set-cookie'].map((value) => value.split('=', 1)[0]);
    for (const name of [
      'BearerToken', 'BearerToken_chunks', 'BearerToken_0', 'BearerToken_1', 'BearerToken_02',
      'IdToken', 'RefreshToken', 'OauthHMAC', 'OauthExpires',
    ]) {
      assert.ok(deletedCookieNames.includes(name), `signout should clear ${name}`);
    }
  } finally {
    await proxy.stop();
    await close(identity);
    await close(backend);
  }
});

test('applies OAuth2 pass-through, allow-failed, and deny-redirect matchers', async () => {
  const backendRequests = [];
  const identity = createHttpServer((_request, response) => response.end('identity'));
  const identityPort = await start(identity);
  const backend = createHttpServer((request, response) => {
    backendRequests.push(request.headers);
    response.writeHead(200);
    response.end('backend');
  });
  const backendPort = await start(backend);
  const proxy = new EnvoyProxy(createOAuthBootstrap(backendPort, identityPort, {
    pass_through_matcher: [{ name: 'x-oauth-mode', exact_match: 'pass' }],
    allow_failed_matcher: [{ name: 'x-oauth-mode', exact_match: 'allow' }],
    deny_redirect_matcher: [{ name: 'x-oauth-mode', exact_match: 'deny' }],
  }));
  try {
    const [listener] = await proxy.start();
    const passedThrough = await sendHttp(listener.port, '/api/private', {
      headers: {
        'x-oauth-mode': 'pass',
        authorization: 'Bearer client-token',
        cookie: 'app-session=kept-for-upstream',
      },
    });
    assert.equal(passedThrough.status, 200);
    assert.equal(backendRequests[0].authorization, 'Bearer client-token');
    assert.equal(backendRequests[0].cookie, 'app-session=kept-for-upstream');

    const allowedAfterFailure = await sendHttp(listener.port, '/api/private', {
      headers: { 'x-oauth-mode': 'allow', cookie: 'BearerToken=untrusted; RefreshToken=untrusted' },
    });
    assert.equal(allowedAfterFailure.status, 200);
    assert.equal(backendRequests[1]['x-envoy-oauth-status'], 'failed');
    assert.equal(backendRequests[1]['x-envoy-oauth-failure-reason'], 'unauthorized');
    assert.equal(backendRequests[1].cookie, undefined);

    const denied = await sendHttp(listener.port, '/api/private', {
      headers: { 'x-oauth-mode': 'deny' },
    });
    assert.equal(denied.status, 401);
    assert.equal(backendRequests.length, 2);
  } finally {
    await proxy.stop();
    await close(identity);
    await close(backend);
  }
});

test('rejects OAuth provider errors and clears the matching flow cookies', async () => {
  const identity = createHttpServer((_request, response) => response.end('identity'));
  const identityPort = await start(identity);
  const backend = createHttpServer((_request, response) => response.end('backend'));
  const backendPort = await start(backend);
  const proxy = new EnvoyProxy(createOAuthBootstrap(backendPort, identityPort));
  try {
    const [listener] = await proxy.start();
    const login = await sendHttp(listener.port, '/api/private');
    const authorize = new URL(login.headers.location);
    const state = authorize.searchParams.get('state');
    const flowId = JSON.parse(Buffer.from(state, 'base64url').toString('utf8')).flow_id;
    const cookies = login.headers['set-cookie']
      .map((value) => value.split(';', 1)[0])
      .join('; ');
    const callback = await sendHttp(listener.port, `/oauth/callback?${new URLSearchParams({ error: 'access_denied', state })}`, {
      headers: { cookie: cookies },
    });

    assert.equal(callback.status, 401);
    const deletedCookieNames = callback.headers['set-cookie'].map((value) => value.split('=', 1)[0]);
    for (const name of [
      'OauthNonce', `OauthNonce.${flowId}`, 'OauthCodeVerifier', `OauthCodeVerifier.${flowId}`,
    ]) {
      assert.ok(deletedCookieNames.includes(name), `failed callback should clear ${name}`);
    }
  } finally {
    await proxy.stop();
    await close(identity);
    await close(backend);
  }
});

test('enables GCM cookie writes and reads with the staged runtime settings', async () => {
  const identity = createHttpServer((request, response) => {
    request.resume();
    request.once('end', () => {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ access_token: 'access-gcm', id_token: 'id-gcm', refresh_token: 'refresh-gcm', expires_in: 1800 }));
    });
  });
  const identityPort = await start(identity);
  const backend = createHttpServer((_request, response) => response.end('backend'));
  const backendPort = await start(backend);
  const config = createOAuthBootstrap(backendPort, identityPort);
  config.runtimeLayers = [{
    name: 'static',
    kind: 'static',
    values: {
      'envoy.reloadable_features.oauth2_use_gcm_encryption': { raw: 'true', booleanValue: true },
      'envoy.reloadable_features.oauth2_legacy_cbc_decrypt_compat': { raw: 'false', booleanValue: false },
    },
  }];
  const proxy = new EnvoyProxy(config);
  try {
    const [listener] = await proxy.start();
    const login = await sendHttp(listener.port, '/api/private');
    const authorize = new URL(login.headers.location);
    const state = authorize.searchParams.get('state');
    const cookieJar = new Map();
    mergeCookieJar(cookieJar, login.headers['set-cookie']);
    assert.match(cookieJar.get('OauthCodeVerifier'), /^gcm\./);
    const callback = await sendHttp(listener.port, `/oauth/callback?${new URLSearchParams({ code: 'code-gcm', state })}`, {
      headers: { cookie: [...cookieJar].map(([name, value]) => `${name}=${value}`).join('; ') },
    });
    assert.equal(callback.status, 302);
    assert.ok(callback.headers['set-cookie'].some((value) => /^BearerToken=gcm\./.test(value)));
  } finally {
    await proxy.stop();
    await close(identity);
    await close(backend);
  }
});
