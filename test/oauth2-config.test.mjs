import assert from 'node:assert/strict';
import test from 'node:test';
import { normalizeBootstrap } from '../dist/config.js';
import { httpBootstrap } from './fixtures.mjs';

function oauthConfig(clientId) {
  return {
    token_endpoint: { uri: 'https://identity.example.test/token', cluster: 'backend', timeout: '1s' },
    authorization_endpoint: 'https://identity.example.test/authorize',
    credentials: {
      client_id: clientId,
      token_secret: { name: 'oauth-token' },
      hmac_secret: { name: 'oauth-hmac' },
    },
    redirect_uri: 'https://api.example.test/oauth/callback',
    redirect_path_matcher: { path: { exact: '/oauth/callback' } },
    signout_path: { path: { exact: '/logout' } },
    forward_bearer_token: true,
    auth_scopes: ['openid', 'profile'],
    use_refresh_token: { value: false },
    default_expires_in: '2700s',
    csrf_token_expires_in: '480s',
    allowed_redirect_domains: ['api.example.test', '*.apps.example.test'],
    token_cookie_chunking: { max_cookie_size: { value: 2048 }, max_chunks: { value: 4 } },
  };
}

function secrets() {
  return [
    { name: 'oauth-token', generic_secret: { secret: { inline_string: 'client-secret' } } },
    { name: 'oauth-hmac', generic_secret: { secret: { inline_string: 'cookie-signing-secret' } } },
  ];
}

function perRoute(clientId) {
  return {
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2PerRoute',
    config: oauthConfig(clientId),
  };
}

test('parses OAuth2 filter configuration and full route replacements', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.secrets = secrets();
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.oauth2',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2',
      config: oauthConfig('global-client'),
    },
  });
  hcm.route_config.typed_per_filter_config = { 'envoy.filters.http.oauth2': perRoute('route-config-client') };
  const virtualHost = hcm.route_config.virtual_hosts[0];
  virtualHost.typed_per_filter_config = { 'envoy.filters.http.oauth2': perRoute('vhost-client') };
  const route = virtualHost.routes.find((entry) => entry.match.prefix === '/api');
  route.typed_per_filter_config = { 'envoy.filters.http.oauth2': perRoute('route-client') };
  route.route = {
    weighted_clusters: {
      clusters: [{
        name: 'backend',
        weight: 100,
        typed_per_filter_config: { 'envoy.filters.http.oauth2': perRoute('weighted-client') },
      }],
    },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  const filter = listener.httpFilters.find((entry) => entry.kind === 'oauth2');
  assert.equal(filter.enabled, true);
  assert.equal(filter.config.clientId, 'global-client');
  assert.equal(filter.config.tokenEndpoint.uri, 'https://identity.example.test/token');
  assert.equal(filter.config.tokenEndpoint.timeoutMs, 1000);
  assert.equal(filter.config.tokenSecret.name, 'oauth-token');
  assert.equal(filter.config.hmacSecret.name, 'oauth-hmac');
  assert.equal(filter.config.authType, 'URL_ENCODED_BODY');
  assert.equal(filter.config.useRefreshToken, false);
  assert.equal(filter.config.defaultExpiresInMs, 2_700_000);
  assert.equal(filter.config.defaultRefreshTokenExpiresInMs, 604_800_000);
  assert.equal(filter.config.csrfTokenExpiresInMs, 480_000);
  assert.equal(filter.config.cookieNames.oauthNonce, 'OauthNonce');
  assert.deepEqual(filter.config.allowedRedirectDomains, ['api.example.test', '*.apps.example.test']);
  assert.deepEqual(filter.config.tokenCookieChunking, { maxCookieSize: 2048, maxChunks: 4 });
  assert.equal(listener.oauth2PerRouteConfig.config.clientId, 'route-config-client');
  assert.equal(listener.virtualHosts[0].oauth2PerRouteConfig.config.clientId, 'vhost-client');
  assert.equal(listener.virtualHosts[0].routes.find((entry) => entry.match.value === '/api').oauth2PerRouteConfig.config.clientId, 'route-client');
  assert.equal(listener.virtualHosts[0].routes.find((entry) => entry.match.value === '/api').action.clusters[0].oauth2PerRouteConfig.config.clientId, 'weighted-client');
});

test('validates OAuth2 secrets, Authorization ownership, and cookie chunk limits', () => {
  const makeBootstrap = () => {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.secrets = secrets();
    const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    hcm.http_filters.unshift({
      name: 'envoy.filters.http.oauth2',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2',
        config: oauthConfig('edge'),
      },
    });
    return bootstrap;
  };

  const missingSecret = makeBootstrap();
  missingSecret.static_resources.secrets = missingSecret.static_resources.secrets.filter((entry) => entry.name !== 'oauth-token');
  assert.throws(() => normalizeBootstrap(missingSecret), /static SDS secret oauth-token is not defined/);

  const conflictingHeaders = makeBootstrap();
  const config = conflictingHeaders.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.config;
  config.preserve_authorization_header = true;
  config.forward_bearer_token = true;
  assert.throws(() => normalizeBootstrap(conflictingHeaders), /cannot both be enabled/);

  const invalidChunks = makeBootstrap();
  invalidChunks.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.config.token_cookie_chunking = {
    max_cookie_size: { value: 500 },
  };
  assert.throws(() => normalizeBootstrap(invalidChunks), /max_cookie_size must be at least 512/);

  const queryRedirectUri = makeBootstrap();
  queryRedirectUri.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.config.redirect_uri
    = 'https://api.example.test/oauth/callback?tenant=blue';
  assert.equal(
    normalizeBootstrap(queryRedirectUri).listeners[0].httpFilters.find((entry) => entry.kind === 'oauth2').config.redirectUri,
    'https://api.example.test/oauth/callback?tenant=blue',
  );

  const nonOidcLogout = makeBootstrap();
  const logoutConfig = nonOidcLogout.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.config;
  logoutConfig.end_session_endpoint = 'https://identity.example.test/logout';
  logoutConfig.auth_scopes = ['profile'];
  assert.throws(() => normalizeBootstrap(nonOidcLogout), /end_session_endpoint requires openid/);

  const redirectDomainWithPort = makeBootstrap();
  redirectDomainWithPort.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.config.allowed_redirect_domains
    = ['api.example.test:443'];
  assert.throws(() => normalizeBootstrap(redirectDomainWithPort), /without a port/);

  const ipv6RedirectDomain = makeBootstrap();
  ipv6RedirectDomain.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.config.allowed_redirect_domains
    = ['2001:db8::1'];
  assert.deepEqual(
    normalizeBootstrap(ipv6RedirectDomain).listeners[0].httpFilters.find((entry) => entry.kind === 'oauth2').config.allowedRedirectDomains,
    ['2001:db8::1'],
  );
});

test('uses Envoy token-endpoint retry defaults when an OAuth2 retry policy omits retry_on', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.secrets = secrets();
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const config = oauthConfig('edge');
  config.retry_policy = { num_retries: 3 };
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.oauth2',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2',
      config,
    },
  });

  const filter = normalizeBootstrap(bootstrap).listeners[0].httpFilters.find((entry) => entry.kind === 'oauth2');
  assert.deepEqual(filter.config.retryPolicy.retryOn, ['5xx', 'gateway-error', 'connect-failure', 'reset']);
  assert.equal(filter.config.retryPolicy.numRetries, 3);
});
