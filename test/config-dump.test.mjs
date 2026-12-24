import assert from 'node:assert/strict';
import test from 'node:test';
import { createConfigDump } from '../dist/config-dump.js';

test('redacts private keys and passwords from loaded configuration', () => {
  const dump = createConfigDump({
    bootstrap: {
      static_resources: {
        clusters: [{
          name: 'secure-backend',
          transport_socket: {
            typed_config: {
              common_tls_context: {
                tls_certificates: [{
                  private_key: { inline_string: 'private-key-secret' },
                  password: { inline_bytes: Buffer.from('password-secret') },
                }],
              },
            },
          },
        }],
        listeners: [],
      },
    },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams());

  const bootstrap = dump.configs[0].bootstrap.static_resources.clusters[0].transport_socket.typed_config
    .common_tls_context.tls_certificates[0];
  assert.equal(bootstrap.private_key.inline_string, '[redacted]');
  assert.equal(bootstrap.password.inline_bytes, Buffer.from('[redacted]').toString('base64'));
  const cluster = dump.configs[1].static_clusters[0].cluster.transport_socket.typed_config
    .common_tls_context.tls_certificates[0];
  assert.equal(cluster.private_key.inline_string, '[redacted]');
  assert.equal(cluster.password.inline_bytes, Buffer.from('[redacted]').toString('base64'));
});

test('redacts OAuth2 SDS secrets in bootstrap, listener, and secret dumps', () => {
  const filter = {
    name: 'envoy.filters.http.oauth2',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2',
      config: {
        token_endpoint: { uri: 'https://identity.example.test/token', cluster: 'identity', timeout: '1s' },
        authorization_endpoint: 'https://identity.example.test/authorize',
        credentials: {
          client_id: 'edge-client',
          token_secret: { name: 'oauth-token' },
          hmac_secret: { name: 'oauth-hmac' },
        },
        redirect_uri: 'https://api.example.test/callback',
        redirect_path_matcher: { path: { prefix: '/callback' } },
        signout_path: { path: { exact: '/logout' } },
      },
    },
  };
  const listener = {
    name: 'ingress',
    filter_chains: [{
      filters: [{
        name: 'envoy.filters.network.http_connection_manager',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
          http_filters: [filter],
        },
      }],
    }],
  };
  const bootstrap = {
    static_resources: {
      clusters: [],
      listeners: [listener],
      secrets: [
        { name: 'oauth-token', generic_secret: { secret: { inline_string: 'oauth-client-secret' } } },
        { name: 'oauth-hmac', generic_secret: { secret: { inline_string: 'oauth-hmac-secret' } } },
      ],
    },
  };
  const dump = createConfigDump({
    bootstrap,
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams());
  const serialized = JSON.stringify(dump);
  assert.equal(serialized.includes('oauth-client-secret'), false);
  assert.equal(serialized.includes('oauth-hmac-secret'), false);
  assert.equal(serialized.includes('oauth-token'), true);
  assert.equal(serialized.includes('oauth-hmac'), true);
});

test('redacts inline Basic Auth user databases from bootstrap and listener dumps', () => {
  const users = 'alice:{SHA}secret-digest';
  const listener = {
    name: 'ingress',
    filter_chains: [{
      filters: [{
        name: 'envoy.filters.network.http_connection_manager',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
          http_filters: [{
            name: 'envoy.filters.http.basic_auth',
            typed_config: {
              '@type': 'type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuth',
              users: { inline_string: users },
            },
          }],
        },
      }],
    }],
  };
  const dump = createConfigDump({
    bootstrap: { static_resources: { clusters: [], listeners: [listener] } },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams());

  const bootstrapFilter = dump.configs[0].bootstrap.static_resources.listeners[0]
    .filter_chains[0].filters[0].typed_config.http_filters[0];
  const listenerFilter = dump.configs.find((config) => config['@type'] === 'type.googleapis.com/envoy.admin.v3.ListenersConfigDump')
    .static_listeners[0].listener.filter_chains[0].filters[0].typed_config.http_filters[0];
  assert.equal(bootstrapFilter.typed_config.users.inline_string, '[redacted]');
  assert.equal(listenerFilter.typed_config.users.inline_string, '[redacted]');
});

test('redacts API Key Auth credentials from bootstrap and dynamic route dumps', () => {
  const filterType = 'type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth';
  const routeType = 'type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute';
  const routeConfig = {
    name: 'dynamic-routes',
    virtual_hosts: [{
      name: 'api',
      domains: ['api.example.test'],
      routes: [{
        match: { prefix: '/' },
        route: { cluster: 'backend' },
        typed_per_filter_config: {
          'envoy.filters.http.api_key_auth': {
            '@type': routeType,
            credentials: [{ key: 'dynamic-route-secret', client: 'dynamic-client' }],
          },
        },
      }],
    }],
  };
  const listener = {
    name: 'ingress',
    filter_chains: [{
      filters: [{
        name: 'envoy.filters.network.http_connection_manager',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
          http_filters: [{
            name: 'envoy.filters.http.api_key_auth',
            typed_config: {
              '@type': filterType,
              credentials: [{ key: 'bootstrap-secret', client: 'bootstrap-client' }],
            },
          }],
          route_config: routeConfig,
        },
      }],
    }],
  };
  const dump = createConfigDump({
    bootstrap: { static_resources: { clusters: [], listeners: [listener] } },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [{ resource: routeConfig, versionInfo: 'rds-v1', lastUpdated: '2026-12-20T00:00:02.000Z' }],
    dynamicEndpoints: [],
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: 'rds-v1',
  }, new URLSearchParams());

  const bootstrapFilter = dump.configs[0].bootstrap.static_resources.listeners[0]
    .filter_chains[0].filters[0].typed_config.http_filters[0];
  assert.deepEqual(bootstrapFilter.typed_config.credentials[0], {
    key: '[redacted]',
    client: 'bootstrap-client',
  });
  const routeDump = dump.configs.find((config) =>
    config['@type'] === 'type.googleapis.com/envoy.admin.v3.RoutesConfigDump');
  const dynamicCredential = routeDump.dynamic_route_configs[0].route_config.virtual_hosts[0]
    .routes[0].typed_per_filter_config['envoy.filters.http.api_key_auth'].credentials[0];
  assert.deepEqual(dynamicCredential, { key: '[redacted]', client: 'dynamic-client' });
});

test('redacts inline JWT JWKS data from bootstrap and listener dumps', () => {
  const jwks = JSON.stringify({ keys: [{ kty: 'oct', k: 'symmetric-secret' }] });
  const listener = {
    name: 'ingress',
    filter_chains: [{
      filters: [{
        name: 'envoy.filters.network.http_connection_manager',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
          http_filters: [{
            name: 'envoy.filters.http.jwt_authn',
            typed_config: {
              '@type': 'type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication',
              providers: { primary: { local_jwks: { inline_string: jwks } } },
            },
          }],
        },
      }],
    }],
  };
  const dump = createConfigDump({
    bootstrap: { static_resources: { clusters: [], listeners: [listener] } },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams());

  const bootstrapJwks = dump.configs[0].bootstrap.static_resources.listeners[0]
    .filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.providers.primary.local_jwks;
  assert.equal(bootstrapJwks.inline_string, '[redacted]');
  const listenerJwks = dump.configs.find((config) => config['@type'].endsWith('ListenersConfigDump'))
    .static_listeners[0].listener.filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.providers.primary.local_jwks;
  assert.equal(listenerJwks.inline_string, '[redacted]');
});

test('includes static and dynamic Secret entries with sensitive data redacted', () => {
  const dump = createConfigDump({
    bootstrap: {
      static_resources: {
        clusters: [],
        listeners: [],
        secrets: [
          {
            name: 'static-certificate',
            tls_certificate: {
              certificate_chain: { inline_string: 'public-certificate' },
              private_key: { inline_string: 'private-key-secret' },
            },
          },
          { name: 'generic', generic_secret: { secret: { inline_string: 'generic-secret' } } },
          { name: 'tickets', session_ticket_keys: { keys: [{ inline_bytes: Buffer.alloc(80, 2).toString('base64') }] } },
        ],
      },
    },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    dynamicSecrets: [{
      resource: {
        name: 'dynamic-certificate',
        tls_certificate: {
          certificate_chain: { inline_string: 'dynamic-certificate' },
          private_key: { inline_bytes: Buffer.from('dynamic-private-key').toString('base64') },
        },
      },
      versionInfo: 'sds-v2',
      lastUpdated: '2026-12-20T00:00:02.000Z',
    }],
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams());
  const secrets = dump.configs.find((config) =>
    config['@type'] === 'type.googleapis.com/envoy.admin.v3.SecretsConfigDump');
  assert.equal(secrets.static_secrets[0].name, 'static-certificate');
  assert.equal(secrets.static_secrets[0].secret.tls_certificate.private_key.inline_string, '[redacted]');
  assert.equal(secrets.static_secrets[1].secret.generic_secret.secret.inline_string, '[redacted]');
  assert.equal(
    secrets.static_secrets[2].secret.session_ticket_keys.keys[0].inline_bytes,
    Buffer.from('[redacted]').toString('base64'),
  );
  assert.equal(secrets.dynamic_active_secrets[0].version_info, 'sds-v2');
  assert.equal(secrets.dynamic_active_secrets[0].secret.tls_certificate.private_key.inline_bytes,
    Buffer.from('[redacted]').toString('base64'));
});

test('applies terminal field masks and resource name filters to configuration entries', () => {
  const dump = createConfigDump({
    bootstrap: { static_resources: { clusters: [], listeners: [] } },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: 'cds-v1',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams('resource=static_clusters&mask=cluster&name_regex=^backend$'));
  assert.deepEqual(dump.configs, []);

  const populated = createConfigDump({
    bootstrap: {
      static_resources: {
        clusters: [
          { name: 'backend', type: 'STATIC', connect_timeout: '5s' },
          { name: 'telemetry', type: 'STATIC', connect_timeout: '5s' },
        ],
        listeners: [],
      },
    },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams('resource=static_clusters&mask=cluster&name_regex=^backend$'));

  assert.deepEqual(populated.configs[0], {
    '@type': 'type.googleapis.com/envoy.admin.v3.ClustersConfigDump.StaticCluster',
    cluster: {
      '@type': 'type.googleapis.com/envoy.config.cluster.v3.Cluster',
      name: 'backend',
      type: 'STATIC',
      connect_timeout: '5s',
    },
  });
});

test('includes loaded ECDS filters in the Envoy ECDS config dump shape', () => {
  const dynamicEcdsFilters = [{
    resource: {
      name: 'envoy.filters.udp.session.ext_authz',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.udp.session.ext_authz.v3.ExtAuthz',
        fail_open: true,
      },
    },
    versionInfo: 'ecds-v3',
    lastUpdated: '2026-12-20T00:00:03.000Z',
  }];
  const state = {
    bootstrap: { static_resources: { clusters: [], listeners: [] } },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    dynamicEcdsFilters,
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  };

  const dump = createConfigDump(state, new URLSearchParams());
  const ecds = dump.configs.find((config) =>
    config['@type'] === 'type.googleapis.com/envoy.admin.v3.EcdsConfigDump');
  assert.deepEqual(ecds, {
    '@type': 'type.googleapis.com/envoy.admin.v3.EcdsConfigDump',
    ecds_filters: [{
      version_info: 'ecds-v3',
      ecds_filter: {
        name: 'envoy.filters.udp.session.ext_authz',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.udp.session.ext_authz.v3.ExtAuthz',
          fail_open: true,
        },
        '@type': 'type.googleapis.com/envoy.config.core.v3.TypedExtensionConfig',
      },
      last_updated: '2026-12-20T00:00:03.000Z',
    }],
  });

  const filtered = createConfigDump(state, new URLSearchParams(
    'resource=ecds_filters&mask=ecds_filter.name&name_regex=^envoy\\.filters\\.udp\\.session\\.ext_authz$',
  ));
  assert.deepEqual(filtered.configs, [{
    '@type': 'type.googleapis.com/envoy.admin.v3.EcdsConfigDump.EcdsFilterConfig',
    ecds_filter: {
      '@type': 'type.googleapis.com/envoy.config.core.v3.TypedExtensionConfig',
      name: 'envoy.filters.udp.session.ext_authz',
    },
  }]);
});

test('returns typed resource entries directly and preserves empty resource results', () => {
  const emptyDump = createConfigDump({
    bootstrap: { static_resources: { clusters: [], listeners: [] } },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: 'cds-v2',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams('resource=dynamic_active_clusters'));
  assert.deepEqual(emptyDump.configs, []);
});

test('includes inline routes from accepted dynamic listeners', () => {
  const dump = createConfigDump({
    bootstrap: { static_resources: { clusters: [], listeners: [] } },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [{
      resource: {
        name: 'dynamic-listener',
        filter_chains: [{
          filters: [{
            name: 'envoy.filters.network.http_connection_manager',
            typed_config: {
              route_config: { name: 'dynamic-inline-routes', virtual_hosts: [] },
            },
          }],
        }],
      },
      versionInfo: 'lds-v1',
      lastUpdated: '2026-12-20T00:00:01.000Z',
    }],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: '',
    ldsVersionInfo: 'lds-v1',
    rdsVersionInfo: '',
  }, new URLSearchParams());

  const routes = dump.configs.find((config) =>
    config['@type'] === 'type.googleapis.com/envoy.admin.v3.RoutesConfigDump');
  assert.equal(routes.static_route_configs[0].route_config.name, 'dynamic-inline-routes');
  assert.equal(routes.static_route_configs[0].last_updated, '2026-12-20T00:00:01.000Z');
});

test('includes inline scoped route configurations in the scoped-route dump', () => {
  const dump = createConfigDump({
    bootstrap: {
      static_resources: {
        clusters: [],
        listeners: [{
          name: 'scoped-listener',
          filter_chains: [{
            filters: [{
              name: 'envoy.filters.network.http_connection_manager',
              typed_config: {
                scoped_routes: {
                  name: 'tenant-scopes',
                  scoped_route_configurations_list: {
                    scoped_route_configurations: [{
                      name: 'gold-tenant',
                      key: { fragments: [{ string_key: 'gold' }] },
                      route_configuration: { name: 'gold-routes' },
                    }],
                  },
                },
              },
            }],
          }],
        }],
      },
    },
    bootstrapLastUpdated: '2026-12-20T00:00:00.000Z',
    dynamicClusters: [],
    dynamicListeners: [],
    dynamicRoutes: [],
    dynamicEndpoints: [],
    cdsVersionInfo: '',
    ldsVersionInfo: '',
    rdsVersionInfo: '',
  }, new URLSearchParams());
  const scopedRoutes = dump.configs.find((config) =>
    config['@type'] === 'type.googleapis.com/envoy.admin.v3.ScopedRoutesConfigDump');
  assert.deepEqual(scopedRoutes.inline_scoped_route_configs, [{
    name: 'tenant-scopes',
    scoped_route_configs: [{
      '@type': 'type.googleapis.com/envoy.config.route.v3.ScopedRouteConfiguration',
      name: 'gold-tenant',
      key: { fragments: [{ string_key: 'gold' }] },
      route_configuration: { name: 'gold-routes' },
    }],
    last_updated: '2026-12-20T00:00:00.000Z',
  }]);
});
