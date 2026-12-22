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
