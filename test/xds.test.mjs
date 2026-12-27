import assert from 'node:assert/strict';
import test from 'node:test';
import { parseXdsCluster, parseXdsListener, parseXdsRouteConfiguration, parseXdsScopedRouteConfiguration, parseXdsVirtualHost } from '../dist/config.js';
import { decodeCluster, decodeClusterLoadAssignment, decodeDeltaDiscoveryResponse, decodeListener, decodeLoadStatsResponse, decodeRouteConfiguration, decodeRuntime, decodeScopedRouteConfiguration, decodeSecret, decodeTypedExtensionConfig, decodeVirtualHost, encodeDeltaDiscoveryRequest, encodeLoadStatsRequest, encodeOrcaLoadReportRequest, xdsDynamicParameterConstraintsMatch } from '../dist/xds.js';

function encodeVarint(value) {
  const bytes = [];
  let current = BigInt(value);
  while (current > 0x7fn) {
    bytes.push(Number((current & 0x7fn) | 0x80n));
    current >>= 7n;
  }
  bytes.push(Number(current));
  return Buffer.from(bytes);
}

function encodeVarintField(number, value) {
  return Buffer.concat([encodeVarint(number << 3), encodeVarint(value)]);
}

function encodeBytesField(number, value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
  return Buffer.concat([
    encodeVarint((number << 3) | 2),
    encodeVarint(bytes.length),
    bytes,
  ]);
}

function encodeStringField(number, value) {
  return encodeBytesField(number, Buffer.from(value, 'utf8'));
}

function encodeDoubleField(number, value) {
  const bytes = Buffer.alloc(8);
  bytes.writeDoubleLE(value);
  return Buffer.concat([encodeVarint((number << 3) | 1), bytes]);
}

function encodeFloatField(number, value) {
  const bytes = Buffer.alloc(4);
  bytes.writeFloatLE(value);
  return Buffer.concat([encodeVarint((number << 3) | 5), bytes]);
}

function encodeFilterMetadata(namespace, fields) {
  const struct = Buffer.concat(Object.entries(fields).map(([key, value]) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, key),
    encodeBytesField(2, encodeStringField(3, value)),
  ]))));
  return encodeBytesField(1, Buffer.concat([
    encodeStringField(1, namespace),
    encodeBytesField(2, struct),
  ]));
}

function encodeAny(typeUrl, value) {
  return Buffer.concat([
    encodeStringField(1, typeUrl),
    encodeBytesField(2, value),
  ]);
}

test('decodes ECDS TypedExtensionConfig resources with UDP session-filter Any configs', () => {
  const filterName = 'envoy.filters.udp.session.http_capsule';
  const typeUrl = 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.http_capsule.v3.FilterConfig';
  const config = Buffer.concat([
    encodeStringField(1, filterName),
    encodeBytesField(2, encodeAny(typeUrl, Buffer.alloc(0))),
  ]);
  assert.deepEqual(decodeTypedExtensionConfig(config), {
    name: filterName,
    typed_config: { '@type': typeUrl },
  });
  assert.throws(() => decodeTypedExtensionConfig(encodeBytesField(2, encodeAny(typeUrl, Buffer.alloc(0)))), /TypedExtensionConfig\.name is required/);
});

test('decodes CEL formatter runtime flags from a UDP tunnel TypedExtensionConfig', () => {
  const typeUrl = 'type.googleapis.com/envoy.extensions.formatter.cel.v3.Cel';
  const celConfig = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(2, 1),
    encodeVarintField(3, 1),
  ]);
  const formatter = Buffer.concat([
    encodeStringField(1, 'envoy.formatter.cel'),
    encodeBytesField(2, encodeAny(typeUrl, encodeBytesField(1, celConfig))),
  ]);
  assert.deepEqual(decodeTypedExtensionConfig(formatter), {
    name: 'envoy.formatter.cel',
    typed_config: {
      '@type': typeUrl,
      cel_config: {
        enable_string_conversion: true,
        enable_string_concat: true,
        enable_string_functions: true,
      },
    },
  });
});

test('decodes and parses scoped route discovery resources', () => {
  const scopeKey = encodeBytesField(1, encodeStringField(1, 'eu'));
  const resource = Buffer.concat([
    encodeStringField(1, 'scope-eu'),
    encodeStringField(2, 'routes-eu'),
    encodeBytesField(3, scopeKey),
    encodeVarintField(4, 1),
  ]);
  const decoded = decodeScopedRouteConfiguration(resource);
  assert.deepEqual(decoded, {
    name: 'scope-eu',
    route_configuration_name: 'routes-eu',
    key: { fragments: [{ string_key: 'eu' }] },
    on_demand: true,
  });
  assert.deepEqual(parseXdsScopedRouteConfiguration(decoded), {
    name: 'scope-eu',
    routeConfigurationName: 'routes-eu',
    key: ['eu'],
    onDemand: true,
  });
});

test('decodes xDS HTTP filter configs and preserves opaque typed metadata', () => {
  const genericCredential = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, 'credential-secret')),
    encodeStringField(2, 'authorization'),
    encodeStringField(3, 'Bearer '),
  ]);
  const credentialInjectorConfig = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(2, 1),
    encodeBytesField(3, Buffer.concat([
      encodeStringField(1, 'generic'),
      encodeBytesField(2, encodeAny(
        'type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic',
        genericCredential,
      )),
    ])),
  ]);
  const filter = (name, typeUrl, config) => Buffer.concat([
    encodeStringField(1, name),
    encodeBytesField(4, encodeAny(typeUrl, config)),
  ]);
  const credentialInjectorFilter = filter(
    'envoy.filters.http.credential_injector',
    'type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector',
    credentialInjectorConfig,
  );
  const grpcWebFilter = filter(
    'envoy.filters.http.grpc_web',
    'type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb',
    Buffer.alloc(0),
  );
  const ipTagFilter = Buffer.concat([
    encodeStringField(1, 'customer'),
    encodeBytesField(2, Buffer.concat([
      encodeStringField(1, '192.0.2.0'),
      encodeBytesField(2, encodeVarintField(1, 24)),
    ])),
  ]);
  const ipTaggingConfig = Buffer.concat([
    encodeVarintField(1, 2),
    encodeBytesField(4, ipTagFilter),
    encodeBytesField(5, Buffer.concat([
      encodeStringField(1, 'x-envoy-ip-tags'),
      encodeVarintField(2, 0),
    ])),
  ]);
  const ipTaggingFilter = filter(
    'envoy.filters.http.ip_tagging',
    'type.googleapis.com/envoy.extensions.filters.http.ip_tagging.v3.IPTagging',
    ipTaggingConfig,
  );
  const metadataStruct = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'tenant'),
    encodeBytesField(2, encodeStringField(3, 'gold')),
  ]));
  const typedMetadataBytes = encodeStringField(1, 'tier-1');
  const setMetadataConfig = Buffer.concat([
    encodeBytesField(3, Buffer.concat([
      encodeStringField(1, 'envoy.lb'),
      encodeVarintField(2, 1),
      encodeBytesField(3, metadataStruct),
    ])),
    encodeBytesField(3, Buffer.concat([
      encodeStringField(1, 'envoy.custom'),
      encodeBytesField(4, encodeAny('type.googleapis.com/google.protobuf.StringValue', typedMetadataBytes)),
    ])),
  ]);
  const setMetadataFilter = filter(
    'envoy.filters.http.set_metadata',
    'type.googleapis.com/envoy.extensions.filters.http.set_metadata.v3.Config',
    setMetadataConfig,
  );
  const faultDelay = Buffer.concat([
    encodeBytesField(3, Buffer.concat([
      encodeVarintField(1, 0),
      encodeVarintField(2, 25_000_000),
    ])),
    encodeBytesField(4, encodeVarintField(1, 50)),
  ]);
  const faultAbort = Buffer.concat([
    encodeVarintField(2, 503),
    encodeBytesField(3, encodeVarintField(1, 25)),
    encodeStringField(6, 'fault injected'),
  ]);
  const faultConfig = Buffer.concat([
    encodeBytesField(1, faultDelay),
    encodeBytesField(2, faultAbort),
    encodeStringField(3, 'backend'),
    encodeStringField(5, 'edge-a'),
    encodeBytesField(16, metadataStruct),
  ]);
  const faultFilter = filter(
    'envoy.filters.http.fault',
    'type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault',
    faultConfig,
  );
  const rbacPolicy = Buffer.concat([
    encodeBytesField(1, encodeVarintField(3, 1)),
    encodeBytesField(2, encodeVarintField(3, 1)),
  ]);
  const rbacRules = Buffer.concat([
    encodeVarintField(1, 0),
    encodeBytesField(2, Buffer.concat([
      encodeStringField(1, 'readers'),
      encodeBytesField(2, rbacPolicy),
    ])),
  ]);
  const rbacInput = Buffer.concat([
    encodeStringField(1, 'envoy.matching.inputs.request_headers'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput',
      encodeStringField(1, 'x-role'),
    )),
  ]);
  const rbacPredicate = encodeBytesField(1, Buffer.concat([
    encodeBytesField(1, rbacInput),
    encodeBytesField(2, encodeStringField(1, 'admin')),
  ]));
  const rbacAction = Buffer.concat([
    encodeStringField(1, 'envoy.filters.rbac.action'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.config.rbac.v3.Action',
      Buffer.concat([encodeStringField(1, 'admin'), encodeVarintField(2, 2)]),
    )),
  ]);
  const rbacMatcher = Buffer.concat([
    encodeBytesField(1, encodeBytesField(1, Buffer.concat([
      encodeBytesField(1, rbacPredicate),
      encodeBytesField(2, Buffer.concat([
        encodeBytesField(2, rbacAction),
        encodeVarintField(3, 1),
      ])),
    ]))),
  ]);
  const rbacConfig = Buffer.concat([
    encodeBytesField(1, rbacRules),
    encodeBytesField(5, rbacMatcher),
    encodeStringField(6, 'http-rbac'),
    encodeVarintField(7, 1),
  ]);
  const rbacFilter = filter(
    'envoy.filters.http.rbac',
    'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC',
    rbacConfig,
  );
  const rbacPerRouteConfig = Buffer.concat([
    encodeBytesField(2, Buffer.concat([encodeBytesField(1, rbacRules)])),
  ]);
  const routerFilter = filter(
    'envoy.filters.http.router',
    'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router',
    Buffer.alloc(0),
  );
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'xds-http-filter-routes'),
    encodeBytesField(2, Buffer.concat([
      encodeStringField(1, 'local'),
      encodeStringField(2, '*'),
      encodeBytesField(3, Buffer.concat([
        encodeBytesField(1, encodeStringField(2, '/')),
        encodeBytesField(7, encodeVarintField(1, 200)),
        encodeBytesField(13, Buffer.concat([
          encodeStringField(1, 'envoy.filters.http.rbac'),
          encodeBytesField(2, encodeAny(
            'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute',
            rbacPerRouteConfig,
          )),
        ])),
      ])),
    ])),
  ]);
  const hcm = Buffer.concat([
    encodeStringField(2, 'xds-http-filters'),
    encodeBytesField(4, routeConfiguration),
    ...[credentialInjectorFilter, grpcWebFilter, ipTaggingFilter, setMetadataFilter, faultFilter, rbacFilter, routerFilter]
      .map((entry) => encodeBytesField(5, entry)),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.http_connection_manager'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
      hcm,
    )),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8080),
  ]);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'typed-http-filters'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, encodeBytesField(3, networkFilter)),
  ]);

  const decoded = decodeListener(listenerResource);
  const decodedFilters = decoded.filter_chains[0].filters[0].typed_config.http_filters;
  assert.deepEqual(decodedFilters, [
    {
      name: 'envoy.filters.http.credential_injector',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector',
        overwrite: true,
        allow_request_without_credential: true,
        credential: {
          name: 'generic',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic',
            credential: { name: 'credential-secret' },
            header: 'authorization',
            header_value_prefix: 'Bearer ',
          },
        },
      },
    },
    {
      name: 'envoy.filters.http.grpc_web',
      typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb' },
    },
    {
      name: 'envoy.filters.http.ip_tagging',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.ip_tagging.v3.IPTagging',
        request_type: 'EXTERNAL',
        ip_tags: [{
          ip_tag_name: 'customer',
          ip_list: [{ address_prefix: '192.0.2.0', prefix_len: 24 }],
        }],
        ip_tag_header: { header: 'x-envoy-ip-tags', action: 'SANITIZE' },
      },
    },
    {
      name: 'envoy.filters.http.set_metadata',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.set_metadata.v3.Config',
        metadata: [
          { metadata_namespace: 'envoy.lb', allow_overwrite: true, value: { tenant: 'gold' } },
          {
            metadata_namespace: 'envoy.custom',
            typed_value: {
              '@type': 'type.googleapis.com/google.protobuf.StringValue',
              value: typedMetadataBytes.toString('base64'),
            },
          },
        ],
      },
    },
    {
      name: 'envoy.filters.http.fault',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault',
        delay: {
          fixed_delay: { seconds: 0, nanos: 25_000_000 },
          percentage: { numerator: 50 },
        },
        abort: { http_status: 503, percentage: { numerator: 25 }, response_body: 'fault injected' },
        upstream_cluster: 'backend',
        downstream_nodes: ['edge-a'],
        filter_metadata: { tenant: 'gold' },
      },
    },
    {
      name: 'envoy.filters.http.rbac',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC',
        rules: {
          action: 'ALLOW',
          policies: {
            readers: {
              permissions: [{ any: true }],
              principals: [{ any: true }],
            },
          },
        },
        shadow_matcher: {
          matcher_list: {
            matchers: [{
              predicate: {
                single_predicate: {
                  input: {
                    name: 'envoy.matching.inputs.request_headers',
                    typed_config: {
                      '@type': 'type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput',
                      header_name: 'x-role',
                    },
                  },
                  value_match: { exact: 'admin' },
                },
              },
              on_match: {
                action: {
                  name: 'envoy.filters.rbac.action',
                  typed_config: {
                    '@type': 'type.googleapis.com/envoy.config.rbac.v3.Action',
                    name: 'admin',
                    action: 'LOG',
                  },
                },
                keep_matching: true,
              },
            }],
          },
        },
        rules_stat_prefix: 'http-rbac',
        track_per_rule_stats: true,
      },
    },
    {
      name: 'envoy.filters.http.router',
      typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router' },
    },
  ]);
  const parsed = parseXdsListener(decoded);
  assert.deepEqual(parsed.httpFilters.map((entry) => entry.kind), [
    'credential_injector', 'grpc_web', 'ip_tagging', 'set_metadata', 'fault', 'rbac', 'router',
  ]);
  assert.equal(parsed.httpFilters[0].config.credential.headerValuePrefix, 'Bearer ');
  assert.equal(parsed.httpFilters[2].config.tags[0].ipList[0].prefixLength, 24);
  assert.equal(parsed.httpFilters[3].config.entries[1].typedValue['@type'], 'type.googleapis.com/google.protobuf.StringValue');
  assert.equal(parsed.httpFilters[4].config.delay.durationMs, 25);
  assert.equal(parsed.httpFilters[4].config.abort.status, 503);
  assert.equal(parsed.httpFilters[5].config.rules.policies[0].name, 'readers');
  assert.equal(parsed.httpFilters[5].config.shadowMatcher.matchers[0].onMatch.kind, 'action');
  assert.equal(parsed.httpFilters[5].config.shadowMatcher.matchers[0].onMatch.keepMatching, true);
  assert.equal(parsed.virtualHosts[0].routes[0].rbacPerRouteConfig.disabled, false);
});

test('encodes DeltaDiscoveryRequest subscriptions, versions, ACKs, and NACK details', () => {
  const typeUrl = 'type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment';
  const request = encodeDeltaDiscoveryRequest({
    typeUrl,
    node: {
      id: 'node-test',
      dynamicParameters: { [typeUrl]: { region: 'eu' } },
    },
    resourceNamesSubscribe: ['backend-a', 'backend-b'],
    resourceNamesUnsubscribe: ['backend-old'],
    resourceLocatorsSubscribe: [{
      name: 'xdstp://control-plane/envoy.config.cluster.v3.Cluster?region=eu',
      dynamicParameters: { region: 'eu', shard: 'blue' },
    }],
    resourceLocatorsUnsubscribe: [{
      name: 'xdstp://control-plane/envoy.config.cluster.v3.Cluster?region=old',
      dynamicParameters: { region: 'old' },
    }],
    initialResourceVersions: new Map([['backend-a', 'version-7']]),
    responseNonce: 'nonce-4',
    errorMessage: 'invalid endpoint',
  });
  const version = Buffer.concat([encodeStringField(1, 'backend-a'), encodeStringField(2, 'version-7')]);
  const status = Buffer.concat([encodeVarintField(1, 3), encodeStringField(2, 'invalid endpoint')]);
  const nodeContext = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'region'),
    encodeStringField(2, 'eu'),
  ]));
  const node = Buffer.concat([
    encodeStringField(1, 'node-test'),
    encodeBytesField(12, Buffer.concat([
      encodeStringField(1, typeUrl),
      encodeBytesField(2, nodeContext),
    ])),
  ]);
  const locator = (name, parameters) => Buffer.concat([
    encodeStringField(1, name),
    ...Object.entries(parameters).map(([key, value]) => encodeBytesField(2, Buffer.concat([
      encodeStringField(1, key),
      encodeStringField(2, value),
    ]))),
  ]);
  assert.deepEqual(request, Buffer.concat([
    encodeBytesField(1, node),
    encodeStringField(2, typeUrl),
    encodeStringField(3, 'backend-a'),
    encodeStringField(3, 'backend-b'),
    encodeStringField(4, 'backend-old'),
    encodeBytesField(8, locator('xdstp://control-plane/envoy.config.cluster.v3.Cluster?region=eu', { region: 'eu', shard: 'blue' })),
    encodeBytesField(9, locator('xdstp://control-plane/envoy.config.cluster.v3.Cluster?region=old', { region: 'old' })),
    encodeBytesField(5, version),
    encodeStringField(6, 'nonce-4'),
    encodeBytesField(7, status),
  ]));
});

test('decodes Delta resources, aliases, TTLs, and removals', () => {
  const typeUrl = 'type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment';
  const resourceValue = Buffer.from([8, 9, 10]);
  const duration = Buffer.concat([encodeVarintField(1, 2), encodeVarintField(2, 250_000_000)]);
  const resource = Buffer.concat([
    encodeStringField(1, 'resource-version-9'),
    encodeBytesField(2, encodeAny(typeUrl, resourceValue)),
    encodeStringField(3, 'backend-a'),
    encodeStringField(4, 'backend-legacy'),
    encodeBytesField(6, duration),
  ]);
  const removedResourceName = encodeStringField(1, 'backend-old');
  const response = decodeDeltaDiscoveryResponse(Buffer.concat([
    encodeStringField(1, 'system-version-12'),
    encodeBytesField(2, resource),
    encodeStringField(6, 'backend-retired'),
    encodeStringField(4, typeUrl),
    encodeStringField(5, 'delta-nonce-2'),
    encodeBytesField(8, removedResourceName),
  ]));

  assert.equal(response.systemVersionInfo, 'system-version-12');
  assert.equal(response.typeUrl, typeUrl);
  assert.equal(response.nonce, 'delta-nonce-2');
  assert.deepEqual(response.resources, [{
    name: 'backend-a',
    version: 'resource-version-9',
    aliases: ['backend-legacy'],
    typeUrl,
    value: resourceValue,
    ttlMs: 2250,
  }]);
  assert.deepEqual(response.removedResourceNames, [{ name: 'backend-retired' }, { name: 'backend-old' }]);
});

test('decodes and evaluates nested Delta dynamic parameter constraints', () => {
  const typeUrl = 'type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment';
  const valueConstraint = (key, value) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, key),
    encodeStringField(2, value),
  ]));
  const existsConstraint = (key) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, key),
    encodeBytesField(3, Buffer.alloc(0)),
  ]));
  const constraintList = (...constraints) => Buffer.concat(constraints.map((constraint) => encodeBytesField(1, constraint)));
  const constraints = encodeBytesField(3, constraintList(
    valueConstraint('region', 'eu'),
    encodeBytesField(2, constraintList(
      existsConstraint('tenant'),
      encodeBytesField(4, valueConstraint('tier', 'blocked')),
    )),
    encodeBytesField(4, valueConstraint('disabled', 'true')),
  ));
  const dynamicName = Buffer.concat([
    encodeStringField(1, 'backend-a'),
    encodeBytesField(2, constraints),
  ]);
  const resource = Buffer.concat([
    encodeStringField(1, 'resource-version-10'),
    encodeBytesField(2, encodeAny(typeUrl, Buffer.from([8, 9]))),
    encodeBytesField(8, dynamicName),
  ]);
  const response = decodeDeltaDiscoveryResponse(Buffer.concat([
    encodeBytesField(2, resource),
    encodeStringField(4, typeUrl),
    encodeStringField(5, 'delta-nonce-3'),
  ]));
  assert.equal(response.resources[0].name, 'backend-a');
  assert.deepEqual(response.resources[0].dynamicParameterConstraints, {
    kind: 'and',
    constraints: [
      { kind: 'single', key: 'region', exists: false, value: 'eu' },
      { kind: 'or', constraints: [
        { kind: 'single', key: 'tenant', exists: true },
        { kind: 'not', constraint: { kind: 'single', key: 'tier', exists: false, value: 'blocked' } },
      ] },
      { kind: 'not', constraint: { kind: 'single', key: 'disabled', exists: false, value: 'true' } },
    ],
  });
  assert.equal(xdsDynamicParameterConstraintsMatch(response.resources[0].dynamicParameterConstraints, {
    region: 'eu', tenant: 'team-a', disabled: 'false',
  }), true);
  assert.equal(xdsDynamicParameterConstraintsMatch(response.resources[0].dynamicParameterConstraints, {
    region: 'eu', tier: 'blocked', disabled: 'false',
  }), false);
  assert.equal(xdsDynamicParameterConstraintsMatch(response.resources[0].dynamicParameterConstraints, {
    region: 'eu', tenant: 'team-a', disabled: 'true',
  }), false);
  assert.equal(xdsDynamicParameterConstraintsMatch(response.resources[0].dynamicParameterConstraints, {
    region: 'us', tenant: 'team-a', disabled: 'false',
  }), false);
});

test('decodes each Envoy v1.40 Secret variant and rejects invalid oneofs', () => {
  const certificate = Buffer.concat([
    encodeBytesField(1, encodeStringField(3, 'certificate-chain')),
    encodeBytesField(2, encodeBytesField(2, Buffer.from('private-key'))),
  ]);
  const tlsSecret = decodeSecret(Buffer.concat([
    encodeStringField(1, 'server-certificate'),
    encodeBytesField(2, certificate),
  ]));
  assert.equal(tlsSecret.name, 'server-certificate');
  assert.equal(tlsSecret.tls_certificate.certificate_chain.inline_string, 'certificate-chain');
  assert.equal(tlsSecret.tls_certificate.private_key.inline_bytes, Buffer.from('private-key').toString('base64'));

  const sessionTicketKeys = decodeSecret(Buffer.concat([
    encodeStringField(1, 'ticket-keys'),
    encodeBytesField(3, encodeBytesField(1, encodeBytesField(2, Buffer.alloc(80, 7)))),
  ]));
  assert.equal(sessionTicketKeys.session_ticket_keys.keys[0].inline_bytes, Buffer.alloc(80, 7).toString('base64'));

  const validationContext = decodeSecret(Buffer.concat([
    encodeStringField(1, 'validation-context'),
    encodeBytesField(4, Buffer.concat([
      encodeBytesField(1, encodeStringField(3, 'trusted-ca')),
      encodeStringField(2, 'a'.repeat(64)),
      encodeStringField(3, Buffer.alloc(32, 7).toString('base64')),
      encodeBytesField(9, encodeStringField(1, 'legacy.example.test')),
      encodeVarintField(10, 0),
      encodeBytesField(15, Buffer.concat([
        encodeVarintField(1, 2),
        encodeBytesField(2, encodeStringField(1, 'service.example.test')),
      ])),
      encodeBytesField(17, Buffer.alloc(0)),
    ])),
  ]));
  assert.equal(validationContext.validation_context.trusted_ca.inline_string, 'trusted-ca');
  assert.deepEqual(validationContext.validation_context.verify_certificate_hash, ['a'.repeat(64)]);
  assert.deepEqual(validationContext.validation_context.verify_certificate_spki, [Buffer.alloc(32, 7).toString('base64')]);
  assert.equal(validationContext.validation_context.match_subject_alt_names[0].exact, 'legacy.example.test');
  assert.equal(validationContext.validation_context.match_typed_subject_alt_names[0].san_type, 'DNS');
  assert.equal(validationContext.validation_context.match_typed_subject_alt_names[0].matcher.exact, 'service.example.test');
  assert.equal(validationContext.validation_context.trust_chain_verification, 'VERIFY_TRUST_CHAIN');
  assert.deepEqual(validationContext.validation_context.system_root_certs, {});

  const untrustedValidationContext = decodeSecret(Buffer.concat([
    encodeStringField(1, 'untrusted-validation-context'),
    encodeBytesField(4, encodeVarintField(10, 1)),
  ]));
  assert.equal(untrustedValidationContext.validation_context.trust_chain_verification, 'ACCEPT_UNTRUSTED');

  const mapEntry = Buffer.concat([
    encodeStringField(1, 'signing-key'),
    encodeBytesField(2, encodeBytesField(2, Buffer.from('generic-secret'))),
  ]);
  const genericSecret = decodeSecret(Buffer.concat([
    encodeStringField(1, 'generic'),
    encodeBytesField(5, encodeBytesField(2, mapEntry)),
  ]));
  assert.equal(genericSecret.generic_secret.secrets['signing-key'].inline_bytes, Buffer.from('generic-secret').toString('base64'));

  assert.throws(() => decodeSecret(encodeStringField(1, 'missing-type')), /exactly one secret type/);
  assert.throws(() => decodeSecret(Buffer.concat([
    encodeStringField(1, 'multiple-types'),
    encodeBytesField(2, certificate),
    encodeBytesField(4, Buffer.alloc(0)),
  ])), /exactly one secret type/);
  assert.throws(() => decodeSecret(encodeBytesField(2, certificate)), /Secret\.name is required/);
});

test('decodes combined TLS validation contexts inside upstream cluster resources', () => {
  const defaultValidationContext = Buffer.concat([
    encodeBytesField(1, encodeStringField(3, 'default-ca')),
    encodeStringField(2, 'a'.repeat(64)),
  ]);
  const sdsSecretConfig = encodeStringField(1, 'combined-validation');
  const combinedValidationContext = Buffer.concat([
    encodeBytesField(1, defaultValidationContext),
    encodeBytesField(2, sdsSecretConfig),
  ]);
  const commonTlsContext = encodeBytesField(8, combinedValidationContext);
  const upstreamTlsContext = encodeBytesField(1, commonTlsContext);
  const transportSocket = Buffer.concat([
    encodeStringField(1, 'envoy.transport_sockets.tls'),
    encodeBytesField(2, Buffer.concat([
      encodeStringField(1, 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext'),
      encodeBytesField(2, upstreamTlsContext),
    ])),
  ]);
  const cluster = decodeCluster(Buffer.concat([
    encodeStringField(1, 'upstream'),
    encodeBytesField(24, transportSocket),
  ]));
  const decoded = cluster.transport_socket.typed_config.common_tls_context.combined_validation_context;
  assert.equal(decoded.default_validation_context.trusted_ca.inline_string, 'default-ca');
  assert.deepEqual(decoded.default_validation_context.verify_certificate_hash, ['a'.repeat(64)]);
  assert.equal(decoded.validation_context_sds_secret_config.name, 'combined-validation');
});

test('decodes an LDS Listener and validates its HTTP filter chain', () => {
  const dynamicMetadataMatcher = Buffer.concat([
    encodeStringField(1, 'envoy.lb'),
    encodeBytesField(2, encodeStringField(1, 'tenant')),
    encodeBytesField(3, encodeBytesField(3, encodeStringField(1, 'blue'))),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, Buffer.concat([
      encodeStringField(1, '/'),
      encodeBytesField(13, dynamicMetadataMatcher),
    ])),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(24, encodeFilterMetadata('envoy.billing', { scope: 'route' })),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'dynamic-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
    encodeVarintField(4, 1),
    encodeVarintField(14, 1),
    encodeVarintField(19, 1),
    encodeVarintField(23, 1),
    encodeBytesField(24, encodeFilterMetadata('envoy.billing', { scope: 'virtual-host' })),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'dynamic-routes'),
    encodeBytesField(2, virtualHost),
  ]);
  const localRateLimitBucket = Buffer.concat([
    encodeVarintField(1, 4),
    encodeBytesField(3, Buffer.concat([
      encodeVarintField(1, 0),
      encodeVarintField(2, 250_000_000),
    ])),
  ]);
  const localRateLimitFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.local_ratelimit'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit',
      Buffer.concat([
        encodeStringField(1, 'local'),
        encodeBytesField(3, localRateLimitBucket),
      ]),
    )),
  ]);
  const gzipCompressorLibrary = Buffer.concat([
    encodeStringField(1, 'envoy.compression.gzip.compressor'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip',
      Buffer.alloc(0),
    )),
  ]);
  const compressor = encodeBytesField(6, gzipCompressorLibrary);
  const compressorFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.compressor'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor',
      compressor,
    )),
  ]);
  const gzipDecompressorLibrary = Buffer.concat([
    encodeStringField(1, 'envoy.compression.gzip.decompressor'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.compression.gzip.decompressor.v3.Gzip',
      Buffer.alloc(0),
    )),
  ]);
  const decompressor = encodeBytesField(1, gzipDecompressorLibrary);
  const decompressorFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.decompressor'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.decompressor.v3.Decompressor',
      decompressor,
    )),
  ]);
  const percentage = encodeDoubleField(1, 37.5);
  const healthCheckPercentages = Buffer.concat([
    encodeStringField(1, 'backend'),
    encodeBytesField(2, percentage),
  ]);
  const healthCheckConfig = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 1)),
    encodeBytesField(3, encodeVarintField(1, 5)),
    encodeBytesField(4, healthCheckPercentages),
  ]);
  const healthCheckFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.health_check'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck',
      healthCheckConfig,
    )),
  ]);
  const headerToMetadataPair = Buffer.concat([
    encodeStringField(1, 'envoy.lb'),
    encodeStringField(2, 'tenant'),
  ]);
  const headerToMetadataConfig = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'x-tenant'),
    encodeBytesField(2, headerToMetadataPair),
  ]));
  const headerToMetadataFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.header_to_metadata'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.header_to_metadata.v3.Config',
      headerToMetadataConfig,
    )),
  ]);
  const jsonToMetadataSelector = encodeStringField(1, 'tenant');
  const jsonToMetadataPresentPair = Buffer.concat([
    encodeStringField(1, 'envoy.lb'),
    encodeStringField(2, 'tenant'),
    encodeBytesField(3, encodeStringField(3, 'blue')),
    encodeVarintField(4, 1),
    encodeVarintField(5, 1),
  ]);
  const jsonToMetadataMissingPair = Buffer.concat([
    encodeStringField(2, 'tenant'),
    encodeBytesField(3, encodeDoubleField(2, 0)),
    encodeVarintField(4, 2),
  ]);
  const jsonToMetadataRequestRule = Buffer.concat([
    encodeBytesField(1, jsonToMetadataSelector),
    encodeBytesField(2, jsonToMetadataPresentPair),
    encodeBytesField(3, jsonToMetadataMissingPair),
  ]);
  const jsonToMetadataMatchRules = Buffer.concat([
    encodeBytesField(1, jsonToMetadataRequestRule),
    encodeStringField(2, 'application/json'),
    encodeVarintField(3, 1),
    encodeBytesField(4, encodeStringField(2, '^application/.+\\+json$')),
  ]);
  const jsonToMetadataResponseRule = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, 'result')),
    encodeBytesField(2, encodeStringField(2, 'result')),
  ]);
  const jsonToMetadataResponseRules = encodeBytesField(1, jsonToMetadataResponseRule);
  const jsonToMetadataConfig = Buffer.concat([
    encodeBytesField(1, jsonToMetadataMatchRules),
    encodeBytesField(2, jsonToMetadataResponseRules),
  ]);
  const jsonToMetadataFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.json_to_metadata'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata',
      jsonToMetadataConfig,
    )),
  ]);
  const basicAuthDataSource = encodeStringField(3, 'alice:{SHA}2jmj7l5rSw0yVb/vlwaykK/YBwk=');
  const basicAuthConfig = Buffer.concat([
    encodeBytesField(1, basicAuthDataSource),
    encodeStringField(2, 'x-authenticated-user'),
    encodeStringField(3, 'x-basic-authorization'),
    encodeVarintField(4, 1),
    encodeVarintField(5, 1),
    encodeStringField(6, 'gateway'),
  ]);
  const basicAuthFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.basic_auth'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuth',
      basicAuthConfig,
    )),
  ]);
  const apiKeyCredential = Buffer.concat([
    encodeStringField(1, 'api-key-secret'),
    encodeStringField(2, 'service-client'),
  ]);
  const apiKeySource = Buffer.concat([
    encodeStringField(1, 'x-api-key'),
    encodeStringField(2, 'key'),
  ]);
  const apiKeyForwarding = Buffer.concat([
    encodeStringField(1, 'x-client-id'),
    encodeVarintField(2, 1),
  ]);
  const apiKeyAuthConfig = Buffer.concat([
    encodeBytesField(1, apiKeyCredential),
    encodeBytesField(2, apiKeySource),
    encodeBytesField(3, apiKeyForwarding),
  ]);
  const apiKeyAuthFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.api_key_auth'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth',
      apiKeyAuthConfig,
    )),
  ]);
  const extAuthzMatcher = encodeStringField(1, 'x-tenant');
  const extAuthzListMatcher = encodeBytesField(1, extAuthzMatcher);
  const extAuthzServerUri = Buffer.concat([
    encodeStringField(1, 'https://auth.example.test/check'),
    encodeStringField(2, 'backend'),
    encodeBytesField(3, Buffer.concat([encodeVarintField(1, 0), encodeVarintField(2, 200_000_000)])),
  ]);
  const extAuthzHttpService = Buffer.concat([
    encodeBytesField(1, extAuthzServerUri),
    encodeStringField(2, '/authorize'),
    encodeBytesField(7, Buffer.concat([
      encodeBytesField(1, extAuthzListMatcher),
      encodeBytesField(2, Buffer.concat([encodeStringField(1, 'x-auth-source'), encodeStringField(2, 'edge')])),
    ])),
    encodeBytesField(8, Buffer.concat([
      encodeBytesField(1, extAuthzListMatcher),
      encodeBytesField(5, extAuthzListMatcher),
    ])),
  ]);
  const extAuthzFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.ext_authz'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz',
      Buffer.concat([
        encodeBytesField(3, extAuthzHttpService),
        encodeVarintField(2, 1),
        encodeBytesField(5, Buffer.concat([encodeVarintField(1, 8192), encodeVarintField(2, 1)])),
        encodeVarintField(6, 1),
        encodeBytesField(7, encodeVarintField(1, 503)),
        encodeStringField(13, 'policy'),
        encodeStringField(34, 'x-route'),
        encodeStringField(34, 'x-tenant'),
      ]),
    )),
  ]);
  const oauthTokenSecret = encodeStringField(1, 'oauth-token');
  const oauthHmacSecret = encodeStringField(1, 'oauth-hmac');
  const oauthTokenEndpoint = Buffer.concat([
    encodeStringField(1, 'https://identity.example.test/token'),
    encodeStringField(2, 'backend'),
    encodeBytesField(3, encodeVarintField(1, 1)),
  ]);
  const oauthPathMatcher = encodeBytesField(1, encodeStringField(1, '/oauth/callback'));
  const oauthCredentials = Buffer.concat([
    encodeStringField(1, 'xds-client'),
    encodeBytesField(2, oauthTokenSecret),
    encodeBytesField(3, oauthHmacSecret),
  ]);
  const oauth2Config = Buffer.concat([
    encodeBytesField(1, oauthTokenEndpoint),
    encodeStringField(2, 'https://identity.example.test/authorize'),
    encodeBytesField(3, oauthCredentials),
    encodeStringField(4, 'https://api.example.test/oauth/callback'),
    encodeBytesField(5, oauthPathMatcher),
    encodeBytesField(6, encodeBytesField(1, encodeStringField(1, '/logout'))),
  ]);
  const oauth2Filter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.oauth2'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2',
      encodeBytesField(1, oauth2Config),
    )),
  ]);
  const cdnLoopFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.cdn_loop'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig',
      Buffer.concat([
        encodeStringField(1, 'edge.example.test'),
        encodeVarintField(2, 3),
      ]),
    )),
  ]);
  const grpcHttp1BridgeFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.grpc_http1_bridge'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.grpc_http1_bridge.v3.Config',
      Buffer.concat([encodeVarintField(1, 1), encodeVarintField(2, 1)]),
    )),
  ]);
  const grpcStatsService = Buffer.concat([
    encodeStringField(1, 'helloworld.Greeter'),
    encodeStringField(2, 'SayHello'),
  ]);
  const grpcStatsFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.grpc_stats'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig',
      Buffer.concat([
        encodeVarintField(1, 1),
        encodeBytesField(2, encodeBytesField(1, grpcStatsService)),
        encodeVarintField(4, 1),
        encodeVarintField(5, 1),
      ]),
    )),
  ]);
  const setFilterStateValue = Buffer.concat([
    encodeStringField(1, 'tenant'),
    encodeBytesField(2, encodeBytesField(5, encodeStringField(3, '%REQ(x-tenant)%'))),
    encodeStringField(6, 'envoy.string'),
    encodeVarintField(5, 1),
  ]);
  const jsonFormatStruct = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'tenant'),
    encodeBytesField(2, encodeStringField(3, '%REQ(x-tenant)%')),
  ]));
  const setFilterStateJsonValue = Buffer.concat([
    encodeStringField(1, 'request-context'),
    encodeBytesField(2, Buffer.concat([
      encodeBytesField(2, jsonFormatStruct),
      encodeVarintField(3, 1),
    ])),
    encodeStringField(6, 'envoy.string'),
  ]);
  const setFilterStateFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.set_filter_state'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config',
      Buffer.concat([
        encodeBytesField(1, setFilterStateValue),
        encodeBytesField(1, setFilterStateJsonValue),
        encodeVarintField(2, 1),
      ]),
    )),
  ]);
  const routerFilter = encodeStringField(1, 'envoy.filters.http.router');
  const upgradeRouterFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.router'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router',
      Buffer.alloc(0),
    )),
  ]);
  const upgradeConfig = Buffer.concat([
    encodeStringField(1, 'WebSocket'),
    encodeBytesField(2, upgradeRouterFilter),
  ]);
  const streamIdleTimeout = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(2, 250_000_000),
  ]);
  const drainTimeout = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(2, 250_000_000),
  ]);
  const requestTimeout = Buffer.concat([
    encodeVarintField(1, 2),
  ]);
  const requestHeadersTimeout = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(2, 750_000_000),
  ]);
  const maxConnectionDuration = Buffer.concat([
    encodeVarintField(1, 2),
    encodeVarintField(2, 500_000_000),
  ]);
  const connectionIdleTimeout = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(2, 500_000_000),
  ]);
  const maxConnectionDurationJitter = encodeDoubleField(1, 25);
  const drainTimeoutJitter = encodeDoubleField(1, 12.5);
  const schemeHeaderTransformation = Buffer.concat([
    encodeStringField(1, 'https'),
    encodeVarintField(2, 1),
  ]);
  const internalAddressConfig = Buffer.concat([
    encodeVarintField(1, 1),
    encodeBytesField(2, Buffer.concat([
      encodeStringField(1, '127.0.0.1'),
      encodeBytesField(2, encodeVarintField(1, 32)),
    ])),
  ]);
  const xffTrustedCidrs = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, '127.0.0.0'),
    encodeBytesField(2, encodeVarintField(1, 8)),
  ]));
  const xffOriginalIpExtension = Buffer.concat([
    encodeStringField(1, 'envoy.http.original_ip_detection.xff'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.http.original_ip_detection.xff.v3.XffConfig',
      encodeBytesField(2, xffTrustedCidrs),
    )),
  ]);
  const customHeaderOriginalIpExtension = Buffer.concat([
    encodeStringField(1, 'envoy.http.original_ip_detection.custom_header'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.http.original_ip_detection.custom_header.v3.CustomHeaderConfig',
      Buffer.concat([
        encodeStringField(1, 'x-original-client-ip'),
        encodeVarintField(2, 1),
        encodeBytesField(3, encodeVarintField(1, 403)),
      ]),
    )),
  ]);
  const setCurrentClientCertDetails = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 1)),
    encodeVarintField(3, 1),
    encodeVarintField(4, 1),
    encodeVarintField(5, 1),
    encodeVarintField(6, 1),
    encodeVarintField(7, 1),
    encodeVarintField(8, 1),
  ]);
  const requestHeaderInput = Buffer.concat([
    encodeStringField(1, 'envoy.matching.inputs.request_headers'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput',
      encodeStringField(1, 'x-forwarded-client-cert'),
    )),
  ]);
  const forwardClientCertAction = Buffer.concat([
    encodeStringField(1, 'forward_client_cert'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig',
      Buffer.concat([
        encodeVarintField(1, 2),
        encodeBytesField(2, Buffer.concat([
          encodeVarintField(5, 1),
          encodeVarintField(8, 1),
        ])),
      ]),
    )),
  ]);
  const forwardClientCertMatcher = encodeBytesField(1, encodeBytesField(1, Buffer.concat([
    encodeBytesField(1, encodeBytesField(1, Buffer.concat([
      encodeBytesField(1, requestHeaderInput),
      encodeBytesField(2, encodeStringField(7, 'trusted-client')),
    ]))),
    encodeBytesField(2, encodeBytesField(2, forwardClientCertAction)),
  ])));
  const tracingProvider = Buffer.concat([
    encodeStringField(1, 'envoy.tracers.opentelemetry'),
    encodeBytesField(3, encodeAny(
      'type.googleapis.com/envoy.config.trace.v3.OpenTelemetryConfig',
      Buffer.concat([
        encodeStringField(2, 'dynamic-trace-service'),
        encodeBytesField(1, encodeBytesField(1, encodeStringField(1, 'trace-service'))),
      ]),
    )),
  ]);
  const tracingCustomTag = Buffer.concat([
    encodeStringField(1, 'hcm.source'),
    encodeBytesField(2, encodeStringField(1, 'listener')),
  ]);
  const tracing = Buffer.concat([
    encodeBytesField(4, encodeDoubleField(1, 25.5)),
    encodeBytesField(8, tracingCustomTag),
    encodeBytesField(9, tracingProvider),
    encodeBytesField(10, encodeVarintField(1, 1)),
    encodeStringField(12, 'custom upstream operation'),
    encodeVarintField(13, 1),
  ]);
  const httpFileAccessLog = Buffer.concat([
    encodeStringField(1, '/tmp/envoy-http-xds-access.log'),
    encodeBytesField(5, encodeBytesField(5, encodeStringField(3, '%REQ(:METHOD)% %RESPONSE_CODE%\n'))),
  ]);
  const httpAccessLog = Buffer.concat([
    encodeStringField(1, 'envoy.access_loggers.file'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog', httpFileAccessLog)),
  ]);
  const httpConnectionManager = Buffer.concat([
    encodeVarintField(1, 1),
    encodeStringField(2, 'dynamic-http'),
    encodeBytesField(6, encodeVarintField(1, 1)),
    encodeBytesField(4, routeConfiguration),
    encodeVarintField(16, 2),
    encodeBytesField(17, setCurrentClientCertDetails),
    encodeBytesField(60, forwardClientCertMatcher),
    encodeBytesField(7, tracing),
    encodeBytesField(13, httpAccessLog),
    encodeBytesField(29, encodeVarintField(1, 256)),
    encodeBytesField(48, schemeHeaderTransformation),
    encodeBytesField(25, internalAddressConfig),
    encodeBytesField(46, xffOriginalIpExtension),
    encodeBytesField(46, customHeaderOriginalIpExtension),
    encodeVarintField(20, 1),
    encodeBytesField(5, localRateLimitFilter),
    encodeBytesField(35, Buffer.concat([
      encodeBytesField(2, encodeVarintField(1, 64)),
      encodeBytesField(3, maxConnectionDuration),
      encodeBytesField(4, encodeVarintField(1, 3)),
      encodeVarintField(5, 2),
      encodeBytesField(6, encodeVarintField(1, 3)),
      encodeBytesField(8, maxConnectionDurationJitter),
    encodeBytesField(1, connectionIdleTimeout),
    ])),
    encodeVarintField(58, 1),
    encodeBytesField(36, encodeBytesField(1, encodeVarintField(1, 0))),
    encodeBytesField(5, compressorFilter),
    encodeBytesField(5, decompressorFilter),
    encodeBytesField(5, healthCheckFilter),
    encodeBytesField(5, headerToMetadataFilter),
    encodeBytesField(5, jsonToMetadataFilter),
    encodeBytesField(5, basicAuthFilter),
    encodeBytesField(5, apiKeyAuthFilter),
    encodeBytesField(5, extAuthzFilter),
    encodeBytesField(5, oauth2Filter),
    encodeBytesField(5, grpcStatsFilter),
    encodeBytesField(5, setFilterStateFilter),
    encodeBytesField(5, grpcHttp1BridgeFilter),
    encodeBytesField(5, cdnLoopFilter),
    encodeBytesField(5, routerFilter),
    encodeBytesField(23, upgradeConfig),
    encodeBytesField(24, streamIdleTimeout),
    encodeBytesField(28, requestTimeout),
    encodeBytesField(41, requestHeadersTimeout),
    encodeBytesField(12, drainTimeout),
    encodeBytesField(62, drainTimeoutJitter),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.http_connection_manager'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
      httpConnectionManager,
    )),
  ]);
  const filterChain = Buffer.concat([
    encodeBytesField(3, networkFilter),
    encodeBytesField(5, encodeFilterMetadata('envoy.billing', { scope: 'filter-chain' })),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 0),
  ]);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'dynamic-http-listener'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, filterChain),
    encodeBytesField(6, encodeFilterMetadata('envoy.billing', { scope: 'listener' })),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  assert.equal(listener.name, 'dynamic-http-listener');
  assert.equal(listener.mode, 'http');
  assert.equal(listener.address.host, '127.0.0.1');
  assert.equal(listener.address.port, 0);
  assert.equal(listener.representIpv4RemoteAddressAsIpv4MappedIpv6, true);
  assert.equal(listener.statPrefix, 'dynamic-http');
  assert.deepEqual(listener.accessLogs, [{
    path: '/tmp/envoy-http-xds-access.log',
    formatString: '%REQ(:METHOD)% %RESPONSE_CODE%\n',
    omitEmptyValues: false,
  }]);
  assert.deepEqual(listener.tracing, {
    clientSamplingFraction: 1_000_000,
    randomSamplingFraction: 255_000,
    overallSamplingFraction: 1_000_000,
    noContextPropagation: true,
    spawnUpstreamSpan: true,
    upstreamOperation: 'custom upstream operation',
    customTags: [{ tag: 'hcm.source', kind: 'literal', value: 'listener', valueType: 'string' }],
    maxPathTagLength: 256,
    provider: {
      kind: 'opentelemetry',
      serviceName: 'dynamic-trace-service',
      serviceCluster: 'trace-service',
      serviceTimeoutMs: 200,
      serviceInitialMetadata: [],
    },
  });
  assert.deepEqual(listener.httpFilters.find((filter) => filter.kind === 'cdn_loop'), {
    kind: 'cdn_loop',
    enabled: true,
    config: { cdnId: 'edge.example.test', maxAllowedOccurrences: 3 },
  });
  assert.deepEqual(listener.httpFilters.find((filter) => filter.kind === 'grpc_http1_bridge'), {
    kind: 'grpc_http1_bridge',
    enabled: true,
    config: { upgradeProtobufToGrpc: true, ignoreQueryParameters: true },
  });
  assert.deepEqual(listener.httpFilters.find((filter) => filter.kind === 'grpc_stats'), {
    kind: 'grpc_stats',
    enabled: true,
    config: {
      emitFilterState: true,
      individualMethodStatsAllowlist: [{ name: 'helloworld.Greeter', methodNames: ['SayHello'] }],
      statsForAllMethods: false,
      enableUpstreamStats: true,
      replaceDotsInGrpcServiceName: true,
    },
  });
  assert.deepEqual(listener.httpFilters.find((filter) => filter.kind === 'json_to_metadata'), {
    kind: 'json_to_metadata',
    enabled: true,
    config: {
      requestRules: {
        rules: [{
          selectors: ['tenant'],
          onPresent: {
            metadataNamespace: 'envoy.lb',
            key: 'tenant',
            value: 'blue',
            type: 'STRING',
            preserveExistingMetadataValue: true,
          },
          onMissing: { key: 'tenant', value: 0, type: 'NUMBER', preserveExistingMetadataValue: false },
        }],
        allowContentTypes: ['application/json'],
        allowContentTypesRegex: '^application/.+\\+json$',
        allowEmptyContentType: true,
      },
      responseRules: {
        rules: [{
          selectors: ['result'],
          onPresent: { key: 'result', type: 'PROTOBUF_VALUE', preserveExistingMetadataValue: false },
        }],
        allowContentTypes: ['application/json'],
        allowEmptyContentType: false,
      },
    },
  });
  assert.deepEqual(listener.httpFilters.find((filter) => filter.kind === 'basic_auth'), {
    kind: 'basic_auth',
    enabled: true,
    config: {
      users: { kind: 'inline', value: Buffer.from('alice:{SHA}2jmj7l5rSw0yVb/vlwaykK/YBwk=') },
      forwardUsernameHeader: 'x-authenticated-user',
      authenticationHeader: 'x-basic-authorization',
      allowMissing: true,
      emitDynamicMetadata: true,
      realm: 'gateway',
      metadataNamespace: 'envoy.filters.http.basic_auth',
    },
  });
  assert.deepEqual(listener.httpFilters.find((filter) => filter.kind === 'api_key_auth'), {
    kind: 'api_key_auth',
    enabled: true,
    config: {
      credentials: [{ key: 'api-key-secret', client: 'service-client' }],
      keySources: [{ header: 'x-api-key', query: 'key', cookie: '' }],
      forwarding: { header: 'x-client-id', hideCredentials: true },
    },
  });
  assert.deepEqual(listener.httpFilters.find((filter) => filter.kind === 'ext_authz'), {
    kind: 'ext_authz',
    enabled: true,
    config: {
      service: {
        kind: 'http',
        cluster: 'backend',
        scheme: 'https',
        authority: 'auth.example.test',
        timeoutMs: 200,
        pathPrefix: '/authorize',
        allowedHeaders: [{ kind: 'exact', value: 'x-tenant', ignoreCase: false }],
        headersToAdd: [{ name: 'x-auth-source', value: 'edge', appendAction: 'OVERWRITE_IF_EXISTS_OR_ADD', keepEmptyValue: true }],
        responseHeaders: {
          allowedUpstreamHeaders: [{ kind: 'exact', value: 'x-tenant', ignoreCase: false }],
          dynamicMetadataFromHeaders: [{ kind: 'exact', value: 'x-tenant', ignoreCase: false }],
        },
      },
      failureModeAllow: true,
      failureModeAllowHeaderAdd: false,
      withRequestBody: { maxRequestBytes: 8192, allowPartialMessage: true, packAsBytes: false },
      clearRouteCache: true,
      clearRouteCacheHeaders: ['x-route', 'x-tenant'],
      statusOnError: 503,
      statPrefix: 'policy',
      metadataContextNamespaces: [],
      routeMetadataContextNamespaces: [],
      disallowedHeaders: [],
    },
  });
  const parsedOAuth2 = listener.httpFilters.find((filter) => filter.kind === 'oauth2');
  assert.equal(parsedOAuth2.config.clientId, 'xds-client');
  assert.equal(parsedOAuth2.config.tokenEndpoint.cluster, 'backend');
  assert.equal(parsedOAuth2.config.tokenEndpoint.timeoutMs, 1000);
  assert.equal(parsedOAuth2.config.hmacSecret.name, 'oauth-hmac');
  assert.deepEqual(parsedOAuth2.config.redirectPathMatcher, { kind: 'exact', value: '/oauth/callback', ignoreCase: false });
  assert.deepEqual(listener.httpFilters.find((filter) => filter.kind === 'set_filter_state'), {
    kind: 'set_filter_state',
    enabled: true,
    config: {
      clearRouteCache: true,
      values: [{
        key: 'tenant',
        factoryKey: 'envoy.string',
        formatString: '%REQ(x-tenant)%',
        omitEmptyValues: false,
        skipIfEmpty: true,
      }, {
        key: 'request-context',
        factoryKey: 'envoy.string',
        jsonFormat: { tenant: '%REQ(x-tenant)%' },
        omitEmptyValues: true,
        skipIfEmpty: false,
      }],
    },
  });
  assert.equal(listener.addUserAgent, true);
  assert.deepEqual(listener.internalAddressConfig, {
    unixSockets: true,
    cidrRanges: [{ addressPrefix: '127.0.0.1', prefixLength: 32 }],
  });
  assert.deepEqual(listener.originalIpDetectionExtensions, [
    {
      kind: 'xff',
      xffNumTrustedHops: 0,
      xffTrustedCidrs: [{ addressPrefix: '127.0.0.0', prefixLength: 8 }],
      skipXffAppend: true,
    },
    {
      kind: 'custom_header',
      headerName: 'x-original-client-ip',
      allowExtensionToSetAddressAsTrusted: true,
      rejectWithStatus: 403,
    },
  ]);
  assert.equal(listener.maxRequestHeadersKb, 256);
  assert.equal(listener.streamIdleTimeoutMs, 1_250);
  assert.equal(listener.requestHeadersTimeoutMs, 1_750);
  assert.equal(listener.requestTimeoutMs, 2_000);
  assert.equal(listener.connectionIdleTimeoutMs, 1_500);
  assert.equal(listener.maxConnectionDurationMs, 2_500);
  assert.equal(listener.maxConnectionDurationJitterPercent, 25);
  assert.equal(listener.http1SafeMaxConnectionDuration, true);
  assert.equal(listener.drainTimeoutMs, 1_250);
  assert.equal(listener.drainTimeoutJitterPercent, 12.5);
  assert.equal(listener.allowAbsoluteUrl, false);
  assert.deepEqual(listener.schemeHeaderTransformation, { schemeToOverwrite: 'https', matchUpstream: true });
  assert.equal(listener.maxRequestHeadersCount, 64);
  assert.equal(listener.headersWithUnderscoresAction, 'DROP_HEADER');
  assert.equal(listener.forwardClientCertDetails, 'APPEND_FORWARD');
  assert.deepEqual(listener.setCurrentClientCertDetails, {
    subject: true,
    cert: true,
    chain: true,
    dns: true,
    uri: true,
    issuer: true,
    format: 'JSON',
  });
  assert.equal(listener.forwardClientCertMatcher.kind, 'list');
  assert.deepEqual(listener.forwardClientCertMatcher.matchers[0].predicate, {
    kind: 'single',
    headerName: 'x-forwarded-client-cert',
    matcher: { kind: 'contains', value: 'trusted-client', ignoreCase: false },
  });
  assert.deepEqual(listener.forwardClientCertMatcher.matchers[0].onMatch, {
    kind: 'action',
    action: {
      forwardClientCertDetails: 'APPEND_FORWARD',
      setCurrentClientCertDetails: {
        subject: false,
        cert: false,
        chain: false,
        dns: false,
        uri: true,
        issuer: true,
        format: 'TEXT',
      },
    },
    keepMatching: false,
  });
  assert.equal(listener.maxStreamDurationMs, 3_000);
  assert.equal(listener.maxRequestsPerConnection, 3);
  assert.deepEqual(listener.listenerMetadata, { 'envoy.billing': { scope: 'listener' } });
  assert.deepEqual(listener.filterChainMetadata, { 'envoy.billing': { scope: 'filter-chain' } });
  assert.equal(listener.virtualHosts[0].domains[0], 'api.example.test');
  assert.equal(listener.virtualHosts[0].requireTls, 'EXTERNAL_ONLY');
  assert.equal(listener.virtualHosts[0].includeRequestAttemptCount, true);
  assert.equal(listener.virtualHosts[0].includeAttemptCountInResponse, true);
  assert.equal(listener.virtualHosts[0].includeIsTimeoutRetryHeader, true);
  assert.deepEqual(listener.virtualHosts[0].metadata, { 'envoy.billing': { scope: 'virtual-host' } });
  assert.equal(listener.virtualHosts[0].routes[0].action.kind, 'cluster');
  assert.equal(listener.virtualHosts[0].routes[0].action.cluster, 'backend');
  assert.deepEqual(listener.virtualHosts[0].routes[0].metadata, { 'envoy.billing': { scope: 'route' } });
  assert.deepEqual(listener.httpFilters.map(({ kind }) => kind), [
    'local_rate_limit', 'compressor', 'decompressor', 'health_check', 'header_to_metadata', 'json_to_metadata', 'basic_auth', 'api_key_auth', 'ext_authz', 'oauth2', 'grpc_stats', 'set_filter_state', 'grpc_http1_bridge', 'cdn_loop', 'router',
  ]);
  assert.deepEqual(listener.httpFilters[0].config.tokenBucket, {
    maxTokens: 4,
    tokensPerFill: 1,
    fillIntervalMs: 250,
  });
  assert.equal(listener.httpFilters[1].config.minContentLength, 30);
  assert.equal(listener.httpFilters[2].config.gzip.maxInflateRatio, 100);
  assert.equal(listener.httpFilters[3].config.clusterMinHealthyPercentages[0].percentage, 37.5);
  assert.equal(listener.httpFilters[4].config.requestRules[0].header, 'x-tenant');
  assert.deepEqual(listener.virtualHosts[0].routes[0].match.dynamicMetadata, [{
    filter: 'envoy.lb',
    path: [{ kind: 'key', key: 'tenant' }],
    matcher: { kind: 'string', matcher: { kind: 'exact', value: 'blue', ignoreCase: false } },
    invert: false,
  }]);
  assert.deepEqual(listener.upgradeConfigs, [{
    upgradeType: 'websocket',
    enabled: true,
    filters: [{ kind: 'router' }],
    strictCheckHeaders: [],
    suppressEnvoyHeaders: false,
  }]);
});

test('decodes Zipkin collector service and B3 settings from an LDS HCM', () => {
  const duration = encodeVarintField(1, 2);
  const httpUri = Buffer.concat([
    encodeStringField(1, 'https://zipkin.example.test/api/v2/spans'),
    encodeStringField(2, 'trace-service'),
    encodeBytesField(3, duration),
  ]);
  const collectorHeader = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'x-collector-token'),
    encodeStringField(2, 'zipkin-secret'),
  ]));
  const httpService = Buffer.concat([
    encodeBytesField(1, httpUri),
    encodeBytesField(2, collectorHeader),
  ]);
  const zipkinConfig = Buffer.concat([
    encodeVarintField(3, 1),
    encodeBytesField(4, encodeVarintField(1, 0)),
    encodeVarintField(5, 1),
    encodeVarintField(8, 1),
    encodeBytesField(9, httpService),
    encodeVarintField(10, 1),
  ]);
  const tracingProvider = Buffer.concat([
    encodeStringField(1, 'envoy.tracers.zipkin'),
    encodeBytesField(3, encodeAny('type.googleapis.com/envoy.config.trace.v3.ZipkinConfig', zipkinConfig)),
  ]);
  const tracing = encodeBytesField(9, tracingProvider);
  const route = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/')),
    encodeBytesField(7, encodeVarintField(1, 204)),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'zipkin-test'),
    encodeStringField(2, '*'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'zipkin-routes'),
    encodeBytesField(2, virtualHost),
  ]);
  const routerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.router'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.filters.http.router.v3.Router', Buffer.alloc(0))),
  ]);
  const hcm = Buffer.concat([
    encodeStringField(2, 'zipkin'),
    encodeBytesField(4, routeConfiguration),
    encodeBytesField(5, routerFilter),
    encodeBytesField(7, tracing),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.http_connection_manager'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager', hcm)),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8080),
  ]);
  const filterChain = encodeBytesField(3, networkFilter);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'zipkin-listener'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, filterChain),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  assert.equal(listener.tracing.provider.kind, 'zipkin');
  assert.equal(listener.tracing.provider.serviceName, 'envoy');
  assert.equal(listener.tracing.provider.serviceCluster, 'trace-service');
  assert.equal(listener.tracing.provider.serviceAuthority, 'zipkin.example.test');
  assert.equal(listener.tracing.provider.servicePath, '/api/v2/spans');
  assert.equal(listener.tracing.provider.serviceTimeoutMs, 2_000);
  assert.equal(listener.tracing.provider.collectorEndpointVersion, 'HTTP_JSON');
  assert.equal(listener.tracing.provider.sharedSpanContext, false);
  assert.equal(listener.tracing.provider.traceContextOption, 'USE_B3_WITH_W3C_PROPAGATION');
  assert.equal(listener.tracing.provider.timestampTraceIds, true);
  assert.deepEqual(listener.tracing.provider.serviceInitialMetadata, [{
    name: 'x-collector-token',
    value: 'zipkin-secret',
    appendAction: 'APPEND_IF_EXISTS_OR_ADD',
    keepEmptyValue: false,
    formatValue: true,
  }]);
});

test('decodes Datadog tracer settings from an LDS HCM typed config', () => {
  const datadogConfig = Buffer.concat([
    encodeStringField(1, 'datadog-agent'),
    encodeStringField(2, 'edge-gateway'),
    encodeStringField(3, 'agent.datadog.test'),
  ]);
  const tracingProvider = Buffer.concat([
    encodeStringField(1, 'envoy.tracers.datadog'),
    encodeBytesField(3, encodeAny('type.googleapis.com/envoy.config.trace.v3.DatadogConfig', datadogConfig)),
  ]);
  const tracing = encodeBytesField(9, tracingProvider);
  const route = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/')),
    encodeBytesField(7, encodeVarintField(1, 204)),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'datadog-test'),
    encodeStringField(2, '*'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'datadog-routes'),
    encodeBytesField(2, virtualHost),
  ]);
  const routerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.router'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.filters.http.router.v3.Router', Buffer.alloc(0))),
  ]);
  const hcm = Buffer.concat([
    encodeStringField(2, 'datadog'),
    encodeBytesField(4, routeConfiguration),
    encodeBytesField(5, routerFilter),
    encodeBytesField(7, tracing),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.http_connection_manager'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager', hcm)),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8080),
  ]);
  const filterChain = encodeBytesField(3, networkFilter);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'datadog-listener'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, filterChain),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  assert.equal(listener.tracing.provider.kind, 'datadog');
  assert.equal(listener.tracing.provider.serviceName, 'edge-gateway');
  assert.equal(listener.tracing.provider.serviceCluster, 'datadog-agent');
  assert.equal(listener.tracing.provider.serviceAuthority, 'agent.datadog.test');
});

test('decodes AWS X-Ray daemon and segment settings from an LDS HCM typed config', () => {
  const awsStruct = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'region'),
    encodeBytesField(2, encodeStringField(3, 'eu-central-1')),
  ]));
  const segmentFields = Buffer.concat([
    encodeStringField(1, 'AWS::AppMesh::Proxy'),
    encodeBytesField(2, awsStruct),
  ]);
  const daemonAddress = encodeBytesField(1, Buffer.concat([
    encodeVarintField(1, 1),
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 2000),
  ]));
  const manifest = JSON.stringify({ version: 2, default: { fixed_target: 1, rate: 0.05 } });
  const samplingRules = encodeBytesField(3, manifest);
  const xrayConfig = Buffer.concat([
    encodeBytesField(1, daemonAddress),
    encodeStringField(2, 'edge-gateway'),
    encodeBytesField(3, samplingRules),
    encodeBytesField(4, segmentFields),
  ]);
  const tracingProvider = Buffer.concat([
    encodeStringField(1, 'envoy.tracers.xray'),
    encodeBytesField(3, encodeAny('type.googleapis.com/envoy.config.trace.v3.XRayConfig', xrayConfig)),
  ]);
  const tracing = encodeBytesField(9, tracingProvider);
  const route = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/')),
    encodeBytesField(7, encodeVarintField(1, 204)),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'xray-test'),
    encodeStringField(2, '*'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'xray-routes'),
    encodeBytesField(2, virtualHost),
  ]);
  const routerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.router'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.filters.http.router.v3.Router', Buffer.alloc(0))),
  ]);
  const hcm = Buffer.concat([
    encodeStringField(2, 'xray'),
    encodeBytesField(4, routeConfiguration),
    encodeBytesField(5, routerFilter),
    encodeBytesField(7, tracing),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.http_connection_manager'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager', hcm)),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8080),
  ]);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'xray-listener'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, encodeBytesField(3, networkFilter)),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  assert.equal(listener.tracing.provider.kind, 'xray');
  assert.equal(listener.tracing.provider.segmentName, 'edge-gateway');
  assert.deepEqual(listener.tracing.provider.daemonEndpoint, {
    kind: 'socket_address', host: '127.0.0.1', port: 2000, protocol: 'UDP',
  });
  assert.deepEqual(listener.tracing.provider.samplingRuleManifest, {
    kind: 'inline', value: Buffer.from(manifest),
  });
  assert.equal(listener.tracing.provider.segmentOrigin, 'AWS::AppMesh::Proxy');
  assert.deepEqual(listener.tracing.provider.segmentAwsMetadata, { region: 'eu-central-1' });
});

test('decodes an LDS UDP listener, hash policy, and file access logging', () => {
  const socketAddress = Buffer.concat([
    encodeVarintField(1, 1),
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 5353),
  ]);
  const address = encodeBytesField(1, socketAddress);
  const idleTimeout = encodeVarintField(1, 3);
  const hashPolicy = encodeStringField(2, 'rtp-session');
  const fileLogFormat = encodeBytesField(5, encodeBytesField(3, '%BYTES_RECEIVED% %BYTES_SENT%\n'));
  const fileAccessLog = Buffer.concat([
    encodeStringField(1, '/tmp/envoy-udp-access.log'),
    encodeBytesField(5, fileLogFormat),
  ]);
  const accessLog = Buffer.concat([
    encodeStringField(1, 'envoy.access_loggers.file'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog', fileAccessLog)),
  ]);
  const accessLogOptions = encodeBytesField(1, encodeVarintField(1, 2));
  const udpProxy = Buffer.concat([
    encodeStringField(1, 'datagram'),
    encodeStringField(2, 'backend'),
    encodeBytesField(3, idleTimeout),
    encodeBytesField(5, hashPolicy),
    encodeVarintField(7, 1),
    encodeBytesField(8, accessLog),
    encodeBytesField(13, accessLogOptions),
  ]);
  const listenerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.udp_listener.udp_proxy'),
    encodeBytesField(3, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig',
      udpProxy,
    )),
  ]);
  const listenerBytes = Buffer.concat([
    encodeStringField(1, 'udp-dns'),
    encodeBytesField(2, address),
    encodeBytesField(9, listenerFilter),
  ]);
  const decoded = decodeListener(listenerBytes);
  const listener = parseXdsListener(decoded);
  assert.equal(listener.mode, 'udp');
  assert.deepEqual(listener.address, { kind: 'socket_address', host: '127.0.0.1', port: 5353, protocol: 'UDP' });
  assert.equal(listener.udpProxy.cluster, 'backend');
  assert.equal(listener.udpProxy.idleTimeoutMs, 3_000);
  assert.equal(listener.udpProxy.usePerPacketLoadBalancing, true);
  assert.deepEqual(listener.udpProxy.hashPolicy, { kind: 'key', key: 'rtp-session' });
  assert.equal(listener.udpProxy.accessLogFlushIntervalMs, 2_000);
  assert.deepEqual(listener.udpProxy.accessLogs, [{
    path: '/tmp/envoy-udp-access.log',
    formatString: '%BYTES_RECEIVED% %BYTES_SENT%\n',
    omitEmptyValues: false,
  }]);
});

test('decodes LDS UDP session filters, HTTP/2 tunneling, and tunnel access-log settings', () => {
  const capsuleConfig = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.http_capsule.v3.FilterConfig',
    Buffer.alloc(0),
  );
  const sessionFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.udp.session.http_capsule'),
    encodeBytesField(2, capsuleConfig),
  ]);
  const extAuthzGrpcService = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, 'authz')),
  ]);
  const extAuthzConfig = Buffer.concat([
    encodeStringField(1, 'udp-policy'),
    encodeBytesField(2, extAuthzGrpcService),
    encodeBytesField(4, Buffer.alloc(0)),
  ]);
  const extAuthzSessionFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.udp.session.ext_authz'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig',
      extAuthzConfig,
    )),
  ]);
  const retryOptions = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 3)),
    encodeBytesField(2, encodeBytesField(1, Buffer.concat([
      encodeVarintField(1, 0),
      encodeVarintField(2, 10_000_000),
    ]))),
  ]);
  const bufferOptions = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 8)),
    encodeBytesField(2, encodeVarintField(1, 2048)),
  ]);
  const headerOption = encodeBytesField(8, encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'x-tunnel'),
    encodeStringField(2, 'udp'),
  ])));
  const formatterExtension = (name, typeName, config = Buffer.alloc(0)) => encodeBytesField(12, Buffer.concat([
    encodeStringField(1, name),
    encodeBytesField(2, encodeAny(`type.googleapis.com/${typeName}`, config)),
  ]));
  const genericSecretConfig = Buffer.concat([
    encodeBytesField(1, Buffer.concat([
      encodeStringField(1, 'token'),
      encodeBytesField(2, Buffer.concat([
        encodeStringField(1, 'workload-token'),
        encodeBytesField(2, encodeBytesField(3, Buffer.alloc(0))),
      ])),
    ])),
  ]);
  const tunnelConfig = Buffer.concat([
    encodeStringField(1, 'proxy.example.test'),
    encodeBytesField(2, encodeVarintField(1, 8443)),
    encodeStringField(3, 'dns.example.test'),
    encodeVarintField(4, 53),
    encodeBytesField(7, retryOptions),
    headerOption,
    encodeBytesField(9, bufferOptions),
    encodeVarintField(10, 1),
    encodeVarintField(11, 1),
    formatterExtension('envoy.formatter.file_content', 'envoy.extensions.formatter.file_content.v3.FileContent'),
    formatterExtension('envoy.formatter.req_without_query', 'envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery'),
    formatterExtension('envoy.formatter.metadata', 'envoy.extensions.formatter.metadata.v3.Metadata'),
    formatterExtension(
      'envoy.formatter.generic_secret',
      'envoy.extensions.formatter.generic_secret.v3.GenericSecret',
      genericSecretConfig,
    ),
  ]);
  const accessLogOptions = Buffer.concat([
    encodeBytesField(1, Buffer.concat([
      encodeVarintField(1, 1),
      encodeVarintField(2, 0),
    ])),
    encodeVarintField(2, 1),
  ]);
  const udpProxy = Buffer.concat([
    encodeStringField(1, 'tunnel'),
    encodeStringField(2, 'backend'),
    encodeBytesField(11, sessionFilter),
    encodeBytesField(11, extAuthzSessionFilter),
    encodeBytesField(12, tunnelConfig),
    encodeBytesField(13, accessLogOptions),
  ]);
  const listenerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.udp_listener.udp_proxy'),
    encodeBytesField(3, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig',
      udpProxy,
    )),
  ]);
  const listener = parseXdsListener(decodeListener(Buffer.concat([
    encodeStringField(1, 'udp-tunnel'),
    encodeBytesField(2, encodeBytesField(1, Buffer.concat([
      encodeVarintField(1, 1),
      encodeStringField(2, '127.0.0.1'),
      encodeVarintField(3, 5353),
    ]))),
    encodeBytesField(9, listenerFilter),
  ])));
  assert.deepEqual(listener.udpProxy.sessionFilters, [
    { kind: 'http_capsule' },
    {
      kind: 'ext_authz',
      statPrefix: 'udp-policy',
      service: { kind: 'grpc', cluster: 'authz', timeoutMs: 200, initialMetadata: [] },
      failureModeAllow: false,
      bufferEnabled: true,
      maxBufferedDatagrams: 1024,
      maxBufferedBytes: 16_384,
    },
  ]);
  assert.equal(listener.udpProxy.tunnelingConfig.proxyHost, 'proxy.example.test');
  assert.equal(listener.udpProxy.tunnelingConfig.proxyPort, 8443);
  assert.equal(listener.udpProxy.tunnelingConfig.targetHost, 'dns.example.test');
  assert.equal(listener.udpProxy.tunnelingConfig.defaultTargetPort, 53);
  assert.equal(listener.udpProxy.tunnelingConfig.maxConnectAttempts, 3);
  assert.equal(listener.udpProxy.tunnelingConfig.retryBaseIntervalMs, 10);
  assert.equal(listener.udpProxy.tunnelingConfig.retryMaxIntervalMs, 100);
  assert.equal(listener.udpProxy.tunnelingConfig.maxBufferedDatagrams, 8);
  assert.equal(listener.udpProxy.tunnelingConfig.maxBufferedBytes, 2048);
  assert.equal(listener.udpProxy.tunnelingConfig.propagateResponseHeaders, true);
  assert.equal(listener.udpProxy.tunnelingConfig.propagateResponseTrailers, true);
  assert.deepEqual(listener.udpProxy.tunnelingConfig.formatters, [
    'envoy.formatter.file_content',
    'envoy.formatter.req_without_query',
    'envoy.formatter.metadata',
    'envoy.formatter.generic_secret',
  ]);
  assert.deepEqual(listener.udpProxy.tunnelingConfig.genericSecretConfigs, {
    token: { name: 'workload-token', source: 'ads', initialFetchTimeoutMs: 15_000 },
  });
  assert.equal(listener.udpProxy.flushAccessLogOnTunnelConnected, true);
  assert.deepEqual(listener.udpProxy.tunnelingConfig.headersToAdd.map(({ name, value }) => ({ name, value })), [
    { name: 'x-tunnel', value: 'udp' },
  ]);
});

test('decodes UDP Dynamic Forward Proxy and typed UDP filter-state configurations from xDS', () => {
  const dnsCache = Buffer.concat([
    encodeStringField(1, 'udp-dynamic-cache'),
    encodeVarintField(2, 1),
    encodeBytesField(3, Buffer.concat([
      encodeVarintField(1, 2),
      encodeVarintField(2, 500_000_000),
    ])),
  ]);
  const setFilterStateConfig = Buffer.concat([
    encodeBytesField(1, Buffer.concat([
      encodeStringField(1, 'envoy.upstream.dynamic_host'),
      encodeStringField(2, 'localhost'),
    ])),
    encodeBytesField(1, Buffer.concat([
      encodeStringField(1, 'envoy.upstream.dynamic_port'),
      encodeVarintField(3, 9001),
    ])),
  ]);
  const dynamicFilterConfig = Buffer.concat([
    encodeStringField(1, 'dynamic'),
    encodeBytesField(2, dnsCache),
    encodeBytesField(3, Buffer.concat([
      encodeBytesField(1, encodeVarintField(1, 12)),
      encodeBytesField(2, encodeVarintField(1, 8192)),
    ])),
  ]);
  const filter = (name, typeUrl, config) => Buffer.concat([
    encodeStringField(1, name),
    encodeBytesField(2, encodeAny(typeUrl, config)),
  ]);
  const udpProxy = Buffer.concat([
    encodeStringField(1, 'dynamic'),
    encodeStringField(2, 'dfp-cluster'),
    encodeBytesField(11, filter(
      'envoy.typescript.filters.udp.session.set_filter_state',
      'type.googleapis.com/envoy.typescript.extensions.filters.udp.session.set_filter_state.v1.Config',
      setFilterStateConfig,
    )),
    encodeBytesField(11, filter(
      'envoy.filters.udp.session.dynamic_forward_proxy',
      'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.dynamic_forward_proxy.v3.FilterConfig',
      dynamicFilterConfig,
    )),
  ]);
  const listenerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.udp_listener.udp_proxy'),
    encodeBytesField(3, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig',
      udpProxy,
    )),
  ]);
  const listener = parseXdsListener(decodeListener(Buffer.concat([
    encodeStringField(1, 'udp-dynamic'),
    encodeBytesField(2, encodeBytesField(1, Buffer.concat([
      encodeVarintField(1, 1),
      encodeStringField(2, '127.0.0.1'),
      encodeVarintField(3, 5353),
    ]))),
    encodeBytesField(9, listenerFilter),
  ])));
  assert.deepEqual(listener.udpProxy.sessionFilters.map((filterConfig) => filterConfig.kind), [
    'set_filter_state',
    'dynamic_forward_proxy',
  ]);
  assert.deepEqual(listener.udpProxy.sessionFilters[0], {
    kind: 'set_filter_state',
    values: [
      { key: 'envoy.upstream.dynamic_host', stringValue: 'localhost' },
      { key: 'envoy.upstream.dynamic_port', uint32Value: 9001 },
    ],
  });
  assert.equal(listener.udpProxy.sessionFilters[1].dnsCacheConfig.name, 'udp-dynamic-cache');
  assert.equal(listener.udpProxy.sessionFilters[1].dnsCacheConfig.dnsRefreshRateMs, 2_500);
  assert.equal(listener.udpProxy.sessionFilters[1].maxBufferedDatagrams, 12);
  assert.equal(listener.udpProxy.sessionFilters[1].maxBufferedBytes, 8192);

  const clusterDnsCache = Buffer.concat([
    encodeStringField(1, 'udp-dynamic-cache'),
    encodeVarintField(2, 1),
  ]);
  const clusterType = Buffer.concat([
    encodeStringField(1, 'envoy.clusters.dynamic_forward_proxy'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig',
      encodeBytesField(1, clusterDnsCache),
    )),
  ]);
  const cluster = parseXdsCluster(decodeCluster(Buffer.concat([
    encodeStringField(1, 'dfp-cluster'),
    encodeVarintField(6, 6),
    encodeBytesField(38, clusterType),
  ])));
  assert.equal(cluster.discoveryType, 'DYNAMIC_FORWARD_PROXY');
  assert.equal(cluster.dynamicForwardProxyDnsCache.name, 'udp-dynamic-cache');
});

test('decodes the LDS PROXY protocol listener filter and TLV selection', () => {
  const passThrough = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(2, 224),
  ]);
  const proxyProtocolConfig = Buffer.concat([
    encodeVarintField(2, 1),
    encodeBytesField(3, passThrough),
    encodeVarintField(4, 0),
  ]);
  const listenerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.listener.proxy_protocol'),
    encodeBytesField(3, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol',
      proxyProtocolConfig,
    )),
  ]);
  const decoded = decodeListener(encodeBytesField(9, listenerFilter));
  assert.deepEqual(decoded.listener_filters[0], {
    name: 'envoy.filters.listener.proxy_protocol',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol',
      allow_requests_without_proxy_protocol: true,
      pass_through_tlvs: { match_type: 'INCLUDE', tlv_type: [224] },
      disallowed_versions: ['V1'],
    },
  });
});

test('decodes nested UDP matcher lists, trees, and route actions', () => {
  const socketAddress = Buffer.concat([
    encodeVarintField(1, 1),
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 5353),
  ]);
  const routeAction = (cluster) => encodeBytesField(2, Buffer.concat([
    encodeStringField(1, 'route'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route',
      encodeStringField(1, cluster),
    )),
  ]));
  const input = (name, type) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, `envoy.matching.inputs.${name}`),
    encodeBytesField(2, encodeAny(
      `type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.${type}`,
      Buffer.alloc(0),
    )),
  ]));
  const portEntry = Buffer.concat([
    encodeStringField(1, '5353'),
    encodeBytesField(2, routeAction('dns-backend')),
  ]);
  const innerTree = Buffer.concat([
    input('source_port', 'SourcePortInput'),
    encodeBytesField(2, encodeBytesField(1, portEntry)),
  ]);
  const singlePredicate = Buffer.concat([
    input('source_ip', 'SourceIPInput'),
    encodeBytesField(2, encodeStringField(1, '127.0.0.1')),
  ]);
  const predicate = encodeBytesField(1, singlePredicate);
  const fieldMatcher = Buffer.concat([
    encodeBytesField(1, predicate),
    encodeBytesField(2, encodeBytesField(1, encodeBytesField(2, innerTree))),
  ]);
  const matcher = encodeBytesField(1, encodeBytesField(1, fieldMatcher));
  const udpProxy = Buffer.concat([
    encodeStringField(1, 'datagram'),
    encodeBytesField(9, matcher),
  ]);
  const listenerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.udp_listener.udp_proxy'),
    encodeBytesField(3, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig',
      udpProxy,
    )),
  ]);
  const listenerBytes = Buffer.concat([
    encodeStringField(1, 'udp-matched'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(9, listenerFilter),
  ]);

  const listener = parseXdsListener(decodeListener(listenerBytes));
  assert.equal(listener.mode, 'udp');
  assert.equal(listener.udpProxy.cluster, undefined);
  assert.equal(listener.udpProxy.matcher.kind, 'list');
  assert.equal(listener.udpProxy.matcher.matchers[0].predicate.kind, 'single');
  assert.equal(listener.udpProxy.matcher.matchers[0].onMatch.kind, 'matcher');
  assert.equal(listener.udpProxy.matcher.matchers[0].onMatch.matcher.kind, 'tree');
  assert.equal(listener.udpProxy.matcher.matchers[0].onMatch.matcher.matches.get('5353').cluster, 'dns-backend');
});

test('decodes an LDS TCP proxy source-IP hash policy', () => {
  const metadataMatch = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'envoy.lb'),
    encodeBytesField(2, encodeBytesField(1, Buffer.concat([
      encodeStringField(1, 'version'),
      encodeBytesField(2, encodeStringField(3, 'canary')),
    ]))),
  ]));
  const tcpProxy = Buffer.concat([
    encodeStringField(1, 'dynamic-tcp'),
    encodeStringField(2, 'backend'),
    encodeBytesField(9, metadataMatch),
    encodeBytesField(11, encodeBytesField(1, Buffer.alloc(0))),
    encodeBytesField(19, Buffer.concat([
      encodeVarintField(1, 224),
      encodeBytesField(2, Buffer.from('dynamic-tcp-tlv')),
    ])),
    encodeBytesField(19, Buffer.concat([
      encodeVarintField(1, 225),
      encodeBytesField(3, encodeStringField(1, '%UPSTREAM_CLUSTER%')),
    ])),
    encodeVarintField(23, 1),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.tcp_proxy'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy',
      tcpProxy,
    )),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 0),
  ]);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'dynamic-tcp-listener'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, encodeBytesField(3, networkFilter)),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  assert.equal(listener.mode, 'tcp');
  assert.equal(listener.cluster, 'backend');
  assert.deepEqual(listener.metadataMatch, { version: 'canary' });
  assert.deepEqual(listener.hashPolicy, { kind: 'source_ip' });
  assert.deepEqual(listener.proxyProtocolTlvs, [
    { type: 224, value: Buffer.from('dynamic-tcp-tlv') },
    { type: 225, format: { formatString: '%UPSTREAM_CLUSTER%', omitEmptyValues: false } },
  ]);
  assert.equal(listener.proxyProtocolTlvMergePolicy, 'OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD');

  const filterStateTcpProxy = Buffer.concat([
    encodeStringField(1, 'dynamic-tcp-filter-state'),
    encodeStringField(2, 'backend'),
    encodeBytesField(11, encodeBytesField(2, encodeStringField(1, 'connection.hash'))),
  ]);
  const filterStateNetworkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.tcp_proxy'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy',
      filterStateTcpProxy,
    )),
  ]);
  const filterStateResource = Buffer.concat([
    encodeStringField(1, 'dynamic-tcp-filter-state-listener'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, encodeBytesField(3, filterStateNetworkFilter)),
  ]);
  const filterStateListener = parseXdsListener(decodeListener(filterStateResource));
  assert.deepEqual(filterStateListener.hashPolicy, {
    kind: 'filter_state',
    key: 'connection.hash',
  });
});

test('decodes a CDS STATIC cluster into the shared cluster model', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpointAddress = encodeBytesField(1, socketAddress);
  const endpoint = Buffer.concat([
    encodeBytesField(1, endpointAddress),
    encodeStringField(3, 'upstream.example.test'),
  ]);
  const loadBalancingWeight = encodeVarintField(1, 3);
  const lbEndpoint = Buffer.concat([
    encodeBytesField(1, endpoint),
    encodeVarintField(2, 1),
    encodeBytesField(4, loadBalancingWeight),
  ]);
  const locality = Buffer.concat([
    encodeBytesField(2, lbEndpoint),
    encodeVarintField(5, 2),
  ]);
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'dynamic-backend'),
    encodeBytesField(2, locality),
  ]);
  const connectTimeout = Buffer.concat([
    encodeVarintField(1, 5),
    encodeVarintField(2, 250_000_000),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'dynamic-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(4, connectTimeout),
    encodeVarintField(6, 1),
    encodeBytesField(25, encodeFilterMetadata('envoy.billing', { scope: 'cluster' })),
    encodeBytesField(33, loadAssignment),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.name, 'dynamic-backend');
  assert.equal(cluster.connectTimeoutMs, 5250);
  assert.equal(cluster.lbPolicy, 'LEAST_REQUEST');
  assert.deepEqual(cluster.metadata, { 'envoy.billing': { scope: 'cluster' } });
  assert.deepEqual(cluster.endpoints, [{
    kind: 'socket_address',
    host: '127.0.0.1',
    port: 8081,
    hostname: 'upstream.example.test',
    healthStatus: 'HEALTHY',
    weight: 3,
    priority: 2,
  }]);
});

test('decodes upstream max requests per connection from CDS fields and typed options', () => {
  const wrapper = (value) => encodeBytesField(9, encodeVarintField(1, value));
  const commonOptions = (value) => encodeBytesField(6, encodeVarintField(1, value));
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const locality = encodeBytesField(2, encodeBytesField(1, endpoint));
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'request-limited-backend'),
    encodeBytesField(2, locality),
  ]);
  const clusterPrefix = [
    encodeStringField(1, 'request-limited-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(33, loadAssignment),
  ];

  const legacy = parseXdsCluster(decodeCluster(Buffer.concat([
    ...clusterPrefix,
    wrapper(2),
  ])));
  assert.equal(legacy.maxRequestsPerConnection, 2);

  const clusterCommon = parseXdsCluster(decodeCluster(Buffer.concat([
    ...clusterPrefix,
    encodeBytesField(29, commonOptions(3)),
  ])));
  assert.equal(clusterCommon.maxRequestsPerConnection, 3);

  const typedOptions = encodeBytesField(1, commonOptions(4));
  const typedProtocolEntry = Buffer.concat([
    encodeStringField(1, 'envoy.extensions.upstreams.http.v3.HttpProtocolOptions'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions',
      typedOptions,
    )),
  ]);
  const typed = parseXdsCluster(decodeCluster(Buffer.concat([
    ...clusterPrefix,
    encodeBytesField(36, typedProtocolEntry),
  ])));
  assert.equal(typed.maxRequestsPerConnection, 4);
});

test('decodes circuit-breaker limits from CDS', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const locality = encodeBytesField(2, encodeBytesField(1, endpoint));
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'limited-backend'),
    encodeBytesField(2, locality),
  ]);
  const threshold = Buffer.concat([
    encodeVarintField(1, 1),
    encodeBytesField(2, encodeVarintField(1, 11)),
    encodeBytesField(3, encodeVarintField(1, 13)),
    encodeBytesField(4, encodeVarintField(1, 7)),
    encodeBytesField(5, encodeVarintField(1, 2)),
    encodeBytesField(7, encodeVarintField(1, 17)),
  ]);
  const perHostThreshold = Buffer.concat([
    encodeVarintField(1, 0),
    encodeBytesField(2, encodeVarintField(1, 5)),
  ]);
  const circuitBreakers = Buffer.concat([
    encodeBytesField(1, threshold),
    encodeBytesField(2, perHostThreshold),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'limited-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(10, circuitBreakers),
    encodeBytesField(14, Buffer.alloc(0)),
    encodeBytesField(33, loadAssignment),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.deepEqual(cluster.circuitBreakerMaxConnections, { DEFAULT: 1_024, HIGH: 11 });
  assert.deepEqual(cluster.circuitBreakerMaxConnectionsPerHost, { DEFAULT: 5 });
  assert.deepEqual(cluster.circuitBreakerMaxConnectionPools, { HIGH: 17 });
  assert.deepEqual(cluster.circuitBreakerMaxPendingRequests, { DEFAULT: 1_024, HIGH: 13 });
  assert.deepEqual(cluster.circuitBreakerMaxRequests, { DEFAULT: 1_024, HIGH: 7 });
  assert.deepEqual(cluster.circuitBreakerMaxRetries, { DEFAULT: 3, HIGH: 2 });
});

test('decodes slow-start settings for round-robin and least-request CDS policies', () => {
  const duration = Buffer.concat([encodeVarintField(1, 30)]);
  const runtimeDouble = encodeDoubleField(1, 2);
  const percent = encodeDoubleField(1, 25);
  const slowStart = Buffer.concat([
    encodeBytesField(1, duration),
    encodeBytesField(2, runtimeDouble),
    encodeBytesField(3, percent),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const locality = encodeBytesField(2, encodeBytesField(1, endpoint));
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'slow-start-backend'),
    encodeBytesField(2, locality),
  ]);
  const baseCluster = () => Buffer.concat([
    encodeStringField(1, 'slow-start-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(33, loadAssignment),
  ]);
  const typedCluster = (policyName, typeName, fieldNumber) => {
    const typedConfig = encodeAny(
      `type.googleapis.com/envoy.extensions.load_balancing_policies.${policyName}.v3.${typeName}`,
      encodeBytesField(fieldNumber, slowStart),
    );
    const extension = Buffer.concat([
      encodeStringField(1, policyName),
      encodeBytesField(2, typedConfig),
    ]);
    return Buffer.concat([
      baseCluster(),
      encodeBytesField(41, encodeBytesField(1, encodeBytesField(4, extension))),
    ]);
  };

  const roundRobinExtension = parseXdsCluster(decodeCluster(
    typedCluster('round_robin', 'RoundRobin', 1),
  ));
  assert.equal(roundRobinExtension.lbPolicy, 'ROUND_ROBIN');
  assert.deepEqual(roundRobinExtension.slowStart, { windowMs: 30_000, aggression: 2, minWeightPercent: 25 });

  const leastRequestExtension = parseXdsCluster(decodeCluster(
    typedCluster('least_request', 'LeastRequest', 3),
  ));
  assert.equal(leastRequestExtension.lbPolicy, 'LEAST_REQUEST');
  assert.deepEqual(leastRequestExtension.slowStart, { windowMs: 30_000, aggression: 2, minWeightPercent: 25 });

  const roundRobinLegacy = parseXdsCluster(decodeCluster(Buffer.concat([
    baseCluster(),
    encodeBytesField(56, encodeBytesField(1, slowStart)),
  ])));
  assert.deepEqual(roundRobinLegacy.slowStart, { windowMs: 30_000, aggression: 2, minWeightPercent: 25 });

  const leastRequestLegacy = parseXdsCluster(decodeCluster(Buffer.concat([
    baseCluster(),
    encodeVarintField(6, 1),
    encodeBytesField(37, encodeBytesField(3, slowStart)),
  ])));
  assert.equal(leastRequestLegacy.lbPolicy, 'LEAST_REQUEST');
  assert.deepEqual(leastRequestLegacy.slowStart, { windowMs: 30_000, aggression: 2, minWeightPercent: 25 });
});

test('decodes per-request client-side weighted round-robin configuration from CDS', () => {
  const duration = (milliseconds) => Buffer.concat([
    encodeVarintField(1, Math.floor(milliseconds / 1_000)),
    encodeVarintField(2, (milliseconds % 1_000) * 1_000_000),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const locality = encodeBytesField(2, encodeBytesField(1, endpoint));
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'orca-backend'),
    encodeBytesField(2, locality),
  ]);
  const typedConfig = encodeAny(
    'type.googleapis.com/envoy.extensions.load_balancing_policies.client_side_weighted_round_robin.v3.ClientSideWeightedRoundRobin',
    Buffer.concat([
      encodeBytesField(3, duration(0)),
      encodeBytesField(4, duration(30_000)),
      encodeBytesField(5, duration(50)),
      encodeBytesField(1, encodeVarintField(1, 1)),
      encodeBytesField(2, duration(250)),
      encodeBytesField(6, encodeFloatField(1, 0.5)),
      encodeStringField(7, 'named_metrics.pool'),
      encodeBytesField(9, Buffer.concat([
        encodeVarintField(1, 9443),
        encodeStringField(2, 'orca.example.test'),
      ])),
    ]),
  );
  const extension = Buffer.concat([
    encodeStringField(1, 'client_side_weighted_round_robin'),
    encodeBytesField(2, typedConfig),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'orca-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(33, loadAssignment),
    encodeBytesField(41, encodeBytesField(1, encodeBytesField(4, extension))),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.lbPolicy, 'ROUND_ROBIN');
  assert.deepEqual(cluster.lbPolicyConfig.clientSideWeightedRoundRobin, {
    enableOobLoadReport: true,
    oobReportingPeriodMs: 250,
    oobReportingPort: 9_443,
    oobReportingAuthority: 'orca.example.test',
    blackoutPeriodMs: 0,
    weightExpirationPeriodMs: 30_000,
    weightUpdatePeriodMs: 100,
    errorUtilizationPenalty: 0.5,
    metricNamesForComputingUtilization: ['named_metrics.pool'],
  });
});

test('decodes load-aware locality configuration and its nested endpoint policy from CDS', () => {
  const duration = (milliseconds) => Buffer.concat([
    encodeVarintField(1, Math.floor(milliseconds / 1_000)),
    encodeVarintField(2, (milliseconds % 1_000) * 1_000_000),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const locality = encodeBytesField(2, encodeBytesField(1, endpoint));
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'load-aware-backend'),
    encodeBytesField(2, locality),
  ]);
  const childPolicy = encodeBytesField(1, encodeBytesField(4, Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.round_robin'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
      Buffer.alloc(0),
    )),
  ])));
  const typedConfig = encodeAny(
    'type.googleapis.com/envoy.extensions.load_balancing_policies.load_aware_locality.v3.LoadAwareLocality',
    Buffer.concat([
      encodeBytesField(1, childPolicy),
      encodeBytesField(2, duration(250)),
      encodeStringField(3, 'named_metrics.pool'),
      encodeBytesField(4, encodeDoubleField(1, 0.2)),
      encodeBytesField(5, duration(8_000)),
      encodeBytesField(6, encodeDoubleField(1, 0)),
      encodeBytesField(7, duration(0)),
      encodeBytesField(8, encodeVarintField(1, 1)),
      encodeBytesField(9, duration(500)),
      encodeBytesField(10, Buffer.concat([
        encodeVarintField(1, 9443),
        encodeStringField(2, 'orca.example.test'),
      ])),
    ]),
  );
  const extension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.load_aware_locality'),
    encodeBytesField(2, typedConfig),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'load-aware-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(33, loadAssignment),
    encodeBytesField(41, encodeBytesField(1, encodeBytesField(4, extension))),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.lbPolicy, 'ROUND_ROBIN');
  assert.deepEqual(cluster.lbPolicyConfig.loadAwareLocality, {
    endpointPickingPolicy: {
      lbPolicy: 'ROUND_ROBIN',
      choiceCount: 2,
      selectionMethod: 'N_CHOICES',
      activeRequestBias: 1,
      localityWeighted: false,
    },
    weightUpdatePeriodMs: 250,
    metricNamesForComputingUtilization: ['named_metrics.pool'],
    utilizationVarianceThreshold: 0.2,
    smoothingTimeConstantMs: 8_000,
    remoteProbeFraction: 0,
    weightExpirationPeriodMs: 0,
    enableOobLoadReport: true,
    oobReportingPeriodMs: 500,
    oobReportingPort: 9_443,
    oobReportingAuthority: 'orca.example.test',
  });
});

test('encodes the ORCA out-of-band report request as a gRPC message', () => {
  const frame = encodeOrcaLoadReportRequest(2_500);
  assert.equal(frame[0], 0);
  assert.equal(frame.readUInt32BE(1), frame.length - 5);
  assert.deepEqual(frame.subarray(5), encodeBytesField(1, Buffer.concat([
    encodeVarintField(1, 2),
    encodeVarintField(2, 500_000_000),
  ])));
});

test('decodes outlier-detection configuration from CDS', () => {
  const duration = (seconds, nanos = 0) => Buffer.concat([
    encodeVarintField(1, seconds),
    encodeVarintField(2, nanos),
  ]);
  const wrapper = (value) => encodeVarintField(1, value);
  const outlierDetection = Buffer.concat([
    encodeBytesField(1, wrapper(2)),
    encodeBytesField(2, duration(1)),
    encodeBytesField(4, wrapper(50)),
    encodeVarintField(12, 1),
    encodeBytesField(26, wrapper(1)),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const locality = encodeBytesField(2, encodeBytesField(1, endpoint));
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'outlier-backend'),
    encodeBytesField(2, locality),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'outlier-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(19, outlierDetection),
    encodeBytesField(33, loadAssignment),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.outlierDetection.consecutive5xx, 2);
  assert.equal(cluster.outlierDetection.intervalMs, 1_000);
  assert.equal(cluster.outlierDetection.maxEjectionPercent, 50);
  assert.equal(cluster.outlierDetection.splitExternalLocalOriginErrors, true);
  assert.equal(cluster.outlierDetection.detectDegradedHosts, true);
});

test('decodes active health-check configuration from CDS', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const lbEndpoint = encodeBytesField(1, endpoint);
  const locality = encodeBytesField(2, lbEndpoint);
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'dynamic-backend'),
    encodeBytesField(2, locality),
  ]);
  const duration = (seconds, nanos = 0) => Buffer.concat([
    encodeVarintField(1, seconds),
    encodeVarintField(2, nanos),
  ]);
  const wrapper = (value) => encodeVarintField(1, value);
  const payload = encodeStringField(1, '4F4B');
  const expectedStatuses = Buffer.concat([
    encodeVarintField(1, 200),
    encodeVarintField(2, 300),
  ]);
  const retriableStatuses = Buffer.concat([
    encodeVarintField(1, 500),
    encodeVarintField(2, 600),
  ]);
  const httpHealthCheck = Buffer.concat([
    encodeStringField(2, '/ready'),
    encodeBytesField(4, payload),
    encodeBytesField(11, encodeStringField(2, 'catalog.')),
    encodeBytesField(9, expectedStatuses),
    encodeBytesField(12, retriableStatuses),
  ]);
  const healthCheck = Buffer.concat([
    encodeStringField(27, 'readiness'),
    encodeBytesField(1, duration(0, 200_000_000)),
    encodeBytesField(2, duration(1)),
    encodeBytesField(4, wrapper(2)),
    encodeBytesField(5, wrapper(3)),
    encodeBytesField(8, httpHealthCheck),
    encodeBytesField(12, duration(2)),
  ]);
  const tcpHealthCheck = Buffer.concat([
    encodeStringField(27, 'tcp-ready'),
    encodeBytesField(1, duration(0, 200_000_000)),
    encodeBytesField(2, duration(1)),
    encodeBytesField(4, wrapper(1)),
    encodeBytesField(5, wrapper(1)),
    encodeBytesField(9, Buffer.concat([
      encodeBytesField(1, encodeStringField(1, '50494E47')),
      encodeBytesField(2, encodeStringField(1, '504F4E47')),
      encodeBytesField(3, encodeVarintField(1, 1)),
    ])),
  ]);
  const grpcHealthCheck = Buffer.concat([
    encodeStringField(27, 'grpc-ready'),
    encodeBytesField(1, duration(0, 200_000_000)),
    encodeBytesField(2, duration(1)),
    encodeBytesField(4, wrapper(1)),
    encodeBytesField(5, wrapper(1)),
    encodeBytesField(11, Buffer.concat([
      encodeStringField(1, 'catalog'),
      encodeStringField(2, 'catalog.internal'),
    ])),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'dynamic-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(8, healthCheck),
    encodeBytesField(8, tcpHealthCheck),
    encodeBytesField(8, grpcHealthCheck),
    encodeBytesField(14, Buffer.alloc(0)),
    encodeBytesField(33, loadAssignment),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.healthChecks.length, 3);
  assert.equal(cluster.healthChecks[0].name, 'readiness');
  assert.equal(cluster.healthChecks[0].timeoutMs, 200);
  assert.equal(cluster.healthChecks[0].intervalMs, 1_000);
  assert.equal(cluster.healthChecks[0].unhealthyThreshold, 2);
  assert.equal(cluster.healthChecks[0].healthyThreshold, 3);
  assert.equal(cluster.healthChecks[0].noTrafficIntervalMs, 2_000);
  assert.deepEqual(cluster.healthChecks[0].checker, {
    kind: 'http',
    path: '/ready',
    method: 'GET',
    serviceNameMatcher: { kind: 'prefix', value: 'catalog.', ignoreCase: false },
    receive: [Buffer.from('OK')],
    responseBufferSize: 1_024,
    requestHeadersToAdd: [],
    requestHeadersToRemove: [],
    expectedStatuses: [{ start: 200, end: 300 }],
    retriableStatuses: [{ start: 500, end: 600 }],
    codecClientType: 'HTTP1',
    useAlpnProtocol: false,
  });
  assert.deepEqual(cluster.healthChecks[1].checker, {
    kind: 'tcp',
    send: Buffer.from('PING'),
    receive: [Buffer.from('PONG')],
    proxyProtocolVersion: 'V2',
  });
  assert.deepEqual(cluster.healthChecks[2].checker, {
    kind: 'grpc',
    serviceName: 'catalog',
    authority: 'catalog.internal',
    initialMetadata: [],
  });
});

test('decodes an aggregate cluster custom type from CDS', () => {
  const aggregateConfig = Buffer.concat([
    encodeStringField(1, 'primary'),
    encodeStringField(1, 'secondary'),
  ]);
  const typedConfig = encodeAny(
    'type.googleapis.com/envoy.extensions.clusters.aggregate.v3.ClusterConfig',
    aggregateConfig,
  );
  const clusterType = Buffer.concat([
    encodeStringField(1, 'envoy.clusters.aggregate'),
    encodeBytesField(2, typedConfig),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'aggregate-backend'),
    encodeVarintField(6, 6),
    encodeBytesField(38, clusterType),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.discoveryType, 'AGGREGATE');
  assert.deepEqual(cluster.aggregateChildren, ['primary', 'secondary']);

  const clusterProvided = encodeAny(
    'type.googleapis.com/envoy.extensions.load_balancing_policies.cluster_provided.v3.ClusterProvided',
    Buffer.alloc(0),
  );
  const typedExtensionConfig = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.cluster_provided'),
    encodeBytesField(2, clusterProvided),
  ]);
  const loadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, typedExtensionConfig));
  const typedCluster = parseXdsCluster(decodeCluster(Buffer.concat([
    encodeStringField(1, 'aggregate-backend'),
    encodeBytesField(38, clusterType),
    encodeBytesField(41, loadBalancingPolicy),
  ])));
  assert.equal(typedCluster.discoveryType, 'AGGREGATE');
  assert.deepEqual(typedCluster.aggregateChildren, ['primary', 'secondary']);
});

test('decodes ORIGINAL_DST cluster settings from CDS', () => {
  const metadataKey = Buffer.concat([
    encodeStringField(1, 'routing'),
    encodeBytesField(2, encodeStringField(1, 'destination')),
  ]);
  const originalDstConfig = Buffer.concat([
    encodeVarintField(1, 1),
    encodeStringField(2, 'x-destination'),
    encodeBytesField(3, encodeVarintField(1, 8443)),
    encodeBytesField(4, metadataKey),
  ]);
  const customType = Buffer.concat([
    encodeStringField(1, 'envoy.clusters.original_dst'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.clusters.original_dst.v3.OriginalDstCluster',
      originalDstConfig,
    )),
  ]);
  const custom = parseXdsCluster(decodeCluster(Buffer.concat([
    encodeStringField(1, 'original-custom'),
    encodeBytesField(38, customType),
    encodeVarintField(6, 6),
  ])));
  assert.equal(custom.discoveryType, 'ORIGINAL_DST');
  assert.deepEqual(custom.originalDestination, {
    useHttpHeader: true,
    httpHeaderName: 'x-destination',
    upstreamPortOverride: 8443,
    metadataKey: { namespace: 'routing', path: [{ kind: 'key', key: 'destination' }] },
  });

  const legacy = parseXdsCluster(decodeCluster(Buffer.concat([
    encodeStringField(1, 'original-legacy'),
    encodeVarintField(2, 4),
    encodeVarintField(6, 6),
    encodeBytesField(20, encodeVarintField(1, 7)),
    encodeBytesField(34, originalDstConfig),
  ])));
  assert.equal(legacy.discoveryType, 'ORIGINAL_DST');
  assert.equal(legacy.cleanupIntervalMs, 7_000);
  assert.equal(legacy.originalDestination.httpHeaderName, 'x-destination');
});

test('decodes locality weights and priority levels from EDS endpoint assignments', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const lbEndpoint = encodeBytesField(1, endpoint);
  const localityIdentity = Buffer.concat([
    encodeStringField(1, 'region-a'),
    encodeStringField(2, 'zone-a'),
    encodeStringField(3, 'rack-1'),
  ]);
  const locality = Buffer.concat([
    encodeBytesField(1, localityIdentity),
    encodeBytesField(2, lbEndpoint),
    encodeBytesField(3, encodeVarintField(1, 4)),
    encodeVarintField(5, 3),
  ]);
  const assignment = Buffer.concat([
    encodeStringField(1, 'backend-v1'),
    encodeBytesField(2, locality),
  ]);

  const decoded = decodeClusterLoadAssignment(assignment);
  assert.equal(decoded.resourceName, 'backend-v1');
  assert.equal(decoded.endpoints[0].priority, 3);
  assert.deepEqual(decoded.endpoints[0].locality, { region: 'region-a', zone: 'zone-a', subZone: 'rack-1' });
  assert.equal(decoded.endpoints[0].localityWeight, 4);
});

test('decodes Unix-domain endpoints from EDS and listeners from LDS', () => {
  const pipe = Buffer.concat([
    encodeStringField(1, '/tmp/envoy-typescript-eds.sock'),
    encodeVarintField(2, 0o640),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(2, pipe));
  const assignment = Buffer.concat([
    encodeStringField(1, 'pipe-backend'),
    encodeBytesField(2, encodeBytesField(2, encodeBytesField(1, endpoint))),
  ]);
  const decodedAssignment = decodeClusterLoadAssignment(assignment);
  assert.deepEqual(decodedAssignment.endpoints[0], {
    kind: 'pipe',
    path: '/tmp/envoy-typescript-eds.sock',
    mode: 0o640,
    weight: 1,
    healthStatus: 'UNKNOWN',
  });

  const decodedListener = decodeListener(encodeBytesField(2, encodeBytesField(2, pipe)));
  assert.deepEqual(decodedListener.address, {
    pipe: { path: '/tmp/envoy-typescript-eds.sock', mode: 0o640 },
  });
});

test('decodes endpoint hash-key metadata from EDS assignments', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const structEntry = (key, value) => Buffer.concat([
    encodeStringField(1, key),
    encodeBytesField(2, value),
  ]);
  const struct = Buffer.concat([
    encodeBytesField(1, structEntry('hash_key', encodeStringField(3, 'stable-eds-key'))),
    encodeBytesField(1, structEntry('version', encodeStringField(3, 'v1'))),
  ]);
  const metadataEntry = Buffer.concat([
    encodeStringField(1, 'envoy.lb'),
    encodeBytesField(2, struct),
  ]);
  const billingStruct = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'upstream'),
    encodeBytesField(2, encodeStringField(3, 'edge-host')),
  ]));
  const billingMetadataEntry = Buffer.concat([
    encodeStringField(1, 'envoy.billing'),
    encodeBytesField(2, billingStruct),
  ]);
  const metadata = Buffer.concat([
    encodeBytesField(1, metadataEntry),
    encodeBytesField(1, billingMetadataEntry),
  ]);
  const lbEndpoint = Buffer.concat([
    encodeBytesField(1, endpoint),
    encodeBytesField(3, metadata),
  ]);
  const locality = encodeBytesField(2, lbEndpoint);
  const assignment = Buffer.concat([
    encodeStringField(1, 'backend-v1'),
    encodeBytesField(2, locality),
  ]);

  const decoded = decodeClusterLoadAssignment(assignment);
  assert.equal(decoded.endpoints[0].hashKey, 'stable-eds-key');
  assert.deepEqual(decoded.endpoints[0].lbMetadata, { hash_key: 'stable-eds-key', version: 'v1' });
  assert.deepEqual(decoded.endpoints[0].metadata, {
    'envoy.lb': { hash_key: 'stable-eds-key', version: 'v1' },
    'envoy.billing': { upstream: 'edge-host' },
  });

  const typedMetadata = encodeBytesField(2, Buffer.concat([
    encodeStringField(1, 'envoy.stats_matcher'),
    encodeBytesField(2, encodeAny('type.googleapis.com/envoy.config.metrics.v3.StatsMatcher', Buffer.alloc(0))),
  ]));
  const clusterMetadata = Buffer.concat([metadata, typedMetadata]);
  const typedMetadataEndpoint = Buffer.concat([
    encodeBytesField(1, endpoint),
    encodeVarintField(2, 1),
    encodeBytesField(3, clusterMetadata),
  ]);
  const typedMetadataAssignment = Buffer.concat([
    encodeStringField(1, 'backend-typed-metadata'),
    encodeBytesField(2, encodeBytesField(2, typedMetadataEndpoint)),
  ]);
  assert.deepEqual(decodeClusterLoadAssignment(typedMetadataAssignment).endpoints[0].metadata, {
    'envoy.lb': { hash_key: 'stable-eds-key', version: 'v1' },
    'envoy.billing': { upstream: 'edge-host' },
  });

  const proxyProtocolTlv = Buffer.concat([
    encodeVarintField(1, 240),
    encodeBytesField(2, Buffer.from('typed-host')),
  ]);
  const proxyProtocolHostConfig = encodeBytesField(1, proxyProtocolTlv);
  const proxyProtocolMetadata = encodeBytesField(2, Buffer.concat([
    encodeStringField(1, 'envoy.transport_sockets.proxy_protocol'),
    encodeBytesField(2, encodeAny('type.googleapis.com/envoy.config.core.v3.PerHostConfig', proxyProtocolHostConfig)),
  ]));
  const proxyProtocolEndpoint = Buffer.concat([
    encodeBytesField(1, endpoint),
    encodeBytesField(3, proxyProtocolMetadata),
  ]);
  const proxyProtocolAssignment = Buffer.concat([
    encodeStringField(1, 'backend-proxy-protocol-metadata'),
    encodeBytesField(2, encodeBytesField(2, proxyProtocolEndpoint)),
  ]);
  assert.deepEqual(decodeClusterLoadAssignment(proxyProtocolAssignment).endpoints[0].proxyProtocolAddedTlvs, [
    { type: 240, value: Buffer.from('typed-host') },
  ]);

  const emptyNamespace = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, ''),
    encodeBytesField(2, struct),
  ]));
  const invalidMetadataAssignment = Buffer.concat([
    encodeStringField(1, 'backend-empty-metadata-namespace'),
    encodeBytesField(2, encodeBytesField(2, Buffer.concat([
      encodeBytesField(1, endpoint),
      encodeBytesField(3, emptyNamespace),
    ]))),
  ]);
  assert.throws(() => decodeClusterLoadAssignment(invalidMetadataAssignment), /filter_metadata map entry requires a non-empty key/);
});

test('decodes route hash policies with nested regex matchers over RDS', () => {
  const regexMatcher = Buffer.concat([
    encodeBytesField(1, Buffer.alloc(0)),
    encodeStringField(2, '^user-(.*)$'),
  ]);
  const regexRewrite = Buffer.concat([
    encodeBytesField(1, regexMatcher),
    encodeStringField(2, '\\1'),
  ]);
  const headerPolicy = Buffer.concat([
    encodeStringField(1, 'x-user'),
    encodeBytesField(2, regexRewrite),
  ]);
  const hashPolicy = Buffer.concat([
    encodeBytesField(1, headerPolicy),
    encodeVarintField(4, 1),
  ]);
  const metadataEntry = (key, value) => Buffer.concat([
    encodeStringField(1, key),
    encodeBytesField(2, value),
  ]);
  const versionStruct = encodeBytesField(1, metadataEntry('version', encodeStringField(3, 'v1')));
  const metadataMatch = encodeBytesField(1, metadataEntry('envoy.lb', versionStruct));
  const clusterWeight = Buffer.concat([
    encodeStringField(1, 'backend'),
    encodeBytesField(2, encodeVarintField(1, 100)),
    encodeBytesField(3, metadataMatch),
  ]);
  const weightedClusters = encodeBytesField(1, clusterWeight);
  const routeMatch = encodeBytesField(1, encodeStringField(1, '/'));
  const routeAction = Buffer.concat([
    encodeBytesField(3, weightedClusters),
    encodeBytesField(4, metadataMatch),
    encodeBytesField(15, hashPolicy),
    encodeVarintField(11, 1),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, routeMatch),
    encodeBytesField(2, routeAction),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'hash-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'hash-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.virtualHosts[0].routes[0].hashPolicies, [{
    kind: 'header',
    name: 'x-user',
    regexRewrite: { pattern: '^user-(.*)$', substitution: '\\1' },
    terminal: true,
  }]);
  assert.deepEqual(decoded.virtualHosts[0].routes[0].metadataMatch, { version: 'v1' });
  assert.deepEqual(decoded.virtualHosts[0].routes[0].action.clusters[0].metadataMatch, { version: 'v1' });
  assert.equal(decoded.virtualHosts[0].routes[0].priority, 'HIGH');
});

test('decodes route tracing sampling and operation over RDS', () => {
  const fractionalPercent = (numerator, denominator = 0) => Buffer.concat([
    encodeVarintField(1, numerator),
    encodeVarintField(2, denominator),
  ]);
  const routeTracing = Buffer.concat([
    encodeBytesField(1, fractionalPercent(25)),
    encodeBytesField(2, fractionalPercent(300, 1)),
    encodeBytesField(3, fractionalPercent(50)),
    encodeBytesField(4, Buffer.concat([
      encodeStringField(1, 'route.source'),
      encodeBytesField(2, encodeStringField(1, 'route')),
      encodeVarintField(7, 1),
    ])),
    encodeStringField(5, '%REQ(:METHOD)% %PATH(NQ:PATH)%'),
    encodeStringField(6, 'route upstream operation'),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, encodeBytesField(1, encodeStringField(1, '/'))),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(15, routeTracing),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'traced-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'traced-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.virtualHosts[0].routes[0].tracing, {
    clientSamplingFraction: 250_000,
    randomSamplingFraction: 30_000,
    overallSamplingFraction: 500_000,
    customTags: [{ tag: 'route.source', kind: 'literal', value: 'route', valueType: 'string' }],
    operation: '%REQ(:METHOD)% %PATH(NQ:PATH)%',
    upstreamOperation: 'route upstream operation',
  });
});

test('decodes modern and legacy route timeout fields over RDS', () => {
  const duration = (seconds, nanos = 0) => Buffer.concat([
    ...(seconds === 0 ? [] : [encodeVarintField(1, seconds)]),
    ...(nanos === 0 ? [] : [encodeVarintField(2, nanos)]),
  ]);
  const maxStreamDuration = Buffer.concat([
    encodeBytesField(1, duration(8)),
    encodeBytesField(2, duration(6)),
    encodeBytesField(3, duration(0, 100_000_000)),
  ]);
  const routeMatch = encodeBytesField(1, encodeStringField(1, '/'));
  const routeAction = Buffer.concat([
    encodeStringField(1, 'backend'),
    encodeBytesField(23, duration(10)),
    encodeBytesField(28, duration(0, 250_000_000)),
    encodeBytesField(36, maxStreamDuration),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, routeMatch),
    encodeBytesField(2, routeAction),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'timeout-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'timeout-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  const action = decoded.virtualHosts[0].routes[0].action;
  assert.equal(action.maxGrpcTimeoutMs, 10_000);
  assert.equal(action.grpcTimeoutOffsetMs, 250);
  assert.equal(action.maxStreamDurationMs, 8_000);
  assert.equal(action.grpcTimeoutHeaderMaxMs, 6_000);
  assert.equal(action.grpcTimeoutHeaderOffsetMs, 100);
});

test('decodes BufferPerRoute Any configs with nested Buffer settings over RDS', () => {
  const bufferMessage = encodeBytesField(1, encodeVarintField(1, 4_096));
  const bufferPerRoute = encodeBytesField(2, bufferMessage);
  const bufferAny = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute',
    bufferPerRoute,
  );
  const typedFilterConfig = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.buffer'),
    encodeBytesField(2, bufferAny),
  ]);
  const routeMatch = encodeBytesField(1, encodeStringField(1, '/api'));
  const route = Buffer.concat([
    encodeBytesField(1, routeMatch),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(13, typedFilterConfig),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'buffer-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'buffer-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.equal(decoded.virtualHosts[0].routes[0].bufferPerRouteConfig.disabled, false);
  assert.equal(decoded.virtualHosts[0].routes[0].bufferPerRouteConfig.maxRequestBytes, 4_096);
});

test('decodes JSON-to-Metadata route response rules from Any config over RDS', () => {
  const selector = encodeStringField(1, 'account');
  const onPresent = Buffer.concat([
    encodeStringField(1, 'envoy.lb'),
    encodeStringField(2, 'tenant'),
  ]);
  const rule = Buffer.concat([
    encodeBytesField(1, selector),
    encodeBytesField(2, onPresent),
  ]);
  const matchRules = encodeBytesField(1, rule);
  const jsonToMetadata = encodeBytesField(2, matchRules);
  const jsonToMetadataAny = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata',
    jsonToMetadata,
  );
  const typedFilterConfig = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.json_to_metadata'),
    encodeBytesField(2, jsonToMetadataAny),
  ]);
  const routeMatch = encodeBytesField(1, encodeStringField(1, '/api'));
  const route = Buffer.concat([
    encodeBytesField(1, routeMatch),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(13, typedFilterConfig),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'json-metadata-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'json-metadata-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.virtualHosts[0].routes[0].jsonToMetadataPerRouteConfig, {
    disabled: false,
    config: {
      responseRules: {
        rules: [{
          selectors: ['account'],
          onPresent: {
            metadataNamespace: 'envoy.lb',
            key: 'tenant',
            type: 'PROTOBUF_VALUE',
            preserveExistingMetadataValue: false,
          },
        }],
        allowContentTypes: ['application/json'],
        allowEmptyContentType: false,
      },
    },
  });
});

test('decodes Basic Auth route user data sources from Any and FilterConfig messages over RDS', () => {
  const basicAuthUsers = encodeBytesField(1, encodeStringField(3, 'bob:{SHA}2jmj7l5rSw0yVb/vlwaykK/YBwk='));
  const basicAuthPerRoute = Buffer.concat([
    basicAuthUsers,
    encodeStringField(2, 'route realm'),
  ]);
  const typedConfig = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute',
    basicAuthPerRoute,
  );
  const wrappedFilterConfig = encodeAny(
    'type.googleapis.com/envoy.config.route.v3.FilterConfig',
    Buffer.concat([
      encodeBytesField(1, typedConfig),
      encodeVarintField(2, 0),
    ]),
  );
  const typedFilterConfig = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.basic_auth'),
    encodeBytesField(2, wrappedFilterConfig),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/api')),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(13, typedFilterConfig),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'basic-auth-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'basic-auth-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.virtualHosts[0].routes[0].basicAuthPerRouteConfig, {
    disabled: false,
    config: {
      users: { kind: 'inline', value: Buffer.from('bob:{SHA}2jmj7l5rSw0yVb/vlwaykK/YBwk=') },
      realm: 'route realm',
    },
  });
});

test('decodes API Key Auth route credentials and forwarding from nested RDS Any messages', () => {
  const credential = Buffer.concat([
    encodeStringField(1, 'route-api-key'),
    encodeStringField(2, 'route-client'),
  ]);
  const keySource = encodeStringField(1, 'x-route-key');
  const forwarding = Buffer.concat([
    encodeStringField(1, 'x-route-client'),
    encodeVarintField(2, 1),
  ]);
  const apiKeyAuthPerRoute = Buffer.concat([
    encodeBytesField(1, credential),
    encodeBytesField(2, keySource),
    encodeStringField(3, 'route-client'),
    encodeBytesField(4, forwarding),
  ]);
  const typedConfig = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute',
    apiKeyAuthPerRoute,
  );
  const wrappedFilterConfig = encodeAny(
    'type.googleapis.com/envoy.config.route.v3.FilterConfig',
    Buffer.concat([
      encodeBytesField(1, typedConfig),
      encodeVarintField(2, 0),
    ]),
  );
  const typedFilterConfig = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.api_key_auth'),
    encodeBytesField(2, wrappedFilterConfig),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/api')),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(13, typedFilterConfig),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'api-key-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'api-key-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.virtualHosts[0].routes[0].apiKeyAuthPerRouteConfig, {
    disabled: false,
    config: {
      credentials: [{ key: 'route-api-key', client: 'route-client' }],
      keySources: [{ header: 'x-route-key', query: '', cookie: '' }],
      allowedClients: ['route-client'],
      forwarding: { header: 'x-route-client', hideCredentials: true },
    },
  });
});

test('decodes JWT AuthN filter with local and remote JWKS configuration from an LDS Any', () => {
  const provider = Buffer.concat([
    encodeStringField(1, 'https://issuer.example.test'),
    encodeBytesField(4, encodeStringField(3, '{"keys":[]}')),
  ]);
  const providerEntry = Buffer.concat([
    encodeStringField(1, 'primary'),
    encodeBytesField(2, provider),
  ]);
  const requirement = encodeStringField(1, 'primary');
  const remoteHttpUri = Buffer.concat([
    encodeStringField(1, 'https://keys.example.test/tenant/jwks?tenant=one'),
    encodeStringField(2, 'jwks-cluster'),
    encodeBytesField(3, encodeVarintField(1, 2)),
  ]);
  const remoteProvider = Buffer.concat([
    encodeStringField(1, 'https://remote-issuer.example.test'),
    encodeBytesField(12, Buffer.concat([
      encodeVarintField(1, 3),
      encodeVarintField(2, 512),
    ])),
    encodeBytesField(15, Buffer.concat([
      encodeStringField(1, 'x-jwt-sub'),
      encodeStringField(2, 'sub'),
    ])),
    encodeStringField(14, 'verified_header'),
    encodeBytesField(19, encodeStringField(2, 'spiffe://example.test/workload/')),
    encodeBytesField(18, encodeStringField(1, 'scope')),
    encodeBytesField(3, Buffer.concat([
      encodeBytesField(1, remoteHttpUri),
      encodeBytesField(2, encodeVarintField(1, 90)),
      encodeBytesField(3, Buffer.alloc(0)),
    ])),
  ]);
  const remoteProviderEntry = Buffer.concat([
    encodeStringField(1, 'remote'),
    encodeBytesField(2, remoteProvider),
  ]);
  const rule = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/api')),
    encodeBytesField(2, requirement),
  ]);
  const jwtAuthentication = Buffer.concat([
    encodeBytesField(1, providerEntry),
    encodeBytesField(1, remoteProviderEntry),
    encodeBytesField(2, rule),
  ]);
  const jwtFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.jwt_authn'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication',
      jwtAuthentication,
    )),
  ]);
  const routerFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.router'),
    encodeBytesField(4, encodeAny('type.googleapis.com/envoy.extensions.filters.http.router.v3.Router', Buffer.alloc(0))),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/api')),
    encodeBytesField(2, encodeStringField(1, 'backend')),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'api'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const hcm = Buffer.concat([
    encodeVarintField(1, 1),
    encodeStringField(2, 'ingress'),
    encodeBytesField(4, Buffer.concat([
      encodeStringField(1, 'routes'),
      encodeBytesField(2, virtualHost),
    ])),
    encodeBytesField(5, jwtFilter),
    encodeBytesField(5, routerFilter),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.http_connection_manager'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
      hcm,
    )),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 0),
  ]);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'jwt-listener'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, encodeBytesField(3, networkFilter)),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  const jwt = listener.httpFilters.find((filter) => filter.kind === 'jwt_authn');
  assert.equal(jwt.config.providers.primary.issuer, 'https://issuer.example.test');
  assert.deepEqual(jwt.config.providers.primary.localJwks, { kind: 'inline', value: Buffer.from('{"keys":[]}') });
  assert.equal(jwt.config.providers.remote.remoteJwks.httpUri.cluster, 'jwks-cluster');
  assert.equal(jwt.config.providers.remote.remoteJwks.httpUri.requestPath, '/tenant/jwks?tenant=one');
  assert.deepEqual(jwt.config.providers.remote.claimToHeaders, [{ headerName: 'x-jwt-sub', claimPath: ['sub'] }]);
  assert.equal(jwt.config.providers.remote.headerInMetadata, 'verified_header');
  assert.deepEqual(jwt.config.providers.remote.subjectMatcher, {
    kind: 'prefix',
    value: 'spiffe://example.test/workload/',
    ignoreCase: false,
  });
  assert.deepEqual(jwt.config.providers.remote.spaceDelimitedClaims, ['scope']);
  assert.deepEqual(jwt.config.providers.remote.jwtCache, { size: 3, maxTokenSize: 512 });
  assert.equal(jwt.config.providers.remote.remoteJwks.cacheDurationMs, 90_000);
  assert.equal(jwt.config.providers.remote.remoteJwks.asyncFetch.fastListener, false);
  assert.deepEqual(jwt.config.rules[0].requirement, { kind: 'provider', providerName: 'primary' });
});

test('decodes JWT AuthN per-route requirement names from RDS Any and FilterConfig', () => {
  const jwtPerRoute = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig',
    encodeStringField(2, 'optional'),
  );
  const wrappedFilterConfig = encodeAny(
    'type.googleapis.com/envoy.config.route.v3.FilterConfig',
    encodeBytesField(1, jwtPerRoute),
  );
  const typedFilterConfig = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.jwt_authn'),
    encodeBytesField(2, wrappedFilterConfig),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/api')),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(13, typedFilterConfig),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'api'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'jwt-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const parsed = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(parsed.virtualHosts[0].routes[0].jwtAuthnPerRouteConfig, {
    disabled: false,
    requirementName: 'optional',
  });
});

test('decodes OAuth2 full per-route configuration replacements and route disablement', () => {
  const oauth2TokenEndpoint = Buffer.concat([
    encodeStringField(1, 'https://identity.example.test/tenant/token'),
    encodeStringField(2, 'identity'),
    encodeBytesField(3, Buffer.concat([encodeVarintField(1, 1), encodeVarintField(2, 0)])),
  ]);
  const oauth2Credentials = Buffer.concat([
    encodeStringField(1, 'tenant-client'),
    encodeBytesField(2, encodeStringField(1, 'tenant-token-secret')),
    encodeBytesField(3, encodeStringField(1, 'shared-hmac-secret')),
    encodeStringField(5, 'tenant.example.test'),
  ]);
  const oauth2Config = Buffer.concat([
    encodeBytesField(1, oauth2TokenEndpoint),
    encodeStringField(2, 'https://identity.example.test/tenant/authorize'),
    encodeBytesField(3, oauth2Credentials),
    encodeStringField(4, 'https://tenant.example.test/oauth/callback'),
    encodeBytesField(5, encodeBytesField(1, encodeStringField(1, '/oauth/callback'))),
    encodeBytesField(6, encodeBytesField(1, encodeStringField(1, '/tenant/logout'))),
    encodeVarintField(7, 1),
    encodeStringField(9, 'openid'),
  ]);
  const oauth2PerRoute = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2PerRoute',
    encodeBytesField(1, oauth2Config),
  );
  const wrappedDisabled = encodeAny(
    'type.googleapis.com/envoy.config.route.v3.FilterConfig',
    encodeVarintField(3, 1),
  );
  const routeFilterConfig = (value) => Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.oauth2'),
    encodeBytesField(2, value),
  ]);
  const replacementRoute = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/tenant')),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(13, routeFilterConfig(oauth2PerRoute)),
  ]);
  const disabledRoute = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/public')),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(13, routeFilterConfig(wrappedDisabled)),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'oauth2-routes'),
    encodeStringField(2, 'tenant.example.test'),
    encodeBytesField(3, replacementRoute),
    encodeBytesField(3, disabledRoute),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'oauth2-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const parsed = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(parsed.virtualHosts[0].routes[0].oauth2PerRouteConfig, {
    disabled: false,
    config: {
      tokenEndpoint: {
        uri: 'https://identity.example.test/tenant/token',
        cluster: 'identity',
        scheme: 'https',
        authority: 'identity.example.test',
        timeoutMs: 1000,
      },
      authorizationEndpoint: 'https://identity.example.test/tenant/authorize',
      clientId: 'tenant-client',
      tokenSecret: { name: 'tenant-token-secret', source: 'static', initialFetchTimeoutMs: 15_000 },
      hmacSecret: { name: 'shared-hmac-secret', source: 'static', initialFetchTimeoutMs: 15_000 },
      cookieNames: {
        bearerToken: 'BearerToken', oauthHmac: 'OauthHMAC', oauthExpires: 'OauthExpires', idToken: 'IdToken',
        refreshToken: 'RefreshToken', oauthNonce: 'OauthNonce', codeVerifier: 'OauthCodeVerifier',
      },
      cookieDomain: 'tenant.example.test',
      redirectUri: 'https://tenant.example.test/oauth/callback',
      redirectPathMatcher: { kind: 'exact', value: '/oauth/callback', ignoreCase: false },
      signoutPath: { kind: 'exact', value: '/tenant/logout', ignoreCase: false },
      forwardBearerToken: true,
      preserveAuthorizationHeader: false,
      passThroughMatchers: [],
      authScopes: ['openid'],
      resources: [],
      authType: 'URL_ENCODED_BODY',
      useRefreshToken: true,
      defaultExpiresInMs: 0,
      denyRedirectMatchers: [],
      defaultRefreshTokenExpiresInMs: 604_800_000,
      disableIdTokenSetCookie: false,
      disableAccessTokenSetCookie: false,
      disableRefreshTokenSetCookie: false,
      cookieConfigs: {},
      statPrefix: '',
      csrfTokenExpiresInMs: 600_000,
      codeVerifierTokenExpiresInMs: 600_000,
      disableTokenEncryption: false,
      allowFailedMatchers: [],
      allowedRedirectDomains: [],
      useAccessTokenExpiryForIdTokenCookie: false,
      privateKeyJwtConfig: { signingAlgorithm: 'RS256', assertionLifetimeMs: 60_000 },
    },
  });
  assert.deepEqual(parsed.virtualHosts[0].routes[1].oauth2PerRouteConfig, { disabled: true });
});

test('decodes Body Size Limit route disablement from Any config over RDS', () => {
  const filterConfig = encodeAny(
    'type.googleapis.com/envoy.config.route.v3.FilterConfig',
    encodeVarintField(3, 1),
  );
  const typedFilterConfig = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.body_size_limit'),
    encodeBytesField(2, filterConfig),
  ]);
  const routeMatch = encodeBytesField(1, encodeStringField(1, '/api'));
  const route = Buffer.concat([
    encodeBytesField(1, routeMatch),
    encodeBytesField(2, encodeStringField(1, 'backend')),
    encodeBytesField(13, typedFilterConfig),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'body-size-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'body-size-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.virtualHosts[0].routes[0].bodySizeLimitPerRouteConfig, { disabled: true });
});

test('decodes Body Size Limit filter configuration from Listener Any config', () => {
  const uint64Wrapper = encodeVarintField(1, 4_294_967_296n);
  const bodySizeLimit = encodeBytesField(1, uint64Wrapper);
  const bodySizeLimitFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.body_size_limit'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit',
      bodySizeLimit,
    )),
  ]);
  const routerFilter = encodeBytesField(5, encodeStringField(1, 'envoy.filters.http.router'));
  const routeMatch = encodeBytesField(1, encodeStringField(1, '/'));
  const route = Buffer.concat([
    encodeBytesField(1, routeMatch),
    encodeBytesField(7, encodeVarintField(1, 200)),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'body-size-vhost'),
    encodeStringField(2, '*'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'body-size-routes'),
    encodeBytesField(2, virtualHost),
  ]);
  const hcm = Buffer.concat([
    encodeVarintField(1, 0),
    encodeStringField(2, 'body-size-listener'),
    encodeBytesField(4, routeConfiguration),
    encodeBytesField(5, bodySizeLimitFilter),
    routerFilter,
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.http_connection_manager'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
      hcm,
    )),
  ]);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'body-size-listener'),
    encodeBytesField(2, encodeBytesField(1, Buffer.concat([
      encodeStringField(2, '127.0.0.1'),
      encodeVarintField(3, 0),
    ]))),
    encodeBytesField(3, encodeBytesField(3, networkFilter)),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  assert.equal(listener.mode, 'http');
  assert.equal(listener.httpFilters[0].kind, 'body_size_limit');
  assert.equal(listener.httpFilters[0].config.maxRequestBytes, '4294967296');
});

test('decodes LocalRateLimit Any configs with token buckets over RDS', () => {
  const fillInterval = Buffer.concat([encodeVarintField(1, 1)]);
  const tokenBucket = Buffer.concat([
    encodeVarintField(1, 2),
    encodeBytesField(3, fillInterval),
  ]);
  const descriptorTokenBucket = Buffer.concat([
    encodeVarintField(1, 1),
    encodeBytesField(3, encodeVarintField(1, 60)),
  ]);
  const descriptor = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, 'user_id')),
    encodeBytesField(2, descriptorTokenBucket),
    encodeVarintField(3, 1),
  ]);
  const percent = Buffer.concat([
    encodeVarintField(1, 100),
    encodeVarintField(2, 0),
  ]);
  const runtimeFraction = Buffer.concat([
    encodeStringField(1, 'local.enabled'),
    encodeBytesField(2, percent),
  ]);
  const genericKeyAction = encodeBytesField(5, Buffer.concat([
    encodeStringField(1, 'per-filter'),
  ]));
  const requestHeadersAction = encodeBytesField(3, Buffer.concat([
    encodeStringField(1, 'x-user'),
    encodeStringField(2, 'user_id'),
  ]));
  const fixedHitsAddend = encodeBytesField(1, encodeVarintField(1, 2));
  const embeddedPolicy = Buffer.concat([
    encodeBytesField(3, genericKeyAction),
    encodeBytesField(5, fixedHitsAddend),
  ]);
  const formattedEmbeddedPolicy = Buffer.concat([
    encodeBytesField(3, requestHeadersAction),
    encodeBytesField(5, Buffer.concat([
      encodeStringField(2, '%REQ(x-usage)%'),
      encodeVarintField(3, 1),
    ])),
  ]);
  const localRateLimit = Buffer.concat([
    encodeStringField(1, 'route-local'),
    encodeBytesField(3, tokenBucket),
    encodeBytesField(4, runtimeFraction),
    encodeBytesField(8, descriptor),
    encodeBytesField(17, embeddedPolicy),
    encodeBytesField(17, formattedEmbeddedPolicy),
    encodeBytesField(18, encodeVarintField(1, 7)),
    encodeVarintField(12, 1),
    encodeVarintField(15, 1),
  ]);
  const localRateLimitAny = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit',
    localRateLimit,
  );
  const staticRateLimitOverride = Buffer.concat([
    encodeVarintField(1, 20),
    encodeVarintField(2, 2),
  ]);
  const globalPolicy = Buffer.concat([
    encodeBytesField(3, genericKeyAction),
    encodeBytesField(4, encodeBytesField(2, staticRateLimitOverride)),
    encodeVarintField(7, 2),
  ]);
  const globalPerRoute = Buffer.concat([
    encodeVarintField(1, 1),
    encodeBytesField(3, globalPolicy),
  ]);
  const globalRateLimitAny = encodeAny(
    'type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute',
    globalPerRoute,
  );
  const localTypedFilterConfig = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.local_ratelimit'),
    encodeBytesField(2, localRateLimitAny),
  ]);
  const globalTypedFilterConfig = Buffer.concat([
    encodeStringField(1, 'envoy.filters.http.ratelimit'),
    encodeBytesField(2, globalRateLimitAny),
  ]);
  const routeMatch = encodeBytesField(1, encodeStringField(1, '/api'));
  const metadataKey = Buffer.concat([
    encodeStringField(1, 'envoy.billing'),
    encodeBytesField(2, encodeStringField(1, 'plan')),
  ]);
  const dynamicMetadataAction = encodeBytesField(7, Buffer.concat([
    encodeStringField(1, 'dynamic-plan'),
    encodeBytesField(2, metadataKey),
    encodeStringField(3, 'fallback'),
  ]));
  const routeMetadataAction = encodeBytesField(8, Buffer.concat([
    encodeStringField(1, 'route-plan'),
    encodeBytesField(2, metadataKey),
    encodeVarintField(4, 1),
    encodeVarintField(5, 1),
  ]));
  const clusterMetadataAction = encodeBytesField(8, Buffer.concat([
    encodeStringField(1, 'cluster-plan'),
    encodeBytesField(2, metadataKey),
    encodeVarintField(4, 2),
    encodeVarintField(5, 1),
  ]));
  const cidrRange = Buffer.concat([
    encodeStringField(1, '192.0.2.0'),
    encodeBytesField(2, encodeVarintField(1, 24)),
  ]);
  const addressMatcher = Buffer.concat([
    encodeBytesField(1, cidrRange),
    encodeVarintField(2, 1),
  ]);
  const remoteAddressMatchAction = encodeBytesField(13, Buffer.concat([
    encodeStringField(1, '%REQ(x-tier)%'),
    encodeStringField(3, 'fallback'),
    encodeBytesField(4, addressMatcher),
  ]));
  const requestHeaderMatchInput = encodeAny(
    'type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput',
    encodeStringField(1, 'x-user'),
  );
  const extensionAction = encodeBytesField(9, Buffer.concat([
    encodeStringField(1, 'envoy.matching.inputs.request_headers'),
    encodeBytesField(2, requestHeaderMatchInput),
  ]));
  const routePolicy = Buffer.concat([
    encodeBytesField(3, requestHeadersAction),
    encodeBytesField(3, dynamicMetadataAction),
    encodeBytesField(3, routeMetadataAction),
    encodeBytesField(3, clusterMetadataAction),
    encodeBytesField(3, remoteAddressMatchAction),
    encodeBytesField(3, extensionAction),
  ]);
  const hostPolicy = encodeBytesField(3, genericKeyAction);
  const routeAction = Buffer.concat([
    encodeStringField(1, 'backend'),
    encodeBytesField(13, routePolicy),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, routeMatch),
    encodeBytesField(2, routeAction),
    encodeBytesField(13, localTypedFilterConfig),
    encodeBytesField(13, globalTypedFilterConfig),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'rate-limited-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(6, hostPolicy),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'rate-limited-routes'),
    encodeBytesField(2, virtualHost),
  ]);

  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.virtualHosts[0].routes[0].localRateLimitPerRouteConfig.config, {
    statPrefix: 'route-local',
    status: 429,
    tokenBucket: { maxTokens: 2, tokensPerFill: 1, fillIntervalMs: 1_000 },
    descriptors: [{
      entries: [{ key: 'user_id', value: '' }],
      tokenBucket: { maxTokens: 1, tokensPerFill: 1, fillIntervalMs: 60_000 },
      shadowMode: true,
    }],
    rateLimits: [{
      stage: 0,
      actions: [{ kind: 'generic_key', descriptorKey: 'generic_key', descriptorValue: 'per-filter' }],
      hitsAddend: { kind: 'number', value: 2, isNegativeHits: false },
    }, {
      stage: 0,
      actions: [{ kind: 'request_headers', headerName: 'x-user', descriptorKey: 'user_id', skipIfAbsent: false }],
      hitsAddend: { kind: 'format', value: '%REQ(x-usage)%', isNegativeHits: true },
    }],
    stage: 0,
    vhRateLimits: 'OVERRIDE',
    alwaysConsumeDefaultTokenBucket: true,
    rateLimitedAsResourceExhausted: true,
    enableXRateLimitHeaders: true,
    maxDynamicDescriptors: 7,
    filterEnabled: { fractionPerMillion: 1_000_000, runtimeKey: 'local.enabled' },
    filterEnforced: { fractionPerMillion: 0 },
    requestHeadersToAddWhenNotEnforced: [],
    responseHeadersToAdd: [],
    perDownstreamConnection: false,
    enableRetryAfterHeader: false,
  });
  assert.deepEqual(decoded.virtualHosts[0].routes[0].rateLimitPerRouteConfig, {
    disabled: false,
    vhRateLimits: 'INCLUDE',
    rateLimits: [{
      stage: 0,
      actions: [{ kind: 'generic_key', descriptorKey: 'generic_key', descriptorValue: 'per-filter' }],
      limit: { kind: 'static', requestsPerUnit: 20, unit: 'MINUTE' },
      xRateLimitOption: 'DRAFT_VERSION_03',
    }],
  });
  assert.deepEqual(decoded.virtualHosts[0].rateLimits, [{
    stage: 0,
    actions: [{ kind: 'generic_key', descriptorKey: 'generic_key', descriptorValue: 'per-filter' }],
  }]);
  assert.deepEqual(decoded.virtualHosts[0].routes[0].rateLimits, [{
    stage: 0,
    actions: [
      { kind: 'request_headers', headerName: 'x-user', descriptorKey: 'user_id', skipIfAbsent: false },
      {
        kind: 'dynamic_metadata',
        descriptorKey: 'dynamic-plan',
        metadataKey: { namespace: 'envoy.billing', path: [{ kind: 'key', key: 'plan' }] },
        defaultValue: 'fallback',
      },
      {
        kind: 'metadata',
        descriptorKey: 'route-plan',
        metadataKey: { namespace: 'envoy.billing', path: [{ kind: 'key', key: 'plan' }] },
        source: 'ROUTE_ENTRY',
        skipIfAbsent: true,
      },
      {
        kind: 'metadata',
        descriptorKey: 'cluster-plan',
        metadataKey: { namespace: 'envoy.billing', path: [{ kind: 'key', key: 'plan' }] },
        source: 'CLUSTER_ENTRY',
        skipIfAbsent: true,
      },
      {
        kind: 'remote_address_match',
        descriptorKey: 'remote_address_match',
        descriptorValue: '%REQ(x-tier)%',
        defaultValue: 'fallback',
        ranges: [{ addressPrefix: '192.0.2.0', prefixLength: 24 }],
        invertMatch: true,
      },
      {
        kind: 'extension',
        descriptorKey: 'envoy.matching.inputs.request_headers',
        input: { kind: 'request_header', name: 'x-user' },
      },
    ],
  }]);
});

test('decodes DNS discovery and refresh settings from CDS resources', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, 'backend.example.test'),
    encodeVarintField(3, 8081),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const lbEndpoint = encodeBytesField(1, endpoint);
  const locality = encodeBytesField(2, lbEndpoint);
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'dns-backend'),
    encodeBytesField(2, locality),
  ]);
  const refreshRate = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 1)),
    encodeBytesField(2, encodeVarintField(1, 4)),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'dns-backend'),
    encodeVarintField(2, 1),
    encodeBytesField(16, encodeVarintField(1, 2)),
    encodeVarintField(17, 3),
    encodeBytesField(44, refreshRate),
    encodeBytesField(58, encodeVarintField(1, 0)),
    encodeBytesField(33, loadAssignment),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.discoveryType, 'STRICT_DNS');
  assert.equal(cluster.dnsRefreshRateMs, 2_000);
  assert.equal(cluster.dnsLookupFamily, 'V4_PREFERRED');
  assert.equal(cluster.dnsFailureRefreshBaseIntervalMs, 1_000);
  assert.equal(cluster.dnsFailureRefreshMaxIntervalMs, 4_000);
  assert.equal(cluster.endpoints[0].host, 'backend.example.test');
});

test('decodes CDS upstream TLS, HTTP/2, mirroring, load balancing, and panic settings', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8082),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const lbEndpoint = encodeBytesField(1, endpoint);
  const locality = encodeBytesField(2, lbEndpoint);
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'secure-backend'),
    encodeBytesField(2, locality),
  ]);

  const http2Options = encodeBytesField(2, encodeVarintField(1, 32));
  const explicitHttpConfig = encodeBytesField(2, http2Options);
  const mirrorPolicy = encodeStringField(1, 'audit-backend');
  const httpProtocolOptions = Buffer.concat([
    encodeBytesField(3, explicitHttpConfig),
    encodeBytesField(9, mirrorPolicy),
  ]);
  const protocolOptionsEntry = Buffer.concat([
    encodeStringField(1, 'envoy.extensions.upstreams.http.v3.HttpProtocolOptions'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions',
      httpProtocolOptions,
    )),
  ]);

  const zoneAwareConfig = encodeVarintField(3, 1);
  const localityLbConfig = encodeBytesField(1, zoneAwareConfig);
  const leastRequestConfig = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 3)),
    encodeBytesField(2, Buffer.concat([
      encodeDoubleField(1, 1.5),
      encodeStringField(2, ''),
    ])),
    encodeBytesField(4, localityLbConfig),
    encodeVarintField(6, 1),
  ]);
  const leastRequestExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.least_request'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
      leastRequestConfig,
    )),
  ]);
  const loadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, leastRequestExtension));
  const commonLbConfig = Buffer.concat([
    encodeBytesField(1, encodeDoubleField(1, 60.5)),
  ]);

  const trustedCa = encodeStringField(1, './ca.pem');
  const validationContext = encodeBytesField(1, trustedCa);
  const commonTlsContext = Buffer.concat([
    encodeBytesField(3, validationContext),
    encodeStringField(4, 'h2'),
  ]);
  const upstreamTlsContext = Buffer.concat([
    encodeBytesField(1, commonTlsContext),
    encodeStringField(2, 'secure.example.test'),
    encodeVarintField(7, 1),
  ]);
  const tlsTransportSocket = Buffer.concat([
    encodeStringField(1, 'envoy.transport_sockets.tls'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext',
      upstreamTlsContext,
    )),
  ]);
  const proxyProtocolConfig = Buffer.concat([
    encodeVarintField(1, 1),
    encodeBytesField(3, Buffer.concat([
      encodeVarintField(1, 240),
      encodeBytesField(3, encodeStringField(1, '%UPSTREAM_CLUSTER%')),
    ])),
  ]);
  const proxyProtocolTransport = Buffer.concat([
    encodeBytesField(1, proxyProtocolConfig),
    encodeBytesField(2, tlsTransportSocket),
  ]);
  const transportSocket = Buffer.concat([
    encodeStringField(1, 'envoy.transport_sockets.upstream_proxy_protocol'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport',
      proxyProtocolTransport,
    )),
  ]);

  const clusterResource = Buffer.concat([
    encodeStringField(1, 'secure-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(24, transportSocket),
    encodeBytesField(27, commonLbConfig),
    encodeBytesField(33, loadAssignment),
    encodeBytesField(36, protocolOptionsEntry),
    encodeBytesField(41, loadBalancingPolicy),
  ]);
  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.upstreamProtocol, 'HTTP2');
  assert.equal(cluster.http2ProtocolOptions.maxConcurrentStreams, 32);
  assert.deepEqual(cluster.upstreamProxyProtocol, {
    version: 'V2',
    addedTlvs: [{ type: 240, format: { formatString: '%UPSTREAM_CLUSTER%', omitEmptyValues: false } }],
  });
  assert.equal(cluster.upstreamTls.sni, 'secure.example.test');
  assert.equal(cluster.upstreamTls.autoSniSanValidation, true);
  assert.equal(cluster.upstreamTls.verifyServerCertificate, true);
  assert.deepEqual(cluster.upstreamTls.trustedCa, { kind: 'filename', path: './ca.pem' });
  assert.equal(cluster.lbPolicy, 'LEAST_REQUEST');
  assert.equal(cluster.leastRequestChoiceCount, 3);
  assert.equal(cluster.leastRequestSelectionMethod, 'FULL_SCAN');
  assert.equal(cluster.leastRequestActiveRequestBias, 1.5);
  assert.equal(cluster.healthyPanicThreshold, 60);
  assert.equal(cluster.zoneAware.minClusterSize, 6);
  assert.equal(cluster.failTrafficOnPanic, true);
  assert.equal(cluster.requestMirrorPolicies[0].cluster, 'audit-backend');
});

test('decodes zone-aware settings from round-robin and random load-balancing extensions', () => {
  const extensions = [
    {
      name: 'round_robin',
      typeUrl: 'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
      localityField: 2,
    },
    {
      name: 'random',
      typeUrl: 'type.googleapis.com/envoy.extensions.load_balancing_policies.random.v3.Random',
      localityField: 1,
    },
  ];
  for (const [index, extension] of extensions.entries()) {
    const localityLbConfig = encodeBytesField(1, encodeBytesField(1, encodeDoubleField(1, 75)));
    const typedConfig = encodeAny(extension.typeUrl, encodeBytesField(extension.localityField, localityLbConfig));
    const typedExtension = Buffer.concat([
      encodeStringField(1, extension.name),
      encodeBytesField(2, typedConfig),
    ]);
    const loadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, typedExtension));
    const clusterName = `zone-backend-${index}`;
    const socketAddress = Buffer.concat([
      encodeStringField(2, '127.0.0.1'),
      encodeVarintField(3, 8080),
    ]);
    const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
    const loadAssignment = Buffer.concat([
      encodeStringField(1, clusterName),
      encodeBytesField(2, encodeBytesField(2, encodeBytesField(1, endpoint))),
    ]);
    const resource = Buffer.concat([
      encodeStringField(1, clusterName),
      encodeVarintField(2, 0),
      encodeBytesField(33, loadAssignment),
      encodeBytesField(41, loadBalancingPolicy),
    ]);
    const cluster = parseXdsCluster(decodeCluster(resource));
    assert.equal(cluster.zoneAware.routingEnabledPercent, 75);
    assert.equal(cluster.zoneAware.minClusterSize, 6);
    assert.equal(cluster.failTrafficOnPanic, false);
  }
});

test('decodes a weighted round-robin locality policy and its nested endpoint policy from CDS', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8080),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'wrr-locality-backend'),
    encodeBytesField(2, encodeBytesField(2, encodeBytesField(1, endpoint))),
  ]);
  const endpointPolicyExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.least_request'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
      Buffer.alloc(0),
    )),
  ]);
  const endpointPolicy = encodeBytesField(1, encodeBytesField(4, endpointPolicyExtension));
  const wrrLocalityExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.wrr_locality'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.wrr_locality.v3.WrrLocality',
      encodeBytesField(1, endpointPolicy),
    )),
  ]);
  const loadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, wrrLocalityExtension));
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'wrr-locality-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(33, loadAssignment),
    encodeBytesField(41, loadBalancingPolicy),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.lbPolicy, 'LEAST_REQUEST');
  assert.equal(cluster.localityWeighted, true);
  assert.equal(cluster.leastRequestSelectionMethod, 'N_CHOICES');
});

test('decodes Override Host sources, nested metadata paths, selected-host keys, and fallback policies from CDS', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8080),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'override-host-backend'),
    encodeBytesField(2, encodeBytesField(2, encodeBytesField(1, endpoint))),
  ]);
  const metadataPath = Buffer.concat([
    encodeBytesField(2, encodeStringField(1, 'addresses')),
    encodeBytesField(2, encodeVarintField(2, 1)),
  ]);
  const metadataKey = Buffer.concat([
    encodeStringField(1, 'envoy.lb'),
    metadataPath,
  ]);
  const overrideHostConfig = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, 'x-selected-hosts')),
    encodeBytesField(1, encodeBytesField(2, metadataKey)),
    encodeBytesField(2, Buffer.concat([
      encodeStringField(1, 'envoy.lb'),
      encodeBytesField(2, encodeStringField(1, 'selected')),
    ])),
    encodeBytesField(3, encodeBytesField(1, encodeBytesField(4, Buffer.concat([
      encodeStringField(1, 'least_request'),
      encodeBytesField(2, encodeAny(
        'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
        encodeVarintField(6, 1),
      )),
    ])))),
  ]);
  const extension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.override_host'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.override_host.v3.OverrideHost',
      overrideHostConfig,
    )),
  ]);
  const resource = Buffer.concat([
    encodeStringField(1, 'override-host-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(33, loadAssignment),
    encodeBytesField(41, encodeBytesField(1, encodeBytesField(4, extension))),
  ]);

  const cluster = parseXdsCluster(decodeCluster(resource));
  assert.equal(cluster.lbPolicy, 'LEAST_REQUEST');
  assert.equal(cluster.leastRequestSelectionMethod, 'FULL_SCAN');
  assert.deepEqual(cluster.lbPolicyConfig.overrideHost.sources, [
    { kind: 'header', header: 'x-selected-hosts' },
    {
      kind: 'metadata',
      metadata: {
        namespace: 'envoy.lb',
        path: [{ kind: 'key', key: 'addresses' }, { kind: 'index', index: 1 }],
      },
    },
  ]);
  assert.deepEqual(cluster.lbPolicyConfig.overrideHost.selectedHostKey, {
    namespace: 'envoy.lb',
    path: [{ kind: 'key', key: 'selected' }],
  });
});

test('decodes subset load-balancing policy and endpoint metadata from CDS', () => {
  const structField = (key, value) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, key),
    encodeBytesField(2, value),
  ]));
  const metadataStruct = structField('version', encodeStringField(3, 'v1'));
  const metadata = encodeBytesField(1, Buffer.concat([
    encodeStringField(1, 'envoy.lb'),
    encodeBytesField(2, metadataStruct),
  ]));
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8080),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const lbEndpoint = Buffer.concat([encodeBytesField(1, endpoint), encodeBytesField(3, metadata)]);
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'subset-backend'),
    encodeBytesField(2, encodeBytesField(2, lbEndpoint)),
  ]);

  const subsetSelector = encodeStringField(1, 'version');
  const childExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.round_robin'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
      Buffer.alloc(0),
    )),
  ]);
  const childPolicy = encodeBytesField(1, encodeBytesField(4, childExtension));
  const subsetConfig = Buffer.concat([
    encodeVarintField(1, 1),
    encodeBytesField(3, subsetSelector),
    encodeBytesField(9, childPolicy),
    encodeVarintField(10, 1),
  ]);
  const subsetExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.subset'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.subset.v3.Subset',
      subsetConfig,
    )),
  ]);
  const loadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, subsetExtension));
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'subset-backend'),
    encodeVarintField(2, 0),
    encodeBytesField(33, loadAssignment),
    encodeBytesField(41, loadBalancingPolicy),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.lbPolicy, 'ROUND_ROBIN');
  assert.equal(cluster.subset.fallbackPolicy, 'ANY_ENDPOINT');
  assert.equal(cluster.subset.allowRedundantKeys, true);
  assert.deepEqual(cluster.subset.subsetSelectors[0].keys, ['version']);
  assert.deepEqual(cluster.endpoints[0].lbMetadata, { version: 'v1' });
});

test('decodes legacy subset load-balancing settings from CDS', () => {
  const subsetConfig = Buffer.concat([
    encodeVarintField(1, 2),
    encodeBytesField(2, encodeBytesField(1, Buffer.concat([
      encodeStringField(1, 'version'),
      encodeBytesField(2, encodeStringField(3, 'stable')),
    ]))),
    encodeBytesField(3, encodeBytesField(1, encodeStringField(1, 'version'))),
    encodeVarintField(4, 1),
    encodeVarintField(5, 1),
  ]);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'legacy-subset-backend'),
    encodeVarintField(2, 0),
    encodeVarintField(6, 1),
    encodeBytesField(33, Buffer.concat([
      encodeStringField(1, 'legacy-subset-backend'),
      encodeBytesField(2, encodeBytesField(2, encodeBytesField(1, encodeBytesField(1, encodeBytesField(1, Buffer.concat([
        encodeStringField(2, '127.0.0.1'),
        encodeVarintField(3, 8080),
      ])))))),
    ])),
    encodeBytesField(22, subsetConfig),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.lbPolicy, 'LEAST_REQUEST');
  assert.equal(cluster.subset.fallbackPolicy, 'DEFAULT_SUBSET');
  assert.deepEqual(cluster.subset.defaultSubset, { version: 'stable' });
  assert.equal(cluster.subset.localityWeightAware, true);
  assert.equal(cluster.subset.scaleLocalityWeight, true);
});

test('decodes CDS RingHash, Maglev, and upstream HTTP hash policies', () => {
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 8083),
  ]);
  const endpoint = encodeBytesField(1, encodeBytesField(1, socketAddress));
  const lbEndpoint = encodeBytesField(1, endpoint);
  const locality = encodeBytesField(2, lbEndpoint);
  const loadAssignment = Buffer.concat([
    encodeStringField(1, 'hashed-backend'),
    encodeBytesField(2, locality),
  ]);

  const routeHeaderPolicy = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, 'x-route-key')),
    encodeVarintField(4, 1),
  ]);
  const routeQueryPolicy = Buffer.concat([
    encodeBytesField(5, encodeStringField(1, 'route-id')),
    encodeVarintField(4, 1),
  ]);
  const upstreamHttpProtocolOptions = Buffer.concat([
    encodeBytesField(10, routeHeaderPolicy),
  ]);
  const protocolOptionsEntry = Buffer.concat([
    encodeStringField(1, 'envoy.extensions.upstreams.http.v3.HttpProtocolOptions'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions',
      upstreamHttpProtocolOptions,
    )),
  ]);

  const consistentHashing = Buffer.concat([
    encodeBytesField(3, routeQueryPolicy),
  ]);
  const ringHash = Buffer.concat([
    encodeVarintField(1, 1),
    encodeBytesField(2, encodeVarintField(1, 128)),
    encodeBytesField(3, encodeVarintField(1, 256)),
    encodeBytesField(6, consistentHashing),
  ]);
  const ringHashExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.ring_hash'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.ring_hash.v3.RingHash',
      ringHash,
    )),
  ]);
  const loadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, ringHashExtension));

  const clusterResource = Buffer.concat([
    encodeStringField(1, 'hashed-backend'),
    encodeVarintField(2, 0),
    encodeVarintField(6, 7),
    encodeBytesField(33, loadAssignment),
    encodeBytesField(36, protocolOptionsEntry),
    encodeBytesField(41, loadBalancingPolicy),
  ]);
  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.lbPolicy, 'RING_HASH');
  assert.deepEqual(cluster.ringHash, {
    minimumRingSize: 128,
    maximumRingSize: 256,
    hashFunction: 'XX_HASH',
  });
  assert.deepEqual(cluster.consistentHashing.hashPolicies, [
    { kind: 'query_parameter', name: 'route-id', terminal: true },
  ]);
  assert.deepEqual(cluster.upstreamHashPolicies, [
    { kind: 'header', name: 'x-route-key', terminal: true },
  ]);

  const maglev = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 101)),
    encodeBytesField(2, consistentHashing),
  ]);
  const maglevExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.maglev'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.maglev.v3.Maglev',
      maglev,
    )),
  ]);
  const maglevLoadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, maglevExtension));
  const maglevClusterResource = Buffer.concat([
    encodeStringField(1, 'maglev-backend'),
    encodeVarintField(2, 0),
    encodeVarintField(6, 7),
    encodeBytesField(33, Buffer.concat([
      encodeStringField(1, 'maglev-backend'),
      encodeBytesField(2, locality),
    ])),
    encodeBytesField(41, maglevLoadBalancingPolicy),
  ]);
  const maglevCluster = parseXdsCluster(decodeCluster(maglevClusterResource));
  assert.equal(maglevCluster.lbPolicy, 'MAGLEV');
  assert.deepEqual(maglevCluster.maglev, { tableSize: 101 });
  assert.deepEqual(maglevCluster.consistentHashing.hashPolicies, [
    { kind: 'query_parameter', name: 'route-id', terminal: true },
  ]);

  const roundRobinExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.round_robin'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
      Buffer.alloc(0),
    )),
  ]);
  const childPolicy = encodeBytesField(1, encodeBytesField(4, roundRobinExtension));
  const randomSubsetting = Buffer.concat([
    encodeBytesField(1, encodeVarintField(1, 3)),
    encodeBytesField(2, childPolicy),
  ]);
  const randomSubsettingExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.random_subsetting'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.random_subsetting.v3.RandomSubsetting',
      randomSubsetting,
    )),
  ]);
  const randomSubsettingLoadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, randomSubsettingExtension));
  const randomSubsettingCluster = parseXdsCluster(decodeCluster(Buffer.concat([
    encodeStringField(1, 'random-subsetting-backend'),
    encodeVarintField(2, 0),
    encodeVarintField(6, 7),
    encodeBytesField(33, Buffer.concat([
      encodeStringField(1, 'random-subsetting-backend'),
      encodeBytesField(2, locality),
    ])),
    encodeBytesField(41, randomSubsettingLoadBalancingPolicy),
  ])));
  assert.equal(randomSubsettingCluster.lbPolicyConfig.randomSubsetting.subsetSize, 3);
  assert.equal(randomSubsettingCluster.lbPolicyConfig.randomSubsetting.childPolicy.lbPolicy, 'ROUND_ROBIN');

  const pickFirstExtension = Buffer.concat([
    encodeStringField(1, 'envoy.load_balancing_policies.pick_first'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.load_balancing_policies.pick_first.v3.PickFirst',
      encodeVarintField(1, 1),
    )),
  ]);
  const pickFirstLoadBalancingPolicy = encodeBytesField(1, encodeBytesField(4, pickFirstExtension));
  const pickFirstCluster = parseXdsCluster(decodeCluster(Buffer.concat([
    encodeStringField(1, 'pick-first-backend'),
    encodeVarintField(2, 0),
    encodeVarintField(6, 7),
    encodeBytesField(33, Buffer.concat([
      encodeStringField(1, 'pick-first-backend'),
      encodeBytesField(2, locality),
    ])),
    encodeBytesField(41, pickFirstLoadBalancingPolicy),
  ])));
  assert.equal(pickFirstCluster.lbPolicy, 'PICK_FIRST');
  assert.deepEqual(pickFirstCluster.lbPolicyConfig.pickFirst, { shuffleAddressList: true });
});

test('decodes an ADS-backed CDS EDS cluster and its initial fetch timeout', () => {
  const configSource = Buffer.concat([
    encodeBytesField(3, Buffer.alloc(0)),
    encodeBytesField(4, encodeVarintField(1, 2)),
    encodeVarintField(6, 2),
  ]);
  const edsClusterConfig = Buffer.concat([
    encodeBytesField(1, configSource),
    encodeStringField(2, 'dynamic-backend-v1'),
  ]);
  const connectTimeout = encodeVarintField(1, 3);
  const clusterResource = Buffer.concat([
    encodeStringField(1, 'dynamic-backend'),
    encodeVarintField(2, 3),
    encodeBytesField(3, edsClusterConfig),
    encodeBytesField(4, connectTimeout),
  ]);

  const cluster = parseXdsCluster(decodeCluster(clusterResource));
  assert.equal(cluster.name, 'dynamic-backend');
  assert.equal(cluster.edsResourceName, 'dynamic-backend-v1');
  assert.equal(cluster.edsInitialFetchTimeoutMs, 2_000);
  assert.deepEqual(cluster.endpoints, []);
});

test('decodes a downstream TLS transport socket on an LDS Listener', () => {
  const certificate = encodeStringField(3, 'certificate-pem');
  const privateKey = encodeStringField(3, 'private-key-pem');
  const tlsCertificate = Buffer.concat([
    encodeBytesField(1, certificate),
    encodeBytesField(2, privateKey),
  ]);
  const commonTlsContext = Buffer.concat([
    encodeBytesField(1, Buffer.concat([
      encodeStringField(3, 'ECDHE-RSA-AES128-GCM-SHA256'),
      encodeStringField(4, 'P-384'),
      encodeStringField(5, 'rsa_pss_rsae_sha256'),
      encodeStringField(5, 'rsa_pkcs1_sha256'),
      encodeVarintField(6, 0),
    ])),
    encodeBytesField(2, tlsCertificate),
    encodeStringField(4, 'http/1.1'),
    encodeBytesField(8, Buffer.concat([
      encodeBytesField(1, Buffer.concat([
        encodeBytesField(1, encodeStringField(3, 'default-ca')),
        encodeStringField(2, 'a'.repeat(64)),
      ])),
      encodeBytesField(2, encodeStringField(1, 'dynamic-validation')),
    ])),
  ]);
  const downstreamTlsContext = Buffer.concat([
    encodeBytesField(1, commonTlsContext),
    encodeBytesField(3, encodeVarintField(1, 1)),
  ]);
  const transportSocket = Buffer.concat([
    encodeStringField(1, 'envoy.transport_sockets.tls'),
    encodeBytesField(2, encodeAny(
      'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext',
      downstreamTlsContext,
    )),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.tcp_proxy'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy',
      Buffer.concat([encodeStringField(1, 'dynamic-tcp'), encodeStringField(2, 'backend')]),
    )),
  ]);
  const filterChain = Buffer.concat([
    encodeBytesField(3, networkFilter),
    encodeBytesField(6, transportSocket),
  ]);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'dynamic-tls-listener'),
    encodeBytesField(2, encodeBytesField(1, Buffer.concat([
      encodeStringField(2, '127.0.0.1'),
      encodeVarintField(3, 0),
    ]))),
    encodeBytesField(3, filterChain),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  assert.equal(listener.name, 'dynamic-tls-listener');
  assert.equal(listener.mode, 'tcp');
  assert.deepEqual(listener.tls, {
    certificates: [{
      certificateChain: { kind: 'inline', value: Buffer.from('certificate-pem') },
      privateKey: { kind: 'inline', value: Buffer.from('private-key-pem') },
    }],
    fullScanCertsOnSniMismatch: false,
    requireSni: true,
    disableStatefulSessionResumption: false,
    disableStatelessSessionResumption: false,
    preferClientCiphers: false,
    cipherSuites: [
      'ECDHE-ECDSA-AES128-GCM-SHA256',
      'ECDHE-RSA-AES128-GCM-SHA256',
      'ECDHE-ECDSA-AES256-GCM-SHA384',
      'ECDHE-RSA-AES256-GCM-SHA384',
      'TLS_AES_128_GCM_SHA256',
      'TLS_AES_256_GCM_SHA384',
    ],
    ecdhCurves: ['P-256', 'P-384'],
    signatureAlgorithms: [
      'ecdsa_secp256r1_sha256',
      'rsa_pss_rsae_sha256',
      'rsa_pkcs1_sha256',
      'ecdsa_secp384r1_sha384',
      'rsa_pss_rsae_sha384',
      'rsa_pkcs1_sha384',
      'rsa_pss_rsae_sha512',
      'rsa_pkcs1_sha512',
    ],
    compliancePolicy: 'FIPS_202205',
    trustedCa: { kind: 'inline', value: Buffer.from('default-ca') },
    validationSecret: { name: 'dynamic-validation', source: 'static', initialFetchTimeoutMs: 15_000 },
    combinedValidationContext: true,
    verifyClientCertificate: true,
    verifyTrustChain: true,
    verifyCertificateHash: ['a'.repeat(64)],
    verifyCertificateSpki: [],
    matchSubjectAltNames: [],
    matchTypedSubjectAltNames: [],
    trustChainVerification: 'VERIFY_TRUST_CHAIN',
    requireClientCertificate: false,
    alpnProtocols: ['http/1.1'],
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.3',
  });
});

test('decodes RTDS runtime resources and validates required fields', () => {
  const resource = Buffer.concat([
    encodeStringField(1, 'runtime-v1'),
    encodeBytesField(2, Buffer.alloc(0)),
  ]);
  assert.deepEqual(decodeRuntime(resource), { name: 'runtime-v1', layer: {} });

  const enabledEntry = Buffer.concat([
    encodeStringField(1, 'enabled'),
    encodeBytesField(2, encodeVarintField(4, 1)),
  ]);
  const limitEntry = Buffer.concat([
    encodeStringField(1, 'limit'),
    encodeBytesField(2, encodeDoubleField(2, 5)),
  ]);
  const serviceStruct = Buffer.concat([
    encodeBytesField(1, enabledEntry),
    encodeBytesField(1, limitEntry),
  ]);
  const serviceEntry = Buffer.concat([
    encodeStringField(1, 'service'),
    encodeBytesField(2, encodeBytesField(5, serviceStruct)),
  ]);
  const nestedResource = Buffer.concat([
    encodeStringField(1, 'runtime-v1'),
    encodeBytesField(2, encodeBytesField(1, serviceEntry)),
  ]);
  assert.deepEqual(decodeRuntime(nestedResource), {
    name: 'runtime-v1',
    layer: { service: { enabled: true, limit: 5 } },
  });
  assert.throws(() => decodeRuntime(Buffer.alloc(0)), /Runtime\.name is required/);
  assert.throws(() => decodeRuntime(encodeStringField(1, 'runtime-v1')), /Runtime runtime-v1\.layer is required/);
});

test('encodes LRS requests and decodes management-selected reporting settings', () => {
  const request = encodeLoadStatsRequest({
    id: 'edge-a',
    cluster: 'storefront',
    clientFeatures: ['envoy.lb.does_not_support_overprovisioning'],
  }, [{
    clusterName: 'backend',
    clusterServiceName: 'backend-v1',
    loadReportIntervalMs: 1_250.5,
    localities: [{
      locality: { region: 'eu', zone: 'zone-a', subZone: 'rack-4' },
      priority: 2,
      totalSuccessfulRequests: 5,
      totalRequestsInProgress: 1,
      totalErrorRequests: 1,
      totalIssuedRequests: 7,
      endpoints: [{
        host: '127.0.0.1',
        port: 8080,
        totalSuccessfulRequests: 5,
        totalRequestsInProgress: 1,
        totalErrorRequests: 1,
        totalIssuedRequests: 7,
      }],
    }],
  }]);
  const node = Buffer.concat([
    encodeStringField(1, 'edge-a'),
    encodeStringField(2, 'storefront'),
    encodeStringField(10, 'envoy.lb.does_not_support_overprovisioning'),
    encodeStringField(10, 'envoy.lrs.supports_send_all_clusters'),
  ]);
  const locality = Buffer.concat([
    encodeStringField(1, 'eu'),
    encodeStringField(2, 'zone-a'),
    encodeStringField(3, 'rack-4'),
  ]);
  const address = encodeBytesField(1, encodeBytesField(1, Buffer.concat([
    encodeStringField(1, '127.0.0.1'),
    encodeVarintField(2, 8080),
  ])));
  const endpointStats = Buffer.concat([
    address,
    encodeVarintField(2, 5),
    encodeVarintField(3, 1),
    encodeVarintField(4, 1),
    encodeVarintField(7, 7),
  ]);
  const localityStats = Buffer.concat([
    encodeBytesField(1, locality),
    encodeVarintField(2, 5),
    encodeVarintField(3, 1),
    encodeVarintField(4, 1),
    encodeVarintField(6, 2),
    encodeBytesField(7, endpointStats),
    encodeVarintField(8, 7),
  ]);
  const interval = Buffer.concat([
    encodeVarintField(1, 1),
    encodeVarintField(2, 250_500_000),
  ]);
  const clusterStats = Buffer.concat([
    encodeStringField(1, 'backend'),
    encodeBytesField(2, localityStats),
    encodeBytesField(4, interval),
    encodeStringField(6, 'backend-v1'),
  ]);
  assert.deepEqual(request, Buffer.concat([
    encodeBytesField(1, node),
    encodeBytesField(2, clusterStats),
  ]));

  const response = decodeLoadStatsResponse(Buffer.concat([
    encodeStringField(1, 'backend'),
    encodeStringField(1, '\uFEFFmetrics'),
    encodeBytesField(2, interval),
    encodeVarintField(3, 1),
    encodeVarintField(4, 1),
    encodeStringField(99, 'future field'),
  ]));
  assert.deepEqual(response, {
    clusters: ['backend', '\uFEFFmetrics'],
    loadReportingIntervalMs: 1_250.5,
    reportEndpointGranularity: true,
    sendAllClusters: true,
  });
  assert.throws(() => decodeLoadStatsResponse(Buffer.alloc(0)), /load_reporting_interval is required/);
  assert.throws(() => decodeLoadStatsResponse(Buffer.concat([
    encodeBytesField(2, interval),
    encodeVarintField(3, 2),
  ])), /boolean fields must be 0 or 1/);
});

test('decodes static scoped routes from an LDS HCM', () => {
  const extractor = Buffer.concat([
    encodeStringField(1, 'x-tenant'),
    encodeStringField(2, ';'),
    encodeVarintField(3, 0),
  ]);
  const fragmentBuilder = encodeBytesField(1, extractor);
  const scopeKeyBuilder = encodeBytesField(1, fragmentBuilder);
  const keyFragment = encodeStringField(1, 'gold');
  const scopeKey = encodeBytesField(1, keyFragment);
  const routeConfiguration = encodeStringField(1, 'routes-gold');
  const scope = Buffer.concat([
    encodeStringField(1, 'gold'),
    encodeBytesField(3, scopeKey),
    encodeBytesField(5, routeConfiguration),
  ]);
  const scopedRoutes = Buffer.concat([
    encodeStringField(1, 'tenant-scopes'),
    encodeBytesField(2, scopeKeyBuilder),
    encodeBytesField(4, encodeBytesField(1, scope)),
  ]);
  const hcm = Buffer.concat([
    encodeVarintField(1, 1),
    encodeStringField(2, 'scoped-http'),
    encodeBytesField(5, encodeStringField(1, 'envoy.filters.http.router')),
    encodeBytesField(31, scopedRoutes),
  ]);
  const networkFilter = Buffer.concat([
    encodeStringField(1, 'envoy.filters.network.http_connection_manager'),
    encodeBytesField(4, encodeAny(
      'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
      hcm,
    )),
  ]);
  const socketAddress = Buffer.concat([
    encodeStringField(2, '127.0.0.1'),
    encodeVarintField(3, 0),
  ]);
  const listenerResource = Buffer.concat([
    encodeStringField(1, 'scoped-http-listener'),
    encodeBytesField(2, encodeBytesField(1, socketAddress)),
    encodeBytesField(3, encodeBytesField(3, networkFilter)),
  ]);

  const listener = parseXdsListener(decodeListener(listenerResource));
  assert.equal(listener.mode, 'http');
  assert.equal(listener.scopedRoutes.name, 'tenant-scopes');
  assert.deepEqual(listener.scopedRoutes.fragments[0], {
    headerName: 'x-tenant',
    elementSeparator: ';',
    extraction: { kind: 'index', index: 0 },
  });
  assert.deepEqual(listener.scopedRoutes.scopes[0].key, ['gold']);
  assert.equal(listener.scopedRoutes.scopes[0].routeConfiguration.name, 'routes-gold');
});

test('decodes and validates RouteConfiguration internal-only headers', () => {
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'internal-header-routes'),
    encodeStringField(3, 'X-Internal-Token'),
    encodeStringField(3, 'x-tenant-identity'),
  ]);
  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.internalOnlyHeaders, ['x-internal-token', 'x-tenant-identity']);
  assert.throws(() => parseXdsRouteConfiguration({
    name: 'invalid-internal-headers',
    internal_only_headers: ['invalid header'],
  }), /must be an HTTP header name/);
});

test('decodes HTTP route string filter-state matchers', () => {
  const filterStateMatcher = Buffer.concat([
    encodeStringField(1, 'tenant'),
    encodeBytesField(2, encodeStringField(1, 'blue')),
  ]);
  const routeMatch = Buffer.concat([
    encodeStringField(2, '/state'),
    encodeBytesField(16, filterStateMatcher),
  ]);
  const route = Buffer.concat([
    encodeBytesField(1, routeMatch),
    encodeBytesField(2, encodeStringField(1, 'backend')),
  ]);
  const virtualHost = Buffer.concat([
    encodeStringField(1, 'filter-state-vhost'),
    encodeStringField(2, 'api.example.test'),
    encodeBytesField(3, route),
  ]);
  const routeConfiguration = Buffer.concat([
    encodeStringField(1, 'filter-state-routes'),
    encodeBytesField(2, virtualHost),
  ]);
  const decoded = parseXdsRouteConfiguration(decodeRouteConfiguration(routeConfiguration));
  assert.deepEqual(decoded.virtualHosts[0].routes[0].match.filterState, [{
    key: 'tenant',
    matcher: { kind: 'exact', value: 'blue', ignoreCase: false },
  }]);
});

test('decodes RDS VHDS configuration and namespaced virtual-host resources', () => {
  const configSource = Buffer.concat([
    encodeBytesField(3, Buffer.alloc(0)),
    encodeVarintField(6, 2),
  ]);
  const routeConfiguration = decodeRouteConfiguration(Buffer.concat([
    encodeStringField(1, 'routes-vhds'),
    encodeBytesField(9, encodeBytesField(1, configSource)),
  ]));
  assert.deepEqual(routeConfiguration.vhds, { config_source: { ads: {}, resource_api_version: 'V3' } });
  assert.equal(parseXdsRouteConfiguration(routeConfiguration).vhdsEnabled, true);
  assert.equal(parseXdsRouteConfiguration({
    name: 'routes-vhds-timeout',
    vhds: { config_source: { ads: {}, resource_api_version: 'V3', initial_fetch_timeout: '0.040s' } },
  }).vhdsInitialFetchTimeoutMs, 40);

  const directRoute = Buffer.concat([
    encodeBytesField(1, encodeStringField(1, '/')),
    encodeBytesField(7, encodeVarintField(1, 200)),
  ]);
  const decodedHost = decodeVirtualHost(Buffer.concat([
    encodeStringField(1, 'routes-vhds/dynamic.example.test'),
    encodeStringField(2, 'dynamic.example.test'),
    encodeBytesField(3, directRoute),
  ]));
  const virtualHost = parseXdsVirtualHost(decodedHost, routeConfiguration);
  assert.equal(virtualHost.name, 'routes-vhds/dynamic.example.test');
  assert.deepEqual(virtualHost.domains, ['dynamic.example.test']);
  assert.equal(virtualHost.routes[0].action.kind, 'direct_response');
});

test('decodes empty Delta resources used to answer unresolved VHDS aliases', () => {
  const typeUrl = 'type.googleapis.com/envoy.config.route.v3.VirtualHost';
  const resource = Buffer.concat([
    encodeStringField(3, 'routes-vhds/unknown.example.test'),
  ]);
  const response = decodeDeltaDiscoveryResponse(Buffer.concat([
    encodeBytesField(2, resource),
    encodeStringField(4, typeUrl),
    encodeStringField(5, 'vhds-empty-1'),
  ]));
  assert.deepEqual(response.resources, [{
    name: 'routes-vhds/unknown.example.test',
    version: '',
    aliases: [],
  }]);
});
