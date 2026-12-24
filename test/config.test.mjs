import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createSecureContext } from 'node:tls';
import test from 'node:test';
import { ConfigurationError, normalizeBootstrap, parseBootstrap } from '../dist/config.js';
import { httpBootstrap, tcpBootstrap } from './fixtures.mjs';

function addTlsTransportSocket(bootstrap, commonTlsContext = {}) {
  bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket = {
    name: 'envoy.transport_sockets.tls',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext',
      common_tls_context: {
        tls_certificates: [{
          certificate_chain: { inline_string: 'test certificate' },
          private_key: { inline_string: 'test private key' },
        }],
        ...commonTlsContext,
      },
    },
  };
}

function corsPolicy(config) {
  return {
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy',
    ...config,
  };
}

function csrfPolicy(config) {
  return {
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy',
    ...config,
  };
}

function bodySizeLimitFilterConfig(config = {}) {
  return {
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit',
    ...config,
  };
}

function bufferPerRoute(maxRequestBytes) {
  return {
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute',
    buffer: { max_request_bytes: { value: maxRequestBytes } },
  };
}

function localRateLimitConfig(config = {}) {
  return {
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit',
    stat_prefix: 'local',
    ...config,
  };
}

function localRateLimitPerRoute(config = {}) {
  return localRateLimitConfig({
    token_bucket: { max_tokens: 2, fill_interval: '1s' },
    ...config,
  });
}

function httpRateLimitConfig(config = {}) {
  return {
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit',
    domain: 'api',
    rate_limit_service: {
      grpc_service: { envoy_grpc: { cluster_name: 'backend' } },
    },
    ...config,
  };
}

function httpFaultFilter(config) {
  return {
    name: 'envoy.filters.http.fault',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault',
      ...config,
    },
  };
}

function addCorsFilter(bootstrap, { disabled = false } = {}) {
  const manager = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  manager.http_filters.unshift({
    name: 'envoy.filters.http.cors',
    disabled,
    typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.cors.v3.Cors' },
  });
}

function configureUdpBootstrap(bootstrap, udpConfig = {}) {
  const listener = bootstrap.static_resources.listeners[0];
  listener.address.socket_address.protocol = 'UDP';
  delete listener.filter_chains;
  listener.listener_filters = [{
    name: 'envoy.filters.udp_listener.udp_proxy',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig',
      stat_prefix: 'datagram',
      cluster: 'backend',
      ...udpConfig,
    },
  }];
  return bootstrap;
}

function addUdpEcdsAdsConfig(bootstrap, apiType = 'GRPC') {
  const cluster = structuredClone(bootstrap.static_resources.clusters[0]);
  cluster.name = 'xds-control-plane';
  cluster.load_assignment.cluster_name = 'xds-control-plane';
  cluster.http2_protocol_options = {};
  bootstrap.static_resources.clusters.push(cluster);
  bootstrap.dynamic_resources = {
    ads_config: {
      api_type: apiType,
      grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }],
    },
  };
}

test('parses downstream TLS certificates, protocol limits, and ALPN', () => {
  const bootstrap = httpBootstrap(8080);
  addTlsTransportSocket(bootstrap, {
    tls_params: {
      tls_minimum_protocol_version: 'TLSv1_2',
      tls_maximum_protocol_version: 'TLSv1_3',
      cipher_suites: ['ECDHE-RSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES256-GCM-SHA384'],
      ecdh_curves: ['X25519', 'P-256'],
      signature_algorithms: ['rsa_pss_rsae_sha256', 'rsa_pkcs1_sha256'],
    },
    alpn_protocols: ['http/1.1'],
  });
  const tls = normalizeBootstrap(bootstrap).listeners[0].tls;
  assert.equal(tls.minVersion, 'TLSv1.2');
  assert.equal(tls.maxVersion, 'TLSv1.3');
  assert.deepEqual(tls.cipherSuites, ['ECDHE-RSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES256-GCM-SHA384']);
  assert.deepEqual(tls.ecdhCurves, ['X25519', 'P-256']);
  assert.deepEqual(tls.signatureAlgorithms, ['rsa_pss_rsae_sha256', 'rsa_pkcs1_sha256']);
  assert.deepEqual(tls.alpnProtocols, ['http/1.1']);
  assert.deepEqual(tls.certificates[0].certificateChain, { kind: 'inline', value: Buffer.from('test certificate') });
  assert.deepEqual(tls.certificates[0].privateKey, { kind: 'inline', value: Buffer.from('test private key') });

  const tlsAutomatic = httpBootstrap(8080);
  addTlsTransportSocket(tlsAutomatic, { tls_params: { tls_minimum_protocol_version: 'TLS_AUTO' } });
  assert.equal(normalizeBootstrap(tlsAutomatic).listeners[0].tls.minVersion, 'TLSv1.2');

  const unsupportedCurve = httpBootstrap(8080);
  addTlsTransportSocket(unsupportedCurve, { tls_params: { ecdh_curves: ['not-a-tls-group'] } });
  assert.throws(() => normalizeBootstrap(unsupportedCurve), /ecdh_curves contains a TLS group unsupported by the TLS runtime/);

  const combinedCurve = httpBootstrap(8080);
  addTlsTransportSocket(combinedCurve, { tls_params: { ecdh_curves: ['X25519:P-256'] } });
  assert.throws(() => normalizeBootstrap(combinedCurve), /must be a single TLS group name/);

  const unsupportedSignatureAlgorithm = httpBootstrap(8080);
  addTlsTransportSocket(unsupportedSignatureAlgorithm, { tls_params: { signature_algorithms: ['not-a-signature-algorithm'] } });
  assert.throws(() => normalizeBootstrap(unsupportedSignatureAlgorithm), /signature_algorithms contains a signature algorithm unsupported by the TLS runtime/);

  const combinedSignatureAlgorithm = httpBootstrap(8080);
  addTlsTransportSocket(combinedSignatureAlgorithm, {
    tls_params: { signature_algorithms: ['rsa_pss_rsae_sha256:rsa_pkcs1_sha256'] },
  });
  assert.throws(() => normalizeBootstrap(combinedSignatureAlgorithm), /must be a single TLS signature algorithm name/);

  const untrustedClient = httpBootstrap(8080);
  addTlsTransportSocket(untrustedClient, { validation_context: { trust_chain_verification: 'ACCEPT_UNTRUSTED' } });
  untrustedClient.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.require_client_certificate = true;
  const untrustedTls = normalizeBootstrap(untrustedClient).listeners[0].tls;
  assert.equal(untrustedTls.trustChainVerification, 'ACCEPT_UNTRUSTED');
  assert.equal(untrustedTls.verifyClientCertificate, false);
  assert.equal(untrustedTls.requireClientCertificate, true);

  const numericUntrustedClient = httpBootstrap(8080);
  addTlsTransportSocket(numericUntrustedClient, { validation_context: { trust_chain_verification: 1 } });
  assert.equal(normalizeBootstrap(numericUntrustedClient).listeners[0].tls.trustChainVerification, 'ACCEPT_UNTRUSTED');
});

test('parses combined downstream and upstream TLS validation contexts', () => {
  const downstreamBootstrap = httpBootstrap(8080);
  addTlsTransportSocket(downstreamBootstrap, {
    combined_validation_context: {
      default_validation_context: {
        trusted_ca: { inline_string: 'default-ca' },
        verify_certificate_hash: ['a'.repeat(64)],
        match_subject_alt_names: [{ prefix: 'client.' }],
      },
      validation_context_sds_secret_config: { name: 'downstream-validation' },
    },
  });
  downstreamBootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .require_client_certificate = true;
  downstreamBootstrap.static_resources.secrets = [
    { name: 'downstream-validation', validation_context: { trusted_ca: { inline_string: 'dynamic-ca' } } },
  ];
  const downstream = normalizeBootstrap(downstreamBootstrap).listeners[0].tls;
  assert.equal(downstream.combinedValidationContext, true);
  assert.equal(downstream.validationSecret.name, 'downstream-validation');
  assert.deepEqual(downstream.trustedCa, { kind: 'inline', value: Buffer.from('default-ca') });
  assert.deepEqual(downstream.verifyCertificateHash, ['a'.repeat(64)]);
  assert.deepEqual(downstream.matchSubjectAltNames, [{ kind: 'prefix', value: 'client.', ignoreCase: false }]);

  const upstreamBootstrap = httpBootstrap(8080);
  upstreamBootstrap.static_resources.clusters[0].transport_socket = {
    name: 'envoy.transport_sockets.tls',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext',
      common_tls_context: {
        combined_validation_context: {
          default_validation_context: {
            trusted_ca: { inline_string: 'default-upstream-ca' },
            verify_certificate_spki: [Buffer.alloc(32, 4).toString('base64')],
          },
          validation_context_sds_secret_config: { name: 'upstream-validation' },
        },
      },
    },
  };
  upstreamBootstrap.static_resources.secrets = [
    { name: 'upstream-validation', validation_context: { trusted_ca: { inline_string: 'dynamic-upstream-ca' } } },
  ];
  const upstream = normalizeBootstrap(upstreamBootstrap).clusters[0].upstreamTls;
  assert.equal(upstream.combinedValidationContext, true);
  assert.equal(upstream.validationSecret.name, 'upstream-validation');
  assert.deepEqual(upstream.trustedCa, { kind: 'inline', value: Buffer.from('default-upstream-ca') });
  assert.deepEqual(upstream.verifyCertificateSpki, [Buffer.alloc(32, 4).toString('base64')]);

  const missingDynamicValidation = structuredClone(downstreamBootstrap);
  delete missingDynamicValidation.static_resources.listeners[0].filter_chains[0].transport_socket
    .typed_config.common_tls_context.combined_validation_context.validation_context_sds_secret_config;
  assert.throws(() => normalizeBootstrap(missingDynamicValidation), /validation_context_sds_secret_config is required/);

  const conflictingValidationSources = structuredClone(downstreamBootstrap);
  conflictingValidationSources.static_resources.listeners[0].filter_chains[0].transport_socket
    .typed_config.common_tls_context.validation_context = {};
  assert.throws(() => normalizeBootstrap(conflictingValidationSources), /must select one validation context source/);
});

test('applies TLS compliance profiles after ordinary TLS parameters', () => {
  const makeBootstrap = (policy) => {
    const bootstrap = httpBootstrap(8080);
    addTlsTransportSocket(bootstrap, {
      tls_params: {
        tls_minimum_protocol_version: 'TLSv1_3',
        tls_maximum_protocol_version: 'TLSv1_3',
        cipher_suites: ['ECDHE-RSA-AES128-GCM-SHA256'],
        ecdh_curves: ['P-521'],
        signature_algorithms: ['ecdsa_secp521r1_sha512'],
        compliance_policies: [policy],
      },
    });
    bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.prefer_client_ciphers = true;
    return bootstrap;
  };

  const fipsTls = normalizeBootstrap(makeBootstrap('FIPS_202205')).listeners[0].tls;
  assert.equal(fipsTls.compliancePolicy, 'FIPS_202205');
  assert.equal(fipsTls.minVersion, 'TLSv1.2');
  assert.equal(fipsTls.maxVersion, 'TLSv1.3');
  assert.deepEqual(fipsTls.ecdhCurves, ['P-256', 'P-384']);
  assert.deepEqual(fipsTls.signatureAlgorithms, [
    'ecdsa_secp256r1_sha256',
    'rsa_pss_rsae_sha256',
    'rsa_pkcs1_sha256',
    'ecdsa_secp384r1_sha384',
    'rsa_pss_rsae_sha384',
    'rsa_pkcs1_sha384',
    'rsa_pss_rsae_sha512',
    'rsa_pkcs1_sha512',
  ]);
  assert.equal(fipsTls.preferClientCiphers, true);
  assert.ok(fipsTls.cipherSuites.includes('TLS_AES_128_GCM_SHA256'));

  const cnsa1Tls = normalizeBootstrap(makeBootstrap('CNSA1_202603')).listeners[0].tls;
  assert.equal(cnsa1Tls.compliancePolicy, 'CNSA1_202603');
  assert.equal(cnsa1Tls.minVersion, 'TLSv1.2');
  assert.equal(cnsa1Tls.maxVersion, 'TLSv1.3');
  let cnsa1MlkemAvailable = true;
  try {
    createSecureContext({
      minVersion: 'TLSv1.2',
      maxVersion: 'TLSv1.3',
      ciphers: 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:TLS_AES_256_GCM_SHA384',
      ecdhCurve: 'MLKEM1024:P-384',
      sigalgs: 'ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384',
    });
  } catch {
    cnsa1MlkemAvailable = false;
  }
  assert.deepEqual(cnsa1Tls.ecdhCurves, cnsa1MlkemAvailable ? ['MLKEM1024', 'P-384'] : ['P-384']);
  assert.deepEqual(cnsa1Tls.signatureAlgorithms, [
    'ecdsa_secp384r1_sha384',
    'rsa_pss_rsae_sha384',
    'rsa_pkcs1_sha384',
  ]);
  assert.equal(cnsa1Tls.preferClientCiphers, false);
  assert.deepEqual(cnsa1Tls.cipherSuites, [
    'ECDHE-ECDSA-AES256-GCM-SHA384',
    'ECDHE-RSA-AES256-GCM-SHA384',
    'TLS_AES_256_GCM_SHA384',
  ]);

  let cnsa2Available = true;
  try {
    createSecureContext({
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ciphers: 'TLS_AES_256_GCM_SHA384',
      ecdhCurve: 'MLKEM1024',
      sigalgs: 'ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384',
    });
  } catch {
    cnsa2Available = false;
  }
  if (cnsa2Available) {
    const cnsa2Tls = normalizeBootstrap(makeBootstrap('CNSA2_202603')).listeners[0].tls;
    assert.equal(cnsa2Tls.compliancePolicy, 'CNSA2_202603');
    assert.equal(cnsa2Tls.minVersion, 'TLSv1.3');
    assert.equal(cnsa2Tls.maxVersion, 'TLSv1.3');
    assert.deepEqual(cnsa2Tls.ecdhCurves, ['MLKEM1024']);
    assert.deepEqual(cnsa2Tls.cipherSuites, ['TLS_AES_256_GCM_SHA384']);
  } else {
    assert.throws(() => normalizeBootstrap(makeBootstrap('CNSA2_202603')), /requires TLS runtime support/);
  }

  const duplicatePolicies = makeBootstrap('FIPS_202205');
  duplicatePolicies.static_resources.listeners[0].filter_chains[0].transport_socket
    .typed_config.common_tls_context.tls_params.compliance_policies.push('CNSA1_202603');
  assert.throws(() => normalizeBootstrap(duplicatePolicies), /supports at most one TLS compliance policy/);

  const numericPolicy = makeBootstrap('FIPS_202205');
  const numericTlsParams = numericPolicy.static_resources.listeners[0].filter_chains[0]
    .transport_socket.typed_config.common_tls_context.tls_params;
  delete numericTlsParams.compliance_policies;
  numericTlsParams.compliance_policy = 0;
  assert.equal(normalizeBootstrap(numericPolicy).listeners[0].tls.compliancePolicy, 'FIPS_202205');

  const unknownPolicy = makeBootstrap('FIPS_202205');
  unknownPolicy.static_resources.listeners[0].filter_chains[0].transport_socket
    .typed_config.common_tls_context.tls_params.compliance_policies = ['UNKNOWN'];
  assert.throws(() => normalizeBootstrap(unknownPolicy), /must be FIPS_202205, CNSA2_202603, or CNSA1_202603/);
});

test('parses downstream TLS session timeout and resumption settings', () => {
  const bootstrap = httpBootstrap(8080);
  addTlsTransportSocket(bootstrap);
  const context = bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config;
  context.session_timeout = '2.999999999s';
  context.disable_stateful_session_resumption = true;
  context.disable_stateless_session_resumption = true;
  context.prefer_client_ciphers = true;

  const tls = normalizeBootstrap(bootstrap).listeners[0].tls;
  assert.equal(tls.sessionTimeoutSeconds, 2);
  assert.equal(tls.disableStatefulSessionResumption, true);
  assert.equal(tls.disableStatelessSessionResumption, true);
  assert.equal(tls.preferClientCiphers, true);
});

test('parses downstream TLS session ticket key rings and SDS references', () => {
  const key = Buffer.alloc(80, 23);
  const bootstrap = httpBootstrap(8080);
  addTlsTransportSocket(bootstrap);
  const typedConfig = bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config;
  typedConfig.session_ticket_keys = { keys: [{ inline_bytes: key.toString('base64') }] };

  const directTls = normalizeBootstrap(bootstrap).listeners[0].tls;
  assert.deepEqual(directTls.sessionTicketKeySources, [{ kind: 'inline', value: key }]);
  assert.equal(directTls.sessionTicketKeysSecret, undefined);

  const invalidOneof = structuredClone(bootstrap);
  invalidOneof.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .disable_stateless_session_resumption = false;
  assert.throws(() => normalizeBootstrap(invalidOneof), /may set only one of session_ticket_keys/);

  const emptyKeyRing = structuredClone(bootstrap);
  emptyKeyRing.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .session_ticket_keys.keys = [];
  assert.throws(() => normalizeBootstrap(emptyKeyRing), /keys must contain at least one key/);

  const invalidKey = structuredClone(bootstrap);
  invalidKey.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .session_ticket_keys.keys[0].inline_bytes = Buffer.alloc(79, 23).toString('base64');
  assert.throws(() => normalizeBootstrap(invalidKey), /must contain exactly 80 bytes/);

});

test('parses certificate and SPKI pins without adding a CA trust requirement', async () => {
  const certificate = new X509Certificate(await readFile(new URL('./fixtures/server.crt', import.meta.url)));
  const certificateHash = createHash('sha256').update(certificate.raw).digest('hex');
  const colonSeparatedCertificateHash = certificateHash.match(/.{2}/g).join(':').toUpperCase();
  const spkiHash = createHash('sha256')
    .update(certificate.publicKey.export({ type: 'spki', format: 'der' }))
    .digest('base64');
  const bootstrap = httpBootstrap(8080);
  addTlsTransportSocket(bootstrap, {
    validation_context: {
      verify_certificate_hash: [colonSeparatedCertificateHash],
      verify_certificate_spki: [spkiHash],
    },
  });
  const downstreamTls = normalizeBootstrap(bootstrap).listeners[0].tls;
  assert.equal(downstreamTls.verifyClientCertificate, true);
  assert.equal(downstreamTls.verifyTrustChain, false);
  assert.deepEqual(downstreamTls.verifyCertificateHash, [certificateHash]);
  assert.deepEqual(downstreamTls.verifyCertificateSpki, [spkiHash]);
  assert.deepEqual(downstreamTls.matchSubjectAltNames, []);
  assert.deepEqual(downstreamTls.matchTypedSubjectAltNames, []);

  const invalidHash = structuredClone(bootstrap);
  invalidHash.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .common_tls_context.validation_context.verify_certificate_hash = ['not-a-sha256-hash'];
  assert.throws(() => normalizeBootstrap(invalidHash), /hexadecimal SHA-256 certificate hash/);

  const invalidSpki = structuredClone(bootstrap);
  invalidSpki.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .common_tls_context.validation_context.verify_certificate_spki = ['not-a-base64-sha256-hash'];
  assert.throws(() => normalizeBootstrap(invalidSpki), /base64-encoded SHA-256 SPKI hash/);
});

test('parses typed and legacy SAN validation matchers', () => {
  const typedBootstrap = httpBootstrap(8080);
  addTlsTransportSocket(typedBootstrap, {
    validation_context: {
      match_subject_alt_names: [{ exact: 'legacy.example.test' }],
      match_typed_subject_alt_names: [
        { san_type: 'DNS', matcher: { exact: 'api.example.test' } },
        { san_type: 5, oid: '1.3.6.1.4.1.311.20.2.3', matcher: { prefix: 'proxy@' } },
      ],
    },
  });
  const typedTls = normalizeBootstrap(typedBootstrap).listeners[0].tls;
  assert.equal(typedTls.verifyClientCertificate, true);
  assert.equal(typedTls.verifyTrustChain, false);
  assert.deepEqual(typedTls.matchSubjectAltNames, []);
  assert.deepEqual(typedTls.matchTypedSubjectAltNames, [
    { sanType: 'DNS', matcher: { kind: 'exact', value: 'api.example.test', ignoreCase: false } },
    {
      sanType: 'OTHER_NAME',
      matcher: { kind: 'prefix', value: 'proxy@', ignoreCase: false },
      oid: '1.3.6.1.4.1.311.20.2.3',
    },
  ]);

  const legacyBootstrap = httpBootstrap(8080);
  addTlsTransportSocket(legacyBootstrap, {
    validation_context: { match_subject_alt_names: [{ exact: 'legacy.example.test' }] },
  });
  const legacyTls = normalizeBootstrap(legacyBootstrap).listeners[0].tls;
  assert.deepEqual(legacyTls.matchSubjectAltNames, [
    { kind: 'exact', value: 'legacy.example.test', ignoreCase: false },
  ]);
  assert.deepEqual(legacyTls.matchTypedSubjectAltNames, []);

  const invalidOid = httpBootstrap(8080);
  addTlsTransportSocket(invalidOid, {
    validation_context: {
      match_typed_subject_alt_names: [{ san_type: 'OTHER_NAME', oid: 'not-an-oid', matcher: { exact: 'value' } }],
    },
  });
  assert.throws(() => normalizeBootstrap(invalidOid), /valid dotted object identifier/);
});

test('validates downstream TLS options with explicit error messages', () => {
  const cases = [
    ['missing TLS extension name', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.name = 'custom.tls'; }, /transport_socket\.name must be envoy\.transport_sockets\.tls/],
    ['missing certificate', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.common_tls_context.tls_certificates = []; }, /must provide one TLS certificate or SDS certificate reference/],
    ['HTTP/2 ALPN on HTTP/1 listener', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.common_tls_context.alpn_protocols = ['h2']; }, /ALPN protocols must be supported by the configured HTTP connection manager codec/],
    ['unknown trust-chain verification', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.common_tls_context.validation_context = { trust_chain_verification: 'UNKNOWN' }; }, /must be VERIFY_TRUST_CHAIN or ACCEPT_UNTRUSTED/],
    ['reversed protocol bounds', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.common_tls_context.tls_params = { tls_minimum_protocol_version: 'TLSv1_3', tls_maximum_protocol_version: 'TLSv1_2' }; }, /minimum_protocol_version must not exceed/],
    ['unsupported cipher suite', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.common_tls_context.tls_params = { cipher_suites: ['TLS_FAKE_CIPHER'] }; }, /cipher suite TLS_FAKE_CIPHER is unsupported by the TLS runtime/],
    ['session timeout beyond protobuf bounds', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.session_timeout = '4294967296s'; }, /session_timeout must be less than 4294967296 seconds/],
    ['session timeout above runtime range', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.session_timeout = '2147483648s'; }, /session_timeout supports up to 2147483647 seconds in this TLS runtime/],
    ['unknown TLS context field', (bootstrap) => { bootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.common_tls_context.unrecognized_setting = true; }, /common_tls_context\.unrecognized_setting is not a field/],
  ];

  for (const [name, update, error] of cases) {
    const bootstrap = httpBootstrap(8080);
    addTlsTransportSocket(bootstrap);
    update(bootstrap);
    assert.throws(() => normalizeBootstrap(bootstrap), error, name);
  }

  const environmentBackedPrivateKey = httpBootstrap(8080);
  addTlsTransportSocket(environmentBackedPrivateKey);
  environmentBackedPrivateKey.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .common_tls_context.tls_certificates[0].private_key = { environment_variable: 'TLS_KEY' };
  assert.deepEqual(
    normalizeBootstrap(environmentBackedPrivateKey).listeners[0].tls.certificates[0].privateKey,
    { kind: 'environment_variable', name: 'TLS_KEY' },
  );

  const requiredSni = httpBootstrap(8080);
  addTlsTransportSocket(requiredSni);
  requiredSni.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.require_sni = true;
  assert.equal(normalizeBootstrap(requiredSni).listeners[0].tls.requireSni, true);

  const multipleCertificates = httpBootstrap(8080);
  addTlsTransportSocket(multipleCertificates);
  multipleCertificates.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .common_tls_context.tls_certificates.push({
      certificate_chain: { inline_string: 'second certificate' },
      private_key: { inline_string: 'second private key' },
    });
  assert.equal(normalizeBootstrap(multipleCertificates).listeners[0].tls.certificates.length, 2);

  const fullScanCertificates = httpBootstrap(8080);
  addTlsTransportSocket(fullScanCertificates);
  fullScanCertificates.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config
    .full_scan_certs_on_sni_mismatch = { value: true };
  assert.equal(normalizeBootstrap(fullScanCertificates).listeners[0].tls.fullScanCertsOnSniMismatch, true);

  const tcp = tcpBootstrap(8080);
  addTlsTransportSocket(tcp, { alpn_protocols: ['h2', 'envoy-test'] });
  assert.deepEqual(normalizeBootstrap(tcp).listeners[0].tls.alpnProtocols, ['h2', 'envoy-test']);

  const mutualTls = httpBootstrap(8080);
  addTlsTransportSocket(mutualTls);
  mutualTls.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config.require_client_certificate = true;
  assert.equal(normalizeBootstrap(mutualTls).listeners[0].tls.requireClientCertificate, true);
});

test('loads static SDS secrets and resolves static and ADS TLS references', () => {
  const staticBootstrap = httpBootstrap(8080);
  addTlsTransportSocket(staticBootstrap);
  const typedConfig = staticBootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config;
  typedConfig.common_tls_context.tls_certificates = [];
  typedConfig.common_tls_context.tls_certificate_sds_secret_configs = [
    { name: 'server-cert' },
    { name: 'server-cert-2' },
  ];
  typedConfig.common_tls_context.validation_context_sds_secret_config = { name: 'trusted-roots' };
  typedConfig.session_ticket_keys_sds_secret_config = { name: 'ticket-keys' };
  staticBootstrap.static_resources.secrets = [
    {
      name: 'server-cert',
      tls_certificate: {
        certificate_chain: { inline_string: 'certificate' },
        private_key: { inline_string: 'private-key' },
      },
    },
    {
      name: 'server-cert-2',
      tls_certificate: {
        certificate_chain: { inline_string: 'certificate-2' },
        private_key: { inline_string: 'private-key-2' },
      },
    },
    { name: 'trusted-roots', validation_context: { trusted_ca: { inline_string: 'trusted-ca' } } },
    { name: 'ticket-keys', session_ticket_keys: { keys: [{ inline_bytes: Buffer.alloc(80, 1).toString('base64') }] } },
    { name: 'generic', generic_secret: { secrets: { 'shared-key': { inline_string: 'shared-value' } } } },
  ];

  const staticConfig = normalizeBootstrap(staticBootstrap);
  assert.deepEqual(staticConfig.listeners[0].tls.certificates.map(({ certificateSecret }) => certificateSecret.name), [
    'server-cert',
    'server-cert-2',
  ]);
  assert.ok(staticConfig.listeners[0].tls.certificates.every(({ certificateSecret }) => certificateSecret.source === 'static'));
  assert.equal(staticConfig.listeners[0].tls.validationSecret.name, 'trusted-roots');
  assert.equal(staticConfig.listeners[0].tls.sessionTicketKeysSecret.name, 'ticket-keys');
  assert.equal(staticConfig.listeners[0].tls.verifyClientCertificate, true);
  assert.deepEqual(staticConfig.staticSecrets.map(({ kind }) => kind), [
    'tls_certificate',
    'tls_certificate',
    'validation_context',
    'session_ticket_keys',
    'generic_secret',
  ]);

  const untrustedSecretBootstrap = structuredClone(staticBootstrap);
  untrustedSecretBootstrap.static_resources.secrets.find(({ name }) => name === 'trusted-roots').validation_context = {
    trust_chain_verification: 'ACCEPT_UNTRUSTED',
  };
  assert.equal(
    normalizeBootstrap(untrustedSecretBootstrap).staticSecrets.find(({ name }) => name === 'trusted-roots').trustChainVerification,
    'ACCEPT_UNTRUSTED',
  );

  const missing = structuredClone(staticBootstrap);
  missing.static_resources.secrets = missing.static_resources.secrets.filter(({ name }) => name !== 'trusted-roots');
  assert.throws(() => normalizeBootstrap(missing), /static SDS secret trusted-roots is not defined/);

  const dynamicBootstrap = httpBootstrap(8080);
  addTlsTransportSocket(dynamicBootstrap);
  const dynamicConfig = dynamicBootstrap.static_resources.listeners[0].filter_chains[0].transport_socket.typed_config;
  dynamicConfig.common_tls_context.tls_certificates = [];
  dynamicConfig.common_tls_context.tls_certificate_sds_secret_configs = [
    {
      name: 'server-cert',
      sds_config: { ads: {}, initial_fetch_timeout: '1.25s', resource_api_version: 'V3' },
    },
    {
      name: 'server-cert-2',
      sds_config: { ads: {}, initial_fetch_timeout: '2s', resource_api_version: 'V3' },
    },
  ];
  dynamicConfig.session_ticket_keys_sds_secret_config = {
    name: 'ticket-keys',
    sds_config: { ads: {}, initial_fetch_timeout: '3s', resource_api_version: 'V3' },
  };
  dynamicBootstrap.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } } }] }],
    },
  });
  dynamicBootstrap.dynamic_resources = {
    ads_config: {
      api_type: 'GRPC',
      grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }],
      transport_api_version: 'V3',
    },
  };
  const adsConfig = normalizeBootstrap(dynamicBootstrap);
  assert.deepEqual(adsConfig.listeners[0].tls.certificates.map(({ certificateSecret }) => certificateSecret.name), [
    'server-cert',
    'server-cert-2',
  ]);
  assert.ok(adsConfig.listeners[0].tls.certificates.every(({ certificateSecret }) => certificateSecret.source === 'ads'));
  assert.equal(adsConfig.listeners[0].tls.sessionTicketKeysSecret.source, 'ads');
  assert.equal(adsConfig.listeners[0].tls.sessionTicketKeysSecret.initialFetchTimeoutMs, 3_000);
  assert.deepEqual(adsConfig.listeners[0].tls.certificates.map(({ certificateSecret }) => certificateSecret.initialFetchTimeoutMs), [1250, 2_000]);
  assert.equal(adsConfig.xdsAds.clusterName, 'xds-control-plane');

  const missingAds = structuredClone(dynamicBootstrap);
  delete missingAds.dynamic_resources;
  assert.throws(() => normalizeBootstrap(missingAds), /SDS TLS secrets require bootstrap\.dynamic_resources\.ads_config/);
});

test('normalizes HTTP/2 downstream codec settings and Envoy defaults', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.codec_type = 'AUTO';
  hcm.http2_protocol_options = {
    hpack_table_size: { value: 8192 },
    max_concurrent_streams: 200,
    initial_stream_window_size: 2_097_152,
    initial_connection_window_size: 4_194_304,
  };
  addTlsTransportSocket(bootstrap, { alpn_protocols: ['h2', 'http/1.1'] });

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(normalized.codecType, 'AUTO');
  assert.deepEqual(normalized.http2ProtocolOptions, {
    hpackTableSize: 8192,
    maxConcurrentStreams: 200,
    initialStreamWindowSize: 2_097_152,
    initialConnectionWindowSize: 4_194_304,
    allowConnect: false,
  });

  const defaults = httpBootstrap(8080);
  const defaultHcm = defaults.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  delete defaultHcm.codec_type;
  const defaultListener = normalizeBootstrap(defaults).listeners[0];
  assert.equal(defaultListener.codecType, 'AUTO');
  assert.deepEqual(defaultListener.http2ProtocolOptions, {
    hpackTableSize: 4096,
    maxConcurrentStreams: 1024,
    initialStreamWindowSize: 16 * 1024 * 1024,
    initialConnectionWindowSize: 24 * 1024 * 1024,
    allowConnect: false,
  });
});

test('validates HTTP/2 codec requirements and protocol settings', () => {
  const http2WithoutTls = httpBootstrap(8080);
  http2WithoutTls.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.codec_type = 'HTTP2';
  assert.equal(normalizeBootstrap(http2WithoutTls).listeners[0].codecType, 'HTTP2');

  const http2SettingsWithoutTls = httpBootstrap(8080);
  const h2cHcm = http2SettingsWithoutTls.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  h2cHcm.codec_type = 'AUTO';
  h2cHcm.http2_protocol_options = {
    max_concurrent_streams: 100,
  };
  assert.equal(normalizeBootstrap(http2SettingsWithoutTls).listeners[0].http2ProtocolOptions.maxConcurrentStreams, 100);

  const http1WithHttp2Settings = httpBootstrap(8080);
  http1WithHttp2Settings.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.codec_type = 'HTTP1';
  http1WithHttp2Settings.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http2_protocol_options = {
    max_concurrent_streams: 100,
  };
  assert.throws(() => normalizeBootstrap(http1WithHttp2Settings), /http2_protocol_options requires an AUTO or HTTP2 codec/);

  const explicitDefaults = httpBootstrap(8080);
  explicitDefaults.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http2_protocol_options = {
    allow_connect: false,
    allow_metadata: false,
    disallow_obs_text: false,
    custom_settings_parameters: [],
  };
  assert.doesNotThrow(() => normalizeBootstrap(explicitDefaults));

  const enabledConnectOption = httpBootstrap(8080);
  const enabledH2ConnectionManager = enabledConnectOption.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  enabledH2ConnectionManager.codec_type = 'HTTP2';
  enabledH2ConnectionManager.http2_protocol_options = {
    allow_connect: true,
  };
  assert.equal(normalizeBootstrap(enabledConnectOption).listeners[0].http2ProtocolOptions.allowConnect, true);

  const http1AllowConnect = httpBootstrap(8080);
  http1AllowConnect.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.codec_type = 'HTTP1';
  http1AllowConnect.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http2_protocol_options = {
    allow_connect: true,
  };
  assert.throws(() => normalizeBootstrap(http1AllowConnect), /http2_protocol_options requires an AUTO or HTTP2 codec/);

  for (const [name, value, error] of [
    ['non-boolean extended CONNECT setting', { allow_connect: 'true' }, /allow_connect must be a boolean/],
    ['unsupported frame limit', { max_outbound_frames: 100 }, /max_outbound_frames requires its HTTP\/2 connection behavior/],
    ['too-small stream window', { initial_stream_window_size: 65534 }, /initial_stream_window_size must be an integer from 65535/],
    ['zero concurrent streams', { max_concurrent_streams: 0 }, /max_concurrent_streams must be an integer from 1/],
    ['unknown option', { misspelled_setting: 1 }, /misspelled_setting is not a field in the Envoy v1\.40\.2 http2ProtocolOptions schema/],
  ]) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http2_protocol_options = value;
    assert.throws(() => normalizeBootstrap(bootstrap), error, name);
  }

  const http3 = httpBootstrap(8080);
  http3.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.codec_type = 3;
  assert.throws(() => normalizeBootstrap(http3), /codec_type HTTP3 requires HTTP\/3 support/);
});

test('parses Envoy listener filter-chain criteria and the TLS inspector', () => {
  const bootstrap = httpBootstrap(8080);
  const listener = bootstrap.static_resources.listeners[0];
  listener.filter_chains[0].filter_chain_match = {
    destination_port: 8443,
    prefix_ranges: [{ address_prefix: '127.0.0.0', prefix_len: 8 }],
    server_names: ['*.example.test'],
    transport_protocol: 'tls',
    application_protocols: ['http/1.1'],
    direct_source_prefix_ranges: [{ address_prefix: '192.0.2.0', prefix_len: 24 }],
    source_type: 'EXTERNAL',
    source_prefix_ranges: [{ address_prefix: '198.51.100.0', prefix_len: 24 }],
    source_ports: [443],
  };
  addTlsTransportSocket(bootstrap);
  listener.listener_filters = [{
    name: 'envoy.filters.listener.proxy_protocol',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol',
      allow_requests_without_proxy_protocol: true,
      disallowed_versions: ['V1'],
      pass_through_tlvs: { match_type: 'INCLUDE', tlv_type: [224, 225] },
    },
  }, {
    name: 'envoy.filters.listener.tls_inspector',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector',
      max_client_hello_size: 4096,
    },
  }];
  listener.listener_filters_timeout = '2s';
  const defaultFilterChain = structuredClone(listener.filter_chains[0]);
  delete defaultFilterChain.filter_chain_match;
  listener.default_filter_chain = defaultFilterChain;

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(normalized.filterChains.length, 1);
  assert.equal(normalized.defaultFilterChain.mode, 'http');
  assert.deepEqual(normalized.filterChains[0].filterChainMatch, {
    destinationPort: 8443,
    destinationPrefixes: [{ addressPrefix: '127.0.0.0', prefixLength: 8 }],
    serverNames: ['*.example.test'],
    transportProtocol: 'tls',
    applicationProtocols: ['http/1.1'],
    directSourcePrefixes: [{ addressPrefix: '192.0.2.0', prefixLength: 24 }],
    sourceType: 'EXTERNAL',
    sourcePrefixes: [{ addressPrefix: '198.51.100.0', prefixLength: 24 }],
    sourcePorts: [443],
  });
  assert.deepEqual(normalized.tlsInspector, {
    maxClientHelloSize: 4096,
    closeConnectionOnClientHelloParsingErrors: false,
  });
  assert.deepEqual(normalized.proxyProtocol, {
    allowRequestsWithoutProxyProtocol: true,
    disallowedVersions: ['V1'],
    passThroughTlvs: { matchType: 'INCLUDE', tlvTypes: [224, 225] },
  });
  assert.equal(normalized.listenerFilters.timeoutMs, 2_000);
});

test('validates filter-chain matching requirements and homogeneous listener chains', () => {
  const cases = [
    ['missing TLS inspector', (bootstrap) => {
      bootstrap.static_resources.listeners[0].filter_chains[0].filter_chain_match = { server_names: ['api.example.test'] };
      addTlsTransportSocket(bootstrap);
    }, /listener_filters must include the TLS inspector/],
    ['unsupported TLS-inspector fingerprinting', (bootstrap) => {
      bootstrap.static_resources.listeners[0].listener_filters = [{
        name: 'envoy.filters.listener.tls_inspector',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector',
          enable_ja3_fingerprinting: true,
        },
      }];
    }, /enable_ja3_fingerprinting requires TLS fingerprint state/],
    ['all PROXY versions disallowed', (bootstrap) => {
      bootstrap.static_resources.listeners[0].listener_filters = [{
        name: 'envoy.filters.listener.proxy_protocol',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol',
          disallowed_versions: ['V1', 'V2'],
        },
      }];
    }, /must allow at least one PROXY protocol version/],
    ['PROXY filter after TLS inspector', (bootstrap) => {
      bootstrap.static_resources.listeners[0].listener_filters = [{
        name: 'envoy.filters.listener.tls_inspector',
        typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector' },
      }, {
        name: 'envoy.filters.listener.proxy_protocol',
        typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol' },
      }];
    }, /must place the PROXY protocol filter before the TLS inspector/],
    ['invalid filter-chain CIDR', (bootstrap) => {
      bootstrap.static_resources.listeners[0].filter_chains[0].filter_chain_match = {
        source_prefix_ranges: [{ address_prefix: '192.0.2.1', prefix_len: 33 }],
      };
    }, /prefix_len must be between 0 and 32/],
    ['partial server-name wildcard', (bootstrap) => {
      bootstrap.static_resources.listeners[0].filter_chains[0].filter_chain_match = { server_names: ['api.*.example.test'] };
      bootstrap.static_resources.listeners[0].listener_filters = [{
        name: 'envoy.filters.listener.tls_inspector',
        typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector' },
      }];
    }, /must be an exact name or a complete leftmost wildcard/],
    ['duplicate filter-chain match', (bootstrap) => {
      const listener = bootstrap.static_resources.listeners[0];
      listener.filter_chains[0].filter_chain_match = {
        prefix_ranges: [
          { address_prefix: '127.0.0.0', prefix_len: 8 },
          { address_prefix: '192.0.2.0', prefix_len: 24 },
        ],
      };
      const duplicate = structuredClone(listener.filter_chains[0]);
      duplicate.filter_chain_match.prefix_ranges.reverse();
      listener.filter_chains.push(duplicate);
    }, /contains duplicate filter_chain_match rules/],
  ];

  for (const [name, update, error] of cases) {
    const bootstrap = httpBootstrap(8080);
    update(bootstrap);
    assert.throws(() => normalizeBootstrap(bootstrap), error, name);
  }

  const mixedNetworkFilters = httpBootstrap(8080);
  mixedNetworkFilters.static_resources.listeners[0].filter_chains.push(
    structuredClone(tcpBootstrap(8080).static_resources.listeners[0].filter_chains[0]),
  );
  assert.throws(() => normalizeBootstrap(mixedNetworkFilters), /one network-filter type per listener/);

  const mixedTransportSecurity = httpBootstrap(8080);
  mixedTransportSecurity.static_resources.listeners[0].filter_chains.push(
    structuredClone(mixedTransportSecurity.static_resources.listeners[0].filter_chains[0]),
  );
  addTlsTransportSocket(mixedTransportSecurity);
  assert.throws(() => normalizeBootstrap(mixedTransportSecurity), /one transport-security mode per listener/);

  const defaultWithMatch = httpBootstrap(8080);
  defaultWithMatch.static_resources.listeners[0].default_filter_chain = structuredClone(
    defaultWithMatch.static_resources.listeners[0].filter_chains[0],
  );
  defaultWithMatch.static_resources.listeners[0].default_filter_chain.filter_chain_match = {};
  assert.throws(() => normalizeBootstrap(defaultWithMatch), /filter_chain_match must be omitted on the default filter chain/);
});

test('parses UDP proxy listener settings and datagram size limits', () => {
  const bootstrap = configureUdpBootstrap(tcpBootstrap(9000), {
    idle_timeout: '2.5s',
    use_per_packet_load_balancing: true,
    hash_policies: [{ key: 'call-session' }],
    upstream_socket_config: { max_rx_datagram_size: { value: 4096 }, prefer_gro: true },
  });
  bootstrap.static_resources.listeners[0].udp_listener_config = {
    downstream_socket_config: { max_rx_datagram_size: { value: 8192 } },
  };
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.mode, 'udp');
  assert.deepEqual(listener.address, { kind: 'socket_address', host: '127.0.0.1', port: 0, protocol: 'UDP' });
  assert.deepEqual(listener.udpProxy, {
    statPrefix: 'datagram',
    cluster: 'backend',
    idleTimeoutMs: 2_500,
    useOriginalSrcIp: false,
    usePerPacketLoadBalancing: true,
    flushAccessLogOnTunnelConnected: false,
    sessionFilters: [],
    upstreamMaxRxDatagramSize: 4_096,
    hashPolicy: { kind: 'key', key: 'call-session' },
  });
  assert.equal(listener.downstreamMaxRxDatagramSize, 8_192);

  const defaults = normalizeBootstrap(configureUdpBootstrap(tcpBootstrap(9000))).listeners[0];
  assert.equal(defaults.udpProxy.idleTimeoutMs, 60_000);
  assert.equal(defaults.udpProxy.useOriginalSrcIp, false);
  assert.equal(defaults.udpProxy.usePerPacketLoadBalancing, false);
  assert.equal(defaults.udpProxy.flushAccessLogOnTunnelConnected, false);
  assert.deepEqual(defaults.udpProxy.sessionFilters, []);
  assert.equal(defaults.udpProxy.upstreamMaxRxDatagramSize, 1_500);
  assert.equal(defaults.downstreamMaxRxDatagramSize, 1_500);
});

test('parses the UDP original source address setting', () => {
  const bootstrap = configureUdpBootstrap(tcpBootstrap(9000), { use_original_src_ip: true });
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.udpProxy.useOriginalSrcIp, true);
});

test('validates UDP proxy filter identity, routing, and supported options', () => {
  const cases = [
    ['missing UDP proxy filter', (bootstrap) => { delete bootstrap.static_resources.listeners[0].listener_filters; }, /must contain one UDP proxy listener filter/],
    ['unknown UDP listener filter', (bootstrap) => { bootstrap.static_resources.listeners[0].listener_filters[0].name = 'envoy.filters.listener.tls_inspector'; }, /must identify the UDP proxy listener filter/],
    ['matcher routing', (bootstrap) => { const config = bootstrap.static_resources.listeners[0].listener_filters[0].typed_config; delete config.cluster; config.matcher = {}; }, /matcher requires UDP matcher routing/],
    ['multiple hash policies', (bootstrap) => { bootstrap.static_resources.listeners[0].listener_filters[0].typed_config.hash_policies = [{ source_ip: true }, { key: 'second' }]; }, /supports one UDP proxy hash policy/],
    ['false source-IP hash policy', (bootstrap) => { bootstrap.static_resources.listeners[0].listener_filters[0].typed_config.hash_policies = [{ source_ip: false }]; }, /source_ip must be true/],
    ['unknown UDP session filter', (bootstrap) => { bootstrap.static_resources.listeners[0].listener_filters[0].typed_config.session_filters = [{ name: 'test', typed_config: { '@type': 'type.googleapis.com/test.FilterConfig' } }]; }, /uses an unsupported UDP session filter test/],
  ];
  for (const [name, update, error] of cases) {
    const bootstrap = configureUdpBootstrap(tcpBootstrap(9000));
    update(bootstrap);
    assert.throws(() => normalizeBootstrap(bootstrap), error, name);
  }

  const tlsUpstream = configureUdpBootstrap(tcpBootstrap(9000));
  tlsUpstream.static_resources.clusters[0].transport_socket = {
    name: 'envoy.transport_sockets.tls',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext',
      sni: 'backend.example.test',
    },
  };
  assert.throws(() => normalizeBootstrap(tlsUpstream), /UDP proxy cluster backend requires datagram transport without upstream TLS/);

  const pipeEndpoint = configureUdpBootstrap(tcpBootstrap(9000));
  pipeEndpoint.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint.address = {
    pipe: { path: '/tmp/backend.sock' },
  };
  assert.throws(() => normalizeBootstrap(pipeEndpoint), /UDP proxy cluster backend requires socket-address endpoints/);
});

test('parses static HTTP capsule filters and UDP-over-HTTP/2 tunnel settings', () => {
  const bootstrap = configureUdpBootstrap(tcpBootstrap(9000), {
    session_filters: [{
      name: 'envoy.filters.udp.session.http_capsule',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.http_capsule.v3.FilterConfig',
      },
    }],
    tunneling_config: {
      proxy_host: 'proxy.example.test',
      proxy_port: { value: 8443 },
      target_host: 'dns.example.test',
      default_target_port: 53,
      formatters: [
        {
          name: 'envoy.formatter.file_content',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.formatter.file_content.v3.FileContent',
          },
        },
        {
          name: 'envoy.formatter.req_without_query',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery',
          },
        },
        {
          name: 'envoy.formatter.metadata',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.formatter.metadata.v3.Metadata',
          },
        },
        {
          name: 'envoy.formatter.generic_secret',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.formatter.generic_secret.v3.GenericSecret',
            secret_configs: { token: { name: 'udp-tunnel-token' } },
          },
        },
      ],
      retry_options: {
        max_connect_attempts: { value: 3 },
        backoff_options: { base_interval: '0.01s', max_interval: '1s' },
      },
      headers_to_add: [
        { header: { key: 'x-downstream', value: '%DOWNSTREAM_REMOTE_ADDRESS%' } },
        { header: { key: 'x-file-content', value: '%FILE_CONTENT(/tmp/udp-tunnel-config)%' } },
        { header: { key: 'x-request-path', value: '%REQ_WITHOUT_QUERY(:path)%' } },
        { header: { key: 'x-tunnel-token', value: '%SECRET(token)%' } },
      ],
      buffer_options: {
        max_buffered_datagrams: { value: 8 },
        max_buffered_bytes: { value: 2048 },
      },
      propagate_response_headers: true,
      propagate_response_trailers: true,
    },
    access_log_options: { flush_access_log_on_tunnel_connected: true },
  });
  bootstrap.static_resources.secrets = [{
    name: 'udp-tunnel-token',
    generic_secret: { secret: { inline_string: 'static-udp-token' } },
  }];
  bootstrap.static_resources.clusters[0].http2_protocol_options = { allow_connect: true };
  const udpProxy = normalizeBootstrap(bootstrap).listeners[0].udpProxy;
  assert.deepEqual(udpProxy.sessionFilters, [{ kind: 'http_capsule' }]);
  assert.equal(udpProxy.flushAccessLogOnTunnelConnected, true);
  assert.deepEqual(udpProxy.tunnelingConfig, {
    proxyHost: 'proxy.example.test',
    proxyPort: 8443,
    targetHost: 'dns.example.test',
    defaultTargetPort: 53,
    formatters: [
      'envoy.formatter.file_content',
      'envoy.formatter.req_without_query',
      'envoy.formatter.metadata',
      'envoy.formatter.generic_secret',
    ],
    celFormatterConfig: {
      enableStringConversion: false,
      enableStringConcat: false,
      enableStringFunctions: false,
    },
    genericSecretConfigs: {
      token: { name: 'udp-tunnel-token', source: 'static', initialFetchTimeoutMs: 15_000 },
    },
    usePost: false,
    postPath: '/',
    maxConnectAttempts: 3,
    retryBaseIntervalMs: 10,
    retryMaxIntervalMs: 1_000,
    bufferEnabled: true,
    maxBufferedDatagrams: 8,
    maxBufferedBytes: 2_048,
    propagateResponseHeaders: true,
    propagateResponseTrailers: true,
    headersToAdd: [{
      name: 'x-downstream',
      value: '%DOWNSTREAM_REMOTE_ADDRESS%',
      appendAction: 'APPEND_IF_EXISTS_OR_ADD',
      keepEmptyValue: false,
      formatValue: true,
    }, {
      name: 'x-file-content',
      value: '%FILE_CONTENT(/tmp/udp-tunnel-config)%',
      appendAction: 'APPEND_IF_EXISTS_OR_ADD',
      keepEmptyValue: false,
      formatValue: true,
    }, {
      name: 'x-request-path',
      value: '%REQ_WITHOUT_QUERY(:path)%',
      appendAction: 'APPEND_IF_EXISTS_OR_ADD',
      keepEmptyValue: false,
      formatValue: true,
    }, {
      name: 'x-tunnel-token',
      value: '%SECRET(token)%',
      appendAction: 'APPEND_IF_EXISTS_OR_ADD',
      keepEmptyValue: false,
      formatValue: true,
    }],
  });

  const unknownFormatter = configureUdpBootstrap(tcpBootstrap(9000), {
    tunneling_config: {
      proxy_host: 'proxy.example.test',
      target_host: 'dns.example.test',
      default_target_port: 53,
      formatters: [{
        name: 'envoy.formatter.unknown',
        typed_config: { '@type': 'type.googleapis.com/envoy.extensions.formatter.unknown.v3.Unknown' },
      }],
    },
  });
  assert.throws(() => normalizeBootstrap(unknownFormatter), /uses an unsupported UDP tunnel formatter/);

  const formatterWithoutExtension = configureUdpBootstrap(tcpBootstrap(9000), {
    tunneling_config: {
      proxy_host: 'proxy.example.test',
      target_host: 'dns.example.test',
      default_target_port: 53,
      headers_to_add: [{ header: { key: 'x-path', value: '%REQ_WITHOUT_QUERY(:path)%' } }],
    },
  });
  assert.throws(() => normalizeBootstrap(formatterWithoutExtension), /unsupported HTTP header formatter operator/);

  const celFormatter = configureUdpBootstrap(tcpBootstrap(9000), {
    tunneling_config: {
      proxy_host: '%CEL(source.address)%',
      target_host: 'dns.example.test',
      default_target_port: 53,
      formatters: [{
        name: 'envoy.formatter.cel',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.formatter.cel.v3.Cel',
          cel_config: {
            enable_string_conversion: true,
            enable_string_concat: true,
            enable_string_functions: true,
          },
        },
      }],
      headers_to_add: [
        { header: { key: 'x-path-check', value: "%CEL(request.headers['x-path'] || request.url_path.contains('v1')):16%" } },
        { header: { key: 'x-parenthesis', value: '%CEL(\"literal )% delimiter\")%' } },
        { header: { key: 'x-typed', value: '%TYPED_CEL(source.port):4%' } },
      ],
    },
  });
  celFormatter.static_resources.clusters[0].http2_protocol_options = { allow_connect: true };
  const celTunnel = normalizeBootstrap(celFormatter).listeners[0].udpProxy.tunnelingConfig;
  assert.equal(celTunnel.proxyHost, '%CEL(source.address)%');
  assert.deepEqual(celTunnel.celFormatterConfig, {
    enableStringConversion: true,
    enableStringConcat: true,
    enableStringFunctions: true,
  });
  assert.deepEqual(celTunnel.headersToAdd.map(({ name, value }) => [name, value]), [
    ['x-path-check', "%CEL(request.headers['x-path'] || request.url_path.contains('v1')):16%"],
    ['x-parenthesis', '%CEL("literal )% delimiter")%'],
    ['x-typed', '%TYPED_CEL(source.port):4%'],
  ]);

  const invalidCel = configureUdpBootstrap(tcpBootstrap(9000), {
    tunneling_config: {
      proxy_host: 'proxy.example.test',
      target_host: 'dns.example.test',
      default_target_port: 53,
      headers_to_add: [{ header: { key: 'x-invalid', value: '%CEL(source.address +)%' } }],
    },
  });
  invalidCel.static_resources.clusters[0].http2_protocol_options = { allow_connect: true };
  assert.throws(() => normalizeBootstrap(invalidCel), /invalid CEL expression/);

  const comprehensionCel = configureUdpBootstrap(tcpBootstrap(9000), {
    tunneling_config: {
      proxy_host: 'proxy.example.test',
      target_host: 'dns.example.test',
      default_target_port: 53,
      headers_to_add: [{ header: { key: 'x-comprehension', value: '%CEL([1, 2].all(value, value > 0))%' } }],
    },
  });
  comprehensionCel.static_resources.clusters[0].http2_protocol_options = { allow_connect: true };
  assert.throws(() => normalizeBootstrap(comprehensionCel), /invalid CEL expression/);

  const oversizedRegexCel = configureUdpBootstrap(tcpBootstrap(9000), {
    tunneling_config: {
      proxy_host: 'proxy.example.test',
      target_host: 'dns.example.test',
      default_target_port: 53,
      headers_to_add: [{
        header: { key: 'x-regex-limit', value: `%CEL(source.address.matches('${'a'.repeat(99)}'))%` },
      }],
    },
  });
  oversizedRegexCel.static_resources.clusters[0].http2_protocol_options = { allow_connect: true };
  assert.throws(() => normalizeBootstrap(oversizedRegexCel), /invalid CEL expression/);

  const zeroBackoff = configureUdpBootstrap(tcpBootstrap(9000), {
    tunneling_config: {
      proxy_host: 'proxy.example.test',
      target_host: 'dns.example.test',
      default_target_port: 53,
      retry_options: { backoff_options: { base_interval: '0s' } },
    },
  });
  assert.throws(() => normalizeBootstrap(zeroBackoff), /backoff_options\.base_interval must be greater than zero/);

  const http1Cluster = configureUdpBootstrap(tcpBootstrap(9000), {
    tunneling_config: { proxy_host: 'proxy.example.test', target_host: 'dns.example.test', default_target_port: 53 },
  });
  assert.throws(() => normalizeBootstrap(http1Cluster), /UDP tunnel cluster backend must use HTTP\/2/);
});

test('parses UDP session external authorization settings and enforces its gRPC cluster requirements', () => {
  const bootstrap = configureUdpBootstrap(tcpBootstrap(9000), {
    session_filters: [{
      name: 'envoy.filters.udp.session.ext_authz',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig',
        stat_prefix: 'session-policy',
        grpc_service: {
          envoy_grpc: { cluster_name: 'authz', authority: 'authorization.example.test' },
          timeout: '0.750s',
          initial_metadata: [{ key: 'x-auth-source', value: 'udp-proxy' }],
        },
        failure_mode_allow: true,
        buffer_options: {
          max_buffered_datagrams: { value: 8 },
          max_buffered_bytes: { value: 2048 },
        },
      },
    }],
  });
  const authzCluster = structuredClone(bootstrap.static_resources.clusters[0]);
  authzCluster.name = 'authz';
  authzCluster.load_assignment.cluster_name = 'authz';
  authzCluster.http2_protocol_options = {};
  bootstrap.static_resources.clusters.push(authzCluster);
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].udpProxy.sessionFilters, [{
    kind: 'ext_authz',
    statPrefix: 'session-policy',
    service: {
      kind: 'grpc',
      cluster: 'authz',
      authority: 'authorization.example.test',
      timeoutMs: 750,
      initialMetadata: [{
        name: 'x-auth-source',
        value: 'udp-proxy',
        appendAction: 'OVERWRITE_IF_EXISTS_OR_ADD',
        keepEmptyValue: true,
      }],
    },
    failureModeAllow: true,
    bufferEnabled: true,
    maxBufferedDatagrams: 8,
    maxBufferedBytes: 2048,
  }]);

  const defaults = configureUdpBootstrap(tcpBootstrap(9000), {
    session_filters: [{
      name: 'envoy.filters.udp.session.ext_authz',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig',
        stat_prefix: 'default-policy',
        grpc_service: { envoy_grpc: { cluster_name: 'authz' } },
      },
    }],
  });
  const defaultsAuthzCluster = structuredClone(defaults.static_resources.clusters[0]);
  defaultsAuthzCluster.name = 'authz';
  defaultsAuthzCluster.load_assignment.cluster_name = 'authz';
  defaultsAuthzCluster.http2_protocol_options = {};
  defaults.static_resources.clusters.push(defaultsAuthzCluster);
  const defaultConfig = normalizeBootstrap(defaults).listeners[0].udpProxy.sessionFilters[0];
  assert.equal(defaultConfig.failureModeAllow, false);
  assert.equal(defaultConfig.service.timeoutMs, 200);
  assert.equal(defaultConfig.bufferEnabled, false);
  assert.equal(defaultConfig.maxBufferedDatagrams, 1024);
  assert.equal(defaultConfig.maxBufferedBytes, 16_384);

  const missingCluster = configureUdpBootstrap(tcpBootstrap(9000), {
    session_filters: [{
      name: 'envoy.filters.udp.session.ext_authz',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig',
        stat_prefix: 'policy',
        grpc_service: { envoy_grpc: { cluster_name: 'authz' } },
      },
    }],
  });
  assert.throws(() => normalizeBootstrap(missingCluster), /UDP session external authorization references unknown cluster authz/);

  const http1Cluster = configureUdpBootstrap(tcpBootstrap(9000), {
    session_filters: [{
      name: 'envoy.filters.udp.session.ext_authz',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig',
        stat_prefix: 'policy',
        grpc_service: { envoy_grpc: { cluster_name: 'backend' } },
      },
    }],
  });
  assert.throws(() => normalizeBootstrap(http1Cluster), /UDP session external authorization cluster backend must use HTTP\/2/);
});

test('parses UDP session-filter ECDS defaults and requires the shared ADS source', () => {
  const typeUrl = 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig';
  const bootstrap = configureUdpBootstrap(tcpBootstrap(9000), {
    session_filters: [{
      name: 'envoy.filters.udp.session.ext_authz',
      config_discovery: {
        config_source: { ads: {}, initial_fetch_timeout: '0.25s' },
        default_config: {
          '@type': typeUrl,
          stat_prefix: 'dynamic-policy',
          grpc_service: { envoy_grpc: { cluster_name: 'authz' } },
        },
        apply_default_config_without_warming: true,
        type_urls: [typeUrl],
      },
    }],
  });
  const authzCluster = structuredClone(bootstrap.static_resources.clusters[0]);
  authzCluster.name = 'authz';
  authzCluster.load_assignment.cluster_name = 'authz';
  authzCluster.http2_protocol_options = {};
  bootstrap.static_resources.clusters.push(authzCluster);
  addUdpEcdsAdsConfig(bootstrap);
  const filter = normalizeBootstrap(bootstrap).listeners[0].udpProxy.sessionFilters[0];
  assert.deepEqual(filter, {
    kind: 'discovery',
    resourceName: 'envoy.filters.udp.session.ext_authz',
    typeUrls: [typeUrl],
    initialFetchTimeoutMs: 250,
    applyDefaultConfigWithoutWarming: true,
    defaultConfig: {
      kind: 'ext_authz',
      statPrefix: 'dynamic-policy',
      service: {
        kind: 'grpc',
        cluster: 'authz',
        timeoutMs: 200,
        initialMetadata: [],
      },
      failureModeAllow: false,
      bufferEnabled: false,
      maxBufferedDatagrams: 1_024,
      maxBufferedBytes: 16_384,
    },
  });

  const unsupportedTypeUrl = structuredClone(bootstrap);
  unsupportedTypeUrl.static_resources.listeners[0].listener_filters[0].typed_config.session_filters[0]
    .config_discovery.type_urls.push('type.googleapis.com/example.filters.udp.v3.CustomFilter');
  assert.throws(
    () => normalizeBootstrap(unsupportedTypeUrl),
    /config_discovery\.type_urls contains an unsupported UDP session-filter type URL/,
  );

  const missingDefault = structuredClone(bootstrap);
  delete missingDefault.static_resources.listeners[0].listener_filters[0].typed_config.session_filters[0]
    .config_discovery.default_config;
  assert.throws(
    () => normalizeBootstrap(missingDefault),
    /apply_default_config_without_warming requires default_config/,
  );

  const withoutAds = configureUdpBootstrap(tcpBootstrap(9000), {
    session_filters: [{
      name: 'envoy.filters.udp.session.http_capsule',
      config_discovery: {
        config_source: { ads: {} },
        type_urls: ['type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.http_capsule.v3.FilterConfig'],
      },
    }],
  });
  assert.throws(
    () => normalizeBootstrap(withoutAds),
    /UDP session-filter discovery requires bootstrap\.dynamic_resources\.ads_config/,
  );
});

test('parses UDP dynamic forward proxy clusters, typed session state, and shared DNS cache settings', () => {
  const cacheConfig = {
    name: 'udp-dynamic-cache',
    dns_lookup_family: 'V4_ONLY',
    dns_refresh_rate: '2s',
    dns_min_refresh_rate: '1s',
    host_ttl: '30s',
    max_hosts: { value: 32 },
    dns_query_timeout: '0.75s',
    dns_cache_circuit_breaker: { max_pending_requests: { value: 12 } },
  };
  const bootstrap = configureUdpBootstrap(tcpBootstrap(9000), {
    cluster: 'dynamic-service',
    session_filters: [
      {
        name: 'envoy.typescript.filters.udp.session.set_filter_state',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.typescript.extensions.filters.udp.session.set_filter_state.v1.Config',
          values: [
            { key: 'envoy.upstream.dynamic_host', string_value: 'localhost' },
            { key: 'envoy.upstream.dynamic_port', uint32_value: 9001 },
          ],
        },
      },
      {
        name: 'envoy.filters.udp.session.dynamic_forward_proxy',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.dynamic_forward_proxy.v3.FilterConfig',
          stat_prefix: 'dynamic',
          dns_cache_config: cacheConfig,
          buffer_options: {
            max_buffered_datagrams: { value: 24 },
            max_buffered_bytes: { value: 12_288 },
          },
        },
      },
    ],
  });
  bootstrap.static_resources.clusters.push({
    name: 'dynamic-service',
    cluster_type: {
      name: 'envoy.clusters.dynamic_forward_proxy',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig',
        dns_cache_config: structuredClone(cacheConfig),
      },
    },
  });

  const config = normalizeBootstrap(bootstrap);
  assert.deepEqual(config.listeners[0].udpProxy.sessionFilters, [
    {
      kind: 'set_filter_state',
      values: [
        { key: 'envoy.upstream.dynamic_host', stringValue: 'localhost' },
        { key: 'envoy.upstream.dynamic_port', uint32Value: 9001 },
      ],
    },
    {
      kind: 'dynamic_forward_proxy',
      statPrefix: 'dynamic',
      dnsCacheConfig: {
        name: 'udp-dynamic-cache',
        dnsLookupFamily: 'V4_ONLY',
        dnsRefreshRateMs: 2_000,
        dnsMinRefreshRateMs: 1_000,
        hostTtlMs: 30_000,
        maxHosts: 32,
        disableDnsRefreshOnFailure: false,
        dnsFailureRefreshBaseIntervalMs: 2_000,
        dnsFailureRefreshMaxIntervalMs: 2_000,
        dnsQueryTimeoutMs: 750,
        maxPendingRequests: 12,
      },
      bufferEnabled: true,
      maxBufferedDatagrams: 24,
      maxBufferedBytes: 12_288,
    },
  ]);
  assert.equal(config.clusters.find((cluster) => cluster.name === 'dynamic-service').discoveryType, 'DYNAMIC_FORWARD_PROXY');

  const mismatchedCache = structuredClone(bootstrap);
  mismatchedCache.static_resources.listeners[0].listener_filters[0].typed_config.session_filters[1]
    .typed_config.dns_cache_config.name = 'other-cache';
  assert.throws(
    () => normalizeBootstrap(mismatchedCache),
    /UDP dynamic forward proxy filter DNS cache config must match cluster dynamic-service/,
  );

  const conflictingSharedCache = structuredClone(bootstrap);
  conflictingSharedCache.static_resources.listeners[0].listener_filters[0].typed_config.session_filters[1]
    .typed_config.dns_cache_config.dns_refresh_rate = '4s';
  assert.throws(
    () => normalizeBootstrap(conflictingSharedCache),
    /UDP Dynamic Forward Proxy DNS cache udp-dynamic-cache must use identical settings across filters and clusters/,
  );

  const missingFilter = structuredClone(bootstrap);
  missingFilter.static_resources.listeners[0].listener_filters[0].typed_config.session_filters = [];
  assert.throws(
    () => normalizeBootstrap(missingFilter),
    /dynamic forward proxy cluster dynamic-service requires the UDP dynamic forward proxy session filter/,
  );

  const invalidPortState = structuredClone(bootstrap);
  invalidPortState.static_resources.listeners[0].listener_filters[0].typed_config.session_filters[0]
    .typed_config.values[1].uint32_value = 4_294_967_296;
  assert.throws(() => normalizeBootstrap(invalidPortState), /uint32_value must be an unsigned integer/);

  const unsupportedResolver = structuredClone(bootstrap);
  unsupportedResolver.static_resources.clusters[1].cluster_type.typed_config.dns_cache_config.typed_dns_resolver_config = {
    name: 'envoy.network.dns_resolver.cares',
    typed_config: { '@type': 'type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig' },
  };
  assert.throws(
    () => normalizeBootstrap(unsupportedResolver),
    /typed_dns_resolver_config requires its DNS resolver or cache extension/,
  );

  const unsupportedClusterOption = structuredClone(bootstrap);
  unsupportedClusterOption.static_resources.clusters[1].cluster_type.typed_config.allow_coalesced_connections = true;
  assert.throws(
    () => normalizeBootstrap(unsupportedClusterOption),
    /allow_coalesced_connections requires its corresponding dynamic forward proxy behavior/,
  );
});

test('parses UDP matcher trees and validates every route cluster', () => {
  const bootstrap = configureUdpBootstrap(tcpBootstrap(9000));
  const typedConfig = bootstrap.static_resources.listeners[0].listener_filters[0].typed_config;
  delete typedConfig.cluster;
  typedConfig.matcher = {
    matcher_tree: {
      input: {
        name: 'envoy.matching.inputs.source_ip',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput',
        },
      },
      prefix_match_map: {
        map: {
          '127.0.0.': {
            matcher: {
              matcher_tree: {
                input: {
                  name: 'envoy.matching.inputs.source_port',
                  typed_config: {
                    '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourcePortInput',
                  },
                },
                exact_match_map: {
                  map: {
                    '5353': {
                      action: {
                        name: 'route',
                        typed_config: {
                          '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route',
                          cluster: 'backend',
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
    on_no_match: {
      action: {
        name: 'route',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route',
          cluster: 'backend',
        },
      },
    },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.mode, 'udp');
  assert.equal(listener.udpProxy.cluster, undefined);
  assert.equal(listener.udpProxy.matcher.kind, 'tree');
  assert.equal(listener.udpProxy.matcher.matchType, 'prefix');
  assert.equal(listener.udpProxy.matcher.matches.get('127.0.0.').kind, 'matcher');
  assert.equal(listener.udpProxy.matcher.onNoMatch.cluster, 'backend');

  const unknownRouteCluster = structuredClone(bootstrap);
  unknownRouteCluster.static_resources.listeners[0].listener_filters[0].typed_config.matcher
    .matcher_tree.prefix_match_map.map['127.0.0.'].matcher.matcher_tree.exact_match_map.map['5353']
    .action.typed_config.cluster = 'missing';
  assert.throws(() => normalizeBootstrap(unknownRouteCluster), /references unknown cluster missing/);

  const dynamicMetadataInput = structuredClone(bootstrap);
  dynamicMetadataInput.static_resources.listeners[0].listener_filters[0].typed_config.matcher
    .matcher_tree.input = {
      name: 'envoy.matching.inputs.dynamic_metadata',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput',
        filter: 'envoy.lb',
        path: [{ key: 'tenant' }],
      },
    };
  const metadataListener = normalizeBootstrap(dynamicMetadataInput).listeners[0];
  assert.deepEqual(metadataListener.udpProxy.matcher.input, {
    kind: 'dynamic_metadata',
    filter: 'envoy.lb',
    path: [{ kind: 'key', key: 'tenant' }],
  });

  const indexedUdpMetadataInput = structuredClone(dynamicMetadataInput);
  indexedUdpMetadataInput.static_resources.listeners[0].listener_filters[0].typed_config.matcher
    .matcher_tree.input.typed_config.path.push({ index: 0 });
  assert.throws(() => normalizeBootstrap(indexedUdpMetadataInput), /index is not a field/);
});

test('parses the checked-in Envoy YAML bootstrap', async () => {
  const source = await readFile(new URL('../examples/bootstrap.yaml', import.meta.url), 'utf8');
  const config = parseBootstrap(source);

  assert.equal(config.listeners[0].mode, 'http');
  assert.equal(config.listeners[0].perConnectionBufferLimitBytes, 1_048_576);
  assert.equal(config.listeners[0].address.port, 10000);
  assert.equal(config.listeners[0].useRemoteAddress, false);
  assert.equal(config.listeners[0].representIpv4RemoteAddressAsIpv4MappedIpv6, false);
  assert.equal(config.listeners[0].xffNumTrustedHops, 0);
  assert.equal(config.listeners[0].serverName, 'envoy');
  assert.equal(config.listeners[0].serverHeaderTransformation, 'OVERWRITE');
  assert.equal(config.listeners[0].generateRequestId, true);
  assert.equal(config.listeners[0].preserveExternalRequestId, false);
  assert.equal(config.listeners[0].alwaysSetRequestIdInResponse, false);
  assert.equal(config.clusters[0].name, 'application');
  assert.equal(config.clusters[0].endpoints[0].port, 8080);
});

test('parses the HCM IPv4-mapped remote address setting', () => {
  const bootstrap = httpBootstrap(8080);
  const manager = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  manager.use_remote_address = true;
  manager.represent_ipv4_remote_address_as_ipv4_mapped_ipv6 = true;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].representIpv4RemoteAddressAsIpv4MappedIpv6, true);
});

test('normalizes JSON-shaped static resources and default durations', () => {
  const config = normalizeBootstrap(httpBootstrap(8080));

  assert.equal(config.listeners[0].mode, 'http');
  assert.equal(config.clusters[0].connectTimeoutMs, 5_000);
  assert.equal(config.listeners[0].virtualHosts[0].routes[1].action.timeoutMs, 3_000);
  assert.equal(config.statsFlushIntervalMs, 5_000);
  assert.equal(config.statsFlushOnAdmin, false);
});

test('normalizes histogram statistics flush settings', () => {
  const timed = httpBootstrap(8080);
  timed.stats_flush_interval = '0.020s';
  assert.equal(normalizeBootstrap(timed).statsFlushIntervalMs, 20);

  const onAdmin = httpBootstrap(8080);
  onAdmin.stats_flush_on_admin = true;
  assert.equal(normalizeBootstrap(onAdmin).statsFlushOnAdmin, true);

  const tooShort = httpBootstrap(8080);
  tooShort.stats_flush_interval = '0s';
  assert.throws(() => normalizeBootstrap(tooShort), /stats_flush_interval must be at least 1ms/);

  const tooLong = httpBootstrap(8080);
  tooLong.stats_flush_interval = '300s';
  assert.throws(() => normalizeBootstrap(tooLong), /stats_flush_interval must be at least 1ms/);

  const both = httpBootstrap(8080);
  both.stats_flush_interval = '1s';
  both.stats_flush_on_admin = true;
  assert.throws(() => normalizeBootstrap(both), /stats_flush_interval and bootstrap\.stats_flush_on_admin are mutually exclusive/);
});

test('normalizes ordered custom histogram bucket rules', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.stats_config = {
    histogram_bucket_settings: [
      { match: { prefix: 'cluster.backend.' }, buckets: [10, 1, 0.5], bins: 200 },
      { match: { safe_regex: { regex: '^http\\.' } }, buckets: [25, 5] },
    ],
  };
  const config = normalizeBootstrap(bootstrap);
  assert.deepEqual(config.histogramBucketSettings, [
    {
      match: { kind: 'prefix', value: 'cluster.backend.', ignoreCase: false },
      buckets: [0.5, 1, 10],
      bins: 200,
    },
    {
      match: { kind: 'regex', value: '', regex: '^http\\.', ignoreCase: false },
      buckets: [5, 25],
    },
  ]);

  const missingMatcher = httpBootstrap(8080);
  missingMatcher.stats_config = { histogram_bucket_settings: [{ buckets: [1] }] };
  assert.throws(() => normalizeBootstrap(missingMatcher), /histogram_bucket_settings\[0\]\.match is required/);

  const invalidBucket = httpBootstrap(8080);
  invalidBucket.stats_config = {
    histogram_bucket_settings: [{ match: { exact: 'http.test' }, buckets: [0] }],
  };
  assert.throws(() => normalizeBootstrap(invalidBucket), /buckets\[0\] must be greater than 0/);

  const duplicateBucket = httpBootstrap(8080);
  duplicateBucket.stats_config = {
    histogram_bucket_settings: [{ match: { exact: 'http.test' }, buckets: [1, 1] }],
  };
  assert.throws(() => normalizeBootstrap(duplicateBucket), /buckets must contain unique values/);

  const invalidBins = httpBootstrap(8080);
  invalidBins.stats_config = {
    histogram_bucket_settings: [{ match: { exact: 'http.test' }, bins: 46_083 }],
  };
  assert.throws(() => normalizeBootstrap(invalidBins), /bins must be an integer from 1 through 46082/);
});

test('normalizes the bootstrap admin listener, path matchers, and node identity', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.node = {
    id: 'proxy-1',
    cluster: 'edge',
    locality: { region: 'eu', zone: 'eu-central-1a', sub_zone: 'blue' },
    metadata: { role: 'ingress' },
    user_agent_name: 'envoy-typescript',
    client_features: ['feature-a'],
  };
  bootstrap.admin = {
    address: { socket_address: { address: '127.0.0.1', port_value: 0 } },
    allow_paths: [
      { exact: '/ready' },
      { prefix: '/stats' },
      { safe_regex: { google_re2: {}, regex: '^/server_info$' } },
    ],
  };

  const config = normalizeBootstrap(bootstrap);

  assert.deepEqual(config.admin, {
    address: { kind: 'socket_address', host: '127.0.0.1', port: 0 },
    allowPaths: [
      { kind: 'exact', value: '/ready', ignoreCase: false },
      { kind: 'prefix', value: '/stats', ignoreCase: false },
      { kind: 'regex', value: '', regex: '^/server_info$', ignoreCase: false },
    ],
  });
  assert.deepEqual(config.node, {
    id: 'proxy-1',
    cluster: 'edge',
    metadata: { role: 'ingress' },
    locality: { region: 'eu', zone: 'eu-central-1a', subZone: 'blue' },
    userAgentName: 'envoy-typescript',
    clientFeatures: ['feature-a'],
  });
});

test('accepts admin configuration without an address and validates admin fields', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.admin = { allow_paths: [], access_log_path: '/dev/null' };
  assert.deepEqual(normalizeBootstrap(bootstrap).admin, { allowPaths: [] });

  bootstrap.admin.socket_options = [{ description: 'custom' }];
  assert.throws(() => normalizeBootstrap(bootstrap), /bootstrap\.admin\.socket_options requires admin access logging, profiling, and socket options/);

  delete bootstrap.admin.socket_options;
  bootstrap.admin.access_log_path = '/tmp/admin.log';
  assert.throws(() => normalizeBootstrap(bootstrap), /bootstrap\.admin\.access_log_path requires admin access logging/);

  delete bootstrap.admin.access_log_path;
  bootstrap.admin.allow_paths = [{ prefix: '' }];
  assert.throws(() => normalizeBootstrap(bootstrap), /bootstrap\.admin\.allow_paths\[0\]\.prefix must be non-empty/);
});

test('validates supported bootstrap field names with protobuf JSON casing', () => {
  const camelCase = httpBootstrap(8080);
  const hcm = camelCase.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.statPrefix = hcm.stat_prefix;
  delete hcm.stat_prefix;
  assert.doesNotThrow(() => normalizeBootstrap(camelCase));

  const unknownBootstrapField = httpBootstrap(8080);
  unknownBootstrapField.static_resources.extra_runtime = {};
  assert.throws(() => normalizeBootstrap(unknownBootstrapField), /static_resources\.extra_runtime is not a field/);

  const unknownRouteField = httpBootstrap(8080);
  unknownRouteField.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1].route.request_attempts = 3;
  assert.throws(() => normalizeBootstrap(unknownRouteField), /routes\[1\]\.route\.request_attempts is not a field/);

  const duplicatedAlias = httpBootstrap(8080);
  const duplicatedHcm = duplicatedAlias.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  duplicatedHcm.statPrefix = 'duplicate';
  assert.throws(() => normalizeBootstrap(duplicatedAlias), /specifies stat_prefix more than once/);
});

test('rejects configured bootstrap fields whose behavior is unavailable', () => {
  const unsupportedFields = [
    ['stats_sinks', [{ name: 'envoy.stat_sinks.statsd' }]],
    ['enable_dispatcher_stats', true],
    ['header_prefix', 'x-proxy'],
    ['default_socket_interface', 'eth0'],
    ['typed_dns_resolver_config', { name: 'envoy.network.dns_resolver.cares' }],
  ];

  for (const [name, value] of unsupportedFields) {
    const bootstrap = httpBootstrap(8080);
    bootstrap[name] = value;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`bootstrap\\.${name} requires its corresponding behavior`),
    );
  }

  const invalidStatsFlushOnAdmin = httpBootstrap(8080);
  invalidStatsFlushOnAdmin.stats_flush_on_admin = false;
  assert.throws(
    () => normalizeBootstrap(invalidStatsFlushOnAdmin),
    /bootstrap\.stats_flush_on_admin must be true when configured/,
  );
});

test('normalizes static and admin runtime layers with layered values', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.layered_runtime = {
    layers: [
      { name: 'base', static_layer: { service: { timeout_ms: 200, enabled: true } } },
      { name: 'override', static_layer: { 'service.timeout_ms': 100, 'service.enabled': false } },
      { name: 'admin', admin_layer: {} },
    ],
  };

  const normalized = normalizeBootstrap(bootstrap);
  assert.deepEqual(normalized.runtimeLayers, [
    {
      name: 'base',
      kind: 'static',
      values: {
        'service.timeout_ms': { raw: '200', unsignedInteger: 200 },
        'service.enabled': { raw: 'true', booleanValue: true },
      },
    },
    {
      name: 'override',
      kind: 'static',
      values: {
        'service.timeout_ms': { raw: '100', unsignedInteger: 100 },
        'service.enabled': { raw: 'false', booleanValue: false },
      },
    },
    { name: 'admin', kind: 'admin', values: {} },
  ]);
});

test('normalizes an RTDS runtime layer over shared ADS', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.layered_runtime = {
    layers: [{
      name: 'remote-flags',
      rtds_layer: {
        name: 'runtime-v1',
        rtds_config: { ads: {}, resource_api_version: 'V3', initial_fetch_timeout: '3s' },
      },
    }],
  };
  bootstrap.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } } }] }],
    },
  });
  bootstrap.dynamic_resources = {
    ads_config: { api_type: 'DELTA_GRPC', grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }] },
  };

  const normalized = normalizeBootstrap(bootstrap);
  assert.deepEqual(normalized.runtimeLayers, [{
    name: 'remote-flags',
    kind: 'rtds',
    resourceName: 'runtime-v1',
    initialFetchTimeoutMs: 3000,
    values: {},
  }]);
  assert.equal(normalized.xdsAds.apiType, 'DELTA_GRPC');

  const missingAds = structuredClone(bootstrap);
  delete missingAds.dynamic_resources;
  assert.throws(() => normalizeBootstrap(missingAds), /RTDS runtime layers require bootstrap\.dynamic_resources\.ads_config/);

  const invalidSource = structuredClone(bootstrap);
  invalidSource.layered_runtime.layers[0].rtds_layer.rtds_config = { path: '/tmp/runtime.pb' };
  assert.throws(() => normalizeBootstrap(invalidSource), /must use the shared ADS source/);
});

test('validates runtime layer names, specifiers, and supported layer types', () => {
  const withLayers = (layers) => {
    const bootstrap = httpBootstrap(8080);
    bootstrap.layered_runtime = { layers };
    return bootstrap;
  };

  assert.throws(() => normalizeBootstrap(withLayers([{ static_layer: {} }])), /layers\[0\]\.name must be a non-empty string/);
  assert.throws(() => normalizeBootstrap(withLayers([{ name: 'same', static_layer: {} }, { name: 'same', admin_layer: {} }])), /duplicate layer name same/);
  assert.throws(() => normalizeBootstrap(withLayers([{ name: 'missing' }])), /requires exactly one of static_layer, disk_layer, admin_layer, or rtds_layer/);
  assert.throws(() => normalizeBootstrap(withLayers([{ name: 'many', static_layer: {}, admin_layer: {} }])), /requires exactly one of static_layer, disk_layer, admin_layer, or rtds_layer/);
  assert.throws(() => normalizeBootstrap(withLayers([{ name: 'disk', disk_layer: {} }])), /requires disk runtime layer support/);
  assert.throws(() => normalizeBootstrap(withLayers([{ name: 'rtds', rtds_layer: {} }])), /rtds_layer\.name must be a non-empty string/);
  assert.throws(() => normalizeBootstrap(withLayers([{ name: 'first', admin_layer: {} }, { name: 'second', admin_layer: {} }])), /at most one admin_layer/);
  assert.throws(() => normalizeBootstrap(withLayers([{ name: 'invalid', static_layer: { runtime: { entries: [1] } } }])), /must be a string, number, boolean, or object/);
  assert.deepEqual(normalizeBootstrap(withLayers([])).runtimeLayers, []);
});

test('accepts empty and explicit default values for unsupported bootstrap fields', () => {
  const bootstrap = httpBootstrap(8080);
  Object.assign(bootstrap, {
    bootstrap_extensions: [],
    certificate_provider_instances: {},
    enable_dispatcher_stats: false,
    enable_worker_cpu_affinity: false,
    flags_path: '',
    header_prefix: '',
    node_context_params: [],
    stats_sinks: [],
    use_tcp_for_dns_lookups: false,
  });

  assert.doesNotThrow(() => normalizeBootstrap(bootstrap));
});

test('rejects configured listener and filter-chain fields whose behavior is unavailable', () => {
  const listenerFields = [
    ['access_log', [{}]],
    ['additional_addresses', [{}]],
    ['bypass_overload_manager', true],
    ['enable_mptcp', true],
    ['freebind', true],
    ['ignore_global_conn_limit', true],
    ['reuse_port', true],
    ['stat_prefix', 'custom_listener'],
    ['stats_matcher', { reject_all: true }],
    ['socket_options', [{}]],
    ['tcp_fast_open_queue_length', 10],
    ['transparent', true],
    ['use_original_dst', true],
  ];
  const presentListenerFields = [
    'api_listener',
    'connection_balance_config',
    'deprecated_v1',
    'fcds_config',
    'filter_chain_matcher',
    'internal_listener',
    'max_connections_to_accept_per_socket_event',
    'per_connection_buffer_high_watermark_timeout',
    'tcp_backlog_size',
    'tcp_keepalive',
    'udp_listener_config',
  ];

  for (const [name, value] of listenerFields) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0][name] = value;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.listeners\\[0\\]\\.${name} requires its listener behavior`),
      name,
    );
  }

  for (const name of presentListenerFields) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0][name] = {};
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.listeners\\[0\\]\\.${name} requires its listener behavior`),
      name,
    );
  }

  for (const name of ['bind_to_port', 'enable_reuse_port']) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0][name] = false;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.listeners\\[0\\]\\.${name} requires its listener behavior`),
      name,
    );
  }

  const filterChainFields = ['name', 'use_proxy_proto'];
  for (const name of filterChainFields) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0][name] = name === 'use_proxy_proto' ? true : 'configured';
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.listeners\\[0\\]\\.filter_chains\\[0\\]\\.${name} requires its filter-chain behavior`),
      name,
    );
  }

  const transportSocketTimeout = httpBootstrap(8080);
  transportSocketTimeout.static_resources.listeners[0].filter_chains[0].transport_socket_connect_timeout = '1s';
  assert.throws(() => normalizeBootstrap(transportSocketTimeout), /transport_socket_connect_timeout requires its filter-chain behavior/);
});

test('validates listener defaults and network-filter configuration sources', () => {
  const defaults = httpBootstrap(8080);
  const listener = defaults.static_resources.listeners[0];
  listener.bind_to_port = true;
  listener.enable_reuse_port = true;
  listener.drain_type = 'DEFAULT';
  listener.traffic_direction = 'UNSPECIFIED';
  assert.doesNotThrow(() => normalizeBootstrap(defaults));

  const conflictingConfigSources = httpBootstrap(8080);
  conflictingConfigSources.static_resources.listeners[0].filter_chains[0].filters[0].config_discovery = {};
  assert.throws(
    () => normalizeBootstrap(conflictingConfigSources),
    /requires exactly one of typed_config, config_discovery/,
  );

  const discoveredFilter = httpBootstrap(8080);
  const networkFilter = discoveredFilter.static_resources.listeners[0].filter_chains[0].filters[0];
  delete networkFilter.typed_config;
  networkFilter.config_discovery = {};
  assert.throws(() => normalizeBootstrap(discoveredFilter), /config_discovery requires extension discovery/);

  for (const [name, value] of [['drain_type', 'MODIFY_ONLY'], ['traffic_direction', 'INBOUND']]) {
    const nonDefault = httpBootstrap(8080);
    nonDefault.static_resources.listeners[0][name] = value;
    assert.throws(
      () => normalizeBootstrap(nonDefault),
      new RegExp(`static_resources\\.listeners\\[0\\]\\.${name} requires its listener behavior`),
      name,
    );
  }
});

test('rejects configured TCP proxy fields whose behavior is unavailable', () => {
  for (const name of ['check_drain_close', 'clusters', 'max_early_data_bytes', 'upstream_connect_mode']) {
    const bootstrap = tcpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config[name] = true;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.listeners\\[0\\]\\.filter_chains\\[0\\]\\.filters\\[0\\]\\.typed_config\\.${name} requires its TCP proxy behavior`),
      name,
    );
  }
});

test('parses TCP proxy source-IP and filter-state hash policies', () => {
  const sourceIp = tcpBootstrap(8080);
  sourceIp.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.hash_policy = [
    { source_ip: {} },
  ];
  assert.deepEqual(normalizeBootstrap(sourceIp).listeners[0].hashPolicy, { kind: 'source_ip' });

  const filterState = tcpBootstrap(8080);
  filterState.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.hash_policy = [
    { filter_state: { key: 'connection.hash' } },
  ];
  assert.deepEqual(normalizeBootstrap(filterState).listeners[0].hashPolicy, {
    kind: 'filter_state',
    key: 'connection.hash',
  });

  const multiplePolicies = tcpBootstrap(8080);
  multiplePolicies.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.hash_policy = [
    { source_ip: {} },
    { filter_state: { key: 'connection.hash' } },
  ];
  assert.throws(() => normalizeBootstrap(multiplePolicies), /supports one TCP proxy hash policy/);
});

test('parses TCP proxy PROXY protocol TLVs and merge policies', () => {
  const bootstrap = tcpBootstrap(8080);
  const tcpProxy = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  tcpProxy.proxy_protocol_tlvs = [
    { type: 224, value: Buffer.from('configured').toString('base64') },
    { type: 225, value: Buffer.from('extra').toString('base64') },
  ];
  tcpProxy.proxy_protocol_tlv_merge_policy = 'OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD';

  const parsed = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(parsed.proxyProtocolTlvs, [
    { type: 224, value: Buffer.from('configured') },
    { type: 225, value: Buffer.from('extra') },
  ]);
  assert.equal(parsed.proxyProtocolTlvMergePolicy, 'OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD');

  const emptyValue = tcpBootstrap(8080);
  emptyValue.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.proxy_protocol_tlvs = [
    { type: 224, value: '' },
  ];
  assert.throws(() => normalizeBootstrap(emptyValue), /value must contain at least one byte/);

  const formattedValue = tcpBootstrap(8080);
  formattedValue.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.proxy_protocol_tlvs = [
    { type: 224, format_string: { text_format: '%DOWNSTREAM_REMOTE_ADDRESS%' } },
  ];
  assert.deepEqual(normalizeBootstrap(formattedValue).listeners[0].proxyProtocolTlvs, [
    { type: 224, format: { formatString: '%DOWNSTREAM_REMOTE_ADDRESS%', omitEmptyValues: false } },
  ]);

  const jsonFormattedValue = tcpBootstrap(8080);
  jsonFormattedValue.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.proxy_protocol_tlvs = [
    {
      type: 225,
      format_string: {
        omit_empty_values: true,
        json_format: { cluster: '%UPSTREAM_CLUSTER%', host: '%UPSTREAM_HOST%' },
      },
    },
  ];
  assert.deepEqual(normalizeBootstrap(jsonFormattedValue).listeners[0].proxyProtocolTlvs, [
    {
      type: 225,
      format: {
        jsonFormat: { cluster: '%UPSTREAM_CLUSTER%', host: '%UPSTREAM_HOST%' },
        omitEmptyValues: true,
      },
    },
  ]);
});

test('rejects configured HTTP connection-manager and router settings without behavior', () => {
  const managerFields = [
    ['early_header_mutation_extensions', [{}]],
  ];
  for (const [name, value] of managerFields) {
    const bootstrap = httpBootstrap(8080);
    const manager = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    manager[name] = value;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`\\.typed_config\\.${name} requires its HTTP connection manager behavior`),
      name,
    );
  }

  const routerFields = [
    ['dynamic_stats', false],
    ['start_child_span', true],
    ['upstream_log', [{}]],
    ['upstream_log_options', { flush_upstream_log_on_upstream_stream: true }],
    ['respect_expected_rq_timeout', true],
    ['suppress_grpc_request_failure_code_stats', true],
    ['upstream_http_filters', [{}]],
    ['reject_connect_request_early_data', true],
  ];
  for (const [name, value] of routerFields) {
    const bootstrap = httpBootstrap(8080);
    const router = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config;
    router[name] = value;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`\\.typed_config\\.${name} requires its router`),
      name,
    );
  }

  for (const name of ['disabled', 'is_optional']) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0][name] = true;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`http_filters\\[0\\]\\.${name} requires its HTTP filter behavior`),
      name,
    );
  }
});

test('parses the HTTP connection-manager add_user_agent wrapper', () => {
  const defaultBootstrap = httpBootstrap(8080);
  assert.equal(normalizeBootstrap(defaultBootstrap).listeners[0].addUserAgent, undefined);

  const enabledBootstrap = httpBootstrap(8080);
  enabledBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.add_user_agent = true;
  assert.equal(normalizeBootstrap(enabledBootstrap).listeners[0].addUserAgent, true);

  const disabledBootstrap = httpBootstrap(8080);
  disabledBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.add_user_agent = { value: false };
  assert.equal(normalizeBootstrap(disabledBootstrap).listeners[0].addUserAgent, false);

  const internalAddressBootstrap = httpBootstrap(8080);
  internalAddressBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.internal_address_config = {
    unix_sockets: true,
    cidr_ranges: [{ address_prefix: '192.0.2.0', prefix_len: 24 }],
  };
  assert.deepEqual(
    normalizeBootstrap(internalAddressBootstrap).listeners[0].internalAddressConfig,
    { unixSockets: true, cidrRanges: [{ addressPrefix: '192.0.2.0', prefixLength: 24 }] },
  );
});

test('parses HTTP connection-manager request header limits', () => {
  const defaultBootstrap = httpBootstrap(8080);
  const defaultListener = normalizeBootstrap(defaultBootstrap).listeners[0];
  assert.equal(defaultListener.maxRequestHeadersKb, 60);
  assert.equal(defaultListener.maxRequestHeadersKbRuntimeDefault, true);

  for (const [configured, expected] of [[1, 1], [8192, 8192], [{ value: 256 }, 256]]) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.max_request_headers_kb = configured;
    const listener = normalizeBootstrap(bootstrap).listeners[0];
    assert.equal(listener.maxRequestHeadersKb, expected);
    assert.equal(listener.maxRequestHeadersKbRuntimeDefault, undefined);
  }

  for (const value of [0, 8193, { value: 0 }, { value: 8193 }]) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.max_request_headers_kb = value;
    assert.throws(() => normalizeBootstrap(bootstrap), /max_request_headers_kb.*integer from 1 through 8192/);
  }
});

test('parses common HTTP protocol maximum request header count', () => {
  const defaultBootstrap = httpBootstrap(8080);
  const defaultListener = normalizeBootstrap(defaultBootstrap).listeners[0];
  assert.equal(defaultListener.maxRequestHeadersCount, 100);
  assert.equal(defaultListener.maxRequestHeadersCountRuntimeDefault, true);

  for (const [configured, expected] of [[1, 1], [4_294_967_295, 4_294_967_295], [{ value: 256 }, 256]]) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.common_http_protocol_options = {
      max_headers_count: configured,
    };
    const listener = normalizeBootstrap(bootstrap).listeners[0];
    assert.equal(listener.maxRequestHeadersCount, expected);
    assert.equal(listener.maxRequestHeadersCountRuntimeDefault, undefined);
  }

  for (const value of [0, { value: 0 }]) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.common_http_protocol_options = {
      max_headers_count: value,
    };
    assert.throws(() => normalizeBootstrap(bootstrap), /max_headers_count.*integer from 1 through 4294967295/);
  }

});

test('parses the common HTTP connection idle timeout', () => {
  const defaultListener = normalizeBootstrap(httpBootstrap(8080)).listeners[0];
  assert.equal(defaultListener.connectionIdleTimeoutMs, 60 * 60 * 1_000);

  for (const [configured, expected] of [['0s', 0], ['0.125s', 125], [{ seconds: 2, nanos: 250_000_000 }, 2_250]]) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.common_http_protocol_options = {
      idle_timeout: configured,
    };
    assert.equal(normalizeBootstrap(bootstrap).listeners[0].connectionIdleTimeoutMs, expected);
  }

  const invalidBootstrap = httpBootstrap(8080);
  invalidBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.common_http_protocol_options = {
    idle_timeout: '-1s',
  };
  assert.throws(() => normalizeBootstrap(invalidBootstrap), /idle_timeout.*non-negative safe duration/);
});

test('parses common HTTP protocol header underscore action', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].headersWithUnderscoresAction, 'ALLOW');

  for (const [configured, expected] of [
    ['ALLOW', 'ALLOW'],
    ['REJECT_REQUEST', 'REJECT_REQUEST'],
    ['DROP_HEADER', 'DROP_HEADER'],
    [0, 'ALLOW'],
    [1, 'REJECT_REQUEST'],
    [2, 'DROP_HEADER'],
  ]) {
    hcm.common_http_protocol_options = { headers_with_underscores_action: configured };
    assert.equal(normalizeBootstrap(bootstrap).listeners[0].headersWithUnderscoresAction, expected);
  }

  for (const value of ['INVALID', 3, -1, 1.5, true]) {
    hcm.common_http_protocol_options = { headers_with_underscores_action: value };
    assert.throws(() => normalizeBootstrap(bootstrap), /headers_with_underscores_action must be ALLOW, REJECT_REQUEST, or DROP_HEADER/);
  }
});

test('parses common HTTP protocol maximum requests per connection', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].maxRequestsPerConnection, undefined);

  for (const [configured, expected] of [[0, 0], [1, 1], [4_294_967_295, 4_294_967_295], [{ value: 256 }, 256]]) {
    hcm.common_http_protocol_options = { max_requests_per_connection: configured };
    assert.equal(normalizeBootstrap(bootstrap).listeners[0].maxRequestsPerConnection, expected);
  }

  for (const configured of [-1, 4_294_967_296, 1.5, { value: 4_294_967_296 }]) {
    hcm.common_http_protocol_options = { max_requests_per_connection: configured };
    assert.throws(() => normalizeBootstrap(bootstrap), /max_requests_per_connection/);
  }
});

test('parses HCM and route stream-duration settings with legacy gRPC timeout fields', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.common_http_protocol_options = { max_stream_duration: '30s' };
  const routeAction = hcm.route_config.virtual_hosts[0].routes[1].route;
  routeAction.max_grpc_timeout = '10s';
  routeAction.grpc_timeout_offset = '0.250s';
  routeAction.max_stream_duration = {
    max_stream_duration: '8s',
    grpc_timeout_header_max: '6s',
    grpc_timeout_header_offset: '0.100s',
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.maxStreamDurationMs, 30_000);
  const action = listener.virtualHosts[0].routes[1].action;
  assert.equal(action.maxGrpcTimeoutMs, 10_000);
  assert.equal(action.grpcTimeoutOffsetMs, 250);
  assert.equal(action.maxStreamDurationMs, 8_000);
  assert.equal(action.grpcTimeoutHeaderMaxMs, 6_000);
  assert.equal(action.grpcTimeoutHeaderOffsetMs, 100);

  for (const routeDuration of [
    { max_stream_duration: '-1s' },
    { grpc_timeout_header_max: true },
    { grpc_timeout_header_offset: 'bad' },
  ]) {
    routeAction.max_stream_duration = routeDuration;
    assert.throws(() => normalizeBootstrap(bootstrap), /max_stream_duration/);
  }
});

test('parses HTTP connection-manager path normalization settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.normalize_path = { value: true };
  hcm.merge_slashes = true;
  hcm.path_with_escaped_slashes_action = 'UNESCAPE_AND_FORWARD';
  const [listener] = normalizeBootstrap(bootstrap).listeners;
  assert.equal(listener.normalizePath, true);
  assert.equal(listener.mergeSlashes, true);
  assert.equal(listener.pathWithEscapedSlashesAction, 'UNESCAPE_AND_FORWARD');

  hcm.path_with_escaped_slashes_action = 0;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].pathWithEscapedSlashesAction, 'KEEP_UNCHANGED');

  for (const value of ['INVALID', 5, -1]) {
    hcm.path_with_escaped_slashes_action = value;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      /path_with_escaped_slashes_action/,
    );
  }

  hcm.path_with_escaped_slashes_action = 'KEEP_UNCHANGED';
  hcm.merge_slashes = 'true';
  assert.throws(() => normalizeBootstrap(bootstrap), /merge_slashes must be a boolean/);
  hcm.merge_slashes = false;
  hcm.normalize_path = { value: 'true' };
  assert.throws(() => normalizeBootstrap(bootstrap), /normalize_path\.value must be a boolean/);
});

test('parses HTTP connection-manager authority normalization settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  let listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.stripHostPort, 'none');
  assert.equal(listener.stripTrailingHostDot, false);

  hcm.strip_matching_host_port = true;
  hcm.strip_trailing_host_dot = true;
  listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.stripHostPort, 'matching');
  assert.equal(listener.stripTrailingHostDot, true);

  delete hcm.strip_matching_host_port;
  hcm.strip_any_host_port = true;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].stripHostPort, 'any');

  hcm.strip_any_host_port = 'true';
  assert.throws(() => normalizeBootstrap(bootstrap), /strip_any_host_port must be a boolean/);
  hcm.strip_any_host_port = false;
  hcm.strip_matching_host_port = false;
  assert.throws(() => normalizeBootstrap(bootstrap), /may configure only one of strip_matching_host_port or strip_any_host_port/);
});

test('parses HTTP connection-manager scheme header transformations', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].schemeHeaderTransformation, undefined);

  hcm.scheme_header_transformation = {};
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].schemeHeaderTransformation, {
    matchUpstream: false,
  });

  hcm.scheme_header_transformation = { match_upstream: true };
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].schemeHeaderTransformation, {
    matchUpstream: true,
  });

  hcm.scheme_header_transformation = { scheme_to_overwrite: 'https', match_upstream: true };
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].schemeHeaderTransformation, {
    schemeToOverwrite: 'https',
    matchUpstream: true,
  });

  hcm.scheme_header_transformation = { scheme_to_overwrite: 'ftp' };
  assert.throws(() => normalizeBootstrap(bootstrap), /scheme_to_overwrite must be http or https/);

  hcm.scheme_header_transformation = { match_upstream: 'true' };
  assert.throws(() => normalizeBootstrap(bootstrap), /match_upstream must be a boolean/);

  hcm.scheme_header_transformation = { unknown: true };
  assert.throws(() => normalizeBootstrap(bootstrap), /unknown is not a field in the Envoy v1\.40\.2 schemeHeaderTransformation schema/);
});

test('parses HTTP/1 absolute URL handling with the Envoy default', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].allowAbsoluteUrl, true);

  hcm.http_protocol_options = { allow_absolute_url: false };
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].allowAbsoluteUrl, false);

  hcm.http_protocol_options = {
    allow_absolute_url: { value: true },
    accept_http_10: false,
    override_stream_error_on_invalid_http_message: { value: false },
  };
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].allowAbsoluteUrl, true);

  hcm.http_protocol_options = { accept_http_10: true };
  assert.throws(() => normalizeBootstrap(bootstrap), /accept_http_10 requires its HTTP\/1 protocol behavior/);

  hcm.http_protocol_options = { allow_absolute_url: { value: 'false' } };
  assert.throws(() => normalizeBootstrap(bootstrap), /allow_absolute_url\.value must be a boolean/);

  hcm.http_protocol_options = { unknown_option: true };
  assert.throws(() => normalizeBootstrap(bootstrap), /unknown_option is not a field in the Envoy v1\.40\.2 http1ProtocolOptions schema/);
});

test('parses CORS filter policies across route configuration levels', () => {
  const bootstrap = httpBootstrap(8080);
  addCorsFilter(bootstrap);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const routeConfig = hcm.route_config;
  const host = routeConfig.virtual_hosts[0];
  const route = host.routes.find((entry) => entry.match.prefix === '/api');
  routeConfig.typed_per_filter_config = {
    'envoy.filters.http.cors': corsPolicy({ allow_methods: 'GET,POST' }),
  };
  host.typed_per_filter_config = {
    'envoy.filters.http.cors': corsPolicy({ allow_headers: 'content-type' }),
  };
  route.typed_per_filter_config = {
    'envoy.filters.http.cors': corsPolicy({
      allow_origin_string_match: [{ exact: 'https://app.example.test' }],
      max_age: '600',
      allow_credentials: true,
      filter_enabled: { runtime_key: 'cors.enabled', default_value: { numerator: 50, denominator: 'HUNDRED' } },
      shadow_enabled: { runtime_key: 'cors.shadow', default_value: { numerator: 0, denominator: 'HUNDRED' } },
    }),
  };
  route.route.weighted_clusters = {
    clusters: [{
      name: 'backend',
      weight: 100,
      typed_per_filter_config: {
        'envoy.filters.http.cors': corsPolicy({ expose_headers: 'x-trace-id' }),
      },
    }],
  };
  delete route.route.cluster;

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(normalized.corsFilterEnabled, true);
  assert.equal(normalized.statPrefix, 'ingress');
  assert.deepEqual(normalized.corsConfig.policy.allowMethods, 'GET,POST');
  const normalizedHost = normalized.virtualHosts[0];
  assert.deepEqual(normalizedHost.corsConfig.policy.allowHeaders, 'content-type');
  const normalizedRoute = normalizedHost.routes.find((entry) => entry.match.value === '/api');
  assert.deepEqual(normalizedRoute.corsConfig.policy.allowOrigins, [{
    kind: 'exact',
    value: 'https://app.example.test',
    ignoreCase: false,
  }]);
  assert.equal(normalizedRoute.corsConfig.policy.allowCredentials, true);
  assert.equal(normalizedRoute.corsConfig.policy.filterEnabledFraction, 500_000);
  assert.equal(normalizedRoute.corsConfig.policy.filterEnabledRuntimeKey, 'cors.enabled');
  assert.equal(normalizedRoute.corsConfig.policy.shadowEnabledRuntimeKey, 'cors.shadow');
  assert.equal(normalizedRoute.action.clusters[0].corsConfig.policy.exposeHeaders, 'x-trace-id');
});

test('parses CSRF policies and per-route overrides across route configuration levels', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.csrf',
    typed_config: csrfPolicy({
      filter_enabled: { runtime_key: 'csrf.enabled', default_value: { numerator: 75, denominator: 'HUNDRED' } },
      shadow_enabled: { default_value: { numerator: 0, denominator: 'HUNDRED' } },
      additional_origins: [{ prefix: 'trusted.example.test' }],
    }),
  });
  const routeConfig = hcm.route_config;
  const host = routeConfig.virtual_hosts[0];
  const route = host.routes.find((entry) => entry.match.prefix === '/api');
  routeConfig.typed_per_filter_config = {
    'envoy.filters.http.csrf': csrfPolicy({ filter_enabled: { default_value: { numerator: 100 } } }),
  };
  host.typed_per_filter_config = {
    'envoy.filters.http.csrf': {
      '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
      disabled: true,
    },
  };
  route.typed_per_filter_config = {
    'envoy.filters.http.csrf': csrfPolicy({
      filter_enabled: { default_value: { numerator: 50 } },
      additional_origins: [{ exact: 'partner.example.test' }],
    }),
  };
  route.route.weighted_clusters = {
    clusters: [{
      name: 'backend',
      weight: 100,
      typed_per_filter_config: {
        'envoy.filters.http.csrf': csrfPolicy({
          filter_enabled: { default_value: { numerator: 25 } },
        }),
      },
    }],
  };
  delete route.route.cluster;

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters[0], {
    kind: 'csrf',
    enabled: true,
    config: {
      filterEnabled: { fractionPerMillion: 750_000, runtimeKey: 'csrf.enabled' },
      shadowEnabled: { fractionPerMillion: 0 },
      additionalOrigins: [{ kind: 'prefix', value: 'trusted.example.test', ignoreCase: false }],
    },
  });
  assert.equal(normalized.csrfPerRouteConfig.config.filterEnabled.fractionPerMillion, 1_000_000);
  const normalizedHost = normalized.virtualHosts[0];
  assert.deepEqual(normalizedHost.csrfPerRouteConfig, { disabled: true });
  const normalizedRoute = normalizedHost.routes.find((entry) => entry.match.value === '/api');
  assert.equal(normalizedRoute.csrfPerRouteConfig.config.filterEnabled.fractionPerMillion, 500_000);
  assert.equal(normalizedRoute.csrfPerRouteConfig.config.additionalOrigins[0].value, 'partner.example.test');
  assert.equal(normalizedRoute.action.clusters[0].csrfPerRouteConfig.config.filterEnabled.fractionPerMillion, 250_000);
});

test('parses Body Size Limit and per-route disablement across route configuration levels', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.body_size_limit',
    typed_config: bodySizeLimitFilterConfig({ max_request_bytes: { value: '18446744073709551615' } }),
  });
  const routeConfig = hcm.route_config;
  const host = routeConfig.virtual_hosts[0];
  const route = host.routes.find((entry) => entry.match.prefix === '/api');
  const disabled = {
    '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
    disabled: true,
  };
  routeConfig.typed_per_filter_config = { 'envoy.filters.http.body_size_limit': disabled };
  host.typed_per_filter_config = { 'envoy.filters.http.body_size_limit': disabled };
  route.typed_per_filter_config = { 'envoy.filters.http.body_size_limit': disabled };
  route.route.weighted_clusters = {
    clusters: [{
      name: 'backend',
      weight: 100,
      typed_per_filter_config: { 'envoy.filters.http.body_size_limit': disabled },
    }],
  };
  delete route.route.cluster;

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(normalized.httpFilters[0].kind, 'body_size_limit');
  assert.equal(normalized.httpFilters[0].config.maxRequestBytes, '18446744073709551615');
  assert.doesNotThrow(() => JSON.stringify(normalized));
  assert.deepEqual(normalized.bodySizeLimitPerRouteConfig, { disabled: true });
  assert.deepEqual(normalized.virtualHosts[0].bodySizeLimitPerRouteConfig, { disabled: true });
  const normalizedRoute = normalized.virtualHosts[0].routes.find((entry) => entry.match.value === '/api');
  assert.deepEqual(normalizedRoute.bodySizeLimitPerRouteConfig, { disabled: true });
  assert.deepEqual(normalizedRoute.action.clusters[0].bodySizeLimitPerRouteConfig, { disabled: true });

  hcm.http_filters[0].typed_config = bodySizeLimitFilterConfig();
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].httpFilters[0].config.maxRequestBytes, '0');
  hcm.http_filters[0].typed_config.max_request_bytes = { value: '18446744073709551616' };
  assert.throws(() => normalizeBootstrap(bootstrap), /must be an unsigned 64-bit integer/);
});

test('parses gzip compressor settings and per-route disable overrides', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.compressor',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor',
      compressor_library: {
        name: 'envoy.compression.gzip.compressor',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip',
          memory_level: { value: 7 },
          compression_level: 'BEST_SPEED',
          compression_strategy: 'FILTERED',
          window_bits: { value: 13 },
          chunk_size: { value: 8192 },
        },
      },
      response_direction_config: {
        common_config: {
          enabled: { default_value: { value: true }, runtime_key: 'compress.response' },
          min_content_length: { value: 64 },
          content_type_matcher: [{ prefix: 'text/' }],
        },
        remove_accept_encoding_header: true,
        weaken_etag_on_compress: true,
        uncompressible_response_codes: [206],
      },
    },
  });
  const routeConfig = hcm.route_config;
  const host = routeConfig.virtual_hosts[0];
  const route = host.routes[1];
  routeConfig.typed_per_filter_config = {
    'envoy.filters.http.compressor': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.compressor.v3.CompressorPerRoute',
      disabled: true,
    },
  };
  route.typed_per_filter_config = {
    'envoy.filters.http.compressor': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.compressor.v3.CompressorPerRoute',
      disabled: true,
    },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.httpFilters[0].kind, 'compressor');
  assert.equal(listener.httpFilters[0].enabled, true);
  const { requestEnabled, requestMinContentLength, requestContentTypes, ...responseConfig } = listener.httpFilters[0].config;
  assert.equal(requestEnabled, false);
  assert.equal(requestMinContentLength, 30);
  assert.ok(requestContentTypes.length > 0);
  assert.deepEqual(responseConfig, {
      responseEnabled: true,
      responseEnabledRuntimeKey: 'compress.response',
      minContentLength: 64,
      contentTypes: [{ kind: 'prefix', value: 'text/', ignoreCase: false }],
      disableOnEtagHeader: false,
      weakenEtagOnCompress: true,
      removeAcceptEncodingHeader: true,
      uncompressibleResponseCodes: [206],
      statusHeaderEnabled: false,
      gzip: { level: 1, strategy: 1, windowBits: 13, memoryLevel: 7, chunkSize: 8192 },
  });
  assert.equal(listener.compressorPerRouteConfig.disabled, true);
  assert.equal(listener.virtualHosts[0].routes[1].compressorPerRouteConfig.disabled, true);

  const routeOverride = structuredClone(bootstrap);
  const overrideHcm = routeOverride.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  delete overrideHcm.route_config.typed_per_filter_config;
  overrideHcm.route_config.virtual_hosts[0].routes[1].typed_per_filter_config = {
    'envoy.filters.http.compressor': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.compressor.v3.CompressorPerRoute',
      overrides: {
        response_direction_config: { remove_accept_encoding_header: { value: false } },
        compressor_library: {
          name: 'envoy.compression.gzip.compressor',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip',
            compression_level: 'BEST_COMPRESSION',
          },
        },
      },
    },
  };
  const routeOverrideConfig = normalizeBootstrap(routeOverride).listeners[0].virtualHosts[0].routes[1].compressorPerRouteConfig;
  assert.deepEqual(routeOverrideConfig, {
    disabled: false,
    responseEnabled: true,
    removeAcceptEncodingHeader: false,
    gzip: { level: 9, strategy: 0, windowBits: 12, memoryLevel: 5, chunkSize: 4_096 },
  });

  const requestCompression = structuredClone(bootstrap);
  requestCompression.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.request_direction_config = {
      common_config: {
        enabled: { default_value: { value: false }, runtime_key: 'compress.request' },
        min_content_length: { value: 48 },
        content_type_matcher: [{ prefix: 'application/' }],
      },
    };
  const requestConfig = normalizeBootstrap(requestCompression).listeners[0].httpFilters[0].config;
  assert.equal(requestConfig.requestEnabled, false);
  assert.equal(requestConfig.requestEnabledRuntimeKey, 'compress.request');
  assert.equal(requestConfig.requestMinContentLength, 48);
  assert.deepEqual(requestConfig.requestContentTypes, [{ kind: 'prefix', value: 'application/', ignoreCase: false }]);

  const statusReporting = structuredClone(bootstrap);
  statusReporting.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.response_direction_config.status_header_enabled = true;
  assert.throws(() => normalizeBootstrap(statusReporting), /status_header_enabled requires compression status reporting/);

  const emptyRuntimeKey = structuredClone(bootstrap);
  emptyRuntimeKey.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.response_direction_config.common_config.enabled = {
      default_value: { value: true },
      runtime_key: '',
    };
  assert.throws(() => normalizeBootstrap(emptyRuntimeKey), /runtime_key must be a non-empty string/);

  const legacyConfig = httpBootstrap(8080);
  legacyConfig.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift({
    name: 'envoy.filters.http.compressor',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor',
      compressor_library: {
        name: 'envoy.compression.gzip.compressor',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip',
        },
      },
      content_length: { value: 128 },
      content_type: ['text/html'],
      disable_on_etag_header: true,
      remove_accept_encoding_header: true,
      runtime_enabled: { default_value: { value: false }, runtime_key: 'legacy.response' },
    },
  });
  const legacyCompressor = normalizeBootstrap(legacyConfig).listeners[0].httpFilters[0].config;
  assert.equal(legacyCompressor.responseEnabled, false);
  assert.equal(legacyCompressor.responseEnabledRuntimeKey, 'legacy.response');
  assert.equal(legacyCompressor.minContentLength, 128);
  assert.deepEqual(legacyCompressor.contentTypes, [{ kind: 'exact', value: 'text/html', ignoreCase: true }]);
  assert.equal(legacyCompressor.disableOnEtagHeader, true);
  assert.equal(legacyCompressor.removeAcceptEncodingHeader, true);
});

test('parses the HTTP buffer filter and scoped request-size overrides', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.buffer',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer',
      max_request_bytes: { value: 16_384 },
    },
  });
  const routeConfig = hcm.route_config;
  const host = routeConfig.virtual_hosts[0];
  const route = host.routes[1];
  routeConfig.typed_per_filter_config = {
    'envoy.filters.http.buffer': bufferPerRoute(12_288),
  };
  host.typed_per_filter_config = {
    'envoy.filters.http.buffer': bufferPerRoute(8_192),
  };
  route.typed_per_filter_config = {
    'envoy.filters.http.buffer': {
      '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
      config: bufferPerRoute(4_096),
    },
  };
  route.route = {
    weighted_clusters: {
      clusters: [{
        name: 'backend',
        weight: 100,
        typed_per_filter_config: {
          'envoy.filters.http.buffer': bufferPerRoute(2_048),
        },
      }],
    },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(listener.httpFilters[0], {
    kind: 'buffer',
    enabled: true,
    config: { maxRequestBytes: 16_384 },
  });
  assert.equal(listener.bufferPerRouteConfig.maxRequestBytes, 12_288);
  assert.equal(listener.virtualHosts[0].bufferPerRouteConfig.maxRequestBytes, 8_192);
  assert.equal(listener.virtualHosts[0].routes[1].bufferPerRouteConfig.maxRequestBytes, 4_096);
  assert.equal(listener.virtualHosts[0].routes[1].action.clusters[0].bufferPerRouteConfig.maxRequestBytes, 2_048);

  const disabled = structuredClone(bootstrap);
  disabled.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config
    .virtual_hosts[0].routes[1].typed_per_filter_config['envoy.filters.http.buffer'] = {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute',
      disabled: true,
    };
  assert.equal(normalizeBootstrap(disabled).listeners[0].virtualHosts[0].routes[1].bufferPerRouteConfig.disabled, true);
});

test('validates positive request limits in HTTP buffer filter configs', () => {
  const base = httpBootstrap(8080);
  const cases = [
    ['missing request limit', undefined, /max_request_bytes is required/],
    ['zero request limit', { value: 0 }, /max_request_bytes must be an integer from 1 through 4294967295/],
  ];
  for (const [name, maxRequestBytes, error] of cases) {
    const bootstrap = structuredClone(base);
    const filter = {
      name: 'envoy.filters.http.buffer',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer',
        ...(maxRequestBytes === undefined ? {} : { max_request_bytes: maxRequestBytes }),
      },
    };
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift(filter);
    assert.throws(() => normalizeBootstrap(bootstrap), error, name);
  }

  const invalidOverride = structuredClone(base);
  const invalidHcm = invalidOverride.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  invalidHcm.http_filters.unshift({
    name: 'envoy.filters.http.buffer',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer',
      max_request_bytes: { value: 1 },
    },
  });
  invalidHcm.route_config.virtual_hosts[0].routes[1].typed_per_filter_config = {
    'envoy.filters.http.buffer': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute',
      disabled: false,
    },
  };
  assert.throws(() => normalizeBootstrap(invalidOverride), /disabled must be true/);

  invalidHcm.route_config.virtual_hosts[0].routes[1].typed_per_filter_config['envoy.filters.http.buffer'] = {
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute',
  };
  assert.throws(() => normalizeBootstrap(invalidOverride), /requires exactly one of disabled, buffer/);
});

test('parses HTTP local rate-limit buckets, defaults, and route scopes', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig({
      token_bucket: { max_tokens: 3, tokens_per_fill: { value: 2 }, fill_interval: '0.25s' },
      status: { code: 'TooManyRequests' },
      filter_enabled: { default_value: { numerator: 100, denominator: 'HUNDRED' }, runtime_key: 'limits.enabled' },
      filter_enforced: { default_value: { numerator: 100, denominator: 'HUNDRED' } },
      request_headers_to_add_when_not_enforced: [{ header: { key: 'x-local-limit', value: '%REQ(x-user)%' } }],
      response_headers_to_add: [{ header: { key: 'x-rate-source', value: 'local' } }],
      local_rate_limit_per_downstream_connection: true,
      rate_limited_as_resource_exhausted: true,
      enable_x_ratelimit_headers: 'DRAFT_VERSION_03',
      enable_retry_after_header: true,
    }),
  });
  const routeConfig = hcm.route_config;
  const host = routeConfig.virtual_hosts[0];
  routeConfig.typed_per_filter_config = { 'envoy.filters.http.local_ratelimit': localRateLimitPerRoute({ stat_prefix: 'routes' }) };
  host.typed_per_filter_config = { 'envoy.filters.http.local_ratelimit': localRateLimitPerRoute({ stat_prefix: 'hosts' }) };
  host.routes[1].typed_per_filter_config = {
    'envoy.filters.http.local_ratelimit': {
      '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
      config: localRateLimitPerRoute({ stat_prefix: 'route' }),
    },
  };
  host.routes[1].route = {
    weighted_clusters: {
      clusters: [{
        name: 'backend',
        weight: 100,
        typed_per_filter_config: {
          'envoy.filters.http.local_ratelimit': localRateLimitPerRoute({ stat_prefix: 'weighted' }),
        },
      }],
    },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(listener.httpFilters[0], {
    kind: 'local_rate_limit',
    enabled: true,
    config: {
      statPrefix: 'local',
      status: 429,
      tokenBucket: { maxTokens: 3, tokensPerFill: 2, fillIntervalMs: 250 },
      descriptors: [],
      rateLimits: [],
      stage: 0,
      vhRateLimits: 'OVERRIDE',
      alwaysConsumeDefaultTokenBucket: true,
      rateLimitedAsResourceExhausted: true,
      enableXRateLimitHeaders: true,
      maxDynamicDescriptors: 20,
      filterEnabled: { fractionPerMillion: 1_000_000, runtimeKey: 'limits.enabled' },
      filterEnforced: { fractionPerMillion: 1_000_000 },
      requestHeadersToAddWhenNotEnforced: [{
        name: 'x-local-limit', value: '%REQ(x-user)%', appendAction: 'APPEND_IF_EXISTS_OR_ADD', keepEmptyValue: false, formatValue: true,
      }],
      responseHeadersToAdd: [{
        name: 'x-rate-source', value: 'local', appendAction: 'APPEND_IF_EXISTS_OR_ADD', keepEmptyValue: false, formatValue: true,
      }],
      perDownstreamConnection: true,
      enableRetryAfterHeader: true,
    },
  });
  assert.equal(listener.localRateLimitPerRouteConfig.config.statPrefix, 'routes');
  assert.equal(listener.virtualHosts[0].localRateLimitPerRouteConfig.config.statPrefix, 'hosts');
  assert.equal(listener.virtualHosts[0].routes[1].localRateLimitPerRouteConfig.config.statPrefix, 'route');
  assert.equal(listener.virtualHosts[0].routes[1].action.clusters[0].localRateLimitPerRouteConfig.config.statPrefix, 'weighted');

  const defaults = httpBootstrap(8080);
  defaults.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig(),
  });
  assert.deepEqual(normalizeBootstrap(defaults).listeners[0].httpFilters[0].config.filterEnabled, { fractionPerMillion: 0 });
  assert.deepEqual(normalizeBootstrap(defaults).listeners[0].httpFilters[0].config.filterEnforced, { fractionPerMillion: 0 });
  assert.equal(normalizeBootstrap(defaults).listeners[0].httpFilters[0].config.alwaysConsumeDefaultTokenBucket, true);
  assert.equal(normalizeBootstrap(defaults).listeners[0].httpFilters[0].config.rateLimitedAsResourceExhausted, false);
});

test('requires valid token buckets for per-route local rate limiting', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig(),
  });
  const route = hcm.route_config.virtual_hosts[0].routes[1];
  route.typed_per_filter_config = {
    'envoy.filters.http.local_ratelimit': localRateLimitConfig(),
  };
  assert.throws(() => normalizeBootstrap(bootstrap), /token_bucket is required for per-route local rate-limit configuration/);

  delete route.typed_per_filter_config;
  const tooShort = structuredClone(bootstrap);
  tooShort.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.token_bucket = { max_tokens: 1, fill_interval: '0.049s' };
  assert.throws(() => normalizeBootstrap(tooShort), /fill_interval must be at least 50ms/);
});

test('accepts short positive intervals for always-empty local rate-limit buckets', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig({
      token_bucket: { max_tokens: 0, fill_interval: '0.001s' },
    }),
  });

  assert.equal(normalizeBootstrap(bootstrap).listeners[0].httpFilters[0].config.tokenBucket.fillIntervalMs, 1);

  hcm.http_filters[0].typed_config.token_bucket = { max_tokens: 0 };
  assert.throws(() => normalizeBootstrap(bootstrap), /fill_interval must be greater than zero/);
});

test('rejects local rate-limit modes that need cluster coordination', () => {
  for (const unsupported of [
    { local_cluster_rate_limit: {} },
  ]) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift({
      name: 'envoy.filters.http.local_ratelimit',
      typed_config: localRateLimitConfig(unsupported),
    });
    assert.throws(() => normalizeBootstrap(bootstrap), /requires cluster-wide local rate-limit behavior/);
  }
});

test('parses local rate-limit descriptors and route descriptor policies', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig({
      token_bucket: { max_tokens: 4, fill_interval: '1s' },
      descriptors: [{
        entries: [{ key: 'user_id' }],
        token_bucket: { max_tokens: 1, fill_interval: '60s' },
        shadow_mode: true,
      }],
      always_consume_default_token_bucket: { value: false },
      max_dynamic_descriptors: { value: 7 },
      vh_rate_limits: 'INCLUDE',
      rate_limits: [
        {
          actions: [{ generic_key: { descriptor_value: 'weighted', descriptor_key: 'user_id' } }],
          hits_addend: { number: { value: 2 } },
        },
        {
          actions: [{ request_headers: { header_name: 'x-user', descriptor_key: 'user_id' } }],
          hits_addend: { format: '%REQ(x-usage)%', is_negative_hits: true },
        },
      ],
    }),
  });
  const host = hcm.route_config.virtual_hosts[0];
  host.rate_limits = [{ stage: { value: 1 }, actions: [{ generic_key: { descriptor_value: 'host-key' } }] }];
  host.routes[1].route.rate_limits = [{
    actions: [
      { request_headers: { header_name: 'x-user', descriptor_key: 'user_id' } },
      { generic_key: { descriptor_value: 'route-key', descriptor_key: 'scope' } },
    ],
  }];

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(listener.httpFilters[0].config.descriptors, [{
    entries: [{ key: 'user_id', value: '' }],
    tokenBucket: { maxTokens: 1, tokensPerFill: 1, fillIntervalMs: 60_000 },
    shadowMode: true,
  }]);
  assert.equal(listener.httpFilters[0].config.alwaysConsumeDefaultTokenBucket, false);
  assert.equal(listener.httpFilters[0].config.maxDynamicDescriptors, 7);
  assert.equal(listener.httpFilters[0].config.vhRateLimits, 'INCLUDE');
  assert.deepEqual(listener.httpFilters[0].config.rateLimits, [
    {
      stage: 0,
      actions: [{ kind: 'generic_key', descriptorKey: 'user_id', descriptorValue: 'weighted' }],
      hitsAddend: { kind: 'number', value: 2, isNegativeHits: false },
    },
    {
      stage: 0,
      actions: [{ kind: 'request_headers', headerName: 'x-user', descriptorKey: 'user_id', skipIfAbsent: false }],
      hitsAddend: { kind: 'format', value: '%REQ(x-usage)%', isNegativeHits: true },
    },
  ]);
  assert.deepEqual(listener.virtualHosts[0].rateLimits, [{
    stage: 1,
    actions: [{ kind: 'generic_key', descriptorKey: 'generic_key', descriptorValue: 'host-key' }],
  }]);
  assert.deepEqual(listener.virtualHosts[0].routes[1].rateLimits, [{
    stage: 0,
    actions: [
      { kind: 'request_headers', headerName: 'x-user', descriptorKey: 'user_id', skipIfAbsent: false },
      { kind: 'generic_key', descriptorKey: 'scope', descriptorValue: 'route-key' },
    ],
  }]);

  const routeHitsAddend = structuredClone(bootstrap);
  routeHitsAddend.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.route_config.virtual_hosts[0].routes[1].route.rate_limits[0].hits_addend = { number: { value: 2 } };
  assert.throws(() => normalizeBootstrap(routeHitsAddend), /hits_addend is only supported in filter-specific rate_limits/);

  const filterStage = structuredClone(bootstrap);
  filterStage.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.rate_limits[0].stage = { value: 0 };
  assert.throws(() => normalizeBootstrap(filterStage), /stage is not supported in filter-level rate_limits/);
});

test('parses global HTTP rate limits and validates per-route policy support', () => {
  const makeBootstrap = (perRoute = {}) => {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.clusters[0].http2_protocol_options = {};
    const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    hcm.http_filters.unshift({
      name: 'envoy.filters.http.ratelimit',
      typed_config: httpRateLimitConfig({
        stage: 2,
        request_type: 'external',
        timeout: '0.075s',
        failure_mode_deny: true,
        rate_limits: [{
          actions: [{ generic_key: { descriptor_key: 'tier', descriptor_value: 'standard' } }],
          hits_addend: { number: { value: 4 } },
        }],
        filter_enabled: { default_value: { numerator: 80, denominator: 'HUNDRED' } },
        filter_enforced: { default_value: { numerator: 60, denominator: 'HUNDRED' } },
        enable_x_ratelimit_headers: 'DRAFT_VERSION_03',
        enable_retry_after_header: true,
      }),
    });
    hcm.route_config.virtual_hosts[0].routes[1].typed_per_filter_config = {
      'envoy.filters.http.ratelimit': {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute',
        domain: 'tenant-api',
        vh_rate_limits: 'INCLUDE',
        rate_limits: [{
          apply_on_stream_done: true,
          actions: [{ generic_key: { descriptor_key: 'phase', descriptor_value: 'response' } }],
          hits_addend: { format: '%RESP(x-usage)%' },
          limit: { rate_limit: { requests_per_unit: 20, unit: 'MINUTE' } },
          x_ratelimit_option: 'OFF',
        }],
      },
    };
    Object.assign(
      hcm.route_config.virtual_hosts[0].routes[1].typed_per_filter_config['envoy.filters.http.ratelimit'],
      perRoute,
    );
    return bootstrap;
  };

  const listener = normalizeBootstrap(makeBootstrap()).listeners[0];
  assert.equal(listener.httpFilters[0].kind, 'rate_limit');
  assert.equal(listener.httpFilters[0].config.domain, 'api');
  assert.equal(listener.httpFilters[0].config.stage, 2);
  assert.equal(listener.httpFilters[0].config.requestType, 'EXTERNAL');
  assert.equal(listener.httpFilters[0].config.timeoutMs, 75);
  assert.deepEqual(listener.httpFilters[0].config.rateLimits[0].hitsAddend, {
    kind: 'number',
    value: 4,
    isNegativeHits: false,
  });
  assert.equal(listener.httpFilters[0].config.failureModeDeny, true);
  assert.equal(listener.httpFilters[0].config.enableXRateLimitHeaders, true);
  assert.equal(listener.httpFilters[0].config.enableRetryAfterHeader, true);
  assert.deepEqual(listener.virtualHosts[0].routes[1].rateLimitPerRouteConfig, {
    disabled: false,
    domain: 'tenant-api',
    vhRateLimits: 'INCLUDE',
    rateLimits: [{
      stage: 0,
      actions: [{ kind: 'generic_key', descriptorKey: 'phase', descriptorValue: 'response' }],
      applyOnStreamDone: true,
      hitsAddend: { kind: 'format', value: '%RESP(x-usage)%', isNegativeHits: false },
      limit: { kind: 'static', requestsPerUnit: 20, unit: 'MINUTE' },
      xRateLimitOption: 'OFF',
    }],
  });

  const grpcServiceTimeout = makeBootstrap();
  const grpcService = grpcServiceTimeout.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.rate_limit_service.grpc_service;
  grpcService.timeout = '2s';
  assert.equal(normalizeBootstrap(grpcServiceTimeout).listeners[0].httpFilters[0].config.timeoutMs, 75);

  const defaultFilterTimeout = makeBootstrap();
  const filterConfig = defaultFilterTimeout.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config;
  delete filterConfig.timeout;
  filterConfig.rate_limit_service.grpc_service.timeout = '2s';
  assert.equal(normalizeBootstrap(defaultFilterTimeout).listeners[0].httpFilters[0].config.timeoutMs, 20);

  const genericRouteHitsAddend = makeBootstrap();
  genericRouteHitsAddend.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.route_config.virtual_hosts[0].routes[1].route.rate_limits = [{
      actions: [{ generic_key: { descriptor_value: 'route' } }],
      hits_addend: { number: { value: 2 } },
    }];
  assert.throws(() => normalizeBootstrap(genericRouteHitsAddend), /hits_addend is only supported in filter-specific rate_limits/);

  const genericVirtualHostHitsAddend = makeBootstrap();
  genericVirtualHostHitsAddend.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.route_config.virtual_hosts[0].rate_limits = [{
      actions: [{ generic_key: { descriptor_value: 'host' } }],
      hits_addend: { number: { value: 2 } },
    }];
  assert.throws(() => normalizeBootstrap(genericVirtualHostHitsAddend), /hits_addend is only supported in filter-specific rate_limits/);

  assert.throws(() => normalizeBootstrap(makeBootstrap({
    rate_limits: [{ stage: { value: 0 }, actions: [{ generic_key: { descriptor_value: 'response' } }] }],
  })), /stage is not supported in per-route filter rate_limits/);
  assert.throws(() => normalizeBootstrap(makeBootstrap({
    rate_limits: [{ disable_key: 'billing', actions: [{ generic_key: { descriptor_value: 'response' } }] }],
  })), /disable_key is not supported in per-route filter rate_limits/);
  assert.throws(() => normalizeBootstrap(makeBootstrap({
    rate_limits: [{
      actions: [{ dynamic_metadata: {
        descriptor_key: 'plan',
        metadata_key: { key: 'envoy.billing', path: [{ key: 'plan' }] },
      } }],
    }],
  })), /does not support the dynamic_metadata action/);
  assert.throws(() => normalizeBootstrap(makeBootstrap({ override_option: 'OVERRIDE_POLICY' })), /override_option is not implemented/);
  assert.throws(() => normalizeBootstrap(makeBootstrap({ rate_limits: [{ actions: [{ generic_key: { descriptor_value: 'response' } }], limit: {} }] })), /requires exactly one of dynamic_metadata, rate_limit/);
});

test('parses dynamic and route-entry metadata local rate-limit actions', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig({
      token_bucket: { max_tokens: 4, fill_interval: '1s' },
      rate_limits: [
        {
          actions: [{
            dynamic_metadata: {
              descriptor_key: 'legacy-plan',
              metadata_key: { key: 'envoy.billing', path: [{ key: 'plans' }, { index: 0 }] },
              default_value: 'standard',
            },
          }],
        },
        {
          actions: [
            { metadata: {
              descriptor_key: 'request-plan',
              metadata_key: { key: 'envoy.billing', path: [{ key: 'plan' }] },
              source: 'DYNAMIC',
              skip_if_absent: true,
            } },
            { metadata: {
                descriptor_key: 'route-plan',
                metadata_key: { key: 'envoy.billing', path: [{ key: 'plan' }] },
                source: 'ROUTE_ENTRY',
                default_value: 'standard',
              } },
            { metadata: {
              descriptor_key: 'cluster-plan',
              metadata_key: { key: 'envoy.billing', path: [{ key: 'plan' }] },
              source: 'CLUSTER_ENTRY',
              skip_if_absent: true,
            } },
          ],
        },
        {
          actions: [{ remote_address_match: {
            descriptor_value: '%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%',
            default_value: 'unknown',
            address_matcher: {
              ranges: [{ address_prefix: '192.0.2.0', prefix_len: 24 }],
              invert_match: true,
            },
          } }],
        },
      ],
    }),
  });

  const normalized = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0].config.rateLimits;
  assert.deepEqual(normalized, [
    {
      stage: 0,
      actions: [{
        kind: 'dynamic_metadata',
        descriptorKey: 'legacy-plan',
        metadataKey: { namespace: 'envoy.billing', path: [{ kind: 'key', key: 'plans' }, { kind: 'index', index: 0 }] },
        defaultValue: 'standard',
      }],
    },
    {
      stage: 0,
      actions: [
        {
          kind: 'metadata',
          descriptorKey: 'request-plan',
          metadataKey: { namespace: 'envoy.billing', path: [{ kind: 'key', key: 'plan' }] },
          source: 'DYNAMIC',
          skipIfAbsent: true,
        },
        {
          kind: 'metadata',
          descriptorKey: 'route-plan',
          metadataKey: { namespace: 'envoy.billing', path: [{ kind: 'key', key: 'plan' }] },
          source: 'ROUTE_ENTRY',
          defaultValue: 'standard',
          skipIfAbsent: false,
        },
        {
          kind: 'metadata',
          descriptorKey: 'cluster-plan',
          metadataKey: { namespace: 'envoy.billing', path: [{ kind: 'key', key: 'plan' }] },
          source: 'CLUSTER_ENTRY',
          skipIfAbsent: true,
        },
      ],
    },
    {
      stage: 0,
      actions: [{
        kind: 'remote_address_match',
        descriptorKey: 'remote_address_match',
        descriptorValue: '%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%',
        defaultValue: 'unknown',
        ranges: [{ addressPrefix: '192.0.2.0', prefixLength: 24 }],
        invertMatch: true,
      }],
    },
  ]);

  const unsupportedSource = structuredClone(bootstrap);
  unsupportedSource.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.rate_limits[0].actions[0] = {
      metadata: {
        descriptor_key: 'cluster-plan',
        metadata_key: { key: 'envoy.billing', path: [{ key: 'plan' }] },
        source: 'CLUSTER_LOCALITY_ENTRY',
      },
    };
  assert.throws(() => normalizeBootstrap(unsupportedSource), /CLUSTER_LOCALITY_ENTRY requires upstream host-selection behavior/);

  const unsupportedAddress = structuredClone(bootstrap);
  unsupportedAddress.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.rate_limits[2].actions[0].remote_address_match
    .address_matcher.ranges[0].address_prefix = '192.0.2.999';
  assert.throws(() => normalizeBootstrap(unsupportedAddress), /address_prefix must be an IPv4 or IPv6 address/);
});

test('parses HTTP matching inputs as local rate-limit descriptor extensions', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig({
      token_bucket: { max_tokens: 4, fill_interval: '1s' },
      rate_limits: [
        { actions: [{ extension: {
          name: 'envoy.matching.inputs.request_headers',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput',
            header_name: 'x-user',
          },
        } }] },
        { actions: [{ extension: {
          name: 'envoy.matching.inputs.dynamic_metadata',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput',
            filter: 'envoy.billing',
            path: [{ key: 'plan' }],
          },
        } }] },
        { actions: [{ extension: {
          name: 'envoy.matching.inputs.source_ip',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput',
          },
        } }] },
        { actions: [{ extension: {
          name: 'envoy.matching.inputs.source_type',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceTypeInput',
          },
        } }] },
      ],
    }),
  });

  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].httpFilters[0].config.rateLimits, [
    {
      stage: 0,
      actions: [{
        kind: 'extension',
        descriptorKey: 'envoy.matching.inputs.request_headers',
        input: { kind: 'request_header', name: 'x-user' },
      }],
    },
    {
      stage: 0,
      actions: [{
        kind: 'extension',
        descriptorKey: 'envoy.matching.inputs.dynamic_metadata',
        input: { kind: 'dynamic_metadata', filter: 'envoy.billing', path: [{ kind: 'key', key: 'plan' }] },
      }],
    },
    {
      stage: 0,
      actions: [{ kind: 'extension', descriptorKey: 'envoy.matching.inputs.source_ip', input: { kind: 'source_ip' } }],
    },
    {
      stage: 0,
      actions: [{ kind: 'extension', descriptorKey: 'envoy.matching.inputs.source_type', input: { kind: 'source_type' } }],
    },
  ]);

  const unsupportedInput = structuredClone(bootstrap);
  unsupportedInput.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.rate_limits[0].actions[0].extension.name = 'custom.descriptor';
  assert.throws(() => normalizeBootstrap(unsupportedInput), /unsupported HTTP matching input custom\.descriptor/);
});

test('validates local rate-limit hit addend forms and bounds', () => {
  const makeBootstrap = (hitsAddend) => {
    const bootstrap = httpBootstrap(8080);
    const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    hcm.http_filters.unshift({
      name: 'envoy.filters.http.local_ratelimit',
      typed_config: localRateLimitConfig({
        token_bucket: { max_tokens: 4, fill_interval: '1s' },
        rate_limits: [{
          actions: [{ generic_key: { descriptor_value: 'weighted' } }],
          hits_addend: hitsAddend,
        }],
      }),
    });
    return bootstrap;
  };

  assert.equal(normalizeBootstrap(makeBootstrap({ number: { value: 0 } }))
    .listeners[0].httpFilters[0].config.rateLimits[0].hitsAddend.value, 0);
  assert.throws(() => normalizeBootstrap(makeBootstrap({ number: { value: 1_000_000_001 } })), /must be an integer from 0 through 1000000000/);
  assert.throws(() => normalizeBootstrap(makeBootstrap({
    number: { value: 2 },
    format: '%REQ(x-usage)%',
  })), /must contain either number or format/);
  assert.throws(() => normalizeBootstrap(makeBootstrap({ format: '2' })), /must contain exactly one substitution/);
  assert.throws(() => normalizeBootstrap(makeBootstrap({ format: '%UNSUPPORTED_FIELD%' })), /unsupported HTTP header formatter operator/);
  assert.equal(normalizeBootstrap(makeBootstrap({ format: '%DYNAMIC_METADATA(envoy.billing:usage:units)%' }))
    .listeners[0].httpFilters[0].config.rateLimits[0].hitsAddend.value, '%DYNAMIC_METADATA(envoy.billing:usage:units)%');
  assert.equal(normalizeBootstrap(makeBootstrap({ format: '%METADATA(DYNAMIC:envoy.billing:usage:units)%' }))
    .listeners[0].httpFilters[0].config.rateLimits[0].hitsAddend.value, '%METADATA(DYNAMIC:envoy.billing:usage:units)%');
  assert.throws(() => normalizeBootstrap(makeBootstrap({ format: '%DYNAMIC_METADATA(:usage)%' })), /DYNAMIC_METADATA requires a namespace/);
  assert.equal(normalizeBootstrap(makeBootstrap({ format: '%METADATA(ROUTE:envoy.billing:usage)%' }))
    .listeners[0].httpFilters[0].config.rateLimits[0].hitsAddend.value, '%METADATA(ROUTE:envoy.billing:usage)%');
  for (const metadataType of ['CLUSTER', 'UPSTREAM_HOST', 'VIRTUAL_HOST', 'LISTENER', 'LISTENER_FILTER_CHAIN']) {
    const format = `%METADATA(${metadataType}:envoy.billing:usage)%`;
    assert.equal(normalizeBootstrap(makeBootstrap({ format }))
      .listeners[0].httpFilters[0].config.rateLimits[0].hitsAddend.value, format);
  }
  assert.throws(() => normalizeBootstrap(makeBootstrap({ format: '%METADATA(UNKNOWN:envoy.billing:usage)%' })), /METADATA requires a supported metadata type/);
  const emptyMetadataNamespace = makeBootstrap({ format: '%METADATA(DYNAMIC:envoy.billing:usage)%' });
  emptyMetadataNamespace.static_resources.listeners[0].metadata = { filter_metadata: { '': { value: 'invalid' } } };
  assert.throws(() => normalizeBootstrap(emptyMetadataNamespace), /filter_metadata namespace keys must be non-empty/);
});

test('defaults blank descriptor keys and accepts per-connection wildcard descriptors', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig({
      local_rate_limit_per_downstream_connection: true,
      descriptors: [{
        entries: [{ key: 'user_id' }],
        token_bucket: { max_tokens: 1, fill_interval: '60s' },
      }],
      rate_limits: [{
        actions: [
          { generic_key: { descriptor_value: 'group', descriptor_key: '' } },
          {
            header_value_match: {
              descriptor_value: 'header-present',
              descriptor_key: '',
              headers: [{ name: 'x-enabled', present_match: true }],
            },
          },
          {
            query_parameter_value_match: {
              descriptor_value: 'query-present',
              descriptor_key: '',
              query_parameters: [{ name: 'enabled', present_match: true }],
            },
          },
        ],
      }],
    }),
  });

  const filter = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0];
  assert.equal(filter.config.perDownstreamConnection, true);
  assert.deepEqual(filter.config.rateLimits[0].actions.map(({ descriptorKey }) => descriptorKey), [
    'generic_key',
    'header_match',
    'query_match',
  ]);

  const duplicateBootstrap = httpBootstrap(8080);
  const duplicateHcm = duplicateBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  duplicateHcm.http_filters.unshift({
    name: 'envoy.filters.http.local_ratelimit',
    typed_config: localRateLimitConfig({
      descriptors: [
        { entries: [{ key: 'group', value: 'same' }], token_bucket: { max_tokens: 1, fill_interval: '1s' } },
        { entries: [{ key: 'group', value: 'same' }], token_bucket: { max_tokens: 2, fill_interval: '1s' } },
      ],
    }),
  });
  assert.throws(() => normalizeBootstrap(duplicateBootstrap), /must not contain duplicate descriptors/);
});

test('parses gzip decompressor settings and defaults both directions on', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.decompressor',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.decompressor.v3.Decompressor',
      decompressor_library: {
        name: 'envoy.compression.gzip.decompressor',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.compression.gzip.decompressor.v3.Gzip',
          window_bits: { value: 14 },
          chunk_size: { value: 8192 },
          max_inflate_ratio: { value: 200 },
        },
      },
    },
  });
  const parsed = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0];
  assert.equal(parsed.kind, 'decompressor');
  assert.equal(parsed.enabled, true);
  assert.deepEqual(parsed.config, {
    requestEnabled: true,
    responseEnabled: true,
    advertiseAcceptEncoding: true,
    requestIgnoreNoTransformHeader: false,
    responseIgnoreNoTransformHeader: false,
    gzip: { windowBits: 14, chunkSize: 8192, maxInflateRatio: 200 },
  });

  hcm.http_filters[0].typed_config.request_direction_config = {
    common_config: {
      enabled: { default_value: { value: false }, runtime_key: 'decompress.request' },
      ignore_no_transform_header: true,
    },
    advertise_accept_encoding: { value: false },
  };
  hcm.http_filters[0].typed_config.response_direction_config = {
    common_config: {
      enabled: { default_value: { value: true }, runtime_key: 'decompress.response' },
      ignore_no_transform_header: true,
    },
  };
  const overrides = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0].config;
  assert.equal(overrides.requestEnabled, false);
  assert.equal(overrides.requestEnabledRuntimeKey, 'decompress.request');
  assert.equal(overrides.advertiseAcceptEncoding, false);
  assert.equal(overrides.requestIgnoreNoTransformHeader, true);
  assert.equal(overrides.responseEnabled, true);
  assert.equal(overrides.responseEnabledRuntimeKey, 'decompress.response');
  assert.equal(overrides.responseIgnoreNoTransformHeader, true);

  const invalid = structuredClone(bootstrap);
  invalid.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.decompressor_library.typed_config.max_inflate_ratio = { value: 1033 };
  assert.throws(() => normalizeBootstrap(invalid), /max_inflate_ratio must be an integer from 1 through 1032/);
});

test('parses health-check matching, pass-through settings, and response caching', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.node = { cluster: 'ingress' };
  const filters = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters;
  filters.unshift({
    name: 'envoy.filters.http.health_check',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck',
      pass_through_mode: { value: true },
      cache_time: '0.250s',
      cluster_min_healthy_percentages: { backend: { value: 75 } },
      headers: [{ name: ':path', exact_match: '/healthz' }],
    },
  });
  const normalized = normalizeBootstrap(bootstrap);
  assert.equal(normalized.clusterName, 'ingress');
  assert.deepEqual(normalized.listeners[0].httpFilters[0], {
    kind: 'health_check',
    enabled: true,
    config: {
      passThroughMode: true,
      cacheTimeMs: 250,
      clusterMinHealthyPercentages: [{ name: 'backend', percentage: 75 }],
      headers: [{
        name: ':path',
        kind: 'exact',
        value: '/healthz',
        present: true,
        invert: false,
        missingAsEmpty: false,
        ignoreCase: false,
      }],
    },
  });

  const missingPassThrough = httpBootstrap(8080);
  missingPassThrough.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift({
    name: 'envoy.filters.http.health_check',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck',
    },
  });
  assert.throws(() => normalizeBootstrap(missingPassThrough), /pass_through_mode is required/);

  const invalidCache = httpBootstrap(8080);
  invalidCache.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift({
    name: 'envoy.filters.http.health_check',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck',
      pass_through_mode: false,
      cache_time: '1s',
    },
  });
  assert.throws(() => normalizeBootstrap(invalidCache), /cache_time requires pass_through_mode to be true/);
});

test('parses deprecated virtual-host and route CORS policies when typed policies are absent', () => {
  const bootstrap = httpBootstrap(8080);
  addCorsFilter(bootstrap);
  const host = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0];
  const route = host.routes.find((entry) => entry.match.prefix === '/api');
  host.cors = { allow_origin_string_match: [{ prefix: 'https://' }], allow_methods: 'GET' };
  route.route.cors = { allow_origin_string_match: [{ exact: 'https://specific.example.test' }], expose_headers: 'x-id' };

  const normalizedHost = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0];
  assert.equal(normalizedHost.legacyCorsPolicy.allowMethods, 'GET');
  const normalizedRoute = normalizedHost.routes.find((entry) => entry.match.value === '/api');
  assert.equal(normalizedRoute.legacyCorsPolicy.allowOrigins[0].kind, 'exact');
  assert.equal(normalizedRoute.legacyCorsPolicy.exposeHeaders, 'x-id');
});

test('parses CDN Loop filter settings and requires a configured CDN identifier', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.cdn_loop',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig',
      cdn_id: 'edge.example.test:8443',
      max_allowed_occurrences: 2,
    },
  });
  const filter = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0];
  assert.deepEqual(filter, {
    kind: 'cdn_loop',
    enabled: true,
    config: { cdnId: 'edge.example.test:8443', maxAllowedOccurrences: 2 },
  });

  const invalidIdentifier = structuredClone(bootstrap);
  invalidIdentifier.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.cdn_id = '';
  assert.throws(() => normalizeBootstrap(invalidIdentifier), /cdn_id must be a non-empty string/);

  const invalidOccurrences = structuredClone(bootstrap);
  invalidOccurrences.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.max_allowed_occurrences = -1;
  assert.throws(() => normalizeBootstrap(invalidOccurrences), /max_allowed_occurrences must be an unsigned integer/);
});

test('preserves explicit CORS FilterConfig disabled overrides', () => {
  const bootstrap = httpBootstrap(8080);
  addCorsFilter(bootstrap);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const routeConfig = hcm.route_config;
  const host = routeConfig.virtual_hosts[0];
  const route = host.routes.find((entry) => entry.match.prefix === '/api');
  routeConfig.typed_per_filter_config = {
    'envoy.filters.http.cors': {
      '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
      disabled: true,
    },
  };
  host.typed_per_filter_config = {
    'envoy.filters.http.cors': {
      '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
      disabled: false,
      config: corsPolicy({ allow_methods: 'GET' }),
    },
  };
  route.typed_per_filter_config = {
    'envoy.filters.http.cors': corsPolicy({ allow_origin_string_match: [{ exact: 'https://app.example.test' }] }),
  };

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(normalized.corsConfig.disabled, true);
  assert.equal(normalized.virtualHosts[0].corsConfig.disabled, false);
  const normalizedRoute = normalized.virtualHosts[0].routes.find((entry) => entry.match.value === '/api');
  assert.equal(normalizedRoute.corsConfig.disabled, false);
});

test('accepts an explicitly enabled empty CORS FilterConfig', () => {
  const bootstrap = httpBootstrap(8080);
  addCorsFilter(bootstrap);
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0]
    .routes.find((entry) => entry.match.prefix === '/api');
  route.typed_per_filter_config = {
    'envoy.filters.http.cors': {
      '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
      disabled: false,
      config: {},
    },
  };

  const normalizedRoute = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes
    .find((entry) => entry.match.value === '/api');
  assert.equal(normalizedRoute.corsConfig.policy, undefined);
  assert.equal(normalizedRoute.corsConfig.disabled, false);
});

test('validates CORS filter placement and policy configuration', () => {
  const cases = [
    ['CORS after router', (bootstrap) => {
      const filters = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters;
      filters.push({ name: 'envoy.filters.http.cors', typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.cors.v3.Cors' } });
    }, /must end with one envoy\.filters\.http\.router/],
    ['unsupported origin matcher extension', (bootstrap) => {
      addCorsFilter(bootstrap);
      const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
      route.typed_per_filter_config = { 'envoy.filters.http.cors': corsPolicy({ allow_origin_string_match: [{ custom: { name: 'custom' } }] }) };
    }, /custom requires a configured string matcher extension/],
    ['non-CORS per-filter configuration', (bootstrap) => {
      const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
      routeConfig.typed_per_filter_config = { 'envoy.filters.http.ratelimit': {} };
    }, /envoy\.filters\.http\.ratelimit requires its HTTP filter behavior/],
  ];

  for (const [name, update, error] of cases) {
    const bootstrap = httpBootstrap(8080);
    update(bootstrap);
    assert.throws(() => normalizeBootstrap(bootstrap), error, name);
  }

  const disabled = httpBootstrap(8080);
  addCorsFilter(disabled, { disabled: true });
  assert.equal(normalizeBootstrap(disabled).listeners[0].corsFilterEnabled, false);
});

test('preserves ordered HTTP filter configurations and validates header mutations', () => {
  const bootstrap = httpBootstrap(8080);
  const filters = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters;
  const router = filters.at(-1);
  filters.splice(0, filters.length, {
    name: 'envoy.filters.http.header_mutation',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation',
      mutations: {
        request_mutations: [
          { append: { header: { key: 'x-filter-order', value: 'first' } } },
          { remove_on_match: { key_matcher: { prefix: 'x-private-' } } },
        ],
        request_trailers_mutations: [
          { remove: 'x-request-secret' },
          { append: { header: { key: 'x-request-filtered', value: 'present' } } },
        ],
        query_parameter_mutations: [
          { remove: 'legacy' },
          { append: { record: { key: 'source', value: '%REQ(x-source)%' }, action: 'OVERWRITE_IF_EXISTS_OR_ADD' } },
        ],
        response_mutations: [
          { append: { header: { key: 'x-filter-response', value: 'first' } } },
        ],
        response_trailers_mutations: [
          { remove: 'x-response-secret' },
          { append: { header: { key: 'x-response-filtered', value: 'present' } } },
        ],
      },
    },
  }, {
    name: 'envoy.filters.http.header_mutation',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation',
      mutations: {
        request_mutations: [
          { append: { header: { key: 'x-filter-order', value: 'second' } } },
        ],
        response_mutations: [
          { append: { header: { key: 'x-filter-response', value: 'second' } } },
        ],
      },
    },
  }, router);

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters.map((filter) => filter.kind), ['header_mutation', 'header_mutation', 'router']);
  assert.deepEqual(normalized.httpFilters[0].mutations.requestOperations.map((operation) => operation.kind), [
    'append',
    'remove_on_match',
  ]);
  assert.equal(normalized.httpFilters[0].mutations.requestOperations[0].header.name, 'x-filter-order');
  assert.equal(normalized.httpFilters[0].mutations.requestOperations[1].matcher.kind, 'prefix');
  assert.deepEqual(normalized.httpFilters[0].mutations.requestTrailerOperations.map((operation) => operation.kind), ['remove', 'append']);
  assert.equal(normalized.httpFilters[0].mutations.requestTrailerOperations[1].header.name, 'x-request-filtered');
  assert.deepEqual(normalized.httpFilters[0].mutations.responseTrailerOperations.map((operation) => operation.kind), ['remove', 'append']);
  assert.equal(normalized.httpFilters[0].mutations.responseTrailerOperations[1].header.name, 'x-response-filtered');
  assert.deepEqual(normalized.httpFilters[0].mutations.queryParameterMutations, [
    { kind: 'remove', key: 'legacy' },
    { kind: 'append', key: 'source', value: '%REQ(x-source)%', action: 'OVERWRITE_IF_EXISTS_OR_ADD' },
  ]);
  assert.deepEqual(normalized.httpFilters[1].mutations.responseOperations.map(({ header }) => header.value), ['second']);

  const invalid = structuredClone(bootstrap);
  invalid.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.mutations.request_mutations[0] = {
    remove_on_match: { key_matcher: {} },
  };
  assert.throws(() => normalizeBootstrap(invalid), /requires exactly one supported match pattern/);
});

test('parses the gRPC-Web HTTP filter and validates its typed configuration', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const grpcWebFilter = {
    name: 'envoy.filters.http.grpc_web',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb',
    },
  };
  hcm.http_filters.splice(-1, 0, grpcWebFilter);
  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters.map(({ kind }) => kind), ['grpc_web', 'router']);
  assert.equal(normalized.httpFilters[0].enabled, true);

  const disabled = httpBootstrap(8080);
  const disabledHcm = disabled.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  disabledHcm.http_filters.splice(-1, 0, { ...grpcWebFilter, disabled: true });
  assert.equal(normalizeBootstrap(disabled).listeners[0].httpFilters[0].enabled, false);

  const invalidType = httpBootstrap(8080);
  const invalidTypeHcm = invalidType.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  invalidTypeHcm.http_filters.splice(-1, 0, {
    ...grpcWebFilter,
    typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router' },
  });
  assert.throws(() => normalizeBootstrap(invalidType), /must identify envoy\.extensions\.filters\.http\.grpc_web\.v3\.GrpcWeb/);

  const duplicate = httpBootstrap(8080);
  const duplicateHcm = duplicate.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  duplicateHcm.http_filters.splice(-1, 0, grpcWebFilter, grpcWebFilter);
  assert.deepEqual(normalizeBootstrap(duplicate).listeners[0].httpFilters.map(({ kind }) => kind), [
    'grpc_web',
    'grpc_web',
    'router',
  ]);
});

test('parses gRPC HTTP/1 Bridge settings with disabled defaults', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const bridgeFilter = {
    name: 'envoy.filters.http.grpc_http1_bridge',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.grpc_http1_bridge.v3.Config',
      upgrade_protobuf_to_grpc: true,
      ignore_query_parameters: true,
    },
  };
  hcm.http_filters.splice(-1, 0, bridgeFilter);
  const parsed = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0];
  assert.deepEqual(parsed, {
    kind: 'grpc_http1_bridge',
    enabled: true,
    config: { upgradeProtobufToGrpc: true, ignoreQueryParameters: true },
  });

  const defaults = httpBootstrap(8080);
  defaults.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters
    .splice(-1, 0, {
      name: 'envoy.filters.http.grpc_http1_bridge',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.grpc_http1_bridge.v3.Config',
      },
    });
  assert.deepEqual(normalizeBootstrap(defaults).listeners[0].httpFilters[0], {
    kind: 'grpc_http1_bridge',
    enabled: true,
    config: { upgradeProtobufToGrpc: false, ignoreQueryParameters: false },
  });

  const invalid = structuredClone(bootstrap);
  invalid.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.upgrade_protobuf_to_grpc = 'true';
  assert.throws(() => normalizeBootstrap(invalid), /upgrade_protobuf_to_grpc must be a boolean/);
});

test('parses gRPC statistics settings and method allowlists', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.splice(-1, 0, {
    name: 'envoy.filters.http.grpc_stats',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig',
      emit_filter_state: true,
      individual_method_stats_allowlist: {
        services: [{ name: 'helloworld.Greeter', method_names: ['SayHello', 'WatchHello'] }],
      },
      enable_upstream_stats: true,
      replace_dots_in_grpc_service_name: true,
    },
  });
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].httpFilters[0], {
    kind: 'grpc_stats',
    enabled: true,
    config: {
      emitFilterState: true,
      individualMethodStatsAllowlist: [{ name: 'helloworld.Greeter', methodNames: ['SayHello', 'WatchHello'] }],
      statsForAllMethods: false,
      enableUpstreamStats: true,
      replaceDotsInGrpcServiceName: true,
    },
  });

  const defaults = httpBootstrap(8080);
  defaults.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters
    .splice(-1, 0, {
      name: 'envoy.filters.http.grpc_stats',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig',
      },
    });
  assert.deepEqual(normalizeBootstrap(defaults).listeners[0].httpFilters[0].config, {
    emitFilterState: false,
    statsForAllMethods: false,
    enableUpstreamStats: false,
    replaceDotsInGrpcServiceName: false,
  });

  const allMethods = httpBootstrap(8080);
  allMethods.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters
    .splice(-1, 0, {
      name: 'envoy.filters.http.grpc_stats',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig',
        stats_for_all_methods: { value: true },
      },
    });
  assert.equal(normalizeBootstrap(allMethods).listeners[0].httpFilters[0].config.statsForAllMethods, true);

  const mutuallyExclusive = structuredClone(allMethods);
  mutuallyExclusive.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.individual_method_stats_allowlist = { services: [] };
  assert.throws(() => normalizeBootstrap(mutuallyExclusive), /may set only one per_method_stat_specifier/);

  const emptyMethods = structuredClone(bootstrap);
  emptyMethods.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.individual_method_stats_allowlist.services[0].method_names = [];
  assert.deepEqual(
    normalizeBootstrap(emptyMethods).listeners[0].httpFilters[0].config.individualMethodStatsAllowlist,
    [{ name: 'helloworld.Greeter', methodNames: [] }],
  );
});

test('parses Header-to-Metadata rules and dynamic metadata route matchers', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.splice(-1, 0, {
    name: 'envoy.filters.http.header_to_metadata',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.header_to_metadata.v3.Config',
      stat_prefix: 'tenant',
      request_rules: [{
        header: 'x-tenant',
        remove: true,
        on_header_present: { metadata_namespace: 'envoy.lb', key: 'tenant' },
        on_header_missing: { metadata_namespace: 'envoy.lb', key: 'tenant', value: 'public' },
      }],
      response_rules: [{
        header: 'x-private-result',
        remove: true,
        on_header_present: { key: 'result', type: 'STRING' },
      }],
    },
  });
  const route = hcm.route_config.virtual_hosts[0].routes[0];
  route.match.dynamic_metadata = [{
    filter: 'envoy.lb',
    path: [{ key: 'tenant' }, { index: 0 }],
    value: { string_match: { exact: 'blue' } },
  }];

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(normalized.httpFilters[0].kind, 'header_to_metadata');
  assert.deepEqual(normalized.httpFilters[0].config, {
    statPrefix: 'tenant',
    requestRules: [{
      header: 'x-tenant',
      remove: true,
      onHeaderPresent: { metadataNamespace: 'envoy.lb', key: 'tenant', type: 'STRING', encode: 'NONE' },
      onHeaderMissing: { metadataNamespace: 'envoy.lb', key: 'tenant', value: 'public', type: 'STRING', encode: 'NONE' },
    }],
    responseRules: [{
      header: 'x-private-result',
      remove: true,
      onHeaderPresent: { key: 'result', type: 'STRING', encode: 'NONE' },
    }],
  });
  assert.deepEqual(normalized.virtualHosts[0].routes[0].match.dynamicMetadata, [{
    filter: 'envoy.lb',
    path: [{ kind: 'key', key: 'tenant' }, { kind: 'index', index: 0 }],
    matcher: { kind: 'string', matcher: { kind: 'exact', value: 'blue', ignoreCase: false } },
    invert: false,
  }]);

  const invalid = structuredClone(bootstrap);
  invalid.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.request_rules[0].on_header_missing.value = '';
  assert.throws(() => normalizeBootstrap(invalid), /on_header_missing\.value must be non-empty/);

  const invalidCookie = structuredClone(bootstrap);
  const cookieRule = invalidCookie.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.request_rules[0];
  delete cookieRule.header;
  cookieRule.cookie = '';
  assert.throws(() => normalizeBootstrap(invalidCookie), /cookie must be a non-empty string/);

  const invalidMatcher = structuredClone(bootstrap);
  invalidMatcher.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config
    .virtual_hosts[0].routes[0].match.dynamic_metadata[0].path = [];
  assert.throws(() => normalizeBootstrap(invalidMatcher), /path must contain at least one segment/);
});

test('parses JSON-to-Metadata request and response rules with protobuf values and content-type defaults', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.json_to_metadata',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata',
      request_rules: {
        allow_content_types: [],
        rules: [{
          selectors: [{ key: 'tenant' }, { key: 'name' }],
          on_present: {
            metadata_namespace: 'envoy.lb',
            key: 'tenant',
            value: 'override',
            type: 'STRING',
            preserve_existing_metadata_value: true,
          },
          on_missing: { key: 'tenant', value: 0, type: 'NUMBER' },
          on_error: { key: 'tenant', value: false },
        }],
      },
      response_rules: {
        rules: [{
          selectors: [{ key: 'result' }],
          on_present: { key: 'result', type: 'PROTOBUF_VALUE' },
        }],
        allow_content_types: ['application/json', 'application/vnd.example+json'],
        allow_content_types_regex: { google_re2: {}, regex: '^application/.+\\+json$' },
        allow_empty_content_type: true,
      },
    },
  });
  hcm.route_config.virtual_hosts[0].routes[0].typed_per_filter_config = {
    'envoy.filters.http.json_to_metadata': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata',
      request_rules: {
        rules: [{
          selectors: [{ key: 'tenant' }],
          on_present: { metadata_namespace: 'envoy.lb', key: 'tenant', value: 'route-override' },
        }],
      },
    },
  };

  const filter = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0];
  assert.equal(filter.kind, 'json_to_metadata');
  assert.deepEqual(filter.config, {
    requestRules: {
      rules: [{
        selectors: ['tenant', 'name'],
        onPresent: {
          metadataNamespace: 'envoy.lb',
          key: 'tenant',
          value: 'override',
          type: 'STRING',
          preserveExistingMetadataValue: true,
        },
        onMissing: { key: 'tenant', value: 0, type: 'NUMBER', preserveExistingMetadataValue: false },
        onError: { key: 'tenant', value: false, type: 'PROTOBUF_VALUE', preserveExistingMetadataValue: false },
      }],
      allowContentTypes: ['application/json'],
      allowEmptyContentType: false,
    },
    responseRules: {
      rules: [{
        selectors: ['result'],
        onPresent: { key: 'result', type: 'PROTOBUF_VALUE', preserveExistingMetadataValue: false },
      }],
      allowContentTypes: ['application/json', 'application/vnd.example+json'],
      allowContentTypesRegex: '^application/.+\\+json$',
      allowEmptyContentType: true,
    },
  });
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[0].jsonToMetadataPerRouteConfig, {
    disabled: false,
    config: {
      requestRules: {
        rules: [{
          selectors: ['tenant'],
          onPresent: {
            metadataNamespace: 'envoy.lb',
            key: 'tenant',
            value: 'route-override',
            type: 'PROTOBUF_VALUE',
            preserveExistingMetadataValue: false,
          },
        }],
        allowContentTypes: ['application/json'],
        allowEmptyContentType: false,
      },
    },
  });

  const emptyRules = structuredClone(bootstrap);
  emptyRules.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.request_rules.rules = [];
  assert.throws(() => normalizeBootstrap(emptyRules), /request_rules\.rules must contain at least one rule/);
});

test('parses Basic Auth filter settings and route-scope user overrides', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const users = `alice:{SHA}${createHash('sha1').update('secret').digest('base64')}`;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.basic_auth',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuth',
      users: { inline_string: users },
      forward_username_header: 'x-authenticated-user',
      authentication_header: 'x-api-authorization',
      allow_missing: true,
      emit_dynamic_metadata: true,
      realm: 'edge',
    },
  });
  const perRoute = (username, password, realm) => ({
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute',
    users: { inline_string: `${username}:{SHA}${createHash('sha1').update(password).digest('base64')}` },
    realm,
  });
  hcm.route_config.typed_per_filter_config = {
    'envoy.filters.http.basic_auth': perRoute('global', 'global-secret', 'route-config'),
  };
  const virtualHost = hcm.route_config.virtual_hosts[0];
  virtualHost.typed_per_filter_config = { 'envoy.filters.http.basic_auth': perRoute('host', 'host-secret', 'host') };
  const apiRoute = virtualHost.routes.find((route) => route.match.prefix === '/api');
  apiRoute.typed_per_filter_config = { 'envoy.filters.http.basic_auth': perRoute('route', 'route-secret', 'route') };
  apiRoute.route = {
    weighted_clusters: {
      clusters: [{
        name: 'backend',
        weight: 100,
        typed_per_filter_config: {
          'envoy.filters.http.basic_auth': perRoute('weighted', 'weighted-secret', 'weighted'),
        },
      }],
    },
  };

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters[0], {
    kind: 'basic_auth',
    enabled: true,
    config: {
      users: { kind: 'inline', value: Buffer.from(users) },
      forwardUsernameHeader: 'x-authenticated-user',
      authenticationHeader: 'x-api-authorization',
      allowMissing: true,
      emitDynamicMetadata: true,
      realm: 'edge',
      metadataNamespace: 'envoy.filters.http.basic_auth',
    },
  });
  assert.deepEqual(normalized.basicAuthPerRouteConfig, {
    disabled: false,
    config: {
      users: { kind: 'inline', value: Buffer.from(`global:{SHA}${createHash('sha1').update('global-secret').digest('base64')}`) },
      realm: 'route-config',
    },
  });
  assert.equal(normalized.virtualHosts[0].basicAuthPerRouteConfig.config.realm, 'host');
  assert.equal(normalized.virtualHosts[0].routes.find((route) => route.match.value === '/api')
    .basicAuthPerRouteConfig.config.realm, 'route');
  assert.equal(normalized.virtualHosts[0].routes.find((route) => route.match.value === '/api')
    .action.clusters[0].basicAuthPerRouteConfig.config.realm, 'weighted');

  const invalidFormat = structuredClone(bootstrap);
  invalidFormat.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.users.inline_string = 'alice:plaintext';
  assert.throws(() => normalizeBootstrap(invalidFormat), /unsupported htpasswd format/);

  const duplicate = structuredClone(bootstrap);
  duplicate.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.users.inline_string = `${users}\n${users}`;
  assert.throws(() => normalizeBootstrap(duplicate), /duplicate users/);

  const invalidHeader = structuredClone(bootstrap);
  invalidHeader.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.authentication_header = 'Authorization Header';
  assert.throws(() => normalizeBootstrap(invalidHeader), /authentication_header must be an HTTP header name/);
});

test('parses API Key Auth credentials, key sources, forwarding, and route-scope overrides', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.api_key_auth',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth',
      credentials: [{ key: 'base-secret', client: 'base-client' }],
      key_sources: [{ header: 'X-API-Key', query: 'key', cookie: 'session' }],
      forwarding: { header: 'X-Client-ID', hide_credentials: true },
    },
  });
  const perRoute = (key, client, allowedClients) => ({
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute',
    credentials: [{ key, client }],
    key_sources: [{ header: 'X-Route-Key' }],
    allowed_clients: allowedClients,
    forwarding: { header: 'x-route-client', hide_credentials: false },
  });
  const routeConfig = hcm.route_config;
  routeConfig.typed_per_filter_config = {
    'envoy.filters.http.api_key_auth': perRoute('global-secret', 'global-client', []),
  };
  const virtualHost = routeConfig.virtual_hosts[0];
  virtualHost.typed_per_filter_config = {
    'envoy.filters.http.api_key_auth': perRoute('host-secret', 'host-client', ['host-client']),
  };
  const apiRoute = virtualHost.routes.find((route) => route.match.prefix === '/api');
  apiRoute.typed_per_filter_config = {
    'envoy.filters.http.api_key_auth': perRoute('route-secret', 'route-client', ['route-client']),
  };
  apiRoute.route = {
    weighted_clusters: {
      clusters: [{
        name: 'backend',
        weight: 100,
        typed_per_filter_config: {
          'envoy.filters.http.api_key_auth': perRoute('weighted-secret', 'weighted-client', ['weighted-client']),
        },
      }],
    },
  };

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters[0], {
    kind: 'api_key_auth',
    enabled: true,
    config: {
      credentials: [{ key: 'base-secret', client: 'base-client' }],
      keySources: [{ header: 'x-api-key', query: 'key', cookie: 'session' }],
      forwarding: { header: 'x-client-id', hideCredentials: true },
    },
  });
  assert.deepEqual(normalized.apiKeyAuthPerRouteConfig, {
    disabled: false,
    config: {
      credentials: [{ key: 'global-secret', client: 'global-client' }],
      keySources: [{ header: 'x-route-key', query: '', cookie: '' }],
      allowedClients: [],
      forwarding: { header: 'x-route-client', hideCredentials: false },
    },
  });
  assert.equal(normalized.virtualHosts[0].apiKeyAuthPerRouteConfig.config.credentials[0].key, 'host-secret');
  const route = normalized.virtualHosts[0].routes.find((entry) => entry.match.value === '/api');
  assert.equal(route.apiKeyAuthPerRouteConfig.config.credentials[0].key, 'route-secret');
  assert.equal(route.action.clusters[0].apiKeyAuthPerRouteConfig.config.credentials[0].key, 'weighted-secret');

  const duplicate = structuredClone(bootstrap);
  duplicate.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.credentials.push({ key: 'base-secret', client: 'duplicate-client' });
  assert.throws(() => normalizeBootstrap(duplicate), /credentials must use unique keys/);

  const invalidSource = structuredClone(bootstrap);
  invalidSource.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.key_sources = [{}];
  assert.throws(() => normalizeBootstrap(invalidSource), /must configure a header, query, or cookie key source/);

  const invalidHeader = structuredClone(bootstrap);
  invalidHeader.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.key_sources = [{ header: 'X API Key' }];
  assert.throws(() => normalizeBootstrap(invalidHeader), /header must be an HTTP header name/);
});

test('parses External Auth filter services and route-level check settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.ext_authz',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz',
      http_service: {
        server_uri: { uri: 'https://auth.example.test/check', cluster: 'backend', timeout: '0.25s' },
        path_prefix: '/authorize',
        authorization_request: {
          allowed_headers: { patterns: [{ exact: 'x-tenant' }, { prefix: 'x-user-' }] },
          headers_to_add: [{ key: 'x-auth-source', value: 'edge' }],
        },
        authorization_response: {
          allowed_upstream_headers: { patterns: [{ prefix: 'x-user-' }] },
          allowed_client_headers: { patterns: [{ exact: 'www-authenticate' }] },
          dynamic_metadata_from_headers: { patterns: [{ exact: 'x-authz-role' }] },
        },
      },
      failure_mode_allow: true,
      failure_mode_allow_header_add: true,
      with_request_body: { max_request_bytes: 8192, allow_partial_message: true },
      clear_route_cache: true,
      clear_route_cache_headers: ['X-Route', 'x-tenant'],
      status_on_error: { code: 503 },
      stat_prefix: 'policy',
    },
  });
  const perRoute = (checkSettings) => ({
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute',
    check_settings: checkSettings,
  });
  hcm.route_config.typed_per_filter_config = {
    'envoy.filters.http.ext_authz': perRoute({ context_extensions: { tenant: 'route-config' } }),
  };
  const virtualHost = hcm.route_config.virtual_hosts[0];
  virtualHost.typed_per_filter_config = {
    'envoy.filters.http.ext_authz': {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute',
      disabled: true,
    },
  };
  const apiRoute = virtualHost.routes.find((route) => route.match.prefix === '/api');
  apiRoute.typed_per_filter_config = {
    'envoy.filters.http.ext_authz': perRoute({
      context_extensions: { tenant: 'api', policy: 'strict' },
      with_request_body: { max_request_bytes: 4096, pack_as_bytes: true },
    }),
  };
  apiRoute.route = {
    weighted_clusters: {
      clusters: [{
        name: 'backend',
        weight: 100,
        typed_per_filter_config: {
          'envoy.filters.http.ext_authz': {
            '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute',
            disabled: false,
          },
        },
      }],
    },
  };

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters[0], {
    kind: 'ext_authz',
    enabled: true,
    config: {
      service: {
        kind: 'http',
        cluster: 'backend',
        scheme: 'https',
        authority: 'auth.example.test',
        timeoutMs: 250,
        pathPrefix: '/authorize',
        allowedHeaders: [
          { kind: 'exact', value: 'x-tenant', ignoreCase: false },
          { kind: 'prefix', value: 'x-user-', ignoreCase: false },
        ],
        headersToAdd: [{ name: 'x-auth-source', value: 'edge', appendAction: 'OVERWRITE_IF_EXISTS_OR_ADD', keepEmptyValue: true }],
        responseHeaders: {
          allowedUpstreamHeaders: [{ kind: 'prefix', value: 'x-user-', ignoreCase: false }],
          allowedClientHeaders: [{ kind: 'exact', value: 'www-authenticate', ignoreCase: false }],
          dynamicMetadataFromHeaders: [{ kind: 'exact', value: 'x-authz-role', ignoreCase: false }],
        },
      },
      failureModeAllow: true,
      failureModeAllowHeaderAdd: true,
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
  assert.deepEqual(normalized.virtualHosts[0].extAuthzPerRouteConfig, {
    disabled: true,
  });
  const route = normalized.virtualHosts[0].routes.find((candidate) => candidate.match.value === '/api');
  assert.deepEqual(route.extAuthzPerRouteConfig, {
    disabled: false,
    checkSettings: {
      contextExtensions: { tenant: 'api', policy: 'strict' },
      disableRequestBodyBuffering: false,
      withRequestBody: { maxRequestBytes: 4096, allowPartialMessage: false, packAsBytes: true },
    },
  });
  assert.deepEqual(route.action.clusters[0].extAuthzPerRouteConfig, { disabled: false });

  const invalidPath = structuredClone(bootstrap);
  invalidPath.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.http_service.path_prefix = '/x';
  invalidPath.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.http_service.path_override = '/y';
  assert.throws(() => normalizeBootstrap(invalidPath), /must use only one of path_prefix or path_override/);

  const invalidBodyLimit = structuredClone(bootstrap);
  invalidBodyLimit.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.with_request_body = { max_request_bytes: 0 };
  assert.throws(() => normalizeBootstrap(invalidBodyLimit), /max_request_bytes must be an integer from 1 through 4294967295/);

  const invalidRouteCacheHeader = structuredClone(bootstrap);
  invalidRouteCacheHeader.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.clear_route_cache_headers = ['invalid header'];
  assert.throws(() => normalizeBootstrap(invalidRouteCacheHeader), /must be an HTTP header name/);
});

test('parses string filter state setters and route matchers', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.set_filter_state',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config',
      clear_route_cache: true,
      on_request_headers: [{
        object_key: 'tenant',
        factory_key: 'envoy.string',
        format_string: { text_format_source: { inline_string: '%REQ(x-tenant)%' } },
        skip_if_empty: true,
      }],
    },
  });
  hcm.route_config.virtual_hosts[0].routes[0].match.filter_state = [{
    key: 'tenant',
    string_match: { exact: 'blue' },
  }];

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters[0], {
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
      }],
    },
  });
  assert.deepEqual(normalized.virtualHosts[0].routes[0].match.filterState, [{
    key: 'tenant',
    matcher: { kind: 'exact', value: 'blue', ignoreCase: false },
  }]);

  const invalidFactory = structuredClone(bootstrap);
  invalidFactory.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.on_request_headers[0].factory_key = 'envoy.bool';
  assert.throws(() => normalizeBootstrap(invalidFactory), /currently supports envoy\.string/);

  const invalidMatcher = structuredClone(bootstrap);
  invalidMatcher.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config
    .virtual_hosts[0].routes[0].match.filter_state[0] = {
      key: 'tenant',
      address_match: { ranges: [{ address_prefix: '192.0.2.0', prefix_len: 24 }] },
    };
  assert.throws(() => normalizeBootstrap(invalidMatcher), /address_match requires an address-valued filter-state factory/);
});

test('parses JSON-formatted string filter state with nested formatter validation', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.set_filter_state',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config',
      on_request_headers: [{
        object_key: 'request-context',
        factory_key: 'envoy.string',
        format_string: {
          json_format: {
            tenant: '%REQ(x-tenant)%',
            nested: { path: '%PATH(NQ)%' },
          },
          omit_empty_values: true,
        },
      }],
    },
  });

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters[0].config.values[0], {
    key: 'request-context',
    factoryKey: 'envoy.string',
    jsonFormat: {
      tenant: '%REQ(x-tenant)%',
      nested: { path: '%PATH(NQ)%' },
    },
    omitEmptyValues: true,
    skipIfEmpty: false,
  });

  const invalid = structuredClone(bootstrap);
  invalid.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.on_request_headers[0]
    .format_string.json_format.nested.path = '%UNSUPPORTED_OPERATOR%';
  assert.throws(() => normalizeBootstrap(invalid), /uses an unsupported HTTP header formatter operator/);
});

test('parses generic SDS credential injection and validates referenced secrets', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.secrets = [{
    name: 'workload-token',
    generic_secret: { secret: { inline_string: 'token-value' } },
  }];
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.credential_injector',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector',
      overwrite: true,
      credential: {
        name: 'workload-credential',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic',
          credential: { name: 'workload-token' },
          header: 'x-workload-authorization',
          header_value_prefix: 'Bearer ',
        },
      },
    },
  });

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters[0], {
    kind: 'credential_injector',
    enabled: true,
    config: {
      overwrite: true,
      allowRequestWithoutCredential: false,
      credential: {
        secret: { name: 'workload-token', source: 'static', initialFetchTimeoutMs: 15_000 },
        headerName: 'x-workload-authorization',
        headerValuePrefix: 'Bearer ',
      },
    },
  });

  const environmentSecret = structuredClone(bootstrap);
  environmentSecret.static_resources.secrets[0].generic_secret.secret = {
    environment_variable: 'ENVOY_TYPESCRIPT_CONFIG_TEST_SECRET',
  };
  assert.deepEqual(normalizeBootstrap(environmentSecret).staticSecrets[0].secret, {
    kind: 'environment_variable',
    name: 'ENVOY_TYPESCRIPT_CONFIG_TEST_SECRET',
  });

  const defaultHeader = structuredClone(bootstrap);
  defaultHeader.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.credential.typed_config.header = '';
  assert.equal(
    normalizeBootstrap(defaultHeader).listeners[0].httpFilters[0].config.credential.headerName,
    'authorization',
  );

  const missingSecret = structuredClone(bootstrap);
  missingSecret.static_resources.secrets = [];
  assert.throws(() => normalizeBootstrap(missingSecret), /static SDS secret workload-token is not defined/);

  const groupedSecret = structuredClone(bootstrap);
  groupedSecret.static_resources.secrets[0].generic_secret = {
    secrets: { 'workload-token': { inline_string: 'token-value' } },
  };
  assert.throws(() => normalizeBootstrap(groupedSecret), /must contain generic_secret\.secret/);

  const dynamicSecret = structuredClone(bootstrap);
  const dynamicCredential = dynamicSecret.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.credential.typed_config.credential;
  dynamicCredential.sds_config = { ads: {}, initial_fetch_timeout: '2s' };
  dynamicSecret.static_resources.secrets = [];
  dynamicSecret.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } } }] }],
    },
  });
  dynamicSecret.dynamic_resources = {
    ads_config: { api_type: 'GRPC', grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }] },
  };
  assert.deepEqual(normalizeBootstrap(dynamicSecret).listeners[0].httpFilters[0].config.credential.secret, {
    name: 'workload-token',
    source: 'ads',
    initialFetchTimeoutMs: 2_000,
  });
});

test('parses Set-Metadata filter entries and namespace overwrite settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.splice(-1, 0, {
    name: 'envoy.filters.http.set_metadata',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.set_metadata.v3.Config',
      metadata: [
        {
          metadata_namespace: 'envoy.billing',
          value: { plan: 'gold', settings: { enabled: true } },
        },
        {
          metadata_namespace: 'envoy.flags',
          allow_overwrite: true,
          value: { active: ['blue', 'green'] },
        },
        {
          metadata_namespace: 'envoy.typed',
          typed_value: {
            '@type': 'type.googleapis.com/google.protobuf.Struct',
            value: { plan: 'gold' },
          },
        },
      ],
    },
  });

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(normalized.httpFilters[0], {
    kind: 'set_metadata',
    enabled: true,
    config: {
      entries: [
        {
          metadataNamespace: 'envoy.billing',
          allowOverwrite: false,
          value: { plan: 'gold', settings: { enabled: true } },
        },
        {
          metadataNamespace: 'envoy.flags',
          allowOverwrite: true,
          value: { active: ['blue', 'green'] },
        },
        {
          metadataNamespace: 'envoy.typed',
          allowOverwrite: false,
          typedValue: {
            '@type': 'type.googleapis.com/google.protobuf.Struct',
            value: { plan: 'gold' },
          },
        },
      ],
    },
  });

  const invalidTypedValue = structuredClone(bootstrap);
  const typedEntry = invalidTypedValue.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.metadata[0];
  delete typedEntry.value;
  typedEntry.typed_value = { value: { plan: 'gold' } };
  assert.throws(() => normalizeBootstrap(invalidTypedValue), /must include a non-empty @type/);
});

test('parses static IP Tagging ranges, request types, and header actions', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.splice(-1, 0, {
    name: 'envoy.filters.http.ip_tagging',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.ip_tagging.v3.IPTagging',
      request_type: 'INTERNAL',
      ip_tags: [{
        ip_tag_name: 'trusted',
        ip_list: [
          { address_prefix: '10.0.0.0', prefix_len: 8 },
          { address_prefix: '2001:db8::', prefix_len: 32 },
        ],
      }],
      ip_tag_header: { header: 'x-trusted-network', action: 'APPEND_IF_EXISTS_OR_ADD' },
    },
  });

  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].httpFilters[0], {
    kind: 'ip_tagging',
    enabled: true,
    config: {
      requestType: 'INTERNAL',
      tags: [{
        name: 'trusted',
        ipList: [
          { addressPrefix: '10.0.0.0', prefixLength: 8 },
          { addressPrefix: '2001:db8::', prefixLength: 32 },
        ],
      }],
      header: 'x-trusted-network',
      headerAction: 'APPEND_IF_EXISTS_OR_ADD',
    },
  });

  const invalidPrefix = structuredClone(bootstrap);
  invalidPrefix.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config.ip_tags[0].ip_list[0].prefix_len = 40;
  assert.throws(() => normalizeBootstrap(invalidPrefix), /prefix_len must be between 0 and 32/);

  const dataSource = structuredClone(bootstrap);
  const filterConfig = dataSource.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.http_filters[0].typed_config;
  delete filterConfig.ip_tags;
  filterConfig.ip_tags_datasource = { filename: '/etc/envoy/ip-tags.yaml' };
  assert.throws(() => normalizeBootstrap(dataSource), /requires file-backed IP tag loading/);
});

test('parses HTTP RBAC policies and per-route overrides', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const rbacType = 'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC';
  const rbacPerRouteType = 'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute';
  const policy = {
    action: 'ALLOW',
    policies: {
      readers: {
        permissions: [{
          and_rules: {
            rules: [
              { header: { name: ':method', string_match: { exact: 'GET' } } },
              { url_path: { path: { prefix: '/api' } } },
              { destination_port_range: { start: 8000, end: 9000 } },
            ],
          },
        }],
        principals: [{ any: true }],
      },
    },
  };
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.rbac',
    typed_config: { '@type': rbacType, rules: policy, track_per_rule_stats: true },
  });
  hcm.route_config.typed_per_filter_config = {
    'envoy.filters.http.rbac': {
      '@type': rbacPerRouteType,
      rbac: { rules: { action: 'DENY', policies: {} } },
    },
  };
  const host = hcm.route_config.virtual_hosts[0];
  host.typed_per_filter_config = {
    'envoy.filters.http.rbac': {
      '@type': rbacPerRouteType,
      rbac: { rules: { action: 'ALLOW', policies: {} } },
    },
  };
  host.routes[0].typed_per_filter_config = {
    'envoy.filters.http.rbac': {
      '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
      disabled: true,
    },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.deepEqual(listener.httpFilters[0], {
    kind: 'rbac',
    enabled: true,
    config: {
      rules: {
        action: 'ALLOW',
        policies: [{
          name: 'readers',
          permissions: [
            { kind: 'and', rules: [
              { kind: 'header', matcher: { name: ':method', kind: 'exact', value: 'GET', ignoreCase: false, invert: false, missingAsEmpty: false, present: true } },
              { kind: 'url_path', matcher: { kind: 'prefix', value: '/api', ignoreCase: false } },
              { kind: 'destination_port_range', start: 8000, end: 9000 },
            ] },
          ],
          principals: [{ kind: 'any' }],
        }],
      },
      rulesStatPrefix: '',
      shadowRulesStatPrefix: '',
      trackPerRuleStats: true,
    },
  });
  assert.deepEqual(listener.rbacPerRouteConfig, {
    disabled: false,
    config: { rules: { action: 'DENY', policies: [] }, rulesStatPrefix: '', shadowRulesStatPrefix: '', trackPerRuleStats: false },
  });
  assert.deepEqual(listener.virtualHosts[0].rbacPerRouteConfig, {
    disabled: false,
    config: { rules: { action: 'ALLOW', policies: [] }, rulesStatPrefix: '', shadowRulesStatPrefix: '', trackPerRuleStats: false },
  });
  assert.deepEqual(listener.virtualHosts[0].routes[0].rbacPerRouteConfig, { disabled: true });

  const weightedBootstrap = httpBootstrap(8080);
  const weightedHcm = weightedBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  weightedHcm.http_filters.unshift({
    name: 'envoy.filters.http.rbac',
    typed_config: { '@type': rbacType, rules: { action: 'ALLOW', policies: {} } },
  });
  weightedHcm.route_config.virtual_hosts[0].routes = [{
    match: { prefix: '/' },
    route: {
      weighted_clusters: {
        clusters: [{
          name: 'backend',
          weight: 100,
          typed_per_filter_config: {
            'envoy.filters.http.rbac': {
              '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
              disabled: true,
            },
          },
        }],
      },
    },
  }];
  assert.deepEqual(
    normalizeBootstrap(weightedBootstrap).listeners[0].virtualHosts[0].routes[0].action.clusters[0].rbacPerRouteConfig,
    { disabled: true },
  );

  const uriTemplateBootstrap = httpBootstrap(8080);
  const uriTemplateHcm = uriTemplateBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  uriTemplateHcm.http_filters.unshift({
    name: 'envoy.filters.http.rbac',
    typed_config: {
      '@type': rbacType,
      rules: {
        action: 'ALLOW',
        policies: {
          'catalog-item': {
            permissions: [{
              uri_template: {
                name: 'envoy.path.match.uri_template.uri_template_matcher',
                typed_config: {
                  '@type': 'type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig',
                  path_template: '/catalog/{item}',
                },
              },
            }],
            principals: [{ any: true }],
          },
        },
      },
    },
  });
  const uriTemplateRule = normalizeBootstrap(uriTemplateBootstrap).listeners[0].httpFilters[0].config.rules.policies[0].permissions[0];
  assert.equal(uriTemplateRule.kind, 'uri_template');
  assert.equal(uriTemplateRule.template.template, '/catalog/{item}');
  assert.deepEqual(uriTemplateRule.template.captureNames, ['item']);

  const unsupportedCel = structuredClone(bootstrap);
  unsupportedCel.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0]
    .typed_config.rules.policies.readers.condition = { id: 1, expr: {} };
  assert.throws(() => normalizeBootstrap(unsupportedCel), /requires CEL evaluation/);
});

test('parses HTTP RBAC matcher lists and input trees', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift({
    name: 'envoy.filters.http.rbac',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC',
      rules: { action: 'ALLOW', policies: {} },
      matcher: {
        matcher_list: {
          matchers: [{
            predicate: {
              and_matcher: {
                predicate: [
                  {
                    single_predicate: {
                      input: {
                        name: 'envoy.matching.inputs.request_headers',
                        typed_config: {
                          '@type': 'type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput',
                          header_name: ':method',
                        },
                      },
                      value_match: { exact: 'GET' },
                    },
                  },
                  {
                    not_matcher: {
                      single_predicate: {
                        input: {
                          name: 'envoy.matching.inputs.source_ip',
                          typed_config: {
                            '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput',
                          },
                        },
                        value_match: { prefix: '203.0.113.' },
                      },
                    },
                  },
                ],
              },
            },
            on_match: {
              keep_matching: true,
              action: {
                name: 'envoy.filters.rbac.action',
                typed_config: {
                  '@type': 'type.googleapis.com/envoy.config.rbac.v3.Action',
                  name: 'catalog-reader',
                  action: 'ALLOW',
                },
              },
            },
          }],
        },
        on_no_match: {
          action: {
            name: 'envoy.filters.rbac.action',
            typed_config: {
              '@type': 'type.googleapis.com/envoy.config.rbac.v3.Action',
              name: 'default-deny',
              action: 'DENY',
            },
          },
        },
      },
    },
  });
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  const config = listener.httpFilters[0].config;
  assert.equal(config.rules, undefined);
  assert.equal(config.matcher.kind, 'list');
  assert.equal(config.matcher.matchers[0].predicate.kind, 'and');
  assert.equal(config.matcher.matchers[0].onMatch.keepMatching, true);
  assert.deepEqual(config.matcher.matchers[0].predicate.rules[0].input, {
    kind: 'request_header',
    name: ':method',
  });
  assert.deepEqual(config.matcher.onNoMatch, {
    kind: 'action',
    name: 'default-deny',
    action: 'DENY',
    keepMatching: false,
  });

  const treeBootstrap = httpBootstrap(8080);
  const treeHcm = treeBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  treeHcm.http_filters.unshift({
    name: 'envoy.filters.http.rbac',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC',
      matcher: {
        matcher_tree: {
          input: {
            name: 'envoy.matching.inputs.destination_port',
            typed_config: {
              '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput',
            },
          },
          exact_match_map: {
            map: {
              '8080': {
                action: {
                  name: 'envoy.filters.rbac.action',
                  typed_config: {
                    '@type': 'type.googleapis.com/envoy.config.rbac.v3.Action',
                    name: 'http-listener',
                    action: 'ALLOW',
                  },
                },
              },
            },
          },
        },
      },
    },
  });
  const treeConfig = normalizeBootstrap(treeBootstrap).listeners[0].httpFilters[0].config;
  assert.equal(treeConfig.matcher.kind, 'tree');
  assert.deepEqual(treeConfig.matcher.input, { kind: 'destination_port' });
  assert.equal(treeConfig.matcher.exactMatchMap['8080'].name, 'http-listener');

  const metadataBootstrap = httpBootstrap(8080);
  const metadataHcm = metadataBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  metadataHcm.http_filters.unshift({
    name: 'envoy.filters.http.rbac',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC',
      matcher: {
        matcher_tree: {
          input: {
            name: 'envoy.matching.inputs.dynamic_metadata',
            typed_config: {
              '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput',
              filter: 'envoy.test',
              path: [{ key: 'role' }],
            },
          },
          exact_match_map: {
            map: {
              reader: {
                action: {
                  name: 'envoy.filters.rbac.action',
                  typed_config: {
                    '@type': 'type.googleapis.com/envoy.config.rbac.v3.Action',
                    name: 'metadata-reader',
                    action: 'ALLOW',
                  },
                },
              },
            },
          },
        },
      },
    },
  });
  const metadataMatcherConfig = normalizeBootstrap(metadataBootstrap).listeners[0].httpFilters[0].config;
  assert.deepEqual(metadataMatcherConfig.matcher.input, {
    kind: 'dynamic_metadata',
    filter: 'envoy.test',
    path: [{ kind: 'key', key: 'role' }],
  });

  const networkNamespaceBootstrap = httpBootstrap(8080);
  const networkNamespaceHcm = networkNamespaceBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  networkNamespaceHcm.http_filters.unshift({
    name: 'envoy.filters.http.rbac',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC',
      matcher: {
        matcher_tree: {
          input: {
            name: 'envoy.matching.inputs.network_namespace',
            typed_config: {
              '@type': 'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.NetworkNamespaceInput',
            },
          },
          exact_match_map: {
            map: {
              '': {
                action: {
                  name: 'envoy.filters.rbac.action',
                  typed_config: {
                    '@type': 'type.googleapis.com/envoy.config.rbac.v3.Action',
                    name: 'default-network-namespace',
                    action: 'ALLOW',
                  },
                },
              },
            },
          },
        },
      },
    },
  });
  const networkNamespaceMatcherConfig = normalizeBootstrap(networkNamespaceBootstrap).listeners[0].httpFilters[0].config;
  assert.deepEqual(networkNamespaceMatcherConfig.matcher.input, { kind: 'network_namespace' });
});

test('validates Envoy query parameter mutations in HTTP filter configuration', () => {
  const createBootstrap = (mutation) => {
    const bootstrap = httpBootstrap(8080);
    const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
    hcm.http_filters.unshift({
      name: 'envoy.filters.http.header_mutation',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation',
        mutations: { query_parameter_mutations: [mutation] },
      },
    });
    return bootstrap;
  };

  assert.throws(() => normalizeBootstrap(createBootstrap({ remove: '' })), /remove must be non-empty/);
  assert.throws(() => normalizeBootstrap(createBootstrap({ append: { record: { key: 'key', value: 1 } } })), /record.value must be a string/);
  assert.throws(() => normalizeBootstrap(createBootstrap({ append: { record: { key: 'key', value: 'value' }, action: 'INVALID' } })), /not a supported query parameter append action/);
  assert.throws(() => normalizeBootstrap(createBootstrap({ append: { record: { key: 'key', value: '%START_TIME%' } } })), /unsupported HTTP header formatter operator/);
  assert.throws(() => normalizeBootstrap(createBootstrap({
    remove: 'key',
    append: { record: { key: 'key', value: 'value' } },
  })), /requires exactly one of append, remove/);
});

test('validates built-in HTTP formatter operators in header mutation values', () => {
  const bootstrap = httpBootstrap(8080);
  const filters = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters;
  filters.unshift({
    name: 'envoy.filters.http.header_mutation',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation',
      mutations: {
        request_mutations: [
          { append: { header: { key: 'x-formatted', value: '%REQ(x-source?x-fallback):5% %%' } } },
          { append: { header: { key: 'x-formatted-path', value: '%PATH(NQ:PATH):5%|%QUERY_PARAM(id):4%|%QUERY_PARAMS(DECODED)%|%PROTOCOL%|%ROUTE_NAME%|%RESPONSE_CODE%|%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT(24)%|%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT(24)%' } } },
        ],
        response_mutations: [
          { append: { header: { key: 'x-formatted-response', value: '%RESP(x-backend)%' } } },
        ],
        response_trailers_mutations: [
          { append: { header: { key: 'x-formatted-trailer', value: '%TRAILER(x-backend-trailer)%' } } },
        ],
      },
    },
  });

  const normalized = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0].mutations;
  assert.equal(normalized.requestOperations[0].header.formatValue, true);
  assert.equal(normalized.requestOperations[0].header.value, '%REQ(x-source?x-fallback):5% %%');
  assert.equal(normalized.requestOperations[1].header.formatValue, true);
  assert.equal(normalized.requestOperations[1].header.value, '%PATH(NQ:PATH):5%|%QUERY_PARAM(id):4%|%QUERY_PARAMS(DECODED)%|%PROTOCOL%|%ROUTE_NAME%|%RESPONSE_CODE%|%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT(24)%|%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT(24)%');
  assert.equal(normalized.responseOperations[0].header.formatValue, true);
  assert.equal(normalized.responseTrailerOperations[0].header.formatValue, true);

  const invalid = structuredClone(bootstrap);
  invalid.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.mutations.request_mutations[0].append.header.value = '%START_TIME%';
  assert.throws(() => normalizeBootstrap(invalid), /unsupported HTTP header formatter operator/);

  const invalidPath = structuredClone(bootstrap);
  invalidPath.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.mutations.request_mutations[1].append.header.value = '%PATH(ORIGINAL:PATH)%';
  assert.throws(() => normalizeBootstrap(invalidPath), /PATH formatter arguments/);

  const invalidQueryParameter = structuredClone(bootstrap);
  invalidQueryParameter.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.mutations.request_mutations[1].append.header.value = '%QUERY_PARAM()%';
  assert.throws(() => normalizeBootstrap(invalidQueryParameter), /QUERY_PARAM requires a query parameter name/);

  const invalidProtocol = structuredClone(bootstrap);
  invalidProtocol.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.mutations.request_mutations[1].append.header.value = '%PROTOCOL(http)%';
  assert.throws(() => normalizeBootstrap(invalidProtocol), /PROTOCOL does not take an argument/);

  const invalidResponseCode = structuredClone(bootstrap);
  invalidResponseCode.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.mutations.request_mutations[1].append.header.value = '%RESPONSE_CODE(200)%';
  assert.throws(() => normalizeBootstrap(invalidResponseCode), /RESPONSE_CODE does not take an argument/);

  const invalidAddressPrefix = structuredClone(bootstrap);
  invalidAddressPrefix.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config.mutations.request_mutations[1].append.header.value = '%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT(129)%';
  assert.throws(() => normalizeBootstrap(invalidAddressPrefix), /prefix length must be an integer from 0 through 128/);
});

test('normalizes header mutation settings at route-configuration, virtual-host, and route scopes', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const router = hcm.http_filters.pop();
  hcm.http_filters.push({
    name: 'envoy.filters.http.header_mutation',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation',
      most_specific_header_mutations_wins: true,
      mutations: {},
    },
  }, router);
  const perRoute = (value) => ({
    '@type': 'type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute',
    mutations: {
      request_mutations: [{ append: { header: { key: 'x-scope', value } } }],
      response_mutations: [{ append: { header: { key: 'x-scope', value } } }],
    },
  });
  const routeConfig = hcm.route_config;
  routeConfig.typed_per_filter_config = { 'envoy.filters.http.header_mutation': perRoute('route-config') };
  const virtualHost = routeConfig.virtual_hosts[0];
  virtualHost.typed_per_filter_config = { 'envoy.filters.http.header_mutation': perRoute('virtual-host') };
  const route = virtualHost.routes.find((entry) => entry.match.prefix === '/api');
  route.typed_per_filter_config = { 'envoy.filters.http.header_mutation': perRoute('route') };

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(normalized.httpFilters[0].mostSpecificHeaderMutationsWins, true);
  assert.equal(normalized.headerMutationPerRouteConfig.mutations.requestOperations[0].header.value, 'route-config');
  assert.equal(normalized.virtualHosts[0].headerMutationPerRouteConfig.mutations.responseOperations[0].header.value, 'virtual-host');
  assert.equal(normalized.virtualHosts[0].routes[1].headerMutationPerRouteConfig.mutations.requestOperations[0].header.value, 'route');

  route.typed_per_filter_config['envoy.filters.http.header_mutation'] = {
    '@type': 'type.googleapis.com/envoy.config.route.v3.FilterConfig',
    disabled: true,
  };
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].headerMutationPerRouteConfig.disabled, true);

  const weightedBootstrap = httpBootstrap(8080);
  const weightedRoute = weightedBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
  weightedRoute.route = {
    weighted_clusters: {
      clusters: [{
        name: 'backend',
        weight: 100,
        typed_per_filter_config: { 'envoy.filters.http.header_mutation': perRoute('weighted-cluster') },
      }],
    },
  };
  assert.throws(() => normalizeBootstrap(weightedBootstrap), /requires route-level filter configuration/);
});

test('rejects unimplemented route-specifier and virtual-cluster settings', () => {
  const configurations = [
    ['route', (bootstrap) => {
      const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
      route.route_specifiers = [{}];
    }, /routes\[1\]\.route_specifiers requires its route behavior/],
    ['virtual host', (bootstrap) => {
      const host = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0];
      host.route_specifiers = [{}];
    }, /virtual_hosts\[0\]\.route_specifiers requires its virtual-host behavior/],
    ['virtual cluster', (bootstrap) => {
      const host = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0];
      host.virtual_clusters = [{}];
    }, /virtual_hosts\[0\]\.virtual_clusters requires its virtual-host behavior/],
    ['route configuration plugin', (bootstrap) => {
      const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
      routeConfig.cluster_specifier_plugins = [{}];
    }, /route_config\.cluster_specifier_plugins requires its route-configuration behavior/],
    ['route configuration specifier', (bootstrap) => {
      const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
      routeConfig.route_specifiers = [{}];
    }, /route_config\.route_specifiers requires its route-configuration behavior/],
  ];

  for (const [name, configure, message] of configurations) {
    const bootstrap = httpBootstrap(8080);
    configure(bootstrap);
    assert.throws(() => normalizeBootstrap(bootstrap), message, name);
  }
});

test('normalizes route and virtual-host retry policies and body buffer limits', () => {
  const bootstrap = httpBootstrap(8080);
  const listener = bootstrap.static_resources.listeners[0];
  const routeConfig = listener.filter_chains[0].filters[0].typed_config.route_config;
  const virtualHost = routeConfig.virtual_hosts[0];
  const route = virtualHost.routes[1];
  listener.per_connection_buffer_limit_bytes = 32_768;
  virtualHost.retry_policy = {
    retry_on: 'gateway-error, retriable-status-codes',
    num_retries: 3,
    per_try_timeout: '0.250s',
    retry_back_off: { base_interval: '0.005s', max_interval: '0.030s' },
    retriable_status_codes: [429],
    retriable_headers: [{ name: 'retry-me', present_match: true }],
    retriable_request_headers: [{ name: 'x-retry-allowed', exact_match: 'yes' }],
  };
  route.route.retry_policy = { retry_on: '5xx,unavailable' };
  route.request_body_buffer_limit = { value: '65536' };
  virtualHost.per_request_buffer_limit_bytes = 131_072;

  const normalized = normalizeBootstrap(bootstrap).listeners[0];
  const normalizedHost = normalized.virtualHosts[0];
  const normalizedRoute = normalizedHost.routes[1];
  assert.equal(normalized.perConnectionBufferLimitBytes, 32_768);
  assert.deepEqual(normalizedHost.retryPolicy, {
    retryOn: ['gateway-error', 'retriable-status-codes'],
    numRetries: 3,
    perTryTimeoutMs: 250,
    baseIntervalMs: 5,
    maxIntervalMs: 30,
    retriableStatusCodes: [429],
    retriableHeaders: [{
      name: 'retry-me', kind: 'present', value: '', present: true, invert: false,
      missingAsEmpty: false, ignoreCase: false,
    }],
    retriableRequestHeaders: [{
      name: 'x-retry-allowed', kind: 'exact', value: 'yes', present: true, invert: false,
      missingAsEmpty: false, ignoreCase: false,
    }],
  });
  assert.deepEqual(normalizedRoute.retryPolicy.retryOn, ['5xx', 'unavailable']);
  assert.equal(normalizedRoute.retryPolicy.numRetries, 1);
  assert.equal(normalizedRoute.requestBodyBufferLimit, 65_536);
  assert.equal(normalizedHost.legacyRequestBodyBufferLimit, 131_072);
});

test('validates retry conditions, backoff intervals, and body buffer limits', () => {
  const unsupportedCondition = httpBootstrap(8080);
  unsupportedCondition.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].retry_policy = {
    retry_on: 'http3-post-connect-failure',
  };
  assert.throws(() => normalizeBootstrap(unsupportedCondition), /requires HTTP\/3 upstream transport/);

  const unsupportedGrpcCondition = httpBootstrap(8080);
  unsupportedGrpcCondition.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].retry_policy = {
    retry_on: 'unknown-grpc-condition',
  };
  assert.throws(() => normalizeBootstrap(unsupportedGrpcCondition), /contains unsupported condition unknown-grpc-condition/);

  const invalidBackOff = httpBootstrap(8080);
  invalidBackOff.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].retry_policy = {
    retry_on: '5xx',
    retry_back_off: { base_interval: '0.010s', max_interval: '0.005s' },
  };
  assert.throws(() => normalizeBootstrap(invalidBackOff), /max_interval must be at least base_interval/);

  const conflictingBufferLimits = httpBootstrap(8080);
  const route = conflictingBufferLimits.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
  route.request_body_buffer_limit = 1024;
  route.per_request_buffer_limit_bytes = 512;
  assert.throws(() => normalizeBootstrap(conflictingBufferLimits), /may set only one of request_body_buffer_limit and per_request_buffer_limit_bytes/);

  const zeroPerTryTimeout = httpBootstrap(8080);
  zeroPerTryTimeout.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].retry_policy = {
    retry_on: '5xx',
    per_try_timeout: '0s',
  };
  assert.throws(() => normalizeBootstrap(zeroPerTryTimeout), /per_try_timeout must be greater than zero/);

  const protobufDuration = httpBootstrap(8080);
  protobufDuration.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].retry_policy = {
    retry_on: '5xx',
    per_try_timeout: '250ms',
  };
  assert.throws(() => normalizeBootstrap(protobufDuration), /must use a protobuf duration/);
});

test('inherits request mirror policies and parses static policy options', () => {
  const bootstrap = httpBootstrap(8080);
  const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
  const virtualHost = routeConfig.virtual_hosts[0];
  const routeAction = virtualHost.routes[1].route;
  const addCluster = (name) => {
    const cluster = structuredClone(bootstrap.static_resources.clusters[0]);
    cluster.name = name;
    cluster.load_assignment.cluster_name = name;
    bootstrap.static_resources.clusters.push(cluster);
  };
  addCluster('global-shadow');
  addCluster('host-shadow');
  addCluster('route-shadow');
  routeConfig.request_mirror_policies = [{ cluster: 'global-shadow' }];
  virtualHost.request_mirror_policies = [{ cluster: 'host-shadow' }];
  routeAction.request_mirror_policies = [{
    cluster: 'route-shadow',
    runtime_fraction: { default_value: { numerator: 25, denominator: 'TEN_THOUSAND' } },
    request_headers_mutations: [
      { remove: 'x-private' },
      { append: { header: { key: 'x-shadow-mode', value: 'enabled' } } },
      { remove_on_match: { key_matcher: { prefix: 'x-debug-' } } },
    ],
    host_rewrite_literal: 'mirror.example.test',
    trace_sampled: false,
  }];

  const normalized = normalizeBootstrap(bootstrap);
  const policies = normalized.listeners[0].virtualHosts[0].routes[1].requestMirrorPolicies;
  assert.deepEqual(policies[0], {
    cluster: 'route-shadow',
    fractionPerMillion: 2_500,
    disableShadowHostSuffixAppend: true,
    requestHeadersMutations: [
      { kind: 'remove', name: 'x-private' },
      {
        kind: 'append',
        header: {
          name: 'x-shadow-mode', value: 'enabled', appendAction: 'APPEND_IF_EXISTS_OR_ADD', keepEmptyValue: false,
        },
      },
      { kind: 'remove_on_match', matcher: { kind: 'prefix', value: 'x-debug-', ignoreCase: false } },
    ],
    hostRewriteLiteral: 'mirror.example.test',
    traceSampled: false,
  });

  delete routeAction.request_mirror_policies;
  const inherited = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].requestMirrorPolicies;
  assert.equal(inherited[0].cluster, 'host-shadow');

  delete virtualHost.request_mirror_policies;
  const routeConfigFallback = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].requestMirrorPolicies;
  assert.equal(routeConfigFallback[0].cluster, 'global-shadow');
});

test('validates mirror policy sampling, cluster selection, and configured clusters', () => {
  const makeBootstrap = () => {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1].route.request_mirror_policies = [{ cluster: 'backend' }];
    return bootstrap;
  };

  const conflictingSpecifier = makeBootstrap();
  conflictingSpecifier.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1].route.request_mirror_policies[0].cluster_header = 'x-mirror';
  assert.throws(() => normalizeBootstrap(conflictingSpecifier), /requires exactly one of cluster or cluster_header/);

  const runtimeFraction = makeBootstrap();
  runtimeFraction.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1].route.request_mirror_policies[0].runtime_fraction = {
    runtime_key: 'shadow.sample', default_value: { numerator: 50 },
  };
  const runtimeFractionPolicy = normalizeBootstrap(runtimeFraction).listeners[0].virtualHosts[0].routes[1].requestMirrorPolicies[0];
  assert.equal(runtimeFractionPolicy.runtimeKey, 'shadow.sample');
  assert.equal(runtimeFractionPolicy.fractionPerMillion, 500_000);

  const missingDefault = makeBootstrap();
  missingDefault.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1].route.request_mirror_policies[0].runtime_fraction = { runtime_key: '' };
  assert.throws(() => normalizeBootstrap(missingDefault), /runtime_fraction.default_value must be an object/);

  const missingCluster = makeBootstrap();
  missingCluster.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1].route.request_mirror_policies[0].cluster = 'unknown';
  assert.throws(() => normalizeBootstrap(missingCluster), /references unknown cluster unknown/);

  const disabledValidation = makeBootstrap();
  const routeConfig = disabledValidation.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
  routeConfig.validate_clusters = false;
  routeConfig.virtual_hosts[0].routes[1].route.request_mirror_policies[0].cluster = 'unknown';
  assert.doesNotThrow(() => normalizeBootstrap(disabledValidation));

  const unsupportedTrace = makeBootstrap();
  unsupportedTrace.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1].route.request_mirror_policies[0].trace_sampled = true;
  assert.throws(() => normalizeBootstrap(unsupportedTrace), /trace_sampled requires tracing support/);
});

test('normalizes cluster-level HTTP request mirror policies', () => {
  const bootstrap = httpBootstrap(8080);
  const backend = bootstrap.static_resources.clusters[0];
  const shadow = structuredClone(backend);
  shadow.name = 'cluster-shadow';
  shadow.load_assignment.cluster_name = 'cluster-shadow';
  bootstrap.static_resources.clusters.push(shadow);
  backend.typed_extension_protocol_options = {
    'envoy.extensions.upstreams.http.v3.HttpProtocolOptions': {
      '@type': 'type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions',
      request_mirror_policies: [{ cluster: 'cluster-shadow' }],
    },
  };

  const normalized = normalizeBootstrap(bootstrap);
  assert.deepEqual(normalized.clusters[0].requestMirrorPolicies, [{
    cluster: 'cluster-shadow',
    fractionPerMillion: 1_000_000,
    disableShadowHostSuffixAppend: false,
    requestHeadersMutations: [],
  }]);

  const unsupportedType = structuredClone(bootstrap);
  unsupportedType.static_resources.clusters[0].typed_extension_protocol_options.other = {};
  assert.throws(() => normalizeBootstrap(unsupportedType), /requires its upstream protocol extension behavior/);
});

test('selects upstream HTTP/2 through legacy and typed cluster options', () => {
  const legacy = httpBootstrap(8080);
  legacy.static_resources.clusters[0].http2_protocol_options = {
    max_concurrent_streams: 128,
    initial_stream_window_size: 2_097_152,
    allow_connect: true,
  };
  const legacyCluster = normalizeBootstrap(legacy).clusters[0];
  assert.equal(legacyCluster.upstreamProtocol, 'HTTP2');
  assert.equal(legacyCluster.http2ProtocolOptions.maxConcurrentStreams, 128);
  assert.equal(legacyCluster.http2ProtocolOptions.initialStreamWindowSize, 2_097_152);
  assert.equal(legacyCluster.http2ProtocolOptions.allowConnect, true);

  const typed = httpBootstrap(8080);
  typed.static_resources.clusters[0].typed_extension_protocol_options = {
    'envoy.extensions.upstreams.http.v3.HttpProtocolOptions': {
      '@type': 'type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions',
      explicit_http_config: { http2_protocol_options: { hpack_table_size: 2048 } },
    },
  };
  const typedCluster = normalizeBootstrap(typed).clusters[0];
  assert.equal(typedCluster.upstreamProtocol, 'HTTP2');
  assert.equal(typedCluster.http2ProtocolOptions.hpackTableSize, 2048);

  const conflicting = structuredClone(typed);
  conflicting.static_resources.clusters[0].http2_protocol_options = {};
  assert.throws(() => normalizeBootstrap(conflicting), /cannot be combined with/);

  const downstreamSelection = httpBootstrap(8080);
  downstreamSelection.static_resources.clusters[0].protocol_selection = 'USE_DOWNSTREAM_PROTOCOL';
  assert.throws(() => normalizeBootstrap(downstreamSelection), /requires downstream protocol selection/);
});

test('parses upstream max requests per connection from each supported cluster source', () => {
  const legacy = httpBootstrap(8080);
  legacy.static_resources.clusters[0].max_requests_per_connection = { value: 2 };
  assert.equal(normalizeBootstrap(legacy).clusters[0].maxRequestsPerConnection, 2);

  const clusterCommon = httpBootstrap(8080);
  clusterCommon.static_resources.clusters[0].common_http_protocol_options = {
    max_requests_per_connection: { value: 3 },
  };
  assert.equal(normalizeBootstrap(clusterCommon).clusters[0].maxRequestsPerConnection, 3);

  const typedCommon = httpBootstrap(8080);
  typedCommon.static_resources.clusters[0].typed_extension_protocol_options = {
    'envoy.extensions.upstreams.http.v3.HttpProtocolOptions': {
      '@type': 'type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions',
      common_http_protocol_options: { max_requests_per_connection: { value: 4 } },
    },
  };
  assert.equal(normalizeBootstrap(typedCommon).clusters[0].maxRequestsPerConnection, 4);

  const zero = httpBootstrap(8080);
  zero.static_resources.clusters[0].max_requests_per_connection = { value: 0 };
  assert.equal(normalizeBootstrap(zero).clusters[0].maxRequestsPerConnection, 0);

  const conflicting = httpBootstrap(8080);
  conflicting.static_resources.clusters[0].max_requests_per_connection = { value: 2 };
  conflicting.static_resources.clusters[0].typed_extension_protocol_options = {
    'envoy.extensions.upstreams.http.v3.HttpProtocolOptions': {
      '@type': 'type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions',
      common_http_protocol_options: { max_requests_per_connection: { value: 3 } },
    },
  };
  assert.throws(() => normalizeBootstrap(conflicting), /cannot be combined with/);

  const conflictingClusterCommon = httpBootstrap(8080);
  conflictingClusterCommon.static_resources.clusters[0].max_requests_per_connection = { value: 2 };
  conflictingClusterCommon.static_resources.clusters[0].common_http_protocol_options = {
    max_requests_per_connection: { value: 3 },
  };
  assert.throws(() => normalizeBootstrap(conflictingClusterCommon), /cannot be combined with/);
});

test('parses upstream TLS validation and client certificate settings', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].http2_protocol_options = {};
  bootstrap.static_resources.clusters[0].transport_socket = {
    name: 'envoy.transport_sockets.tls',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext',
      sni: 'localhost',
      common_tls_context: {
        tls_certificates: [{
          certificate_chain: { filename: 'test/fixtures/server.crt' },
          private_key: { filename: 'test/fixtures/server.key' },
        }],
        validation_context: { trusted_ca: { filename: 'test/fixtures/server.crt' } },
        alpn_protocols: ['h2'],
        tls_params: {
          cipher_suites: ['ECDHE-RSA-AES128-GCM-SHA256'],
          ecdh_curves: ['P-384'],
          signature_algorithms: ['rsa_pss_rsae_sha256', 'rsa_pkcs1_sha256'],
        },
      },
    },
  };

  const cluster = normalizeBootstrap(bootstrap).clusters[0];
  assert.equal(cluster.upstreamProtocol, 'HTTP2');
  assert.deepEqual(cluster.upstreamTls, {
    certificateChain: { kind: 'filename', path: 'test/fixtures/server.crt' },
    privateKey: { kind: 'filename', path: 'test/fixtures/server.key' },
    trustedCa: { kind: 'filename', path: 'test/fixtures/server.crt' },
    verifyServerCertificate: true,
    verifyTrustChain: true,
    verifyCertificateHash: [],
    verifyCertificateSpki: [],
    matchSubjectAltNames: [],
    matchTypedSubjectAltNames: [],
    trustChainVerification: 'VERIFY_TRUST_CHAIN',
    sni: 'localhost',
    autoHostSni: false,
    autoSniSanValidation: false,
    alpnProtocols: ['h2'],
    cipherSuites: ['ECDHE-RSA-AES128-GCM-SHA256'],
    ecdhCurves: ['P-384'],
    signatureAlgorithms: ['rsa_pss_rsae_sha256', 'rsa_pkcs1_sha256'],
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.2',
  });

  const invalidAlpn = structuredClone(bootstrap);
  invalidAlpn.static_resources.clusters[0].transport_socket.typed_config.common_tls_context.alpn_protocols = ['http/1.1'];
  assert.throws(() => normalizeBootstrap(invalidAlpn), /must include h2/);

  const systemRoots = structuredClone(bootstrap);
  systemRoots.static_resources.clusters[0].transport_socket.typed_config.common_tls_context.validation_context = {
    system_root_certs: {},
  };
  assert.equal(normalizeBootstrap(systemRoots).clusters[0].upstreamTls.verifyServerCertificate, true);

  const autoSniValidation = structuredClone(bootstrap);
  autoSniValidation.static_resources.clusters[0].transport_socket.typed_config.auto_sni_san_validation = true;
  assert.equal(normalizeBootstrap(autoSniValidation).clusters[0].upstreamTls.autoSniSanValidation, true);

  const autoSniValidationWithoutSni = structuredClone(autoSniValidation);
  delete autoSniValidationWithoutSni.static_resources.clusters[0].transport_socket.typed_config.sni;
  assert.throws(() => normalizeBootstrap(autoSniValidationWithoutSni), /requires sni or auto_host_sni/);
});

test('parses upstream PROXY protocol transports with raw and TLS inner sockets', () => {
  const rawBootstrap = httpBootstrap(8080);
  rawBootstrap.static_resources.clusters[0].transport_socket = {
    name: 'envoy.transport_sockets.upstream_proxy_protocol',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport',
      config: { version: 'V2' },
      transport_socket: {
        name: 'envoy.transport_sockets.raw_buffer',
        typed_config: { '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer' },
      },
    },
  };
  const rawCluster = normalizeBootstrap(rawBootstrap).clusters[0];
  assert.deepEqual(rawCluster.upstreamProxyProtocol, { version: 'V2' });
  assert.equal(rawCluster.upstreamTls, undefined);

  const addedTlvs = structuredClone(rawBootstrap);
  addedTlvs.static_resources.clusters[0].transport_socket.typed_config.config.added_tlvs = [
    { type: 240, value: Buffer.from('cluster-value').toString('base64') },
    { type: 241, format_string: { text_format: '%UPSTREAM_CLUSTER%' } },
  ];
  addedTlvs.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].metadata = {
    typed_filter_metadata: {
      'envoy.transport_sockets.proxy_protocol': {
        '@type': 'type.googleapis.com/envoy.config.core.v3.PerHostConfig',
        added_tlvs: [{ type: 240, value: Buffer.from('host-value').toString('base64') }],
      },
    },
  };
  const addedTlvsCluster = normalizeBootstrap(addedTlvs).clusters[0];
  assert.deepEqual(addedTlvsCluster.upstreamProxyProtocol.addedTlvs, [
    { type: 240, value: Buffer.from('cluster-value') },
    { type: 241, format: { formatString: '%UPSTREAM_CLUSTER%', omitEmptyValues: false } },
  ]);
  assert.deepEqual(addedTlvsCluster.endpoints[0].proxyProtocolAddedTlvs, [
    { type: 240, value: Buffer.from('host-value') },
  ]);

  const tlsBootstrap = httpBootstrap(8080);
  tlsBootstrap.static_resources.clusters[0].http2_protocol_options = {};
  tlsBootstrap.static_resources.clusters[0].transport_socket = {
    name: 'envoy.transport_sockets.upstream_proxy_protocol',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport',
      config: { version: 'V1' },
      transport_socket: {
        name: 'envoy.transport_sockets.tls',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext',
          sni: 'localhost',
          common_tls_context: { alpn_protocols: ['h2'] },
        },
      },
    },
  };
  const tlsCluster = normalizeBootstrap(tlsBootstrap).clusters[0];
  assert.deepEqual(tlsCluster.upstreamProxyProtocol, { version: 'V1' });
  assert.equal(tlsCluster.upstreamTls.sni, 'localhost');
  assert.deepEqual(tlsCluster.upstreamTls.alpnProtocols, ['h2']);

  const invalidTlv = structuredClone(rawBootstrap);
  invalidTlv.static_resources.clusters[0].transport_socket.typed_config.config.pass_through_tlvs = {
    match_type: 'INCLUDE_ALL',
  };
  assert.deepEqual(normalizeBootstrap(invalidTlv).clusters[0].upstreamProxyProtocol.passThroughTlvs, {
    matchType: 'INCLUDE_ALL',
    tlvTypes: [],
  });

  const invalidTlvType = structuredClone(rawBootstrap);
  invalidTlvType.static_resources.clusters[0].transport_socket.typed_config.config.added_tlvs = [
    { type: 256, value: Buffer.from('too-large').toString('base64') },
  ];
  assert.throws(() => normalizeBootstrap(invalidTlvType), /added_tlvs\[0\].type must be an unsigned integer no greater than 255/);

  const dynamicTlv = structuredClone(rawBootstrap);
  dynamicTlv.static_resources.clusters[0].transport_socket.typed_config.config.added_tlvs = [
    {
      type: 240,
      format_string: { text_format_source: { inline_string: '%DOWNSTREAM_REMOTE_ADDRESS%' } },
    },
  ];
  assert.deepEqual(normalizeBootstrap(dynamicTlv).clusters[0].upstreamProxyProtocol.addedTlvs, [
    { type: 240, format: { formatString: '%DOWNSTREAM_REMOTE_ADDRESS%', omitEmptyValues: false } },
  ]);

  const invalidInnerSocket = structuredClone(rawBootstrap);
  invalidInnerSocket.static_resources.clusters[0].transport_socket.typed_config.transport_socket.name = 'envoy.transport_sockets.custom';
  assert.throws(() => normalizeBootstrap(invalidInnerSocket), /must identify envoy\.transport_sockets\.tls or envoy\.transport_sockets\.raw_buffer/);
});

test('parses RingHash, Maglev, route hash policies, and endpoint hash keys', () => {
  const ringBootstrap = httpBootstrap(8080);
  const ringCluster = ringBootstrap.static_resources.clusters[0];
  ringCluster.lb_policy = 'RING_HASH';
  ringCluster.ring_hash_lb_config = {
    minimum_ring_size: { value: 64 },
    maximum_ring_size: { value: 128 },
    hash_function: 'MURMUR_HASH_2',
  };
  ringCluster.common_lb_config = {
    consistent_hashing_lb_config: {
      use_hostname_for_hashing: true,
      hash_balance_factor: { value: 150 },
    },
  };
  ringCluster.load_assignment.endpoints[0].lb_endpoints[0].metadata = {
    filter_metadata: { 'envoy.lb': { hash_key: 'stable-backend' } },
  };
  const route = ringBootstrap.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.route_config.virtual_hosts[0].routes[1];
  route.route.hash_policy = [{
    header: {
      header_name: 'x-user',
      regex_rewrite: {
        pattern: { google_re2: {}, regex: '^user-(.*)$' },
        substitution: '\\1',
      },
    },
    terminal: true,
  }];

  const ring = normalizeBootstrap(ringBootstrap);
  assert.equal(ring.clusters[0].lbPolicy, 'RING_HASH');
  assert.deepEqual(ring.clusters[0].ringHash, {
    minimumRingSize: 64,
    maximumRingSize: 128,
    hashFunction: 'MURMUR_HASH_2',
  });
  assert.deepEqual(ring.clusters[0].consistentHashing, {
    useHostnameForHashing: true,
    hashBalanceFactor: 150,
  });
  assert.equal(ring.clusters[0].endpoints[0].hashKey, 'stable-backend');
  assert.deepEqual(ring.listeners[0].virtualHosts[0].routes[1].hashPolicies, [{
    kind: 'header',
    name: 'x-user',
    regexRewrite: { pattern: '^user-(.*)$', substitution: '\\1' },
    terminal: true,
  }]);

  const maglevBootstrap = httpBootstrap(8080);
  const maglevCluster = maglevBootstrap.static_resources.clusters[0];
  maglevCluster.load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.maglev',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.maglev.v3.Maglev',
          table_size: { value: 101 },
          consistent_hashing_lb_config: {
            hash_balance_factor: { value: 125 },
            hash_policy: [{ query_parameter: { name: 'account' }, terminal: true }],
          },
        },
      },
    }],
  };
  const maglev = normalizeBootstrap(maglevBootstrap).clusters[0];
  assert.equal(maglev.lbPolicy, 'MAGLEV');
  assert.deepEqual(maglev.maglev, { tableSize: 101 });
  assert.deepEqual(maglev.consistentHashing, {
    useHostnameForHashing: false,
    hashBalanceFactor: 125,
    hashPolicies: [{ kind: 'query_parameter', name: 'account', terminal: true }],
  });
});

test('parses ORIGINAL_DST cluster configuration and destination override settings', () => {
  const legacy = httpBootstrap(8080);
  const legacyCluster = legacy.static_resources.clusters[0];
  legacyCluster.type = 'ORIGINAL_DST';
  legacyCluster.lb_policy = 'CLUSTER_PROVIDED';
  delete legacyCluster.load_assignment;
  legacyCluster.original_dst_lb_config = {
    use_http_header: true,
    http_header_name: 'X-Target-Address',
    upstream_port_override: { value: 8443 },
    metadata_key: { key: 'routing', path: [{ key: 'destination' }] },
  };
  const parsedLegacy = normalizeBootstrap(legacy).clusters[0];
  assert.equal(parsedLegacy.discoveryType, 'ORIGINAL_DST');
  assert.equal(parsedLegacy.lbPolicy, 'ROUND_ROBIN');
  assert.equal(parsedLegacy.cleanupIntervalMs, 5_000);
  assert.deepEqual(parsedLegacy.originalDestination, {
    useHttpHeader: true,
    httpHeaderName: 'x-target-address',
    upstreamPortOverride: 8443,
    metadataKey: { namespace: 'routing', path: [{ kind: 'key', key: 'destination' }] },
  });
  assert.deepEqual(parsedLegacy.endpoints, []);

  const custom = structuredClone(legacy);
  const customCluster = custom.static_resources.clusters[0];
  delete customCluster.type;
  delete customCluster.original_dst_lb_config;
  customCluster.cluster_type = {
    name: 'envoy.clusters.original_dst',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.clusters.original_dst.v3.OriginalDstCluster',
      use_http_header: true,
    },
  };
  assert.deepEqual(normalizeBootstrap(custom).clusters[0].originalDestination, {
    useHttpHeader: true,
    httpHeaderName: 'x-envoy-original-dst-host',
  });

  const invalidPolicy = structuredClone(legacy);
  invalidPolicy.static_resources.clusters[0].lb_policy = 'ROUND_ROBIN';
  assert.throws(() => normalizeBootstrap(invalidPolicy), /lb_policy must be CLUSTER_PROVIDED for an ORIGINAL_DST cluster/);

  const invalidHeader = structuredClone(legacy);
  invalidHeader.static_resources.clusters[0].original_dst_lb_config = { http_header_name: 'x-target' };
  assert.throws(() => normalizeBootstrap(invalidHeader), /http_header_name requires use_http_header to be true/);

  const invalidAddressConfig = structuredClone(legacy);
  invalidAddressConfig.static_resources.clusters[0].load_assignment = {
    cluster_name: 'backend',
    endpoints: [],
  };
  assert.throws(() => normalizeBootstrap(invalidAddressConfig), /load_assignment cannot be configured for an ORIGINAL_DST cluster/);

  const zeroCleanupInterval = structuredClone(legacy);
  zeroCleanupInterval.static_resources.clusters[0].cleanup_interval = '0s';
  assert.throws(() => normalizeBootstrap(zeroCleanupInterval), /cleanup_interval must be greater than zero/);
});

test('parses active HTTP, TCP, and gRPC cluster health checks', () => {
  const http = httpBootstrap(8080);
  http.static_resources.clusters[0].health_checks = [{
    name: 'ready',
    timeout: '0.250s',
    interval: '2s',
    unhealthy_threshold: { value: 2 },
    healthy_threshold: { value: 3 },
    http_health_check: {
      path: '/ready',
      method: 'POST',
      send: { text: '0A0B' },
      receive: [{ text: '4F4B' }],
      service_name_matcher: { prefix: 'catalog.' },
      expected_statuses: [{ start: 200, end: 300 }],
      retriable_statuses: [{ start: 500, end: 600 }],
      response_buffer_size: { value: 64 },
      request_headers_to_add: [{ header: { key: 'x-probe', value: 'ready' } }],
      request_headers_to_remove: ['x-remove'],
    },
  }];
  const parsedHttp = normalizeBootstrap(http).clusters[0].healthChecks[0];
  assert.equal(parsedHttp.name, 'ready');
  assert.equal(parsedHttp.timeoutMs, 250);
  assert.equal(parsedHttp.intervalMs, 2_000);
  assert.equal(parsedHttp.healthyThreshold, 3);
  assert.equal(parsedHttp.reuseConnection, true);
  assert.deepEqual(parsedHttp.checker, {
    kind: 'http',
    path: '/ready',
    method: 'POST',
    serviceNameMatcher: { kind: 'prefix', value: 'catalog.', ignoreCase: false },
    send: Buffer.from([10, 11]),
    receive: [Buffer.from('OK')],
    responseBufferSize: 64,
    requestHeadersToAdd: [{ name: 'x-probe', value: 'ready', appendAction: 'APPEND_IF_EXISTS_OR_ADD', keepEmptyValue: false }],
    requestHeadersToRemove: ['x-remove'],
    expectedStatuses: [{ start: 200, end: 300 }],
    retriableStatuses: [{ start: 500, end: 600 }],
    codecClientType: 'HTTP1',
    useAlpnProtocol: false,
  });

  const tcp = httpBootstrap(8080);
  tcp.static_resources.clusters[0].health_checks = [{
    timeout: '1s',
    interval: '5s',
    unhealthy_threshold: { value: 1 },
    healthy_threshold: { value: 1 },
    tcp_health_check: { send: { text: '50494E47' }, receive: [{ text: '504F4E47' }] },
  }];
  assert.equal(normalizeBootstrap(tcp).clusters[0].healthChecks[0].checker.kind, 'tcp');

  const grpc = httpBootstrap(8080);
  grpc.static_resources.clusters[0].http2_protocol_options = {};
  grpc.static_resources.clusters[0].health_checks = [{
    timeout: '1s',
    interval: '5s',
    unhealthy_threshold: { value: 1 },
    healthy_threshold: { value: 1 },
    grpc_health_check: { service_name: 'catalog', authority: 'catalog.internal' },
  }];
  assert.deepEqual(normalizeBootstrap(grpc).clusters[0].healthChecks[0].checker, {
    kind: 'grpc', serviceName: 'catalog', authority: 'catalog.internal', initialMetadata: [],
  });

  const invalid = httpBootstrap(8080);
  invalid.static_resources.clusters[0].health_checks = [{
    timeout: '1s',
    interval: '5s',
    unhealthy_threshold: { value: 1 },
    healthy_threshold: { value: 1 },
    http_health_check: { path: '/ready', method: 'CONNECT' },
  }];
  assert.throws(() => normalizeBootstrap(invalid), /method must be GET, HEAD, POST, PUT, DELETE, OPTIONS, TRACE, or PATCH/);
});

test('validates active health-check timing and HTTP/2 negotiation requirements', () => {
  const positiveIntervals = [
    'no_traffic_interval',
    'no_traffic_healthy_interval',
    'unhealthy_interval',
    'unhealthy_edge_interval',
    'healthy_edge_interval',
  ];
  for (const intervalName of positiveIntervals) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.clusters[0].health_checks = [{
      timeout: '1s',
      interval: '1s',
      unhealthy_threshold: { value: 1 },
      healthy_threshold: { value: 1 },
      [intervalName]: '0s',
      http_health_check: { path: '/ready' },
    }];
    assert.throws(() => normalizeBootstrap(bootstrap), new RegExp(`${intervalName} must be greater than zero`));
  }

  const wrongAlpn = httpBootstrap(8080);
  wrongAlpn.static_resources.clusters[0].http2_protocol_options = {};
  wrongAlpn.static_resources.clusters[0].health_checks = [{
    timeout: '1s',
    interval: '1s',
    unhealthy_threshold: { value: 1 },
    healthy_threshold: { value: 1 },
    tls_options: { alpn_protocols: ['http/1.1'] },
    http_health_check: { path: '/ready', codec_client_type: 'HTTP2' },
  }];
  assert.throws(() => normalizeBootstrap(wrongAlpn), /must include h2 for HTTP\/2 health checks/);
});

test('parses HTTP circuit-breaker limits for default and high route priorities', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].circuit_breakers = {
    thresholds: [
      { priority: 'DEFAULT', max_connections: { value: 7 }, max_pending_requests: { value: 5 }, max_requests: { value: 3 }, track_remaining: false },
      { priority: 'HIGH', max_connections: 4, max_pending_requests: 0, max_requests: 2, max_retries: 1 },
      { priority: 'DEFAULT', max_connections: 1, max_pending_requests: 1, max_requests: 1, max_retries: 0 },
    ],
  };
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.route_config.virtual_hosts[0].routes[1];
  route.route.priority = 'HIGH';
  const config = normalizeBootstrap(bootstrap);
  assert.deepEqual(config.clusters[0].circuitBreakerMaxConnections, { DEFAULT: 7, HIGH: 4 });
  assert.deepEqual(config.clusters[0].circuitBreakerMaxPendingRequests, { DEFAULT: 5, HIGH: 0 });
  assert.deepEqual(config.clusters[0].circuitBreakerMaxRequests, { DEFAULT: 3, HIGH: 2 });
  assert.deepEqual(config.clusters[0].circuitBreakerMaxRetries, { DEFAULT: 3, HIGH: 1 });
  assert.equal(config.listeners[0].virtualHosts[0].routes[1].priority, 'HIGH');

  const defaults = normalizeBootstrap(httpBootstrap(8080)).clusters[0];
  assert.deepEqual(defaults.circuitBreakerMaxConnections, { DEFAULT: 1_024, HIGH: 1_024 });
  assert.deepEqual(defaults.circuitBreakerMaxConnectionPools, {});
  assert.deepEqual(defaults.circuitBreakerMaxPendingRequests, { DEFAULT: 1_024, HIGH: 1_024 });
  assert.deepEqual(defaults.circuitBreakerMaxRequests, { DEFAULT: 1_024, HIGH: 1_024 });
  assert.deepEqual(defaults.circuitBreakerMaxRetries, { DEFAULT: 3, HIGH: 3 });
});

test('validates supported request circuit-breaker configuration', () => {
  const connectionPoolLimits = httpBootstrap(8080);
  connectionPoolLimits.static_resources.clusters[0].circuit_breakers = {
    thresholds: [
      { priority: 'DEFAULT', max_connection_pools: { value: 2 } },
      { priority: 'HIGH', max_connection_pools: 0 },
      { priority: 'HIGH', max_connection_pools: 3 },
    ],
  };
  assert.deepEqual(
    normalizeBootstrap(connectionPoolLimits).clusters[0].circuitBreakerMaxConnectionPools,
    { DEFAULT: 2, HIGH: 0 },
  );

  const http2ConnectionLimit = httpBootstrap(8080);
  http2ConnectionLimit.static_resources.clusters[0].http2_protocol_options = {};
  http2ConnectionLimit.static_resources.clusters[0].circuit_breakers = {
    thresholds: [{ priority: 'HIGH', max_connections: { value: 10 } }],
  };
  assert.deepEqual(
    normalizeBootstrap(http2ConnectionLimit).clusters[0].circuitBreakerMaxConnections,
    { DEFAULT: 1_024, HIGH: 10 },
  );

  const http2PendingLimit = httpBootstrap(8080);
  http2PendingLimit.static_resources.clusters[0].http2_protocol_options = {};
  http2PendingLimit.static_resources.clusters[0].circuit_breakers = {
    thresholds: [{ priority: 'DEFAULT', max_connections: 4, max_pending_requests: { value: 10 } }],
  };
  const http2PendingConfig = normalizeBootstrap(http2PendingLimit).clusters[0];
  assert.deepEqual(http2PendingConfig.circuitBreakerMaxConnections, { DEFAULT: 4, HIGH: 1_024 });
  assert.deepEqual(http2PendingConfig.circuitBreakerMaxPendingRequests, { DEFAULT: 10, HIGH: 1_024 });

  const invalidPriority = httpBootstrap(8080);
  invalidPriority.static_resources.clusters[0].circuit_breakers = {
    thresholds: [{ priority: 2, max_requests: 10 }],
  };
  assert.throws(() => normalizeBootstrap(invalidPriority), /priority must be DEFAULT or HIGH/);

  const perHost = httpBootstrap(8080);
  perHost.static_resources.clusters[0].circuit_breakers = {
    per_host_thresholds: [
      { priority: 'DEFAULT', max_connections: { value: 2 } },
      { priority: 'HIGH', max_connections: 0 },
      { priority: 'DEFAULT', max_connections: 9 },
    ],
  };
  assert.deepEqual(normalizeBootstrap(perHost).clusters[0].circuitBreakerMaxConnectionsPerHost, {
    DEFAULT: 2,
    HIGH: 0,
  });

  const unboundedPerHost = httpBootstrap(8080);
  unboundedPerHost.static_resources.clusters[0].circuit_breakers = {
    per_host_thresholds: [
      { priority: 'DEFAULT' },
      { priority: 'DEFAULT', max_connections: 9 },
    ],
  };
  assert.deepEqual(normalizeBootstrap(unboundedPerHost).clusters[0].circuitBreakerMaxConnectionsPerHost, {});

  const unsupportedPerHostLimit = httpBootstrap(8080);
  unsupportedPerHostLimit.static_resources.clusters[0].circuit_breakers = {
    per_host_thresholds: [{ priority: 'DEFAULT', max_pending_requests: 2 }],
  };
  assert.throws(
    () => normalizeBootstrap(unsupportedPerHostLimit),
    /per_host_thresholds\[0\]\.max_pending_requests requires per-host connection limits/,
  );
});

test('normalizes outlier detection defaults, wrappers, and durations', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].outlier_detection = {
    consecutive_5xx: { value: 3 },
    interval: '0.250s',
    base_ejection_time: '2s',
    max_ejection_percent: { value: 25 },
    split_external_local_origin_errors: true,
    enforcing_consecutive_local_origin_failure: { value: 75 },
    max_ejection_time_jitter: '0.100s',
    successful_active_health_check_uneject_host: { value: false },
    detect_degraded_hosts: { value: true },
  };
  const config = normalizeBootstrap(bootstrap).clusters[0].outlierDetection;
  assert.deepEqual(config, {
    consecutive5xx: 3,
    intervalMs: 250,
    baseEjectionTimeMs: 2_000,
    maxEjectionPercent: 25,
    enforcingConsecutive5xx: 100,
    enforcingSuccessRate: 100,
    successRateMinimumHosts: 5,
    successRateRequestVolume: 100,
    successRateStdevFactor: 1_900,
    consecutiveGatewayFailure: 5,
    enforcingConsecutiveGatewayFailure: 0,
    splitExternalLocalOriginErrors: true,
    consecutiveLocalOriginFailure: 5,
    enforcingConsecutiveLocalOriginFailure: 75,
    enforcingLocalOriginSuccessRate: 100,
    failurePercentageThreshold: 85,
    enforcingFailurePercentage: 0,
    enforcingFailurePercentageLocalOrigin: 0,
    failurePercentageMinimumHosts: 5,
    failurePercentageRequestVolume: 50,
    maxEjectionTimeMs: 300_000,
    maxEjectionTimeJitterMs: 100,
    successfulActiveHealthCheckUnejectHost: false,
    alwaysEjectOneHost: false,
    detectDegradedHosts: true,
  });

  const baseAboveDefaultMax = httpBootstrap(8080);
  baseAboveDefaultMax.static_resources.clusters[0].outlier_detection = { base_ejection_time: '400s' };
  assert.equal(normalizeBootstrap(baseAboveDefaultMax).clusters[0].outlierDetection.maxEjectionTimeMs, 400_000);
});

test('rejects invalid or unsupported outlier detection settings', () => {
  const cases = [
    [{ interval: '0s' }, /outlier_detection\.interval must be greater than zero/],
    [{ max_ejection_percent: 101 }, /max_ejection_percent must be an unsigned integer no greater than 100/],
    [{ enforcing_success_rate: { value: 101 } }, /enforcing_success_rate must be an unsigned integer no greater than 100/],
    [{ base_ejection_time: '10s', max_ejection_time: '9s' }, /max_ejection_time must be greater than or equal to/],
    [{ monitors: [{ name: 'custom.monitor' }] }, /monitors requires passive outlier monitor extensions/],
  ];
  for (const [outlierDetection, error] of cases) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.clusters[0].outlier_detection = outlierDetection;
    assert.throws(() => normalizeBootstrap(bootstrap), error);
  }
});

test('rejects configured cluster fields whose behavior is unavailable', () => {
  const clusterFields = [
    'alt_stat_name',
    'close_connections_on_host_health_failure',
    'connection_pool_per_downstream_connection',
    'dns_resolution_config',
    'dns_resolvers',
    'filters',
    'http_protocol_options',
    'ignore_health_on_host_removal',
    'lrs_report_endpoint_metrics',
    'lrs_server',
    'per_connection_buffer_high_watermark_timeout',
    'per_connection_buffer_limit_bytes',
    'preconnect_policy',
    'queuing_policies',
    'respect_dns_ttl',
    'stats_matcher',
    'track_cluster_stats',
    'track_timeout_budgets',
    'transport_socket_matcher',
    'transport_socket_matches',
    'typed_dns_resolver_config',
    'upstream_bind_config',
    'upstream_connection_options',
    'upstream_config',
    'upstream_http_protocol_options',
    'use_tcp_for_dns_lookups',
    'wait_for_warm_on_init',
  ];

  for (const name of clusterFields) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.clusters[0][name] = true;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.clusters\\[0\\]\\.${name} requires its corresponding cluster feature`),
      name,
    );
  }

  const commonLbFields = [
    'close_connections_on_host_set_change',
    'ignore_new_hosts_until_first_hc',
    'override_host_status',
    'update_merge_window',
  ];
  for (const name of commonLbFields) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.clusters[0].common_lb_config = { [name]: true };
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.clusters\\[0\\]\\.common_lb_config\\.${name} requires its load-balancing behavior`),
      name,
    );
  }

  const assignmentFields = ['named_endpoints', 'policy'];
  for (const name of assignmentFields) {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.clusters[0].load_assignment[name] = { configured: true };
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.clusters\\[0\\]\\.load_assignment\\.${name} requires its corresponding behavior`),
      name,
    );
  }

  const localityFields = ['leds_cluster_locality_config', 'load_balancer_endpoints', 'metadata', 'proximity'];
  for (const name of localityFields) {
    const bootstrap = httpBootstrap(8080);
    const locality = bootstrap.static_resources.clusters[0].load_assignment.endpoints[0];
    locality[name] = true;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.clusters\\[0\\]\\.load_assignment\\.endpoints\\[0\\]\\.${name} requires its corresponding behavior`),
      name,
    );
  }

  for (const name of ['endpoint_name']) {
    const bootstrap = httpBootstrap(8080);
    const endpoint = bootstrap.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0];
    endpoint[name] = true;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.clusters\\[0\\]\\.load_assignment\\.endpoints\\[0\\]\\.lb_endpoints\\[0\\]\\.${name} requires its corresponding behavior`),
      name,
    );
  }

  for (const name of ['health_check_config', 'observability_name']) {
    const bootstrap = httpBootstrap(8080);
    const endpoint = bootstrap.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint;
    endpoint[name] = true;
    assert.throws(
      () => normalizeBootstrap(bootstrap),
      new RegExp(`static_resources\\.clusters\\[0\\]\\.load_assignment\\.endpoints\\[0\\]\\.lb_endpoints\\[0\\]\\.endpoint\\.${name} requires its corresponding behavior`),
      name,
    );
  }
});

test('parses strict and logical DNS clusters with refresh settings', () => {
  const strict = httpBootstrap(8080);
  const strictCluster = strict.static_resources.clusters[0];
  strictCluster.type = 'STRICT_DNS';
  strictCluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address = 'backend.example.test';
  strictCluster.dns_refresh_rate = '2s';
  strictCluster.dns_failure_refresh_rate = { base_interval: '0.25s', max_interval: '2s' };
  strictCluster.dns_jitter = '0.125s';
  strictCluster.dns_lookup_family = 'V4_ONLY';
  const strictNormalized = normalizeBootstrap(strict);
  assert.equal(strictNormalized.clusters[0].discoveryType, 'STRICT_DNS');
  assert.equal(strictNormalized.clusters[0].endpoints[0].host, 'backend.example.test');
  assert.equal(strictNormalized.clusters[0].dnsRefreshRateMs, 2_000);
  assert.equal(strictNormalized.clusters[0].dnsFailureRefreshBaseIntervalMs, 250);
  assert.equal(strictNormalized.clusters[0].dnsFailureRefreshMaxIntervalMs, 2_000);
  assert.equal(strictNormalized.clusters[0].dnsJitterMs, 125);
  assert.equal(strictNormalized.clusters[0].dnsLookupFamily, 'V4_ONLY');

  const logical = httpBootstrap(8080);
  logical.static_resources.clusters[0].type = 'LOGICAL_DNS';
  logical.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address = 'backend.example.test';
  assert.equal(normalizeBootstrap(logical).clusters[0].discoveryType, 'LOGICAL_DNS');
  assert.equal(normalizeBootstrap(logical).clusters[0].dnsRefreshRateMs, 5_000);

  const staticHostname = httpBootstrap(8080);
  staticHostname.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address = 'backend.example.test';
  assert.throws(() => normalizeBootstrap(staticHostname), /must be an IP address/);

  const invalidFailureRate = structuredClone(strict);
  invalidFailureRate.static_resources.clusters[0].dns_failure_refresh_rate.max_interval = '0.1s';
  assert.throws(() => normalizeBootstrap(invalidFailureRate), /max_interval must be at least base_interval/);

  const tooFast = structuredClone(strict);
  tooFast.static_resources.clusters[0].dns_refresh_rate = '0.001s';
  assert.throws(() => normalizeBootstrap(tooFast), /dns_refresh_rate must be greater than 1ms/);

  const invalidFamily = structuredClone(strict);
  invalidFamily.static_resources.clusters[0].dns_lookup_family = 'IPV4';
  assert.throws(() => normalizeBootstrap(invalidFamily), /must be a supported DNS lookup family/);

  const unsupportedTtl = structuredClone(strict);
  unsupportedTtl.static_resources.clusters[0].respect_dns_ttl = true;
  assert.throws(() => normalizeBootstrap(unsupportedTtl), /requires its corresponding cluster feature/);
});

test('parses aggregate clusters and validates ordered child references', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters.push({
    name: 'aggregate-backend',
    connect_timeout: '0.25s',
    lb_policy: 'CLUSTER_PROVIDED',
    cluster_type: {
      name: 'envoy.clusters.aggregate',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.clusters.aggregate.v3.ClusterConfig',
        clusters: ['backend'],
      },
    },
  });
  const aggregate = normalizeBootstrap(bootstrap).clusters[1];
  assert.equal(aggregate.discoveryType, 'AGGREGATE');
  assert.deepEqual(aggregate.aggregateChildren, ['backend']);
  assert.equal(aggregate.connectTimeoutMs, 250);
  assert.deepEqual(aggregate.endpoints, []);

  const typedPolicy = structuredClone(bootstrap);
  delete typedPolicy.static_resources.clusters[1].lb_policy;
  typedPolicy.static_resources.clusters[1].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.cluster_provided',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.cluster_provided.v3.ClusterProvided',
        },
      },
    }],
  };
  const typedAggregate = normalizeBootstrap(typedPolicy).clusters[1];
  assert.equal(typedAggregate.discoveryType, 'AGGREGATE');
  assert.deepEqual(typedAggregate.aggregateChildren, ['backend']);

  const typedPolicyOverridesLegacy = structuredClone(typedPolicy);
  typedPolicyOverridesLegacy.static_resources.clusters[1].lb_policy = 'ROUND_ROBIN';
  assert.equal(normalizeBootstrap(typedPolicyOverridesLegacy).clusters[1].discoveryType, 'AGGREGATE');

  const wrongTypedPolicy = structuredClone(typedPolicy);
  wrongTypedPolicy.static_resources.clusters[1].load_balancing_policy.policies[0].typed_extension_config = {
    name: 'envoy.load_balancing_policies.round_robin',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
    },
  };
  assert.throws(() => normalizeBootstrap(wrongTypedPolicy), /must select the ClusterProvided policy/);

  const nonAggregate = httpBootstrap(8080);
  nonAggregate.static_resources.clusters[0].load_balancing_policy = structuredClone(
    typedPolicy.static_resources.clusters[1].load_balancing_policy,
  );
  assert.throws(() => normalizeBootstrap(nonAggregate), /ClusterProvided requires an aggregate cluster/);

  const missingChild = structuredClone(bootstrap);
  missingChild.static_resources.clusters[1].cluster_type.typed_config.clusters = ['missing'];
  assert.throws(() => normalizeBootstrap(missingChild), /aggregate cluster aggregate-backend references unknown child cluster missing/);

  const cycle = structuredClone(bootstrap);
  cycle.static_resources.clusters[1].cluster_type.typed_config.clusters = ['aggregate-backend'];
  assert.throws(() => normalizeBootstrap(cycle), /aggregate cluster references form a cycle/);

  const duplicateChild = structuredClone(bootstrap);
  duplicateChild.static_resources.clusters[1].cluster_type.typed_config.clusters = ['backend', 'backend'];
  assert.throws(() => normalizeBootstrap(duplicateChild), /must not contain duplicate child clusters/);

  const invalidPolicy = structuredClone(bootstrap);
  invalidPolicy.static_resources.clusters[1].lb_policy = 'ROUND_ROBIN';
  assert.throws(() => normalizeBootstrap(invalidPolicy), /lb_policy must be CLUSTER_PROVIDED/);

  const missingPolicy = structuredClone(bootstrap);
  delete missingPolicy.static_resources.clusters[1].lb_policy;
  assert.throws(() => normalizeBootstrap(missingPolicy), /lb_policy must be CLUSTER_PROVIDED/);

  const cdsBacked = structuredClone(bootstrap);
  cdsBacked.static_resources.clusters[1].cluster_type.typed_config.clusters = ['dynamic-child'];
  cdsBacked.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{
        lb_endpoints: [{
          endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } },
        }],
      }],
    },
  });
  cdsBacked.dynamic_resources = {
    cds_config: { ads: {} },
    ads_config: { api_type: 'GRPC', grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }] },
  };
  assert.deepEqual(normalizeBootstrap(cdsBacked).clusters[1].aggregateChildren, ['dynamic-child']);
});

test('preserves priority levels on static cluster endpoints', () => {
  const bootstrap = httpBootstrap(8080);
  const assignment = bootstrap.static_resources.clusters[0].load_assignment;
  assignment.endpoints[0].priority = 0;
  assignment.endpoints[0].locality = { region: 'region-a', zone: 'zone-a' };
  assignment.endpoints[0].load_balancing_weight = { value: 1 };
  assignment.endpoints.push({
    priority: 2,
    locality: { region: 'region-b', zone: 'zone-b' },
    load_balancing_weight: 2,
    lb_endpoints: [{
      endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 8081 } } },
    }],
  });
  const endpoints = normalizeBootstrap(bootstrap).clusters[0].endpoints;
  assert.deepEqual(endpoints.map((endpoint) => endpoint.priority ?? 0), [0, 2]);
  assert.deepEqual(endpoints[0].locality, { region: 'region-a', zone: 'zone-a' });
  assert.equal(endpoints[0].localityWeight, 1);
  assert.deepEqual(endpoints[1].locality, { region: 'region-b', zone: 'zone-b' });
  assert.equal(endpoints[1].localityWeight, 2);

  const invalidPriority = structuredClone(bootstrap);
  invalidPriority.static_resources.clusters[0].load_assignment.endpoints[1].priority = 129;
  assert.throws(() => normalizeBootstrap(invalidPriority), /priority must be an integer from 0 through 128/);

  const invalidLocalityWeight = structuredClone(bootstrap);
  invalidLocalityWeight.static_resources.clusters[0].load_assignment.endpoints[1].load_balancing_weight = 0;
  assert.throws(() => normalizeBootstrap(invalidLocalityWeight), /load_balancing_weight must be greater than zero/);
});

test('parses the Envoy random load balancing policy', () => {
  const legacy = httpBootstrap(8080);
  legacy.static_resources.clusters[0].lb_policy = 'RANDOM';
  assert.equal(normalizeBootstrap(legacy).clusters[0].lbPolicy, 'RANDOM');

  const enumValue = structuredClone(legacy);
  enumValue.static_resources.clusters[0].lb_policy = 3;
  assert.equal(normalizeBootstrap(enumValue).clusters[0].lbPolicy, 'RANDOM');

  const typedPolicy = httpBootstrap(8080);
  typedPolicy.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'random',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.random.v3.Random',
        },
      },
    }],
  };
  assert.equal(normalizeBootstrap(typedPolicy).clusters[0].lbPolicy, 'RANDOM');

  const localityConfig = structuredClone(typedPolicy);
  localityConfig.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.locality_lb_config = { locality_weighted_lb_config: {} };
  assert.equal(normalizeBootstrap(localityConfig).clusters[0].localityWeighted, true);

  const commonConfig = httpBootstrap(8080);
  commonConfig.static_resources.clusters[0].common_lb_config = { locality_weighted_lb_config: {} };
  assert.equal(normalizeBootstrap(commonConfig).clusters[0].localityWeighted, true);

  const zoneAwareConfig = structuredClone(typedPolicy);
  zoneAwareConfig.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.locality_lb_config = {
      zone_aware_lb_config: {
        routing_enabled: { value: 50 },
        min_cluster_size: { value: 4 },
        locality_basis: 'HEALTHY_HOSTS_WEIGHT',
        force_local_zone: { min_size: { value: 2 } },
      },
    };
  const zoneAwareCluster = normalizeBootstrap(zoneAwareConfig).clusters[0];
  assert.equal(zoneAwareCluster.localityWeighted, false);
  assert.deepEqual(zoneAwareCluster.zoneAware, {
    routingEnabledPercent: 50,
    minClusterSize: 4,
    failTrafficOnPanic: false,
    forceLocalityDirectRouting: false,
    forceLocalZoneMinSize: 2,
    localityBasis: 'HEALTHY_HOSTS_WEIGHT',
  });
});

test('parses the typed Pick First load balancing policy', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.pick_first',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.pick_first.v3.PickFirst',
        },
      },
    }],
  };
  const defaultCluster = normalizeBootstrap(bootstrap).clusters[0];
  assert.equal(defaultCluster.lbPolicy, 'PICK_FIRST');
  assert.deepEqual(defaultCluster.lbPolicyConfig.pickFirst, { shuffleAddressList: false });

  const shuffled = structuredClone(bootstrap);
  shuffled.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.shuffle_address_list = true;
  assert.deepEqual(normalizeBootstrap(shuffled).clusters[0].lbPolicyConfig.pickFirst, { shuffleAddressList: true });

  const invalid = structuredClone(shuffled);
  invalid.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.shuffle_address_list = 'true';
  assert.throws(() => normalizeBootstrap(invalid), /shuffle_address_list must be a boolean/);
});

test('parses typed random subsetting with a required child policy and positive subset size', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.random_subsetting',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.random_subsetting.v3.RandomSubsetting',
          subset_size: { value: 3 },
          child_policy: {
            policies: [{
              typed_extension_config: {
                name: 'envoy.load_balancing_policies.least_request',
                typed_config: {
                  '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
                  choice_count: { value: 4 },
                },
              },
            }],
          },
        },
      },
    }],
  };

  const cluster = normalizeBootstrap(bootstrap).clusters[0];
  assert.equal(cluster.lbPolicy, 'LEAST_REQUEST');
  assert.equal(cluster.leastRequestChoiceCount, 4);
  assert.equal(cluster.lbPolicyConfig.randomSubsetting.subsetSize, 3);
  assert.equal(cluster.lbPolicyConfig.randomSubsetting.childPolicy.lbPolicy, 'LEAST_REQUEST');

  const missingSize = structuredClone(bootstrap);
  delete missingSize.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.subset_size;
  assert.throws(() => normalizeBootstrap(missingSize), /subset_size must be greater than zero/);

  const zeroSize = structuredClone(bootstrap);
  zeroSize.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.subset_size = { value: 0 };
  assert.throws(() => normalizeBootstrap(zeroSize), /subset_size must be greater than zero/);

  const missingChild = structuredClone(bootstrap);
  delete missingChild.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.child_policy;
  assert.throws(() => normalizeBootstrap(missingChild), /child_policy must include a supported load-balancing policy/);
});

test('parses Override Host sources, metadata paths, selected-host metadata, and fallback policies', () => {
  const bootstrap = httpBootstrap(8080);
  const cluster = bootstrap.static_resources.clusters[0];
  cluster.load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.override_host',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.override_host.v3.OverrideHost',
          override_host_sources: [
            { header: 'X-Selected-Hosts' },
            {
              metadata: {
                key: 'envoy.lb',
                path: [{ key: 'selected' }, { key: 'addresses' }, { index: 0 }],
              },
            },
          ],
          selected_host_key: {
            key: 'envoy.lb',
            path: [{ key: 'selection' }, { index: 1 }],
          },
          fallback_policy: {
            policies: [{
              typed_extension_config: {
                name: 'envoy.load_balancing_policies.least_request',
                typed_config: {
                  '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
                  selection_method: 'FULL_SCAN',
                },
              },
            }],
          },
        },
      },
    }],
  };

  const parsed = normalizeBootstrap(bootstrap).clusters[0];
  assert.equal(parsed.lbPolicy, 'LEAST_REQUEST');
  assert.equal(parsed.leastRequestSelectionMethod, 'FULL_SCAN');
  assert.deepEqual(parsed.lbPolicyConfig.overrideHost.sources, [
    { kind: 'header', header: 'x-selected-hosts' },
    {
      kind: 'metadata',
      metadata: {
        namespace: 'envoy.lb',
        path: [
          { kind: 'key', key: 'selected' },
          { kind: 'key', key: 'addresses' },
          { kind: 'index', index: 0 },
        ],
      },
    },
  ]);
  assert.deepEqual(parsed.lbPolicyConfig.overrideHost.selectedHostKey, {
    namespace: 'envoy.lb',
    path: [{ kind: 'key', key: 'selection' }, { kind: 'index', index: 1 }],
  });
  assert.equal(parsed.lbPolicyConfig.overrideHost.fallbackPolicy.lbPolicy, 'LEAST_REQUEST');

  const emptySources = structuredClone(bootstrap);
  emptySources.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.override_host_sources = [];
  assert.throws(() => normalizeBootstrap(emptySources), /override_host_sources must contain at least one source/);

  const invalidSource = structuredClone(bootstrap);
  invalidSource.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.override_host_sources[0] = { header: 'bad header' };
  assert.throws(() => normalizeBootstrap(invalidSource), /must be a valid HTTP header name/);

  const missingFallback = structuredClone(bootstrap);
  delete missingFallback.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.fallback_policy;
  assert.throws(() => normalizeBootstrap(missingFallback), /fallback_policy must be an object/);
});

test('parses weighted round-robin locality with a nested endpoint policy', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.wrr_locality',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.wrr_locality.v3.WrrLocality',
          endpoint_picking_policy: {
            policies: [{
              typed_extension_config: {
                name: 'envoy.load_balancing_policies.least_request',
                typed_config: {
                  '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
                  selection_method: 'FULL_SCAN',
                },
              },
            }],
          },
        },
      },
    }],
  };

  const cluster = normalizeBootstrap(bootstrap).clusters[0];
  assert.equal(cluster.lbPolicy, 'LEAST_REQUEST');
  assert.equal(cluster.localityWeighted, true);
  assert.equal(cluster.leastRequestSelectionMethod, 'FULL_SCAN');

  const missingEndpointPolicy = structuredClone(bootstrap);
  delete missingEndpointPolicy.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.endpoint_picking_policy;
  assert.throws(() => normalizeBootstrap(missingEndpointPolicy), /endpoint_picking_policy must be an object/);

  const unsupportedEndpointPolicy = structuredClone(bootstrap);
  unsupportedEndpointPolicy.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.endpoint_picking_policy.policies[0].typed_extension_config.typed_config['@type'] =
      'type.googleapis.com/example.load_balancing.Unsupported';
  assert.throws(() => normalizeBootstrap(unsupportedEndpointPolicy), /endpoint_picking_policy must include a supported load-balancing policy/);
});

test('parses subset load balancing, endpoint metadata, and route metadata criteria', () => {
  const bootstrap = httpBootstrap(8080);
  const cluster = bootstrap.static_resources.clusters[0];
  cluster.load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.subset',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.subset.v3.Subset',
          fallback_policy: 'DEFAULT_SUBSET',
          default_subset: { version: 'stable' },
          subset_selectors: [{
            keys: ['version', 'stage'],
            fallback_policy: 'KEYS_SUBSET',
            fallback_keys_subset: ['version'],
            single_host_per_subset: true,
          }],
          allow_redundant_keys: true,
          list_as_any: true,
          metadata_fallback_policy: 'FALLBACK_LIST',
          subset_lb_policy: {
            policies: [{
              typed_extension_config: {
                name: 'envoy.load_balancing_policies.least_request',
                typed_config: {
                  '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
                  selection_method: 'FULL_SCAN',
                },
              },
            }],
          },
        },
      },
    }],
  };
  cluster.load_assignment.endpoints[0].lb_endpoints[0].metadata = {
    filter_metadata: { 'envoy.lb': { version: 'v1', stage: ['stable', 'canary'] } },
  };
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.route_config.virtual_hosts[0].routes[1];
  route.route.metadata_match = { filter_metadata: { 'envoy.lb': { version: 'v1', stage: 'canary' } } };
  route.route = {
    weighted_clusters: {
      clusters: [{
        name: 'backend',
        weight: 100,
        metadata_match: { filter_metadata: { 'envoy.lb': { stage: 'stable' } } },
      }],
    },
    metadata_match: route.route.metadata_match,
  };

  const normalized = normalizeBootstrap(bootstrap);
  assert.deepEqual(normalized.clusters[0].subset, {
    fallbackPolicy: 'DEFAULT_SUBSET',
    defaultSubset: { version: 'stable' },
    subsetSelectors: [{
      keys: ['stage', 'version'],
      fallbackPolicy: 'KEYS_SUBSET',
      fallbackKeysSubset: ['version'],
      singleHostPerSubset: true,
    }],
    allowRedundantKeys: true,
    localityWeightAware: false,
    scaleLocalityWeight: false,
    panicModeAny: false,
    listAsAny: true,
    metadataFallbackPolicy: 'FALLBACK_LIST',
  });
  assert.equal(normalized.clusters[0].lbPolicy, 'LEAST_REQUEST');
  assert.deepEqual(normalized.clusters[0].endpoints[0].lbMetadata, {
    version: 'v1',
    stage: ['stable', 'canary'],
  });
  assert.deepEqual(normalized.listeners[0].virtualHosts[0].routes[1].metadataMatch, {
    version: 'v1',
    stage: 'canary',
  });
  assert.deepEqual(normalized.listeners[0].virtualHosts[0].routes[1].action.clusters[0].metadataMatch, {
    stage: 'stable',
  });
});

test('parses legacy cluster subset load-balancing configuration', () => {
  const bootstrap = httpBootstrap(8080);
  const cluster = bootstrap.static_resources.clusters[0];
  cluster.lb_policy = 'LEAST_REQUEST';
  cluster.lb_subset_config = {
    fallback_policy: 'DEFAULT_SUBSET',
    default_subset: { version: 'stable' },
    subset_selectors: [{ keys: ['version'], single_host_per_subset: true }],
    locality_weight_aware: true,
    scale_locality_weight: true,
    panic_mode_any: true,
    list_as_any: true,
    metadata_fallback_policy: 'FALLBACK_LIST',
    allow_redundant_keys: true,
  };

  const normalized = normalizeBootstrap(bootstrap).clusters[0];
  assert.equal(normalized.lbPolicy, 'LEAST_REQUEST');
  assert.equal(normalized.localityWeighted, true);
  assert.deepEqual(normalized.subset, {
    fallbackPolicy: 'DEFAULT_SUBSET',
    defaultSubset: { version: 'stable' },
    subsetSelectors: [{
      keys: ['version'],
      fallbackPolicy: 'NOT_DEFINED',
      fallbackKeysSubset: [],
      singleHostPerSubset: true,
    }],
    allowRedundantKeys: true,
    localityWeightAware: true,
    scaleLocalityWeight: true,
    panicModeAny: true,
    listAsAny: true,
    metadataFallbackPolicy: 'FALLBACK_LIST',
  });

  cluster.lb_subset_config = {
    fallback_policy: 'ANY_ENDPOINT',
    subset_selectors: [{ keys: [] }],
  };
  assert.deepEqual(normalizeBootstrap(bootstrap).clusters[0].subset, {
    fallbackPolicy: 'ANY_ENDPOINT',
    subsetSelectors: [],
    allowRedundantKeys: false,
    localityWeightAware: false,
    scaleLocalityWeight: false,
    panicModeAny: false,
    listAsAny: false,
    metadataFallbackPolicy: 'METADATA_NO_FALLBACK',
  });

  cluster.load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.random',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.random.v3.Random',
        },
      },
    }],
  };
  assert.throws(() => normalizeBootstrap(bootstrap), /load_balancing_policy cannot be combined with lb_subset_config/);
});

test('uses the nested child policy when typed subset selector config is absent', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.subset',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.subset.v3.Subset',
          subset_lb_policy: {
            policies: [{
              typed_extension_config: {
                name: 'envoy.load_balancing_policies.least_request',
                typed_config: {
                  '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
                  selection_method: 'FULL_SCAN',
                },
              },
            }],
          },
        },
      },
    }],
  };

  const cluster = normalizeBootstrap(bootstrap).clusters[0];
  assert.equal(cluster.lbPolicy, 'LEAST_REQUEST');
  assert.equal(cluster.leastRequestSelectionMethod, 'FULL_SCAN');
  assert.equal(cluster.subset, undefined);
  assert.equal(cluster.localityWeighted, false);
});

test('preserves fallback behavior when a typed subset selector has no keys', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.subset',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.subset.v3.Subset',
          fallback_policy: 'ANY_ENDPOINT',
          subset_selectors: [{ keys: [] }],
          subset_lb_policy: {
            policies: [{
              typed_extension_config: {
                name: 'envoy.load_balancing_policies.round_robin',
                typed_config: {
                  '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
                },
              },
            }],
          },
        },
      },
    }],
  };

  const cluster = normalizeBootstrap(bootstrap).clusters[0];
  assert.equal(cluster.subset.fallbackPolicy, 'ANY_ENDPOINT');
  assert.deepEqual(cluster.subset.subsetSelectors, []);
});

test('parses the local cluster and common zone-aware load-balancing configuration', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.node = { locality: { region: 'region-a', zone: 'zone-a', sub_zone: 'rack-2' } };
  bootstrap.cluster_manager = { local_cluster_name: 'backend' };
  bootstrap.static_resources.clusters[0].common_lb_config = {
    zone_aware_lb_config: {
      routing_enabled: { value: 65.5 },
      min_cluster_size: { value: 3 },
      fail_traffic_on_panic: true,
    },
  };
  const config = normalizeBootstrap(bootstrap);
  assert.equal(config.localClusterName, 'backend');
  assert.deepEqual(config.nodeLocality, { region: 'region-a', zone: 'zone-a', subZone: 'rack-2' });
  assert.deepEqual(config.clusters[0].zoneAware, {
    routingEnabledPercent: 66,
    minClusterSize: 3,
    failTrafficOnPanic: true,
    forceLocalityDirectRouting: false,
    localityBasis: 'HEALTHY_HOSTS_NUM',
  });
  assert.equal(config.clusters[0].failTrafficOnPanic, true);

  const missingLocalCluster = structuredClone(bootstrap);
  missingLocalCluster.cluster_manager.local_cluster_name = 'missing';
  assert.throws(() => normalizeBootstrap(missingLocalCluster), /references unknown static cluster missing/);

  const invalidLocalPriority = structuredClone(bootstrap);
  invalidLocalPriority.static_resources.clusters[0].load_assignment.endpoints[0].priority = 1;
  assert.throws(() => normalizeBootstrap(invalidLocalPriority), /must contain only priority-zero endpoints/);

  const unsupportedClusterManagerConfig = structuredClone(bootstrap);
  unsupportedClusterManagerConfig.cluster_manager.load_stats_config = true;
  assert.throws(() => normalizeBootstrap(unsupportedClusterManagerConfig), /cluster_manager\.load_stats_config must be an object/);

  const conflictingModes = structuredClone(bootstrap);
  conflictingModes.static_resources.clusters[0].common_lb_config.locality_weighted_lb_config = {};
  assert.throws(() => normalizeBootstrap(conflictingModes), /must configure only one locality mode/);
});

test('normalizes global LRS configuration and validates its gRPC cluster', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.node = { id: 'lrs-node', cluster: 'edge' };
  bootstrap.static_resources.clusters.push({
    name: 'lrs-management',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'lrs-management',
      endpoints: [{
        lb_endpoints: [{
          endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } },
        }],
      }],
    },
  });
  bootstrap.cluster_manager = {
    load_stats_config: {
      api_type: 'GRPC',
      transport_api_version: 'V3',
      grpc_services: [{ envoy_grpc: { cluster_name: 'lrs-management', authority: 'lrs.example.test' } }],
    },
  };

  assert.deepEqual(normalizeBootstrap(bootstrap).lrsConfig, {
    clusterName: 'lrs-management',
    authority: 'lrs.example.test',
    node: { id: 'lrs-node', cluster: 'edge' },
  });

  const deltaLrs = structuredClone(bootstrap);
  deltaLrs.cluster_manager.load_stats_config.api_type = 'DELTA_GRPC';
  assert.throws(() => normalizeBootstrap(deltaLrs), /api_type must be GRPC for LRS/);

  const unknownCluster = structuredClone(bootstrap);
  unknownCluster.cluster_manager.load_stats_config.grpc_services[0].envoy_grpc.cluster_name = 'missing';
  assert.throws(() => normalizeBootstrap(unknownCluster), /references unknown cluster missing/);

  const http1Cluster = structuredClone(bootstrap);
  delete http1Cluster.static_resources.clusters[1].http2_protocol_options;
  assert.throws(() => normalizeBootstrap(http1Cluster), /must use HTTP\/2/);
});

test('normalizes ADS-backed EDS clusters and validates their config source', () => {
  const staticWithEdsSource = httpBootstrap(8080);
  staticWithEdsSource.static_resources.clusters[0].eds_cluster_config = { eds_config: { ads: {} } };
  assert.throws(() => normalizeBootstrap(staticWithEdsSource), /eds_cluster_config requires type EDS/);

  const bootstrap = httpBootstrap(8080);
  bootstrap.node = {
    id: 'node-test',
    cluster: 'ingress',
    metadata: { role: 'edge', shards: [1, 2] },
    locality: { region: 'eu-test', zone: 'zone-a', sub_zone: 'rack-7' },
    user_agent_name: 'envoy-typescript',
    user_agent_version: '0.1.0',
    client_features: ['envoy.lb.does_not_support_overprovisioning'],
  };
  const backend = bootstrap.static_resources.clusters[0];
  backend.type = 'EDS';
  delete backend.load_assignment;
  backend.eds_cluster_config = {
    eds_config: {
      ads: {},
      initial_fetch_timeout: '2.5s',
      resource_api_version: 'V3',
    },
    service_name: 'backend-v1',
  };
  bootstrap.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{
        lb_endpoints: [{
          endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } },
        }],
      }],
    },
  });
  bootstrap.dynamic_resources = {
    ads_config: {
      api_type: 'GRPC',
      grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane', max_receive_message_length: 1_048_576 } }],
      transport_api_version: 'V3',
    },
  };

  const normalized = normalizeBootstrap(bootstrap);
  assert.deepEqual(normalized.clusters[0].endpoints, []);
  assert.equal(normalized.clusters[0].edsResourceName, 'backend-v1');
  assert.equal(normalized.clusters[0].edsInitialFetchTimeoutMs, 2500);
  assert.equal(normalized.xdsAds.clusterName, 'xds-control-plane');
  assert.equal(normalized.xdsAds.apiType, 'GRPC');
  assert.equal(normalized.xdsAds.maxReceiveMessageLength, 1_048_576);
  assert.deepEqual(normalized.xdsAds.node, {
    id: 'node-test',
    cluster: 'ingress',
    metadata: { role: 'edge', shards: [1, 2] },
    locality: { region: 'eu-test', zone: 'zone-a', subZone: 'rack-7' },
    userAgentName: 'envoy-typescript',
    userAgentVersion: '0.1.0',
    clientFeatures: ['envoy.lb.does_not_support_overprovisioning'],
  });

  const deltaBootstrap = structuredClone(bootstrap);
  deltaBootstrap.dynamic_resources.ads_config.api_type = 'DELTA_GRPC';
  assert.equal(normalizeBootstrap(deltaBootstrap).xdsAds.apiType, 'DELTA_GRPC');
  deltaBootstrap.dynamic_resources.ads_config.api_type = 3;
  assert.equal(normalizeBootstrap(deltaBootstrap).xdsAds.apiType, 'DELTA_GRPC');

  const noAds = structuredClone(bootstrap);
  delete noAds.dynamic_resources;
  assert.throws(() => normalizeBootstrap(noAds), /EDS clusters require bootstrap\.dynamic_resources\.ads_config/);

  const nonAds = structuredClone(bootstrap);
  nonAds.static_resources.clusters[0].eds_cluster_config.eds_config = {
    path: '/tmp/endpoints.pb',
  };
  assert.throws(() => normalizeBootstrap(nonAds), /must use the bootstrap ADS source/);

  const malformedAdsSource = structuredClone(bootstrap);
  malformedAdsSource.static_resources.clusters[0].eds_cluster_config.eds_config.ads.unexpected = true;
  assert.throws(() => normalizeBootstrap(malformedAdsSource), /must be an empty AggregatedConfigSource/);

  const http1AdsCluster = structuredClone(bootstrap);
  delete http1AdsCluster.static_resources.clusters[1].http2_protocol_options;
  assert.throws(() => normalizeBootstrap(http1AdsCluster), /must use HTTP\/2/);

  const invalidMessageLimit = structuredClone(bootstrap);
  invalidMessageLimit.dynamic_resources.ads_config.grpc_services[0].envoy_grpc.max_receive_message_length = -1;
  assert.throws(() => normalizeBootstrap(invalidMessageLimit), /must be an unsigned integer no greater than 4294967295/);

  const skippedEnvoyHeaders = structuredClone(bootstrap);
  skippedEnvoyHeaders.dynamic_resources.ads_config.grpc_services[0].envoy_grpc.skip_envoy_headers = true;
  assert.throws(() => normalizeBootstrap(skippedEnvoyHeaders), /skip_envoy_headers requires Envoy-generated gRPC header behavior/);

  const emptyCdsConfig = structuredClone(bootstrap);
  emptyCdsConfig.dynamic_resources.cds_config = {};
  assert.throws(() => normalizeBootstrap(emptyCdsConfig), /cds_config must use the bootstrap ADS source/);
});

test('normalizes ADS-backed CDS and allows static routes to reference dynamic clusters', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.route_config.virtual_hosts[0].routes[1].route.cluster = 'dynamic-backend';
  bootstrap.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{
        lb_endpoints: [{
          endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } },
        }],
      }],
    },
  });
  bootstrap.dynamic_resources = {
    cds_config: { ads: {}, initial_fetch_timeout: '3.25s', resource_api_version: 'V3' },
    ads_config: { api_type: 'GRPC', grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }] },
  };

  const normalized = normalizeBootstrap(bootstrap);
  assert.equal(normalized.xdsAds.cdsInitialFetchTimeoutMs, 3250);
  assert.equal(normalized.xdsAds.clusterName, 'xds-control-plane');

  const missingAds = structuredClone(bootstrap);
  delete missingAds.dynamic_resources.ads_config;
  assert.throws(() => normalizeBootstrap(missingAds), /CDS clusters require bootstrap\.dynamic_resources\.ads_config/);

  const invalidSource = structuredClone(bootstrap);
  invalidSource.dynamic_resources.cds_config = { path: '/tmp/clusters.pb' };
  assert.throws(() => normalizeBootstrap(invalidSource), /must use the bootstrap ADS source/);

  const nonCdsRoute = structuredClone(bootstrap);
  delete nonCdsRoute.dynamic_resources.cds_config;
  assert.throws(() => normalizeBootstrap(nonCdsRoute), /references unknown cluster dynamic-backend/);
});

test('normalizes Delta CDS and LDS resource locators with query parameters', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.node = {
    id: 'node-a',
    cluster: 'storefront',
    metadata: { role: 'edge', shards: [1, 2] },
    locality: { region: 'eu-central', zone: 'zone-a' },
    user_agent_name: 'envoy-typescript',
    user_agent_build_version: {
      version: { major_number: 2, minor_number: 5, patch: 1 },
      metadata: { build: 'canary' },
    },
    dynamic_parameters: {
      'type.googleapis.com/envoy.config.cluster.v3.Cluster': {
        params: { region: 'node-region', tenant: 'node-tenant', shard: 'blue' },
      },
    },
  };
  bootstrap.node_context_params = [
    'id',
    'cluster',
    'locality.zone',
    'metadata',
    'user_agent_name',
    'user_agent_build_version.version',
    'user_agent_build_version.metadata',
  ];
  bootstrap.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } } }] }],
    },
  });
  bootstrap.dynamic_resources = {
    cds_resources_locator: 'xdstp://control-plane/envoy.config.cluster.v3.Cluster?region=eu%2Fwest&empty=&region=ignored&tenant=url-tenant&tilde=~',
    lds_resources_locator: 'xdstp://control-plane/envoy.config.listener.v3.Listener?zone=zone%2Fa',
    ads_config: {
      api_type: 'DELTA_GRPC',
      grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }],
    },
  };

  const config = normalizeBootstrap(bootstrap);
  assert.deepEqual(config.xdsAds.cdsResourcesLocator, {
    name: 'xdstp://control-plane/envoy.config.cluster.v3.Cluster?empty=&region=eu/west&tenant=url-tenant&tilde=%7E&xds.node.cluster=storefront&xds.node.id=node-a&xds.node.locality.zone=zone-a&xds.node.metadata.role="edge"&xds.node.metadata.shards=%5B1,2%5D&xds.node.user_agent_build_version.metadata.build="canary"&xds.node.user_agent_build_version.version=2.5.1&xds.node.user_agent_name=envoy-typescript',
    dynamicParameters: {
      'xds.node.id': 'node-a',
      'xds.node.cluster': 'storefront',
      'xds.node.locality.zone': 'zone-a',
      'xds.node.metadata.role': '"edge"',
      'xds.node.metadata.shards': '[1,2]',
      'xds.node.user_agent_name': 'envoy-typescript',
      'xds.node.user_agent_build_version.version': '2.5.1',
      'xds.node.user_agent_build_version.metadata.build': '"canary"',
      region: 'eu/west',
      empty: '',
      tenant: 'url-tenant',
      tilde: '~',
      shard: 'blue',
    },
  });
  assert.deepEqual(config.xdsAds.ldsResourcesLocator, {
    name: 'xdstp://control-plane/envoy.config.listener.v3.Listener?xds.node.cluster=storefront&xds.node.id=node-a&xds.node.locality.zone=zone-a&xds.node.metadata.role="edge"&xds.node.metadata.shards=%5B1,2%5D&xds.node.user_agent_build_version.metadata.build="canary"&xds.node.user_agent_build_version.version=2.5.1&xds.node.user_agent_name=envoy-typescript&zone=zone/a',
    dynamicParameters: {
      'xds.node.id': 'node-a',
      'xds.node.cluster': 'storefront',
      'xds.node.locality.zone': 'zone-a',
      'xds.node.metadata.role': '"edge"',
      'xds.node.metadata.shards': '[1,2]',
      'xds.node.user_agent_name': 'envoy-typescript',
      'xds.node.user_agent_build_version.version': '2.5.1',
      'xds.node.user_agent_build_version.metadata.build': '"canary"',
      zone: 'zone/a',
    },
  });
  assert.equal(config.xdsAds.cdsInitialFetchTimeoutMs, 15_000);
  assert.equal(config.xdsAds.ldsInitialFetchTimeoutMs, 15_000);
  assert.deepEqual(config.xdsAds.node.dynamicParameters, {
    'type.googleapis.com/envoy.config.cluster.v3.Cluster': { region: 'node-region', tenant: 'node-tenant', shard: 'blue' },
  });
  assert.deepEqual(config.xdsAds.node.userAgentBuildVersion, {
    version: { majorNumber: 2, minorNumber: 5, patch: 1 },
    metadata: { build: 'canary' },
  });

  const nonDelta = structuredClone(bootstrap);
  nonDelta.dynamic_resources.ads_config.api_type = 'GRPC';
  assert.throws(() => normalizeBootstrap(nonDelta), /cds_resources_locator requires ads_config.api_type DELTA_GRPC/);

  const wrongResourceType = structuredClone(bootstrap);
  wrongResourceType.dynamic_resources.cds_resources_locator = 'xdstp://control-plane/envoy.config.listener.v3.Listener';
  assert.throws(() => normalizeBootstrap(wrongResourceType), /cds_resources_locator must identify envoy.config.cluster.v3.Cluster/);

  const invalidEncoding = structuredClone(bootstrap);
  invalidEncoding.dynamic_resources.cds_resources_locator = 'xdstp://control-plane/envoy.config.cluster.v3.Cluster?region=%GG';
  assert.throws(() => normalizeBootstrap(invalidEncoding), /cds_resources_locator must use valid percent-encoding in its query parameters/);
});

test('normalizes ADS-backed RDS route resources and validates their config source', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  delete hcm.route_config;
  hcm.rds = {
    route_config_name: 'routes-v1',
    config_source: { ads: {}, initial_fetch_timeout: '2.5s', resource_api_version: 'V3' },
  };
  bootstrap.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } } }] }],
    },
  });
  bootstrap.dynamic_resources = {
    ads_config: { api_type: 'GRPC', grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }] },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.rdsResourceName, 'routes-v1');
  assert.equal(listener.rdsInitialFetchTimeoutMs, 2500);
  assert.deepEqual(listener.virtualHosts, []);
  assert.equal(listener.validateClusters, false);

  const missingAds = structuredClone(bootstrap);
  delete missingAds.dynamic_resources;
  assert.throws(() => normalizeBootstrap(missingAds), /RDS listeners require bootstrap\.dynamic_resources\.ads_config/);

  const invalidSource = structuredClone(bootstrap);
  invalidSource.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.rds.config_source = { path: '/tmp/routes.pb' };
  assert.throws(() => normalizeBootstrap(invalidSource), /must use the bootstrap ADS source/);

  const missingName = structuredClone(bootstrap);
  delete missingName.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.rds.route_config_name;
  assert.throws(() => normalizeBootstrap(missingName), /route_config_name must be a non-empty string/);
});

test('normalizes ADS-backed LDS subscriptions without static listeners', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.listeners = [];
  bootstrap.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{
        lb_endpoints: [{
          endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } },
        }],
      }],
    },
  });
  bootstrap.dynamic_resources = {
    lds_config: { ads: {}, initial_fetch_timeout: '2.5s', resource_api_version: 'V3' },
    ads_config: { api_type: 'GRPC', grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }] },
  };

  const normalized = normalizeBootstrap(bootstrap);
  assert.deepEqual(normalized.listeners, []);
  assert.equal(normalized.xdsAds.ldsInitialFetchTimeoutMs, 2500);
  assert.equal(normalized.xdsAds.clusterName, 'xds-control-plane');

  const missingAds = structuredClone(bootstrap);
  delete missingAds.dynamic_resources.ads_config;
  assert.throws(() => normalizeBootstrap(missingAds), /LDS listeners require bootstrap\.dynamic_resources\.ads_config/);

  const invalidSource = structuredClone(bootstrap);
  invalidSource.dynamic_resources.lds_config = { path: '/tmp/listeners.pb' };
  assert.throws(() => normalizeBootstrap(invalidSource), /must use the bootstrap ADS source/);

  const missingLds = structuredClone(bootstrap);
  delete missingLds.dynamic_resources.lds_config;
  assert.throws(() => normalizeBootstrap(missingLds), /static_resources\.listeners must contain a listener/);
});

test('preserves Envoy defaults for unsupported cluster settings', () => {
  const bootstrap = httpBootstrap(8080);
  const cluster = bootstrap.static_resources.clusters[0];
  cluster.close_connections_on_host_health_failure = false;
  cluster.common_lb_config = { close_connections_on_host_set_change: false };
  cluster.load_assignment.named_endpoints = {};
  cluster.load_assignment.endpoints[0].priority = 0;
  cluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.observability_name = '';

  assert.doesNotThrow(() => normalizeBootstrap(bootstrap));

  const networkNamespace = httpBootstrap(8080);
  networkNamespace.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.network_namespace_filepath = '/var/run/netns/upstream';
  assert.throws(() => normalizeBootstrap(networkNamespace), /network_namespace_filepath requires network-namespace socket support/);
});

test('normalizes least-request selection methods and validates unsupported options', () => {
  const namedMethod = httpBootstrap(8080);
  const cluster = namedMethod.static_resources.clusters[0];
  cluster.load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'least_request',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
          selection_method: 'FULL_SCAN',
          choice_count: { value: 4 },
          active_request_bias: { default_value: 2.5 },
        },
      },
    }],
  };
  assert.equal(normalizeBootstrap(namedMethod).clusters[0].leastRequestSelectionMethod, 'FULL_SCAN');
  assert.equal(normalizeBootstrap(namedMethod).clusters[0].leastRequestChoiceCount, 4);
  assert.equal(normalizeBootstrap(namedMethod).clusters[0].leastRequestActiveRequestBias, 2.5);

  const numericMethod = httpBootstrap(8080);
  const numericCluster = numericMethod.static_resources.clusters[0];
  numericCluster.load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'least_request',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
          selection_method: 1,
        },
      },
    }],
  };
  assert.equal(normalizeBootstrap(numericMethod).clusters[0].leastRequestSelectionMethod, 'FULL_SCAN');

  const invalidMethod = httpBootstrap(8080);
  const invalidCluster = invalidMethod.static_resources.clusters[0];
  invalidCluster.load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'least_request',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
          selection_method: 'UNKNOWN',
        },
      },
    }],
  };
  assert.throws(() => normalizeBootstrap(invalidMethod), /selection_method must be N_CHOICES or FULL_SCAN/);

  const coreConfig = httpBootstrap(8080);
  const coreCluster = coreConfig.static_resources.clusters[0];
  coreCluster.lb_policy = 'LEAST_REQUEST';
  coreCluster.least_request_lb_config = {
    choice_count: { value: 4 },
    active_request_bias: { default_value: 0.5 },
  };
  assert.equal(normalizeBootstrap(coreConfig).clusters[0].leastRequestSelectionMethod, 'N_CHOICES');
  assert.equal(normalizeBootstrap(coreConfig).clusters[0].leastRequestChoiceCount, 4);
  assert.equal(normalizeBootstrap(coreConfig).clusters[0].leastRequestActiveRequestBias, 0.5);

  const emptyBias = httpBootstrap(8080);
  emptyBias.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'least_request',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
          active_request_bias: {},
        },
      },
    }],
  };
  assert.equal(normalizeBootstrap(emptyBias).clusters[0].leastRequestActiveRequestBias, 0);

  const runtimeBias = httpBootstrap(8080);
  runtimeBias.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'least_request',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
          active_request_bias: { default_value: 1, runtime_key: 'least_request.bias' },
        },
      },
    }],
  };
  assert.throws(() => normalizeBootstrap(runtimeBias), /runtime_key requires runtime configuration/);

  const unsupportedOption = httpBootstrap(8080);
  const unsupportedCluster = unsupportedOption.static_resources.clusters[0];
  unsupportedCluster.lb_policy = 'LEAST_REQUEST';
  unsupportedCluster.least_request_lb_config = { selection_method: 'FULL_SCAN' };
  assert.throws(() => normalizeBootstrap(unsupportedOption), /least_request_lb_config\.selection_method is not a field/);

  const missingExtension = httpBootstrap(8080);
  missingExtension.static_resources.clusters[0].lb_policy = 'LOAD_BALANCING_POLICY_CONFIG';
  assert.throws(() => normalizeBootstrap(missingExtension), /LOAD_BALANCING_POLICY_CONFIG requires load_balancing_policy/);

  const fallbackPolicy = httpBootstrap(8080);
  fallbackPolicy.static_resources.clusters[0].load_balancing_policy = {
    policies: [
      {
        typed_extension_config: {
          name: 'future_policy',
          typed_config: { '@type': 'type.googleapis.com/example.load_balancing.FuturePolicy', option: true },
        },
      },
      {
        typed_extension_config: {
          name: 'least_request',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
          },
        },
      },
    ],
  };
  assert.equal(normalizeBootstrap(fallbackPolicy).clusters[0].lbPolicy, 'LEAST_REQUEST');

  const firstSupportedPolicy = httpBootstrap(8080);
  firstSupportedPolicy.static_resources.clusters[0].load_balancing_policy = {
    policies: [
      {
        typed_extension_config: {
          name: 'round_robin',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
          },
        },
      },
      {
        typed_extension_config: {
          name: 'least_request',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
          },
        },
      },
    ],
  };
  assert.equal(normalizeBootstrap(firstSupportedPolicy).clusters[0].lbPolicy, 'ROUND_ROBIN');

  const noSupportedPolicy = httpBootstrap(8080);
  noSupportedPolicy.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'future_policy',
        typed_config: { '@type': 'type.googleapis.com/example.load_balancing.FuturePolicy' },
      },
    }],
  };
  assert.throws(
    () => normalizeBootstrap(noSupportedPolicy),
    /clusters\[0\]\.load_balancing_policy must include a supported load-balancing policy/,
  );

  const emptyPolicies = httpBootstrap(8080);
  emptyPolicies.static_resources.clusters[0].load_balancing_policy = { policies: [] };
  assert.throws(
    () => normalizeBootstrap(emptyPolicies),
    /clusters\[0\]\.load_balancing_policy must include a supported load-balancing policy/,
  );
});

test('normalizes HTTP connection manager forwarded-header settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.use_remote_address = true;
  hcm.skip_xff_append = true;
  hcm.xff_num_trusted_hops = 2;
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.useRemoteAddress, true);
  assert.equal(listener.skipXffAppend, true);
  assert.equal(listener.xffNumTrustedHops, 2);

  hcm.xff_num_trusted_hops = -1;
  assert.throws(() => normalizeBootstrap(bootstrap), /xff_num_trusted_hops must be an integer/);
});

test('parses original IP detection extensions and validates their HCM constraints', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.original_ip_detection_extensions = [{
    name: 'envoy.http.original_ip_detection.xff',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.http.original_ip_detection.xff.v3.XffConfig',
      xff_trusted_cidrs: {
        cidrs: [{ address_prefix: '127.0.0.0', prefix_len: 8 }],
      },
      skip_xff_append: { value: false },
    },
  }, {
    name: 'envoy.http.original_ip_detection.custom_header',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.http.original_ip_detection.custom_header.v3.CustomHeaderConfig',
      header_name: 'X-Client-IP',
      allow_extension_to_set_address_as_trusted: true,
      reject_with_status: { code: 403 },
    },
  }];
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].originalIpDetectionExtensions, [
    {
      kind: 'xff',
      xffNumTrustedHops: 0,
      xffTrustedCidrs: [{ addressPrefix: '127.0.0.0', prefixLength: 8 }],
      skipXffAppend: false,
    },
    {
      kind: 'custom_header',
      headerName: 'x-client-ip',
      allowExtensionToSetAddressAsTrusted: true,
      rejectWithStatus: 403,
    },
  ]);

  const xffConflict = structuredClone(bootstrap);
  xffConflict.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.original_ip_detection_extensions[0].typed_config.xff_num_trusted_hops = 1;
  assert.throws(() => normalizeBootstrap(xffConflict), /cannot set both xff_num_trusted_hops and xff_trusted_cidrs/);

  const remoteAddressConflict = structuredClone(bootstrap);
  remoteAddressConflict.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.use_remote_address = true;
  assert.throws(() => normalizeBootstrap(remoteAddressConflict), /cannot be combined with use_remote_address/);

  const trustedHopsConflict = structuredClone(bootstrap);
  trustedHopsConflict.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.xff_num_trusted_hops = 1;
  assert.throws(() => normalizeBootstrap(trustedHopsConflict), /cannot be combined with xff_num_trusted_hops/);

  const unsupported = structuredClone(bootstrap);
  unsupported.static_resources.listeners[0].filter_chains[0].filters[0]
    .typed_config.original_ip_detection_extensions[0].name = 'envoy.http.original_ip_detection.future';
  assert.throws(() => normalizeBootstrap(unsupported), /uses an unsupported original IP detection extension/);
});

test('normalizes slow-start settings from legacy and typed load-balancer configurations', () => {
  const expectedDefaults = { windowMs: 30_000, aggression: 1, minWeightPercent: 10 };
  const legacyRoundRobin = httpBootstrap(8080);
  legacyRoundRobin.static_resources.clusters[0].round_robin_lb_config = {
    slow_start_config: { slow_start_window: '30s' },
  };
  assert.deepEqual(normalizeBootstrap(legacyRoundRobin).clusters[0].slowStart, expectedDefaults);

  const legacyLeastRequest = httpBootstrap(8080);
  legacyLeastRequest.static_resources.clusters[0].lb_policy = 'LEAST_REQUEST';
  legacyLeastRequest.static_resources.clusters[0].least_request_lb_config = {
    slow_start_config: { slow_start_window: '30s' },
  };
  assert.deepEqual(normalizeBootstrap(legacyLeastRequest).clusters[0].slowStart, expectedDefaults);

  const typedRoundRobin = httpBootstrap(8080);
  typedRoundRobin.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'round_robin',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
          slow_start_config: {
            slow_start_window: '30s',
            aggression: { default_value: 2 },
            min_weight_percent: { value: 25 },
          },
        },
      },
    }],
  };
  assert.deepEqual(normalizeBootstrap(typedRoundRobin).clusters[0].slowStart, {
    windowMs: 30_000,
    aggression: 2,
    minWeightPercent: 25,
  });

  const typedLeastRequest = httpBootstrap(8080);
  typedLeastRequest.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'least_request',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest',
          slow_start_config: { slow_start_window: '30s', aggression: { default_value: 0 } },
        },
      },
    }],
  };
  assert.deepEqual(normalizeBootstrap(typedLeastRequest).clusters[0].slowStart, expectedDefaults);

  const invalidMinimum = httpBootstrap(8080);
  invalidMinimum.static_resources.clusters[0].round_robin_lb_config = {
    slow_start_config: { slow_start_window: '1s', min_weight_percent: { value: 101 } },
  };
  assert.throws(() => normalizeBootstrap(invalidMinimum), /min_weight_percent.value must be a percentage from 0 through 100/);
});

test('normalizes per-request client-side weighted round-robin settings', () => {
  const defaults = httpBootstrap(8080);
  defaults.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.client_side_weighted_round_robin',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.client_side_weighted_round_robin.v3.ClientSideWeightedRoundRobin',
        },
      },
    }],
  };
  const defaultCluster = normalizeBootstrap(defaults).clusters[0];
  assert.equal(defaultCluster.lbPolicy, 'ROUND_ROBIN');
  assert.deepEqual(defaultCluster.lbPolicyConfig.clientSideWeightedRoundRobin, {
    enableOobLoadReport: false,
    oobReportingPeriodMs: 10_000,
    blackoutPeriodMs: 10_000,
    weightExpirationPeriodMs: 180_000,
    weightUpdatePeriodMs: 1_000,
    errorUtilizationPenalty: 1,
    metricNamesForComputingUtilization: [],
  });

  const configured = httpBootstrap(8080);
  configured.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'client_side_weighted_round_robin',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.client_side_weighted_round_robin.v3.ClientSideWeightedRoundRobin',
          blackout_period: '2.5s',
          weight_expiration_period: '45s',
          weight_update_period: '0.05s',
          enable_oob_load_report: true,
          oob_reporting_period: '0.25s',
          oob_reporting_config: { port_value: 9443, authority: 'orca.example.test' },
          error_utilization_penalty: { value: 0.5 },
          metric_names_for_computing_utilization: ['named_metrics.pool', 'utilization.queue'],
        },
      },
    }],
  };
  const configuredCluster = normalizeBootstrap(configured).clusters[0];
  assert.deepEqual(configuredCluster.lbPolicyConfig.clientSideWeightedRoundRobin, {
    enableOobLoadReport: true,
    oobReportingPeriodMs: 250,
    oobReportingPort: 9_443,
    oobReportingAuthority: 'orca.example.test',
    blackoutPeriodMs: 2_500,
    weightExpirationPeriodMs: 45_000,
    weightUpdatePeriodMs: 100,
    errorUtilizationPenalty: 0.5,
    metricNamesForComputingUtilization: ['named_metrics.pool', 'utilization.queue'],
  });

  configured.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.oob_reporting_config.port_value = 65_536;
  assert.throws(() => normalizeBootstrap(configured), /oob_reporting_config.port_value must be an unsigned integer no greater than 65535/);

  configured.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.oob_reporting_config.port_value = 9443;
  configured.static_resources.clusters[0].load_balancing_policy.policies[0]
    .typed_extension_config.typed_config.oob_reporting_config.transport_socket_match_criteria = { alpn: 'h2' };
  assert.throws(() => normalizeBootstrap(configured), /transport_socket_match_criteria requires transport_socket_matches support/);
});

test('normalizes load-aware locality configuration and its endpoint picking policy', () => {
  const typedConfig = {
    '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.load_aware_locality.v3.LoadAwareLocality',
    endpoint_picking_policy: {
      policies: [{
        typed_extension_config: {
          name: 'envoy.load_balancing_policies.round_robin',
          typed_config: {
            '@type': 'type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin',
          },
        },
      }],
    },
  };
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.load_aware_locality',
        typed_config: structuredClone(typedConfig),
      },
    }],
  };
  const defaultPolicy = normalizeBootstrap(bootstrap).clusters[0].lbPolicyConfig;
  assert.deepEqual(defaultPolicy.loadAwareLocality, {
    endpointPickingPolicy: {
      lbPolicy: 'ROUND_ROBIN',
      choiceCount: 2,
      selectionMethod: 'N_CHOICES',
      activeRequestBias: 1,
      localityWeighted: false,
    },
    weightUpdatePeriodMs: 1_000,
    metricNamesForComputingUtilization: [],
    utilizationVarianceThreshold: 0.1,
    smoothingTimeConstantMs: 5_000,
    remoteProbeFraction: 0.03,
    weightExpirationPeriodMs: 180_000,
    enableOobLoadReport: false,
    oobReportingPeriodMs: 10_000,
  });

  const configured = httpBootstrap(8080);
  const configuredPolicy = structuredClone(typedConfig);
  configuredPolicy.weight_update_period = '0.25s';
  configuredPolicy.metric_names_for_computing_utilization = ['named_metrics.pool'];
  configuredPolicy.utilization_variance_threshold = { value: 0.2 };
  configuredPolicy.smoothing_time_constant = '8s';
  configuredPolicy.remote_probe_fraction = { value: 0 };
  configuredPolicy.weight_expiration_period = '0s';
  configuredPolicy.enable_oob_load_report = true;
  configuredPolicy.oob_reporting_period = '0.5s';
  configuredPolicy.oob_reporting_config = { port_value: 9443, authority: 'orca.example.test' };
  configured.static_resources.clusters[0].load_balancing_policy = {
    policies: [{
      typed_extension_config: {
        name: 'envoy.load_balancing_policies.load_aware_locality',
        typed_config: configuredPolicy,
      },
    }],
  };
  const normalized = normalizeBootstrap(configured).clusters[0].lbPolicyConfig.loadAwareLocality;
  assert.equal(normalized.weightUpdatePeriodMs, 250);
  assert.deepEqual(normalized.metricNamesForComputingUtilization, ['named_metrics.pool']);
  assert.equal(normalized.utilizationVarianceThreshold, 0.2);
  assert.equal(normalized.smoothingTimeConstantMs, 8_000);
  assert.equal(normalized.remoteProbeFraction, 0);
  assert.equal(normalized.weightExpirationPeriodMs, 0);
  assert.equal(normalized.enableOobLoadReport, true);
  assert.equal(normalized.oobReportingPeriodMs, 500);
  assert.equal(normalized.oobReportingPort, 9_443);
  assert.equal(normalized.oobReportingAuthority, 'orca.example.test');

  for (const [field, value, message] of [
    ['weight_update_period', '0.05s', /weight_update_period must be at least 100ms/],
    ['smoothing_time_constant', '0s', /smoothing_time_constant must be greater than zero/],
    ['utilization_variance_threshold', { value: 1.1 }, /utilization_variance_threshold must be from 0 through 1/],
    ['remote_probe_fraction', { value: 1 }, /remote_probe_fraction must be from 0 through less than 1/],
  ]) {
    const invalid = httpBootstrap(8080);
    const invalidPolicy = structuredClone(typedConfig);
    invalidPolicy[field] = value;
    invalid.static_resources.clusters[0].load_balancing_policy = {
      policies: [{
        typed_extension_config: {
          name: 'envoy.load_balancing_policies.load_aware_locality',
          typed_config: invalidPolicy,
        },
      }],
    };
    assert.throws(() => normalizeBootstrap(invalid), message);
  }
});

test('normalizes the HTTP connection manager 100 Continue forwarding setting', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].proxy100Continue, false);

  hcm.proxy_100_continue = true;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].proxy100Continue, true);

  hcm.proxy_100_continue = 'true';
  assert.throws(() => normalizeBootstrap(bootstrap), /proxy_100_continue must be a boolean/);
});

test('normalizes the HTTP connection manager Via and forwarded-port settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.via = '1.1 edge';
  hcm.append_x_forwarded_port = true;
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.via, '1.1 edge');
  assert.equal(listener.appendXForwardedPort, true);

  hcm.via = 'invalid\r\nheader';
  assert.throws(() => normalizeBootstrap(bootstrap), /via must be a valid HTTP header value/);
});

test('normalizes router strict request-header checks', () => {
  const bootstrap = httpBootstrap(8080);
  const router = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config;
  router.strict_check_headers = ['X-Envoy-Retry-On', 'x-envoy-max-retries'];
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].strictCheckHeaders, [
    'x-envoy-retry-on',
    'x-envoy-max-retries',
  ]);

  router.strict_check_headers = ['x-envoy-retriable-status-codes'];
  assert.throws(() => normalizeBootstrap(bootstrap), /strict_check_headers contains unsupported header/);
});

test('normalizes router Envoy header suppression', () => {
  const bootstrap = httpBootstrap(8080);
  const router = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters[0].typed_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].suppressEnvoyHeaders, false);

  router.suppress_envoy_headers = true;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].suppressEnvoyHeaders, true);

  router.suppress_envoy_headers = 'true';
  assert.throws(() => normalizeBootstrap(bootstrap), /suppress_envoy_headers must be a boolean/);
});

test('parses HTTP and route upgrade policies with case-insensitive names', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const route = hcm.route_config.virtual_hosts[0].routes[1].route;
  hcm.upgrade_configs = [
    { upgrade_type: 'WebSocket' },
    { upgrade_type: 'custom-stream', enabled: false },
  ];
  route.upgrade_configs = [
    { upgrade_type: 'WEBSOCKET', enabled: false },
    { upgrade_type: 'custom-stream' },
  ];
  const config = normalizeBootstrap(bootstrap);
  assert.deepEqual(config.listeners[0].upgradeConfigs, [
    { upgradeType: 'websocket', enabled: true },
    { upgradeType: 'custom-stream', enabled: false },
  ]);
  assert.deepEqual(config.listeners[0].virtualHosts[0].routes[1].action.upgradeConfigs, [
    { upgradeType: 'websocket', enabled: false },
    { upgradeType: 'custom-stream', enabled: true },
  ]);

  hcm.upgrade_configs.push({ upgrade_type: 'websocket', enabled: false });
  assert.throws(() => normalizeBootstrap(bootstrap), /duplicate upgrade type websocket/);
  hcm.upgrade_configs.pop();

  hcm.upgrade_configs[0].filters = [
    {
      name: 'envoy.filters.http.buffer',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer',
        max_request_bytes: { value: 64 },
      },
    },
    {
      name: 'envoy.filters.http.router',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router',
        strict_check_headers: ['x-envoy-retry-on'],
      },
    },
  ];
  const customChainConfig = normalizeBootstrap(bootstrap).listeners[0].upgradeConfigs[0];
  assert.deepEqual(customChainConfig.filters.map((filter) => filter.kind), ['buffer', 'router']);
  assert.equal(customChainConfig.filters[0].config.maxRequestBytes, 64);
  assert.deepEqual(customChainConfig.strictCheckHeaders, ['x-envoy-retry-on']);

  hcm.upgrade_configs[0].filters = [];
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].upgradeConfigs[0].filters, undefined);
  hcm.upgrade_configs[0].filters = [
    { name: 'envoy.filters.http.router' },
    { name: 'envoy.filters.http.router' },
  ];
  assert.throws(() => normalizeBootstrap(bootstrap), /must end with one envoy\.filters\.http\.router/);
  hcm.upgrade_configs[0].filters = undefined;

  hcm.upgrade_configs[0].upgrade_type = 'CONNECT-UDP';
  assert.throws(() => normalizeBootstrap(bootstrap), /CONNECT-UDP requires an extended CONNECT transport/);
  hcm.upgrade_configs[0].upgrade_type = 'websocket';

  route.upgrade_configs[0] = { upgrade_type: 'CONNECT', connect_config: { allow_post: true } };
  assert.throws(() => normalizeBootstrap(bootstrap), /allow_post requires raw POST tunneling/);
});

test('normalizes route path-parameter matching settings', () => {
  const bootstrap = httpBootstrap(8080);
  const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].ignorePathParametersInPathMatching, false);
  routeConfig.ignore_path_parameters_in_path_matching = true;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].ignorePathParametersInPathMatching, true);

  routeConfig.ignore_path_parameters_in_path_matching = 'true';
  assert.throws(() => normalizeBootstrap(bootstrap), /ignore_path_parameters_in_path_matching must be a boolean/);
});

test('normalizes alternate virtual-host selection headers', () => {
  const bootstrap = httpBootstrap(8080);
  const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
  routeConfig.vhost_header = 'X-Tenant-Name';
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].vhostHeader, 'x-tenant-name');

  routeConfig.vhost_header = 'invalid header';
  assert.throws(() => normalizeBootstrap(bootstrap), /vhost_header must be an HTTP header name/);
});

test('normalizes HTTP connection manager server header settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.server_name = 'edge-proxy';
  hcm.server_header_transformation = 'APPEND_IF_ABSENT';
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.serverName, 'edge-proxy');
  assert.equal(listener.serverHeaderTransformation, 'APPEND_IF_ABSENT');

  hcm.server_header_transformation = 'REPLACE';
  assert.throws(() => normalizeBootstrap(bootstrap), /server_header_transformation must be/);
});

test('normalizes HTTP connection manager request ID settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.generate_request_id = false;
  hcm.preserve_external_request_id = true;
  hcm.always_set_request_id_in_response = true;
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.generateRequestId, false);
  assert.equal(listener.preserveExternalRequestId, true);
  assert.equal(listener.alwaysSetRequestIdInResponse, true);

  hcm.generate_request_id = 'false';
  assert.throws(() => normalizeBootstrap(bootstrap), /generate_request_id must be a boolean/);
});

test('normalizes HCM client-certificate forwarding modes and fields', () => {
  const defaults = normalizeBootstrap(httpBootstrap(8080)).listeners[0];
  assert.equal(defaults.forwardClientCertDetails, 'SANITIZE');
  assert.equal(defaults.setCurrentClientCertDetails, undefined);

  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.forward_client_cert_details = 'SANITIZE_SET';
  hcm.set_current_client_cert_details = {
    subject: { value: true },
    cert: true,
    chain: true,
    dns: true,
    uri: true,
    issuer: true,
    format: 'JSON',
  };
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.forwardClientCertDetails, 'SANITIZE_SET');
  assert.deepEqual(listener.setCurrentClientCertDetails, {
    subject: true,
    cert: true,
    chain: true,
    dns: true,
    uri: true,
    issuer: true,
    format: 'JSON',
  });

  hcm.forward_client_cert_details = 'FORWARD';
  assert.throws(() => normalizeBootstrap(bootstrap), /forward_client_cert_details must be/);
  hcm.forward_client_cert_details = 'APPEND_FORWARD';
  hcm.set_current_client_cert_details.format = 'XML';
  assert.throws(() => normalizeBootstrap(bootstrap), /set_current_client_cert_details\.format must be TEXT or JSON/);
});

test('normalizes HCM per-request client-certificate forwarding matchers', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const input = {
    name: 'envoy.matching.inputs.request_headers',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput',
      header_name: 'X-Forwarded-Client-Cert',
    },
  };
  const action = (mode, details) => ({
    name: 'forward_client_cert',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig',
      forward_client_cert_details: mode,
      ...(details === undefined ? {} : { set_current_client_cert_details: details }),
    },
  });
  hcm.forward_client_cert_matcher = {
    matcher_list: {
      matchers: [{
        predicate: {
          and_matcher: {
            predicate: [
              { single_predicate: { input, value_match: { exact: 'Hash=trusted' } } },
              { not_matcher: { single_predicate: { input, value_match: { contains: 'blocked' } } } },
            ],
          },
        },
        on_match: { action: action('APPEND_FORWARD', { uri: true }) },
      }],
    },
    on_no_match: { action: action('ALWAYS_FORWARD_ONLY') },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.forwardClientCertMatcher.kind, 'list');
  assert.equal(listener.forwardClientCertMatcher.matchers[0].predicate.kind, 'and');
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
        issuer: false,
        format: 'TEXT',
      },
    },
    keepMatching: false,
  });
  assert.equal(listener.forwardClientCertMatcher.onNoMatch.action.forwardClientCertDetails, 'ALWAYS_FORWARD_ONLY');

  hcm.forward_client_cert_matcher = {
    matcher_tree: {
      input,
      prefix_match_map: { map: { 'Hash=trusted': { action: action('ALWAYS_FORWARD_ONLY') } } },
    },
  };
  const treeMatcher = normalizeBootstrap(bootstrap).listeners[0].forwardClientCertMatcher;
  assert.equal(treeMatcher.kind, 'tree');
  assert.equal(treeMatcher.matchType, 'prefix');
  assert.equal(treeMatcher.matches.get('Hash=trusted').action.forwardClientCertDetails, 'ALWAYS_FORWARD_ONLY');

  hcm.forward_client_cert_matcher.matcher_tree.input.name = 'envoy.matching.inputs.source_ip';
  assert.throws(() => normalizeBootstrap(bootstrap), /name must be envoy\.matching\.inputs\.request_headers/);
  hcm.forward_client_cert_matcher.matcher_tree.input.name = 'envoy.matching.inputs.request_headers';
  hcm.forward_client_cert_matcher.matcher_tree.prefix_match_map.map['Hash=trusted'].action.name = 'route';
  assert.throws(() => normalizeBootstrap(bootstrap), /action\.name must be forward_client_cert/);
});

test('normalizes weighted route clusters and validates their weight totals', () => {
  const bootstrap = httpBootstrap(8080);
  const cluster = bootstrap.static_resources.clusters[0];
  cluster.name = 'primary';
  cluster.load_assignment.cluster_name = 'primary';
  const routeAction = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1].route;
  delete routeAction.cluster;
  routeAction.weighted_clusters = {
    header_name: 'x-weight-slot',
    runtime_key_prefix: 'route.weights',
    total_weight: 1,
    clusters: [
      { name: 'primary', weight: 1 },
      { name: 'secondary', weight: 3 },
    ],
  };
  const secondary = structuredClone(cluster);
  secondary.name = 'secondary';
  secondary.load_assignment.cluster_name = 'secondary';
  bootstrap.static_resources.clusters.push(secondary);
  const action = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].action;
  assert.equal(action.kind, 'weighted_clusters');
  assert.equal(action.runtimeKeyPrefix, 'route.weights');
  assert.deepEqual(action.clusters.map(({ name, weight }) => ({ name, weight })), [
    { name: 'primary', weight: 1 },
    { name: 'secondary', weight: 3 },
  ]);

  routeAction.weighted_clusters.clusters[1].weight = 4_294_967_295;
  assert.throws(() => normalizeBootstrap(bootstrap), /cluster weights must sum to no more than 4294967295/);

  routeAction.weighted_clusters.clusters[0].weight = 0;
  routeAction.weighted_clusters.clusters[1].weight = 0;
  assert.throws(() => normalizeBootstrap(bootstrap), /cluster weights must sum to a positive value/);
});

test('normalizes HTTP stream idle timeouts and route overrides', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const routeAction = hcm.route_config.virtual_hosts[0].routes[1].route;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].streamIdleTimeoutMs, 300_000);

  hcm.stream_idle_timeout = '1.25s';
  routeAction.idle_timeout = '2.5s';
  let listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.streamIdleTimeoutMs, 1_250);
  assert.equal(listener.virtualHosts[0].routes[1].action.idleTimeoutMs, 2_500);

  routeAction.idle_timeout = '0s';
  listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.virtualHosts[0].routes[1].action.idleTimeoutMs, 0);

  hcm.stream_idle_timeout = '-1s';
  assert.throws(() => normalizeBootstrap(bootstrap), /stream_idle_timeout must be a non-negative safe duration/);
});

test('normalizes HTTP connection manager request timeouts', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].requestTimeoutMs, 0);

  hcm.request_timeout = '1.25s';
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].requestTimeoutMs, 1_250);

  hcm.request_timeout = '0s';
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].requestTimeoutMs, 0);

  hcm.request_timeout = '-1s';
  assert.throws(() => normalizeBootstrap(bootstrap), /request_timeout must be a non-negative safe duration/);
});

test('normalizes HTTP file access logs with text and JSON formats', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.access_log = [
    {
      name: 'envoy.access_loggers.file',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog',
        path: '/tmp/envoy-http-access.log',
        log_format: { text_format_source: { inline_string: '%REQ(:METHOD)% %RESPONSE_CODE%\n' } },
      },
    },
    {
      name: 'envoy.access_loggers.file',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog',
        path: '/tmp/envoy-http-access.jsonl',
        log_format: { json_format: { method: '%REQ(:METHOD)%', status: '%RESPONSE_CODE%' } },
      },
    },
  ];
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].accessLogs, [
    {
      path: '/tmp/envoy-http-access.log',
      formatString: '%REQ(:METHOD)% %RESPONSE_CODE%\n',
      omitEmptyValues: false,
    },
    {
      path: '/tmp/envoy-http-access.jsonl',
      jsonFormat: { method: '%REQ(:METHOD)%', status: '%RESPONSE_CODE%' },
      omitEmptyValues: false,
    },
  ]);

  hcm.access_log[0].filter = { not_health_check_filter: {} };
  assert.throws(() => normalizeBootstrap(bootstrap), /filter requires access-log filter evaluation/);
  delete hcm.access_log[0].filter;
  delete hcm.access_log[0].typed_config.log_format;
  hcm.access_log[0].typed_config.typed_json_format = { status: '%RESPONSE_CODE%' };
  assert.throws(() => normalizeBootstrap(bootstrap), /typed_json_format requires typed JSON access-log formatting/);
  delete hcm.access_log[0].typed_config.typed_json_format;
  hcm.access_log.shift();
  delete hcm.access_log[0].typed_config.log_format;
  hcm.access_log[0].typed_config.json_format = { method: '%UNSUPPORTED%' };
  assert.throws(() => normalizeBootstrap(bootstrap), /uses an unsupported HTTP header formatter operator/);
});

test('parses UDP file access logs and periodic session flush options', () => {
  const bootstrap = configureUdpBootstrap(tcpBootstrap(9000), {
    access_log: [
      {
        name: 'envoy.access_loggers.file',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog',
          path: '/tmp/envoy-udp-access.log',
          log_format: {
            text_format_source: {
              inline_string: '%START_TIME% %DOWNSTREAM_LOCAL_ADDRESS% %DOWNSTREAM_REMOTE_ADDRESS% %BYTES_RECEIVED% %BYTES_SENT% %UPSTREAM_CLUSTER% %UPSTREAM_HOST%\n',
            },
            omit_empty_values: true,
          },
        },
      },
      {
        name: 'envoy.access_loggers.file',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog',
          path: '/tmp/envoy-udp-access.jsonl',
          json_format: { received: '%BYTES_RECEIVED%', sent: '%BYTES_SENT%' },
        },
      },
    ],
    access_log_options: { access_log_flush_interval: '0.25s' },
  });
  const udpProxy = normalizeBootstrap(bootstrap).listeners[0].udpProxy;
  assert.equal(udpProxy.accessLogFlushIntervalMs, 250);
  assert.deepEqual(udpProxy.accessLogs, [
    {
      path: '/tmp/envoy-udp-access.log',
      formatString: '%START_TIME% %DOWNSTREAM_LOCAL_ADDRESS% %DOWNSTREAM_REMOTE_ADDRESS% %BYTES_RECEIVED% %BYTES_SENT% %UPSTREAM_CLUSTER% %UPSTREAM_HOST%\n',
      omitEmptyValues: true,
    },
    {
      path: '/tmp/envoy-udp-access.jsonl',
      jsonFormat: { received: '%BYTES_RECEIVED%', sent: '%BYTES_SENT%' },
      omitEmptyValues: false,
    },
  ]);

  const filter = bootstrap.static_resources.listeners[0].listener_filters[0].typed_config.access_log[0];
  filter.filter = { not_health_check_filter: {} };
  assert.throws(() => normalizeBootstrap(bootstrap), /filter requires access-log filter evaluation/);
  delete filter.filter;
  bootstrap.static_resources.listeners[0].listener_filters[0].typed_config.access_log_options.access_log_flush_interval = '0.0001s';
  assert.throws(() => normalizeBootstrap(bootstrap), /access_log_flush_interval must be at least 1ms/);
  bootstrap.static_resources.listeners[0].listener_filters[0].typed_config.access_log_options.access_log_flush_interval = '1s';
  bootstrap.static_resources.listeners[0].listener_filters[0].typed_config.access_log_options.flush_access_log_on_tunnel_connected = true;
  assert.throws(() => normalizeBootstrap(bootstrap), /flush_access_log_on_tunnel_connected requires UDP tunneling behavior/);
});

test('normalizes HTTP OpenTelemetry tracing and validates its gRPC cluster', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const traceCluster = structuredClone(bootstrap.static_resources.clusters[0]);
  traceCluster.name = 'trace-service';
  traceCluster.http2_protocol_options = {};
  traceCluster.load_assignment.cluster_name = 'trace-service';
  bootstrap.static_resources.clusters.push(traceCluster);
  hcm.tracing = {
    client_sampling: { value: 12.5 },
    random_sampling: { value: 0 },
    overall_sampling: { value: 50 },
    no_context_propagation: true,
    operation: '%REQ(:METHOD)% %PATH(NQ:PATH)%',
    provider: {
      name: 'envoy.tracers.opentelemetry',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.config.trace.v3.OpenTelemetryConfig',
        service_name: 'edge-gateway',
        grpc_service: {
          envoy_grpc: { cluster_name: 'trace-service', authority: 'otel.example.test' },
        },
      },
    },
  };

  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].tracing, {
    clientSamplingFraction: 125_000,
    randomSamplingFraction: 0,
    overallSamplingFraction: 500_000,
    noContextPropagation: true,
    spawnUpstreamSpan: false,
    operation: '%REQ(:METHOD)% %PATH(NQ:PATH)%',
    maxPathTagLength: 256,
    provider: {
      kind: 'opentelemetry',
      serviceName: 'edge-gateway',
      serviceCluster: 'trace-service',
      serviceAuthority: 'otel.example.test',
      serviceTimeoutMs: 200,
      serviceInitialMetadata: [],
    },
  });

  hcm.tracing.provider.typed_config.grpc_service.envoy_grpc.cluster_name = 'missing';
  assert.throws(() => normalizeBootstrap(bootstrap), /tracing provider references unknown cluster missing/);
  hcm.tracing.provider.typed_config.grpc_service.envoy_grpc.cluster_name = 'backend';
  assert.throws(() => normalizeBootstrap(bootstrap), /tracing provider cluster backend must use HTTP\/2/);
  hcm.tracing.provider.typed_config.grpc_service.envoy_grpc.cluster_name = 'trace-service';
  hcm.tracing.provider.typed_config.max_cache_size = { value: 2_048 };
  assert.throws(() => normalizeBootstrap(bootstrap), /max_cache_size requires the corresponding OpenTelemetry exporter behavior/);
});

test('normalizes modern and legacy Zipkin tracing services and accepts HTTP collectors', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const traceCluster = structuredClone(bootstrap.static_resources.clusters[0]);
  traceCluster.name = 'zipkin-service';
  traceCluster.load_assignment.cluster_name = 'zipkin-service';
  bootstrap.static_resources.clusters.push(traceCluster);
  hcm.tracing = {
    random_sampling: { value: 100 },
    spawn_upstream_span: { value: true },
    provider: {
      name: 'envoy.tracers.zipkin',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.config.trace.v3.ZipkinConfig',
        collector_endpoint_version: 'HTTP_JSON',
        trace_id_128bit: true,
        shared_span_context: { value: false },
        split_spans_for_request: true,
        trace_context_option: 'USE_B3_WITH_W3C_PROPAGATION',
        timestamp_trace_ids: true,
        collector_service: {
          http_uri: {
            uri: 'https://zipkin.example.test/api/v2/spans?tenant=edge',
            cluster: 'zipkin-service',
            timeout: '3s',
          },
          request_headers_to_add: [{ header: { key: 'x-collector-token', value: 'secret' } }],
        },
      },
    },
  };
  const normalized = normalizeBootstrap(bootstrap);
  assert.deepEqual(normalized.listeners[0].tracing.provider, {
    kind: 'zipkin',
    serviceName: 'envoy',
    serviceCluster: 'zipkin-service',
    serviceAuthority: 'zipkin.example.test',
    servicePath: '/api/v2/spans?tenant=edge',
    serviceTimeoutMs: 3_000,
    serviceInitialMetadata: [{
      name: 'x-collector-token',
      value: 'secret',
      appendAction: 'APPEND_IF_EXISTS_OR_ADD',
      keepEmptyValue: false,
      formatValue: true,
    }],
    collectorEndpointVersion: 'HTTP_JSON',
    traceId128Bit: true,
    sharedSpanContext: false,
    splitSpansForRequest: true,
    traceContextOption: 'USE_B3_WITH_W3C_PROPAGATION',
    timestampTraceIds: true,
  });

  hcm.tracing.provider.typed_config.collector_service.http_uri.uri = '/api/v2/spans';
  hcm.tracing.provider.typed_config.collector_service.http_uri.cluster = 'backend';
  hcm.tracing.provider.typed_config.collector_service.http_uri.timeout = '1s';
  hcm.tracing.provider.typed_config.collector_endpoint_version = 'HTTP_PROTO';
  const pathOnly = normalizeBootstrap(bootstrap);
  assert.equal(pathOnly.listeners[0].tracing.provider.serviceAuthority, 'backend');
  assert.equal(pathOnly.listeners[0].tracing.provider.servicePath, '/api/v2/spans');
  assert.equal(pathOnly.listeners[0].tracing.provider.serviceCluster, 'backend');
  assert.equal(pathOnly.listeners[0].tracing.provider.collectorEndpointVersion, 'HTTP_PROTO');

  hcm.tracing.provider.typed_config.collector_service = undefined;
  hcm.tracing.provider.typed_config.collector_cluster = 'zipkin-service';
  hcm.tracing.provider.typed_config.collector_endpoint = '/custom/spans';
  hcm.tracing.provider.typed_config.collector_hostname = 'collector.example.test';
  hcm.tracing.provider.typed_config.collector_service = undefined;
  const legacy = normalizeBootstrap(bootstrap);
  assert.equal(legacy.listeners[0].tracing.provider.serviceAuthority, 'collector.example.test');
  assert.equal(legacy.listeners[0].tracing.provider.servicePath, '/custom/spans');
  assert.equal(legacy.listeners[0].tracing.provider.serviceCluster, 'zipkin-service');

  delete hcm.tracing.provider.typed_config.collector_endpoint_version;
  assert.throws(() => normalizeBootstrap(bootstrap), /collector_endpoint_version must be HTTP_JSON or HTTP_PROTO/);
  hcm.tracing.provider.typed_config.collector_endpoint_version = 'HTTP_JSON';
  hcm.tracing.provider.typed_config.collector_cluster = 'missing';
  assert.throws(() => normalizeBootstrap(bootstrap), /tracing provider references unknown cluster missing/);
});

test('rejects malformed Zipkin collector paths and legacy hostnames', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const traceCluster = structuredClone(bootstrap.static_resources.clusters[0]);
  traceCluster.name = 'zipkin-service';
  traceCluster.load_assignment.cluster_name = 'zipkin-service';
  bootstrap.static_resources.clusters.push(traceCluster);
  const config = {
    '@type': 'type.googleapis.com/envoy.config.trace.v3.ZipkinConfig',
    collector_endpoint_version: 'HTTP_JSON',
    collector_service: {
      http_uri: {
        uri: '/api/v2/spans',
        cluster: 'zipkin-service',
      },
    },
  };
  hcm.tracing = {
    provider: { name: 'envoy.tracers.zipkin', typed_config: config },
  };
  for (const uri of [
    '/api spans',
    '/api/\r\nspans',
    '/api\\spans',
    '/api/spans#fragment',
    'https://zipkin.test/api/\nspans',
    'https://zipkin.test/api\\spans',
  ]) {
    config.collector_service.http_uri.uri = uri;
    assert.throws(() => normalizeBootstrap(bootstrap), /collector_service.http_uri.uri/);
  }

  config.collector_service = undefined;
  config.collector_cluster = 'zipkin-service';
  config.collector_endpoint = '/api/v2/spans';
  for (const collectorHostname of ['zipkin test', 'user@zipkin.test', 'zipkin.test/path', 'zipkin.test:invalid']) {
    config.collector_hostname = collectorHostname;
    assert.throws(() => normalizeBootstrap(bootstrap), /collector_hostname must be a valid HTTP authority/);
  }
  config.collector_hostname = undefined;
  config.collector_endpoint = '/api bad';
  assert.throws(() => normalizeBootstrap(bootstrap), /collector_endpoint must be a valid absolute HTTP request path/);
});

test('normalizes Datadog collector settings and requires its core configuration', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const traceCluster = structuredClone(bootstrap.static_resources.clusters[0]);
  traceCluster.name = 'datadog-agent';
  traceCluster.load_assignment.cluster_name = 'datadog-agent';
  bootstrap.static_resources.clusters.push(traceCluster);
  const config = {
    '@type': 'type.googleapis.com/envoy.config.trace.v3.DatadogConfig',
    collector_cluster: 'datadog-agent',
    service_name: 'edge-gateway',
    collector_hostname: 'agent.datadog.test',
  };
  hcm.tracing = {
    random_sampling: { value: 100 },
    provider: { name: 'envoy.tracers.datadog', typed_config: config },
  };
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].tracing.provider, {
    kind: 'datadog',
    serviceName: 'edge-gateway',
    serviceCluster: 'datadog-agent',
    serviceAuthority: 'agent.datadog.test',
    serviceTimeoutMs: 2_000,
    serviceInitialMetadata: [],
  });

  config.collector_cluster = '';
  assert.throws(() => normalizeBootstrap(bootstrap), /collector_cluster must be a non-empty string/);
  config.collector_cluster = 'datadog-agent';
  config.service_name = '';
  assert.throws(() => normalizeBootstrap(bootstrap), /service_name must be a non-empty string/);
  config.service_name = 'edge-gateway';
  for (const hostname of ['agent datadog.test', 'user@agent.test', 'agent.test/path', 'agent.test:invalid']) {
    config.collector_hostname = hostname;
    assert.throws(() => normalizeBootstrap(bootstrap), /collector_hostname must be a valid HTTP authority/);
  }
  config.collector_hostname = 'agent.datadog.test';
  config.remote_config = {};
  assert.throws(() => normalizeBootstrap(bootstrap), /remote_config requires Datadog Remote Configuration polling support/);
  delete config.remote_config;
  config.collector_cluster = 'missing';
  assert.throws(() => normalizeBootstrap(bootstrap), /tracing provider references unknown cluster missing/);
});

test('normalizes X-Ray daemon, sampling manifest, and segment fields', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const config = {
    '@type': 'type.googleapis.com/envoy.config.trace.v3.XRayConfig',
    segment_name: 'edge-gateway',
    sampling_rule_manifest: {
      inline_string: JSON.stringify({ version: 2, default: { fixed_target: 2, rate: 0.1 } }),
    },
    segment_fields: {
      origin: 'AWS::AppMesh::Proxy',
      aws: { region: 'eu-central-1', account: { id: '123456789012' } },
    },
  };
  hcm.tracing = {
    random_sampling: { value: 0 },
    overall_sampling: { value: 0 },
    provider: { name: 'envoy.tracers.xray', typed_config: config },
  };
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].tracing.provider, {
    kind: 'xray',
    serviceName: 'edge-gateway',
    serviceTimeoutMs: 0,
    serviceInitialMetadata: [],
    daemonEndpoint: { kind: 'socket_address', host: '127.0.0.1', port: 2_000, protocol: 'UDP' },
    samplingRuleManifest: {
      kind: 'inline',
      value: Buffer.from(config.sampling_rule_manifest.inline_string),
    },
    segmentName: 'edge-gateway',
    segmentOrigin: 'AWS::AppMesh::Proxy',
    segmentAwsMetadata: { region: 'eu-central-1', account: { id: '123456789012' } },
  });

  config.sampling_rule_manifest.inline_string = '';
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].tracing.provider.samplingRuleManifest.value.length, 0);
  config.sampling_rule_manifest.inline_string = JSON.stringify({ version: 2, default: { fixed_target: 2, rate: 0.1 } });
  config.segment_name = '';
  assert.throws(() => normalizeBootstrap(bootstrap), /segment_name must be a non-empty string/);
  config.segment_name = 'edge-gateway';
  config.daemon_endpoint = {
    socket_address: { address: 'daemon.example.test', port_value: 2_000, protocol: 'UDP' },
  };
  assert.throws(() => normalizeBootstrap(bootstrap), /daemon_endpoint.socket_address.address must be an IP address/);
});

test('normalizes HTTP route tracing sampling and operation overrides', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const route = hcm.route_config.virtual_hosts[0].routes[1];
  route.tracing = {
    client_sampling: { numerator: 25, denominator: 'HUNDRED' },
    random_sampling: { numerator: 250, denominator: 'TEN_THOUSAND' },
    overall_sampling: { numerator: 5, denominator: 'HUNDRED' },
    operation: '%REQ(:METHOD)% %PATH(NQ:PATH)%',
    upstream_operation: 'route upstream %REQ(:METHOD)%',
  };

  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].tracing, {
    clientSamplingFraction: 250_000,
    randomSamplingFraction: 25_000,
    overallSamplingFraction: 50_000,
    operation: '%REQ(:METHOD)% %PATH(NQ:PATH)%',
    upstreamOperation: 'route upstream %REQ(:METHOD)%',
  });

  route.tracing = { operation: '' };
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].tracing, {
    clientSamplingFraction: 1_000_000,
    randomSamplingFraction: 1_000_000,
    overallSamplingFraction: 1_000_000,
  });

  route.tracing = { custom_tags: [{ tag: 'missing-source' }] };
  assert.throws(() => normalizeBootstrap(bootstrap), /requires exactly one of literal, environment, request_header, metadata, value/);
  route.tracing = { random_sampling: { numerator: 101, denominator: 'HUNDRED' } };
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].tracing.randomSamplingFraction, 1_000_000);
});

test('normalizes HTTP tracing custom tag sources and value types', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const environmentName = 'PATH';
  hcm.tracing = {
    custom_tags: [
      { tag: 'literal', literal: { value: '42' }, value_type: 'INT' },
      { tag: 'environment', environment: { name: environmentName, default_value: 'fallback' } },
      { tag: 'header', request_header: { name: 'X-Tenant', default_value: 'public' } },
      {
        tag: 'metadata',
        metadata: {
          kind: { request: {} },
          metadata_key: { key: 'envoy.tenant', path: [{ key: 'name' }] },
          default_value: 'unknown',
        },
      },
      { tag: 'formatted', value: '%REQ(:METHOD)%-%UNKNOWN_OPERATOR%', value_type: 'BOOL' },
    ],
  };
  const normalized = normalizeBootstrap(bootstrap).listeners[0].tracing;
  assert.deepEqual(normalized.customTags, [
    { tag: 'literal', kind: 'literal', value: '42', valueType: 'int' },
    { tag: 'environment', kind: 'environment', value: process.env[environmentName], valueType: 'string' },
    { tag: 'header', kind: 'request_header', name: 'x-tenant', defaultValue: 'public', valueType: 'string' },
    {
      tag: 'metadata',
      kind: 'metadata',
      metadataKind: 'request',
      metadataKey: { namespace: 'envoy.tenant', path: [{ kind: 'key', key: 'name' }] },
      defaultValue: 'unknown',
      valueType: 'string',
    },
    { tag: 'formatted', kind: 'formatter', template: '%REQ(:METHOD)%-%UNKNOWN_OPERATOR%', valueType: 'bool' },
  ]);

  const route = hcm.route_config.virtual_hosts[0].routes[1];
  route.tracing = {
    custom_tags: [
      {
        tag: 'route-metadata',
        metadata: {
          kind: { route: {} },
          metadata_key: { key: 'envoy.route', path: [{ key: 'team' }] },
        },
      },
    ],
  };
  assert.deepEqual(normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].tracing.customTags, [
    {
      tag: 'route-metadata',
      kind: 'metadata',
      metadataKind: 'route',
      metadataKey: { namespace: 'envoy.route', path: [{ kind: 'key', key: 'team' }] },
      defaultValue: '',
      valueType: 'string',
    },
  ]);

  route.tracing.custom_tags = [{ tag: 'invalid-header', request_header: { name: 'bad name' } }];
  assert.throws(() => normalizeBootstrap(bootstrap), /request_header.name must be an HTTP header name/);
  route.tracing.custom_tags = [{ tag: 'missing-source' }];
  assert.throws(() => normalizeBootstrap(bootstrap), /requires exactly one of literal, environment, request_header, metadata, value/);
});

test('normalizes HTTP request header timeouts for HTTP/1', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].requestHeadersTimeoutMs, 0);

  hcm.codec_type = 'HTTP1';
  hcm.request_headers_timeout = '1.25s';
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].requestHeadersTimeoutMs, 1_250);

  hcm.request_headers_timeout = '0s';
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].requestHeadersTimeoutMs, 0);

  hcm.request_headers_timeout = '-1s';
  assert.throws(() => normalizeBootstrap(bootstrap), /request_headers_timeout must be a non-negative safe duration/);

  hcm.request_headers_timeout = '1s';
  hcm.codec_type = 'AUTO';
  assert.throws(() => normalizeBootstrap(bootstrap), /request_headers_timeout requires codec_type HTTP1/);
});

test('normalizes HTTP/2 drain timeout and jitter settings', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.drainTimeoutMs, 5_000);
  assert.equal(listener.drainTimeoutJitterPercent, 0);

  hcm.drain_timeout = '1.25s';
  hcm.drain_timeout_jitter = { value: 12.5 };
  const configured = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(configured.drainTimeoutMs, 1_250);
  assert.equal(configured.drainTimeoutJitterPercent, 12.5);

  hcm.drain_timeout = '-1s';
  assert.throws(() => normalizeBootstrap(bootstrap), /drain_timeout must be a non-negative safe duration/);
  hcm.drain_timeout = '1s';
  for (const value of [-0.1, 100.1, Number.NaN, Number.POSITIVE_INFINITY, '25']) {
    hcm.drain_timeout_jitter = { value };
    assert.throws(() => normalizeBootstrap(bootstrap), /drain_timeout_jitter.value must be a percentage from 0 through 100/);
  }
});

test('normalizes maximum HTTP connection duration and safe HTTP/1 draining', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.maxConnectionDurationMs, undefined);
  assert.equal(listener.maxConnectionDurationJitterPercent, 0);
  assert.equal(listener.http1SafeMaxConnectionDuration, false);

  hcm.common_http_protocol_options = {
    max_connection_duration: '1.25s',
    max_connection_duration_jitter: { value: 12.5 },
  };
  hcm.http1_safe_max_connection_duration = true;
  const configured = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(configured.maxConnectionDurationMs, 1_250);
  assert.equal(configured.maxConnectionDurationJitterPercent, 12.5);
  assert.equal(configured.http1SafeMaxConnectionDuration, true);

  hcm.common_http_protocol_options.max_connection_duration = '-1s';
  assert.throws(() => normalizeBootstrap(bootstrap), /max_connection_duration must be a non-negative safe duration/);
  hcm.common_http_protocol_options.max_connection_duration = '1s';
  for (const value of [-0.1, 100.1, Number.NaN, Number.POSITIVE_INFINITY, '25']) {
    hcm.common_http_protocol_options.max_connection_duration_jitter = { value };
    assert.throws(() => normalizeBootstrap(bootstrap), /max_connection_duration_jitter.value must be a percentage from 0 through 100/);
  }
});

test('accepts cluster-free bootstraps when routes do not need upstream clusters', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters = [];
  const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
  routeConfig.virtual_hosts[0].routes.splice(1, 1);

  assert.deepEqual(normalizeBootstrap(bootstrap).clusters, []);
});

test('reports a route reference to a missing cluster', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].name = 'other';
  bootstrap.static_resources.clusters[0].load_assignment.cluster_name = 'other';

  assert.throws(() => normalizeBootstrap(bootstrap), /references unknown cluster backend/);
});

test('validates route cluster references unless disabled', () => {
  const bootstrap = httpBootstrap(8080);
  const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
  routeConfig.virtual_hosts[0].routes[1].route.cluster = 'missing';
  assert.throws(() => normalizeBootstrap(bootstrap), /references unknown cluster missing/);

  routeConfig.validate_clusters = false;
  const normalized = normalizeBootstrap(bootstrap);
  assert.equal(normalized.listeners[0].validateClusters, false);
  assert.equal(normalized.listeners[0].virtualHosts[0].routes[1].action.clusterNotFoundResponseCode, 503);

  routeConfig.virtual_hosts[0].routes[1].route.cluster_not_found_response_code = 'UNKNOWN';
  assert.throws(() => normalizeBootstrap(bootstrap), /cluster_not_found_response_code must be SERVICE_UNAVAILABLE/);
  delete routeConfig.virtual_hosts[0].routes[1].route.cluster_not_found_response_code;

  routeConfig.validate_clusters = 'false';
  assert.throws(() => normalizeBootstrap(bootstrap), /validate_clusters must be a boolean/);
});

test('normalizes runtime-gated HTTP route matches', () => {
  const bootstrap = httpBootstrap(8080);
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
  route.match.runtime_fraction = {
    runtime_key: 'route.enabled',
    default_value: { numerator: 25, denominator: 'TEN_THOUSAND' },
  };
  const normalizedRoute = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1];
  assert.deepEqual(normalizedRoute.match.runtimeFraction, {
    runtimeKey: 'route.enabled',
    fractionPerMillion: 2_500,
  });

  route.match.runtime_fraction = { runtime_key: 'route.enabled' };
  assert.throws(() => normalizeBootstrap(bootstrap), /runtime_fraction\.default_value must be an object/);
});

test('enforces the route-config direct response body size in bytes', () => {
  const bootstrap = httpBootstrap(8080);
  const routeConfig = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config;
  const directResponse = routeConfig.virtual_hosts[0].routes[0].direct_response;
  directResponse.status = 200;
  directResponse.body = { inline_string: 'π'.repeat(2_049) };

  assert.throws(() => normalizeBootstrap(bootstrap), /response body size is 4098 bytes; maximum is 4096/);

  routeConfig.max_direct_response_body_size_bytes = 4_098;
  assert.doesNotThrow(() => normalizeBootstrap(bootstrap));

  routeConfig.max_direct_response_body_size_bytes = -1;
  assert.throws(() => normalizeBootstrap(bootstrap), /max_direct_response_body_size_bytes must be an integer/);
});

test('requires literal IP addresses in static cluster endpoints', () => {
  const bootstrap = httpBootstrap(8080);
  bootstrap.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address = 'localhost';
  assert.throws(() => normalizeBootstrap(bootstrap), /must be an IP address for a static cluster/);
});

test('parses Unix-domain listener, admin, and cluster endpoint addresses', () => {
  const bootstrap = httpBootstrap(8080);
  const listenerPath = '/tmp/envoy-typescript-listener.sock';
  const adminPath = '/tmp/envoy-typescript-admin.sock';
  const upstreamPath = '/tmp/envoy-typescript-upstream.sock';
  bootstrap.static_resources.listeners[0].address = { pipe: { path: listenerPath, mode: 0o640 } };
  bootstrap.admin = { address: { pipe: { path: adminPath } } };
  bootstrap.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint.address = {
    pipe: { path: upstreamPath },
  };

  const config = normalizeBootstrap(bootstrap);
  assert.deepEqual(config.listeners[0].address, { kind: 'pipe', path: listenerPath, mode: 0o640 });
  assert.deepEqual(config.admin.address, { kind: 'pipe', path: adminPath, mode: 0 });
  assert.deepEqual(config.clusters[0].endpoints[0], {
    kind: 'pipe',
    path: upstreamPath,
    mode: 0,
    weight: 1,
    healthStatus: 'UNKNOWN',
  });

  const invalidMode = httpBootstrap(8080);
  invalidMode.static_resources.listeners[0].address = { pipe: { path: listenerPath, mode: 512 } };
  assert.throws(() => normalizeBootstrap(invalidMode), /pipe\.mode must be an integer from 0 through 511/);

  const emptyPath = httpBootstrap(8080);
  emptyPath.static_resources.listeners[0].address = { pipe: { path: '' } };
  assert.throws(() => normalizeBootstrap(emptyPath), /pipe\.path must be a non-empty string/);

  const multipleAddressKinds = httpBootstrap(8080);
  multipleAddressKinds.static_resources.listeners[0].address = {
    pipe: { path: listenerPath },
    socket_address: { address: '127.0.0.1', port_value: 8080 },
  };
  assert.throws(() => normalizeBootstrap(multipleAddressKinds), /requires exactly one of socket_address, pipe, envoy_internal_address/);
});

test('validates active health checks for Unix-domain endpoints', () => {
  const upstreamPath = '/tmp/envoy-typescript-health-check.sock';
  const withPipeEndpoint = () => {
    const bootstrap = httpBootstrap(8080);
    bootstrap.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint.address = {
      pipe: { path: upstreamPath },
    };
    return bootstrap;
  };

  const altPort = withPipeEndpoint();
  altPort.static_resources.clusters[0].health_checks = [{
    timeout: '1s',
    interval: '5s',
    unhealthy_threshold: 1,
    healthy_threshold: 1,
    alt_port: 9091,
    http_health_check: { path: '/ready' },
  }];
  assert.throws(() => normalizeBootstrap(altPort), /health_checks\[0\]\.alt_port cannot be used with pipe endpoint addresses/);

  const proxyV1 = withPipeEndpoint();
  proxyV1.static_resources.clusters[0].health_checks = [{
    timeout: '1s',
    interval: '5s',
    unhealthy_threshold: 1,
    healthy_threshold: 1,
    tcp_health_check: { proxy_protocol_config: {} },
  }];
  assert.throws(() => normalizeBootstrap(proxyV1), /proxy_protocol_config\.version V1 requires IP endpoint addresses/);

  proxyV1.static_resources.clusters[0].health_checks[0].tcp_health_check.proxy_protocol_config.version = 'V2';
  assert.equal(normalizeBootstrap(proxyV1).clusters[0].healthChecks[0].checker.proxyProtocolVersion, 'V2');
});

test('parses endpoint health statuses and accepts empty static clusters', () => {
  const statuses = ['UNKNOWN', 'HEALTHY', 'UNHEALTHY', 'DRAINING', 'TIMEOUT', 'DEGRADED'];
  for (let value = 0; value < statuses.length; value += 1) {
    for (const enumValue of [statuses[value], value]) {
      const bootstrap = httpBootstrap(8080);
      bootstrap.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].health_status = enumValue;
      assert.equal(normalizeBootstrap(bootstrap).clusters[0].endpoints[0].healthStatus, statuses[value]);
    }
  }

  const invalidStatus = httpBootstrap(8080);
  invalidStatus.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].health_status = 'BROKEN';
  assert.throws(() => normalizeBootstrap(invalidStatus), /health_status must be a valid HealthStatus enum value/);

  const emptyCluster = httpBootstrap(8080);
  emptyCluster.static_resources.clusters[0].load_assignment.endpoints = [];
  assert.deepEqual(normalizeBootstrap(emptyCluster).clusters[0].endpoints, []);

  const panicConfig = httpBootstrap(8080);
  panicConfig.static_resources.clusters[0].common_lb_config = {
    healthy_panic_threshold: { value: 0.9 },
    zone_aware_lb_config: { fail_traffic_on_panic: true },
  };
  const normalizedPanicConfig = normalizeBootstrap(panicConfig).clusters[0];
  assert.equal(normalizedPanicConfig.healthyPanicThreshold, 0);
  assert.equal(normalizedPanicConfig.failTrafficOnPanic, true);

  const invalidPanicThreshold = httpBootstrap(8080);
  invalidPanicThreshold.static_resources.clusters[0].common_lb_config = {
    healthy_panic_threshold: { value: 101 },
  };
  assert.throws(() => normalizeBootstrap(invalidPanicThreshold), /healthy_panic_threshold.value must be a percentage from 0 through 100/);
});

test('validates ports and route match requirements', () => {
  const invalidPort = httpBootstrap(8080, 70_000);
  assert.throws(() => normalizeBootstrap(invalidPort), /port_value must be an integer/);

  const invalidRoute = httpBootstrap(8080);
  invalidRoute.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0].match = {};
  assert.throws(() => normalizeBootstrap(invalidRoute), /requires exactly one of/);
});

test('rejects duplicate virtual-host domains', () => {
  const bootstrap = httpBootstrap(8080);
  const hosts = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts;
  hosts.push({ name: 'duplicate', domains: ['api.example.test'], routes: [] });
  assert.throws(() => normalizeBootstrap(bootstrap), /duplicate virtual host domain/);
});

test('rejects ambiguous Envoy oneof fields', () => {
  const ambiguousPath = httpBootstrap(8080);
  const pathRoute = ambiguousPath.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
  pathRoute.match.prefix = '/health';
  assert.throws(() => normalizeBootstrap(ambiguousPath), /requires exactly one of/);

  const ambiguousAction = httpBootstrap(8080);
  const actionRoute = ambiguousAction.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
  actionRoute.route = { cluster: 'backend' };
  assert.throws(() => normalizeBootstrap(ambiguousAction), /requires exactly one of/);

});

test('validates RE2 path, header, and query matchers', () => {
  const bootstrap = httpBootstrap(8080);
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
  delete route.match.path;
  route.match.safe_regex = { google_re2: {}, regex: '^/items/[0-9]+$' };
  route.match.headers = [{ name: 'x-version', safe_regex_match: { google_re2: {}, regex: '^v[0-9]+$' } }];
  route.match.query_parameters = [{ name: 'q', string_match: { safe_regex: { google_re2: {}, regex: '^ab(c|d)$' } } }];
  const match = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[0].match;
  assert.equal(match.kind, 'regex');
  assert.equal(match.regex, '^/items/[0-9]+$');
  assert.equal(match.headers[0].regex, '^v[0-9]+$');
  assert.equal(match.queryParameters[0].regex, '^ab(c|d)$');

  route.match.safe_regex.regex = '(?=items)/items';
  assert.throws(() => normalizeBootstrap(bootstrap), /safe_regex\.regex is not a valid RE2 expression/);

  route.match.safe_regex = { google_re2: { max_program_size: 2 }, regex: 'abc' };
  assert.throws(() => normalizeBootstrap(bootstrap), /exceeding max_program_size 2/);
});

test('validates Envoy regex rewrite capture references', () => {
  const bootstrap = httpBootstrap(8080);
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
  delete route.route.prefix_rewrite;
  route.route.regex_rewrite = {
    pattern: { google_re2: {}, regex: '^/api/item/([^/]+)$' },
    substitution: '/service/\\1',
  };
  const action = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].action;
  assert.deepEqual(action.regexRewrite, {
    pattern: '^/api/item/([^/]+)$',
    substitution: '/service/\\1',
  });

  route.route.regex_rewrite.substitution = '/service/\\2';
  assert.throws(() => normalizeBootstrap(bootstrap), /references capture group 2/);
});

test('parses compatible URI-template route match and rewrite policies', () => {
  const bootstrap = httpBootstrap(8080);
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
  route.match = {
    path_match_policy: {
      name: 'envoy.path.match.uri_template.uri_template_matcher',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig',
        path_template: '/api/{language=lang/*}/{file=**}.m4s',
      },
    },
    case_sensitive: false,
  };
  delete route.route.prefix_rewrite;
  route.route.path_rewrite_policy = {
    name: 'envoy.path.rewrite.uri_template.uri_template_rewriter',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig',
      path_template_rewrite: '/media/{language}/{file}',
    },
  };

  const normalized = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1];
  assert.equal(normalized.match.kind, 'uri_template');
  assert.equal(normalized.match.caseSensitive, true);
  assert.deepEqual(normalized.match.uriTemplate.captureNames, ['language', 'file']);
  assert.match(normalized.match.uriTemplate.regex, /\(\?P<language>/);
  assert.match(normalized.match.uriTemplate.regex, /\(\?P<file>/);
  assert.deepEqual(normalized.action.uriTemplateRewrite.segments, [
    { kind: 'literal', value: '/media/' },
    { kind: 'variable', name: 'language' },
    { kind: 'literal', value: '/' },
    { kind: 'variable', name: 'file' },
  ]);
});

test('validates URI-template syntax, extension identity, and shared variables', () => {
  const bootstrap = httpBootstrap(8080);
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
  delete route.route.prefix_rewrite;
  const setMatchTemplate = (template) => {
    route.match = {
      path_match_policy: {
        name: 'envoy.path.match.uri_template.uri_template_matcher',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig',
          path_template: template,
        },
      },
    };
  };
  const setRewriteTemplate = (template) => {
    route.route.path_rewrite_policy = {
      name: 'envoy.path.rewrite.uri_template.uri_template_rewriter',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig',
        path_template_rewrite: template,
      },
    };
  };

  setMatchTemplate('/api/{id}');
  setRewriteTemplate('/users/{missing}');
  assert.throws(() => normalizeBootstrap(bootstrap), /absent from the match template/);

  setMatchTemplate('/api//{id}');
  delete route.route.path_rewrite_policy;
  assert.throws(() => normalizeBootstrap(bootstrap), /invalid URI template/);

  setMatchTemplate('/api/{id}/{id}');
  assert.throws(() => normalizeBootstrap(bootstrap), /variable names must be unique/);

  setMatchTemplate('/api/{id=**}/*');
  assert.throws(() => normalizeBootstrap(bootstrap), /operators after \*\* are not supported/);

  setMatchTemplate('/api/{id}');
  route.match.path_match_policy.name = 'unknown.uri_template_matcher';
  assert.throws(() => normalizeBootstrap(bootstrap), /path_match_policy.name must identify envoy\.path\.match/);

  route.match.path_match_policy.name = 'envoy.path.match.uri_template.uri_template_matcher';
  route.route.path_rewrite_policy = {
    name: 'envoy.path.rewrite.uri_template.uri_template_rewriter',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig',
      path_template_rewrite: '/users/{id}',
      unsupported: true,
    },
  };
  assert.throws(() => normalizeBootstrap(bootstrap), /typed_config\.unsupported is not a field/);

  delete route.route.path_rewrite_policy;
  route.match.path = '/api';
  assert.throws(() => normalizeBootstrap(bootstrap), /requires exactly one of/);

  route.match = { path: '/api' };
  route.route.path_rewrite_policy = {
    name: 'envoy.path.rewrite.uri_template.uri_template_rewriter',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig',
      path_template_rewrite: '/users',
    },
  };
  assert.throws(() => normalizeBootstrap(bootstrap), /requires a URI-template path_match_policy/);
});

test('parses static whole-path rewrites and validates formatter tokens', () => {
  const bootstrap = httpBootstrap(8080);
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
  delete route.route.prefix_rewrite;
  route.route.path_rewrite = '/v2/service';
  const action = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].action;
  assert.equal(action.pathRewrite, '/v2/service');

  route.route.path_rewrite = '/v2/%REQ(x-version)%';
  assert.equal(normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[1].action.pathRewrite, '/v2/%REQ(x-version)%');

  route.route.path_rewrite = '/v2/%DYNAMIC_METADATA(foo)%';
  assert.throws(() => normalizeBootstrap(bootstrap), /supports request-header formatter tokens/);
});

test('parses host rewrite modes and endpoint hostnames', () => {
  const bootstrap = httpBootstrap(8080);
  const endpoint = bootstrap.static_resources.clusters[0].load_assignment.endpoints[0].lb_endpoints[0].endpoint;
  endpoint.hostname = 'service.example.test';
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[1];
  delete route.route.host_rewrite_literal;
  route.route.host_rewrite_header = 'x-target-host';
  route.route.append_x_forwarded_host = true;
  const config = normalizeBootstrap(bootstrap);
  assert.equal(config.clusters[0].endpoints[0].hostname, 'service.example.test');
  assert.equal(config.listeners[0].virtualHosts[0].routes[1].action.hostRewriteHeader, 'x-target-host');
  assert.equal(config.listeners[0].virtualHosts[0].routes[1].action.appendXForwardedHost, true);

  route.route.host_rewrite = 'prefix-%REQ(x-target-host)%';
  assert.throws(() => normalizeBootstrap(bootstrap), /only one host rewrite specifier/);
});

test('parses gRPC and CONNECT route matchers', () => {
  const bootstrap = httpBootstrap(8080);
  const routes = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes;
  routes.unshift(
    { match: { path: '/rpc', grpc: {} }, direct_response: { status: 204 } },
    { match: { connect_matcher: {} }, route: { cluster: 'backend' } },
  );
  const parsedRoutes = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes;
  assert.equal(parsedRoutes[0].match.grpc, true);
  assert.equal(parsedRoutes[1].match.kind, 'connect');
  assert.equal(parsedRoutes[1].match.grpc, false);
});

test('validates required filter fields and matching extension type URLs', () => {
  const missingStatPrefix = httpBootstrap(8080);
  delete missingStatPrefix.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.stat_prefix;
  assert.throws(() => normalizeBootstrap(missingStatPrefix), /stat_prefix must be a non-empty string/);

  const mismatchedType = httpBootstrap(8080);
  mismatchedType.static_resources.listeners[0].filter_chains[0].filters[0].typed_config['@type'] =
    'type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy';
  assert.throws(() => normalizeBootstrap(mismatchedType), /must identify an HTTP connection manager or TCP proxy filter/);

  const missingTcpPrefix = tcpBootstrap(8080);
  delete missingTcpPrefix.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.stat_prefix;
  assert.throws(() => normalizeBootstrap(missingTcpPrefix), /stat_prefix must be a non-empty string/);
});

test('preserves empty exact header values and validates inline response bodies', () => {
  const emptyExact = httpBootstrap(8080);
  const route = emptyExact.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
  route.match.headers = [{ name: 'x-empty', exact_match: '' }];
  assert.equal(normalizeBootstrap(emptyExact).listeners[0].virtualHosts[0].routes[0].match.headers[0].value, '');

  const unpaddedBytes = httpBootstrap(8080);
  const bytesRoute = unpaddedBytes.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
  bytesRoute.direct_response.body = { inline_bytes: '/wA' };
  assert.deepEqual(normalizeBootstrap(unpaddedBytes).listeners[0].virtualHosts[0].routes[0].action.body, Buffer.from([255, 0]));

  const multipleBodySources = httpBootstrap(8080);
  const directRoute = multipleBodySources.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
  directRoute.direct_response.body = { inline_string: 'hello', inline_bytes: 'aGVsbG8=' };
  assert.throws(() => normalizeBootstrap(multipleBodySources), /requires exactly one of/);

  const invalidBase64 = httpBootstrap(8080);
  const invalidBodyRoute = invalidBase64.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
  invalidBodyRoute.direct_response.body = { inline_bytes: 'not$base64' };
  assert.throws(() => normalizeBootstrap(invalidBase64), /must be base64/);
});

test('normalizes header ranges without losing signed 64-bit precision', () => {
  const bootstrap = httpBootstrap(8080);
  const route = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes[0];
  route.match.headers = [{
    name: 'x-number',
    range_match: { start: '-9223372036854775808', end: '9223372036854775807' },
  }];
  const matcher = normalizeBootstrap(bootstrap).listeners[0].virtualHosts[0].routes[0].match.headers[0];
  assert.equal(matcher.kind, 'range');
  assert.deepEqual(matcher.range, { start: '-9223372036854775808', end: '9223372036854775807' });

  route.match.headers[0].range_match.start = '-9223372036854775809';
  assert.throws(() => normalizeBootstrap(bootstrap), /range_match\.start must be a signed 64-bit integer/);
});

test('parses static scoped routes with ordered header-value fragments', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  delete hcm.route_config;
  hcm.scoped_routes = {
    name: 'tenant-scopes',
    scope_key_builder: {
      fragments: [
        { header_value_extractor: { name: 'x-region', index: 0 } },
        { header_value_extractor: {
          name: 'x-tenant',
          element_separator: ';',
          element: { separator: '=', key: 'tenant' },
        } },
      ],
    },
    scoped_route_configurations_list: {
      scoped_route_configurations: [{
        name: 'eu-gold',
        on_demand: true,
        key: { fragments: [{ string_key: 'eu' }, { string_key: 'gold' }] },
        route_configuration: {
          virtual_hosts: [{
            name: 'eu-gold',
            domains: ['api.example.test'],
            routes: [{ match: { prefix: '/' }, direct_response: { status: 210 } }],
          }],
        },
      }],
    },
  };

  const listener = normalizeBootstrap(bootstrap).listeners[0];
  assert.equal(listener.virtualHosts.length, 0);
  assert.equal(listener.scopedRoutes.name, 'tenant-scopes');
  assert.deepEqual(listener.scopedRoutes.fragments[0], {
    headerName: 'x-region',
    elementSeparator: '',
    extraction: { kind: 'index', index: 0 },
  });
  assert.deepEqual(listener.scopedRoutes.fragments[1], {
    headerName: 'x-tenant',
    elementSeparator: ';',
    extraction: { kind: 'element', separator: '=', key: 'tenant' },
  });
  assert.deepEqual(listener.scopedRoutes.scopes[0].key, ['eu', 'gold']);
  assert.equal(listener.scopedRoutes.scopes[0].onDemand, true);
  assert.equal(listener.scopedRoutes.scopes[0].routeConfiguration.name, 'eu-gold');
  assert.equal(listener.scopedRoutes.scopes[0].routeConfiguration.validateClusters, true);
});

test('validates static scoped-route key shapes and inline cluster references', () => {
  const invalidKey = httpBootstrap(8080);
  const invalidHcm = invalidKey.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  delete invalidHcm.route_config;
  invalidHcm.scoped_routes = {
    name: 'scopes',
    scope_key_builder: { fragments: [{ header_value_extractor: { name: 'x-scope', index: 0 } }] },
    scoped_route_configurations_list: {
      scoped_route_configurations: [{
        name: 'scope-a',
        key: { fragments: [{ string_key: 'a' }, { string_key: 'extra' }] },
        route_configuration: {},
      }],
    },
  };
  assert.throws(() => normalizeBootstrap(invalidKey), /must contain exactly 1 fragments/);

  const unknownCluster = httpBootstrap(8080);
  const clusterHcm = unknownCluster.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  delete clusterHcm.route_config;
  clusterHcm.scoped_routes = {
    name: 'scopes',
    scope_key_builder: { fragments: [{ header_value_extractor: { name: 'x-scope', index: 0 } }] },
    scoped_route_configurations_list: {
      scoped_route_configurations: [{
        name: 'scope-a',
        key: { fragments: [{ string_key: 'a' }] },
        route_configuration: {
          virtual_hosts: [{
            name: 'scope-a',
            domains: ['*'],
            routes: [{ match: { prefix: '/' }, route: { cluster: 'missing-cluster' } }],
          }],
        },
      }],
    },
  };
  assert.throws(() => normalizeBootstrap(unknownCluster), /references unknown cluster missing-cluster/);
});

test('normalizes SRDS and scoped RDS ADS sources', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  delete hcm.route_config;
  hcm.scoped_routes = {
    name: 'tenant-scopes',
    scope_key_builder: { fragments: [{ header_value_extractor: { name: 'x-tenant', index: 0 } }] },
    rds_config_source: { ads: {}, resource_api_version: 'V3', initial_fetch_timeout: '2.5s' },
    scoped_rds: {
      scoped_rds_config_source: { ads: {}, resource_api_version: 'V3', initial_fetch_timeout: '4s' },
    },
  };
  bootstrap.static_resources.clusters.push({
    name: 'xds-control-plane',
    type: 'STATIC',
    connect_timeout: '5s',
    http2_protocol_options: {},
    load_assignment: {
      cluster_name: 'xds-control-plane',
      endpoints: [{
        lb_endpoints: [{
          endpoint: { address: { socket_address: { address: '127.0.0.1', port_value: 18000 } } },
        }],
      }],
    },
  });
  bootstrap.dynamic_resources = {
    ads_config: { api_type: 'GRPC', grpc_services: [{ envoy_grpc: { cluster_name: 'xds-control-plane' } }] },
  };

  const normalized = normalizeBootstrap(bootstrap);
  assert.equal(normalized.listeners[0].scopedRoutes.dynamic, true);
  assert.equal(normalized.listeners[0].scopedRoutes.rdsInitialFetchTimeoutMs, 2500);
  assert.equal(normalized.listeners[0].scopedRoutes.scopedRdsInitialFetchTimeoutMs, 4000);
  assert.deepEqual(normalized.listeners[0].scopedRoutes.scopes, []);

  const missingRdsSource = structuredClone(bootstrap);
  delete missingRdsSource.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.scoped_routes.rds_config_source;
  assert.equal(normalizeBootstrap(missingRdsSource).listeners[0].scopedRoutes.rdsInitialFetchTimeoutMs, undefined);

  const collectionBootstrap = structuredClone(bootstrap);
  collectionBootstrap.dynamic_resources.ads_config.api_type = 'DELTA_GRPC';
  collectionBootstrap.node = {
    id: 'node-srds',
    dynamic_parameters: {
      'type.googleapis.com/envoy.config.route.v3.ScopedRouteConfiguration': { params: { tenant: 'node-tenant' } },
    },
  };
  collectionBootstrap.node_context_params = ['id'];
  collectionBootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config
    .scoped_routes.scoped_rds.srds_resources_locator = 'xdstp://control-plane/envoy.config.route.v3.ScopedRouteConfiguration?region=eu';
  const collection = normalizeBootstrap(collectionBootstrap);
  assert.equal(collection.listeners[0].scopedRoutes.srdsResourcesLocator.name,
    'xdstp://control-plane/envoy.config.route.v3.ScopedRouteConfiguration?region=eu&xds.node.id=node-srds');
  assert.deepEqual(collection.listeners[0].scopedRoutes.srdsResourcesLocator.dynamicParameters, {
    'xds.node.id': 'node-srds',
    tenant: 'node-tenant',
    region: 'eu',
  });

  const grpcCollection = structuredClone(collectionBootstrap);
  grpcCollection.dynamic_resources.ads_config.api_type = 'GRPC';
  assert.throws(() => normalizeBootstrap(grpcCollection), /srds_resources_locator requires ads_config.api_type DELTA_GRPC/);
});

test('parses HTTP fault delays, aborts, throttling, and metadata', () => {
  const bootstrap = httpBootstrap(8080);
  const hcm = bootstrap.static_resources.listeners[0].filter_chains[0].filters[0].typed_config;
  hcm.http_filters.unshift(httpFaultFilter({
    delay: {
      fixed_delay: '1.25s',
      percentage: { numerator: 25, denominator: 'TEN_THOUSAND' },
    },
    abort: {
      http_status: 503,
      response_body: 'planned outage',
      percentage: { numerator: 100, denominator: 'HUNDRED' },
    },
    response_rate_limit: {
      fixed_limit: { limit_kbps: 128 },
      percentage: { numerator: 75, denominator: 'HUNDRED' },
    },
    upstream_cluster: 'backend',
    headers: [{ name: 'x-test', string_match: { exact: 'fault' } }],
    downstream_nodes: ['edge-a'],
    max_active_faults: { value: 3 },
    filter_metadata: { source: 'test', enabled: true },
  }));

  const fault = normalizeBootstrap(bootstrap).listeners[0].httpFilters[0];
  assert.equal(fault.kind, 'fault');
  assert.deepEqual(fault.config.delay, {
    kind: 'fixed',
    durationMs: 1_250,
    percentage: { numerator: 25, denominator: 10_000, fractionPerMillion: 2_500 },
  });
  assert.deepEqual(fault.config.abort, {
    kind: 'http',
    status: 503,
    responseBody: 'planned outage',
    percentage: { numerator: 100, denominator: 100, fractionPerMillion: 1_000_000 },
  });
  assert.deepEqual(fault.config.responseRateLimit, {
    kind: 'fixed',
    rateKbps: 128,
    percentage: { numerator: 75, denominator: 100, fractionPerMillion: 750_000 },
  });
  assert.equal(fault.config.upstreamCluster, 'backend');
  assert.equal(fault.config.maxActiveFaults, 3);
  assert.deepEqual(fault.config.filterMetadata, { source: 'test', enabled: true });
  assert.deepEqual(fault.config.downstreamNodes, ['edge-a']);
  assert.equal(fault.config.headers[0].name, 'x-test');

  const headerFault = httpBootstrap(8080);
  headerFault.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.http_filters.unshift(httpFaultFilter({
    delay: { header_delay: {}, percentage: { numerator: 100 } },
    abort: { header_abort: {}, percentage: { numerator: 100 } },
    response_rate_limit: { header_limit: {}, percentage: { numerator: 100 } },
  }));
  const headerConfig = normalizeBootstrap(headerFault).listeners[0].httpFilters[0].config;
  assert.deepEqual(headerConfig.delay, {
    kind: 'header',
    percentage: { numerator: 100, denominator: 100, fractionPerMillion: 1_000_000 },
  });
  assert.deepEqual(headerConfig.abort, {
    kind: 'header',
    percentage: { numerator: 100, denominator: 100, fractionPerMillion: 1_000_000 },
  });
  assert.deepEqual(headerConfig.responseRateLimit, {
    kind: 'header',
    percentage: { numerator: 100, denominator: 100, fractionPerMillion: 1_000_000 },
  });
});
