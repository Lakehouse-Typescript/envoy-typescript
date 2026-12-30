import { constants as cryptoConstants, getFips, X509Certificate } from 'node:crypto';
import {
  checkServerIdentity as defaultCheckServerIdentity, type ConnectionOptions,
  type Server as TlsServer, type TlsOptions,
} from 'node:tls';
import { performance } from 'node:perf_hooks';
import {
  ConfigurationError, type DownstreamTlsConfig, type EnvoySecretConfig,
  type UpstreamTlsConfig,
} from '../config.js';
import type { ClientHelloInfo } from '../client-hello.js';
import { certificateDnsNamePatterns, dnsNameMatches } from '../tls-validation.js';
import { loadTlsDataSource } from './credential-sources.js';
import {
  downstreamClientCertificatePolicy, upstreamCertificateValidationPolicy,
} from './peer-validation.js';

export interface DownstreamTlsCertificateMetadata {
  available: boolean;
  keyType?: string;
  curve?: string;
  serverNames: string[];
}

interface DownstreamTlsOptions {
  certificateOptions: TlsOptions[];
  certificateMetadata: DownstreamTlsCertificateMetadata[];
  sessionTicketKeys?: Buffer[];
}

export async function downstreamTlsOptions(
  config: DownstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): Promise<DownstreamTlsOptions> {
  let validationSecret: Extract<EnvoySecretConfig, { kind: 'validation_context' }> | undefined;
  if (config.validationSecret !== undefined) {
    const secret = secrets.get(config.validationSecret.name);
    if (secret !== undefined) {
      if (secret.kind !== 'validation_context') {
        throw new ConfigurationError(`SDS secret ${config.validationSecret.name} must contain validation_context`);
      }
      validationSecret = secret;
    }
  }
  let sessionTicketKeySources = config.sessionTicketKeySources;
  if (config.sessionTicketKeysSecret !== undefined) {
    const secret = secrets.get(config.sessionTicketKeysSecret.name);
    if (secret !== undefined && secret.kind !== 'session_ticket_keys') {
      throw new ConfigurationError(`SDS secret ${config.sessionTicketKeysSecret.name} must contain session_ticket_keys`);
    }
    if (secret?.kind === 'session_ticket_keys') sessionTicketKeySources = secret.keys;
  }
  const sessionTicketKeys = sessionTicketKeySources === undefined
    ? undefined
    : await Promise.all(sessionTicketKeySources.map(async (source, index) => {
      const key = await loadTlsDataSource(source, `downstream TLS session ticket key ${index + 1}`);
      if (key.byteLength !== 80) {
        throw new ConfigurationError(`downstream TLS session ticket key ${index + 1} must contain exactly 80 bytes`);
      }
      return key;
    }));
  const certificates: Array<{
    cert?: Buffer;
    key?: Buffer;
    keyType?: string;
    curve?: string;
    serverNames: string[];
  }> = [];
  for (const [index, source] of config.certificates.entries()) {
    let certificateSecret: Extract<EnvoySecretConfig, { kind: 'tls_certificate' }> | undefined;
    if (source.certificateSecret !== undefined) {
      const secret = secrets.get(source.certificateSecret.name);
      if (secret !== undefined && secret.kind !== 'tls_certificate') {
        throw new ConfigurationError(`SDS secret ${source.certificateSecret.name} must contain tls_certificate`);
      }
      if (secret?.kind === 'tls_certificate') certificateSecret = secret;
    }
    const certificateChain = source.certificateChain ?? certificateSecret?.certificateChain;
    const privateKey = source.privateKey ?? certificateSecret?.privateKey;
    if (certificateChain === undefined || privateKey === undefined) {
      certificates.push({ serverNames: [] });
      continue;
    }
    const certificateIndex = config.certificates.length < 2 ? '' : ` ${index + 1}`;
    const [cert, key] = await Promise.all([
      loadTlsDataSource(certificateChain, `downstream TLS certificate chain${certificateIndex}`),
      loadTlsDataSource(privateKey, `downstream TLS private key${certificateIndex}`),
    ]);
    const leaf = new X509Certificate(cert);
    const keyType = leaf.publicKey.asymmetricKeyType ?? 'unknown';
    const curve = leaf.publicKey.asymmetricKeyDetails?.namedCurve;
    if (keyType !== 'rsa' && keyType !== 'rsa-pss' && keyType !== 'ec') {
      throw new ConfigurationError(`downstream TLS certificate ${index + 1} uses unsupported key type ${keyType}`);
    }
    if (keyType === 'ec' && curve !== 'prime256v1' && curve !== 'secp256r1'
      && curve !== 'secp384r1' && curve !== 'secp521r1') {
      throw new ConfigurationError(`downstream TLS certificate ${index + 1} uses unsupported ECDSA curve ${curve ?? 'unknown'}`);
    }
    certificates.push({
      cert,
      key,
      keyType,
      ...(curve === undefined ? {} : { curve }),
      serverNames: certificateDnsNamePatterns(leaf.raw),
    });
  }
  const validationSecretMissing = config.validationSecret !== undefined
    && validationSecret === undefined
    && config.combinedValidationContext !== true;
  const trustedCa = config.combinedValidationContext === true
    ? validationSecret?.trustedCa ?? config.trustedCa
    : config.trustedCa ?? validationSecret?.trustedCa;
  const ca = validationSecretMissing
    ? []
    : trustedCa === undefined ? undefined : await loadTlsDataSource(trustedCa, 'downstream TLS trusted CA');
  const clientCertificatePolicy = downstreamClientCertificatePolicy(config, secrets);
  const commonOptions: TlsOptions = {
    ...(ca === undefined ? {} : { ca }),
    ...(clientCertificatePolicy.requestCertificate ? { requestCert: true } : {}),
    rejectUnauthorized: false,
    minVersion: config.minVersion,
    maxVersion: config.maxVersion,
    ciphers: tlsCipherSuiteList(config.cipherSuites),
    ecdhCurve: tlsEcdhCurveList(config.ecdhCurves),
    sigalgs: tlsSignatureAlgorithmList(config.signatureAlgorithms),
    honorCipherOrder: config.compliancePolicy === 'CNSA1_202603' || !config.preferClientCiphers,
    sessionTimeout: config.sessionTimeoutSeconds ?? defaultDownstreamSessionTimeoutSeconds,
    ...(config.disableStatelessSessionResumption
      ? { secureOptions: cryptoConstants.SSL_OP_NO_TICKET }
      : {}),
    ...(config.alpnProtocols.length > 0 ? { ALPNProtocols: config.alpnProtocols } : {}),
  };
  const certificateOptions = certificates.length === 0
    ? [commonOptions]
    : certificates.map((certificate) => ({
      ...commonOptions,
      ...(certificate.cert === undefined || certificate.key === undefined
        ? {}
        : { cert: certificate.cert, key: certificate.key }),
    }));
  return {
    certificateOptions,
    certificateMetadata: certificates.map((certificate) => ({
      available: certificate.cert !== undefined && certificate.key !== undefined,
      ...(certificate.keyType === undefined ? {} : { keyType: certificate.keyType }),
      ...(certificate.curve === undefined ? {} : { curve: certificate.curve }),
      serverNames: certificate.serverNames,
    })),
    ...(sessionTicketKeys === undefined ? {} : { sessionTicketKeys }),
  };
}

interface CachedDownstreamSession {
  sessionData: Buffer;
  expiresAt: number;
}

const maxCachedDownstreamSessionsPerTlsServer = 20_480;
const defaultDownstreamSessionTimeoutSeconds = 7_200;
const defaultNonFipsTlsCipherSuites = [
  'ECDHE-ECDSA-AES128-GCM-SHA256',
  'ECDHE-ECDSA-CHACHA20-POLY1305',
  'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-RSA-CHACHA20-POLY1305',
  'ECDHE-ECDSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES256-GCM-SHA384',
];
const defaultFipsTlsCipherSuites = [
  'ECDHE-ECDSA-AES128-GCM-SHA256',
  'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-ECDSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES256-GCM-SHA384',
];
const defaultNonFipsTlsEcdhCurves = ['X25519', 'P-256'];
const defaultFipsTlsEcdhCurves = ['P-256'];
const defaultTlsSignatureAlgorithms = [
  'ecdsa_secp256r1_sha256',
  'rsa_pss_rsae_sha256',
  'rsa_pkcs1_sha256',
  'ecdsa_secp384r1_sha384',
  'rsa_pss_rsae_sha384',
  'rsa_pkcs1_sha384',
  'rsa_pss_rsae_sha512',
  'rsa_pkcs1_sha512',
  'rsa_pkcs1_sha1',
];

function tlsCipherSuiteList(cipherSuites?: string[]): string {
  const selectedSuites = cipherSuites ?? (getFips() === 1 ? defaultFipsTlsCipherSuites : defaultNonFipsTlsCipherSuites);
  return selectedSuites.join(':');
}

function tlsEcdhCurveList(ecdhCurves?: string[]): string {
  const selectedCurves = ecdhCurves ?? (getFips() === 1 ? defaultFipsTlsEcdhCurves : defaultNonFipsTlsEcdhCurves);
  return selectedCurves.join(':');
}

function tlsSignatureAlgorithmList(signatureAlgorithms?: string[]): string {
  return (signatureAlgorithms ?? defaultTlsSignatureAlgorithms).join(':');
}

export function configureDownstreamSessionCache(server: TlsServer, config: DownstreamTlsConfig): void {
  if (config.disableStatefulSessionResumption) return;

  const sessionCache = new Map<string, CachedDownstreamSession>();
  const sessionTimeoutMs = (config.sessionTimeoutSeconds ?? defaultDownstreamSessionTimeoutSeconds) * 1_000;
  server.on('newSession', (sessionId, sessionData, callback) => {
    const now = performance.now();
    for (const [key, entry] of sessionCache) {
      if (entry.expiresAt <= now) sessionCache.delete(key);
    }
    const key = sessionId.toString('hex');
    sessionCache.delete(key);
    sessionCache.set(key, { sessionData: Buffer.from(sessionData), expiresAt: now + sessionTimeoutMs });
    while (sessionCache.size > maxCachedDownstreamSessionsPerTlsServer) {
      const oldestKey = sessionCache.keys().next().value;
      if (oldestKey === undefined) break;
      sessionCache.delete(oldestKey);
    }
    callback();
  });
  server.on('resumeSession', (sessionId, callback) => {
    const key = sessionId.toString('hex');
    const entry = sessionCache.get(key);
    if (entry === undefined || entry.expiresAt <= performance.now()) {
      sessionCache.delete(key);
      callback(null);
      return;
    }
    sessionCache.delete(key);
    sessionCache.set(key, entry);
    callback(null, entry.sessionData);
  });
}

function certificateSupportsClientHello(
  certificate: DownstreamTlsCertificateMetadata,
  clientHello: ClientHelloInfo | undefined,
): boolean {
  if (clientHello === undefined) return true;
  const algorithms = clientHello.signatureAlgorithms;
  const groups = clientHello.supportedGroups;
  if (certificate.keyType === 'ec') {
    const curveGroup = certificate.curve === undefined
      ? undefined
      : ({
        prime256v1: 23,
        secp256r1: 23,
        secp384r1: 24,
        secp521r1: 25,
      } as Record<string, number>)[certificate.curve];
    const supportsCurve = groups === undefined || curveGroup === undefined || groups.includes(curveGroup);
    const supportsSignature = algorithms === undefined
      || algorithms.some((algorithm) => [0x0203, 0x0403, 0x0503, 0x0603].includes(algorithm));
    return supportsCurve && supportsSignature;
  }
  if (certificate.keyType === 'rsa' || certificate.keyType === 'rsa-pss') {
    return algorithms === undefined
      || algorithms.some((algorithm) => [0x0201, 0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b].includes(algorithm));
  }
  return true;
}

function selectCompatibleDownstreamCertificate(
  indexes: readonly number[],
  certificates: readonly DownstreamTlsCertificateMetadata[],
  clientHello: ClientHelloInfo | undefined,
): number | undefined {
  const available = indexes.filter((index) => certificates[index]?.available === true);
  if (available.length === 0) return undefined;
  if (clientHello === undefined) return available[0];

  const firstEcdsa = available.find((index) => certificates[index]?.keyType === 'ec'
    && certificateSupportsClientHello(certificates[index]!, clientHello));
  if (firstEcdsa !== undefined) return firstEcdsa;
  const firstRsa = available.find((index) => (certificates[index]?.keyType === 'rsa'
    || certificates[index]?.keyType === 'rsa-pss')
    && certificateSupportsClientHello(certificates[index]!, clientHello));
  if (firstRsa !== undefined) return firstRsa;
  return undefined;
}

export function selectDownstreamCertificateIndex(
  config: DownstreamTlsConfig,
  certificates: readonly DownstreamTlsCertificateMetadata[],
  clientHello: ClientHelloInfo | undefined,
): number {
  const allIndexes = certificates.map((_certificate, index) => index);
  const fallbackIndex = certificates.findIndex((certificate) => certificate.available);
  const firstCertificateIndex = fallbackIndex < 0 ? 0 : fallbackIndex;
  if (clientHello?.serverName === undefined || clientHello.serverName.length === 0) {
    return selectCompatibleDownstreamCertificate(allIndexes, certificates, clientHello) ?? firstCertificateIndex;
  }

  const serverName = clientHello.serverName.toLowerCase();
  const exactMatches = certificates.flatMap((certificate, index) => certificate.available
    && certificate.serverNames.some((pattern) => pattern.toLowerCase() === serverName) ? [index] : []);
  const exactSelection = selectCompatibleDownstreamCertificate(exactMatches, certificates, clientHello);
  if (exactSelection !== undefined) return exactSelection;

  const wildcardMatches = certificates.flatMap((certificate, index) => {
    if (!certificate.available) return [];
    const matchingPatterns = certificate.serverNames.filter((pattern) => pattern.includes('*')
      && dnsNameMatches(serverName, pattern));
    return matchingPatterns.length === 0
      ? []
      : [{ index, specificity: Math.max(...matchingPatterns.map((pattern) => pattern.length)) }];
  });
  if (wildcardMatches.length > 0) {
    const specificity = Math.max(...wildcardMatches.map((match) => match.specificity));
    const wildcardSelection = selectCompatibleDownstreamCertificate(
      wildcardMatches.filter((match) => match.specificity === specificity).map((match) => match.index),
      certificates,
      clientHello,
    );
    if (wildcardSelection !== undefined) return wildcardSelection;
  }

  if (config.fullScanCertsOnSniMismatch) {
    return selectCompatibleDownstreamCertificate(allIndexes, certificates, clientHello) ?? firstCertificateIndex;
  }
  return firstCertificateIndex;
}

export async function upstreamTlsOptions(
  config: UpstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): Promise<ConnectionOptions | undefined> {
  let certificateSecret: Extract<EnvoySecretConfig, { kind: 'tls_certificate' }> | undefined;
  if (config.certificateSecret !== undefined) {
    const secret = secrets.get(config.certificateSecret.name);
    if (secret === undefined) return undefined;
    if (secret.kind !== 'tls_certificate') {
      throw new ConfigurationError(`SDS secret ${config.certificateSecret.name} must contain tls_certificate`);
    }
    certificateSecret = secret;
  }
  let validationSecret: Extract<EnvoySecretConfig, { kind: 'validation_context' }> | undefined;
  if (config.validationSecret !== undefined) {
    const secret = secrets.get(config.validationSecret.name);
    if (secret === undefined && config.combinedValidationContext !== true) return undefined;
    if (secret !== undefined && secret.kind !== 'validation_context') {
      throw new ConfigurationError(`SDS secret ${config.validationSecret.name} must contain validation_context`);
    }
    if (secret !== undefined) validationSecret = secret;
  }
  const certificateChain = config.certificateChain ?? certificateSecret?.certificateChain;
  const privateKey = config.privateKey ?? certificateSecret?.privateKey;
  const trustedCa = config.combinedValidationContext === true
    ? validationSecret?.trustedCa ?? config.trustedCa
    : config.trustedCa ?? validationSecret?.trustedCa;
  const policy = upstreamCertificateValidationPolicy(config, secrets);
  if (config.autoSniSanValidation && !policy.verifyTrustChain) {
    throw new ConfigurationError('upstream TLS auto_sni_san_validation requires a configured certificate trust source');
  }
  const verifyServerCertificate = policy.verifyTrustChain && policy.trustChainVerification !== 'ACCEPT_UNTRUSTED';
  const [cert, key, ca] = await Promise.all([
    certificateChain === undefined ? undefined : loadTlsDataSource(certificateChain, 'upstream TLS client certificate chain'),
    privateKey === undefined ? undefined : loadTlsDataSource(privateKey, 'upstream TLS client private key'),
    trustedCa === undefined ? undefined : loadTlsDataSource(trustedCa, 'upstream TLS trusted CA'),
  ]);
  if (certificateChain === undefined !== (privateKey === undefined)) {
    throw new ConfigurationError('upstream TLS SDS certificate must contain both certificate_chain and private_key');
  }
  return {
    ...(cert === undefined ? {} : { cert }),
    ...(key === undefined ? {} : { key }),
    ...(ca === undefined
      ? policy.verifyCertificateHash.length + policy.verifyCertificateSpki.length > 0 && !policy.verifyTrustChain ? { ca: [] } : {}
      : { ca }),
    rejectUnauthorized: verifyServerCertificate,
    minVersion: config.minVersion,
    maxVersion: config.maxVersion,
    ciphers: tlsCipherSuiteList(config.cipherSuites),
    ecdhCurve: tlsEcdhCurveList(config.ecdhCurves),
    sigalgs: tlsSignatureAlgorithmList(config.signatureAlgorithms),
    checkServerIdentity: config.autoSniSanValidation && policy.trustChainVerification !== 'ACCEPT_UNTRUSTED'
      ? defaultCheckServerIdentity
      : () => undefined,
  };
}
