import { TLSSocket } from 'node:tls';
import {
  ConfigurationError, type CorsOriginMatcher, type DownstreamTlsConfig,
  type EnvoySecretConfig, type TlsTrustChainVerification, type UpstreamTlsConfig,
} from '../config.js';
import { certificateMatchesPins, certificateMatchesSubjectAltNames } from '../tls-validation.js';

export function downstreamClientCertificatePolicy(
  config: DownstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): {
  requestCertificate: boolean;
  requireClientCertificate: boolean;
  verifyClientCertificate: boolean;
  verifyTrustChain: boolean;
  verifyCertificateHash: string[];
  verifyCertificateSpki: string[];
  matchSubjectAltNames: CorsOriginMatcher[];
  matchTypedSubjectAltNames: DownstreamTlsConfig['matchTypedSubjectAltNames'];
} {
  const secret = config.validationSecret === undefined ? undefined : secrets.get(config.validationSecret.name);
  if (secret !== undefined && secret.kind !== 'validation_context') {
    throw new ConfigurationError(`SDS secret ${config.validationSecret!.name} must contain validation_context`);
  }
  const validationSecret = secret?.kind === 'validation_context' ? secret : undefined;
  const combinedValidationContext = config.combinedValidationContext === true;
  const validationSecretMissing = config.validationSecret !== undefined
    && validationSecret === undefined
    && !combinedValidationContext;
  const trustChainVerification = combinedValidationContext
    ? validationSecret?.trustChainVerification === 'ACCEPT_UNTRUSTED'
      ? 'ACCEPT_UNTRUSTED'
      : config.trustChainVerification
    : validationSecret?.trustChainVerification ?? config.trustChainVerification;
  const configuredVerification = validationSecretMissing
    ? true
    : combinedValidationContext
      ? config.verifyClientCertificate || validationSecret?.verifyServerCertificate === true
      : validationSecret?.verifyServerCertificate ?? config.verifyClientCertificate;
  const acceptUntrusted = trustChainVerification === 'ACCEPT_UNTRUSTED';
  const verifyTrustChain = (combinedValidationContext
    ? config.verifyTrustChain || validationSecret?.verifyTrustChain === true
    : validationSecret?.verifyTrustChain ?? config.verifyTrustChain) && !acceptUntrusted;
  const verifyCertificateHash = acceptUntrusted
    ? []
    : combinedValidationContext
      ? [...config.verifyCertificateHash, ...(validationSecret?.verifyCertificateHash ?? [])]
      : validationSecret?.verifyCertificateHash ?? config.verifyCertificateHash;
  const verifyCertificateSpki = acceptUntrusted
    ? []
    : combinedValidationContext
      ? [...config.verifyCertificateSpki, ...(validationSecret?.verifyCertificateSpki ?? [])]
      : validationSecret?.verifyCertificateSpki ?? config.verifyCertificateSpki;
  const combinedTypedSubjectAltNames = combinedValidationContext
    ? [...config.matchTypedSubjectAltNames, ...(validationSecret?.matchTypedSubjectAltNames ?? [])]
    : validationSecret?.matchTypedSubjectAltNames ?? config.matchTypedSubjectAltNames;
  const matchSubjectAltNames = acceptUntrusted
    ? []
    : combinedValidationContext
      ? combinedTypedSubjectAltNames.length > 0
        ? []
        : [...config.matchSubjectAltNames, ...(validationSecret?.matchSubjectAltNames ?? [])]
      : validationSecret?.matchSubjectAltNames ?? config.matchSubjectAltNames;
  const matchTypedSubjectAltNames = acceptUntrusted
    ? []
    : combinedTypedSubjectAltNames;
  const requiresClientCertificate = !acceptUntrusted && (
    verifyCertificateHash.length > 0
    || verifyCertificateSpki.length > 0
    || matchSubjectAltNames.length > 0
    || matchTypedSubjectAltNames.length > 0
  );
  return {
    requestCertificate: config.requireClientCertificate || configuredVerification || acceptUntrusted,
    requireClientCertificate: config.requireClientCertificate || requiresClientCertificate,
    verifyClientCertificate: configuredVerification && !acceptUntrusted,
    verifyTrustChain,
    verifyCertificateHash,
    verifyCertificateSpki,
    matchSubjectAltNames,
    matchTypedSubjectAltNames,
  };
}

export function downstreamPeerCertificateIsAllowed(
  policy: ReturnType<typeof downstreamClientCertificatePolicy>,
  socket: TLSSocket,
): boolean {
  const certificate = socket.getPeerCertificate();
  const certificateDer = certificate === undefined || certificate === null ? undefined : certificate.raw;
  const hasPeerCertificate = certificateDer !== undefined && certificateDer !== null;
  if (policy.requireClientCertificate && !hasPeerCertificate) return false;
  if (!hasPeerCertificate || !policy.verifyClientCertificate) return true;
  if (policy.verifyTrustChain && !socket.authorized) return false;
  return certificateMatchesPins(certificateDer, policy.verifyCertificateHash, policy.verifyCertificateSpki)
    && certificateMatchesSubjectAltNames(
      certificateDer,
      policy.matchSubjectAltNames,
      policy.matchTypedSubjectAltNames,
    );
}

export function upstreamCertificateValidationPolicy(
  config: UpstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): {
  verifyTrustChain: boolean;
  verifyCertificateHash: string[];
  verifyCertificateSpki: string[];
  matchSubjectAltNames: CorsOriginMatcher[];
  matchTypedSubjectAltNames: UpstreamTlsConfig['matchTypedSubjectAltNames'];
  trustChainVerification: TlsTrustChainVerification;
} {
  const secret = config.validationSecret === undefined ? undefined : secrets.get(config.validationSecret.name);
  if (secret !== undefined && secret.kind !== 'validation_context') {
    throw new ConfigurationError(`SDS secret ${config.validationSecret!.name} must contain validation_context`);
  }
  const validationSecret = secret?.kind === 'validation_context' ? secret : undefined;
  const combinedValidationContext = config.combinedValidationContext === true;
  const trustChainVerification = combinedValidationContext
    ? validationSecret?.trustChainVerification === 'ACCEPT_UNTRUSTED'
      ? 'ACCEPT_UNTRUSTED'
      : config.trustChainVerification
    : validationSecret?.trustChainVerification ?? config.trustChainVerification;
  const combinedTypedSubjectAltNames = combinedValidationContext
    ? [...config.matchTypedSubjectAltNames, ...(validationSecret?.matchTypedSubjectAltNames ?? [])]
    : validationSecret?.matchTypedSubjectAltNames ?? config.matchTypedSubjectAltNames;
  return {
    verifyTrustChain: combinedValidationContext
      ? config.verifyTrustChain || validationSecret?.verifyTrustChain === true
      : validationSecret?.verifyTrustChain ?? config.verifyTrustChain,
    verifyCertificateHash: trustChainVerification === 'ACCEPT_UNTRUSTED'
      ? []
      : combinedValidationContext
        ? [...config.verifyCertificateHash, ...(validationSecret?.verifyCertificateHash ?? [])]
        : validationSecret?.verifyCertificateHash ?? config.verifyCertificateHash,
    verifyCertificateSpki: trustChainVerification === 'ACCEPT_UNTRUSTED'
      ? []
      : combinedValidationContext
        ? [...config.verifyCertificateSpki, ...(validationSecret?.verifyCertificateSpki ?? [])]
        : validationSecret?.verifyCertificateSpki ?? config.verifyCertificateSpki,
    matchSubjectAltNames: trustChainVerification === 'ACCEPT_UNTRUSTED' || config.autoSniSanValidation
      ? []
      : combinedValidationContext
        ? combinedTypedSubjectAltNames.length > 0
          ? []
          : [...config.matchSubjectAltNames, ...(validationSecret?.matchSubjectAltNames ?? [])]
        : validationSecret?.matchSubjectAltNames ?? config.matchSubjectAltNames,
    matchTypedSubjectAltNames: trustChainVerification === 'ACCEPT_UNTRUSTED' || config.autoSniSanValidation
      ? []
      : combinedTypedSubjectAltNames,
    trustChainVerification,
  };
}

export function upstreamPeerCertificateIsAllowed(
  config: UpstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
  socket: TLSSocket,
): boolean {
  const policy = upstreamCertificateValidationPolicy(config, secrets);
  if (policy.trustChainVerification === 'ACCEPT_UNTRUSTED') return true;
  if (policy.verifyTrustChain && !socket.authorized) return false;
  return certificateMatchesPins(
    socket.getPeerCertificate().raw,
    policy.verifyCertificateHash,
    policy.verifyCertificateSpki,
  ) && certificateMatchesSubjectAltNames(
    socket.getPeerCertificate().raw,
    policy.matchSubjectAltNames,
    policy.matchTypedSubjectAltNames,
  );
}
