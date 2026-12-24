import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { createSecureContext, getCiphers } from 'node:tls';
import type { IpPrefix } from './ip.js';
import { parse as parseYaml } from 'yaml';
import { compileSafeRegex } from './regex.js';
import {
  compileUriTemplateMatch,
  parseUriTemplateRewrite,
  type UriTemplateMatchPattern,
  type UriTemplateRewritePolicy,
} from './uri-template.js';
import { envoyFieldError } from './proto-fields.js';
import { ConfigurationError } from './error-definitions.js';
import { parseBasicAuthUsers } from './basic-auth.js';
import { findFormatterTokenEnd, parseFormatterToken } from './formatter-token.js';
import { parseEnvoyCelExpression, type CelFormatterConfig } from './cel-formatter.js';


export { ConfigurationError } from './error-definitions.js';

const defaultMaxDirectResponseBodySizeBytes = 4_096;
const supportedLegacyTlsCipherSuites = new Set(getCiphers().filter((cipher) => !cipher.startsWith('tls_')));

export type NetworkAddress =
  | { kind: 'socket_address'; host: string; port: number; protocol?: 'UDP' }
  | { kind: 'pipe'; path: string; mode: number };

export type OriginalIpDetectionExtension =
  | {
    kind: 'xff';
    xffNumTrustedHops: number;
    xffTrustedCidrs?: IpPrefix[];
    skipXffAppend: boolean;
  }
  | {
    kind: 'custom_header';
    headerName: string;
    allowExtensionToSetAddressAsTrusted: boolean;
    rejectWithStatus?: number;
  };

export type EndpointHealthStatus = 'UNKNOWN' | 'HEALTHY' | 'UNHEALTHY' | 'DRAINING' | 'TIMEOUT' | 'DEGRADED';

export interface EndpointLocality {
  region?: string;
  zone?: string;
  subZone?: string;
}

export type FilterMetadata = Record<string, Record<string, unknown>>;

export interface ZoneAwareLbConfig {
  routingEnabledPercent: number;
  minClusterSize: number;
  failTrafficOnPanic: boolean;
  forceLocalityDirectRouting: boolean;
  forceLocalZoneMinSize?: number;
  localityBasis: 'HEALTHY_HOSTS_NUM' | 'HEALTHY_HOSTS_WEIGHT';
}

export interface SlowStartConfig {
  windowMs: number;
  aggression: number;
  minWeightPercent: number;
}

export type Endpoint = NetworkAddress & {
  weight: number;
  healthStatus: EndpointHealthStatus;
  hostname?: string;
  hashKey?: string;
  metadata?: FilterMetadata;
  proxyProtocolAddedTlvs?: ProxyProtocolTlv[];
  lbMetadata?: Record<string, unknown>;
  priority?: number;
  locality?: EndpointLocality;
  localityWeight?: number;
};

export type RouteHashPolicy =
  | { kind: 'header'; name: string; regexRewrite?: RegexRewrite; terminal: boolean }
  | { kind: 'cookie'; name: string; terminal: boolean; ttlSeconds?: number; path?: string; attributes: Array<{ name: string; value: string }> }
  | { kind: 'source_ip'; sourceIp: boolean; terminal: boolean }
  | { kind: 'query_parameter'; name: string; terminal: boolean }
  | { kind: 'filter_state'; key: string; terminal: boolean };

export type TcpProxyHashPolicy =
  | { kind: 'source_ip' }
  | { kind: 'filter_state'; key: string };

export interface RingHashLbConfig {
  minimumRingSize: number;
  maximumRingSize: number;
  hashFunction: 'XX_HASH' | 'MURMUR_HASH_2';
}

export interface MaglevLbConfig {
  tableSize: number;
}

export type LbSubsetFallbackPolicy = 'NO_FALLBACK' | 'ANY_ENDPOINT' | 'DEFAULT_SUBSET';

export interface LbSubsetSelector {
  keys: string[];
  fallbackPolicy: 'NOT_DEFINED' | LbSubsetFallbackPolicy | 'KEYS_SUBSET';
  fallbackKeysSubset: string[];
  singleHostPerSubset: boolean;
}

export interface SubsetLbConfig {
  fallbackPolicy: LbSubsetFallbackPolicy;
  defaultSubset?: Record<string, unknown>;
  subsetSelectors: LbSubsetSelector[];
  allowRedundantKeys: boolean;
  localityWeightAware: boolean;
  scaleLocalityWeight: boolean;
  panicModeAny: boolean;
  listAsAny: boolean;
  metadataFallbackPolicy: 'METADATA_NO_FALLBACK' | 'FALLBACK_LIST';
}

export interface HealthCheckStatusRange {
  start: number;
  end: number;
}

export type HealthCheckMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'DELETE' | 'OPTIONS' | 'TRACE' | 'PATCH';

export interface ActiveHealthCheck {
  name?: string;
  timeoutMs: number;
  intervalMs: number;
  initialJitterMs: number;
  intervalJitterMs: number;
  intervalJitterPercent: number;
  unhealthyThreshold: number;
  healthyThreshold: number;
  reuseConnection: boolean;
  noTrafficIntervalMs: number;
  noTrafficHealthyIntervalMs: number;
  unhealthyIntervalMs: number;
  unhealthyEdgeIntervalMs: number;
  healthyEdgeIntervalMs: number;
  altPort?: number;
  alpnProtocols?: string[];
  checker:
    | {
      kind: 'http';
      host?: string;
      path: string;
      method: HealthCheckMethod;
      serviceNameMatcher?: CorsOriginMatcher;
      send?: Buffer;
      receive: Buffer[];
      responseBufferSize: number;
      requestHeadersToAdd: HeaderAddition[];
      requestHeadersToRemove: string[];
      expectedStatuses: HealthCheckStatusRange[];
      retriableStatuses: HealthCheckStatusRange[];
      codecClientType: 'HTTP1' | 'HTTP2';
      useAlpnProtocol: boolean;
    }
    | { kind: 'tcp'; send?: Buffer; receive: Buffer[]; proxyProtocolVersion?: 'V1' | 'V2' }
    | { kind: 'grpc'; serviceName?: string; authority?: string; initialMetadata: HeaderAddition[] };
}

export interface ConsistentHashingLbConfig {
  useHostnameForHashing: boolean;
  hashBalanceFactor?: number;
  hashPolicies?: RouteHashPolicy[];
}

export interface HeaderMatch {
  name: string;
  kind: 'exact' | 'prefix' | 'suffix' | 'contains' | 'range' | 'regex' | 'present';
  value: string;
  range?: { start: string; end: string };
  regex?: string;
  present: boolean;
  invert: boolean;
  missingAsEmpty: boolean;
  ignoreCase: boolean;
}

export interface QueryParameterMatch {
  name: string;
  kind: 'exact' | 'prefix' | 'suffix' | 'contains' | 'regex' | 'present';
  value: string;
  regex?: string;
  present: boolean;
  ignoreCase: boolean;
}

export type HeaderAppendAction = 'APPEND_IF_EXISTS_OR_ADD' | 'ADD_IF_ABSENT' | 'OVERWRITE_IF_EXISTS_OR_ADD' | 'OVERWRITE_IF_EXISTS';

export interface HeaderAddition {
  name: string;
  value: string;
  appendAction: HeaderAppendAction;
  keepEmptyValue: boolean;
  formatValue?: boolean;
}

export interface HeaderKeyMatcher {
  kind: 'exact' | 'prefix' | 'suffix' | 'contains' | 'regex';
  value: string;
  regex?: string;
  ignoreCase: boolean;
}

export type HeaderMutationOperation =
  | { kind: 'remove'; name: string }
  | { kind: 'append'; header: HeaderAddition }
  | { kind: 'remove_on_match'; matcher: HeaderKeyMatcher };

export type QueryParameterMutationOperation =
  | { kind: 'remove'; key: string }
  | {
    kind: 'append';
    key: string;
    value: string;
    action: 'APPEND_IF_EXISTS_OR_ADD' | 'ADD_IF_ABSENT' | 'OVERWRITE_IF_EXISTS' | 'OVERWRITE_IF_EXISTS_OR_ADD';
  };

export type RequestMirrorHeaderMutation =
  | { kind: 'remove'; name: string }
  | { kind: 'append'; header: HeaderAddition }
  | { kind: 'remove_on_match'; matcher: HeaderKeyMatcher };

export interface RequestMirrorPolicy {
  cluster?: string;
  clusterHeader?: string;
  fractionPerMillion: number;
  runtimeKey?: string;
  disableShadowHostSuffixAppend: boolean;
  requestHeadersMutations: RequestMirrorHeaderMutation[];
  hostRewriteLiteral?: string;
  traceSampled?: boolean;
}

export interface RuntimeFractionConfig {
  fractionPerMillion: number;
  runtimeKey?: string;
}

export interface RuntimeLayerValue {
  raw: string;
  unsignedInteger?: number;
  booleanValue?: boolean;
  fractionalPercent?: { numerator: number; denominator: 100 | 10_000 | 1_000_000 };
}

export interface RuntimeLayerConfig {
  name: string;
  kind: 'static' | 'admin' | 'rtds';
  values: Record<string, RuntimeLayerValue>;
  resourceName?: string;
  initialFetchTimeoutMs?: number;
}

export interface HeaderMutationLayer {
  requestAdditions: HeaderAddition[];
  requestRemovals: string[];
  requestKeyRemovals?: HeaderKeyMatcher[];
  requestOperations?: HeaderMutationOperation[];
  requestTrailerOperations?: HeaderMutationOperation[];
  queryParameterMutations?: QueryParameterMutationOperation[];
  responseAdditions: HeaderAddition[];
  responseRemovals: string[];
  responseKeyRemovals?: HeaderKeyMatcher[];
  responseOperations?: HeaderMutationOperation[];
  responseTrailerOperations?: HeaderMutationOperation[];
}

export interface HeaderMutationPerRouteConfig {
  disabled: boolean;
  mutations?: HeaderMutationLayer;
}

export interface CompressorPerRouteConfig {
  disabled: boolean;
  responseEnabled?: boolean;
  removeAcceptEncodingHeader?: boolean;
  gzip?: GzipCompressorConfig;
}

export interface HttpBufferConfig {
  maxRequestBytes: number;
}

export interface HttpBodySizeLimitConfig {
  maxRequestBytes: string;
}

export interface BodySizeLimitPerRouteConfig {
  disabled: boolean;
}

export interface BufferPerRouteConfig {
  disabled: boolean;
  maxRequestBytes?: number;
}

export interface HttpTokenBucketConfig {
  maxTokens: number;
  tokensPerFill: number;
  fillIntervalMs: number;
}

export interface HttpRateLimitDescriptorEntry {
  key: string;
  value: string;
}

export type HttpRateLimitAction =
  | { kind: 'source_cluster' }
  | { kind: 'destination_cluster' }
  | { kind: 'request_headers'; headerName: string; descriptorKey: string; skipIfAbsent: boolean }
  | { kind: 'query_parameters'; queryParameterName: string; descriptorKey: string; skipIfAbsent: boolean }
  | { kind: 'dynamic_metadata'; descriptorKey: string; metadataKey: MetadataKey; defaultValue?: string }
  | { kind: 'metadata'; descriptorKey: string; metadataKey: MetadataKey; source: 'DYNAMIC' | 'ROUTE_ENTRY' | 'CLUSTER_ENTRY'; defaultValue?: string; skipIfAbsent: boolean }
  | { kind: 'generic_key'; descriptorKey: string; descriptorValue: string }
  | { kind: 'header_value_match'; descriptorKey: string; descriptorValue: string; expectMatch: boolean; headers: HeaderMatch[] }
  | { kind: 'query_parameter_value_match'; descriptorKey: string; descriptorValue: string; expectMatch: boolean; queryParameters: QueryParameterMatch[] }
  | { kind: 'remote_address' }
  | { kind: 'masked_remote_address'; v4PrefixMaskLen: number; v6PrefixMaskLen: number }
  | { kind: 'remote_address_match'; descriptorKey: string; descriptorValue: string; defaultValue?: string; ranges: IpPrefix[]; invertMatch: boolean }
  | { kind: 'extension'; descriptorKey: string; input: HttpRbacMatcherInput };

export type HttpRateLimitHitsAddend =
  | { kind: 'number'; value: number; isNegativeHits: boolean }
  | { kind: 'format'; value: string; isNegativeHits: boolean };

export type HttpRateLimitUnit = 'UNKNOWN' | 'SECOND' | 'MINUTE' | 'HOUR' | 'DAY' | 'MONTH' | 'YEAR';

export type HttpRateLimitLimitOverride =
  | { kind: 'static'; requestsPerUnit: number; unit: HttpRateLimitUnit }
  | { kind: 'dynamic'; metadataKey: MetadataKey };

export interface HttpRateLimitPolicy {
  stage: number;
  actions: HttpRateLimitAction[];
  applyOnStreamDone?: boolean;
  disableKey?: string;
  hitsAddend?: HttpRateLimitHitsAddend;
  limit?: HttpRateLimitLimitOverride;
  xRateLimitOption?: 'UNSPECIFIED' | 'OFF' | 'DRAFT_VERSION_03';
}

export interface HttpLocalRateLimitDescriptor {
  entries: HttpRateLimitDescriptorEntry[];
  tokenBucket: HttpTokenBucketConfig;
  shadowMode: boolean;
}

export interface HttpLocalRateLimitConfig {
  statPrefix: string;
  status: number;
  tokenBucket?: HttpTokenBucketConfig;
  descriptors: HttpLocalRateLimitDescriptor[];
  rateLimits: HttpRateLimitPolicy[];
  stage: number;
  vhRateLimits: 'OVERRIDE' | 'INCLUDE' | 'IGNORE';
  alwaysConsumeDefaultTokenBucket: boolean;
  rateLimitedAsResourceExhausted: boolean;
  enableXRateLimitHeaders: boolean;
  maxDynamicDescriptors: number;
  filterEnabled: RuntimeFractionConfig;
  filterEnforced: RuntimeFractionConfig;
  requestHeadersToAddWhenNotEnforced: HeaderAddition[];
  responseHeadersToAdd: HeaderAddition[];
  perDownstreamConnection: boolean;
  enableRetryAfterHeader: boolean;
}

export interface HttpRateLimitConfig {
  domain: string;
  stage: number;
  requestType: 'INTERNAL' | 'EXTERNAL' | 'BOTH';
  timeoutMs: number;
  failureModeDeny: boolean;
  failureModeDenyPercent?: RuntimeFractionConfig;
  rateLimitedAsResourceExhausted: boolean;
  serviceCluster: string;
  serviceAuthority?: string;
  serviceInitialMetadata: HeaderAddition[];
  serviceMaxReceiveMessageBytes?: number;
  enableXRateLimitHeaders: boolean;
  disableXEnvoyRateLimitedHeader: boolean;
  rateLimitedStatus: number;
  responseHeadersToAdd: HeaderAddition[];
  statusOnError: number;
  statPrefix: string;
  filterEnabled?: RuntimeFractionConfig;
  filterEnforced?: RuntimeFractionConfig;
  rateLimits: HttpRateLimitPolicy[];
  metadataNamespace: string;
  enableRetryAfterHeader: boolean;
}

export interface RateLimitPerRouteConfig {
  disabled: boolean;
  domain?: string;
  vhRateLimits?: 'OVERRIDE' | 'INCLUDE' | 'IGNORE';
  rateLimits?: HttpRateLimitPolicy[];
}

export interface LocalRateLimitPerRouteConfig {
  disabled: boolean;
  config?: HttpLocalRateLimitConfig;
}

export interface GzipCompressorConfig {
  level: number;
  strategy: number;
  windowBits: number;
  memoryLevel: number;
  chunkSize: number;
}

export interface GzipDecompressorConfig {
  windowBits: number;
  chunkSize: number;
  maxInflateRatio: number;
}

export interface HttpCompressorConfig {
  requestEnabled: boolean;
  requestEnabledRuntimeKey?: string;
  requestMinContentLength: number;
  requestContentTypes: CorsOriginMatcher[];
  responseEnabled: boolean;
  responseEnabledRuntimeKey?: string;
  minContentLength: number;
  contentTypes: CorsOriginMatcher[];
  disableOnEtagHeader: boolean;
  weakenEtagOnCompress: boolean;
  removeAcceptEncodingHeader: boolean;
  uncompressibleResponseCodes: number[];
  statusHeaderEnabled: boolean;
  gzip: GzipCompressorConfig;
}

export interface HttpDecompressorConfig {
  requestEnabled: boolean;
  requestEnabledRuntimeKey?: string;
  responseEnabled: boolean;
  responseEnabledRuntimeKey?: string;
  advertiseAcceptEncoding: boolean;
  requestIgnoreNoTransformHeader: boolean;
  responseIgnoreNoTransformHeader: boolean;
  gzip: GzipDecompressorConfig;
}

export interface HttpHealthCheckConfig {
  passThroughMode: boolean;
  cacheTimeMs: number;
  clusterMinHealthyPercentages: Array<{ name: string; percentage: number }>;
  headers: HeaderMatch[];
}

export interface BasicAuthConfig {
  users: TlsDataSource;
  forwardUsernameHeader: string;
  authenticationHeader: string;
  allowMissing: boolean;
  emitDynamicMetadata: boolean;
  realm: string;
  metadataNamespace: string;
}

export interface ApiKeyAuthCredential {
  key: string;
  client: string;
}

export interface ApiKeyAuthKeySource {
  header: string;
  query: string;
  cookie: string;
}

export interface ApiKeyAuthForwarding {
  header: string;
  hideCredentials: boolean;
}

export interface ApiKeyAuthConfig {
  credentials: ApiKeyAuthCredential[];
  keySources: ApiKeyAuthKeySource[];
  forwarding?: ApiKeyAuthForwarding;
}

export type ApiKeyAuthPerRouteConfig =
  | { disabled: true }
  | { disabled: false; config: ApiKeyAuthConfig & { allowedClients: string[] } };

export interface ExtAuthzBufferSettings {
  maxRequestBytes: number;
  allowPartialMessage: boolean;
  packAsBytes: boolean;
}

export interface ExtAuthzHeaderPolicy {
  allowedUpstreamHeaders?: HeaderKeyMatcher[];
  allowedUpstreamHeadersToAppend?: HeaderKeyMatcher[];
  allowedClientHeaders?: HeaderKeyMatcher[];
  allowedClientHeadersOnSuccess?: HeaderKeyMatcher[];
  dynamicMetadataFromHeaders?: HeaderKeyMatcher[];
}

export type ExtAuthzServiceConfig =
  | {
    kind: 'http';
    cluster: string;
    scheme: 'http' | 'https';
    authority: string;
    timeoutMs: number;
    pathPrefix: string;
    pathOverride?: string;
    allowedHeaders?: HeaderKeyMatcher[];
    headersToAdd: HeaderAddition[];
    responseHeaders: ExtAuthzHeaderPolicy;
  }
  | {
    kind: 'grpc';
    cluster: string;
    authority?: string;
    timeoutMs: number;
    initialMetadata: HeaderAddition[];
  };

export interface ExtAuthzConfig {
  service: ExtAuthzServiceConfig;
  allowedHeaders?: HeaderKeyMatcher[];
  disallowedHeaders: HeaderKeyMatcher[];
  failureModeAllow: boolean;
  failureModeAllowHeaderAdd: boolean;
  withRequestBody?: ExtAuthzBufferSettings;
  clearRouteCache: boolean;
  clearRouteCacheHeaders: string[];
  statusOnError: number;
  statPrefix: string;
  metadataContextNamespaces: string[];
  routeMetadataContextNamespaces: string[];
}

export interface ExtAuthzCheckSettings {
  contextExtensions: Record<string, string>;
  disableRequestBodyBuffering: boolean;
  withRequestBody?: ExtAuthzBufferSettings;
}

export type ExtAuthzPerRouteConfig =
  | { disabled: true }
  | { disabled: false; checkSettings?: ExtAuthzCheckSettings };

export type BasicAuthPerRouteConfig =
  | { disabled: true }
  | { disabled: false; config: { users: TlsDataSource; realm: string } };

export interface JwtProviderConfig {
  issuer: string;
  audiences: string[];
  claimToHeaders: Array<{ headerName: string; claimPath: string[] }>;
  jwtCache?: { size: number; maxTokenSize: number };
  headerInMetadata: string;
  subjectMatcher?: CorsOriginMatcher;
  spaceDelimitedClaims: string[];
  localJwks?: TlsDataSource;
  remoteJwks?: JwtRemoteJwksConfig;
  fromHeaders: Array<{ name: string; valuePrefix: string }>;
  fromParams: string[];
  fromCookies: string[];
  forward: boolean;
  forwardPayloadHeader: string;
  padForwardPayloadHeader: boolean;
  payloadInMetadata: string;
  clockSkewSeconds: number;
  requireExpiration: boolean;
  maxLifetimeSeconds?: number;
}

export interface JwtRemoteJwksConfig {
  httpUri: {
    uri: string;
    requestPath: string;
    scheme: 'http' | 'https';
    authority: string;
    cluster: string;
    timeoutMs: number;
  };
  cacheDurationMs: number;
  asyncFetch?: {
    fastListener: boolean;
    failedRefetchDurationMs: number;
  };
  retryPolicy?: RetryPolicy;
}

export type JwtRequirement =
  | { kind: 'none' }
  | { kind: 'provider'; providerName: string }
  | { kind: 'provider_and_audiences'; providerName: string; audiences: string[] }
  | { kind: 'any'; requirements: JwtRequirement[] }
  | { kind: 'all'; requirements: JwtRequirement[] }
  | { kind: 'allow_missing' }
  | { kind: 'allow_missing_or_failed' };

export interface JwtRequirementRule {
  match: HttpRouteMatch;
  requirement?: JwtRequirement;
  requirementName?: string;
}

export interface JwtAuthnConfig {
  providers: Record<string, JwtProviderConfig>;
  rules: JwtRequirementRule[];
  requirementMap: Record<string, JwtRequirement>;
  bypassCorsPreflight: boolean;
  stripFailureResponse: boolean;
  statPrefix: string;
  metadataNamespace: string;
}

export type JwtAuthnPerRouteConfig =
  | { disabled: true }
  | { disabled: false; requirementName: string };

export interface GenericInjectedCredentialConfig {
  secret: SdsSecretReference;
  headerName: string;
  headerValuePrefix: string;
}

export interface CredentialInjectorConfig {
  overwrite: boolean;
  allowRequestWithoutCredential: boolean;
  credential: GenericInjectedCredentialConfig;
}

export type DynamicMetadataValueMatcher =
  | { kind: 'null' }
  | { kind: 'double_exact'; value: number }
  | { kind: 'double_range'; start: number; end: number }
  | { kind: 'string'; matcher: CorsOriginMatcher }
  | { kind: 'bool'; value: boolean }
  | { kind: 'present'; value: boolean }
  | { kind: 'list'; matcher: DynamicMetadataValueMatcher }
  | { kind: 'or'; matchers: DynamicMetadataValueMatcher[] };

export type MetadataPathSegment = { kind: 'key'; key: string } | { kind: 'index'; index: number };

export interface MetadataKey {
  namespace: string;
  path: MetadataPathSegment[];
}

export interface DynamicMetadataMatcher {
  filter: string;
  path: MetadataPathSegment[];
  matcher: DynamicMetadataValueMatcher;
  invert: boolean;
}

export interface HeaderToMetadataValue {
  metadataNamespace?: string;
  key: string;
  value?: string;
  regexValueRewrite?: RegexRewrite;
  type: 'STRING' | 'NUMBER' | 'PROTOBUF_VALUE';
  encode: 'NONE' | 'BASE64';
}

export interface HeaderToMetadataRule {
  header?: string;
  cookie?: string;
  onHeaderPresent?: HeaderToMetadataValue;
  onHeaderMissing?: HeaderToMetadataValue;
  remove: boolean;
}

export interface HeaderToMetadataConfig {
  requestRules: HeaderToMetadataRule[];
  responseRules: HeaderToMetadataRule[];
  statPrefix?: string;
}

export interface JsonToMetadataKeyValue {
  metadataNamespace?: string;
  key: string;
  value?: unknown;
  type: 'PROTOBUF_VALUE' | 'STRING' | 'NUMBER';
  preserveExistingMetadataValue: boolean;
}

export interface JsonToMetadataRule {
  selectors: string[];
  onPresent?: JsonToMetadataKeyValue;
  onMissing?: JsonToMetadataKeyValue;
  onError?: JsonToMetadataKeyValue;
}

export interface JsonToMetadataMatchRules {
  rules: JsonToMetadataRule[];
  allowContentTypes: string[];
  allowContentTypesRegex?: string;
  allowEmptyContentType: boolean;
}

export interface JsonToMetadataConfig {
  requestRules?: JsonToMetadataMatchRules;
  responseRules?: JsonToMetadataMatchRules;
}

export type JsonToMetadataPerRouteConfig =
  | { disabled: true }
  | { disabled: false; config: JsonToMetadataConfig };

export interface SetMetadataConfig {
  entries: Array<{
    metadataNamespace: string;
    allowOverwrite: boolean;
    value?: Record<string, unknown>;
    typedValue?: Record<string, unknown>;
  }>;
}

export interface HttpIpTaggingConfig {
  requestType: 'BOTH' | 'INTERNAL' | 'EXTERNAL';
  tags: Array<{ name: string; ipList: IpPrefix[] }>;
  header?: string;
  headerAction: 'SANITIZE' | 'APPEND_IF_EXISTS_OR_ADD';
}

export type HttpRbacRule =
  | { kind: 'any' }
  | { kind: 'header'; matcher: HeaderMatch }
  | { kind: 'url_path'; matcher: CorsOriginMatcher }
  | { kind: 'uri_template'; template: UriTemplateMatchPattern }
  | { kind: 'destination_ip' | 'source_ip' | 'remote_ip' | 'direct_remote_ip'; prefix: IpPrefix }
  | { kind: 'destination_port'; port: number }
  | { kind: 'destination_port_range'; start: number; end: number }
  | { kind: 'requested_server_name'; matcher: CorsOriginMatcher }
  | { kind: 'authenticated'; principalName?: CorsOriginMatcher }
  | { kind: 'metadata'; source: 'DYNAMIC' | 'ROUTE'; matcher: DynamicMetadataMatcher }
  | { kind: 'and' | 'or'; rules: HttpRbacRule[] }
  | { kind: 'not'; rule: HttpRbacRule };

export interface HttpRbacPolicy {
  name: string;
  permissions: HttpRbacRule[];
  principals: HttpRbacRule[];
}

export interface HttpRbacPolicySet {
  action: 'ALLOW' | 'DENY' | 'LOG';
  policies: HttpRbacPolicy[];
}

export type HttpRbacMatcherInput =
  | { kind: 'request_header'; name: string }
  | { kind: 'source_ip' | 'direct_source_ip' | 'destination_ip' | 'source_port' | 'destination_port' | 'source_type' | 'server_name' | 'network_namespace' }
  | { kind: 'uri_san' | 'dns_san' | 'subject' }
  | { kind: 'dynamic_metadata'; filter: string; path: MetadataPathSegment[] };

export type HttpRbacMatcherAction = 'ALLOW' | 'DENY' | 'LOG';

export type HttpRbacMatcherPredicate =
  | { kind: 'single'; input: HttpRbacMatcherInput; matcher: CorsOriginMatcher }
  | { kind: 'and' | 'or'; rules: HttpRbacMatcherPredicate[] }
  | { kind: 'not'; rule: HttpRbacMatcherPredicate };

export type HttpRbacMatcherOnMatch =
  | { kind: 'action'; name: string; action: HttpRbacMatcherAction; keepMatching: boolean }
  | { kind: 'matcher'; matcher: HttpRbacMatcher; keepMatching: boolean };

export type HttpRbacMatcher =
  | {
    kind: 'list';
    matchers: Array<{ predicate: HttpRbacMatcherPredicate; onMatch: HttpRbacMatcherOnMatch }>;
    onNoMatch?: HttpRbacMatcherOnMatch;
  }
  | {
    kind: 'tree';
    input: HttpRbacMatcherInput;
    exactMatchMap?: Record<string, HttpRbacMatcherOnMatch>;
    prefixMatchMap?: Record<string, HttpRbacMatcherOnMatch>;
    onNoMatch?: HttpRbacMatcherOnMatch;
  };

export interface HttpRbacConfig {
  rules?: HttpRbacPolicySet;
  matcher?: HttpRbacMatcher;
  rulesStatPrefix: string;
  shadowRules?: HttpRbacPolicySet;
  shadowMatcher?: HttpRbacMatcher;
  shadowRulesStatPrefix: string;
  trackPerRuleStats: boolean;
}

export interface HttpRbacPerRouteConfig {
  disabled: boolean;
  config?: HttpRbacConfig;
}

export interface HttpFaultFraction {
  numerator: number;
  denominator: 100 | 10_000 | 1_000_000;
  fractionPerMillion: number;
}

export type HttpFaultDelayConfig =
  | { kind: 'fixed'; durationMs: number; percentage: HttpFaultFraction }
  | { kind: 'header'; percentage: HttpFaultFraction };

export type HttpFaultAbortConfig =
  | { kind: 'http'; status: number; percentage: HttpFaultFraction; responseBody?: string }
  | { kind: 'grpc'; status: number; percentage: HttpFaultFraction; responseBody?: string }
  | { kind: 'header'; percentage: HttpFaultFraction; responseBody?: string };

export type HttpFaultRateLimitConfig =
  | { kind: 'fixed'; rateKbps: number; percentage: HttpFaultFraction }
  | { kind: 'header'; percentage: HttpFaultFraction };

export interface HttpFaultConfig {
  delay?: HttpFaultDelayConfig;
  abort?: HttpFaultAbortConfig;
  upstreamCluster?: string;
  headers: HeaderMatch[];
  downstreamNodes: string[];
  maxActiveFaults?: number;
  responseRateLimit?: HttpFaultRateLimitConfig;
  delayPercentRuntime: string;
  abortPercentRuntime: string;
  delayDurationRuntime: string;
  abortHttpStatusRuntime: string;
  abortGrpcStatusRuntime: string;
  maxActiveFaultsRuntime: string;
  responseRateLimitPercentRuntime: string;
  disableDownstreamClusterStats: boolean;
  filterMetadata?: Record<string, unknown>;
}

export interface HttpCsrfConfig {
  filterEnabled: RuntimeFractionConfig;
  shadowEnabled?: RuntimeFractionConfig;
  additionalOrigins: CorsOriginMatcher[];
}

export type HttpCsrfPerRouteConfig =
  | { disabled: true }
  | { disabled: false; config: HttpCsrfConfig };

export type HttpFilterConfig =
  | { kind: 'cors'; enabled: boolean }
  | { kind: 'cdn_loop'; enabled: boolean; config: HttpCdnLoopConfig }
  | { kind: 'csrf'; enabled: boolean; config: HttpCsrfConfig }
  | { kind: 'fault'; enabled: boolean; config: HttpFaultConfig }
  | { kind: 'buffer'; enabled: boolean; config: HttpBufferConfig }
  | { kind: 'body_size_limit'; enabled: boolean; config: HttpBodySizeLimitConfig }
  | { kind: 'local_rate_limit'; enabled: boolean; config: HttpLocalRateLimitConfig }
  | { kind: 'rate_limit'; enabled: boolean; config: HttpRateLimitConfig }
  | { kind: 'grpc_web'; enabled: boolean }
  | { kind: 'grpc_http1_bridge'; enabled: boolean; config: GrpcHttp1BridgeConfig }
  | { kind: 'grpc_stats'; enabled: boolean; config: GrpcStatsConfig }
  | { kind: 'header_to_metadata'; enabled: boolean; config: HeaderToMetadataConfig }
  | { kind: 'json_to_metadata'; enabled: boolean; config: JsonToMetadataConfig }
  | { kind: 'set_metadata'; enabled: boolean; config: SetMetadataConfig }
  | { kind: 'set_filter_state'; enabled: boolean; config: SetFilterStateConfig }
  | { kind: 'ip_tagging'; enabled: boolean; config: HttpIpTaggingConfig }
  | { kind: 'rbac'; enabled: boolean; config: HttpRbacConfig }
  | { kind: 'compressor'; enabled: boolean; config: HttpCompressorConfig }
  | { kind: 'decompressor'; enabled: boolean; config: HttpDecompressorConfig }
  | { kind: 'health_check'; enabled: boolean; config: HttpHealthCheckConfig }
  | { kind: 'basic_auth'; enabled: boolean; config: BasicAuthConfig }
  | { kind: 'api_key_auth'; enabled: boolean; config: ApiKeyAuthConfig }
  | { kind: 'ext_authz'; enabled: boolean; config: ExtAuthzConfig }
  | { kind: 'jwt_authn'; enabled: boolean; config: JwtAuthnConfig }
  | { kind: 'oauth2'; enabled: boolean; config?: OAuth2Config }
  | { kind: 'credential_injector'; enabled: boolean; config: CredentialInjectorConfig }
  | {
    kind: 'header_mutation';
    enabled: boolean;
    mutations: HeaderMutationLayer;
    mostSpecificHeaderMutationsWins: boolean;
  }
  | { kind: 'router' };

export interface SetFilterStateValue {
  key: string;
  factoryKey: 'envoy.string';
  formatString?: string;
  jsonFormat?: Record<string, unknown>;
  omitEmptyValues: boolean;
  skipIfEmpty: boolean;
}

export interface SetFilterStateConfig {
  values: SetFilterStateValue[];
  clearRouteCache: boolean;
}

export interface FilterStateMatcher {
  key: string;
  matcher: CorsOriginMatcher;
}

export interface HttpCdnLoopConfig {
  cdnId: string;
  maxAllowedOccurrences: number;
}

export interface GrpcHttp1BridgeConfig {
  upgradeProtobufToGrpc: boolean;
  ignoreQueryParameters: boolean;
}

export interface GrpcStatsConfig {
  emitFilterState: boolean;
  individualMethodStatsAllowlist?: Array<{ name: string; methodNames: string[] }>;
  statsForAllMethods: boolean;
  enableUpstreamStats: boolean;
  replaceDotsInGrpcServiceName: boolean;
}

export interface WeightedCluster {
  name: string;
  weight: number;
  metadataMatch?: Record<string, unknown>;
  headerMutationLayer: HeaderMutationLayer;
  corsConfig?: CorsPerFilterConfig;
  csrfPerRouteConfig?: HttpCsrfPerRouteConfig;
  faultPerRouteConfig?: HttpFaultConfig;
  bufferPerRouteConfig?: BufferPerRouteConfig;
  bodySizeLimitPerRouteConfig?: BodySizeLimitPerRouteConfig;
  localRateLimitPerRouteConfig?: LocalRateLimitPerRouteConfig;
  rateLimitPerRouteConfig?: RateLimitPerRouteConfig;
  rbacPerRouteConfig?: HttpRbacPerRouteConfig;
  basicAuthPerRouteConfig?: BasicAuthPerRouteConfig;
  apiKeyAuthPerRouteConfig?: ApiKeyAuthPerRouteConfig;
  extAuthzPerRouteConfig?: ExtAuthzPerRouteConfig;
  jwtAuthnPerRouteConfig?: JwtAuthnPerRouteConfig;
  oauth2PerRouteConfig?: OAuth2PerRouteConfig;
  compressorPerRouteConfig?: CompressorPerRouteConfig;
  jsonToMetadataPerRouteConfig?: JsonToMetadataPerRouteConfig;
  hostRewriteLiteral?: string;
}

export interface RegexRewrite {
  pattern: string;
  substitution: string;
}

export interface HttpRouteMatch {
  kind: 'path' | 'prefix' | 'path_separated_prefix' | 'regex' | 'connect' | 'uri_template';
  value: string;
  regex?: string;
  uriTemplate?: UriTemplateMatchPattern;
  caseSensitive: boolean;
  grpc: boolean;
  headers: HeaderMatch[];
  queryParameters: QueryParameterMatch[];
  dynamicMetadata: DynamicMetadataMatcher[];
  filterState?: FilterStateMatcher[];
  runtimeFraction?: RuntimeFractionConfig;
}

export interface HttpUpgradeConfig {
  upgradeType: string;
  enabled: boolean;
  filters?: HttpFilterConfig[];
  strictCheckHeaders?: string[];
  suppressEnvoyHeaders?: boolean;
}

export interface RetryPolicy {
  retryOn: string[];
  numRetries: number;
  perTryTimeoutMs: number;
  baseIntervalMs: number;
  maxIntervalMs: number;
  retriableStatusCodes: number[];
  retriableHeaders: HeaderMatch[];
  retriableRequestHeaders: HeaderMatch[];
}

export interface RequestBodyBufferLimits {
  requestBodyBufferLimit?: number;
  legacyRequestBodyBufferLimit?: number;
}

export interface CorsOriginMatcher {
  kind: 'exact' | 'prefix' | 'suffix' | 'contains' | 'regex';
  value: string;
  regex?: string;
  ignoreCase: boolean;
}

export interface SubjectAltNameMatcher {
  sanType: 'EMAIL' | 'DNS' | 'URI' | 'IP_ADDRESS' | 'OTHER_NAME';
  matcher: CorsOriginMatcher;
  oid?: string;
}

export interface DownstreamTlsCertificate {
  certificateChain?: TlsDataSource;
  privateKey?: TlsDataSource;
  certificateSecret?: SdsSecretReference;
}

export interface CorsPolicy {
  allowOrigins: CorsOriginMatcher[];
  allowMethods?: string;
  allowHeaders?: string;
  exposeHeaders?: string;
  maxAge?: string;
  allowCredentials?: boolean;
  filterEnabledFraction?: number;
  filterEnabledRuntimeKey?: string;
  shadowEnabledFraction?: number;
  shadowEnabledRuntimeKey?: string;
  allowPrivateNetworkAccess?: boolean;
  forwardNotMatchingPreflights?: boolean;
}

export interface CorsPerFilterConfig {
  policy?: CorsPolicy;
  disabled?: boolean;
}

export type HttpRouteAction =
  | { kind: 'cluster'; cluster: string; clusterNotFoundResponseCode: 404 | 500 | 503; upgradeConfigs: HttpUpgradeConfig[]; timeoutMs: number; idleTimeoutMs?: number; maxGrpcTimeoutMs?: number; grpcTimeoutOffsetMs?: number; maxStreamDurationMs?: number; grpcTimeoutHeaderMaxMs?: number; grpcTimeoutHeaderOffsetMs?: number; prefixRewrite?: string; pathRewrite?: string; regexRewrite?: RegexRewrite; uriTemplateRewrite?: UriTemplateRewritePolicy; hostRewriteLiteral?: string; hostRewrite?: string; hostRewriteHeader?: string; hostRewritePathRegex?: RegexRewrite; autoHostRewrite: boolean; appendXForwardedHost: boolean }
  | { kind: 'weighted_clusters'; clusters: WeightedCluster[]; runtimeKeyPrefix?: string; headerName?: string; useHashPolicy?: boolean; clusterNotFoundResponseCode: 404 | 500 | 503; upgradeConfigs: HttpUpgradeConfig[]; timeoutMs: number; idleTimeoutMs?: number; maxGrpcTimeoutMs?: number; grpcTimeoutOffsetMs?: number; maxStreamDurationMs?: number; grpcTimeoutHeaderMaxMs?: number; grpcTimeoutHeaderOffsetMs?: number; prefixRewrite?: string; pathRewrite?: string; regexRewrite?: RegexRewrite; uriTemplateRewrite?: UriTemplateRewritePolicy; hostRewriteLiteral?: string; hostRewrite?: string; hostRewriteHeader?: string; hostRewritePathRegex?: RegexRewrite; autoHostRewrite: boolean; appendXForwardedHost: boolean }
  | { kind: 'redirect'; status: number; scheme?: string; host?: string; port?: number; pathKind?: 'literal' | 'prefix' | 'path_rewrite' | 'regex'; pathValue?: string; regexRewrite?: RegexRewrite; stripQuery: boolean }
  | { kind: 'direct_response'; status: number; body: Uint8Array };

export interface HttpRoute {
  name?: string;
  match: HttpRouteMatch;
  action: HttpRouteAction;
  metadata?: FilterMetadata;
  tracing?: HttpRouteTracingConfig;
  metadataMatch?: Record<string, unknown>;
  rateLimits?: HttpRateLimitPolicy[];
  includeVhRateLimits?: boolean;
  priority?: 'DEFAULT' | 'HIGH';
  hashPolicies?: RouteHashPolicy[];
  headerMutationLayers?: HeaderMutationLayer[];
  requestMirrorPolicies?: RequestMirrorPolicy[];
  corsConfig?: CorsPerFilterConfig;
  csrfPerRouteConfig?: HttpCsrfPerRouteConfig;
  faultPerRouteConfig?: HttpFaultConfig;
  bufferPerRouteConfig?: BufferPerRouteConfig;
  bodySizeLimitPerRouteConfig?: BodySizeLimitPerRouteConfig;
  localRateLimitPerRouteConfig?: LocalRateLimitPerRouteConfig;
  rateLimitPerRouteConfig?: RateLimitPerRouteConfig;
  rbacPerRouteConfig?: HttpRbacPerRouteConfig;
  compressorPerRouteConfig?: CompressorPerRouteConfig;
  jsonToMetadataPerRouteConfig?: JsonToMetadataPerRouteConfig;
  basicAuthPerRouteConfig?: BasicAuthPerRouteConfig;
  apiKeyAuthPerRouteConfig?: ApiKeyAuthPerRouteConfig;
  extAuthzPerRouteConfig?: ExtAuthzPerRouteConfig;
  jwtAuthnPerRouteConfig?: JwtAuthnPerRouteConfig;
  oauth2PerRouteConfig?: OAuth2PerRouteConfig;
  headerMutationPerRouteConfig?: HeaderMutationPerRouteConfig;
  legacyCorsPolicy?: CorsPolicy;
  retryPolicy?: RetryPolicy;
  requestBodyBufferLimit?: number;
  legacyRequestBodyBufferLimit?: number;
}

export interface VirtualHost {
  name: string;
  domains: string[];
  routes: HttpRoute[];
  requireTls?: 'NONE' | 'EXTERNAL_ONLY' | 'ALL';
  headerMutationLayers?: HeaderMutationLayer[];
  includeRequestAttemptCount?: boolean;
  includeAttemptCountInResponse?: boolean;
  includeIsTimeoutRetryHeader?: boolean;
  metadata?: FilterMetadata;
  rateLimits?: HttpRateLimitPolicy[];
  corsConfig?: CorsPerFilterConfig;
  csrfPerRouteConfig?: HttpCsrfPerRouteConfig;
  faultPerRouteConfig?: HttpFaultConfig;
  bufferPerRouteConfig?: BufferPerRouteConfig;
  bodySizeLimitPerRouteConfig?: BodySizeLimitPerRouteConfig;
  localRateLimitPerRouteConfig?: LocalRateLimitPerRouteConfig;
  rateLimitPerRouteConfig?: RateLimitPerRouteConfig;
  rbacPerRouteConfig?: HttpRbacPerRouteConfig;
  compressorPerRouteConfig?: CompressorPerRouteConfig;
  jsonToMetadataPerRouteConfig?: JsonToMetadataPerRouteConfig;
  basicAuthPerRouteConfig?: BasicAuthPerRouteConfig;
  apiKeyAuthPerRouteConfig?: ApiKeyAuthPerRouteConfig;
  extAuthzPerRouteConfig?: ExtAuthzPerRouteConfig;
  jwtAuthnPerRouteConfig?: JwtAuthnPerRouteConfig;
  oauth2PerRouteConfig?: OAuth2PerRouteConfig;
  headerMutationPerRouteConfig?: HeaderMutationPerRouteConfig;
  legacyCorsPolicy?: CorsPolicy;
  retryPolicy?: RetryPolicy;
  requestBodyBufferLimit?: number;
  legacyRequestBodyBufferLimit?: number;
}

export interface HttpListener {
  name: string;
  address: NetworkAddress;
  mode: 'http';
  listenerMetadata?: FilterMetadata;
  filterChainMetadata?: FilterMetadata;
  tls?: DownstreamTlsConfig;
  codecType: 'AUTO' | 'HTTP1' | 'HTTP2';
  addUserAgent?: boolean;
  internalAddressConfig?: {
    unixSockets: boolean;
    cidrRanges: IpPrefix[];
  };
  allowAbsoluteUrl: boolean;
  streamIdleTimeoutMs: number;
  maxStreamDurationMs?: number;
  requestHeadersTimeoutMs: number;
  requestTimeoutMs: number;
  connectionIdleTimeoutMs: number;
  maxConnectionDurationMs?: number;
  maxConnectionDurationJitterPercent: number;
  drainTimeoutMs: number;
  drainTimeoutJitterPercent: number;
  http1SafeMaxConnectionDuration: boolean;
  normalizePath: boolean;
  mergeSlashes: boolean;
  pathWithEscapedSlashesAction: 'KEEP_UNCHANGED' | 'REJECT_REQUEST' | 'UNESCAPE_AND_REDIRECT' | 'UNESCAPE_AND_FORWARD';
  stripHostPort: 'none' | 'matching' | 'any';
  stripTrailingHostDot: boolean;
  maxRequestHeadersKb: number;
  maxRequestHeadersKbRuntimeDefault?: boolean;
  maxRequestHeadersCount: number;
  maxRequestHeadersCountRuntimeDefault?: boolean;
  headersWithUnderscoresAction: 'ALLOW' | 'REJECT_REQUEST' | 'DROP_HEADER';
  maxRequestsPerConnection?: number;
  http2ProtocolOptions: Http2ProtocolOptions;
  perConnectionBufferLimitBytes?: number;
  upgradeConfigs: HttpUpgradeConfig[];
  ignorePortInHostMatching?: boolean;
  ignorePathParametersInPathMatching: boolean;
  vhostHeader?: string;
  validateClusters: boolean;
  proxy100Continue: boolean;
  via: string;
  appendXForwardedPort: boolean;
  strictCheckHeaders?: string[];
  statPrefix: string;
  corsFilterEnabled: boolean;
  httpFilters?: HttpFilterConfig[];
  accessLogs?: HttpAccessLog[];
  tracing?: HttpTracingConfig;
  corsConfig?: CorsPerFilterConfig;
  csrfPerRouteConfig?: HttpCsrfPerRouteConfig;
  faultPerRouteConfig?: HttpFaultConfig;
  bufferPerRouteConfig?: BufferPerRouteConfig;
  bodySizeLimitPerRouteConfig?: BodySizeLimitPerRouteConfig;
  localRateLimitPerRouteConfig?: LocalRateLimitPerRouteConfig;
  rateLimitPerRouteConfig?: RateLimitPerRouteConfig;
  rbacPerRouteConfig?: HttpRbacPerRouteConfig;
  compressorPerRouteConfig?: CompressorPerRouteConfig;
  jsonToMetadataPerRouteConfig?: JsonToMetadataPerRouteConfig;
  basicAuthPerRouteConfig?: BasicAuthPerRouteConfig;
  apiKeyAuthPerRouteConfig?: ApiKeyAuthPerRouteConfig;
  extAuthzPerRouteConfig?: ExtAuthzPerRouteConfig;
  jwtAuthnPerRouteConfig?: JwtAuthnPerRouteConfig;
  oauth2PerRouteConfig?: OAuth2PerRouteConfig;
  headerMutationPerRouteConfig?: HeaderMutationPerRouteConfig;
  useRemoteAddress: boolean;
  representIpv4RemoteAddressAsIpv4MappedIpv6: boolean;
  skipXffAppend: boolean;
  xffNumTrustedHops: number;
  originalIpDetectionExtensions?: OriginalIpDetectionExtension[];
  internalOnlyHeaders?: string[];
  serverName: string;
  serverHeaderTransformation: 'OVERWRITE' | 'APPEND_IF_ABSENT' | 'PASS_THROUGH';
  schemeHeaderTransformation?: {
    schemeToOverwrite?: 'http' | 'https';
    matchUpstream: boolean;
  };
  suppressEnvoyHeaders?: boolean;
  generateRequestId: boolean;
  preserveExternalRequestId: boolean;
  alwaysSetRequestIdInResponse: boolean;
  forwardClientCertDetails: 'SANITIZE' | 'FORWARD_ONLY' | 'APPEND_FORWARD' | 'SANITIZE_SET' | 'ALWAYS_FORWARD_ONLY';
  forwardClientCertMatcher?: ForwardClientCertMatcher;
  setCurrentClientCertDetails?: {
    subject: boolean;
    cert: boolean;
    chain: boolean;
    dns: boolean;
    uri: boolean;
    issuer: boolean;
    format: 'TEXT' | 'JSON';
  };
  virtualHosts: VirtualHost[];
  scopedRoutes?: HttpScopedRoutes;
  rdsResourceName?: string;
  rdsInitialFetchTimeoutMs?: number;
  vhdsRouteConfigurationName?: string;
  vhdsInitialFetchTimeoutMs?: number;
}

export interface HttpAccessLog {
  path: string;
  formatString?: string;
  jsonFormat?: Record<string, unknown>;
  omitEmptyValues: boolean;
}

export type UdpAccessLog = HttpAccessLog;

export interface HttpTracingConfig {
  clientSamplingFraction: number;
  randomSamplingFraction: number;
  overallSamplingFraction: number;
  noContextPropagation: boolean;
  spawnUpstreamSpan: boolean;
  operation?: string;
  upstreamOperation?: string;
  customTags?: HttpTracingCustomTag[];
  maxPathTagLength: number;
  provider?: {
    kind: 'opentelemetry' | 'zipkin' | 'datadog' | 'xray';
    serviceName: string;
    serviceCluster?: string;
    serviceAuthority?: string;
    servicePath?: string;
    serviceTimeoutMs: number;
    serviceInitialMetadata: HeaderAddition[];
    collectorEndpointVersion?: 'HTTP_JSON' | 'HTTP_PROTO';
    traceId128Bit?: boolean;
    sharedSpanContext?: boolean;
    splitSpansForRequest?: boolean;
    traceContextOption?: 'USE_B3' | 'USE_B3_WITH_W3C_PROPAGATION';
    timestampTraceIds?: boolean;
    daemonEndpoint?: NetworkAddress;
    samplingRuleManifest?: TlsDataSource;
    segmentName?: string;
    segmentOrigin?: string;
    segmentAwsMetadata?: Record<string, unknown>;
  };
}

export interface HttpRouteTracingConfig {
  clientSamplingFraction: number;
  randomSamplingFraction: number;
  overallSamplingFraction: number;
  operation?: string;
  upstreamOperation?: string;
  customTags?: HttpTracingCustomTag[];
}

export type HttpTracingCustomTagValueType = 'string' | 'int' | 'double' | 'bool';

export type HttpTracingCustomTag =
  | { tag: string; kind: 'literal'; value: string; valueType: HttpTracingCustomTagValueType }
  | { tag: string; kind: 'environment'; value: string; valueType: HttpTracingCustomTagValueType }
  | { tag: string; kind: 'request_header'; name: string; defaultValue: string; valueType: HttpTracingCustomTagValueType }
  | {
    tag: string;
    kind: 'metadata';
    metadataKind: 'request' | 'route' | 'cluster' | 'host';
    metadataKey: MetadataKey;
    defaultValue: string;
    valueType: HttpTracingCustomTagValueType;
  }
  | { tag: string; kind: 'formatter'; template: string; valueType: HttpTracingCustomTagValueType };

export type ForwardClientCertAction = {
  forwardClientCertDetails: HttpListener['forwardClientCertDetails'];
  setCurrentClientCertDetails?: HttpListener['setCurrentClientCertDetails'];
};

export type ForwardClientCertMatcherPredicate =
  | { kind: 'single'; headerName: string; matcher: CorsOriginMatcher }
  | { kind: 'or'; predicates: ForwardClientCertMatcherPredicate[] }
  | { kind: 'and'; predicates: ForwardClientCertMatcherPredicate[] }
  | { kind: 'not'; predicate: ForwardClientCertMatcherPredicate };

export type ForwardClientCertMatcherOnMatch =
  | { kind: 'action'; action: ForwardClientCertAction; keepMatching: boolean }
  | { kind: 'matcher'; matcher: ForwardClientCertMatcher; keepMatching: boolean };

export type ForwardClientCertMatcher =
  | {
    kind: 'list';
    matchers: Array<{ predicate: ForwardClientCertMatcherPredicate; onMatch: ForwardClientCertMatcherOnMatch }>;
    onNoMatch?: ForwardClientCertMatcherOnMatch;
  }
  | {
    kind: 'tree';
    headerName: string;
    matchType: 'exact' | 'prefix';
    matches: Map<string, ForwardClientCertMatcherOnMatch>;
    onNoMatch?: ForwardClientCertMatcherOnMatch;
  };

export interface DynamicRouteConfiguration {
  name: string;
  virtualHosts: VirtualHost[];
  vhdsEnabled?: boolean;
  vhdsInitialFetchTimeoutMs?: number;
  internalOnlyHeaders: string[];
  ignorePortInHostMatching: boolean;
  ignorePathParametersInPathMatching: boolean;
  vhostHeader?: string;
  validateClusters: boolean;
  corsConfig?: CorsPerFilterConfig;
  csrfPerRouteConfig?: HttpCsrfPerRouteConfig;
  faultPerRouteConfig?: HttpFaultConfig;
  bufferPerRouteConfig?: BufferPerRouteConfig;
  bodySizeLimitPerRouteConfig?: BodySizeLimitPerRouteConfig;
  localRateLimitPerRouteConfig?: LocalRateLimitPerRouteConfig;
  rateLimitPerRouteConfig?: RateLimitPerRouteConfig;
  rbacPerRouteConfig?: HttpRbacPerRouteConfig;
  basicAuthPerRouteConfig?: BasicAuthPerRouteConfig;
  apiKeyAuthPerRouteConfig?: ApiKeyAuthPerRouteConfig;
  extAuthzPerRouteConfig?: ExtAuthzPerRouteConfig;
  jwtAuthnPerRouteConfig?: JwtAuthnPerRouteConfig;
  oauth2PerRouteConfig?: OAuth2PerRouteConfig;
  compressorPerRouteConfig?: CompressorPerRouteConfig;
  jsonToMetadataPerRouteConfig?: JsonToMetadataPerRouteConfig;
  headerMutationPerRouteConfig?: HeaderMutationPerRouteConfig;
}

export interface ScopedRouteHeaderValueExtractor {
  headerName: string;
  elementSeparator: string;
  extraction:
    | { kind: 'index'; index: number }
    | { kind: 'element'; separator: string; key: string };
}

export interface HttpScopedRouteConfiguration {
  name: string;
  key: string[];
  onDemand?: boolean;
  routeConfigurationName?: string;
  routeConfiguration?: DynamicRouteConfiguration;
}

export interface HttpScopedRoutes {
  name: string;
  dynamic: boolean;
  fragments: ScopedRouteHeaderValueExtractor[];
  scopes: HttpScopedRouteConfiguration[];
  rdsInitialFetchTimeoutMs?: number;
  scopedRdsInitialFetchTimeoutMs?: number;
  srdsResourcesLocator?: XdsResourceLocator;
}

export function httpRouteConfigurations(
  listener: HttpListener,
): Array<Pick<DynamicRouteConfiguration, 'virtualHosts' | 'validateClusters'>> {
  if (listener.scopedRoutes !== undefined) {
    return listener.scopedRoutes.scopes.flatMap((scope) =>
      scope.routeConfiguration === undefined ? [] : [scope.routeConfiguration]);
  }
  return [{ virtualHosts: listener.virtualHosts, validateClusters: listener.validateClusters }];
}

export interface Http2ProtocolOptions {
  hpackTableSize: number;
  maxConcurrentStreams: number;
  initialStreamWindowSize: number;
  initialConnectionWindowSize: number;
  allowConnect: boolean;
}

export interface TcpListener {
  name: string;
  address: NetworkAddress;
  mode: 'tcp';
  listenerMetadata?: FilterMetadata;
  filterChainMetadata?: FilterMetadata;
  tls?: DownstreamTlsConfig;
  cluster: string;
  metadataMatch?: Record<string, unknown>;
  hashPolicy?: TcpProxyHashPolicy;
  proxyProtocolTlvs?: ProxyProtocolTlvConfig[];
  proxyProtocolTlvMergePolicy?: TcpProxyTlvMergePolicy;
}

export type TcpProxyTlvMergePolicy =
  | 'ADD_IF_ABSENT'
  | 'OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD'
  | 'APPEND_IF_EXISTS_OR_ADD';

export type UdpProxyHashPolicy = { kind: 'source_ip' } | { kind: 'key'; key: string };

export interface UdpExtAuthzFilterConfig {
  kind: 'ext_authz';
  statPrefix: string;
  service: Extract<ExtAuthzServiceConfig, { kind: 'grpc' }>;
  failureModeAllow: boolean;
  bufferEnabled: boolean;
  maxBufferedDatagrams: number;
  maxBufferedBytes: number;
}

export interface DynamicForwardProxyDnsCacheConfig {
  name: string;
  dnsLookupFamily: 'AUTO' | 'V4_ONLY' | 'V6_ONLY' | 'V4_PREFERRED' | 'ALL';
  dnsRefreshRateMs: number;
  dnsMinRefreshRateMs: number;
  hostTtlMs: number;
  maxHosts: number;
  disableDnsRefreshOnFailure: boolean;
  dnsFailureRefreshBaseIntervalMs: number;
  dnsFailureRefreshMaxIntervalMs: number;
  dnsQueryTimeoutMs: number;
  maxPendingRequests: number;
}

export interface UdpDynamicForwardProxyFilterConfig {
  kind: 'dynamic_forward_proxy';
  statPrefix: string;
  dnsCacheConfig: DynamicForwardProxyDnsCacheConfig;
  bufferEnabled: boolean;
  maxBufferedDatagrams: number;
  maxBufferedBytes: number;
}

export interface UdpSetFilterStateConfig {
  kind: 'set_filter_state';
  values: Array<{ key: string; stringValue: string } | { key: string; uint32Value: number }>;
}

export type StaticUdpSessionFilterConfig =
  | { kind: 'http_capsule' }
  | UdpExtAuthzFilterConfig
  | UdpDynamicForwardProxyFilterConfig
  | UdpSetFilterStateConfig;

export interface UdpSessionFilterDiscoveryConfig {
  kind: 'discovery';
  resourceName: string;
  typeUrls: string[];
  initialFetchTimeoutMs: number;
  applyDefaultConfigWithoutWarming: boolean;
  defaultConfig?: StaticUdpSessionFilterConfig;
}

export type UdpSessionFilterConfig = StaticUdpSessionFilterConfig | UdpSessionFilterDiscoveryConfig;

export interface UdpTunnelingConfig {
  proxyHost: string;
  proxyPort?: number;
  targetHost: string;
  defaultTargetPort: number;
  formatters: string[];
  celFormatterConfig: CelFormatterConfig;
  genericSecretConfigs: Record<string, SdsSecretReference>;
  usePost: boolean;
  postPath: string;
  maxConnectAttempts: number;
  retryBaseIntervalMs?: number;
  retryMaxIntervalMs?: number;
  bufferEnabled: boolean;
  maxBufferedDatagrams: number;
  maxBufferedBytes: number;
  propagateResponseHeaders: boolean;
  propagateResponseTrailers: boolean;
  headersToAdd: HeaderAddition[];
}

export type UdpMatcherInput =
  | 'source_ip'
  | 'source_port'
  | 'destination_ip'
  | 'destination_port'
  | 'direct_source_ip'
  | 'source_type'
  | 'transport_protocol'
  | 'application_protocol'
  | 'server_name'
  | 'network_namespace'
  | { kind: 'filter_state'; key: string; field?: string }
  | { kind: 'dynamic_metadata'; filter: string; path: MetadataPathSegment[] };

export type UdpMatcherPredicate =
  | { kind: 'single'; input: UdpMatcherInput; matcher: CorsOriginMatcher }
  | { kind: 'or'; predicates: UdpMatcherPredicate[] }
  | { kind: 'and'; predicates: UdpMatcherPredicate[] }
  | { kind: 'not'; predicate: UdpMatcherPredicate };

export type UdpMatcherOnMatch =
  | { kind: 'route'; cluster: string; keepMatching: boolean }
  | { kind: 'matcher'; matcher: UdpMatcher; keepMatching: boolean };

export interface UdpMatcherField {
  predicate: UdpMatcherPredicate;
  onMatch: UdpMatcherOnMatch;
}

export type UdpMatcher =
  | {
    kind: 'tree';
    input: UdpMatcherInput;
    matchType: 'exact' | 'prefix';
    matches: Map<string, UdpMatcherOnMatch>;
    onNoMatch?: UdpMatcherOnMatch;
  }
  | {
    kind: 'list';
    matchers: UdpMatcherField[];
    onNoMatch?: UdpMatcherOnMatch;
  };

export interface UdpMatcherContext {
  sourceIp: string;
  sourcePort: number;
  destinationIp: string;
  destinationPort: number;
  sourceType: 'local' | 'external';
  transportProtocol: 'raw_buffer';
  applicationProtocol: string;
  serverName?: string;
  networkNamespace: string;
  filterState: ReadonlyMap<string, string>;
  dynamicMetadata: ReadonlyMap<string, unknown>;
}

export interface UdpProxyConfig {
  statPrefix: string;
  cluster?: string;
  matcher?: UdpMatcher;
  idleTimeoutMs: number;
  useOriginalSrcIp: boolean;
  usePerPacketLoadBalancing: boolean;
  upstreamMaxRxDatagramSize: number;
  accessLogs?: UdpAccessLog[];
  accessLogFlushIntervalMs?: number;
  flushAccessLogOnTunnelConnected: boolean;
  sessionFilters: UdpSessionFilterConfig[];
  tunnelingConfig?: UdpTunnelingConfig;
  hashPolicy?: UdpProxyHashPolicy;
}

export interface UdpListener {
  name: string;
  address: NetworkAddress;
  mode: 'udp';
  listenerMetadata?: FilterMetadata;
  udpProxy: UdpProxyConfig;
  downstreamMaxRxDatagramSize: number;
}

export type FilterChainSourceType = 'ANY' | 'SAME_IP_OR_LOOPBACK' | 'EXTERNAL';

export interface ListenerFilterChainMatch {
  destinationPort?: number;
  destinationPrefixes: IpPrefix[];
  serverNames: string[];
  transportProtocol?: string;
  applicationProtocols: string[];
  directSourcePrefixes: IpPrefix[];
  sourceType: FilterChainSourceType;
  sourcePrefixes: IpPrefix[];
  sourcePorts: number[];
}

export type ProxyFilterChain = (HttpListener | TcpListener) & {
  filterChainMatch: ListenerFilterChainMatch;
};

export interface TlsInspectorConfig {
  maxClientHelloSize: number;
  closeConnectionOnClientHelloParsingErrors: boolean;
}

export interface ListenerFilterSettings {
  timeoutMs: number;
  continueOnTimeout: boolean;
}

export type TlsDataSource =
  | { kind: 'filename'; path: string }
  | { kind: 'inline'; value: Buffer }
  | { kind: 'environment_variable'; name: string };

export type TlsProtocolVersion = 'TLSv1' | 'TLSv1.1' | 'TLSv1.2' | 'TLSv1.3';
export type TlsCompliancePolicy = 'FIPS_202205' | 'CNSA2_202603' | 'CNSA1_202603';

interface TlsComplianceProfile {
  minVersion: TlsProtocolVersion;
  maxVersion: TlsProtocolVersion;
  cipherSuites: string[];
  ecdhCurves: string[];
  signatureAlgorithms: string[];
}
export type TlsTrustChainVerification = 'VERIFY_TRUST_CHAIN' | 'ACCEPT_UNTRUSTED';

export interface SdsSecretReference {
  name: string;
  source: 'static' | 'ads';
  initialFetchTimeoutMs: number;
}

export type OAuth2AuthType = 'URL_ENCODED_BODY' | 'BASIC_AUTH' | 'TLS_CLIENT_AUTH' | 'PRIVATE_KEY_JWT';

export interface OAuth2TokenEndpoint {
  uri: string;
  cluster: string;
  scheme: 'http' | 'https';
  authority: string;
  timeoutMs: number;
}

export interface OAuth2CookieConfig {
  sameSite: 'DISABLED' | 'STRICT' | 'LAX' | 'NONE';
  path: string;
  partitioned: boolean;
}

export interface OAuth2CookieNames {
  bearerToken: string;
  oauthHmac: string;
  oauthExpires: string;
  idToken: string;
  refreshToken: string;
  oauthNonce: string;
  codeVerifier: string;
}

export interface OAuth2PrivateKeyJwtConfig {
  signingAlgorithm: 'RS256' | 'RS384' | 'RS512' | 'ES256' | 'ES384' | 'ES512';
  assertionLifetimeMs: number;
  assertionAudience?: string;
}

export interface OAuth2TokenCookieChunking {
  maxCookieSize: number;
  maxChunks: number;
}

export interface OAuth2Config {
  tokenEndpoint: OAuth2TokenEndpoint;
  retryPolicy?: RetryPolicy;
  authorizationEndpoint: string;
  endSessionEndpoint?: string;
  postLogoutRedirectUri?: { kind: 'disabled' } | { kind: 'uri'; value: string };
  clientId: string;
  tokenSecret?: SdsSecretReference;
  hmacSecret: SdsSecretReference;
  cookieNames: OAuth2CookieNames;
  cookieDomain: string;
  redirectUri: string;
  redirectPathMatcher: CorsOriginMatcher;
  signoutPath: CorsOriginMatcher;
  forwardBearerToken: boolean;
  forwardIdTokenHeader?: string;
  preserveAuthorizationHeader: boolean;
  passThroughMatchers: HeaderMatch[];
  authScopes: string[];
  resources: string[];
  authType: OAuth2AuthType;
  useRefreshToken: boolean;
  defaultExpiresInMs: number;
  denyRedirectMatchers: HeaderMatch[];
  defaultRefreshTokenExpiresInMs: number;
  disableIdTokenSetCookie: boolean;
  disableAccessTokenSetCookie: boolean;
  disableRefreshTokenSetCookie: boolean;
  cookieConfigs: Partial<Record<'bearerToken' | 'oauthHmac' | 'oauthExpires' | 'idToken' | 'refreshToken' | 'oauthNonce' | 'codeVerifier', OAuth2CookieConfig>>;
  statPrefix: string;
  csrfTokenExpiresInMs: number;
  codeVerifierTokenExpiresInMs: number;
  disableTokenEncryption: boolean;
  allowFailedMatchers: HeaderMatch[];
  originalRequestUri?: string;
  allowedRedirectDomains: string[];
  useAccessTokenExpiryForIdTokenCookie: boolean;
  privateKeyJwtConfig: OAuth2PrivateKeyJwtConfig;
  tokenCookieChunking?: OAuth2TokenCookieChunking;
}

export type OAuth2PerRouteConfig = { disabled: true } | { disabled: false; config: OAuth2Config };

export type EnvoySecretConfig =
  | {
    name: string;
    kind: 'tls_certificate';
    certificateChain: TlsDataSource;
    privateKey: TlsDataSource;
  }
  | { name: string; kind: 'session_ticket_keys'; keys: TlsDataSource[] }
  | {
    name: string;
    kind: 'validation_context';
    trustedCa?: TlsDataSource;
    verifyServerCertificate: boolean;
    verifyTrustChain: boolean;
    verifyCertificateHash: string[];
    verifyCertificateSpki: string[];
    matchSubjectAltNames: CorsOriginMatcher[];
    matchTypedSubjectAltNames: SubjectAltNameMatcher[];
    trustChainVerification: TlsTrustChainVerification;
  }
  | { name: string; kind: 'generic_secret'; secret?: TlsDataSource; secrets?: Record<string, TlsDataSource> };

export interface DownstreamTlsConfig {
  certificates: DownstreamTlsCertificate[];
  sessionTicketKeySources?: TlsDataSource[];
  sessionTicketKeysSecret?: SdsSecretReference;
  fullScanCertsOnSniMismatch: boolean;
  requireSni: boolean;
  disableStatefulSessionResumption: boolean;
  disableStatelessSessionResumption: boolean;
  preferClientCiphers: boolean;
  cipherSuites?: string[];
  ecdhCurves?: string[];
  signatureAlgorithms?: string[];
  compliancePolicy?: TlsCompliancePolicy;
  sessionTimeoutSeconds?: number;
  trustedCa?: TlsDataSource;
  validationSecret?: SdsSecretReference;
  combinedValidationContext?: boolean;
  verifyClientCertificate: boolean;
  verifyTrustChain: boolean;
  verifyCertificateHash: string[];
  verifyCertificateSpki: string[];
  matchSubjectAltNames: CorsOriginMatcher[];
  matchTypedSubjectAltNames: SubjectAltNameMatcher[];
  trustChainVerification: TlsTrustChainVerification;
  requireClientCertificate: boolean;
  alpnProtocols: string[];
  minVersion: TlsProtocolVersion;
  maxVersion: TlsProtocolVersion;
}

export interface UpstreamTlsConfig {
  certificateChain?: TlsDataSource;
  privateKey?: TlsDataSource;
  certificateSecret?: SdsSecretReference;
  trustedCa?: TlsDataSource;
  validationSecret?: SdsSecretReference;
  combinedValidationContext?: boolean;
  verifyServerCertificate: boolean;
  verifyTrustChain: boolean;
  verifyCertificateHash: string[];
  verifyCertificateSpki: string[];
  matchSubjectAltNames: CorsOriginMatcher[];
  matchTypedSubjectAltNames: SubjectAltNameMatcher[];
  trustChainVerification: TlsTrustChainVerification;
  sni?: string;
  autoHostSni: boolean;
  autoSniSanValidation: boolean;
  alpnProtocols: string[];
  cipherSuites?: string[];
  ecdhCurves?: string[];
  signatureAlgorithms?: string[];
  compliancePolicy?: TlsCompliancePolicy;
  minVersion: TlsProtocolVersion;
  maxVersion: TlsProtocolVersion;
}

export interface ProxyProtocolTlv {
  type: number;
  value: Buffer;
}

export interface ProxyProtocolTlvFormatConfig {
  formatString?: string;
  jsonFormat?: Record<string, unknown>;
  omitEmptyValues: boolean;
}

export type ProxyProtocolTlvConfig = ProxyProtocolTlv | {
  type: number;
  format: ProxyProtocolTlvFormatConfig;
};

export interface ProxyProtocolPassThroughTlvs {
  matchType: 'INCLUDE_ALL' | 'INCLUDE';
  tlvTypes: number[];
}

export interface ProxyProtocolListenerFilterConfig {
  allowRequestsWithoutProxyProtocol: boolean;
  disallowedVersions: Array<'V1' | 'V2'>;
  passThroughTlvs?: ProxyProtocolPassThroughTlvs;
}

export interface UpstreamProxyProtocolConfig {
  version: 'V1' | 'V2';
  addedTlvs?: ProxyProtocolTlvConfig[];
  passThroughTlvs?: ProxyProtocolPassThroughTlvs;
}

interface ParsedTlsValidationContext {
  trustedCa?: TlsDataSource;
  validationSecret?: SdsSecretReference;
  combinedValidationContext?: boolean;
  verifyServerCertificate: boolean;
  verifyTrustChain: boolean;
  verifyCertificateHash: string[];
  verifyCertificateSpki: string[];
  matchSubjectAltNames: CorsOriginMatcher[];
  matchTypedSubjectAltNames: SubjectAltNameMatcher[];
  trustChainVerification: TlsTrustChainVerification;
}

export type ProxyListener = (HttpListener | TcpListener | UdpListener) & {
  filterChains?: ProxyFilterChain[];
  defaultFilterChain?: ProxyFilterChain;
  filterChainMatch?: ListenerFilterChainMatch;
  tlsInspector?: TlsInspectorConfig;
  proxyProtocol?: ProxyProtocolListenerFilterConfig;
  listenerFilters?: ListenerFilterSettings;
};

export interface Cluster {
  name: string;
  metadata?: FilterMetadata;
  discoveryType: 'STATIC' | 'STRICT_DNS' | 'LOGICAL_DNS' | 'EDS' | 'ORIGINAL_DST' | 'AGGREGATE' | 'DYNAMIC_FORWARD_PROXY';
  endpoints: Endpoint[];
  aggregateChildren?: string[];
  dynamicForwardProxyDnsCache?: DynamicForwardProxyDnsCacheConfig;
  originalDestination?: OriginalDestinationClusterConfig;
  cleanupIntervalMs?: number;
  dnsRefreshRateMs?: number;
  dnsFailureRefreshBaseIntervalMs?: number;
  dnsFailureRefreshMaxIntervalMs?: number;
  dnsJitterMs?: number;
  dnsLookupFamily?: 'AUTO' | 'V4_ONLY' | 'V6_ONLY' | 'V4_PREFERRED' | 'ALL';
  edsResourceName?: string;
  edsInitialFetchTimeoutMs?: number;
  upstreamProtocol: 'HTTP1' | 'HTTP2';
  http2ProtocolOptions: Http2ProtocolOptions;
  maxRequestsPerConnection?: number;
  upstreamTls?: UpstreamTlsConfig;
  upstreamProxyProtocol?: UpstreamProxyProtocolConfig;
  healthChecks: ActiveHealthCheck[];
  outlierDetection?: OutlierDetectionConfig;
  circuitBreakerMaxConnections: { DEFAULT: number; HIGH: number };
  circuitBreakerMaxConnectionsPerHost: { DEFAULT?: number; HIGH?: number };
  circuitBreakerMaxConnectionPools: { DEFAULT?: number; HIGH?: number };
  circuitBreakerMaxPendingRequests: { DEFAULT: number; HIGH: number };
  circuitBreakerMaxRequests: { DEFAULT: number; HIGH: number };
  circuitBreakerMaxRetries: { DEFAULT: number; HIGH: number };
  lbPolicy: ClusterLbPolicy;
  lbPolicyConfig?: ClusterLoadBalancingPolicy;
  subset?: SubsetLbConfig;
  ringHash?: RingHashLbConfig;
  maglev?: MaglevLbConfig;
  consistentHashing?: ConsistentHashingLbConfig;
  upstreamHashPolicies?: RouteHashPolicy[];
  leastRequestChoiceCount: number;
  leastRequestSelectionMethod: 'N_CHOICES' | 'FULL_SCAN';
  leastRequestActiveRequestBias?: number;
  slowStart?: SlowStartConfig;
  localityWeighted: boolean;
  zoneAware?: ZoneAwareLbConfig;
  healthyPanicThreshold: number;
  failTrafficOnPanic: boolean;
  requestMirrorPolicies?: RequestMirrorPolicy[];
  connectTimeoutMs: number;
}

export interface OriginalDestinationClusterConfig {
  useHttpHeader: boolean;
  httpHeaderName?: string;
  upstreamPortOverride?: number;
  metadataKey?: MetadataKey;
}

export type ClusterLbPolicy = 'ROUND_ROBIN' | 'LEAST_REQUEST' | 'RANDOM' | 'RING_HASH' | 'MAGLEV' | 'PICK_FIRST';

export type OverrideHostSource =
  | { kind: 'header'; header: string }
  | { kind: 'metadata'; metadata: MetadataKey };

export interface OverrideHostLoadBalancingPolicy {
  sources: OverrideHostSource[];
  selectedHostKey?: MetadataKey;
  fallbackPolicy: ClusterLoadBalancingPolicy;
}

export interface RandomSubsettingConfig {
  subsetSize: number;
  childPolicy: ClusterLoadBalancingPolicy;
}

export interface PickFirstConfig {
  shuffleAddressList: boolean;
}

export interface ClusterLoadBalancingPolicy {
  lbPolicy: ClusterLbPolicy;
  choiceCount: number;
  selectionMethod: 'N_CHOICES' | 'FULL_SCAN';
  activeRequestBias: number;
  slowStart?: SlowStartConfig;
  localityWeighted: boolean;
  zoneAware?: ZoneAwareLbConfig;
  ringHash?: RingHashLbConfig;
  maglev?: MaglevLbConfig;
  consistentHashing?: ConsistentHashingLbConfig;
  subset?: SubsetLbConfig;
  overrideHost?: OverrideHostLoadBalancingPolicy;
  clientSideWeightedRoundRobin?: ClientSideWeightedRoundRobinConfig;
  loadAwareLocality?: LoadAwareLocalityConfig;
  randomSubsetting?: RandomSubsettingConfig;
  pickFirst?: PickFirstConfig;
}

export interface ClientSideWeightedRoundRobinConfig {
  enableOobLoadReport: boolean;
  oobReportingPeriodMs: number;
  oobReportingPort?: number;
  oobReportingAuthority?: string;
  blackoutPeriodMs: number;
  weightExpirationPeriodMs: number;
  weightUpdatePeriodMs: number;
  errorUtilizationPenalty: number;
  metricNamesForComputingUtilization: string[];
}

export interface LoadAwareLocalityConfig {
  endpointPickingPolicy: ClusterLoadBalancingPolicy;
  weightUpdatePeriodMs: number;
  metricNamesForComputingUtilization: string[];
  utilizationVarianceThreshold: number;
  smoothingTimeConstantMs: number;
  remoteProbeFraction: number;
  weightExpirationPeriodMs: number;
  enableOobLoadReport: boolean;
  oobReportingPeriodMs: number;
  oobReportingPort?: number;
  oobReportingAuthority?: string;
}

export interface OutlierDetectionConfig {
  consecutive5xx: number;
  intervalMs: number;
  baseEjectionTimeMs: number;
  maxEjectionPercent: number;
  enforcingConsecutive5xx: number;
  enforcingSuccessRate: number;
  successRateMinimumHosts: number;
  successRateRequestVolume: number;
  successRateStdevFactor: number;
  consecutiveGatewayFailure: number;
  enforcingConsecutiveGatewayFailure: number;
  splitExternalLocalOriginErrors: boolean;
  consecutiveLocalOriginFailure: number;
  enforcingConsecutiveLocalOriginFailure: number;
  enforcingLocalOriginSuccessRate: number;
  failurePercentageThreshold: number;
  enforcingFailurePercentage: number;
  enforcingFailurePercentageLocalOrigin: number;
  failurePercentageMinimumHosts: number;
  failurePercentageRequestVolume: number;
  maxEjectionTimeMs: number;
  maxEjectionTimeJitterMs: number;
  successfulActiveHealthCheckUnejectHost: boolean;
  alwaysEjectOneHost: boolean;
  detectDegradedHosts: boolean;
}

export interface XdsAdsConfig {
  apiType: 'GRPC' | 'DELTA_GRPC';
  clusterName: string;
  authority?: string;
  node: XdsNodeIdentity;
  nodeContextParams?: string[];
  cdsResourcesLocator?: XdsResourceLocator;
  ldsResourcesLocator?: XdsResourceLocator;
  maxReceiveMessageLength?: number;
  setNodeOnFirstMessageOnly: boolean;
  cdsInitialFetchTimeoutMs?: number;
  ldsInitialFetchTimeoutMs?: number;
}

export interface XdsResourceLocator {
  name: string;
  dynamicParameters: Record<string, string>;
}

export interface LrsConfig {
  clusterName: string;
  authority?: string;
  node: XdsNodeIdentity;
  maxReceiveMessageLength?: number;
}

export interface XdsNodeIdentity {
  id?: string;
  cluster?: string;
  metadata?: Record<string, unknown>;
  locality?: EndpointLocality;
  dynamicParameters?: Record<string, Record<string, string>>;
  userAgentName?: string;
  userAgentVersion?: string;
  userAgentBuildVersion?: {
    version?: { majorNumber: number; minorNumber: number; patch: number };
    metadata?: Record<string, unknown>;
  };
  clientFeatures?: string[];
}

export interface AdminConfig {
  address?: NetworkAddress;
  allowPaths?: CorsOriginMatcher[];
}

export interface HistogramBucketSetting {
  match: CorsOriginMatcher;
  buckets: number[];
  bins?: number;
}

export interface ProxyConfig {
  listeners: ProxyListener[];
  clusters: Cluster[];
  staticSecrets?: EnvoySecretConfig[];
  runtimeLayers?: RuntimeLayerConfig[];
  clusterName?: string;
  localClusterName?: string;
  nodeLocality?: EndpointLocality;
  node?: XdsNodeIdentity;
  admin?: AdminConfig;
  xdsAds?: XdsAdsConfig;
  lrsConfig?: LrsConfig;
  statsFlushIntervalMs?: number;
  statsFlushOnAdmin?: boolean;
  histogramBucketSettings?: HistogramBucketSetting[];
}

const bootstrapSourceByConfig = new WeakMap<ProxyConfig, unknown>();

function cloneBootstrapSource(value: unknown): unknown {
  if (Buffer.isBuffer(value)) return Buffer.from(value);
  if (Array.isArray(value)) return value.map(cloneBootstrapSource);
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, cloneBootstrapSource(entry)]));
  }
  return value;
}

export function bootstrapConfigSource(config: ProxyConfig): unknown | undefined {
  const source = bootstrapSourceByConfig.get(config);
  return source === undefined ? undefined : cloneBootstrapSource(source);
}

type JsonObject = Record<string, unknown>;

function object(value: unknown, path: string): JsonObject {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ConfigurationError(`${path} must be an object`);
  }
  return value as JsonObject;
}

function array(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) {
    throw new ConfigurationError(`${path} must be an array`);
  }
  return value;
}

function field(value: JsonObject, snakeName: string): unknown {
  const camelName = snakeName.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase());
  return value[snakeName] ?? value[camelName];
}

function hasConfiguredValue(value: unknown): boolean {
  if (value === undefined || value === null || value === false || value === 0 || value === '') return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'object') return Object.keys(value).length > 0;
  return true;
}

function rejectPresentFields(
  value: JsonObject,
  path: string,
  fields: string[],
  behavior = 'its corresponding behavior',
): void {
  for (const name of fields) {
    if (field(value, name) !== undefined) {
      throw new ConfigurationError(`${path}.${name} requires ${behavior}`);
    }
  }
}

function rejectConfiguredFields(
  value: JsonObject,
  path: string,
  fields: string[],
  behavior = 'its corresponding behavior',
): void {
  for (const name of fields) {
    if (hasConfiguredValue(field(value, name))) {
      throw new ConfigurationError(`${path}.${name} requires ${behavior}`);
    }
  }
}

function validateProtoFields(value: JsonObject, path: string, schema: Parameters<typeof envoyFieldError>[2]): void {
  const error = envoyFieldError(value, path, schema);
  if (error !== undefined) throw new ConfigurationError(error);
}

function oneof(value: JsonObject, path: string, fields: string[]): string {
  const selected = fields.filter((name) => field(value, name) !== undefined);
  if (selected.length !== 1) {
    throw new ConfigurationError(`${path} requires exactly one of ${fields.join(', ')}`);
  }
  return selected[0];
}

function requiredString(value: unknown, path: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new ConfigurationError(`${path} must be a non-empty string`);
  }
  return value;
}

function stringValue(value: unknown, path: string): string {
  if (typeof value !== 'string') throw new ConfigurationError(`${path} must be a string`);
  return value;
}

function finiteNumber(value: unknown, path: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new ConfigurationError(`${path} must be a finite number`);
  }
  return value;
}

function normalizeJsonValue(value: unknown, path: string): unknown {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new ConfigurationError(`${path} must contain finite JSON numbers`);
    return value;
  }
  if (Array.isArray(value)) return value.map((entry, index) => normalizeJsonValue(entry, `${path}[${index}]`));
  if (typeof value === 'object') {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new ConfigurationError(`${path} must contain JSON-compatible values`);
    }
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, normalizeJsonValue(entry, `${path}.${key}`)]));
  }
  throw new ConfigurationError(`${path} must contain JSON-compatible values`);
}

function parseXdsNode(value: unknown): XdsNodeIdentity {
  if (value === undefined) return {};
  const path = 'node';
  const node = object(value, path);
  validateProtoFields(node, path, 'node');
  rejectPresentFields(node, path, ['extensions', 'listening_addresses'], 'its Node identity behavior');
  const idValue = field(node, 'id');
  const clusterValue = field(node, 'cluster');
  const metadataValue = field(node, 'metadata');
  const localityValue = field(node, 'locality');
  const dynamicParametersValue = field(node, 'dynamic_parameters');
  const userAgentNameValue = field(node, 'user_agent_name');
  const userAgentVersionValue = field(node, 'user_agent_version');
  const userAgentBuildVersionValue = field(node, 'user_agent_build_version');
  const clientFeaturesValue = field(node, 'client_features');
  let metadata: Record<string, unknown> | undefined;
  if (metadataValue !== undefined) {
    const normalizedMetadata = normalizeJsonValue(metadataValue, `${path}.metadata`);
    if (typeof normalizedMetadata !== 'object' || normalizedMetadata === null || Array.isArray(normalizedMetadata)) {
      throw new ConfigurationError(`${path}.metadata must be an object`);
    }
    metadata = normalizedMetadata as Record<string, unknown>;
  }
  let locality: XdsNodeIdentity['locality'];
  if (localityValue !== undefined) {
    const localityPath = `${path}.locality`;
    const localityObject = object(localityValue, localityPath);
    validateProtoFields(localityObject, localityPath, 'locality');
    locality = {
      ...(field(localityObject, 'region') === undefined ? {} : { region: stringValue(field(localityObject, 'region'), `${localityPath}.region`) }),
      ...(field(localityObject, 'zone') === undefined ? {} : { zone: stringValue(field(localityObject, 'zone'), `${localityPath}.zone`) }),
      ...(field(localityObject, 'sub_zone') === undefined ? {} : { subZone: stringValue(field(localityObject, 'sub_zone'), `${localityPath}.sub_zone`) }),
    };
  }
  let dynamicParameters: Record<string, Record<string, string>> | undefined;
  if (hasConfiguredValue(dynamicParametersValue)) {
    const dynamicParametersPath = `${path}.dynamic_parameters`;
    const dynamicParametersObject = object(dynamicParametersValue, dynamicParametersPath);
    dynamicParameters = {};
    for (const [typeUrl, contextValue] of Object.entries(dynamicParametersObject)) {
      const contextPath = `${dynamicParametersPath}.${typeUrl}`;
      const context = object(contextValue, contextPath);
      validateProtoFields(context, contextPath, 'contextParams');
      const paramsValue = field(context, 'params');
      const paramsObject = paramsValue === undefined ? {} : object(paramsValue, `${contextPath}.params`);
      const params: Record<string, string> = {};
      for (const [key, parameterValue] of Object.entries(paramsObject)) {
        params[key] = stringValue(parameterValue, `${contextPath}.params.${key}`);
      }
      dynamicParameters[typeUrl] = params;
    }
  }
  let userAgentBuildVersion: XdsNodeIdentity['userAgentBuildVersion'];
  if (userAgentBuildVersionValue !== undefined) {
    if (userAgentVersionValue !== undefined) {
      throw new ConfigurationError(`${path}.user_agent_version and ${path}.user_agent_build_version are mutually exclusive`);
    }
    const buildPath = `${path}.user_agent_build_version`;
    const buildVersion = object(userAgentBuildVersionValue, buildPath);
    validateProtoFields(buildVersion, buildPath, 'buildVersion');
    const versionValue = field(buildVersion, 'version');
    let version: NonNullable<XdsNodeIdentity['userAgentBuildVersion']>['version'];
    if (versionValue !== undefined) {
      const versionPath = `${buildPath}.version`;
      const semanticVersion = object(versionValue, versionPath);
      validateProtoFields(semanticVersion, versionPath, 'semanticVersion');
      version = {
        majorNumber: uintValue(field(semanticVersion, 'major_number') ?? 0, `${versionPath}.major_number`, 0xffff_ffff),
        minorNumber: uintValue(field(semanticVersion, 'minor_number') ?? 0, `${versionPath}.minor_number`, 0xffff_ffff),
        patch: uintValue(field(semanticVersion, 'patch') ?? 0, `${versionPath}.patch`, 0xffff_ffff),
      };
    }
    const buildMetadataValue = field(buildVersion, 'metadata');
    let buildMetadata: Record<string, unknown> | undefined;
    if (buildMetadataValue !== undefined) {
      const normalized = normalizeJsonValue(buildMetadataValue, `${buildPath}.metadata`);
      if (typeof normalized !== 'object' || normalized === null || Array.isArray(normalized)) {
        throw new ConfigurationError(`${buildPath}.metadata must be an object`);
      }
      buildMetadata = normalized as Record<string, unknown>;
    }
    userAgentBuildVersion = {
      ...(version === undefined ? {} : { version }),
      ...(buildMetadata === undefined ? {} : { metadata: buildMetadata }),
    };
  }
  return {
    ...(idValue === undefined ? {} : { id: stringValue(idValue, `${path}.id`) }),
    ...(clusterValue === undefined ? {} : { cluster: stringValue(clusterValue, `${path}.cluster`) }),
    ...(metadata === undefined ? {} : { metadata }),
    ...(locality === undefined ? {} : { locality }),
    ...(dynamicParameters === undefined ? {} : { dynamicParameters }),
    ...(userAgentNameValue === undefined ? {} : { userAgentName: stringValue(userAgentNameValue, `${path}.user_agent_name`) }),
    ...(userAgentBuildVersion === undefined
      ? userAgentVersionValue === undefined ? {} : { userAgentVersion: stringValue(userAgentVersionValue, `${path}.user_agent_version`) }
      : { userAgentBuildVersion }),
    ...(clientFeaturesValue === undefined ? {} : {
      clientFeatures: array(clientFeaturesValue, `${path}.client_features`).map((feature, index) =>
        stringValue(feature, `${path}.client_features[${index}]`)),
    }),
  };
}

function booleanValue(value: unknown, path: string, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') throw new ConfigurationError(`${path} must be a boolean`);
  return value;
}

function decodeBase64(value: unknown, path: string): Buffer {
  const encoded = stringValue(value, path);
  const withoutPadding = encoded.replace(/=+$/, '');
  const paddingLength = encoded.length - withoutPadding.length;
  const remainder = withoutPadding.length % 4;
  const validCharacters = /^[A-Za-z0-9+/_-]*$/.test(withoutPadding);
  const validPadding = paddingLength === 0
    || (paddingLength === 1 && remainder === 3)
    || (paddingLength === 2 && remainder === 2);
  if (!validCharacters || paddingLength > 2 || !validPadding || (paddingLength > 0 && encoded.length % 4 !== 0) || remainder === 1) {
    throw new ConfigurationError(`${path} must be base64`);
  }
  return Buffer.from(withoutPadding.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function optionalString(value: unknown, path: string, fallback: string): string {
  return value === undefined ? fallback : requiredString(value, path);
}

function integer(value: unknown, path: string, minimum: number, maximum: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minimum || value > maximum) {
    throw new ConfigurationError(`${path} must be an integer from ${minimum} through ${maximum}`);
  }
  return value;
}

function uintValue(value: unknown, path: string, maximum: number): number {
  let unwrapped = value;
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    const wrapper = object(value, path);
    validateProtoFields(wrapper, path, 'uint32Value');
    unwrapped = field(wrapper, 'value');
  }
  const parsed = typeof unwrapped === 'string' && /^\d+$/.test(unwrapped)
    ? Number(unwrapped)
    : unwrapped;
  if (typeof parsed !== 'number' || !Number.isSafeInteger(parsed) || parsed < 0 || parsed > maximum) {
    throw new ConfigurationError(`${path} must be an unsigned integer no greater than ${maximum}`);
  }
  return parsed;
}

function int64String(value: unknown, path: string): string {
  const text = typeof value === 'number' && Number.isSafeInteger(value)
    ? String(value)
    : typeof value === 'string' && /^[+-]?\d+$/.test(value)
      ? value
      : undefined;
  if (text === undefined) throw new ConfigurationError(`${path} must be a signed 64-bit integer`);
  const parsed = BigInt(text);
  if (parsed < -(1n << 63n) || parsed > (1n << 63n) - 1n) {
    throw new ConfigurationError(`${path} must be a signed 64-bit integer`);
  }
  return parsed.toString();
}

function parseRegexMatcher(value: unknown, path: string): string {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'regexMatcher');
  let maximumProgramSize = 100;
  const googleRe2Value = field(matcher, 'google_re2');
  if (googleRe2Value !== undefined) {
    const googleRe2 = object(googleRe2Value, `${path}.google_re2`);
    validateProtoFields(googleRe2, `${path}.google_re2`, 'googleRe2');
    const sizeValue = field(googleRe2, 'max_program_size');
    if (sizeValue !== undefined) {
      const unwrappedSize = typeof sizeValue === 'object' && sizeValue !== null
        ? (() => {
          const wrapper = object(sizeValue, `${path}.google_re2.max_program_size`);
          validateProtoFields(wrapper, `${path}.google_re2.max_program_size`, 'uint32Value');
          return field(wrapper, 'value');
        })()
        : sizeValue;
      maximumProgramSize = integer(unwrappedSize, `${path}.google_re2.max_program_size`, 0, 4_294_967_295);
    }
  }
  const pattern = requiredString(field(matcher, 'regex'), `${path}.regex`);
  let programSize: number;
  try {
    programSize = compileSafeRegex(pattern).programSize();
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ConfigurationError(`${path}.regex is not a valid RE2 expression: ${detail}`);
  }
  if (programSize > maximumProgramSize) {
    throw new ConfigurationError(`${path}.regex has program size ${programSize}, exceeding max_program_size ${maximumProgramSize}`);
  }
  return pattern;
}

function parseBooleanWrapper(value: unknown, path: string): boolean {
  if (typeof value === 'boolean') return value;
  const wrapper = object(value, path);
  validateProtoFields(wrapper, path, 'boolValue');
  return booleanValue(field(wrapper, 'value'), `${path}.value`, false);
}

function parseRuntimeFraction(
  value: unknown,
  path: string,
  requireDefaultValue = false,
): RuntimeFractionConfig {
  const fraction = object(value, path);
  validateProtoFields(fraction, path, 'runtimeFractionalPercent');
  const runtimeKeyValue = field(fraction, 'runtime_key');
  const configuredRuntimeKey = runtimeKeyValue === undefined ? undefined : stringValue(runtimeKeyValue, `${path}.runtime_key`);
  const defaultValue = field(fraction, 'default_value');
  if (requireDefaultValue && defaultValue === undefined) object(defaultValue, `${path}.default_value`);
  const percent = defaultValue === undefined ? {} : object(defaultValue, `${path}.default_value`);
  validateProtoFields(percent, `${path}.default_value`, 'fractionalPercent');
  const numerator = uintValue(field(percent, 'numerator') ?? 0, `${path}.default_value.numerator`, 4_294_967_295);
  const denominatorValue = field(percent, 'denominator') ?? 'HUNDRED';
  const denominatorNames = ['HUNDRED', 'TEN_THOUSAND', 'MILLION'];
  const denominatorIndex = typeof denominatorValue === 'number'
    ? integer(denominatorValue, `${path}.default_value.denominator`, 0, 2)
    : denominatorNames.indexOf(stringValue(denominatorValue, `${path}.default_value.denominator`));
  if (denominatorIndex < 0 || denominatorIndex >= denominatorNames.length) {
    throw new ConfigurationError(`${path}.default_value.denominator must be HUNDRED, TEN_THOUSAND, or MILLION`);
  }
  const denominator = [100, 10_000, 1_000_000][denominatorIndex];
  return {
    fractionPerMillion: Math.floor(Math.min(numerator, denominator) * 1_000_000 / denominator),
    ...(configuredRuntimeKey === undefined || configuredRuntimeKey.length === 0 ? {} : { runtimeKey: configuredRuntimeKey }),
  };
}

function parseCorsPolicy(value: unknown, path: string, schema: 'corsPolicy' | 'legacyCorsPolicy'): CorsPolicy {
  const policy = object(value, path);
  validateProtoFields(policy, path, schema);
  const allowOriginsValue = field(policy, 'allow_origin_string_match');
  const allowOrigins = allowOriginsValue === undefined
    ? []
    : array(allowOriginsValue, `${path}.allow_origin_string_match`).map((entry, index) => {
      const itemPath = `${path}.allow_origin_string_match[${index}]`;
      const matcher = object(entry, itemPath);
      validateProtoFields(matcher, itemPath, 'stringMatcher');
      const selected = oneof(matcher, itemPath, ['exact', 'prefix', 'suffix', 'safe_regex', 'contains', 'custom']);
      if (selected === 'custom') {
        throw new ConfigurationError(`${itemPath}.custom requires a configured string matcher extension`);
      }
      const ignoreCase = booleanValue(field(matcher, 'ignore_case'), `${itemPath}.ignore_case`, false);
      if (selected === 'safe_regex') {
        return {
          kind: 'regex' as const,
          value: '',
          regex: parseRegexMatcher(field(matcher, 'safe_regex'), `${itemPath}.safe_regex`),
          ignoreCase: false,
        };
      }
      const pattern = stringValue(field(matcher, selected), `${itemPath}.${selected}`);
      if (selected !== 'exact' && pattern.length === 0) {
        throw new ConfigurationError(`${itemPath}.${selected} must be non-empty`);
      }
      return {
        kind: selected as 'exact' | 'prefix' | 'suffix' | 'contains',
        value: pattern,
        ignoreCase,
      };
    });

  const stringFields = [
    ['allow_methods', 'allowMethods'],
    ['allow_headers', 'allowHeaders'],
    ['expose_headers', 'exposeHeaders'],
    ['max_age', 'maxAge'],
  ] as const;
  const parsedStrings = Object.fromEntries(stringFields.flatMap(([fieldName, propertyName]) => {
    const fieldValue = field(policy, fieldName);
    return fieldValue === undefined ? [] : [[propertyName, stringValue(fieldValue, `${path}.${fieldName}`)]];
  }));

  const allowCredentialsValue = field(policy, 'allow_credentials');
  const filterEnabledValue = field(policy, 'filter_enabled');
  const shadowEnabledValue = field(policy, 'shadow_enabled');
  const filterEnabled = filterEnabledValue === undefined ? undefined : parseRuntimeFraction(filterEnabledValue, `${path}.filter_enabled`);
  const shadowEnabled = shadowEnabledValue === undefined ? undefined : parseRuntimeFraction(shadowEnabledValue, `${path}.shadow_enabled`);
  const allowPrivateNetworkValue = field(policy, 'allow_private_network_access');
  const forwardPreflightsValue = field(policy, 'forward_not_matching_preflights');
  return {
    allowOrigins,
    ...parsedStrings,
    ...(allowCredentialsValue === undefined ? {} : { allowCredentials: parseBooleanWrapper(allowCredentialsValue, `${path}.allow_credentials`) }),
    ...(filterEnabled === undefined ? {} : {
      filterEnabledFraction: filterEnabled.fractionPerMillion,
      ...(filterEnabled.runtimeKey === undefined ? {} : { filterEnabledRuntimeKey: filterEnabled.runtimeKey }),
    }),
    ...(shadowEnabled === undefined ? {} : {
      shadowEnabledFraction: shadowEnabled.fractionPerMillion,
      ...(shadowEnabled.runtimeKey === undefined ? {} : { shadowEnabledRuntimeKey: shadowEnabled.runtimeKey }),
    }),
    ...(allowPrivateNetworkValue === undefined ? {} : { allowPrivateNetworkAccess: parseBooleanWrapper(allowPrivateNetworkValue, `${path}.allow_private_network_access`) }),
    ...(forwardPreflightsValue === undefined ? {} : { forwardNotMatchingPreflights: parseBooleanWrapper(forwardPreflightsValue, `${path}.forward_not_matching_preflights`) }),
  };
}

function parseStringMatcher(value: unknown, path: string): CorsOriginMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'stringMatcher');
  const selected = oneof(matcher, path, ['exact', 'prefix', 'suffix', 'safe_regex', 'contains', 'custom']);
  if (selected === 'custom') {
    throw new ConfigurationError(`${path}.custom requires a configured string matcher extension`);
  }
  const ignoreCase = booleanValue(field(matcher, 'ignore_case'), `${path}.ignore_case`, false);
  if (selected === 'safe_regex') {
    return {
      kind: 'regex',
      value: '',
      regex: parseRegexMatcher(field(matcher, 'safe_regex'), `${path}.safe_regex`),
      ignoreCase: false,
    };
  }
  const pattern = stringValue(field(matcher, selected), `${path}.${selected}`);
  if (selected !== 'exact' && pattern.length === 0) {
    throw new ConfigurationError(`${path}.${selected} must be non-empty`);
  }
  return {
    kind: selected as CorsOriginMatcher['kind'],
    value: pattern,
    ignoreCase,
  };
}

function parseHttpCsrfConfig(value: unknown, path: string): HttpCsrfConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'csrfPolicy');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeUrl !== undefined
    && (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.csrf.v3.CsrfPolicy')) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.csrf.v3.CsrfPolicy`);
  }
  const filterEnabled = parseRuntimeFraction(
    field(config, 'filter_enabled'),
    `${path}.filter_enabled`,
    true,
  );
  const shadowEnabledValue = field(config, 'shadow_enabled');
  const shadowEnabled = shadowEnabledValue === undefined
    ? undefined
    : parseRuntimeFraction(shadowEnabledValue, `${path}.shadow_enabled`, true);
  const additionalOrigins = array(field(config, 'additional_origins') ?? [], `${path}.additional_origins`)
    .map((origin, index) => parseStringMatcher(origin, `${path}.additional_origins[${index}]`));
  return {
    filterEnabled,
    ...(shadowEnabled === undefined ? {} : { shadowEnabled }),
    additionalOrigins,
  };
}

function parseForwardClientCertDetailsMode(value: unknown, path: string): HttpListener['forwardClientCertDetails'] {
  const values = ['SANITIZE', 'FORWARD_ONLY', 'APPEND_FORWARD', 'SANITIZE_SET', 'ALWAYS_FORWARD_ONLY'] as const;
  const selected = value === undefined
    ? 0
    : typeof value === 'number'
      ? integer(value, path, 0, values.length - 1)
      : values.indexOf(stringValue(value, path) as (typeof values)[number]);
  if (selected < 0 || selected >= values.length) {
    throw new ConfigurationError(`${path} must be SANITIZE, FORWARD_ONLY, APPEND_FORWARD, SANITIZE_SET, or ALWAYS_FORWARD_ONLY`);
  }
  return values[selected]!;
}

function parseSetCurrentClientCertDetails(value: unknown, path: string): NonNullable<HttpListener['setCurrentClientCertDetails']> {
  const details = object(value, path);
  validateProtoFields(details, path, 'setCurrentClientCertDetails');
  const formats = ['TEXT', 'JSON'] as const;
  const formatValue = field(details, 'format');
  const format = formatValue === undefined
    ? 0
    : typeof formatValue === 'number'
      ? integer(formatValue, `${path}.format`, 0, formats.length - 1)
      : formats.indexOf(stringValue(formatValue, `${path}.format`) as (typeof formats)[number]);
  if (format < 0 || format >= formats.length) {
    throw new ConfigurationError(`${path}.format must be TEXT or JSON`);
  }
  return {
    subject: field(details, 'subject') === undefined
      ? false
      : parseBooleanWrapper(field(details, 'subject'), `${path}.subject`),
    cert: booleanValue(field(details, 'cert'), `${path}.cert`, false),
    chain: booleanValue(field(details, 'chain'), `${path}.chain`, false),
    dns: booleanValue(field(details, 'dns'), `${path}.dns`, false),
    uri: booleanValue(field(details, 'uri'), `${path}.uri`, false),
    issuer: booleanValue(field(details, 'issuer'), `${path}.issuer`, false),
    format: formats[format]!,
  };
}

function parseForwardClientCertMatcherInput(value: unknown, path: string): { headerName: string } {
  const input = object(value, path);
  validateProtoFields(input, path, 'typedExtensionConfig');
  if (field(input, 'name') !== 'envoy.matching.inputs.request_headers') {
    throw new ConfigurationError(`${path}.name must be envoy.matching.inputs.request_headers`);
  }
  const typedPath = `${path}.typed_config`;
  const typed = object(field(input, 'typed_config'), typedPath);
  const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.type.matcher.v3.HttpRequestHeaderMatchInput') {
    throw new ConfigurationError(`${typedPath} must identify envoy.type.matcher.v3.HttpRequestHeaderMatchInput`);
  }
  validateProtoFields(typed, typedPath, 'httpRequestHeaderMatchInput');
  const headerName = requiredString(field(typed, 'header_name'), `${typedPath}.header_name`).toLowerCase();
  if (!/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/.test(headerName)) {
    throw new ConfigurationError(`${typedPath}.header_name must be an HTTP header name`);
  }
  return { headerName };
}

function parseForwardClientCertMatcherAction(value: unknown, path: string): ForwardClientCertAction {
  const action = object(value, path);
  validateProtoFields(action, path, 'typedExtensionConfig');
  if (field(action, 'name') !== 'forward_client_cert') {
    throw new ConfigurationError(`${path}.name must be forward_client_cert`);
  }
  const typedPath = `${path}.typed_config`;
  const typed = object(field(action, 'typed_config'), typedPath);
  const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig') {
    throw new ConfigurationError(`${typedPath} must identify envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig`);
  }
  validateProtoFields(typed, typedPath, 'forwardClientCertConfig');
  const detailsValue = field(typed, 'set_current_client_cert_details');
  return {
    forwardClientCertDetails: parseForwardClientCertDetailsMode(
      field(typed, 'forward_client_cert_details'),
      `${typedPath}.forward_client_cert_details`,
    ),
    ...(detailsValue === undefined ? {} : {
      setCurrentClientCertDetails: parseSetCurrentClientCertDetails(detailsValue, `${typedPath}.set_current_client_cert_details`),
    }),
  };
}

function parseForwardClientCertMatcherOnMatch(value: unknown, path: string): ForwardClientCertMatcherOnMatch {
  const onMatch = object(value, path);
  validateProtoFields(onMatch, path, 'forwardClientCertMatcherOnMatch');
  const selected = oneof(onMatch, path, ['matcher', 'action']);
  const keepMatching = booleanValue(field(onMatch, 'keep_matching'), `${path}.keep_matching`, false);
  return selected === 'action'
    ? {
      kind: 'action',
      action: parseForwardClientCertMatcherAction(field(onMatch, 'action'), `${path}.action`),
      keepMatching,
    }
    : {
      kind: 'matcher',
      matcher: parseForwardClientCertMatcher(field(onMatch, 'matcher'), `${path}.matcher`),
      keepMatching,
    };
}

function parseForwardClientCertMatcher(value: unknown, path: string): ForwardClientCertMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'forwardClientCertMatcher');
  const selected = oneof(matcher, path, ['matcher_list', 'matcher_tree']);
  const onNoMatchValue = field(matcher, 'on_no_match');
  const onNoMatch = onNoMatchValue === undefined
    ? undefined
    : parseForwardClientCertMatcherOnMatch(onNoMatchValue, `${path}.on_no_match`);

  if (selected === 'matcher_tree') {
    const treePath = `${path}.matcher_tree`;
    const tree = object(field(matcher, selected), treePath);
    validateProtoFields(tree, treePath, 'forwardClientCertMatcherTree');
    const matchType = oneof(tree, treePath, ['exact_match_map', 'prefix_match_map', 'custom_match']);
    if (matchType === 'custom_match') {
      throw new ConfigurationError(`${treePath}.custom_match requires its matching extension`);
    }
    const mapPath = `${treePath}.${matchType}`;
    const matchMap = object(field(tree, matchType), mapPath);
    validateProtoFields(matchMap, mapPath, 'forwardClientCertMatchMap');
    const entries = object(field(matchMap, 'map'), `${mapPath}.map`);
    const matches = new Map<string, ForwardClientCertMatcherOnMatch>();
    for (const [key, entry] of Object.entries(entries)) {
      matches.set(key, parseForwardClientCertMatcherOnMatch(entry, `${mapPath}.map.${key}`));
    }
    if (matches.size === 0) throw new ConfigurationError(`${mapPath}.map must contain at least one entry`);
    return {
      kind: 'tree',
      ...parseForwardClientCertMatcherInput(field(tree, 'input'), `${treePath}.input`),
      matchType: matchType === 'exact_match_map' ? 'exact' : 'prefix',
      matches,
      ...(onNoMatch === undefined ? {} : { onNoMatch }),
    };
  }

  const listPath = `${path}.matcher_list`;
  const list = object(field(matcher, selected), listPath);
  validateProtoFields(list, listPath, 'forwardClientCertMatcherList');
  const matchers = array(field(list, 'matchers'), `${listPath}.matchers`).map((entry, index) => {
    const fieldPath = `${listPath}.matchers[${index}]`;
    const fieldMatcher = object(entry, fieldPath);
    validateProtoFields(fieldMatcher, fieldPath, 'forwardClientCertMatcherField');
    return {
      predicate: parseForwardClientCertMatcherPredicate(field(fieldMatcher, 'predicate'), `${fieldPath}.predicate`),
      onMatch: parseForwardClientCertMatcherOnMatch(field(fieldMatcher, 'on_match'), `${fieldPath}.on_match`),
    };
  });
  if (matchers.length === 0) throw new ConfigurationError(`${listPath}.matchers must contain at least one matcher`);
  return { kind: 'list', matchers, ...(onNoMatch === undefined ? {} : { onNoMatch }) };
}

function parseForwardClientCertMatcherPredicate(value: unknown, path: string): ForwardClientCertMatcherPredicate {
  const predicate = object(value, path);
  validateProtoFields(predicate, path, 'forwardClientCertMatcherPredicate');
  const selected = oneof(predicate, path, ['single_predicate', 'or_matcher', 'and_matcher', 'not_matcher']);
  if (selected === 'single_predicate') {
    const singlePath = `${path}.single_predicate`;
    const single = object(field(predicate, selected), singlePath);
    validateProtoFields(single, singlePath, 'forwardClientCertSinglePredicate');
    const matchType = oneof(single, singlePath, ['value_match', 'custom_match']);
    if (matchType === 'custom_match') {
      throw new ConfigurationError(`${singlePath}.custom_match requires its matching extension`);
    }
    const input = parseForwardClientCertMatcherInput(field(single, 'input'), `${singlePath}.input`);
    return {
      kind: 'single',
      headerName: input.headerName,
      matcher: parseStringMatcher(field(single, 'value_match'), `${singlePath}.value_match`),
    };
  }
  if (selected === 'not_matcher') {
    return {
      kind: 'not',
      predicate: parseForwardClientCertMatcherPredicate(field(predicate, selected), `${path}.not_matcher`),
    };
  }
  const listPath = `${path}.${selected}`;
  const list = object(field(predicate, selected), listPath);
  validateProtoFields(list, listPath, 'forwardClientCertPredicateList');
  const predicates = array(field(list, 'predicate'), `${listPath}.predicate`)
    .map((entry, index) => parseForwardClientCertMatcherPredicate(entry, `${listPath}.predicate[${index}]`));
  if (predicates.length < 2) throw new ConfigurationError(`${listPath}.predicate must contain at least two predicates`);
  return { kind: selected === 'or_matcher' ? 'or' : 'and', predicates };
}

function parseDynamicMetadataValueMatcher(value: unknown, path: string): DynamicMetadataValueMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'valueMatcher');
  const selected = oneof(matcher, path, [
    'null_match',
    'double_match',
    'string_match',
    'bool_match',
    'present_match',
    'list_match',
    'or_match',
  ]);
  if (selected === 'null_match') {
    const nullMatch = object(field(matcher, selected), `${path}.null_match`);
    validateProtoFields(nullMatch, `${path}.null_match`, 'empty');
    if (Object.keys(nullMatch).length > 0) throw new ConfigurationError(`${path}.null_match does not support fields`);
    return { kind: 'null' };
  }
  if (selected === 'double_match') {
    const doubleMatcher = object(field(matcher, selected), `${path}.double_match`);
    validateProtoFields(doubleMatcher, `${path}.double_match`, 'doubleMatcher');
    const pattern = oneof(doubleMatcher, `${path}.double_match`, ['range', 'exact']);
    if (pattern === 'exact') {
      return { kind: 'double_exact', value: finiteNumber(field(doubleMatcher, pattern), `${path}.double_match.exact`) };
    }
    const range = object(field(doubleMatcher, pattern), `${path}.double_match.range`);
    validateProtoFields(range, `${path}.double_match.range`, 'doubleRange');
    const start = finiteNumber(field(range, 'start'), `${path}.double_match.range.start`);
    const end = finiteNumber(field(range, 'end'), `${path}.double_match.range.end`);
    if (start > end) throw new ConfigurationError(`${path}.double_match.range.start must not exceed end`);
    return { kind: 'double_range', start, end };
  }
  if (selected === 'string_match') {
    return { kind: 'string', matcher: parseStringMatcher(field(matcher, selected), `${path}.string_match`) };
  }
  if (selected === 'bool_match' || selected === 'present_match') {
    return { kind: selected === 'bool_match' ? 'bool' : 'present', value: booleanValue(field(matcher, selected), `${path}.${selected}`, false) };
  }
  if (selected === 'list_match') {
    const listMatcher = object(field(matcher, selected), `${path}.list_match`);
    validateProtoFields(listMatcher, `${path}.list_match`, 'listMatcher');
    return {
      kind: 'list',
      matcher: parseDynamicMetadataValueMatcher(field(listMatcher, 'one_of'), `${path}.list_match.one_of`),
    };
  }
  const orMatcher = object(field(matcher, selected), `${path}.or_match`);
  validateProtoFields(orMatcher, `${path}.or_match`, 'orMatcher');
  const matchers = array(field(orMatcher, 'value_matchers'), `${path}.or_match.value_matchers`)
    .map((entry, index) => parseDynamicMetadataValueMatcher(entry, `${path}.or_match.value_matchers[${index}]`));
  if (matchers.length < 2) throw new ConfigurationError(`${path}.or_match.value_matchers must contain at least two matchers`);
  return { kind: 'or', matchers };
}

function parseDynamicMetadataMatchers(value: unknown, path: string): DynamicMetadataMatcher[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const matcher = object(entry, itemPath);
    validateProtoFields(matcher, itemPath, 'metadataMatcher');
    const pathSegments = array(field(matcher, 'path'), `${itemPath}.path`)
      .map((segment, segmentIndex) => parseMetadataPathSegment(
        segment,
        `${itemPath}.path[${segmentIndex}]`,
        'metadataPathSegment',
      ));
    if (pathSegments.length === 0) throw new ConfigurationError(`${itemPath}.path must contain at least one segment`);
    return {
      filter: requiredString(field(matcher, 'filter'), `${itemPath}.filter`),
      path: pathSegments,
      matcher: parseDynamicMetadataValueMatcher(field(matcher, 'value'), `${itemPath}.value`),
      invert: booleanValue(field(matcher, 'invert'), `${itemPath}.invert`, false),
    };
  });
}

function parseMetadataPathSegment(
  value: unknown,
  path: string,
  schema: 'metadataPathSegment' | 'udpMatcherMetadataPathSegment' = 'metadataPathSegment',
): MetadataPathSegment {
  const segment = object(value, path);
  validateProtoFields(segment, path, schema);
  const selected = oneof(segment, path, schema === 'metadataPathSegment' ? ['key', 'index'] : ['key']);
  if (selected === 'index') {
    if (schema === 'udpMatcherMetadataPathSegment') {
      throw new ConfigurationError(`${path} only supports key path segments`);
    }
    return { kind: 'index', index: integer(field(segment, 'index'), `${path}.index`, 0, 4_294_967_295) };
  }
  const key = requiredString(field(segment, 'key'), `${path}.key`);
  if (key.length === 0) throw new ConfigurationError(`${path}.key must not be empty`);
  return { kind: 'key', key };
}

function parseMetadataKey(value: unknown, path: string): MetadataKey {
  const metadataKey = object(value, path);
  validateProtoFields(metadataKey, path, 'metadataKey');
  const metadataPath = array(field(metadataKey, 'path'), `${path}.path`)
    .map((segment, index) => parseMetadataPathSegment(segment, `${path}.path[${index}]`));
  if (metadataPath.length === 0) throw new ConfigurationError(`${path}.path must contain at least one segment`);
  return {
    namespace: requiredString(field(metadataKey, 'key'), `${path}.key`),
    path: metadataPath,
  };
}

function parseHistogramBucketSettings(value: unknown, path: string): HistogramBucketSetting[] {
  if (value === undefined) return [];
  const config = object(value, path);
  validateProtoFields(config, path, 'statsConfig');
  const customTagsValue = field(config, 'stats_tags');
  if (customTagsValue !== undefined && hasConfiguredValue(customTagsValue)) {
    throw new ConfigurationError(`${path}.stats_tags requires its corresponding behavior`);
  }
  const statsMatcherValue = field(config, 'stats_matcher');
  if (statsMatcherValue !== undefined && hasConfiguredValue(statsMatcherValue)) {
    throw new ConfigurationError(`${path}.stats_matcher requires its corresponding behavior`);
  }
  const useAllDefaultTagsValue = field(config, 'use_all_default_tags');
  if (useAllDefaultTagsValue !== undefined
    && !parseBooleanWrapper(useAllDefaultTagsValue, `${path}.use_all_default_tags`)) {
    throw new ConfigurationError(`${path}.use_all_default_tags requires its corresponding behavior`);
  }
  const allowDefaultTagOverridesValue = field(config, 'allow_default_tag_overrides');
  if (allowDefaultTagOverridesValue !== undefined
    && parseBooleanWrapper(allowDefaultTagOverridesValue, `${path}.allow_default_tag_overrides`)) {
    throw new ConfigurationError(`${path}.allow_default_tag_overrides requires its corresponding behavior`);
  }
  const settingsValue = field(config, 'histogram_bucket_settings');
  if (settingsValue === undefined) return [];
  return array(settingsValue, `${path}.histogram_bucket_settings`).map((settingValue, index) => {
    const settingPath = `${path}.histogram_bucket_settings[${index}]`;
    const setting = object(settingValue, settingPath);
    validateProtoFields(setting, settingPath, 'histogramBucketSetting');
    const matchValue = field(setting, 'match');
    if (matchValue === undefined) throw new ConfigurationError(`${settingPath}.match is required`);
    const bucketValues = field(setting, 'buckets');
    const buckets = bucketValues === undefined
      ? []
      : array(bucketValues, `${settingPath}.buckets`).map((bucketValue, bucketIndex) => {
        const bucketPath = `${settingPath}.buckets[${bucketIndex}]`;
        const bucket = finiteNumber(bucketValue, bucketPath);
        if (bucket <= 0) throw new ConfigurationError(`${bucketPath} must be greater than 0`);
        return bucket;
      });
    if (new Set(buckets).size !== buckets.length) {
      throw new ConfigurationError(`${settingPath}.buckets must contain unique values`);
    }
    const binsValue = field(setting, 'bins');
    const bins = binsValue === undefined
      ? undefined
      : integer(parseUInt32Wrapper(binsValue, `${settingPath}.bins`), `${settingPath}.bins`, 1, 46_082);
    return {
      match: parseStringMatcher(matchValue, `${settingPath}.match`),
      buckets: buckets.sort((left, right) => left - right),
      ...(bins === undefined ? {} : { bins }),
    };
  });
}

function validateHttpHeaderValue(value: string, path: string): void {
  if (/[^	\x20-\x7E\x80-\xFF]/.test(value) || Buffer.byteLength(value, 'latin1') > 16_384) {
    throw new ConfigurationError(`${path} must be a valid HTTP header value of at most 16384 bytes`);
  }
}

function parseRuntimeFeatureFlag(
  value: unknown,
  path: string,
): { enabled: boolean; runtimeKey?: string } {
  if (value === undefined) return { enabled: true };
  const feature = object(value, path);
  validateProtoFields(feature, path, 'runtimeFeatureFlag');
  const defaultValue = field(feature, 'default_value');
  if (defaultValue === undefined) throw new ConfigurationError(`${path}.default_value is required`);
  const enabled = parseBooleanWrapper(defaultValue, `${path}.default_value`);
  const runtimeKeyValue = field(feature, 'runtime_key');
  if (runtimeKeyValue === undefined) return { enabled };
  const runtimeKey = requiredString(runtimeKeyValue, `${path}.runtime_key`);
  return { enabled, runtimeKey };
}

const defaultCompressorContentTypes = [
  'text/html',
  'text/plain',
  'text/css',
  'application/javascript',
  'application/x-javascript',
  'text/javascript',
  'text/x-javascript',
  'text/ecmascript',
  'text/js',
  'text/jscript',
  'text/x-js',
  'application/ecmascript',
  'application/x-json',
  'application/xml',
  'application/json',
  'image/svg+xml',
  'text/xml',
  'application/xhtml+xml',
  'application/grpc-web',
  'application/grpc-web+proto',
];

function parseCompressorCommonDirectionConfig(
  value: unknown,
  path: string,
): { enabled: boolean; runtimeKey?: string; minContentLength: number; contentTypes: CorsOriginMatcher[] } {
  const common = value === undefined ? {} : object(value, path);
  validateProtoFields(common, path, 'compressorCommonDirectionConfig');
  const enabled = parseRuntimeFeatureFlag(field(common, 'enabled'), `${path}.enabled`);
  const minContentLengthValue = field(common, 'min_content_length');
  const minContentLength = minContentLengthValue === undefined
    ? 30
    : parseUInt32Wrapper(minContentLengthValue, `${path}.min_content_length`) || 30;
  const matcherValues = field(common, 'content_type_matcher');
  const matchers = matcherValues === undefined ? [] : array(matcherValues, `${path}.content_type_matcher`).map((matcher, index) =>
      parseStringMatcher(matcher, `${path}.content_type_matcher[${index}]`));
  const values = field(common, 'content_type');
  const legacyTypes = values === undefined ? [] : array(values, `${path}.content_type`).map((contentType, index) => ({
    kind: 'exact' as const,
    value: requiredString(contentType, `${path}.content_type[${index}]`),
    ignoreCase: true,
  }));
  const contentTypes = matchers.length > 0
    ? matchers
    : legacyTypes.length > 0
      ? legacyTypes
      : defaultCompressorContentTypes.map((contentType) => ({ kind: 'exact' as const, value: contentType, ignoreCase: true }));
  return {
    enabled: enabled.enabled,
    ...(enabled.runtimeKey === undefined ? {} : { runtimeKey: enabled.runtimeKey }),
    minContentLength,
    contentTypes,
  };
}

function parseUInt32Wrapper(value: unknown, path: string): number {
  if (typeof value === 'number' || typeof value === 'string') {
    return uintValue(value, path, 4_294_967_295);
  }
  const wrapper = object(value, path);
  validateProtoFields(wrapper, path, 'uint32Value');
  return uintValue(field(wrapper, 'value') ?? 0, `${path}.value`, 4_294_967_295);
}

function parseUInt64Wrapper(value: unknown, path: string): string {
  let unwrapped = value;
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    const wrapper = object(value, path);
    validateProtoFields(wrapper, path, 'uint64Value');
    unwrapped = field(wrapper, 'value') ?? '0';
  }
  if (typeof unwrapped === 'number' && Number.isSafeInteger(unwrapped) && unwrapped >= 0) {
    return String(unwrapped);
  }
  if (typeof unwrapped === 'bigint' && unwrapped >= 0n && unwrapped <= 18_446_744_073_709_551_615n) {
    return unwrapped.toString();
  }
  if (typeof unwrapped === 'string' && /^\d+$/.test(unwrapped)) {
    const parsed = BigInt(unwrapped);
    if (parsed <= 18_446_744_073_709_551_615n) return parsed.toString();
  }
  throw new ConfigurationError(`${path} must be an unsigned 64-bit integer`);
}

function parseRoutingPriority(value: unknown, path: string): 'DEFAULT' | 'HIGH' {
  if (value === undefined || value === 0 || value === 'DEFAULT') return 'DEFAULT';
  if (value === 1 || value === 'HIGH') return 'HIGH';
  throw new ConfigurationError(`${path} must be DEFAULT or HIGH`);
}

function parseCircuitBreakerLimits(value: unknown, path: string): {
  maxConnections: { DEFAULT: number; HIGH: number };
  maxConnectionsPerHost: { DEFAULT?: number; HIGH?: number };
  maxConnectionPools: { DEFAULT?: number; HIGH?: number };
  maxPendingRequests: { DEFAULT: number; HIGH: number };
  maxRequests: { DEFAULT: number; HIGH: number };
  maxRetries: { DEFAULT: number; HIGH: number };
} {
  const result = {
    maxConnections: { DEFAULT: 1_024, HIGH: 1_024 },
    maxConnectionsPerHost: {} as { DEFAULT?: number; HIGH?: number },
    maxConnectionPools: {} as { DEFAULT?: number; HIGH?: number },
    maxPendingRequests: { DEFAULT: 1_024, HIGH: 1_024 },
    maxRequests: { DEFAULT: 1_024, HIGH: 1_024 },
    maxRetries: { DEFAULT: 3, HIGH: 3 },
  };
  if (value === undefined || value === null) return result;
  const circuitBreakers = object(value, path);
  validateProtoFields(circuitBreakers, path, 'circuitBreakers');
  const perHostValue = field(circuitBreakers, 'per_host_thresholds');
  if (perHostValue !== undefined) {
    const perHostThresholds = array(perHostValue, `${path}.per_host_thresholds`);
    const seenPerHostPriorities = new Set<'DEFAULT' | 'HIGH'>();
    for (let index = 0; index < perHostThresholds.length; index += 1) {
      const thresholdPath = `${path}.per_host_thresholds[${index}]`;
      const threshold = object(perHostThresholds[index], thresholdPath);
      validateProtoFields(threshold, thresholdPath, 'circuitBreakerThresholds');
      rejectPresentFields(threshold, thresholdPath, [
        'max_connection_pools',
        'max_pending_requests',
        'max_requests',
        'max_retries',
        'retry_budget',
      ], 'per-host connection limits and circuit-breaker statistics behavior');
      const trackRemaining = field(threshold, 'track_remaining');
      if (trackRemaining !== undefined) {
        booleanValue(trackRemaining, `${thresholdPath}.track_remaining`, false);
      }
      const priority = parseRoutingPriority(field(threshold, 'priority'), `${thresholdPath}.priority`);
      const maxConnectionsValue = field(threshold, 'max_connections');
      if (!seenPerHostPriorities.has(priority)) {
        if (maxConnectionsValue === undefined) delete result.maxConnectionsPerHost[priority];
        else result.maxConnectionsPerHost[priority] = parseUInt32Wrapper(
          maxConnectionsValue,
          `${thresholdPath}.max_connections`,
        );
      }
      seenPerHostPriorities.add(priority);
    }
  }
  const thresholdsValue = field(circuitBreakers, 'thresholds');
  if (thresholdsValue === undefined) return result;
  const thresholds = array(thresholdsValue, `${path}.thresholds`);
  const seen = new Set<'DEFAULT' | 'HIGH'>();
  for (let index = 0; index < thresholds.length; index += 1) {
    const thresholdPath = `${path}.thresholds[${index}]`;
    const threshold = object(thresholds[index], thresholdPath);
    validateProtoFields(threshold, thresholdPath, 'circuitBreakerThresholds');
    rejectPresentFields(threshold, thresholdPath, [
      'retry_budget',
    ], 'connection, pending-request, retry, and circuit-breaker statistics behavior');
    const trackRemaining = field(threshold, 'track_remaining');
    if (trackRemaining !== undefined
      && booleanValue(trackRemaining, `${thresholdPath}.track_remaining`, false)) {
      throw new ConfigurationError(`${thresholdPath}.track_remaining requires circuit-breaker statistics`);
    }
    const priority = parseRoutingPriority(field(threshold, 'priority'), `${thresholdPath}.priority`);
    const maxConnectionsValue = field(threshold, 'max_connections');
    const maxConnections = maxConnectionsValue === undefined
      ? 1_024
      : parseUInt32Wrapper(maxConnectionsValue, `${thresholdPath}.max_connections`);
    const maxConnectionPoolsValue = field(threshold, 'max_connection_pools');
    const maxConnectionPools = maxConnectionPoolsValue === undefined
      ? undefined
      : parseUInt32Wrapper(maxConnectionPoolsValue, `${thresholdPath}.max_connection_pools`);
    const maxPendingRequestsValue = field(threshold, 'max_pending_requests');
    const maxPendingRequests = maxPendingRequestsValue === undefined
      ? 1_024
      : parseUInt32Wrapper(maxPendingRequestsValue, `${thresholdPath}.max_pending_requests`);
    const maxRequestsValue = field(threshold, 'max_requests');
    const maxRequests = maxRequestsValue === undefined
      ? 1_024
      : parseUInt32Wrapper(maxRequestsValue, `${thresholdPath}.max_requests`);
    const maxRetriesValue = field(threshold, 'max_retries');
    const maxRetries = maxRetriesValue === undefined
      ? 3
      : parseUInt32Wrapper(maxRetriesValue, `${thresholdPath}.max_retries`);
    if (!seen.has(priority)) {
      result.maxConnections[priority] = maxConnections;
      if (maxConnectionPools === undefined) delete result.maxConnectionPools[priority];
      else result.maxConnectionPools[priority] = maxConnectionPools;
      result.maxPendingRequests[priority] = maxPendingRequests;
      result.maxRequests[priority] = maxRequests;
      result.maxRetries[priority] = maxRetries;
    }
    seen.add(priority);
  }
  return result;
}

function parseGzipCompressorConfig(value: unknown, path: string): GzipCompressorConfig {
  const library = object(value, path);
  validateProtoFields(library, path, 'typedExtensionConfig');
  if (field(library, 'name') !== 'envoy.compression.gzip.compressor') {
    throw new ConfigurationError(`${path}.name must be envoy.compression.gzip.compressor`);
  }
  const gzip = object(field(library, 'typed_config'), `${path}.typed_config`);
  validateProtoFields(gzip, `${path}.typed_config`, 'gzipCompressor');
  const typeUrl = field(gzip, '@type') ?? field(gzip, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.compression.gzip.compressor.v3.Gzip') {
    throw new ConfigurationError(`${path}.typed_config must identify envoy.extensions.compression.gzip.compressor.v3.Gzip`);
  }
  const compressionLevels: Record<string, number> = {
    DEFAULT_COMPRESSION: 6,
    BEST_SPEED: 1,
    COMPRESSION_LEVEL_1: 1,
    COMPRESSION_LEVEL_2: 2,
    COMPRESSION_LEVEL_3: 3,
    COMPRESSION_LEVEL_4: 4,
    COMPRESSION_LEVEL_5: 5,
    COMPRESSION_LEVEL_6: 6,
    COMPRESSION_LEVEL_7: 7,
    COMPRESSION_LEVEL_8: 8,
    COMPRESSION_LEVEL_9: 9,
    BEST_COMPRESSION: 9,
  };
  const levelValue = field(gzip, 'compression_level');
  const level = levelValue === undefined
    ? 6
    : typeof levelValue === 'number'
      ? integer(levelValue, `${path}.typed_config.compression_level`, 0, 9) || 6
      : compressionLevels[stringValue(levelValue, `${path}.typed_config.compression_level`)];
  if (level === undefined) {
    throw new ConfigurationError(`${path}.typed_config.compression_level must be a defined gzip compression level`);
  }
  const compressionStrategies = ['DEFAULT_STRATEGY', 'FILTERED', 'HUFFMAN_ONLY', 'RLE', 'FIXED'] as const;
  const strategyValue = field(gzip, 'compression_strategy');
  const strategy = strategyValue === undefined
    ? 0
    : typeof strategyValue === 'number'
      ? integer(strategyValue, `${path}.typed_config.compression_strategy`, 0, compressionStrategies.length - 1)
      : compressionStrategies.indexOf(stringValue(strategyValue, `${path}.typed_config.compression_strategy`) as (typeof compressionStrategies)[number]);
  if (strategy < 0 || strategy >= compressionStrategies.length) {
    throw new ConfigurationError(`${path}.typed_config.compression_strategy must be DEFAULT_STRATEGY, FILTERED, HUFFMAN_ONLY, RLE, or FIXED`);
  }
  return {
    level,
    strategy,
    memoryLevel: field(gzip, 'memory_level') === undefined
      ? 5
      : integer(parseUInt32Wrapper(field(gzip, 'memory_level'), `${path}.typed_config.memory_level`), `${path}.typed_config.memory_level`, 1, 9),
    windowBits: field(gzip, 'window_bits') === undefined
      ? 12
      : integer(parseUInt32Wrapper(field(gzip, 'window_bits'), `${path}.typed_config.window_bits`), `${path}.typed_config.window_bits`, 9, 15),
    chunkSize: field(gzip, 'chunk_size') === undefined
      ? 4_096
      : integer(parseUInt32Wrapper(field(gzip, 'chunk_size'), `${path}.typed_config.chunk_size`), `${path}.typed_config.chunk_size`, 4_096, 65_536),
  };
}

function parseGzipDecompressorConfig(value: unknown, path: string): GzipDecompressorConfig {
  const library = object(value, path);
  validateProtoFields(library, path, 'typedExtensionConfig');
  if (field(library, 'name') !== 'envoy.compression.gzip.decompressor') {
    throw new ConfigurationError(`${path}.name must be envoy.compression.gzip.decompressor`);
  }
  const gzip = object(field(library, 'typed_config'), `${path}.typed_config`);
  validateProtoFields(gzip, `${path}.typed_config`, 'gzipDecompressor');
  const typeUrl = field(gzip, '@type') ?? field(gzip, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.compression.gzip.decompressor.v3.Gzip') {
    throw new ConfigurationError(`${path}.typed_config must identify envoy.extensions.compression.gzip.decompressor.v3.Gzip`);
  }
  return {
    windowBits: field(gzip, 'window_bits') === undefined
      ? 15
      : integer(parseUInt32Wrapper(field(gzip, 'window_bits'), `${path}.typed_config.window_bits`), `${path}.typed_config.window_bits`, 9, 15),
    chunkSize: field(gzip, 'chunk_size') === undefined
      ? 4_096
      : integer(parseUInt32Wrapper(field(gzip, 'chunk_size'), `${path}.typed_config.chunk_size`), `${path}.typed_config.chunk_size`, 4_096, 65_536),
    maxInflateRatio: field(gzip, 'max_inflate_ratio') === undefined
      ? 100
      : integer(parseUInt32Wrapper(field(gzip, 'max_inflate_ratio'), `${path}.typed_config.max_inflate_ratio`), `${path}.typed_config.max_inflate_ratio`, 1, 1_032),
  };
}

function parseDecompressorCommonDirectionConfig(
  value: unknown,
  path: string,
): { enabled: boolean; runtimeKey?: string; ignoreNoTransformHeader: boolean } {
  const common = value === undefined ? {} : object(value, path);
  validateProtoFields(common, path, 'decompressorCommonDirectionConfig');
  const enabled = parseRuntimeFeatureFlag(field(common, 'enabled'), `${path}.enabled`);
  return {
    enabled: enabled.enabled,
    ...(enabled.runtimeKey === undefined ? {} : { runtimeKey: enabled.runtimeKey }),
    ignoreNoTransformHeader: booleanValue(
      field(common, 'ignore_no_transform_header'),
      `${path}.ignore_no_transform_header`,
      false,
    ),
  };
}

function parseHttpDecompressorConfig(value: unknown, path: string): HttpDecompressorConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'decompressorFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.decompressor.v3.Decompressor') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.decompressor.v3.Decompressor`);
  }
  const gzip = parseGzipDecompressorConfig(field(config, 'decompressor_library'), `${path}.decompressor_library`);
  const requestValue = field(config, 'request_direction_config');
  let requestEnabled = true;
  let requestEnabledRuntimeKey: string | undefined;
  let requestIgnoreNoTransformHeader = false;
  let advertiseAcceptEncoding = true;
  if (requestValue !== undefined) {
    const request = object(requestValue, `${path}.request_direction_config`);
    validateProtoFields(request, `${path}.request_direction_config`, 'decompressorRequestDirectionConfig');
    const common = parseDecompressorCommonDirectionConfig(
      field(request, 'common_config'),
      `${path}.request_direction_config.common_config`,
    );
    requestEnabled = common.enabled;
    requestEnabledRuntimeKey = common.runtimeKey;
    requestIgnoreNoTransformHeader = common.ignoreNoTransformHeader;
    const advertiseValue = field(request, 'advertise_accept_encoding');
    advertiseAcceptEncoding = advertiseValue === undefined
      ? true
      : parseBooleanWrapper(advertiseValue, `${path}.request_direction_config.advertise_accept_encoding`);
  }
  const responseValue = field(config, 'response_direction_config');
  let responseEnabled = true;
  let responseEnabledRuntimeKey: string | undefined;
  let responseIgnoreNoTransformHeader = false;
  if (responseValue !== undefined) {
    const response = object(responseValue, `${path}.response_direction_config`);
    validateProtoFields(response, `${path}.response_direction_config`, 'decompressorResponseDirectionConfig');
    const common = parseDecompressorCommonDirectionConfig(
      field(response, 'common_config'),
      `${path}.response_direction_config.common_config`,
    );
    responseEnabled = common.enabled;
    responseEnabledRuntimeKey = common.runtimeKey;
    responseIgnoreNoTransformHeader = common.ignoreNoTransformHeader;
  }
  return {
    requestEnabled,
    ...(requestEnabledRuntimeKey === undefined ? {} : { requestEnabledRuntimeKey }),
    responseEnabled,
    ...(responseEnabledRuntimeKey === undefined ? {} : { responseEnabledRuntimeKey }),
    advertiseAcceptEncoding,
    requestIgnoreNoTransformHeader,
    responseIgnoreNoTransformHeader,
    gzip,
  };
}

function parseHttpCompressorConfig(value: unknown, path: string): HttpCompressorConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'compressorFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.compressor.v3.Compressor') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.compressor.v3.Compressor`);
  }
  const gzip = parseGzipCompressorConfig(field(config, 'compressor_library'), `${path}.compressor_library`);
  const requestConfigValue = field(config, 'request_direction_config');
  let requestEnabled = false;
  let requestEnabledRuntimeKey: string | undefined;
  let requestMinContentLength = 30;
  let requestContentTypes: CorsOriginMatcher[] = defaultCompressorContentTypes.map((contentType) => ({
    kind: 'exact' as const,
    value: contentType,
    ignoreCase: true,
  }));
  if (requestConfigValue !== undefined) {
    const requestConfig = object(requestConfigValue, `${path}.request_direction_config`);
    validateProtoFields(requestConfig, `${path}.request_direction_config`, 'compressorRequestDirectionConfig');
    const requestCommon = parseCompressorCommonDirectionConfig(
      field(requestConfig, 'common_config'),
      `${path}.request_direction_config.common_config`,
    );
    requestEnabled = requestCommon.enabled;
    requestEnabledRuntimeKey = requestCommon.runtimeKey;
    requestMinContentLength = requestCommon.minContentLength;
    requestContentTypes = requestCommon.contentTypes;
  }
  const responseConfigValue = field(config, 'response_direction_config');
  let responseEnabled: boolean;
  let responseEnabledRuntimeKey: string | undefined;
  let minContentLength: number;
  let contentTypes: CorsOriginMatcher[];
  let disableOnEtagHeader: boolean;
  let weakenEtagOnCompress: boolean;
  let removeAcceptEncodingHeader: boolean;
  let uncompressibleResponseCodes: number[];
  let statusHeaderEnabled: boolean;
  if (responseConfigValue !== undefined) {
    const responseConfig = object(responseConfigValue, `${path}.response_direction_config`);
    validateProtoFields(responseConfig, `${path}.response_direction_config`, 'compressorResponseDirectionConfig');
    const common = parseCompressorCommonDirectionConfig(
      field(responseConfig, 'common_config'),
      `${path}.response_direction_config.common_config`,
    );
    responseEnabled = common.enabled;
    responseEnabledRuntimeKey = common.runtimeKey;
    minContentLength = common.minContentLength;
    contentTypes = common.contentTypes;
    disableOnEtagHeader = booleanValue(
      field(responseConfig, 'disable_on_etag_header'),
      `${path}.response_direction_config.disable_on_etag_header`,
      false,
    );
    weakenEtagOnCompress = booleanValue(
      field(responseConfig, 'weaken_etag_on_compress'),
      `${path}.response_direction_config.weaken_etag_on_compress`,
      false,
    );
    removeAcceptEncodingHeader = booleanValue(
      field(responseConfig, 'remove_accept_encoding_header'),
      `${path}.response_direction_config.remove_accept_encoding_header`,
      false,
    );
    uncompressibleResponseCodes = field(responseConfig, 'uncompressible_response_codes') === undefined
      ? []
      : array(field(responseConfig, 'uncompressible_response_codes'), `${path}.response_direction_config.uncompressible_response_codes`)
        .map((code, index) => integer(code, `${path}.response_direction_config.uncompressible_response_codes[${index}]`, 200, 599));
    if (new Set(uncompressibleResponseCodes).size !== uncompressibleResponseCodes.length) {
      throw new ConfigurationError(`${path}.response_direction_config.uncompressible_response_codes must contain unique status codes`);
    }
    statusHeaderEnabled = booleanValue(
      field(responseConfig, 'status_header_enabled'),
      `${path}.response_direction_config.status_header_enabled`,
      false,
    );
  } else {
    const responseEnabledFlag = parseRuntimeFeatureFlag(field(config, 'runtime_enabled'), `${path}.runtime_enabled`);
    responseEnabled = responseEnabledFlag.enabled;
    responseEnabledRuntimeKey = responseEnabledFlag.runtimeKey;
    const contentLengthValue = field(config, 'content_length');
    minContentLength = contentLengthValue === undefined
      ? 30
      : parseUInt32Wrapper(contentLengthValue, `${path}.content_length`) || 30;
    const contentTypeValue = field(config, 'content_type');
    const contentTypeValues: CorsOriginMatcher[] = contentTypeValue === undefined ? [] : array(contentTypeValue, `${path}.content_type`).map((contentType, index) => ({
        kind: 'exact' as const,
        value: requiredString(contentType, `${path}.content_type[${index}]`),
        ignoreCase: true,
      }));
    contentTypes = contentTypeValues.length === 0
      ? defaultCompressorContentTypes.map((contentType) => ({ kind: 'exact' as const, value: contentType, ignoreCase: true }))
      : contentTypeValues;
    disableOnEtagHeader = booleanValue(field(config, 'disable_on_etag_header'), `${path}.disable_on_etag_header`, false);
    weakenEtagOnCompress = false;
    removeAcceptEncodingHeader = booleanValue(
      field(config, 'remove_accept_encoding_header'),
      `${path}.remove_accept_encoding_header`,
      false,
    );
    uncompressibleResponseCodes = [];
    statusHeaderEnabled = false;
  }
  if (statusHeaderEnabled) {
    throw new ConfigurationError(`${path}.response_direction_config.status_header_enabled requires compression status reporting`);
  }
  return {
    requestEnabled,
    ...(requestEnabledRuntimeKey === undefined ? {} : { requestEnabledRuntimeKey }),
    requestMinContentLength,
    requestContentTypes,
    responseEnabled,
    ...(responseEnabledRuntimeKey === undefined ? {} : { responseEnabledRuntimeKey }),
    minContentLength,
    contentTypes,
    disableOnEtagHeader,
    weakenEtagOnCompress,
    removeAcceptEncodingHeader,
    uncompressibleResponseCodes,
    statusHeaderEnabled,
    gzip,
  };
}

function parseHttpBufferConfig(value: unknown, path: string, requireTypeUrl = true): HttpBufferConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'bufferFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeUrl !== undefined
    && (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.buffer.v3.Buffer')) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.buffer.v3.Buffer`);
  }
  if (requireTypeUrl && typeUrl === undefined) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.buffer.v3.Buffer`);
  }
  const maxRequestBytesValue = field(config, 'max_request_bytes');
  if (maxRequestBytesValue === undefined) throw new ConfigurationError(`${path}.max_request_bytes is required`);
  return {
    maxRequestBytes: integer(
      parseUInt32Wrapper(maxRequestBytesValue, `${path}.max_request_bytes`),
      `${path}.max_request_bytes`,
      1,
      4_294_967_295,
    ),
  };
}

function parseHttpBodySizeLimitConfig(value: unknown, path: string, requireTypeUrl = true): HttpBodySizeLimitConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'bodySizeLimitFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeUrl !== undefined
    && (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit')) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit`);
  }
  if (requireTypeUrl && typeUrl === undefined) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit`);
  }
  const maxRequestBytesValue = field(config, 'max_request_bytes');
  return {
    maxRequestBytes: maxRequestBytesValue === undefined
      ? '0'
      : parseUInt64Wrapper(maxRequestBytesValue, `${path}.max_request_bytes`),
  };
}

const httpStatusCodes = new Set([
  100, 200, 201, 202, 203, 204, 205, 206, 207, 208, 226,
  300, 301, 302, 303, 304, 305, 307, 308,
  400, 401, 402, 403, 404, 405, 406, 407, 408, 409, 410, 411, 412, 413, 414, 415, 416, 417,
  421, 422, 423, 424, 426, 428, 429, 431,
  500, 501, 502, 503, 504, 505, 506, 507, 508, 510, 511,
]);

const httpStatusNames: Record<string, number> = {
  Continue: 100,
  OK: 200,
  Created: 201,
  Accepted: 202,
  NonAuthoritativeInformation: 203,
  NoContent: 204,
  ResetContent: 205,
  PartialContent: 206,
  MultiStatus: 207,
  AlreadyReported: 208,
  IMUsed: 226,
  MultipleChoices: 300,
  MovedPermanently: 301,
  Found: 302,
  SeeOther: 303,
  NotModified: 304,
  UseProxy: 305,
  TemporaryRedirect: 307,
  PermanentRedirect: 308,
  BadRequest: 400,
  Unauthorized: 401,
  PaymentRequired: 402,
  Forbidden: 403,
  NotFound: 404,
  MethodNotAllowed: 405,
  NotAcceptable: 406,
  ProxyAuthenticationRequired: 407,
  RequestTimeout: 408,
  Conflict: 409,
  Gone: 410,
  LengthRequired: 411,
  PreconditionFailed: 412,
  PayloadTooLarge: 413,
  URITooLong: 414,
  UnsupportedMediaType: 415,
  RangeNotSatisfiable: 416,
  ExpectationFailed: 417,
  MisdirectedRequest: 421,
  UnprocessableEntity: 422,
  Locked: 423,
  FailedDependency: 424,
  UpgradeRequired: 426,
  PreconditionRequired: 428,
  TooManyRequests: 429,
  RequestHeaderFieldsTooLarge: 431,
  InternalServerError: 500,
  NotImplemented: 501,
  BadGateway: 502,
  ServiceUnavailable: 503,
  GatewayTimeout: 504,
  HTTPVersionNotSupported: 505,
  VariantAlsoNegotiates: 506,
  InsufficientStorage: 507,
  LoopDetected: 508,
  NotExtended: 510,
  NetworkAuthenticationRequired: 511,
};

function parseHttpLocalRateLimitStatus(value: unknown, path: string): number {
  if (value === undefined) return 429;
  const status = object(value, path);
  validateProtoFields(status, path, 'httpStatus');
  const codeValue = field(status, 'code') ?? 0;
  const code = typeof codeValue === 'string'
    ? httpStatusNames[codeValue]
    : integer(codeValue, `${path}.code`, 0, 599);
  if (code === undefined || !httpStatusCodes.has(code)) {
    throw new ConfigurationError(`${path}.code must be a defined Envoy HTTP status code`);
  }
  return code < 400 ? 429 : code;
}

function parseHttpResponseStatusCode(value: unknown, path: string, defaultCode: number): number {
  if (value === undefined) return defaultCode;
  const status = object(value, path);
  validateProtoFields(status, path, 'httpStatus');
  const codeValue = field(status, 'code') ?? 0;
  const code = typeof codeValue === 'string'
    ? httpStatusNames[codeValue]
    : integer(codeValue, `${path}.code`, 0, 599);
  if (code === undefined || !httpStatusCodes.has(code)) {
    throw new ConfigurationError(`${path}.code must be a defined Envoy HTTP status code`);
  }
  return code;
}

function parseHttpTokenBucket(value: unknown, path: string): HttpTokenBucketConfig {
  const bucket = object(value, path);
  validateProtoFields(bucket, path, 'tokenBucket');
  const fillIntervalMs = parseDuration(field(bucket, 'fill_interval'), `${path}.fill_interval`, 0);
  const maxTokens = integer(field(bucket, 'max_tokens') ?? 0, `${path}.max_tokens`, 0, 4_294_967_295);
  if (fillIntervalMs <= 0) {
    throw new ConfigurationError(`${path}.fill_interval must be greater than zero`);
  }
  if (maxTokens > 0 && fillIntervalMs < 50) {
    throw new ConfigurationError(`${path}.fill_interval must be at least 50ms`);
  }
  const tokensPerFillValue = field(bucket, 'tokens_per_fill');
  const tokensPerFill = tokensPerFillValue === undefined
    ? 1
    : integer(parseUInt32Wrapper(tokensPerFillValue, `${path}.tokens_per_fill`), `${path}.tokens_per_fill`, 1, 4_294_967_295);
  return {
    maxTokens,
    tokensPerFill,
    fillIntervalMs,
  };
}

function parseHttpRateLimitAction(value: unknown, path: string): HttpRateLimitAction {
  const action = object(value, path);
  validateProtoFields(action, path, 'rateLimitAction');
  const selected = oneof(action, path, [
    'source_cluster',
    'destination_cluster',
    'request_headers',
    'query_parameters',
    'remote_address',
    'generic_key',
    'header_value_match',
    'dynamic_metadata',
    'metadata',
    'extension',
    'masked_remote_address',
    'query_parameter_value_match',
    'remote_address_match',
  ]);
  if (selected === 'source_cluster' || selected === 'destination_cluster' || selected === 'remote_address') {
    const nested = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(nested, `${path}.${selected}`, 'empty');
    return { kind: selected };
  }
  if (selected === 'generic_key') {
    const config = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(config, `${path}.${selected}`, 'rateLimitGenericKeyAction');
    return {
      kind: 'generic_key',
      descriptorKey: defaultRateLimitDescriptorKey(
        field(config, 'descriptor_key'),
        `${path}.${selected}.descriptor_key`,
        'generic_key',
      ),
      descriptorValue: requiredString(field(config, 'descriptor_value'), `${path}.${selected}.descriptor_value`),
    };
  }
  if (selected === 'request_headers') {
    const config = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(config, `${path}.${selected}`, 'rateLimitRequestHeadersAction');
    const headerName = requiredString(field(config, 'header_name'), `${path}.${selected}.header_name`).toLowerCase();
    if (!/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/.test(headerName)) {
      throw new ConfigurationError(`${path}.${selected}.header_name must be an HTTP header name`);
    }
    return {
      kind: 'request_headers',
      headerName,
      descriptorKey: requiredString(field(config, 'descriptor_key'), `${path}.${selected}.descriptor_key`),
      skipIfAbsent: booleanValue(field(config, 'skip_if_absent'), `${path}.${selected}.skip_if_absent`, false),
    };
  }
  if (selected === 'query_parameters') {
    const config = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(config, `${path}.${selected}`, 'rateLimitQueryParametersAction');
    return {
      kind: 'query_parameters',
      queryParameterName: requiredString(field(config, 'query_parameter_name'), `${path}.${selected}.query_parameter_name`),
      descriptorKey: optionalString(field(config, 'descriptor_key'), `${path}.${selected}.descriptor_key`, 'query_param'),
      skipIfAbsent: booleanValue(field(config, 'skip_if_absent'), `${path}.${selected}.skip_if_absent`, false),
    };
  }
  if (selected === 'header_value_match') {
    const config = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(config, `${path}.${selected}`, 'rateLimitHeaderValueMatchAction');
    const headers = parseHeaderMatches(field(config, 'headers'), `${path}.${selected}.headers`);
    if (headers.length === 0) throw new ConfigurationError(`${path}.${selected}.headers must contain at least one matcher`);
    return {
      kind: 'header_value_match',
      descriptorKey: defaultRateLimitDescriptorKey(
        field(config, 'descriptor_key'),
        `${path}.${selected}.descriptor_key`,
        'header_match',
      ),
      descriptorValue: requiredString(field(config, 'descriptor_value'), `${path}.${selected}.descriptor_value`),
      expectMatch: field(config, 'expect_match') === undefined ? true : parseBooleanWrapper(field(config, 'expect_match'), `${path}.${selected}.expect_match`),
      headers,
    };
  }
  if (selected === 'query_parameter_value_match') {
    const config = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(config, `${path}.${selected}`, 'rateLimitQueryParameterValueMatchAction');
    const queryParameters = parseQueryParameterMatches(field(config, 'query_parameters'), `${path}.${selected}.query_parameters`);
    if (queryParameters.length === 0) throw new ConfigurationError(`${path}.${selected}.query_parameters must contain at least one matcher`);
    return {
      kind: 'query_parameter_value_match',
      descriptorKey: defaultRateLimitDescriptorKey(
        field(config, 'descriptor_key'),
        `${path}.${selected}.descriptor_key`,
        'query_match',
      ),
      descriptorValue: requiredString(field(config, 'descriptor_value'), `${path}.${selected}.descriptor_value`),
      expectMatch: field(config, 'expect_match') === undefined ? true : parseBooleanWrapper(field(config, 'expect_match'), `${path}.${selected}.expect_match`),
      queryParameters,
    };
  }
  if (selected === 'masked_remote_address') {
    const config = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(config, `${path}.${selected}`, 'rateLimitMaskedRemoteAddressAction');
    const v4PrefixMaskLen = field(config, 'v4_prefix_mask_len') === undefined
      ? 32
      : parseUInt32Wrapper(field(config, 'v4_prefix_mask_len'), `${path}.${selected}.v4_prefix_mask_len`);
    const v6PrefixMaskLen = field(config, 'v6_prefix_mask_len') === undefined
      ? 128
      : parseUInt32Wrapper(field(config, 'v6_prefix_mask_len'), `${path}.${selected}.v6_prefix_mask_len`);
    if (v4PrefixMaskLen > 32) throw new ConfigurationError(`${path}.${selected}.v4_prefix_mask_len must be at most 32`);
    if (v6PrefixMaskLen > 128) throw new ConfigurationError(`${path}.${selected}.v6_prefix_mask_len must be at most 128`);
    return { kind: 'masked_remote_address', v4PrefixMaskLen, v6PrefixMaskLen };
  }
  if (selected === 'remote_address_match') {
    const config = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(config, `${path}.${selected}`, 'rateLimitRemoteAddressMatchAction');
    const descriptorValue = requiredString(field(config, 'descriptor_value'), `${path}.${selected}.descriptor_value`);
    validateHeaderMutationFormatter(descriptorValue, `${path}.${selected}.descriptor_value`);
    const defaultValue = stringValue(field(config, 'default_value') ?? '', `${path}.${selected}.default_value`);
    const addressMatcherPath = `${path}.${selected}.address_matcher`;
    const addressMatcher = object(field(config, 'address_matcher'), addressMatcherPath);
    validateProtoFields(addressMatcher, addressMatcherPath, 'addressMatcher');
    return {
      kind: 'remote_address_match',
      descriptorKey: defaultRateLimitDescriptorKey(field(config, 'descriptor_key'), `${path}.${selected}.descriptor_key`, 'remote_address_match'),
      descriptorValue,
      ...(defaultValue.length === 0 ? {} : { defaultValue }),
      ranges: parseCidrRanges(field(addressMatcher, 'ranges'), `${addressMatcherPath}.ranges`),
      invertMatch: booleanValue(field(addressMatcher, 'invert_match'), `${addressMatcherPath}.invert_match`, false),
    };
  }
  if (selected === 'dynamic_metadata' || selected === 'metadata') {
    const config = object(field(action, selected), `${path}.${selected}`);
    validateProtoFields(config, `${path}.${selected}`, selected === 'dynamic_metadata'
      ? 'rateLimitDynamicMetadataAction'
      : 'rateLimitMetadataAction');
    const descriptorKey = requiredString(field(config, 'descriptor_key'), `${path}.${selected}.descriptor_key`);
    const metadataKey = parseMetadataKey(field(config, 'metadata_key'), `${path}.${selected}.metadata_key`);
    const defaultValue = stringValue(field(config, 'default_value') ?? '', `${path}.${selected}.default_value`);
    const configuredDefaultValue = defaultValue.length === 0 ? undefined : defaultValue;
    if (selected === 'dynamic_metadata') {
      return {
        kind: 'dynamic_metadata',
        descriptorKey,
        metadataKey,
        ...(configuredDefaultValue === undefined ? {} : { defaultValue: configuredDefaultValue }),
      };
    }
    const rawSource = field(config, 'source');
    const sourceNames = ['DYNAMIC', 'ROUTE_ENTRY', 'CLUSTER_ENTRY', 'CLUSTER_LOCALITY_ENTRY'] as const;
    const source = rawSource === undefined || rawSource === ''
      ? 'DYNAMIC'
      : typeof rawSource === 'number'
        ? sourceNames[integer(rawSource, `${path}.${selected}.source`, 0, sourceNames.length - 1)]
        : stringValue(rawSource, `${path}.${selected}.source`);
    if (source === 'CLUSTER_LOCALITY_ENTRY') {
      throw new ConfigurationError(`${path}.${selected}.source ${source} requires upstream host-selection behavior`);
    }
    if (source !== 'DYNAMIC' && source !== 'ROUTE_ENTRY' && source !== 'CLUSTER_ENTRY') {
      throw new ConfigurationError(`${path}.${selected}.source must be DYNAMIC, ROUTE_ENTRY, or CLUSTER_ENTRY`);
    }
    return {
      kind: 'metadata',
      descriptorKey,
      metadataKey,
      source,
      ...(configuredDefaultValue === undefined ? {} : { defaultValue: configuredDefaultValue }),
      skipIfAbsent: booleanValue(field(config, 'skip_if_absent'), `${path}.${selected}.skip_if_absent`, false),
    };
  }
  if (selected === 'extension') {
    const extensionPath = `${path}.${selected}`;
    const extension = object(field(action, selected), extensionPath);
    return {
      kind: 'extension',
      descriptorKey: requiredString(field(extension, 'name'), `${extensionPath}.name`),
      input: parseHttpMatchingInput(extension, extensionPath),
    };
  }
  throw new ConfigurationError(`${path}.${selected} requires rate-limit action behavior that is not supported yet`);
}

function defaultRateLimitDescriptorKey(value: unknown, path: string, fallback: string): string {
  return value === undefined || value === '' ? fallback : requiredString(value, path);
}

function parseHttpRateLimitHitsAddend(value: unknown, path: string): HttpRateLimitHitsAddend {
  const config = object(value, path);
  validateProtoFields(config, path, 'rateLimitHitsAddend');
  const numberValue = field(config, 'number');
  const formatValue = field(config, 'format');
  const isNegativeHits = booleanValue(field(config, 'is_negative_hits'), `${path}.is_negative_hits`, false);
  if (numberValue !== undefined) {
    if (formatValue !== undefined && formatValue !== '') {
      throw new ConfigurationError(`${path} must contain either number or format`);
    }
    const number = integer(parseUInt32Wrapper(numberValue, `${path}.number`), `${path}.number`, 0, 1_000_000_000);
    return { kind: 'number', value: number, isNegativeHits };
  }
  const format = stringValue(formatValue ?? '', `${path}.format`);
  const substitutions = format.match(/%[^%]*%/g) ?? [];
  if (format.length === 0) {
    throw new ConfigurationError(`${path} must contain either number or format`);
  }
  if (substitutions.length !== 1 || substitutions[0] !== format) {
    throw new ConfigurationError(`${path}.format must contain exactly one substitution`);
  }
  validateHeaderMutationFormatter(format, `${path}.format`);
  return { kind: 'format', value: format, isNegativeHits };
}

function parseHttpRateLimitUnit(value: unknown, path: string): HttpRateLimitUnit {
  const units: HttpRateLimitUnit[] = ['UNKNOWN', 'SECOND', 'MINUTE', 'HOUR', 'DAY', 'MONTH', 'YEAR'];
  const unit = typeof value === 'number'
    ? units[integer(value, path, 0, units.length - 1)]
    : stringValue(value, path) as HttpRateLimitUnit;
  if (!units.includes(unit)) {
    throw new ConfigurationError(`${path} must be UNKNOWN, SECOND, MINUTE, HOUR, DAY, MONTH, or YEAR`);
  }
  return unit;
}

function parseHttpRateLimitLimitOverride(value: unknown, path: string): HttpRateLimitLimitOverride {
  const config = object(value, path);
  validateProtoFields(config, path, 'rateLimitOverride');
  const selected = oneof(config, path, ['dynamic_metadata', 'rate_limit']);
  if (selected === 'dynamic_metadata') {
    const dynamicMetadata = object(field(config, selected), `${path}.dynamic_metadata`);
    validateProtoFields(dynamicMetadata, `${path}.dynamic_metadata`, 'rateLimitOverrideDynamicMetadata');
    return {
      kind: 'dynamic',
      metadataKey: parseMetadataKey(
        field(dynamicMetadata, 'metadata_key'),
        `${path}.dynamic_metadata.metadata_key`,
      ),
    };
  }
  if (selected === 'rate_limit') {
    const rateLimit = object(field(config, selected), `${path}.rate_limit`);
    validateProtoFields(rateLimit, `${path}.rate_limit`, 'rateLimitStaticOverride');
    return {
      kind: 'static',
      requestsPerUnit: integer(
        field(rateLimit, 'requests_per_unit') ?? 0,
        `${path}.rate_limit.requests_per_unit`,
        0,
        0xffff_ffff,
      ),
      unit: parseHttpRateLimitUnit(
        field(rateLimit, 'unit') ?? 'UNKNOWN',
        `${path}.rate_limit.unit`,
      ),
    };
  }
  throw new ConfigurationError(`${path} must specify dynamic_metadata or rate_limit`);
}

function parseHttpRateLimitPolicies(
  value: unknown,
  path: string,
  perFilter = false,
  allowStreamDone = false,
  filterPolicyScope = 'filter-level',
): HttpRateLimitPolicy[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const policy = object(entry, itemPath);
    validateProtoFields(policy, itemPath, 'rateLimit');
    const hitsAddendValue = field(policy, 'hits_addend');
    if (hitsAddendValue !== undefined && !perFilter) {
      throw new ConfigurationError(`${itemPath}.hits_addend is only supported in filter-specific rate_limits`);
    }
    const hitsAddend = hitsAddendValue === undefined
      ? undefined
      : parseHttpRateLimitHitsAddend(hitsAddendValue, `${itemPath}.hits_addend`);
    const limitValue = field(policy, 'limit');
    const limit = limitValue === undefined
      ? undefined
      : parseHttpRateLimitLimitOverride(limitValue, `${itemPath}.limit`);
    const xRateLimitOptionValue = field(policy, 'x_ratelimit_option');
    const xRateLimitOptionNames = ['UNSPECIFIED', 'OFF', 'DRAFT_VERSION_03'] as const;
    const xRateLimitOption = xRateLimitOptionValue === undefined
      ? undefined
      : typeof xRateLimitOptionValue === 'number'
        ? xRateLimitOptionNames[integer(xRateLimitOptionValue, `${itemPath}.x_ratelimit_option`, 0, 2)]
        : stringValue(xRateLimitOptionValue, `${itemPath}.x_ratelimit_option`) as typeof xRateLimitOptionNames[number];
    if (xRateLimitOption !== undefined && !xRateLimitOptionNames.includes(xRateLimitOption)) {
      throw new ConfigurationError(`${itemPath}.x_ratelimit_option must be UNSPECIFIED, OFF, or DRAFT_VERSION_03`);
    }
    const applyOnStreamDone = booleanValue(field(policy, 'apply_on_stream_done'), `${itemPath}.apply_on_stream_done`, false);
    if (applyOnStreamDone && !allowStreamDone) {
      throw new ConfigurationError(`${itemPath}.apply_on_stream_done requires an HTTP rate-limit filter`);
    }
    const stageValue = field(policy, 'stage');
    if (perFilter && stageValue !== undefined) {
      throw new ConfigurationError(`${itemPath}.stage is not supported in ${filterPolicyScope} rate_limits`);
    }
    const stage = stageValue === undefined ? 0 : parseUInt32Wrapper(stageValue, `${itemPath}.stage`);
    if (stage > 10) throw new ConfigurationError(`${itemPath}.stage must be between 0 and 10`);
    const disableKey = optionalString(field(policy, 'disable_key'), `${itemPath}.disable_key`, '');
    if (perFilter && disableKey.length > 0) {
      throw new ConfigurationError(`${itemPath}.disable_key is not supported in ${filterPolicyScope} rate_limits`);
    }
    const actions = array(field(policy, 'actions'), `${itemPath}.actions`).map((action, actionIndex) =>
      parseHttpRateLimitAction(action, `${itemPath}.actions[${actionIndex}]`),
    );
    if (actions.length === 0) throw new ConfigurationError(`${itemPath}.actions must contain at least one action`);
    return {
      stage,
      actions,
      ...(applyOnStreamDone ? { applyOnStreamDone: true } : {}),
      ...(disableKey.length === 0 ? {} : { disableKey }),
      ...(hitsAddend === undefined ? {} : { hitsAddend }),
      ...(limit === undefined ? {} : { limit }),
      ...(xRateLimitOption === undefined ? {} : { xRateLimitOption }),
    };
  });
}

function parseHttpLocalRateLimitDescriptors(
  value: unknown,
  path: string,
  defaultTokenBucket: HttpTokenBucketConfig | undefined,
): HttpLocalRateLimitDescriptor[] {
  if (value === undefined) return [];
  const descriptors = array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const descriptor = object(entry, itemPath);
    validateProtoFields(descriptor, itemPath, 'localRateLimitDescriptor');
    const entries = array(field(descriptor, 'entries'), `${itemPath}.entries`).map((rawEntry, entryIndex) => {
      const entryPath = `${itemPath}.entries[${entryIndex}]`;
      const descriptorEntry = object(rawEntry, entryPath);
      validateProtoFields(descriptorEntry, entryPath, 'rateLimitDescriptorEntry');
      return {
        key: requiredString(field(descriptorEntry, 'key'), `${entryPath}.key`),
        value: stringValue(field(descriptorEntry, 'value') ?? '', `${entryPath}.value`),
      };
    });
    if (entries.length === 0) throw new ConfigurationError(`${itemPath}.entries must contain at least one entry`);
    const tokenBucketValue = field(descriptor, 'token_bucket');
    if (tokenBucketValue === undefined) throw new ConfigurationError(`${itemPath}.token_bucket is required`);
    const tokenBucket = parseHttpTokenBucket(tokenBucketValue, `${itemPath}.token_bucket`);
    if (defaultTokenBucket !== undefined && tokenBucket.fillIntervalMs % defaultTokenBucket.fillIntervalMs !== 0) {
      throw new ConfigurationError(`${itemPath}.token_bucket.fill_interval must be a multiple of the filter token_bucket.fill_interval`);
    }
    return {
      entries,
      tokenBucket,
      shadowMode: booleanValue(field(descriptor, 'shadow_mode'), `${itemPath}.shadow_mode`, false),
    };
  });
  const uniqueDescriptors = new Set<string>();
  for (const descriptor of descriptors) {
    const key = JSON.stringify(descriptor.entries);
    if (uniqueDescriptors.has(key)) {
      throw new ConfigurationError(`${path} must not contain duplicate descriptors`);
    }
    uniqueDescriptors.add(key);
  }
  return descriptors;
}

function parseHttpLocalRateLimitConfig(value: unknown, path: string, perRoute = false): HttpLocalRateLimitConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'localRateLimit');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit`);
  }
  const unsupported = [
    'local_cluster_rate_limit',
  ];
  rejectPresentFields(config, path, unsupported, 'cluster-wide local rate-limit behavior');
  const stage = integer(field(config, 'stage') ?? 0, `${path}.stage`, 0, 10);
  const alwaysConsumeDefault = field(config, 'always_consume_default_token_bucket');
  const alwaysConsumeDefaultTokenBucket = alwaysConsumeDefault === undefined
    ? true
    : parseBooleanWrapper(alwaysConsumeDefault, `${path}.always_consume_default_token_bucket`);
  const rateLimitedAsResourceExhausted = booleanValue(
    field(config, 'rate_limited_as_resource_exhausted'),
    `${path}.rate_limited_as_resource_exhausted`,
    false,
  );
  const xRateLimitHeadersValue = field(config, 'enable_x_ratelimit_headers') ?? 'OFF';
  const enableXRateLimitHeaders = typeof xRateLimitHeadersValue === 'number'
    ? xRateLimitHeadersValue === 1
    : xRateLimitHeadersValue === 'DRAFT_VERSION_03';
  if (xRateLimitHeadersValue !== 0 && xRateLimitHeadersValue !== 1
    && xRateLimitHeadersValue !== 'OFF' && xRateLimitHeadersValue !== 'DRAFT_VERSION_03') {
    throw new ConfigurationError(`${path}.enable_x_ratelimit_headers must be OFF or DRAFT_VERSION_03`);
  }
  const tokenBucketValue = field(config, 'token_bucket');
  if (perRoute && tokenBucketValue === undefined) {
    throw new ConfigurationError(`${path}.token_bucket is required for per-route local rate-limit configuration`);
  }
  const filterEnabledValue = field(config, 'filter_enabled');
  const filterEnforcedValue = field(config, 'filter_enforced');
  const requestHeaders = parseHeaderAdditions(
    field(config, 'request_headers_to_add_when_not_enforced'),
    `${path}.request_headers_to_add_when_not_enforced`,
    true,
  );
  const responseHeaders = parseHeaderAdditions(field(config, 'response_headers_to_add'), `${path}.response_headers_to_add`, true);
  if (requestHeaders.length > 10) throw new ConfigurationError(`${path}.request_headers_to_add_when_not_enforced may contain at most 10 headers`);
  if (responseHeaders.length > 10) throw new ConfigurationError(`${path}.response_headers_to_add may contain at most 10 headers`);
  const statPrefix = requiredString(field(config, 'stat_prefix'), `${path}.stat_prefix`);
  if (statPrefix.length === 0) throw new ConfigurationError(`${path}.stat_prefix must not be empty`);
  const tokenBucket = tokenBucketValue === undefined ? undefined : parseHttpTokenBucket(tokenBucketValue, `${path}.token_bucket`);
  const perDownstreamConnection = booleanValue(
    field(config, 'local_rate_limit_per_downstream_connection'),
    `${path}.local_rate_limit_per_downstream_connection`,
    false,
  );
  const descriptors = parseHttpLocalRateLimitDescriptors(
    field(config, 'descriptors'),
    `${path}.descriptors`,
    tokenBucket,
  );
  const rateLimits = parseHttpRateLimitPolicies(field(config, 'rate_limits'), `${path}.rate_limits`, true);
  const maxDynamicDescriptors = field(config, 'max_dynamic_descriptors') === undefined
    ? 20
    : parseUInt32Wrapper(field(config, 'max_dynamic_descriptors'), `${path}.max_dynamic_descriptors`);
  if (maxDynamicDescriptors < 1) throw new ConfigurationError(`${path}.max_dynamic_descriptors must be at least 1`);
  const vhRateLimitsValue = field(config, 'vh_rate_limits') ?? 'OVERRIDE';
  const vhRateLimits = typeof vhRateLimitsValue === 'number'
    ? ({ 0: 'OVERRIDE', 1: 'INCLUDE', 2: 'IGNORE' } as const)[vhRateLimitsValue]
    : vhRateLimitsValue;
  if (vhRateLimits !== 'OVERRIDE' && vhRateLimits !== 'INCLUDE' && vhRateLimits !== 'IGNORE') {
    throw new ConfigurationError(`${path}.vh_rate_limits must be OVERRIDE, INCLUDE, or IGNORE`);
  }
  return {
    statPrefix,
    status: parseHttpLocalRateLimitStatus(field(config, 'status'), `${path}.status`),
    ...(tokenBucket === undefined ? {} : { tokenBucket }),
    descriptors,
    rateLimits,
    stage,
    vhRateLimits,
    alwaysConsumeDefaultTokenBucket,
    rateLimitedAsResourceExhausted,
    enableXRateLimitHeaders,
    maxDynamicDescriptors,
    filterEnabled: filterEnabledValue === undefined
      ? { fractionPerMillion: 0 }
      : parseRuntimeFraction(filterEnabledValue, `${path}.filter_enabled`),
    filterEnforced: filterEnforcedValue === undefined
      ? { fractionPerMillion: 0 }
      : parseRuntimeFraction(filterEnforcedValue, `${path}.filter_enforced`),
    requestHeadersToAddWhenNotEnforced: requestHeaders,
    responseHeadersToAdd: responseHeaders,
    perDownstreamConnection,
    enableRetryAfterHeader: booleanValue(field(config, 'enable_retry_after_header'), `${path}.enable_retry_after_header`, false),
  };
}

function parseRateLimitServiceConfig(value: unknown, path: string): Pick<
  HttpRateLimitConfig,
  'serviceCluster' | 'serviceAuthority' | 'serviceInitialMetadata' | 'serviceMaxReceiveMessageBytes'
> {
  const serviceConfig = object(value, path);
  validateProtoFields(serviceConfig, path, 'rateLimitServiceConfig');
  const versionValue = field(serviceConfig, 'transport_api_version') ?? 'AUTO';
  const version = typeof versionValue === 'number'
    ? ({ 0: 'AUTO', 1: 'V2', 2: 'V3' } as const)[integer(versionValue, `${path}.transport_api_version`, 0, 2)]
    : stringValue(versionValue, `${path}.transport_api_version`);
  if (version !== 'AUTO' && version !== 'V3') {
    throw new ConfigurationError(`${path}.transport_api_version must be AUTO or V3`);
  }
  const grpcPath = `${path}.grpc_service`;
  const grpcService = object(field(serviceConfig, 'grpc_service'), grpcPath);
  validateProtoFields(grpcService, grpcPath, 'grpcService');
  if (oneof(grpcService, grpcPath, ['envoy_grpc', 'google_grpc']) !== 'envoy_grpc') {
    throw new ConfigurationError(`${grpcPath}.google_grpc requires Google gRPC service transport`);
  }
  if (field(grpcService, 'retry_policy') !== undefined) {
    throw new ConfigurationError(`${grpcPath}.retry_policy requires gRPC call retry support`);
  }
  const envoyGrpcPath = `${grpcPath}.envoy_grpc`;
  const envoyGrpc = object(field(grpcService, 'envoy_grpc'), envoyGrpcPath);
  validateProtoFields(envoyGrpc, envoyGrpcPath, 'envoyGrpc');
  if (field(envoyGrpc, 'retry_policy') !== undefined) {
    throw new ConfigurationError(`${envoyGrpcPath}.retry_policy is only supported for long-lived xDS gRPC streams`);
  }
  const serviceCluster = requiredString(field(envoyGrpc, 'cluster_name'), `${envoyGrpcPath}.cluster_name`);
  if (serviceCluster.length === 0) throw new ConfigurationError(`${envoyGrpcPath}.cluster_name must be non-empty`);
  const authorityValue = field(envoyGrpc, 'authority');
  const timeoutValue = field(grpcService, 'timeout');
  if (timeoutValue !== undefined) parseDuration(timeoutValue, `${grpcPath}.timeout`, 0);
  const maxReceiveValue = field(envoyGrpc, 'max_receive_message_length');
  return {
    serviceCluster,
    ...(authorityValue === undefined ? {} : { serviceAuthority: stringValue(authorityValue, `${envoyGrpcPath}.authority`) }),
    serviceInitialMetadata: parseExtAuthzHeaderValues(
      field(grpcService, 'initial_metadata'),
      `${grpcPath}.initial_metadata`,
    ).map((header) => ({ ...header, appendAction: 'APPEND_IF_EXISTS_OR_ADD' })),
    ...(maxReceiveValue === undefined
      ? {}
      : { serviceMaxReceiveMessageBytes: parseUInt32Wrapper(maxReceiveValue, `${envoyGrpcPath}.max_receive_message_length`) }),
  };
}

function parseHttpRateLimitConfig(value: unknown, path: string): HttpRateLimitConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'rateLimitFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.ratelimit.v3.RateLimit') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.ratelimit.v3.RateLimit`);
  }
  const domain = requiredString(field(config, 'domain'), `${path}.domain`);
  if (domain.length === 0) throw new ConfigurationError(`${path}.domain must be non-empty`);
  const stage = integer(field(config, 'stage') ?? 0, `${path}.stage`, 0, 10);
  const requestTypeValue = stringValue(field(config, 'request_type') ?? 'both', `${path}.request_type`).toLowerCase();
  if (requestTypeValue !== '' && requestTypeValue !== 'internal' && requestTypeValue !== 'external' && requestTypeValue !== 'both') {
    throw new ConfigurationError(`${path}.request_type must be internal, external, or both`);
  }
  const servicePath = `${path}.rate_limit_service`;
  const service = parseRateLimitServiceConfig(field(config, 'rate_limit_service'), servicePath);
  const timeoutMs = parseDuration(
    field(config, 'timeout'),
    `${path}.timeout`,
    20,
  );
  const xRateLimitValue = field(config, 'enable_x_ratelimit_headers') ?? 'OFF';
  const xRateLimitNames = ['OFF', 'DRAFT_VERSION_03'];
  const xRateLimitIndex = typeof xRateLimitValue === 'number'
    ? integer(xRateLimitValue, `${path}.enable_x_ratelimit_headers`, 0, 1)
    : xRateLimitNames.indexOf(stringValue(xRateLimitValue, `${path}.enable_x_ratelimit_headers`));
  if (xRateLimitIndex < 0 || xRateLimitIndex > 1) {
    throw new ConfigurationError(`${path}.enable_x_ratelimit_headers must be OFF or DRAFT_VERSION_03`);
  }
  const rateLimits = parseHttpRateLimitPolicies(field(config, 'rate_limits'), `${path}.rate_limits`, true, true);
  for (let index = 0; index < rateLimits.length; index += 1) {
    const policy = rateLimits[index]!;
    if (policy.actions.some((action) => action.kind === 'dynamic_metadata')) {
      throw new ConfigurationError(`${path}.rate_limits[${index}] does not support the dynamic_metadata action`);
    }
  }
  const responseHeadersToAdd = parseHeaderAdditions(field(config, 'response_headers_to_add'), `${path}.response_headers_to_add`, true);
  if (responseHeadersToAdd.length > 10) throw new ConfigurationError(`${path}.response_headers_to_add may contain at most 10 headers`);
  const statusOnError = parseHttpResponseStatusCode(field(config, 'status_on_error'), `${path}.status_on_error`, 500);
  const metadataNamespaceValue = stringValue(
    field(config, 'metadata_namespace') ?? 'envoy.filters.http.ratelimit',
    `${path}.metadata_namespace`,
  );
  return {
    domain,
    stage,
    requestType: requestTypeValue === 'internal' ? 'INTERNAL' : requestTypeValue === 'external' ? 'EXTERNAL' : 'BOTH',
    timeoutMs,
    failureModeDeny: booleanValue(field(config, 'failure_mode_deny'), `${path}.failure_mode_deny`, false),
    ...(field(config, 'failure_mode_deny_percent') === undefined
      ? {}
      : { failureModeDenyPercent: parseRuntimeFraction(field(config, 'failure_mode_deny_percent'), `${path}.failure_mode_deny_percent`) }),
    rateLimitedAsResourceExhausted: booleanValue(
      field(config, 'rate_limited_as_resource_exhausted'),
      `${path}.rate_limited_as_resource_exhausted`,
      false,
    ),
    ...service,
    enableXRateLimitHeaders: xRateLimitIndex === 1,
    disableXEnvoyRateLimitedHeader: booleanValue(
      field(config, 'disable_x_envoy_ratelimited_header'),
      `${path}.disable_x_envoy_ratelimited_header`,
      false,
    ),
    rateLimitedStatus: parseHttpLocalRateLimitStatus(field(config, 'rate_limited_status'), `${path}.rate_limited_status`),
    responseHeadersToAdd,
    statusOnError,
    statPrefix: stringValue(field(config, 'stat_prefix') ?? '', `${path}.stat_prefix`),
    ...(field(config, 'filter_enabled') === undefined
      ? {}
      : { filterEnabled: parseRuntimeFraction(field(config, 'filter_enabled'), `${path}.filter_enabled`) }),
    ...(field(config, 'filter_enforced') === undefined
      ? {}
      : { filterEnforced: parseRuntimeFraction(field(config, 'filter_enforced'), `${path}.filter_enforced`) }),
    rateLimits,
    metadataNamespace: metadataNamespaceValue === '' ? 'envoy.filters.http.ratelimit' : metadataNamespaceValue,
    enableRetryAfterHeader: booleanValue(field(config, 'enable_retry_after_header'), `${path}.enable_retry_after_header`, false),
  };
}

function parseCorsPolicyAny(value: unknown, path: string): CorsPolicy {
  const any = object(value, path);
  const typeUrl = field(any, '@type') ?? field(any, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.cors.v3.CorsPolicy') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.cors.v3.CorsPolicy`);
  }
  return parseCorsPolicy(any, path, 'corsPolicy');
}

function validateCorsHttpFilterConfig(value: unknown, path: string): void {
  const config = object(value, path);
  validateProtoFields(config, path, 'corsFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.cors.v3.Cors') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.cors.v3.Cors`);
  }
}

function parseHttpHealthCheckConfig(value: unknown, path: string): HttpHealthCheckConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'healthCheckFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.health_check.v3.HealthCheck') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.health_check.v3.HealthCheck`);
  }
  const passThroughValue = field(config, 'pass_through_mode');
  if (passThroughValue === undefined) {
    throw new ConfigurationError(`${path}.pass_through_mode is required`);
  }
  const passThroughMode = parseBooleanWrapper(passThroughValue, `${path}.pass_through_mode`);
  const cacheTimeMs = parseDuration(field(config, 'cache_time'), `${path}.cache_time`, 0);
  if (!passThroughMode && cacheTimeMs > 0) {
    throw new ConfigurationError(`${path}.cache_time requires pass_through_mode to be true`);
  }
  const clusterPercentagesValue = field(config, 'cluster_min_healthy_percentages');
  const clusterMinHealthyPercentages = clusterPercentagesValue === undefined
    ? []
    : Object.entries(object(clusterPercentagesValue, `${path}.cluster_min_healthy_percentages`)).map(([name, value]) => {
      const percentagePath = `${path}.cluster_min_healthy_percentages.${name}`;
      const percentage = object(value, percentagePath);
      validateProtoFields(percentage, percentagePath, 'percent');
      const rawValue = field(percentage, 'value') ?? 0;
      if (typeof rawValue !== 'number' || !Number.isFinite(rawValue) || rawValue < 0 || rawValue > 100) {
        throw new ConfigurationError(`${percentagePath}.value must be a percentage from 0 through 100`);
      }
      return { name, percentage: rawValue };
    });
  const headers = parseHeaderMatches(field(config, 'headers'), `${path}.headers`);
  return { passThroughMode, cacheTimeMs, clusterMinHealthyPercentages, headers };
}

function parseCredentialInjectorConfig(value: unknown, path: string): CredentialInjectorConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'credentialInjector');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.credential_injector.v3.CredentialInjector') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.credential_injector.v3.CredentialInjector`);
  }
  const credentialPath = `${path}.credential`;
  const credentialExtension = object(field(config, 'credential'), credentialPath);
  validateProtoFields(credentialExtension, credentialPath, 'typedExtensionConfig');
  const extensionConfigPath = `${credentialPath}.typed_config`;
  const extensionConfig = object(field(credentialExtension, 'typed_config'), extensionConfigPath);
  const extensionTypeUrl = field(extensionConfig, '@type') ?? field(extensionConfig, 'type_url');
  if (typeof extensionTypeUrl !== 'string'
    || extensionTypeUrl.split('/').at(-1) !== 'envoy.extensions.http.injected_credentials.generic.v3.Generic') {
    throw new ConfigurationError(`${extensionConfigPath} must identify envoy.extensions.http.injected_credentials.generic.v3.Generic`);
  }
  validateProtoFields(extensionConfig, extensionConfigPath, 'genericInjectedCredential');
  const headerValue = field(extensionConfig, 'header');
  const headerName = headerValue === undefined || headerValue === ''
    ? 'authorization'
    : requiredString(headerValue, `${extensionConfigPath}.header`).toLowerCase();
  if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(headerName)) {
    throw new ConfigurationError(`${extensionConfigPath}.header must be a valid HTTP header name`);
  }
  const headerValuePrefixValue = field(extensionConfig, 'header_value_prefix');
  const headerValuePrefix = headerValuePrefixValue === undefined
    ? ''
    : stringValue(headerValuePrefixValue, `${extensionConfigPath}.header_value_prefix`);
  if (/[\u0000-\u0008\u000a-\u001f\u007f]/u.test(headerValuePrefix)) {
    throw new ConfigurationError(`${extensionConfigPath}.header_value_prefix must be a valid HTTP header value`);
  }
  const secret = parseSdsSecretReference(field(extensionConfig, 'credential'), `${extensionConfigPath}.credential`);
  return {
    overwrite: booleanValue(field(config, 'overwrite'), `${path}.overwrite`, false),
    allowRequestWithoutCredential: booleanValue(
      field(config, 'allow_request_without_credential'),
      `${path}.allow_request_without_credential`,
      false,
    ),
    credential: { secret, headerName, headerValuePrefix },
  };
}

function parseHeaderToMetadataValue(value: unknown, path: string): HeaderToMetadataValue {
  const pair = object(value, path);
  validateProtoFields(pair, path, 'headerToMetadataKeyValuePair');
  const key = requiredString(field(pair, 'key'), `${path}.key`);
  if (key.length === 0) throw new ConfigurationError(`${path}.key must not be empty`);
  const metadataNamespaceValue = field(pair, 'metadata_namespace');
  const valueValue = field(pair, 'value');
  const configuredValue = valueValue === undefined ? undefined : stringValue(valueValue, `${path}.value`);
  const rewriteValue = field(pair, 'regex_value_rewrite');
  const regexValueRewrite = rewriteValue === undefined ? undefined : parseRegexRewrite(rewriteValue, `${path}.regex_value_rewrite`);
  if (configuredValue !== undefined && configuredValue.length > 0 && regexValueRewrite !== undefined) {
    throw new ConfigurationError(`${path} may not specify both value and regex_value_rewrite`);
  }
  const types = ['STRING', 'NUMBER', 'PROTOBUF_VALUE'] as const;
  const rawType = field(pair, 'type') ?? 'STRING';
  const typeIndex = typeof rawType === 'number'
    ? integer(rawType, `${path}.type`, 0, types.length - 1)
    : types.indexOf(stringValue(rawType, `${path}.type`) as (typeof types)[number]);
  if (typeIndex < 0) throw new ConfigurationError(`${path}.type must be STRING, NUMBER, or PROTOBUF_VALUE`);
  const encodings = ['NONE', 'BASE64'] as const;
  const rawEncoding = field(pair, 'encode') ?? 'NONE';
  const encodingIndex = typeof rawEncoding === 'number'
    ? integer(rawEncoding, `${path}.encode`, 0, encodings.length - 1)
    : encodings.indexOf(stringValue(rawEncoding, `${path}.encode`) as (typeof encodings)[number]);
  if (encodingIndex < 0) throw new ConfigurationError(`${path}.encode must be NONE or BASE64`);
  return {
    ...(metadataNamespaceValue === undefined ? {} : { metadataNamespace: stringValue(metadataNamespaceValue, `${path}.metadata_namespace`) }),
    key,
    ...(configuredValue === undefined ? {} : { value: configuredValue }),
    ...(regexValueRewrite === undefined ? {} : { regexValueRewrite }),
    type: types[typeIndex],
    encode: encodings[encodingIndex],
  };
}

function parseHeaderToMetadataRule(value: unknown, path: string): HeaderToMetadataRule {
  const rule = object(value, path);
  validateProtoFields(rule, path, 'headerToMetadataRule');
  const headerValue = field(rule, 'header');
  const cookieValue = field(rule, 'cookie');
  if ((headerValue === undefined) === (cookieValue === undefined)) {
    throw new ConfigurationError(`${path} must specify exactly one of header or cookie`);
  }
  const header = headerValue === undefined ? undefined : requiredString(headerValue, `${path}.header`).toLowerCase();
  const cookie = cookieValue === undefined ? undefined : requiredString(cookieValue, `${path}.cookie`);
  if (header !== undefined && !/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(header)) {
    throw new ConfigurationError(`${path}.header must be a valid HTTP header name`);
  }
  if (cookie !== undefined && (cookie.length === 0 || /[=;\s]/.test(cookie))) {
    throw new ConfigurationError(`${path}.cookie must be a cookie name`);
  }
  const presentValue = field(rule, 'on_header_present');
  const missingValue = field(rule, 'on_header_missing');
  if (presentValue === undefined && missingValue === undefined) {
    throw new ConfigurationError(`${path} must specify on_header_present or on_header_missing`);
  }
  const onHeaderPresent = presentValue === undefined ? undefined : parseHeaderToMetadataValue(presentValue, `${path}.on_header_present`);
  const onHeaderMissing = missingValue === undefined ? undefined : parseHeaderToMetadataValue(missingValue, `${path}.on_header_missing`);
  if (onHeaderMissing !== undefined && (onHeaderMissing.value ?? '').length === 0) {
    throw new ConfigurationError(`${path}.on_header_missing.value must be non-empty`);
  }
  const remove = booleanValue(field(rule, 'remove'), `${path}.remove`, false);
  if (cookie !== undefined && remove) throw new ConfigurationError(`${path}.remove is not supported for cookies`);
  return {
    ...(header === undefined ? {} : { header }),
    ...(cookie === undefined ? {} : { cookie }),
    ...(onHeaderPresent === undefined ? {} : { onHeaderPresent }),
    ...(onHeaderMissing === undefined ? {} : { onHeaderMissing }),
    remove,
  };
}

function parseHeaderToMetadataConfig(value: unknown, path: string): HeaderToMetadataConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'headerToMetadataFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.header_to_metadata.v3.Config') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.header_to_metadata.v3.Config`);
  }
  const requestRules = field(config, 'request_rules');
  const responseRules = field(config, 'response_rules');
  const statPrefix = field(config, 'stat_prefix');
  return {
    requestRules: requestRules === undefined
      ? []
      : array(requestRules, `${path}.request_rules`).map((rule, index) =>
        parseHeaderToMetadataRule(rule, `${path}.request_rules[${index}]`)),
    responseRules: responseRules === undefined
      ? []
      : array(responseRules, `${path}.response_rules`).map((rule, index) =>
        parseHeaderToMetadataRule(rule, `${path}.response_rules[${index}]`)),
    ...(statPrefix === undefined ? {} : { statPrefix: stringValue(statPrefix, `${path}.stat_prefix`) }),
  };
}

function parseJsonToMetadataKeyValue(value: unknown, path: string): JsonToMetadataKeyValue {
  const pair = object(value, path);
  validateProtoFields(pair, path, 'jsonToMetadataKeyValuePair');
  const rawType = field(pair, 'type') ?? 'PROTOBUF_VALUE';
  const types = ['PROTOBUF_VALUE', 'STRING', 'NUMBER'] as const;
  const typeIndex = typeof rawType === 'number'
    ? integer(rawType, `${path}.type`, 0, types.length - 1)
    : types.indexOf(stringValue(rawType, `${path}.type`) as (typeof types)[number]);
  if (typeIndex < 0) throw new ConfigurationError(`${path}.type must be PROTOBUF_VALUE, STRING, or NUMBER`);
  const configuredValue = field(pair, 'value');
  const key = requiredString(field(pair, 'key'), `${path}.key`);
  if (key.length === 0) throw new ConfigurationError(`${path}.key must not be empty`);
  return {
    ...(field(pair, 'metadata_namespace') === undefined
      ? {}
      : { metadataNamespace: stringValue(field(pair, 'metadata_namespace'), `${path}.metadata_namespace`) }),
    key,
    ...(configuredValue === undefined ? {} : { value: configuredValue }),
    type: types[typeIndex],
    preserveExistingMetadataValue: booleanValue(
      field(pair, 'preserve_existing_metadata_value'),
      `${path}.preserve_existing_metadata_value`,
      false,
    ),
  };
}

function parseJsonToMetadataRule(value: unknown, path: string): JsonToMetadataRule {
  const rule = object(value, path);
  validateProtoFields(rule, path, 'jsonToMetadataRule');
  const selectors = array(field(rule, 'selectors'), `${path}.selectors`).map((selectorValue, index) => {
    const selectorPath = `${path}.selectors[${index}]`;
    const selector = object(selectorValue, selectorPath);
    validateProtoFields(selector, selectorPath, 'jsonToMetadataSelector');
    const key = requiredString(field(selector, 'key'), `${selectorPath}.key`);
    if (key.length === 0) throw new ConfigurationError(`${selectorPath}.key must not be empty`);
    return key;
  });
  if (selectors.length === 0) throw new ConfigurationError(`${path}.selectors must contain at least one key`);
  const onPresentValue = field(rule, 'on_present');
  const onMissingValue = field(rule, 'on_missing');
  const onErrorValue = field(rule, 'on_error');
  if (onPresentValue === undefined && onMissingValue === undefined) {
    throw new ConfigurationError(`${path} must specify on_present or on_missing`);
  }
  const parseRequiredValue = (pairValue: unknown, pairPath: string, mode: 'on_missing' | 'on_error') => {
    const pair = object(pairValue, pairPath);
    if (field(pair, 'value') === undefined) {
      throw new ConfigurationError(`${pairPath}.value is required for ${mode}`);
    }
    return parseJsonToMetadataKeyValue(pair, pairPath);
  };
  return {
    selectors,
    ...(onPresentValue === undefined
      ? {}
      : { onPresent: parseJsonToMetadataKeyValue(onPresentValue, `${path}.on_present`) }),
    ...(onMissingValue === undefined
      ? {}
      : { onMissing: parseRequiredValue(onMissingValue, `${path}.on_missing`, 'on_missing') }),
    ...(onErrorValue === undefined
      ? {}
      : { onError: parseRequiredValue(onErrorValue, `${path}.on_error`, 'on_error') }),
  };
}

function parseJsonToMetadataMatchRules(value: unknown, path: string): JsonToMetadataMatchRules {
  const config = object(value, path);
  validateProtoFields(config, path, 'jsonToMetadataMatchRules');
  const configuredContentTypes = field(config, 'allow_content_types');
  const configuredAllowContentTypes = configuredContentTypes === undefined
    ? ['application/json']
    : array(configuredContentTypes, `${path}.allow_content_types`).map((contentType, index) =>
      requiredString(contentType, `${path}.allow_content_types[${index}]`));
  const allowContentTypes = configuredAllowContentTypes.length === 0
    ? ['application/json']
    : configuredAllowContentTypes;
  if (allowContentTypes.some((contentType) => contentType.length === 0)) {
    throw new ConfigurationError(`${path}.allow_content_types entries must not be empty`);
  }
  const rules = field(config, 'rules') === undefined
    ? []
    : array(field(config, 'rules'), `${path}.rules`).map((rule, index) =>
      parseJsonToMetadataRule(rule, `${path}.rules[${index}]`));
  if (rules.length === 0) throw new ConfigurationError(`${path}.rules must contain at least one rule`);
  const contentTypesRegexValue = field(config, 'allow_content_types_regex');
  return {
    rules,
    allowContentTypes,
    ...(contentTypesRegexValue === undefined
      ? {}
      : { allowContentTypesRegex: parseRegexMatcher(contentTypesRegexValue, `${path}.allow_content_types_regex`) }),
    allowEmptyContentType: booleanValue(field(config, 'allow_empty_content_type'), `${path}.allow_empty_content_type`, false),
  };
}

function parseJsonToMetadataConfig(value: unknown, path: string): JsonToMetadataConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'jsonToMetadataFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata`);
  }
  const requestRules = field(config, 'request_rules');
  const responseRules = field(config, 'response_rules');
  if (requestRules === undefined && responseRules === undefined) {
    throw new ConfigurationError(`${path} must specify request_rules or response_rules`);
  }
  return {
    ...(requestRules === undefined
      ? {}
      : { requestRules: parseJsonToMetadataMatchRules(requestRules, `${path}.request_rules`) }),
    ...(responseRules === undefined
      ? {}
      : { responseRules: parseJsonToMetadataMatchRules(responseRules, `${path}.response_rules`) }),
  };
}

function parseJsonToMetadataPerRouteConfig(value: unknown, path: string): JsonToMetadataPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.json_to_metadata');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a JSON-to-Metadata per-route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nestedConfig = field(config, 'config');
    if (nestedConfig === undefined) {
      throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    }
    return { disabled: false, config: parseJsonToMetadataConfig(nestedConfig, `${configPath}.config`) };
  }
  return { disabled: false, config: parseJsonToMetadataConfig(config, configPath) };
}

function parseBasicAuthDataSource(value: unknown, path: string): TlsDataSource {
  const source = object(value, path);
  validateProtoFields(source, path, 'dataSource');
  rejectPresentFields(source, path, ['watched_directory'], 'file-watch support');
  const selected = oneof(source, path, ['filename', 'inline_bytes', 'inline_string', 'environment_variable']);
  if (selected === 'environment_variable') {
    const name = requiredString(field(source, selected), `${path}.environment_variable`);
    if (name.length === 0) throw new ConfigurationError(`${path}.environment_variable must be non-empty`);
    return { kind: 'environment_variable', name };
  }
  if (selected === 'filename') {
    const filePath = requiredString(field(source, selected), `${path}.filename`);
    if (filePath.length === 0) throw new ConfigurationError(`${path}.filename must be non-empty`);
    return { kind: 'filename', path: filePath };
  }
  const contents = selected === 'inline_bytes'
    ? decodeBase64(field(source, selected), `${path}.inline_bytes`)
    : Buffer.from(stringValue(field(source, selected), `${path}.inline_string`), 'utf8');
  try {
    parseBasicAuthUsers(contents);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ConfigurationError(`${path} is invalid: ${detail}`);
  }
  return { kind: 'inline', value: contents };
}

function parseBasicAuthHeaderName(value: unknown, path: string): string {
  if (value === undefined) return '';
  const name = stringValue(value, path).toLowerCase();
  if (name !== '' && !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) {
    throw new ConfigurationError(`${path} must be an HTTP header name`);
  }
  return name;
}

function parseBasicAuthConfig(value: unknown, path: string, metadataNamespace: string): BasicAuthConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'basicAuthFilterConfig');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.basic_auth.v3.BasicAuth') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.basic_auth.v3.BasicAuth`);
  }
  const usersValue = field(config, 'users');
  if (usersValue === undefined) throw new ConfigurationError(`${path}.users is required`);
  const realm = stringValue(field(config, 'realm') ?? '', `${path}.realm`);
  if (/[\x00-\x1f\x7f]/.test(realm)) {
    throw new ConfigurationError(`${path}.realm must not contain control characters`);
  }
  return {
    users: parseBasicAuthDataSource(usersValue, `${path}.users`),
    forwardUsernameHeader: parseBasicAuthHeaderName(field(config, 'forward_username_header'), `${path}.forward_username_header`),
    authenticationHeader: parseBasicAuthHeaderName(field(config, 'authentication_header'), `${path}.authentication_header`),
    allowMissing: booleanValue(field(config, 'allow_missing'), `${path}.allow_missing`, false),
    emitDynamicMetadata: booleanValue(field(config, 'emit_dynamic_metadata'), `${path}.emit_dynamic_metadata`, false),
    realm,
    metadataNamespace,
  };
}

function parseBasicAuthPerRouteMessage(value: unknown, path: string): { users: TlsDataSource; realm: string } {
  const config = object(value, path);
  validateProtoFields(config, path, 'basicAuthPerRoute');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute`);
  }
  const usersValue = field(config, 'users');
  if (usersValue === undefined) throw new ConfigurationError(`${path}.users is required`);
  const realm = stringValue(field(config, 'realm') ?? '', `${path}.realm`);
  if (/[\x00-\x1f\x7f]/.test(realm)) {
    throw new ConfigurationError(`${path}.realm must not contain control characters`);
  }
  return { users: parseBasicAuthDataSource(usersValue, `${path}.users`), realm };
}

function parseBasicAuthPerRouteConfig(value: unknown, path: string): BasicAuthPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.basic_auth');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a Basic Auth per-route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return { disabled: false, config: parseBasicAuthPerRouteMessage(nested, `${configPath}.config`) };
  }
  return { disabled: false, config: parseBasicAuthPerRouteMessage(config, configPath) };
}

function parseApiKeyAuthHeaderName(value: unknown, path: string, lowercase: boolean): string {
  const name = value === undefined ? '' : stringValue(value, path);
  if (Buffer.byteLength(name, 'utf8') > 1024) {
    throw new ConfigurationError(`${path} must be no longer than 1024 bytes`);
  }
  if (name !== '' && !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) {
    throw new ConfigurationError(`${path} must be an HTTP header name`);
  }
  return lowercase ? name.toLowerCase() : name;
}

function parseApiKeyAuthString(value: string, path: string): string {
  try {
    encodeURIComponent(value);
  } catch {
    throw new ConfigurationError(`${path} must be valid UTF-8`);
  }
  return value;
}

function parseApiKeyAuthForwarding(value: unknown, path: string): ApiKeyAuthForwarding {
  const forwarding = object(value, path);
  validateProtoFields(forwarding, path, 'apiKeyAuthForwarding');
  return {
    header: parseApiKeyAuthHeaderName(field(forwarding, 'header'), `${path}.header`, true),
    hideCredentials: booleanValue(field(forwarding, 'hide_credentials'), `${path}.hide_credentials`, false),
  };
}

function parseApiKeyAuthConfigMessage(
  value: unknown,
  path: string,
  typeName: 'ApiKeyAuth' | 'ApiKeyAuthPerRoute',
): ApiKeyAuthConfig {
  const config = object(value, path);
  const schema = typeName === 'ApiKeyAuth' ? 'apiKeyAuthFilterConfig' : 'apiKeyAuthPerRoute';
  validateProtoFields(config, path, schema);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  const fullTypeName = `envoy.extensions.filters.http.api_key_auth.v3.${typeName}`;
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== fullTypeName) {
    throw new ConfigurationError(`${path} must identify ${fullTypeName}`);
  }

  const credentials = array(field(config, 'credentials') ?? [], `${path}.credentials`).map((entry, index) => {
    const credentialPath = `${path}.credentials[${index}]`;
    const credential = object(entry, credentialPath);
    validateProtoFields(credential, credentialPath, 'apiKeyAuthCredential');
    return {
      key: parseApiKeyAuthString(requiredString(field(credential, 'key'), `${credentialPath}.key`), `${credentialPath}.key`),
      client: parseApiKeyAuthString(requiredString(field(credential, 'client'), `${credentialPath}.client`), `${credentialPath}.client`),
    };
  });
  const credentialKeys = new Set<string>();
  for (const credential of credentials) {
    if (credentialKeys.has(credential.key)) {
      throw new ConfigurationError(`${path}.credentials must use unique keys`);
    }
    credentialKeys.add(credential.key);
  }

  const keySources = array(field(config, 'key_sources') ?? [], `${path}.key_sources`).map((entry, index) => {
    const sourcePath = `${path}.key_sources[${index}]`;
    const source = object(entry, sourcePath);
    validateProtoFields(source, sourcePath, 'apiKeyAuthKeySource');
    const header = parseApiKeyAuthHeaderName(field(source, 'header'), `${sourcePath}.header`, true);
    const queryValue = field(source, 'query');
    const query = queryValue === undefined
      ? ''
      : parseApiKeyAuthString(stringValue(queryValue, `${sourcePath}.query`), `${sourcePath}.query`);
    if (Buffer.byteLength(query, 'utf8') > 1024) {
      throw new ConfigurationError(`${sourcePath}.query must be no longer than 1024 bytes`);
    }
    const cookie = parseApiKeyAuthHeaderName(field(source, 'cookie'), `${sourcePath}.cookie`, false);
    if (header === '' && query === '' && cookie === '') {
      throw new ConfigurationError(`${sourcePath} must configure a header, query, or cookie key source`);
    }
    return { header, query, cookie };
  });

  const forwardingValue = field(config, 'forwarding') ?? undefined;
  return {
    credentials,
    keySources,
    ...(forwardingValue === undefined
      ? {}
      : { forwarding: parseApiKeyAuthForwarding(forwardingValue, `${path}.forwarding`) }),
  };
}

function parseApiKeyAuthConfig(value: unknown, path: string): ApiKeyAuthConfig {
  return parseApiKeyAuthConfigMessage(value, path, 'ApiKeyAuth');
}

function parseApiKeyAuthPerRouteMessage(
  value: unknown,
  path: string,
): ApiKeyAuthPerRouteConfig & { disabled: false } {
  const config = parseApiKeyAuthConfigMessage(value, path, 'ApiKeyAuthPerRoute');
  const raw = object(value, path);
  const allowedClients = array(field(raw, 'allowed_clients') ?? [], `${path}.allowed_clients`).map((client, index) =>
    parseApiKeyAuthString(stringValue(client, `${path}.allowed_clients[${index}]`), `${path}.allowed_clients[${index}]`));
  return { disabled: false, config: { ...config, allowedClients } };
}

function parseApiKeyAuthPerRouteConfig(value: unknown, path: string): ApiKeyAuthPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.api_key_auth');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify an API Key Auth per-route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseApiKeyAuthPerRouteMessage(nested, `${configPath}.config`);
  }
  return parseApiKeyAuthPerRouteMessage(config, configPath);
}

function parseExtAuthzBufferSettings(value: unknown, path: string): ExtAuthzBufferSettings {
  const settings = object(value, path);
  validateProtoFields(settings, path, 'extAuthzBufferSettings');
  return {
    maxRequestBytes: integer(field(settings, 'max_request_bytes'), `${path}.max_request_bytes`, 1, 4_294_967_295),
    allowPartialMessage: booleanValue(field(settings, 'allow_partial_message'), `${path}.allow_partial_message`, false),
    packAsBytes: booleanValue(field(settings, 'pack_as_bytes'), `${path}.pack_as_bytes`, false),
  };
}

function parseExtAuthzListMatcher(value: unknown, path: string): HeaderKeyMatcher[] {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'listStringMatcher');
  return array(field(matcher, 'patterns') ?? [], `${path}.patterns`)
    .map((pattern, index) => parseHeaderKeyMatcher(pattern, `${path}.patterns[${index}]`));
}

function parseExtAuthzHeaderValues(value: unknown, path: string): HeaderAddition[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const header = object(entry, itemPath);
    validateProtoFields(header, itemPath, 'headerValue');
    const name = requiredString(field(header, 'key'), `${itemPath}.key`).toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) {
      throw new ConfigurationError(`${itemPath}.key must be an HTTP header name`);
    }
    const textValue = field(header, 'value');
    const rawValue = field(header, 'raw_value');
    if (textValue !== undefined && rawValue !== undefined) {
      throw new ConfigurationError(`${itemPath} must use one value representation`);
    }
    const headerValue = textValue === undefined
      ? rawValue === undefined ? '' : decodeBase64(rawValue, `${itemPath}.raw_value`).toString('latin1')
      : stringValue(textValue, `${itemPath}.value`);
    if (/[\x00-\x08\x0a-\x1f\x7f]/.test(headerValue)) {
      throw new ConfigurationError(`${itemPath}.value contains an invalid HTTP header byte`);
    }
    return { name, value: headerValue, appendAction: 'OVERWRITE_IF_EXISTS_OR_ADD', keepEmptyValue: true };
  });
}

function parseExtAuthzHttpUri(value: unknown, path: string): Pick<Extract<ExtAuthzServiceConfig, { kind: 'http' }>, 'cluster' | 'scheme' | 'authority' | 'timeoutMs'> {
  const httpUri = object(value, path);
  validateProtoFields(httpUri, path, 'httpUri');
  const uriValue = requiredString(field(httpUri, 'uri'), `${path}.uri`);
  let uri: URL;
  try {
    uri = new URL(uriValue);
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'invalid URI';
    throw new ConfigurationError(`${path}.uri is invalid: ${detail}`);
  }
  if ((uri.protocol !== 'http:' && uri.protocol !== 'https:') || uri.host === '' || uri.username !== '' || uri.password !== '' || uri.hash !== '') {
    throw new ConfigurationError(`${path}.uri must be an HTTP or HTTPS URI without credentials or a fragment`);
  }
  const cluster = requiredString(field(httpUri, 'cluster'), `${path}.cluster`);
  if (cluster === '') throw new ConfigurationError(`${path}.cluster must be non-empty`);
  const timeoutMs = parseDuration(field(httpUri, 'timeout'), `${path}.timeout`, 200);
  if (timeoutMs <= 0) throw new ConfigurationError(`${path}.timeout must be positive`);
  return { cluster, scheme: uri.protocol === 'https:' ? 'https' : 'http', authority: uri.host, timeoutMs };
}

function parseExtAuthzHttpService(value: unknown, path: string): Extract<ExtAuthzServiceConfig, { kind: 'http' }> {
  const service = object(value, path);
  validateProtoFields(service, path, 'extAuthzHttpService');
  const serverUriValue = field(service, 'server_uri');
  if (serverUriValue === undefined) throw new ConfigurationError(`${path}.server_uri is required`);
  const serverUri = parseExtAuthzHttpUri(serverUriValue, `${path}.server_uri`);
  const pathPrefix = stringValue(field(service, 'path_prefix') ?? '', `${path}.path_prefix`);
  const pathOverrideValue = field(service, 'path_override');
  const pathOverride = pathOverrideValue === undefined ? undefined : requiredString(pathOverrideValue, `${path}.path_override`);
  if (pathPrefix !== '' && !pathPrefix.startsWith('/')) {
    throw new ConfigurationError(`${path}.path_prefix must start with /`);
  }
  if (pathPrefix !== '' && pathOverride !== undefined) {
    throw new ConfigurationError(`${path} must use only one of path_prefix or path_override`);
  }
  if (pathOverride !== undefined && (!pathOverride.startsWith('/') || pathOverride.includes('#'))) {
    throw new ConfigurationError(`${path}.path_override must be an absolute request path`);
  }
  const requestValue = field(service, 'authorization_request');
  let allowedHeaders: HeaderKeyMatcher[] | undefined;
  let headersToAdd: HeaderAddition[] = [];
  if (requestValue !== undefined) {
    const request = object(requestValue, `${path}.authorization_request`);
    validateProtoFields(request, `${path}.authorization_request`, 'extAuthzAuthorizationRequest');
    const allowedValue = field(request, 'allowed_headers');
    if (allowedValue !== undefined) allowedHeaders = parseExtAuthzListMatcher(allowedValue, `${path}.authorization_request.allowed_headers`);
    headersToAdd = parseExtAuthzHeaderValues(field(request, 'headers_to_add'), `${path}.authorization_request.headers_to_add`);
  }
  const responseValue = field(service, 'authorization_response');
  const responseHeaders: ExtAuthzHeaderPolicy = {};
  if (responseValue !== undefined) {
    const response = object(responseValue, `${path}.authorization_response`);
    validateProtoFields(response, `${path}.authorization_response`, 'extAuthzAuthorizationResponse');
    for (const [fieldName, propertyName] of [
      ['allowed_upstream_headers', 'allowedUpstreamHeaders'],
      ['allowed_upstream_headers_to_append', 'allowedUpstreamHeadersToAppend'],
      ['allowed_client_headers', 'allowedClientHeaders'],
      ['allowed_client_headers_on_success', 'allowedClientHeadersOnSuccess'],
      ['dynamic_metadata_from_headers', 'dynamicMetadataFromHeaders'],
    ] as const) {
      const matcherValue = field(response, fieldName);
      if (matcherValue !== undefined) responseHeaders[propertyName] = parseExtAuthzListMatcher(matcherValue, `${path}.authorization_response.${fieldName}`);
    }
  }
  if (field(service, 'retry_policy') !== undefined) {
    throw new ConfigurationError(`${path}.retry_policy requires ext_authz retry behavior`);
  }
  return {
    kind: 'http',
    ...serverUri,
    pathPrefix,
    ...(pathOverride === undefined ? {} : { pathOverride }),
    ...(allowedHeaders === undefined ? {} : { allowedHeaders }),
    headersToAdd,
    responseHeaders,
  };
}

function parseExtAuthzGrpcService(value: unknown, path: string): Extract<ExtAuthzServiceConfig, { kind: 'grpc' }> {
  const service = object(value, path);
  validateProtoFields(service, path, 'grpcService');
  if (oneof(service, path, ['envoy_grpc', 'google_grpc']) !== 'envoy_grpc') {
    throw new ConfigurationError(`${path}.google_grpc requires Google gRPC service transport`);
  }
  const envoyGrpcPath = `${path}.envoy_grpc`;
  const envoyGrpc = object(field(service, 'envoy_grpc'), envoyGrpcPath);
  validateProtoFields(envoyGrpc, envoyGrpcPath, 'envoyGrpc');
  const cluster = requiredString(field(envoyGrpc, 'cluster_name'), `${envoyGrpcPath}.cluster_name`);
  if (cluster === '') throw new ConfigurationError(`${envoyGrpcPath}.cluster_name must be non-empty`);
  const authorityValue = field(envoyGrpc, 'authority');
  const timeoutMs = parseDuration(field(service, 'timeout'), `${path}.timeout`, 200);
  if (timeoutMs <= 0) throw new ConfigurationError(`${path}.timeout must be positive`);
  return {
    kind: 'grpc',
    cluster,
    ...(authorityValue === undefined ? {} : { authority: requiredString(authorityValue, `${envoyGrpcPath}.authority`) }),
    timeoutMs,
    initialMetadata: parseExtAuthzHeaderValues(field(service, 'initial_metadata'), `${path}.initial_metadata`),
  };
}

function parseExtAuthzConfig(value: unknown, path: string): ExtAuthzConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'extAuthzFilter');
  const serviceKind = oneof(config, path, ['grpc_service', 'http_service']);
  const service = serviceKind === 'grpc_service'
    ? parseExtAuthzGrpcService(field(config, serviceKind), `${path}.${serviceKind}`)
    : parseExtAuthzHttpService(field(config, serviceKind), `${path}.${serviceKind}`);
  const allowedHeadersValue = field(config, 'allowed_headers');
  const httpServiceValue = serviceKind === 'http_service' ? field(config, serviceKind) : undefined;
  const httpService = httpServiceValue === undefined ? undefined : object(httpServiceValue, `${path}.http_service`);
  const authorizationRequest = httpService === undefined
    ? undefined
    : field(httpService, 'authorization_request') === undefined
      ? undefined
      : object(field(httpService, 'authorization_request'), `${path}.http_service.authorization_request`);
  if (allowedHeadersValue !== undefined && field(authorizationRequest ?? {}, 'allowed_headers') !== undefined) {
    throw new ConfigurationError(`${path} may specify allowed_headers in only one location`);
  }
  const allowedHeaders = allowedHeadersValue === undefined
    ? undefined
    : parseExtAuthzListMatcher(allowedHeadersValue, `${path}.allowed_headers`);
  const routeMetadataContextNamespaces = array(
    field(config, 'route_metadata_context_namespaces') ?? [],
    `${path}.route_metadata_context_namespaces`,
  ).map((namespace, index) => requiredString(namespace, `${path}.route_metadata_context_namespaces[${index}]`));
  const bodySettingsValue = field(config, 'with_request_body');
  const statusValue = field(config, 'status_on_error');
  let statusOnError = 403;
  if (statusValue !== undefined) {
    const statusPath = `${path}.status_on_error`;
    const status = object(statusValue, statusPath);
    validateProtoFields(status, statusPath, 'httpStatus');
    statusOnError = integer(field(status, 'code'), `${statusPath}.code`, 100, 599);
  }
  const clearRouteCache = booleanValue(field(config, 'clear_route_cache'), `${path}.clear_route_cache`, false);
  const clearRouteCacheHeaders = array(
    field(config, 'clear_route_cache_headers') ?? [],
    `${path}.clear_route_cache_headers`,
  ).map((name, index) => {
    const headerName = requiredString(name, `${path}.clear_route_cache_headers[${index}]`).toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(headerName)) {
      throw new ConfigurationError(`${path}.clear_route_cache_headers[${index}] must be an HTTP header name`);
    }
    return headerName;
  });
  return {
    service,
    ...(allowedHeaders === undefined ? {} : { allowedHeaders }),
    failureModeAllow: booleanValue(field(config, 'failure_mode_allow'), `${path}.failure_mode_allow`, false),
    failureModeAllowHeaderAdd: booleanValue(field(config, 'failure_mode_allow_header_add'), `${path}.failure_mode_allow_header_add`, false),
    ...(bodySettingsValue === undefined ? {} : { withRequestBody: parseExtAuthzBufferSettings(bodySettingsValue, `${path}.with_request_body`) }),
    clearRouteCache,
    clearRouteCacheHeaders,
    statusOnError,
    statPrefix: stringValue(field(config, 'stat_prefix') ?? '', `${path}.stat_prefix`),
    metadataContextNamespaces: array(field(config, 'metadata_context_namespaces') ?? [], `${path}.metadata_context_namespaces`)
      .map((namespace, index) => requiredString(namespace, `${path}.metadata_context_namespaces[${index}]`)),
    routeMetadataContextNamespaces,
    disallowedHeaders: field(config, 'disallowed_headers') === undefined
      ? []
      : parseExtAuthzListMatcher(field(config, 'disallowed_headers'), `${path}.disallowed_headers`),
  };
}

function parseExtAuthzCheckSettings(value: unknown, path: string): ExtAuthzCheckSettings {
  const settings = object(value, path);
  validateProtoFields(settings, path, 'extAuthzCheckSettings');
  for (const unsupported of ['grpc_service', 'http_service', 'emit_client_span']) {
    if (field(settings, unsupported) !== undefined) {
      throw new ConfigurationError(`${path}.${unsupported} requires per-route service override behavior`);
    }
  }
  const extensionsValue = field(settings, 'context_extensions');
  const contextExtensions: Record<string, string> = {};
  if (extensionsValue !== undefined) {
    const extensions = object(extensionsValue, `${path}.context_extensions`);
    for (const [key, extensionValue] of Object.entries(extensions)) {
      contextExtensions[key] = requiredString(extensionValue, `${path}.context_extensions.${key}`);
    }
  }
  const bodySettingsValue = field(settings, 'with_request_body');
  return {
    contextExtensions,
    disableRequestBodyBuffering: booleanValue(field(settings, 'disable_request_body_buffering'), `${path}.disable_request_body_buffering`, false),
    ...(bodySettingsValue === undefined ? {} : { withRequestBody: parseExtAuthzBufferSettings(bodySettingsValue, `${path}.with_request_body`) }),
  };
}

function parseExtAuthzPerRouteMessage(value: unknown, path: string): ExtAuthzPerRouteConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'extAuthzPerRoute');
  const selected = oneof(config, path, ['disabled', 'check_settings']);
  if (selected === 'disabled') {
    return booleanValue(field(config, 'disabled'), `${path}.disabled`, false)
      ? { disabled: true }
      : { disabled: false };
  }
  return {
    disabled: false,
    checkSettings: parseExtAuthzCheckSettings(field(config, 'check_settings'), `${path}.check_settings`),
  };
}

function parseExtAuthzPerRouteConfig(value: unknown, path: string): ExtAuthzPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  const entry = entries.find(([name]) => name === 'envoy.filters.http.ext_authz');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') throw new ConfigurationError(`${configPath} must identify an external authorization per-route configuration`);
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseExtAuthzPerRouteMessage(nested, `${configPath}.config`);
  }
  return parseExtAuthzPerRouteMessage(config, configPath);
}

function parseJwtRequirement(value: unknown, path: string): JwtRequirement {
  const requirement = object(value, path);
  validateProtoFields(requirement, path, 'jwtRequirement');
  const selectedFields = [
    'provider_name',
    'provider_and_audiences',
    'requires_any',
    'requires_all',
    'allow_missing',
    'allow_missing_or_failed',
    'extract_only_without_validation',
  ];
  if (!selectedFields.some((name) => field(requirement, name) !== undefined)) return { kind: 'none' };
  const selected = oneof(requirement, path, selectedFields);
  if (selected === 'provider_name') {
    const providerName = requiredString(field(requirement, selected), `${path}.${selected}`);
    if (providerName.length === 0) throw new ConfigurationError(`${path}.${selected} must be non-empty`);
    return { kind: 'provider', providerName };
  }
  if (selected === 'provider_and_audiences') {
    const provider = object(field(requirement, selected), `${path}.${selected}`);
    validateProtoFields(provider, `${path}.${selected}`, 'providerWithAudiences');
    const providerName = requiredString(field(provider, 'provider_name'), `${path}.${selected}.provider_name`);
    const audiences = array(field(provider, 'audiences') ?? [], `${path}.${selected}.audiences`)
      .map((audience, index) => requiredString(audience, `${path}.${selected}.audiences[${index}]`));
    return { kind: 'provider_and_audiences', providerName, audiences };
  }
  if (selected === 'requires_any' || selected === 'requires_all') {
    const group = object(field(requirement, selected), `${path}.${selected}`);
    validateProtoFields(group, `${path}.${selected}`, 'jwtRequirementList');
    const list = array(field(group, 'requirements') ?? [], `${path}.${selected}.requirements`);
    if (list.length < 2) throw new ConfigurationError(`${path}.${selected}.requirements must contain at least two requirements`);
    return {
      kind: selected === 'requires_any' ? 'any' : 'all',
      requirements: list.map((entry, index) => parseJwtRequirement(entry, `${path}.${selected}.requirements[${index}]`)),
    };
  }
  if (selected === 'allow_missing' || selected === 'allow_missing_or_failed') {
    const empty = object(field(requirement, selected), `${path}.${selected}`);
    validateProtoFields(empty, `${path}.${selected}`, 'empty');
    if (Object.keys(empty).length > 0) throw new ConfigurationError(`${path}.${selected} does not support configuration fields`);
    return { kind: selected };
  }
  throw new ConfigurationError(`${path}.${selected} requires extract-only JWT behavior`);
}

function parseJwtRemoteJwks(value: unknown, path: string): JwtRemoteJwksConfig {
  const remote = object(value, path);
  validateProtoFields(remote, path, 'jwtRemoteJwks');
  const httpUriValue = field(remote, 'http_uri');
  if (httpUriValue === undefined) throw new ConfigurationError(`${path}.http_uri is required`);
  const httpUri = object(httpUriValue, `${path}.http_uri`);
  validateProtoFields(httpUri, `${path}.http_uri`, 'httpUri');
  const uriText = requiredString(field(httpUri, 'uri'), `${path}.http_uri.uri`);
  let uri: URL;
  try {
    uri = new URL(uriText);
  } catch {
    throw new ConfigurationError(`${path}.http_uri.uri must be an absolute HTTP or HTTPS URI`);
  }
  if ((uri.protocol !== 'http:' && uri.protocol !== 'https:') || uri.hostname === ''
    || uri.username !== '' || uri.password !== '' || uri.hash !== '') {
    throw new ConfigurationError(`${path}.http_uri.uri must be an absolute HTTP or HTTPS URI without credentials or a fragment`);
  }
  const cluster = requiredString(field(httpUri, 'cluster'), `${path}.http_uri.cluster`);
  if (cluster === '') throw new ConfigurationError(`${path}.http_uri.cluster must be non-empty`);
  const timeoutValue = field(httpUri, 'timeout');
  if (timeoutValue === undefined) throw new ConfigurationError(`${path}.http_uri.timeout is required`);
  const timeoutMs = parseDuration(timeoutValue, `${path}.http_uri.timeout`, -1);
  const cacheDurationValue = field(remote, 'cache_duration');
  const cacheDurationMs = parseDuration(cacheDurationValue, `${path}.cache_duration`, 600_000);
  if (cacheDurationValue !== undefined && cacheDurationMs < 1) {
    throw new ConfigurationError(`${path}.cache_duration must be at least 1ms`);
  }
  const asyncFetchValue = field(remote, 'async_fetch');
  let asyncFetch: JwtRemoteJwksConfig['asyncFetch'];
  if (asyncFetchValue !== undefined) {
    const asyncFetchConfig = object(asyncFetchValue, `${path}.async_fetch`);
    validateProtoFields(asyncFetchConfig, `${path}.async_fetch`, 'jwtAsyncFetch');
    const failedRefetchValue = field(asyncFetchConfig, 'failed_refetch_duration');
    const failedRefetchDurationMs = parseDuration(failedRefetchValue, `${path}.async_fetch.failed_refetch_duration`, 1_000);
    if (failedRefetchValue !== undefined && failedRefetchDurationMs < 1) {
      throw new ConfigurationError(`${path}.async_fetch.failed_refetch_duration must be at least 1ms`);
    }
    asyncFetch = {
      fastListener: booleanValue(field(asyncFetchConfig, 'fast_listener'), `${path}.async_fetch.fast_listener`, false),
      failedRefetchDurationMs,
    };
  }
  const retryPolicyValue = field(remote, 'retry_policy');
  let retryPolicy: RetryPolicy | undefined;
  if (retryPolicyValue !== undefined) {
    const retryPolicyConfig = object(retryPolicyValue, `${path}.retry_policy`);
    for (const unsupported of ['per_try_timeout', 'retriable_status_codes', 'retriable_headers', 'retriable_request_headers']) {
      if (hasConfiguredValue(field(retryPolicyConfig, unsupported))) {
        throw new ConfigurationError(`${path}.retry_policy.${unsupported} is not supported by the remote JWKS retry policy`);
      }
    }
    retryPolicy = parseRetryPolicy(retryPolicyValue, `${path}.retry_policy`);
    if (field(retryPolicyConfig, 'retry_back_off') === undefined) {
      retryPolicy = { ...retryPolicy, baseIntervalMs: 1_000, maxIntervalMs: 10_000 };
    }
    if (retryPolicy.retryOn.length === 0) {
      retryPolicy = { ...retryPolicy, retryOn: ['5xx', 'gateway-error', 'connect-failure', 'reset'] };
    }
  }
  return {
    httpUri: {
      uri: uri.toString(),
      requestPath: `${uri.pathname}${uri.search}` || '/',
      scheme: uri.protocol === 'https:' ? 'https' : 'http',
      authority: uri.host,
      cluster,
      timeoutMs,
    },
    cacheDurationMs,
    ...(asyncFetch === undefined ? {} : { asyncFetch }),
    ...(retryPolicy === undefined ? {} : { retryPolicy }),
  };
}

function parseJwtProvider(value: unknown, path: string): JwtProviderConfig {
  const provider = object(value, path);
  validateProtoFields(provider, path, 'jwtProvider');
  rejectPresentFields(provider, path, [
    'clear_route_cache',
    'failed_status_in_metadata',
  ], 'unsupported JWT provider features');
  const jwtCacheConfigValue = field(provider, 'jwt_cache_config');
  let jwtCache: JwtProviderConfig['jwtCache'];
  if (jwtCacheConfigValue !== undefined) {
    const jwtCacheConfigPath = `${path}.jwt_cache_config`;
    const jwtCacheConfig = object(jwtCacheConfigValue, jwtCacheConfigPath);
    validateProtoFields(jwtCacheConfig, jwtCacheConfigPath, 'jwtCacheConfig');
    const configuredSize = field(jwtCacheConfig, 'jwt_cache_size');
    const configuredMaxTokenSize = field(jwtCacheConfig, 'jwt_max_token_size');
    const size = configuredSize === undefined ? 0 : integer(configuredSize, `${jwtCacheConfigPath}.jwt_cache_size`, 0, 4_294_967_295);
    const maxTokenSize = configuredMaxTokenSize === undefined
      ? 0
      : integer(configuredMaxTokenSize, `${jwtCacheConfigPath}.jwt_max_token_size`, 0, 4_294_967_295);
    jwtCache = { size: size === 0 ? 100 : size, maxTokenSize: maxTokenSize === 0 ? 4_096 : maxTokenSize };
  }
  const localJwks = field(provider, 'local_jwks');
  const subjectMatcherValue = field(provider, 'subjects');
  const subjectMatcher = subjectMatcherValue === undefined
    ? undefined
    : parseStringMatcher(subjectMatcherValue, `${path}.subjects`);
  const normalizePayloadPath = `${path}.normalize_payload_in_metadata`;
  const normalizePayloadValue = field(provider, 'normalize_payload_in_metadata');
  const normalizePayload = normalizePayloadValue === undefined ? undefined : object(normalizePayloadValue, normalizePayloadPath);
  if (normalizePayload !== undefined) validateProtoFields(normalizePayload, normalizePayloadPath, 'jwtNormalizePayload');
  const spaceDelimitedClaims = normalizePayload === undefined
    ? []
    : array(field(normalizePayload, 'space_delimited_claims') ?? [], `${normalizePayloadPath}.space_delimited_claims`)
      .map((claim, index) => requiredString(claim, `${normalizePayloadPath}.space_delimited_claims[${index}]`));
  const remoteJwksValue = field(provider, 'remote_jwks');
  if ((localJwks === undefined) === (remoteJwksValue === undefined)) {
    throw new ConfigurationError(`${path} must specify exactly one of local_jwks or remote_jwks`);
  }
  const source = localJwks === undefined ? undefined : parseTlsDataSource(localJwks, `${path}.local_jwks`);
  if (source?.kind === 'inline') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(source.value.toString('utf8')) as unknown;
    } catch (error) {
      const detail = error instanceof Error ? error.message : 'invalid JSON';
      throw new ConfigurationError(`${path}.local_jwks contains invalid JSON: ${detail}`);
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)
      || !Array.isArray((parsed as Record<string, unknown>).keys)) {
      throw new ConfigurationError(`${path}.local_jwks must contain a JWKS object with a keys array`);
    }
  }
  const fromHeaders = array(field(provider, 'from_headers') ?? [], `${path}.from_headers`).map((entry, index) => {
    const headerPath = `${path}.from_headers[${index}]`;
    const header = object(entry, headerPath);
    validateProtoFields(header, headerPath, 'jwtHeader');
    const name = requiredString(field(header, 'name'), `${headerPath}.name`).toLowerCase();
    if (name === '' || !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) {
      throw new ConfigurationError(`${headerPath}.name must be an HTTP header name`);
    }
    return { name, valuePrefix: stringValue(field(header, 'value_prefix') ?? '', `${headerPath}.value_prefix`) };
  });
  const fromParams = array(field(provider, 'from_params') ?? [], `${path}.from_params`)
    .map((name, index) => requiredString(name, `${path}.from_params[${index}]`));
  const fromCookies = array(field(provider, 'from_cookies') ?? [], `${path}.from_cookies`)
    .map((name, index) => requiredString(name, `${path}.from_cookies[${index}]`));
  const claimToHeaders = array(field(provider, 'claim_to_headers') ?? [], `${path}.claim_to_headers`).map((entry, index) => {
    const claimPath = `${path}.claim_to_headers[${index}]`;
    const claimConfig = object(entry, claimPath);
    validateProtoFields(claimConfig, claimPath, 'jwtClaimToHeader');
    const headerName = parseBasicAuthHeaderName(field(claimConfig, 'header_name'), `${claimPath}.header_name`);
    if (headerName === '') throw new ConfigurationError(`${claimPath}.header_name must be an HTTP header name`);
    const claimNameValue = field(claimConfig, 'claim_name');
    const claimName = claimNameValue === undefined ? '' : requiredString(claimNameValue, `${claimPath}.claim_name`);
    const claimPathValues = array(field(claimConfig, 'claim_path') ?? [], `${claimPath}.claim_path`).map((segment, segmentIndex) => {
      const segmentPath = `${claimPath}.claim_path[${segmentIndex}]`;
      const pathSegment = object(segment, segmentPath);
      validateProtoFields(pathSegment, segmentPath, 'jwtClaimPathSegment');
      return requiredString(field(pathSegment, 'key'), `${segmentPath}.key`);
    });
    const hasClaimName = claimName !== '';
    const hasClaimPath = claimPathValues.length > 0;
    if (hasClaimName === hasClaimPath) {
      throw new ConfigurationError(`${claimPath} must specify exactly one of claim_name or non-empty claim_path`);
    }
    return {
      headerName,
      claimPath: hasClaimName ? claimName.split('.') : claimPathValues,
    };
  });
  const clockSkewValue = field(provider, 'clock_skew_seconds');
  const clockSkewSeconds = clockSkewValue === undefined ? 60 : integer(clockSkewValue, `${path}.clock_skew_seconds`, 0, 4_294_967_295);
  const maxLifetime = field(provider, 'max_lifetime');
  return {
    issuer: stringValue(field(provider, 'issuer') ?? '', `${path}.issuer`),
    audiences: array(field(provider, 'audiences') ?? [], `${path}.audiences`)
      .map((audience, index) => requiredString(audience, `${path}.audiences[${index}]`)),
    claimToHeaders,
    ...(jwtCache === undefined ? {} : { jwtCache }),
    headerInMetadata: stringValue(field(provider, 'header_in_metadata') ?? '', `${path}.header_in_metadata`),
    ...(subjectMatcher === undefined ? {} : { subjectMatcher }),
    spaceDelimitedClaims,
    ...(source === undefined ? {} : { localJwks: source }),
    ...(remoteJwksValue === undefined ? {} : { remoteJwks: parseJwtRemoteJwks(remoteJwksValue, `${path}.remote_jwks`) }),
    fromHeaders,
    fromParams,
    fromCookies,
    forward: booleanValue(field(provider, 'forward'), `${path}.forward`, false),
    forwardPayloadHeader: parseBasicAuthHeaderName(field(provider, 'forward_payload_header'), `${path}.forward_payload_header`),
    padForwardPayloadHeader: booleanValue(field(provider, 'pad_forward_payload_header'), `${path}.pad_forward_payload_header`, false),
    payloadInMetadata: stringValue(field(provider, 'payload_in_metadata') ?? '', `${path}.payload_in_metadata`),
    clockSkewSeconds: clockSkewSeconds === 0 ? 60 : clockSkewSeconds,
    requireExpiration: booleanValue(field(provider, 'require_expiration'), `${path}.require_expiration`, false),
    ...(maxLifetime === undefined ? {} : { maxLifetimeSeconds: parseDuration(maxLifetime, `${path}.max_lifetime`, 0) / 1_000 }),
  };
}

function validateJwtRequirementProviders(requirement: JwtRequirement, providers: Readonly<Record<string, JwtProviderConfig>>, path: string): void {
  if (requirement.kind === 'none' || requirement.kind === 'allow_missing' || requirement.kind === 'allow_missing_or_failed') return;
  if (requirement.kind === 'provider' || requirement.kind === 'provider_and_audiences') {
    if (providers[requirement.providerName] === undefined) {
      throw new ConfigurationError(`${path} references unknown JWT provider ${JSON.stringify(requirement.providerName)}`);
    }
    return;
  }
  if (requirement.kind === 'any' || requirement.kind === 'all') {
    requirement.requirements.forEach((child, index) => validateJwtRequirementProviders(child, providers, `${path}.requirements[${index}]`));
  }
}

function parseJwtAuthnConfig(value: unknown, path: string, metadataNamespace: string): JwtAuthnConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'jwtAuthnFilter');
  rejectPresentFields(config, path, ['filter_state_rules'], 'JWT filter-state rules');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication`);
  }
  const providersObject = object(field(config, 'providers') ?? {}, `${path}.providers`);
  const providers: Record<string, JwtProviderConfig> = {};
  for (const [name, provider] of Object.entries(providersObject)) {
    if (name === '') throw new ConfigurationError(`${path}.providers must use non-empty provider names`);
    providers[name] = parseJwtProvider(provider, `${path}.providers.${name}`);
  }
  const requirementMapObject = object(field(config, 'requirement_map') ?? {}, `${path}.requirement_map`);
  const requirementMap: Record<string, JwtRequirement> = {};
  for (const [name, requirement] of Object.entries(requirementMapObject)) {
    if (name === '') throw new ConfigurationError(`${path}.requirement_map must use non-empty names`);
    requirementMap[name] = parseJwtRequirement(requirement, `${path}.requirement_map.${name}`);
  }
  for (const [name, requirement] of Object.entries(requirementMap)) {
    validateJwtRequirementProviders(requirement, providers, `${path}.requirement_map.${name}`);
  }
  const rules = array(field(config, 'rules') ?? [], `${path}.rules`).map((value, index): JwtRequirementRule => {
    const rulePath = `${path}.rules[${index}]`;
    const rule = object(value, rulePath);
    validateProtoFields(rule, rulePath, 'jwtRequirementRule');
    const match = parseHttpRouteMatch(field(rule, 'match'), `${rulePath}.match`);
    const requirementValue = field(rule, 'requires');
    const requirementNameValue = field(rule, 'requirement_name');
    if (requirementValue !== undefined && requirementNameValue !== undefined) {
      throw new ConfigurationError(`${rulePath} may specify requires or requirement_name, but not both`);
    }
    if (requirementNameValue !== undefined) {
      const requirementName = requiredString(requirementNameValue, `${rulePath}.requirement_name`);
      if (requirementMap[requirementName] === undefined) {
        throw new ConfigurationError(`${rulePath}.requirement_name references unknown JWT requirement ${JSON.stringify(requirementName)}`);
      }
      return { match, requirementName };
    }
    if (requirementValue === undefined) return { match };
    const requirement = parseJwtRequirement(requirementValue, `${rulePath}.requires`);
    validateJwtRequirementProviders(requirement, providers, `${rulePath}.requires`);
    return { match, requirement };
  });
  return {
    providers,
    rules,
    requirementMap,
    bypassCorsPreflight: booleanValue(field(config, 'bypass_cors_preflight'), `${path}.bypass_cors_preflight`, false),
    stripFailureResponse: booleanValue(field(config, 'strip_failure_response'), `${path}.strip_failure_response`, false),
    statPrefix: stringValue(field(config, 'stat_prefix') ?? '', `${path}.stat_prefix`),
    metadataNamespace,
  };
}

function parseJwtAuthnPerRouteMessage(value: unknown, path: string): JwtAuthnPerRouteConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'jwtPerRouteConfig');
  const selected = oneof(config, path, ['disabled', 'requirement_name']);
  if (selected === 'disabled') {
    if (!booleanValue(field(config, selected), `${path}.${selected}`, false)) {
      throw new ConfigurationError(`${path}.disabled must be true when specified`);
    }
    return { disabled: true };
  }
  const requirementName = requiredString(field(config, selected), `${path}.${selected}`);
  if (requirementName === '') throw new ConfigurationError(`${path}.${selected} must be non-empty`);
  return { disabled: false, requirementName };
}

function parseJwtAuthnPerRouteConfig(value: unknown, path: string): JwtAuthnPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.jwt_authn');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a JWT authentication per-route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseJwtAuthnPerRouteMessage(nested, `${configPath}.config`);
  }
  return parseJwtAuthnPerRouteMessage(config, configPath);
}

function parseSetMetadataConfig(value: unknown, path: string): SetMetadataConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'setMetadataFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.set_metadata.v3.Config') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.set_metadata.v3.Config`);
  }
  const entries: SetMetadataConfig['entries'] = [];
  const legacyNamespace = field(config, 'metadata_namespace');
  const legacyValue = field(config, 'value');
  if (legacyValue !== undefined && typeof legacyNamespace === 'string' && legacyNamespace.length > 0) {
    entries.push({
      metadataNamespace: legacyNamespace,
      allowOverwrite: true,
      value: normalizeStructFields(legacyValue, `${path}.value`),
    });
  }
  const metadataValue = field(config, 'metadata');
  if (metadataValue === undefined) return { entries };
  for (const [index, entryValue] of array(metadataValue, `${path}.metadata`).entries()) {
    const entryPath = `${path}.metadata[${index}]`;
    const entry = object(entryValue, entryPath);
    validateProtoFields(entry, entryPath, 'setMetadataEntry');
    const metadataNamespace = requiredString(field(entry, 'metadata_namespace'), `${entryPath}.metadata_namespace`);
    if (metadataNamespace.length === 0) {
      throw new ConfigurationError(`${entryPath}.metadata_namespace must be non-empty`);
    }
    const valueField = field(entry, 'value');
    const typedValueField = field(entry, 'typed_value');
    if (valueField !== undefined && typedValueField !== undefined) {
      throw new ConfigurationError(`${entryPath} must set only one of value and typed_value`);
    }
    if (typedValueField !== undefined) {
      const typedValue = object(typedValueField, `${entryPath}.typed_value`);
      const typeUrl = field(typedValue, '@type') ?? field(typedValue, 'type_url');
      if (typeof typeUrl !== 'string' || typeUrl.length === 0) {
        throw new ConfigurationError(`${entryPath}.typed_value must include a non-empty @type`);
      }
      entries.push({
        metadataNamespace,
        allowOverwrite: booleanValue(field(entry, 'allow_overwrite'), `${entryPath}.allow_overwrite`, false),
        typedValue: normalizeJsonValue(typedValue, `${entryPath}.typed_value`) as Record<string, unknown>,
      });
      continue;
    }
    if (valueField === undefined) continue;
    entries.push({
      metadataNamespace,
      allowOverwrite: booleanValue(field(entry, 'allow_overwrite'), `${entryPath}.allow_overwrite`, false),
      value: normalizeStructFields(valueField, `${entryPath}.value`),
    });
  }
  return { entries };
}

function validateJsonFormatTemplates(
  value: unknown,
  path: string,
  additionalNoArgumentCommands: ReadonlySet<string> = new Set(),
): void {
  if (typeof value === 'string') {
    if (value.includes('%')) validateHeaderMutationFormatter(value, path, additionalNoArgumentCommands);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((entry, index) => validateJsonFormatTemplates(entry, `${path}[${index}]`, additionalNoArgumentCommands));
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, entry] of Object.entries(value)) {
      validateJsonFormatTemplates(entry, `${path}.${key}`, additionalNoArgumentCommands);
    }
  }
}

function parseSetFilterStateFormat(
  value: unknown,
  path: string,
  additionalNoArgumentCommands: ReadonlySet<string> = new Set(),
): {
  formatString?: string;
  jsonFormat?: Record<string, unknown>;
  omitEmptyValues: boolean;
} {
  const format = object(value, path);
  validateProtoFields(format, path, 'substitutionFormatString');
  const selected = oneof(format, path, ['text_format', 'text_format_source', 'json_format']);
  const omitEmptyValues = booleanValue(field(format, 'omit_empty_values'), `${path}.omit_empty_values`, false);
  if (selected === 'json_format') {
    const jsonFormat = normalizeStructFields(field(format, 'json_format'), `${path}.json_format`);
    validateJsonFormatTemplates(jsonFormat, `${path}.json_format`, additionalNoArgumentCommands);
    return { jsonFormat, omitEmptyValues };
  }
  let formatString: string;
  if (selected === 'text_format') {
    formatString = stringValue(field(format, 'text_format'), `${path}.text_format`);
  } else {
    const sourcePath = `${path}.text_format_source`;
    const source = object(field(format, 'text_format_source'), sourcePath);
    validateProtoFields(source, sourcePath, 'dataSource');
    const sourceKind = oneof(source, sourcePath, ['filename', 'inline_bytes', 'inline_string', 'environment_variable', 'watched_directory']);
    if (sourceKind === 'inline_string') {
      formatString = stringValue(field(source, 'inline_string'), `${sourcePath}.inline_string`);
    } else if (sourceKind === 'inline_bytes') {
      formatString = decodeBase64(field(source, 'inline_bytes'), `${sourcePath}.inline_bytes`).toString('utf8');
    } else {
      throw new ConfigurationError(`${sourcePath} requires inline_string or inline_bytes`);
    }
  }
  validateHeaderMutationFormatter(formatString, path, additionalNoArgumentCommands);
  return {
    formatString,
    omitEmptyValues,
  };
}

const proxyProtocolTlvFormatCommands = new Set([
  'BYTES_RECEIVED',
  'BYTES_SENT',
  'DURATION',
  'START_TIME',
  'UPSTREAM_CLUSTER',
  'UPSTREAM_HOST',
]);

function parseProxyProtocolTlvEntry(value: unknown, path: string): ProxyProtocolTlvConfig {
  const entry = object(value, path);
  validateProtoFields(entry, path, 'proxyProtocolTlvEntry');
  const type = uintValue(field(entry, 'type'), `${path}.type`, 255);
  const selected = oneof(entry, path, ['value', 'format_string']);
  if (selected === 'value') {
    const tlvValue = decodeBase64(field(entry, selected), `${path}.value`);
    if (tlvValue.length === 0) throw new ConfigurationError(`${path}.value must contain at least one byte`);
    return { type, value: tlvValue };
  }
  return {
    type,
    format: parseSetFilterStateFormat(
      field(entry, selected),
      `${path}.format_string`,
      proxyProtocolTlvFormatCommands,
    ),
  };
}

function parseFileAccessLog(value: unknown, path: string): HttpAccessLog {
  const additionalFormatters = new Set([
    'BYTES_RECEIVED',
    'BYTES_SENT',
    'DURATION',
    'START_TIME',
    'UPSTREAM_CLUSTER',
    'UPSTREAM_HOST',
  ]);
  const accessLog = object(value, path);
  validateProtoFields(accessLog, path, 'accessLog');
  const name = requiredString(field(accessLog, 'name'), `${path}.name`);
  if (name !== 'envoy.access_loggers.file') {
    throw new ConfigurationError(`${path}.name must identify envoy.access_loggers.file`);
  }
  if (field(accessLog, 'filter') !== undefined) {
    throw new ConfigurationError(`${path}.filter requires access-log filter evaluation`);
  }
  const typedPath = `${path}.typed_config`;
  const typed = object(field(accessLog, 'typed_config'), typedPath);
  const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.access_loggers.file.v3.FileAccessLog') {
    throw new ConfigurationError(`${typedPath} must identify envoy.extensions.access_loggers.file.v3.FileAccessLog`);
  }
  validateProtoFields(typed, typedPath, 'fileAccessLog');
  const outputPath = requiredString(field(typed, 'path'), `${typedPath}.path`);
  if (outputPath === '') throw new ConfigurationError(`${typedPath}.path must not be empty`);
  const selected = oneof(typed, typedPath, ['format', 'json_format', 'log_format', 'typed_json_format']);
  if (selected === undefined) {
    throw new ConfigurationError(`${typedPath} requires an explicit text or JSON format`);
  }
  if (selected === 'typed_json_format') {
    throw new ConfigurationError(`${typedPath}.typed_json_format requires typed JSON access-log formatting`);
  }
  if (selected === 'log_format') {
    const formatPath = `${typedPath}.log_format`;
    const format = object(field(typed, selected), formatPath);
    validateProtoFields(format, formatPath, 'httpAccessLogFormat');
    const parsed = parseSetFilterStateFormat(format, formatPath, additionalFormatters);
    return { path: outputPath, ...parsed };
  }
  if (selected === 'format') {
    const formatString = stringValue(field(typed, selected), `${typedPath}.format`);
    validateHeaderMutationFormatter(formatString, `${typedPath}.format`, additionalFormatters);
    return { path: outputPath, formatString, omitEmptyValues: false };
  }
  const jsonFormat = normalizeStructFields(field(typed, selected), `${typedPath}.json_format`);
  validateJsonFormatTemplates(jsonFormat, `${typedPath}.json_format`, additionalFormatters);
  return { path: outputPath, jsonFormat, omitEmptyValues: false };
}

function parseHttpAccessLogs(value: unknown, path: string): HttpAccessLog[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => parseFileAccessLog(entry, `${path}[${index}]`));
}

function parseUdpAccessLogs(value: unknown, path: string): UdpAccessLog[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => parseFileAccessLog(entry, `${path}[${index}]`));
}

function parseUdpAccessLogFlushInterval(value: unknown, path: string): number | undefined {
  if (value === undefined) return undefined;
  const intervalMs = parseDuration(value, path, -1);
  let durationNanos: bigint;
  if (typeof value === 'string') {
    const match = /^(-?)(\d+)(?:\.(\d{1,9}))?s$/.exec(value);
    if (match === null) return intervalMs;
    durationNanos = (match[1] === '-' ? -1n : 1n)
      * (BigInt(match[2]) * 1_000_000_000n + BigInt((match[3] ?? '').padEnd(9, '0')));
  } else {
    const duration = object(value, path);
    durationNanos = BigInt(Number(duration.seconds ?? 0)) * 1_000_000_000n
      + BigInt(Number(duration.nanos ?? 0));
  }
  if (durationNanos < 1_000_000n) {
    throw new ConfigurationError(`${path} must be at least 1ms`);
  }
  return intervalMs;
}

function parseHttpTracingCustomTagValueType(value: unknown, path: string): HttpTracingCustomTagValueType {
  const values = ['UNSPECIFIED', 'STRING', 'INT', 'DOUBLE', 'BOOL'] as const;
  let selected: (typeof values)[number] = 'UNSPECIFIED';
  if (value !== undefined) {
    if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < values.length) {
      selected = values[value]!;
    } else if (typeof value === 'string' && values.includes(value as (typeof values)[number])) {
      selected = value as (typeof values)[number];
    } else {
      throw new ConfigurationError(`${path} must be a supported custom tag value type`);
    }
  }
  switch (selected) {
    case 'INT': return 'int';
    case 'DOUBLE': return 'double';
    case 'BOOL': return 'bool';
    default: return 'string';
  }
}

function parseHttpTracingCustomTag(value: unknown, path: string): HttpTracingCustomTag {
  const customTag = object(value, path);
  validateProtoFields(customTag, path, 'customTag');
  const tag = requiredString(field(customTag, 'tag'), `${path}.tag`);
  const valueType = parseHttpTracingCustomTagValueType(field(customTag, 'value_type'), `${path}.value_type`);
  const selected = oneof(customTag, path, ['literal', 'environment', 'request_header', 'metadata', 'value']);
  if (selected === 'literal') {
    const literalPath = `${path}.literal`;
    const literal = object(field(customTag, selected), literalPath);
    validateProtoFields(literal, literalPath, 'customTagLiteral');
    return { tag, kind: 'literal', value: requiredString(field(literal, 'value'), `${literalPath}.value`), valueType };
  }
  if (selected === 'environment') {
    const environmentPath = `${path}.environment`;
    const environment = object(field(customTag, selected), environmentPath);
    validateProtoFields(environment, environmentPath, 'customTagEnvironment');
    const name = requiredString(field(environment, 'name'), `${environmentPath}.name`);
    const defaultValue = field(environment, 'default_value') === undefined
      ? ''
      : stringValue(field(environment, 'default_value'), `${environmentPath}.default_value`);
    return { tag, kind: 'environment', value: process.env[name] ?? defaultValue, valueType };
  }
  if (selected === 'request_header') {
    const headerPath = `${path}.request_header`;
    const header = object(field(customTag, selected), headerPath);
    validateProtoFields(header, headerPath, 'customTagHeader');
    const name = requiredString(field(header, 'name'), `${headerPath}.name`);
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(name)) {
      throw new ConfigurationError(`${headerPath}.name must be an HTTP header name`);
    }
    const defaultValue = field(header, 'default_value') === undefined
      ? ''
      : stringValue(field(header, 'default_value'), `${headerPath}.default_value`);
    return { tag, kind: 'request_header', name: name.toLowerCase(), defaultValue, valueType };
  }
  if (selected === 'metadata') {
    const metadataPath = `${path}.metadata`;
    const metadata = object(field(customTag, selected), metadataPath);
    validateProtoFields(metadata, metadataPath, 'customTagMetadata');
    const kindPath = `${metadataPath}.kind`;
    const kind = object(field(metadata, 'kind'), kindPath);
    validateProtoFields(kind, kindPath, 'metadataKind');
    const selectedKind = oneof(kind, kindPath, ['request', 'route', 'cluster', 'host']) as 'request' | 'route' | 'cluster' | 'host';
    validateProtoFields(object(field(kind, selectedKind), `${kindPath}.${selectedKind}`), `${kindPath}.${selectedKind}`, 'empty');
    const defaultValue = field(metadata, 'default_value') === undefined
      ? ''
      : stringValue(field(metadata, 'default_value'), `${metadataPath}.default_value`);
    return {
      tag,
      kind: 'metadata',
      metadataKind: selectedKind,
      metadataKey: parseMetadataKey(field(metadata, 'metadata_key'), `${metadataPath}.metadata_key`),
      defaultValue,
      valueType,
    };
  }
  const template = stringValue(field(customTag, selected), `${path}.value`);
  validateHeaderMutationFormatter(template, `${path}.value`, new Set(['DURATION', 'START_TIME']), true);
  return { tag, kind: 'formatter', template, valueType };
}

function parseHttpTracingCustomTags(value: unknown, path: string): HttpTracingCustomTag[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => parseHttpTracingCustomTag(entry, `${path}[${index}]`));
}

function validateZipkinRequestPath(value: string, path: string): void {
  if (!value.startsWith('/') || value.includes('#') || value.includes('\\') || /[\u0000-\u0020\u007f]/.test(value)) {
    throw new ConfigurationError(`${path} must be a valid absolute HTTP request path`);
  }
}

function validateZipkinCollectorAuthority(value: string, path: string): void {
  if (/[\u0000-\u0020\u007f/@?#\\]/.test(value)) {
    throw new ConfigurationError(`${path} must be a valid HTTP authority`);
  }
  let uri: URL;
  try {
    uri = new URL(`http://${value}`);
  } catch {
    throw new ConfigurationError(`${path} must be a valid HTTP authority`);
  }
  if (uri.hostname === '' || uri.username !== '' || uri.password !== '' || uri.pathname !== '/' || uri.search !== '' || uri.hash !== '') {
    throw new ConfigurationError(`${path} must be a valid HTTP authority`);
  }
}

function parseHttpTracing(value: unknown, path: string): HttpTracingConfig | undefined {
  if (value === undefined) return undefined;
  const tracingPath = path;
  const tracing = object(value, tracingPath);
  validateProtoFields(tracing, tracingPath, 'hcmTracing');
  const parseSampling = (name: string): number => {
    const percentValue = field(tracing, name);
    if (percentValue === undefined) return 1_000_000;
    const percentPath = `${tracingPath}.${name}`;
    const percent = object(percentValue, percentPath);
    validateProtoFields(percent, percentPath, 'percent');
    const valuePercent = finiteNumber(field(percent, 'value') ?? 0, `${percentPath}.value`);
    if (valuePercent < 0 || valuePercent > 100) {
      throw new ConfigurationError(`${percentPath}.value must be between 0 and 100`);
    }
    return Math.round(valuePercent * 10_000);
  };
  const customTags = parseHttpTracingCustomTags(field(tracing, 'custom_tags'), `${tracingPath}.custom_tags`);
  if (booleanValue(field(tracing, 'verbose'), `${tracingPath}.verbose`, false)) {
    throw new ConfigurationError(`${tracingPath}.verbose requires HTTP stream-event tracing`);
  }
  const spawnUpstreamSpanValue = field(tracing, 'spawn_upstream_span');
  const spawnUpstreamSpan = spawnUpstreamSpanValue === undefined
    ? false
    : parseBooleanWrapper(spawnUpstreamSpanValue, `${tracingPath}.spawn_upstream_span`);
  const upstreamOperation = field(tracing, 'upstream_operation');
  const normalizedUpstreamOperation = upstreamOperation === undefined
    ? undefined
    : stringValue(upstreamOperation, `${tracingPath}.upstream_operation`);
  if (normalizedUpstreamOperation !== undefined && normalizedUpstreamOperation !== '') {
    validateHeaderMutationFormatter(
      normalizedUpstreamOperation,
      `${tracingPath}.upstream_operation`,
      new Set(['DURATION', 'START_TIME']),
    );
  }
  const operationValue = field(tracing, 'operation');
  const operation = operationValue === undefined ? undefined : stringValue(operationValue, `${tracingPath}.operation`);
  if (operation !== undefined) validateHeaderMutationFormatter(operation, `${tracingPath}.operation`, new Set(['DURATION', 'START_TIME']));
  const maxPathTagLengthValue = field(tracing, 'max_path_tag_length');
  const maxPathTagLength = maxPathTagLengthValue === undefined
    ? 256
    : integer(
      parseUInt32Wrapper(maxPathTagLengthValue, `${tracingPath}.max_path_tag_length`),
      `${tracingPath}.max_path_tag_length`,
      0,
      4_294_967_295,
    );

  let provider: HttpTracingConfig['provider'];
  const providerValue = field(tracing, 'provider');
  if (providerValue !== undefined) {
    const providerPath = `${tracingPath}.provider`;
    const httpTracer = object(providerValue, providerPath);
    validateProtoFields(httpTracer, providerPath, 'tracingHttp');
    const providerName = requiredString(field(httpTracer, 'name'), `${providerPath}.name`);
    const typedPath = `${providerPath}.typed_config`;
    const typedValue = object(field(httpTracer, 'typed_config'), typedPath);
    const typeUrl = field(typedValue, '@type') ?? field(typedValue, 'type_url');
    if (providerName === 'envoy.tracers.opentelemetry') {
      if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.config.trace.v3.OpenTelemetryConfig') {
        throw new ConfigurationError(`${typedPath} must identify envoy.config.trace.v3.OpenTelemetryConfig`);
      }
      validateProtoFields(typedValue, typedPath, 'openTelemetryConfig');
      rejectPresentFields(
        typedValue,
        typedPath,
        [
          'http_service',
          'exporter',
          'resource_detectors',
          'sampler',
          'max_cache_size',
          'set_telemetry_sdk_resource_attributes',
          'set_service_name_resource_attribute',
          'set_instrumentation_scope',
        ],
        'the corresponding OpenTelemetry exporter behavior',
      );
      const serviceNameValue = field(typedValue, 'service_name');
      const serviceName = serviceNameValue === undefined || serviceNameValue === ''
        ? 'unknown_service:envoy'
        : stringValue(serviceNameValue, `${typedPath}.service_name`);
      const grpcServiceValue = field(typedValue, 'grpc_service');
      if (grpcServiceValue === undefined) {
        provider = {
          kind: 'opentelemetry',
          serviceName,
          serviceTimeoutMs: 200,
          serviceInitialMetadata: [],
        };
      } else {
        const grpcServicePath = `${typedPath}.grpc_service`;
        const grpcService = object(grpcServiceValue, grpcServicePath);
        if (field(grpcService, 'retry_policy') !== undefined) {
          throw new ConfigurationError(`${grpcServicePath}.retry_policy requires gRPC exporter retry behavior`);
        }
        const envoyGrpcValue = field(grpcService, 'envoy_grpc');
        const envoyGrpcPath = `${grpcServicePath}.envoy_grpc`;
        const envoyGrpc = envoyGrpcValue === undefined ? {} : object(envoyGrpcValue, envoyGrpcPath);
        if (field(envoyGrpc, 'retry_policy') !== undefined) {
          throw new ConfigurationError(`${envoyGrpcPath}.retry_policy requires gRPC exporter retry behavior`);
        }
        const serviceConfig = parseExtAuthzGrpcService(grpcService, grpcServicePath);
        provider = {
          kind: 'opentelemetry',
          serviceName,
          serviceCluster: serviceConfig.cluster,
          ...(serviceConfig.authority === undefined ? {} : { serviceAuthority: serviceConfig.authority }),
          serviceTimeoutMs: serviceConfig.timeoutMs,
          serviceInitialMetadata: serviceConfig.initialMetadata,
        };
      }
    } else if (providerName === 'envoy.tracers.datadog') {
      if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.config.trace.v3.DatadogConfig') {
        throw new ConfigurationError(`${typedPath} must identify envoy.config.trace.v3.DatadogConfig`);
      }
      validateProtoFields(typedValue, typedPath, 'datadogConfig');
      if (field(typedValue, 'remote_config') !== undefined) {
        throw new ConfigurationError(`${typedPath}.remote_config requires Datadog Remote Configuration polling support`);
      }
      const clusterValue = requiredString(field(typedValue, 'collector_cluster'), `${typedPath}.collector_cluster`);
      if (clusterValue === '') throw new ConfigurationError(`${typedPath}.collector_cluster must be non-empty`);
      const serviceName = requiredString(field(typedValue, 'service_name'), `${typedPath}.service_name`);
      if (serviceName === '') throw new ConfigurationError(`${typedPath}.service_name must be non-empty`);
      const collectorHostnameValue = field(typedValue, 'collector_hostname');
      const serviceAuthority = collectorHostnameValue === undefined || collectorHostnameValue === ''
        ? clusterValue
        : requiredString(collectorHostnameValue, `${typedPath}.collector_hostname`);
      if (collectorHostnameValue !== undefined && collectorHostnameValue !== '') {
        validateZipkinCollectorAuthority(serviceAuthority, `${typedPath}.collector_hostname`);
      }
      provider = {
        kind: 'datadog',
        serviceName,
        serviceCluster: clusterValue,
        serviceAuthority,
        serviceTimeoutMs: 2_000,
        serviceInitialMetadata: [],
      };
    } else if (providerName === 'envoy.tracers.xray') {
      if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.config.trace.v3.XRayConfig') {
        throw new ConfigurationError(`${typedPath} must identify envoy.config.trace.v3.XRayConfig`);
      }
      validateProtoFields(typedValue, typedPath, 'xrayConfig');
      const segmentName = requiredString(field(typedValue, 'segment_name'), `${typedPath}.segment_name`);
      if (segmentName === '') throw new ConfigurationError(`${typedPath}.segment_name must be non-empty`);
      const daemonEndpointValue = field(typedValue, 'daemon_endpoint');
      const daemonEndpoint = daemonEndpointValue === undefined
        ? { kind: 'socket_address' as const, host: '127.0.0.1', port: 2_000, protocol: 'UDP' as const }
        : parseAddress(daemonEndpointValue, `${typedPath}.daemon_endpoint`, false, true, true);
      if (daemonEndpoint.kind !== 'socket_address') {
        throw new ConfigurationError(`${typedPath}.daemon_endpoint must be a UDP socket address`);
      }
      const samplingManifestValue = field(typedValue, 'sampling_rule_manifest');
      const samplingRuleManifest = samplingManifestValue === undefined
        ? undefined
        : parseTlsDataSource(samplingManifestValue, `${typedPath}.sampling_rule_manifest`, true);
      const segmentFieldsValue = field(typedValue, 'segment_fields');
      const segmentFieldsPath = `${typedPath}.segment_fields`;
      let segmentOrigin: string | undefined;
      let segmentAwsMetadata: Record<string, unknown> | undefined;
      if (segmentFieldsValue !== undefined) {
        const segmentFields = object(segmentFieldsValue, segmentFieldsPath);
        validateProtoFields(segmentFields, segmentFieldsPath, 'xraySegmentFields');
        const originValue = field(segmentFields, 'origin');
        if (originValue !== undefined) segmentOrigin = stringValue(originValue, `${segmentFieldsPath}.origin`);
        const awsValue = field(segmentFields, 'aws');
        if (awsValue !== undefined) segmentAwsMetadata = { ...object(awsValue, `${segmentFieldsPath}.aws`) };
      }
      provider = {
        kind: 'xray',
        serviceName: segmentName,
        serviceTimeoutMs: 0,
        serviceInitialMetadata: [],
        daemonEndpoint: { ...daemonEndpoint, protocol: 'UDP' },
        ...(samplingRuleManifest === undefined ? {} : { samplingRuleManifest }),
        segmentName,
        ...(segmentOrigin === undefined ? {} : { segmentOrigin }),
        ...(segmentAwsMetadata === undefined ? {} : { segmentAwsMetadata }),
      };
    } else if (providerName === 'envoy.tracers.zipkin') {
      if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.config.trace.v3.ZipkinConfig') {
        throw new ConfigurationError(`${typedPath} must identify envoy.config.trace.v3.ZipkinConfig`);
      }
      validateProtoFields(typedValue, typedPath, 'zipkinConfig');
      const collectorServiceValue = field(typedValue, 'collector_service');
      let serviceCluster: string;
      let serviceAuthority: string;
      let servicePath: string;
      let serviceTimeoutMs = 5_000;
      let serviceInitialMetadata: HeaderAddition[] = [];
      if (collectorServiceValue !== undefined) {
        const collectorServicePath = `${typedPath}.collector_service`;
        const collectorService = object(collectorServiceValue, collectorServicePath);
        validateProtoFields(collectorService, collectorServicePath, 'httpService');
        const formatterValues = field(collectorService, 'formatters');
        if (formatterValues !== undefined && array(formatterValues, `${collectorServicePath}.formatters`).length > 0) {
          throw new ConfigurationError(`${collectorServicePath}.formatters requires the corresponding HTTP service formatter extensions`);
        }
        const httpUriPath = `${collectorServicePath}.http_uri`;
        const httpUri = object(field(collectorService, 'http_uri'), httpUriPath);
        validateProtoFields(httpUri, httpUriPath, 'httpUri');
        const uriValue = requiredString(field(httpUri, 'uri'), `${httpUriPath}.uri`);
        if (uriValue === '') throw new ConfigurationError(`${httpUriPath}.uri must be non-empty`);
        if (/[\u0000-\u001f\u007f\\]/.test(uriValue)) {
          throw new ConfigurationError(`${httpUriPath}.uri must not contain control characters or backslashes`);
        }
        const clusterValue = requiredString(field(httpUri, 'cluster'), `${httpUriPath}.cluster`);
        if (clusterValue === '') throw new ConfigurationError(`${httpUriPath}.cluster must be non-empty`);
        serviceCluster = clusterValue;
        if (uriValue.startsWith('/')) {
          validateZipkinRequestPath(uriValue, `${httpUriPath}.uri`);
          serviceAuthority = serviceCluster;
          servicePath = uriValue;
        } else {
          let uri: URL;
          try {
            uri = new URL(uriValue);
          } catch (error) {
            const detail = error instanceof Error ? error.message : 'invalid URI';
            throw new ConfigurationError(`${httpUriPath}.uri is invalid: ${detail}`);
          }
          if ((uri.protocol !== 'http:' && uri.protocol !== 'https:') || uri.host === ''
            || uri.username !== '' || uri.password !== '' || uri.hash !== '') {
            throw new ConfigurationError(`${httpUriPath}.uri must be an HTTP or HTTPS URI without credentials or a fragment`);
          }
          serviceAuthority = uri.host;
          servicePath = `${uri.pathname || '/'}${uri.search}`;
          validateZipkinRequestPath(servicePath, `${httpUriPath}.uri`);
        }
        const timeoutValue = field(httpUri, 'timeout');
        serviceTimeoutMs = parseDuration(timeoutValue, `${httpUriPath}.timeout`, serviceTimeoutMs);
        if (serviceTimeoutMs <= 0) throw new ConfigurationError(`${httpUriPath}.timeout must be positive`);
        serviceInitialMetadata = parseHeaderAdditions(
          field(collectorService, 'request_headers_to_add'),
          `${collectorServicePath}.request_headers_to_add`,
          true,
        );
      } else {
        const clusterValue = requiredString(field(typedValue, 'collector_cluster'), `${typedPath}.collector_cluster`);
        if (clusterValue === '') throw new ConfigurationError(`${typedPath}.collector_cluster must be non-empty`);
        const endpoint = requiredString(field(typedValue, 'collector_endpoint'), `${typedPath}.collector_endpoint`);
        validateZipkinRequestPath(endpoint, `${typedPath}.collector_endpoint`);
        serviceCluster = clusterValue;
        const hostnameValue = field(typedValue, 'collector_hostname');
        serviceAuthority = hostnameValue === undefined || hostnameValue === ''
          ? serviceCluster
          : requiredString(hostnameValue, `${typedPath}.collector_hostname`);
        if (hostnameValue !== undefined && hostnameValue !== '') {
          validateZipkinCollectorAuthority(serviceAuthority, `${typedPath}.collector_hostname`);
        }
        servicePath = endpoint;
      }
      const collectorEndpointVersion = parseOAuth2Enum(
        field(typedValue, 'collector_endpoint_version'),
        `${typedPath}.collector_endpoint_version`,
        ['DEPRECATED_AND_UNAVAILABLE_DO_NOT_USE', 'HTTP_JSON', 'HTTP_PROTO', 'GRPC'] as const,
        'DEPRECATED_AND_UNAVAILABLE_DO_NOT_USE',
      );
      if (collectorEndpointVersion === 'DEPRECATED_AND_UNAVAILABLE_DO_NOT_USE') {
        throw new ConfigurationError(`${typedPath}.collector_endpoint_version must be HTTP_JSON or HTTP_PROTO`);
      }
      if (collectorEndpointVersion === 'GRPC') {
        throw new ConfigurationError(`${typedPath}.collector_endpoint_version GRPC requires the Zipkin gRPC exporter`);
      }
      provider = {
        kind: 'zipkin',
        serviceName: 'envoy',
        serviceCluster,
        serviceAuthority,
        servicePath,
        serviceTimeoutMs,
        serviceInitialMetadata,
        collectorEndpointVersion,
        traceId128Bit: booleanValue(field(typedValue, 'trace_id_128bit'), `${typedPath}.trace_id_128bit`, false),
        sharedSpanContext: field(typedValue, 'shared_span_context') === undefined
          ? true
          : parseBooleanWrapper(field(typedValue, 'shared_span_context'), `${typedPath}.shared_span_context`),
        splitSpansForRequest: booleanValue(field(typedValue, 'split_spans_for_request'), `${typedPath}.split_spans_for_request`, false),
        traceContextOption: parseOAuth2Enum(
          field(typedValue, 'trace_context_option'),
          `${typedPath}.trace_context_option`,
          ['USE_B3', 'USE_B3_WITH_W3C_PROPAGATION'] as const,
          'USE_B3',
        ),
        timestampTraceIds: booleanValue(field(typedValue, 'timestamp_trace_ids'), `${typedPath}.timestamp_trace_ids`, false),
      };
    } else {
      throw new ConfigurationError(`${providerPath}.name must identify envoy.tracers.opentelemetry, envoy.tracers.zipkin, envoy.tracers.datadog, or envoy.tracers.xray`);
    }
  }

  return {
    clientSamplingFraction: parseSampling('client_sampling'),
    randomSamplingFraction: parseSampling('random_sampling'),
    overallSamplingFraction: parseSampling('overall_sampling'),
    noContextPropagation: booleanValue(
      field(tracing, 'no_context_propagation'),
      `${tracingPath}.no_context_propagation`,
      false,
    ),
    spawnUpstreamSpan,
    ...(operation === undefined || operation === '' ? {} : { operation }),
    ...(normalizedUpstreamOperation === undefined || normalizedUpstreamOperation === ''
      ? {}
      : { upstreamOperation: normalizedUpstreamOperation }),
    ...(customTags.length === 0 ? {} : { customTags }),
    maxPathTagLength,
    ...(provider === undefined ? {} : { provider }),
  };
}

function parseHttpRouteTracing(value: unknown, path: string): HttpRouteTracingConfig | undefined {
  if (value === undefined) return undefined;
  const tracing = object(value, path);
  validateProtoFields(tracing, path, 'routeTracing');
  const parseSampling = (name: string): number => {
    const percentValue = field(tracing, name);
    if (percentValue === undefined) return 1_000_000;
    const percentPath = `${path}.${name}`;
    return parseFaultFraction(percentValue, percentPath).fractionPerMillion;
  };
  const customTags = parseHttpTracingCustomTags(field(tracing, 'custom_tags'), `${path}.custom_tags`);
  const upstreamOperationValue = field(tracing, 'upstream_operation');
  const upstreamOperation = upstreamOperationValue === undefined
    ? undefined
    : stringValue(upstreamOperationValue, `${path}.upstream_operation`);
  if (upstreamOperation !== undefined && upstreamOperation !== '') {
    validateHeaderMutationFormatter(upstreamOperation, `${path}.upstream_operation`, new Set(['DURATION', 'START_TIME']));
  }
  const operationValue = field(tracing, 'operation');
  const operation = operationValue === undefined ? undefined : stringValue(operationValue, `${path}.operation`);
  if (operation !== undefined) validateHeaderMutationFormatter(operation, `${path}.operation`, new Set(['DURATION', 'START_TIME']));
  return {
    clientSamplingFraction: parseSampling('client_sampling'),
    randomSamplingFraction: parseSampling('random_sampling'),
    overallSamplingFraction: parseSampling('overall_sampling'),
    ...(operation === undefined || operation === '' ? {} : { operation }),
    ...(upstreamOperation === undefined || upstreamOperation === '' ? {} : { upstreamOperation }),
    ...(customTags.length === 0 ? {} : { customTags }),
  };
}

function parseSetFilterStateConfig(value: unknown, path: string): SetFilterStateConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'setFilterStateHttp');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.set_filter_state.v3.Config') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.set_filter_state.v3.Config`);
  }
  const values = field(config, 'on_request_headers') === undefined
    ? []
    : array(field(config, 'on_request_headers'), `${path}.on_request_headers`).map((value, index) => {
      const valuePath = `${path}.on_request_headers[${index}]`;
      const entry = object(value, valuePath);
      validateProtoFields(entry, valuePath, 'filterStateValue');
      const key = requiredString(field(entry, 'object_key'), `${valuePath}.object_key`);
      const configuredFactoryKey = field(entry, 'factory_key');
      const factoryKey = configuredFactoryKey === undefined || configuredFactoryKey === ''
        ? key
        : stringValue(configuredFactoryKey, `${valuePath}.factory_key`);
      if (factoryKey !== 'envoy.string') {
        throw new ConfigurationError(`${valuePath}.factory_key currently supports envoy.string`);
      }
      const sharedWithUpstream = field(entry, 'shared_with_upstream');
      if (sharedWithUpstream !== undefined && sharedWithUpstream !== 'NONE') {
        throw new ConfigurationError(`${valuePath}.shared_with_upstream requires internal upstream filter-state support`);
      }
      booleanValue(field(entry, 'read_only'), `${valuePath}.read_only`, false);
      const formatConfig = field(entry, 'format_string');
      if (formatConfig === undefined) throw new ConfigurationError(`${valuePath}.format_string is required`);
      const parsedFormat = parseSetFilterStateFormat(formatConfig, `${valuePath}.format_string`);
      return {
        key,
        factoryKey: 'envoy.string' as const,
        ...parsedFormat,
        skipIfEmpty: booleanValue(field(entry, 'skip_if_empty'), `${valuePath}.skip_if_empty`, false),
      };
    });
  return {
    values,
    clearRouteCache: booleanValue(field(config, 'clear_route_cache'), `${path}.clear_route_cache`, false),
  };
}

function parseFilterStateMatchers(value: unknown, path: string): FilterStateMatcher[] {
  if (value === undefined) return [];
  return array(value, path).map((entryValue, index) => {
    const entryPath = `${path}[${index}]`;
    const entry = object(entryValue, entryPath);
    validateProtoFields(entry, entryPath, 'filterStateMatcher');
    const selected = oneof(entry, entryPath, ['string_match', 'address_match']);
    if (selected === 'address_match') {
      throw new ConfigurationError(`${entryPath}.address_match requires an address-valued filter-state factory`);
    }
    return {
      key: requiredString(field(entry, 'key'), `${entryPath}.key`),
      matcher: parseStringMatcher(field(entry, 'string_match'), `${entryPath}.string_match`),
    };
  });
}

function parseHttpIpTaggingEnum(
  value: unknown,
  path: string,
  values: readonly string[],
  defaultValue: string,
): string {
  if (value === undefined) return defaultValue;
  if (typeof value === 'number') {
    const index = integer(value, path, 0, values.length - 1);
    return values[index];
  }
  const parsed = stringValue(value, path);
  if (!values.includes(parsed)) throw new ConfigurationError(`${path} must be one of ${values.join(', ')}`);
  return parsed;
}

function parseHttpIpTaggingConfig(value: unknown, path: string): HttpIpTaggingConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'ipTaggingFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.ip_tagging.v3.IPTagging') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.ip_tagging.v3.IPTagging`);
  }
  if (field(config, 'ip_tags_datasource') !== undefined) {
    throw new ConfigurationError(`${path}.ip_tags_datasource requires file-backed IP tag loading`);
  }
  const ipTagsValue = field(config, 'ip_tags');
  if (ipTagsValue === undefined) throw new ConfigurationError(`${path}.ip_tags must be configured`);
  const tags = array(ipTagsValue, `${path}.ip_tags`).map((tagValue, index) => {
    const tagPath = `${path}.ip_tags[${index}]`;
    const tag = object(tagValue, tagPath);
    validateProtoFields(tag, tagPath, 'ipTag');
    const name = requiredString(field(tag, 'ip_tag_name'), `${tagPath}.ip_tag_name`);
    return {
      name,
      ipList: parseCidrRanges(field(tag, 'ip_list'), `${tagPath}.ip_list`),
    };
  });
  if (tags.length === 0) throw new ConfigurationError(`${path}.ip_tags must contain at least one tag`);
  const headerValue = field(config, 'ip_tag_header');
  let header: string | undefined;
  let headerAction: HttpIpTaggingConfig['headerAction'] = 'APPEND_IF_EXISTS_OR_ADD';
  if (headerValue !== undefined) {
    const ipTagHeader = object(headerValue, `${path}.ip_tag_header`);
    validateProtoFields(ipTagHeader, `${path}.ip_tag_header`, 'ipTagHeader');
    header = requiredString(field(ipTagHeader, 'header'), `${path}.ip_tag_header.header`).toLowerCase();
    if (!/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(header)) {
      throw new ConfigurationError(`${path}.ip_tag_header.header must be a valid HTTP header name`);
    }
    headerAction = 'SANITIZE';
    headerAction = parseHttpIpTaggingEnum(
      field(ipTagHeader, 'action'),
      `${path}.ip_tag_header.action`,
      ['SANITIZE', 'APPEND_IF_EXISTS_OR_ADD'],
      'SANITIZE',
    ) as HttpIpTaggingConfig['headerAction'];
  }
  return {
    requestType: parseHttpIpTaggingEnum(
      field(config, 'request_type'),
      `${path}.request_type`,
      ['BOTH', 'INTERNAL', 'EXTERNAL'],
      'BOTH',
    ) as HttpIpTaggingConfig['requestType'],
    tags,
    ...(header === undefined ? {} : { header }),
    headerAction,
  };
}

function parseRbacMetadataMatcher(value: unknown, path: string): DynamicMetadataMatcher {
  const [matcher] = parseDynamicMetadataMatchers([value], path);
  if (matcher === undefined) throw new ConfigurationError(`${path} must be configured`);
  return matcher;
}

function parseRbacRule(value: unknown, path: string, ruleType: 'permission' | 'principal'): HttpRbacRule {
  const config = object(value, path);
  const fields = ruleType === 'permission' ? 'rbacPermission' : 'rbacPrincipal';
  validateProtoFields(config, path, fields);
  const ruleNames = ruleType === 'permission'
    ? [
      'and_rules', 'or_rules', 'any', 'header', 'url_path', 'destination_ip', 'destination_port',
      'destination_port_range', 'metadata', 'not_rule', 'requested_server_name', 'sourced_metadata', 'uri_template',
    ]
    : [
      'and_ids', 'or_ids', 'any', 'authenticated', 'source_ip', 'direct_remote_ip', 'remote_ip',
      'header', 'url_path', 'metadata', 'not_id', 'sourced_metadata',
    ];
  const unsupportedNames = ruleType === 'permission'
    ? ['matcher']
    : ['custom', 'filter_state'];
  const unsupportedName = unsupportedNames.find((name) => field(config, name) !== undefined);
  if (unsupportedName !== undefined) {
    throw new ConfigurationError(`${path}.${unsupportedName} requires its RBAC extension behavior`);
  }
  const selected = oneof(config, path, ruleNames);
  if (selected === 'and_rules' || selected === 'or_rules' || selected === 'and_ids' || selected === 'or_ids') {
    const setPath = `${path}.${selected}`;
    const set = object(field(config, selected), setPath);
    const isPermission = ruleType === 'permission';
    validateProtoFields(set, setPath, isPermission ? 'rbacPermissionSet' : 'rbacPrincipalSet');
    const entriesField = isPermission ? 'rules' : 'ids';
    const entries = array(field(set, entriesField), `${setPath}.${entriesField}`);
    if (entries.length === 0) throw new ConfigurationError(`${setPath}.${entriesField} must contain at least one rule`);
    const rules = entries.map((entry, index) => parseRbacRule(
      entry,
      `${setPath}.${entriesField}[${index}]`,
      ruleType,
    ));
    return { kind: selected.startsWith('and') ? 'and' : 'or', rules };
  }
  if (selected === 'any') {
    if (!booleanValue(field(config, selected), `${path}.any`, false)) {
      throw new ConfigurationError(`${path}.any must be true`);
    }
    return { kind: 'any' };
  }
  if (selected === 'header') {
    const [matcher] = parseHeaderMatches([field(config, selected)], `${path}.header`);
    if (matcher === undefined) throw new ConfigurationError(`${path}.header must be configured`);
    return { kind: 'header', matcher };
  }
  if (selected === 'url_path') {
    const pathMatcherPath = `${path}.url_path`;
    const pathMatcher = object(field(config, selected), pathMatcherPath);
    validateProtoFields(pathMatcher, pathMatcherPath, 'pathMatcher');
    return {
      kind: 'url_path',
      matcher: parseStringMatcher(field(pathMatcher, 'path'), `${pathMatcherPath}.path`),
    };
  }
  if (selected === 'uri_template') {
    return {
      kind: 'uri_template',
      template: parseUriTemplateMatchPolicy(field(config, selected), `${path}.${selected}`),
    };
  }
  if (selected === 'destination_ip' || selected === 'source_ip'
    || selected === 'remote_ip' || selected === 'direct_remote_ip') {
    const [prefix] = parseCidrRanges([field(config, selected)], `${path}.${selected}`);
    if (prefix === undefined) throw new ConfigurationError(`${path}.${selected} must be configured`);
    return { kind: selected, prefix };
  }
  if (selected === 'destination_port') {
    return {
      kind: selected,
      port: integer(field(config, selected), `${path}.${selected}`, 0, 65_535),
    };
  }
  if (selected === 'destination_port_range') {
    const rangePath = `${path}.${selected}`;
    const range = object(field(config, selected), rangePath);
    validateProtoFields(range, rangePath, 'int32Range');
    const start = integer(field(range, 'start') ?? 0, `${rangePath}.start`, 0, 65_536);
    const end = integer(field(range, 'end') ?? 0, `${rangePath}.end`, 0, 65_536);
    if (start >= end) throw new ConfigurationError(`${rangePath}.start must be less than end`);
    return { kind: selected, start, end };
  }
  if (selected === 'requested_server_name') {
    return {
      kind: selected,
      matcher: parseStringMatcher(field(config, selected), `${path}.${selected}`),
    };
  }
  if (selected === 'authenticated') {
    const authenticatedPath = `${path}.authenticated`;
    const authenticated = object(field(config, selected), authenticatedPath);
    validateProtoFields(authenticated, authenticatedPath, 'rbacAuthenticated');
    const principalName = field(authenticated, 'principal_name');
    return {
      kind: selected,
      ...(principalName === undefined
        ? {}
        : { principalName: parseStringMatcher(principalName, `${authenticatedPath}.principal_name`) }),
    };
  }
  if (selected === 'metadata' || selected === 'sourced_metadata') {
    if (selected === 'metadata') {
      return {
        kind: selected,
        source: 'DYNAMIC',
        matcher: parseRbacMetadataMatcher(field(config, selected), `${path}.${selected}`),
      };
    }
    const sourcedPath = `${path}.sourced_metadata`;
    const sourced = object(field(config, selected), sourcedPath);
    validateProtoFields(sourced, sourcedPath, 'rbacSourcedMetadata');
    return {
      kind: 'metadata',
      source: parseHttpIpTaggingEnum(
        field(sourced, 'metadata_source'),
        `${sourcedPath}.metadata_source`,
        ['DYNAMIC', 'ROUTE'],
        'DYNAMIC',
      ) as 'DYNAMIC' | 'ROUTE',
      matcher: parseRbacMetadataMatcher(
        field(sourced, 'metadata_matcher'),
        `${sourcedPath}.metadata_matcher`,
      ),
    };
  }
  if (selected === 'not_rule' || selected === 'not_id') {
    return {
      kind: 'not',
      rule: parseRbacRule(field(config, selected), `${path}.${selected}`, ruleType),
    };
  }
  throw new ConfigurationError(`${path} must specify one RBAC ${ruleType} matcher`);
}

function parseHttpMatchingInput(value: unknown, path: string): HttpRbacMatcherInput {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'typedExtensionConfig');
  const name = requiredString(field(extension, 'name'), `${path}.name`);
  const typedConfigPath = `${path}.typed_config`;
  const typedConfig = object(field(extension, 'typed_config'), typedConfigPath);
  const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${typedConfigPath} must identify an RBAC matcher input`);
  }
  const typeName = typeUrl.split('/').at(-1);
  const inputDefinitions: Record<string, { kind: HttpRbacMatcherInput['kind']; typeName: string }> = {
    'envoy.matching.inputs.source_ip': { kind: 'source_ip', typeName: 'envoy.extensions.matching.common_inputs.network.v3.SourceIPInput' },
    'envoy.matching.inputs.direct_source_ip': { kind: 'direct_source_ip', typeName: 'envoy.extensions.matching.common_inputs.network.v3.DirectSourceIPInput' },
    'envoy.matching.inputs.destination_ip': { kind: 'destination_ip', typeName: 'envoy.extensions.matching.common_inputs.network.v3.DestinationIPInput' },
    'envoy.matching.inputs.source_port': { kind: 'source_port', typeName: 'envoy.extensions.matching.common_inputs.network.v3.SourcePortInput' },
    'envoy.matching.inputs.destination_port': { kind: 'destination_port', typeName: 'envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput' },
    'envoy.matching.inputs.source_type': { kind: 'source_type', typeName: 'envoy.extensions.matching.common_inputs.network.v3.SourceTypeInput' },
    'envoy.matching.inputs.server_name': { kind: 'server_name', typeName: 'envoy.extensions.matching.common_inputs.network.v3.ServerNameInput' },
    'envoy.matching.inputs.network_namespace': { kind: 'network_namespace', typeName: 'envoy.extensions.matching.common_inputs.network.v3.NetworkNamespaceInput' },
    'envoy.matching.inputs.uri_san': { kind: 'uri_san', typeName: 'envoy.extensions.matching.common_inputs.ssl.v3.UriSanInput' },
    'envoy.matching.inputs.dns_san': { kind: 'dns_san', typeName: 'envoy.extensions.matching.common_inputs.ssl.v3.DnsSanInput' },
    'envoy.matching.inputs.subject': { kind: 'subject', typeName: 'envoy.extensions.matching.common_inputs.ssl.v3.SubjectInput' },
  };
  if (name === 'envoy.matching.inputs.request_headers') {
    if (typeName !== 'envoy.type.matcher.v3.HttpRequestHeaderMatchInput') {
      throw new ConfigurationError(`${typedConfigPath} must identify envoy.type.matcher.v3.HttpRequestHeaderMatchInput`);
    }
    validateProtoFields(typedConfig, typedConfigPath, 'httpRequestHeaderMatchInput');
    const headerName = requiredString(field(typedConfig, 'header_name'), `${typedConfigPath}.header_name`).toLowerCase();
    if (!/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(headerName)) {
      throw new ConfigurationError(`${typedConfigPath}.header_name must be a valid HTTP header name`);
    }
    return { kind: 'request_header', name: headerName };
  }
  if (name === 'envoy.matching.inputs.dynamic_metadata') {
    if (typeName !== 'envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput') {
      throw new ConfigurationError(`${typedConfigPath} must identify envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput`);
    }
    validateProtoFields(typedConfig, typedConfigPath, 'udpMatcherDynamicMetadataInput');
    const metadataPath = array(field(typedConfig, 'path'), `${typedConfigPath}.path`)
      .map((segment, index) => parseMetadataPathSegment(
        segment,
        `${typedConfigPath}.path[${index}]`,
        'udpMatcherMetadataPathSegment',
      ));
    if (metadataPath.length === 0) throw new ConfigurationError(`${typedConfigPath}.path must contain at least one segment`);
    return {
      kind: 'dynamic_metadata',
      filter: requiredString(field(typedConfig, 'filter'), `${typedConfigPath}.filter`),
      path: metadataPath,
    };
  }
  const definition = inputDefinitions[name];
  if (definition === undefined) {
    throw new ConfigurationError(`${path}.name uses an unsupported HTTP matching input ${name}`);
  }
  if (typeName !== definition.typeName) {
    throw new ConfigurationError(`${typedConfigPath} must identify ${definition.typeName}`);
  }
  validateProtoFields(typedConfig, typedConfigPath, 'emptyTypedConfig');
  return { kind: definition.kind } as HttpRbacMatcherInput;
}

function parseRbacMatcherPredicate(value: unknown, path: string): HttpRbacMatcherPredicate {
  const predicate = object(value, path);
  validateProtoFields(predicate, path, 'rbacMatcherPredicate');
  const selected = oneof(predicate, path, ['single_predicate', 'or_matcher', 'and_matcher', 'not_matcher']);
  if (selected === 'single_predicate') {
    const singlePath = `${path}.single_predicate`;
    const single = object(field(predicate, selected), singlePath);
    validateProtoFields(single, singlePath, 'rbacMatcherSinglePredicate');
    if (field(single, 'custom_match') !== undefined) {
      throw new ConfigurationError(`${singlePath}.custom_match requires its input matcher extension`);
    }
    const selectedMatcher = oneof(single, singlePath, ['value_match', 'custom_match']);
    if (selectedMatcher !== 'value_match') {
      throw new ConfigurationError(`${singlePath}.value_match must be configured`);
    }
    return {
      kind: 'single',
      input: parseHttpMatchingInput(field(single, 'input'), `${singlePath}.input`),
      matcher: parseStringMatcher(field(single, 'value_match'), `${singlePath}.value_match`),
    };
  }
  if (selected === 'or_matcher' || selected === 'and_matcher') {
    const setPath = `${path}.${selected}`;
    const set = object(field(predicate, selected), setPath);
    validateProtoFields(set, setPath, 'rbacMatcherPredicateList');
    const rules = array(field(set, 'predicate'), `${setPath}.predicate`);
    if (rules.length < 2) throw new ConfigurationError(`${setPath}.predicate must contain at least two predicates`);
    return {
      kind: selected === 'and_matcher' ? 'and' : 'or',
      rules: rules.map((rule, index) => parseRbacMatcherPredicate(rule, `${setPath}.predicate[${index}]`)),
    };
  }
  if (selected === 'not_matcher') {
    return {
      kind: 'not',
      rule: parseRbacMatcherPredicate(field(predicate, selected), `${path}.${selected}`),
    };
  }
  throw new ConfigurationError(`${path} must specify one RBAC matcher predicate`);
}

function parseRbacMatcherOnMatch(value: unknown, path: string): HttpRbacMatcherOnMatch {
  const onMatch = object(value, path);
  validateProtoFields(onMatch, path, 'rbacMatcherOnMatch');
  const keepMatching = booleanValue(field(onMatch, 'keep_matching'), `${path}.keep_matching`, false);
  const selected = oneof(onMatch, path, ['matcher', 'action']);
  if (selected === 'matcher') {
    return {
      kind: 'matcher',
      matcher: parseRbacMatcher(field(onMatch, selected), `${path}.matcher`),
      keepMatching,
    };
  }
  if (selected === 'action') {
    const extensionPath = `${path}.action`;
    const extension = object(field(onMatch, selected), extensionPath);
    validateProtoFields(extension, extensionPath, 'typedExtensionConfig');
    const extensionName = requiredString(field(extension, 'name'), `${extensionPath}.name`);
    if (extensionName !== 'envoy.filters.rbac.action') {
      throw new ConfigurationError(`${extensionPath}.name must identify envoy.filters.rbac.action`);
    }
    const actionPath = `${extensionPath}.typed_config`;
    const actionConfig = object(field(extension, 'typed_config'), actionPath);
    validateProtoFields(actionConfig, actionPath, 'rbacAction');
    const typeUrl = field(actionConfig, '@type') ?? field(actionConfig, 'type_url');
    if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.config.rbac.v3.Action') {
      throw new ConfigurationError(`${actionPath} must identify envoy.config.rbac.v3.Action`);
    }
    return {
      kind: 'action',
      name: requiredString(field(actionConfig, 'name'), `${actionPath}.name`),
      action: parseHttpIpTaggingEnum(
        field(actionConfig, 'action'),
        `${actionPath}.action`,
        ['ALLOW', 'DENY', 'LOG'],
        'ALLOW',
      ) as HttpRbacMatcherAction,
      keepMatching,
    };
  }
  throw new ConfigurationError(`${path} must specify an RBAC matcher action`);
}

function parseRbacMatcher(value: unknown, path: string): HttpRbacMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'rbacMatcher');
  const onNoMatchValue = field(matcher, 'on_no_match');
  const onNoMatch = onNoMatchValue === undefined
    ? undefined
    : parseRbacMatcherOnMatch(onNoMatchValue, `${path}.on_no_match`);
  const selected = oneof(matcher, path, ['matcher_list', 'matcher_tree']);
  if (selected === 'matcher_list') {
    const listPath = `${path}.matcher_list`;
    const list = object(field(matcher, selected), listPath);
    validateProtoFields(list, listPath, 'rbacMatcherList');
    const entries = array(field(list, 'matchers'), `${listPath}.matchers`);
    if (entries.length === 0) throw new ConfigurationError(`${listPath}.matchers must contain at least one matcher`);
    return {
      kind: 'list',
      matchers: entries.map((entryValue, index) => {
        const entryPath = `${listPath}.matchers[${index}]`;
        const entry = object(entryValue, entryPath);
        validateProtoFields(entry, entryPath, 'rbacMatcherField');
        return {
          predicate: parseRbacMatcherPredicate(field(entry, 'predicate'), `${entryPath}.predicate`),
          onMatch: parseRbacMatcherOnMatch(field(entry, 'on_match'), `${entryPath}.on_match`),
        };
      }),
      ...(onNoMatch === undefined ? {} : { onNoMatch }),
    };
  }
  const treePath = `${path}.matcher_tree`;
  const tree = object(field(matcher, selected), treePath);
  validateProtoFields(tree, treePath, 'rbacMatcherTree');
  const input = parseHttpMatchingInput(field(tree, 'input'), `${treePath}.input`);
  const treeType = oneof(tree, treePath, ['exact_match_map', 'prefix_match_map', 'custom_match']);
  if (treeType === 'custom_match') {
    throw new ConfigurationError(`${treePath}.custom_match requires its matcher extension`);
  }
  const matchMapPath = `${treePath}.${treeType}`;
  const matchMap = object(field(tree, treeType), matchMapPath);
  validateProtoFields(matchMap, matchMapPath, 'rbacMatcherMap');
  const entriesValue = field(matchMap, 'map');
  const entriesObject = entriesValue === undefined ? {} : object(entriesValue, `${matchMapPath}.map`);
  if (Object.keys(entriesObject).length === 0) {
    throw new ConfigurationError(`${matchMapPath}.map must contain at least one entry`);
  }
  const entries = Object.fromEntries(Object.entries(entriesObject).map(([key, entryValue]) => [
    key,
    parseRbacMatcherOnMatch(entryValue, `${matchMapPath}.map.${key}`),
  ]));
  return {
    kind: 'tree',
    input,
    ...(treeType === 'exact_match_map' ? { exactMatchMap: entries } : { prefixMatchMap: entries }),
    ...(onNoMatch === undefined ? {} : { onNoMatch }),
  };
}

function parseRbacPolicySet(value: unknown, path: string): HttpRbacPolicySet {
  const config = object(value, path);
  validateProtoFields(config, path, 'rbacRules');
  if (field(config, 'audit_logging_options') !== undefined) {
    throw new ConfigurationError(`${path}.audit_logging_options requires audit logger behavior`);
  }
  const action = parseHttpIpTaggingEnum(
    field(config, 'action'),
    `${path}.action`,
    ['ALLOW', 'DENY', 'LOG'],
    'ALLOW',
  ) as HttpRbacPolicySet['action'];
  const policiesValue = field(config, 'policies');
  const policiesObject = policiesValue === undefined ? {} : object(policiesValue, `${path}.policies`);
  const policies = Object.entries(policiesObject)
    .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)
    .map(([name, policyValue]) => {
    const policyPath = `${path}.policies.${name}`;
    const policy = object(policyValue, policyPath);
    validateProtoFields(policy, policyPath, 'rbacPolicy');
    const unsupportedCondition = ['condition', 'checked_condition', 'cel_config']
      .find((fieldName) => field(policy, fieldName) !== undefined);
    if (unsupportedCondition !== undefined) {
      throw new ConfigurationError(`${policyPath}.${unsupportedCondition} requires CEL evaluation`);
    }
    const permissions = array(field(policy, 'permissions'), `${policyPath}.permissions`)
      .map((entry, index) => parseRbacRule(entry, `${policyPath}.permissions[${index}]`, 'permission'));
    const principals = array(field(policy, 'principals'), `${policyPath}.principals`)
      .map((entry, index) => parseRbacRule(entry, `${policyPath}.principals[${index}]`, 'principal'));
    if (permissions.length === 0) throw new ConfigurationError(`${policyPath}.permissions must contain at least one rule`);
    if (principals.length === 0) throw new ConfigurationError(`${policyPath}.principals must contain at least one rule`);
    return { name, permissions, principals };
  });
  return { action, policies };
}

function parseHttpRbacConfig(value: unknown, path: string, requireType = true): HttpRbacConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'rbacFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (requireType && (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.rbac.v3.RBAC')) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.rbac.v3.RBAC`);
  }
  if (typeUrl !== undefined && (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.rbac.v3.RBAC')) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.rbac.v3.RBAC`);
  }
  const rules = field(config, 'rules');
  const shadowRules = field(config, 'shadow_rules');
  const matcher = field(config, 'matcher');
  const shadowMatcher = field(config, 'shadow_matcher');
  const rulesStatPrefix = stringValue(field(config, 'rules_stat_prefix') ?? '', `${path}.rules_stat_prefix`);
  const shadowRulesStatPrefix = stringValue(
    field(config, 'shadow_rules_stat_prefix') ?? '',
    `${path}.shadow_rules_stat_prefix`,
  );
  const trackPerRuleStats = booleanValue(field(config, 'track_per_rule_stats'), `${path}.track_per_rule_stats`, false);
  return {
    ...(matcher === undefined && rules !== undefined ? { rules: parseRbacPolicySet(rules, `${path}.rules`) } : {}),
    ...(matcher === undefined ? {} : { matcher: parseRbacMatcher(matcher, `${path}.matcher`) }),
    rulesStatPrefix,
    ...(shadowMatcher === undefined && shadowRules !== undefined
      ? { shadowRules: parseRbacPolicySet(shadowRules, `${path}.shadow_rules`) }
      : {}),
    ...(shadowMatcher === undefined ? {} : { shadowMatcher: parseRbacMatcher(shadowMatcher, `${path}.shadow_matcher`) }),
    shadowRulesStatPrefix,
    trackPerRuleStats,
  };
}

function parseRbacPerRouteMessage(value: unknown, path: string): HttpRbacPerRouteConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'rbacPerRoute');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.rbac.v3.RBACPerRoute') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.rbac.v3.RBACPerRoute`);
  }
  const rbacConfig = field(config, 'rbac');
  return rbacConfig === undefined
    ? { disabled: true }
    : { disabled: false, config: parseHttpRbacConfig(rbacConfig, `${path}.rbac`, false) };
}

function parseRbacPerRouteConfig(value: unknown, path: string): HttpRbacPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const entry = entries.find(([name]) => name === 'envoy.filters.http.rbac');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify an RBAC per-route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseRbacPerRouteMessage(nested, `${configPath}.config`);
  }
  return parseRbacPerRouteMessage(config, configPath);
}

function parseCorsPerFilterConfig(value: unknown, path: string): CorsPerFilterConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const corsEntries = entries.filter(([name]) => name === 'envoy.filters.http.cors');
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  if (corsEntries.length === 0) return undefined;
  const [filterName, configValue] = corsEntries[0];
  const configPath = `${path}.${filterName}`;
  const config = object(configValue, configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a CORS filter configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    const nested = field(config, 'config');
    if (disabled) return { disabled: true };
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    const nestedConfig = object(nested, `${configPath}.config`);
    const nestedTypeUrl = field(nestedConfig, '@type') ?? field(nestedConfig, 'type_url');
    if ((nestedTypeUrl === undefined || nestedTypeUrl === '')
      && Object.keys(nestedConfig).every((name) => name === '@type' || name === 'type_url')) {
      return { disabled: false };
    }
    return { policy: parseCorsPolicyAny(nested, `${configPath}.config`), disabled };
  }
  return { policy: parseCorsPolicyAny(config, configPath), disabled: false };
}

function parseLegacyCorsPolicy(value: unknown, path: string): CorsPolicy | undefined {
  return value === undefined ? undefined : parseCorsPolicy(value, path, 'legacyCorsPolicy');
}

const supportedHttpPerFilterConfigNames = new Set([
  'envoy.filters.http.api_key_auth',
  'envoy.filters.http.basic_auth',
  'envoy.filters.http.ext_authz',
  'envoy.filters.http.jwt_authn',
  'envoy.filters.http.oauth2',
  'envoy.filters.http.buffer',
  'envoy.filters.http.body_size_limit',
  'envoy.filters.http.cors',
  'envoy.filters.http.csrf',
  'envoy.filters.http.fault',
  'envoy.filters.http.header_mutation',
  'envoy.filters.http.json_to_metadata',
  'envoy.filters.http.compressor',
  'envoy.filters.http.local_ratelimit',
  'envoy.filters.http.ratelimit',
  'envoy.filters.http.rbac',
]);

function parseHttpCsrfPerRouteConfig(value: unknown, path: string): HttpCsrfPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.csrf');
  if (entry === undefined) return undefined;
  const [filterName, configValue] = entry;
  const configPath = `${path}.${filterName}`;
  const config = object(configValue, configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a CSRF per-route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) {
      throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    }
    return { disabled: false, config: parseHttpCsrfConfig(nested, `${configPath}.config`) };
  }
  if (typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.csrf.v3.CsrfPolicy') {
    throw new ConfigurationError(`${configPath} must identify envoy.extensions.filters.http.csrf.v3.CsrfPolicy`);
  }
  return { disabled: false, config: parseHttpCsrfConfig(config, configPath) };
}

function parseRegexRewrite(value: unknown, path: string): RegexRewrite {
  const rewrite = object(value, path);
  const pattern = parseRegexMatcher(field(rewrite, 'pattern'), `${path}.pattern`);
  const substitution = stringValue(field(rewrite, 'substitution'), `${path}.substitution`);
  const groupCount = compileSafeRegex(pattern).groupCount();
  for (let index = 0; index < substitution.length; index += 1) {
    if (substitution[index] !== '\\') continue;
    const next = substitution[index + 1];
    if (next === '\\') {
      index += 1;
      continue;
    }
    if (next === undefined || !/[0-9]/.test(next)) {
      throw new ConfigurationError(`${path}.substitution must escape a digit or backslash after each backslash`);
    }
    if (Number(next) > groupCount) {
      throw new ConfigurationError(`${path}.substitution references capture group ${next}, but the pattern has ${groupCount}`);
    }
    index += 1;
  }
  return { pattern, substitution };
}

function parseHashHeaderRewrite(value: unknown, path: string): RegexRewrite {
  const rewrite = object(value, path);
  validateProtoFields(rewrite, path, 'hashHeaderRegexRewrite');
  const pattern = parseRegexMatcher(field(rewrite, 'pattern'), `${path}.pattern`);
  const substitution = stringValue(field(rewrite, 'substitution'), `${path}.substitution`);
  let compiled;
  try {
    compiled = compileSafeRegex(pattern);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ConfigurationError(`${path}.pattern is not a valid RE2 expression: ${detail}`);
  }
  for (let index = 0; index < substitution.length; index += 1) {
    if (substitution[index] !== '\\') continue;
    const next = substitution[index + 1];
    if (next === '\\') {
      index += 1;
      continue;
    }
    if (next === undefined || !/[0-9]/.test(next)) {
      throw new ConfigurationError(`${path}.substitution must escape a digit or backslash after each backslash`);
    }
    if (Number(next) > compiled.groupCount()) {
      throw new ConfigurationError(`${path}.substitution references capture group ${next}, but the pattern has ${compiled.groupCount()}`);
    }
    index += 1;
  }
  return { pattern, substitution };
}

function parseRouteHashPolicies(value: unknown, path: string): RouteHashPolicy[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const policy = object(entry, itemPath);
    validateProtoFields(policy, itemPath, 'routeHashPolicy');
    const selected = oneof(policy, itemPath, [
      'header',
      'cookie',
      'connection_properties',
      'query_parameter',
      'filter_state',
    ]);
    const terminal = booleanValue(field(policy, 'terminal'), `${itemPath}.terminal`, false);
    if (selected === 'header') {
      const config = object(field(policy, selected), `${itemPath}.header`);
      validateProtoFields(config, `${itemPath}.header`, 'hashHeaderPolicy');
      const name = requiredString(field(config, 'header_name'), `${itemPath}.header.header_name`);
      if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(name)) {
        throw new ConfigurationError(`${itemPath}.header.header_name must be an HTTP header name`);
      }
      const regexRewriteValue = field(config, 'regex_rewrite');
      const regexRewrite = regexRewriteValue === undefined
        ? undefined
        : parseHashHeaderRewrite(regexRewriteValue, `${itemPath}.header.regex_rewrite`);
      return {
        kind: 'header',
        name: name.toLowerCase(),
        ...(regexRewrite === undefined ? {} : { regexRewrite }),
        terminal,
      };
    }
    if (selected === 'cookie') {
      const config = object(field(policy, selected), `${itemPath}.cookie`);
      validateProtoFields(config, `${itemPath}.cookie`, 'hashCookiePolicy');
      const ttlValue = field(config, 'ttl');
      const ttlSeconds = ttlValue === undefined
        ? undefined
        : Math.floor(parseDuration(ttlValue, `${itemPath}.cookie.ttl`, 0) / 1_000);
      const attributesValue = field(config, 'attributes');
      const attributes = attributesValue === undefined ? [] : array(attributesValue, `${itemPath}.cookie.attributes`).map((attribute, attributeIndex) => {
        const attributePath = `${itemPath}.cookie.attributes[${attributeIndex}]`;
        const configAttribute = object(attribute, attributePath);
        validateProtoFields(configAttribute, attributePath, 'hashCookieAttribute');
        const name = requiredString(field(configAttribute, 'name'), `${attributePath}.name`);
        const attributeValue = field(configAttribute, 'value');
        return { name, value: attributeValue === undefined ? '' : stringValue(attributeValue, `${attributePath}.value`) };
      });
      const cookiePathValue = field(config, 'path');
      return {
        kind: 'cookie',
        name: requiredString(field(config, 'name'), `${itemPath}.cookie.name`),
        terminal,
        ...(ttlSeconds === undefined ? {} : { ttlSeconds }),
        ...(cookiePathValue === undefined ? {} : { path: stringValue(cookiePathValue, `${itemPath}.cookie.path`) }),
        attributes,
      };
    }
    if (selected === 'connection_properties') {
      const config = object(field(policy, selected), `${itemPath}.connection_properties`);
      validateProtoFields(config, `${itemPath}.connection_properties`, 'hashConnectionProperties');
      return {
        kind: 'source_ip',
        sourceIp: booleanValue(field(config, 'source_ip'), `${itemPath}.connection_properties.source_ip`, false),
        terminal,
      };
    }
    if (selected === 'query_parameter') {
      const config = object(field(policy, selected), `${itemPath}.query_parameter`);
      validateProtoFields(config, `${itemPath}.query_parameter`, 'hashQueryParameterPolicy');
      return { kind: 'query_parameter', name: requiredString(field(config, 'name'), `${itemPath}.query_parameter.name`), terminal };
    }
    const config = object(field(policy, selected), `${itemPath}.filter_state`);
    validateProtoFields(config, `${itemPath}.filter_state`, 'hashFilterStatePolicy');
    return { kind: 'filter_state', key: requiredString(field(config, 'key'), `${itemPath}.filter_state.key`), terminal };
  });
}

function parseRequestHeaderFormatter(value: unknown, path: string): string {
  const formatter = stringValue(value, path);
  for (const token of formatter.match(/%[^%]*%/g) ?? []) {
    const match = /^%REQ\(([^()?]+)(?:\?([^()?]+))?\)%$/i.exec(token);
    if (!match || !/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(match[1]) || (match[2] !== undefined && !/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(match[2]))) {
      throw new ConfigurationError(`${path} supports request-header formatter tokens in the form %REQ(header)%`);
    }
  }
  return formatter;
}

const headerMutationFormatterHeaderCommands = new Set([
  'REQ',
  'REQUEST_HEADER',
  'RESP',
  'RESPONSE_HEADER',
  'TRAILER',
  'RESPONSE_TRAILER',
]);
const headerMutationFormatterNoArgumentCommands = new Set([
  'PROTOCOL',
  'ROUTE_NAME',
  'RESPONSE_CODE',
  'DOWNSTREAM_DIRECT_REMOTE_ADDRESS',
  'DOWNSTREAM_DIRECT_REMOTE_PORT',
  'DOWNSTREAM_DIRECT_LOCAL_ADDRESS',
  'DOWNSTREAM_DIRECT_LOCAL_PORT',
  'DOWNSTREAM_REMOTE_ADDRESS',
  'DOWNSTREAM_REMOTE_PORT',
  'DOWNSTREAM_LOCAL_ADDRESS',
  'DOWNSTREAM_LOCAL_PORT',
]);
const headerMutationFormatterAddressMaskCommands = new Set([
  'DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT',
  'DOWNSTREAM_DIRECT_LOCAL_ADDRESS_WITHOUT_PORT',
  'DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT',
  'DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT',
]);

function isFormatterHeaderName(value: string): boolean {
  return /^:?[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(value);
}

function isFormatterDynamicMetadataPath(value: string): boolean {
  return value.length > 0 && value.split(':').every((part) => part.length > 0);
}

const headerMutationFormatterMetadataTypes = new Set([
  'CLUSTER',
  'DYNAMIC',
  'ROUTE',
  'UPSTREAM_HOST',
  'VIRTUAL_HOST',
  'LISTENER',
  'LISTENER_FILTER_CHAIN',
]);

function validateHeaderMutationFormatter(
  value: string,
  path: string,
  additionalNoArgumentCommands: ReadonlySet<string> = new Set(),
  allowUnknownCommands = false,
  additionalFormatterCommands: ReadonlySet<string> = new Set(),
): void {
  for (let index = 0; index < value.length;) {
    if (value[index] !== '%') {
      index += 1;
      continue;
    }
    if (value[index + 1] === '%') {
      index += 2;
      continue;
    }
    const end = findFormatterTokenEnd(value, index);
    if (end === undefined) {
      if (allowUnknownCommands) break;
      throw new ConfigurationError(`${path} has an unterminated formatter operator`);
    }
    const token = value.slice(index + 1, end - 1);
    const match = parseFormatterToken(token);
    if (match === undefined) {
      if (allowUnknownCommands) {
        index = end;
        continue;
      }
      throw new ConfigurationError(`${path} uses an unsupported HTTP header formatter operator`);
    }
    const { command, argument, length } = match;
    if (command === 'CEL' || command === 'TYPED_CEL') {
      if (!additionalFormatterCommands.has(command)) {
        throw new ConfigurationError(`${path} uses an unsupported HTTP header formatter operator`);
      }
      if (argument === undefined || argument.trim().length === 0) {
        throw new ConfigurationError(`${path} ${command} requires a CEL expression`);
      }
      try {
        parseEnvoyCelExpression(argument);
      } catch {
        throw new ConfigurationError(`${path} contains an invalid ${command} expression`);
      }
    }
    if (headerMutationFormatterHeaderCommands.has(command)
      || command === 'REQ_WITHOUT_QUERY' && additionalFormatterCommands.has(command)) {
      const [headerName, fallbackName, extraFallback] = (argument ?? '').split('?');
      if (argument === undefined || headerName === '' || extraFallback !== undefined
        || !isFormatterHeaderName(headerName)
        || (fallbackName !== undefined && !isFormatterHeaderName(fallbackName))) {
        throw new ConfigurationError(`${path} header formatter operators require valid header names`);
      }
    } else if (command === 'FILE_CONTENT' && additionalFormatterCommands.has(command)) {
      const filePathParts = argument?.split(':') ?? [];
      if (filePathParts.length < 1 || filePathParts.length > 2
        || filePathParts.some((part) => part.length === 0)) {
        throw new ConfigurationError(`${path} FILE_CONTENT requires a file path and optional watch directory`);
      }
    } else if (command === 'SECRET' && additionalFormatterCommands.has(command)) {
      if (argument === undefined) {
        throw new ConfigurationError(`${path} SECRET requires a configured secret lookup name`);
      }
    } else if ((command === 'CEL' || command === 'TYPED_CEL') && additionalFormatterCommands.has(command)) {
      // CEL syntax and the required expression were validated above.
    } else if (command === 'PATH') {
      const parameters = argument?.split(':') ?? [];
      if (parameters.length > 2
        || (parameters[0] !== undefined && parameters[0] !== '' && parameters[0] !== 'WQ' && parameters[0] !== 'NQ')
        || (parameters[1] !== undefined && parameters[1] !== ''
          && parameters[1] !== 'ORIG' && parameters[1] !== 'PATH' && parameters[1] !== 'ORIG_OR_PATH')) {
        throw new ConfigurationError(`${path} PATH formatter arguments must use WQ or NQ and ORIG, PATH, or ORIG_OR_PATH`);
      }
    } else if (command === 'QUERY_PARAM') {
      if (argument === undefined || argument.length === 0) {
        throw new ConfigurationError(`${path} QUERY_PARAM requires a query parameter name`);
      }
    } else if (command === 'QUERY_PARAMS') {
      if (argument !== undefined && argument !== '' && argument !== 'ORIG' && argument !== 'DECODED') {
        throw new ConfigurationError(`${path} QUERY_PARAMS supports ORIG and DECODED`);
      }
    } else if (command === 'FILTER_STATE') {
      if (argument === undefined || argument.length === 0) {
        throw new ConfigurationError(`${path} FILTER_STATE requires a filter state key`);
      }
    } else if (command === 'DYNAMIC_METADATA') {
      if (argument === undefined || !isFormatterDynamicMetadataPath(argument)) {
        throw new ConfigurationError(`${path} DYNAMIC_METADATA requires a namespace and non-empty nested keys`);
      }
    } else if (command === 'METADATA') {
      const metadataPath = argument?.split(':') ?? [];
      if (!headerMutationFormatterMetadataTypes.has(metadataPath[0] ?? '')) {
        throw new ConfigurationError(`${path} METADATA requires a supported metadata type`);
      }
      if (metadataPath.length < 2 || !isFormatterDynamicMetadataPath(metadataPath.slice(1).join(':'))) {
        throw new ConfigurationError(`${path} METADATA requires a namespace and non-empty nested keys`);
      }
    } else if (headerMutationFormatterAddressMaskCommands.has(command)) {
      if (argument !== undefined && (!/^\d+$/.test(argument) || !Number.isSafeInteger(Number(argument)) || Number(argument) > 128)) {
        throw new ConfigurationError(`${path} ${command} prefix length must be an integer from 0 through 128`);
      }
    } else if (headerMutationFormatterNoArgumentCommands.has(command)
      || additionalNoArgumentCommands.has(command)) {
      if (argument !== undefined) {
        throw new ConfigurationError(`${path} ${command} does not take an argument`);
      }
    } else if (!allowUnknownCommands) {
      throw new ConfigurationError(`${path} uses an unsupported HTTP header formatter operator`);
    }
    if (length !== undefined && !Number.isSafeInteger(Number(length))) {
      throw new ConfigurationError(`${path} formatter truncation length must be a safe integer`);
    }
    index = end;
  }
}

const parsePathRewrite = parseRequestHeaderFormatter;

function parseDuration(value: unknown, path: string, fallbackMs: number): number {
  if (value === undefined) return fallbackMs;
  if (typeof value === 'string') {
    const match = /^(-?)(\d+)(?:\.(\d{1,9}))?s$/.exec(value);
    if (match === null || match[0] !== value) {
      throw new ConfigurationError(`${path} must use a protobuf duration such as 0.250s or 5s`);
    }
    const seconds = BigInt(match[2]);
    const fractionalNanoseconds = BigInt((match[3] ?? '').padEnd(9, '0'));
    if (match[1] === '-' && (seconds > 0n || fractionalNanoseconds > 0n)) {
      throw new ConfigurationError(`${path} must be a non-negative safe duration`);
    }
    const milliseconds = seconds * 1_000n + (fractionalNanoseconds + 999_999n) / 1_000_000n;
    if (milliseconds > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new ConfigurationError(`${path} must be a non-negative safe duration`);
    }
    return Number(milliseconds);
  }
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    const duration = value as JsonObject;
    validateProtoFields(duration, path, 'duration');
    const seconds = duration.seconds === undefined ? 0 : Number(duration.seconds);
    const nanos = duration.nanos === undefined ? 0 : Number(duration.nanos);
    if (!Number.isSafeInteger(seconds) || !Number.isInteger(nanos) || Math.abs(nanos) > 999_999_999 || (seconds > 0 && nanos < 0) || (seconds < 0 && nanos > 0)) {
      throw new ConfigurationError(`${path} must contain valid protobuf seconds and nanos`);
    }
    const rawMilliseconds = seconds * 1_000 + nanos / 1_000_000;
    const milliseconds = Math.ceil(rawMilliseconds);
    if (!Number.isSafeInteger(milliseconds) || rawMilliseconds < 0) {
      throw new ConfigurationError(`${path} must be a non-negative safe duration`);
    }
    return milliseconds;
  }
  throw new ConfigurationError(`${path} must be a duration string or a seconds/nanos object`);
}

function parseDurationWholeSeconds(value: unknown, path: string, fallbackSeconds: number): number {
  if (value === undefined) return fallbackSeconds;
  parseDuration(value, path, 0);
  if (typeof value === 'string') {
    const match = /^(-?)(\d+)(?:\.(\d{1,9}))?s$/.exec(value);
    if (match === null) throw new ConfigurationError(`${path} must use a protobuf duration such as 0.250s or 5s`);
    return Number(match[2]);
  }
  const duration = value as JsonObject;
  const seconds = duration.seconds === undefined ? 0 : Number(duration.seconds);
  if (!Number.isSafeInteger(seconds) || seconds < 0) {
    throw new ConfigurationError(`${path} must be a non-negative safe duration`);
  }
  return seconds;
}

function parseTlsCipherSuites(value: unknown, path: string): string[] | undefined {
  if (value === undefined) return undefined;
  const cipherSuites = array(value, path).map((cipher, index) =>
    requiredString(cipher, `${path}[${index}]`),
  );
  if (cipherSuites.length === 0) return undefined;
  for (const [index, cipher] of cipherSuites.entries()) {
    if (!supportedLegacyTlsCipherSuites.has(cipher.toLowerCase())) {
      throw new ConfigurationError(`${path}[${index}] cipher suite ${cipher} is unsupported by the TLS runtime`);
    }
  }
  return cipherSuites;
}

function parseTlsEcdhCurves(value: unknown, path: string): string[] | undefined {
  if (value === undefined) return undefined;
  const ecdhCurves = array(value, path).map((curve, index) => requiredString(curve, `${path}[${index}]`));
  if (ecdhCurves.length === 0) return undefined;
  for (const [index, curve] of ecdhCurves.entries()) {
    if (curve !== curve.trim() || curve.includes(':') || curve.toLowerCase() === 'auto') {
      throw new ConfigurationError(`${path}[${index}] must be a single TLS group name`);
    }
  }
  try {
    createSecureContext({ ecdhCurve: ecdhCurves.join(':') });
  } catch {
    throw new ConfigurationError(`${path} contains a TLS group unsupported by the TLS runtime: ${ecdhCurves.join(', ')}`);
  }
  return ecdhCurves;
}

function parseTlsSignatureAlgorithms(value: unknown, path: string): string[] | undefined {
  if (value === undefined) return undefined;
  const signatureAlgorithms = array(value, path).map((algorithm, index) => requiredString(algorithm, `${path}[${index}]`));
  if (signatureAlgorithms.length === 0) return undefined;
  for (const [index, algorithm] of signatureAlgorithms.entries()) {
    if (algorithm !== algorithm.trim() || algorithm.includes(':') || ['auto', 'default'].includes(algorithm.toLowerCase())) {
      throw new ConfigurationError(`${path}[${index}] must be a single TLS signature algorithm name`);
    }
  }
  try {
    createSecureContext({ sigalgs: signatureAlgorithms.join(':') });
  } catch {
    throw new ConfigurationError(`${path} contains a signature algorithm unsupported by the TLS runtime: ${signatureAlgorithms.join(', ')}`);
  }
  return signatureAlgorithms;
}

const tlsComplianceProfiles: Record<TlsCompliancePolicy, TlsComplianceProfile> = {
  FIPS_202205: {
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.3',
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
  },
  CNSA2_202603: {
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    cipherSuites: ['TLS_AES_256_GCM_SHA384'],
    ecdhCurves: ['MLKEM1024'],
    signatureAlgorithms: [
      'ecdsa_secp384r1_sha384',
      'rsa_pss_rsae_sha384',
      'rsa_pkcs1_sha384',
    ],
  },
  CNSA1_202603: {
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.3',
    cipherSuites: [
      'ECDHE-ECDSA-AES256-GCM-SHA384',
      'ECDHE-RSA-AES256-GCM-SHA384',
      'TLS_AES_256_GCM_SHA384',
    ],
    ecdhCurves: ['MLKEM1024', 'P-384'],
    signatureAlgorithms: [
      'ecdsa_secp384r1_sha384',
      'rsa_pss_rsae_sha384',
      'rsa_pkcs1_sha384',
    ],
  },
};

function parseTlsCompliancePolicy(value: JsonObject, path: string): TlsCompliancePolicy | undefined {
  const pluralValue = field(value, 'compliance_policies');
  const singularValue = field(value, 'compliance_policy');
  if (pluralValue !== undefined && singularValue !== undefined) {
    throw new ConfigurationError(`${path} must set only one compliance policy field`);
  }
  const selectedValue = pluralValue ?? singularValue;
  if (selectedValue === undefined) return undefined;
  const policyPath = `${path}.${pluralValue === undefined ? 'compliance_policy' : 'compliance_policies'}`;
  const policies = Array.isArray(selectedValue) ? array(selectedValue, policyPath) : [selectedValue];
  if (policies.length === 0) return undefined;
  if (policies.length > 1) throw new ConfigurationError(`${policyPath} supports at most one TLS compliance policy`);
  switch (policies[0]) {
    case 'FIPS_202205':
    case 0:
      return 'FIPS_202205';
    case 'CNSA2_202603':
    case 1:
      return 'CNSA2_202603';
    case 'CNSA1_202603':
    case 2:
      return 'CNSA1_202603';
    default:
      throw new ConfigurationError(`${policyPath}[0] must be FIPS_202205, CNSA2_202603, or CNSA1_202603`);
  }
}

function applyTlsCompliancePolicy(
  policy: TlsCompliancePolicy,
  path: string,
): TlsComplianceProfile {
  const configuredProfile = tlsComplianceProfiles[policy];
  const createProfileContext = (profile: TlsComplianceProfile): void => {
    createSecureContext({
      minVersion: profile.minVersion,
      maxVersion: profile.maxVersion,
      ciphers: profile.cipherSuites.join(':'),
      ecdhCurve: profile.ecdhCurves.join(':'),
      sigalgs: profile.signatureAlgorithms.join(':'),
    });
  };
  if (policy === 'CNSA1_202603') {
    try {
      createProfileContext(configuredProfile);
      return configuredProfile;
    } catch {
      const p384FallbackProfile = { ...configuredProfile, ecdhCurves: ['P-384'] };
      try {
        createProfileContext(p384FallbackProfile);
        return p384FallbackProfile;
      } catch {
        throw new ConfigurationError(`${path} requires TLS runtime support for its cipher suites, ECDH groups, and signature algorithms`);
      }
    }
  }
  try {
    createProfileContext(configuredProfile);
  } catch {
    throw new ConfigurationError(`${path} requires TLS runtime support for its cipher suites, ECDH groups, and signature algorithms`);
  }
  return configuredProfile;
}

const grpcRetryOnTokens = new Set([
  'cancelled',
  'deadline-exceeded',
  'resource-exhausted',
  'unavailable',
  'internal',
]);

const supportedRetryOnTokens = new Set([
  '5xx',
  'gateway-error',
  'connect-failure',
  'envoy-ratelimited',
  'retriable-4xx',
  'refused-stream',
  'retriable-status-codes',
  'retriable-headers',
  'reset',
  'reset-before-request',
  ...grpcRetryOnTokens,
]);

function parseRetryPolicy(value: unknown, path: string): RetryPolicy {
  const policy = object(value, path);
  validateProtoFields(policy, path, 'retryPolicy');
  for (const unsupported of [
    'retry_policy_typed_config',
    'rate_limited_retry_back_off',
    'retry_priority',
    'retry_host_predicate',
    'retry_options_predicates',
    'host_selection_retry_max_attempts',
    'refresh_cluster_on_retry',
    'per_try_idle_timeout',
  ]) {
    if (hasConfiguredValue(field(policy, unsupported))) {
      throw new ConfigurationError(`${path}.${unsupported} requires its retry behavior`);
    }
  }

  const retryOnValue = field(policy, 'retry_on');
  const retryOnText = retryOnValue === undefined ? '' : stringValue(retryOnValue, `${path}.retry_on`);
  const retryOn = [...new Set(retryOnText.split(',').map((token) => token.trim()).filter(Boolean))];
  for (const token of retryOn) {
    if (token === 'http3-post-connect-failure') {
      throw new ConfigurationError(`${path}.retry_on http3-post-connect-failure requires HTTP/3 upstream transport`);
    }
    if (!supportedRetryOnTokens.has(token)) {
      throw new ConfigurationError(`${path}.retry_on contains unsupported condition ${token}`);
    }
  }

  const numRetriesValue = field(policy, 'num_retries');
  const numRetries = numRetriesValue === undefined
    ? 1
    : uintValue(numRetriesValue, `${path}.num_retries`, 4_294_967_295);
  const perTryTimeoutValue = field(policy, 'per_try_timeout');
  const perTryTimeoutMs = parseDuration(perTryTimeoutValue, `${path}.per_try_timeout`, 0);
  if (perTryTimeoutValue !== undefined && perTryTimeoutMs === 0) {
    throw new ConfigurationError(`${path}.per_try_timeout must be greater than zero`);
  }
  const retryBackOffValue = field(policy, 'retry_back_off');
  let baseIntervalMs = 25;
  let maxIntervalMs = 250;
  if (retryBackOffValue !== undefined) {
    const backOff = object(retryBackOffValue, `${path}.retry_back_off`);
    baseIntervalMs = parseDuration(field(backOff, 'base_interval'), `${path}.retry_back_off.base_interval`, -1);
    if (baseIntervalMs <= 0) {
      throw new ConfigurationError(`${path}.retry_back_off.base_interval must be greater than zero`);
    }
    const defaultMaxIntervalMs = baseIntervalMs * 10;
    if (!Number.isSafeInteger(defaultMaxIntervalMs)) {
      throw new ConfigurationError(`${path}.retry_back_off.base_interval is too large to derive max_interval`);
    }
    maxIntervalMs = parseDuration(field(backOff, 'max_interval'), `${path}.retry_back_off.max_interval`, defaultMaxIntervalMs);
    if (maxIntervalMs <= 0 || maxIntervalMs < baseIntervalMs) {
      throw new ConfigurationError(`${path}.retry_back_off.max_interval must be at least base_interval`);
    }
  }

  const retriableStatusCodeValues = field(policy, 'retriable_status_codes');
  const retriableStatusCodes = retriableStatusCodeValues === undefined
    ? []
    : array(retriableStatusCodeValues, `${path}.retriable_status_codes`).map((code, index) =>
      integer(code, `${path}.retriable_status_codes[${index}]`, 100, 599),
    );
  return {
    retryOn,
    numRetries,
    perTryTimeoutMs,
    baseIntervalMs,
    maxIntervalMs,
    retriableStatusCodes,
    retriableHeaders: parseHeaderMatches(field(policy, 'retriable_headers'), `${path}.retriable_headers`),
    retriableRequestHeaders: parseHeaderMatches(field(policy, 'retriable_request_headers'), `${path}.retriable_request_headers`),
  };
}

function parseRequestBodyBufferLimits(value: JsonObject, path: string): RequestBodyBufferLimits {
  const requestBodyBufferLimitValue = field(value, 'request_body_buffer_limit');
  const legacyRequestBodyBufferLimitValue = field(value, 'per_request_buffer_limit_bytes');
  if (requestBodyBufferLimitValue !== undefined && legacyRequestBodyBufferLimitValue !== undefined) {
    throw new ConfigurationError(`${path} may set only one of request_body_buffer_limit and per_request_buffer_limit_bytes`);
  }
  if (requestBodyBufferLimitValue !== undefined) {
    return { requestBodyBufferLimit: uintValue(requestBodyBufferLimitValue, `${path}.request_body_buffer_limit`, Number.MAX_SAFE_INTEGER) };
  }
  if (legacyRequestBodyBufferLimitValue !== undefined) {
    return { legacyRequestBodyBufferLimit: uintValue(legacyRequestBodyBufferLimitValue, `${path}.per_request_buffer_limit_bytes`, 4_294_967_295) };
  }
  return {};
}

function parseAddress(
  value: unknown,
  path: string,
  allowPortZero = false,
  requireIp = false,
  allowUdp = false,
): NetworkAddress {
  const address = object(value, path);
  validateProtoFields(address, path, 'address');
  const addressKind = oneof(address, path, ['socket_address', 'pipe', 'envoy_internal_address']);
  if (addressKind === 'envoy_internal_address') {
    throw new ConfigurationError(`${path}.envoy_internal_address requires internal listener support`);
  }
  if (addressKind === 'pipe') {
    const pipePath = `${path}.pipe`;
    const pipe = object(field(address, 'pipe'), pipePath);
    validateProtoFields(pipe, pipePath, 'pipe');
    const socketPath = requiredString(field(pipe, 'path'), `${pipePath}.path`);
    if (socketPath.includes('\0')) {
      throw new ConfigurationError(`${pipePath}.path must not contain a null character`);
    }
    if (socketPath.startsWith('@') && process.platform !== 'linux') {
      throw new ConfigurationError(`${pipePath}.path abstract sockets require Linux`);
    }
    if (process.platform !== 'win32' && Buffer.byteLength(socketPath) >= 108) {
      throw new ConfigurationError(`${pipePath}.path exceeds the Unix-domain socket path limit`);
    }
    const modeValue = field(pipe, 'mode');
    const mode = modeValue === undefined ? 0 : integer(modeValue, `${pipePath}.mode`, 0, 511);
    if (socketPath.startsWith('@') && mode !== 0) {
      throw new ConfigurationError(`${pipePath}.mode must be zero for abstract sockets`);
    }
    return { kind: 'pipe', path: socketPath, mode };
  }
  const socketAddressPath = `${path}.socket_address`;
  const socketAddress = object(field(address, 'socket_address'), socketAddressPath);
  validateProtoFields(socketAddress, socketAddressPath, 'socketAddress');
  const protocol = field(socketAddress, 'protocol');
  if (protocol !== undefined && protocol !== 'TCP' && !(allowUdp && protocol === 'UDP')) {
    throw new ConfigurationError(`${socketAddressPath}.protocol must be ${allowUdp ? 'TCP or UDP' : 'TCP'}`);
  }
  const host = requiredString(field(socketAddress, 'address'), `${socketAddressPath}.address`);
  if (requireIp && isIP(host) === 0) {
    throw new ConfigurationError(`${socketAddressPath}.address must be an IP address for a static cluster`);
  }
  if (hasConfiguredValue(field(socketAddress, 'network_namespace_filepath'))) {
    throw new ConfigurationError(`${socketAddressPath}.network_namespace_filepath requires network-namespace socket support`);
  }
  if (field(socketAddress, 'resolver_name') !== undefined && field(socketAddress, 'resolver_name') !== '') {
    throw new ConfigurationError(`${socketAddressPath}.resolver_name requires custom address resolution`);
  }
  if (field(socketAddress, 'ipv4_compat') === true) {
    throw new ConfigurationError(`${socketAddressPath}.ipv4_compat requires IPv4-mapped IPv6 support`);
  }
  const portField = oneof(socketAddress, `${socketAddressPath}.port_specifier`, ['port_value', 'named_port']);
  if (portField !== 'port_value') {
    throw new ConfigurationError(`${socketAddressPath}.named_port requires named-port resolution`);
  }
  const port = integer(field(socketAddress, 'port_value'), `${socketAddressPath}.port_value`, allowPortZero ? 0 : 1, 65_535);
  return { kind: 'socket_address', host, port, ...(protocol === 'UDP' ? { protocol: 'UDP' } : {}) };
}

function parseAdminConfig(value: unknown): AdminConfig {
  const path = 'bootstrap.admin';
  const admin = object(value, path);
  validateProtoFields(admin, path, 'admin');
  rejectConfiguredFields(admin, path, ['access_log', 'profile_path', 'socket_options'], 'admin access logging, profiling, and socket options');
  const accessLogPathValue = field(admin, 'access_log_path');
  if (accessLogPathValue !== undefined && accessLogPathValue !== '') {
    const accessLogPath = stringValue(accessLogPathValue, `${path}.access_log_path`);
    if (accessLogPath !== '/dev/null') {
      throw new ConfigurationError(`${path}.access_log_path requires admin access logging`);
    }
  }
  rejectConfiguredFields(admin, path, ['ignore_global_conn_limit'], 'global admin connection limits');
  const addressValue = field(admin, 'address');
  const allowPathsValue = field(admin, 'allow_paths');
  const allowPaths = allowPathsValue === undefined
    ? undefined
    : array(allowPathsValue, `${path}.allow_paths`).map((matcher, index) =>
      parseStringMatcher(matcher, `${path}.allow_paths[${index}]`));
  return {
    ...(addressValue === undefined ? {} : { address: parseAddress(addressValue, `${path}.address`, true) }),
    ...(allowPaths === undefined ? {} : { allowPaths }),
  };
}

const envoyTlsProtocols = ['TLS_AUTO', 'TLSv1_0', 'TLSv1_1', 'TLSv1_2', 'TLSv1_3'] as const;
const nodeTlsProtocols: TlsProtocolVersion[] = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];

function parseTlsProtocolVersion(value: unknown, path: string, fallback: TlsProtocolVersion): TlsProtocolVersion {
  if (value === undefined) return fallback;
  const index = typeof value === 'number'
    ? integer(value, path, 0, envoyTlsProtocols.length - 1)
    : envoyTlsProtocols.indexOf(stringValue(value, path) as (typeof envoyTlsProtocols)[number]);
  if (index < 0) throw new ConfigurationError(`${path} must be a supported Envoy TLS protocol version`);
  return index === 0 ? fallback : nodeTlsProtocols[index - 1];
}

function parseTlsDataSource(value: unknown, path: string, allowEmptyInline = false): TlsDataSource {
  const source = object(value, path);
  validateProtoFields(source, path, 'dataSource');
  rejectPresentFields(source, path, ['watched_directory'], 'file-watch support');
  const selected = oneof(source, path, ['filename', 'inline_bytes', 'inline_string', 'environment_variable']);
  if (selected === 'environment_variable') {
    return { kind: 'environment_variable', name: requiredString(field(source, selected), `${path}.environment_variable`) };
  }
  if (selected === 'filename') {
    return { kind: 'filename', path: requiredString(field(source, selected), `${path}.filename`) };
  }
  const valueFromConfig = selected === 'inline_bytes'
    ? decodeBase64(field(source, selected), `${path}.inline_bytes`)
    : Buffer.from(stringValue(field(source, selected), `${path}.inline_string`), 'utf8');
  if (valueFromConfig.byteLength === 0 && !allowEmptyInline) {
    throw new ConfigurationError(`${path}.${selected} must contain TLS data`);
  }
  return { kind: 'inline', value: valueFromConfig };
}

function parseSdsSecretReference(value: unknown, path: string): SdsSecretReference {
  const reference = object(value, path);
  validateProtoFields(reference, path, 'sdsSecretConfig');
  const name = requiredString(field(reference, 'name'), `${path}.name`);
  if (name.length === 0) throw new ConfigurationError(`${path}.name must not be empty`);
  const sourceValue = field(reference, 'sds_config');
  if (sourceValue === undefined) return { name, source: 'static', initialFetchTimeoutMs: 15_000 };

  const sourcePath = `${path}.sds_config`;
  const source = object(sourceValue, sourcePath);
  validateProtoFields(source, sourcePath, 'configSource');
  rejectPresentFields(source, sourcePath, ['authorities'], 'xDS authority configuration');
  const ads = field(source, 'ads');
  if (ads === undefined
    || field(source, 'api_config_source') !== undefined
    || field(source, 'path') !== undefined
    || field(source, 'path_config_source') !== undefined
    || field(source, 'self') !== undefined) {
    throw new ConfigurationError(`${sourcePath} must use the bootstrap ADS source`);
  }
  if (Object.keys(object(ads, `${sourcePath}.ads`)).length > 0) {
    throw new ConfigurationError(`${sourcePath}.ads must be an empty AggregatedConfigSource`);
  }
  const apiVersion = field(source, 'resource_api_version');
  if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
    throw new ConfigurationError(`${sourcePath}.resource_api_version must be V3`);
  }
  return {
    name,
    source: 'ads',
    initialFetchTimeoutMs: parseDuration(field(source, 'initial_fetch_timeout'), `${sourcePath}.initial_fetch_timeout`, 15_000),
  };
}

function parseOAuth2Enum<T extends string>(value: unknown, path: string, values: readonly T[], fallback: T): T {
  if (value === undefined) return fallback;
  const index = typeof value === 'number'
    ? integer(value, path, 0, values.length - 1)
    : values.indexOf(stringValue(value, path) as T);
  if (index < 0 || index >= values.length) throw new ConfigurationError(`${path} must be ${values.join(', ')}`);
  return values[index]!;
}

function parseOAuth2PathMatcher(value: unknown, path: string): CorsOriginMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'pathMatcher');
  if (field(matcher, 'path') === undefined) throw new ConfigurationError(`${path}.path is required`);
  return parseStringMatcher(field(matcher, 'path'), `${path}.path`);
}

function parseOAuth2Endpoint(value: unknown, path: string): OAuth2TokenEndpoint {
  const endpoint = object(value, path);
  validateProtoFields(endpoint, path, 'httpUri');
  const uriValue = requiredString(field(endpoint, 'uri'), `${path}.uri`);
  let uri: URL;
  try {
    uri = new URL(uriValue);
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'invalid URI';
    throw new ConfigurationError(`${path}.uri is invalid: ${detail}`);
  }
  if ((uri.protocol !== 'http:' && uri.protocol !== 'https:') || uri.host === ''
    || uri.username !== '' || uri.password !== '' || uri.hash !== '') {
    throw new ConfigurationError(`${path}.uri must be an HTTP or HTTPS URI without credentials or a fragment`);
  }
  const cluster = requiredString(field(endpoint, 'cluster'), `${path}.cluster`);
  if (cluster === '') throw new ConfigurationError(`${path}.cluster must be non-empty`);
  const timeoutValue = field(endpoint, 'timeout');
  if (timeoutValue === undefined) throw new ConfigurationError(`${path}.timeout is required`);
  const timeoutMs = parseDuration(timeoutValue, `${path}.timeout`, -1);
  if (timeoutMs <= 0) throw new ConfigurationError(`${path}.timeout must be positive`);
  return { uri: uri.toString(), cluster, scheme: uri.protocol === 'https:' ? 'https' : 'http', authority: uri.host, timeoutMs };
}

function parseOAuth2CookieConfig(value: unknown, path: string): OAuth2CookieConfig {
  const cookie = object(value, path);
  validateProtoFields(cookie, path, 'oauth2CookieConfig');
  const sameSite = parseOAuth2Enum(
    field(cookie, 'same_site'), `${path}.same_site`, ['DISABLED', 'STRICT', 'LAX', 'NONE'] as const, 'DISABLED',
  );
  const cookiePath = stringValue(field(cookie, 'path') ?? '/', `${path}.path`) || '/';
  if (!/^\/[^\x00-\x20\x7f",;<>\\]*$/.test(cookiePath)) {
    throw new ConfigurationError(`${path}.path must be a valid cookie path beginning with /`);
  }
  return { sameSite, path: cookiePath, partitioned: booleanValue(field(cookie, 'partitioned'), `${path}.partitioned`, false) };
}

function parseOAuth2CookieNames(value: unknown, path: string): OAuth2CookieNames {
  const names = value === undefined ? {} : object(value, path);
  if (value !== undefined) validateProtoFields(names, path, 'oauth2CookieNames');
  const result: OAuth2CookieNames = {
    bearerToken: 'BearerToken', oauthHmac: 'OauthHMAC', oauthExpires: 'OauthExpires', idToken: 'IdToken',
    refreshToken: 'RefreshToken', oauthNonce: 'OauthNonce', codeVerifier: 'OauthCodeVerifier',
  };
  const fields = [
    ['bearer_token', 'bearerToken'], ['oauth_hmac', 'oauthHmac'], ['oauth_expires', 'oauthExpires'],
    ['id_token', 'idToken'], ['refresh_token', 'refreshToken'], ['oauth_nonce', 'oauthNonce'],
    ['code_verifier', 'codeVerifier'],
  ] as const;
  for (const [name, property] of fields) {
    const configured = field(names, name);
    if (configured === undefined) continue;
    const parsed = requiredString(configured, `${path}.${name}`);
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(parsed)) {
      throw new ConfigurationError(`${path}.${name} must be an HTTP cookie name`);
    }
    result[property] = parsed;
  }
  const allNames = Object.values(result);
  if (new Set(allNames).size !== allNames.length) throw new ConfigurationError(`${path} must use unique cookie names`);
  return result;
}

function parseOAuth2Config(value: unknown, path: string): OAuth2Config {
  const config = object(value, path);
  validateProtoFields(config, path, 'oauth2Config');
  const endpointValue = field(config, 'token_endpoint');
  if (endpointValue === undefined) throw new ConfigurationError(`${path}.token_endpoint is required`);
  const credentialsValue = field(config, 'credentials');
  if (credentialsValue === undefined) throw new ConfigurationError(`${path}.credentials is required`);
  const credentialsPath = `${path}.credentials`;
  const credentials = object(credentialsValue, credentialsPath);
  validateProtoFields(credentials, credentialsPath, 'oauth2Credentials');
  const clientId = requiredString(field(credentials, 'client_id'), `${credentialsPath}.client_id`);
  if (clientId === '') throw new ConfigurationError(`${credentialsPath}.client_id must be non-empty`);
  const tokenSecretValue = field(credentials, 'token_secret');
  const tokenSecret = tokenSecretValue === undefined ? undefined : parseSdsSecretReference(tokenSecretValue, `${credentialsPath}.token_secret`);
  const hmacSecretValue = field(credentials, 'hmac_secret');
  if (hmacSecretValue === undefined) throw new ConfigurationError(`${credentialsPath}.hmac_secret is required`);
  const hmacSecret = parseSdsSecretReference(hmacSecretValue, `${credentialsPath}.hmac_secret`);
  const authType = parseOAuth2Enum(
    field(config, 'auth_type'), `${path}.auth_type`,
    ['URL_ENCODED_BODY', 'BASIC_AUTH', 'TLS_CLIENT_AUTH', 'PRIVATE_KEY_JWT'] as const, 'URL_ENCODED_BODY',
  );
  if (authType !== 'TLS_CLIENT_AUTH' && tokenSecret === undefined) {
    throw new ConfigurationError(`${credentialsPath}.token_secret is required unless auth_type is TLS_CLIENT_AUTH`);
  }

  const validateEndpoint = (endpoint: string, endpointPath: string): void => {
    let url: URL;
    try { url = new URL(endpoint); } catch (error) {
      const detail = error instanceof Error ? error.message : 'invalid URI';
      throw new ConfigurationError(`${endpointPath} is invalid: ${detail}`);
    }
    if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.host === ''
      || url.username !== '' || url.password !== '' || url.hash !== '') {
      throw new ConfigurationError(`${endpointPath} must be an HTTP or HTTPS URI without credentials or a fragment`);
    }
  };
  const authorizationEndpoint = requiredString(field(config, 'authorization_endpoint'), `${path}.authorization_endpoint`);
  validateEndpoint(authorizationEndpoint, `${path}.authorization_endpoint`);
  const endSessionValue = field(config, 'end_session_endpoint');
  const endSessionEndpoint = endSessionValue === undefined || endSessionValue === '' ? undefined : requiredString(endSessionValue, `${path}.end_session_endpoint`);
  if (endSessionEndpoint !== undefined) validateEndpoint(endSessionEndpoint, `${path}.end_session_endpoint`);
  let postLogoutRedirectUri: OAuth2Config['postLogoutRedirectUri'];
  const postLogoutValue = field(config, 'post_logout_redirect_uri');
  if (postLogoutValue !== undefined) {
    const postLogoutPath = `${path}.post_logout_redirect_uri`;
    const postLogout = object(postLogoutValue, postLogoutPath);
    validateProtoFields(postLogout, postLogoutPath, 'oauth2PostLogoutRedirectUri');
    const selected = oneof(postLogout, postLogoutPath, ['disabled', 'uri']);
    if (selected === 'disabled') {
      if (!booleanValue(field(postLogout, selected), `${postLogoutPath}.disabled`, false)) {
        throw new ConfigurationError(`${postLogoutPath}.disabled must be true`);
      }
      postLogoutRedirectUri = { kind: 'disabled' };
    } else {
      const uri = requiredString(field(postLogout, 'uri'), `${postLogoutPath}.uri`);
      if (uri === '') throw new ConfigurationError(`${postLogoutPath}.uri must be non-empty`);
      postLogoutRedirectUri = { kind: 'uri', value: uri };
    }
  }

  const redirectUri = requiredString(field(config, 'redirect_uri'), `${path}.redirect_uri`);
  if (redirectUri === '') throw new ConfigurationError(`${path}.redirect_uri must be non-empty`);
  const redirectPathValue = field(config, 'redirect_path_matcher');
  const signoutPathValue = field(config, 'signout_path');
  if (redirectPathValue === undefined) throw new ConfigurationError(`${path}.redirect_path_matcher is required`);
  if (signoutPathValue === undefined) throw new ConfigurationError(`${path}.signout_path is required`);

  const forwardBearerToken = booleanValue(field(config, 'forward_bearer_token'), `${path}.forward_bearer_token`, false);
  const preserveAuthorizationHeader = booleanValue(field(config, 'preserve_authorization_header'), `${path}.preserve_authorization_header`, false);
  const forwardIdValue = field(config, 'forward_id_token');
  let forwardIdTokenHeader: string | undefined;
  if (forwardIdValue !== undefined) {
    const forwardPath = `${path}.forward_id_token`;
    const forwarding = object(forwardIdValue, forwardPath);
    validateProtoFields(forwarding, forwardPath, 'oauth2TokenForwarding');
    const header = requiredString(field(forwarding, 'header'), `${forwardPath}.header`).toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(header) || header === 'host') {
      throw new ConfigurationError(`${forwardPath}.header must be a valid non-Host HTTP header name`);
    }
    forwardIdTokenHeader = header;
  }
  if (forwardBearerToken && preserveAuthorizationHeader) {
    throw new ConfigurationError(`${path}.forward_bearer_token and ${path}.preserve_authorization_header cannot both be enabled`);
  }
  if (forwardIdTokenHeader === 'authorization' && (forwardBearerToken || preserveAuthorizationHeader)) {
    throw new ConfigurationError(`${path}.forward_id_token.header conflicts with another Authorization option`);
  }

  const cookieDomain = stringValue(field(credentials, 'cookie_domain') ?? '', `${credentialsPath}.cookie_domain`);
  if (/[^\x21-\x3a\x3c-\x7e]/.test(cookieDomain) || cookieDomain.includes('\\')) {
    throw new ConfigurationError(`${credentialsPath}.cookie_domain contains an invalid cookie-domain character`);
  }
  const cookieNames = parseOAuth2CookieNames(field(credentials, 'cookie_names'), `${credentialsPath}.cookie_names`);
  const cookieConfigs: OAuth2Config['cookieConfigs'] = {};
  const cookieConfigsValue = field(config, 'cookie_configs');
  if (cookieConfigsValue !== undefined) {
    const cookiePath = `${path}.cookie_configs`;
    const cookieMessage = object(cookieConfigsValue, cookiePath);
    validateProtoFields(cookieMessage, cookiePath, 'oauth2CookieConfigs');
    const cookieFields = [
      ['bearer_token_cookie_config', 'bearerToken'], ['oauth_hmac_cookie_config', 'oauthHmac'],
      ['oauth_expires_cookie_config', 'oauthExpires'], ['id_token_cookie_config', 'idToken'],
      ['refresh_token_cookie_config', 'refreshToken'], ['oauth_nonce_cookie_config', 'oauthNonce'],
      ['code_verifier_cookie_config', 'codeVerifier'],
    ] as const;
    for (const [name, property] of cookieFields) {
      const cookieValue = field(cookieMessage, name);
      if (cookieValue !== undefined) cookieConfigs[property] = parseOAuth2CookieConfig(cookieValue, `${cookiePath}.${name}`);
    }
  }

  const privateKeyJwtValue = field(config, 'private_key_jwt_config');
  const privateKeyJwtPath = `${path}.private_key_jwt_config`;
  const privateKeyJwt = privateKeyJwtValue === undefined ? {} : object(privateKeyJwtValue, privateKeyJwtPath);
  if (privateKeyJwtValue !== undefined) validateProtoFields(privateKeyJwt, privateKeyJwtPath, 'oauth2PrivateKeyJwtConfig');
  const privateKeyJwtConfig: OAuth2PrivateKeyJwtConfig = {
    signingAlgorithm: parseOAuth2Enum(
      field(privateKeyJwt, 'signing_algorithm'), `${privateKeyJwtPath}.signing_algorithm`,
      ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512'] as const, 'RS256',
    ),
    assertionLifetimeMs: parseDuration(field(privateKeyJwt, 'assertion_lifetime'), `${privateKeyJwtPath}.assertion_lifetime`, 60_000),
    ...(field(privateKeyJwt, 'assertion_audience') === undefined ? {} : {
      assertionAudience: stringValue(field(privateKeyJwt, 'assertion_audience'), `${privateKeyJwtPath}.assertion_audience`),
    }),
  };
  if (privateKeyJwtConfig.assertionLifetimeMs < 1_000) {
    throw new ConfigurationError(`${privateKeyJwtPath}.assertion_lifetime must be at least one second`);
  }
  if (authType !== 'PRIVATE_KEY_JWT' && privateKeyJwtValue !== undefined) {
    throw new ConfigurationError(`${privateKeyJwtPath} is only valid when auth_type is PRIVATE_KEY_JWT`);
  }

  const chunkingValue = field(config, 'token_cookie_chunking');
  let tokenCookieChunking: OAuth2TokenCookieChunking | undefined;
  if (chunkingValue !== undefined) {
    const chunkingPath = `${path}.token_cookie_chunking`;
    const chunking = object(chunkingValue, chunkingPath);
    validateProtoFields(chunking, chunkingPath, 'oauth2TokenCookieChunking');
    const maxCookieSize = field(chunking, 'max_cookie_size') === undefined ? 4_096 : uintValue(field(chunking, 'max_cookie_size'), `${chunkingPath}.max_cookie_size`, 4_096);
    const maxChunks = field(chunking, 'max_chunks') === undefined ? 8 : uintValue(field(chunking, 'max_chunks'), `${chunkingPath}.max_chunks`, 16);
    if (maxCookieSize < 512) throw new ConfigurationError(`${chunkingPath}.max_cookie_size must be at least 512`);
    if (maxChunks < 2) throw new ConfigurationError(`${chunkingPath}.max_chunks must be at least 2`);
    tokenCookieChunking = { maxCookieSize, maxChunks };
  }

  const allowedRedirectDomains = array(field(config, 'allowed_redirect_domains') ?? [], `${path}.allowed_redirect_domains`).map((entry, index) => {
    const domainPath = `${path}.allowed_redirect_domains[${index}]`;
    const domain = requiredString(entry, domainPath).toLowerCase();
    if (domain === '' || /[\s/@?#\\]/.test(domain) || domain.startsWith('[') || domain.endsWith(']')) {
      throw new ConfigurationError(`${domainPath} must be a host name without a scheme, port, or brackets`);
    }
    const host = domain.startsWith('*.') ? domain.slice(2) : domain;
    if (host === '' || host.startsWith('.') || host.endsWith('.')) throw new ConfigurationError(`${domainPath} must contain a valid host name`);
    if (host.includes(':') && isIP(host) !== 6) {
      throw new ConfigurationError(`${domainPath} must be a host name without a port, or an IPv6 literal`);
    }
    return domain;
  });
  if (new Set(allowedRedirectDomains).size !== allowedRedirectDomains.length) {
    throw new ConfigurationError(`${path}.allowed_redirect_domains must be unique`);
  }
  const retryPolicyValue = field(config, 'retry_policy');
  const parsedRetryPolicy = retryPolicyValue === undefined ? undefined : parseRetryPolicy(retryPolicyValue, `${path}.retry_policy`);
  const retryPolicy = parsedRetryPolicy === undefined ? undefined : {
    ...parsedRetryPolicy,
    retryOn: parsedRetryPolicy.retryOn.length === 0
      ? ['5xx', 'gateway-error', 'connect-failure', 'reset']
      : parsedRetryPolicy.retryOn,
  };
  const authScopes = field(config, 'auth_scopes') === undefined
    ? ['user']
    : array(field(config, 'auth_scopes'), `${path}.auth_scopes`).map((scope, index) => requiredString(scope, `${path}.auth_scopes[${index}]`));
  if (endSessionEndpoint !== undefined && !authScopes.includes('openid')) {
    throw new ConfigurationError(`${path}.end_session_endpoint requires openid in ${path}.auth_scopes`);
  }
  const useRefreshValue = field(config, 'use_refresh_token');
  const originalRequestUriValue = field(config, 'original_request_uri');
  return {
    tokenEndpoint: parseOAuth2Endpoint(endpointValue, `${path}.token_endpoint`),
    ...(retryPolicy === undefined ? {} : { retryPolicy }),
    authorizationEndpoint,
    ...(endSessionEndpoint === undefined ? {} : { endSessionEndpoint }),
    ...(postLogoutRedirectUri === undefined ? {} : { postLogoutRedirectUri }),
    clientId,
    ...(tokenSecret === undefined ? {} : { tokenSecret }),
    hmacSecret,
    cookieNames,
    cookieDomain,
    redirectUri,
    redirectPathMatcher: parseOAuth2PathMatcher(redirectPathValue, `${path}.redirect_path_matcher`),
    signoutPath: parseOAuth2PathMatcher(signoutPathValue, `${path}.signout_path`),
    forwardBearerToken,
    ...(forwardIdTokenHeader === undefined ? {} : { forwardIdTokenHeader }),
    preserveAuthorizationHeader,
    passThroughMatchers: parseHeaderMatches(field(config, 'pass_through_matcher'), `${path}.pass_through_matcher`),
    authScopes,
    resources: array(field(config, 'resources') ?? [], `${path}.resources`).map((resource, index) => requiredString(resource, `${path}.resources[${index}]`)),
    authType,
    useRefreshToken: useRefreshValue === undefined ? true : parseBooleanWrapper(useRefreshValue, `${path}.use_refresh_token`),
    defaultExpiresInMs: parseDuration(field(config, 'default_expires_in'), `${path}.default_expires_in`, 0),
    denyRedirectMatchers: parseHeaderMatches(field(config, 'deny_redirect_matcher'), `${path}.deny_redirect_matcher`),
    defaultRefreshTokenExpiresInMs: parseDuration(field(config, 'default_refresh_token_expires_in'), `${path}.default_refresh_token_expires_in`, 604_800_000),
    disableIdTokenSetCookie: booleanValue(field(config, 'disable_id_token_set_cookie'), `${path}.disable_id_token_set_cookie`, false),
    disableAccessTokenSetCookie: booleanValue(field(config, 'disable_access_token_set_cookie'), `${path}.disable_access_token_set_cookie`, false),
    disableRefreshTokenSetCookie: booleanValue(field(config, 'disable_refresh_token_set_cookie'), `${path}.disable_refresh_token_set_cookie`, false),
    cookieConfigs,
    statPrefix: stringValue(field(config, 'stat_prefix') ?? '', `${path}.stat_prefix`),
    csrfTokenExpiresInMs: parseDuration(field(config, 'csrf_token_expires_in'), `${path}.csrf_token_expires_in`, 600_000),
    codeVerifierTokenExpiresInMs: parseDuration(field(config, 'code_verifier_token_expires_in'), `${path}.code_verifier_token_expires_in`, 600_000),
    disableTokenEncryption: booleanValue(field(config, 'disable_token_encryption'), `${path}.disable_token_encryption`, false),
    allowFailedMatchers: parseHeaderMatches(field(config, 'allow_failed_matcher'), `${path}.allow_failed_matcher`),
    ...(originalRequestUriValue === undefined ? {} : { originalRequestUri: requiredString(originalRequestUriValue, `${path}.original_request_uri`) }),
    allowedRedirectDomains,
    useAccessTokenExpiryForIdTokenCookie: booleanValue(field(config, 'use_access_token_expiry_for_id_token_cookie'), `${path}.use_access_token_expiry_for_id_token_cookie`, false),
    privateKeyJwtConfig,
    ...(tokenCookieChunking === undefined ? {} : { tokenCookieChunking }),
  };
}

function parseOAuth2FilterConfig(value: unknown, path: string): OAuth2Config | undefined {
  const filter = object(value, path);
  validateProtoFields(filter, path, 'oauth2Filter');
  const typeUrl = field(filter, '@type') ?? field(filter, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.oauth2.v3.OAuth2') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.oauth2.v3.OAuth2`);
  }
  const configValue = field(filter, 'config');
  return configValue === undefined ? undefined : parseOAuth2Config(configValue, `${path}.config`);
}

function parseOAuth2PerRouteMessage(value: unknown, path: string): OAuth2PerRouteConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'oauth2PerRoute');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.oauth2.v3.OAuth2PerRoute') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.oauth2.v3.OAuth2PerRoute`);
  }
  const nested = field(config, 'config');
  if (nested === undefined) throw new ConfigurationError(`${path}.config is required`);
  return { disabled: false, config: parseOAuth2Config(nested, `${path}.config`) };
}

function parseOAuth2PerRouteConfig(value: unknown, path: string): OAuth2PerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  const entry = entries.find(([name]) => name === 'envoy.filters.http.oauth2');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') throw new ConfigurationError(`${configPath} must identify an OAuth2 per-route configuration`);
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseOAuth2PerRouteMessage(nested, `${configPath}.config`);
  }
  return parseOAuth2PerRouteMessage(config, configPath);
}

function parseTlsCertificateSecret(value: unknown, path: string): Pick<Extract<EnvoySecretConfig, { kind: 'tls_certificate' }>, 'certificateChain' | 'privateKey'> {
  const certificate = object(value, path);
  validateProtoFields(certificate, path, 'tlsCertificate');
  rejectPresentFields(certificate, path, [
    'ocsp_staple',
    'password',
    'pkcs12',
    'private_key_provider',
    'signed_certificate_timestamp',
    'tls_params',
    'watched_directory',
  ], 'its certificate behavior');
  return {
    certificateChain: parseTlsDataSource(field(certificate, 'certificate_chain'), `${path}.certificate_chain`),
    privateKey: parseTlsDataSource(field(certificate, 'private_key'), `${path}.private_key`),
  };
}

function parseSubjectAltNameMatcher(value: unknown, path: string): SubjectAltNameMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'subjectAltNameMatcher');
  const sanTypeValue = field(matcher, 'san_type');
  const sanTypes: Record<number, SubjectAltNameMatcher['sanType']> = {
    1: 'EMAIL',
    2: 'DNS',
    3: 'URI',
    4: 'IP_ADDRESS',
    5: 'OTHER_NAME',
  };
  const sanType = typeof sanTypeValue === 'number' ? sanTypes[sanTypeValue] : sanTypeValue;
  if (typeof sanType !== 'string' || !['EMAIL', 'DNS', 'URI', 'IP_ADDRESS', 'OTHER_NAME'].includes(sanType)) {
    throw new ConfigurationError(`${path}.san_type must be EMAIL, DNS, URI, IP_ADDRESS, or OTHER_NAME`);
  }
  const stringMatcher = parseStringMatcher(field(matcher, 'matcher'), `${path}.matcher`);
  const oidValue = field(matcher, 'oid');
  if (sanType !== 'OTHER_NAME') {
    return { sanType: sanType as SubjectAltNameMatcher['sanType'], matcher: stringMatcher };
  }
  const oid = requiredString(oidValue, `${path}.oid`);
  const arcs = oid.split('.');
  const validOid = /^(0|1|2)(\.(0|[1-9]\d*))+$/.test(oid)
    && arcs.length >= 2
    && Number(arcs[0]) <= 2
    && (Number(arcs[0]) === 2 || BigInt(arcs[1]) <= 39n);
  if (!validOid) throw new ConfigurationError(`${path}.oid must be a valid dotted object identifier`);
  return { sanType: 'OTHER_NAME', matcher: stringMatcher, oid };
}

function parseSecretValidationContext(
  value: unknown,
  path: string,
): Pick<Extract<EnvoySecretConfig, { kind: 'validation_context' }>, 'trustedCa' | 'verifyServerCertificate' | 'verifyTrustChain' | 'verifyCertificateHash' | 'verifyCertificateSpki' | 'matchSubjectAltNames' | 'matchTypedSubjectAltNames' | 'trustChainVerification'> {
  const validationContext = object(value, path);
  validateProtoFields(validationContext, path, 'certificateValidationContext');
  for (const unsupported of [
    'allow_expired_certificate',
    'crl',
    'max_verify_depth',
    'only_verify_leaf_cert_crl',
    'watched_directory',
    'custom_validator_config',
  ]) {
    if (hasConfiguredValue(field(validationContext, unsupported))) {
      throw new ConfigurationError(`${path}.${unsupported} requires its certificate validation behavior`);
    }
  }
  const trustChainVerificationValue = field(validationContext, 'trust_chain_verification');
  let trustChainVerification: TlsTrustChainVerification = 'VERIFY_TRUST_CHAIN';
  if (trustChainVerificationValue === 1 || trustChainVerificationValue === 'ACCEPT_UNTRUSTED') {
    trustChainVerification = 'ACCEPT_UNTRUSTED';
  } else if (trustChainVerificationValue !== undefined
    && trustChainVerificationValue !== 0
    && trustChainVerificationValue !== 'VERIFY_TRUST_CHAIN') {
    throw new ConfigurationError(`${path}.trust_chain_verification must be VERIFY_TRUST_CHAIN or ACCEPT_UNTRUSTED`);
  }
  const trustedCaValue = field(validationContext, 'trusted_ca');
  const systemRootsValue = field(validationContext, 'system_root_certs');
  const verifyTrustChain = trustedCaValue !== undefined || systemRootsValue !== undefined;
  const certificateHashesValue = field(validationContext, 'verify_certificate_hash');
  const verifyCertificateHash = certificateHashesValue === undefined
    ? []
    : array(certificateHashesValue, `${path}.verify_certificate_hash`).map((hash, index) => {
      const hashPath = `${path}.verify_certificate_hash[${index}]`;
      const value = requiredString(hash, hashPath);
      const compactHash = value.includes(':') && value.length === 95 ? value.replaceAll(':', '') : value;
      if (!/^[A-Fa-f0-9]{64}$/.test(compactHash)) {
        throw new ConfigurationError(`${hashPath} must be a hexadecimal SHA-256 certificate hash`);
      }
      return compactHash.toLowerCase();
    });
  const certificateSpkiValue = field(validationContext, 'verify_certificate_spki');
  const verifyCertificateSpki = certificateSpkiValue === undefined
    ? []
    : array(certificateSpkiValue, `${path}.verify_certificate_spki`).map((hash, index) => {
      const hashPath = `${path}.verify_certificate_spki[${index}]`;
      const value = requiredString(hash, hashPath);
      const decoded = Buffer.from(value, 'base64');
      if (value.length !== 44 || decoded.length !== 32 || decoded.toString('base64') !== value) {
        throw new ConfigurationError(`${hashPath} must be a base64-encoded SHA-256 SPKI hash`);
      }
      return value;
    });
  const typedSanValue = field(validationContext, 'match_typed_subject_alt_names');
  const matchTypedSubjectAltNames = typedSanValue === undefined
    ? []
    : array(typedSanValue, `${path}.match_typed_subject_alt_names`).map((entry, index) =>
      parseSubjectAltNameMatcher(entry, `${path}.match_typed_subject_alt_names[${index}]`));
  const legacySanValue = field(validationContext, 'match_subject_alt_names');
  const matchSubjectAltNames = matchTypedSubjectAltNames.length > 0 || legacySanValue === undefined
    ? []
    : array(legacySanValue, `${path}.match_subject_alt_names`).map((entry, index) =>
      parseStringMatcher(entry, `${path}.match_subject_alt_names[${index}]`));
  if (systemRootsValue !== undefined) {
    const systemRootsPath = `${path}.system_root_certs`;
    validateProtoFields(object(systemRootsValue, systemRootsPath), systemRootsPath, 'systemRootCerts');
  }
  return {
    ...(trustedCaValue === undefined ? {} : { trustedCa: parseTlsDataSource(trustedCaValue, `${path}.trusted_ca`) }),
    verifyServerCertificate: verifyTrustChain || verifyCertificateHash.length > 0 || verifyCertificateSpki.length > 0
      || matchSubjectAltNames.length > 0 || matchTypedSubjectAltNames.length > 0,
    verifyTrustChain,
    verifyCertificateHash,
    verifyCertificateSpki,
    matchSubjectAltNames,
    matchTypedSubjectAltNames,
    trustChainVerification,
  };
}

export function parseXdsSecret(value: unknown, index = 0): EnvoySecretConfig {
  const path = `Secret[${index}]`;
  const secret = object(value, path);
  validateProtoFields(secret, path, 'secret');
  const name = requiredString(field(secret, 'name'), `${path}.name`);
  if (name.length === 0) throw new ConfigurationError(`${path}.name must not be empty`);
  const type = oneof(secret, path, ['tls_certificate', 'session_ticket_keys', 'validation_context', 'generic_secret']);
  if (type === 'tls_certificate') {
    return { name, kind: 'tls_certificate', ...parseTlsCertificateSecret(field(secret, type), `${path}.${type}`) };
  }
  if (type === 'session_ticket_keys') {
    const keysPath = `${path}.${type}`;
    const keysObject = object(field(secret, type), keysPath);
    validateProtoFields(keysObject, keysPath, 'tlsSessionTicketKeys');
    const keys = array(field(keysObject, 'keys'), `${keysPath}.keys`).map((key, keyIndex) => {
      const source = parseTlsDataSource(key, `${keysPath}.keys[${keyIndex}]`);
      if (source.kind === 'inline' && source.value.byteLength !== 80) {
        throw new ConfigurationError(`${keysPath}.keys[${keyIndex}] must contain exactly 80 bytes`);
      }
      return source;
    });
    if (keys.length === 0) throw new ConfigurationError(`${keysPath}.keys must contain at least one key`);
    return { name, kind: 'session_ticket_keys', keys };
  }
  if (type === 'validation_context') {
    return { name, kind: 'validation_context', ...parseSecretValidationContext(field(secret, type), `${path}.${type}`) };
  }

  const genericPath = `${path}.${type}`;
  const generic = object(field(secret, type), genericPath);
  validateProtoFields(generic, genericPath, 'genericSecret');
  const genericSecretValue = field(generic, 'secret');
  const genericSecretsValue = field(generic, 'secrets');
  if ((genericSecretValue === undefined) === (genericSecretsValue === undefined)) {
    throw new ConfigurationError(`${genericPath} must contain exactly one of secret or secrets`);
  }
  if (genericSecretValue !== undefined) {
    return { name, kind: 'generic_secret', secret: parseTlsDataSource(genericSecretValue, `${genericPath}.secret`) };
  }
  const genericSecrets = object(genericSecretsValue, `${genericPath}.secrets`);
  const secrets: Record<string, TlsDataSource> = {};
  for (const [secretName, dataSource] of Object.entries(genericSecrets)) {
    if (secretName === '') throw new ConfigurationError(`${genericPath}.secrets keys must not be empty`);
    secrets[secretName] = parseTlsDataSource(dataSource, `${genericPath}.secrets.${secretName}`);
  }
  if (Object.keys(secrets).length === 0) throw new ConfigurationError(`${genericPath}.secrets must contain at least one value`);
  return { name, kind: 'generic_secret', secrets };
}

function emptyTlsValidationContext(): ParsedTlsValidationContext {
  return {
    verifyServerCertificate: false,
    verifyTrustChain: false,
    verifyCertificateHash: [],
    verifyCertificateSpki: [],
    matchSubjectAltNames: [],
    matchTypedSubjectAltNames: [],
    trustChainVerification: 'VERIFY_TRUST_CHAIN',
  };
}

function parseTlsValidationContext(common: JsonObject, path: string): ParsedTlsValidationContext {
  const validationContextValue = field(common, 'validation_context');
  const validationSecretValue = field(common, 'validation_context_sds_secret_config');
  const combinedValue = field(common, 'combined_validation_context');
  const configuredSources = [validationContextValue, validationSecretValue, combinedValue]
    .filter((value) => value !== undefined).length;
  if (configuredSources > 1) {
    throw new ConfigurationError(`${path} must select one validation context source`);
  }
  if (validationContextValue !== undefined) {
    return {
      ...emptyTlsValidationContext(),
      ...parseSecretValidationContext(validationContextValue, `${path}.validation_context`),
    };
  }
  if (validationSecretValue !== undefined) {
    return {
      ...emptyTlsValidationContext(),
      validationSecret: parseSdsSecretReference(
        validationSecretValue,
        `${path}.validation_context_sds_secret_config`,
      ),
      verifyServerCertificate: true,
      verifyTrustChain: true,
    };
  }
  if (combinedValue === undefined) return emptyTlsValidationContext();

  const combinedPath = `${path}.combined_validation_context`;
  const combined = object(combinedValue, combinedPath);
  validateProtoFields(combined, combinedPath, 'combinedCertificateValidationContext');
  rejectPresentFields(
    combined,
    combinedPath,
    ['validation_context_certificate_provider', 'validation_context_certificate_provider_instance'],
    'certificate provider behavior',
  );
  const defaultValidationValue = field(combined, 'default_validation_context');
  const dynamicValidationValue = field(combined, 'validation_context_sds_secret_config');
  if (defaultValidationValue === undefined) {
    throw new ConfigurationError(`${combinedPath}.default_validation_context is required`);
  }
  if (dynamicValidationValue === undefined) {
    throw new ConfigurationError(`${combinedPath}.validation_context_sds_secret_config is required`);
  }
  return {
    ...parseSecretValidationContext(defaultValidationValue, `${combinedPath}.default_validation_context`),
    validationSecret: parseSdsSecretReference(
      dynamicValidationValue,
      `${combinedPath}.validation_context_sds_secret_config`,
    ),
    combinedValidationContext: true,
  };
}

function parseDownstreamTlsContext(value: unknown, path: string): DownstreamTlsConfig {
  const transportSocket = object(value, path);
  validateProtoFields(transportSocket, path, 'transportSocket');
  if (field(transportSocket, 'name') !== 'envoy.transport_sockets.tls') {
    throw new ConfigurationError(`${path}.name must be envoy.transport_sockets.tls`);
  }

  const typedConfigPath = `${path}.typed_config`;
  const typedConfig = object(field(transportSocket, 'typed_config'), typedConfigPath);
  validateProtoFields(typedConfig, typedConfigPath, 'downstreamTlsContext');
  const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext') {
    throw new ConfigurationError(`${typedConfigPath} must identify envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext`);
  }

  const requireClientCertificate = booleanValue(
    field(typedConfig, 'require_client_certificate'),
    `${typedConfigPath}.require_client_certificate`,
    false,
  );
  const requireSni = booleanValue(field(typedConfig, 'require_sni'), `${typedConfigPath}.require_sni`, false);
  const disableStatefulSessionResumption = booleanValue(
    field(typedConfig, 'disable_stateful_session_resumption'),
    `${typedConfigPath}.disable_stateful_session_resumption`,
    false,
  );
  const disableStatelessSessionResumption = booleanValue(
    field(typedConfig, 'disable_stateless_session_resumption'),
    `${typedConfigPath}.disable_stateless_session_resumption`,
    false,
  );
  const sessionTicketKeyTypeFields = [
    'session_ticket_keys',
    'session_ticket_keys_sds_secret_config',
    'disable_stateless_session_resumption',
  ];
  const configuredSessionTicketKeyTypes = sessionTicketKeyTypeFields.filter(
    (name) => field(typedConfig, name) !== undefined,
  );
  if (configuredSessionTicketKeyTypes.length > 1) {
    throw new ConfigurationError(
      `${typedConfigPath} may set only one of ${sessionTicketKeyTypeFields.join(', ')}`,
    );
  }
  let sessionTicketKeySources: TlsDataSource[] | undefined;
  let sessionTicketKeysSecret: SdsSecretReference | undefined;
  if (configuredSessionTicketKeyTypes[0] === 'session_ticket_keys') {
    const sessionTicketKeysPath = `${typedConfigPath}.session_ticket_keys`;
    const sessionTicketKeys = object(field(typedConfig, 'session_ticket_keys'), sessionTicketKeysPath);
    validateProtoFields(sessionTicketKeys, sessionTicketKeysPath, 'tlsSessionTicketKeys');
    const keyValues = field(sessionTicketKeys, 'keys');
    sessionTicketKeySources = keyValues === undefined
      ? []
      : array(keyValues, `${sessionTicketKeysPath}.keys`).map((entry, index) => {
        const source = parseTlsDataSource(entry, `${sessionTicketKeysPath}.keys[${index}]`);
        if (source.kind === 'inline' && source.value.byteLength !== 80) {
          throw new ConfigurationError(`${sessionTicketKeysPath}.keys[${index}] must contain exactly 80 bytes`);
        }
        return source;
      });
    if (sessionTicketKeySources.length === 0) {
      throw new ConfigurationError(`${sessionTicketKeysPath}.keys must contain at least one key`);
    }
  } else if (configuredSessionTicketKeyTypes[0] === 'session_ticket_keys_sds_secret_config') {
    sessionTicketKeysSecret = parseSdsSecretReference(
      field(typedConfig, 'session_ticket_keys_sds_secret_config'),
      `${typedConfigPath}.session_ticket_keys_sds_secret_config`,
    );
  }
  let preferClientCiphers = booleanValue(
    field(typedConfig, 'prefer_client_ciphers'),
    `${typedConfigPath}.prefer_client_ciphers`,
    false,
  );
  const ocspPolicy = field(typedConfig, 'ocsp_staple_policy');
  if (ocspPolicy !== undefined && ocspPolicy !== 0 && ocspPolicy !== 'LENIENT_STAPLING') {
    throw new ConfigurationError(`${typedConfigPath}.ocsp_staple_policy requires OCSP certificate handling`);
  }
  const sessionTimeoutValue = field(typedConfig, 'session_timeout');
  const sessionTimeoutSeconds = sessionTimeoutValue === undefined
    ? undefined
    : parseDurationWholeSeconds(sessionTimeoutValue, `${typedConfigPath}.session_timeout`, 0);
  if (sessionTimeoutSeconds !== undefined && sessionTimeoutSeconds >= 4_294_967_296) {
    throw new ConfigurationError(`${typedConfigPath}.session_timeout must be less than 4294967296 seconds`);
  }
  if (sessionTimeoutSeconds !== undefined && sessionTimeoutSeconds > 2_147_483_647) {
    throw new ConfigurationError(`${typedConfigPath}.session_timeout supports up to 2147483647 seconds in this TLS runtime`);
  }

  const commonPath = `${typedConfigPath}.common_tls_context`;
  const common = object(field(typedConfig, 'common_tls_context'), commonPath);
  validateProtoFields(common, commonPath, 'commonTlsContext');
  rejectPresentFields(common, commonPath, [
    'custom_handshaker',
    'custom_tls_certificate_selector',
    'key_log',
    'tls_certificate_certificate_provider',
    'tls_certificate_certificate_provider_instance',
    'tls_certificate_provider_instance',
    'validation_context_certificate_provider',
    'validation_context_certificate_provider_instance',
  ], 'client-certificate validation and provider support');

  const certificateValues = field(common, 'tls_certificates');
  const certificates = certificateValues === undefined
    ? []
    : array(certificateValues, `${commonPath}.tls_certificates`);
  const certificateSdsValue = field(common, 'tls_certificate_sds_secret_configs');
  const certificateSdsConfigs = certificateSdsValue === undefined
    ? []
    : array(certificateSdsValue, `${commonPath}.tls_certificate_sds_secret_configs`);
  const downstreamCertificates = certificates.length > 0
    ? certificates.map((entry, index) => ({
      ...parseTlsCertificateSecret(entry, `${commonPath}.tls_certificates[${index}]`),
    }))
    : certificateSdsConfigs.map((entry, index) => ({
      certificateSecret: parseSdsSecretReference(entry, `${commonPath}.tls_certificate_sds_secret_configs[${index}]`),
    }));
  if (downstreamCertificates.length === 0) {
    throw new ConfigurationError(`${commonPath} must provide one TLS certificate or SDS certificate reference`);
  }
  const fullScanCertsOnSniMismatchValue = field(typedConfig, 'full_scan_certs_on_sni_mismatch');
  const fullScanCertsOnSniMismatch = fullScanCertsOnSniMismatchValue === undefined
    ? false
    : parseBooleanWrapper(fullScanCertsOnSniMismatchValue, `${typedConfigPath}.full_scan_certs_on_sni_mismatch`);

  const validation = parseTlsValidationContext(common, commonPath);

  const tlsParametersValue = field(common, 'tls_params');
  let minVersion: TlsProtocolVersion = 'TLSv1.2';
  let maxVersion: TlsProtocolVersion = 'TLSv1.3';
  let cipherSuites: string[] | undefined;
  let ecdhCurves: string[] | undefined;
  let signatureAlgorithms: string[] | undefined;
  let compliancePolicy: TlsCompliancePolicy | undefined;
  if (tlsParametersValue !== undefined) {
    const tlsParameters = object(tlsParametersValue, `${commonPath}.tls_params`);
    validateProtoFields(tlsParameters, `${commonPath}.tls_params`, 'tlsParameters');
    cipherSuites = parseTlsCipherSuites(
      field(tlsParameters, 'cipher_suites'),
      `${commonPath}.tls_params.cipher_suites`,
    );
    ecdhCurves = parseTlsEcdhCurves(
      field(tlsParameters, 'ecdh_curves'),
      `${commonPath}.tls_params.ecdh_curves`,
    );
    signatureAlgorithms = parseTlsSignatureAlgorithms(
      field(tlsParameters, 'signature_algorithms'),
      `${commonPath}.tls_params.signature_algorithms`,
    );
    compliancePolicy = parseTlsCompliancePolicy(tlsParameters, `${commonPath}.tls_params`);
    minVersion = parseTlsProtocolVersion(
      field(tlsParameters, 'tls_minimum_protocol_version'),
      `${commonPath}.tls_params.tls_minimum_protocol_version`,
      'TLSv1.2',
    );
    maxVersion = parseTlsProtocolVersion(
      field(tlsParameters, 'tls_maximum_protocol_version'),
      `${commonPath}.tls_params.tls_maximum_protocol_version`,
      'TLSv1.3',
    );
  }
  if (compliancePolicy !== undefined) {
    const profile = applyTlsCompliancePolicy(compliancePolicy, `${commonPath}.tls_params.compliance_policy`);
    minVersion = profile.minVersion;
    maxVersion = profile.maxVersion;
    cipherSuites = [...profile.cipherSuites];
    ecdhCurves = [...profile.ecdhCurves];
    signatureAlgorithms = [...profile.signatureAlgorithms];
    if (compliancePolicy === 'CNSA1_202603') preferClientCiphers = false;
  }
  const nodeVersionOrder: Record<TlsProtocolVersion, number> = {
    TLSv1: 0,
    'TLSv1.1': 1,
    'TLSv1.2': 2,
    'TLSv1.3': 3,
  };
  if (nodeVersionOrder[minVersion] > nodeVersionOrder[maxVersion]) {
    throw new ConfigurationError(`${commonPath}.tls_params.tls_minimum_protocol_version must not exceed tls_maximum_protocol_version`);
  }
  const alpnValue = field(common, 'alpn_protocols');
  const alpnProtocols = alpnValue === undefined
    ? []
    : array(alpnValue, `${commonPath}.alpn_protocols`).map((protocol, index) =>
      requiredString(protocol, `${commonPath}.alpn_protocols[${index}]`),
    );

  return {
    certificates: downstreamCertificates,
    ...(sessionTicketKeySources === undefined ? {} : { sessionTicketKeySources }),
    ...(sessionTicketKeysSecret === undefined ? {} : { sessionTicketKeysSecret }),
    fullScanCertsOnSniMismatch,
    requireSni,
    disableStatefulSessionResumption,
    disableStatelessSessionResumption,
    preferClientCiphers,
    ...(cipherSuites === undefined ? {} : { cipherSuites }),
    ...(ecdhCurves === undefined ? {} : { ecdhCurves }),
    ...(signatureAlgorithms === undefined ? {} : { signatureAlgorithms }),
    ...(compliancePolicy === undefined ? {} : { compliancePolicy }),
    ...(sessionTimeoutSeconds === undefined ? {} : { sessionTimeoutSeconds }),
    ...(validation.trustedCa === undefined ? {} : { trustedCa: validation.trustedCa }),
    ...(validation.validationSecret === undefined ? {} : { validationSecret: validation.validationSecret }),
    ...(validation.combinedValidationContext === undefined ? {} : { combinedValidationContext: true }),
    verifyClientCertificate: validation.verifyServerCertificate,
    verifyTrustChain: validation.verifyTrustChain,
    verifyCertificateHash: validation.verifyCertificateHash,
    verifyCertificateSpki: validation.verifyCertificateSpki,
    matchSubjectAltNames: validation.matchSubjectAltNames,
    matchTypedSubjectAltNames: validation.matchTypedSubjectAltNames,
    trustChainVerification: validation.trustChainVerification,
    requireClientCertificate,
    alpnProtocols,
    minVersion,
    maxVersion,
  };
}

function parseUpstreamTlsContext(value: unknown, path: string): UpstreamTlsConfig {
  const transportSocket = object(value, path);
  validateProtoFields(transportSocket, path, 'transportSocket');
  if (field(transportSocket, 'name') !== 'envoy.transport_sockets.tls') {
    throw new ConfigurationError(`${path}.name must be envoy.transport_sockets.tls`);
  }

  const typedConfigPath = `${path}.typed_config`;
  const typedConfig = object(field(transportSocket, 'typed_config'), typedConfigPath);
  validateProtoFields(typedConfig, typedConfigPath, 'upstreamTlsContext');
  const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext') {
    throw new ConfigurationError(`${typedConfigPath} must identify envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext`);
  }
  for (const unsupported of ['allow_renegotiation', 'max_session_keys', 'enforce_rsa_key_usage']) {
    if (hasConfiguredValue(field(typedConfig, unsupported))) {
      throw new ConfigurationError(`${typedConfigPath}.${unsupported} requires its upstream TLS behavior`);
    }
  }

  const commonPath = `${typedConfigPath}.common_tls_context`;
  const commonValue = field(typedConfig, 'common_tls_context');
  const common = commonValue === undefined ? {} : object(commonValue, commonPath);
  validateProtoFields(common, commonPath, 'commonTlsContext');
  rejectConfiguredFields(common, commonPath, [
    'custom_handshaker',
    'custom_tls_certificate_selector',
    'key_log',
    'tls_certificate_certificate_provider',
    'tls_certificate_certificate_provider_instance',
    'tls_certificate_provider_instance',
    'validation_context_certificate_provider',
    'validation_context_certificate_provider_instance',
  ], 'dynamic upstream TLS secret and validation support');

  let certificateChain: TlsDataSource | undefined;
  let privateKey: TlsDataSource | undefined;
  let certificateSecret: SdsSecretReference | undefined;
  const certificateValues = field(common, 'tls_certificates');
  const certificates = certificateValues === undefined ? [] : array(certificateValues, `${commonPath}.tls_certificates`);
  if (certificates.length > 1) {
    throw new ConfigurationError(`${commonPath}.tls_certificates supports at most one upstream client certificate`);
  }
  const certificateSdsValue = field(common, 'tls_certificate_sds_secret_configs');
  const certificateSdsConfigs = certificateSdsValue === undefined
    ? []
    : array(certificateSdsValue, `${commonPath}.tls_certificate_sds_secret_configs`);
  if (certificateSdsConfigs.length > 1) {
    throw new ConfigurationError(`${commonPath}.tls_certificate_sds_secret_configs supports at most one upstream client certificate`);
  }
  if (certificates.length === 1) {
    ({ certificateChain, privateKey } = parseTlsCertificateSecret(
      certificates[0],
      `${commonPath}.tls_certificates[0]`,
    ));
  } else if (certificateSdsConfigs.length === 1) {
    certificateSecret = parseSdsSecretReference(
      certificateSdsConfigs[0],
      `${commonPath}.tls_certificate_sds_secret_configs[0]`,
    );
  }

  const validation = parseTlsValidationContext(common, commonPath);

  const tlsParametersValue = field(common, 'tls_params');
  let minVersion: TlsProtocolVersion = 'TLSv1.2';
  let maxVersion: TlsProtocolVersion = 'TLSv1.2';
  let cipherSuites: string[] | undefined;
  let ecdhCurves: string[] | undefined;
  let signatureAlgorithms: string[] | undefined;
  let compliancePolicy: TlsCompliancePolicy | undefined;
  if (tlsParametersValue !== undefined) {
    const tlsParameters = object(tlsParametersValue, `${commonPath}.tls_params`);
    validateProtoFields(tlsParameters, `${commonPath}.tls_params`, 'tlsParameters');
    cipherSuites = parseTlsCipherSuites(
      field(tlsParameters, 'cipher_suites'),
      `${commonPath}.tls_params.cipher_suites`,
    );
    ecdhCurves = parseTlsEcdhCurves(
      field(tlsParameters, 'ecdh_curves'),
      `${commonPath}.tls_params.ecdh_curves`,
    );
    signatureAlgorithms = parseTlsSignatureAlgorithms(
      field(tlsParameters, 'signature_algorithms'),
      `${commonPath}.tls_params.signature_algorithms`,
    );
    compliancePolicy = parseTlsCompliancePolicy(tlsParameters, `${commonPath}.tls_params`);
    minVersion = parseTlsProtocolVersion(
      field(tlsParameters, 'tls_minimum_protocol_version'),
      `${commonPath}.tls_params.tls_minimum_protocol_version`,
      'TLSv1.2',
    );
    maxVersion = parseTlsProtocolVersion(
      field(tlsParameters, 'tls_maximum_protocol_version'),
      `${commonPath}.tls_params.tls_maximum_protocol_version`,
      'TLSv1.2',
    );
  }
  if (compliancePolicy !== undefined) {
    const profile = applyTlsCompliancePolicy(compliancePolicy, `${commonPath}.tls_params.compliance_policy`);
    minVersion = profile.minVersion;
    maxVersion = profile.maxVersion;
    cipherSuites = [...profile.cipherSuites];
    ecdhCurves = [...profile.ecdhCurves];
    signatureAlgorithms = [...profile.signatureAlgorithms];
  }
  const nodeVersionOrder: Record<TlsProtocolVersion, number> = {
    TLSv1: 0,
    'TLSv1.1': 1,
    'TLSv1.2': 2,
    'TLSv1.3': 3,
  };
  if (nodeVersionOrder[minVersion] > nodeVersionOrder[maxVersion]) {
    throw new ConfigurationError(`${commonPath}.tls_params.tls_minimum_protocol_version must not exceed tls_maximum_protocol_version`);
  }
  const alpnValue = field(common, 'alpn_protocols');
  const alpnProtocols = alpnValue === undefined
    ? []
    : array(alpnValue, `${commonPath}.alpn_protocols`).map((protocol, index) =>
      requiredString(protocol, `${commonPath}.alpn_protocols[${index}]`),
    );
  const sniValue = field(typedConfig, 'sni');
  const sni = sniValue === undefined ? undefined : stringValue(sniValue, `${typedConfigPath}.sni`);
  if (sni !== undefined && Buffer.byteLength(sni) > 255) {
    throw new ConfigurationError(`${typedConfigPath}.sni must be at most 255 bytes`);
  }
  const autoHostSni = booleanValue(field(typedConfig, 'auto_host_sni'), `${typedConfigPath}.auto_host_sni`, false);
  const autoSniSanValidation = booleanValue(
    field(typedConfig, 'auto_sni_san_validation'),
    `${typedConfigPath}.auto_sni_san_validation`,
    false,
  );
  if (autoSniSanValidation && !validation.verifyTrustChain) {
    throw new ConfigurationError(`${typedConfigPath}.auto_sni_san_validation requires a configured certificate trust source`);
  }
  if (autoSniSanValidation && sni === undefined && !autoHostSni) {
    throw new ConfigurationError(`${typedConfigPath}.auto_sni_san_validation requires sni or auto_host_sni`);
  }
  if (certificateChain === undefined !== (privateKey === undefined)) {
    throw new ConfigurationError(`${commonPath}.tls_certificates must include both certificate_chain and private_key`);
  }
  return {
    ...(certificateChain === undefined ? {} : { certificateChain }),
    ...(privateKey === undefined ? {} : { privateKey }),
    ...(certificateSecret === undefined ? {} : { certificateSecret }),
    ...(validation.trustedCa === undefined ? {} : { trustedCa: validation.trustedCa }),
    ...(validation.validationSecret === undefined ? {} : { validationSecret: validation.validationSecret }),
    ...(validation.combinedValidationContext === undefined ? {} : { combinedValidationContext: true }),
    verifyServerCertificate: validation.verifyServerCertificate,
    verifyTrustChain: validation.verifyTrustChain,
    verifyCertificateHash: validation.verifyCertificateHash,
    verifyCertificateSpki: validation.verifyCertificateSpki,
    matchSubjectAltNames: validation.matchSubjectAltNames,
    matchTypedSubjectAltNames: validation.matchTypedSubjectAltNames,
    trustChainVerification: validation.trustChainVerification,
    ...(sni === undefined || sni === '' ? {} : { sni }),
    autoHostSni,
    autoSniSanValidation,
    alpnProtocols,
    ...(cipherSuites === undefined ? {} : { cipherSuites }),
    ...(ecdhCurves === undefined ? {} : { ecdhCurves }),
    ...(signatureAlgorithms === undefined ? {} : { signatureAlgorithms }),
    ...(compliancePolicy === undefined ? {} : { compliancePolicy }),
    minVersion,
    maxVersion,
  };
}

function parseProxyProtocolPassThroughTlvs(
  value: unknown,
  path: string,
): ProxyProtocolPassThroughTlvs | undefined {
  if (value === undefined) return undefined;
  const config = object(value, path);
  validateProtoFields(config, path, 'proxyProtocolPassThroughTlvs');
  const configuredMatchType = field(config, 'match_type') ?? 'INCLUDE_ALL';
  const matchIndex = typeof configuredMatchType === 'number'
    ? integer(configuredMatchType, `${path}.match_type`, 0, 1)
    : configuredMatchType === 'INCLUDE_ALL' ? 0 : configuredMatchType === 'INCLUDE' ? 1 : -1;
  if (matchIndex < 0) throw new ConfigurationError(`${path}.match_type must be INCLUDE_ALL or INCLUDE`);
  const tlvTypes = field(config, 'tlv_type') === undefined
    ? []
    : array(field(config, 'tlv_type'), `${path}.tlv_type`).map((type, index) =>
      uintValue(type, `${path}.tlv_type[${index}]`, 255),
    );
  return { matchType: matchIndex === 0 ? 'INCLUDE_ALL' : 'INCLUDE', tlvTypes };
}

function parseUpstreamProxyProtocolTransport(
  value: unknown,
  path: string,
): { version: 'V1' | 'V2'; addedTlvs?: ProxyProtocolTlvConfig[]; passThroughTlvs?: ProxyProtocolPassThroughTlvs; upstreamTls?: UpstreamTlsConfig; tlsConfigPath?: string } {
  const transportSocket = object(value, path);
  validateProtoFields(transportSocket, path, 'transportSocket');
  if (field(transportSocket, 'name') !== 'envoy.transport_sockets.upstream_proxy_protocol') {
    throw new ConfigurationError(`${path}.name must be envoy.transport_sockets.upstream_proxy_protocol`);
  }

  const typedConfigPath = `${path}.typed_config`;
  const typedConfig = object(field(transportSocket, 'typed_config'), typedConfigPath);
  validateProtoFields(typedConfig, typedConfigPath, 'upstreamProxyProtocol');
  const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport') {
    throw new ConfigurationError(`${typedConfigPath} must identify envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport`);
  }

  const proxyConfigPath = `${typedConfigPath}.config`;
  const proxyConfigValue = field(typedConfig, 'config');
  const proxyConfig = proxyConfigValue === undefined ? {} : object(proxyConfigValue, proxyConfigPath);
  validateProtoFields(proxyConfig, proxyConfigPath, 'proxyProtocolConfig');
  const passThroughTlvs = parseProxyProtocolPassThroughTlvs(
    field(proxyConfig, 'pass_through_tlvs'),
    `${proxyConfigPath}.pass_through_tlvs`,
  );
  const configuredVersion = field(proxyConfig, 'version') ?? 'V1';
  const versionIndex = typeof configuredVersion === 'number'
    ? integer(configuredVersion, `${proxyConfigPath}.version`, 0, 1)
    : configuredVersion === 'V1' ? 0 : configuredVersion === 'V2' ? 1 : -1;
  if (versionIndex < 0) throw new ConfigurationError(`${proxyConfigPath}.version must be V1 or V2`);
  const addedTlvsValue = field(proxyConfig, 'added_tlvs');
  const addedTlvs = addedTlvsValue === undefined
    ? undefined
    : array(addedTlvsValue, `${proxyConfigPath}.added_tlvs`).map((entryValue, index) => {
      const entryPath = `${proxyConfigPath}.added_tlvs[${index}]`;
      return parseProxyProtocolTlvEntry(entryValue, entryPath);
    });

  const innerPath = `${typedConfigPath}.transport_socket`;
  const innerSocket = object(field(typedConfig, 'transport_socket'), innerPath);
  validateProtoFields(innerSocket, innerPath, 'transportSocket');
  const innerName = field(innerSocket, 'name');
  if (innerName === 'envoy.transport_sockets.tls') {
    return {
      version: versionIndex === 1 ? 'V2' : 'V1',
      ...(addedTlvs === undefined ? {} : { addedTlvs }),
      ...(passThroughTlvs === undefined ? {} : { passThroughTlvs }),
      upstreamTls: parseUpstreamTlsContext(innerSocket, innerPath),
      tlsConfigPath: `${innerPath}.typed_config`,
    };
  }
  if (innerName === 'envoy.transport_sockets.raw_buffer') {
    const rawConfigValue = field(innerSocket, 'typed_config');
    if (rawConfigValue !== undefined) {
      const rawConfigPath = `${innerPath}.typed_config`;
      const rawConfig = object(rawConfigValue, rawConfigPath);
      validateProtoFields(rawConfig, rawConfigPath, 'rawBuffer');
      const rawTypeUrl = field(rawConfig, '@type') ?? field(rawConfig, 'type_url');
      if (typeof rawTypeUrl !== 'string'
        || rawTypeUrl.split('/').at(-1) !== 'envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer') {
        throw new ConfigurationError(`${rawConfigPath} must identify envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer`);
      }
    }
    return {
      version: versionIndex === 1 ? 'V2' : 'V1',
      ...(addedTlvs === undefined ? {} : { addedTlvs }),
      ...(passThroughTlvs === undefined ? {} : { passThroughTlvs }),
    };
  }
  throw new ConfigurationError(`${innerPath}.name must identify envoy.transport_sockets.tls or envoy.transport_sockets.raw_buffer`);
}

function parseHeaderMatches(value: unknown, path: string): HeaderMatch[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const header = object(entry, itemPath);
    validateProtoFields(header, itemPath, 'headerMatcher');
    const name = requiredString(field(header, 'name'), `${itemPath}.name`).toLowerCase();
    if (!/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) {
      throw new ConfigurationError(`${itemPath}.name must be an HTTP header name`);
    }
    const invertValue = field(header, 'invert_match');
    if (invertValue !== undefined && typeof invertValue !== 'boolean') {
      throw new ConfigurationError(`${itemPath}.invert_match must be a boolean`);
    }
    const missingValue = field(header, 'treat_missing_header_as_empty');
    if (missingValue !== undefined && typeof missingValue !== 'boolean') {
      throw new ConfigurationError(`${itemPath}.treat_missing_header_as_empty must be a boolean`);
    }
    const matcherFields = ['exact_match', 'safe_regex_match', 'range_match', 'present_match', 'prefix_match', 'suffix_match', 'contains_match', 'string_match'];
    const selectedMatchers = matcherFields.filter((fieldName) => field(header, fieldName) !== undefined);
    if (selectedMatchers.length > 1) {
      throw new ConfigurationError(`${itemPath} must use one header match specifier`);
    }
    const selectedMatcher = selectedMatchers[0];
    const matcher = selectedMatcher === 'string_match' ? field(header, 'string_match') : undefined;
    if (selectedMatcher === 'string_match') {
      const stringMatcher = object(matcher, `${itemPath}.string_match`);
      validateProtoFields(stringMatcher, `${itemPath}.string_match`, 'stringMatcher');
      const exact = field(stringMatcher, 'exact');
      const prefix = field(stringMatcher, 'prefix');
      const suffix = field(stringMatcher, 'suffix');
      const contains = field(stringMatcher, 'contains');
      const patternFields = ['exact', 'prefix', 'suffix', 'safe_regex', 'contains', 'custom'];
      const selectedPatterns = patternFields.filter((fieldName) => field(stringMatcher, fieldName) !== undefined);
      if (selectedPatterns.length !== 1) {
        throw new ConfigurationError(`${itemPath}.string_match requires exactly one supported match pattern`);
      }
      const ignoreCaseValue = field(stringMatcher, 'ignore_case');
      if (ignoreCaseValue !== undefined && typeof ignoreCaseValue !== 'boolean') {
        throw new ConfigurationError(`${itemPath}.string_match.ignore_case must be a boolean`);
      }
      const common = {
        name,
        present: true,
        invert: invertValue === true,
        missingAsEmpty: missingValue === true,
        ignoreCase: ignoreCaseValue === true,
      };
      if (typeof exact === 'string') return { ...common, kind: 'exact', value: exact };
      if (typeof prefix === 'string') return { ...common, kind: 'prefix', value: prefix };
      if (typeof suffix === 'string' && suffix.length > 0) return { ...common, kind: 'suffix', value: suffix };
      if (typeof contains === 'string' && contains.length > 0) return { ...common, kind: 'contains', value: contains };
      if (field(stringMatcher, 'safe_regex') !== undefined) {
        return { ...common, kind: 'regex', value: '', regex: parseRegexMatcher(field(stringMatcher, 'safe_regex'), `${itemPath}.string_match.safe_regex`) };
      }
      throw new ConfigurationError(`${itemPath}.string_match supports exact, prefix, suffix, and contains values`);
    }
    if (selectedMatcher === 'range_match') {
      const range = object(field(header, 'range_match'), `${itemPath}.range_match`);
      validateProtoFields(range, `${itemPath}.range_match`, 'int64Range');
      const start = int64String(field(range, 'start') ?? 0, `${itemPath}.range_match.start`);
      const end = int64String(field(range, 'end') ?? 0, `${itemPath}.range_match.end`);
      return {
        name,
        kind: 'range',
        value: '',
        range: { start, end },
        present: true,
        invert: invertValue === true,
        missingAsEmpty: missingValue === true,
        ignoreCase: false,
      };
    }
    const common = {
      name,
      present: true,
      invert: invertValue === true,
      missingAsEmpty: missingValue === true,
      ignoreCase: false,
    };
    if (selectedMatcher === 'safe_regex_match') {
      return {
        ...common,
        kind: 'regex',
        value: '',
        regex: parseRegexMatcher(field(header, 'safe_regex_match'), `${itemPath}.safe_regex_match`),
      };
    }
    if (selectedMatcher === undefined || selectedMatcher === 'present_match') {
      const present = selectedMatcher === undefined ? true : field(header, 'present_match');
      if (typeof present !== 'boolean') throw new ConfigurationError(`${itemPath}.present_match must be a boolean`);
      return { ...common, kind: 'present', value: '', present };
    }
    if (selectedMatcher === 'exact_match') return { ...common, kind: 'exact', value: stringValue(field(header, 'exact_match'), `${itemPath}.exact_match`) };
    if (selectedMatcher === 'prefix_match') return { ...common, kind: 'prefix', value: requiredString(field(header, 'prefix_match'), `${itemPath}.prefix_match`) };
    if (selectedMatcher === 'suffix_match') return { ...common, kind: 'suffix', value: requiredString(field(header, 'suffix_match'), `${itemPath}.suffix_match`) };
    if (selectedMatcher === 'contains_match') return { ...common, kind: 'contains', value: requiredString(field(header, 'contains_match'), `${itemPath}.contains_match`) };
    throw new ConfigurationError(`${itemPath}.${selectedMatcher} requires its header match behavior`);
  });
}

function parseQueryParameterMatches(value: unknown, path: string): QueryParameterMatch[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const parameter = object(entry, itemPath);
    validateProtoFields(parameter, itemPath, 'queryParameterMatcher');
    const name = requiredString(field(parameter, 'name'), `${itemPath}.name`);
    const present = field(parameter, 'present_match');
    const matcherValue = field(parameter, 'string_match');
    if (present !== undefined && matcherValue !== undefined) {
      throw new ConfigurationError(`${itemPath} must use one query parameter match specifier`);
    }
    if (matcherValue === undefined) {
      const expectedPresence = present === undefined ? true : present;
      if (typeof expectedPresence !== 'boolean') {
        throw new ConfigurationError(`${itemPath}.present_match must be a boolean`);
      }
      return { name, kind: 'present', value: '', present: expectedPresence, ignoreCase: false };
    }
    if (present !== undefined) {
      if (typeof present !== 'boolean') throw new ConfigurationError(`${itemPath}.present_match must be a boolean`);
    }
    const matcher = object(matcherValue, `${itemPath}.string_match`);
    validateProtoFields(matcher, `${itemPath}.string_match`, 'stringMatcher');
    const exact = field(matcher, 'exact');
    const prefix = field(matcher, 'prefix');
    const suffix = field(matcher, 'suffix');
    const contains = field(matcher, 'contains');
    const selectedPattern = oneof(matcher, `${itemPath}.string_match`, ['exact', 'prefix', 'suffix', 'safe_regex', 'contains', 'custom']);
    const ignoreCase = field(matcher, 'ignore_case');
    if (ignoreCase !== undefined && typeof ignoreCase !== 'boolean') {
      throw new ConfigurationError(`${itemPath}.string_match.ignore_case must be a boolean`);
    }
    if (selectedPattern === 'exact' && typeof exact === 'string') return { name, kind: 'exact', value: exact, present: true, ignoreCase: ignoreCase === true };
    if (selectedPattern === 'prefix' && typeof prefix === 'string') return { name, kind: 'prefix', value: prefix, present: true, ignoreCase: ignoreCase === true };
    if (selectedPattern === 'suffix' && typeof suffix === 'string' && suffix.length > 0) return { name, kind: 'suffix', value: suffix, present: true, ignoreCase: ignoreCase === true };
    if (selectedPattern === 'contains' && typeof contains === 'string' && contains.length > 0) return { name, kind: 'contains', value: contains, present: true, ignoreCase: ignoreCase === true };
    if (selectedPattern === 'safe_regex') {
      return {
        name,
        kind: 'regex',
        value: '',
        regex: parseRegexMatcher(field(matcher, 'safe_regex'), `${itemPath}.string_match.safe_regex`),
        present: true,
        ignoreCase: false,
      };
    }
    throw new ConfigurationError(`${itemPath}.string_match supports exact, prefix, suffix, and contains values`);
  });
}

function parseHeaderAdditions(
  value: unknown,
  path: string,
  formatValues = false,
  additionalFormatterCommands: ReadonlySet<string> = new Set(),
): HeaderAddition[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const option = object(entry, itemPath);
    validateProtoFields(option, itemPath, 'headerValueOption');
    const header = object(field(option, 'header'), `${itemPath}.header`);
    validateProtoFields(header, `${itemPath}.header`, 'headerValue');
    const name = requiredString(field(header, 'key'), `${itemPath}.header.key`).toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) {
      throw new ConfigurationError(`${itemPath}.header.key must be an HTTP header name`);
    }
    const textValue = field(header, 'value');
    const rawValue = field(header, 'raw_value');
    if (textValue !== undefined && rawValue !== undefined) {
      throw new ConfigurationError(`${itemPath}.header must use one value representation`);
    }
    const valueText = textValue === undefined
      ? rawValue === undefined
        ? ''
        : decodeBase64(rawValue, `${itemPath}.header.raw_value`).toString('latin1')
      : stringValue(textValue, `${itemPath}.header.value`);
    if (formatValues) {
      validateHeaderMutationFormatter(
        valueText,
        `${itemPath}.header.value`,
        new Set(),
        false,
        additionalFormatterCommands,
      );
    } else if (valueText.includes('%')) {
      throw new ConfigurationError(`${itemPath}.header.value format operators require the formatter runtime`);
    }
    if (/[^\t\x20-\x7E\x80-\xFF]/.test(valueText) || Buffer.byteLength(valueText, 'latin1') > 16_384) {
      throw new ConfigurationError(`${itemPath}.header.value must be a valid HTTP header value of at most 16384 bytes`);
    }
    const appendValue = field(option, 'append');
    if (appendValue !== undefined && typeof appendValue !== 'boolean') {
      throw new ConfigurationError(`${itemPath}.append must be a boolean`);
    }
    const appendActionValue = field(option, 'append_action');
    const appendActions: HeaderAppendAction[] = [
      'APPEND_IF_EXISTS_OR_ADD',
      'ADD_IF_ABSENT',
      'OVERWRITE_IF_EXISTS_OR_ADD',
      'OVERWRITE_IF_EXISTS',
    ];
    let appendAction: HeaderAppendAction = 'APPEND_IF_EXISTS_OR_ADD';
    if (appendActionValue !== undefined) {
      const actionIndex = typeof appendActionValue === 'number'
        ? integer(appendActionValue, `${itemPath}.append_action`, 0, 3)
        : appendActions.findIndex((action) => action === stringValue(appendActionValue, `${itemPath}.append_action`));
      if (actionIndex < 0 || actionIndex >= appendActions.length) {
        throw new ConfigurationError(`${itemPath}.append_action is not a supported header append action`);
      }
      appendAction = appendActions[actionIndex];
    }
    if (appendValue !== undefined) {
      if (appendAction !== 'APPEND_IF_EXISTS_OR_ADD') {
        throw new ConfigurationError(`${itemPath} cannot set both append and a non-default append_action`);
      }
      if (appendValue === false) appendAction = 'OVERWRITE_IF_EXISTS_OR_ADD';
    }
    const keepEmpty = field(option, 'keep_empty_value');
    if (keepEmpty !== undefined && typeof keepEmpty !== 'boolean') {
      throw new ConfigurationError(`${itemPath}.keep_empty_value must be a boolean`);
    }
    return {
      name,
      value: valueText,
      appendAction,
      keepEmptyValue: keepEmpty === true,
      ...(formatValues ? { formatValue: true } : {}),
    };
  });
}

function parseHeaderRemovals(value: unknown, path: string): string[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const name = requiredString(entry, `${path}[${index}]`).toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) {
      throw new ConfigurationError(`${path}[${index}] must be an HTTP header name`);
    }
    if (name === 'host') throw new ConfigurationError(`${path}[${index}] cannot remove the host header`);
    return name;
  });
}

function parseInternalOnlyHeaders(value: unknown, path: string): string[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const name = requiredString(entry, `${path}[${index}]`).toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) {
      throw new ConfigurationError(`${path}[${index}] must be an HTTP header name`);
    }
    return name;
  });
}

function parseHeaderKeyMatcher(value: unknown, path: string): HeaderKeyMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'stringMatcher');
  const patternNames = ['exact', 'prefix', 'suffix', 'safe_regex', 'contains', 'custom'];
  const selected = patternNames.filter((name) => field(matcher, name) !== undefined);
  if (selected.length !== 1) {
    throw new ConfigurationError(`${path} requires exactly one supported match pattern`);
  }
  if (selected[0] === 'custom') {
    throw new ConfigurationError(`${path}.custom requires a configured string matcher extension`);
  }
  const ignoreCaseValue = field(matcher, 'ignore_case');
  if (ignoreCaseValue !== undefined && typeof ignoreCaseValue !== 'boolean') {
    throw new ConfigurationError(`${path}.ignore_case must be a boolean`);
  }
  const common = { ignoreCase: ignoreCaseValue === true };
  const selectedPattern = selected[0];
  if (selectedPattern === 'safe_regex') {
    return {
      ...common,
      kind: 'regex',
      value: '',
      regex: parseRegexMatcher(field(matcher, 'safe_regex'), `${path}.safe_regex`),
    };
  }
  const pattern = stringValue(field(matcher, selectedPattern), `${path}.${selectedPattern}`);
  if ((selectedPattern === 'prefix' || selectedPattern === 'suffix' || selectedPattern === 'contains') && pattern.length === 0) {
    throw new ConfigurationError(`${path}.${selectedPattern} must be non-empty`);
  }
  if (selectedPattern !== 'exact' && selectedPattern !== 'prefix' && selectedPattern !== 'suffix' && selectedPattern !== 'contains') {
    throw new ConfigurationError(`${path} supports exact, prefix, suffix, contains, and safe_regex`);
  }
  return { ...common, kind: selectedPattern, value: pattern };
}

function parseRequestMirrorPolicies(value: unknown, path: string): RequestMirrorPolicy[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const policy = object(entry, itemPath);
    validateProtoFields(policy, itemPath, 'requestMirrorPolicy');
    const cluster = field(policy, 'cluster');
    const clusterHeader = field(policy, 'cluster_header');
    if ((cluster === undefined) === (clusterHeader === undefined)) {
      throw new ConfigurationError(`${itemPath} requires exactly one of cluster or cluster_header`);
    }
    const normalizedCluster = cluster === undefined ? undefined : requiredString(cluster, `${itemPath}.cluster`);
    const normalizedClusterHeader = clusterHeader === undefined
      ? undefined
      : requiredString(clusterHeader, `${itemPath}.cluster_header`).toLowerCase();
    if (normalizedClusterHeader !== undefined && !/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/.test(normalizedClusterHeader)) {
      throw new ConfigurationError(`${itemPath}.cluster_header must be an HTTP header name`);
    }
    const fractionValue = field(policy, 'runtime_fraction');
    const runtimeFraction = fractionValue === undefined
      ? { fractionPerMillion: 1_000_000 }
      : parseRuntimeFraction(fractionValue, `${itemPath}.runtime_fraction`, true);
    const disableSuffixValue = field(policy, 'disable_shadow_host_suffix_append');
    if (disableSuffixValue !== undefined && typeof disableSuffixValue !== 'boolean') {
      throw new ConfigurationError(`${itemPath}.disable_shadow_host_suffix_append must be a boolean`);
    }
    const traceSampledValue = field(policy, 'trace_sampled');
    if (traceSampledValue !== undefined && typeof traceSampledValue !== 'boolean') {
      throw new ConfigurationError(`${itemPath}.trace_sampled must be a boolean`);
    }
    if (traceSampledValue === true) {
      throw new ConfigurationError(`${itemPath}.trace_sampled requires tracing support`);
    }
    const hostRewriteValue = field(policy, 'host_rewrite_literal');
    const hostRewriteLiteral = hostRewriteValue === undefined
      ? undefined
      : stringValue(hostRewriteValue, `${itemPath}.host_rewrite_literal`);
    if (hostRewriteLiteral !== undefined
      && (/[^\t\x20-\x7E\x80-\xFF]/.test(hostRewriteLiteral) || Buffer.byteLength(hostRewriteLiteral, 'latin1') > 16_384)) {
      throw new ConfigurationError(`${itemPath}.host_rewrite_literal must be a valid HTTP header value`);
    }
    const mutationsValue = field(policy, 'request_headers_mutations');
    const mutationValues = mutationsValue === undefined
      ? []
      : array(mutationsValue, `${itemPath}.request_headers_mutations`);
    if (mutationValues.length > 1_000) {
      throw new ConfigurationError(`${itemPath}.request_headers_mutations must contain at most 1000 mutations`);
    }
    const requestHeadersMutations = mutationValues.map((mutationValue, mutationIndex) => {
      const mutationPath = `${itemPath}.request_headers_mutations[${mutationIndex}]`;
      const mutation = object(mutationValue, mutationPath);
      validateProtoFields(mutation, mutationPath, 'headerMutation');
      const actionNames = ['remove', 'append', 'remove_on_match'];
      const selectedActions = actionNames.filter((name) => field(mutation, name) !== undefined);
      if (selectedActions.length !== 1) {
        throw new ConfigurationError(`${mutationPath} requires exactly one header mutation action`);
      }
      const action = selectedActions[0];
      if (action === 'remove') {
        const name = requiredString(field(mutation, 'remove'), `${mutationPath}.remove`).toLowerCase();
        if (!/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) {
          throw new ConfigurationError(`${mutationPath}.remove must name an HTTP header`);
        }
        return { kind: 'remove' as const, name };
      }
      if (action === 'append') {
        const [header] = parseHeaderAdditions([field(mutation, 'append')], `${mutationPath}.append`);
        return { kind: 'append' as const, header };
      }
      const removeOnMatch = object(field(mutation, 'remove_on_match'), `${mutationPath}.remove_on_match`);
      validateProtoFields(removeOnMatch, `${mutationPath}.remove_on_match`, 'headerMutationRemoveOnMatch');
      return {
        kind: 'remove_on_match' as const,
        matcher: parseHeaderKeyMatcher(field(removeOnMatch, 'key_matcher'), `${mutationPath}.remove_on_match.key_matcher`),
      };
    });
    return {
      ...(normalizedCluster === undefined ? {} : { cluster: normalizedCluster }),
      ...(normalizedClusterHeader === undefined ? {} : { clusterHeader: normalizedClusterHeader }),
      fractionPerMillion: runtimeFraction.fractionPerMillion,
      ...(runtimeFraction.runtimeKey === undefined ? {} : { runtimeKey: runtimeFraction.runtimeKey }),
      disableShadowHostSuffixAppend: disableSuffixValue === true || (hostRewriteLiteral !== undefined && hostRewriteLiteral !== ''),
      requestHeadersMutations,
      ...(hostRewriteLiteral === undefined ? {} : { hostRewriteLiteral }),
      ...(traceSampledValue === undefined ? {} : { traceSampled: traceSampledValue }),
    };
  });
}

interface ParsedClusterHttpProtocol {
  upstreamProtocol: Cluster['upstreamProtocol'];
  http2ProtocolOptions: Http2ProtocolOptions;
  maxRequestsPerConnection?: number;
  requestMirrorPolicies: RequestMirrorPolicy[];
  hashPolicies: RouteHashPolicy[];
}

function parseCommonHttpMaxRequestsPerConnection(value: unknown, path: string): number | undefined {
  if (value === undefined) return undefined;
  const options = object(value, path);
  validateProtoFields(options, path, 'httpProtocolOptions');
  rejectPresentFields(options, path, [
    'idle_timeout',
    'max_headers_count',
    'max_connection_duration',
    'max_stream_duration',
    'headers_with_underscores_action',
    'max_response_headers_kb',
    'max_connection_duration_jitter',
  ], 'upstream common HTTP protocol behavior');
  const requestLimit = field(options, 'max_requests_per_connection');
  return requestLimit === undefined
    ? undefined
    : parseUInt32Wrapper(requestLimit, `${path}.max_requests_per_connection`);
}

function parseClusterHttpProtocol(
  value: unknown,
  legacyHttp2Value: unknown,
  commonHttpProtocolOptionsValue: unknown,
  legacyMaxRequestsValue: unknown,
  path: string,
): ParsedClusterHttpProtocol {
  const typedOptionsPath = `${path}.typed_extension_protocol_options`;
  const commonHttpProtocolOptionsPath = `${path}.common_http_protocol_options`;
  const clusterCommonMaxRequests = parseCommonHttpMaxRequestsPerConnection(
    commonHttpProtocolOptionsValue,
    commonHttpProtocolOptionsPath,
  );
  const legacyMaxRequests = legacyMaxRequestsValue === undefined
    ? undefined
    : parseUInt32Wrapper(legacyMaxRequestsValue, `${path}.max_requests_per_connection`);
  const defaultHttp2ProtocolOptions = parseHttp2ProtocolOptions(undefined, `${path}.http2_protocol_options`);
  let typedCommonMaxRequests: number | undefined;
  if (value === undefined) {
    if (legacyMaxRequests !== undefined && clusterCommonMaxRequests !== undefined) {
      throw new ConfigurationError(`${path}.max_requests_per_connection cannot be combined with common_http_protocol_options.max_requests_per_connection`);
    }
    return {
      upstreamProtocol: legacyHttp2Value === undefined ? 'HTTP1' : 'HTTP2',
      http2ProtocolOptions: legacyHttp2Value === undefined
        ? defaultHttp2ProtocolOptions
        : parseHttp2ProtocolOptions(legacyHttp2Value, `${path}.http2_protocol_options`),
      ...((clusterCommonMaxRequests ?? legacyMaxRequests) === undefined
        ? {}
        : { maxRequestsPerConnection: clusterCommonMaxRequests ?? legacyMaxRequests }),
      requestMirrorPolicies: [],
      hashPolicies: [],
    };
  }
  const options = object(value, typedOptionsPath);
  const policies: RequestMirrorPolicy[] = [];
  let hashPolicies: RouteHashPolicy[] = [];
  let upstreamProtocol: Cluster['upstreamProtocol'] = legacyHttp2Value === undefined ? 'HTTP1' : 'HTTP2';
  let http2ProtocolOptions = legacyHttp2Value === undefined
    ? defaultHttp2ProtocolOptions
    : parseHttp2ProtocolOptions(legacyHttp2Value, `${path}.http2_protocol_options`);
  let selectedProtocol = legacyHttp2Value === undefined ? undefined : 'HTTP2';
  for (const [name, optionValue] of Object.entries(options)) {
    const optionPath = `${typedOptionsPath}.${name}`;
    if (name !== 'envoy.extensions.upstreams.http.v3.HttpProtocolOptions') {
      throw new ConfigurationError(`${optionPath} requires its upstream protocol extension behavior`);
    }
    const typedConfig = object(optionValue, optionPath);
    validateProtoFields(typedConfig, optionPath, 'upstreamHttpProtocolOptions');
    const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
    if (typeUrl !== 'type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions') {
      throw new ConfigurationError(`${optionPath} must identify envoy.extensions.upstreams.http.v3.HttpProtocolOptions`);
    }
    const explicitHttpConfigValue = field(typedConfig, 'explicit_http_config');
    const explicitHttpConfig = explicitHttpConfigValue === undefined
      ? undefined
      : object(explicitHttpConfigValue, `${optionPath}.explicit_http_config`);
    if (explicitHttpConfig !== undefined) {
      if (legacyHttp2Value !== undefined) {
        throw new ConfigurationError(`${optionPath}.explicit_http_config cannot be combined with ${path}.http2_protocol_options`);
      }
      validateProtoFields(explicitHttpConfig, `${optionPath}.explicit_http_config`, 'explicitHttpConfig');
      const selected = oneof(explicitHttpConfig, `${optionPath}.explicit_http_config`, [
        'http_protocol_options',
        'http2_protocol_options',
        'http3_protocol_options',
      ]);
      if (selected === 'http3_protocol_options') {
        throw new ConfigurationError(`${optionPath}.explicit_http_config.http3_protocol_options requires upstream HTTP/3 support`);
      }
      if (selected === 'http_protocol_options') {
        const http1Options = object(field(explicitHttpConfig, selected), `${optionPath}.explicit_http_config.${selected}`);
        validateProtoFields(http1Options, `${optionPath}.explicit_http_config.${selected}`, 'http1ProtocolOptions');
        if (Object.keys(http1Options).length > 0) {
          throw new ConfigurationError(`${optionPath}.explicit_http_config.http_protocol_options requires its HTTP/1 upstream behavior`);
        }
        selectedProtocol = 'HTTP1';
        upstreamProtocol = 'HTTP1';
        http2ProtocolOptions = defaultHttp2ProtocolOptions;
      } else {
        selectedProtocol = 'HTTP2';
        upstreamProtocol = 'HTTP2';
        http2ProtocolOptions = parseHttp2ProtocolOptions(
          field(explicitHttpConfig, selected),
          `${optionPath}.explicit_http_config.${selected}`,
        );
      }
    }
    typedCommonMaxRequests = parseCommonHttpMaxRequestsPerConnection(
      field(typedConfig, 'common_http_protocol_options'),
      `${optionPath}.common_http_protocol_options`,
    );
    for (const unsupported of [
      'upstream_http_protocol_options',
      'use_downstream_protocol_config',
      'auto_config',
      'http_filters',
      'header_validation_config',
      'outlier_detection',
      'retry_policy',
    ]) {
      if (hasConfiguredValue(field(typedConfig, unsupported))) {
        throw new ConfigurationError(`${optionPath}.${unsupported} requires its HTTP protocol behavior`);
      }
    }
    policies.push(...parseRequestMirrorPolicies(
      field(typedConfig, 'request_mirror_policies'),
      `${optionPath}.request_mirror_policies`,
    ));
    hashPolicies = parseRouteHashPolicies(field(typedConfig, 'hash_policy'), `${optionPath}.hash_policy`);
  }
  if (legacyHttp2Value !== undefined && selectedProtocol === 'HTTP1') {
      throw new ConfigurationError(`${path}.http2_protocol_options cannot be combined with HTTP/1 explicit upstream protocol options`);
  }
  if (legacyMaxRequests !== undefined
    && (clusterCommonMaxRequests !== undefined || typedCommonMaxRequests !== undefined)) {
    throw new ConfigurationError(`${path}.max_requests_per_connection cannot be combined with HttpProtocolOptions.common_http_protocol_options.max_requests_per_connection`);
  }
  const maxRequestsPerConnection = typedCommonMaxRequests ?? clusterCommonMaxRequests ?? legacyMaxRequests;
  return {
    upstreamProtocol,
    http2ProtocolOptions,
    ...(maxRequestsPerConnection === undefined ? {} : { maxRequestsPerConnection }),
    requestMirrorPolicies: policies,
    hashPolicies,
  };
}

function parseHeaderMutationLayer(value: JsonObject, path: string): HeaderMutationLayer {
  return {
    requestAdditions: parseHeaderAdditions(field(value, 'request_headers_to_add'), `${path}.request_headers_to_add`, true),
    requestRemovals: parseHeaderRemovals(field(value, 'request_headers_to_remove'), `${path}.request_headers_to_remove`),
    responseAdditions: parseHeaderAdditions(field(value, 'response_headers_to_add'), `${path}.response_headers_to_add`, true),
    responseRemovals: parseHeaderRemovals(field(value, 'response_headers_to_remove'), `${path}.response_headers_to_remove`),
  };
}

function parseHttpHeaderMutationRules(
  value: unknown,
  path: string,
): HeaderMutationOperation[] {
  if (value === undefined) return [];
  const mutations = array(value, path);
  return mutations.map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const mutation = object(entry, itemPath);
    validateProtoFields(mutation, itemPath, 'mutationRule');
    const selected = oneof(mutation, itemPath, ['remove', 'append', 'remove_on_match']);
    if (selected === 'remove') {
      const [name] = parseHeaderRemovals([field(mutation, selected)], `${itemPath}.remove`);
      return { kind: 'remove', name };
    }
    if (selected === 'append') {
      const [header] = parseHeaderAdditions([field(mutation, selected)], `${itemPath}.append`, true);
      return { kind: 'append', header };
    }
    const removeOnMatch = object(field(mutation, selected), `${itemPath}.remove_on_match`);
    validateProtoFields(removeOnMatch, `${itemPath}.remove_on_match`, 'removeOnMatch');
    return {
      kind: 'remove_on_match',
      matcher: parseHeaderKeyMatcher(field(removeOnMatch, 'key_matcher'), `${itemPath}.remove_on_match.key_matcher`),
    };
  });
}

function parseHttpQueryParameterMutations(
  value: unknown,
  path: string,
): QueryParameterMutationOperation[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const mutation = object(entry, itemPath);
    validateProtoFields(mutation, itemPath, 'keyValueMutation');
    const selected = oneof(mutation, itemPath, ['append', 'remove']);
    if (selected === 'remove') {
      const key = stringValue(field(mutation, selected), `${itemPath}.remove`);
      if (key.length === 0) throw new ConfigurationError(`${itemPath}.remove must be non-empty`);
      if (Buffer.byteLength(key, 'utf8') > 16_384) throw new ConfigurationError(`${itemPath}.remove exceeds 16384 bytes`);
      return { kind: 'remove', key };
    }

    const append = object(field(mutation, selected), `${itemPath}.append`);
    validateProtoFields(append, `${itemPath}.append`, 'keyValueAppend');
    const record = object(field(append, 'record'), `${itemPath}.append.record`);
    validateProtoFields(record, `${itemPath}.append.record`, 'keyValuePair');
    const key = requiredString(field(record, 'key'), `${itemPath}.append.record.key`);
    if (Buffer.byteLength(key, 'utf8') > 16_384) throw new ConfigurationError(`${itemPath}.append.record.key exceeds 16384 bytes`);
    const valueText = stringValue(field(record, 'value'), `${itemPath}.append.record.value`);
    validateHeaderMutationFormatter(valueText, `${itemPath}.append.record.value`);
    const actions = [
      'APPEND_IF_EXISTS_OR_ADD',
      'ADD_IF_ABSENT',
      'OVERWRITE_IF_EXISTS_OR_ADD',
      'OVERWRITE_IF_EXISTS',
    ] as const;
    const actionValue = field(append, 'action');
    const actionIndex = actionValue === undefined
      ? 0
      : typeof actionValue === 'number'
        ? integer(actionValue, `${itemPath}.append.action`, 0, actions.length - 1)
        : actions.findIndex((action) => action === stringValue(actionValue, `${itemPath}.append.action`));
    if (actionIndex < 0 || actionIndex >= actions.length) {
      throw new ConfigurationError(`${itemPath}.append.action is not a supported query parameter append action`);
    }
    return { kind: 'append', key, value: valueText, action: actions[actionIndex] };
  });
}

function parseHttpHeaderMutationSet(value: unknown, path: string): HeaderMutationLayer {
  if (value === undefined) return { requestAdditions: [], requestRemovals: [], responseAdditions: [], responseRemovals: [] };
  const mutations = object(value, path);
  validateProtoFields(mutations, path, 'headerMutations');
  rejectConfiguredFields(
    mutations,
    path,
    ['formatters'],
    'its HTTP filter behavior',
  );
  const requestOperations = parseHttpHeaderMutationRules(
    field(mutations, 'request_mutations'),
    `${path}.request_mutations`,
  );
  const responseOperations = parseHttpHeaderMutationRules(
    field(mutations, 'response_mutations'),
    `${path}.response_mutations`,
  );
  const requestTrailerOperations = parseHttpHeaderMutationRules(
    field(mutations, 'request_trailers_mutations'),
    `${path}.request_trailers_mutations`,
  );
  const responseTrailerOperations = parseHttpHeaderMutationRules(
    field(mutations, 'response_trailers_mutations'),
    `${path}.response_trailers_mutations`,
  );
  return {
    requestAdditions: [],
    requestRemovals: [],
    requestOperations,
    requestTrailerOperations,
    queryParameterMutations: parseHttpQueryParameterMutations(
      field(mutations, 'query_parameter_mutations'),
      `${path}.query_parameter_mutations`,
    ),
    responseAdditions: [],
    responseRemovals: [],
    responseOperations,
    responseTrailerOperations,
  };
}

function parseHttpHeaderMutationFilter(
  value: unknown,
  path: string,
): { mutations: HeaderMutationLayer; mostSpecificHeaderMutationsWins: boolean } {
  const config = object(value, path);
  validateProtoFields(config, path, 'headerMutationFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.header_mutation.v3.HeaderMutation') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.header_mutation.v3.HeaderMutation`);
  }
  return {
    mutations: parseHttpHeaderMutationSet(field(config, 'mutations'), `${path}.mutations`),
    mostSpecificHeaderMutationsWins: booleanValue(
      field(config, 'most_specific_header_mutations_wins'),
      `${path}.most_specific_header_mutations_wins`,
      false,
    ),
  };
}

function parseHeaderMutationPerRouteConfig(value: unknown, path: string): HeaderMutationPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.header_mutation');
  if (entry === undefined) return undefined;
  const [filterName, configValue] = entry;
  const configPath = `${path}.${filterName}`;
  const config = object(configValue, configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a header mutation route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nestedConfigValue = field(config, 'config');
    if (nestedConfigValue === undefined) {
      throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    }
    const nestedConfig = object(nestedConfigValue, `${configPath}.config`);
    const nestedTypeUrl = field(nestedConfig, '@type') ?? field(nestedConfig, 'type_url');
    if (nestedTypeUrl === undefined || nestedTypeUrl === '') return { disabled: false };
    if (typeof nestedTypeUrl !== 'string' || nestedTypeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute') {
      throw new ConfigurationError(`${configPath}.config must identify envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute`);
    }
    validateProtoFields(nestedConfig, `${configPath}.config`, 'headerMutationPerRoute');
    return {
      disabled: false,
      mutations: parseHttpHeaderMutationSet(field(nestedConfig, 'mutations'), `${configPath}.config.mutations`),
    };
  }
  if (typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute') {
    throw new ConfigurationError(`${configPath} must identify envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute`);
  }
  validateProtoFields(config, configPath, 'headerMutationPerRoute');
  return {
    disabled: false,
    mutations: parseHttpHeaderMutationSet(field(config, 'mutations'), `${configPath}.mutations`),
  };
}

function parseCompressorPerRouteConfig(value: unknown, path: string): CompressorPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.compressor');
  if (entry === undefined) return undefined;
  const [filterName, configValue] = entry;
  const configPath = `${path}.${filterName}`;
  const config = object(configValue, configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a compressor route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseCompressorPerRouteMessage(nested, `${configPath}.config`);
  }
  return parseCompressorPerRouteMessage(config, configPath);
}

function parseBufferPerRouteConfig(value: unknown, path: string): BufferPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.buffer');
  if (entry === undefined) return undefined;
  const [filterName, configValue] = entry;
  const configPath = `${path}.${filterName}`;
  const config = object(configValue, configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a buffer route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseBufferPerRouteMessage(nested, `${configPath}.config`);
  }
  return parseBufferPerRouteMessage(config, configPath);
}

function parseBufferPerRouteMessage(value: unknown, path: string): BufferPerRouteConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'bufferPerRoute');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.buffer.v3.BufferPerRoute') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.buffer.v3.BufferPerRoute`);
  }
  const override = oneof(config, path, ['disabled', 'buffer']);
  if (override === 'disabled') {
    if (!booleanValue(field(config, 'disabled'), `${path}.disabled`, false)) {
      throw new ConfigurationError(`${path}.disabled must be true`);
    }
    return { disabled: true };
  }
  return {
    disabled: false,
    maxRequestBytes: parseHttpBufferConfig(field(config, 'buffer'), `${path}.buffer`, false).maxRequestBytes,
  };
}

function parseBodySizeLimitPerRouteConfig(value: unknown, path: string): BodySizeLimitPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.body_size_limit');
  if (entry === undefined) return undefined;
  const [filterName, configValue] = entry;
  const configPath = `${path}.${filterName}`;
  const config = object(configValue, configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.config.route.v3.FilterConfig') {
    throw new ConfigurationError(`${configPath} must identify a route FilterConfig`);
  }
  validateProtoFields(config, configPath, 'filterConfig');
  const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
  booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
  if (!disabled && field(config, 'config') !== undefined) {
    throw new ConfigurationError(`${configPath}.config cannot override the body size limit`);
  }
  return { disabled };
}

function parseLocalRateLimitPerFilterConfig(value: unknown, path: string): LocalRateLimitPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.local_ratelimit');
  if (entry === undefined) return undefined;
  const [filterName, configValue] = entry;
  const configPath = `${path}.${filterName}`;
  const config = object(configValue, configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify a local rate-limit route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) {
      throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    }
    return {
      disabled: false,
      config: parseHttpLocalRateLimitConfig(nested, `${configPath}.config`, true),
    };
  }
  return {
    disabled: false,
    config: parseHttpLocalRateLimitConfig(config, configPath, true),
  };
}

function parseRateLimitPerRouteMessage(value: unknown, path: string): RateLimitPerRouteConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'rateLimitPerRoute');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute`);
  }
  const vhRateLimitsValue = field(config, 'vh_rate_limits') ?? 'OVERRIDE';
  const vhRateLimits = typeof vhRateLimitsValue === 'number'
    ? ({ 0: 'OVERRIDE', 1: 'INCLUDE', 2: 'IGNORE' } as const)[integer(vhRateLimitsValue, `${path}.vh_rate_limits`, 0, 2)]
    : stringValue(vhRateLimitsValue, `${path}.vh_rate_limits`);
  if (vhRateLimits !== 'OVERRIDE' && vhRateLimits !== 'INCLUDE' && vhRateLimits !== 'IGNORE') {
    throw new ConfigurationError(`${path}.vh_rate_limits must be OVERRIDE, INCLUDE, or IGNORE`);
  }
  const overrideValue = field(config, 'override_option');
  if (overrideValue !== undefined) {
    const overrideNames = ['DEFAULT', 'OVERRIDE_POLICY', 'INCLUDE_POLICY', 'IGNORE_POLICY'];
    const overrideOption = typeof overrideValue === 'number'
      ? overrideNames[integer(overrideValue, `${path}.override_option`, 0, 3)]
      : stringValue(overrideValue, `${path}.override_option`);
    if (overrideOption !== 'DEFAULT') {
      throw new ConfigurationError(`${path}.override_option is not implemented by the v1.40.2 HTTP rate-limit filter`);
    }
  }
  const domainValue = field(config, 'domain');
  const domain = domainValue === undefined ? undefined : requiredString(domainValue, `${path}.domain`);
  if (domain === '') throw new ConfigurationError(`${path}.domain must be non-empty`);
  const rateLimits = parseHttpRateLimitPolicies(
    field(config, 'rate_limits'),
    `${path}.rate_limits`,
    true,
    true,
    'per-route filter',
  );
  for (let index = 0; index < rateLimits.length; index += 1) {
    if (rateLimits[index]!.actions.some((action) => action.kind === 'dynamic_metadata')) {
      throw new ConfigurationError(`${path}.rate_limits[${index}] does not support the dynamic_metadata action`);
    }
  }
  return {
    disabled: false,
    ...(domain === undefined ? {} : { domain }),
    vhRateLimits,
    ...(rateLimits.length === 0 ? {} : { rateLimits }),
  };
}

function parseRateLimitPerFilterConfig(value: unknown, path: string): RateLimitPerRouteConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entries = Object.entries(configs);
  const unsupported = entries.find(([name]) => !supportedHttpPerFilterConfigNames.has(name));
  if (unsupported !== undefined) {
    throw new ConfigurationError(`${path}.${unsupported[0]} requires its HTTP filter behavior`);
  }
  const entry = entries.find(([name]) => name === 'envoy.filters.http.ratelimit');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} requires its HTTP filter behavior`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { disabled: true };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseRateLimitPerRouteMessage(nested, `${configPath}.config`);
  }
  return parseRateLimitPerRouteMessage(config, configPath);
}

function parseCompressorPerRouteMessage(value: unknown, path: string): CompressorPerRouteConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'compressorPerRoute');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.compressor.v3.CompressorPerRoute') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.compressor.v3.CompressorPerRoute`);
  }
  const override = oneof(config, path, ['disabled', 'overrides']);
  if (override === 'disabled') {
    if (!booleanValue(field(config, 'disabled'), `${path}.disabled`, false)) {
      throw new ConfigurationError(`${path}.disabled must be true`);
    }
    return { disabled: true };
  }
  const overrides = object(field(config, 'overrides'), `${path}.overrides`);
  validateProtoFields(overrides, `${path}.overrides`, 'compressorOverrides');
  const compressorLibraryValue = field(overrides, 'compressor_library');
  const gzip = compressorLibraryValue === undefined
    ? undefined
    : parseGzipCompressorConfig(compressorLibraryValue, `${path}.overrides.compressor_library`);
  const responseOverridesValue = field(overrides, 'response_direction_config');
  const responseOverrides = responseOverridesValue === undefined
    ? undefined
    : object(responseOverridesValue, `${path}.overrides.response_direction_config`);
  if (responseOverrides !== undefined) {
    validateProtoFields(responseOverrides, `${path}.overrides.response_direction_config`, 'compressorResponseDirectionOverrides');
  }
  const removeAcceptEncodingValue = responseOverrides === undefined
    ? undefined
    : field(responseOverrides, 'remove_accept_encoding_header');
  return {
    disabled: false,
    ...(responseOverrides === undefined ? {} : { responseEnabled: true }),
    ...(removeAcceptEncodingValue === undefined
      ? {}
      : { removeAcceptEncodingHeader: parseBooleanWrapper(removeAcceptEncodingValue, `${path}.overrides.response_direction_config.remove_accept_encoding_header`) }),
    ...(gzip === undefined ? {} : { gzip }),
  };
}

const emptyHeaderMutationLayer = (): HeaderMutationLayer => ({
  requestAdditions: [],
  requestRemovals: [],
  responseAdditions: [],
  responseRemovals: [],
});

function parseWeightedClusters(value: unknown, path: string): { clusters: WeightedCluster[]; runtimeKeyPrefix?: string; headerName?: string; useHashPolicy?: boolean } {
  const weighted = object(value, path);
  validateProtoFields(weighted, path, 'weightedCluster');
  const clusterValues = array(field(weighted, 'clusters'), `${path}.clusters`);
  if (clusterValues.length === 0) throw new ConfigurationError(`${path}.clusters must contain a cluster`);
  let totalWeight = 0;
  const clusters = clusterValues.map((entry, index) => {
    const itemPath = `${path}.clusters[${index}]`;
    const config = object(entry, itemPath);
    validateProtoFields(config, itemPath, 'clusterWeight');
    const nameValue = field(config, 'name') ?? '';
    const clusterHeaderValue = field(config, 'cluster_header') ?? '';
    if (typeof nameValue !== 'string' || typeof clusterHeaderValue !== 'string' || (nameValue === '') === (clusterHeaderValue === '')) {
      throw new ConfigurationError(`${itemPath} requires exactly one of name or cluster_header`);
    }
    if (clusterHeaderValue !== '') {
      throw new ConfigurationError(`${itemPath}.cluster_header requires header-based cluster selection`);
    }
    const weight = integer(field(config, 'weight'), `${itemPath}.weight`, 0, 4_294_967_295);
    totalWeight += weight;
    if (totalWeight > 4_294_967_295) {
      throw new ConfigurationError(`${path} cluster weights must sum to no more than 4294967295`);
    }
    const hostRewriteValue = field(config, 'host_rewrite_literal');
    if (hostRewriteValue !== undefined && typeof hostRewriteValue !== 'string') {
      throw new ConfigurationError(`${itemPath}.host_rewrite_literal must be a string`);
    }
    const metadataMatch = parseMetadataMatch(field(config, 'metadata_match'), `${itemPath}.metadata_match`);
    const corsConfig = parseCorsPerFilterConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const csrfPerRouteConfig = parseHttpCsrfPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const faultPerRouteConfig = parseHttpFaultPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const compressorPerRouteConfig = parseCompressorPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const bufferPerRouteConfig = parseBufferPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const bodySizeLimitPerRouteConfig = parseBodySizeLimitPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const localRateLimitPerRouteConfig = parseLocalRateLimitPerFilterConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const rateLimitPerRouteConfig = parseRateLimitPerFilterConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const rbacPerRouteConfig = parseRbacPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const jsonToMetadataPerRouteConfig = parseJsonToMetadataPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const basicAuthPerRouteConfig = parseBasicAuthPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const apiKeyAuthPerRouteConfig = parseApiKeyAuthPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const extAuthzPerRouteConfig = parseExtAuthzPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const jwtAuthnPerRouteConfig = parseJwtAuthnPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const oauth2PerRouteConfig = parseOAuth2PerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const headerMutationPerRouteConfig = parseHeaderMutationPerRouteConfig(
      field(config, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    if (headerMutationPerRouteConfig !== undefined) {
      throw new ConfigurationError(`${itemPath}.typed_per_filter_config.envoy.filters.http.header_mutation requires route-level filter configuration`);
    }
    return {
      name: requiredString(nameValue, `${itemPath}.name`),
      weight,
      ...(metadataMatch === undefined ? {} : { metadataMatch }),
      headerMutationLayer: parseHeaderMutationLayer(config, itemPath),
      ...(basicAuthPerRouteConfig === undefined ? {} : { basicAuthPerRouteConfig }),
      ...(apiKeyAuthPerRouteConfig === undefined ? {} : { apiKeyAuthPerRouteConfig }),
      ...(extAuthzPerRouteConfig === undefined ? {} : { extAuthzPerRouteConfig }),
      ...(jwtAuthnPerRouteConfig === undefined ? {} : { jwtAuthnPerRouteConfig }),
      ...(oauth2PerRouteConfig === undefined ? {} : { oauth2PerRouteConfig }),
      ...(corsConfig === undefined ? {} : { corsConfig }),
      ...(csrfPerRouteConfig === undefined ? {} : { csrfPerRouteConfig }),
      ...(faultPerRouteConfig === undefined ? {} : { faultPerRouteConfig }),
      ...(bufferPerRouteConfig === undefined ? {} : { bufferPerRouteConfig }),
      ...(bodySizeLimitPerRouteConfig === undefined ? {} : { bodySizeLimitPerRouteConfig }),
      ...(localRateLimitPerRouteConfig === undefined ? {} : { localRateLimitPerRouteConfig }),
      ...(rateLimitPerRouteConfig === undefined ? {} : { rateLimitPerRouteConfig }),
      ...(rbacPerRouteConfig === undefined ? {} : { rbacPerRouteConfig }),
      ...(compressorPerRouteConfig === undefined ? {} : { compressorPerRouteConfig }),
      ...(jsonToMetadataPerRouteConfig === undefined ? {} : { jsonToMetadataPerRouteConfig }),
      ...(typeof hostRewriteValue === 'string' && hostRewriteValue.length > 0 ? { hostRewriteLiteral: hostRewriteValue } : {}),
    };
  });
  if (totalWeight === 0) throw new ConfigurationError(`${path} cluster weights must sum to a positive value`);
  const runtimeKeyPrefix = field(weighted, 'runtime_key_prefix');
  const configuredRuntimeKeyPrefix = runtimeKeyPrefix === undefined
    ? undefined
    : stringValue(runtimeKeyPrefix, `${path}.runtime_key_prefix`);
  const totalWeightValue = field(weighted, 'total_weight');
  if (totalWeightValue !== undefined) integer(totalWeightValue, `${path}.total_weight`, 0, 4_294_967_295);
  const headerNameValue = field(weighted, 'header_name');
  const useHashPolicyValue = field(weighted, 'use_hash_policy');
  if (headerNameValue !== undefined && useHashPolicyValue !== undefined) {
    throw new ConfigurationError(`${path} must use one random value source`);
  }
  const useHashPolicy = useHashPolicyValue === undefined
    ? false
    : parseBooleanWrapper(useHashPolicyValue, `${path}.use_hash_policy`);
  const headerName = headerNameValue === undefined ? undefined : requiredString(headerNameValue, `${path}.header_name`);
  if (headerName && !/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(headerName)) {
    throw new ConfigurationError(`${path}.header_name must be an HTTP header name`);
  }
  return {
    clusters,
    ...(configuredRuntimeKeyPrefix === undefined || configuredRuntimeKeyPrefix.length === 0 ? {} : { runtimeKeyPrefix: configuredRuntimeKeyPrefix }),
    ...(headerName === undefined ? {} : { headerName: headerName.toLowerCase() }),
    ...(useHashPolicy ? { useHashPolicy: true } : {}),
  };
}

function parseFaultFraction(value: unknown, path: string): HttpFaultFraction {
  const percent = value === undefined ? {} : object(value, path);
  if (value !== undefined) validateProtoFields(percent, path, 'fractionalPercent');
  const numerator = uintValue(field(percent, 'numerator') ?? 0, `${path}.numerator`, 4_294_967_295);
  const denominatorValue = field(percent, 'denominator') ?? 'HUNDRED';
  const denominatorNames = ['HUNDRED', 'TEN_THOUSAND', 'MILLION'];
  const denominatorIndex = typeof denominatorValue === 'number'
    ? integer(denominatorValue, `${path}.denominator`, 0, 2)
    : denominatorNames.indexOf(stringValue(denominatorValue, `${path}.denominator`));
  if (denominatorIndex < 0 || denominatorIndex >= denominatorNames.length) {
    throw new ConfigurationError(`${path}.denominator must be HUNDRED, TEN_THOUSAND, or MILLION`);
  }
  const denominator = [100, 10_000, 1_000_000][denominatorIndex]!;
  const cappedNumerator = Math.min(numerator, denominator);
  return {
    numerator: cappedNumerator,
    denominator: denominator as HttpFaultFraction['denominator'],
    fractionPerMillion: Math.floor(cappedNumerator * 1_000_000 / denominator),
  };
}

function parseHttpFaultConfig(
  value: unknown,
  path: string,
  requireAction: boolean,
): HttpFaultConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'httpFault');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.fault.v3.HTTPFault') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.fault.v3.HTTPFault`);
  }

  const delayValue = field(config, 'delay');
  let delay: HttpFaultDelayConfig | undefined;
  if (delayValue !== undefined) {
    const delayPath = `${path}.delay`;
    const delayConfig = object(delayValue, delayPath);
    validateProtoFields(delayConfig, delayPath, 'faultDelay');
    const delayKind = oneof(delayConfig, delayPath, ['fixed_delay', 'header_delay']);
    const percentage = parseFaultFraction(field(delayConfig, 'percentage'), `${delayPath}.percentage`);
    if (delayKind === 'fixed_delay') {
      const durationMs = parseDuration(field(delayConfig, 'fixed_delay'), `${delayPath}.fixed_delay`, 0);
      if (durationMs <= 0) throw new ConfigurationError(`${delayPath}.fixed_delay must be greater than zero`);
      delay = { kind: 'fixed', durationMs, percentage };
    } else {
      const headerDelay = object(field(delayConfig, 'header_delay'), `${delayPath}.header_delay`);
      validateProtoFields(headerDelay, `${delayPath}.header_delay`, 'empty');
      delay = { kind: 'header', percentage };
    }
  }

  const abortValue = field(config, 'abort');
  let abort: HttpFaultAbortConfig | undefined;
  if (abortValue !== undefined) {
    const abortPath = `${path}.abort`;
    const abortConfig = object(abortValue, abortPath);
    validateProtoFields(abortConfig, abortPath, 'faultAbort');
    const abortKind = oneof(abortConfig, abortPath, ['http_status', 'grpc_status', 'header_abort']);
    const percentage = parseFaultFraction(field(abortConfig, 'percentage'), `${abortPath}.percentage`);
    const responseBodyValue = field(abortConfig, 'response_body');
    const responseBody = responseBodyValue === undefined
      ? undefined
      : stringValue(responseBodyValue, `${abortPath}.response_body`);
    if (abortKind === 'http_status') {
      const status = uintValue(field(abortConfig, 'http_status'), `${abortPath}.http_status`, 599);
      if (status < 200) throw new ConfigurationError(`${abortPath}.http_status must be from 200 through 599`);
      abort = { kind: 'http', status, percentage, ...(responseBody === undefined ? {} : { responseBody }) };
    } else if (abortKind === 'grpc_status') {
      const status = uintValue(field(abortConfig, 'grpc_status'), `${abortPath}.grpc_status`, 16);
      abort = { kind: 'grpc', status, percentage, ...(responseBody === undefined ? {} : { responseBody }) };
    } else {
      const headerAbort = object(field(abortConfig, 'header_abort'), `${abortPath}.header_abort`);
      validateProtoFields(headerAbort, `${abortPath}.header_abort`, 'empty');
      abort = { kind: 'header', percentage, ...(responseBody === undefined ? {} : { responseBody }) };
    }
  }

  const responseRateLimitValue = field(config, 'response_rate_limit');
  let responseRateLimit: HttpFaultRateLimitConfig | undefined;
  if (responseRateLimitValue !== undefined) {
    const rateLimitPath = `${path}.response_rate_limit`;
    const rateLimitConfig = object(responseRateLimitValue, rateLimitPath);
    validateProtoFields(rateLimitConfig, rateLimitPath, 'faultRateLimit');
    const rateLimitKind = oneof(rateLimitConfig, rateLimitPath, ['fixed_limit', 'header_limit']);
    const percentage = parseFaultFraction(field(rateLimitConfig, 'percentage'), `${rateLimitPath}.percentage`);
    if (rateLimitKind === 'fixed_limit') {
      const fixedLimitPath = `${rateLimitPath}.fixed_limit`;
      const fixedLimit = object(field(rateLimitConfig, 'fixed_limit'), fixedLimitPath);
      validateProtoFields(fixedLimit, fixedLimitPath, 'faultRateLimitFixed');
      const rateKbps = uintValue(field(fixedLimit, 'limit_kbps'), `${fixedLimitPath}.limit_kbps`, Number.MAX_SAFE_INTEGER);
      if (rateKbps === 0) throw new ConfigurationError(`${fixedLimitPath}.limit_kbps must be greater than zero`);
      responseRateLimit = { kind: 'fixed', rateKbps, percentage };
    } else {
      const headerLimit = object(field(rateLimitConfig, 'header_limit'), `${rateLimitPath}.header_limit`);
      validateProtoFields(headerLimit, `${rateLimitPath}.header_limit`, 'empty');
      responseRateLimit = { kind: 'header', percentage };
    }
  }

  if (requireAction && delay === undefined && abort === undefined) {
    throw new ConfigurationError(`${path} requires delay or abort configuration`);
  }
  const upstreamClusterValue = field(config, 'upstream_cluster');
  const downstreamNodes = field(config, 'downstream_nodes') === undefined
    ? []
    : array(field(config, 'downstream_nodes'), `${path}.downstream_nodes`).map((node, index) =>
      requiredString(node, `${path}.downstream_nodes[${index}]`));
  const maxActiveFaultsValue = field(config, 'max_active_faults');
  const runtimeString = (name: string, fallback: string): string => {
    const value = field(config, name);
    if (value === undefined) return fallback;
    const configured = stringValue(value, `${path}.${name}`);
    return configured === '' ? fallback : configured;
  };
  const filterMetadataValue = field(config, 'filter_metadata');
  const metadata = filterMetadataValue === undefined
    ? undefined
    : normalizeStructFields(filterMetadataValue, `${path}.filter_metadata`);
  return {
    ...(delay === undefined ? {} : { delay }),
    ...(abort === undefined ? {} : { abort }),
    ...(upstreamClusterValue === undefined || stringValue(upstreamClusterValue, `${path}.upstream_cluster`) === ''
      ? {}
      : { upstreamCluster: stringValue(upstreamClusterValue, `${path}.upstream_cluster`) }),
    headers: parseHeaderMatches(field(config, 'headers'), `${path}.headers`),
    downstreamNodes,
    ...(maxActiveFaultsValue === undefined
      ? {}
      : { maxActiveFaults: parseUInt32Wrapper(maxActiveFaultsValue, `${path}.max_active_faults`) }),
    ...(responseRateLimit === undefined ? {} : { responseRateLimit }),
    delayPercentRuntime: runtimeString('delay_percent_runtime', 'fault.http.delay.fixed_delay_percent'),
    abortPercentRuntime: runtimeString('abort_percent_runtime', 'fault.http.abort.abort_percent'),
    delayDurationRuntime: runtimeString('delay_duration_runtime', 'fault.http.delay.fixed_duration_ms'),
    abortHttpStatusRuntime: runtimeString('abort_http_status_runtime', 'fault.http.abort.http_status'),
    abortGrpcStatusRuntime: runtimeString('abort_grpc_status_runtime', 'fault.http.abort.grpc_status'),
    maxActiveFaultsRuntime: runtimeString('max_active_faults_runtime', 'fault.http.max_active_faults'),
    responseRateLimitPercentRuntime: runtimeString('response_rate_limit_percent_runtime', 'fault.http.rate_limit.response_percent'),
    disableDownstreamClusterStats: booleanValue(
      field(config, 'disable_downstream_cluster_stats'),
      `${path}.disable_downstream_cluster_stats`,
      false,
    ),
    ...(metadata === undefined ? {} : { filterMetadata: metadata }),
  };
}

function parseHttpFaultPerRouteConfig(value: unknown, path: string): HttpFaultConfig | undefined {
  if (value === undefined) return undefined;
  const configs = object(value, path);
  const entry = Object.entries(configs).find(([name]) => name === 'envoy.filters.http.fault');
  if (entry === undefined) return undefined;
  const configPath = `${path}.${entry[0]}`;
  const config = object(entry[1], configPath);
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string') {
    throw new ConfigurationError(`${configPath} must identify an HTTP fault per-route configuration`);
  }
  if (typeUrl.split('/').at(-1) === 'envoy.config.route.v3.FilterConfig') {
    validateProtoFields(config, configPath, 'filterConfig');
    const disabled = booleanValue(field(config, 'disabled'), `${configPath}.disabled`, false);
    booleanValue(field(config, 'is_optional'), `${configPath}.is_optional`, false);
    if (disabled) return { ...parseHttpFaultConfig({ '@type': 'type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault' }, configPath, false) };
    const nested = field(config, 'config');
    if (nested === undefined) throw new ConfigurationError(`${configPath}.config is required when the filter is enabled`);
    return parseHttpFaultConfig(nested, `${configPath}.config`, false);
  }
  return parseHttpFaultConfig(config, configPath, false);
}

function parseHttpCdnLoopConfig(value: unknown, path: string): HttpCdnLoopConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'cdnLoopConfig');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig`);
  }
  const cdnId = requiredString(field(config, 'cdn_id'), `${path}.cdn_id`);
  const maxAllowedOccurrencesValue = field(config, 'max_allowed_occurrences');
  return {
    cdnId,
    maxAllowedOccurrences: maxAllowedOccurrencesValue === undefined
      ? 0
      : uintValue(maxAllowedOccurrencesValue, `${path}.max_allowed_occurrences`, 4_294_967_295),
  };
}

function parseGrpcStatsFilterConfig(value: unknown, path: string): GrpcStatsConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'grpcStatsFilterConfig');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.grpc_stats.v3.FilterConfig') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.grpc_stats.v3.FilterConfig`);
  }

  const allowlistValue = field(config, 'individual_method_stats_allowlist');
  const statsForAllMethodsValue = field(config, 'stats_for_all_methods');
  if (allowlistValue !== undefined && statsForAllMethodsValue !== undefined) {
    throw new ConfigurationError(`${path} may set only one per_method_stat_specifier`);
  }

  let individualMethodStatsAllowlist: GrpcStatsConfig['individualMethodStatsAllowlist'];
  if (allowlistValue !== undefined) {
    const allowlistPath = `${path}.individual_method_stats_allowlist`;
    const allowlist = object(allowlistValue, allowlistPath);
    validateProtoFields(allowlist, allowlistPath, 'grpcMethodList');
    const servicesValue = field(allowlist, 'services');
    const services = servicesValue === undefined ? [] : array(servicesValue, `${allowlistPath}.services`);
    individualMethodStatsAllowlist = services.map((serviceValue, index) => {
      const servicePath = `${allowlistPath}.services[${index}]`;
      const service = object(serviceValue, servicePath);
      validateProtoFields(service, servicePath, 'grpcMethodListService');
      const name = requiredString(field(service, 'name'), `${servicePath}.name`);
      const methodNamesValue = field(service, 'method_names');
      const methodNames = methodNamesValue === undefined
        ? []
        : array(methodNamesValue, `${servicePath}.method_names`).map((methodName, methodIndex) =>
          requiredString(methodName, `${servicePath}.method_names[${methodIndex}]`));
      return { name, methodNames };
    });
  }

  return {
    emitFilterState: booleanValue(field(config, 'emit_filter_state'), `${path}.emit_filter_state`, false),
    ...(individualMethodStatsAllowlist === undefined ? {} : { individualMethodStatsAllowlist }),
    statsForAllMethods: statsForAllMethodsValue === undefined
      ? false
      : parseBooleanWrapper(statsForAllMethodsValue, `${path}.stats_for_all_methods`),
    enableUpstreamStats: booleanValue(field(config, 'enable_upstream_stats'), `${path}.enable_upstream_stats`, false),
    replaceDotsInGrpcServiceName: booleanValue(
      field(config, 'replace_dots_in_grpc_service_name'),
      `${path}.replace_dots_in_grpc_service_name`,
      false,
    ),
  };
}

function parseHttpFilterChain(value: unknown, path: string): {
  filters: HttpFilterConfig[];
  corsFilterEnabled: boolean;
  strictCheckHeaders: string[];
  suppressEnvoyHeaders: boolean;
} {
  const httpFilters = array(value, path);
  if (httpFilters.length === 0) throw new ConfigurationError(`${path} must include envoy.filters.http.router`);
  const routerIndexes: number[] = [];
  const corsIndexes: number[] = [];
  const compressorIndexes: number[] = [];
  const parsedHttpFilters: HttpFilterConfig[] = [];
  let corsFilterEnabled = false;
  let strictCheckHeaders: string[] = [];
  let suppressEnvoyHeaders = false;
  for (let index = 0; index < httpFilters.length; index += 1) {
    const filterPath = `${path}[${index}]`;
    const httpFilter = object(httpFilters[index], filterPath);
    validateProtoFields(httpFilter, filterPath, 'httpFilter');
    const name = field(httpFilter, 'name');
    if (field(httpFilter, 'typed_config') !== undefined && field(httpFilter, 'config_discovery') !== undefined) {
      throw new ConfigurationError(`${filterPath} must use one configuration source`);
    }
    if (field(httpFilter, 'config_discovery') !== undefined) {
      throw new ConfigurationError(`${filterPath}.config_discovery requires extension discovery`);
    }
    if (name === 'envoy.filters.http.cors') {
      corsIndexes.push(index);
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const corsConfigValue = field(httpFilter, 'typed_config');
      if (corsConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.cors.v3.Cors`);
      }
      validateCorsHttpFilterConfig(corsConfigValue, `${filterPath}.typed_config`);
      corsFilterEnabled = !disabled;
      parsedHttpFilters.push({ kind: 'cors', enabled: !disabled });
      continue;
    }
    if (name === 'envoy.filters.http.cdn_loop') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const cdnLoopConfigValue = field(httpFilter, 'typed_config');
      if (cdnLoopConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig`);
      }
      parsedHttpFilters.push({
        kind: 'cdn_loop',
        enabled: !disabled,
        config: parseHttpCdnLoopConfig(cdnLoopConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.csrf') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const csrfConfigValue = field(httpFilter, 'typed_config');
      if (csrfConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.csrf.v3.CsrfPolicy`);
      }
      const csrfConfig = object(csrfConfigValue, `${filterPath}.typed_config`);
      const csrfTypeUrl = field(csrfConfig, '@type') ?? field(csrfConfig, 'type_url');
      if (typeof csrfTypeUrl !== 'string'
        || csrfTypeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.csrf.v3.CsrfPolicy') {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.csrf.v3.CsrfPolicy`);
      }
      parsedHttpFilters.push({
        kind: 'csrf',
        enabled: !disabled,
        config: parseHttpCsrfConfig(csrfConfig, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.fault') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const faultConfigValue = field(httpFilter, 'typed_config');
      if (faultConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.fault.v3.HTTPFault`);
      }
      parsedHttpFilters.push({
        kind: 'fault',
        enabled: !disabled,
        config: parseHttpFaultConfig(faultConfigValue, `${filterPath}.typed_config`, true),
      });
      continue;
    }
    if (name === 'envoy.filters.http.buffer') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const bufferConfigValue = field(httpFilter, 'typed_config');
      if (bufferConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.buffer.v3.Buffer`);
      }
      parsedHttpFilters.push({
        kind: 'buffer',
        enabled: !disabled,
        config: parseHttpBufferConfig(bufferConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.body_size_limit') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const bodySizeLimitConfigValue = field(httpFilter, 'typed_config');
      if (bodySizeLimitConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit`);
      }
      parsedHttpFilters.push({
        kind: 'body_size_limit',
        enabled: !disabled,
        config: parseHttpBodySizeLimitConfig(bodySizeLimitConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.local_ratelimit') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const localRateLimitConfigValue = field(httpFilter, 'typed_config');
      if (localRateLimitConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit`);
      }
      parsedHttpFilters.push({
        kind: 'local_rate_limit',
        enabled: !disabled,
        config: parseHttpLocalRateLimitConfig(localRateLimitConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.ratelimit') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const rateLimitConfigValue = field(httpFilter, 'typed_config');
      if (rateLimitConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.ratelimit.v3.RateLimit`);
      }
      parsedHttpFilters.push({
        kind: 'rate_limit',
        enabled: !disabled,
        config: parseHttpRateLimitConfig(rateLimitConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.header_mutation') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const mutationConfigValue = field(httpFilter, 'typed_config');
      if (mutationConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.header_mutation.v3.HeaderMutation`);
      }
      const headerMutationConfig = parseHttpHeaderMutationFilter(mutationConfigValue, `${filterPath}.typed_config`);
      parsedHttpFilters.push({ kind: 'header_mutation', enabled: !disabled, ...headerMutationConfig });
      continue;
    }
    if (name === 'envoy.filters.http.compressor') {
      compressorIndexes.push(index);
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const compressorConfigValue = field(httpFilter, 'typed_config');
      if (compressorConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.compressor.v3.Compressor`);
      }
      parsedHttpFilters.push({
        kind: 'compressor',
        enabled: !disabled,
        config: parseHttpCompressorConfig(compressorConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.decompressor') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const decompressorConfigValue = field(httpFilter, 'typed_config');
      if (decompressorConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.decompressor.v3.Decompressor`);
      }
      parsedHttpFilters.push({
        kind: 'decompressor',
        enabled: !disabled,
        config: parseHttpDecompressorConfig(decompressorConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.health_check') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const healthCheckConfigValue = field(httpFilter, 'typed_config');
      if (healthCheckConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.health_check.v3.HealthCheck`);
      }
      parsedHttpFilters.push({
        kind: 'health_check',
        enabled: !disabled,
        config: parseHttpHealthCheckConfig(healthCheckConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.basic_auth') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const basicAuthConfigValue = field(httpFilter, 'typed_config');
      if (basicAuthConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.basic_auth.v3.BasicAuth`);
      }
      parsedHttpFilters.push({
        kind: 'basic_auth',
        enabled: !disabled,
        config: parseBasicAuthConfig(basicAuthConfigValue, `${filterPath}.typed_config`, name),
      });
      continue;
    }
    if (name === 'envoy.filters.http.api_key_auth') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const apiKeyAuthConfigValue = field(httpFilter, 'typed_config');
      if (apiKeyAuthConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth`);
      }
      parsedHttpFilters.push({
        kind: 'api_key_auth',
        enabled: !disabled,
        config: parseApiKeyAuthConfig(apiKeyAuthConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.ext_authz') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const extAuthzConfigValue = field(httpFilter, 'typed_config');
      if (extAuthzConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.ext_authz.v3.ExtAuthz`);
      }
      parsedHttpFilters.push({
        kind: 'ext_authz',
        enabled: !disabled,
        config: parseExtAuthzConfig(extAuthzConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.jwt_authn') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const jwtAuthnConfigValue = field(httpFilter, 'typed_config');
      if (jwtAuthnConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication`);
      }
      parsedHttpFilters.push({
        kind: 'jwt_authn',
        enabled: !disabled,
        config: parseJwtAuthnConfig(jwtAuthnConfigValue, `${filterPath}.typed_config`, name),
      });
      continue;
    }
    if (name === 'envoy.filters.http.oauth2') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const oauth2ConfigValue = field(httpFilter, 'typed_config');
      if (oauth2ConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.oauth2.v3.OAuth2`);
      }
      parsedHttpFilters.push({
        kind: 'oauth2',
        enabled: !disabled,
        config: parseOAuth2FilterConfig(oauth2ConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.credential_injector') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const injectorConfigValue = field(httpFilter, 'typed_config');
      if (injectorConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.credential_injector.v3.CredentialInjector`);
      }
      parsedHttpFilters.push({
        kind: 'credential_injector',
        enabled: !disabled,
        config: parseCredentialInjectorConfig(injectorConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.grpc_web') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const grpcWebConfigValue = field(httpFilter, 'typed_config');
      if (grpcWebConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.grpc_web.v3.GrpcWeb`);
      }
      const grpcWebConfig = object(grpcWebConfigValue, `${filterPath}.typed_config`);
      const grpcWebTypeUrl = field(grpcWebConfig, '@type') ?? field(grpcWebConfig, 'type_url');
      if (typeof grpcWebTypeUrl !== 'string'
        || grpcWebTypeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.grpc_web.v3.GrpcWeb') {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.grpc_web.v3.GrpcWeb`);
      }
      const unsupportedConfigFields = Object.keys(grpcWebConfig)
        .filter((key) => key !== '@type' && key !== 'type_url');
      if (unsupportedConfigFields.length > 0) {
        throw new ConfigurationError(`${filterPath}.typed_config does not support ${unsupportedConfigFields.join(', ')}`);
      }
      parsedHttpFilters.push({ kind: 'grpc_web', enabled: !disabled });
      continue;
    }
    if (name === 'envoy.filters.http.grpc_http1_bridge') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const bridgeConfigValue = field(httpFilter, 'typed_config');
      if (bridgeConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.grpc_http1_bridge.v3.Config`);
      }
      const bridgeConfig = object(bridgeConfigValue, `${filterPath}.typed_config`);
      const bridgeTypeUrl = field(bridgeConfig, '@type') ?? field(bridgeConfig, 'type_url');
      if (typeof bridgeTypeUrl !== 'string'
        || bridgeTypeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.grpc_http1_bridge.v3.Config') {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.grpc_http1_bridge.v3.Config`);
      }
      validateProtoFields(bridgeConfig, `${filterPath}.typed_config`, 'grpcHttp1BridgeConfig');
      parsedHttpFilters.push({
        kind: 'grpc_http1_bridge',
        enabled: !disabled,
        config: {
          upgradeProtobufToGrpc: booleanValue(
            field(bridgeConfig, 'upgrade_protobuf_to_grpc'),
            `${filterPath}.typed_config.upgrade_protobuf_to_grpc`,
            false,
          ),
          ignoreQueryParameters: booleanValue(
            field(bridgeConfig, 'ignore_query_parameters'),
            `${filterPath}.typed_config.ignore_query_parameters`,
            false,
          ),
        },
      });
      continue;
    }
    if (name === 'envoy.filters.http.grpc_stats') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const statsConfigValue = field(httpFilter, 'typed_config');
      if (statsConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.grpc_stats.v3.FilterConfig`);
      }
      parsedHttpFilters.push({
        kind: 'grpc_stats',
        enabled: !disabled,
        config: parseGrpcStatsFilterConfig(statsConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.header_to_metadata') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const headerToMetadataConfigValue = field(httpFilter, 'typed_config');
      if (headerToMetadataConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.header_to_metadata.v3.Config`);
      }
      parsedHttpFilters.push({
        kind: 'header_to_metadata',
        enabled: !disabled,
        config: parseHeaderToMetadataConfig(headerToMetadataConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.json_to_metadata') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const jsonToMetadataConfigValue = field(httpFilter, 'typed_config');
      if (jsonToMetadataConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata`);
      }
      parsedHttpFilters.push({
        kind: 'json_to_metadata',
        enabled: !disabled,
        config: parseJsonToMetadataConfig(jsonToMetadataConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.set_metadata') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const setMetadataConfigValue = field(httpFilter, 'typed_config');
      if (setMetadataConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.set_metadata.v3.Config`);
      }
      parsedHttpFilters.push({
        kind: 'set_metadata',
        enabled: !disabled,
        config: parseSetMetadataConfig(setMetadataConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.set_filter_state') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const stateConfigValue = field(httpFilter, 'typed_config');
      if (stateConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.set_filter_state.v3.Config`);
      }
      parsedHttpFilters.push({
        kind: 'set_filter_state',
        enabled: !disabled,
        config: parseSetFilterStateConfig(stateConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.ip_tagging') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const ipTaggingConfigValue = field(httpFilter, 'typed_config');
      if (ipTaggingConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.ip_tagging.v3.IPTagging`);
      }
      parsedHttpFilters.push({
        kind: 'ip_tagging',
        enabled: !disabled,
        config: parseHttpIpTaggingConfig(ipTaggingConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name === 'envoy.filters.http.rbac') {
      const disabled = booleanValue(field(httpFilter, 'disabled'), `${filterPath}.disabled`, false);
      booleanValue(field(httpFilter, 'is_optional'), `${filterPath}.is_optional`, false);
      const rbacConfigValue = field(httpFilter, 'typed_config');
      if (rbacConfigValue === undefined) {
        throw new ConfigurationError(`${filterPath}.typed_config must identify envoy.extensions.filters.http.rbac.v3.RBAC`);
      }
      parsedHttpFilters.push({
        kind: 'rbac',
        enabled: !disabled,
        config: parseHttpRbacConfig(rbacConfigValue, `${filterPath}.typed_config`),
      });
      continue;
    }
    if (name !== 'envoy.filters.http.router') {
      throw new ConfigurationError(`${filterPath} requires an implemented HTTP filter`);
    }
    rejectConfiguredFields(httpFilter, filterPath, ['disabled', 'is_optional'], 'its HTTP filter behavior');
    const routerConfigValue = field(httpFilter, 'typed_config');
    if (routerConfigValue !== undefined) {
      const routerConfig = object(routerConfigValue, `${path}[${index}].typed_config`);
      validateProtoFields(routerConfig, `${path}[${index}].typed_config`, 'router');
      const routerTypeUrl = field(routerConfig, '@type') ?? field(routerConfig, 'type_url');
      if (typeof routerTypeUrl !== 'string' || routerTypeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.router.v3.Router') {
        throw new ConfigurationError(`${path}[${index}].typed_config must identify envoy.extensions.filters.http.router.v3.Router`);
      }
      rejectPresentFields(
        routerConfig,
        `${path}[${index}].typed_config`,
        ['dynamic_stats'],
        'its router statistics behavior',
      );
      rejectConfiguredFields(
        routerConfig,
        `${path}[${index}].typed_config`,
        [
          'start_child_span',
          'upstream_log',
          'upstream_log_options',
          'respect_expected_rq_timeout',
          'suppress_grpc_request_failure_code_stats',
          'upstream_http_filters',
          'reject_connect_request_early_data',
        ],
        'its router behavior',
      );
      const strictHeaderValue = field(routerConfig, 'strict_check_headers');
      if (strictHeaderValue !== undefined) {
        const allowedStrictHeaders = new Set([
          'x-envoy-upstream-rq-timeout-ms',
          'x-envoy-upstream-rq-per-try-timeout-ms',
          'x-envoy-max-retries',
          'x-envoy-retry-grpc-on',
          'x-envoy-retry-on',
        ]);
        strictCheckHeaders = [...new Set(array(strictHeaderValue, `${path}[${index}].typed_config.strict_check_headers`)
          .map((header, headerIndex) => {
            const headerName = requiredString(header, `${path}[${index}].typed_config.strict_check_headers[${headerIndex}]`).toLowerCase();
            if (!allowedStrictHeaders.has(headerName)) {
              throw new ConfigurationError(`${path}[${index}].typed_config.strict_check_headers contains unsupported header ${headerName}`);
            }
            return headerName;
          }))];
      }
      suppressEnvoyHeaders = booleanValue(
        field(routerConfig, 'suppress_envoy_headers'),
        `${path}[${index}].typed_config.suppress_envoy_headers`,
        false,
      );
    }
    routerIndexes.push(index);
    parsedHttpFilters.push({ kind: 'router' });
  }
  if (routerIndexes.length !== 1 || routerIndexes[0] !== httpFilters.length - 1) {
    throw new ConfigurationError(`${path} must end with one envoy.filters.http.router`);
  }
  if (corsIndexes.length > 1 || (corsIndexes.length === 1 && corsIndexes[0] > routerIndexes[0])) {
    throw new ConfigurationError(`${path} may include one CORS filter before the router`);
  }
  if (compressorIndexes.length > 1 || (compressorIndexes.length === 1 && compressorIndexes[0] > routerIndexes[0])) {
    throw new ConfigurationError(`${path} may include one compressor filter before the router`);
  }
  return { filters: parsedHttpFilters, corsFilterEnabled, strictCheckHeaders, suppressEnvoyHeaders };
}

function parseUpgradeConfigs(value: unknown, path: string, kind: 'hcm' | 'route'): HttpUpgradeConfig[] {
  if (value === undefined) return [];
  const seen = new Set<string>();
  return array(value, path).map((item, index) => {
    const itemPath = `${path}[${index}]`;
    const config = object(item, itemPath);
    validateProtoFields(config, itemPath, kind === 'hcm' ? 'hcmUpgradeConfig' : 'routeUpgradeConfig');
    const upgradeType = requiredString(field(config, 'upgrade_type'), `${itemPath}.upgrade_type`);
    if (/[\r\n]/.test(upgradeType)) {
      throw new ConfigurationError(`${itemPath}.upgrade_type must be a valid HTTP header value`);
    }
    const normalizedType = upgradeType.toLowerCase();
    if (normalizedType === 'connect-udp') {
      throw new ConfigurationError(`${itemPath}.upgrade_type CONNECT-UDP requires an extended CONNECT transport`);
    }
    if (seen.has(normalizedType)) {
      throw new ConfigurationError(`${path} contains duplicate upgrade type ${upgradeType}`);
    }
    seen.add(normalizedType);
    const connectConfigValue = field(config, 'connect_config');
    if (kind === 'hcm' && connectConfigValue !== undefined) {
      throw new ConfigurationError(`${itemPath}.connect_config is only valid in route upgrade configuration`);
    }
    if (kind === 'route' && connectConfigValue !== undefined) {
      if (normalizedType !== 'connect') {
        throw new ConfigurationError(`${itemPath}.connect_config is valid only for CONNECT upgrades`);
      }
      const connectConfig = object(connectConfigValue, `${itemPath}.connect_config`);
      validateProtoFields(connectConfig, `${itemPath}.connect_config`, 'connectConfig');
      if (field(connectConfig, 'proxy_protocol_config') !== undefined) {
        throw new ConfigurationError(`${itemPath}.connect_config.proxy_protocol_config requires proxy-protocol behavior`);
      }
      if (booleanValue(field(connectConfig, 'allow_post'), `${itemPath}.connect_config.allow_post`, false)) {
        throw new ConfigurationError(`${itemPath}.connect_config.allow_post requires raw POST tunneling`);
      }
    }
    const enabled = booleanValue(field(config, 'enabled'), `${itemPath}.enabled`, true);
    const filtersValue = kind === 'hcm' ? field(config, 'filters') : undefined;
    const configuredFilters = filtersValue === undefined ? [] : array(filtersValue, `${itemPath}.filters`);
    const parsedFilterChain = configuredFilters.length === 0
      ? undefined
      : parseHttpFilterChain(filtersValue, `${itemPath}.filters`);
    return {
      upgradeType: normalizedType,
      enabled,
      ...(parsedFilterChain === undefined ? {} : {
        filters: parsedFilterChain.filters,
        strictCheckHeaders: parsedFilterChain.strictCheckHeaders,
        suppressEnvoyHeaders: parsedFilterChain.suppressEnvoyHeaders,
      }),
    };
  });
}

function parseUriTemplateExtensionConfig(
  value: unknown,
  path: string,
  extensionName: string,
  typeName: string,
  configSchema: 'uriTemplateMatchExtension' | 'uriTemplateRewriteExtension',
): JsonObject {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'typedExtensionConfig');
  const name = requiredString(field(extension, 'name'), `${path}.name`);
  if (name !== extensionName) {
    throw new ConfigurationError(`${path}.name must identify ${extensionName}`);
  }
  const typedConfigPath = `${path}.typed_config`;
  const typedConfig = object(field(extension, 'typed_config'), typedConfigPath);
  validateProtoFields(typedConfig, typedConfigPath, configSchema);
  const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== typeName) {
    throw new ConfigurationError(`${typedConfigPath} must identify ${typeName}`);
  }
  return typedConfig;
}

function parseUriTemplateMatchPolicy(value: unknown, path: string): UriTemplateMatchPattern {
  const typedConfig = parseUriTemplateExtensionConfig(
    value,
    path,
    'envoy.path.match.uri_template.uri_template_matcher',
    'envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig',
    'uriTemplateMatchExtension',
  );
  const template = requiredString(field(typedConfig, 'path_template'), `${path}.typed_config.path_template`);
  try {
    return compileUriTemplateMatch(template);
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'invalid URI template';
    throw new ConfigurationError(`${path}.typed_config.path_template ${detail}`);
  }
}

function parseUriTemplateRewritePolicy(
  value: unknown,
  path: string,
  matchPattern: UriTemplateMatchPattern,
): UriTemplateRewritePolicy {
  const typedConfig = parseUriTemplateExtensionConfig(
    value,
    path,
    'envoy.path.rewrite.uri_template.uri_template_rewriter',
    'envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig',
    'uriTemplateRewriteExtension',
  );
  const template = requiredString(field(typedConfig, 'path_template_rewrite'), `${path}.typed_config.path_template_rewrite`);
  try {
    return parseUriTemplateRewrite(template, matchPattern);
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'invalid URI template rewrite';
    throw new ConfigurationError(`${path}.typed_config.path_template_rewrite ${detail}`);
  }
}

function parseHttpRouteMatch(value: unknown, path: string): HttpRouteMatch {
  const match = object(value, path);
  validateProtoFields(match, path, 'routeMatch');
  rejectPresentFields(match, path, ['cookies', 'tls_context']);
  const pathSpecifier = oneof(match, path, ['prefix', 'path', 'safe_regex', 'connect_matcher', 'path_separated_prefix', 'path_match_policy']);
  if (!['prefix', 'path', 'path_separated_prefix', 'safe_regex', 'connect_matcher', 'path_match_policy'].includes(pathSpecifier)) {
    throw new ConfigurationError(`${path}.${pathSpecifier} requires its route match behavior`);
  }
  const prefix = field(match, 'prefix');
  const exactPath = field(match, 'path');
  const separatedPrefix = field(match, 'path_separated_prefix');
  const caseSensitive = field(match, 'case_sensitive');
  if (caseSensitive !== undefined && typeof caseSensitive !== 'boolean') {
    throw new ConfigurationError(`${path}.case_sensitive must be a boolean`);
  }
  const headers = parseHeaderMatches(field(match, 'headers'), `${path}.headers`);
  const queryParameters = parseQueryParameterMatches(field(match, 'query_parameters'), `${path}.query_parameters`);
  const dynamicMetadata = parseDynamicMetadataMatchers(field(match, 'dynamic_metadata'), `${path}.dynamic_metadata`);
  const filterState = parseFilterStateMatchers(field(match, 'filter_state'), `${path}.filter_state`);
  const runtimeFractionValue = field(match, 'runtime_fraction');
  const runtimeFraction = runtimeFractionValue === undefined
    ? undefined
    : parseRuntimeFraction(runtimeFractionValue, `${path}.runtime_fraction`, true);
  const grpcValue = field(match, 'grpc');
  if (grpcValue !== undefined) {
    const grpcConfig = object(grpcValue, `${path}.grpc`);
    validateProtoFields(grpcConfig, `${path}.grpc`, 'empty');
    if (Object.keys(grpcConfig).length > 0) {
      throw new ConfigurationError(`${path}.grpc does not support configuration fields`);
    }
  }
  const grpc = grpcValue !== undefined;
  let routeMatch: HttpRouteMatch;
  if (typeof exactPath === 'string') {
    routeMatch = { kind: 'path', value: exactPath, caseSensitive: caseSensitive !== false, grpc, headers, queryParameters, dynamicMetadata };
  } else if (typeof prefix === 'string') {
    routeMatch = { kind: 'prefix', value: prefix, caseSensitive: caseSensitive !== false, grpc, headers, queryParameters, dynamicMetadata };
  } else if (typeof separatedPrefix === 'string') {
    if (!/^[^?#]+[^?#/]$/.test(separatedPrefix)) {
      throw new ConfigurationError(`${path}.path_separated_prefix must not contain query or fragment characters or end with a slash`);
    }
    routeMatch = { kind: 'path_separated_prefix', value: separatedPrefix, caseSensitive: caseSensitive !== false, grpc, headers, queryParameters, dynamicMetadata };
  } else if (field(match, 'safe_regex') !== undefined) {
    routeMatch = {
      kind: 'regex',
      value: '',
      regex: parseRegexMatcher(field(match, 'safe_regex'), `${path}.safe_regex`),
      caseSensitive: true,
      grpc,
      headers,
      queryParameters,
      dynamicMetadata,
    };
  } else if (field(match, 'connect_matcher') !== undefined) {
    const connectMatcher = object(field(match, 'connect_matcher'), `${path}.connect_matcher`);
    validateProtoFields(connectMatcher, `${path}.connect_matcher`, 'empty');
    if (Object.keys(connectMatcher).length > 0) {
      throw new ConfigurationError(`${path}.connect_matcher does not support configuration fields`);
    }
    routeMatch = { kind: 'connect', value: '', caseSensitive: true, grpc, headers, queryParameters, dynamicMetadata };
  } else if (field(match, 'path_match_policy') !== undefined) {
    const uriTemplate = parseUriTemplateMatchPolicy(field(match, 'path_match_policy'), `${path}.path_match_policy`);
    routeMatch = { kind: 'uri_template', value: uriTemplate.template, uriTemplate, caseSensitive: true, grpc, headers, queryParameters, dynamicMetadata };
  } else {
    throw new ConfigurationError(`${path} path specifier must be a string`);
  }
  if (filterState.length > 0) routeMatch.filterState = filterState;
  if (runtimeFraction !== undefined) routeMatch.runtimeFraction = runtimeFraction;
  return routeMatch;
}

function parseRoute(
  value: unknown,
  path: string,
  maxDirectResponseBodySizeBytes: number,
  inheritedMirrorPolicies: RequestMirrorPolicy[],
): HttpRoute {
  const route = object(value, path);
  validateProtoFields(route, path, 'route');
  const routeNameValue = field(route, 'name');
  const routeName = routeNameValue === undefined ? undefined : requiredString(routeNameValue, `${path}.name`);
  const metadata = parseFilterMetadata(field(route, 'metadata'), `${path}.metadata`);
  const routeHeaderMutations = parseHeaderMutationLayer(route, path);
  const routeMatch = parseHttpRouteMatch(field(route, 'match'), `${path}.match`);

  const action = oneof(route, path, ['route', 'redirect', 'direct_response', 'filter_action', 'non_forwarding_action']);
  const tracing = parseHttpRouteTracing(field(route, 'tracing'), `${path}.tracing`);
  rejectPresentFields(route, path, ['decorator']);
  const corsConfig = parseCorsPerFilterConfig(field(route, 'typed_per_filter_config'), `${path}.typed_per_filter_config`);
  const csrfPerRouteConfig = parseHttpCsrfPerRouteConfig(field(route, 'typed_per_filter_config'), `${path}.typed_per_filter_config`);
  const faultPerRouteConfig = parseHttpFaultPerRouteConfig(field(route, 'typed_per_filter_config'), `${path}.typed_per_filter_config`);
  const headerMutationPerRouteConfig = parseHeaderMutationPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const compressorPerRouteConfig = parseCompressorPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const bufferPerRouteConfig = parseBufferPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const bodySizeLimitPerRouteConfig = parseBodySizeLimitPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const localRateLimitPerRouteConfig = parseLocalRateLimitPerFilterConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const rateLimitPerRouteConfig = parseRateLimitPerFilterConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const rbacPerRouteConfig = parseRbacPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const jsonToMetadataPerRouteConfig = parseJsonToMetadataPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const basicAuthPerRouteConfig = parseBasicAuthPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const apiKeyAuthPerRouteConfig = parseApiKeyAuthPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const extAuthzPerRouteConfig = parseExtAuthzPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const jwtAuthnPerRouteConfig = parseJwtAuthnPerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const oauth2PerRouteConfig = parseOAuth2PerRouteConfig(
    field(route, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  rejectConfiguredFields(route, path, ['route_specifiers'], 'its route behavior');
  const requestBodyBufferLimits = parseRequestBodyBufferLimits(route, path);
  if (action === 'redirect') {
    const redirect = object(field(route, 'redirect'), `${path}.redirect`);
    validateProtoFields(redirect, `${path}.redirect`, 'redirectAction');
    const schemeFields = ['https_redirect', 'scheme_redirect'];
    const selectedScheme = schemeFields.filter((name) => field(redirect, name) !== undefined);
    if (selectedScheme.length > 1) throw new ConfigurationError(`${path}.redirect must use one scheme rewrite`);
    let scheme: string | undefined;
    if (selectedScheme[0] === 'https_redirect') {
      const enabled = field(redirect, 'https_redirect');
      if (typeof enabled !== 'boolean') throw new ConfigurationError(`${path}.redirect.https_redirect must be a boolean`);
      if (enabled) scheme = 'https';
    } else if (selectedScheme[0] === 'scheme_redirect') {
      scheme = requiredString(field(redirect, 'scheme_redirect'), `${path}.redirect.scheme_redirect`);
    }
    const pathFields = ['path_redirect', 'prefix_rewrite', 'regex_rewrite', 'path_rewrite', 'path_rewrite_policy'];
    const selectedPath = pathFields.filter((name) => field(redirect, name) !== undefined);
    if (selectedPath.length > 1) throw new ConfigurationError(`${path}.redirect must use one path rewrite`);
    if (selectedPath.some((name) => name !== 'path_redirect' && name !== 'prefix_rewrite' && name !== 'path_rewrite' && name !== 'regex_rewrite')) {
      throw new ConfigurationError(`${path}.redirect.${selectedPath.find((name) => name !== 'path_redirect' && name !== 'prefix_rewrite' && name !== 'path_rewrite' && name !== 'regex_rewrite')} requires its rewrite behavior`);
    }
    const pathKind = selectedPath[0] === 'path_redirect' ? 'literal' : selectedPath[0] === 'prefix_rewrite' ? 'prefix' : selectedPath[0] === 'path_rewrite' ? 'path_rewrite' : selectedPath[0] === 'regex_rewrite' ? 'regex' : undefined;
    const pathValue = pathKind === 'literal' || pathKind === 'prefix'
      ? stringValue(field(redirect, selectedPath[0]), `${path}.redirect.${selectedPath[0]}`)
      : pathKind === 'path_rewrite'
        ? parsePathRewrite(field(redirect, selectedPath[0]), `${path}.redirect.path_rewrite`)
      : undefined;
    const regexRewrite = pathKind === 'regex'
      ? parseRegexRewrite(field(redirect, 'regex_rewrite'), `${path}.redirect.regex_rewrite`)
      : undefined;
    const prefixRewrite = selectedPath[0] === 'prefix_rewrite';
    if (prefixRewrite && !['prefix', 'path_separated_prefix', 'path'].includes(routeMatch.kind)) {
      throw new ConfigurationError(`${path}.redirect.prefix_rewrite requires a path route match`);
    }
    const hostValue = field(redirect, 'host_redirect');
    const host = hostValue === undefined ? undefined : stringValue(hostValue, `${path}.redirect.host_redirect`);
    const portValue = field(redirect, 'port_redirect');
    const port = portValue === undefined ? undefined : integer(portValue, `${path}.redirect.port_redirect`, 1, 65_535);
    const stripQueryValue = field(redirect, 'strip_query');
    if (stripQueryValue !== undefined && typeof stripQueryValue !== 'boolean') {
      throw new ConfigurationError(`${path}.redirect.strip_query must be a boolean`);
    }
    const responseCodes: Record<string, number> = {
      MOVED_PERMANENTLY: 301,
      FOUND: 302,
      SEE_OTHER: 303,
      TEMPORARY_REDIRECT: 307,
      PERMANENT_REDIRECT: 308,
    };
    const responseCode = field(redirect, 'response_code');
    const status = responseCode === undefined
      ? 301
      : typeof responseCode === 'number'
        ? [301, 302, 303, 307, 308][integer(responseCode, `${path}.redirect.response_code`, 0, 4)]
        : typeof responseCode === 'string'
          ? responseCodes[responseCode]
          : undefined;
    if (status === undefined) throw new ConfigurationError(`${path}.redirect.response_code must be a supported redirect response code`);
    return {
      ...(routeName === undefined ? {} : { name: routeName }),
      match: routeMatch,
      ...(tracing === undefined ? {} : { tracing }),
      ...(metadata === undefined ? {} : { metadata }),
      headerMutationLayers: [routeHeaderMutations],
      ...(faultPerRouteConfig === undefined ? {} : { faultPerRouteConfig }),
      ...(csrfPerRouteConfig === undefined ? {} : { csrfPerRouteConfig }),
      ...(bufferPerRouteConfig === undefined ? {} : { bufferPerRouteConfig }),
      ...(bodySizeLimitPerRouteConfig === undefined ? {} : { bodySizeLimitPerRouteConfig }),
      ...(localRateLimitPerRouteConfig === undefined ? {} : { localRateLimitPerRouteConfig }),
      ...(rateLimitPerRouteConfig === undefined ? {} : { rateLimitPerRouteConfig }),
      ...(rbacPerRouteConfig === undefined ? {} : { rbacPerRouteConfig }),
      ...(compressorPerRouteConfig === undefined ? {} : { compressorPerRouteConfig }),
      ...(jsonToMetadataPerRouteConfig === undefined ? {} : { jsonToMetadataPerRouteConfig }),
      ...(basicAuthPerRouteConfig === undefined ? {} : { basicAuthPerRouteConfig }),
      ...(apiKeyAuthPerRouteConfig === undefined ? {} : { apiKeyAuthPerRouteConfig }),
      ...(extAuthzPerRouteConfig === undefined ? {} : { extAuthzPerRouteConfig }),
      ...(jwtAuthnPerRouteConfig === undefined ? {} : { jwtAuthnPerRouteConfig }),
      ...(oauth2PerRouteConfig === undefined ? {} : { oauth2PerRouteConfig }),
      ...(headerMutationPerRouteConfig === undefined ? {} : { headerMutationPerRouteConfig }),
      ...requestBodyBufferLimits,
      action: {
        kind: 'redirect',
        status,
        ...(scheme === undefined ? {} : { scheme }),
        ...(host === undefined ? {} : { host }),
        ...(port === undefined ? {} : { port }),
        ...(pathKind === undefined ? {} : { pathKind, ...(pathValue === undefined ? {} : { pathValue }) }),
        ...(regexRewrite === undefined ? {} : { regexRewrite }),
        stripQuery: stripQueryValue === true,
      },
    };
  }
  if (action === 'direct_response') {
    const directResponseValue = field(route, 'direct_response');
    const directResponse = object(directResponseValue, `${path}.direct_response`);
    validateProtoFields(directResponse, `${path}.direct_response`, 'directResponseAction');
    const status = integer(field(directResponse, 'status'), `${path}.direct_response.status`, 200, 599);
    const bodyValue = field(directResponse, 'body');
    let body: Uint8Array = Buffer.alloc(0);
    if (bodyValue !== undefined) {
      const bodyObject = object(bodyValue, `${path}.direct_response.body`);
      validateProtoFields(bodyObject, `${path}.direct_response.body`, 'dataSource');
      const source = oneof(bodyObject, `${path}.direct_response.body`, ['filename', 'inline_bytes', 'inline_string', 'environment_variable']);
      if (source === 'inline_string') {
        body = Buffer.from(stringValue(field(bodyObject, source), `${path}.direct_response.body.inline_string`), 'utf8');
      } else if (source === 'inline_bytes') {
        body = decodeBase64(field(bodyObject, source), `${path}.direct_response.body.inline_bytes`);
      } else {
        throw new ConfigurationError(`${path}.direct_response.body.${source} requires file or environment data access`);
      }
    }
    if (body.byteLength > maxDirectResponseBodySizeBytes) {
      throw new ConfigurationError(`response body size is ${body.byteLength} bytes; maximum is ${maxDirectResponseBodySizeBytes}`);
    }
    if (field(directResponse, 'body_format') !== undefined) {
      throw new ConfigurationError(`${path}.direct_response.body_format requires response formatting`);
    }
    return {
      ...(routeName === undefined ? {} : { name: routeName }),
      match: routeMatch,
      ...(tracing === undefined ? {} : { tracing }),
      ...(metadata === undefined ? {} : { metadata }),
      action: { kind: 'direct_response', status, body },
      headerMutationLayers: [routeHeaderMutations],
      ...(faultPerRouteConfig === undefined ? {} : { faultPerRouteConfig }),
      ...(csrfPerRouteConfig === undefined ? {} : { csrfPerRouteConfig }),
      ...(bufferPerRouteConfig === undefined ? {} : { bufferPerRouteConfig }),
      ...(bodySizeLimitPerRouteConfig === undefined ? {} : { bodySizeLimitPerRouteConfig }),
      ...(localRateLimitPerRouteConfig === undefined ? {} : { localRateLimitPerRouteConfig }),
      ...(rateLimitPerRouteConfig === undefined ? {} : { rateLimitPerRouteConfig }),
      ...(rbacPerRouteConfig === undefined ? {} : { rbacPerRouteConfig }),
      ...(compressorPerRouteConfig === undefined ? {} : { compressorPerRouteConfig }),
      ...(jsonToMetadataPerRouteConfig === undefined ? {} : { jsonToMetadataPerRouteConfig }),
      ...(basicAuthPerRouteConfig === undefined ? {} : { basicAuthPerRouteConfig }),
      ...(apiKeyAuthPerRouteConfig === undefined ? {} : { apiKeyAuthPerRouteConfig }),
      ...(extAuthzPerRouteConfig === undefined ? {} : { extAuthzPerRouteConfig }),
      ...(jwtAuthnPerRouteConfig === undefined ? {} : { jwtAuthnPerRouteConfig }),
      ...(oauth2PerRouteConfig === undefined ? {} : { oauth2PerRouteConfig }),
      ...(headerMutationPerRouteConfig === undefined ? {} : { headerMutationPerRouteConfig }),
      ...requestBodyBufferLimits,
    };
  }
  if (action !== 'route') throw new ConfigurationError(`${path}.${action} requires its routing behavior`);
  const routeActionValue = field(route, 'route');
  const routeAction = object(routeActionValue, `${path}.route`);
  validateProtoFields(routeAction, `${path}.route`, 'routeAction');
  const clusterSpecifier = oneof(routeAction, `${path}.route`, ['cluster', 'weighted_clusters', 'cluster_header', 'cluster_specifier_plugin', 'inline_cluster_specifier_plugin']);
  if (clusterSpecifier !== 'cluster' && clusterSpecifier !== 'weighted_clusters') {
    throw new ConfigurationError(`${path}.route.${clusterSpecifier} requires its cluster selection behavior`);
  }
  const cluster = field(routeAction, 'cluster');
  const priority = parseRoutingPriority(field(routeAction, 'priority'), `${path}.route.priority`);
  const retryPolicyValue = field(routeAction, 'retry_policy');
  const retryPolicy = retryPolicyValue === undefined
    ? undefined
    : parseRetryPolicy(retryPolicyValue, `${path}.route.retry_policy`);
  const clusterNotFoundValue = field(routeAction, 'cluster_not_found_response_code');
  const clusterNotFoundResponseCodes = ['SERVICE_UNAVAILABLE', 'NOT_FOUND', 'INTERNAL_SERVER_ERROR'] as const;
  const clusterNotFoundResponseCodeIndex = clusterNotFoundValue === undefined
    ? 0
    : typeof clusterNotFoundValue === 'number'
      ? integer(clusterNotFoundValue, `${path}.route.cluster_not_found_response_code`, 0, 2)
      : clusterNotFoundResponseCodes.findIndex((value) => value === stringValue(clusterNotFoundValue, `${path}.route.cluster_not_found_response_code`));
  if (clusterNotFoundResponseCodeIndex < 0) {
    throw new ConfigurationError(`${path}.route.cluster_not_found_response_code must be SERVICE_UNAVAILABLE, NOT_FOUND, or INTERNAL_SERVER_ERROR`);
  }
  const clusterNotFoundResponseCode = [503, 404, 500][clusterNotFoundResponseCodeIndex] as 404 | 500 | 503;
  const upgradeConfigs = parseUpgradeConfigs(field(routeAction, 'upgrade_configs'), `${path}.route.upgrade_configs`, 'route');
  const weightedClusterConfig = clusterSpecifier === 'weighted_clusters'
    ? parseWeightedClusters(field(routeAction, 'weighted_clusters'), `${path}.route.weighted_clusters`)
    : undefined;
  const prefixRewrite = field(routeAction, 'prefix_rewrite');
  if (prefixRewrite !== undefined && typeof prefixRewrite !== 'string') {
    throw new ConfigurationError(`${path}.route.prefix_rewrite must be a string`);
  }
  const pathRewriteValue = field(routeAction, 'path_rewrite');
  const pathRewrite = pathRewriteValue === undefined
    ? undefined
    : parsePathRewrite(pathRewriteValue, `${path}.route.path_rewrite`);
  if (prefixRewrite !== undefined && routeMatch.kind !== 'prefix' && routeMatch.kind !== 'path_separated_prefix') {
    throw new ConfigurationError(`${path}.route.prefix_rewrite requires a prefix route match`);
  }
  const regexRewriteValue = field(routeAction, 'regex_rewrite');
  const pathRewritePolicyValue = field(routeAction, 'path_rewrite_policy');
  if (pathRewritePolicyValue !== undefined && routeMatch.kind !== 'uri_template') {
    throw new ConfigurationError(`${path}.route.path_rewrite_policy requires a URI-template path_match_policy`);
  }
  const uriTemplateRewrite = pathRewritePolicyValue === undefined
    ? undefined
    : parseUriTemplateRewritePolicy(
      pathRewritePolicyValue,
      `${path}.route.path_rewrite_policy`,
      routeMatch.uriTemplate!,
    );
  if ([prefixRewrite, pathRewrite, regexRewriteValue, pathRewritePolicyValue].filter((value) => value !== undefined).length > 1) {
    throw new ConfigurationError(`${path}.route must use only one path rewrite`);
  }
  const regexRewrite = regexRewriteValue === undefined
    ? undefined
    : parseRegexRewrite(regexRewriteValue, `${path}.route.regex_rewrite`);
  const hostRewriteFields = ['host_rewrite_literal', 'host_rewrite', 'host_rewrite_header', 'host_rewrite_path_regex', 'auto_host_rewrite'];
  const selectedHostRewriteFields = hostRewriteFields.filter((name) => field(routeAction, name) !== undefined);
  if (selectedHostRewriteFields.length > 1) {
    throw new ConfigurationError(`${path}.route must use only one host rewrite specifier`);
  }
  const hostRewriteSpecifier = selectedHostRewriteFields[0];
  const hostRewriteLiteral = hostRewriteSpecifier === 'host_rewrite_literal'
    ? stringValue(field(routeAction, 'host_rewrite_literal'), `${path}.route.host_rewrite_literal`)
    : undefined;
  const hostRewrite = hostRewriteSpecifier === 'host_rewrite'
    ? parseRequestHeaderFormatter(field(routeAction, 'host_rewrite'), `${path}.route.host_rewrite`)
    : undefined;
  const hostRewriteHeader = hostRewriteSpecifier === 'host_rewrite_header'
    ? requiredString(field(routeAction, 'host_rewrite_header'), `${path}.route.host_rewrite_header`).toLowerCase()
    : undefined;
  if (hostRewriteHeader !== undefined && !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(hostRewriteHeader)) {
    throw new ConfigurationError(`${path}.route.host_rewrite_header must be an HTTP header name`);
  }
  const hostRewritePathRegex = hostRewriteSpecifier === 'host_rewrite_path_regex'
    ? parseRegexRewrite(field(routeAction, 'host_rewrite_path_regex'), `${path}.route.host_rewrite_path_regex`)
    : undefined;
  const autoHostRewrite = hostRewriteSpecifier === 'auto_host_rewrite'
    ? booleanValue(field(routeAction, 'auto_host_rewrite'), `${path}.route.auto_host_rewrite`, false)
    : false;
  const appendXForwardedHost = booleanValue(field(routeAction, 'append_x_forwarded_host'), `${path}.route.append_x_forwarded_host`, false);
  const metadataMatch = parseMetadataMatch(field(routeAction, 'metadata_match'), `${path}.route.metadata_match`);
  rejectPresentFields(routeAction, `${path}.route`, ['retry_policy_typed_config']);
  for (const unsupported of ['hedge_policy', 'internal_redirect_policy', 'internal_redirect_action', 'max_internal_redirects', 'early_data_policy', 'flush_timeout']) {
    if (hasConfiguredValue(field(routeAction, unsupported))) {
      throw new ConfigurationError(`${path}.route.${unsupported} requires its routing policy`);
    }
  }
  const rateLimits = parseHttpRateLimitPolicies(field(routeAction, 'rate_limits'), `${path}.route.rate_limits`, false, true);
  const includeVhRateLimits = booleanValue(
    field(routeAction, 'include_vh_rate_limits'),
    `${path}.route.include_vh_rate_limits`,
    false,
  );
  const idleTimeoutMs = field(routeAction, 'idle_timeout') === undefined
    ? undefined
    : parseDuration(field(routeAction, 'idle_timeout'), `${path}.route.idle_timeout`, 0);
  const maxGrpcTimeoutValue = field(routeAction, 'max_grpc_timeout');
  const maxGrpcTimeoutMs = maxGrpcTimeoutValue === undefined
    ? undefined
    : parseDuration(maxGrpcTimeoutValue, `${path}.route.max_grpc_timeout`, 0);
  const grpcTimeoutOffsetValue = field(routeAction, 'grpc_timeout_offset');
  const grpcTimeoutOffsetMs = grpcTimeoutOffsetValue === undefined
    ? undefined
    : parseDuration(grpcTimeoutOffsetValue, `${path}.route.grpc_timeout_offset`, 0);
  const maxStreamDurationConfigValue = field(routeAction, 'max_stream_duration');
  const maxStreamDurationConfig = maxStreamDurationConfigValue === undefined
    ? undefined
    : object(maxStreamDurationConfigValue, `${path}.route.max_stream_duration`);
  if (maxStreamDurationConfig !== undefined) {
    validateProtoFields(maxStreamDurationConfig, `${path}.route.max_stream_duration`, 'maxStreamDuration');
  }
  const routeMaxStreamDurationValue = maxStreamDurationConfig === undefined
    ? undefined
    : field(maxStreamDurationConfig, 'max_stream_duration');
  const routeMaxStreamDurationMs = routeMaxStreamDurationValue === undefined
    ? undefined
    : parseDuration(routeMaxStreamDurationValue, `${path}.route.max_stream_duration.max_stream_duration`, 0);
  const grpcTimeoutHeaderMaxValue = maxStreamDurationConfig === undefined
    ? undefined
    : field(maxStreamDurationConfig, 'grpc_timeout_header_max');
  const grpcTimeoutHeaderMaxMs = grpcTimeoutHeaderMaxValue === undefined
    ? undefined
    : parseDuration(grpcTimeoutHeaderMaxValue, `${path}.route.max_stream_duration.grpc_timeout_header_max`, 0);
  const grpcTimeoutHeaderOffsetValue = maxStreamDurationConfig === undefined
    ? undefined
    : field(maxStreamDurationConfig, 'grpc_timeout_header_offset');
  const grpcTimeoutHeaderOffsetMs = grpcTimeoutHeaderOffsetValue === undefined
    ? undefined
    : parseDuration(grpcTimeoutHeaderOffsetValue, `${path}.route.max_stream_duration.grpc_timeout_header_offset`, 0);
  const hashPolicies = parseRouteHashPolicies(field(routeAction, 'hash_policy'), `${path}.route.hash_policy`);
  const routeMirrorPolicies = parseRequestMirrorPolicies(
    field(routeAction, 'request_mirror_policies'),
    `${path}.route.request_mirror_policies`,
  );
  const requestMirrorPolicies = routeMirrorPolicies.length === 0 ? inheritedMirrorPolicies : routeMirrorPolicies;
  const legacyCorsPolicy = parseLegacyCorsPolicy(field(routeAction, 'cors'), `${path}.route.cors`);
  return {
    ...(routeName === undefined ? {} : { name: routeName }),
    match: routeMatch,
    ...(tracing === undefined ? {} : { tracing }),
    ...(metadata === undefined ? {} : { metadata }),
    ...(metadataMatch === undefined ? {} : { metadataMatch }),
    ...(rateLimits.length === 0 ? {} : { rateLimits }),
    ...(includeVhRateLimits ? { includeVhRateLimits: true } : {}),
    headerMutationLayers: [routeHeaderMutations],
    ...(requestMirrorPolicies.length === 0 ? {} : { requestMirrorPolicies }),
    ...(corsConfig === undefined ? {} : { corsConfig }),
    ...(csrfPerRouteConfig === undefined ? {} : { csrfPerRouteConfig }),
    ...(faultPerRouteConfig === undefined ? {} : { faultPerRouteConfig }),
    ...(bufferPerRouteConfig === undefined ? {} : { bufferPerRouteConfig }),
    ...(bodySizeLimitPerRouteConfig === undefined ? {} : { bodySizeLimitPerRouteConfig }),
    ...(localRateLimitPerRouteConfig === undefined ? {} : { localRateLimitPerRouteConfig }),
    ...(rateLimitPerRouteConfig === undefined ? {} : { rateLimitPerRouteConfig }),
    ...(rbacPerRouteConfig === undefined ? {} : { rbacPerRouteConfig }),
    ...(compressorPerRouteConfig === undefined ? {} : { compressorPerRouteConfig }),
    ...(jsonToMetadataPerRouteConfig === undefined ? {} : { jsonToMetadataPerRouteConfig }),
    ...(basicAuthPerRouteConfig === undefined ? {} : { basicAuthPerRouteConfig }),
    ...(apiKeyAuthPerRouteConfig === undefined ? {} : { apiKeyAuthPerRouteConfig }),
    ...(extAuthzPerRouteConfig === undefined ? {} : { extAuthzPerRouteConfig }),
    ...(jwtAuthnPerRouteConfig === undefined ? {} : { jwtAuthnPerRouteConfig }),
    ...(oauth2PerRouteConfig === undefined ? {} : { oauth2PerRouteConfig }),
    ...(headerMutationPerRouteConfig === undefined ? {} : { headerMutationPerRouteConfig }),
    ...(legacyCorsPolicy === undefined ? {} : { legacyCorsPolicy }),
    ...requestBodyBufferLimits,
    ...(retryPolicy === undefined ? {} : { retryPolicy }),
    priority,
    ...(hashPolicies.length === 0 ? {} : { hashPolicies }),
    action: clusterSpecifier === 'cluster'
      ? {
        kind: 'cluster',
        cluster: requiredString(cluster, `${path}.route.cluster`),
        clusterNotFoundResponseCode,
        upgradeConfigs,
        timeoutMs: parseDuration(field(routeAction, 'timeout'), `${path}.route.timeout`, 15_000),
        ...(idleTimeoutMs === undefined ? {} : { idleTimeoutMs }),
        ...(maxGrpcTimeoutMs === undefined ? {} : { maxGrpcTimeoutMs }),
        ...(grpcTimeoutOffsetMs === undefined ? {} : { grpcTimeoutOffsetMs }),
        ...(routeMaxStreamDurationMs === undefined ? {} : { maxStreamDurationMs: routeMaxStreamDurationMs }),
        ...(grpcTimeoutHeaderMaxMs === undefined ? {} : { grpcTimeoutHeaderMaxMs }),
        ...(grpcTimeoutHeaderOffsetMs === undefined ? {} : { grpcTimeoutHeaderOffsetMs }),
        ...(typeof prefixRewrite === 'string' ? { prefixRewrite } : {}),
        ...(pathRewrite === undefined ? {} : { pathRewrite }),
        ...(regexRewrite === undefined ? {} : { regexRewrite }),
        ...(uriTemplateRewrite === undefined ? {} : { uriTemplateRewrite }),
        ...(typeof hostRewriteLiteral === 'string' ? { hostRewriteLiteral } : {}),
        ...(hostRewrite === undefined ? {} : { hostRewrite }),
        ...(hostRewriteHeader === undefined ? {} : { hostRewriteHeader }),
        ...(hostRewritePathRegex === undefined ? {} : { hostRewritePathRegex }),
        autoHostRewrite,
        appendXForwardedHost,
      }
      : {
        kind: 'weighted_clusters',
        ...weightedClusterConfig!,
        clusterNotFoundResponseCode,
        upgradeConfigs,
        timeoutMs: parseDuration(field(routeAction, 'timeout'), `${path}.route.timeout`, 15_000),
        ...(idleTimeoutMs === undefined ? {} : { idleTimeoutMs }),
        ...(maxGrpcTimeoutMs === undefined ? {} : { maxGrpcTimeoutMs }),
        ...(grpcTimeoutOffsetMs === undefined ? {} : { grpcTimeoutOffsetMs }),
        ...(routeMaxStreamDurationMs === undefined ? {} : { maxStreamDurationMs: routeMaxStreamDurationMs }),
        ...(grpcTimeoutHeaderMaxMs === undefined ? {} : { grpcTimeoutHeaderMaxMs }),
        ...(grpcTimeoutHeaderOffsetMs === undefined ? {} : { grpcTimeoutHeaderOffsetMs }),
        ...(typeof prefixRewrite === 'string' ? { prefixRewrite } : {}),
        ...(pathRewrite === undefined ? {} : { pathRewrite }),
        ...(regexRewrite === undefined ? {} : { regexRewrite }),
        ...(uriTemplateRewrite === undefined ? {} : { uriTemplateRewrite }),
        ...(typeof hostRewriteLiteral === 'string' ? { hostRewriteLiteral } : {}),
        ...(hostRewrite === undefined ? {} : { hostRewrite }),
        ...(hostRewriteHeader === undefined ? {} : { hostRewriteHeader }),
        ...(hostRewritePathRegex === undefined ? {} : { hostRewritePathRegex }),
        autoHostRewrite,
        appendXForwardedHost,
      },
  };
}

function parseVirtualHosts(
  value: unknown,
  path: string,
  globalMutations: HeaderMutationLayer,
  globalMirrorPolicies: RequestMirrorPolicy[],
  mostSpecificWins: boolean,
  maxDirectResponseBodySizeBytes: number,
): VirtualHost[] {
  const virtualHosts = array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const host = object(entry, itemPath);
    validateProtoFields(host, itemPath, 'virtualHost');
    const metadata = parseFilterMetadata(field(host, 'metadata'), `${itemPath}.metadata`);
    const hostMutations = parseHeaderMutationLayer(host, itemPath);
    const hostMirrorPolicies = parseRequestMirrorPolicies(field(host, 'request_mirror_policies'), `${itemPath}.request_mirror_policies`);
    const inheritedMirrorPolicies = hostMirrorPolicies.length === 0 ? globalMirrorPolicies : hostMirrorPolicies;
    rejectPresentFields(host, itemPath, ['matcher', 'retry_policy_typed_config', 'hedge_policy']);
    const rateLimits = parseHttpRateLimitPolicies(field(host, 'rate_limits'), `${itemPath}.rate_limits`, false, true);
    const corsConfig = parseCorsPerFilterConfig(field(host, 'typed_per_filter_config'), `${itemPath}.typed_per_filter_config`);
    const csrfPerRouteConfig = parseHttpCsrfPerRouteConfig(field(host, 'typed_per_filter_config'), `${itemPath}.typed_per_filter_config`);
    const faultPerRouteConfig = parseHttpFaultPerRouteConfig(field(host, 'typed_per_filter_config'), `${itemPath}.typed_per_filter_config`);
    const compressorPerRouteConfig = parseCompressorPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const bufferPerRouteConfig = parseBufferPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const bodySizeLimitPerRouteConfig = parseBodySizeLimitPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const localRateLimitPerRouteConfig = parseLocalRateLimitPerFilterConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const rateLimitPerRouteConfig = parseRateLimitPerFilterConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const rbacPerRouteConfig = parseRbacPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const jsonToMetadataPerRouteConfig = parseJsonToMetadataPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const basicAuthPerRouteConfig = parseBasicAuthPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const apiKeyAuthPerRouteConfig = parseApiKeyAuthPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const extAuthzPerRouteConfig = parseExtAuthzPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const jwtAuthnPerRouteConfig = parseJwtAuthnPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const oauth2PerRouteConfig = parseOAuth2PerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const headerMutationPerRouteConfig = parseHeaderMutationPerRouteConfig(
      field(host, 'typed_per_filter_config'),
      `${itemPath}.typed_per_filter_config`,
    );
    const legacyCorsPolicy = parseLegacyCorsPolicy(field(host, 'cors'), `${itemPath}.cors`);
    rejectConfiguredFields(host, itemPath, ['route_specifiers', 'virtual_clusters'], 'its virtual-host behavior');
    const requireTlsValue = field(host, 'require_tls');
    if (requireTlsValue !== undefined
      && (typeof requireTlsValue !== 'string' || !['NONE', 'EXTERNAL_ONLY', 'ALL'].includes(requireTlsValue))) {
      throw new ConfigurationError(`${itemPath}.require_tls must be NONE, EXTERNAL_ONLY, or ALL`);
    }
    const requireTls = requireTlsValue as VirtualHost['requireTls'];
    const includeRequestAttemptCount = booleanValue(
      field(host, 'include_request_attempt_count'),
      `${itemPath}.include_request_attempt_count`,
      false,
    );
    const includeAttemptCountInResponse = booleanValue(
      field(host, 'include_attempt_count_in_response'),
      `${itemPath}.include_attempt_count_in_response`,
      false,
    );
    const includeIsTimeoutRetryHeader = booleanValue(
      field(host, 'include_is_timeout_retry_header'),
      `${itemPath}.include_is_timeout_retry_header`,
      false,
    );
    const retryPolicyValue = field(host, 'retry_policy');
    const retryPolicy = retryPolicyValue === undefined
      ? undefined
      : parseRetryPolicy(retryPolicyValue, `${itemPath}.retry_policy`);
    const requestBodyBufferLimits = parseRequestBodyBufferLimits(host, itemPath);
    const domains = array(field(host, 'domains'), `${itemPath}.domains`).map((domain, domainIndex) => {
      const normalized = requiredString(domain, `${itemPath}.domains[${domainIndex}]`).toLowerCase();
      const firstWildcard = normalized.indexOf('*');
      if (firstWildcard !== -1 && (normalized !== '*' && !(normalized.startsWith('*.') && normalized.length > 2) && !(normalized.endsWith('.*') && normalized.length > 2))) {
        throw new ConfigurationError(`${itemPath}.domains[${domainIndex}] must use an exact domain or a leading/trailing wildcard`);
      }
      if (firstWildcard !== -1 && normalized.indexOf('*', firstWildcard + 1) !== -1) {
        throw new ConfigurationError(`${itemPath}.domains[${domainIndex}] supports one wildcard`);
      }
      return normalized;
    });
    if (domains.length === 0) throw new ConfigurationError(`${itemPath}.domains must contain at least one domain`);
    const routes = array(field(host, 'routes'), `${itemPath}.routes`).map((route, routeIndex) =>
      parseRoute(route, `${itemPath}.routes[${routeIndex}]`, maxDirectResponseBodySizeBytes, inheritedMirrorPolicies),
    );
    for (const route of routes) {
      const routeMutations = route.headerMutationLayers?.[0] ?? emptyHeaderMutationLayer();
      route.headerMutationLayers = mostSpecificWins
        ? [globalMutations, hostMutations, routeMutations]
        : [routeMutations, hostMutations, globalMutations];
    }
    return {
      name: optionalString(field(host, 'name'), `${itemPath}.name`, `virtual-host-${index}`),
      domains,
      routes,
      ...(requireTls === undefined ? {} : {
        requireTls,
        headerMutationLayers: mostSpecificWins ? [globalMutations, hostMutations] : [hostMutations, globalMutations],
      }),
      ...(includeRequestAttemptCount ? { includeRequestAttemptCount } : {}),
      ...(includeAttemptCountInResponse ? { includeAttemptCountInResponse } : {}),
      ...(includeIsTimeoutRetryHeader ? { includeIsTimeoutRetryHeader } : {}),
      ...(metadata === undefined ? {} : { metadata }),
      ...(rateLimits.length === 0 ? {} : { rateLimits }),
      ...(corsConfig === undefined ? {} : { corsConfig }),
      ...(csrfPerRouteConfig === undefined ? {} : { csrfPerRouteConfig }),
      ...(faultPerRouteConfig === undefined ? {} : { faultPerRouteConfig }),
      ...(bufferPerRouteConfig === undefined ? {} : { bufferPerRouteConfig }),
      ...(bodySizeLimitPerRouteConfig === undefined ? {} : { bodySizeLimitPerRouteConfig }),
      ...(localRateLimitPerRouteConfig === undefined ? {} : { localRateLimitPerRouteConfig }),
      ...(rateLimitPerRouteConfig === undefined ? {} : { rateLimitPerRouteConfig }),
      ...(rbacPerRouteConfig === undefined ? {} : { rbacPerRouteConfig }),
      ...(compressorPerRouteConfig === undefined ? {} : { compressorPerRouteConfig }),
      ...(jsonToMetadataPerRouteConfig === undefined ? {} : { jsonToMetadataPerRouteConfig }),
      ...(basicAuthPerRouteConfig === undefined ? {} : { basicAuthPerRouteConfig }),
      ...(apiKeyAuthPerRouteConfig === undefined ? {} : { apiKeyAuthPerRouteConfig }),
      ...(extAuthzPerRouteConfig === undefined ? {} : { extAuthzPerRouteConfig }),
      ...(jwtAuthnPerRouteConfig === undefined ? {} : { jwtAuthnPerRouteConfig }),
      ...(oauth2PerRouteConfig === undefined ? {} : { oauth2PerRouteConfig }),
      ...(headerMutationPerRouteConfig === undefined ? {} : { headerMutationPerRouteConfig }),
      ...(legacyCorsPolicy === undefined ? {} : { legacyCorsPolicy }),
      ...requestBodyBufferLimits,
      ...(retryPolicy === undefined ? {} : { retryPolicy }),
    };
  });
  const configuredDomains = new Set<string>();
  for (const virtualHost of virtualHosts) {
    for (const domain of virtualHost.domains) {
      if (configuredDomains.has(domain)) throw new ConfigurationError(`${path} contains duplicate virtual host domain ${domain}`);
      configuredDomains.add(domain);
    }
  }
  return virtualHosts;
}

export function parseXdsRouteConfiguration(
  value: unknown,
  path = 'RouteConfiguration',
): DynamicRouteConfiguration {
  const routeConfig = object(value, path);
  validateProtoFields(routeConfig, path, 'routeConfiguration');
  const name = requiredString(field(routeConfig, 'name'), `${path}.name`);
  rejectPresentFields(routeConfig, path, ['metadata']);
  const vhdsValue = field(routeConfig, 'vhds');
  let vhdsEnabled = false;
  let vhdsInitialFetchTimeoutMs: number | undefined;
  if (vhdsValue !== undefined) {
    const vhdsPath = `${path}.vhds`;
    const vhds = object(vhdsValue, vhdsPath);
    validateProtoFields(vhds, vhdsPath, 'vhds');
    const configSourcePath = `${vhdsPath}.config_source`;
    const configSource = object(field(vhds, 'config_source'), configSourcePath);
    validateProtoFields(configSource, configSourcePath, 'configSource');
    rejectPresentFields(configSource, configSourcePath, ['authorities'], 'xDS authority configuration');
    const adsSource = field(configSource, 'ads');
    if (adsSource === undefined || Object.keys(object(adsSource, `${configSourcePath}.ads`)).length > 0
      || field(configSource, 'api_config_source') !== undefined
      || field(configSource, 'path') !== undefined
      || field(configSource, 'path_config_source') !== undefined
      || field(configSource, 'self') !== undefined) {
      throw new ConfigurationError(`${configSourcePath} must use the bootstrap ADS source`);
    }
    const apiVersion = field(configSource, 'resource_api_version');
    if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
      throw new ConfigurationError(`${configSourcePath}.resource_api_version must be V3`);
    }
    vhdsInitialFetchTimeoutMs = parseDuration(
      field(configSource, 'initial_fetch_timeout'),
      `${configSourcePath}.initial_fetch_timeout`,
      15_000,
    );
    vhdsEnabled = true;
  }
  const internalOnlyHeaders = parseInternalOnlyHeaders(
    field(routeConfig, 'internal_only_headers'),
    `${path}.internal_only_headers`,
  );
  const corsConfig = parseCorsPerFilterConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const csrfPerRouteConfig = parseHttpCsrfPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const faultPerRouteConfig = parseHttpFaultPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const compressorPerRouteConfig = parseCompressorPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const bufferPerRouteConfig = parseBufferPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const bodySizeLimitPerRouteConfig = parseBodySizeLimitPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const localRateLimitPerRouteConfig = parseLocalRateLimitPerFilterConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const rateLimitPerRouteConfig = parseRateLimitPerFilterConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const rbacPerRouteConfig = parseRbacPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const jsonToMetadataPerRouteConfig = parseJsonToMetadataPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const basicAuthPerRouteConfig = parseBasicAuthPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const apiKeyAuthPerRouteConfig = parseApiKeyAuthPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const extAuthzPerRouteConfig = parseExtAuthzPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const jwtAuthnPerRouteConfig = parseJwtAuthnPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const oauth2PerRouteConfig = parseOAuth2PerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  const headerMutationPerRouteConfig = parseHeaderMutationPerRouteConfig(
    field(routeConfig, 'typed_per_filter_config'),
    `${path}.typed_per_filter_config`,
  );
  rejectConfiguredFields(routeConfig, path, ['cluster_specifier_plugins', 'route_specifiers'], 'its route-configuration behavior');
  const ignorePortValue = field(routeConfig, 'ignore_port_in_host_matching');
  if (ignorePortValue !== undefined && typeof ignorePortValue !== 'boolean') {
    throw new ConfigurationError(`${path}.ignore_port_in_host_matching must be a boolean`);
  }
  const ignorePathParametersValue = field(routeConfig, 'ignore_path_parameters_in_path_matching');
  if (ignorePathParametersValue !== undefined && typeof ignorePathParametersValue !== 'boolean') {
    throw new ConfigurationError(`${path}.ignore_path_parameters_in_path_matching must be a boolean`);
  }
  const vhostHeaderValue = field(routeConfig, 'vhost_header');
  let vhostHeader: string | undefined;
  if (vhostHeaderValue !== undefined) {
    const normalizedHeader = stringValue(vhostHeaderValue, `${path}.vhost_header`).toLowerCase();
    if (normalizedHeader !== '' && !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(normalizedHeader)) {
      throw new ConfigurationError(`${path}.vhost_header must be an HTTP header name`);
    }
    if (normalizedHeader !== '') vhostHeader = normalizedHeader;
  }
  const mostSpecificValue = field(routeConfig, 'most_specific_header_mutations_wins');
  if (mostSpecificValue !== undefined && typeof mostSpecificValue !== 'boolean') {
    throw new ConfigurationError(`${path}.most_specific_header_mutations_wins must be a boolean`);
  }
  const maxDirectResponseBodySizeValue = field(routeConfig, 'max_direct_response_body_size_bytes');
  const maxDirectResponseBodySizeBytes = maxDirectResponseBodySizeValue === undefined
    ? defaultMaxDirectResponseBodySizeBytes
    : integer(maxDirectResponseBodySizeValue, `${path}.max_direct_response_body_size_bytes`, 0, 4_294_967_295);
  const globalMutations = parseHeaderMutationLayer(routeConfig, path);
  const globalMirrorPolicies = parseRequestMirrorPolicies(
    field(routeConfig, 'request_mirror_policies'),
    `${path}.request_mirror_policies`,
  );
  return {
    name,
    ...(vhdsEnabled ? { vhdsEnabled: true } : {}),
    ...(vhdsInitialFetchTimeoutMs === undefined ? {} : { vhdsInitialFetchTimeoutMs }),
    virtualHosts: parseVirtualHosts(
      field(routeConfig, 'virtual_hosts') ?? [],
      `${path}.virtual_hosts`,
      globalMutations,
      globalMirrorPolicies,
      mostSpecificValue === true,
      maxDirectResponseBodySizeBytes,
    ),
    internalOnlyHeaders,
    ignorePortInHostMatching: ignorePortValue === true,
    ignorePathParametersInPathMatching: ignorePathParametersValue === true,
    ...(vhostHeader === undefined ? {} : { vhostHeader }),
    validateClusters: booleanValue(field(routeConfig, 'validate_clusters'), `${path}.validate_clusters`, false),
    ...(corsConfig === undefined ? {} : { corsConfig }),
    ...(csrfPerRouteConfig === undefined ? {} : { csrfPerRouteConfig }),
    ...(faultPerRouteConfig === undefined ? {} : { faultPerRouteConfig }),
    ...(bufferPerRouteConfig === undefined ? {} : { bufferPerRouteConfig }),
    ...(bodySizeLimitPerRouteConfig === undefined ? {} : { bodySizeLimitPerRouteConfig }),
    ...(localRateLimitPerRouteConfig === undefined ? {} : { localRateLimitPerRouteConfig }),
    ...(rbacPerRouteConfig === undefined ? {} : { rbacPerRouteConfig }),
    ...(compressorPerRouteConfig === undefined ? {} : { compressorPerRouteConfig }),
    ...(jsonToMetadataPerRouteConfig === undefined ? {} : { jsonToMetadataPerRouteConfig }),
    ...(basicAuthPerRouteConfig === undefined ? {} : { basicAuthPerRouteConfig }),
    ...(apiKeyAuthPerRouteConfig === undefined ? {} : { apiKeyAuthPerRouteConfig }),
    ...(extAuthzPerRouteConfig === undefined ? {} : { extAuthzPerRouteConfig }),
    ...(jwtAuthnPerRouteConfig === undefined ? {} : { jwtAuthnPerRouteConfig }),
    ...(oauth2PerRouteConfig === undefined ? {} : { oauth2PerRouteConfig }),
    ...(headerMutationPerRouteConfig === undefined ? {} : { headerMutationPerRouteConfig }),
  };
}

export function parseXdsVirtualHost(
  value: unknown,
  routeConfigurationValue: unknown,
  path = 'VirtualHost',
): VirtualHost {
  const routeConfiguration = object(routeConfigurationValue, `${path}.route_configuration`);
  const routeConfig = { ...routeConfiguration, virtual_hosts: [value] };
  const parsed = parseXdsRouteConfiguration(routeConfig, `${path}.route_configuration`);
  const virtualHost = parsed.virtualHosts[0];
  if (virtualHost === undefined) throw new ConfigurationError(`${path} must define a virtual host`);
  return virtualHost;
}

export function parseXdsScopedRouteConfiguration(
  value: unknown,
  path = 'ScopedRouteConfiguration',
): HttpScopedRouteConfiguration {
  const scope = object(value, path);
  validateProtoFields(scope, path, 'scopedRouteConfiguration');
  const name = requiredString(field(scope, 'name'), `${path}.name`);
  const onDemandValue = field(scope, 'on_demand');
  if (onDemandValue !== undefined && typeof onDemandValue !== 'boolean') {
    throw new ConfigurationError(`${path}.on_demand must be a boolean`);
  }
  const keyPath = `${path}.key`;
  const keyObject = object(field(scope, 'key'), keyPath);
  validateProtoFields(keyObject, keyPath, 'scopedRouteKey');
  const keyValues = array(field(keyObject, 'fragments') ?? [], `${keyPath}.fragments`);
  if (keyValues.length === 0) throw new ConfigurationError(`${keyPath}.fragments must contain at least one fragment`);
  const key = keyValues.map((keyValue, index) => {
    const fragmentPath = `${keyPath}.fragments[${index}]`;
    const fragment = object(keyValue, fragmentPath);
    validateProtoFields(fragment, fragmentPath, 'scopedRouteKeyFragment');
    oneof(fragment, fragmentPath, ['string_key']);
    return stringValue(field(fragment, 'string_key'), `${fragmentPath}.string_key`);
  });
  const routeSpecifier = oneof(scope, path, ['route_configuration_name', 'route_configuration']);
  const routeProperties = {
    name,
    key,
    ...(onDemandValue === true ? { onDemand: true } : {}),
  };
  if (routeSpecifier === 'route_configuration_name') {
    return {
      ...routeProperties,
      routeConfigurationName: requiredString(field(scope, 'route_configuration_name'), `${path}.route_configuration_name`),
    };
  }
  const routeConfigurationPath = `${path}.route_configuration`;
  const routeConfigurationValue = object(field(scope, 'route_configuration'), routeConfigurationPath);
  const routeConfigurationObject = { ...routeConfigurationValue };
  const routeConfigurationName = field(routeConfigurationObject, 'name');
  if (routeConfigurationName === undefined || routeConfigurationName === '') routeConfigurationObject.name = name;
  if (field(routeConfigurationObject, 'validate_clusters') === undefined) routeConfigurationObject.validate_clusters = true;
  return {
    ...routeProperties,
    routeConfiguration: parseXdsRouteConfiguration(routeConfigurationObject, routeConfigurationPath),
  };
}

function parseAdsConfigSourceInitialFetchTimeout(value: unknown, path: string): number {
  const configSource = object(value, path);
  validateProtoFields(configSource, path, 'configSource');
  rejectPresentFields(configSource, path, ['authorities'], 'xDS authority configuration');
  const adsSource = field(configSource, 'ads');
  if (adsSource !== undefined && Object.keys(object(adsSource, `${path}.ads`)).length > 0) {
    throw new ConfigurationError(`${path}.ads must be an empty AggregatedConfigSource`);
  }
  if (adsSource === undefined
    || field(configSource, 'api_config_source') !== undefined
    || field(configSource, 'path') !== undefined
    || field(configSource, 'path_config_source') !== undefined
    || field(configSource, 'self') !== undefined) {
    throw new ConfigurationError(`${path} must use the bootstrap ADS source`);
  }
  const apiVersion = field(configSource, 'resource_api_version');
  if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
    throw new ConfigurationError(`${path}.resource_api_version must be V3`);
  }
  return parseDuration(field(configSource, 'initial_fetch_timeout'), `${path}.initial_fetch_timeout`, 15_000);
}

function parseHttpScopedRoutes(
  value: unknown,
  path: string,
  node: XdsNodeIdentity = {},
  nodeContextParams: string[] = [],
): HttpScopedRoutes {
  const scopedRoutes = object(value, path);
  validateProtoFields(scopedRoutes, path, 'scopedRoutes');
  const name = requiredString(field(scopedRoutes, 'name'), `${path}.name`);
  const routeSourceValue = field(scopedRoutes, 'rds_config_source');
  const rdsInitialFetchTimeoutMs = routeSourceValue === undefined
    ? undefined
    : parseAdsConfigSourceInitialFetchTimeout(routeSourceValue, `${path}.rds_config_source`);
  const scopedRouteSpecifier = oneof(scopedRoutes, path, ['scoped_route_configurations_list', 'scoped_rds']);

  const scopeKeyBuilderPath = `${path}.scope_key_builder`;
  const scopeKeyBuilder = object(field(scopedRoutes, 'scope_key_builder'), scopeKeyBuilderPath);
  validateProtoFields(scopeKeyBuilder, scopeKeyBuilderPath, 'scopedScopeKeyBuilder');
  const fragmentValues = array(field(scopeKeyBuilder, 'fragments') ?? [], `${scopeKeyBuilderPath}.fragments`);
  if (fragmentValues.length === 0) {
    throw new ConfigurationError(`${scopeKeyBuilderPath}.fragments must contain at least one fragment`);
  }
  const fragments = fragmentValues.map((fragmentValue, index): ScopedRouteHeaderValueExtractor => {
    const fragmentPath = `${scopeKeyBuilderPath}.fragments[${index}]`;
    const fragment = object(fragmentValue, fragmentPath);
    validateProtoFields(fragment, fragmentPath, 'scopedFragmentBuilder');
    const fragmentType = oneof(fragment, fragmentPath, ['header_value_extractor']);
    if (fragmentType !== 'header_value_extractor') {
      throw new ConfigurationError(`${fragmentPath} must use header_value_extractor`);
    }
    const extractorPath = `${fragmentPath}.header_value_extractor`;
    const extractor = object(field(fragment, 'header_value_extractor'), extractorPath);
    validateProtoFields(extractor, extractorPath, 'scopedHeaderValueExtractor');
    const headerName = requiredString(field(extractor, 'name'), `${extractorPath}.name`).toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(headerName)) {
      throw new ConfigurationError(`${extractorPath}.name must be an HTTP header name`);
    }
    const elementSeparator = field(extractor, 'element_separator') === undefined
      ? ''
      : stringValue(field(extractor, 'element_separator'), `${extractorPath}.element_separator`);
    const extractionType = oneof(extractor, extractorPath, ['index', 'element']);
    if (extractionType === 'index') {
      const indexValue = integer(field(extractor, 'index'), `${extractorPath}.index`, 0, 4_294_967_295);
      if (elementSeparator === '' && indexValue !== 0) {
        throw new ConfigurationError(`${extractorPath}.index must be 0 when element_separator is empty`);
      }
      return { headerName, elementSeparator, extraction: { kind: 'index', index: indexValue } };
    }
    const elementPath = `${extractorPath}.element`;
    const element = object(field(extractor, 'element'), elementPath);
    validateProtoFields(element, elementPath, 'scopedKvElement');
    return {
      headerName,
      elementSeparator,
      extraction: {
        kind: 'element',
        separator: requiredString(field(element, 'separator'), `${elementPath}.separator`),
        key: requiredString(field(element, 'key'), `${elementPath}.key`),
      },
    };
  });

  let scopedRdsInitialFetchTimeoutMs: number | undefined;
  let srdsResourcesLocator: XdsResourceLocator | undefined;
  let scopes: HttpScopedRouteConfiguration[] = [];
  if (scopedRouteSpecifier === 'scoped_rds') {
    const scopedRdsPath = `${path}.scoped_rds`;
    const scopedRds = object(field(scopedRoutes, 'scoped_rds'), scopedRdsPath);
    validateProtoFields(scopedRds, scopedRdsPath, 'scopedRds');
    const resourcesLocator = field(scopedRds, 'srds_resources_locator');
    if (resourcesLocator !== undefined && stringValue(resourcesLocator, `${scopedRdsPath}.srds_resources_locator`) !== '') {
      srdsResourcesLocator = parseXdsResourceLocator(
        resourcesLocator,
        `${scopedRdsPath}.srds_resources_locator`,
        'envoy.config.route.v3.ScopedRouteConfiguration',
        node,
        nodeContextParams,
      );
    }
    scopedRdsInitialFetchTimeoutMs = parseAdsConfigSourceInitialFetchTimeout(
      field(scopedRds, 'scoped_rds_config_source'),
      `${scopedRdsPath}.scoped_rds_config_source`,
    );
  } else {
    const routesListPath = `${path}.scoped_route_configurations_list`;
    const routesList = object(field(scopedRoutes, 'scoped_route_configurations_list'), routesListPath);
    validateProtoFields(routesList, routesListPath, 'scopedRouteConfigurationsList');
    const scopeValues = array(field(routesList, 'scoped_route_configurations') ?? [], `${routesListPath}.scoped_route_configurations`);
    if (scopeValues.length === 0) {
      throw new ConfigurationError(`${routesListPath}.scoped_route_configurations must contain at least one scope`);
    }
    const scopeNames = new Set<string>();
    const scopeKeys = new Set<string>();
    scopes = scopeValues.map((scopeValue, index): HttpScopedRouteConfiguration => {
    const scopePath = `${routesListPath}.scoped_route_configurations[${index}]`;
    const scope = object(scopeValue, scopePath);
    validateProtoFields(scope, scopePath, 'scopedRouteConfiguration');
    const scopeName = requiredString(field(scope, 'name'), `${scopePath}.name`);
    if (scopeNames.has(scopeName)) throw new ConfigurationError(`${routesListPath} contains duplicate scope name ${scopeName}`);
    scopeNames.add(scopeName);
    const onDemandValue = field(scope, 'on_demand');
    if (onDemandValue !== undefined && typeof onDemandValue !== 'boolean') {
      throw new ConfigurationError(`${scopePath}.on_demand must be a boolean`);
    }
    const routeSpecifier = oneof(scope, scopePath, ['route_configuration_name', 'route_configuration']);
    if (routeSpecifier !== 'route_configuration') {
      throw new ConfigurationError(`${scopePath}.route_configuration_name requires scoped route discovery`);
    }
    const keyPath = `${scopePath}.key`;
    const keyObject = object(field(scope, 'key'), keyPath);
    validateProtoFields(keyObject, keyPath, 'scopedRouteKey');
    const keyValues = array(field(keyObject, 'fragments') ?? [], `${keyPath}.fragments`);
    if (keyValues.length === 0) throw new ConfigurationError(`${keyPath}.fragments must contain at least one fragment`);
    if (keyValues.length !== fragments.length) {
      throw new ConfigurationError(`${keyPath}.fragments must contain exactly ${fragments.length} fragments`);
    }
    const key = keyValues.map((keyValue, keyIndex) => {
      const keyFragmentPath = `${keyPath}.fragments[${keyIndex}]`;
      const keyFragment = object(keyValue, keyFragmentPath);
      validateProtoFields(keyFragment, keyFragmentPath, 'scopedRouteKeyFragment');
      const fragmentType = oneof(keyFragment, keyFragmentPath, ['string_key']);
      if (fragmentType !== 'string_key') {
        throw new ConfigurationError(`${keyFragmentPath} must use string_key`);
      }
      return stringValue(field(keyFragment, 'string_key'), `${keyFragmentPath}.string_key`);
    });
    const keyIdentity = JSON.stringify(key);
    if (scopeKeys.has(keyIdentity)) throw new ConfigurationError(`${routesListPath} contains a duplicate scope key`);
    scopeKeys.add(keyIdentity);

    const routeConfigurationPath = `${scopePath}.route_configuration`;
    const routeConfigurationValue = object(field(scope, 'route_configuration'), routeConfigurationPath);
    const routeConfigurationObject = { ...routeConfigurationValue };
    const routeConfigurationName = field(routeConfigurationObject, 'name');
    if (routeConfigurationName === undefined || routeConfigurationName === '') {
      routeConfigurationObject.name = scopeName;
    }
    if (field(routeConfigurationObject, 'validate_clusters') === undefined) {
      routeConfigurationObject.validate_clusters = true;
    }
    const routeConfiguration = parseXdsRouteConfiguration(routeConfigurationObject, routeConfigurationPath);
    return {
      name: scopeName,
      key,
      ...(onDemandValue === true ? { onDemand: true } : {}),
      routeConfiguration,
    };
    });
  }
  return {
    name,
    dynamic: scopedRouteSpecifier === 'scoped_rds',
    fragments,
    scopes,
    ...(rdsInitialFetchTimeoutMs === undefined ? {} : { rdsInitialFetchTimeoutMs }),
    ...(scopedRdsInitialFetchTimeoutMs === undefined ? {} : { scopedRdsInitialFetchTimeoutMs }),
    ...(srdsResourcesLocator === undefined ? {} : { srdsResourcesLocator }),
  };
}

interface ParsedHttpRouteConfig {
  codecType: HttpListener['codecType'];
  addUserAgent?: boolean;
  internalAddressConfig?: HttpListener['internalAddressConfig'];
  allowAbsoluteUrl: boolean;
  streamIdleTimeoutMs: number;
  requestHeadersTimeoutMs: number;
  requestTimeoutMs: number;
  connectionIdleTimeoutMs: number;
  maxConnectionDurationMs?: number;
  maxConnectionDurationJitterPercent: number;
  drainTimeoutMs: number;
  drainTimeoutJitterPercent: number;
  http1SafeMaxConnectionDuration: boolean;
  normalizePath: boolean;
  mergeSlashes: boolean;
  pathWithEscapedSlashesAction: HttpListener['pathWithEscapedSlashesAction'];
  stripHostPort: HttpListener['stripHostPort'];
  stripTrailingHostDot: boolean;
  maxRequestHeadersKb: number;
  maxRequestHeadersKbRuntimeDefault?: boolean;
  maxRequestHeadersCount: number;
  maxRequestHeadersCountRuntimeDefault?: boolean;
  headersWithUnderscoresAction: HttpListener['headersWithUnderscoresAction'];
  maxRequestsPerConnection?: number;
  http2ProtocolOptions: Http2ProtocolOptions;
  perConnectionBufferLimitBytes: number;
  strictCheckHeaders: string[];
  statPrefix: string;
  corsFilterEnabled: boolean;
  httpFilters: HttpFilterConfig[];
  accessLogs?: HttpAccessLog[];
  tracing?: HttpTracingConfig;
  corsConfig?: CorsPerFilterConfig;
  csrfPerRouteConfig?: HttpCsrfPerRouteConfig;
  faultPerRouteConfig?: HttpFaultConfig;
  bufferPerRouteConfig?: BufferPerRouteConfig;
  bodySizeLimitPerRouteConfig?: BodySizeLimitPerRouteConfig;
  localRateLimitPerRouteConfig?: LocalRateLimitPerRouteConfig;
  compressorPerRouteConfig?: CompressorPerRouteConfig;
  headerMutationPerRouteConfig?: HeaderMutationPerRouteConfig;
  upgradeConfigs: HttpUpgradeConfig[];
  ignorePortInHostMatching: boolean;
  ignorePathParametersInPathMatching: boolean;
  vhostHeader?: string;
  validateClusters: boolean;
  proxy100Continue: boolean;
  via: string;
  appendXForwardedPort: boolean;
  useRemoteAddress: boolean;
  representIpv4RemoteAddressAsIpv4MappedIpv6: boolean;
  skipXffAppend: boolean;
  xffNumTrustedHops: number;
  serverName: string;
  serverHeaderTransformation: 'OVERWRITE' | 'APPEND_IF_ABSENT' | 'PASS_THROUGH';
  suppressEnvoyHeaders: boolean;
  generateRequestId: boolean;
  preserveExternalRequestId: boolean;
  alwaysSetRequestIdInResponse: boolean;
  forwardClientCertDetails: HttpListener['forwardClientCertDetails'];
  setCurrentClientCertDetails?: HttpListener['setCurrentClientCertDetails'];
  virtualHosts: VirtualHost[];
  rdsResourceName?: string;
  rdsInitialFetchTimeoutMs?: number;
}

function parseHttp2ProtocolOptions(value: unknown, path: string): Http2ProtocolOptions {
  const options: JsonObject = value === undefined ? {} : object(value, path);
  validateProtoFields(options, path, 'http2ProtocolOptions');
  for (const name of [
    'allow_metadata',
    'disallow_obs_text',
    'override_stream_error_on_invalid_http_message',
    'stream_error_on_invalid_http_messaging',
    'use_oghttp2_codec',
  ]) {
    const configuredValue = field(options, name);
    if (configuredValue === undefined) continue;
    const enabled = booleanValue(configuredValue, `${path}.${name}`, false);
    if (enabled) throw new ConfigurationError(`${path}.${name} requires its HTTP/2 connection behavior`);
  }
  const customSettings = field(options, 'custom_settings_parameters');
  if (customSettings !== undefined && array(customSettings, `${path}.custom_settings_parameters`).length > 0) {
    throw new ConfigurationError(`${path}.custom_settings_parameters requires its HTTP/2 connection behavior`);
  }
  rejectPresentFields(
    options,
    path,
    [
      'connection_keepalive',
      'enable_huffman_encoding',
      'max_consecutive_inbound_frames_with_empty_payload',
      'max_header_field_size_kb',
      'max_inbound_priority_frames_per_stream',
      'max_inbound_window_update_frames_per_data_frame_sent',
      'max_metadata_size',
      'max_outbound_control_frames',
      'max_outbound_frames',
      'stream_reset_burst',
      'stream_reset_rate',
    ],
    'its HTTP/2 connection behavior',
  );
  const hpackTableSizeValue = field(options, 'hpack_table_size');
  const maxConcurrentStreamsValue = field(options, 'max_concurrent_streams');
  const initialStreamWindowSizeValue = field(options, 'initial_stream_window_size');
  const initialConnectionWindowSizeValue = field(options, 'initial_connection_window_size');
  const allowConnectValue = field(options, 'allow_connect');
  const allowConnect = allowConnectValue === undefined
    ? false
    : booleanValue(allowConnectValue, `${path}.allow_connect`, false);
  const hpackTableSize = hpackTableSizeValue === undefined
    ? 4_096
    : uintValue(hpackTableSizeValue, `${path}.hpack_table_size`, 4_294_967_295);
  const maxConcurrentStreams = maxConcurrentStreamsValue === undefined
    ? 1_024
    : uintValue(maxConcurrentStreamsValue, `${path}.max_concurrent_streams`, 2_147_483_647);
  const initialStreamWindowSize = initialStreamWindowSizeValue === undefined
    ? 16 * 1_024 * 1_024
    : uintValue(initialStreamWindowSizeValue, `${path}.initial_stream_window_size`, 2_147_483_647);
  const initialConnectionWindowSize = initialConnectionWindowSizeValue === undefined
    ? 24 * 1_024 * 1_024
    : uintValue(initialConnectionWindowSizeValue, `${path}.initial_connection_window_size`, 2_147_483_647);
  if (maxConcurrentStreams < 1) {
    throw new ConfigurationError(`${path}.max_concurrent_streams must be an integer from 1 through 2147483647`);
  }
  if (initialStreamWindowSize < 65_535) {
    throw new ConfigurationError(`${path}.initial_stream_window_size must be an integer from 65535 through 2147483647`);
  }
  if (initialConnectionWindowSize < 65_535) {
    throw new ConfigurationError(`${path}.initial_connection_window_size must be an integer from 65535 through 2147483647`);
  }
  return { hpackTableSize, maxConcurrentStreams, initialStreamWindowSize, initialConnectionWindowSize, allowConnect };
}

function hasCustomHttp2ProtocolOptions(options: Http2ProtocolOptions): boolean {
  return options.allowConnect
    || options.hpackTableSize !== 4_096
    || options.maxConcurrentStreams !== 1_024
    || options.initialStreamWindowSize !== 16 * 1_024 * 1_024
    || options.initialConnectionWindowSize !== 24 * 1_024 * 1_024;
}

function parseHttpFilter(
  typedConfigValue: JsonObject,
  path: string,
  perConnectionBufferLimitBytes: number,
  node: XdsNodeIdentity = {},
  nodeContextParams: string[] = [],
): ParsedHttpRouteConfig {
  const typedConfig = typedConfigValue;
  validateProtoFields(typedConfig, `${path}.typed_config`, 'httpConnectionManager');
  const routeSpecifier = oneof(typedConfig, `${path}.typed_config`, ['rds', 'route_config', 'scoped_routes']);
  const scopedRoutes = routeSpecifier === 'scoped_routes'
    ? parseHttpScopedRoutes(field(typedConfig, 'scoped_routes'), `${path}.typed_config.scoped_routes`, node, nodeContextParams)
    : undefined;
  let rdsResourceName: string | undefined;
  let rdsInitialFetchTimeoutMs: number | undefined;
  if (routeSpecifier === 'rds') {
    const rdsPath = `${path}.typed_config.rds`;
    const rds = object(field(typedConfig, 'rds'), rdsPath);
    validateProtoFields(rds, rdsPath, 'rds');
    rdsResourceName = requiredString(field(rds, 'route_config_name'), `${rdsPath}.route_config_name`);
    if (rdsResourceName === '') throw new ConfigurationError(`${rdsPath}.route_config_name must not be empty`);
    const configSourcePath = `${rdsPath}.config_source`;
    const configSource = object(field(rds, 'config_source'), configSourcePath);
    validateProtoFields(configSource, configSourcePath, 'configSource');
    rejectPresentFields(configSource, configSourcePath, ['authorities'], 'xDS authority configuration');
    const adsSource = field(configSource, 'ads');
    if (adsSource !== undefined && Object.keys(object(adsSource, `${configSourcePath}.ads`)).length > 0) {
      throw new ConfigurationError(`${configSourcePath}.ads must be an empty AggregatedConfigSource`);
    }
    if (adsSource === undefined
      || field(configSource, 'api_config_source') !== undefined
      || field(configSource, 'path') !== undefined
      || field(configSource, 'path_config_source') !== undefined
      || field(configSource, 'self') !== undefined) {
      throw new ConfigurationError(`${configSourcePath} must use the bootstrap ADS source`);
    }
    const apiVersion = field(configSource, 'resource_api_version');
    if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
      throw new ConfigurationError(`${configSourcePath}.resource_api_version must be V3`);
    }
    rdsInitialFetchTimeoutMs = parseDuration(
      field(configSource, 'initial_fetch_timeout'),
      `${configSourcePath}.initial_fetch_timeout`,
      15_000,
    );
  }
  const statPrefix = requiredString(field(typedConfig, 'stat_prefix'), `${path}.typed_config.stat_prefix`);
  const codecType = field(typedConfig, 'codec_type');
  const codecTypes = ['AUTO', 'HTTP1', 'HTTP2', 'HTTP3'] as const;
  const codecTypeIndex = codecType === undefined
    ? 0
    : typeof codecType === 'number'
      ? integer(codecType, `${path}.typed_config.codec_type`, 0, 3)
      : codecTypes.findIndex((value) => value === codecType);
  if (codecTypeIndex < 0 || codecTypeIndex > 3) {
    throw new ConfigurationError(`${path}.typed_config.codec_type must be AUTO, HTTP1, HTTP2, or HTTP3`);
  }
  if (codecTypeIndex === 3) {
    throw new ConfigurationError(`${path}.typed_config.codec_type HTTP3 requires HTTP/3 support`);
  }
  const codecTypeName = codecTypes[codecTypeIndex] as HttpListener['codecType'];
  const addUserAgentValue = field(typedConfig, 'add_user_agent');
  const addUserAgent = addUserAgentValue === undefined
    ? undefined
    : parseBooleanWrapper(addUserAgentValue, `${path}.typed_config.add_user_agent`);
  const internalAddressConfigValue = field(typedConfig, 'internal_address_config');
  let internalAddressConfig: HttpListener['internalAddressConfig'];
  if (internalAddressConfigValue !== undefined) {
    const internalAddressPath = `${path}.typed_config.internal_address_config`;
    const internalAddress = object(internalAddressConfigValue, internalAddressPath);
    validateProtoFields(internalAddress, internalAddressPath, 'internalAddressConfig');
    internalAddressConfig = {
      unixSockets: booleanValue(
        field(internalAddress, 'unix_sockets'),
        `${internalAddressPath}.unix_sockets`,
        false,
      ),
      cidrRanges: parseCidrRanges(field(internalAddress, 'cidr_ranges'), `${internalAddressPath}.cidr_ranges`),
    };
  }
  const http1ProtocolOptionsValue = field(typedConfig, 'http_protocol_options');
  const http1ProtocolOptionsPath = `${path}.typed_config.http_protocol_options`;
  const http1ProtocolOptions = http1ProtocolOptionsValue === undefined
    ? undefined
    : object(http1ProtocolOptionsValue, http1ProtocolOptionsPath);
  if (http1ProtocolOptions !== undefined) {
    validateProtoFields(http1ProtocolOptions, http1ProtocolOptionsPath, 'http1ProtocolOptions');
    rejectConfiguredFields(
      http1ProtocolOptions,
      http1ProtocolOptionsPath,
      [
        'accept_http_10',
        'allow_chunked_length',
        'allow_custom_methods',
        'default_host_for_http_10',
        'enable_trailers',
        'header_key_format',
        'ignore_http_11_upgrade',
        'send_fully_qualified_url',
      ],
      'its HTTP/1 protocol behavior',
    );
    for (const unsupported of ['override_stream_error_on_invalid_http_message', 'use_balsa_parser']) {
      const configuredValue = field(http1ProtocolOptions, unsupported);
      if (configuredValue !== undefined
        && parseBooleanWrapper(configuredValue, `${http1ProtocolOptionsPath}.${unsupported}`)) {
        throw new ConfigurationError(`${http1ProtocolOptionsPath}.${unsupported} requires its HTTP/1 protocol behavior`);
      }
    }
  }
  const allowAbsoluteUrlValue = http1ProtocolOptions === undefined
    ? undefined
    : field(http1ProtocolOptions, 'allow_absolute_url');
  const allowAbsoluteUrl = allowAbsoluteUrlValue === undefined
    ? true
    : parseBooleanWrapper(allowAbsoluteUrlValue, `${http1ProtocolOptionsPath}.allow_absolute_url`);
  const http2ProtocolOptions = parseHttp2ProtocolOptions(
    field(typedConfig, 'http2_protocol_options'),
    `${path}.typed_config.http2_protocol_options`,
  );
  const normalizePathValue = field(typedConfig, 'normalize_path');
  const normalizePath = normalizePathValue === undefined
    ? false
    : parseBooleanWrapper(normalizePathValue, `${path}.typed_config.normalize_path`);
  const mergeSlashes = booleanValue(field(typedConfig, 'merge_slashes'), `${path}.typed_config.merge_slashes`, false);
  const escapedSlashActions = [
    'IMPLEMENTATION_SPECIFIC_DEFAULT',
    'KEEP_UNCHANGED',
    'REJECT_REQUEST',
    'UNESCAPE_AND_REDIRECT',
    'UNESCAPE_AND_FORWARD',
  ] as const;
  const escapedSlashActionValue = field(typedConfig, 'path_with_escaped_slashes_action');
  const escapedSlashActionIndex = escapedSlashActionValue === undefined
    ? 0
    : typeof escapedSlashActionValue === 'number'
      ? integer(escapedSlashActionValue, `${path}.typed_config.path_with_escaped_slashes_action`, 0, escapedSlashActions.length - 1)
      : escapedSlashActions.indexOf(stringValue(
        escapedSlashActionValue,
        `${path}.typed_config.path_with_escaped_slashes_action`,
      ) as (typeof escapedSlashActions)[number]);
  if (escapedSlashActionIndex < 0 || escapedSlashActionIndex >= escapedSlashActions.length) {
    throw new ConfigurationError(`${path}.typed_config.path_with_escaped_slashes_action must be IMPLEMENTATION_SPECIFIC_DEFAULT, KEEP_UNCHANGED, REJECT_REQUEST, UNESCAPE_AND_REDIRECT, or UNESCAPE_AND_FORWARD`);
  }
  const pathWithEscapedSlashesAction = escapedSlashActions[escapedSlashActionIndex] === 'IMPLEMENTATION_SPECIFIC_DEFAULT'
    ? 'KEEP_UNCHANGED'
    : escapedSlashActions[escapedSlashActionIndex] as HttpListener['pathWithEscapedSlashesAction'];
  const stripMatchingHostPortValue = field(typedConfig, 'strip_matching_host_port');
  const stripAnyHostPortValue = field(typedConfig, 'strip_any_host_port');
  if (stripMatchingHostPortValue !== undefined && stripAnyHostPortValue !== undefined) {
    throw new ConfigurationError(`${path}.typed_config may configure only one of strip_matching_host_port or strip_any_host_port`);
  }
  const stripMatchingHostPort = booleanValue(
    stripMatchingHostPortValue,
    `${path}.typed_config.strip_matching_host_port`,
    false,
  );
  const stripAnyHostPort = booleanValue(
    stripAnyHostPortValue,
    `${path}.typed_config.strip_any_host_port`,
    false,
  );
  const stripHostPort: HttpListener['stripHostPort'] = stripAnyHostPort
    ? 'any'
    : stripMatchingHostPort
      ? 'matching'
      : 'none';
  const stripTrailingHostDot = booleanValue(
    field(typedConfig, 'strip_trailing_host_dot'),
    `${path}.typed_config.strip_trailing_host_dot`,
    false,
  );
  const maxRequestHeadersKbValue = field(typedConfig, 'max_request_headers_kb');
  const maxRequestHeadersKb = maxRequestHeadersKbValue === undefined
    ? 60
    : integer(
      parseUInt32Wrapper(maxRequestHeadersKbValue, `${path}.typed_config.max_request_headers_kb`),
      `${path}.typed_config.max_request_headers_kb`,
      1,
      8_192,
    );
  const maxRequestHeadersKbRuntimeDefault = maxRequestHeadersKbValue === undefined;
  const streamIdleTimeoutMs = parseDuration(
    field(typedConfig, 'stream_idle_timeout'),
    `${path}.typed_config.stream_idle_timeout`,
    5 * 60 * 1_000,
  );
  const requestTimeoutMs = parseDuration(
    field(typedConfig, 'request_timeout'),
    `${path}.typed_config.request_timeout`,
    0,
  );
  const requestHeadersTimeoutMs = parseDuration(
    field(typedConfig, 'request_headers_timeout'),
    `${path}.typed_config.request_headers_timeout`,
    0,
  );
  if (requestHeadersTimeoutMs > 0 && codecTypeName !== 'HTTP1') {
    throw new ConfigurationError(`${path}.typed_config.request_headers_timeout requires codec_type HTTP1`);
  }
  const drainTimeoutMs = parseDuration(
    field(typedConfig, 'drain_timeout'),
    `${path}.typed_config.drain_timeout`,
    5_000,
  );
  const drainTimeoutJitterValue = field(typedConfig, 'drain_timeout_jitter');
  const drainTimeoutJitterPercent = drainTimeoutJitterValue === undefined
    ? 0
    : (() => {
      const jitterPath = `${path}.typed_config.drain_timeout_jitter`;
      const jitter = object(drainTimeoutJitterValue, jitterPath);
      validateProtoFields(jitter, jitterPath, 'percent');
      const value = field(jitter, 'value') ?? 0;
      if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 100) {
        throw new ConfigurationError(`${jitterPath}.value must be a percentage from 0 through 100`);
      }
      return value;
    })();
  const commonHttpProtocolOptionsValue = field(typedConfig, 'common_http_protocol_options');
  const commonHttpProtocolOptionsPath = `${path}.typed_config.common_http_protocol_options`;
  const commonHttpProtocolOptions = commonHttpProtocolOptionsValue === undefined
    ? undefined
    : object(commonHttpProtocolOptionsValue, commonHttpProtocolOptionsPath);
  if (commonHttpProtocolOptions !== undefined) {
    validateProtoFields(commonHttpProtocolOptions, commonHttpProtocolOptionsPath, 'httpProtocolOptions');
    rejectPresentFields(
      commonHttpProtocolOptions,
      commonHttpProtocolOptionsPath,
      ['max_response_headers_kb'],
      'its HTTP protocol behavior',
    );
  }
  const connectionIdleTimeoutMs = parseDuration(
    commonHttpProtocolOptions === undefined ? undefined : field(commonHttpProtocolOptions, 'idle_timeout'),
    `${commonHttpProtocolOptionsPath}.idle_timeout`,
    60 * 60 * 1_000,
  );
  const maxConnectionDurationValue = commonHttpProtocolOptions === undefined
    ? undefined
    : field(commonHttpProtocolOptions, 'max_connection_duration');
  const maxConnectionDurationMs = maxConnectionDurationValue === undefined
    ? undefined
    : parseDuration(
      maxConnectionDurationValue,
      `${commonHttpProtocolOptionsPath}.max_connection_duration`,
      0,
    );
  const maxConnectionDurationJitterValue = commonHttpProtocolOptions === undefined
    ? undefined
    : field(commonHttpProtocolOptions, 'max_connection_duration_jitter');
  const maxConnectionDurationJitterPercent = maxConnectionDurationJitterValue === undefined
    ? 0
    : (() => {
      const jitterPath = `${commonHttpProtocolOptionsPath}.max_connection_duration_jitter`;
      const jitter = object(maxConnectionDurationJitterValue, jitterPath);
      validateProtoFields(jitter, jitterPath, 'percent');
      const value = field(jitter, 'value') ?? 0;
      if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 100) {
        throw new ConfigurationError(`${jitterPath}.value must be a percentage from 0 through 100`);
      }
      return value;
    })();
  const maxStreamDurationValue = commonHttpProtocolOptions === undefined
    ? undefined
    : field(commonHttpProtocolOptions, 'max_stream_duration');
  const maxStreamDurationMs = maxStreamDurationValue === undefined
    ? undefined
    : parseDuration(maxStreamDurationValue, `${commonHttpProtocolOptionsPath}.max_stream_duration`, 0);
  const headersWithUnderscoresActionValue = commonHttpProtocolOptions === undefined
    ? undefined
    : field(commonHttpProtocolOptions, 'headers_with_underscores_action');
  const headersWithUnderscoresActions = ['ALLOW', 'REJECT_REQUEST', 'DROP_HEADER'] as const;
  const headersWithUnderscoresActionPath = `${commonHttpProtocolOptionsPath}.headers_with_underscores_action`;
  let headersWithUnderscoresAction: HttpListener['headersWithUnderscoresAction'] = 'ALLOW';
  if (headersWithUnderscoresActionValue !== undefined) {
    const actionIndex = typeof headersWithUnderscoresActionValue === 'number'
      ? Number.isInteger(headersWithUnderscoresActionValue)
        && headersWithUnderscoresActionValue >= 0
        && headersWithUnderscoresActionValue < headersWithUnderscoresActions.length
        ? headersWithUnderscoresActionValue
        : -1
      : typeof headersWithUnderscoresActionValue === 'string'
        ? headersWithUnderscoresActions.indexOf(headersWithUnderscoresActionValue as (typeof headersWithUnderscoresActions)[number])
        : -1;
    if (actionIndex < 0) {
      throw new ConfigurationError(`${headersWithUnderscoresActionPath} must be ALLOW, REJECT_REQUEST, or DROP_HEADER`);
    }
    headersWithUnderscoresAction = headersWithUnderscoresActions[actionIndex];
  }
  const maxRequestsPerConnectionValue = commonHttpProtocolOptions === undefined
    ? undefined
    : field(commonHttpProtocolOptions, 'max_requests_per_connection');
  const maxRequestsPerConnection = maxRequestsPerConnectionValue === undefined
    ? undefined
    : integer(
      parseUInt32Wrapper(maxRequestsPerConnectionValue, `${commonHttpProtocolOptionsPath}.max_requests_per_connection`),
      `${commonHttpProtocolOptionsPath}.max_requests_per_connection`,
      0,
      4_294_967_295,
    );
  const maxRequestHeadersCountValue = commonHttpProtocolOptions === undefined
    ? undefined
    : field(commonHttpProtocolOptions, 'max_headers_count');
  const maxRequestHeadersCount = maxRequestHeadersCountValue === undefined
    ? 100
    : integer(
      parseUInt32Wrapper(maxRequestHeadersCountValue, `${commonHttpProtocolOptionsPath}.max_headers_count`),
      `${commonHttpProtocolOptionsPath}.max_headers_count`,
      1,
      4_294_967_295,
    );
  const maxRequestHeadersCountRuntimeDefault = maxRequestHeadersCountValue === undefined;
  const schemeHeaderTransformationValue = field(typedConfig, 'scheme_header_transformation');
  let schemeHeaderTransformation: HttpListener['schemeHeaderTransformation'];
  if (schemeHeaderTransformationValue !== undefined) {
    const schemeHeaderTransformationPath = `${path}.typed_config.scheme_header_transformation`;
    const schemeHeaderTransformationObject = object(schemeHeaderTransformationValue, schemeHeaderTransformationPath);
    validateProtoFields(schemeHeaderTransformationObject, schemeHeaderTransformationPath, 'schemeHeaderTransformation');
    const schemeToOverwriteValue = field(schemeHeaderTransformationObject, 'scheme_to_overwrite');
    let schemeToOverwrite: 'http' | 'https' | undefined;
    if (schemeToOverwriteValue !== undefined) {
      const configuredScheme = stringValue(schemeToOverwriteValue, `${schemeHeaderTransformationPath}.scheme_to_overwrite`);
      if (configuredScheme !== 'http' && configuredScheme !== 'https') {
        throw new ConfigurationError(`${schemeHeaderTransformationPath}.scheme_to_overwrite must be http or https`);
      }
      schemeToOverwrite = configuredScheme;
    }
    schemeHeaderTransformation = {
      ...(schemeToOverwrite === undefined ? {} : { schemeToOverwrite }),
      matchUpstream: booleanValue(
        field(schemeHeaderTransformationObject, 'match_upstream'),
        `${schemeHeaderTransformationPath}.match_upstream`,
        false,
      ),
    };
  }
  rejectPresentFields(
    typedConfig,
    `${path}.typed_config`,
    ['http3_protocol_options', 'request_id_extension', 'local_reply_config', 'path_normalization_options', 'typed_header_validation_config', 'forward_proto_config', 'access_log_options'],
  );
  for (const unsupported of ['stream_flush_timeout', 'delayed_close_timeout', 'access_log_flush_interval', 'flush_access_log_on_new_request', 'stream_error_on_invalid_http_message', 'proxy_status_config', 'append_local_overload', 'add_proxy_protocol_connection_state', 'record_route_resolution_stats', 'early_header_mutation_extensions']) {
    if (hasConfiguredValue(field(typedConfig, unsupported))) {
      throw new ConfigurationError(`${path}.typed_config.${unsupported} requires its HTTP connection manager behavior`);
    }
  }
  const http1SafeMaxConnectionDuration = booleanValue(
    field(typedConfig, 'http1_safe_max_connection_duration'),
    `${path}.typed_config.http1_safe_max_connection_duration`,
    false,
  );
  const useRemoteAddress = booleanValue(field(typedConfig, 'use_remote_address'), `${path}.typed_config.use_remote_address`, false);
  const representIpv4RemoteAddressAsIpv4MappedIpv6 = booleanValue(
    field(typedConfig, 'represent_ipv4_remote_address_as_ipv4_mapped_ipv6'),
    `${path}.typed_config.represent_ipv4_remote_address_as_ipv4_mapped_ipv6`,
    false,
  );
  const proxy100Continue = booleanValue(field(typedConfig, 'proxy_100_continue'), `${path}.typed_config.proxy_100_continue`, false);
  const via = field(typedConfig, 'via') === undefined ? '' : stringValue(field(typedConfig, 'via'), `${path}.typed_config.via`);
  if (/[^\t\x20-\x7E\x80-\xFF]/.test(via) || Buffer.byteLength(via, 'latin1') > 16_384) {
    throw new ConfigurationError(`${path}.typed_config.via must be a valid HTTP header value of at most 16384 bytes`);
  }
  const appendXForwardedPort = booleanValue(field(typedConfig, 'append_x_forwarded_port'), `${path}.typed_config.append_x_forwarded_port`, false);
  const skipXffAppend = booleanValue(field(typedConfig, 'skip_xff_append'), `${path}.typed_config.skip_xff_append`, false);
  const generateRequestId = booleanValue(field(typedConfig, 'generate_request_id'), `${path}.typed_config.generate_request_id`, true);
  const preserveExternalRequestId = booleanValue(field(typedConfig, 'preserve_external_request_id'), `${path}.typed_config.preserve_external_request_id`, false);
  const alwaysSetRequestIdInResponse = booleanValue(field(typedConfig, 'always_set_request_id_in_response'), `${path}.typed_config.always_set_request_id_in_response`, false);
  const forwardClientCertDetails = parseForwardClientCertDetailsMode(
    field(typedConfig, 'forward_client_cert_details'),
    `${path}.typed_config.forward_client_cert_details`,
  );
  const setCurrentClientCertDetailsValue = field(typedConfig, 'set_current_client_cert_details');
  const setCurrentClientCertDetails = setCurrentClientCertDetailsValue === undefined
    ? undefined
    : parseSetCurrentClientCertDetails(
      setCurrentClientCertDetailsValue,
      `${path}.typed_config.set_current_client_cert_details`,
    );
  const forwardClientCertMatcherValue = field(typedConfig, 'forward_client_cert_matcher');
  const forwardClientCertMatcher = forwardClientCertMatcherValue === undefined
    ? undefined
    : parseForwardClientCertMatcher(
      forwardClientCertMatcherValue,
      `${path}.typed_config.forward_client_cert_matcher`,
    );
  const xffNumTrustedHopsValue = field(typedConfig, 'xff_num_trusted_hops');
  const xffNumTrustedHops = xffNumTrustedHopsValue === undefined
    ? 0
    : integer(xffNumTrustedHopsValue, `${path}.typed_config.xff_num_trusted_hops`, 0, 4_294_967_295);
  const originalIpDetectionExtensions = parseOriginalIpDetectionExtensions(
    field(typedConfig, 'original_ip_detection_extensions'),
    `${path}.typed_config.original_ip_detection_extensions`,
  );
  if ((originalIpDetectionExtensions?.length ?? 0) > 0 && useRemoteAddress) {
    throw new ConfigurationError(`${path}.typed_config.original_ip_detection_extensions cannot be combined with use_remote_address`);
  }
  if ((originalIpDetectionExtensions?.length ?? 0) > 0 && xffNumTrustedHops > 0) {
    throw new ConfigurationError(`${path}.typed_config.original_ip_detection_extensions cannot be combined with xff_num_trusted_hops`);
  }
  const serverNameValue = field(typedConfig, 'server_name');
  const serverName = serverNameValue === undefined
    ? 'envoy'
    : stringValue(serverNameValue, `${path}.typed_config.server_name`) || 'envoy';
  const serverTransformations = ['OVERWRITE', 'APPEND_IF_ABSENT', 'PASS_THROUGH'] as const;
  const serverTransformationValue = field(typedConfig, 'server_header_transformation');
  const serverTransformationIndex = serverTransformationValue === undefined
    ? 0
    : typeof serverTransformationValue === 'number'
      ? integer(serverTransformationValue, `${path}.typed_config.server_header_transformation`, 0, 2)
      : serverTransformations.findIndex((value) => value === serverTransformationValue);
  if (serverTransformationIndex < 0 || serverTransformationIndex >= serverTransformations.length) {
    throw new ConfigurationError(`${path}.typed_config.server_header_transformation must be OVERWRITE, APPEND_IF_ABSENT, or PASS_THROUGH`);
  }
  const routeConfigPath = `${path}.typed_config.route_config`;
  const routeConfigValue = field(typedConfig, 'route_config');
  const routeConfig = routeSpecifier === 'route_config' ? object(routeConfigValue, routeConfigPath) : {};
  validateProtoFields(routeConfig, `${path}.typed_config.route_config`, 'routeConfiguration');
  if (routeSpecifier === 'route_config') {
    rejectPresentFields(routeConfig, `${path}.typed_config.route_config`, ['vhds', 'metadata']);
  }
  const internalOnlyHeaders = routeSpecifier === 'route_config'
    ? parseInternalOnlyHeaders(
      field(routeConfig, 'internal_only_headers'),
      `${path}.typed_config.route_config.internal_only_headers`,
    )
    : [];
  const routeConfigTypedPerFilter = field(routeConfig, 'typed_per_filter_config');
  const routeConfigTypedPerFilterPath = `${path}.typed_config.route_config.typed_per_filter_config`;
  const routeConfigCorsConfig = parseCorsPerFilterConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigCsrfPerRouteConfig = parseHttpCsrfPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigFaultPerRouteConfig = parseHttpFaultPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigHeaderMutationPerRouteConfig = parseHeaderMutationPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigCompressorPerRouteConfig = parseCompressorPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigBufferPerRouteConfig = parseBufferPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigBodySizeLimitPerRouteConfig = parseBodySizeLimitPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigLocalRateLimitPerRouteConfig = parseLocalRateLimitPerFilterConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigRateLimitPerRouteConfig = parseRateLimitPerFilterConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigRbacPerRouteConfig = parseRbacPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigJsonToMetadataPerRouteConfig = parseJsonToMetadataPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigBasicAuthPerRouteConfig = parseBasicAuthPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigApiKeyAuthPerRouteConfig = parseApiKeyAuthPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigJwtAuthnPerRouteConfig = parseJwtAuthnPerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  const routeConfigOAuth2PerRouteConfig = parseOAuth2PerRouteConfig(routeConfigTypedPerFilter, routeConfigTypedPerFilterPath);
  rejectConfiguredFields(
    routeConfig,
    `${path}.typed_config.route_config`,
    ['cluster_specifier_plugins', 'route_specifiers'],
    'its route-configuration behavior',
  );
  const parsedHttpFilterChain = parseHttpFilterChain(
    field(typedConfig, 'http_filters'),
    `${path}.typed_config.http_filters`,
  );
  const accessLogs = parseHttpAccessLogs(
    field(typedConfig, 'access_log'),
    `${path}.typed_config.access_log`,
  );
  const tracing = parseHttpTracing(
    field(typedConfig, 'tracing'),
    `${path}.typed_config.tracing`,
  );
  const {
    filters: parsedHttpFilters,
    corsFilterEnabled,
    strictCheckHeaders,
    suppressEnvoyHeaders,
  } = parsedHttpFilterChain;
  const upgradeConfigs = parseUpgradeConfigs(field(typedConfig, 'upgrade_configs'), `${path}.typed_config.upgrade_configs`, 'hcm');
  const ignorePortValue = field(routeConfig, 'ignore_port_in_host_matching');
  if (ignorePortValue !== undefined && typeof ignorePortValue !== 'boolean') {
    throw new ConfigurationError(`${path}.typed_config.route_config.ignore_port_in_host_matching must be a boolean`);
  }
  const ignorePathParametersValue = field(routeConfig, 'ignore_path_parameters_in_path_matching');
  if (ignorePathParametersValue !== undefined && typeof ignorePathParametersValue !== 'boolean') {
    throw new ConfigurationError(`${path}.typed_config.route_config.ignore_path_parameters_in_path_matching must be a boolean`);
  }
  const vhostHeaderValue = field(routeConfig, 'vhost_header');
  let vhostHeader: string | undefined;
  if (vhostHeaderValue !== undefined) {
    const normalizedHeader = stringValue(vhostHeaderValue, `${path}.typed_config.route_config.vhost_header`).toLowerCase();
    if (normalizedHeader !== '' && !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(normalizedHeader)) {
      throw new ConfigurationError(`${path}.typed_config.route_config.vhost_header must be an HTTP header name`);
    }
    if (normalizedHeader !== '') vhostHeader = normalizedHeader;
  }
  const mostSpecificValue = field(routeConfig, 'most_specific_header_mutations_wins');
  if (mostSpecificValue !== undefined && typeof mostSpecificValue !== 'boolean') {
    throw new ConfigurationError(`${path}.typed_config.route_config.most_specific_header_mutations_wins must be a boolean`);
  }
  const validateClusters = booleanValue(
    field(routeConfig, 'validate_clusters'),
    `${path}.typed_config.route_config.validate_clusters`,
    routeSpecifier === 'route_config',
  );
  const maxDirectResponseBodySizeValue = field(routeConfig, 'max_direct_response_body_size_bytes');
  const maxDirectResponseBodySizeBytes = maxDirectResponseBodySizeValue === undefined
    ? defaultMaxDirectResponseBodySizeBytes
    : integer(
      maxDirectResponseBodySizeValue,
      `${path}.typed_config.route_config.max_direct_response_body_size_bytes`,
      0,
      4_294_967_295,
    );
  const globalMutations = parseHeaderMutationLayer(routeConfig, `${path}.typed_config.route_config`);
  const globalMirrorPolicies = parseRequestMirrorPolicies(
    field(routeConfig, 'request_mirror_policies'),
    `${path}.typed_config.route_config.request_mirror_policies`,
  );
  return {
    codecType: codecTypeName,
    ...(addUserAgent === undefined ? {} : { addUserAgent }),
    ...(internalAddressConfig === undefined ? {} : { internalAddressConfig }),
    allowAbsoluteUrl,
    streamIdleTimeoutMs,
    ...(maxStreamDurationMs === undefined ? {} : { maxStreamDurationMs }),
    requestHeadersTimeoutMs,
    requestTimeoutMs,
    connectionIdleTimeoutMs,
    ...(maxConnectionDurationMs === undefined ? {} : { maxConnectionDurationMs }),
    maxConnectionDurationJitterPercent,
    drainTimeoutMs,
    drainTimeoutJitterPercent,
    http1SafeMaxConnectionDuration,
    normalizePath,
    mergeSlashes,
    pathWithEscapedSlashesAction,
    stripHostPort,
    stripTrailingHostDot,
    maxRequestHeadersKb,
    ...(maxRequestHeadersKbRuntimeDefault ? { maxRequestHeadersKbRuntimeDefault: true } : {}),
    maxRequestHeadersCount,
    ...(maxRequestHeadersCountRuntimeDefault ? { maxRequestHeadersCountRuntimeDefault: true } : {}),
    headersWithUnderscoresAction,
    ...(maxRequestsPerConnection === undefined ? {} : { maxRequestsPerConnection }),
    http2ProtocolOptions,
    perConnectionBufferLimitBytes,
    strictCheckHeaders,
    statPrefix,
    corsFilterEnabled,
    httpFilters: parsedHttpFilters,
    ...(accessLogs.length === 0 ? {} : { accessLogs }),
    ...(tracing === undefined ? {} : { tracing }),
    ...(routeConfigCorsConfig === undefined ? {} : { corsConfig: routeConfigCorsConfig }),
    ...(routeConfigCsrfPerRouteConfig === undefined ? {} : { csrfPerRouteConfig: routeConfigCsrfPerRouteConfig }),
    ...(routeConfigFaultPerRouteConfig === undefined ? {} : { faultPerRouteConfig: routeConfigFaultPerRouteConfig }),
    ...(routeConfigBufferPerRouteConfig === undefined ? {} : { bufferPerRouteConfig: routeConfigBufferPerRouteConfig }),
    ...(routeConfigBodySizeLimitPerRouteConfig === undefined ? {} : { bodySizeLimitPerRouteConfig: routeConfigBodySizeLimitPerRouteConfig }),
    ...(routeConfigLocalRateLimitPerRouteConfig === undefined ? {} : { localRateLimitPerRouteConfig: routeConfigLocalRateLimitPerRouteConfig }),
    ...(routeConfigRateLimitPerRouteConfig === undefined ? {} : { rateLimitPerRouteConfig: routeConfigRateLimitPerRouteConfig }),
    ...(routeConfigRbacPerRouteConfig === undefined ? {} : { rbacPerRouteConfig: routeConfigRbacPerRouteConfig }),
    ...(routeConfigJsonToMetadataPerRouteConfig === undefined ? {} : { jsonToMetadataPerRouteConfig: routeConfigJsonToMetadataPerRouteConfig }),
    ...(routeConfigBasicAuthPerRouteConfig === undefined ? {} : { basicAuthPerRouteConfig: routeConfigBasicAuthPerRouteConfig }),
    ...(routeConfigApiKeyAuthPerRouteConfig === undefined ? {} : { apiKeyAuthPerRouteConfig: routeConfigApiKeyAuthPerRouteConfig }),
    ...(routeConfigJwtAuthnPerRouteConfig === undefined ? {} : { jwtAuthnPerRouteConfig: routeConfigJwtAuthnPerRouteConfig }),
    ...(routeConfigOAuth2PerRouteConfig === undefined ? {} : { oauth2PerRouteConfig: routeConfigOAuth2PerRouteConfig }),
    ...(routeConfigCompressorPerRouteConfig === undefined ? {} : { compressorPerRouteConfig: routeConfigCompressorPerRouteConfig }),
    ...(routeConfigHeaderMutationPerRouteConfig === undefined ? {} : { headerMutationPerRouteConfig: routeConfigHeaderMutationPerRouteConfig }),
    upgradeConfigs,
    ignorePortInHostMatching: ignorePortValue === true,
    ignorePathParametersInPathMatching: ignorePathParametersValue === true,
    ...(routeSpecifier === 'route_config' ? { internalOnlyHeaders } : {}),
    ...(vhostHeader === undefined ? {} : { vhostHeader }),
    validateClusters,
    proxy100Continue,
    via,
    appendXForwardedPort,
    useRemoteAddress,
    representIpv4RemoteAddressAsIpv4MappedIpv6,
    skipXffAppend,
    xffNumTrustedHops,
    ...(originalIpDetectionExtensions === undefined ? {} : { originalIpDetectionExtensions }),
    serverName,
    serverHeaderTransformation: serverTransformations[serverTransformationIndex],
    ...(schemeHeaderTransformation === undefined ? {} : { schemeHeaderTransformation }),
    suppressEnvoyHeaders,
    generateRequestId,
    preserveExternalRequestId,
    alwaysSetRequestIdInResponse,
    forwardClientCertDetails,
    ...(forwardClientCertMatcher === undefined ? {} : { forwardClientCertMatcher }),
    ...(setCurrentClientCertDetails === undefined ? {} : { setCurrentClientCertDetails }),
    virtualHosts: routeSpecifier === 'route_config'
      ? parseVirtualHosts(
        field(routeConfig, 'virtual_hosts'),
        `${path}.typed_config.route_config.virtual_hosts`,
        globalMutations,
        globalMirrorPolicies,
        mostSpecificValue === true,
        maxDirectResponseBodySizeBytes,
      )
      : [],
    ...(scopedRoutes === undefined ? {} : { scopedRoutes }),
    ...(rdsResourceName === undefined ? {} : { rdsResourceName, rdsInitialFetchTimeoutMs }),
  };
}

function emptyFilterChainMatch(): ListenerFilterChainMatch {
  return {
    destinationPrefixes: [],
    serverNames: [],
    applicationProtocols: [],
    directSourcePrefixes: [],
    sourceType: 'ANY',
    sourcePrefixes: [],
    sourcePorts: [],
  };
}

function parseCidrRange(value: unknown, path: string): IpPrefix {
  const range = object(value, path);
  validateProtoFields(range, path, 'cidrRange');
  const addressPrefix = requiredString(field(range, 'address_prefix'), `${path}.address_prefix`);
  const family = isIP(addressPrefix);
  if (family === 0) throw new ConfigurationError(`${path}.address_prefix must be an IPv4 or IPv6 address`);
  const prefixLength = field(range, 'prefix_len') === undefined
    ? 0
    : uintValue(field(range, 'prefix_len'), `${path}.prefix_len`, 128);
  const maximum = family === 4 ? 32 : 128;
  if (prefixLength > maximum) {
    throw new ConfigurationError(`${path}.prefix_len must be between 0 and ${maximum} for this address family`);
  }
  return { addressPrefix, prefixLength };
}

function parseCidrRanges(value: unknown, path: string): IpPrefix[] {
  if (value === undefined) return [];
  return array(value, path).map((range, index) => parseCidrRange(range, `${path}[${index}]`));
}

function parseOriginalIpDetectionExtensions(
  value: unknown,
  path: string,
): OriginalIpDetectionExtension[] | undefined {
  if (value === undefined) return undefined;
  return array(value, path).map((entry, index) => {
    const extensionPath = `${path}[${index}]`;
    const extension = object(entry, extensionPath);
    validateProtoFields(extension, extensionPath, 'typedExtensionConfig');
    const name = requiredString(field(extension, 'name'), `${extensionPath}.name`);
    const typedConfigPath = `${extensionPath}.typed_config`;
    const typedConfig = object(field(extension, 'typed_config'), typedConfigPath);
    const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
    if (name === 'envoy.http.original_ip_detection.xff') {
      if (typeof typeUrl !== 'string'
        || typeUrl.split('/').at(-1) !== 'envoy.extensions.http.original_ip_detection.xff.v3.XffConfig') {
        throw new ConfigurationError(`${typedConfigPath} must use envoy.extensions.http.original_ip_detection.xff.v3.XffConfig`);
      }
      validateProtoFields(typedConfig, typedConfigPath, 'originalIpDetectionXffConfig');
      const xffNumTrustedHops = integer(
        field(typedConfig, 'xff_num_trusted_hops') ?? 0,
        `${typedConfigPath}.xff_num_trusted_hops`,
        0,
        4_294_967_295,
      );
      const trustedCidrsValue = field(typedConfig, 'xff_trusted_cidrs');
      let xffTrustedCidrs: IpPrefix[] | undefined;
      if (trustedCidrsValue !== undefined) {
        const trustedCidrsPath = `${typedConfigPath}.xff_trusted_cidrs`;
        const trustedCidrs = object(trustedCidrsValue, trustedCidrsPath);
        validateProtoFields(trustedCidrs, trustedCidrsPath, 'xffTrustedCidrs');
        xffTrustedCidrs = parseCidrRanges(
          field(trustedCidrs, 'cidrs'),
          `${trustedCidrsPath}.cidrs`,
        );
        if (xffNumTrustedHops > 0) {
          throw new ConfigurationError(`${typedConfigPath} cannot set both xff_num_trusted_hops and xff_trusted_cidrs`);
        }
      }
      const skipXffAppendValue = field(typedConfig, 'skip_xff_append');
      return {
        kind: 'xff',
        xffNumTrustedHops,
        ...(xffTrustedCidrs === undefined ? {} : { xffTrustedCidrs }),
        skipXffAppend: skipXffAppendValue === undefined
          ? true
          : parseBooleanWrapper(skipXffAppendValue, `${typedConfigPath}.skip_xff_append`),
      };
    }
    if (name === 'envoy.http.original_ip_detection.custom_header') {
      if (typeof typeUrl !== 'string'
        || typeUrl.split('/').at(-1) !== 'envoy.extensions.http.original_ip_detection.custom_header.v3.CustomHeaderConfig') {
        throw new ConfigurationError(`${typedConfigPath} must use envoy.extensions.http.original_ip_detection.custom_header.v3.CustomHeaderConfig`);
      }
      validateProtoFields(typedConfig, typedConfigPath, 'originalIpDetectionCustomHeaderConfig');
      const headerName = requiredString(field(typedConfig, 'header_name'), `${typedConfigPath}.header_name`).toLowerCase();
      if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(headerName)) {
        throw new ConfigurationError(`${typedConfigPath}.header_name must be an HTTP header name`);
      }
      const allowTrustedValue = field(typedConfig, 'allow_extension_to_set_address_as_trusted');
      const rejectValue = field(typedConfig, 'reject_with_status');
      let rejectWithStatus: number | undefined;
      if (rejectValue !== undefined) {
        const rejectPath = `${typedConfigPath}.reject_with_status`;
        const reject = object(rejectValue, rejectPath);
        validateProtoFields(reject, rejectPath, 'httpStatus');
        const codeValue = field(reject, 'code') ?? 0;
        const code = typeof codeValue === 'string'
          ? httpStatusNames[codeValue]
          : integer(codeValue, `${rejectPath}.code`, 0, 599);
        if (code === undefined || !httpStatusCodes.has(code)) {
          throw new ConfigurationError(`${rejectPath}.code must be a defined Envoy HTTP status code`);
        }
        rejectWithStatus = code < 400 || code > 511 ? 403 : code;
      }
      return {
        kind: 'custom_header',
        headerName,
        allowExtensionToSetAddressAsTrusted: booleanValue(
          allowTrustedValue,
          `${typedConfigPath}.allow_extension_to_set_address_as_trusted`,
          false,
        ),
        ...(rejectWithStatus === undefined ? {} : { rejectWithStatus }),
      };
    }
    throw new ConfigurationError(`${extensionPath}.name uses an unsupported original IP detection extension`);
  });
}

function parseFilterChainMatch(value: unknown, path: string): ListenerFilterChainMatch {
  const match = object(value, path);
  validateProtoFields(match, path, 'filterChainMatch');
  rejectConfiguredFields(match, path, ['address_suffix', 'suffix_len'], 'suffix-based address matching');
  const destinationPortValue = field(match, 'destination_port');
  let sourceType: FilterChainSourceType = 'ANY';
  const configuredSourceType = field(match, 'source_type');
  const sourceTypes = ['ANY', 'SAME_IP_OR_LOOPBACK', 'EXTERNAL'] as const;
  if (typeof configuredSourceType === 'number') {
    sourceType = sourceTypes[integer(configuredSourceType, `${path}.source_type`, 0, sourceTypes.length - 1)];
  } else if (configuredSourceType !== undefined) {
    const sourceTypeIndex = sourceTypes.indexOf(stringValue(configuredSourceType, `${path}.source_type`) as (typeof sourceTypes)[number]);
    if (sourceTypeIndex === -1) throw new ConfigurationError(`${path}.source_type must be ANY, SAME_IP_OR_LOOPBACK, or EXTERNAL`);
    sourceType = sourceTypes[sourceTypeIndex];
  }
  const serverNames = field(match, 'server_names') === undefined
    ? []
    : array(field(match, 'server_names'), `${path}.server_names`).map((value, index) => {
      const name = stringValue(value, `${path}.server_names[${index}]`).toLowerCase();
      const wildcard = name.startsWith('*.');
      if (name.length === 0 || name === '*' || (name.includes('*') && (!wildcard || name.indexOf('*', 1) !== -1))) {
        throw new ConfigurationError(`${path}.server_names[${index}] must be an exact name or a complete leftmost wildcard`);
      }
      return name;
    });
  const transportProtocolValue = field(match, 'transport_protocol');
  const transportProtocol = transportProtocolValue === undefined
    ? undefined
    : stringValue(transportProtocolValue, `${path}.transport_protocol`);
  if (transportProtocol !== undefined && transportProtocol !== '' && transportProtocol !== 'tls' && transportProtocol !== 'raw_buffer') {
    throw new ConfigurationError(`${path}.transport_protocol supports tls and raw_buffer listener inspection`);
  }
  const applicationProtocols = field(match, 'application_protocols') === undefined
    ? []
    : array(field(match, 'application_protocols'), `${path}.application_protocols`).map((protocol, index) =>
      requiredString(protocol, `${path}.application_protocols[${index}]`),
    );
  const sourcePorts = field(match, 'source_ports') === undefined
    ? []
    : array(field(match, 'source_ports'), `${path}.source_ports`).map((port, index) =>
      integer(port, `${path}.source_ports[${index}]`, 1, 65_535),
    );
  if (new Set(sourcePorts).size !== sourcePorts.length) {
    throw new ConfigurationError(`${path}.source_ports cannot contain duplicates`);
  }
  return {
    ...(destinationPortValue === undefined ? {} : {
      destinationPort: (() => {
        const port = uintValue(destinationPortValue, `${path}.destination_port`, 65_535);
        if (port === 0) throw new ConfigurationError(`${path}.destination_port must be greater than zero`);
        return port;
      })(),
    }),
    destinationPrefixes: parseCidrRanges(field(match, 'prefix_ranges'), `${path}.prefix_ranges`),
    serverNames,
    ...(transportProtocol === undefined || transportProtocol === '' ? {} : { transportProtocol }),
    applicationProtocols,
    directSourcePrefixes: parseCidrRanges(field(match, 'direct_source_prefix_ranges'), `${path}.direct_source_prefix_ranges`),
    sourceType,
    sourcePrefixes: parseCidrRanges(field(match, 'source_prefix_ranges'), `${path}.source_prefix_ranges`),
    sourcePorts,
  };
}

function parseTlsInspector(value: unknown, path: string): TlsInspectorConfig | undefined {
  if (value === undefined) return undefined;
  const listenerFilters = array(value, path);
  if (listenerFilters.length === 0) return undefined;
  let tlsInspector: TlsInspectorConfig | undefined;
  for (let index = 0; index < listenerFilters.length; index += 1) {
    const filterPath = `${path}[${index}]`;
    const listenerFilter = object(listenerFilters[index], filterPath);
    validateProtoFields(listenerFilter, filterPath, 'listenerFilter');
    const filterName = field(listenerFilter, 'name');
    const configType = oneof(listenerFilter, filterPath, ['config', 'config_discovery', 'typed_config']);
    if (configType === 'config_discovery') {
      throw new ConfigurationError(`${filterPath}.config_discovery requires extension discovery`);
    }
    if (configType === 'config') {
      throw new ConfigurationError(`${filterPath}.config requires typed listener-filter configuration`);
    }
    const typedPath = `${filterPath}.typed_config`;
    const typed = object(field(listenerFilter, 'typed_config'), typedPath);
    const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
    if (filterName === 'envoy.filters.listener.proxy_protocol'
      && typeof typeUrl === 'string'
      && typeUrl.split('/').at(-1) === 'envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol') {
      continue;
    }
    if (filterName !== 'envoy.filters.listener.tls_inspector'
      || typeof typeUrl !== 'string'
      || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector') {
      throw new ConfigurationError(`${filterPath} must identify the TLS inspector listener filter`);
    }
    if (tlsInspector !== undefined) throw new ConfigurationError(`${path} can contain one TLS inspector`);
    validateProtoFields(typed, typedPath, 'tlsInspector');
    for (const name of ['enable_ja3_fingerprinting', 'enable_ja4_fingerprinting'] as const) {
      if (booleanValue(field(typed, name), `${typedPath}.${name}`, false)) {
        throw new ConfigurationError(`${typedPath}.${name} requires TLS fingerprint state`);
      }
    }
    if (field(typed, 'initial_read_buffer_size') !== undefined) {
      uintValue(field(typed, 'initial_read_buffer_size'), `${typedPath}.initial_read_buffer_size`, 65_536);
      if (uintValue(field(typed, 'initial_read_buffer_size'), `${typedPath}.initial_read_buffer_size`, 65_536) < 256) {
        throw new ConfigurationError(`${typedPath}.initial_read_buffer_size must be at least 256`);
      }
    }
    const maxClientHelloSize = field(typed, 'max_client_hello_size') === undefined
      ? 16_384
      : uintValue(field(typed, 'max_client_hello_size'), `${typedPath}.max_client_hello_size`, 16_384);
    if (maxClientHelloSize < 256) throw new ConfigurationError(`${typedPath}.max_client_hello_size must be at least 256`);
    tlsInspector = {
      maxClientHelloSize,
      closeConnectionOnClientHelloParsingErrors: booleanValue(
        field(typed, 'close_connection_on_client_hello_parsing_errors'),
        `${typedPath}.close_connection_on_client_hello_parsing_errors`,
        false,
      ),
    };
  }
  return tlsInspector;
}

function parseProxyProtocolListenerFilter(value: unknown, path: string): ProxyProtocolListenerFilterConfig | undefined {
  if (value === undefined) return undefined;
  const listenerFilters = array(value, path);
  let result: ProxyProtocolListenerFilterConfig | undefined;
  for (let index = 0; index < listenerFilters.length; index += 1) {
    const filterPath = `${path}[${index}]`;
    const listenerFilter = object(listenerFilters[index], filterPath);
    validateProtoFields(listenerFilter, filterPath, 'listenerFilter');
    const filterName = field(listenerFilter, 'name');
    const configType = oneof(listenerFilter, filterPath, ['config', 'config_discovery', 'typed_config']);
    if (configType === 'config_discovery') {
      throw new ConfigurationError(`${filterPath}.config_discovery requires extension discovery`);
    }
    if (configType === 'config') {
      throw new ConfigurationError(`${filterPath}.config requires typed listener-filter configuration`);
    }
    const typedPath = `${filterPath}.typed_config`;
    const typed = object(field(listenerFilter, 'typed_config'), typedPath);
    const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
    if (filterName !== 'envoy.filters.listener.proxy_protocol'
      || typeof typeUrl !== 'string'
      || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol') {
      continue;
    }
    if (result !== undefined) throw new ConfigurationError(`${path} can contain one PROXY protocol listener filter`);
    validateProtoFields(typed, typedPath, 'listenerProxyProtocol');
    const rulesValue = field(typed, 'rules');
    if (rulesValue !== undefined && array(rulesValue, `${typedPath}.rules`).length > 0) {
      throw new ConfigurationError(`${typedPath}.rules requires listener PROXY protocol metadata rules`);
    }
    if (field(typed, 'stat_prefix') !== undefined) {
      const statPrefix = stringValue(field(typed, 'stat_prefix'), `${typedPath}.stat_prefix`);
      if (statPrefix.length > 0) throw new ConfigurationError(`${typedPath}.stat_prefix requires listener PROXY protocol statistics`);
    }
    const disallowedVersionsValue = field(typed, 'disallowed_versions');
    const disallowedVersions: Array<'V1' | 'V2'> = disallowedVersionsValue === undefined
      ? []
      : array(disallowedVersionsValue, `${typedPath}.disallowed_versions`).map((version, versionIndex) => {
        const versionPath = `${typedPath}.disallowed_versions[${versionIndex}]`;
        const versionIndexValue = typeof version === 'number'
          ? integer(version, versionPath, 0, 1)
          : version === 'V1' ? 0 : version === 'V2' ? 1 : -1;
        if (versionIndexValue < 0) throw new ConfigurationError(`${versionPath} must be V1 or V2`);
        return versionIndexValue === 0 ? 'V1' : 'V2';
      });
    if (new Set(disallowedVersions).size !== disallowedVersions.length) {
      throw new ConfigurationError(`${typedPath}.disallowed_versions cannot contain duplicates`);
    }
    if (disallowedVersions.length === 2) {
      throw new ConfigurationError(`${typedPath}.disallowed_versions must allow at least one PROXY protocol version`);
    }
    const tlvLocation = field(typed, 'tlv_location');
    if (tlvLocation !== undefined) {
      const locationIndex = typeof tlvLocation === 'number'
        ? integer(tlvLocation, `${typedPath}.tlv_location`, 0, 1)
        : tlvLocation === 'DYNAMIC_METADATA' ? 0 : tlvLocation === 'FILTER_STATE' ? 1 : -1;
      if (locationIndex < 0) throw new ConfigurationError(`${typedPath}.tlv_location must be DYNAMIC_METADATA or FILTER_STATE`);
    }
    const passThroughTlvs = parseProxyProtocolPassThroughTlvs(
      field(typed, 'pass_through_tlvs'),
      `${typedPath}.pass_through_tlvs`,
    );
    result = {
      allowRequestsWithoutProxyProtocol: booleanValue(
        field(typed, 'allow_requests_without_proxy_protocol'),
        `${typedPath}.allow_requests_without_proxy_protocol`,
        false,
      ),
      disallowedVersions,
      ...(passThroughTlvs === undefined ? {} : { passThroughTlvs }),
    };
  }
  return result;
}

function parseTcpProxyHashPolicy(value: unknown, path: string): TcpProxyHashPolicy | undefined {
  if (value === undefined) return undefined;
  const policies = array(value, path);
  if (policies.length === 0) return undefined;
  if (policies.length > 1) {
    throw new ConfigurationError(`${path} supports one TCP proxy hash policy`);
  }
  const policy = object(policies[0], `${path}[0]`);
  const policyPath = `${path}[0]`;
  validateProtoFields(policy, policyPath, 'tcpProxyHashPolicy');
  const selected = oneof(policy, policyPath, ['source_ip', 'filter_state']);
  if (selected === 'source_ip') {
    const sourceIp = object(field(policy, selected), `${policyPath}.source_ip`);
    validateProtoFields(sourceIp, `${policyPath}.source_ip`, 'empty');
    return { kind: 'source_ip' };
  }
  const filterState = object(field(policy, selected), `${policyPath}.filter_state`);
  validateProtoFields(filterState, `${policyPath}.filter_state`, 'tcpProxyHashFilterState');
  return {
    kind: 'filter_state',
    key: requiredString(field(filterState, 'key'), `${policyPath}.filter_state.key`),
  };
}

function parseTcpProxyTlvs(value: unknown, path: string): ProxyProtocolTlvConfig[] | undefined {
  if (value === undefined) return undefined;
  const tlvs = array(value, path).map((entryValue, index) => {
    const entryPath = `${path}[${index}]`;
    return parseProxyProtocolTlvEntry(entryValue, entryPath);
  });
  return tlvs.length === 0 ? undefined : tlvs;
}

function parseTcpProxyTlvMergePolicy(value: unknown, path: string): TcpProxyTlvMergePolicy | undefined {
  if (value === undefined) return undefined;
  const policies: readonly TcpProxyTlvMergePolicy[] = [
    'ADD_IF_ABSENT',
    'OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD',
    'APPEND_IF_EXISTS_OR_ADD',
  ];
  const index = typeof value === 'number'
    ? integer(value, path, 0, policies.length - 1)
    : policies.indexOf(value as TcpProxyTlvMergePolicy);
  if (index < 0 || index >= policies.length) {
    throw new ConfigurationError(`${path} must be ADD_IF_ABSENT, OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD, or APPEND_IF_EXISTS_OR_ADD`);
  }
  const policy = policies[index];
  return policy === 'ADD_IF_ABSENT' ? undefined : policy;
}

function parseUdpSocketConfig(value: unknown, path: string): number {
  if (value === undefined) return 1_500;
  const config = object(value, path);
  validateProtoFields(config, path, 'udpSocketConfig');
  const maximumSizeValue = field(config, 'max_rx_datagram_size');
  const maximumSize = maximumSizeValue === undefined
    ? 1_500
    : integer(parseUInt32Wrapper(maximumSizeValue, `${path}.max_rx_datagram_size`), `${path}.max_rx_datagram_size`, 1, 65_535);
  const preferGroValue = field(config, 'prefer_gro');
  if (preferGroValue !== undefined) parseBooleanWrapper(preferGroValue, `${path}.prefer_gro`);
  return maximumSize;
}

function parseUdpMatcherInput(value: unknown, path: string): UdpMatcherInput {
  const input = object(value, path);
  validateProtoFields(input, path, 'typedExtensionConfig');
  const name = requiredString(field(input, 'name'), `${path}.name`);
  const typedPath = `${path}.typed_config`;
  const typed = object(field(input, 'typed_config'), typedPath);
  const typeUrlValue = field(typed, '@type') ?? field(typed, 'type_url');
  const typeUrl = requiredString(typeUrlValue, `${typedPath}.@type`);
  const typeName = typeUrl.split('/').at(-1);
  const networkInputTypes: Record<string, { kind: UdpMatcherInput; typeName: string }> = {
    'envoy.matching.inputs.source_ip': { kind: 'source_ip', typeName: 'SourceIPInput' },
    'envoy.matching.inputs.source_port': { kind: 'source_port', typeName: 'SourcePortInput' },
    'envoy.matching.inputs.destination_ip': { kind: 'destination_ip', typeName: 'DestinationIPInput' },
    'envoy.matching.inputs.destination_port': { kind: 'destination_port', typeName: 'DestinationPortInput' },
    'envoy.matching.inputs.direct_source_ip': { kind: 'direct_source_ip', typeName: 'DirectSourceIPInput' },
    'envoy.matching.inputs.source_type': { kind: 'source_type', typeName: 'SourceTypeInput' },
    'envoy.matching.inputs.transport_protocol': { kind: 'transport_protocol', typeName: 'TransportProtocolInput' },
    'envoy.matching.inputs.application_protocol': { kind: 'application_protocol', typeName: 'ApplicationProtocolInput' },
    'envoy.matching.inputs.server_name': { kind: 'server_name', typeName: 'ServerNameInput' },
    'envoy.matching.inputs.network_namespace': { kind: 'network_namespace', typeName: 'NetworkNamespaceInput' },
  };
  const networkInput = networkInputTypes[name];
  if (networkInput !== undefined) {
    const expectedTypeName = `envoy.extensions.matching.common_inputs.network.v3.${networkInput.typeName}`;
    if (typeName !== expectedTypeName) {
      throw new ConfigurationError(`${typedPath} must identify ${expectedTypeName}`);
    }
    validateProtoFields(typed, typedPath, 'udpMatcherEmptyInput');
    return networkInput.kind;
  }
  if (name === 'envoy.matching.inputs.filter_state') {
    if (typeName !== 'envoy.extensions.matching.common_inputs.network.v3.FilterStateInput') {
      throw new ConfigurationError(`${typedPath} must identify FilterStateInput`);
    }
    validateProtoFields(typed, typedPath, 'udpMatcherFilterStateInput');
    return {
      kind: 'filter_state',
      key: requiredString(field(typed, 'key'), `${typedPath}.key`),
      ...(field(typed, 'field') === undefined ? {} : { field: requiredString(field(typed, 'field'), `${typedPath}.field`) }),
    };
  }
  if (name === 'envoy.matching.inputs.dynamic_metadata') {
    if (typeName !== 'envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput') {
      throw new ConfigurationError(`${typedPath} must identify DynamicMetadataInput`);
    }
    validateProtoFields(typed, typedPath, 'udpMatcherDynamicMetadataInput');
    const path = array(field(typed, 'path'), `${typedPath}.path`)
      .map((segment, index) => parseMetadataPathSegment(
        segment,
        `${typedPath}.path[${index}]`,
        'udpMatcherMetadataPathSegment',
      ));
    if (path.length === 0) throw new ConfigurationError(`${typedPath}.path must contain at least one segment`);
    return { kind: 'dynamic_metadata', filter: requiredString(field(typed, 'filter'), `${typedPath}.filter`), path };
  }
  throw new ConfigurationError(`${path}.name uses an unsupported UDP matcher input ${name}`);
}

function parseUdpMatcherAction(value: unknown, path: string): { cluster: string } {
  const action = object(value, path);
  validateProtoFields(action, path, 'typedExtensionConfig');
  if (field(action, 'name') !== 'route') throw new ConfigurationError(`${path}.name must be route`);
  const typedPath = `${path}.typed_config`;
  const typed = object(field(action, 'typed_config'), typedPath);
  const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.udp.udp_proxy.v3.Route') {
    throw new ConfigurationError(`${typedPath} must identify envoy.extensions.filters.udp.udp_proxy.v3.Route`);
  }
  validateProtoFields(typed, typedPath, 'udpMatcherRoute');
  return { cluster: requiredString(field(typed, 'cluster'), `${typedPath}.cluster`) };
}

function parseUdpMatcherOnMatch(value: unknown, path: string): UdpMatcherOnMatch {
  const onMatch = object(value, path);
  validateProtoFields(onMatch, path, 'udpMatcherOnMatch');
  const selected = oneof(onMatch, path, ['matcher', 'action']);
  const keepMatching = booleanValue(field(onMatch, 'keep_matching'), `${path}.keep_matching`, false);
  if (selected === 'action') {
    return { kind: 'route', ...parseUdpMatcherAction(field(onMatch, selected), `${path}.action`), keepMatching };
  }
  return {
    kind: 'matcher',
    matcher: parseUdpMatcher(field(onMatch, selected), `${path}.matcher`),
    keepMatching,
  };
}

function parseUdpMatcher(value: unknown, path: string): UdpMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'udpMatcher');
  if (matcher.matcher_list === undefined && matcher.matcher_tree === undefined) {
    throw new ConfigurationError(`${path} matcher requires UDP matcher routing`);
  }
  const selected = oneof(matcher, path, ['matcher_list', 'matcher_tree']);
  const onNoMatchValue = field(matcher, 'on_no_match');
  const onNoMatch = onNoMatchValue === undefined
    ? undefined
    : parseUdpMatcherOnMatch(onNoMatchValue, `${path}.on_no_match`);
  if (selected === 'matcher_tree') {
    const treePath = `${path}.matcher_tree`;
    const tree = object(field(matcher, selected), treePath);
    validateProtoFields(tree, treePath, 'udpMatcherTree');
    const matchType = oneof(tree, treePath, ['exact_match_map', 'prefix_match_map', 'custom_match']);
    if (matchType === 'custom_match') {
      throw new ConfigurationError(`${treePath}.custom_match requires its matching extension`);
    }
    const mapPath = `${treePath}.${matchType}`;
    const matchMap = object(field(tree, matchType), mapPath);
    validateProtoFields(matchMap, mapPath, 'udpMatcherMatchMap');
    const entries = object(field(matchMap, 'map'), `${mapPath}.map`);
    const matches = new Map<string, UdpMatcherOnMatch>();
    for (const [key, entry] of Object.entries(entries)) {
      matches.set(key, parseUdpMatcherOnMatch(entry, `${mapPath}.map.${key}`));
    }
    if (matches.size === 0) throw new ConfigurationError(`${mapPath}.map must contain at least one entry`);
    return {
      kind: 'tree',
      input: parseUdpMatcherInput(field(tree, 'input'), `${treePath}.input`),
      matchType: matchType === 'exact_match_map' ? 'exact' : 'prefix',
      matches,
      ...(onNoMatch === undefined ? {} : { onNoMatch }),
    };
  }

  const listPath = `${path}.matcher_list`;
  const list = object(field(matcher, selected), listPath);
  validateProtoFields(list, listPath, 'udpMatcherList');
  const matchers = array(field(list, 'matchers'), `${listPath}.matchers`).map((entry, index) => {
    const fieldPath = `${listPath}.matchers[${index}]`;
    const fieldMatcher = object(entry, fieldPath);
    validateProtoFields(fieldMatcher, fieldPath, 'udpMatcherField');
    return {
      predicate: parseUdpMatcherPredicate(field(fieldMatcher, 'predicate'), `${fieldPath}.predicate`),
      onMatch: parseUdpMatcherOnMatch(field(fieldMatcher, 'on_match'), `${fieldPath}.on_match`),
    };
  });
  if (matchers.length === 0) throw new ConfigurationError(`${listPath}.matchers must contain at least one matcher`);
  return { kind: 'list', matchers, ...(onNoMatch === undefined ? {} : { onNoMatch }) };
}

function parseUdpMatcherPredicate(value: unknown, path: string): UdpMatcherPredicate {
  const predicate = object(value, path);
  validateProtoFields(predicate, path, 'udpMatcherPredicate');
  const selected = oneof(predicate, path, ['single_predicate', 'or_matcher', 'and_matcher', 'not_matcher']);
  if (selected === 'single_predicate') {
    const singlePath = `${path}.single_predicate`;
    const single = object(field(predicate, selected), singlePath);
    validateProtoFields(single, singlePath, 'udpMatcherSinglePredicate');
    const matchType = oneof(single, singlePath, ['value_match', 'custom_match']);
    if (matchType === 'custom_match') {
      throw new ConfigurationError(`${singlePath}.custom_match requires its matching extension`);
    }
    return {
      kind: 'single',
      input: parseUdpMatcherInput(field(single, 'input'), `${singlePath}.input`),
      matcher: parseStringMatcher(field(single, 'value_match'), `${singlePath}.value_match`),
    };
  }
  if (selected === 'not_matcher') {
    return {
      kind: 'not',
      predicate: parseUdpMatcherPredicate(field(predicate, selected), `${path}.not_matcher`),
    };
  }
  const listPath = `${path}.${selected}`;
  const list = object(field(predicate, selected), listPath);
  validateProtoFields(list, listPath, 'udpMatcherPredicateList');
  const predicates = array(field(list, 'predicate'), `${listPath}.predicate`)
    .map((entry, index) => parseUdpMatcherPredicate(entry, `${listPath}.predicate[${index}]`));
  if (predicates.length < 2) throw new ConfigurationError(`${listPath}.predicate must contain at least two predicates`);
  return { kind: selected === 'or_matcher' ? 'or' : 'and', predicates };
}

export function parseUdpSessionFilter(value: unknown, path: string): UdpSessionFilterConfig {
  const filter = object(value, path);
  validateProtoFields(filter, path, 'udpSessionFilter');
  const name = requiredString(field(filter, 'name'), `${path}.name`);
  if (![
    'envoy.filters.udp.session.http_capsule',
    'envoy.filters.udp.session.ext_authz',
    'envoy.filters.udp.session.dynamic_forward_proxy',
    'envoy.typescript.filters.udp.session.set_filter_state',
  ].includes(name)) {
    throw new ConfigurationError(`${path}.name uses an unsupported UDP session filter ${name}`);
  }
  const configType = oneof(filter, path, ['typed_config', 'config_discovery']);
  if (configType === 'config_discovery') {
    const discoveryPath = `${path}.config_discovery`;
    const discovery = object(field(filter, configType), discoveryPath);
    validateProtoFields(discovery, discoveryPath, 'extensionConfigSource');
    const configSourcePath = `${discoveryPath}.config_source`;
    const initialFetchTimeoutMs = parseAdsConfigSourceInitialFetchTimeout(
      field(discovery, 'config_source'),
      configSourcePath,
    );
    const typeUrls = array(field(discovery, 'type_urls'), `${discoveryPath}.type_urls`)
      .map((typeUrl, index) => requiredString(typeUrl, `${discoveryPath}.type_urls[${index}]`));
    if (typeUrls.length === 0 || typeUrls.some((typeUrl) => typeUrl.length === 0)) {
      throw new ConfigurationError(`${discoveryPath}.type_urls must contain at least one non-empty type URL`);
    }
    if (new Set(typeUrls).size !== typeUrls.length) {
      throw new ConfigurationError(`${discoveryPath}.type_urls must not contain duplicates`);
    }
    const expectedTypeUrlByName: Record<string, string> = {
      'envoy.filters.udp.session.http_capsule': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.http_capsule.v3.FilterConfig',
      'envoy.filters.udp.session.ext_authz': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig',
      'envoy.filters.udp.session.dynamic_forward_proxy': 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.dynamic_forward_proxy.v3.FilterConfig',
      'envoy.typescript.filters.udp.session.set_filter_state': 'type.googleapis.com/envoy.typescript.extensions.filters.udp.session.set_filter_state.v1.Config',
    };
    const expectedTypeUrl = expectedTypeUrlByName[name]!;
    if (!typeUrls.includes(expectedTypeUrl)) {
      throw new ConfigurationError(`${discoveryPath}.type_urls must include ${expectedTypeUrl}`);
    }
    if (typeUrls.some((typeUrl) => typeUrl !== expectedTypeUrl)) {
      throw new ConfigurationError(`${discoveryPath}.type_urls contains an unsupported UDP session-filter type URL`);
    }
    const defaultConfigValue = field(discovery, 'default_config');
    let defaultConfig: StaticUdpSessionFilterConfig | undefined;
    if (defaultConfigValue !== undefined) {
      const defaultPath = `${discoveryPath}.default_config`;
      const parsedDefault = parseUdpSessionFilter({ name, typed_config: defaultConfigValue }, defaultPath);
      if (parsedDefault.kind === 'discovery') {
        throw new ConfigurationError(`${defaultPath} must contain a static UDP session-filter config`);
      }
      defaultConfig = parsedDefault;
      const defaultTypeUrl = field(object(defaultConfigValue, defaultPath), '@type')
        ?? field(object(defaultConfigValue, defaultPath), 'type_url');
      if (typeof defaultTypeUrl !== 'string' || !typeUrls.includes(defaultTypeUrl)) {
        throw new ConfigurationError(`${defaultPath} type URL must be allowed by ${discoveryPath}.type_urls`);
      }
    }
    const applyDefaultConfigWithoutWarming = booleanValue(
      field(discovery, 'apply_default_config_without_warming'),
      `${discoveryPath}.apply_default_config_without_warming`,
      false,
    );
    if (applyDefaultConfigWithoutWarming && defaultConfig === undefined) {
      throw new ConfigurationError(`${discoveryPath}.apply_default_config_without_warming requires default_config`);
    }
    return {
      kind: 'discovery',
      resourceName: name,
      typeUrls,
      initialFetchTimeoutMs,
      applyDefaultConfigWithoutWarming,
      ...(defaultConfig === undefined ? {} : { defaultConfig }),
    };
  }
  const typedPath = `${path}.typed_config`;
  const typed = object(field(filter, configType), typedPath);
  const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
  if (name === 'envoy.filters.udp.session.http_capsule') {
    if (typeof typeUrl !== 'string'
      || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.udp.udp_proxy.session.http_capsule.v3.FilterConfig') {
      throw new ConfigurationError(`${typedPath} must identify the HTTP capsule UDP session-filter configuration`);
    }
    validateProtoFields(typed, typedPath, 'udpHttpCapsuleFilterConfig');
    return { kind: 'http_capsule' };
  }
  if (name === 'envoy.filters.udp.session.dynamic_forward_proxy') {
    if (typeof typeUrl !== 'string'
      || typeUrl !== 'type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.dynamic_forward_proxy.v3.FilterConfig') {
      throw new ConfigurationError(`${typedPath} must identify the UDP dynamic forward proxy filter configuration`);
    }
    validateProtoFields(typed, typedPath, 'udpDynamicForwardProxyFilterConfig');
    const statPrefix = requiredString(field(typed, 'stat_prefix'), `${typedPath}.stat_prefix`);
    if (statPrefix === '') throw new ConfigurationError(`${typedPath}.stat_prefix must be non-empty`);
    const dnsCacheConfig = parseDynamicForwardProxyDnsCacheConfig(
      field(typed, 'dns_cache_config'),
      `${typedPath}.dns_cache_config`,
    );
    const bufferOptionsValue = field(typed, 'buffer_options');
    const bufferEnabled = bufferOptionsValue !== undefined;
    let maxBufferedDatagrams = 1_024;
    let maxBufferedBytes = 16_384;
    if (bufferOptionsValue !== undefined) {
      const bufferPath = `${typedPath}.buffer_options`;
      const bufferOptions = object(bufferOptionsValue, bufferPath);
      validateProtoFields(bufferOptions, bufferPath, 'udpDynamicForwardProxyBufferOptions');
      const maxDatagramsValue = field(bufferOptions, 'max_buffered_datagrams');
      if (maxDatagramsValue !== undefined) {
        maxBufferedDatagrams = parseUInt32Wrapper(maxDatagramsValue, `${bufferPath}.max_buffered_datagrams`);
      }
      const maxBytesValue = field(bufferOptions, 'max_buffered_bytes');
      if (maxBytesValue !== undefined) {
        const parsed = BigInt(parseUInt64Wrapper(maxBytesValue, `${bufferPath}.max_buffered_bytes`));
        maxBufferedBytes = parsed > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(parsed);
      }
    }
    return {
      kind: 'dynamic_forward_proxy',
      statPrefix,
      dnsCacheConfig,
      bufferEnabled,
      maxBufferedDatagrams,
      maxBufferedBytes,
    };
  }
  if (name === 'envoy.typescript.filters.udp.session.set_filter_state') {
    if (typeof typeUrl !== 'string'
      || typeUrl !== 'type.googleapis.com/envoy.typescript.extensions.filters.udp.session.set_filter_state.v1.Config') {
      throw new ConfigurationError(`${typedPath} must identify the UDP session filter-state producer configuration`);
    }
    validateProtoFields(typed, typedPath, 'udpSetFilterStateConfig');
    const values = array(field(typed, 'values'), `${typedPath}.values`).map((value, index) => {
      const valuePath = `${typedPath}.values[${index}]`;
      const entry = object(value, valuePath);
      validateProtoFields(entry, valuePath, 'udpSetFilterStateValue');
      const key = requiredString(field(entry, 'key'), `${valuePath}.key`);
      if (key === '') throw new ConfigurationError(`${valuePath}.key must be non-empty`);
      const valueKind = oneof(entry, valuePath, ['string_value', 'uint32_value']);
      if (valueKind === 'string_value') {
        return { key, stringValue: stringValue(field(entry, valueKind), `${valuePath}.string_value`) };
      }
      return { key, uint32Value: uintValue(field(entry, valueKind), `${valuePath}.uint32_value`, 0xffff_ffff) };
    });
    if (values.length === 0) throw new ConfigurationError(`${typedPath}.values must contain at least one entry`);
    if (new Set(values.map(({ key }) => key)).size !== values.length) {
      throw new ConfigurationError(`${typedPath}.values must not contain duplicate keys`);
    }
    return { kind: 'set_filter_state', values };
  }
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig') {
    throw new ConfigurationError(`${typedPath} must identify the UDP session external authorization configuration`);
  }
  validateProtoFields(typed, typedPath, 'udpExtAuthzFilterConfig');
  const statPrefix = requiredString(field(typed, 'stat_prefix'), `${typedPath}.stat_prefix`);
  if (statPrefix === '') throw new ConfigurationError(`${typedPath}.stat_prefix must be non-empty`);
  const service = parseExtAuthzGrpcService(field(typed, 'grpc_service'), `${typedPath}.grpc_service`);
  const bufferOptionsValue = field(typed, 'buffer_options');
  const bufferEnabled = bufferOptionsValue !== undefined;
  let maxBufferedDatagrams = 1_024;
  let maxBufferedBytes = 16_384;
  if (bufferOptionsValue !== undefined) {
    const bufferPath = `${typedPath}.buffer_options`;
    const bufferOptions = object(bufferOptionsValue, bufferPath);
    validateProtoFields(bufferOptions, bufferPath, 'udpExtAuthzBufferOptions');
    const maxDatagramsValue = field(bufferOptions, 'max_buffered_datagrams');
    if (maxDatagramsValue !== undefined) {
      maxBufferedDatagrams = parseUInt32Wrapper(maxDatagramsValue, `${bufferPath}.max_buffered_datagrams`);
    }
    const maxBytesValue = field(bufferOptions, 'max_buffered_bytes');
    if (maxBytesValue !== undefined) {
      const parsed = BigInt(parseUInt64Wrapper(maxBytesValue, `${bufferPath}.max_buffered_bytes`));
      maxBufferedBytes = parsed > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(parsed);
    }
  }
  return {
    kind: 'ext_authz',
    statPrefix,
    service,
    failureModeAllow: booleanValue(field(typed, 'failure_mode_allow'), `${typedPath}.failure_mode_allow`, false),
    bufferEnabled,
    maxBufferedDatagrams,
    maxBufferedBytes,
  };
}

function parseUdpTunnelingConfig(value: unknown, path: string): UdpTunnelingConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'udpTunnelingConfig');
  const proxyHost = requiredString(field(config, 'proxy_host'), `${path}.proxy_host`);
  const targetHost = requiredString(field(config, 'target_host'), `${path}.target_host`);
  const celFormatterCommands = new Set(['CEL', 'TYPED_CEL']);
  validateHeaderMutationFormatter(proxyHost, `${path}.proxy_host`, new Set(), false, celFormatterCommands);
  validateHeaderMutationFormatter(targetHost, `${path}.target_host`, new Set(), false, celFormatterCommands);
  const proxyPortValue = field(config, 'proxy_port');
  const proxyPort = proxyPortValue === undefined
    ? undefined
    : integer(parseUInt32Wrapper(proxyPortValue, `${path}.proxy_port`), `${path}.proxy_port`, 1, 65_535);
  const defaultTargetPort = integer(
    uintValue(field(config, 'default_target_port') ?? 0, `${path}.default_target_port`, 65_535),
    `${path}.default_target_port`,
    1,
    65_535,
  );
  const usePost = booleanValue(field(config, 'use_post'), `${path}.use_post`, false);
  const configuredPostPath = field(config, 'post_path');
  const postPath = configuredPostPath === undefined || configuredPostPath === ''
    ? '/'
    : requiredString(configuredPostPath, `${path}.post_path`);
  if (!usePost && configuredPostPath !== undefined && configuredPostPath !== '') {
    throw new ConfigurationError(`${path}.post_path requires use_post to be true`);
  }
  if (!postPath.startsWith('/')) throw new ConfigurationError(`${path}.post_path must start with '/'`);

  const retryOptionsValue = field(config, 'retry_options');
  let maxConnectAttempts = 1;
  let retryBaseIntervalMs: number | undefined;
  let retryMaxIntervalMs: number | undefined;
  if (retryOptionsValue !== undefined) {
    const retryPath = `${path}.retry_options`;
    const retryOptions = object(retryOptionsValue, retryPath);
    validateProtoFields(retryOptions, retryPath, 'udpTunnelingRetryOptions');
    const maxConnectAttemptsValue = field(retryOptions, 'max_connect_attempts');
    if (maxConnectAttemptsValue !== undefined) {
      maxConnectAttempts = parseUInt32Wrapper(maxConnectAttemptsValue, `${retryPath}.max_connect_attempts`);
      if (maxConnectAttempts === 0) {
        throw new ConfigurationError(`${retryPath}.max_connect_attempts must be greater than zero`);
      }
    }
    const backoffValue = field(retryOptions, 'backoff_options');
    if (backoffValue !== undefined) {
      const backoffPath = `${retryPath}.backoff_options`;
      const backoff = object(backoffValue, backoffPath);
      validateProtoFields(backoff, backoffPath, 'backoffStrategy');
      const baseIntervalValue = field(backoff, 'base_interval');
      if (baseIntervalValue === undefined) {
        throw new ConfigurationError(`${backoffPath}.base_interval is required`);
      }
      retryBaseIntervalMs = parseDuration(baseIntervalValue, `${backoffPath}.base_interval`, 0);
      if (retryBaseIntervalMs === 0) {
        throw new ConfigurationError(`${backoffPath}.base_interval must be greater than zero`);
      }
      retryMaxIntervalMs = parseDuration(
        field(backoff, 'max_interval'),
        `${backoffPath}.max_interval`,
        Math.min(Number.MAX_SAFE_INTEGER, retryBaseIntervalMs * 10),
      );
      if (retryMaxIntervalMs < retryBaseIntervalMs) {
        throw new ConfigurationError(`${backoffPath}.max_interval must be greater than or equal to base_interval`);
      }
    }
  }

  const bufferOptionsValue = field(config, 'buffer_options');
  const bufferEnabled = bufferOptionsValue !== undefined;
  let maxBufferedDatagrams = 1024;
  let maxBufferedBytes = 16_384;
  if (bufferOptionsValue !== undefined) {
    const bufferPath = `${path}.buffer_options`;
    const bufferOptions = object(bufferOptionsValue, bufferPath);
    validateProtoFields(bufferOptions, bufferPath, 'udpTunnelingBufferOptions');
    const maxDatagramsValue = field(bufferOptions, 'max_buffered_datagrams');
    if (maxDatagramsValue !== undefined) {
      maxBufferedDatagrams = parseUInt32Wrapper(maxDatagramsValue, `${bufferPath}.max_buffered_datagrams`);
    }
    const maxBytesValue = field(bufferOptions, 'max_buffered_bytes');
    if (maxBytesValue !== undefined) {
      const parsed = BigInt(parseUInt64Wrapper(maxBytesValue, `${bufferPath}.max_buffered_bytes`));
      maxBufferedBytes = parsed > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(parsed);
    }
  }

  const formattersValue = field(config, 'formatters');
  const genericSecretConfigs: Record<string, SdsSecretReference> = {};
  let celFormatterConfig: CelFormatterConfig = {
    enableStringConversion: false,
    enableStringConcat: false,
    enableStringFunctions: false,
  };
  const formatters = formattersValue === undefined
    ? []
    : array(formattersValue, `${path}.formatters`).map((entry, index) => {
      const formatterPath = `${path}.formatters[${index}]`;
      const formatter = object(entry, formatterPath);
      validateProtoFields(formatter, formatterPath, 'typedExtensionConfig');
      const name = requiredString(field(formatter, 'name'), `${formatterPath}.name`);
      const typedPath = `${formatterPath}.typed_config`;
      const typedConfig = object(field(formatter, 'typed_config'), typedPath);
      const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
      const definitions: Record<string, { typeUrl: string; schema: 'udpTunnelFileContentFormatterConfig' | 'udpTunnelReqWithoutQueryFormatterConfig' | 'udpTunnelMetadataFormatterConfig' | 'udpTunnelGenericSecretFormatterConfig' | 'udpTunnelCelFormatterConfig' }> = {
        'envoy.formatter.cel': {
          typeUrl: 'type.googleapis.com/envoy.extensions.formatter.cel.v3.Cel',
          schema: 'udpTunnelCelFormatterConfig',
        },
        'envoy.formatter.file_content': {
          typeUrl: 'type.googleapis.com/envoy.extensions.formatter.file_content.v3.FileContent',
          schema: 'udpTunnelFileContentFormatterConfig',
        },
        'envoy.formatter.req_without_query': {
          typeUrl: 'type.googleapis.com/envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery',
          schema: 'udpTunnelReqWithoutQueryFormatterConfig',
        },
        'envoy.formatter.metadata': {
          typeUrl: 'type.googleapis.com/envoy.extensions.formatter.metadata.v3.Metadata',
          schema: 'udpTunnelMetadataFormatterConfig',
        },
        'envoy.formatter.generic_secret': {
          typeUrl: 'type.googleapis.com/envoy.extensions.formatter.generic_secret.v3.GenericSecret',
          schema: 'udpTunnelGenericSecretFormatterConfig',
        },
      };
      const definition = definitions[name];
      if (definition === undefined) {
        throw new ConfigurationError(`${formatterPath}.name uses an unsupported UDP tunnel formatter`);
      }
      if (typeUrl !== definition.typeUrl) {
        throw new ConfigurationError(`${typedPath} must identify ${definition.typeUrl}`);
      }
      validateProtoFields(typedConfig, typedPath, definition.schema);
      if (name === 'envoy.formatter.cel') {
        const celConfigPath = `${typedPath}.cel_config`;
        const celConfigValue = field(typedConfig, 'cel_config');
        if (celConfigValue !== undefined) {
          const celConfig = object(celConfigValue, celConfigPath);
          validateProtoFields(celConfig, celConfigPath, 'celExpressionConfig');
          celFormatterConfig = {
            enableStringConversion: booleanValue(
              field(celConfig, 'enable_string_conversion'),
              `${celConfigPath}.enable_string_conversion`,
              false,
            ),
            enableStringConcat: booleanValue(
              field(celConfig, 'enable_string_concat'),
              `${celConfigPath}.enable_string_concat`,
              false,
            ),
            enableStringFunctions: booleanValue(
              field(celConfig, 'enable_string_functions'),
              `${celConfigPath}.enable_string_functions`,
              false,
            ),
          };
        }
      } else if (name === 'envoy.formatter.generic_secret') {
        const secretConfigsPath = `${typedPath}.secret_configs`;
        const secretConfigs = object(field(typedConfig, 'secret_configs'), secretConfigsPath);
        const entries = Object.entries(secretConfigs);
        if (entries.length === 0) {
          throw new ConfigurationError(`${secretConfigsPath} must contain at least one named secret`);
        }
        for (const [lookupName, secretConfig] of entries) {
          if (Object.prototype.hasOwnProperty.call(genericSecretConfigs, lookupName)) {
            throw new ConfigurationError(`${secretConfigsPath}.${lookupName} is configured more than once`);
          }
          const reference = parseSdsSecretReference(secretConfig, `${secretConfigsPath}.${lookupName}`);
          Object.defineProperty(genericSecretConfigs, lookupName, {
            configurable: true,
            enumerable: true,
            value: reference,
            writable: true,
          });
        }
      }
      return name;
    });
  const formatterCommands = new Set<string>();
  if (formatters.includes('envoy.formatter.file_content')) formatterCommands.add('FILE_CONTENT');
  if (formatters.includes('envoy.formatter.req_without_query')) formatterCommands.add('REQ_WITHOUT_QUERY');
  if (formatters.includes('envoy.formatter.metadata')) formatterCommands.add('METADATA');
  if (formatters.includes('envoy.formatter.generic_secret')) formatterCommands.add('SECRET');
  formatterCommands.add('CEL');
  formatterCommands.add('TYPED_CEL');
  const headersToAdd = parseHeaderAdditions(
    field(config, 'headers_to_add'),
    `${path}.headers_to_add`,
    true,
    formatterCommands,
  );
  for (const [index, header] of headersToAdd.entries()) {
    for (const match of header.value.matchAll(/%SECRET\(([^()]*)\)(?::[0-9]+)?%/g)) {
      const lookupName = match[1]!;
      if (!Object.prototype.hasOwnProperty.call(genericSecretConfigs, lookupName)) {
        throw new ConfigurationError(
          `${path}.headers_to_add[${index}].header.value references SECRET lookup ${lookupName} without a matching secret_configs entry`,
        );
      }
    }
    if (header.name === 'host' || header.name.startsWith(':')) {
      throw new ConfigurationError(`${path}.headers_to_add[${index}].header.key cannot override Host or pseudo-headers`);
    }
  }
  return {
    proxyHost,
    ...(proxyPort === undefined ? {} : { proxyPort }),
    targetHost,
    defaultTargetPort,
    usePost,
    postPath,
    maxConnectAttempts,
    ...(retryBaseIntervalMs === undefined ? {} : { retryBaseIntervalMs }),
    ...(retryMaxIntervalMs === undefined ? {} : { retryMaxIntervalMs }),
    bufferEnabled,
    maxBufferedDatagrams,
    maxBufferedBytes,
    propagateResponseHeaders: booleanValue(
      field(config, 'propagate_response_headers'),
      `${path}.propagate_response_headers`,
      false,
    ),
    propagateResponseTrailers: booleanValue(
      field(config, 'propagate_response_trailers'),
      `${path}.propagate_response_trailers`,
      false,
    ),
    formatters,
    celFormatterConfig,
    genericSecretConfigs,
    headersToAdd,
  };
}

function parseUdpProxyListenerFilter(value: unknown, path: string): UdpProxyConfig {
  if (value === undefined) {
    throw new ConfigurationError(`${path} must contain one UDP proxy listener filter`);
  }
  const listenerFilters = array(value, path);
  if (listenerFilters.length !== 1) {
    throw new ConfigurationError(`${path} must contain one UDP proxy listener filter`);
  }
  const filterPath = `${path}[0]`;
  const listenerFilter = object(listenerFilters[0], filterPath);
  validateProtoFields(listenerFilter, filterPath, 'listenerFilter');
  const configType = oneof(listenerFilter, filterPath, ['config', 'config_discovery', 'typed_config']);
  if (configType !== 'typed_config') {
    throw new ConfigurationError(`${filterPath} requires a typed UDP proxy configuration`);
  }
  const typedPath = `${filterPath}.typed_config`;
  const typed = object(field(listenerFilter, 'typed_config'), typedPath);
  const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
  if (field(listenerFilter, 'name') !== 'envoy.filters.udp_listener.udp_proxy'
    || typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig') {
    throw new ConfigurationError(`${filterPath} must identify the UDP proxy listener filter`);
  }
  validateProtoFields(typed, typedPath, 'udpProxyConfig');
  requiredString(field(typed, 'stat_prefix'), `${typedPath}.stat_prefix`);
  const clusterSpecifier = oneof(typed, typedPath, ['cluster', 'matcher']);
  const cluster = clusterSpecifier === 'cluster'
    ? requiredString(field(typed, 'cluster'), `${typedPath}.cluster`)
    : undefined;
  const matcher = clusterSpecifier === 'matcher'
    ? parseUdpMatcher(field(typed, 'matcher'), `${typedPath}.matcher`)
    : undefined;
  const hashPolicyValues = typed.hash_policies === undefined
    ? []
    : array(typed.hash_policies, `${typedPath}.hash_policies`);
  if (hashPolicyValues.length > 1) {
    throw new ConfigurationError(`${typedPath}.hash_policies supports one UDP proxy hash policy`);
  }
  let hashPolicy: UdpProxyHashPolicy | undefined;
  if (hashPolicyValues.length > 0) {
    const policyPath = `${typedPath}.hash_policies[0]`;
    const policy = object(hashPolicyValues[0], policyPath);
    validateProtoFields(policy, policyPath, 'udpProxyHashPolicy');
    const selected = oneof(policy, policyPath, ['source_ip', 'key']);
    if (selected === 'source_ip') {
      if (!booleanValue(field(policy, 'source_ip'), `${policyPath}.source_ip`, false)) {
        throw new ConfigurationError(`${policyPath}.source_ip must be true`);
      }
      hashPolicy = { kind: 'source_ip' };
    } else {
      const key = requiredString(field(policy, 'key'), `${policyPath}.key`);
      if (key.length === 0) throw new ConfigurationError(`${policyPath}.key must not be empty`);
      hashPolicy = { kind: 'key', key };
    }
  }
  const originalSourceIp = booleanValue(field(typed, 'use_original_src_ip'), `${typedPath}.use_original_src_ip`, false);
  const sessionFiltersValue = field(typed, 'session_filters');
  const sessionFilters = sessionFiltersValue === undefined
    ? []
    : array(sessionFiltersValue, `${typedPath}.session_filters`).map((entry, index) =>
      parseUdpSessionFilter(entry, `${typedPath}.session_filters[${index}]`));
  const tunnelingConfigValue = field(typed, 'tunneling_config');
  const tunnelingConfig = tunnelingConfigValue === undefined
    ? undefined
    : parseUdpTunnelingConfig(tunnelingConfigValue, `${typedPath}.tunneling_config`);
  for (const name of ['proxy_access_log'] as const) {
    if (hasConfiguredValue(field(typed, name))) {
      throw new ConfigurationError(`${typedPath}.${name} requires its UDP proxy behavior`);
    }
  }
  const accessLogs = parseUdpAccessLogs(field(typed, 'access_log'), `${typedPath}.access_log`);
  const accessLogOptionsValue = field(typed, 'access_log_options');
  let accessLogFlushIntervalMs: number | undefined;
  let flushAccessLogOnTunnelConnected = false;
  if (accessLogOptionsValue !== undefined) {
    const accessLogOptionsPath = `${typedPath}.access_log_options`;
    const accessLogOptions = object(accessLogOptionsValue, accessLogOptionsPath);
    validateProtoFields(accessLogOptions, accessLogOptionsPath, 'udpAccessLogOptions');
    const flushOnTunnelConnected = booleanValue(
      field(accessLogOptions, 'flush_access_log_on_tunnel_connected'),
      `${accessLogOptionsPath}.flush_access_log_on_tunnel_connected`,
      false,
    );
    if (flushOnTunnelConnected && tunnelingConfig === undefined) {
      throw new ConfigurationError(`${accessLogOptionsPath}.flush_access_log_on_tunnel_connected requires UDP tunneling behavior`);
    }
    flushAccessLogOnTunnelConnected = flushOnTunnelConnected;
    accessLogFlushIntervalMs = parseUdpAccessLogFlushInterval(
      field(accessLogOptions, 'access_log_flush_interval'),
      `${accessLogOptionsPath}.access_log_flush_interval`,
    );
  }
  const idleTimeoutMs = parseDuration(field(typed, 'idle_timeout'), `${typedPath}.idle_timeout`, 60_000);
  const usePerPacketLoadBalancing = booleanValue(
    field(typed, 'use_per_packet_load_balancing'),
    `${typedPath}.use_per_packet_load_balancing`,
    false,
  );
  if (usePerPacketLoadBalancing && sessionFilters.length > 0) {
    throw new ConfigurationError(`${typedPath} cannot combine use_per_packet_load_balancing with session_filters`);
  }
  if (usePerPacketLoadBalancing && tunnelingConfig !== undefined) {
    throw new ConfigurationError(`${typedPath} cannot combine use_per_packet_load_balancing with tunneling_config`);
  }
  return {
    statPrefix: requiredString(field(typed, 'stat_prefix'), `${typedPath}.stat_prefix`),
    ...(cluster === undefined ? {} : { cluster }),
    ...(matcher === undefined ? {} : { matcher }),
    idleTimeoutMs,
    useOriginalSrcIp: originalSourceIp,
    usePerPacketLoadBalancing,
    flushAccessLogOnTunnelConnected,
    sessionFilters,
    ...(tunnelingConfig === undefined ? {} : { tunnelingConfig }),
    ...(accessLogs.length === 0 ? {} : { accessLogs }),
    ...(accessLogFlushIntervalMs === undefined ? {} : { accessLogFlushIntervalMs }),
    upstreamMaxRxDatagramSize: parseUdpSocketConfig(
      field(typed, 'upstream_socket_config'),
      `${typedPath}.upstream_socket_config`,
    ),
    ...(hashPolicy === undefined ? {} : { hashPolicy }),
  };
}

function parseFilterChain(
  value: unknown,
  path: string,
  name: string,
  address: NetworkAddress,
  perConnectionBufferLimitBytes: number,
  isDefault = false,
  node: XdsNodeIdentity = {},
  nodeContextParams: string[] = [],
): ProxyFilterChain {
  const filterChain = object(value, path);
  validateProtoFields(filterChain, path, 'filterChain');
  const filterChainMetadata = parseFilterMetadata(field(filterChain, 'metadata'), `${path}.metadata`);
  const filterChainMatchValue = field(filterChain, 'filter_chain_match');
  if (isDefault && filterChainMatchValue !== undefined) {
    throw new ConfigurationError(`${path}.filter_chain_match must be omitted on the default filter chain`);
  }
  const filterChainMatch = filterChainMatchValue === undefined
    ? emptyFilterChainMatch()
    : parseFilterChainMatch(filterChainMatchValue, `${path}.filter_chain_match`);
  const transportSocketValue = field(filterChain, 'transport_socket');
  const tls = transportSocketValue === undefined
    ? undefined
    : parseDownstreamTlsContext(transportSocketValue, `${path}.transport_socket`);
  rejectConfiguredFields(filterChain, path, ['name', 'use_proxy_proto'], 'its filter-chain behavior');
  rejectPresentFields(filterChain, path, ['transport_socket_connect_timeout'], 'its filter-chain behavior');
  const filters = array(field(filterChain, 'filters'), `${path}.filters`);
  const recognized: Array<{ kind: 'http' | 'tcp'; config: JsonObject; path: string }> = [];
  for (let filterIndex = 0; filterIndex < filters.length; filterIndex += 1) {
    const filterPath = `${path}.filters[${filterIndex}]`;
    const networkFilter = object(filters[filterIndex], filterPath);
    validateProtoFields(networkFilter, filterPath, 'networkFilter');
    const filterName = field(networkFilter, 'name');
    const configType = oneof(networkFilter, filterPath, ['typed_config', 'config_discovery']);
    if (configType === 'config_discovery') {
      throw new ConfigurationError(`${filterPath}.config_discovery requires extension discovery`);
    }
    const typedValue = field(networkFilter, 'typed_config');
    const typed = object(typedValue, `${filterPath}.typed_config`);
    const typeUrl = field(typed, '@type') ?? field(typed, 'type_url') ?? '';
    const typeName = typeof typeUrl === 'string' ? typeUrl.split('/').at(-1) : '';
    if (filterName === 'envoy.filters.network.http_connection_manager' && typeName === 'envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager') {
      recognized.push({ kind: 'http', config: typed, path: filterPath });
    } else if (filterName === 'envoy.filters.network.tcp_proxy' && typeName === 'envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy') {
      validateProtoFields(typed, `${filterPath}.typed_config`, 'tcpProxy');
      recognized.push({ kind: 'tcp', config: typed, path: filterPath });
    } else {
      throw new ConfigurationError(`${filterPath}.name must identify an HTTP connection manager or TCP proxy filter`);
    }
  }
  if (recognized.length !== 1) {
    throw new ConfigurationError(`${path}.filters must contain one supported network filter`);
  }
  const selected = recognized[0];
  if (selected.kind === 'http') {
    const httpConfig = parseHttpFilter(selected.config, selected.path, perConnectionBufferLimitBytes, node, nodeContextParams);
    if (hasCustomHttp2ProtocolOptions(httpConfig.http2ProtocolOptions)
      && httpConfig.codecType === 'HTTP1') {
      throw new ConfigurationError(`${selected.path}.typed_config.http2_protocol_options requires an AUTO or HTTP2 codec`);
    }
    const supportedAlpnProtocols = httpConfig.codecType === 'HTTP1'
      ? new Set(['http/1.1'])
      : httpConfig.codecType === 'HTTP2'
        ? new Set(['h2'])
        : new Set(['h2', 'http/1.1']);
    if (tls?.alpnProtocols.some((protocol) => !supportedAlpnProtocols.has(protocol))) {
      throw new ConfigurationError(`${path}.transport_socket ALPN protocols must be supported by the configured HTTP connection manager codec`);
    }
    return {
      name,
      address,
      mode: 'http',
      ...(tls === undefined ? {} : { tls }),
      filterChainMatch,
      ...(filterChainMetadata === undefined ? {} : { filterChainMetadata }),
      ...httpConfig,
    };
  }
  requiredString(field(selected.config, 'stat_prefix'), `${selected.path}.typed_config.stat_prefix`);
  const tcpClusterSpecifier = oneof(selected.config, `${selected.path}.typed_config`, ['cluster', 'weighted_clusters']);
  if (tcpClusterSpecifier !== 'cluster') {
    throw new ConfigurationError(`${selected.path}.typed_config.weighted_clusters requires weighted cluster routing`);
  }
  for (const unsupported of ['on_demand', 'idle_timeout', 'downstream_idle_timeout', 'upstream_idle_timeout', 'access_log', 'max_connect_attempts', 'backoff_options', 'tunneling_config', 'max_downstream_connection_duration', 'max_downstream_connection_duration_jitter_percentage', 'access_log_flush_interval', 'flush_access_log_on_connected', 'access_log_options', 'check_drain_close', 'clusters', 'max_early_data_bytes', 'upstream_connect_mode']) {
    if (hasConfiguredValue(field(selected.config, unsupported))) {
      throw new ConfigurationError(`${selected.path}.typed_config.${unsupported} requires its TCP proxy behavior`);
    }
  }
  const hashPolicy = parseTcpProxyHashPolicy(
    field(selected.config, 'hash_policy'),
    `${selected.path}.typed_config.hash_policy`,
  );
  const metadataMatch = parseMetadataMatch(
    field(selected.config, 'metadata_match'),
    `${selected.path}.typed_config.metadata_match`,
  );
  const proxyProtocolTlvs = parseTcpProxyTlvs(
    field(selected.config, 'proxy_protocol_tlvs'),
    `${selected.path}.typed_config.proxy_protocol_tlvs`,
  );
  const proxyProtocolTlvMergePolicy = parseTcpProxyTlvMergePolicy(
    field(selected.config, 'proxy_protocol_tlv_merge_policy'),
    `${selected.path}.typed_config.proxy_protocol_tlv_merge_policy`,
  );
  return {
    name,
    address,
    mode: 'tcp',
    ...(tls === undefined ? {} : { tls }),
    filterChainMatch,
    ...(filterChainMetadata === undefined ? {} : { filterChainMetadata }),
    cluster: requiredString(field(selected.config, 'cluster'), `${selected.path}.typed_config.cluster`),
    ...(metadataMatch === undefined ? {} : { metadataMatch }),
    ...(hashPolicy === undefined ? {} : { hashPolicy }),
    ...(proxyProtocolTlvs === undefined ? {} : { proxyProtocolTlvs }),
    ...(proxyProtocolTlvMergePolicy === undefined ? {} : { proxyProtocolTlvMergePolicy }),
  };
}

function filterChainMatchKey(match: ListenerFilterChainMatch): string {
  const sortedPrefixes = (prefixes: IpPrefix[]): IpPrefix[] => [...prefixes].sort((left, right) =>
    left.addressPrefix.localeCompare(right.addressPrefix) || left.prefixLength - right.prefixLength,
  );
  return JSON.stringify({
    ...match,
    destinationPrefixes: sortedPrefixes(match.destinationPrefixes),
    serverNames: [...match.serverNames].sort(),
    applicationProtocols: [...match.applicationProtocols].sort(),
    directSourcePrefixes: sortedPrefixes(match.directSourcePrefixes),
    sourcePrefixes: sortedPrefixes(match.sourcePrefixes),
    sourcePorts: [...match.sourcePorts].sort((left, right) => left - right),
  });
}

function parseListener(
  value: unknown,
  index: number,
  collectionPath = 'static_resources.listeners',
  node: XdsNodeIdentity = {},
  nodeContextParams: string[] = [],
): ProxyListener {
  const path = `${collectionPath}[${index}]`;
  const listener = object(value, path);
  validateProtoFields(listener, path, 'listener');
  const name = optionalString(field(listener, 'name'), `${path}.name`, `listener-${index}`);
  const address = parseAddress(field(listener, 'address'), `${path}.address`, true, false, true);
  const listenerMetadata = parseFilterMetadata(field(listener, 'metadata'), `${path}.metadata`);
  const isUdpListener = address.kind === 'socket_address' && address.protocol === 'UDP';
  const perConnectionBufferLimitBytes = field(listener, 'per_connection_buffer_limit_bytes') === undefined
    ? 1_048_576
    : uintValue(field(listener, 'per_connection_buffer_limit_bytes'), `${path}.per_connection_buffer_limit_bytes`, 4_294_967_295);
  for (const name of ['bind_to_port', 'enable_reuse_port'] as const) {
    const configured = field(listener, name);
    if (configured !== undefined && typeof configured !== 'boolean') {
      throw new ConfigurationError(`${path}.${name} must be a boolean`);
    }
    if (configured === false) {
      throw new ConfigurationError(`${path}.${name} requires its listener behavior`);
    }
  }
  const defaultEnums = [
    ['drain_type', 'DEFAULT'],
    ['traffic_direction', 'UNSPECIFIED'],
  ] as const;
  for (const [fieldName, defaultName] of defaultEnums) {
    const configured = field(listener, fieldName);
    if (configured !== undefined && configured !== 0 && configured !== defaultName) {
      throw new ConfigurationError(`${path}.${fieldName} requires its listener behavior`);
    }
  }
  rejectPresentFields(listener, path, [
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
  ], 'its listener behavior');
  rejectConfiguredFields(listener, path, [
    'access_log',
    'additional_addresses',
    'bypass_overload_manager',
    'enable_mptcp',
    'freebind',
    'ignore_global_conn_limit',
    'reuse_port',
    'stat_prefix',
    'stats_matcher',
    'socket_options',
    'tcp_fast_open_queue_length',
    'transparent',
    'use_original_dst',
  ], 'its listener behavior');

  if (isUdpListener) {
    rejectPresentFields(listener, path, ['default_filter_chain', 'filter_chains'], 'UDP listener filter-chain behavior');
    if (field(listener, 'per_connection_buffer_limit_bytes') !== undefined) {
      throw new ConfigurationError(`${path}.per_connection_buffer_limit_bytes requires TCP listener behavior`);
    }
    const udpProxy = parseUdpProxyListenerFilter(
      field(listener, 'listener_filters'),
      `${path}.listener_filters`,
    );
    const udpListenerConfigValue = field(listener, 'udp_listener_config');
    let downstreamMaxRxDatagramSize = 1_500;
    if (udpListenerConfigValue !== undefined) {
      const udpListenerConfigPath = `${path}.udp_listener_config`;
      const udpListenerConfig = object(udpListenerConfigValue, udpListenerConfigPath);
      validateProtoFields(udpListenerConfig, udpListenerConfigPath, 'udpListenerConfig');
      for (const name of ['quic_options', 'udp_packet_packet_writer_config'] as const) {
        if (hasConfiguredValue(field(udpListenerConfig, name))) {
          throw new ConfigurationError(`${udpListenerConfigPath}.${name} requires its UDP listener behavior`);
        }
      }
      downstreamMaxRxDatagramSize = parseUdpSocketConfig(
        field(udpListenerConfig, 'downstream_socket_config'),
        `${udpListenerConfigPath}.downstream_socket_config`,
      );
    }
    return {
      name,
      address,
      mode: 'udp',
      ...(listenerMetadata === undefined ? {} : { listenerMetadata }),
      udpProxy,
      downstreamMaxRxDatagramSize,
    };
  }
  if (field(listener, 'udp_listener_config') !== undefined) {
    throw new ConfigurationError(`${path}.udp_listener_config requires its listener behavior`);
  }

  const listenerFilterValue = field(listener, 'listener_filters');
  const listenerFilterPath = `${path}.listener_filters`;
  const tlsInspector = parseTlsInspector(listenerFilterValue, listenerFilterPath);
  const proxyProtocol = parseProxyProtocolListenerFilter(listenerFilterValue, listenerFilterPath);
  if (proxyProtocol !== undefined) {
    const filters = array(listenerFilterValue, listenerFilterPath);
    const proxyIndex = filters.findIndex((entry, index) => field(object(entry, `${listenerFilterPath}[${index}]`), 'name') === 'envoy.filters.listener.proxy_protocol');
    const inspectorIndex = filters.findIndex((entry, index) => field(object(entry, `${listenerFilterPath}[${index}]`), 'name') === 'envoy.filters.listener.tls_inspector');
    if (inspectorIndex >= 0 && proxyIndex > inspectorIndex) {
      throw new ConfigurationError(`${listenerFilterPath} must place the PROXY protocol filter before the TLS inspector`);
    }
  }
  const listenerFilters = {
    timeoutMs: parseDuration(field(listener, 'listener_filters_timeout'), `${path}.listener_filters_timeout`, 15_000),
    continueOnTimeout: booleanValue(
      field(listener, 'continue_on_listener_filters_timeout'),
      `${path}.continue_on_listener_filters_timeout`,
      false,
    ),
  };
  const filterChainValues = field(listener, 'filter_chains') === undefined
    ? []
    : array(field(listener, 'filter_chains'), `${path}.filter_chains`);
  const withListenerMetadata = (chain: ProxyFilterChain): ProxyFilterChain => ({
    ...chain,
    ...(listenerMetadata === undefined ? {} : { listenerMetadata }),
  });
  const filterChains = filterChainValues.map((chain, chainIndex) => withListenerMetadata(
    parseFilterChain(chain, `${path}.filter_chains[${chainIndex}]`, name, address, perConnectionBufferLimitBytes,
      false, node, nodeContextParams),
  ));
  const defaultFilterChainValue = field(listener, 'default_filter_chain');
  const defaultFilterChain = defaultFilterChainValue === undefined
    ? undefined
    : withListenerMetadata(parseFilterChain(
      defaultFilterChainValue,
      `${path}.default_filter_chain`,
      name,
      address,
      perConnectionBufferLimitBytes,
      true,
      node,
      nodeContextParams,
    ));
  if (filterChains.length === 0 && defaultFilterChain === undefined) {
    throw new ConfigurationError(`${path} must contain a filter chain or default_filter_chain`);
  }
  const selectedChains = [...filterChains, ...(defaultFilterChain === undefined ? [] : [defaultFilterChain])];
  const firstChain = filterChains[0] ?? defaultFilterChain!;
  for (const chain of selectedChains) {
    if (chain.mode !== firstChain.mode) {
      throw new ConfigurationError(`${path} filter chains must use one network-filter type per listener`);
    }
    if ((chain.tls === undefined) !== (firstChain.tls === undefined)) {
      throw new ConfigurationError(`${path} filter chains must use one transport-security mode per listener`);
    }
    if ((chain.filterChainMatch.serverNames.length > 0
      || chain.filterChainMatch.applicationProtocols.length > 0
      || chain.filterChainMatch.transportProtocol !== undefined) && tlsInspector === undefined) {
      throw new ConfigurationError(`${path}.listener_filters must include the TLS inspector for SNI, transport, and application-protocol matches`);
    }
  }
  const matchKeys = new Set<string>();
  for (const chain of filterChains) {
    const matchKey = filterChainMatchKey(chain.filterChainMatch);
    if (matchKeys.has(matchKey)) {
      throw new ConfigurationError(`${path}.filter_chains contains duplicate filter_chain_match rules`);
    }
    matchKeys.add(matchKey);
  }
  return {
    ...firstChain,
    name,
    address,
    ...(listenerMetadata === undefined ? {} : { listenerMetadata }),
    filterChains,
    ...(defaultFilterChain === undefined ? {} : { defaultFilterChain }),
    ...(tlsInspector === undefined ? {} : { tlsInspector }),
    ...(proxyProtocol === undefined ? {} : { proxyProtocol }),
    listenerFilters,
  };
}

export function parseXdsListener(
  value: unknown,
  index = 0,
  node: XdsNodeIdentity = {},
  nodeContextParams: string[] = [],
): ProxyListener {
  const path = `DiscoveryResponse.resources[${index}]`;
  const listener = object(value, path);
  const name = requiredString(field(listener, 'name'), `${path}.name`);
  if (name.length === 0) throw new ConfigurationError(`${path}.name must not be empty for an LDS resource`);
  return parseListener(value, index, 'DiscoveryResponse.resources', node, nodeContextParams);
}

function parseRuntimeDouble(value: unknown, path: string): number {
  const runtimeDouble = object(value, path);
  validateProtoFields(runtimeDouble, path, 'runtimeDouble');
  const defaultValue = field(runtimeDouble, 'default_value') ?? 0;
  if (typeof defaultValue !== 'number' || !Number.isFinite(defaultValue) || defaultValue < 0) {
    throw new ConfigurationError(`${path}.default_value must be a non-negative number`);
  }
  const runtimeKey = field(runtimeDouble, 'runtime_key');
  if (runtimeKey !== undefined) {
    const key = stringValue(runtimeKey, `${path}.runtime_key`);
    if (key.length > 0) throw new ConfigurationError(`${path}.runtime_key requires runtime configuration`);
  }
  return defaultValue;
}

function runtimeFractionDenominator(value: unknown): 100 | 10_000 | 1_000_000 | undefined {
  if (value === undefined) return 100;
  if (value === 'HUNDRED') return 100;
  if (value === 'TEN_THOUSAND') return 10_000;
  if (value === 'MILLION') return 1_000_000;
  return undefined;
}

function runtimeStructDebugString(value: JsonObject): string {
  const renderValue = (entry: unknown): string => {
    if (typeof entry === 'string') return `string_value: ${JSON.stringify(entry)}`;
    if (typeof entry === 'number') return `number_value: ${String(entry)}`;
    if (typeof entry === 'boolean') return `bool_value: ${entry}`;
    if (typeof entry === 'object' && entry !== null && !Array.isArray(entry)) {
      const nested = runtimeStructDebugString(entry as JsonObject);
      return nested.length === 0 ? 'struct_value {}' : `struct_value {\n${nested.split('\n').map((line) => `  ${line}`).join('\n')}\n}`;
    }
    return 'null_value: NULL_VALUE';
  };
  return Object.keys(value).sort().map((key) => [
    'fields {',
    `  key: ${JSON.stringify(key)}`,
    '  value {',
    `    ${renderValue(value[key])}`,
    '  }',
    '}',
  ].join('\n')).join('\n');
}

function runtimeScalarValue(value: string | number | boolean): RuntimeLayerValue {
  const raw = typeof value === 'string' ? value : String(value);
  const numericValue = typeof value === 'number'
    ? value
    : typeof value === 'string' && /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(value.trim())
      ? Number(value.trim())
      : undefined;
  const unsignedInteger = numericValue !== undefined && Number.isFinite(numericValue) && numericValue >= 0
    && numericValue <= 18_446_744_073_709_551_615
    ? Math.floor(numericValue)
    : undefined;
  const parsedBoolean = typeof value === 'boolean' ? value : undefined;
  return {
    raw,
    ...(unsignedInteger === undefined ? {} : { unsignedInteger }),
    ...(parsedBoolean === undefined ? {} : { booleanValue: parsedBoolean }),
  };
}

export function parseRuntimeLayerValues(value: unknown, path: string, prefix = ''): Record<string, RuntimeLayerValue> {
  const values: Record<string, RuntimeLayerValue> = {};
  const visit = (entry: unknown, entryPath: string, key: string): void => {
    if (typeof entry === 'string' || typeof entry === 'number' || typeof entry === 'boolean') {
      values[key] = runtimeScalarValue(entry);
      return;
    }
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throw new ConfigurationError(`${entryPath} must be a string, number, boolean, or object`);
    }
    const record = entry as JsonObject;
    const names = Object.keys(record);
    if (names.length === 0 || names.includes('numerator') || names.includes('denominator')) {
      const numerator = record.numerator === undefined ? 0 : record.numerator;
      const denominator = runtimeFractionDenominator(record.denominator);
      const validNumerator = typeof numerator === 'number' && Number.isFinite(numerator)
        && numerator >= 0 && numerator < 4_294_967_296;
      const allowedFields = names.every((name) => name === 'numerator' || name === 'denominator');
      const fractionalPercent = validNumerator && denominator !== undefined && allowedFields
        ? { numerator: Math.floor(numerator), denominator }
        : undefined;
      values[key] = {
        raw: runtimeStructDebugString(record),
        ...(fractionalPercent === undefined ? {} : { fractionalPercent }),
      };
      return;
    }
    for (const childKey of names) {
      const childPath = `${entryPath}.${childKey}`;
      const runtimeKey = key.length === 0 ? childKey : `${key}.${childKey}`;
      visit(record[childKey], childPath, runtimeKey);
    }
  };
  const root = object(value, path);
  for (const key of Object.keys(root)) {
    const runtimeKey = prefix.length === 0 ? key : `${prefix}.${key}`;
    visit(root[key], `${path}.${key}`, runtimeKey);
  }
  return values;
}

function parseLayeredRuntime(value: unknown): RuntimeLayerConfig[] {
  if (value === undefined) return [];
  const path = 'bootstrap.layered_runtime';
  const runtime = object(value, path);
  validateProtoFields(runtime, path, 'layeredRuntime');
  const layersValue = field(runtime, 'layers');
  if (layersValue === undefined) return [];
  const layers = array(layersValue, `${path}.layers`);
  const names = new Set<string>();
  let adminLayerCount = 0;
  return layers.map((layerValue, index) => {
    const layerPath = `${path}.layers[${index}]`;
    const layer = object(layerValue, layerPath);
    validateProtoFields(layer, layerPath, 'runtimeLayer');
    const name = requiredString(field(layer, 'name'), `${layerPath}.name`);
    if (name.length === 0) throw new ConfigurationError(`${layerPath}.name must not be empty`);
    if (names.has(name)) throw new ConfigurationError(`${path} contains duplicate layer name ${name}`);
    names.add(name);
    const specifiers = ['static_layer', 'disk_layer', 'admin_layer', 'rtds_layer']
      .filter((specifier) => field(layer, specifier) !== undefined);
    if (specifiers.length !== 1) {
      throw new ConfigurationError(`${layerPath} requires exactly one of static_layer, disk_layer, admin_layer, or rtds_layer`);
    }
    const specifier = specifiers[0];
    if (specifier === 'static_layer') {
      const staticLayer = object(field(layer, specifier), `${layerPath}.${specifier}`);
      return { name, kind: 'static', values: parseRuntimeLayerValues(staticLayer, `${layerPath}.${specifier}`) };
    }
    if (specifier === 'admin_layer') {
      const adminLayer = object(field(layer, specifier), `${layerPath}.${specifier}`);
      validateProtoFields(adminLayer, `${layerPath}.${specifier}`, 'empty');
      adminLayerCount += 1;
      if (adminLayerCount > 1) throw new ConfigurationError(`${path} may contain at most one admin_layer`);
      return { name, kind: 'admin', values: {} };
    }
    if (specifier === 'rtds_layer') {
      const rtdsPath = `${layerPath}.rtds_layer`;
      const rtdsLayer = object(field(layer, specifier), rtdsPath);
      validateProtoFields(rtdsLayer, rtdsPath, 'rtdsLayer');
      const resourceName = requiredString(field(rtdsLayer, 'name'), `${rtdsPath}.name`);
      const configPath = `${rtdsPath}.rtds_config`;
      const config = object(field(rtdsLayer, 'rtds_config'), configPath);
      validateProtoFields(config, configPath, 'configSource');
      rejectPresentFields(config, configPath, ['authorities'], 'xDS authority configuration');
      const adsSource = field(config, 'ads');
      if (adsSource !== undefined && Object.keys(object(adsSource, `${configPath}.ads`)).length > 0) {
        throw new ConfigurationError(`${configPath}.ads must be an empty AggregatedConfigSource`);
      }
      if (adsSource === undefined
        || field(config, 'api_config_source') !== undefined
        || field(config, 'path') !== undefined
        || field(config, 'path_config_source') !== undefined
        || field(config, 'self') !== undefined) {
        throw new ConfigurationError(`${configPath} must use the shared ADS source`);
      }
      const apiVersion = field(config, 'resource_api_version');
      if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
        throw new ConfigurationError(`${configPath}.resource_api_version must be V3`);
      }
      return {
        name,
        kind: 'rtds',
        resourceName,
        initialFetchTimeoutMs: parseDuration(
          field(config, 'initial_fetch_timeout'),
          `${configPath}.initial_fetch_timeout`,
          15_000,
        ),
        values: {},
      };
    }
    throw new ConfigurationError(`${layerPath}.${specifier} requires ${specifier === 'disk_layer' ? 'disk' : 'RTDS'} runtime layer support`);
  });
}

function parseSlowStartConfig(value: unknown, path: string): SlowStartConfig | undefined {
  if (value === undefined || value === null) return undefined;
  const config = object(value, path);
  validateProtoFields(config, path, 'slowStartConfig');
  const windowMs = parseDuration(field(config, 'slow_start_window'), `${path}.slow_start_window`, 0);
  const aggressionValue = field(config, 'aggression');
  const configuredAggression = aggressionValue === undefined ? 1 : parseRuntimeDouble(aggressionValue, `${path}.aggression`);
  const aggression = configuredAggression > 0 ? configuredAggression : 1;
  const minWeightPercentValue = field(config, 'min_weight_percent');
  let minWeightPercent = 10;
  if (minWeightPercentValue !== undefined) {
    const percent = object(minWeightPercentValue, `${path}.min_weight_percent`);
    validateProtoFields(percent, `${path}.min_weight_percent`, 'percent');
    const rawValue = field(percent, 'value') ?? 0;
    if (typeof rawValue !== 'number' || !Number.isFinite(rawValue) || rawValue < 0 || rawValue > 100) {
      throw new ConfigurationError(`${path}.min_weight_percent.value must be a percentage from 0 through 100`);
    }
    minWeightPercent = rawValue;
  }
  return { windowMs, aggression, minWeightPercent };
}

function parseLeastRequestExtension(value: unknown, path: string): {
  choiceCount: number;
  selectionMethod: 'N_CHOICES' | 'FULL_SCAN';
  activeRequestBias: number;
  slowStart?: SlowStartConfig;
  localityWeighted: boolean;
  zoneAware?: ZoneAwareLbConfig;
} {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'leastRequestExtension');
  const typeUrl = field(extension, '@type') ?? field(extension, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest`);
  }
  for (const unsupported of ['enable_full_scan']) {
    if (hasConfiguredValue(field(extension, unsupported))) {
      throw new ConfigurationError(`${path}.${unsupported} requires its least-request behavior`);
    }
  }
  const slowStart = parseSlowStartConfig(field(extension, 'slow_start_config'), `${path}.slow_start_config`);
  const localityConfig = parseLocalityLbConfig(field(extension, 'locality_lb_config'), `${path}.locality_lb_config`);
  const activeRequestBias = field(extension, 'active_request_bias');
  const activeRequestBiasValue = activeRequestBias === undefined
    ? 1
    : parseRuntimeDouble(activeRequestBias, `${path}.active_request_bias`);
  const selectionMethodValue = field(extension, 'selection_method') ?? 'N_CHOICES';
  const selectionMethods = ['N_CHOICES', 'FULL_SCAN'] as const;
  const selectionMethodIndex = typeof selectionMethodValue === 'number'
    ? integer(selectionMethodValue, `${path}.selection_method`, 0, 1)
    : selectionMethods.findIndex((method) => method === selectionMethodValue);
  if (selectionMethodIndex < 0 || selectionMethodIndex >= selectionMethods.length) {
    throw new ConfigurationError(`${path}.selection_method must be N_CHOICES or FULL_SCAN`);
  }
  const choiceCountValue = field(extension, 'choice_count');
  const choiceCount = choiceCountValue === undefined
    ? 2
    : uintValue(choiceCountValue, `${path}.choice_count`, 4_294_967_295);
  if (choiceCount < 2) throw new ConfigurationError(`${path}.choice_count must be at least 2`);
  return {
    choiceCount,
    selectionMethod: selectionMethods[selectionMethodIndex],
    activeRequestBias: activeRequestBiasValue,
    ...(slowStart === undefined ? {} : { slowStart }),
    ...localityConfig,
  };
}

type ParsedLoadBalancingPolicy = {
  lbPolicy: ClusterLbPolicy;
  clusterProvided?: boolean;
  choiceCount: number;
  selectionMethod: 'N_CHOICES' | 'FULL_SCAN';
  activeRequestBias: number;
  slowStart?: SlowStartConfig;
  localityWeighted: boolean;
  zoneAware?: ZoneAwareLbConfig;
  ringHash?: RingHashLbConfig;
  maglev?: MaglevLbConfig;
  consistentHashing?: ConsistentHashingLbConfig;
  subset?: SubsetLbConfig;
  overrideHost?: OverrideHostLoadBalancingPolicy;
  clientSideWeightedRoundRobin?: ClientSideWeightedRoundRobinConfig;
  loadAwareLocality?: LoadAwareLocalityConfig;
  randomSubsetting?: RandomSubsettingConfig;
  pickFirst?: PickFirstConfig;
};

function parseFloatWrapper(value: unknown, path: string, fallback: number): number {
  if (value === undefined) return fallback;
  let unwrapped = value;
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    const wrapper = object(value, path);
    validateProtoFields(wrapper, path, 'floatValue');
    unwrapped = field(wrapper, 'value') ?? 0;
  }
  if (typeof unwrapped !== 'number' || !Number.isFinite(unwrapped)) {
    throw new ConfigurationError(`${path} must be a finite float value`);
  }
  const rounded = Math.fround(unwrapped);
  if (!Number.isFinite(rounded)) throw new ConfigurationError(`${path} must be within the float32 range`);
  return rounded;
}

function parseDoubleWrapper(value: unknown, path: string, fallback: number): number {
  if (value === undefined) return fallback;
  let unwrapped = value;
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    const wrapper = object(value, path);
    validateProtoFields(wrapper, path, 'doubleValue');
    unwrapped = field(wrapper, 'value') ?? 0;
  }
  if (typeof unwrapped !== 'number' || !Number.isFinite(unwrapped)) {
    throw new ConfigurationError(`${path} must be a finite double value`);
  }
  return unwrapped;
}

function parseOrcaOobReportingConfig(
  value: unknown,
  path: string,
  enabled: boolean,
): Pick<LoadAwareLocalityConfig, 'oobReportingPort' | 'oobReportingAuthority'> {
  if (value === undefined) return {};
  const config = object(value, path);
  validateProtoFields(config, path, 'orcaOobReportingConfig');
  let oobReportingPort: number | undefined;
  let oobReportingAuthority: string | undefined;
  const configuredPort = field(config, 'port_value');
  if (configuredPort !== undefined) {
    const port = uintValue(configuredPort, `${path}.port_value`, 65_535);
    if (port > 0) oobReportingPort = port;
  }
  const configuredAuthority = field(config, 'authority');
  if (configuredAuthority !== undefined) {
    const authority = stringValue(configuredAuthority, `${path}.authority`);
    if (authority.length > 0) oobReportingAuthority = authority;
  }
  const matchCriteria = field(config, 'transport_socket_match_criteria');
  if (enabled && matchCriteria !== undefined
    && typeof matchCriteria === 'object' && matchCriteria !== null && Object.keys(matchCriteria).length > 0) {
    throw new ConfigurationError(`${path}.transport_socket_match_criteria requires transport_socket_matches support`);
  }
  return {
    ...(oobReportingPort === undefined ? {} : { oobReportingPort }),
    ...(oobReportingAuthority === undefined ? {} : { oobReportingAuthority }),
  };
}

function parseClientSideWeightedRoundRobinExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'clientSideWeightedRoundRobinExtension');
  const enableOobLoadReport = parseBooleanWrapper(
    field(extension, 'enable_oob_load_report') ?? false,
    `${path}.enable_oob_load_report`,
  );
  const oobReportingPeriodValue = field(extension, 'oob_reporting_period');
  const parsedOobReportingPeriodMs = parseDuration(
    oobReportingPeriodValue,
    `${path}.oob_reporting_period`,
    10_000,
  );
  const oobReportingPeriodMs = parsedOobReportingPeriodMs === 0 ? 10_000 : parsedOobReportingPeriodMs;
  const oobConfig = parseOrcaOobReportingConfig(
    field(extension, 'oob_reporting_config'),
    `${path}.oob_reporting_config`,
    enableOobLoadReport,
  );
  const errorUtilizationPenalty = parseFloatWrapper(
    field(extension, 'error_utilization_penalty'),
    `${path}.error_utilization_penalty`,
    1,
  );
  if (errorUtilizationPenalty < 0) {
    throw new ConfigurationError(`${path}.error_utilization_penalty must be non-negative`);
  }
  const blackoutPeriodMs = parseDuration(field(extension, 'blackout_period'), `${path}.blackout_period`, 10_000);
  const weightExpirationPeriodMs = parseDuration(
    field(extension, 'weight_expiration_period'),
    `${path}.weight_expiration_period`,
    180_000,
  );
  const weightUpdatePeriodMs = Math.max(100, parseDuration(
    field(extension, 'weight_update_period'),
    `${path}.weight_update_period`,
    1_000,
  ));
  const metricNamesForComputingUtilization = array(
    field(extension, 'metric_names_for_computing_utilization') ?? [],
    `${path}.metric_names_for_computing_utilization`,
  ).map((metricName, index) => requiredString(
    metricName,
    `${path}.metric_names_for_computing_utilization[${index}]`,
  ));
  const slowStart = parseSlowStartConfig(field(extension, 'slow_start_config'), `${path}.slow_start_config`);
  return {
    lbPolicy: 'ROUND_ROBIN',
    choiceCount: 2,
    selectionMethod: 'N_CHOICES',
    activeRequestBias: 1,
    ...(slowStart === undefined ? {} : { slowStart }),
    localityWeighted: false,
    clientSideWeightedRoundRobin: {
      enableOobLoadReport,
      oobReportingPeriodMs,
    ...oobConfig,
      blackoutPeriodMs,
      weightExpirationPeriodMs,
      weightUpdatePeriodMs,
      errorUtilizationPenalty,
      metricNamesForComputingUtilization,
    },
  };
}

function parseLoadAwareLocalityExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'loadAwareLocalityExtension');
  const endpointPickingPolicy = parseLoadBalancingPolicy(
    field(extension, 'endpoint_picking_policy'),
    `${path}.endpoint_picking_policy`,
  );
  if (endpointPickingPolicy === undefined) {
    throw new ConfigurationError(`${path}.endpoint_picking_policy must include a supported load-balancing policy`);
  }
  if (endpointPickingPolicy.loadAwareLocality !== undefined) {
    throw new ConfigurationError(`${path}.endpoint_picking_policy cannot use load_aware_locality`);
  }
  const weightUpdatePeriodMs = parseDuration(
    field(extension, 'weight_update_period'),
    `${path}.weight_update_period`,
    1_000,
  );
  if (weightUpdatePeriodMs < 100) {
    throw new ConfigurationError(`${path}.weight_update_period must be at least 100ms`);
  }
  const smoothingTimeConstantMs = parseDuration(
    field(extension, 'smoothing_time_constant'),
    `${path}.smoothing_time_constant`,
    5_000,
  );
  if (smoothingTimeConstantMs <= 0) {
    throw new ConfigurationError(`${path}.smoothing_time_constant must be greater than zero`);
  }
  const utilizationVarianceThreshold = parseDoubleWrapper(
    field(extension, 'utilization_variance_threshold'),
    `${path}.utilization_variance_threshold`,
    0.1,
  );
  if (utilizationVarianceThreshold < 0 || utilizationVarianceThreshold > 1) {
    throw new ConfigurationError(`${path}.utilization_variance_threshold must be from 0 through 1`);
  }
  const remoteProbeFraction = parseDoubleWrapper(
    field(extension, 'remote_probe_fraction'),
    `${path}.remote_probe_fraction`,
    0.03,
  );
  if (remoteProbeFraction < 0 || remoteProbeFraction >= 1) {
    throw new ConfigurationError(`${path}.remote_probe_fraction must be from 0 through less than 1`);
  }
  const enableOobLoadReport = parseBooleanWrapper(
    field(extension, 'enable_oob_load_report') ?? false,
    `${path}.enable_oob_load_report`,
  );
  const configuredOobPeriodMs = parseDuration(
    field(extension, 'oob_reporting_period'),
    `${path}.oob_reporting_period`,
    10_000,
  );
  const loadAwareLocality: LoadAwareLocalityConfig = {
    endpointPickingPolicy,
    weightUpdatePeriodMs,
    metricNamesForComputingUtilization: array(
      field(extension, 'metric_names_for_computing_utilization') ?? [],
      `${path}.metric_names_for_computing_utilization`,
    ).map((name, index) => stringValue(name, `${path}.metric_names_for_computing_utilization[${index}]`)),
    utilizationVarianceThreshold,
    smoothingTimeConstantMs,
    remoteProbeFraction,
    weightExpirationPeriodMs: parseDuration(
      field(extension, 'weight_expiration_period'),
      `${path}.weight_expiration_period`,
      180_000,
    ),
    enableOobLoadReport,
    oobReportingPeriodMs: configuredOobPeriodMs <= 0 ? 10_000 : configuredOobPeriodMs,
    ...parseOrcaOobReportingConfig(
      field(extension, 'oob_reporting_config'),
      `${path}.oob_reporting_config`,
      enableOobLoadReport,
    ),
  };
  return {
    lbPolicy: 'ROUND_ROBIN',
    choiceCount: 2,
    selectionMethod: 'N_CHOICES',
    activeRequestBias: 1,
    localityWeighted: false,
    subset: endpointPickingPolicy.subset,
    loadAwareLocality,
  };
}

function parseConsistentHashingConfig(
  value: unknown,
  path: string,
  extensionConfig: boolean,
): ConsistentHashingLbConfig {
  const config = object(value, path);
  validateProtoFields(config, path, extensionConfig ? 'consistentHashingExtensionConfig' : 'legacyConsistentHashingLbConfig');
  const hashBalanceFactorValue = field(config, 'hash_balance_factor');
  let hashBalanceFactor: number | undefined;
  if (hashBalanceFactorValue !== undefined) {
    const rawValue = typeof hashBalanceFactorValue === 'object' && hashBalanceFactorValue !== null
      ? field(object(hashBalanceFactorValue, `${path}.hash_balance_factor`), 'value')
      : hashBalanceFactorValue;
    hashBalanceFactor = uintValue(rawValue, `${path}.hash_balance_factor`, 4_294_967_295);
    if (hashBalanceFactor < 100) {
      throw new ConfigurationError(`${path}.hash_balance_factor must be at least 100`);
    }
  }
  const hashPolicies = extensionConfig
    ? parseRouteHashPolicies(field(config, 'hash_policy'), `${path}.hash_policy`)
    : [];
  return {
    useHostnameForHashing: booleanValue(
      field(config, 'use_hostname_for_hashing'),
      `${path}.use_hostname_for_hashing`,
      false,
    ),
    ...(hashBalanceFactor === undefined ? {} : { hashBalanceFactor }),
    ...(hashPolicies.length === 0 ? {} : { hashPolicies }),
  };
}

function parseRingHashConfig(value: unknown, path: string, extensionConfig: boolean): RingHashLbConfig {
  const config = object(value, path);
  validateProtoFields(config, path, extensionConfig ? 'ringHashExtension' : 'ringHashLbConfig');
  const minimumRingSizeValue = field(config, 'minimum_ring_size');
  const maximumRingSizeValue = field(config, 'maximum_ring_size');
  const minimumRingSize = minimumRingSizeValue === undefined
    ? 1_024
    : uintValue(minimumRingSizeValue, `${path}.minimum_ring_size`, 8_388_608);
  const maximumRingSize = maximumRingSizeValue === undefined
    ? 8_388_608
    : uintValue(maximumRingSizeValue, `${path}.maximum_ring_size`, 8_388_608);
  if (minimumRingSize < 1) throw new ConfigurationError(`${path}.minimum_ring_size must be at least 1`);
  if (maximumRingSize < 1) throw new ConfigurationError(`${path}.maximum_ring_size must be at least 1`);
  if (minimumRingSize > maximumRingSize) {
    throw new ConfigurationError(`${path}.minimum_ring_size must not exceed maximum_ring_size`);
  }
  const hashFunctionValue = field(config, 'hash_function');
  let hashFunction: RingHashLbConfig['hashFunction'] = 'XX_HASH';
  if (hashFunctionValue !== undefined) {
    if (hashFunctionValue === 'MURMUR_HASH_2' || hashFunctionValue === (extensionConfig ? 2 : 1)) {
      hashFunction = 'MURMUR_HASH_2';
    } else if (hashFunctionValue === 'XX_HASH' || hashFunctionValue === 'DEFAULT_HASH' || hashFunctionValue === 0 || extensionConfig && hashFunctionValue === 1) {
      hashFunction = 'XX_HASH';
    } else {
      throw new ConfigurationError(`${path}.hash_function must be XX_HASH or MURMUR_HASH_2`);
    }
  }
  return { minimumRingSize, maximumRingSize, hashFunction };
}

function isPrime(value: number): boolean {
  if (value < 2) return false;
  if (value % 2 === 0) return value === 2;
  for (let divisor = 3; divisor <= Math.sqrt(value); divisor += 2) {
    if (value % divisor === 0) return false;
  }
  return true;
}

function parseMaglevConfig(value: unknown, path: string, extensionConfig: boolean): MaglevLbConfig {
  const config = object(value, path);
  validateProtoFields(config, path, extensionConfig ? 'maglevExtension' : 'maglevLbConfig');
  const tableSizeValue = field(config, 'table_size');
  const tableSize = tableSizeValue === undefined
    ? 65_537
    : uintValue(tableSizeValue, `${path}.table_size`, 5_000_011);
  if (!isPrime(tableSize)) throw new ConfigurationError(`${path}.table_size must be a prime number`);
  return { tableSize };
}

function parseZoneAwareLbConfig(value: unknown, path: string, extensionConfig: boolean): ZoneAwareLbConfig {
  const config = object(value, path);
  validateProtoFields(config, path, extensionConfig ? 'localityZoneAwareLbConfig' : 'zoneAwareLbConfig');
  const routingEnabledValue = field(config, 'routing_enabled');
  let routingEnabledPercent = 100;
  if (routingEnabledValue !== undefined) {
    const percent = object(routingEnabledValue, `${path}.routing_enabled`);
    validateProtoFields(percent, `${path}.routing_enabled`, 'percent');
    const rawValue = field(percent, 'value') ?? 0;
    if (typeof rawValue !== 'number' || !Number.isFinite(rawValue) || rawValue < 0 || rawValue > 100) {
      throw new ConfigurationError(`${path}.routing_enabled.value must be a percentage from 0 through 100`);
    }
    routingEnabledPercent = Math.round(rawValue);
  }
  const minClusterSizeValue = field(config, 'min_cluster_size');
  const minClusterSize = minClusterSizeValue === undefined
    ? 6
    : uintValue(minClusterSizeValue, `${path}.min_cluster_size`, Number.MAX_SAFE_INTEGER);
  const failTrafficOnPanic = booleanValue(
    field(config, 'fail_traffic_on_panic'),
    `${path}.fail_traffic_on_panic`,
    false,
  );
  let forceLocalityDirectRouting = false;
  let forceLocalZoneMinSize: number | undefined;
  let localityBasis: ZoneAwareLbConfig['localityBasis'] = 'HEALTHY_HOSTS_NUM';
  if (extensionConfig) {
    forceLocalityDirectRouting = booleanValue(
      field(config, 'force_locality_direct_routing'),
      `${path}.force_locality_direct_routing`,
      false,
    );
    const forceLocalZoneValue = field(config, 'force_local_zone');
    if (forceLocalZoneValue !== undefined && forceLocalZoneValue !== null) {
      const forceLocalZone = object(forceLocalZoneValue, `${path}.force_local_zone`);
      validateProtoFields(forceLocalZone, `${path}.force_local_zone`, 'forceLocalZone');
      const minSizeValue = field(forceLocalZone, 'min_size');
      forceLocalZoneMinSize = minSizeValue === undefined
        ? 1
        : uintValue(minSizeValue, `${path}.force_local_zone.min_size`, 4_294_967_295);
    }
    const localityBasisValue = field(config, 'locality_basis');
    if (localityBasisValue !== undefined) {
      const localityBases = ['HEALTHY_HOSTS_NUM', 'HEALTHY_HOSTS_WEIGHT'] as const;
      const localityBasisIndex = typeof localityBasisValue === 'number'
        ? integer(localityBasisValue, `${path}.locality_basis`, 0, 1)
        : localityBases.findIndex((basis) => basis === localityBasisValue);
      if (localityBasisIndex < 0 || localityBasisIndex >= localityBases.length) {
        throw new ConfigurationError(`${path}.locality_basis must be HEALTHY_HOSTS_NUM or HEALTHY_HOSTS_WEIGHT`);
      }
      localityBasis = localityBases[localityBasisIndex];
    }
  }
  return {
    routingEnabledPercent,
    minClusterSize,
    failTrafficOnPanic,
    forceLocalityDirectRouting,
    ...(forceLocalZoneMinSize === undefined ? {} : { forceLocalZoneMinSize }),
    localityBasis,
  };
}

function parseLocalityLbConfig(
  value: unknown,
  path: string,
): { localityWeighted: boolean; zoneAware?: ZoneAwareLbConfig } {
  if (value === undefined || value === null) return { localityWeighted: false };
  const config = object(value, path);
  validateProtoFields(config, path, 'localityLbConfig');
  const zoneAware = field(config, 'zone_aware_lb_config');
  const localityWeighted = field(config, 'locality_weighted_lb_config');
  if (zoneAware !== undefined && zoneAware !== null) {
    if (localityWeighted !== undefined && localityWeighted !== null) {
      throw new ConfigurationError(`${path} must configure only one locality mode`);
    }
    return { localityWeighted: false, zoneAware: parseZoneAwareLbConfig(zoneAware, `${path}.zone_aware_lb_config`, true) };
  }
  if (localityWeighted === undefined || localityWeighted === null) {
    throw new ConfigurationError(`${path} must configure locality_weighted_lb_config`);
  }
  const weightedConfig = object(localityWeighted, `${path}.locality_weighted_lb_config`);
  validateProtoFields(weightedConfig, `${path}.locality_weighted_lb_config`, 'localityWeightedLbConfig');
  return { localityWeighted: true };
}

function parseRoundRobinExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'roundRobinExtension');
  const slowStart = parseSlowStartConfig(field(extension, 'slow_start_config'), `${path}.slow_start_config`);
  const localityConfig = parseLocalityLbConfig(field(extension, 'locality_lb_config'), `${path}.locality_lb_config`);
  return {
    lbPolicy: 'ROUND_ROBIN',
    choiceCount: 2,
    selectionMethod: 'N_CHOICES',
    activeRequestBias: 1,
    ...(slowStart === undefined ? {} : { slowStart }),
    ...localityConfig,
  };
}

function parseRandomExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'randomLbExtension');
  const localityConfig = parseLocalityLbConfig(field(extension, 'locality_lb_config'), `${path}.locality_lb_config`);
  return {
    lbPolicy: 'RANDOM',
    choiceCount: 2,
    selectionMethod: 'N_CHOICES',
    activeRequestBias: 1,
    ...localityConfig,
  };
}

function parsePickFirstExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'pickFirstExtension');
  return {
    lbPolicy: 'PICK_FIRST',
    choiceCount: 2,
    selectionMethod: 'N_CHOICES',
    activeRequestBias: 1,
    localityWeighted: false,
    pickFirst: {
      shuffleAddressList: booleanValue(field(extension, 'shuffle_address_list'), `${path}.shuffle_address_list`, false),
    },
  };
}

function parseRandomSubsettingExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'randomSubsettingExtension');
  const subsetSizeValue = field(extension, 'subset_size');
  const subsetSize = subsetSizeValue === undefined
    ? 0
    : uintValue(subsetSizeValue, `${path}.subset_size`, 4_294_967_295);
  if (subsetSize === 0) {
    throw new ConfigurationError(`${path}.subset_size must be greater than zero`);
  }
  const childPolicyValue = field(extension, 'child_policy');
  if (childPolicyValue === undefined || childPolicyValue === null) {
    throw new ConfigurationError(`${path}.child_policy must include a supported load-balancing policy`);
  }
  const childPolicy = parseLoadBalancingPolicy(childPolicyValue, `${path}.child_policy`);
  if (childPolicy === undefined) {
    throw new ConfigurationError(`${path}.child_policy must include a supported load-balancing policy`);
  }
  const { overrideHost: _overrideHost, ...childSettings } = childPolicy;
  return {
    ...childSettings,
    randomSubsetting: { subsetSize, childPolicy },
  };
}

function parseRingHashExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'ringHashExtension');
  const ringHash = parseRingHashConfig(extension, path, true);
  const consistentValue = field(extension, 'consistent_hashing_lb_config');
  const consistentHashing = consistentValue === undefined
    ? {
      useHostnameForHashing: booleanValue(field(extension, 'use_hostname_for_hashing'), `${path}.use_hostname_for_hashing`, false),
      ...(field(extension, 'hash_balance_factor') === undefined ? {} : {
        hashBalanceFactor: uintValue(field(extension, 'hash_balance_factor'), `${path}.hash_balance_factor`, 4_294_967_295),
      }),
    }
    : parseConsistentHashingConfig(consistentValue, `${path}.consistent_hashing_lb_config`, true);
  if (consistentHashing.hashBalanceFactor !== undefined && consistentHashing.hashBalanceFactor < 100) {
    throw new ConfigurationError(`${path}.hash_balance_factor must be at least 100`);
  }
  const localityWeightedValue = field(extension, 'locality_weighted_lb_config');
  if (localityWeightedValue !== undefined && localityWeightedValue !== null) {
    const localityWeightedConfig = object(localityWeightedValue, `${path}.locality_weighted_lb_config`);
    validateProtoFields(localityWeightedConfig, `${path}.locality_weighted_lb_config`, 'localityWeightedLbConfig');
  }
  return {
    lbPolicy: 'RING_HASH',
    choiceCount: 2,
    selectionMethod: 'N_CHOICES',
    activeRequestBias: 1,
    localityWeighted: localityWeightedValue !== undefined && localityWeightedValue !== null,
    ringHash,
    consistentHashing,
  };
}

function parseMaglevExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'maglevExtension');
  const maglev = parseMaglevConfig(extension, path, true);
  const consistentValue = field(extension, 'consistent_hashing_lb_config');
  const consistentHashing = consistentValue === undefined
    ? { useHostnameForHashing: false }
    : parseConsistentHashingConfig(consistentValue, `${path}.consistent_hashing_lb_config`, true);
  const localityWeightedValue = field(extension, 'locality_weighted_lb_config');
  if (localityWeightedValue !== undefined && localityWeightedValue !== null) {
    const localityWeightedConfig = object(localityWeightedValue, `${path}.locality_weighted_lb_config`);
    validateProtoFields(localityWeightedConfig, `${path}.locality_weighted_lb_config`, 'localityWeightedLbConfig');
  }
  return {
    lbPolicy: 'MAGLEV',
    choiceCount: 2,
    selectionMethod: 'N_CHOICES',
    activeRequestBias: 1,
    localityWeighted: localityWeightedValue !== undefined && localityWeightedValue !== null,
    maglev,
    consistentHashing,
  };
}

function parseSubsetFallbackPolicy(value: unknown, path: string): LbSubsetFallbackPolicy {
  if (value === undefined || value === 'NO_FALLBACK' || value === 0) return 'NO_FALLBACK';
  if (value === 'ANY_ENDPOINT' || value === 1) return 'ANY_ENDPOINT';
  if (value === 'DEFAULT_SUBSET' || value === 2) return 'DEFAULT_SUBSET';
  throw new ConfigurationError(`${path} must be NO_FALLBACK, ANY_ENDPOINT, or DEFAULT_SUBSET`);
}

function parseSubsetSelector(value: unknown, path: string): LbSubsetSelector {
  const selector = object(value, path);
  validateProtoFields(selector, path, 'subsetSelector');
  const keys = [...new Set(array(field(selector, 'keys') ?? [], `${path}.keys`).map((key, index) =>
    requiredString(key, `${path}.keys[${index}]`)))].sort();
  const fallbackValue = field(selector, 'fallback_policy');
  const fallbackPolicies = ['NOT_DEFINED', 'NO_FALLBACK', 'ANY_ENDPOINT', 'DEFAULT_SUBSET', 'KEYS_SUBSET'] as const;
  const fallbackPolicy = fallbackValue === undefined
    ? 'NOT_DEFINED'
    : typeof fallbackValue === 'number'
      ? fallbackPolicies[integer(fallbackValue, `${path}.fallback_policy`, 0, fallbackPolicies.length - 1)]
      : typeof fallbackValue === 'string' && fallbackPolicies.includes(fallbackValue as typeof fallbackPolicies[number])
        ? fallbackValue as typeof fallbackPolicies[number]
        : undefined;
  if (fallbackPolicy === undefined) throw new ConfigurationError(`${path}.fallback_policy must be a valid subset selector fallback enum`);
  const fallbackKeysSubset = [...new Set(array(field(selector, 'fallback_keys_subset') ?? [], `${path}.fallback_keys_subset`).map((key, index) =>
    requiredString(key, `${path}.fallback_keys_subset[${index}]`)))].sort();
  if (fallbackPolicy === 'KEYS_SUBSET') {
    if (fallbackKeysSubset.length === 0 || fallbackKeysSubset.length === keys.length
      || fallbackKeysSubset.some((key) => !keys.includes(key))) {
      throw new ConfigurationError(`${path}.fallback_keys_subset must be a non-empty proper subset of keys`);
    }
  } else if (fallbackKeysSubset.length > 0) {
    throw new ConfigurationError(`${path}.fallback_keys_subset requires fallback_policy KEYS_SUBSET`);
  }
  return {
    keys,
    fallbackPolicy,
    fallbackKeysSubset,
    singleHostPerSubset: booleanValue(field(selector, 'single_host_per_subset'), `${path}.single_host_per_subset`, false),
  };
}

function parseSubsetExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'subsetExtension');
  const childPolicy = parseLoadBalancingPolicy(field(extension, 'subset_lb_policy'), `${path}.subset_lb_policy`);
  if (childPolicy === undefined) {
    throw new ConfigurationError(`${path}.subset_lb_policy must include a supported load-balancing policy`);
  }
  const parsed = parseSubsetConfig(extension, path, childPolicy);
  const selectorCount = array(field(extension, 'subset_selectors') ?? [], `${path}.subset_selectors`).length;
  return selectorCount === 0 ? childPolicy : parsed;
}

function parseLegacySubsetConfig(value: unknown, path: string): SubsetLbConfig | undefined {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'legacySubsetConfig');
  const subset = parseSubsetConfig(extension, path).subset;
  const selectorCount = array(field(extension, 'subset_selectors') ?? [], `${path}.subset_selectors`).length;
  return selectorCount === 0 ? undefined : subset;
}

function parseSubsetConfig(
  extension: Record<string, unknown>,
  path: string,
  childPolicy?: ParsedLoadBalancingPolicy,
): ParsedLoadBalancingPolicy {
  const selectorValues = array(field(extension, 'subset_selectors') ?? [], `${path}.subset_selectors`);
  const subsetSelectors = selectorValues.flatMap((selectorValue, index) => {
    const selectorPath = `${path}.subset_selectors[${index}]`;
    const selector = object(selectorValue, selectorPath);
    validateProtoFields(selector, selectorPath, 'subsetSelector');
    const selectorKeys = array(field(selector, 'keys') ?? [], `${selectorPath}.keys`);
    return selectorKeys.length === 0 ? [] : [parseSubsetSelector(selector, selectorPath)];
  });
  const metadataFallbackValue = field(extension, 'metadata_fallback_policy');
  const metadataFallbackPolicies = ['METADATA_NO_FALLBACK', 'FALLBACK_LIST'] as const;
  const metadataFallbackPolicy = metadataFallbackValue === undefined
    ? 'METADATA_NO_FALLBACK'
    : typeof metadataFallbackValue === 'number'
      ? metadataFallbackPolicies[integer(metadataFallbackValue, `${path}.metadata_fallback_policy`, 0, 1)]
      : typeof metadataFallbackValue === 'string' && metadataFallbackPolicies.includes(metadataFallbackValue as typeof metadataFallbackPolicies[number])
        ? metadataFallbackValue as typeof metadataFallbackPolicies[number]
        : undefined;
  if (metadataFallbackPolicy === undefined) {
    throw new ConfigurationError(`${path}.metadata_fallback_policy must be METADATA_NO_FALLBACK or FALLBACK_LIST`);
  }
  const defaultSubsetValue = field(extension, 'default_subset');
  const subset: SubsetLbConfig = {
    fallbackPolicy: parseSubsetFallbackPolicy(field(extension, 'fallback_policy'), `${path}.fallback_policy`),
    ...(defaultSubsetValue === undefined ? {} : { defaultSubset: normalizeStructFields(defaultSubsetValue, `${path}.default_subset`) }),
    subsetSelectors,
    allowRedundantKeys: booleanValue(field(extension, 'allow_redundant_keys'), `${path}.allow_redundant_keys`, false),
    localityWeightAware: booleanValue(field(extension, 'locality_weight_aware'), `${path}.locality_weight_aware`, false),
    scaleLocalityWeight: booleanValue(field(extension, 'scale_locality_weight'), `${path}.scale_locality_weight`, false),
    panicModeAny: booleanValue(field(extension, 'panic_mode_any'), `${path}.panic_mode_any`, false),
    listAsAny: booleanValue(field(extension, 'list_as_any'), `${path}.list_as_any`, false),
    metadataFallbackPolicy,
  };
  return {
    ...(childPolicy ?? {
      lbPolicy: 'ROUND_ROBIN' as const,
      choiceCount: 2,
      selectionMethod: 'N_CHOICES' as const,
      activeRequestBias: 1,
      localityWeighted: false,
    }),
    subset,
    localityWeighted: (childPolicy?.localityWeighted ?? false) || subset.localityWeightAware,
  };
}

function parseWrrLocalityExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'wrrLocalityExtension');
  const endpointPickingPolicy = parseLoadBalancingPolicy(
    field(extension, 'endpoint_picking_policy'),
    `${path}.endpoint_picking_policy`,
  );
  if (endpointPickingPolicy === undefined) {
    throw new ConfigurationError(`${path}.endpoint_picking_policy must include a supported load-balancing policy`);
  }
  return { ...endpointPickingPolicy, localityWeighted: true };
}

function parseOverrideHostExtension(value: unknown, path: string): ParsedLoadBalancingPolicy {
  const extension = object(value, path);
  validateProtoFields(extension, path, 'overrideHostExtension');
  const sources = array(field(extension, 'override_host_sources'), `${path}.override_host_sources`)
    .map((sourceValue, index): OverrideHostSource => {
      const sourcePath = `${path}.override_host_sources[${index}]`;
      const source = object(sourceValue, sourcePath);
      validateProtoFields(source, sourcePath, 'overrideHostSource');
      const selected = oneof(source, sourcePath, ['header', 'metadata']);
      if (selected === 'metadata') {
        return {
          kind: 'metadata',
          metadata: parseMetadataKey(field(source, selected), `${sourcePath}.metadata`),
        };
      }
      const header = requiredString(field(source, selected), `${sourcePath}.header`).toLowerCase();
      if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(header)) {
        throw new ConfigurationError(`${sourcePath}.header must be a valid HTTP header name`);
      }
      return { kind: 'header', header };
    });
  if (sources.length === 0) {
    throw new ConfigurationError(`${path}.override_host_sources must contain at least one source`);
  }
  const selectedHostKeyValue = field(extension, 'selected_host_key');
  const selectedHostKey = selectedHostKeyValue === undefined
    ? undefined
    : parseMetadataKey(selectedHostKeyValue, `${path}.selected_host_key`);
  const fallbackPolicy = parseLoadBalancingPolicy(field(extension, 'fallback_policy'), `${path}.fallback_policy`);
  if (fallbackPolicy === undefined) {
    throw new ConfigurationError(`${path}.fallback_policy must include a supported load-balancing policy`);
  }
  const { randomSubsetting: _randomSubsetting, ...fallbackSettings } = fallbackPolicy;
  return {
    ...fallbackSettings,
    overrideHost: {
      sources,
      ...(selectedHostKey === undefined ? {} : { selectedHostKey }),
      fallbackPolicy,
    },
  };
}

function parseLoadBalancingPolicy(value: unknown, path: string): ParsedLoadBalancingPolicy | undefined {
  const policy = object(value, path);
  validateProtoFields(policy, path, 'loadBalancingPolicy');
  const policiesValue = field(policy, 'policies');
  const policies = policiesValue === undefined ? [] : array(policiesValue, `${path}.policies`);
  for (let index = 0; index < policies.length; index += 1) {
    const itemPath = `${path}.policies[${index}]`;
    const item = object(policies[index], itemPath);
    validateProtoFields(item, itemPath, 'loadBalancingPolicyItem');
    const extensionPath = `${itemPath}.typed_extension_config`;
    const extensionConfig = object(field(item, 'typed_extension_config'), extensionPath);
    validateProtoFields(extensionConfig, extensionPath, 'typedExtensionConfig');
    requiredString(field(extensionConfig, 'name'), `${extensionPath}.name`);
    const typedConfigPath = `${extensionPath}.typed_config`;
    const typedConfig = object(field(extensionConfig, 'typed_config'), typedConfigPath);
    const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
    if (typeof typeUrl !== 'string') {
      throw new ConfigurationError(`${typedConfigPath} must include an Any type URL`);
    }
    const typeName = typeUrl.split('/').at(-1);
    if (typeName === 'envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest') {
      return { lbPolicy: 'LEAST_REQUEST', ...parseLeastRequestExtension(typedConfig, typedConfigPath) };
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.cluster_provided.v3.ClusterProvided') {
      validateProtoFields(typedConfig, typedConfigPath, 'clusterProvidedExtension');
      return {
        lbPolicy: 'ROUND_ROBIN',
        choiceCount: 2,
        selectionMethod: 'N_CHOICES',
        activeRequestBias: 1,
        localityWeighted: false,
        clusterProvided: true,
      };
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin') {
      return parseRoundRobinExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.client_side_weighted_round_robin.v3.ClientSideWeightedRoundRobin') {
      return parseClientSideWeightedRoundRobinExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.load_aware_locality.v3.LoadAwareLocality') {
      return parseLoadAwareLocalityExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.random.v3.Random') {
      return parseRandomExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.pick_first.v3.PickFirst') {
      return parsePickFirstExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.random_subsetting.v3.RandomSubsetting') {
      return parseRandomSubsettingExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.ring_hash.v3.RingHash') {
      return parseRingHashExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.maglev.v3.Maglev') {
      return parseMaglevExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.wrr_locality.v3.WrrLocality') {
      return parseWrrLocalityExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.subset.v3.Subset') {
      return parseSubsetExtension(typedConfig, typedConfigPath);
    }
    if (typeName === 'envoy.extensions.load_balancing_policies.override_host.v3.OverrideHost') {
      return parseOverrideHostExtension(typedConfig, typedConfigPath);
    }
  }
  return undefined;
}

function parseEndpointHealthStatus(value: unknown, path: string): EndpointHealthStatus {
  const statuses: EndpointHealthStatus[] = ['UNKNOWN', 'HEALTHY', 'UNHEALTHY', 'DRAINING', 'TIMEOUT', 'DEGRADED'];
  if (value === undefined) return 'UNKNOWN';
  if (typeof value === 'string' && statuses.includes(value as EndpointHealthStatus)) {
    return value as EndpointHealthStatus;
  }
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < statuses.length) {
    return statuses[value];
  }
  throw new ConfigurationError(`${path} must be a valid HealthStatus enum value`);
}

export function endpointHashKeyFromMetadata(value: unknown, path = 'metadata'): string | undefined {
  if (value === undefined || value === null) return undefined;
  const metadata = object(value, path);
  validateProtoFields(metadata, path, 'endpointMetadata');
  const filterMetadataValue = field(metadata, 'filter_metadata');
  if (filterMetadataValue === undefined) return undefined;
  const filterMetadata = object(filterMetadataValue, `${path}.filter_metadata`);
  const envoyLbValue = field(filterMetadata, 'envoy.lb');
  if (envoyLbValue === undefined) return undefined;
  const envoyLb = object(envoyLbValue, `${path}.filter_metadata.envoy.lb`);
  const values = field(envoyLb, 'fields');
  const hashKeyValue = field(values === undefined ? envoyLb : object(values, `${path}.filter_metadata.envoy.lb.fields`), 'hash_key');
  if (typeof hashKeyValue === 'string') return hashKeyValue === '' ? undefined : hashKeyValue;
  if (typeof hashKeyValue !== 'object' || hashKeyValue === null || Array.isArray(hashKeyValue)) return undefined;
  const normalizedValue = object(hashKeyValue, `${path}.filter_metadata.envoy.lb.hash_key`);
  const stringValue = field(normalizedValue, 'string_value');
  return typeof stringValue === 'string' && stringValue !== '' ? stringValue : undefined;
}

function normalizeMetadataValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalizeMetadataValue);
  if (typeof value !== 'object' || value === null) return value;
  const objectValue = value as JsonObject;
  const keys = Object.keys(objectValue);
  if (keys.length === 1) {
    const key = keys[0];
    if (key === 'null_value') return null;
    if (key === 'string_value' || key === 'number_value' || key === 'bool_value') return objectValue[key];
    if (key === 'struct_value') return normalizeStructFields(objectValue[key], 'metadata.struct_value');
    if (key === 'list_value') {
      const list = objectValue[key];
      if (Array.isArray(list)) return list.map(normalizeMetadataValue);
      if (typeof list === 'object' && list !== null && Array.isArray((list as JsonObject).values)) {
        return ((list as JsonObject).values as unknown[]).map(normalizeMetadataValue);
      }
    }
  }
  return normalizeStructFields(objectValue, 'metadata');
}

function normalizeStructFields(value: unknown, path: string): Record<string, unknown> {
  const struct = object(value, path);
  const fieldsValue = field(struct, 'fields');
  const fields = Object.keys(struct).length === 1 && typeof fieldsValue === 'object' && fieldsValue !== null && !Array.isArray(fieldsValue)
    ? object(fieldsValue, `${path}.fields`)
    : struct;
  return Object.fromEntries(Object.entries(fields).map(([key, entry]) => [key, normalizeMetadataValue(entry)]));
}

function parseFilterMetadata(value: unknown, path: string): FilterMetadata | undefined {
  if (value === undefined || value === null) return undefined;
  const metadata = object(value, path);
  validateProtoFields(metadata, path, 'metadata');
  const filterMetadataValue = field(metadata, 'filter_metadata');
  if (filterMetadataValue === undefined) return undefined;
  const filterMetadata = object(filterMetadataValue, `${path}.filter_metadata`);
  if (Object.keys(filterMetadata).some((namespace) => namespace.length === 0)) {
    throw new ConfigurationError(`${path}.filter_metadata namespace keys must be non-empty`);
  }
  return Object.fromEntries(Object.entries(filterMetadata).map(([namespace, namespaceValue]) => [
    namespace,
    normalizeStructFields(namespaceValue, `${path}.filter_metadata.${namespace}`),
  ]));
}

export function endpointProxyProtocolAddedTlvsFromMetadata(
  value: unknown,
  path = 'metadata',
): ProxyProtocolTlv[] | undefined {
  if (value === undefined || value === null) return undefined;
  const metadata = object(value, path);
  validateProtoFields(metadata, path, 'metadata');
  const typedMetadataValue = field(metadata, 'typed_filter_metadata');
  if (typedMetadataValue === undefined) return undefined;
  const typedMetadata = object(typedMetadataValue, `${path}.typed_filter_metadata`);
  const proxyProtocolValue = field(typedMetadata, 'envoy.transport_sockets.proxy_protocol');
  if (proxyProtocolValue === undefined) return undefined;
  const proxyProtocolPath = `${path}.typed_filter_metadata.envoy.transport_sockets.proxy_protocol`;
  const proxyProtocol = object(proxyProtocolValue, proxyProtocolPath);
  const typeUrl = field(proxyProtocol, '@type') ?? field(proxyProtocol, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.config.core.v3.PerHostConfig') {
    throw new ConfigurationError(`${proxyProtocolPath} must identify envoy.config.core.v3.PerHostConfig`);
  }
  validateProtoFields(proxyProtocol, proxyProtocolPath, 'proxyProtocolPerHostConfig');
  const values = field(proxyProtocol, 'added_tlvs');
  if (values === undefined) return undefined;
  const addedTlvs = array(values, `${proxyProtocolPath}.added_tlvs`).map((entryValue, index) => {
    const entryPath = `${proxyProtocolPath}.added_tlvs[${index}]`;
    const entry = object(entryValue, entryPath);
    validateProtoFields(entry, entryPath, 'proxyProtocolTlvEntry');
    return {
      type: uintValue(field(entry, 'type'), `${entryPath}.type`, 255),
      value: field(entry, 'value') === undefined
        ? Buffer.alloc(0)
        : decodeBase64(field(entry, 'value'), `${entryPath}.value`),
    };
  });
  return addedTlvs.length === 0 ? undefined : addedTlvs;
}

function lbMetadataFromCoreMetadata(value: unknown, path: string): Record<string, unknown> | undefined {
  if (value === undefined || value === null) return undefined;
  const metadata = object(value, path);
  validateProtoFields(metadata, path, 'metadata');
  const filterMetadataValue = field(metadata, 'filter_metadata');
  if (filterMetadataValue === undefined) return undefined;
  const filterMetadata = object(filterMetadataValue, `${path}.filter_metadata`);
  const envoyLbValue = field(filterMetadata, 'envoy.lb');
  if (envoyLbValue === undefined) return undefined;
  return normalizeStructFields(envoyLbValue, `${path}.filter_metadata.envoy.lb`);
}

function parseMetadataMatch(value: unknown, path: string): Record<string, unknown> | undefined {
  return lbMetadataFromCoreMetadata(value, path);
}

function parseDnsLookupFamily(value: unknown, path: string): Cluster['dnsLookupFamily'] {
  const families = ['AUTO', 'V4_ONLY', 'V6_ONLY', 'V4_PREFERRED', 'ALL'] as const;
  if (value === undefined) return 'AUTO';
  if (typeof value === 'string' && families.includes(value as (typeof families)[number])) {
    return value as (typeof families)[number];
  }
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < families.length) {
    return families[value];
  }
  throw new ConfigurationError(`${path} must be a supported DNS lookup family`);
}

function parseDynamicForwardProxyDnsCacheConfig(value: unknown, path: string): DynamicForwardProxyDnsCacheConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'dynamicForwardProxyDnsCacheConfig');
  for (const unsupported of [
    'dns_resolution_config',
    'key_value_config',
    'preresolve_hostnames',
    'resolved_address_filter',
    'typed_dns_resolver_config',
    'use_tcp_for_dns_lookups',
  ]) {
    if (hasConfiguredValue(field(config, unsupported))) {
      throw new ConfigurationError(`${path}.${unsupported} requires its DNS resolver or cache extension`);
    }
  }
  const name = requiredString(field(config, 'name'), `${path}.name`);
  if (name === '') throw new ConfigurationError(`${path}.name must be non-empty`);
  const dnsLookupFamily = parseDnsLookupFamily(field(config, 'dns_lookup_family'), `${path}.dns_lookup_family`) ?? 'AUTO';
  const dnsRefreshRateMs = parseDuration(field(config, 'dns_refresh_rate'), `${path}.dns_refresh_rate`, 60_000);
  if (dnsRefreshRateMs < 1) throw new ConfigurationError(`${path}.dns_refresh_rate must be at least 1ms`);
  const dnsMinRefreshRateMs = parseDuration(field(config, 'dns_min_refresh_rate'), `${path}.dns_min_refresh_rate`, 5_000);
  if (dnsMinRefreshRateMs < 1_000) throw new ConfigurationError(`${path}.dns_min_refresh_rate must be at least 1s`);
  const hostTtlMs = parseDuration(field(config, 'host_ttl'), `${path}.host_ttl`, 300_000);
  if (hostTtlMs <= 0) throw new ConfigurationError(`${path}.host_ttl must be greater than zero`);
  const maxHostsValue = field(config, 'max_hosts');
  const maxHosts = maxHostsValue === undefined ? 1_024 : parseUInt32Wrapper(maxHostsValue, `${path}.max_hosts`);
  if (maxHosts === 0) throw new ConfigurationError(`${path}.max_hosts must be greater than zero`);
  const dnsFailureRefreshRate = parseDnsFailureRefreshRate(
    field(config, 'dns_failure_refresh_rate'),
    `${path}.dns_failure_refresh_rate`,
  );
  const dnsCacheCircuitBreakerValue = field(config, 'dns_cache_circuit_breaker');
  let maxPendingRequests = 1_024;
  if (dnsCacheCircuitBreakerValue !== undefined) {
    const breakerPath = `${path}.dns_cache_circuit_breaker`;
    const breaker = object(dnsCacheCircuitBreakerValue, breakerPath);
    validateProtoFields(breaker, breakerPath, 'dynamicForwardProxyDnsCacheCircuitBreakers');
    const configuredMaximum = field(breaker, 'max_pending_requests');
    if (configuredMaximum !== undefined) {
      maxPendingRequests = parseUInt32Wrapper(configuredMaximum, `${breakerPath}.max_pending_requests`);
      if (maxPendingRequests === 0) {
        throw new ConfigurationError(`${breakerPath}.max_pending_requests must be greater than zero`);
      }
    }
  }
  return {
    name,
    dnsLookupFamily,
    dnsRefreshRateMs,
    dnsMinRefreshRateMs,
    hostTtlMs,
    maxHosts,
    disableDnsRefreshOnFailure: booleanValue(
      field(config, 'disable_dns_refresh_on_failure'),
      `${path}.disable_dns_refresh_on_failure`,
      false,
    ),
    dnsFailureRefreshBaseIntervalMs: dnsFailureRefreshRate?.baseIntervalMs ?? dnsRefreshRateMs,
    dnsFailureRefreshMaxIntervalMs: dnsFailureRefreshRate?.maxIntervalMs ?? dnsRefreshRateMs,
    dnsQueryTimeoutMs: parseDuration(field(config, 'dns_query_timeout'), `${path}.dns_query_timeout`, 5_000),
    maxPendingRequests,
  };
}

function parseDnsFailureRefreshRate(
  value: unknown,
  path: string,
): { baseIntervalMs: number; maxIntervalMs: number } | undefined {
  if (value === undefined) return undefined;
  const config = object(value, path);
  validateProtoFields(config, path, 'refreshRate');
  const baseIntervalMs = parseDuration(field(config, 'base_interval'), `${path}.base_interval`, -1);
  if (baseIntervalMs <= 1) {
    throw new ConfigurationError(`${path}.base_interval must be greater than 1ms`);
  }
  const defaultMaxIntervalMs = baseIntervalMs * 10;
  if (!Number.isSafeInteger(defaultMaxIntervalMs)) {
    throw new ConfigurationError(`${path}.base_interval is too large to derive max_interval`);
  }
  const maxIntervalMs = parseDuration(field(config, 'max_interval'), `${path}.max_interval`, defaultMaxIntervalMs);
  if (maxIntervalMs <= 1 || maxIntervalMs < baseIntervalMs) {
    throw new ConfigurationError(`${path}.max_interval must be at least base_interval`);
  }
  return { baseIntervalMs, maxIntervalMs };
}

function parseEdsClusterConfig(
  value: unknown,
  path: string,
  clusterName: string,
): { resourceName: string; initialFetchTimeoutMs: number } {
  const config = object(value, path);
  validateProtoFields(config, path, 'edsClusterConfig');
  const edsConfigValue = field(config, 'eds_config');
  const edsConfigPath = `${path}.eds_config`;
  const edsConfig = object(edsConfigValue, edsConfigPath);
  validateProtoFields(edsConfig, edsConfigPath, 'configSource');
  rejectPresentFields(edsConfig, edsConfigPath, ['authorities'], 'xDS authority configuration');
  const adsConfig = field(edsConfig, 'ads');
  if (adsConfig !== undefined && Object.keys(object(adsConfig, `${edsConfigPath}.ads`)).length > 0) {
    throw new ConfigurationError(`${edsConfigPath}.ads must be an empty AggregatedConfigSource`);
  }
  if (adsConfig === undefined
    || field(edsConfig, 'api_config_source') !== undefined
    || field(edsConfig, 'path') !== undefined
    || field(edsConfig, 'path_config_source') !== undefined
    || field(edsConfig, 'self') !== undefined) {
    throw new ConfigurationError(`${edsConfigPath} must use the bootstrap ADS source`);
  }
  const apiVersion = field(edsConfig, 'resource_api_version');
  if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
    throw new ConfigurationError(`${edsConfigPath}.resource_api_version must be V3`);
  }
  const serviceNameValue = field(config, 'service_name');
  const serviceName = serviceNameValue === undefined
    ? clusterName
    : stringValue(serviceNameValue, `${path}.service_name`);
  return {
    resourceName: serviceName === '' ? clusterName : serviceName,
    initialFetchTimeoutMs: parseDuration(
      field(edsConfig, 'initial_fetch_timeout'),
      `${edsConfigPath}.initial_fetch_timeout`,
      15_000,
    ),
  };
}

function parseHealthCheckPayload(value: unknown, path: string): Buffer {
  const payload = object(value, path);
  validateProtoFields(payload, path, 'healthCheckPayload');
  const selected = oneof(payload, path, ['text', 'binary']);
  if (selected === 'text') {
    const text = requiredString(field(payload, 'text'), `${path}.text`);
    if (text.length % 2 !== 0 || !/^[\da-fA-F]+$/.test(text)) {
      throw new ConfigurationError(`${path}.text must contain an even number of hexadecimal digits`);
    }
    return Buffer.from(text, 'hex');
  }
  return decodeBase64(field(payload, 'binary'), `${path}.binary`);
}

function parseHealthCheckPayloads(value: unknown, path: string): Buffer[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => parseHealthCheckPayload(entry, `${path}[${index}]`));
}

function parseHealthCheckStatusRanges(value: unknown, path: string): HealthCheckStatusRange[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const range = object(entry, itemPath);
    validateProtoFields(range, itemPath, 'int64Range');
    const start = integer(field(range, 'start'), `${itemPath}.start`, 100, 599);
    const end = integer(field(range, 'end'), `${itemPath}.end`, 101, 600);
    if (start >= end) throw new ConfigurationError(`${itemPath} must have start less than end`);
    return { start, end };
  });
}

function parseHealthCheckMethod(value: unknown, path: string): HealthCheckMethod {
  const methods: Array<HealthCheckMethod | 'METHOD_UNSPECIFIED' | 'CONNECT'> = [
    'METHOD_UNSPECIFIED', 'GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'CONNECT', 'OPTIONS', 'TRACE', 'PATCH',
  ];
  const index = value === undefined ? 0
    : typeof value === 'number'
      ? integer(value, path, 0, methods.length - 1)
      : methods.indexOf(stringValue(value, path) as (typeof methods)[number]);
  const method = methods[index];
  if (method === undefined || method === 'CONNECT' || method === 'METHOD_UNSPECIFIED' && index !== 0) {
    throw new ConfigurationError(`${path} must be GET, HEAD, POST, PUT, DELETE, OPTIONS, TRACE, or PATCH`);
  }
  return method === 'METHOD_UNSPECIFIED' ? 'GET' : method;
}

function parseActiveHealthCheck(value: unknown, path: string, upstreamProtocol: Cluster['upstreamProtocol']): ActiveHealthCheck {
  const config = object(value, path);
  validateProtoFields(config, path, 'healthCheck');
  for (const unsupported of ['event_log_path', 'event_logger', 'event_service', 'always_log_health_check_failures', 'always_log_health_check_success', 'transport_socket_match_criteria']) {
    if (hasConfiguredValue(field(config, unsupported))) {
      throw new ConfigurationError(`${path}.${unsupported} requires health-check event or transport-socket matching behavior`);
    }
  }
  const selected = oneof(config, path, ['http_health_check', 'tcp_health_check', 'grpc_health_check', 'custom_health_check']);
  if (selected === 'custom_health_check') {
    throw new ConfigurationError(`${path}.custom_health_check requires its registered health-checker extension`);
  }
  const timeoutValue = field(config, 'timeout');
  const intervalValue = field(config, 'interval');
  if (timeoutValue === undefined || intervalValue === undefined) {
    throw new ConfigurationError(`${path} requires timeout and interval`);
  }
  const timeoutMs = parseDuration(timeoutValue, `${path}.timeout`, 0);
  const intervalMs = parseDuration(intervalValue, `${path}.interval`, 0);
  if (timeoutMs === 0 || intervalMs === 0) {
    throw new ConfigurationError(`${path}.timeout and interval must be greater than zero`);
  }
  const positiveOptionalDuration = (name: string, fallbackMs: number): number => {
    const durationMs = parseDuration(field(config, name), `${path}.${name}`, fallbackMs);
    if (durationMs === 0) throw new ConfigurationError(`${path}.${name} must be greater than zero`);
    return durationMs;
  };
  const noTrafficIntervalMs = positiveOptionalDuration('no_traffic_interval', 60_000);
  const noTrafficHealthyIntervalMs = positiveOptionalDuration('no_traffic_healthy_interval', noTrafficIntervalMs);
  const unhealthyIntervalMs = positiveOptionalDuration('unhealthy_interval', intervalMs);
  const unhealthyEdgeIntervalMs = positiveOptionalDuration('unhealthy_edge_interval', unhealthyIntervalMs);
  const healthyEdgeIntervalMs = positiveOptionalDuration('healthy_edge_interval', intervalMs);
  const unhealthyThresholdValue = field(config, 'unhealthy_threshold');
  const healthyThresholdValue = field(config, 'healthy_threshold');
  if (unhealthyThresholdValue === undefined || healthyThresholdValue === undefined) {
    throw new ConfigurationError(`${path} requires unhealthy_threshold and healthy_threshold`);
  }
  const unhealthyThreshold = uintValue(unhealthyThresholdValue, `${path}.unhealthy_threshold`, 4_294_967_295);
  const healthyThreshold = uintValue(healthyThresholdValue, `${path}.healthy_threshold`, 4_294_967_295);
  if (unhealthyThreshold === 0 || healthyThreshold === 0) {
    throw new ConfigurationError(`${path}.unhealthy_threshold and healthy_threshold must be greater than zero`);
  }
  const altPortValue = field(config, 'alt_port');
  const altPort = altPortValue === undefined
    ? undefined
    : uintValue(altPortValue, `${path}.alt_port`, 65_535);
  if (altPort === 0) throw new ConfigurationError(`${path}.alt_port must be greater than zero`);
  const tlsOptionsValue = field(config, 'tls_options');
  let alpnProtocols: string[] | undefined;
  if (tlsOptionsValue !== undefined) {
    const tlsOptionsPath = `${path}.tls_options`;
    const tlsOptions = object(tlsOptionsValue, tlsOptionsPath);
    validateProtoFields(tlsOptions, tlsOptionsPath, 'healthCheckTlsOptions');
    alpnProtocols = field(tlsOptions, 'alpn_protocols') === undefined
      ? []
      : array(field(tlsOptions, 'alpn_protocols'), `${tlsOptionsPath}.alpn_protocols`).map((entry, index) =>
        requiredString(entry, `${tlsOptionsPath}.alpn_protocols[${index}]`));
  }
  const common = {
    ...(field(config, 'name') === undefined ? {} : { name: stringValue(field(config, 'name'), `${path}.name`) }),
    timeoutMs,
    intervalMs,
    initialJitterMs: parseDuration(field(config, 'initial_jitter'), `${path}.initial_jitter`, 0),
    intervalJitterMs: parseDuration(field(config, 'interval_jitter'), `${path}.interval_jitter`, 0),
    intervalJitterPercent: field(config, 'interval_jitter_percent') === undefined
      ? 0
      : uintValue(field(config, 'interval_jitter_percent'), `${path}.interval_jitter_percent`, 4_294_967_295),
    unhealthyThreshold,
    healthyThreshold,
    reuseConnection: field(config, 'reuse_connection') === undefined
      ? true
      : parseBooleanWrapper(field(config, 'reuse_connection'), `${path}.reuse_connection`),
    noTrafficIntervalMs,
    noTrafficHealthyIntervalMs,
    unhealthyIntervalMs,
    unhealthyEdgeIntervalMs,
    healthyEdgeIntervalMs,
    ...(altPort === undefined ? {} : { altPort }),
    ...(alpnProtocols === undefined ? {} : { alpnProtocols }),
  };
  if (selected === 'http_health_check') {
    const httpPath = `${path}.http_health_check`;
    const http = object(field(config, selected), httpPath);
    validateProtoFields(http, httpPath, 'httpHealthCheck');
    const method = parseHealthCheckMethod(field(http, 'method'), `${httpPath}.method`);
    const sendValue = field(http, 'send');
    const send = sendValue === undefined ? undefined : parseHealthCheckPayload(sendValue, `${httpPath}.send`);
    if (send !== undefined && !['POST', 'PUT', 'PATCH', 'OPTIONS'].includes(method)) {
      throw new ConfigurationError(`${httpPath}.send requires POST, PUT, PATCH, or OPTIONS`);
    }
    const receive = parseHealthCheckPayloads(field(http, 'receive'), `${httpPath}.receive`);
    const responseBufferSizeValue = field(http, 'response_buffer_size');
    const responseBufferSize = responseBufferSizeValue === undefined
      ? 1_024
      : uintValue(responseBufferSizeValue, `${httpPath}.response_buffer_size`, Number.MAX_SAFE_INTEGER);
    if (responseBufferSize > 0 && receive.reduce((total, bytes) => total + bytes.length, 0) > responseBufferSize) {
      throw new ConfigurationError(`${httpPath}.receive payload exceeds response_buffer_size`);
    }
    const codecValues = ['HTTP1', 'HTTP2', 'HTTP3'];
    const codecValue = field(http, 'codec_client_type');
    const codecIndex = codecValue === undefined ? 0
      : typeof codecValue === 'number'
        ? integer(codecValue, `${httpPath}.codec_client_type`, 0, 2)
        : codecValues.indexOf(stringValue(codecValue, `${httpPath}.codec_client_type`));
    if (codecIndex < 0 || codecIndex > 2) {
      throw new ConfigurationError(`${httpPath}.codec_client_type must be HTTP1, HTTP2, or HTTP3`);
    }
    if (codecIndex === 2) throw new ConfigurationError(`${httpPath}.codec_client_type HTTP3 requires upstream HTTP/3 health-check behavior`);
    const useAlpnProtocol = booleanValue(field(http, 'use_alpn_protocol'), `${httpPath}.use_alpn_protocol`, false);
    if (useAlpnProtocol) {
      throw new ConfigurationError(`${httpPath}.use_alpn_protocol requires negotiated health-check codec behavior`);
    }
    const serviceNameMatcherValue = field(http, 'service_name_matcher');
    const serviceNameMatcher = serviceNameMatcherValue === undefined
      ? undefined
      : parseStringMatcher(serviceNameMatcherValue, `${httpPath}.service_name_matcher`);
    if (codecIndex === 1 && upstreamProtocol !== 'HTTP2') {
      throw new ConfigurationError(`${httpPath}.codec_client_type HTTP2 requires an HTTP/2 cluster`);
    }
    if (codecIndex === 1 && alpnProtocols !== undefined && alpnProtocols.length > 0 && !alpnProtocols.includes('h2')) {
      throw new ConfigurationError(`${path}.tls_options.alpn_protocols must include h2 for HTTP/2 health checks`);
    }
    const expectedStatuses = parseHealthCheckStatusRanges(field(http, 'expected_statuses'), `${httpPath}.expected_statuses`);
    const retriableStatuses = parseHealthCheckStatusRanges(field(http, 'retriable_statuses'), `${httpPath}.retriable_statuses`);
    const requestHeadersToAdd = parseHeaderAdditions(field(http, 'request_headers_to_add'), `${httpPath}.request_headers_to_add`);
    const requestHeadersToRemove = field(http, 'request_headers_to_remove') === undefined
      ? []
      : array(field(http, 'request_headers_to_remove'), `${httpPath}.request_headers_to_remove`).map((header, index) => {
        const headerPath = `${httpPath}.request_headers_to_remove[${index}]`;
        const name = requiredString(header, headerPath).toLowerCase();
        if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) throw new ConfigurationError(`${headerPath} must be an HTTP header name`);
        return name;
      });
    const hostValue = field(http, 'host');
    const host = hostValue === undefined ? undefined : stringValue(hostValue, `${httpPath}.host`);
    if (host !== undefined) validateHttpHeaderValue(host, `${httpPath}.host`);
    const healthPath = requiredString(field(http, 'path'), `${httpPath}.path`);
    validateHttpHeaderValue(healthPath, `${httpPath}.path`);
    return {
      ...common,
      checker: {
        kind: 'http',
        ...(host === undefined || host === '' ? {} : { host }),
        path: healthPath,
        method,
        ...(serviceNameMatcher === undefined ? {} : { serviceNameMatcher }),
        ...(send === undefined ? {} : { send }),
        receive,
        responseBufferSize,
        requestHeadersToAdd,
        requestHeadersToRemove,
        expectedStatuses,
        retriableStatuses,
        codecClientType: codecIndex === 1 ? 'HTTP2' : 'HTTP1',
        useAlpnProtocol,
      },
    };
  }
  if (selected === 'tcp_health_check') {
    const tcpPath = `${path}.tcp_health_check`;
    const tcp = object(field(config, selected), tcpPath);
    validateProtoFields(tcp, tcpPath, 'tcpHealthCheck');
    const sendValue = field(tcp, 'send');
    const send = sendValue === undefined ? undefined : parseHealthCheckPayload(sendValue, `${tcpPath}.send`);
    let proxyProtocolVersion: 'V1' | 'V2' | undefined;
    const proxyProtocolValue = field(tcp, 'proxy_protocol_config');
    if (proxyProtocolValue !== undefined) {
      const proxyPath = `${tcpPath}.proxy_protocol_config`;
      const proxy = object(proxyProtocolValue, proxyPath);
      validateProtoFields(proxy, proxyPath, 'proxyProtocolConfig');
      rejectConfiguredFields(proxy, proxyPath, ['added_tlvs', 'pass_through_tlvs'], 'TCP health-check proxy protocol TLV behavior');
      const version = field(proxy, 'version') ?? 'V1';
      if (version !== 'V1' && version !== 'V2' && version !== 0 && version !== 1) {
        throw new ConfigurationError(`${proxyPath}.version must be V1 or V2`);
      }
      proxyProtocolVersion = version === 'V2' || version === 1 ? 'V2' : 'V1';
    }
    return { ...common, checker: { kind: 'tcp', ...(send === undefined ? {} : { send }), receive: parseHealthCheckPayloads(field(tcp, 'receive'), `${tcpPath}.receive`), ...(proxyProtocolVersion === undefined ? {} : { proxyProtocolVersion }) } };
  }
  const grpcPath = `${path}.grpc_health_check`;
  const grpc = object(field(config, selected), grpcPath);
  validateProtoFields(grpc, grpcPath, 'grpcHealthCheck');
  if (upstreamProtocol !== 'HTTP2') {
    throw new ConfigurationError(`${grpcPath} requires an HTTP/2 cluster`);
  }
  if (alpnProtocols !== undefined && alpnProtocols.length > 0 && !alpnProtocols.includes('h2')) {
    throw new ConfigurationError(`${grpcPath}.tls_options.alpn_protocols must include h2 for gRPC health checks`);
  }
  const serviceNameValue = field(grpc, 'service_name');
  const authorityValue = field(grpc, 'authority');
  return {
    ...common,
    checker: {
      kind: 'grpc',
      ...(serviceNameValue === undefined ? {} : { serviceName: stringValue(serviceNameValue, `${grpcPath}.service_name`) }),
      ...(authorityValue === undefined || authorityValue === '' ? {} : { authority: stringValue(authorityValue, `${grpcPath}.authority`) }),
      initialMetadata: parseHeaderAdditions(field(grpc, 'initial_metadata'), `${grpcPath}.initial_metadata`),
    },
  };
}

function parseActiveHealthChecks(value: unknown, path: string, upstreamProtocol: Cluster['upstreamProtocol']): ActiveHealthCheck[] {
  if (value === undefined) return [];
  const checks = array(value, path);
  if (checks.length > 8) throw new ConfigurationError(`${path} must contain at most 8 health checks`);
  const parsed = checks.map((entry, index) => parseActiveHealthCheck(entry, `${path}[${index}]`, upstreamProtocol));
  if (parsed.length > 1 && parsed.some((check) => check.name === undefined || check.name === '')) {
    throw new ConfigurationError(`${path} requires a name for every health check when multiple checks are configured`);
  }
  const names = parsed.flatMap((check) => check.name === undefined ? [] : [check.name]);
  if (new Set(names).size !== names.length) throw new ConfigurationError(`${path} health check names must be unique`);
  return parsed;
}

export function validateEndpointHealthCheckCompatibility(
  endpoints: readonly Endpoint[],
  healthChecks: readonly ActiveHealthCheck[],
  clusterPath: string,
): void {
  if (!endpoints.some((endpoint) => endpoint.kind === 'pipe')) return;
  healthChecks.forEach((healthCheck, index) => {
    const healthCheckPath = `${clusterPath}.health_checks[${index}]`;
    if (healthCheck.altPort !== undefined) {
      throw new ConfigurationError(`${healthCheckPath}.alt_port cannot be used with pipe endpoint addresses`);
    }
    if (healthCheck.checker.kind === 'tcp' && healthCheck.checker.proxyProtocolVersion === 'V1') {
      throw new ConfigurationError(`${healthCheckPath}.tcp_health_check.proxy_protocol_config.version V1 requires IP endpoint addresses`);
    }
  });
}

function parseOutlierDetection(value: unknown, path: string): OutlierDetectionConfig | undefined {
  if (value === undefined || value === null) return undefined;
  const config = object(value, path);
  validateProtoFields(config, path, 'outlierDetection');
  rejectConfiguredFields(config, path, ['monitors'], 'passive outlier monitor extensions');

  const intervalMs = parseDuration(field(config, 'interval'), `${path}.interval`, 10_000);
  const baseEjectionTimeMs = parseDuration(field(config, 'base_ejection_time'), `${path}.base_ejection_time`, 30_000);
  if (intervalMs === 0) throw new ConfigurationError(`${path}.interval must be greater than zero`);
  if (baseEjectionTimeMs === 0) throw new ConfigurationError(`${path}.base_ejection_time must be greater than zero`);

  const percentage = (name: string, fallback: number): number => {
    const value = field(config, name);
    return value === undefined ? fallback : uintValue(value, `${path}.${name}`, 100);
  };
  const count = (name: string, fallback: number): number => {
    const value = field(config, name);
    return value === undefined ? fallback : uintValue(value, `${path}.${name}`, 4_294_967_295);
  };
  const maxEjectionTimeMs = parseDuration(
    field(config, 'max_ejection_time'),
    `${path}.max_ejection_time`,
    Math.max(300_000, baseEjectionTimeMs),
  );
  if (maxEjectionTimeMs === 0) throw new ConfigurationError(`${path}.max_ejection_time must be greater than zero`);
  if (maxEjectionTimeMs < baseEjectionTimeMs) {
    throw new ConfigurationError(`${path}.max_ejection_time must be greater than or equal to ${path}.base_ejection_time`);
  }

  return {
    consecutive5xx: count('consecutive_5xx', 5),
    intervalMs,
    baseEjectionTimeMs,
    maxEjectionPercent: percentage('max_ejection_percent', 10),
    enforcingConsecutive5xx: percentage('enforcing_consecutive_5xx', 100),
    enforcingSuccessRate: percentage('enforcing_success_rate', 100),
    successRateMinimumHosts: count('success_rate_minimum_hosts', 5),
    successRateRequestVolume: count('success_rate_request_volume', 100),
    successRateStdevFactor: count('success_rate_stdev_factor', 1_900),
    consecutiveGatewayFailure: count('consecutive_gateway_failure', 5),
    enforcingConsecutiveGatewayFailure: percentage('enforcing_consecutive_gateway_failure', 0),
    splitExternalLocalOriginErrors: booleanValue(
      field(config, 'split_external_local_origin_errors'),
      `${path}.split_external_local_origin_errors`,
      false,
    ),
    consecutiveLocalOriginFailure: count('consecutive_local_origin_failure', 5),
    enforcingConsecutiveLocalOriginFailure: percentage('enforcing_consecutive_local_origin_failure', 100),
    enforcingLocalOriginSuccessRate: percentage('enforcing_local_origin_success_rate', 100),
    failurePercentageThreshold: percentage('failure_percentage_threshold', 85),
    enforcingFailurePercentage: percentage('enforcing_failure_percentage', 0),
    enforcingFailurePercentageLocalOrigin: percentage('enforcing_failure_percentage_local_origin', 0),
    failurePercentageMinimumHosts: count('failure_percentage_minimum_hosts', 5),
    failurePercentageRequestVolume: count('failure_percentage_request_volume', 50),
    maxEjectionTimeMs,
    maxEjectionTimeJitterMs: parseDuration(
      field(config, 'max_ejection_time_jitter'),
      `${path}.max_ejection_time_jitter`,
      0,
    ),
    successfulActiveHealthCheckUnejectHost: field(config, 'successful_active_health_check_uneject_host') === undefined
      ? true
      : parseBooleanWrapper(field(config, 'successful_active_health_check_uneject_host'), `${path}.successful_active_health_check_uneject_host`),
    alwaysEjectOneHost: field(config, 'always_eject_one_host') === undefined
      ? false
      : parseBooleanWrapper(field(config, 'always_eject_one_host'), `${path}.always_eject_one_host`),
    detectDegradedHosts: field(config, 'detect_degraded_hosts') === undefined
      ? false
      : parseBooleanWrapper(field(config, 'detect_degraded_hosts'), `${path}.detect_degraded_hosts`),
  };
}

function parseOriginalDestinationClusterConfig(
  value: unknown,
  path: string,
  expectedTypeUrl?: string,
): OriginalDestinationClusterConfig {
  const source = object(value, path);
  const typeUrl = field(source, '@type') ?? field(source, 'type_url') ?? field(source, 'typeUrl');
  if (expectedTypeUrl !== undefined && typeUrl !== expectedTypeUrl) {
    throw new ConfigurationError(`${path} must use ${expectedTypeUrl}`);
  }
  const config = { ...source };
  delete config['@type'];
  delete config.type_url;
  delete config.typeUrl;
  validateProtoFields(config, path, 'originalDestinationClusterConfig');
  const useHttpHeader = booleanValue(field(config, 'use_http_header'), `${path}.use_http_header`, false);
  const configuredHeaderName = field(config, 'http_header_name') === undefined
    ? ''
    : stringValue(field(config, 'http_header_name'), `${path}.http_header_name`);
  if (!useHttpHeader && configuredHeaderName !== '') {
    throw new ConfigurationError(`${path}.http_header_name requires use_http_header to be true`);
  }
  const portValue = field(config, 'upstream_port_override');
  const metadataKeyValue = field(config, 'metadata_key');
  return {
    useHttpHeader,
    ...(useHttpHeader ? {
      httpHeaderName: configuredHeaderName === '' ? 'x-envoy-original-dst-host' : configuredHeaderName.toLowerCase(),
    } : {}),
    ...(portValue === undefined ? {} : {
      upstreamPortOverride: uintValue(portValue, `${path}.upstream_port_override`, 65_535),
    }),
    ...(metadataKeyValue === undefined ? {} : {
      metadataKey: parseMetadataKey(metadataKeyValue, `${path}.metadata_key`),
    }),
  };
}

function parseDynamicForwardProxyClusterConfig(value: unknown, path: string): DynamicForwardProxyDnsCacheConfig {
  const customCluster = object(value, path);
  validateProtoFields(customCluster, path, 'dynamicForwardProxyClusterConfig');
  for (const unsupported of ['allow_coalesced_connections', 'allow_insecure_cluster_options']) {
    if (hasConfiguredValue(field(customCluster, unsupported))) {
      throw new ConfigurationError(`${path}.${unsupported} requires its corresponding dynamic forward proxy behavior`);
    }
  }
  if (field(customCluster, 'sub_clusters_config') !== undefined) {
    throw new ConfigurationError(`${path}.sub_clusters_config requires dynamic sub-cluster support`);
  }
  const dnsCacheValue = field(customCluster, 'dns_cache_config');
  if (dnsCacheValue === undefined) {
    throw new ConfigurationError(`${path}.dns_cache_config is required for UDP Dynamic Forward Proxy`);
  }
  return parseDynamicForwardProxyDnsCacheConfig(dnsCacheValue, `${path}.dns_cache_config`);
}

function parseCluster(value: unknown, index: number, pathPrefix = 'static_resources.clusters'): Cluster {
  const path = `${pathPrefix}[${index}]`;
  const cluster = object(value, path);
  validateProtoFields(cluster, path, 'cluster');
  const name = requiredString(field(cluster, 'name'), `${path}.name`);
  const clusterMetadata = parseFilterMetadata(field(cluster, 'metadata'), `${path}.metadata`);
  const clusterHttpProtocol = parseClusterHttpProtocol(
    field(cluster, 'typed_extension_protocol_options'),
    field(cluster, 'http2_protocol_options'),
    field(cluster, 'common_http_protocol_options'),
    field(cluster, 'max_requests_per_connection'),
    path,
  );
  const type = field(cluster, 'type');
  const customType = field(cluster, 'cluster_type');
  let customOriginalDestination: OriginalDestinationClusterConfig | undefined;
  if (type !== undefined && customType !== undefined) {
    throw new ConfigurationError(`${path} must use one cluster discovery type`);
  }
  if (customType !== undefined) {
    if (type !== undefined) {
      throw new ConfigurationError(`${path}.type cannot be configured with cluster_type`);
    }
    const customCluster = object(customType, `${path}.cluster_type`);
    validateProtoFields(customCluster, `${path}.cluster_type`, 'clusterType');
    const customName = requiredString(field(customCluster, 'name'), `${path}.cluster_type.name`);
    if (customName === 'envoy.clusters.dynamic_forward_proxy') {
      const typedConfigPath = `${path}.cluster_type.typed_config`;
      const typedConfig = object(field(customCluster, 'typed_config'), typedConfigPath);
      const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
      if (typeUrl !== 'type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig') {
        throw new ConfigurationError(`${typedConfigPath} must use type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig`);
      }
      const dynamicForwardProxyDnsCache = parseDynamicForwardProxyClusterConfig(typedConfig, typedConfigPath);
      const lbPolicyValue = field(cluster, 'lb_policy');
      if (lbPolicyValue !== undefined && lbPolicyValue !== 'CLUSTER_PROVIDED' && lbPolicyValue !== 6) {
        throw new ConfigurationError(`${path}.lb_policy must be CLUSTER_PROVIDED for a dynamic forward proxy cluster`);
      }
      const allowedFields = new Set([
        'name',
        'cluster_type',
        'clusterType',
        'connect_timeout',
        'connectTimeout',
        'lb_policy',
        'lbPolicy',
        'circuit_breakers',
        'circuitBreakers',
        'metadata',
      ]);
      for (const [key, configuredValue] of Object.entries(cluster)) {
        if (!allowedFields.has(key) && hasConfiguredValue(configuredValue)) {
          throw new ConfigurationError(`${path}.${key} requires its corresponding dynamic forward proxy behavior`);
        }
      }
      const connectTimeoutMs = parseDuration(field(cluster, 'connect_timeout'), `${path}.connect_timeout`, 5_000);
      if (connectTimeoutMs <= 0) throw new ConfigurationError(`${path}.connect_timeout must be greater than zero`);
      const circuitBreakerLimits = parseCircuitBreakerLimits(field(cluster, 'circuit_breakers'), `${path}.circuit_breakers`);
      return {
        name,
        discoveryType: 'DYNAMIC_FORWARD_PROXY',
        ...(clusterMetadata === undefined ? {} : { metadata: clusterMetadata }),
        endpoints: [],
        dynamicForwardProxyDnsCache: dynamicForwardProxyDnsCache,
        upstreamProtocol: 'HTTP1',
        http2ProtocolOptions: parseClusterHttpProtocol(undefined, undefined, undefined, undefined, path).http2ProtocolOptions,
        healthChecks: [],
        circuitBreakerMaxConnections: circuitBreakerLimits.maxConnections,
        circuitBreakerMaxConnectionsPerHost: circuitBreakerLimits.maxConnectionsPerHost,
        circuitBreakerMaxConnectionPools: circuitBreakerLimits.maxConnectionPools,
        circuitBreakerMaxPendingRequests: circuitBreakerLimits.maxPendingRequests,
        circuitBreakerMaxRequests: circuitBreakerLimits.maxRequests,
        circuitBreakerMaxRetries: circuitBreakerLimits.maxRetries,
        lbPolicy: 'ROUND_ROBIN',
        leastRequestChoiceCount: 2,
        leastRequestSelectionMethod: 'N_CHOICES',
        localityWeighted: false,
        healthyPanicThreshold: 50,
        failTrafficOnPanic: false,
        connectTimeoutMs,
      };
    }
    if (customName === 'envoy.clusters.original_dst') {
      if (field(cluster, 'original_dst_lb_config') !== undefined) {
        throw new ConfigurationError(`${path}.original_dst_lb_config cannot be combined with cluster_type`);
      }
      const typedConfigPath = `${path}.cluster_type.typed_config`;
      customOriginalDestination = parseOriginalDestinationClusterConfig(
        field(customCluster, 'typed_config'),
        typedConfigPath,
        'type.googleapis.com/envoy.extensions.clusters.original_dst.v3.OriginalDstCluster',
      );
    } else if (customName !== 'envoy.clusters.aggregate') {
      throw new ConfigurationError(`${path}.cluster_type.name supports envoy.clusters.aggregate and envoy.clusters.original_dst`);
    }
    if (customName === 'envoy.clusters.aggregate') {
    if (hasConfiguredValue(field(cluster, 'circuit_breakers'))) {
      throw new ConfigurationError(`${path}.circuit_breakers requires a non-aggregate cluster`);
    }
    const typedConfigValue = field(customCluster, 'typed_config');
    const typedConfigPath = `${path}.cluster_type.typed_config`;
    const typedConfig = object(typedConfigValue, typedConfigPath);
    const typeUrl = field(typedConfig, '@type') ?? field(typedConfig, 'type_url');
    if (typeUrl !== 'type.googleapis.com/envoy.extensions.clusters.aggregate.v3.ClusterConfig') {
      throw new ConfigurationError(`${typedConfigPath} must use type.googleapis.com/envoy.extensions.clusters.aggregate.v3.ClusterConfig`);
    }
    const aggregateConfig = { ...typedConfig };
    delete aggregateConfig['@type'];
    delete aggregateConfig.type_url;
    delete aggregateConfig.typeUrl;
    validateProtoFields(aggregateConfig, typedConfigPath, 'aggregateClusterConfig');
    const children = array(field(aggregateConfig, 'clusters'), `${typedConfigPath}.clusters`)
      .map((child, childIndex) => requiredString(child, `${typedConfigPath}.clusters[${childIndex}]`));
    if (children.length === 0) throw new ConfigurationError(`${typedConfigPath}.clusters must contain at least one child cluster`);
    if (new Set(children).size !== children.length) {
      throw new ConfigurationError(`${typedConfigPath}.clusters must not contain duplicate child clusters`);
    }
    const typedLbPolicyValue = field(cluster, 'load_balancing_policy');
    const typedLbPolicy = typedLbPolicyValue === undefined
      ? undefined
      : parseLoadBalancingPolicy(typedLbPolicyValue, `${path}.load_balancing_policy`);
    if (typedLbPolicyValue !== undefined && typedLbPolicy?.clusterProvided !== true) {
      throw new ConfigurationError(`${path}.load_balancing_policy must select the ClusterProvided policy for an aggregate cluster`);
    }
    const lbPolicyValue = field(cluster, 'lb_policy');
    if (typedLbPolicy === undefined && lbPolicyValue !== 'CLUSTER_PROVIDED' && lbPolicyValue !== 6) {
      throw new ConfigurationError(`${path}.lb_policy must be CLUSTER_PROVIDED for an aggregate cluster`);
    }
    const allowedFields = new Set([
      'name',
      'cluster_type',
      'clusterType',
      'connect_timeout',
      'connectTimeout',
      'lb_policy',
      'lbPolicy',
      'load_balancing_policy',
      'loadBalancingPolicy',
      'metadata',
    ]);
    for (const [key, configuredValue] of Object.entries(cluster)) {
      if (!allowedFields.has(key) && hasConfiguredValue(configuredValue)) {
        throw new ConfigurationError(`${path}.${key} requires its corresponding cluster behavior`);
      }
    }
    const connectTimeoutMs = parseDuration(field(cluster, 'connect_timeout'), `${path}.connect_timeout`, 5_000);
    if (connectTimeoutMs === 0) throw new ConfigurationError(`${path}.connect_timeout must be greater than zero`);
    return {
      name,
      discoveryType: 'AGGREGATE',
      ...(clusterMetadata === undefined ? {} : { metadata: clusterMetadata }),
      endpoints: [],
      aggregateChildren: children,
      upstreamProtocol: 'HTTP1',
      http2ProtocolOptions: parseClusterHttpProtocol(undefined, undefined, undefined, undefined, path).http2ProtocolOptions,
      healthChecks: [],
      circuitBreakerMaxConnections: { DEFAULT: 1_024, HIGH: 1_024 },
      circuitBreakerMaxConnectionsPerHost: {},
      circuitBreakerMaxConnectionPools: {},
      circuitBreakerMaxPendingRequests: { DEFAULT: 1_024, HIGH: 1_024 },
      circuitBreakerMaxRequests: { DEFAULT: 1_024, HIGH: 1_024 },
      circuitBreakerMaxRetries: { DEFAULT: 3, HIGH: 3 },
      lbPolicy: 'ROUND_ROBIN',
      leastRequestChoiceCount: 2,
      leastRequestSelectionMethod: 'N_CHOICES',
      localityWeighted: false,
      healthyPanicThreshold: 50,
      failTrafficOnPanic: false,
      connectTimeoutMs,
    };
    }
  }
  const isStatic = type === undefined && customType === undefined || type === 'STATIC' || type === 0;
  const isStrictDns = type === 'STRICT_DNS' || type === 1;
  const isLogicalDns = type === 'LOGICAL_DNS' || type === 2;
  const isDns = isStrictDns || isLogicalDns;
  const isEds = type === 'EDS' || type === 3;
  const isOriginalDestination = type === 'ORIGINAL_DST' || type === 4 || customOriginalDestination !== undefined;
  if (!isStatic && !isDns && !isEds && !isOriginalDestination) {
    throw new ConfigurationError(`${path}.type supports STATIC, STRICT_DNS, LOGICAL_DNS, EDS, and ORIGINAL_DST clusters`);
  }
  const legacyOriginalDestinationValue = field(cluster, 'original_dst_lb_config');
  if (!isOriginalDestination && legacyOriginalDestinationValue !== undefined) {
    throw new ConfigurationError(`${path}.original_dst_lb_config requires type ORIGINAL_DST`);
  }
  if (!isOriginalDestination && field(cluster, 'cleanup_interval') !== undefined) {
    throw new ConfigurationError(`${path}.cleanup_interval requires type ORIGINAL_DST`);
  }
  if (isOriginalDestination && field(cluster, 'load_assignment') !== undefined) {
    throw new ConfigurationError(`${path}.load_assignment cannot be configured for an ORIGINAL_DST cluster`);
  }
  const originalDestination = isOriginalDestination
    ? customOriginalDestination ?? parseOriginalDestinationClusterConfig(
      legacyOriginalDestinationValue ?? {},
      `${path}.original_dst_lb_config`,
    )
    : undefined;
  const cleanupIntervalMs = isOriginalDestination
    ? parseDuration(field(cluster, 'cleanup_interval'), `${path}.cleanup_interval`, 5_000)
    : undefined;
  if (cleanupIntervalMs !== undefined && cleanupIntervalMs <= 0) {
    throw new ConfigurationError(`${path}.cleanup_interval must be greater than zero`);
  }
  if (!isEds && field(cluster, 'eds_cluster_config') !== undefined) {
    throw new ConfigurationError(`${path}.eds_cluster_config requires type EDS`);
  }
  const edsCluster = isEds
    ? parseEdsClusterConfig(field(cluster, 'eds_cluster_config'), `${path}.eds_cluster_config`, name)
    : undefined;
  if (!isDns) {
    rejectConfiguredFields(cluster, path, [
      'dns_failure_refresh_rate',
      'dns_jitter',
      'dns_lookup_family',
      'dns_refresh_rate',
    ], 'DNS cluster behavior');
  }
  const dnsRefreshRateMs = isDns
    ? parseDuration(field(cluster, 'dns_refresh_rate'), `${path}.dns_refresh_rate`, 5_000)
    : undefined;
  if (dnsRefreshRateMs !== undefined && dnsRefreshRateMs <= 1) {
    throw new ConfigurationError(`${path}.dns_refresh_rate must be greater than 1ms`);
  }
  const dnsFailureRefreshRate = isDns
    ? parseDnsFailureRefreshRate(field(cluster, 'dns_failure_refresh_rate'), `${path}.dns_failure_refresh_rate`)
    : undefined;
  const dnsJitterMs = isDns
    ? parseDuration(field(cluster, 'dns_jitter'), `${path}.dns_jitter`, 0)
    : undefined;
  const dnsLookupFamily = isDns
    ? parseDnsLookupFamily(field(cluster, 'dns_lookup_family'), `${path}.dns_lookup_family`)
    : undefined;
  const protocolSelection = field(cluster, 'protocol_selection');
  if (protocolSelection !== undefined && protocolSelection !== 0 && protocolSelection !== 'USE_CONFIGURED_PROTOCOL') {
    throw new ConfigurationError(`${path}.protocol_selection USE_DOWNSTREAM_PROTOCOL requires downstream protocol selection for upstream pools`);
  }
  const transportSocketValue = field(cluster, 'transport_socket');
  const transportSocketPath = `${path}.transport_socket`;
  let upstreamTls: UpstreamTlsConfig | undefined;
  let upstreamProxyProtocol: UpstreamProxyProtocolConfig | undefined;
  let upstreamTlsConfigPath = `${transportSocketPath}.typed_config`;
  if (transportSocketValue !== undefined) {
    const transportSocket = object(transportSocketValue, transportSocketPath);
    const transportSocketName = field(transportSocket, 'name');
    if (transportSocketName === 'envoy.transport_sockets.tls') {
      upstreamTls = parseUpstreamTlsContext(transportSocket, transportSocketPath);
    } else if (transportSocketName === 'envoy.transport_sockets.upstream_proxy_protocol') {
      const parsed = parseUpstreamProxyProtocolTransport(transportSocket, transportSocketPath);
      upstreamProxyProtocol = {
        version: parsed.version,
        ...(parsed.addedTlvs === undefined ? {} : { addedTlvs: parsed.addedTlvs }),
        ...(parsed.passThroughTlvs === undefined ? {} : { passThroughTlvs: parsed.passThroughTlvs }),
      };
      upstreamTls = parsed.upstreamTls;
      upstreamTlsConfigPath = parsed.tlsConfigPath ?? `${transportSocketPath}.typed_config.transport_socket.typed_config`;
    } else {
      throw new ConfigurationError(`${transportSocketPath}.name must identify envoy.transport_sockets.tls or envoy.transport_sockets.upstream_proxy_protocol`);
    }
  }
  if (clusterHttpProtocol.upstreamProtocol === 'HTTP2'
    && upstreamTls !== undefined
    && upstreamTls.alpnProtocols.length > 0
    && !upstreamTls.alpnProtocols.includes('h2')) {
    throw new ConfigurationError(`${upstreamTlsConfigPath}.common_tls_context.alpn_protocols must include h2 for an HTTP/2 cluster`);
  }
  const healthChecks = parseActiveHealthChecks(
    field(cluster, 'health_checks'),
    `${path}.health_checks`,
    clusterHttpProtocol.upstreamProtocol,
  );
  const outlierDetection = parseOutlierDetection(field(cluster, 'outlier_detection'), `${path}.outlier_detection`);
  const circuitBreakerLimits = parseCircuitBreakerLimits(
    field(cluster, 'circuit_breakers'),
    `${path}.circuit_breakers`,
  );
  rejectConfiguredFields(cluster, path, [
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
  ], 'its corresponding cluster feature');
  const commonLbConfigValue = field(cluster, 'common_lb_config');
  let healthyPanicThreshold = 50;
  let failTrafficOnPanic = false;
  let localityWeighted = false;
  let zoneAware: ZoneAwareLbConfig | undefined;
  let consistentHashing: ConsistentHashingLbConfig | undefined;
  let commonLocalityConfigConfigured = false;
  if (hasConfiguredValue(commonLbConfigValue)) {
    const commonLbConfig = object(commonLbConfigValue, `${path}.common_lb_config`);
    validateProtoFields(commonLbConfig, `${path}.common_lb_config`, 'commonLbConfig');
    rejectConfiguredFields(commonLbConfig, `${path}.common_lb_config`, [
      'close_connections_on_host_set_change',
      'ignore_new_hosts_until_first_hc',
      'override_host_status',
      'update_merge_window',
    ], 'its load-balancing behavior');
    const consistentHashingValue = field(commonLbConfig, 'consistent_hashing_lb_config');
    if (consistentHashingValue !== undefined && consistentHashingValue !== null) {
      consistentHashing = parseConsistentHashingConfig(
        consistentHashingValue,
        `${path}.common_lb_config.consistent_hashing_lb_config`,
        false,
      );
    }
    const healthyPanicThresholdValue = field(commonLbConfig, 'healthy_panic_threshold');
    if (healthyPanicThresholdValue !== undefined) {
      const threshold = object(healthyPanicThresholdValue, `${path}.common_lb_config.healthy_panic_threshold`);
      validateProtoFields(threshold, `${path}.common_lb_config.healthy_panic_threshold`, 'percent');
      const rawValue = field(threshold, 'value') ?? 0;
      if (typeof rawValue !== 'number' || !Number.isFinite(rawValue) || rawValue < 0 || rawValue > 100) {
        throw new ConfigurationError(`${path}.common_lb_config.healthy_panic_threshold.value must be a percentage from 0 through 100`);
      }
      healthyPanicThreshold = Math.trunc(rawValue);
    }
    const localityWeightedConfigValue = field(commonLbConfig, 'locality_weighted_lb_config');
    if (localityWeightedConfigValue !== undefined && localityWeightedConfigValue !== null) {
      const localityWeightedConfig = object(
        localityWeightedConfigValue,
        `${path}.common_lb_config.locality_weighted_lb_config`,
      );
      validateProtoFields(localityWeightedConfig, `${path}.common_lb_config.locality_weighted_lb_config`, 'localityWeightedLbConfig');
      localityWeighted = true;
      commonLocalityConfigConfigured = true;
    }
    const zoneAwareConfigValue = field(commonLbConfig, 'zone_aware_lb_config');
    if (zoneAwareConfigValue !== undefined && zoneAwareConfigValue !== null) {
      if (localityWeighted) {
        throw new ConfigurationError(`${path}.common_lb_config must configure only one locality mode`);
      }
      const zoneAwareConfig = object(zoneAwareConfigValue, `${path}.common_lb_config.zone_aware_lb_config`);
      validateProtoFields(zoneAwareConfig, `${path}.common_lb_config.zone_aware_lb_config`, 'zoneAwareLbConfig');
      zoneAware = parseZoneAwareLbConfig(
        zoneAwareConfig,
        `${path}.common_lb_config.zone_aware_lb_config`,
        false,
      );
      failTrafficOnPanic = zoneAware.failTrafficOnPanic;
      commonLocalityConfigConfigured = true;
    }
  }
  const endpoints: Endpoint[] = [];
  const loadAssignmentValue = field(cluster, 'load_assignment');
  if (isEds && loadAssignmentValue !== undefined) {
    throw new ConfigurationError(`${path}.load_assignment cannot be configured on an EDS cluster`);
  }
  const localityEndpoints = isStatic || isDns
    ? (() => {
      const loadAssignment = object(loadAssignmentValue, `${path}.load_assignment`);
      validateProtoFields(loadAssignment, `${path}.load_assignment`, 'clusterLoadAssignment');
      rejectConfiguredFields(loadAssignment, `${path}.load_assignment`, ['named_endpoints', 'policy']);
      if (field(loadAssignment, 'cluster_name') !== name) {
        throw new ConfigurationError(`${path}.load_assignment.cluster_name must match ${name}`);
      }
      return array(field(loadAssignment, 'endpoints'), `${path}.load_assignment.endpoints`);
    })()
    : [];
  for (let localityIndex = 0; localityIndex < localityEndpoints.length; localityIndex += 1) {
    const localityPath = `${path}.load_assignment.endpoints[${localityIndex}]`;
    const locality = object(localityEndpoints[localityIndex], localityPath);
    validateProtoFields(locality, localityPath, 'localityLbEndpoints');
    rejectConfiguredFields(locality, localityPath, [
      'leds_cluster_locality_config',
      'load_balancer_endpoints',
      'metadata',
      'proximity',
    ]);
    const localityValue = field(locality, 'locality');
    let endpointLocality: EndpointLocality | undefined;
    if (localityValue !== undefined) {
      const localityConfig = object(localityValue, `${localityPath}.locality`);
      validateProtoFields(localityConfig, `${localityPath}.locality`, 'locality');
      endpointLocality = {
        ...(field(localityConfig, 'region') === undefined
          ? {}
          : { region: stringValue(field(localityConfig, 'region'), `${localityPath}.locality.region`) }),
        ...(field(localityConfig, 'zone') === undefined
          ? {}
          : { zone: stringValue(field(localityConfig, 'zone'), `${localityPath}.locality.zone`) }),
        ...(field(localityConfig, 'sub_zone') === undefined
          ? {}
          : { subZone: stringValue(field(localityConfig, 'sub_zone'), `${localityPath}.locality.sub_zone`) }),
      };
    }
    const localityWeightValue = field(locality, 'load_balancing_weight');
    const localityWeight = localityWeightValue === undefined
      ? undefined
      : uintValue(localityWeightValue, `${localityPath}.load_balancing_weight`, 4_294_967_295);
    if (localityWeight === 0) {
      throw new ConfigurationError(`${localityPath}.load_balancing_weight must be greater than zero`);
    }
    const priorityValue = field(locality, 'priority');
    const priority = priorityValue === undefined
      ? 0
      : integer(priorityValue, `${localityPath}.priority`, 0, 128);
    const lbEndpoints = array(field(locality, 'lb_endpoints'), `${localityPath}.lb_endpoints`);
    for (let endpointIndex = 0; endpointIndex < lbEndpoints.length; endpointIndex += 1) {
      const endpointPath = `${localityPath}.lb_endpoints[${endpointIndex}]`;
      const lbEndpoint = object(lbEndpoints[endpointIndex], endpointPath);
      validateProtoFields(lbEndpoint, endpointPath, 'lbEndpoint');
      rejectConfiguredFields(lbEndpoint, endpointPath, ['endpoint_name']);
      const endpointMetadataValue = field(lbEndpoint, 'metadata');
      const endpointMetadata = parseFilterMetadata(endpointMetadataValue, `${endpointPath}.metadata`);
      const proxyProtocolAddedTlvs = endpointProxyProtocolAddedTlvsFromMetadata(
        endpointMetadataValue,
        `${endpointPath}.metadata`,
      );
      const endpointHashKey = endpointHashKeyFromMetadata(endpointMetadataValue, `${endpointPath}.metadata`);
      const endpointLbMetadata = lbMetadataFromCoreMetadata(endpointMetadataValue, `${endpointPath}.metadata`);
      const healthStatus = parseEndpointHealthStatus(field(lbEndpoint, 'health_status'), `${endpointPath}.health_status`);
      const endpoint = object(field(lbEndpoint, 'endpoint'), `${endpointPath}.endpoint`);
      validateProtoFields(endpoint, `${endpointPath}.endpoint`, 'endpoint');
      if (field(endpoint, 'additional_addresses') !== undefined) {
        throw new ConfigurationError(`${endpointPath}.endpoint.additional_addresses requires multi-address endpoint selection`);
      }
      rejectConfiguredFields(endpoint, `${endpointPath}.endpoint`, ['health_check_config', 'observability_name']);
      const hostnameValue = field(endpoint, 'hostname');
      const hostname = hostnameValue === undefined ? undefined : stringValue(hostnameValue, `${endpointPath}.endpoint.hostname`);
      const address = parseAddress(field(endpoint, 'address'), `${endpointPath}.endpoint.address`, false, isStatic);
      if (isDns && address.kind === 'pipe') {
        throw new ConfigurationError(`${endpointPath}.endpoint.address.pipe requires a STATIC or EDS cluster`);
      }
      const weightValue = field(lbEndpoint, 'load_balancing_weight');
      const weight = weightValue === undefined ? 1 : integer(weightValue, `${endpointPath}.load_balancing_weight`, 1, 4_294_967_295);
      endpoints.push({
        ...address,
        weight,
        healthStatus,
        ...(endpointMetadata === undefined ? {} : { metadata: endpointMetadata }),
        ...(proxyProtocolAddedTlvs === undefined ? {} : { proxyProtocolAddedTlvs }),
        ...(endpointHashKey === undefined ? {} : { hashKey: endpointHashKey }),
        ...(endpointLbMetadata === undefined ? {} : { lbMetadata: endpointLbMetadata }),
        ...(priority === 0 ? {} : { priority }),
        ...(endpointLocality === undefined ? {} : { locality: endpointLocality }),
        ...(endpointLocality === undefined || localityWeight === undefined ? {} : { localityWeight }),
        ...(hostname ? { hostname } : isDns && address.kind === 'socket_address' ? { hostname: address.host } : {}),
      });
    }
  }
  validateEndpointHealthCheckCompatibility(endpoints, healthChecks, path);
  if (upstreamTls?.autoSniSanValidation && upstreamTls.sni === undefined
    && endpoints.some((endpoint) => endpoint.hostname === undefined && !isDns)) {
    throw new ConfigurationError(`${path}.transport_socket.typed_config.auto_host_sni requires endpoint.hostname when auto_sni_san_validation is enabled`);
  }
  const lbPolicyNames: Record<number, string> = {
    0: 'ROUND_ROBIN',
    1: 'LEAST_REQUEST',
    2: 'RING_HASH',
    3: 'RANDOM',
    5: 'MAGLEV',
    6: 'CLUSTER_PROVIDED',
    7: 'LOAD_BALANCING_POLICY_CONFIG',
  };
  const configuredLbPolicy = field(cluster, 'lb_policy');
  const lbPolicyName = configuredLbPolicy === undefined
    ? 'ROUND_ROBIN'
    : typeof configuredLbPolicy === 'number'
      ? lbPolicyNames[integer(configuredLbPolicy, `${path}.lb_policy`, 0, 7)]
      : typeof configuredLbPolicy === 'string'
        ? configuredLbPolicy
        : undefined;
  if (lbPolicyName === undefined || !Object.values(lbPolicyNames).includes(lbPolicyName)) {
    throw new ConfigurationError(`${path}.lb_policy must be a supported Envoy load-balancer enum`);
  }
  const loadBalancingPolicyValue = field(cluster, 'load_balancing_policy');
  const loadBalancingPolicy = loadBalancingPolicyValue === undefined
    ? undefined
    : parseLoadBalancingPolicy(loadBalancingPolicyValue, `${path}.load_balancing_policy`);
  if (loadBalancingPolicyValue !== undefined && loadBalancingPolicy === undefined) {
    throw new ConfigurationError(`${path}.load_balancing_policy must include a supported load-balancing policy`);
  }
  const legacySubsetValue = field(cluster, 'lb_subset_config');
  const legacySubset = legacySubsetValue === undefined
    ? undefined
    : parseLegacySubsetConfig(legacySubsetValue, `${path}.lb_subset_config`);
  if (loadBalancingPolicy !== undefined && legacySubsetValue !== undefined) {
    throw new ConfigurationError(`${path}.load_balancing_policy cannot be combined with lb_subset_config`);
  }
  const leastRequestConfigValue = field(cluster, 'least_request_lb_config');
  const roundRobinConfigValue = field(cluster, 'round_robin_lb_config');
  const ringHashConfigValue = field(cluster, 'ring_hash_lb_config');
  const maglevConfigValue = field(cluster, 'maglev_lb_config');
  const leastRequestConfig = leastRequestConfigValue === undefined
    ? undefined
    : object(leastRequestConfigValue, `${path}.least_request_lb_config`);
  let lbPolicy: Cluster['lbPolicy'];
  let leastRequestSelectionMethod: 'N_CHOICES' | 'FULL_SCAN' = 'N_CHOICES';
  let leastRequestChoiceCount = 2;
  let leastRequestActiveRequestBias = 1;
  let slowStart: SlowStartConfig | undefined;
  let ringHash: RingHashLbConfig | undefined;
  let maglev: MaglevLbConfig | undefined;
  let subset: SubsetLbConfig | undefined;
  if (isOriginalDestination) {
    if (lbPolicyName !== 'CLUSTER_PROVIDED') {
      throw new ConfigurationError(`${path}.lb_policy must be CLUSTER_PROVIDED for an ORIGINAL_DST cluster`);
    }
    if (loadBalancingPolicyValue !== undefined) {
      throw new ConfigurationError(`${path}.load_balancing_policy cannot be configured for an ORIGINAL_DST cluster`);
    }
    if (commonLbConfigValue !== undefined || legacySubsetValue !== undefined
      || leastRequestConfigValue !== undefined || roundRobinConfigValue !== undefined
      || ringHashConfigValue !== undefined || maglevConfigValue !== undefined) {
      throw new ConfigurationError(`${path} cannot combine ORIGINAL_DST with endpoint load-balancer settings`);
    }
    lbPolicy = 'ROUND_ROBIN';
  } else if (loadBalancingPolicy !== undefined) {
    if (loadBalancingPolicy.clusterProvided === true) {
      throw new ConfigurationError(`${path}.load_balancing_policy ClusterProvided requires an aggregate cluster`);
    }
    if (commonLocalityConfigConfigured || consistentHashing !== undefined) {
      throw new ConfigurationError(`${path}.load_balancing_policy cannot be combined with common load-balancer configuration`);
    }
    if (leastRequestConfigValue !== undefined || roundRobinConfigValue !== undefined || ringHashConfigValue !== undefined || maglevConfigValue !== undefined) {
      throw new ConfigurationError(`${path}.load_balancing_policy cannot be combined with legacy load-balancer configuration`);
    }
    lbPolicy = loadBalancingPolicy.lbPolicy;
    leastRequestChoiceCount = loadBalancingPolicy.choiceCount;
    leastRequestSelectionMethod = loadBalancingPolicy.selectionMethod;
    leastRequestActiveRequestBias = loadBalancingPolicy.activeRequestBias;
    slowStart = loadBalancingPolicy.slowStart;
    localityWeighted = loadBalancingPolicy.localityWeighted;
    zoneAware = loadBalancingPolicy.zoneAware;
    ringHash = loadBalancingPolicy.ringHash;
    maglev = loadBalancingPolicy.maglev;
    consistentHashing = loadBalancingPolicy.consistentHashing;
    subset = loadBalancingPolicy.subset;
    failTrafficOnPanic = zoneAware?.failTrafficOnPanic ?? failTrafficOnPanic;
  } else {
    if (lbPolicyName === 'LOAD_BALANCING_POLICY_CONFIG') {
      throw new ConfigurationError(`${path}.lb_policy LOAD_BALANCING_POLICY_CONFIG requires load_balancing_policy`);
    }
    if (lbPolicyName !== 'ROUND_ROBIN' && lbPolicyName !== 'LEAST_REQUEST' && lbPolicyName !== 'RANDOM'
      && lbPolicyName !== 'RING_HASH' && lbPolicyName !== 'MAGLEV') {
      throw new ConfigurationError(`${path}.lb_policy supports ROUND_ROBIN, LEAST_REQUEST, RANDOM, RING_HASH, and MAGLEV`);
    }
    lbPolicy = lbPolicyName;
    subset = legacySubset;
    localityWeighted = localityWeighted || legacySubset?.localityWeightAware === true;
    if (ringHashConfigValue !== undefined) {
      if (lbPolicy !== 'RING_HASH') throw new ConfigurationError(`${path}.ring_hash_lb_config requires RING_HASH`);
      ringHash = parseRingHashConfig(ringHashConfigValue, `${path}.ring_hash_lb_config`, false);
    } else if (lbPolicy === 'RING_HASH') {
      ringHash = parseRingHashConfig({}, `${path}.ring_hash_lb_config`, false);
    }
    if (maglevConfigValue !== undefined) {
      if (lbPolicy !== 'MAGLEV') throw new ConfigurationError(`${path}.maglev_lb_config requires MAGLEV`);
      maglev = parseMaglevConfig(maglevConfigValue, `${path}.maglev_lb_config`, false);
    } else if (lbPolicy === 'MAGLEV') {
      maglev = parseMaglevConfig({}, `${path}.maglev_lb_config`, false);
    }
    if (consistentHashing !== undefined && lbPolicy !== 'RING_HASH' && lbPolicy !== 'MAGLEV') {
      throw new ConfigurationError(`${path}.common_lb_config.consistent_hashing_lb_config requires RING_HASH or MAGLEV`);
    }
    if (leastRequestConfig !== undefined) {
      validateProtoFields(leastRequestConfig, `${path}.least_request_lb_config`, 'leastRequestLbConfig');
      if (lbPolicy !== 'LEAST_REQUEST') {
        throw new ConfigurationError(`${path}.least_request_lb_config requires LEAST_REQUEST`);
      }
      slowStart = parseSlowStartConfig(
        field(leastRequestConfig, 'slow_start_config'),
        `${path}.least_request_lb_config.slow_start_config`,
      );
      leastRequestChoiceCount = field(leastRequestConfig, 'choice_count') === undefined
        ? 2
        : uintValue(field(leastRequestConfig, 'choice_count'), `${path}.least_request_lb_config.choice_count`, 4_294_967_295);
      if (leastRequestChoiceCount < 2) {
        throw new ConfigurationError(`${path}.least_request_lb_config.choice_count must be at least 2`);
      }
      const activeRequestBiasValue = field(leastRequestConfig, 'active_request_bias');
      if (activeRequestBiasValue !== undefined) {
        leastRequestActiveRequestBias = parseRuntimeDouble(activeRequestBiasValue, `${path}.least_request_lb_config.active_request_bias`);
      }
    }
    if (roundRobinConfigValue !== undefined) {
      const roundRobinConfig = object(roundRobinConfigValue, `${path}.round_robin_lb_config`);
      validateProtoFields(roundRobinConfig, `${path}.round_robin_lb_config`, 'roundRobinLbConfig');
      if (lbPolicy !== 'ROUND_ROBIN') {
        throw new ConfigurationError(`${path}.round_robin_lb_config requires ROUND_ROBIN`);
      }
      slowStart = parseSlowStartConfig(
        field(roundRobinConfig, 'slow_start_config'),
        `${path}.round_robin_lb_config.slow_start_config`,
      );
    }
  }
  const connectTimeoutMs = parseDuration(field(cluster, 'connect_timeout'), `${path}.connect_timeout`, 5_000);
  if (connectTimeoutMs === 0) throw new ConfigurationError(`${path}.connect_timeout must be greater than zero`);
  return {
    name,
    discoveryType: isOriginalDestination
      ? 'ORIGINAL_DST'
      : isStrictDns ? 'STRICT_DNS' : isLogicalDns ? 'LOGICAL_DNS' : isEds ? 'EDS' : 'STATIC',
    ...(clusterMetadata === undefined ? {} : { metadata: clusterMetadata }),
    endpoints,
    ...(originalDestination === undefined ? {} : { originalDestination }),
    ...(cleanupIntervalMs === undefined ? {} : { cleanupIntervalMs }),
    ...(dnsRefreshRateMs === undefined ? {} : { dnsRefreshRateMs }),
    ...(dnsFailureRefreshRate === undefined ? {} : {
      dnsFailureRefreshBaseIntervalMs: dnsFailureRefreshRate.baseIntervalMs,
      dnsFailureRefreshMaxIntervalMs: dnsFailureRefreshRate.maxIntervalMs,
    }),
    ...(dnsJitterMs === undefined ? {} : { dnsJitterMs }),
    ...(dnsLookupFamily === undefined ? {} : { dnsLookupFamily }),
    ...(edsCluster === undefined ? {} : {
      edsResourceName: edsCluster.resourceName,
      edsInitialFetchTimeoutMs: edsCluster.initialFetchTimeoutMs,
    }),
    upstreamProtocol: clusterHttpProtocol.upstreamProtocol,
    http2ProtocolOptions: clusterHttpProtocol.http2ProtocolOptions,
    ...(clusterHttpProtocol.maxRequestsPerConnection === undefined
      ? {}
      : { maxRequestsPerConnection: clusterHttpProtocol.maxRequestsPerConnection }),
    ...(upstreamTls === undefined ? {} : { upstreamTls }),
    ...(upstreamProxyProtocol === undefined ? {} : { upstreamProxyProtocol }),
    healthChecks,
    ...(outlierDetection === undefined ? {} : { outlierDetection }),
    circuitBreakerMaxConnections: circuitBreakerLimits.maxConnections,
    circuitBreakerMaxConnectionsPerHost: circuitBreakerLimits.maxConnectionsPerHost,
    circuitBreakerMaxConnectionPools: circuitBreakerLimits.maxConnectionPools,
    circuitBreakerMaxPendingRequests: circuitBreakerLimits.maxPendingRequests,
    circuitBreakerMaxRequests: circuitBreakerLimits.maxRequests,
    circuitBreakerMaxRetries: circuitBreakerLimits.maxRetries,
    lbPolicy,
    ...(loadBalancingPolicy === undefined ? {} : { lbPolicyConfig: loadBalancingPolicy }),
    ...(subset === undefined ? {} : { subset }),
    ...(ringHash === undefined ? {} : { ringHash }),
    ...(maglev === undefined ? {} : { maglev }),
    ...(consistentHashing === undefined ? {} : { consistentHashing }),
    ...(clusterHttpProtocol.hashPolicies.length === 0 ? {} : { upstreamHashPolicies: clusterHttpProtocol.hashPolicies }),
    leastRequestChoiceCount,
    leastRequestSelectionMethod,
    leastRequestActiveRequestBias,
    ...(slowStart === undefined ? {} : { slowStart }),
    localityWeighted,
    ...(zoneAware === undefined ? {} : { zoneAware }),
    healthyPanicThreshold,
    failTrafficOnPanic,
    ...(clusterHttpProtocol.requestMirrorPolicies.length === 0 ? {} : { requestMirrorPolicies: clusterHttpProtocol.requestMirrorPolicies }),
    connectTimeoutMs,
  };
}

export function parseXdsCluster(value: unknown, index = 0): Cluster {
  return parseCluster(value, index, 'DiscoveryResponse.resources');
}

export function validateClusterReferences(
  clusters: Cluster[],
  allowMissing = false,
  localClusterName?: string,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  if (localClusterName !== undefined) {
    const localCluster = clustersByName.get(localClusterName);
    if (localCluster === undefined) {
      throw new ConfigurationError(`cluster_manager.local_cluster_name references unknown static cluster ${localClusterName}`);
    }
    if (localCluster.discoveryType === 'AGGREGATE') {
      throw new ConfigurationError(`cluster_manager.local_cluster_name ${localClusterName} must reference a non-aggregate cluster`);
    }
    if (localCluster.endpoints.some((endpoint) => (endpoint.priority ?? 0) !== 0)) {
      throw new ConfigurationError(`cluster_manager.local_cluster_name ${localClusterName} must contain only priority-zero endpoints`);
    }
  }
  const active = new Set<string>();
  const complete = new Set<string>();
  const visit = (clusterName: string, chain: string[]): void => {
    const cluster = clustersByName.get(clusterName);
    if (cluster === undefined || cluster.discoveryType !== 'AGGREGATE' || complete.has(clusterName)) return;
    if (active.has(clusterName)) {
      throw new ConfigurationError(`aggregate cluster references form a cycle ${[...chain, clusterName].join(' -> ')}`);
    }
    active.add(clusterName);
    for (const childName of cluster.aggregateChildren ?? []) {
      if (!clustersByName.has(childName)) {
        if (allowMissing) continue;
        throw new ConfigurationError(`aggregate cluster ${clusterName} references unknown child cluster ${childName}`);
      }
      visit(childName, [...chain, clusterName]);
    }
    active.delete(clusterName);
    complete.add(clusterName);
  };
  for (const cluster of clusters) visit(cluster.name, []);
}

export function validateJwtRemoteJwksClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clusterNames = new Set(clusters.map((cluster) => cluster.name));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind !== 'jwt_authn' || !filter.enabled) continue;
        for (const provider of Object.values(filter.config.providers)) {
          const remoteJwks = provider.remoteJwks;
          if (remoteJwks === undefined || clusterNames.has(remoteJwks.httpUri.cluster) || allowMissing) continue;
          throw new ConfigurationError(
            `listener ${listener.name} JWT remote_jwks references unknown cluster ${remoteJwks.httpUri.cluster}`,
          );
        }
      }
    }
  }
}

export function validateExtAuthzClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind !== 'ext_authz' || !filter.enabled) continue;
        const cluster = clustersByName.get(filter.config.service.cluster);
        if (cluster === undefined) {
          if (allowMissing) continue;
          throw new ConfigurationError(
            `listener ${listener.name} external authorization references unknown cluster ${filter.config.service.cluster}`,
          );
        }
        if (filter.config.service.kind === 'grpc' && cluster.upstreamProtocol !== 'HTTP2') {
          throw new ConfigurationError(
            `listener ${listener.name} external authorization gRPC service cluster ${cluster.name} must use HTTP/2`,
          );
        }
      }
    }
  }
}

export function validateOAuth2ClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clusterNames = new Set(clusters.map((cluster) => cluster.name));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      for (const config of oauth2ConfigsInHttpListener(chain)) {
        const cluster = config.tokenEndpoint.cluster;
        if (clusterNames.has(cluster) || allowMissing) continue;
        throw new ConfigurationError(`listener ${listener.name} OAuth2 token_endpoint references unknown cluster ${cluster}`);
      }
    }
  }
}

export function validateHttpRateLimitClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      const filterSets = [
        chain.httpFilters ?? [],
        ...chain.upgradeConfigs.map((upgrade) => upgrade.filters ?? []),
      ];
      const filters = filterSets.flat();
      for (const filter of filters) {
        if (filter.kind !== 'rate_limit' || !filter.enabled) continue;
        const cluster = clustersByName.get(filter.config.serviceCluster);
        if (cluster === undefined) {
          if (allowMissing) continue;
          throw new ConfigurationError(
            `listener ${listener.name} rate-limit service references unknown cluster ${filter.config.serviceCluster}`,
          );
        }
        if (cluster.upstreamProtocol !== 'HTTP2') {
          throw new ConfigurationError(
            `listener ${listener.name} rate-limit service cluster ${cluster.name} must use HTTP/2`,
          );
        }
      }
    }
  }
}

export function validateHttpTracingClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      const clusterName = chain.tracing?.provider?.serviceCluster;
      if (clusterName === undefined) continue;
      const cluster = clustersByName.get(clusterName);
      if (cluster === undefined) {
        if (allowMissing) continue;
        throw new ConfigurationError(`listener ${listener.name} tracing provider references unknown cluster ${clusterName}`);
      }
      if (chain.tracing?.provider?.kind === 'opentelemetry' && cluster.upstreamProtocol !== 'HTTP2') {
        throw new ConfigurationError(`listener ${listener.name} tracing provider cluster ${cluster.name} must use HTTP/2`);
      }
    }
  }
}

export function validateUdpProxyClusters(
  clusters: readonly Cluster[],
  listeners: readonly ProxyListener[],
  allowMissing = false,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  const dnsCacheConfigs = new Map<string, DynamicForwardProxyDnsCacheConfig>();
  const registerDnsCacheConfig = (config: DynamicForwardProxyDnsCacheConfig): void => {
    const existing = dnsCacheConfigs.get(config.name);
    if (existing !== undefined && JSON.stringify(existing) !== JSON.stringify(config)) {
      throw new ConfigurationError(
        `UDP Dynamic Forward Proxy DNS cache ${config.name} must use identical settings across filters and clusters`,
      );
    }
    dnsCacheConfigs.set(config.name, config);
  };
  for (const cluster of clusters) {
    if (cluster.discoveryType === 'DYNAMIC_FORWARD_PROXY' && cluster.dynamicForwardProxyDnsCache !== undefined) {
      registerDnsCacheConfig(cluster.dynamicForwardProxyDnsCache);
    }
  }
  for (const listener of listeners) {
    if (listener.mode !== 'udp') continue;
    for (const filter of listener.udpProxy.sessionFilters) {
      if (filter.kind === 'dynamic_forward_proxy') registerDnsCacheConfig(filter.dnsCacheConfig);
      if (filter.kind === 'discovery' && filter.defaultConfig?.kind === 'dynamic_forward_proxy') {
        registerDnsCacheConfig(filter.defaultConfig.dnsCacheConfig);
      }
    }
  }
  const matcherClusters = (matcher: UdpMatcher): string[] => {
    const output: string[] = [];
    const addOnMatch = (onMatch: UdpMatcherOnMatch | undefined): void => {
      if (onMatch === undefined) return;
      if (onMatch.kind === 'route') output.push(onMatch.cluster);
      else addMatcher(onMatch.matcher);
    };
    const addMatcher = (value: UdpMatcher): void => {
      addOnMatch(value.onNoMatch);
      if (value.kind === 'tree') {
        for (const onMatch of value.matches.values()) addOnMatch(onMatch);
      } else {
        for (const entry of value.matchers) addOnMatch(entry.onMatch);
      }
    };
    addMatcher(matcher);
    return output;
  };
  for (const listener of listeners) {
    if (listener.mode !== 'udp') continue;
    const visited = new Set<string>();
    const inspect = (clusterName: string): void => {
      if (visited.has(clusterName)) return;
      visited.add(clusterName);
      const cluster = clustersByName.get(clusterName);
      if (cluster === undefined) {
        if (allowMissing) return;
        throw new ConfigurationError(`listener ${listener.name} references unknown cluster ${clusterName}`);
      }
      if (listener.udpProxy.tunnelingConfig !== undefined) {
        if (cluster.upstreamProtocol !== 'HTTP2') {
          throw new ConfigurationError(`listener ${listener.name} UDP tunnel cluster ${clusterName} must use HTTP/2`);
        }
      } else {
        if (cluster.upstreamTls !== undefined) {
          throw new ConfigurationError(`listener ${listener.name} UDP proxy cluster ${clusterName} requires datagram transport without upstream TLS`);
        }
        if (cluster.endpoints.some((endpoint) => endpoint.kind !== 'socket_address')) {
          throw new ConfigurationError(`listener ${listener.name} UDP proxy cluster ${clusterName} requires socket-address endpoints`);
        }
      }
      if (cluster.discoveryType === 'AGGREGATE') {
        for (const childName of cluster.aggregateChildren ?? []) inspect(childName);
      }
    };
    const routeClusters = [
      ...(listener.udpProxy.cluster === undefined ? [] : [listener.udpProxy.cluster]),
      ...(listener.udpProxy.matcher === undefined ? [] : matcherClusters(listener.udpProxy.matcher)),
    ];
    for (const clusterName of routeClusters) inspect(clusterName);
    const dynamicFilterConfigs = listener.udpProxy.sessionFilters.flatMap((filter) => {
      if (filter.kind === 'dynamic_forward_proxy') return [filter];
      if (filter.kind === 'discovery' && filter.defaultConfig?.kind === 'dynamic_forward_proxy') {
        return [filter.defaultConfig];
      }
      return [];
    });
    const hasDynamicFilterDiscovery = listener.udpProxy.sessionFilters.some((filter) =>
      filter.kind === 'discovery'
        && filter.typeUrls.includes('type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.dynamic_forward_proxy.v3.FilterConfig'));
    for (const clusterName of routeClusters) {
      const cluster = clustersByName.get(clusterName);
      if (cluster?.discoveryType !== 'DYNAMIC_FORWARD_PROXY') continue;
      if (listener.udpProxy.tunnelingConfig !== undefined) {
        throw new ConfigurationError(`listener ${listener.name} cannot combine a dynamic forward proxy cluster with UDP tunneling`);
      }
      if (dynamicFilterConfigs.length === 0 && !hasDynamicFilterDiscovery && !allowMissing) {
        throw new ConfigurationError(`listener ${listener.name} dynamic forward proxy cluster ${clusterName} requires the UDP dynamic forward proxy session filter`);
      }
      const matchingFilter = dynamicFilterConfigs.every((filter) =>
        JSON.stringify(filter.dnsCacheConfig) === JSON.stringify(cluster.dynamicForwardProxyDnsCache));
      if (!matchingFilter && dynamicFilterConfigs.length > 0) {
        throw new ConfigurationError(`listener ${listener.name} UDP dynamic forward proxy filter DNS cache config must match cluster ${clusterName}`);
      }
    }
    for (const filter of listener.udpProxy.sessionFilters) {
      const extAuthz = filter.kind === 'ext_authz'
        ? filter
        : filter.kind === 'discovery' ? filter.defaultConfig : undefined;
      if (extAuthz?.kind !== 'ext_authz') continue;
      const cluster = clustersByName.get(extAuthz.service.cluster);
      if (cluster === undefined) {
        if (allowMissing) continue;
        throw new ConfigurationError(
          `listener ${listener.name} UDP session external authorization references unknown cluster ${extAuthz.service.cluster}`,
        );
      }
      if (cluster.upstreamProtocol !== 'HTTP2') {
        throw new ConfigurationError(
          `listener ${listener.name} UDP session external authorization cluster ${cluster.name} must use HTTP/2`,
        );
      }
    }
  }
}

function parseGrpcApiConfig(
  value: unknown,
  path: string,
  clusters: Cluster[],
  node: XdsNodeIdentity,
  source: 'ADS' | 'LRS' = 'ADS',
): XdsAdsConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'apiConfigSource');
  const apiType = field(config, 'api_type');
  const isDeltaGrpc = apiType === 'DELTA_GRPC' || apiType === 3;
  if ((apiType !== 'GRPC' && apiType !== 2 && !isDeltaGrpc) || (source === 'LRS' && isDeltaGrpc)) {
    throw new ConfigurationError(`${path}.api_type must be ${source === 'LRS' ? 'GRPC' : 'GRPC or DELTA_GRPC'} for ${source}`);
  }
  const transportApiVersion = field(config, 'transport_api_version');
  if (transportApiVersion !== undefined
    && transportApiVersion !== 'AUTO'
    && transportApiVersion !== 'V3'
    && transportApiVersion !== 0
    && transportApiVersion !== 2) {
    throw new ConfigurationError(`${path}.transport_api_version must be V3`);
  }
  rejectPresentFields(config, path, ['cluster_names', 'config_validators', 'rate_limit_settings', 'refresh_delay', 'request_timeout'], `its ${source} behavior`);
  const grpcServices = array(field(config, 'grpc_services'), `${path}.grpc_services`);
  if (grpcServices.length !== 1) {
    throw new ConfigurationError(`${path}.grpc_services must contain one supported Envoy gRPC service`);
  }
  const servicePath = `${path}.grpc_services[0]`;
  const service = object(grpcServices[0], servicePath);
  validateProtoFields(service, servicePath, 'grpcService');
  if (field(service, 'envoy_grpc') === undefined || field(service, 'google_grpc') !== undefined) {
    throw new ConfigurationError(`${servicePath} must use envoy_grpc`);
  }
    rejectPresentFields(service, servicePath, ['initial_metadata', 'retry_policy', 'timeout'], `its ${source} gRPC service behavior`);
  const envoyGrpcPath = `${servicePath}.envoy_grpc`;
  const envoyGrpc = object(field(service, 'envoy_grpc'), envoyGrpcPath);
  validateProtoFields(envoyGrpc, envoyGrpcPath, 'envoyGrpc');
  rejectPresentFields(envoyGrpc, envoyGrpcPath, ['retry_policy'], `its ${source} Envoy gRPC behavior`);
  const maxReceiveMessageLengthValue = field(envoyGrpc, 'max_receive_message_length');
  let maxReceiveMessageLength: number | undefined;
  if (maxReceiveMessageLengthValue !== undefined) {
    maxReceiveMessageLength = uintValue(maxReceiveMessageLengthValue, `${envoyGrpcPath}.max_receive_message_length`, 0xffff_ffff);
  }
  if (booleanValue(field(envoyGrpc, 'skip_envoy_headers'), `${envoyGrpcPath}.skip_envoy_headers`, false)) {
    throw new ConfigurationError(`${envoyGrpcPath}.skip_envoy_headers requires Envoy-generated gRPC header behavior`);
  }
  const clusterName = requiredString(field(envoyGrpc, 'cluster_name'), `${envoyGrpcPath}.cluster_name`);
  const serverCluster = clusters.find((cluster) => cluster.name === clusterName);
  if (serverCluster === undefined) {
    throw new ConfigurationError(`${envoyGrpcPath}.cluster_name references unknown cluster ${clusterName}`);
  }
  if (serverCluster.edsResourceName !== undefined) {
    throw new ConfigurationError(`${envoyGrpcPath}.cluster_name must name a static cluster`);
  }
  if (serverCluster.upstreamProtocol !== 'HTTP2') {
    throw new ConfigurationError(`${envoyGrpcPath}.cluster_name must use HTTP/2`);
  }
  const authorityValue = field(envoyGrpc, 'authority');
  const authority = authorityValue === undefined
    ? undefined
    : stringValue(authorityValue, `${envoyGrpcPath}.authority`);
  if (authority !== undefined && /[\r\n]/.test(authority)) {
    throw new ConfigurationError(`${envoyGrpcPath}.authority must be a valid HTTP header value`);
  }
  return {
    apiType: isDeltaGrpc ? 'DELTA_GRPC' : 'GRPC',
    clusterName,
    ...(authority === undefined || authority === '' ? {} : { authority }),
    node,
    ...(maxReceiveMessageLength === undefined ? {} : { maxReceiveMessageLength }),
    setNodeOnFirstMessageOnly: booleanValue(
      field(config, 'set_node_on_first_message_only'),
      `${path}.set_node_on_first_message_only`,
      false,
    ),
  };
}

function tlsConfigurationsInListener(listener: ProxyListener): Array<DownstreamTlsConfig | undefined> {
  if (listener.mode === 'udp') return [];
  const chains = [
    listener,
    ...(listener.filterChains ?? []),
    ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
  ];
  return chains.map((chain) => chain.tls);
}

function oauth2ConfigsInHttpListener(listener: HttpListener): OAuth2Config[] {
  const configs: OAuth2Config[] = [];
  const addPerRoute = (perRoute: OAuth2PerRouteConfig | undefined): void => {
    if (perRoute?.disabled === false) configs.push(perRoute.config);
  };
  const addRoutes = (virtualHosts: readonly VirtualHost[]): void => {
    for (const virtualHost of virtualHosts) {
      addPerRoute(virtualHost.oauth2PerRouteConfig);
      for (const route of virtualHost.routes) {
        addPerRoute(route.oauth2PerRouteConfig);
        if (route.action.kind === 'weighted_clusters') {
          for (const cluster of route.action.clusters) addPerRoute(cluster.oauth2PerRouteConfig);
        }
      }
    }
  };
  addPerRoute(listener.oauth2PerRouteConfig);
  addRoutes(listener.virtualHosts);
  for (const scope of listener.scopedRoutes?.scopes ?? []) {
    if (scope.routeConfiguration === undefined) continue;
    addPerRoute(scope.routeConfiguration.oauth2PerRouteConfig);
    addRoutes(scope.routeConfiguration.virtualHosts);
  }
  const filters = [
    ...(listener.httpFilters ?? []),
    ...listener.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
  ];
  for (const filter of filters) {
    if (filter.kind === 'oauth2' && filter.enabled && filter.config !== undefined) configs.push(filter.config);
  }
  return configs;
}

export function oauth2SecretReferences(listeners: readonly ProxyListener[]): SdsSecretReference[] {
  const references: SdsSecretReference[] = [];
  for (const listener of listeners) {
    if (listener.mode === 'udp') continue;
    const chains = [
      listener,
      ...(listener.filterChains ?? []),
      ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
    ];
    for (const chain of chains) {
      if (chain.mode !== 'http') continue;
      for (const config of oauth2ConfigsInHttpListener(chain)) {
        references.push(config.hmacSecret);
        if (config.tokenSecret !== undefined) references.push(config.tokenSecret);
      }
    }
  }
  return references;
}

function tlsSecretReferences(
  clusters: readonly Cluster[],
  listeners: readonly ProxyListener[],
): SdsSecretReference[] {
  const references: SdsSecretReference[] = [];
  for (const cluster of clusters) {
    if (cluster.upstreamTls?.certificateSecret !== undefined) references.push(cluster.upstreamTls.certificateSecret);
    if (cluster.upstreamTls?.validationSecret !== undefined) references.push(cluster.upstreamTls.validationSecret);
  }
  for (const listener of listeners) {
    for (const tls of tlsConfigurationsInListener(listener)) {
      for (const certificate of tls?.certificates ?? []) {
        if (certificate.certificateSecret !== undefined) references.push(certificate.certificateSecret);
      }
      if (tls?.validationSecret !== undefined) references.push(tls.validationSecret);
      if (tls?.sessionTicketKeysSecret !== undefined) references.push(tls.sessionTicketKeysSecret);
    }
    if (listener.mode === 'udp') {
      for (const reference of Object.values(listener.udpProxy.tunnelingConfig?.genericSecretConfigs ?? {})) {
        references.push(reference);
      }
      continue;
    }
    const chains = [
      listener,
      ...(listener.filterChains ?? []),
      ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
    ];
    for (const chain of chains) {
      if (chain.mode !== 'http') continue;
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind === 'credential_injector' && filter.enabled) {
          references.push(filter.config.credential.secret);
        }
      }
      for (const config of oauth2ConfigsInHttpListener(chain)) {
        if (config.tokenSecret !== undefined) references.push(config.tokenSecret);
        references.push(config.hmacSecret);
      }
    }
  }
  return references;
}

function validateStaticTlsSecretReferences(
  clusters: readonly Cluster[],
  listeners: readonly ProxyListener[],
  secrets: readonly EnvoySecretConfig[],
): void {
  const staticSecrets = new Map(secrets.map((secret) => [secret.name, secret]));
  const validate = (reference: SdsSecretReference | undefined, expectedKind: EnvoySecretConfig['kind']): void => {
    if (reference === undefined || reference.source !== 'static') return;
    const secret = staticSecrets.get(reference.name);
    if (secret === undefined) throw new ConfigurationError(`static SDS secret ${reference.name} is not defined`);
    if (secret.kind !== expectedKind) {
      throw new ConfigurationError(`static SDS secret ${reference.name} must contain ${expectedKind}`);
    }
  };
  for (const cluster of clusters) {
    validate(cluster.upstreamTls?.certificateSecret, 'tls_certificate');
    validate(cluster.upstreamTls?.validationSecret, 'validation_context');
  }
  for (const listener of listeners) {
    for (const tls of tlsConfigurationsInListener(listener)) {
      for (const certificate of tls?.certificates ?? []) validate(certificate.certificateSecret, 'tls_certificate');
      validate(tls?.validationSecret, 'validation_context');
      validate(tls?.sessionTicketKeysSecret, 'session_ticket_keys');
    }
    if (listener.mode === 'udp') {
      for (const reference of Object.values(listener.udpProxy.tunnelingConfig?.genericSecretConfigs ?? {})) {
        validate(reference, 'generic_secret');
        if (reference.source !== 'static') continue;
        const secret = staticSecrets.get(reference.name);
        if (secret?.kind === 'generic_secret' && secret.secret === undefined) {
          throw new ConfigurationError(`static SDS secret ${reference.name} must contain generic_secret.secret`);
        }
      }
      continue;
    }
    const chains = [
      listener,
      ...(listener.filterChains ?? []),
      ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
    ];
    for (const chain of chains) {
      if (chain.mode !== 'http') continue;
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind !== 'credential_injector' || !filter.enabled) continue;
        const reference = filter.config.credential.secret;
        validate(reference, 'generic_secret');
        if (reference.source !== 'static') continue;
        const secret = staticSecrets.get(reference.name);
        if (secret?.kind === 'generic_secret' && secret.secret === undefined) {
          throw new ConfigurationError(`static SDS secret ${reference.name} must contain generic_secret.secret`);
        }
      }
      for (const config of oauth2ConfigsInHttpListener(chain)) {
        validate(config.hmacSecret, 'generic_secret');
        validate(config.tokenSecret, 'generic_secret');
        for (const reference of [config.hmacSecret, config.tokenSecret]) {
          if (reference?.source !== 'static') continue;
          const secret = staticSecrets.get(reference.name);
          if (secret?.kind !== 'generic_secret') continue;
          const supportsMultipleValues = reference === config.tokenSecret && config.authType === 'PRIVATE_KEY_JWT';
          if (!supportsMultipleValues && secret.secret === undefined) {
            throw new ConfigurationError(`static SDS secret ${reference.name} must contain generic_secret.secret`);
          }
          if (supportsMultipleValues && secret.secret === undefined && secret.secrets?.private_key === undefined) {
            throw new ConfigurationError(`static SDS secret ${reference.name} must contain generic_secret.secret or generic_secret.secrets.private_key`);
          }
        }
      }
    }
  }
}

function parseNodeContextParameters(node: XdsNodeIdentity, contextParams: string[]): Record<string, string> {
  const allowed = new Set([
    'cluster',
    'id',
    'locality.region',
    'locality.sub_zone',
    'locality.zone',
    'metadata',
    'user_agent_build_version.metadata',
    'user_agent_build_version.version',
    'user_agent_name',
    'user_agent_version',
  ]);
  const result: Record<string, string> = {};
  const addValue = (name: string, value: unknown): void => {
    result[`xds.node.${name}`] = typeof value === 'string' ? value : JSON.stringify(value);
  };
  const addMetadata = (prefix: string, metadata: Record<string, unknown> | undefined): void => {
    if (metadata === undefined) return;
    for (const [key, value] of Object.entries(metadata)) {
      result[`${prefix}.${key}`] = JSON.stringify(value);
    }
  };
  for (const contextParam of contextParams) {
    if (!allowed.has(contextParam)) {
      throw new ConfigurationError(`bootstrap.node_context_params contains unsupported field ${contextParam}`);
    }
    if (contextParam === 'cluster') addValue(contextParam, node.cluster ?? '');
    else if (contextParam === 'id') addValue(contextParam, node.id ?? '');
    else if (contextParam === 'locality.region') addValue(contextParam, node.locality?.region ?? '');
    else if (contextParam === 'locality.sub_zone') addValue(contextParam, node.locality?.subZone ?? '');
    else if (contextParam === 'locality.zone') addValue(contextParam, node.locality?.zone ?? '');
    else if (contextParam === 'metadata') addMetadata('xds.node.metadata', node.metadata);
    else if (contextParam === 'user_agent_build_version.metadata') {
      addMetadata('xds.node.user_agent_build_version.metadata', node.userAgentBuildVersion?.metadata);
    } else if (contextParam === 'user_agent_build_version.version') {
      const version = node.userAgentBuildVersion?.version;
      addValue('user_agent_build_version.version', `${version?.majorNumber ?? 0}.${version?.minorNumber ?? 0}.${version?.patch ?? 0}`);
    } else if (contextParam === 'user_agent_name') addValue(contextParam, node.userAgentName ?? '');
    else if (contextParam === 'user_agent_version') addValue(contextParam, node.userAgentVersion ?? '');
  }
  return result;
}

function parseDynamicResources(
  value: unknown,
  path: string,
  clusters: Cluster[],
  listeners: ProxyListener[],
  node: XdsNodeIdentity,
  nodeContextParams: string[],
  runtimeLayers: RuntimeLayerConfig[],
): XdsAdsConfig | undefined {
  const edsClusters = clusters.filter((cluster) => cluster.edsResourceName !== undefined);
  const dynamicSecretReferences = tlsSecretReferences(clusters, listeners)
    .filter((reference) => reference.source === 'ads');
  const ldsSource = value === undefined ? undefined : field(object(value, path), 'lds_config');
  const cdsSource = value === undefined ? undefined : field(object(value, path), 'cds_config');
  const hasRdsListeners = listeners.some((listener) => listener.mode === 'http'
    && [listener, ...(listener.filterChains ?? []), ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])]
      .some((chain) => chain.mode === 'http'
        && (chain.rdsResourceName !== undefined
          || chain.scopedRoutes?.scopes.some((scope) => scope.routeConfigurationName !== undefined) === true)));
  const hasScopedRouteDiscovery = listeners.some((listener) => listener.mode === 'http'
    && [listener, ...(listener.filterChains ?? []), ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])]
      .some((chain) => chain.mode === 'http' && chain.scopedRoutes?.dynamic === true));
  const rtdsLayers = runtimeLayers.filter((layer) => layer.kind === 'rtds');
  const dynamicResourcesValue = value === undefined ? undefined : object(value, path);
  const configuredCdsLocator = dynamicResourcesValue === undefined
    ? undefined
    : field(dynamicResourcesValue, 'cds_resources_locator');
  const configuredLdsLocator = dynamicResourcesValue === undefined
    ? undefined
    : field(dynamicResourcesValue, 'lds_resources_locator');
  const cdsLocatorValue = hasConfiguredValue(configuredCdsLocator) ? configuredCdsLocator : undefined;
  const ldsLocatorValue = hasConfiguredValue(configuredLdsLocator) ? configuredLdsLocator : undefined;
  const needsAds = cdsSource !== undefined || ldsSource !== undefined
    || cdsLocatorValue !== undefined || ldsLocatorValue !== undefined || hasRdsListeners || hasScopedRouteDiscovery
    || edsClusters.length > 0 || dynamicSecretReferences.length > 0 || rtdsLayers.length > 0;
  const missingAdsMessage = [
    ...(cdsSource === undefined ? [] : ['CDS clusters']),
    ...(ldsSource === undefined ? [] : ['LDS listeners']),
    ...(cdsLocatorValue === undefined ? [] : ['CDS resource locator']),
    ...(ldsLocatorValue === undefined ? [] : ['LDS resource locator']),
    ...(hasRdsListeners ? ['RDS listeners'] : []),
    ...(hasScopedRouteDiscovery ? ['SRDS scoped routes'] : []),
    ...(edsClusters.length > 0 ? ['EDS clusters'] : []),
    ...(dynamicSecretReferences.length > 0 ? ['SDS TLS secrets'] : []),
    ...(rtdsLayers.length > 0 ? ['RTDS runtime layers'] : []),
  ].join(', ');
  if (value === undefined) {
    if (needsAds) {
      throw new ConfigurationError(`${missingAdsMessage} require bootstrap.dynamic_resources.ads_config`);
    }
    return undefined;
  }
  const dynamicResources = object(value, path);
  validateProtoFields(dynamicResources, path, 'dynamicResources');
  const cdsResourcesLocator = cdsLocatorValue === undefined
    ? undefined
    : parseXdsResourceLocator(cdsLocatorValue, `${path}.cds_resources_locator`, 'envoy.config.cluster.v3.Cluster', node, nodeContextParams);
  const ldsResourcesLocator = ldsLocatorValue === undefined
    ? undefined
    : parseXdsResourceLocator(ldsLocatorValue, `${path}.lds_resources_locator`, 'envoy.config.listener.v3.Listener', node, nodeContextParams);
  let cdsInitialFetchTimeoutMs: number | undefined;
  if (cdsSource !== undefined) {
    const cdsPath = `${path}.cds_config`;
    const cdsConfig = object(cdsSource, cdsPath);
    validateProtoFields(cdsConfig, cdsPath, 'configSource');
    rejectPresentFields(cdsConfig, cdsPath, ['authorities'], 'xDS authority configuration');
    const adsSource = field(cdsConfig, 'ads');
    if (adsSource !== undefined && Object.keys(object(adsSource, `${cdsPath}.ads`)).length > 0) {
      throw new ConfigurationError(`${cdsPath}.ads must be an empty AggregatedConfigSource`);
    }
    if (adsSource === undefined
      || field(cdsConfig, 'api_config_source') !== undefined
      || field(cdsConfig, 'path') !== undefined
      || field(cdsConfig, 'path_config_source') !== undefined
      || field(cdsConfig, 'self') !== undefined) {
      throw new ConfigurationError(`${cdsPath} must use the bootstrap ADS source`);
    }
    const apiVersion = field(cdsConfig, 'resource_api_version');
    if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
      throw new ConfigurationError(`${cdsPath}.resource_api_version must be V3`);
    }
    cdsInitialFetchTimeoutMs = parseDuration(
      field(cdsConfig, 'initial_fetch_timeout'),
      `${cdsPath}.initial_fetch_timeout`,
      15_000,
    );
  }
  let ldsInitialFetchTimeoutMs: number | undefined;
  if (ldsSource !== undefined) {
    const ldsPath = `${path}.lds_config`;
    const ldsConfig = object(ldsSource, ldsPath);
    validateProtoFields(ldsConfig, ldsPath, 'configSource');
    rejectPresentFields(ldsConfig, ldsPath, ['authorities'], 'xDS authority configuration');
    const adsSource = field(ldsConfig, 'ads');
    if (adsSource !== undefined && Object.keys(object(adsSource, `${ldsPath}.ads`)).length > 0) {
      throw new ConfigurationError(`${ldsPath}.ads must be an empty AggregatedConfigSource`);
    }
    if (adsSource === undefined
      || field(ldsConfig, 'api_config_source') !== undefined
      || field(ldsConfig, 'path') !== undefined
      || field(ldsConfig, 'path_config_source') !== undefined
      || field(ldsConfig, 'self') !== undefined) {
      throw new ConfigurationError(`${ldsPath} must use the bootstrap ADS source`);
    }
    const apiVersion = field(ldsConfig, 'resource_api_version');
    if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
      throw new ConfigurationError(`${ldsPath}.resource_api_version must be V3`);
    }
    ldsInitialFetchTimeoutMs = parseDuration(
      field(ldsConfig, 'initial_fetch_timeout'),
      `${ldsPath}.initial_fetch_timeout`,
      15_000,
    );
  }
  const adsConfig = field(dynamicResources, 'ads_config');
  if (adsConfig === undefined) {
    if (needsAds) {
      throw new ConfigurationError(`${missingAdsMessage} require bootstrap.dynamic_resources.ads_config`);
    }
    return undefined;
  }
  const parsed = parseGrpcApiConfig(adsConfig, `${path}.ads_config`, clusters, node);
  const hasSrdsResourcesLocator = listeners.some((listener) => listener.mode === 'http'
    && [listener, ...(listener.filterChains ?? []), ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])]
      .some((chain) => chain.mode === 'http' && chain.scopedRoutes?.srdsResourcesLocator !== undefined));
  if ((cdsResourcesLocator !== undefined || ldsResourcesLocator !== undefined) && parsed.apiType !== 'DELTA_GRPC') {
    const resourceType = cdsResourcesLocator !== undefined ? 'CDS' : 'LDS';
    throw new ConfigurationError(`${path}.${resourceType.toLowerCase()}_resources_locator requires ads_config.api_type DELTA_GRPC`);
  }
  if (hasSrdsResourcesLocator && parsed.apiType !== 'DELTA_GRPC') {
    throw new ConfigurationError(`${path}.scoped_rds.srds_resources_locator requires ads_config.api_type DELTA_GRPC`);
  }
  return {
    ...parsed,
    nodeContextParams,
    ...(cdsResourcesLocator === undefined ? {} : { cdsResourcesLocator }),
    ...(ldsResourcesLocator === undefined ? {} : { ldsResourcesLocator }),
    ...(cdsResourcesLocator !== undefined && cdsInitialFetchTimeoutMs === undefined
      ? { cdsInitialFetchTimeoutMs: 15_000 }
      : {}),
    ...(ldsResourcesLocator !== undefined && ldsInitialFetchTimeoutMs === undefined
      ? { ldsInitialFetchTimeoutMs: 15_000 }
      : {}),
    ...(cdsInitialFetchTimeoutMs === undefined ? {} : { cdsInitialFetchTimeoutMs }),
    ...(ldsInitialFetchTimeoutMs === undefined ? {} : { ldsInitialFetchTimeoutMs }),
  };
}

function parseXdsResourceLocator(
  value: unknown,
  path: string,
  expectedResourceType: string,
  node: XdsNodeIdentity,
  nodeContextParams: string[],
): XdsResourceLocator {
  const name = requiredString(value, path);
  const fragmentStart = name.indexOf('#');
  const fragment = fragmentStart === -1 ? '' : name.slice(fragmentStart);
  const withoutFragment = fragmentStart === -1 ? name : name.slice(0, fragmentStart);
  if (!withoutFragment.startsWith('xdstp://')) {
    throw new ConfigurationError(`${path} must be an xdstp:// resource locator`);
  }
  const authorityAndPath = withoutFragment.slice('xdstp://'.length);
  const slash = authorityAndPath.indexOf('/');
  if (slash <= 0) throw new ConfigurationError(`${path} must include an authority and resource type`);
  const authority = authorityAndPath.slice(0, slash);
  const pathAndQuery = authorityAndPath.slice(slash + 1);
  const queryStart = pathAndQuery.indexOf('?');
  const resourcePath = queryStart === -1 ? pathAndQuery : pathAndQuery.slice(0, queryStart);
  const query = queryStart === -1 ? undefined : pathAndQuery.slice(queryStart + 1);
  const resourceType = resourcePath.split('/', 1)[0] ?? '';
  if (authority.length === 0 || /[\u0000-\u0020\u007f]/.test(authority) || resourceType.length === 0) {
    throw new ConfigurationError(`${path} must include a valid authority and resource type`);
  }
  try {
    decodeURIComponent(authority);
    decodeURIComponent(resourceType);
    if (resourcePath.includes('%')) decodeURIComponent(resourcePath);
  } catch {
    throw new ConfigurationError(`${path} must use valid percent-encoding`);
  }
  if (resourceType !== expectedResourceType) {
    throw new ConfigurationError(`${path} must identify ${expectedResourceType}`);
  }
  const nodeContextParameters = parseNodeContextParameters(node, nodeContextParams);
  const resourceContextParameters: Record<string, string> = { ...nodeContextParameters };
  const dynamicParameters: Record<string, string> = { ...nodeContextParameters };
  const nodeDynamicParameters = node.dynamicParameters?.[`type.googleapis.com/${expectedResourceType}`];
  if (nodeDynamicParameters !== undefined) Object.assign(dynamicParameters, nodeDynamicParameters);
  if (query !== undefined && query !== '') {
    const queryParameterNames = new Set<string>();
    try {
      for (const component of query.split('&')) {
        if (component === '') continue;
        const equals = component.indexOf('=');
        const key = decodeURIComponent(equals === -1 ? component : component.slice(0, equals));
        const parameterValue = decodeURIComponent(equals === -1 ? '' : component.slice(equals + 1));
        if (!queryParameterNames.has(key)) {
          resourceContextParameters[key] = parameterValue;
          dynamicParameters[key] = parameterValue;
        }
        queryParameterNames.add(key);
      }
    } catch {
      throw new ConfigurationError(`${path} must use valid percent-encoding in its query parameters`);
    }
  }
  const encodedContext = Object.entries(resourceContextParameters)
    .map(([key, parameterValue]) => `${encodeXdsLocatorComponent(key, '%#[]&=')}=${encodeXdsLocatorComponent(parameterValue, '%#[]&=')}`)
    .sort()
    .join('&');
  const encodedAuthority = encodeXdsLocatorComponent(decodeURIComponent(authority), '%/?#');
  const effectiveName = `xdstp://${encodedAuthority}/${resourcePath}${encodedContext.length === 0 ? '' : `?${encodedContext}`}${fragment}`;
  return { name: effectiveName, dynamicParameters };
}

function encodeXdsLocatorComponent(value: string, reservedCharacters: string): string {
  const bytes = new TextEncoder().encode(value);
  let encoded = '';
  for (const byte of bytes) {
    const character = String.fromCharCode(byte);
    if (byte < 0x20 || byte >= 0x7e || reservedCharacters.includes(character)) {
      encoded += `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
    } else {
      encoded += character;
    }
  }
  return encoded;
}

export function normalizeBootstrap(value: unknown): ProxyConfig {
  const bootstrap = object(value, 'bootstrap');
  validateProtoFields(bootstrap, 'bootstrap', 'bootstrap');
  const nodeValue = field(bootstrap, 'node');
  const node = parseXdsNode(nodeValue);
  const nodeContextParamsValue = field(bootstrap, 'node_context_params');
  const nodeContextParams = nodeContextParamsValue === undefined
    ? []
    : array(nodeContextParamsValue, 'bootstrap.node_context_params').map((parameter, index) =>
      stringValue(parameter, `bootstrap.node_context_params[${index}]`));
  const clusterName = node.cluster ?? '';
  const adminValue = field(bootstrap, 'admin');
  const admin = adminValue === undefined ? undefined : parseAdminConfig(adminValue);
  const runtimeLayers = parseLayeredRuntime(field(bootstrap, 'layered_runtime'));
  const histogramBucketSettings = parseHistogramBucketSettings(field(bootstrap, 'stats_config'), 'bootstrap.stats_config');
  const statsFlushIntervalValue = field(bootstrap, 'stats_flush_interval');
  const statsFlushOnAdminValue = field(bootstrap, 'stats_flush_on_admin');
  if (statsFlushIntervalValue !== undefined && statsFlushOnAdminValue !== undefined) {
    throw new ConfigurationError('bootstrap.stats_flush_interval and bootstrap.stats_flush_on_admin are mutually exclusive');
  }
  const statsFlushIntervalMs = parseDuration(statsFlushIntervalValue, 'bootstrap.stats_flush_interval', 5_000);
  if (statsFlushIntervalValue !== undefined && (statsFlushIntervalMs < 1 || statsFlushIntervalMs >= 300_000)) {
    throw new ConfigurationError('bootstrap.stats_flush_interval must be at least 1ms and less than 5min');
  }
  const statsFlushOnAdmin = booleanValue(statsFlushOnAdminValue, 'bootstrap.stats_flush_on_admin', false);
  if (statsFlushOnAdminValue !== undefined && !statsFlushOnAdmin) {
    throw new ConfigurationError('bootstrap.stats_flush_on_admin must be true when configured');
  }
  let localClusterName: string | undefined;
  let loadStatsConfigValue: unknown = undefined;
  const clusterManagerValue = field(bootstrap, 'cluster_manager');
  if (hasConfiguredValue(clusterManagerValue)) {
    const clusterManagerPath = 'bootstrap.cluster_manager';
    const clusterManager = object(clusterManagerValue, clusterManagerPath);
    validateProtoFields(clusterManager, clusterManagerPath, 'clusterManager');
    rejectConfiguredFields(clusterManager, clusterManagerPath, ['outlier_detection']);
    loadStatsConfigValue = field(clusterManager, 'load_stats_config');
    const localClusterNameValue = field(clusterManager, 'local_cluster_name');
    if (localClusterNameValue !== undefined) {
      localClusterName = requiredString(localClusterNameValue, `${clusterManagerPath}.local_cluster_name`);
      if (localClusterName.length === 0) {
        throw new ConfigurationError(`${clusterManagerPath}.local_cluster_name must not be empty`);
      }
    }
  }
  rejectConfiguredFields(bootstrap, 'bootstrap', [
    'application_log_config',
    'bootstrap_extensions',
    'certificate_provider_instances',
    'config_sources',
    'default_config_source',
    'default_regex_engine',
    'default_socket_interface',
    'deferred_stat_options',
    'dns_resolution_config',
    'enable_dispatcher_stats',
    'enable_worker_cpu_affinity',
    'fatal_actions',
    'flags_path',
    'grpc_async_client_manager_config',
    'hds_config',
    'header_prefix',
    'inline_headers',
    'listener_manager',
    'memory_allocator_manager',
    'overload_manager',
    'perf_tracing_file_path',
    'stats_eviction_interval',
    'stats_server_version_override',
    'stats_sinks',
    'tracing',
    'typed_dns_resolver_config',
    'use_tcp_for_dns_lookups',
    'watchdog',
    'watchdogs',
    'xds_config_tracker_extension',
    'xds_delegate_extension',
  ]);
  const staticResourcesValue = field(bootstrap, 'static_resources');
  const staticResources = staticResourcesValue === undefined ? {} : object(staticResourcesValue, 'static_resources');
  validateProtoFields(staticResources, 'static_resources', 'staticResources');
  for (const unsupported of ['endpoints', 'extension_configs']) {
    if (hasConfiguredValue(field(staticResources, unsupported))) {
      throw new ConfigurationError(`static_resources.${unsupported} requires its data-plane resource support`);
    }
  }
  const secretsValue = field(staticResources, 'secrets');
  const staticSecrets = secretsValue === undefined
    ? []
    : array(secretsValue, 'static_resources.secrets').map((secret, index) => parseXdsSecret(secret, index));
  const secretNames = new Set<string>();
  for (const secret of staticSecrets) {
    if (secretNames.has(secret.name)) throw new ConfigurationError(`static secret name ${secret.name} is duplicated`);
    secretNames.add(secret.name);
  }
  const listenersValue = field(staticResources, 'listeners');
  const clustersValue = field(staticResources, 'clusters');
  const listeners = listenersValue === undefined
    ? []
    : array(listenersValue, 'static_resources.listeners').map((listener, index) =>
      parseListener(listener, index, 'static_resources.listeners', node, nodeContextParams));
  const clusters = clustersValue === undefined
    ? []
    : array(clustersValue, 'static_resources.clusters').map((cluster, index) => parseCluster(cluster, index));
  validateStaticTlsSecretReferences(clusters, listeners, staticSecrets);
  const parsedLoadStatsConfig = hasConfiguredValue(loadStatsConfigValue)
    ? parseGrpcApiConfig(
      loadStatsConfigValue,
      'bootstrap.cluster_manager.load_stats_config',
      clusters,
      node,
      'LRS',
    )
    : undefined;
  const lrsConfig: LrsConfig | undefined = parsedLoadStatsConfig === undefined
    ? undefined
    : {
      clusterName: parsedLoadStatsConfig.clusterName,
      ...(parsedLoadStatsConfig.authority === undefined ? {} : { authority: parsedLoadStatsConfig.authority }),
      node: parsedLoadStatsConfig.node,
      ...(parsedLoadStatsConfig.maxReceiveMessageLength === undefined
        ? {}
        : { maxReceiveMessageLength: parsedLoadStatsConfig.maxReceiveMessageLength }),
    };
  const xdsAds = parseDynamicResources(
    field(bootstrap, 'dynamic_resources'),
    'bootstrap.dynamic_resources',
    clusters,
    listeners,
    node,
    nodeContextParams,
    runtimeLayers,
  );
  const hasUdpSessionFilterDiscovery = listeners.some((listener) => listener.mode === 'udp'
    && listener.udpProxy.sessionFilters.some((filter) => filter.kind === 'discovery'));
  if (hasUdpSessionFilterDiscovery && xdsAds === undefined) {
    throw new ConfigurationError('UDP session-filter discovery requires bootstrap.dynamic_resources.ads_config');
  }
  validateClusterReferences(clusters, xdsAds?.cdsInitialFetchTimeoutMs !== undefined, localClusterName);
  validateUdpProxyClusters(clusters, listeners, xdsAds?.cdsInitialFetchTimeoutMs !== undefined);
  if (listeners.length === 0 && xdsAds?.ldsInitialFetchTimeoutMs === undefined) {
    throw new ConfigurationError('static_resources.listeners must contain a listener unless bootstrap.dynamic_resources.lds_config is configured');
  }
  const listenerNames = new Set<string>();
  for (const listener of listeners) {
    if (listenerNames.has(listener.name)) throw new ConfigurationError(`listener name ${listener.name} is duplicated`);
    listenerNames.add(listener.name);
  }
  const clusterNames = new Set<string>();
  for (const cluster of clusters) {
    if (clusterNames.has(cluster.name)) throw new ConfigurationError(`cluster name ${cluster.name} is duplicated`);
    clusterNames.add(cluster.name);
  }
  validateJwtRemoteJwksClusterReferences(
    listeners,
    clusters,
    xdsAds?.cdsInitialFetchTimeoutMs !== undefined,
  );
  validateExtAuthzClusterReferences(
    listeners,
    clusters,
    xdsAds?.cdsInitialFetchTimeoutMs !== undefined,
  );
  validateOAuth2ClusterReferences(
    listeners,
    clusters,
    xdsAds?.cdsInitialFetchTimeoutMs !== undefined,
  );
  validateHttpRateLimitClusterReferences(
    listeners,
    clusters,
    xdsAds?.cdsInitialFetchTimeoutMs !== undefined,
  );
  validateHttpTracingClusterReferences(
    listeners,
    clusters,
    xdsAds?.cdsInitialFetchTimeoutMs !== undefined,
  );
  for (const listener of listeners) {
    if (listener.mode === 'tcp') {
      if (!clusterNames.has(listener.cluster) && xdsAds?.cdsInitialFetchTimeoutMs === undefined) {
        throw new ConfigurationError(`listener ${listener.name} references unknown cluster ${listener.cluster}`);
      }
      continue;
    }
    if (listener.mode === 'udp') continue;
    for (const routeConfiguration of httpRouteConfigurations(listener)) {
      if (!routeConfiguration.validateClusters) continue;
      for (const host of routeConfiguration.virtualHosts) {
        for (const route of host.routes) {
          const actionClusters = route.action.kind === 'cluster'
            ? [route.action.cluster]
            : route.action.kind === 'weighted_clusters'
              ? route.action.clusters.map(({ name }) => name)
              : [];
          const mirrorClusters = (route.requestMirrorPolicies ?? [])
            .flatMap((policy) => policy.cluster === undefined ? [] : [policy.cluster]);
          for (const name of [...actionClusters, ...mirrorClusters]) {
            if (!clusterNames.has(name) && xdsAds?.cdsInitialFetchTimeoutMs === undefined) {
              throw new ConfigurationError(`listener ${listener.name} references unknown cluster ${name}`);
            }
          }
        }
      }
    }
  }
  const normalized: ProxyConfig = {
    listeners,
    clusters,
    ...(staticSecrets.length === 0 ? {} : { staticSecrets }),
    runtimeLayers,
    clusterName,
    ...(localClusterName === undefined ? {} : { localClusterName }),
    ...(node.locality === undefined ? {} : { nodeLocality: node.locality }),
    ...(nodeValue === undefined ? {} : { node }),
    ...(admin === undefined ? {} : { admin }),
    ...(xdsAds === undefined ? {} : { xdsAds }),
    ...(lrsConfig === undefined ? {} : { lrsConfig }),
    statsFlushIntervalMs,
    statsFlushOnAdmin,
    ...(histogramBucketSettings.length === 0 ? {} : { histogramBucketSettings }),
  };
  bootstrapSourceByConfig.set(normalized, cloneBootstrapSource(value));
  return normalized;
}

export function parseBootstrap(source: string): ProxyConfig {
  let value: unknown;
  try {
    value = parseYaml(source, { uniqueKeys: true });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ConfigurationError(`bootstrap configuration could not be parsed: ${detail}`);
  }
  return normalizeBootstrap(value);
}

export async function readBootstrap(path: string): Promise<ProxyConfig> {
  let source: string;
  try {
    source = await readFile(path, 'utf8');
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ConfigurationError(`bootstrap file ${path} could not be read: ${detail}`);
  }
  return parseBootstrap(source);
}
