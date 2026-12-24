import { isIP } from 'node:net';
import { ConfigurationError, endpointHashKeyFromMetadata, endpointProxyProtocolAddedTlvsFromMetadata, type Endpoint, type EndpointHealthStatus, type EndpointLocality, type NetworkAddress, type XdsNodeIdentity } from './config.js';

export const EDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment';
export const RDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.route.v3.RouteConfiguration';
export const VHDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.route.v3.VirtualHost';
export const SRDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.route.v3.ScopedRouteConfiguration';
export const LDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.listener.v3.Listener';
export const CDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.cluster.v3.Cluster';
export const ECDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.core.v3.TypedExtensionConfig';
export const SDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret';
export const RTDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.service.runtime.v3.Runtime';

export interface XdsDiscoveryRequest {
  versionInfo: string;
  resourceNames: string[];
  typeUrl: string;
  responseNonce?: string;
  node?: XdsNodeIdentity;
  errorMessage?: string;
}

export interface XdsResource {
  typeUrl: string;
  value: Buffer;
  versionInfo?: string;
  name?: string;
  aliases?: string[];
  dynamicParameterConstraints?: XdsDynamicParameterConstraints;
}

export interface XdsDiscoveryResponse {
  versionInfo: string;
  resources: XdsResource[];
  typeUrl: string;
  nonce: string;
}

export interface XdsDeltaDiscoveryRequest {
  typeUrl: string;
  node?: XdsNodeIdentity;
  resourceNamesSubscribe?: string[];
  resourceNamesUnsubscribe?: string[];
  resourceLocatorsSubscribe?: XdsDeltaResourceLocator[];
  resourceLocatorsUnsubscribe?: XdsDeltaResourceLocator[];
  initialResourceVersions?: ReadonlyMap<string, string>;
  responseNonce?: string;
  errorMessage?: string;
}

export interface XdsDeltaResourceLocator {
  name: string;
  dynamicParameters: Readonly<Record<string, string>>;
}

export type XdsDynamicParameterConstraints =
  | { kind: 'single'; key: string; exists: true }
  | { kind: 'single'; key: string; exists: false; value: string }
  | { kind: 'or'; constraints: XdsDynamicParameterConstraints[] }
  | { kind: 'and'; constraints: XdsDynamicParameterConstraints[] }
  | { kind: 'not'; constraint: XdsDynamicParameterConstraints };

export interface XdsDeltaResourceName {
  name: string;
  dynamicParameterConstraints?: XdsDynamicParameterConstraints;
}

export interface XdsDeltaResource {
  name: string;
  version: string;
  aliases: string[];
  typeUrl?: string;
  value?: Buffer;
  ttlMs?: number;
  dynamicParameterConstraints?: XdsDynamicParameterConstraints;
}

export interface XdsDeltaDiscoveryResponse {
  systemVersionInfo: string;
  resources: XdsDeltaResource[];
  removedResourceNames: XdsDeltaResourceName[];
  typeUrl: string;
  nonce: string;
}

export interface XdsRuntimeResource {
  name: string;
  layer: Record<string, unknown>;
}

export type LrsEndpointStats = NetworkAddress & {
  totalSuccessfulRequests: number;
  totalRequestsInProgress: number;
  totalErrorRequests: number;
  totalIssuedRequests: number;
};

export interface LrsLocalityStats {
  locality: EndpointLocality;
  priority: number;
  totalSuccessfulRequests: number;
  totalRequestsInProgress: number;
  totalErrorRequests: number;
  totalIssuedRequests: number;
  endpoints: LrsEndpointStats[];
}

export interface LrsClusterStats {
  clusterName: string;
  clusterServiceName?: string;
  loadReportIntervalMs: number;
  localities: LrsLocalityStats[];
}

export interface LrsServerResponse {
  clusters: string[];
  loadReportingIntervalMs: number;
  reportEndpointGranularity: boolean;
  sendAllClusters: boolean;
}

interface WireField {
  number: number;
  wireType: number;
  value?: bigint;
  bytes?: Buffer;
}

function encodeVarint(value: bigint): Buffer {
  if (value < 0n) throw new ConfigurationError('protobuf varints must be non-negative');
  const bytes: number[] = [];
  while (value > 0x7fn) {
    bytes.push(Number((value & 0x7fn) | 0x80n));
    value >>= 7n;
  }
  bytes.push(Number(value));
  return Buffer.from(bytes);
}

function encodeTag(number: number, wireType: number): Buffer {
  return encodeVarint(BigInt((number << 3) | wireType));
}

function encodeBytesField(number: number, value: Buffer): Buffer {
  return Buffer.concat([encodeTag(number, 2), encodeVarint(BigInt(value.length)), value]);
}

function encodeStringField(number: number, value: string): Buffer {
  return encodeBytesField(number, Buffer.from(value, 'utf8'));
}

function encodeVarintField(number: number, value: number): Buffer {
  return Buffer.concat([encodeTag(number, 0), encodeVarint(BigInt(value))]);
}

function encodeDoubleField(number: number, value: number): Buffer {
  const bytes = Buffer.allocUnsafe(8);
  bytes.writeDoubleLE(value);
  return Buffer.concat([encodeTag(number, 1), bytes]);
}

function encodeStructValue(value: unknown, path: string): Buffer {
  if (value === null) return encodeVarintField(1, 0);
  if (typeof value === 'boolean') return encodeVarintField(4, value ? 1 : 0);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new ConfigurationError(`${path} must contain a finite JSON number`);
    return encodeDoubleField(2, value);
  }
  if (typeof value === 'string') return encodeStringField(3, value);
  if (Array.isArray(value)) {
    return encodeBytesField(6, Buffer.concat(value.map((entry, index) =>
      encodeBytesField(1, encodeStructValue(entry, `${path}[${index}]`)),
    )));
  }
  if (typeof value === 'object') {
    return encodeBytesField(5, encodeStruct(value as Record<string, unknown>, path));
  }
  throw new ConfigurationError(`${path} must contain JSON-compatible values`);
}

function encodeStruct(value: Record<string, unknown>, path: string): Buffer {
  return Buffer.concat(Object.entries(value).map(([key, entry]) => encodeBytesField(
    1,
    Buffer.concat([
      encodeStringField(1, key),
      encodeBytesField(2, encodeStructValue(entry, `${path}.${key}`)),
    ]),
  )));
}

function encodeNode(node: XdsNodeIdentity): Buffer {
  const fields: Buffer[] = [];
  if (node.id !== undefined && node.id !== '') fields.push(encodeStringField(1, node.id));
  if (node.cluster !== undefined && node.cluster !== '') fields.push(encodeStringField(2, node.cluster));
  if (node.metadata !== undefined) fields.push(encodeBytesField(3, encodeStruct(node.metadata, 'node.metadata')));
  if (node.locality !== undefined) {
    const localityFields: Buffer[] = [];
    if (node.locality.region !== undefined && node.locality.region !== '') localityFields.push(encodeStringField(1, node.locality.region));
    if (node.locality.zone !== undefined && node.locality.zone !== '') localityFields.push(encodeStringField(2, node.locality.zone));
    if (node.locality.subZone !== undefined && node.locality.subZone !== '') localityFields.push(encodeStringField(3, node.locality.subZone));
    fields.push(encodeBytesField(4, Buffer.concat(localityFields)));
  }
  for (const [typeUrl, parameters] of Object.entries(node.dynamicParameters ?? {})) {
    const contextParams = Object.entries(parameters).map(([key, value]) => encodeBytesField(1, Buffer.concat([
      encodeStringField(1, key),
      encodeStringField(2, value),
    ])));
    fields.push(encodeBytesField(12, Buffer.concat([
      encodeStringField(1, typeUrl),
      encodeBytesField(2, Buffer.concat(contextParams)),
    ])));
  }
  if (node.userAgentName !== undefined && node.userAgentName !== '') fields.push(encodeStringField(6, node.userAgentName));
  if (node.userAgentVersion !== undefined && node.userAgentVersion !== '') fields.push(encodeStringField(7, node.userAgentVersion));
  if (node.userAgentBuildVersion !== undefined) {
    const { version } = node.userAgentBuildVersion;
    fields.push(encodeBytesField(8, Buffer.concat([
      ...(version === undefined ? [] : [encodeBytesField(1, Buffer.concat([
        ...(version.majorNumber === 0 ? [] : [encodeVarintField(1, version.majorNumber)]),
        ...(version.minorNumber === 0 ? [] : [encodeVarintField(2, version.minorNumber)]),
        ...(version.patch === 0 ? [] : [encodeVarintField(3, version.patch)]),
      ]))]),
      ...(node.userAgentBuildVersion.metadata === undefined
        ? []
        : [encodeBytesField(2, encodeStruct(node.userAgentBuildVersion.metadata, 'node.user_agent_build_version.metadata'))]),
    ])));
  }
  for (const feature of node.clientFeatures ?? []) fields.push(encodeStringField(10, feature));
  return Buffer.concat(fields);
}

export function encodeDiscoveryRequest(request: XdsDiscoveryRequest): Buffer {
  const fields: Buffer[] = [];
  if (request.versionInfo !== '') fields.push(encodeStringField(1, request.versionInfo));
  if (request.node !== undefined) fields.push(encodeBytesField(2, encodeNode(request.node)));
  for (const resourceName of request.resourceNames) fields.push(encodeStringField(3, resourceName));
  fields.push(encodeStringField(4, request.typeUrl));
  if (request.responseNonce !== undefined && request.responseNonce !== '') {
    fields.push(encodeStringField(5, request.responseNonce));
  }
  if (request.errorMessage !== undefined) {
    const status = Buffer.concat([
      encodeVarintField(1, 3),
      encodeStringField(2, request.errorMessage),
    ]);
    fields.push(encodeBytesField(6, status));
  }
  return Buffer.concat(fields);
}

export function encodeDeltaDiscoveryRequest(request: XdsDeltaDiscoveryRequest): Buffer {
  const fields: Buffer[] = [];
  if (request.node !== undefined) fields.push(encodeBytesField(1, encodeNode(request.node)));
  fields.push(encodeStringField(2, request.typeUrl));
  for (const resourceName of request.resourceNamesSubscribe ?? []) {
    fields.push(encodeStringField(3, resourceName));
  }
  for (const resourceName of request.resourceNamesUnsubscribe ?? []) {
    fields.push(encodeStringField(4, resourceName));
  }
  for (const locator of request.resourceLocatorsSubscribe ?? []) {
    fields.push(encodeBytesField(8, encodeDeltaResourceLocator(locator)));
  }
  for (const locator of request.resourceLocatorsUnsubscribe ?? []) {
    fields.push(encodeBytesField(9, encodeDeltaResourceLocator(locator)));
  }
  for (const [name, version] of request.initialResourceVersions ?? []) {
    fields.push(encodeBytesField(5, Buffer.concat([
      encodeStringField(1, name),
      encodeStringField(2, version),
    ])));
  }
  if (request.responseNonce !== undefined && request.responseNonce !== '') {
    fields.push(encodeStringField(6, request.responseNonce));
  }
  if (request.errorMessage !== undefined) {
    const status = Buffer.concat([
      encodeVarintField(1, 3),
      encodeStringField(2, request.errorMessage),
    ]);
    fields.push(encodeBytesField(7, status));
  }
  return Buffer.concat(fields);
}

function encodeDeltaResourceLocator(locator: XdsDeltaResourceLocator): Buffer {
  const fields: Buffer[] = [encodeStringField(1, locator.name)];
  for (const [key, value] of Object.entries(locator.dynamicParameters)) {
    fields.push(encodeBytesField(2, Buffer.concat([
      encodeStringField(1, key),
      encodeStringField(2, value),
    ])));
  }
  return Buffer.concat(fields);
}

export function encodeGrpcFrame(message: Buffer): Buffer {
  if (message.length > 0xffff_ffff) throw new ConfigurationError('gRPC message is too large');
  const header = Buffer.allocUnsafe(5);
  header[0] = 0;
  header.writeUInt32BE(message.length, 1);
  return Buffer.concat([header, message]);
}

export function encodeOrcaLoadReportRequest(reportIntervalMs: number): Buffer {
  if (!Number.isSafeInteger(reportIntervalMs) || reportIntervalMs <= 0) {
    throw new ConfigurationError('ORCA report interval must be a positive safe duration');
  }
  const request = encodeBytesField(1, encodeDurationFromMilliseconds(reportIntervalMs));
  return encodeGrpcFrame(request);
}

function encodeDurationFromMilliseconds(milliseconds: number): Buffer {
  if (!Number.isFinite(milliseconds) || milliseconds < 0) {
    throw new ConfigurationError('LRS load_report_interval must be a non-negative duration');
  }
  const seconds = Math.floor(milliseconds / 1_000);
  const nanos = Math.round((milliseconds - seconds * 1_000) * 1_000_000);
  const adjustedSeconds = nanos >= 1_000_000_000 ? seconds + 1 : seconds;
  const adjustedNanos = nanos >= 1_000_000_000 ? nanos - 1_000_000_000 : nanos;
  const fields: Buffer[] = [];
  if (adjustedSeconds !== 0) fields.push(encodeVarintField(1, adjustedSeconds));
  if (adjustedNanos !== 0) fields.push(encodeVarintField(2, adjustedNanos));
  return Buffer.concat(fields);
}

function encodeLrsAddress(address: NetworkAddress): Buffer {
  if (address.kind === 'pipe') {
    const pipeFields = [encodeStringField(1, address.path)];
    if (address.mode > 0) pipeFields.push(encodeVarintField(2, address.mode));
    return encodeBytesField(2, Buffer.concat(pipeFields));
  }
  const socketAddress = Buffer.concat([
    encodeStringField(1, address.host),
    encodeVarintField(2, address.port),
  ]);
  return encodeBytesField(1, socketAddress);
}

function encodeLrsEndpointStats(endpoint: LrsEndpointStats): Buffer {
  const fields: Buffer[] = [encodeBytesField(1, encodeLrsAddress(endpoint))];
  if (endpoint.totalSuccessfulRequests > 0) fields.push(encodeVarintField(2, endpoint.totalSuccessfulRequests));
  if (endpoint.totalRequestsInProgress > 0) fields.push(encodeVarintField(3, endpoint.totalRequestsInProgress));
  if (endpoint.totalErrorRequests > 0) fields.push(encodeVarintField(4, endpoint.totalErrorRequests));
  if (endpoint.totalIssuedRequests > 0) fields.push(encodeVarintField(7, endpoint.totalIssuedRequests));
  return Buffer.concat(fields);
}

function encodeLrsLocalityStats(locality: LrsLocalityStats): Buffer {
  const localityFields: Buffer[] = [];
  if (locality.locality.region !== undefined && locality.locality.region !== '') {
    localityFields.push(encodeStringField(1, locality.locality.region));
  }
  if (locality.locality.zone !== undefined && locality.locality.zone !== '') {
    localityFields.push(encodeStringField(2, locality.locality.zone));
  }
  if (locality.locality.subZone !== undefined && locality.locality.subZone !== '') {
    localityFields.push(encodeStringField(3, locality.locality.subZone));
  }
  const fields: Buffer[] = [encodeBytesField(1, Buffer.concat(localityFields))];
  if (locality.totalSuccessfulRequests > 0) fields.push(encodeVarintField(2, locality.totalSuccessfulRequests));
  if (locality.totalRequestsInProgress > 0) fields.push(encodeVarintField(3, locality.totalRequestsInProgress));
  if (locality.totalErrorRequests > 0) fields.push(encodeVarintField(4, locality.totalErrorRequests));
  if (locality.priority > 0) fields.push(encodeVarintField(6, locality.priority));
  for (const endpoint of locality.endpoints) fields.push(encodeBytesField(7, encodeLrsEndpointStats(endpoint)));
  if (locality.totalIssuedRequests > 0) fields.push(encodeVarintField(8, locality.totalIssuedRequests));
  return Buffer.concat(fields);
}

function encodeLrsClusterStats(cluster: LrsClusterStats): Buffer {
  const fields: Buffer[] = [encodeStringField(1, cluster.clusterName)];
  for (const locality of cluster.localities) fields.push(encodeBytesField(2, encodeLrsLocalityStats(locality)));
  fields.push(encodeBytesField(4, encodeDurationFromMilliseconds(cluster.loadReportIntervalMs)));
  if (cluster.clusterServiceName !== undefined && cluster.clusterServiceName !== '') {
    fields.push(encodeStringField(6, cluster.clusterServiceName));
  }
  return Buffer.concat(fields);
}

export function encodeLoadStatsRequest(
  node: XdsNodeIdentity,
  clusterStats: readonly LrsClusterStats[] = [],
): Buffer {
  const clientFeatures = [...new Set([
    ...(node.clientFeatures ?? []),
    'envoy.lrs.supports_send_all_clusters',
  ])];
  const fields: Buffer[] = [encodeBytesField(1, encodeNode({ ...node, clientFeatures }))];
  for (const cluster of clusterStats) fields.push(encodeBytesField(2, encodeLrsClusterStats(cluster)));
  return Buffer.concat(fields);
}

function signedInt64Field(fields: WireField[], number: number, path: string): bigint {
  const field = fields.filter((candidate) => candidate.number === number).at(-1);
  if (field === undefined) return 0n;
  if (field.wireType !== 0 || field.value === undefined) {
    throw new ConfigurationError(`${path} must be an int64 protobuf field`);
  }
  return BigInt.asIntN(64, field.value);
}

function signedInt32Field(fields: WireField[], number: number, path: string): number {
  const field = fields.filter((candidate) => candidate.number === number).at(-1);
  if (field === undefined) return 0;
  if (field.wireType !== 0 || field.value === undefined) {
    throw new ConfigurationError(`${path} must be an int32 protobuf field`);
  }
  return Number(BigInt.asIntN(32, field.value));
}

function decodeLrsDuration(bytes: Buffer, path: string): number {
  const fields = decodeFields(bytes, path);
  const seconds = signedInt64Field(fields, 1, `${path}.seconds`);
  const nanos = signedInt32Field(fields, 2, `${path}.nanos`);
  if (seconds < 0n || nanos < 0 || nanos >= 1_000_000_000) {
    throw new ConfigurationError(`${path} must be a non-negative protobuf Duration`);
  }
  const milliseconds = Number(seconds) * 1_000 + nanos / 1_000_000;
  if (!Number.isFinite(milliseconds) || milliseconds <= 0 || milliseconds > Number.MAX_SAFE_INTEGER) {
    throw new ConfigurationError(`${path} must be a positive duration within the supported range`);
  }
  return milliseconds;
}

export function decodeLoadStatsResponse(bytes: Buffer): LrsServerResponse {
  const fields = decodeFields(bytes, 'LoadStatsResponse');
  const clusters = repeatedBytesFields(fields, 1, 'LoadStatsResponse.clusters').map((value) => {
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(value);
    } catch {
      throw new ConfigurationError('LoadStatsResponse.clusters must contain valid UTF-8');
    }
  });
  const intervalBytes = bytesField(fields, 2, 'LoadStatsResponse.load_reporting_interval');
  if (intervalBytes === undefined) {
    throw new ConfigurationError('LoadStatsResponse.load_reporting_interval is required');
  }
  const endpointGranularity = varintField(fields, 3, 'LoadStatsResponse.report_endpoint_granularity', 0)!;
  const sendAllClusters = varintField(fields, 4, 'LoadStatsResponse.send_all_clusters', 0)!;
  if (endpointGranularity > 1 || sendAllClusters > 1) {
    throw new ConfigurationError('LoadStatsResponse boolean fields must be 0 or 1');
  }
  return {
    clusters,
    loadReportingIntervalMs: decodeLrsDuration(intervalBytes, 'LoadStatsResponse.load_reporting_interval'),
    reportEndpointGranularity: endpointGranularity === 1,
    sendAllClusters: sendAllClusters === 1,
  };
}

function decodeVarint(bytes: Buffer, offset: number, path: string): { value: bigint; nextOffset: number } {
  let value = 0n;
  let shift = 0n;
  let cursor = offset;
  for (let index = 0; index < 10; index += 1) {
    if (cursor >= bytes.length) throw new ConfigurationError(`${path} contains a truncated protobuf varint`);
    const byte = bytes[cursor];
    cursor += 1;
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value, nextOffset: cursor };
    shift += 7n;
  }
  throw new ConfigurationError(`${path} contains an oversized protobuf varint`);
}

function decodeFields(bytes: Buffer, path: string): WireField[] {
  const fields: WireField[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const tag = decodeVarint(bytes, offset, path);
    offset = tag.nextOffset;
    const number = Number(tag.value >> 3n);
    const wireType = Number(tag.value & 7n);
    if (!Number.isSafeInteger(number) || number < 1) {
      throw new ConfigurationError(`${path} contains an invalid protobuf field number`);
    }
    if (wireType === 0) {
      const value = decodeVarint(bytes, offset, path);
      fields.push({ number, wireType, value: value.value });
      offset = value.nextOffset;
    } else if (wireType === 1 || wireType === 5) {
      const length = wireType === 1 ? 8 : 4;
      if (offset + length > bytes.length) throw new ConfigurationError(`${path} contains a truncated fixed-width field`);
      fields.push({ number, wireType, bytes: bytes.subarray(offset, offset + length) });
      offset += length;
    } else if (wireType === 2) {
      const length = decodeVarint(bytes, offset, path);
      offset = length.nextOffset;
      if (length.value > BigInt(bytes.length - offset)) {
        throw new ConfigurationError(`${path} contains a truncated length-delimited field`);
      }
      const end = offset + Number(length.value);
      fields.push({ number, wireType, bytes: bytes.subarray(offset, end) });
      offset = end;
    } else {
      throw new ConfigurationError(`${path} contains unsupported protobuf wire type ${wireType}`);
    }
  }
  return fields;
}

function bytesField(fields: WireField[], number: number, path: string, required = false): Buffer | undefined {
  const field = fields.filter((candidate) => candidate.number === number).at(-1);
  if (field === undefined) {
    if (required) throw new ConfigurationError(`${path} is required`);
    return undefined;
  }
  if (field.wireType !== 2 || field.bytes === undefined) {
    throw new ConfigurationError(`${path} must be a length-delimited protobuf field`);
  }
  return field.bytes;
}

function stringField(fields: WireField[], number: number, path: string, required = false): string | undefined {
  const bytes = bytesField(fields, number, path, required);
  if (bytes === undefined) return undefined;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new ConfigurationError(`${path} must contain valid UTF-8`);
  }
}

function varintField(fields: WireField[], number: number, path: string, fallback?: number): number | undefined {
  const field = fields.filter((candidate) => candidate.number === number).at(-1);
  if (field === undefined) return fallback;
  if (field.wireType !== 0 || field.value === undefined || field.value > 0xffff_ffffn) {
    throw new ConfigurationError(`${path} must be a uint32 protobuf field`);
  }
  return Number(field.value);
}

function repeatedBytesFields(fields: WireField[], number: number, path: string): Buffer[] {
  return fields.filter((candidate) => candidate.number === number).map((field) => {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError(`${path} must be a length-delimited protobuf field`);
    }
    return field.bytes;
  });
}

function assertFieldAbsent(fields: WireField[], number: number, path: string): void {
  if (fields.some((field) => field.number === number)) {
    throw new ConfigurationError(`${path} contains an unsupported field ${number}`);
  }
}

export function decodeDiscoveryResponse(bytes: Buffer): XdsDiscoveryResponse {
  const path = 'DiscoveryResponse';
  const fields = decodeFields(bytes, path);
  if (varintField(fields, 3, `${path}.canary`, 0) !== 0) {
    throw new ConfigurationError(`${path}.canary requires dry-run configuration handling`);
  }
  assertFieldAbsent(fields, 7, `${path}.resource_errors`);
  const resources = repeatedBytesFields(fields, 2, `${path}.resources`).map((resourceBytes, index) => {
    const resourcePath = `${path}.resources[${index}]`;
    const resourceFields = decodeFields(resourceBytes, resourcePath);
    return {
      typeUrl: stringField(resourceFields, 1, `${resourcePath}.type_url`, true)!,
      value: bytesField(resourceFields, 2, `${resourcePath}.value`, true)!,
    };
  });
  return {
    versionInfo: stringField(fields, 1, `${path}.version_info`) ?? '',
    resources,
    typeUrl: stringField(fields, 4, `${path}.type_url`) ?? '',
    nonce: stringField(fields, 5, `${path}.nonce`) ?? '',
  };
}

function uint64Field(fields: WireField[], number: number, path: string): bigint | undefined {
  const field = fields.filter((candidate) => candidate.number === number).at(-1);
  if (field === undefined) return undefined;
  if (field.wireType !== 0 || field.value === undefined) {
    throw new ConfigurationError(`${path} must be a varint protobuf field`);
  }
  return field.value;
}

function decodeDurationMilliseconds(bytes: Buffer, path: string): number {
  const fields = decodeFields(bytes, path);
  const seconds = uint64Field(fields, 1, `${path}.seconds`) ?? 0n;
  const nanos = uint64Field(fields, 2, `${path}.nanos`) ?? 0n;
  if (seconds >= (1n << 63n) || nanos >= 1_000_000_000n) {
    throw new ConfigurationError(`${path} must be a non-negative protobuf Duration`);
  }
  const milliseconds = Number(seconds) * 1_000 + Number(nanos) / 1_000_000;
  if (!Number.isSafeInteger(Math.ceil(milliseconds))) {
    throw new ConfigurationError(`${path} exceeds the supported duration range`);
  }
  return Math.ceil(milliseconds);
}

function decodeDynamicParameterConstraints(
  bytes: Buffer,
  path: string,
  depth = 0,
): XdsDynamicParameterConstraints {
  if (depth > 64) throw new ConfigurationError(`${path} exceeds the maximum constraint nesting depth`);
  const fields = decodeFields(bytes, path);
  const activeTypes = fields.filter((field) => field.number >= 1 && field.number <= 4);
  if (activeTypes.length !== 1) {
    throw new ConfigurationError(`${path} must select exactly one constraint type`);
  }
  const type = activeTypes[0].number;
  if (type === 1) {
    const singleBytes = bytesField(fields, 1, `${path}.constraint`, true)!;
    const singleFields = decodeFields(singleBytes, `${path}.constraint`);
    const key = stringField(singleFields, 1, `${path}.constraint.key`, true)!;
    const value = stringField(singleFields, 2, `${path}.constraint.value`);
    const exists = bytesField(singleFields, 3, `${path}.constraint.exists`);
    if ((value === undefined) === (exists === undefined)) {
      throw new ConfigurationError(`${path}.constraint must set exactly one of value or exists`);
    }
    if (exists !== undefined) decodeFields(exists, `${path}.constraint.exists`);
    return value === undefined
      ? { kind: 'single', key, exists: true }
      : { kind: 'single', key, exists: false, value };
  }
  if (type === 2 || type === 3) {
    const listBytes = bytesField(fields, type, `${path}.${type === 2 ? 'or_constraints' : 'and_constraints'}`, true)!;
    const listFields = decodeFields(listBytes, `${path}.constraints`);
    const constraints = repeatedBytesFields(listFields, 1, `${path}.constraints`)
      .map((constraint, index) => decodeDynamicParameterConstraints(constraint, `${path}.constraints[${index}]`, depth + 1));
    return { kind: type === 2 ? 'or' : 'and', constraints };
  }
  const notBytes = bytesField(fields, 4, `${path}.not_constraints`, true)!;
  return {
    kind: 'not',
    constraint: decodeDynamicParameterConstraints(notBytes, `${path}.not_constraints`, depth + 1),
  };
}

export function xdsDynamicParameterConstraintsMatch(
  constraint: XdsDynamicParameterConstraints,
  dynamicParameters: Readonly<Record<string, string>>,
): boolean {
  if (constraint.kind === 'single') {
    if (constraint.exists) return Object.hasOwn(dynamicParameters, constraint.key);
    return Object.hasOwn(dynamicParameters, constraint.key) && dynamicParameters[constraint.key] === constraint.value;
  }
  if (constraint.kind === 'or') {
    return constraint.constraints.some((child) => xdsDynamicParameterConstraintsMatch(child, dynamicParameters));
  }
  if (constraint.kind === 'and') {
    return constraint.constraints.every((child) => xdsDynamicParameterConstraintsMatch(child, dynamicParameters));
  }
  return !xdsDynamicParameterConstraintsMatch(constraint.constraint, dynamicParameters);
}

function dynamicParameterConstraintsKey(constraint: XdsDynamicParameterConstraints | undefined): string {
  if (constraint === undefined) return '';
  if (constraint.kind === 'single') {
    return JSON.stringify(['single', constraint.key, constraint.exists, constraint.exists ? undefined : constraint.value]);
  }
  if (constraint.kind === 'not') return JSON.stringify(['not', dynamicParameterConstraintsKey(constraint.constraint)]);
  return JSON.stringify([constraint.kind, constraint.constraints.map(dynamicParameterConstraintsKey).sort()]);
}

export function xdsResourceVariantKey(
  resourceName: string,
  constraint?: XdsDynamicParameterConstraints,
): string {
  return JSON.stringify([resourceName, dynamicParameterConstraintsKey(constraint)]);
}

function decodeDeltaResource(bytes: Buffer, path: string): XdsDeltaResource {
  const fields = decodeFields(bytes, path);
  const name = stringField(fields, 3, `${path}.name`);
  const resourceNameBytes = bytesField(fields, 8, `${path}.resource_name`);
  if (name !== undefined && resourceNameBytes !== undefined) {
    throw new ConfigurationError(`${path} must contain only one of name or resource_name`);
  }
  let resourceName = name;
  let dynamicParameterConstraints: XdsDynamicParameterConstraints | undefined;
  if (resourceNameBytes !== undefined) {
    const resourceNameFields = decodeFields(resourceNameBytes, `${path}.resource_name`);
    resourceName = stringField(resourceNameFields, 1, `${path}.resource_name.name`, true)!;
    const constraintsBytes = bytesField(
      resourceNameFields,
      2,
      `${path}.resource_name.dynamic_parameter_constraints`,
    );
    if (constraintsBytes !== undefined) {
      dynamicParameterConstraints = decodeDynamicParameterConstraints(
        constraintsBytes,
        `${path}.resource_name.dynamic_parameter_constraints`,
      );
    }
  }
  if (resourceName === undefined || resourceName.length === 0) {
    throw new ConfigurationError(`${path}.name or resource_name.name is required`);
  }
  const resourceBytes = bytesField(fields, 2, `${path}.resource`);
  let typeUrl: string | undefined;
  let value: Buffer | undefined;
  if (resourceBytes !== undefined) {
    const anyFields = decodeFields(resourceBytes, `${path}.resource`);
    typeUrl = stringField(anyFields, 1, `${path}.resource.type_url`, true)!;
    value = bytesField(anyFields, 2, `${path}.resource.value`, true)!;
  }
  const ttlBytes = bytesField(fields, 6, `${path}.ttl`);
  const ttlMs = ttlBytes === undefined ? undefined : decodeDurationMilliseconds(ttlBytes, `${path}.ttl`);
  return {
    name: resourceName,
    version: stringField(fields, 1, `${path}.version`) ?? '',
    aliases: repeatedBytesFields(fields, 4, `${path}.aliases`).map((alias, aliasIndex) => {
      try {
        return new TextDecoder('utf-8', { fatal: true }).decode(alias);
      } catch {
        throw new ConfigurationError(`${path}.aliases[${aliasIndex}] must contain valid UTF-8`);
      }
    }),
    ...(typeUrl === undefined ? {} : { typeUrl }),
    ...(value === undefined ? {} : { value }),
    ...(ttlMs === undefined ? {} : { ttlMs }),
    ...(dynamicParameterConstraints === undefined ? {} : { dynamicParameterConstraints }),
  };
}

export function decodeDeltaDiscoveryResponse(bytes: Buffer): XdsDeltaDiscoveryResponse {
  const path = 'DeltaDiscoveryResponse';
  const fields = decodeFields(bytes, path);
  const typeUrl = stringField(fields, 4, `${path}.type_url`, true)!;
  if (typeUrl.length === 0) throw new ConfigurationError(`${path}.type_url is required`);
  const nonce = stringField(fields, 5, `${path}.nonce`, true)!;
  if (nonce.length === 0) throw new ConfigurationError(`${path}.nonce is required`);
  const resources = repeatedBytesFields(fields, 2, `${path}.resources`)
    .map((resource, index) => decodeDeltaResource(resource, `${path}.resources[${index}]`));
  const removedResourceNames: XdsDeltaResourceName[] = repeatedBytesFields(fields, 6, `${path}.removed_resources`)
    .map((resourceName, index) => {
      try {
        return { name: new TextDecoder('utf-8', { fatal: true }).decode(resourceName) };
      } catch {
        throw new ConfigurationError(`${path}.removed_resources[${index}] must contain valid UTF-8`);
      }
    });
  for (const [index, resourceNameBytes] of repeatedBytesFields(fields, 8, `${path}.removed_resource_names`).entries()) {
    const resourceNameFields = decodeFields(resourceNameBytes, `${path}.removed_resource_names[${index}]`);
    const name = stringField(resourceNameFields, 1, `${path}.removed_resource_names[${index}].name`, true)!;
    const constraintsBytes = bytesField(resourceNameFields, 2, `${path}.removed_resource_names[${index}].dynamic_parameter_constraints`);
    removedResourceNames.push({
      name,
      ...(constraintsBytes === undefined ? {} : {
        dynamicParameterConstraints: decodeDynamicParameterConstraints(
          constraintsBytes,
          `${path}.removed_resource_names[${index}].dynamic_parameter_constraints`,
        ),
      }),
    });
  }
  const resourceNames = new Set<string>();
  for (const resource of resources) {
    const resourceKey = xdsResourceVariantKey(resource.name, resource.dynamicParameterConstraints);
    if (resourceNames.has(resourceKey)) {
      throw new ConfigurationError(`${path}.resources contains duplicate resource ${resource.name}`);
    }
    resourceNames.add(resourceKey);
    const aliases = new Set<string>();
    for (const alias of resource.aliases) {
      if (alias.length === 0 || alias === resource.name || aliases.has(alias)) {
        throw new ConfigurationError(`${path}.resources[${resource.name}].aliases contains an empty or duplicate name`);
      }
      aliases.add(alias);
    }
  }
  for (const resourceName of removedResourceNames) {
    if (resourceName.name.length === 0) throw new ConfigurationError(`${path}.removed_resource_names contains an empty name`);
    const resourceKey = xdsResourceVariantKey(resourceName.name, resourceName.dynamicParameterConstraints);
    if (resourceNames.has(resourceKey)) {
      throw new ConfigurationError(`${path} both updates and removes resource ${resourceName.name}`);
    }
    resourceNames.add(resourceKey);
  }
  return {
    systemVersionInfo: stringField(fields, 1, `${path}.system_version_info`) ?? '',
    resources,
    removedResourceNames,
    typeUrl,
    nonce,
  };
}

function decodeSocketAddress(bytes: Buffer, path: string): NetworkAddress {
  const fields = decodeFields(bytes, path);
  const protocol = varintField(fields, 1, `${path}.protocol`, 0);
  if (protocol !== 0) throw new ConfigurationError(`${path}.protocol must be TCP`);
  for (const unsupported of [4, 5, 6, 7]) assertFieldAbsent(fields, unsupported, path);
  const host = stringField(fields, 2, `${path}.address`, true)!;
  if (isIP(host) === 0) throw new ConfigurationError(`${path}.address must be a literal IP address`);
  const port = varintField(fields, 3, `${path}.port_value`, 0)!;
  if (port > 65_535) throw new ConfigurationError(`${path}.port_value must be from 0 through 65535`);
  return { kind: 'socket_address', host, port };
}

function decodePipeAddress(bytes: Buffer, path: string): NetworkAddress {
  const fields = decodeFields(bytes, path);
  for (const field of fields) {
    if (field.number < 1 || field.number > 2) {
      throw new ConfigurationError(`${path} contains an unsupported protobuf field`);
    }
  }
  const socketPath = stringField(fields, 1, `${path}.path`, true)!;
  if (socketPath.includes('\0')) {
    throw new ConfigurationError(`${path}.path must not contain a null character`);
  }
  if (socketPath.startsWith('@') && process.platform !== 'linux') {
    throw new ConfigurationError(`${path}.path abstract sockets require Linux`);
  }
  if (process.platform !== 'win32' && Buffer.byteLength(socketPath) >= 108) {
    throw new ConfigurationError(`${path}.path exceeds the Unix-domain socket path limit`);
  }
  const mode = varintField(fields, 2, `${path}.mode`, 0)!;
  if (mode > 511) throw new ConfigurationError(`${path}.mode must be from 0 through 511`);
  if (socketPath.startsWith('@') && mode !== 0) {
    throw new ConfigurationError(`${path}.mode must be zero for abstract sockets`);
  }
  return { kind: 'pipe', path: socketPath, mode };
}

function decodeAddress(bytes: Buffer, path: string): NetworkAddress {
  const fields = decodeFields(bytes, path);
  const socketAddress = bytesField(fields, 1, `${path}.socket_address`);
  const pipe = bytesField(fields, 2, `${path}.pipe`);
  if (fields.some((field) => field.number === 3)) {
    throw new ConfigurationError(`${path}.envoy_internal_address requires internal listener support`);
  }
  if ((socketAddress === undefined ? 0 : 1) + (pipe === undefined ? 0 : 1) !== 1) {
    throw new ConfigurationError(`${path} requires exactly one of socket_address or pipe`);
  }
  if (pipe !== undefined) return decodePipeAddress(pipe, `${path}.pipe`);
  return decodeSocketAddress(socketAddress!, `${path}.socket_address`);
}

function decodeEndpoint(bytes: Buffer, path: string): NetworkAddress & { hostname?: string } {
  const fields = decodeFields(bytes, path);
  for (const unsupported of [2, 4, 5]) assertFieldAbsent(fields, unsupported, path);
  const address = decodeAddress(bytesField(fields, 1, `${path}.address`, true)!, `${path}.address`);
  const hostname = stringField(fields, 3, `${path}.hostname`);
  return address.kind === 'pipe'
    ? { ...address, ...(hostname === undefined || hostname === '' ? {} : { hostname }) }
    : { ...address, ...(hostname === undefined || hostname === '' ? {} : { hostname }) };
}

function decodeEndpointLocality(bytes: Buffer, path: string): EndpointLocality {
  const fields = decodeFields(bytes, path);
  for (const field of fields) {
    if (field.number < 1 || field.number > 3) {
      throw new ConfigurationError(`${path} contains an unsupported protobuf field`);
    }
  }
  const region = stringField(fields, 1, `${path}.region`);
  const zone = stringField(fields, 2, `${path}.zone`);
  const subZone = stringField(fields, 3, `${path}.sub_zone`);
  return {
    ...(region === undefined || region === '' ? {} : { region }),
    ...(zone === undefined || zone === '' ? {} : { zone }),
    ...(subZone === undefined || subZone === '' ? {} : { subZone }),
  };
}

function decodeLbEndpoint(bytes: Buffer, path: string): Endpoint {
  const fields = decodeFields(bytes, path);
  assertFieldAbsent(fields, 5, path);
  const metadataBytes = bytesField(fields, 3, `${path}.metadata`);
  const metadata = metadataBytes === undefined ? undefined : decodeProtoObject(metadataBytes, 'metadata', `${path}.metadata`);
  const hashKey = endpointHashKeyFromMetadata(metadata, `${path}.metadata`);
  let proxyProtocolMetadata = metadata;
  const typedFilterMetadata = metadata?.typed_filter_metadata;
  if (typeof typedFilterMetadata === 'object' && typedFilterMetadata !== null && !Array.isArray(typedFilterMetadata)) {
    const proxyProtocolAny = (typedFilterMetadata as Record<string, unknown>)['envoy.transport_sockets.proxy_protocol'];
    if (typeof proxyProtocolAny === 'object' && proxyProtocolAny !== null && !Array.isArray(proxyProtocolAny)) {
      const anyValue = proxyProtocolAny as Record<string, unknown>;
      const typeUrl = anyValue.type_url;
      if (typeof typeUrl === 'string' && typeUrl.split('/').at(-1) === 'envoy.config.core.v3.PerHostConfig') {
        const payload = typeof anyValue.value === 'string' ? Buffer.from(anyValue.value, 'base64') : Buffer.alloc(0);
        const typedConfig = decodeProtoObject(payload, 'proxyProtocolPerHostConfig', `${path}.metadata.typed_filter_metadata.envoy.transport_sockets.proxy_protocol`);
        proxyProtocolMetadata = {
          ...metadata,
          typed_filter_metadata: {
            ...typedFilterMetadata,
            'envoy.transport_sockets.proxy_protocol': { '@type': typeUrl, ...typedConfig },
          },
        };
      }
    }
  }
  const proxyProtocolAddedTlvs = endpointProxyProtocolAddedTlvsFromMetadata(proxyProtocolMetadata, `${path}.metadata`);
  const filterMetadata = metadata?.filter_metadata;
  const endpointMetadata = typeof filterMetadata === 'object' && filterMetadata !== null && !Array.isArray(filterMetadata)
    ? Object.fromEntries(Object.entries(filterMetadata as Record<string, unknown>).map(([namespace, value]) => [
      namespace,
      decodeRuntimeStruct(value, `${path}.metadata.filter_metadata.${namespace}`),
    ]))
    : undefined;
  const envoyLbMetadata = typeof filterMetadata === 'object' && filterMetadata !== null && !Array.isArray(filterMetadata)
    ? (filterMetadata as Record<string, unknown>)['envoy.lb']
    : undefined;
  const lbMetadata = envoyLbMetadata === undefined
    ? undefined
    : decodeRuntimeStruct(envoyLbMetadata, `${path}.metadata.filter_metadata.envoy.lb`);
  const endpoint = decodeEndpoint(bytesField(fields, 1, `${path}.endpoint`, true)!, `${path}.endpoint`);
  const healthStatusNumber = varintField(fields, 2, `${path}.health_status`, 0)!;
  const healthStatuses: EndpointHealthStatus[] = ['UNKNOWN', 'HEALTHY', 'UNHEALTHY', 'DRAINING', 'TIMEOUT', 'DEGRADED'];
  const healthStatus = healthStatuses[healthStatusNumber];
  if (healthStatus === undefined) throw new ConfigurationError(`${path}.health_status is not a known Envoy health status`);
  const weightBytes = bytesField(fields, 4, `${path}.load_balancing_weight`);
  const weightFields = weightBytes === undefined ? [] : decodeFields(weightBytes, `${path}.load_balancing_weight`);
  for (const weightField of weightFields) {
    if (weightField.number !== 1) throw new ConfigurationError(`${path}.load_balancing_weight contains an unsupported protobuf field`);
  }
  const weight = weightBytes === undefined ? 1 : varintField(weightFields, 1, `${path}.load_balancing_weight.value`, 0)!;
  if (weight < 1) throw new ConfigurationError(`${path}.load_balancing_weight must be greater than zero`);
  return {
    ...endpoint,
    weight,
    healthStatus,
    ...(endpointMetadata === undefined ? {} : { metadata: endpointMetadata }),
    ...(proxyProtocolAddedTlvs === undefined ? {} : { proxyProtocolAddedTlvs }),
    ...(hashKey === undefined ? {} : { hashKey }),
    ...(lbMetadata === undefined ? {} : { lbMetadata }),
  };
}

function decodeLocalityEndpoints(bytes: Buffer, path: string): Endpoint[] {
  const fields = decodeFields(bytes, path);
  assertFieldAbsent(fields, 6, path);
  assertFieldAbsent(fields, 7, path);
  assertFieldAbsent(fields, 8, path);
  assertFieldAbsent(fields, 9, path);
  const priority = varintField(fields, 5, `${path}.priority`, 0)!;
  if (priority > 128) throw new ConfigurationError(`${path}.priority must be from 0 through 128`);
  const localityBytes = bytesField(fields, 1, `${path}.locality`);
  const locality = localityBytes === undefined ? undefined : decodeEndpointLocality(localityBytes, `${path}.locality`);
  const localityWeightBytes = bytesField(fields, 3, `${path}.load_balancing_weight`);
  const localityWeightFields = localityWeightBytes === undefined
    ? []
    : decodeFields(localityWeightBytes, `${path}.load_balancing_weight`);
  for (const weightField of localityWeightFields) {
    if (weightField.number !== 1) {
      throw new ConfigurationError(`${path}.load_balancing_weight contains an unsupported protobuf field`);
    }
  }
  const localityWeight = localityWeightBytes === undefined
    ? undefined
    : varintField(localityWeightFields, 1, `${path}.load_balancing_weight.value`, 0)!;
  if (localityWeight === 0) {
    throw new ConfigurationError(`${path}.load_balancing_weight must be greater than zero`);
  }
  const endpoints = repeatedBytesFields(fields, 2, `${path}.lb_endpoints`).map((endpoint, index) =>
    {
      const decoded = decodeLbEndpoint(endpoint, `${path}.lb_endpoints[${index}]`);
      return {
        ...decoded,
        ...(priority === 0 ? {} : { priority }),
        ...(locality === undefined ? {} : { locality }),
        ...(locality === undefined || localityWeight === undefined ? {} : { localityWeight }),
      };
    },
  );
  const totalWeight = endpoints.reduce((total, endpoint) => total + endpoint.weight, 0);
  if (totalWeight > 0xffff_ffff) {
    throw new ConfigurationError(`${path}.lb_endpoints load-balancing weights must sum to no more than 4294967295`);
  }
  return endpoints;
}

export function decodeClusterLoadAssignment(bytes: Buffer): { resourceName: string; endpoints: Endpoint[] } {
  const path = 'ClusterLoadAssignment';
  const fields = decodeFields(bytes, path);
  assertFieldAbsent(fields, 5, path);
  assertFieldAbsent(fields, 4, path);
  const resourceName = stringField(fields, 1, `${path}.cluster_name`, true)!;
  if (resourceName === '') throw new ConfigurationError(`${path}.cluster_name must not be empty`);
  const endpoints: Endpoint[] = [];
  for (const [index, locality] of repeatedBytesFields(fields, 2, `${path}.endpoints`).entries()) {
    endpoints.push(...decodeLocalityEndpoints(locality, `${path}.endpoints[${index}]`));
  }
  return { resourceName, endpoints };
}

export function clusterLoadAssignmentResourceName(bytes: Buffer): string {
  const resourceName = stringField(decodeFields(bytes, 'ClusterLoadAssignment'), 1, 'ClusterLoadAssignment.cluster_name', true)!;
  if (resourceName === '') throw new ConfigurationError('ClusterLoadAssignment.cluster_name must not be empty');
  return resourceName;
}

export function decodeClusterLoadAssignmentConfig(bytes: Buffer): Record<string, unknown> {
  return decodeProtoObject(bytes, 'clusterLoadAssignment', 'ClusterLoadAssignment');
}

type RouteProtoScalar = 'string' | 'bool' | 'uint32' | 'uint64' | 'int32' | 'int64' | 'float' | 'double' | 'base64' | 'enum';
interface RouteProtoField {
  name: string;
  kind: RouteProtoScalar | 'message' | 'wrapper' | 'any' | 'opaqueAny' | 'map' | 'protobufValue' | 'struct';
  repeated?: boolean;
  message?: string;
  wrappedKind?: RouteProtoScalar;
  enumValues?: Record<number, string>;
}

function routeProtoField(
  name: string,
  kind: RouteProtoField['kind'],
  details: Omit<RouteProtoField, 'name' | 'kind'> = {},
): RouteProtoField {
  return { name, kind, ...details };
}

const envoyProtoSchemas: Record<string, Record<number, RouteProtoField>> = {
  empty: {},
  duration: {
    1: routeProtoField('seconds', 'int64'),
    2: routeProtoField('nanos', 'int32'),
  },
  healthCheck: {
    1: routeProtoField('timeout', 'message', { message: 'duration' }),
    2: routeProtoField('interval', 'message', { message: 'duration' }),
    3: routeProtoField('interval_jitter', 'message', { message: 'duration' }),
    4: routeProtoField('unhealthy_threshold', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    5: routeProtoField('healthy_threshold', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    6: routeProtoField('alt_port', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    7: routeProtoField('reuse_connection', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    8: routeProtoField('http_health_check', 'message', { message: 'httpHealthCheck' }),
    9: routeProtoField('tcp_health_check', 'message', { message: 'tcpHealthCheck' }),
    11: routeProtoField('grpc_health_check', 'message', { message: 'grpcHealthCheck' }),
    12: routeProtoField('no_traffic_interval', 'message', { message: 'duration' }),
    13: routeProtoField('custom_health_check', 'message', { message: 'customHealthCheck' }),
    14: routeProtoField('unhealthy_interval', 'message', { message: 'duration' }),
    15: routeProtoField('unhealthy_edge_interval', 'message', { message: 'duration' }),
    16: routeProtoField('healthy_edge_interval', 'message', { message: 'duration' }),
    17: routeProtoField('event_log_path', 'string'),
    18: routeProtoField('interval_jitter_percent', 'uint32'),
    19: routeProtoField('always_log_health_check_failures', 'bool'),
    20: routeProtoField('initial_jitter', 'message', { message: 'duration' }),
    21: routeProtoField('tls_options', 'message', { message: 'healthCheckTlsOptions' }),
    22: routeProtoField('event_service', 'message', { message: 'empty' }),
    23: routeProtoField('transport_socket_match_criteria', 'message', { message: 'struct' }),
    24: routeProtoField('no_traffic_healthy_interval', 'message', { message: 'duration' }),
    25: routeProtoField('event_logger', 'message', { message: 'typedExtensionConfig', repeated: true }),
    26: routeProtoField('always_log_health_check_success', 'bool'),
    27: routeProtoField('name', 'string'),
  },
  healthCheckPayload: {
    1: routeProtoField('text', 'string'),
    2: routeProtoField('binary', 'base64'),
  },
  httpHealthCheck: {
    1: routeProtoField('host', 'string'),
    2: routeProtoField('path', 'string'),
    3: routeProtoField('send', 'message', { message: 'healthCheckPayload' }),
    4: routeProtoField('receive', 'message', { message: 'healthCheckPayload', repeated: true }),
    6: routeProtoField('request_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    8: routeProtoField('request_headers_to_remove', 'string', { repeated: true }),
    9: routeProtoField('expected_statuses', 'message', { message: 'int64Range', repeated: true }),
    10: routeProtoField('codec_client_type', 'enum', { enumValues: { 0: 'HTTP1', 1: 'HTTP2', 2: 'HTTP3' } }),
    11: routeProtoField('service_name_matcher', 'message', { message: 'stringMatcher' }),
    12: routeProtoField('retriable_statuses', 'message', { message: 'int64Range', repeated: true }),
    13: routeProtoField('method', 'enum', { enumValues: { 0: 'METHOD_UNSPECIFIED', 1: 'GET', 2: 'HEAD', 3: 'POST', 4: 'PUT', 5: 'DELETE', 6: 'CONNECT', 7: 'OPTIONS', 8: 'TRACE', 9: 'PATCH' } }),
    14: routeProtoField('response_buffer_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    15: routeProtoField('use_alpn_protocol', 'bool'),
  },
  tcpHealthCheck: {
    1: routeProtoField('send', 'message', { message: 'healthCheckPayload' }),
    2: routeProtoField('receive', 'message', { message: 'healthCheckPayload', repeated: true }),
    3: routeProtoField('proxy_protocol_config', 'message', { message: 'proxyProtocolConfig' }),
  },
  grpcHealthCheck: {
    1: routeProtoField('service_name', 'string'),
    2: routeProtoField('authority', 'string'),
    3: routeProtoField('initial_metadata', 'message', { message: 'headerValueOption', repeated: true }),
  },
  grpcStatsFilterConfig: {
    1: routeProtoField('emit_filter_state', 'bool'),
    2: routeProtoField('individual_method_stats_allowlist', 'message', { message: 'grpcMethodList' }),
    3: routeProtoField('stats_for_all_methods', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    4: routeProtoField('enable_upstream_stats', 'bool'),
    5: routeProtoField('replace_dots_in_grpc_service_name', 'bool'),
  },
  credentialInjector: {
    1: routeProtoField('overwrite', 'bool'),
    2: routeProtoField('allow_request_without_credential', 'bool'),
    3: routeProtoField('credential', 'message', { message: 'typedExtensionConfig' }),
  },
  httpFault: {
    1: routeProtoField('delay', 'message', { message: 'faultDelay' }),
    2: routeProtoField('abort', 'message', { message: 'faultAbort' }),
    3: routeProtoField('upstream_cluster', 'string'),
    4: routeProtoField('headers', 'message', { message: 'headerMatcher', repeated: true }),
    5: routeProtoField('downstream_nodes', 'string', { repeated: true }),
    6: routeProtoField('max_active_faults', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    7: routeProtoField('response_rate_limit', 'message', { message: 'faultRateLimit' }),
    8: routeProtoField('delay_percent_runtime', 'string'),
    9: routeProtoField('abort_percent_runtime', 'string'),
    10: routeProtoField('delay_duration_runtime', 'string'),
    11: routeProtoField('abort_http_status_runtime', 'string'),
    12: routeProtoField('max_active_faults_runtime', 'string'),
    13: routeProtoField('response_rate_limit_percent_runtime', 'string'),
    14: routeProtoField('abort_grpc_status_runtime', 'string'),
    15: routeProtoField('disable_downstream_cluster_stats', 'bool'),
    16: routeProtoField('filter_metadata', 'struct'),
  },
  faultDelay: {
    3: routeProtoField('fixed_delay', 'message', { message: 'duration' }),
    4: routeProtoField('percentage', 'message', { message: 'fractionalPercent' }),
    5: routeProtoField('header_delay', 'message', { message: 'empty' }),
  },
  faultAbort: {
    2: routeProtoField('http_status', 'uint32'),
    3: routeProtoField('percentage', 'message', { message: 'fractionalPercent' }),
    4: routeProtoField('header_abort', 'message', { message: 'empty' }),
    5: routeProtoField('grpc_status', 'uint32'),
    6: routeProtoField('response_body', 'string'),
  },
  faultRateLimit: {
    1: routeProtoField('fixed_limit', 'message', { message: 'faultRateLimitFixed' }),
    2: routeProtoField('percentage', 'message', { message: 'fractionalPercent' }),
    3: routeProtoField('header_limit', 'message', { message: 'empty' }),
  },
  faultRateLimitFixed: {
    1: routeProtoField('limit_kbps', 'uint64'),
  },
  rbacFilter: {
    1: routeProtoField('rules', 'message', { message: 'rbacRules' }),
    2: routeProtoField('shadow_rules', 'message', { message: 'rbacRules' }),
    3: routeProtoField('shadow_rules_stat_prefix', 'string'),
    4: routeProtoField('matcher', 'message', { message: 'rbacMatcher' }),
    5: routeProtoField('shadow_matcher', 'message', { message: 'rbacMatcher' }),
    6: routeProtoField('rules_stat_prefix', 'string'),
    7: routeProtoField('track_per_rule_stats', 'bool'),
  },
  rbacPerRoute: {
    2: routeProtoField('rbac', 'message', { message: 'rbacFilter' }),
  },
  rbacRules: {
    1: routeProtoField('action', 'enum', { enumValues: { 0: 'ALLOW', 1: 'DENY', 2: 'LOG' } }),
    2: routeProtoField('policies', 'map', { message: 'rbacPolicyMapEntry' }),
  },
  rbacPolicyMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'rbacPolicy' }),
  },
  rbacPolicy: {
    1: routeProtoField('permissions', 'message', { message: 'rbacPermission', repeated: true }),
    2: routeProtoField('principals', 'message', { message: 'rbacPrincipal', repeated: true }),
  },
  rbacPermission: {
    1: routeProtoField('and_rules', 'message', { message: 'rbacPermissionSet' }),
    2: routeProtoField('or_rules', 'message', { message: 'rbacPermissionSet' }),
    3: routeProtoField('any', 'bool'),
    4: routeProtoField('header', 'message', { message: 'headerMatcher' }),
    5: routeProtoField('destination_ip', 'message', { message: 'cidrRange' }),
    6: routeProtoField('destination_port', 'uint32'),
    7: routeProtoField('metadata', 'message', { message: 'metadataMatcher' }),
    8: routeProtoField('not_rule', 'message', { message: 'rbacPermission' }),
    9: routeProtoField('requested_server_name', 'message', { message: 'stringMatcher' }),
    10: routeProtoField('url_path', 'message', { message: 'pathMatcher' }),
    11: routeProtoField('destination_port_range', 'message', { message: 'int32Range' }),
    13: routeProtoField('uri_template', 'message', { message: 'typedExtensionConfig' }),
    14: routeProtoField('sourced_metadata', 'message', { message: 'rbacSourcedMetadata' }),
  },
  rbacPermissionSet: {
    1: routeProtoField('rules', 'message', { message: 'rbacPermission', repeated: true }),
  },
  rbacPrincipal: {
    1: routeProtoField('and_ids', 'message', { message: 'rbacPrincipalSet' }),
    2: routeProtoField('or_ids', 'message', { message: 'rbacPrincipalSet' }),
    3: routeProtoField('any', 'bool'),
    4: routeProtoField('authenticated', 'message', { message: 'rbacAuthenticated' }),
    5: routeProtoField('source_ip', 'message', { message: 'cidrRange' }),
    6: routeProtoField('header', 'message', { message: 'headerMatcher' }),
    7: routeProtoField('metadata', 'message', { message: 'metadataMatcher' }),
    8: routeProtoField('not_id', 'message', { message: 'rbacPrincipal' }),
    9: routeProtoField('url_path', 'message', { message: 'pathMatcher' }),
    10: routeProtoField('direct_remote_ip', 'message', { message: 'cidrRange' }),
    11: routeProtoField('remote_ip', 'message', { message: 'cidrRange' }),
    13: routeProtoField('sourced_metadata', 'message', { message: 'rbacSourcedMetadata' }),
  },
  rbacPrincipalSet: {
    1: routeProtoField('ids', 'message', { message: 'rbacPrincipal', repeated: true }),
  },
  rbacAuthenticated: {
    2: routeProtoField('principal_name', 'message', { message: 'stringMatcher' }),
  },
  rbacSourcedMetadata: {
    1: routeProtoField('metadata_matcher', 'message', { message: 'metadataMatcher' }),
    2: routeProtoField('metadata_source', 'enum', { enumValues: { 0: 'DYNAMIC', 1: 'ROUTE' } }),
  },
  int32Range: {
    1: routeProtoField('start', 'int32'),
    2: routeProtoField('end', 'int32'),
  },
  rbacMatcher: {
    1: routeProtoField('matcher_list', 'message', { message: 'rbacMatcherList' }),
    2: routeProtoField('matcher_tree', 'message', { message: 'rbacMatcherTree' }),
    3: routeProtoField('on_no_match', 'message', { message: 'rbacMatcherOnMatch' }),
  },
  rbacMatcherOnMatch: {
    1: routeProtoField('matcher', 'message', { message: 'rbacMatcher' }),
    2: routeProtoField('action', 'message', { message: 'typedExtensionConfig' }),
    3: routeProtoField('keep_matching', 'bool'),
  },
  rbacMatcherList: {
    1: routeProtoField('matchers', 'message', { message: 'rbacMatcherField', repeated: true }),
  },
  rbacMatcherField: {
    1: routeProtoField('predicate', 'message', { message: 'rbacMatcherPredicate' }),
    2: routeProtoField('on_match', 'message', { message: 'rbacMatcherOnMatch' }),
  },
  rbacMatcherPredicate: {
    1: routeProtoField('single_predicate', 'message', { message: 'rbacMatcherSinglePredicate' }),
    2: routeProtoField('or_matcher', 'message', { message: 'rbacMatcherPredicateList' }),
    3: routeProtoField('and_matcher', 'message', { message: 'rbacMatcherPredicateList' }),
    4: routeProtoField('not_matcher', 'message', { message: 'rbacMatcherPredicate' }),
  },
  rbacMatcherSinglePredicate: {
    1: routeProtoField('input', 'message', { message: 'typedExtensionConfig' }),
    2: routeProtoField('value_match', 'message', { message: 'stringMatcher' }),
  },
  rbacMatcherPredicateList: {
    1: routeProtoField('predicate', 'message', { message: 'rbacMatcherPredicate', repeated: true }),
  },
  rbacMatcherTree: {
    1: routeProtoField('input', 'message', { message: 'typedExtensionConfig' }),
    2: routeProtoField('exact_match_map', 'message', { message: 'rbacMatcherMap' }),
    3: routeProtoField('prefix_match_map', 'message', { message: 'rbacMatcherMap' }),
  },
  rbacMatcherMap: {
    1: routeProtoField('map', 'map', { message: 'rbacMatcherMapEntry' }),
  },
  rbacMatcherMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'rbacMatcherOnMatch' }),
  },
  rbacAction: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('action', 'enum', { enumValues: { 0: 'ALLOW', 1: 'DENY', 2: 'LOG' } }),
  },
  genericInjectedCredential: {
    1: routeProtoField('credential', 'message', { message: 'sdsSecretConfig' }),
    2: routeProtoField('header', 'string'),
    3: routeProtoField('header_value_prefix', 'string'),
  },
  ipTagging: {
    1: routeProtoField('request_type', 'enum', { enumValues: { 0: 'BOTH', 1: 'INTERNAL', 2: 'EXTERNAL' } }),
    4: routeProtoField('ip_tags', 'message', { message: 'ipTag', repeated: true }),
    5: routeProtoField('ip_tag_header', 'message', { message: 'ipTagHeader' }),
    6: routeProtoField('ip_tags_datasource', 'message', { message: 'dataSource' }),
  },
  ipTag: {
    1: routeProtoField('ip_tag_name', 'string'),
    2: routeProtoField('ip_list', 'message', { message: 'cidrRange', repeated: true }),
  },
  ipTagHeader: {
    1: routeProtoField('header', 'string'),
    2: routeProtoField('action', 'enum', { enumValues: { 0: 'SANITIZE', 1: 'APPEND_IF_EXISTS_OR_ADD' } }),
  },
  setMetadataFilter: {
    1: routeProtoField('metadata_namespace', 'string'),
    2: routeProtoField('value', 'struct'),
    3: routeProtoField('metadata', 'message', { message: 'setMetadataEntry', repeated: true }),
  },
  setMetadataEntry: {
    1: routeProtoField('metadata_namespace', 'string'),
    2: routeProtoField('allow_overwrite', 'bool'),
    3: routeProtoField('value', 'struct'),
    4: routeProtoField('typed_value', 'opaqueAny'),
  },
  grpcMethodList: {
    1: routeProtoField('services', 'message', { message: 'grpcMethodListService', repeated: true }),
  },
  grpcMethodListService: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('method_names', 'string', { repeated: true }),
  },
  customHealthCheck: {
    1: routeProtoField('name', 'string'),
    3: routeProtoField('typed_config', 'any'),
  },
  healthCheckTlsOptions: {
    1: routeProtoField('alpn_protocols', 'string', { repeated: true }),
  },
  proxyProtocolConfig: {
    1: routeProtoField('version', 'enum', { enumValues: { 0: 'V1', 1: 'V2' } }),
    2: routeProtoField('pass_through_tlvs', 'message', { message: 'proxyProtocolPassThroughTlvs' }),
    3: routeProtoField('added_tlvs', 'message', { message: 'proxyProtocolTlvEntry', repeated: true }),
  },
  proxyProtocolPassThroughTlvs: {
    1: routeProtoField('match_type', 'enum', { enumValues: { 0: 'INCLUDE_ALL', 1: 'INCLUDE' } }),
    2: routeProtoField('tlv_type', 'uint32', { repeated: true }),
  },
  proxyProtocolTlvEntry: {
    1: routeProtoField('type', 'uint32'),
    2: routeProtoField('value', 'base64'),
    3: routeProtoField('format_string', 'message', { message: 'substitutionFormatString' }),
  },
  proxyProtocolPerHostConfig: {
    1: routeProtoField('added_tlvs', 'message', { message: 'proxyProtocolTlvEntry', repeated: true }),
  },
  upstreamProxyProtocol: {
    1: routeProtoField('config', 'message', { message: 'proxyProtocolConfig' }),
    2: routeProtoField('transport_socket', 'message', { message: 'transportSocket' }),
  },
  rawBuffer: {
  },
  refreshRate: {
    1: routeProtoField('base_interval', 'message', { message: 'duration' }),
    2: routeProtoField('max_interval', 'message', { message: 'duration' }),
  },
  boolWrapper: { 1: routeProtoField('value', 'bool') },
  doubleWrapper: { 1: routeProtoField('value', 'double') },
  floatWrapper: { 1: routeProtoField('value', 'float') },
  uint32Wrapper: { 1: routeProtoField('value', 'uint32') },
  uint64Wrapper: { 1: routeProtoField('value', 'uint64') },
  dataSource: {
    1: routeProtoField('filename', 'string'),
    2: routeProtoField('inline_bytes', 'base64'),
    3: routeProtoField('inline_string', 'string'),
    4: routeProtoField('environment_variable', 'string'),
    5: routeProtoField('watched_directory', 'message', { message: 'empty' }),
  },
  tlsParameters: {
    1: routeProtoField('tls_minimum_protocol_version', 'enum', { enumValues: { 0: 'TLS_AUTO', 1: 'TLSv1_0', 2: 'TLSv1_1', 3: 'TLSv1_2', 4: 'TLSv1_3' } }),
    2: routeProtoField('tls_maximum_protocol_version', 'enum', { enumValues: { 0: 'TLS_AUTO', 1: 'TLSv1_0', 2: 'TLSv1_1', 3: 'TLSv1_2', 4: 'TLSv1_3' } }),
    3: routeProtoField('cipher_suites', 'string', { repeated: true }),
    4: routeProtoField('ecdh_curves', 'string', { repeated: true }),
    5: routeProtoField('signature_algorithms', 'string', { repeated: true }),
    6: routeProtoField('compliance_policies', 'enum', { repeated: true, enumValues: { 0: 'FIPS_202205', 1: 'CNSA2_202603', 2: 'CNSA1_202603' } }),
  },
  tlsCertificate: {
    1: routeProtoField('certificate_chain', 'message', { message: 'dataSource' }),
    2: routeProtoField('private_key', 'message', { message: 'dataSource' }),
    3: routeProtoField('password', 'message', { message: 'dataSource' }),
    4: routeProtoField('ocsp_staple', 'message', { message: 'dataSource' }),
    5: routeProtoField('signed_certificate_timestamp', 'message', { message: 'dataSource', repeated: true }),
    6: routeProtoField('private_key_provider', 'message', { message: 'empty' }),
    7: routeProtoField('watched_directory', 'message', { message: 'empty' }),
    8: routeProtoField('pkcs12', 'message', { message: 'dataSource' }),
    9: routeProtoField('tls_params', 'message', { message: 'tlsParameters' }),
  },
  tlsSessionTicketKeys: {
    1: routeProtoField('keys', 'message', { message: 'dataSource', repeated: true }),
  },
  genericSecret: {
    1: routeProtoField('secret', 'message', { message: 'dataSource' }),
    2: routeProtoField('secrets', 'map', { message: 'genericSecretMapEntry' }),
  },
  genericSecretMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'dataSource' }),
  },
  sdsSecretConfig: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('sds_config', 'message', { message: 'configSource' }),
  },
  udpTunnelGenericSecretFormatterConfig: {
    1: routeProtoField('secret_configs', 'map', { message: 'udpTunnelGenericSecretFormatterConfigMapEntry' }),
  },
  udpTunnelGenericSecretFormatterConfigMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'sdsSecretConfig' }),
  },
  udpTunnelCelFormatterConfig: {
    1: routeProtoField('cel_config', 'message', { message: 'celExpressionConfig' }),
  },
  celExpressionConfig: {
    1: routeProtoField('enable_string_conversion', 'bool'),
    2: routeProtoField('enable_string_concat', 'bool'),
    3: routeProtoField('enable_string_functions', 'bool'),
  },
  secret: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('tls_certificate', 'message', { message: 'tlsCertificate' }),
    3: routeProtoField('session_ticket_keys', 'message', { message: 'tlsSessionTicketKeys' }),
    4: routeProtoField('validation_context', 'message', { message: 'certificateValidationContext' }),
    5: routeProtoField('generic_secret', 'message', { message: 'genericSecret' }),
  },
  commonTlsContext: {
    1: routeProtoField('tls_params', 'message', { message: 'tlsParameters' }),
    2: routeProtoField('tls_certificates', 'message', { message: 'tlsCertificate', repeated: true }),
    3: routeProtoField('validation_context', 'message', { message: 'certificateValidationContext' }),
    4: routeProtoField('alpn_protocols', 'string', { repeated: true }),
    6: routeProtoField('tls_certificate_sds_secret_configs', 'message', { message: 'sdsSecretConfig', repeated: true }),
    7: routeProtoField('validation_context_sds_secret_config', 'message', { message: 'sdsSecretConfig' }),
    8: routeProtoField('combined_validation_context', 'message', { message: 'combinedCertificateValidationContext' }),
    9: routeProtoField('tls_certificate_certificate_provider', 'message', { message: 'empty' }),
    10: routeProtoField('validation_context_certificate_provider', 'message', { message: 'empty' }),
    11: routeProtoField('tls_certificate_certificate_provider_instance', 'message', { message: 'empty' }),
    12: routeProtoField('validation_context_certificate_provider_instance', 'message', { message: 'empty' }),
    13: routeProtoField('custom_handshaker', 'message', { message: 'empty' }),
    14: routeProtoField('tls_certificate_provider_instance', 'message', { message: 'empty' }),
    15: routeProtoField('key_log', 'message', { message: 'empty' }),
    16: routeProtoField('custom_tls_certificate_selector', 'message', { message: 'empty' }),
  },
  combinedCertificateValidationContext: {
    1: routeProtoField('default_validation_context', 'message', { message: 'certificateValidationContext' }),
    2: routeProtoField('validation_context_sds_secret_config', 'message', { message: 'sdsSecretConfig' }),
    3: routeProtoField('validation_context_certificate_provider', 'message', { message: 'empty' }),
    4: routeProtoField('validation_context_certificate_provider_instance', 'message', { message: 'empty' }),
  },
  downstreamTlsContext: {
    1: routeProtoField('common_tls_context', 'message', { message: 'commonTlsContext' }),
    2: routeProtoField('require_client_certificate', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    3: routeProtoField('require_sni', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    4: routeProtoField('session_ticket_keys', 'message', { message: 'tlsSessionTicketKeys' }),
    5: routeProtoField('session_ticket_keys_sds_secret_config', 'message', { message: 'sdsSecretConfig' }),
    6: routeProtoField('session_timeout', 'message', { message: 'duration' }),
    7: routeProtoField('disable_stateless_session_resumption', 'bool'),
    8: routeProtoField('ocsp_staple_policy', 'enum', { enumValues: { 0: 'LENIENT_STAPLING', 1: 'STRICT_STAPLING', 2: 'MUST_STAPLE' } }),
    9: routeProtoField('full_scan_certs_on_sni_mismatch', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    10: routeProtoField('disable_stateful_session_resumption', 'bool'),
  },
  fractionalPercent: {
    1: routeProtoField('numerator', 'uint32'),
    2: routeProtoField('denominator', 'enum', { enumValues: { 0: 'HUNDRED', 1: 'TEN_THOUSAND', 2: 'MILLION' } }),
  },
  runtimeFractionalPercent: {
    1: routeProtoField('runtime_key', 'string'),
    2: routeProtoField('default_value', 'message', { message: 'fractionalPercent' }),
  },
  any: {
    1: routeProtoField('type_url', 'string'),
    2: routeProtoField('value', 'base64'),
  },
  typedFilterConfigMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'any'),
  },
  percent: { 1: routeProtoField('value', 'double') },
  routeHashPolicy: {
    1: routeProtoField('header', 'message', { message: 'hashHeaderPolicy' }),
    2: routeProtoField('cookie', 'message', { message: 'hashCookiePolicy' }),
    3: routeProtoField('connection_properties', 'message', { message: 'hashConnectionProperties' }),
    4: routeProtoField('terminal', 'bool'),
    5: routeProtoField('query_parameter', 'message', { message: 'hashQueryParameterPolicy' }),
    6: routeProtoField('filter_state', 'message', { message: 'hashFilterStatePolicy' }),
  },
  tcpProxyHashPolicy: {
    1: routeProtoField('source_ip', 'message', { message: 'empty' }),
    2: routeProtoField('filter_state', 'message', { message: 'tcpProxyHashFilterState' }),
  },
  tcpProxyHashFilterState: {
    1: routeProtoField('key', 'string'),
  },
  hashHeaderPolicy: {
    1: routeProtoField('header_name', 'string'),
    2: routeProtoField('regex_rewrite', 'message', { message: 'hashHeaderRegexRewrite' }),
  },
  hashHeaderRegexRewrite: {
    1: routeProtoField('pattern', 'message', { message: 'regexMatcher' }),
    2: routeProtoField('substitution', 'string'),
  },
  hashCookiePolicy: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('ttl', 'message', { message: 'duration' }),
    3: routeProtoField('path', 'string'),
    4: routeProtoField('attributes', 'message', { message: 'hashCookieAttribute', repeated: true }),
  },
  hashCookieAttribute: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('value', 'string'),
  },
  hashConnectionProperties: { 1: routeProtoField('source_ip', 'bool') },
  hashQueryParameterPolicy: { 1: routeProtoField('name', 'string') },
  hashFilterStatePolicy: { 1: routeProtoField('key', 'string') },
  healthCheckPercentEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'percent' }),
  },
  healthCheckFilter: {
    1: routeProtoField('pass_through_mode', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    3: routeProtoField('cache_time', 'message', { message: 'duration' }),
    4: routeProtoField('cluster_min_healthy_percentages', 'map', { message: 'healthCheckPercentEntry' }),
    5: routeProtoField('headers', 'message', { message: 'headerMatcher', repeated: true }),
  },
  tokenBucket: {
    1: routeProtoField('max_tokens', 'uint32'),
    2: routeProtoField('tokens_per_fill', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('fill_interval', 'message', { message: 'duration' }),
  },
  rateLimitDescriptorEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'string'),
  },
  localRateLimitDescriptor: {
    1: routeProtoField('entries', 'message', { message: 'rateLimitDescriptorEntry', repeated: true }),
    2: routeProtoField('token_bucket', 'message', { message: 'tokenBucket' }),
    3: routeProtoField('shadow_mode', 'bool'),
  },
  rateLimitGenericKeyAction: {
    1: routeProtoField('descriptor_value', 'string'),
    2: routeProtoField('descriptor_key', 'string'),
    3: routeProtoField('default_value', 'string'),
  },
  rateLimitRequestHeadersAction: {
    1: routeProtoField('header_name', 'string'),
    2: routeProtoField('descriptor_key', 'string'),
    3: routeProtoField('skip_if_absent', 'bool'),
  },
  rateLimitQueryParametersAction: {
    1: routeProtoField('query_parameter_name', 'string'),
    2: routeProtoField('descriptor_key', 'string'),
    3: routeProtoField('skip_if_absent', 'bool'),
  },
  rateLimitDynamicMetadataAction: {
    1: routeProtoField('descriptor_key', 'string'),
    2: routeProtoField('metadata_key', 'message', { message: 'metadataKey' }),
    3: routeProtoField('default_value', 'string'),
  },
  rateLimitMetadataAction: {
    1: routeProtoField('descriptor_key', 'string'),
    2: routeProtoField('metadata_key', 'message', { message: 'metadataKey' }),
    3: routeProtoField('default_value', 'string'),
    4: routeProtoField('source', 'enum', { enumValues: { 0: 'DYNAMIC', 1: 'ROUTE_ENTRY', 2: 'CLUSTER_ENTRY', 3: 'CLUSTER_LOCALITY_ENTRY' } }),
    5: routeProtoField('skip_if_absent', 'bool'),
  },
  rateLimitRemoteAddressMatchAction: {
    1: routeProtoField('descriptor_value', 'string'),
    2: routeProtoField('descriptor_key', 'string'),
    3: routeProtoField('default_value', 'string'),
    4: routeProtoField('address_matcher', 'message', { message: 'addressMatcher' }),
  },
  addressMatcher: {
    1: routeProtoField('ranges', 'message', { message: 'cidrRange', repeated: true }),
    2: routeProtoField('invert_match', 'bool'),
  },
  rateLimitHeaderValueMatchAction: {
    1: routeProtoField('descriptor_value', 'string'),
    2: routeProtoField('expect_match', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    3: routeProtoField('headers', 'message', { message: 'headerMatcher', repeated: true }),
    4: routeProtoField('descriptor_key', 'string'),
    5: routeProtoField('default_value', 'string'),
  },
  rateLimitQueryParameterValueMatchAction: {
    1: routeProtoField('descriptor_value', 'string'),
    2: routeProtoField('expect_match', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    3: routeProtoField('query_parameters', 'message', { message: 'queryParameterMatcher', repeated: true }),
    4: routeProtoField('descriptor_key', 'string'),
    5: routeProtoField('default_value', 'string'),
  },
  rateLimitHitsAddend: {
    1: routeProtoField('number', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('format', 'string'),
    3: routeProtoField('is_negative_hits', 'bool'),
  },
  rateLimitMaskedRemoteAddressAction: {
    1: routeProtoField('v4_prefix_mask_len', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('v6_prefix_mask_len', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  rateLimitAction: {
    1: routeProtoField('source_cluster', 'message', { message: 'empty' }),
    2: routeProtoField('destination_cluster', 'message', { message: 'empty' }),
    3: routeProtoField('request_headers', 'message', { message: 'rateLimitRequestHeadersAction' }),
    4: routeProtoField('remote_address', 'message', { message: 'empty' }),
    5: routeProtoField('generic_key', 'message', { message: 'rateLimitGenericKeyAction' }),
    6: routeProtoField('header_value_match', 'message', { message: 'rateLimitHeaderValueMatchAction' }),
    7: routeProtoField('dynamic_metadata', 'message', { message: 'rateLimitDynamicMetadataAction' }),
    8: routeProtoField('metadata', 'message', { message: 'rateLimitMetadataAction' }),
    9: routeProtoField('extension', 'message', { message: 'typedExtensionConfig' }),
    10: routeProtoField('masked_remote_address', 'message', { message: 'rateLimitMaskedRemoteAddressAction' }),
    11: routeProtoField('query_parameter_value_match', 'message', { message: 'rateLimitQueryParameterValueMatchAction' }),
    12: routeProtoField('query_parameters', 'message', { message: 'rateLimitQueryParametersAction' }),
    13: routeProtoField('remote_address_match', 'message', { message: 'rateLimitRemoteAddressMatchAction' }),
  },
  rateLimit: {
    1: routeProtoField('stage', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('disable_key', 'string'),
    3: routeProtoField('actions', 'message', { message: 'rateLimitAction', repeated: true }),
    4: routeProtoField('limit', 'message', { message: 'rateLimitOverride' }),
    5: routeProtoField('hits_addend', 'message', { message: 'rateLimitHitsAddend' }),
    6: routeProtoField('apply_on_stream_done', 'bool'),
    7: routeProtoField('x_ratelimit_option', 'uint32'),
  },
  rateLimitOverride: {
    1: routeProtoField('dynamic_metadata', 'message', { message: 'rateLimitOverrideDynamicMetadata' }),
    2: routeProtoField('rate_limit', 'message', { message: 'rateLimitStaticOverride' }),
  },
  rateLimitOverrideDynamicMetadata: {
    1: routeProtoField('metadata_key', 'message', { message: 'metadataKey' }),
  },
  rateLimitStaticOverride: {
    1: routeProtoField('requests_per_unit', 'uint32'),
    2: routeProtoField('unit', 'enum', { enumValues: { 0: 'UNKNOWN', 1: 'SECOND', 2: 'MINUTE', 3: 'HOUR', 4: 'DAY', 5: 'MONTH', 6: 'YEAR' } }),
  },
  httpStatus: {
    1: routeProtoField('code', 'uint32'),
  },
  localRateLimit: {
    1: routeProtoField('stat_prefix', 'string'),
    2: routeProtoField('status', 'message', { message: 'httpStatus' }),
    3: routeProtoField('token_bucket', 'message', { message: 'tokenBucket' }),
    4: routeProtoField('filter_enabled', 'message', { message: 'runtimeFractionalPercent' }),
    5: routeProtoField('filter_enforced', 'message', { message: 'runtimeFractionalPercent' }),
    6: routeProtoField('response_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    8: routeProtoField('descriptors', 'message', { message: 'localRateLimitDescriptor', repeated: true }),
    9: routeProtoField('stage', 'uint32'),
    10: routeProtoField('request_headers_to_add_when_not_enforced', 'message', { message: 'headerValueOption', repeated: true }),
    11: routeProtoField('local_rate_limit_per_downstream_connection', 'bool'),
    12: routeProtoField('enable_x_ratelimit_headers', 'uint32'),
    13: routeProtoField('vh_rate_limits', 'uint32'),
    14: routeProtoField('always_consume_default_token_bucket', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    15: routeProtoField('rate_limited_as_resource_exhausted', 'bool'),
    16: routeProtoField('local_cluster_rate_limit', 'message', { message: 'empty' }),
    17: routeProtoField('rate_limits', 'message', { message: 'rateLimit', repeated: true }),
    18: routeProtoField('max_dynamic_descriptors', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    19: routeProtoField('enable_retry_after_header', 'bool'),
  },
  rateLimitServiceConfig: {
    2: routeProtoField('grpc_service', 'message', { message: 'grpcService' }),
    4: routeProtoField('transport_api_version', 'enum', { enumValues: { 0: 'AUTO', 1: 'V2', 2: 'V3' } }),
  },
  rateLimitFilter: {
    1: routeProtoField('domain', 'string'),
    2: routeProtoField('stage', 'uint32'),
    3: routeProtoField('request_type', 'string'),
    4: routeProtoField('timeout', 'message', { message: 'duration' }),
    5: routeProtoField('failure_mode_deny', 'bool'),
    6: routeProtoField('rate_limited_as_resource_exhausted', 'bool'),
    7: routeProtoField('rate_limit_service', 'message', { message: 'rateLimitServiceConfig' }),
    8: routeProtoField('enable_x_ratelimit_headers', 'enum', { enumValues: { 0: 'OFF', 1: 'DRAFT_VERSION_03' } }),
    9: routeProtoField('disable_x_envoy_ratelimited_header', 'bool'),
    10: routeProtoField('rate_limited_status', 'message', { message: 'httpStatus' }),
    11: routeProtoField('response_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    12: routeProtoField('status_on_error', 'message', { message: 'httpStatus' }),
    13: routeProtoField('stat_prefix', 'string'),
    14: routeProtoField('filter_enabled', 'message', { message: 'runtimeFractionalPercent' }),
    15: routeProtoField('filter_enforced', 'message', { message: 'runtimeFractionalPercent' }),
    16: routeProtoField('failure_mode_deny_percent', 'message', { message: 'runtimeFractionalPercent' }),
    17: routeProtoField('rate_limits', 'message', { message: 'rateLimit', repeated: true }),
    18: routeProtoField('metadata_namespace', 'string'),
    19: routeProtoField('enable_retry_after_header', 'bool'),
  },
  rateLimitPerRoute: {
    1: routeProtoField('vh_rate_limits', 'enum', { enumValues: { 0: 'OVERRIDE', 1: 'INCLUDE', 2: 'IGNORE' } }),
    2: routeProtoField('override_option', 'enum', { enumValues: { 0: 'DEFAULT', 1: 'OVERRIDE_POLICY', 2: 'INCLUDE_POLICY', 3: 'IGNORE_POLICY' } }),
    3: routeProtoField('rate_limits', 'message', { message: 'rateLimit', repeated: true }),
    4: routeProtoField('domain', 'string'),
  },
  filterConfig: {
    1: routeProtoField('config', 'any'),
    2: routeProtoField('is_optional', 'bool'),
    3: routeProtoField('disabled', 'bool'),
  },
  regexGoogleRe2: { 1: routeProtoField('max_program_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }) },
  regexMatcher: {
    1: routeProtoField('google_re2', 'message', { message: 'regexGoogleRe2' }),
    2: routeProtoField('regex', 'string'),
  },
  regexRewrite: {
    1: routeProtoField('pattern', 'message', { message: 'regexMatcher' }),
    2: routeProtoField('substitution', 'string'),
  },
  stringMatcher: {
    1: routeProtoField('exact', 'string'),
    2: routeProtoField('prefix', 'string'),
    3: routeProtoField('suffix', 'string'),
    5: routeProtoField('safe_regex', 'message', { message: 'regexMatcher' }),
    6: routeProtoField('ignore_case', 'bool'),
    7: routeProtoField('contains', 'string'),
  },
  subjectAltNameMatcher: {
    1: routeProtoField('san_type', 'enum', { enumValues: { 0: 'SAN_TYPE_UNSPECIFIED', 1: 'EMAIL', 2: 'DNS', 3: 'URI', 4: 'IP_ADDRESS', 5: 'OTHER_NAME' } }),
    2: routeProtoField('matcher', 'message', { message: 'stringMatcher' }),
    3: routeProtoField('oid', 'string'),
  },
  corsPolicy: {
    1: routeProtoField('allow_origin_string_match', 'message', { message: 'stringMatcher', repeated: true }),
    2: routeProtoField('allow_methods', 'string'),
    3: routeProtoField('allow_headers', 'string'),
    4: routeProtoField('expose_headers', 'string'),
    5: routeProtoField('max_age', 'string'),
    6: routeProtoField('allow_credentials', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    7: routeProtoField('filter_enabled', 'message', { message: 'runtimeFractionalPercent' }),
    8: routeProtoField('shadow_enabled', 'message', { message: 'runtimeFractionalPercent' }),
    9: routeProtoField('allow_private_network_access', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    10: routeProtoField('forward_not_matching_preflights', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  cdnLoopConfig: {
    1: routeProtoField('cdn_id', 'string'),
    2: routeProtoField('max_allowed_occurrences', 'uint32'),
  },
  grpcHttp1BridgeConfig: {
    1: routeProtoField('upgrade_protobuf_to_grpc', 'bool'),
    2: routeProtoField('ignore_query_parameters', 'bool'),
  },
  csrfPolicy: {
    1: routeProtoField('filter_enabled', 'message', { message: 'runtimeFractionalPercent' }),
    2: routeProtoField('shadow_enabled', 'message', { message: 'runtimeFractionalPercent' }),
    3: routeProtoField('additional_origins', 'message', { message: 'stringMatcher', repeated: true }),
  },
  legacyCorsPolicy: {
    2: routeProtoField('allow_methods', 'string'),
    3: routeProtoField('allow_headers', 'string'),
    4: routeProtoField('expose_headers', 'string'),
    5: routeProtoField('max_age', 'string'),
    6: routeProtoField('allow_credentials', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    9: routeProtoField('filter_enabled', 'message', { message: 'runtimeFractionalPercent' }),
    10: routeProtoField('shadow_enabled', 'message', { message: 'runtimeFractionalPercent' }),
    11: routeProtoField('allow_origin_string_match', 'message', { message: 'stringMatcher', repeated: true }),
    12: routeProtoField('allow_private_network_access', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    13: routeProtoField('forward_not_matching_preflights', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  runtimeFeatureFlag: {
    1: routeProtoField('runtime_key', 'string'),
    2: routeProtoField('default_value', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  compressorCommonDirectionConfig: {
    1: routeProtoField('enabled', 'message', { message: 'runtimeFeatureFlag' }),
    2: routeProtoField('min_content_length', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('content_type', 'string', { repeated: true }),
    4: routeProtoField('content_type_matcher', 'message', { message: 'stringMatcher', repeated: true }),
  },
  compressorRequestDirectionConfig: {
    1: routeProtoField('common_config', 'message', { message: 'compressorCommonDirectionConfig' }),
  },
  compressorResponseDirectionConfig: {
    1: routeProtoField('common_config', 'message', { message: 'compressorCommonDirectionConfig' }),
    2: routeProtoField('disable_on_etag_header', 'bool'),
    3: routeProtoField('remove_accept_encoding_header', 'bool'),
    4: routeProtoField('uncompressible_response_codes', 'uint32', { repeated: true }),
    5: routeProtoField('status_header_enabled', 'bool'),
    6: routeProtoField('weaken_etag_on_compress', 'bool'),
  },
  compressorFilter: {
    1: routeProtoField('content_length', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('content_type', 'string', { repeated: true }),
    3: routeProtoField('disable_on_etag_header', 'bool'),
    4: routeProtoField('remove_accept_encoding_header', 'bool'),
    5: routeProtoField('runtime_enabled', 'message', { message: 'runtimeFeatureFlag' }),
    6: routeProtoField('compressor_library', 'message', { message: 'typedExtensionConfig' }),
    7: routeProtoField('request_direction_config', 'message', { message: 'compressorRequestDirectionConfig' }),
    8: routeProtoField('response_direction_config', 'message', { message: 'compressorResponseDirectionConfig' }),
  },
  bufferFilter: {
    1: routeProtoField('max_request_bytes', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  bodySizeLimitFilter: {
    1: routeProtoField('max_request_bytes', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
  },
  bufferPerRoute: {
    1: routeProtoField('disabled', 'bool'),
    2: routeProtoField('buffer', 'message', { message: 'bufferFilter' }),
  },
  decompressorCommonDirectionConfig: {
    1: routeProtoField('enabled', 'message', { message: 'runtimeFeatureFlag' }),
    2: routeProtoField('ignore_no_transform_header', 'bool'),
  },
  decompressorRequestDirectionConfig: {
    1: routeProtoField('common_config', 'message', { message: 'decompressorCommonDirectionConfig' }),
    2: routeProtoField('advertise_accept_encoding', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  decompressorResponseDirectionConfig: {
    1: routeProtoField('common_config', 'message', { message: 'decompressorCommonDirectionConfig' }),
  },
  decompressorFilter: {
    1: routeProtoField('decompressor_library', 'message', { message: 'typedExtensionConfig' }),
    2: routeProtoField('request_direction_config', 'message', { message: 'decompressorRequestDirectionConfig' }),
    3: routeProtoField('response_direction_config', 'message', { message: 'decompressorResponseDirectionConfig' }),
  },
  headerMutationRule: {
    1: routeProtoField('remove', 'string'),
    2: routeProtoField('append', 'message', { message: 'headerValueOption' }),
    3: routeProtoField('remove_on_match', 'message', { message: 'removeOnMatch' }),
  },
  removeOnMatch: { 1: routeProtoField('key_matcher', 'message', { message: 'stringMatcher' }) },
  headerMutations: {
    1: routeProtoField('request_mutations', 'message', { message: 'headerMutationRule', repeated: true }),
    2: routeProtoField('response_mutations', 'message', { message: 'headerMutationRule', repeated: true }),
    4: routeProtoField('response_trailers_mutations', 'message', { message: 'headerMutationRule', repeated: true }),
    5: routeProtoField('request_trailers_mutations', 'message', { message: 'headerMutationRule', repeated: true }),
    6: routeProtoField('formatters', 'message', { message: 'empty', repeated: true }),
  },
  headerMutationFilter: {
    1: routeProtoField('mutations', 'message', { message: 'headerMutations' }),
    2: routeProtoField('most_specific_header_mutations_wins', 'bool'),
  },
  headerMutationPerRoute: { 1: routeProtoField('mutations', 'message', { message: 'headerMutations' }) },
  headerToMetadataFilter: {
    1: routeProtoField('request_rules', 'message', { message: 'headerToMetadataRule', repeated: true }),
    2: routeProtoField('response_rules', 'message', { message: 'headerToMetadataRule', repeated: true }),
    3: routeProtoField('stat_prefix', 'string'),
  },
  headerToMetadataRule: {
    1: routeProtoField('header', 'string'),
    2: routeProtoField('on_header_present', 'message', { message: 'headerToMetadataKeyValuePair' }),
    3: routeProtoField('on_header_missing', 'message', { message: 'headerToMetadataKeyValuePair' }),
    4: routeProtoField('remove', 'bool'),
    5: routeProtoField('cookie', 'string'),
  },
  headerToMetadataKeyValuePair: {
    1: routeProtoField('metadata_namespace', 'string'),
    2: routeProtoField('key', 'string'),
    3: routeProtoField('value', 'string'),
    4: routeProtoField('type', 'enum', { enumValues: { 0: 'STRING', 1: 'NUMBER', 2: 'PROTOBUF_VALUE' } }),
    5: routeProtoField('encode', 'enum', { enumValues: { 0: 'NONE', 1: 'BASE64' } }),
    6: routeProtoField('regex_value_rewrite', 'message', { message: 'regexRewrite' }),
  },
  jsonToMetadataFilter: {
    1: routeProtoField('request_rules', 'message', { message: 'jsonToMetadataMatchRules' }),
    2: routeProtoField('response_rules', 'message', { message: 'jsonToMetadataMatchRules' }),
  },
  jsonToMetadataMatchRules: {
    1: routeProtoField('rules', 'message', { message: 'jsonToMetadataRule', repeated: true }),
    2: routeProtoField('allow_content_types', 'string', { repeated: true }),
    3: routeProtoField('allow_empty_content_type', 'bool'),
    4: routeProtoField('allow_content_types_regex', 'message', { message: 'regexMatcher' }),
  },
  jsonToMetadataRule: {
    1: routeProtoField('selectors', 'message', { message: 'jsonToMetadataSelector', repeated: true }),
    2: routeProtoField('on_present', 'message', { message: 'jsonToMetadataKeyValuePair' }),
    3: routeProtoField('on_missing', 'message', { message: 'jsonToMetadataKeyValuePair' }),
    4: routeProtoField('on_error', 'message', { message: 'jsonToMetadataKeyValuePair' }),
  },
  jsonToMetadataSelector: { 1: routeProtoField('key', 'string') },
  jsonToMetadataKeyValuePair: {
    1: routeProtoField('metadata_namespace', 'string'),
    2: routeProtoField('key', 'string'),
    3: routeProtoField('value', 'protobufValue', { message: 'structValue' }),
    4: routeProtoField('type', 'enum', { enumValues: { 0: 'PROTOBUF_VALUE', 1: 'STRING', 2: 'NUMBER' } }),
    5: routeProtoField('preserve_existing_metadata_value', 'bool'),
  },
  basicAuthFilterConfig: {
    1: routeProtoField('users', 'message', { message: 'dataSource' }),
    2: routeProtoField('forward_username_header', 'string'),
    3: routeProtoField('authentication_header', 'string'),
    4: routeProtoField('allow_missing', 'bool'),
    5: routeProtoField('emit_dynamic_metadata', 'bool'),
    6: routeProtoField('realm', 'string'),
  },
  basicAuthPerRoute: {
    1: routeProtoField('users', 'message', { message: 'dataSource' }),
    2: routeProtoField('realm', 'string'),
  },
  apiKeyAuthFilterConfig: {
    1: routeProtoField('credentials', 'message', { message: 'apiKeyAuthCredential', repeated: true }),
    2: routeProtoField('key_sources', 'message', { message: 'apiKeyAuthKeySource', repeated: true }),
    3: routeProtoField('forwarding', 'message', { message: 'apiKeyAuthForwarding' }),
  },
  apiKeyAuthPerRoute: {
    1: routeProtoField('credentials', 'message', { message: 'apiKeyAuthCredential', repeated: true }),
    2: routeProtoField('key_sources', 'message', { message: 'apiKeyAuthKeySource', repeated: true }),
    3: routeProtoField('allowed_clients', 'string', { repeated: true }),
    4: routeProtoField('forwarding', 'message', { message: 'apiKeyAuthForwarding' }),
  },
  apiKeyAuthCredential: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('client', 'string'),
  },
  apiKeyAuthKeySource: {
    1: routeProtoField('header', 'string'),
    2: routeProtoField('query', 'string'),
    3: routeProtoField('cookie', 'string'),
  },
  apiKeyAuthForwarding: {
    1: routeProtoField('header', 'string'),
    2: routeProtoField('hide_credentials', 'bool'),
  },
  jwtAuthnFilterConfig: {
    1: routeProtoField('providers', 'map', { message: 'jwtProviderMapEntry' }),
    2: routeProtoField('rules', 'message', { message: 'jwtRequirementRule', repeated: true }),
    3: routeProtoField('filter_state_rules', 'message', { message: 'jwtFilterStateRule' }),
    4: routeProtoField('bypass_cors_preflight', 'bool'),
    5: routeProtoField('requirement_map', 'map', { message: 'jwtRequirementMapEntry' }),
    6: routeProtoField('strip_failure_response', 'bool'),
    7: routeProtoField('stat_prefix', 'string'),
  },
  jwtProviderMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'jwtProvider' }),
  },
  jwtRequirementMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'jwtRequirement' }),
  },
  jwtProvider: {
    1: routeProtoField('issuer', 'string'),
    2: routeProtoField('audiences', 'string', { repeated: true }),
    3: routeProtoField('remote_jwks', 'message', { message: 'jwtRemoteJwks' }),
    4: routeProtoField('local_jwks', 'message', { message: 'dataSource' }),
    5: routeProtoField('forward', 'bool'),
    6: routeProtoField('from_headers', 'message', { message: 'jwtHeader', repeated: true }),
    7: routeProtoField('from_params', 'string', { repeated: true }),
    8: routeProtoField('forward_payload_header', 'string'),
    9: routeProtoField('payload_in_metadata', 'string'),
    10: routeProtoField('clock_skew_seconds', 'uint32'),
    11: routeProtoField('pad_forward_payload_header', 'bool'),
    12: routeProtoField('jwt_cache_config', 'message', { message: 'jwtCacheConfig' }),
    13: routeProtoField('from_cookies', 'string', { repeated: true }),
    14: routeProtoField('header_in_metadata', 'string'),
    15: routeProtoField('claim_to_headers', 'message', { message: 'jwtClaimToHeader', repeated: true }),
    16: routeProtoField('failed_status_in_metadata', 'string'),
    17: routeProtoField('clear_route_cache', 'bool'),
    18: routeProtoField('normalize_payload_in_metadata', 'message', { message: 'jwtNormalizePayload' }),
    19: routeProtoField('subjects', 'message', { message: 'stringMatcher' }),
    20: routeProtoField('require_expiration', 'bool'),
    21: routeProtoField('max_lifetime', 'message', { message: 'duration' }),
  },
  jwtRemoteJwks: {
    1: routeProtoField('http_uri', 'message', { message: 'httpUri' }),
    2: routeProtoField('cache_duration', 'message', { message: 'duration' }),
    3: routeProtoField('async_fetch', 'message', { message: 'jwtAsyncFetch' }),
    4: routeProtoField('retry_policy', 'message', { message: 'retryPolicy' }),
  },
  httpUri: {
    1: routeProtoField('uri', 'string'),
    2: routeProtoField('cluster', 'string'),
    3: routeProtoField('timeout', 'message', { message: 'duration' }),
  },
  httpService: {
    1: routeProtoField('http_uri', 'message', { message: 'httpUri' }),
    2: routeProtoField('request_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    3: routeProtoField('formatters', 'message', { message: 'typedExtensionConfig', repeated: true }),
  },
  grpcService: {
    1: routeProtoField('envoy_grpc', 'message', { message: 'envoyGrpc' }),
    2: routeProtoField('google_grpc', 'message', { message: 'empty' }),
    3: routeProtoField('timeout', 'message', { message: 'duration' }),
    5: routeProtoField('initial_metadata', 'message', { message: 'headerValue', repeated: true }),
    6: routeProtoField('retry_policy', 'message', { message: 'retryPolicy' }),
  },
  envoyGrpc: {
    1: routeProtoField('cluster_name', 'string'),
    2: routeProtoField('authority', 'string'),
    3: routeProtoField('retry_policy', 'message', { message: 'retryPolicy' }),
    4: routeProtoField('max_receive_message_length', 'message', { message: 'uint32Wrapper' }),
    5: routeProtoField('skip_envoy_headers', 'bool'),
  },
  extAuthzFilterConfig: {
    1: routeProtoField('grpc_service', 'message', { message: 'grpcService' }),
    2: routeProtoField('failure_mode_allow', 'bool'),
    3: routeProtoField('http_service', 'message', { message: 'extAuthzHttpService' }),
    5: routeProtoField('with_request_body', 'message', { message: 'extAuthzBufferSettings' }),
    6: routeProtoField('clear_route_cache', 'bool'),
    7: routeProtoField('status_on_error', 'message', { message: 'httpStatus' }),
    8: routeProtoField('metadata_context_namespaces', 'string', { repeated: true }),
    21: routeProtoField('route_metadata_context_namespaces', 'string', { repeated: true }),
    13: routeProtoField('stat_prefix', 'string'),
    17: routeProtoField('allowed_headers', 'message', { message: 'listStringMatcher' }),
    19: routeProtoField('failure_mode_allow_header_add', 'bool'),
    25: routeProtoField('disallowed_headers', 'message', { message: 'listStringMatcher' }),
    34: routeProtoField('clear_route_cache_headers', 'string', { repeated: true }),
  },
  extAuthzBufferSettings: {
    1: routeProtoField('max_request_bytes', 'uint32'),
    2: routeProtoField('allow_partial_message', 'bool'),
    3: routeProtoField('pack_as_bytes', 'bool'),
  },
  extAuthzHttpService: {
    1: routeProtoField('server_uri', 'message', { message: 'httpUri' }),
    2: routeProtoField('path_prefix', 'string'),
    7: routeProtoField('authorization_request', 'message', { message: 'extAuthzAuthorizationRequest' }),
    8: routeProtoField('authorization_response', 'message', { message: 'extAuthzAuthorizationResponse' }),
    9: routeProtoField('retry_policy', 'message', { message: 'retryPolicy' }),
    10: routeProtoField('path_override', 'string'),
  },
  extAuthzAuthorizationRequest: {
    1: routeProtoField('allowed_headers', 'message', { message: 'listStringMatcher' }),
    2: routeProtoField('headers_to_add', 'message', { message: 'headerValue', repeated: true }),
  },
  extAuthzAuthorizationResponse: {
    1: routeProtoField('allowed_upstream_headers', 'message', { message: 'listStringMatcher' }),
    2: routeProtoField('allowed_client_headers', 'message', { message: 'listStringMatcher' }),
    3: routeProtoField('allowed_upstream_headers_to_append', 'message', { message: 'listStringMatcher' }),
    4: routeProtoField('allowed_client_headers_on_success', 'message', { message: 'listStringMatcher' }),
    5: routeProtoField('dynamic_metadata_from_headers', 'message', { message: 'listStringMatcher' }),
  },
  listStringMatcher: { 1: routeProtoField('patterns', 'message', { message: 'stringMatcher', repeated: true }) },
  extAuthzPerRoute: {
    1: routeProtoField('disabled', 'bool'),
    2: routeProtoField('check_settings', 'message', { message: 'extAuthzCheckSettings' }),
  },
  extAuthzCheckSettings: {
    1: routeProtoField('context_extensions', 'map', { message: 'stringStringMapEntry' }),
    2: routeProtoField('disable_request_body_buffering', 'bool'),
    3: routeProtoField('with_request_body', 'message', { message: 'extAuthzBufferSettings' }),
    4: routeProtoField('grpc_service', 'message', { message: 'grpcService' }),
    5: routeProtoField('http_service', 'message', { message: 'extAuthzHttpService' }),
    6: routeProtoField('emit_client_span', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  stringStringMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'string'),
  },
  jwtAsyncFetch: {
    1: routeProtoField('fast_listener', 'bool'),
    2: routeProtoField('failed_refetch_duration', 'message', { message: 'duration' }),
  },
  jwtCacheConfig: {
    1: routeProtoField('jwt_cache_size', 'uint32'),
    2: routeProtoField('jwt_max_token_size', 'uint32'),
  },
  jwtNormalizePayload: { 1: routeProtoField('space_delimited_claims', 'string', { repeated: true }) },
  jwtClaimToHeader: {
    1: routeProtoField('header_name', 'string'),
    2: routeProtoField('claim_name', 'string'),
    3: routeProtoField('claim_path', 'message', { message: 'jwtClaimPathSegment', repeated: true }),
  },
  jwtClaimPathSegment: { 1: routeProtoField('key', 'string') },
  jwtHeader: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('value_prefix', 'string'),
  },
  jwtProviderWithAudiences: {
    1: routeProtoField('provider_name', 'string'),
    2: routeProtoField('audiences', 'string', { repeated: true }),
  },
  jwtRequirement: {
    1: routeProtoField('provider_name', 'string'),
    2: routeProtoField('provider_and_audiences', 'message', { message: 'jwtProviderWithAudiences' }),
    3: routeProtoField('requires_any', 'message', { message: 'jwtRequirementList' }),
    4: routeProtoField('requires_all', 'message', { message: 'jwtRequirementList' }),
    5: routeProtoField('allow_missing_or_failed', 'message', { message: 'empty' }),
    6: routeProtoField('allow_missing', 'message', { message: 'empty' }),
    7: routeProtoField('extract_only_without_validation', 'message', { message: 'jwtExtractOnly' }),
  },
  jwtExtractOnly: { 1: routeProtoField('verification_status_header', 'string') },
  jwtRequirementList: { 1: routeProtoField('requirements', 'message', { message: 'jwtRequirement', repeated: true }) },
  jwtRequirementRule: {
    1: routeProtoField('match', 'message', { message: 'routeMatch' }),
    2: routeProtoField('requires', 'message', { message: 'jwtRequirement' }),
    3: routeProtoField('requirement_name', 'string'),
  },
  jwtFilterStateRule: {
    1: routeProtoField('name', 'string'),
    3: routeProtoField('requires', 'map', { message: 'jwtRequirementMapEntry' }),
  },
  jwtPerRouteConfig: {
    1: routeProtoField('disabled', 'bool'),
    2: routeProtoField('requirement_name', 'string'),
  },
  oauth2Filter: {
    1: routeProtoField('config', 'message', { message: 'oauth2Config' }),
  },
  oauth2PerRoute: {
    1: routeProtoField('config', 'message', { message: 'oauth2Config' }),
  },
  oauth2Config: {
    1: routeProtoField('token_endpoint', 'message', { message: 'httpUri' }),
    18: routeProtoField('retry_policy', 'message', { message: 'retryPolicy' }),
    2: routeProtoField('authorization_endpoint', 'string'),
    23: routeProtoField('end_session_endpoint', 'string'),
    33: routeProtoField('post_logout_redirect_uri', 'message', { message: 'oauth2PostLogoutRedirectUri' }),
    3: routeProtoField('credentials', 'message', { message: 'oauth2Credentials' }),
    4: routeProtoField('redirect_uri', 'string'),
    5: routeProtoField('redirect_path_matcher', 'message', { message: 'pathMatcher' }),
    6: routeProtoField('signout_path', 'message', { message: 'pathMatcher' }),
    7: routeProtoField('forward_bearer_token', 'bool'),
    31: routeProtoField('forward_id_token', 'message', { message: 'oauth2TokenForwarding' }),
    16: routeProtoField('preserve_authorization_header', 'bool'),
    8: routeProtoField('pass_through_matcher', 'message', { message: 'headerMatcher', repeated: true }),
    9: routeProtoField('auth_scopes', 'string', { repeated: true }),
    10: routeProtoField('resources', 'string', { repeated: true }),
    11: routeProtoField('auth_type', 'enum', { enumValues: { 0: 'URL_ENCODED_BODY', 1: 'BASIC_AUTH', 2: 'TLS_CLIENT_AUTH', 3: 'PRIVATE_KEY_JWT' } }),
    12: routeProtoField('use_refresh_token', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    13: routeProtoField('default_expires_in', 'message', { message: 'duration' }),
    14: routeProtoField('deny_redirect_matcher', 'message', { message: 'headerMatcher', repeated: true }),
    15: routeProtoField('default_refresh_token_expires_in', 'message', { message: 'duration' }),
    17: routeProtoField('disable_id_token_set_cookie', 'bool'),
    19: routeProtoField('disable_access_token_set_cookie', 'bool'),
    20: routeProtoField('disable_refresh_token_set_cookie', 'bool'),
    21: routeProtoField('cookie_configs', 'message', { message: 'oauth2CookieConfigs' }),
    22: routeProtoField('stat_prefix', 'string'),
    24: routeProtoField('csrf_token_expires_in', 'message', { message: 'duration' }),
    25: routeProtoField('code_verifier_token_expires_in', 'message', { message: 'duration' }),
    26: routeProtoField('disable_token_encryption', 'bool'),
    27: routeProtoField('allow_failed_matcher', 'message', { message: 'headerMatcher', repeated: true }),
    28: routeProtoField('original_request_uri', 'string'),
    29: routeProtoField('allowed_redirect_domains', 'string', { repeated: true }),
    30: routeProtoField('use_access_token_expiry_for_id_token_cookie', 'bool'),
    32: routeProtoField('private_key_jwt_config', 'message', { message: 'oauth2PrivateKeyJwtConfig' }),
    34: routeProtoField('token_cookie_chunking', 'message', { message: 'oauth2TokenCookieChunking' }),
  },
  oauth2Credentials: {
    1: routeProtoField('client_id', 'string'),
    2: routeProtoField('token_secret', 'message', { message: 'sdsSecretConfig' }),
    3: routeProtoField('hmac_secret', 'message', { message: 'sdsSecretConfig' }),
    4: routeProtoField('cookie_names', 'message', { message: 'oauth2CookieNames' }),
    5: routeProtoField('cookie_domain', 'string'),
  },
  oauth2CookieNames: {
    1: routeProtoField('bearer_token', 'string'),
    2: routeProtoField('oauth_hmac', 'string'),
    3: routeProtoField('oauth_expires', 'string'),
    4: routeProtoField('id_token', 'string'),
    5: routeProtoField('refresh_token', 'string'),
    6: routeProtoField('oauth_nonce', 'string'),
    7: routeProtoField('code_verifier', 'string'),
  },
  oauth2CookieConfigs: {
    1: routeProtoField('bearer_token_cookie_config', 'message', { message: 'oauth2CookieConfig' }),
    2: routeProtoField('oauth_hmac_cookie_config', 'message', { message: 'oauth2CookieConfig' }),
    3: routeProtoField('oauth_expires_cookie_config', 'message', { message: 'oauth2CookieConfig' }),
    4: routeProtoField('id_token_cookie_config', 'message', { message: 'oauth2CookieConfig' }),
    5: routeProtoField('refresh_token_cookie_config', 'message', { message: 'oauth2CookieConfig' }),
    6: routeProtoField('oauth_nonce_cookie_config', 'message', { message: 'oauth2CookieConfig' }),
    7: routeProtoField('code_verifier_cookie_config', 'message', { message: 'oauth2CookieConfig' }),
  },
  oauth2CookieConfig: {
    1: routeProtoField('same_site', 'enum', { enumValues: { 0: 'DISABLED', 1: 'STRICT', 2: 'LAX', 3: 'NONE' } }),
    2: routeProtoField('path', 'string'),
    3: routeProtoField('partitioned', 'bool'),
  },
  oauth2TokenForwarding: { 1: routeProtoField('header', 'string') },
  oauth2PostLogoutRedirectUri: {
    1: routeProtoField('disabled', 'bool'),
    2: routeProtoField('uri', 'string'),
  },
  oauth2PrivateKeyJwtConfig: {
    1: routeProtoField('signing_algorithm', 'enum', { enumValues: { 0: 'RS256', 1: 'RS384', 2: 'RS512', 3: 'ES256', 4: 'ES384', 5: 'ES512' } }),
    2: routeProtoField('assertion_lifetime', 'message', { message: 'duration' }),
    3: routeProtoField('assertion_audience', 'string'),
  },
  oauth2TokenCookieChunking: {
    1: routeProtoField('max_cookie_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('max_chunks', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  pathMatcher: { 1: routeProtoField('path', 'message', { message: 'stringMatcher' }) },
  compressorResponseDirectionOverrides: {
    1: routeProtoField('remove_accept_encoding_header', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  compressorOverrides: {
    1: routeProtoField('response_direction_config', 'message', { message: 'compressorResponseDirectionOverrides' }),
    2: routeProtoField('compressor_library', 'message', { message: 'typedExtensionConfig' }),
  },
  typedExtensionConfig: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('typed_config', 'any'),
  },
  originalIpDetectionXffConfig: {
    1: routeProtoField('xff_num_trusted_hops', 'uint32'),
    2: routeProtoField('xff_trusted_cidrs', 'message', { message: 'xffTrustedCidrs' }),
    3: routeProtoField('skip_xff_append', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  xffTrustedCidrs: {
    1: routeProtoField('cidrs', 'message', { message: 'cidrRange', repeated: true }),
  },
  originalIpDetectionCustomHeaderConfig: {
    1: routeProtoField('header_name', 'string'),
    2: routeProtoField('allow_extension_to_set_address_as_trusted', 'bool'),
    3: routeProtoField('reject_with_status', 'message', { message: 'httpStatus' }),
  },
  gzipCompressor: {
    1: routeProtoField('memory_level', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('compression_level', 'enum', { enumValues: { 0: 'DEFAULT_COMPRESSION', 1: 'BEST_SPEED', 2: 'COMPRESSION_LEVEL_2', 3: 'COMPRESSION_LEVEL_3', 4: 'COMPRESSION_LEVEL_4', 5: 'COMPRESSION_LEVEL_5', 6: 'COMPRESSION_LEVEL_6', 7: 'COMPRESSION_LEVEL_7', 8: 'COMPRESSION_LEVEL_8', 9: 'BEST_COMPRESSION' } }),
    3: routeProtoField('compression_strategy', 'enum', { enumValues: { 0: 'DEFAULT_STRATEGY', 1: 'FILTERED', 2: 'HUFFMAN_ONLY', 3: 'RLE', 4: 'FIXED' } }),
    4: routeProtoField('window_bits', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    5: routeProtoField('chunk_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  gzipDecompressor: {
    1: routeProtoField('window_bits', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('chunk_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('max_inflate_ratio', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  compressorPerRoute: {
    1: routeProtoField('disabled', 'bool'),
    2: routeProtoField('overrides', 'message', { message: 'compressorOverrides' }),
  },
  uriTemplateMatch: { 1: routeProtoField('path_template', 'string') },
  uriTemplateRewrite: { 1: routeProtoField('path_template_rewrite', 'string') },
  socketAddress: {
    1: routeProtoField('protocol', 'enum', { enumValues: { 0: 'TCP', 1: 'UDP' } }),
    2: routeProtoField('address', 'string'),
    3: routeProtoField('port_value', 'uint32'),
  },
  pipe: {
    1: routeProtoField('path', 'string'),
    2: routeProtoField('mode', 'uint32'),
  },
  address: {
    1: routeProtoField('socket_address', 'message', { message: 'socketAddress' }),
    2: routeProtoField('pipe', 'message', { message: 'pipe' }),
    3: routeProtoField('envoy_internal_address', 'message', { message: 'empty' }),
  },
  udpSocketConfig: {
    1: routeProtoField('max_rx_datagram_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    2: routeProtoField('prefer_gro', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  udpListenerConfig: {
    5: routeProtoField('downstream_socket_config', 'message', { message: 'udpSocketConfig' }),
    7: routeProtoField('quic_options', 'message', { message: 'empty' }),
    8: routeProtoField('udp_packet_packet_writer_config', 'message', { message: 'typedExtensionConfig' }),
  },
  udpProxyHashPolicy: {
    1: routeProtoField('source_ip', 'bool'),
    2: routeProtoField('key', 'string'),
  },
  udpSessionFilter: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('typed_config', 'any'),
    3: routeProtoField('config_discovery', 'message', { message: 'extensionConfigSource' }),
  },
  udpHttpCapsuleFilterConfig: {},
  udpExtAuthzFilterConfig: {
    1: routeProtoField('stat_prefix', 'string'),
    2: routeProtoField('grpc_service', 'message', { message: 'grpcService' }),
    3: routeProtoField('failure_mode_allow', 'bool'),
    4: routeProtoField('buffer_options', 'message', { message: 'udpExtAuthzBufferOptions' }),
  },
  udpExtAuthzBufferOptions: {
    1: routeProtoField('max_buffered_datagrams', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('max_buffered_bytes', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
  },
  udpDynamicForwardProxyFilterConfig: {
    1: routeProtoField('stat_prefix', 'string'),
    2: routeProtoField('dns_cache_config', 'message', { message: 'dynamicForwardProxyDnsCacheConfig' }),
    3: routeProtoField('buffer_options', 'message', { message: 'udpDynamicForwardProxyBufferOptions' }),
  },
  udpDynamicForwardProxyBufferOptions: {
    1: routeProtoField('max_buffered_datagrams', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('max_buffered_bytes', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
  },
  udpSetFilterStateConfig: {
    1: routeProtoField('values', 'message', { message: 'udpSetFilterStateValue', repeated: true }),
  },
  udpSetFilterStateValue: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('string_value', 'string'),
    3: routeProtoField('uint32_value', 'uint32'),
  },
  udpTunnelingConfig: {
    1: routeProtoField('proxy_host', 'string'),
    2: routeProtoField('proxy_port', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('target_host', 'string'),
    4: routeProtoField('default_target_port', 'uint32'),
    5: routeProtoField('use_post', 'bool'),
    6: routeProtoField('post_path', 'string'),
    7: routeProtoField('retry_options', 'message', { message: 'udpTunnelingRetryOptions' }),
    8: routeProtoField('headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    9: routeProtoField('buffer_options', 'message', { message: 'udpTunnelingBufferOptions' }),
    10: routeProtoField('propagate_response_headers', 'bool'),
    11: routeProtoField('propagate_response_trailers', 'bool'),
    12: routeProtoField('formatters', 'message', { message: 'typedExtensionConfig', repeated: true }),
  },
  udpTunnelingRetryOptions: {
    1: routeProtoField('max_connect_attempts', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('backoff_options', 'message', { message: 'backoffStrategy' }),
  },
  udpTunnelingBufferOptions: {
    1: routeProtoField('max_buffered_datagrams', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('max_buffered_bytes', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
  },
  backoffStrategy: {
    1: routeProtoField('base_interval', 'message', { message: 'duration' }),
    2: routeProtoField('max_interval', 'message', { message: 'duration' }),
  },
  forwardClientCertMatcher: {
    1: routeProtoField('matcher_list', 'message', { message: 'forwardClientCertMatcherList' }),
    2: routeProtoField('matcher_tree', 'message', { message: 'forwardClientCertMatcherTree' }),
    3: routeProtoField('on_no_match', 'message', { message: 'forwardClientCertMatcherOnMatch' }),
  },
  forwardClientCertMatcherOnMatch: {
    1: routeProtoField('matcher', 'message', { message: 'forwardClientCertMatcher' }),
    2: routeProtoField('action', 'message', { message: 'typedExtensionConfig' }),
    3: routeProtoField('keep_matching', 'bool'),
  },
  forwardClientCertMatcherList: {
    1: routeProtoField('matchers', 'message', { message: 'forwardClientCertMatcherField', repeated: true }),
  },
  forwardClientCertMatcherField: {
    1: routeProtoField('predicate', 'message', { message: 'forwardClientCertMatcherPredicate' }),
    2: routeProtoField('on_match', 'message', { message: 'forwardClientCertMatcherOnMatch' }),
  },
  forwardClientCertMatcherPredicate: {
    1: routeProtoField('single_predicate', 'message', { message: 'forwardClientCertSinglePredicate' }),
    2: routeProtoField('or_matcher', 'message', { message: 'forwardClientCertPredicateList' }),
    3: routeProtoField('and_matcher', 'message', { message: 'forwardClientCertPredicateList' }),
    4: routeProtoField('not_matcher', 'message', { message: 'forwardClientCertMatcherPredicate' }),
  },
  forwardClientCertPredicateList: {
    1: routeProtoField('predicate', 'message', { message: 'forwardClientCertMatcherPredicate', repeated: true }),
  },
  forwardClientCertSinglePredicate: {
    1: routeProtoField('input', 'message', { message: 'typedExtensionConfig' }),
    2: routeProtoField('value_match', 'message', { message: 'stringMatcher' }),
    3: routeProtoField('custom_match', 'message', { message: 'typedExtensionConfig' }),
  },
  forwardClientCertMatcherTree: {
    1: routeProtoField('input', 'message', { message: 'typedExtensionConfig' }),
    2: routeProtoField('exact_match_map', 'message', { message: 'forwardClientCertMatchMap' }),
    3: routeProtoField('prefix_match_map', 'message', { message: 'forwardClientCertMatchMap' }),
    4: routeProtoField('custom_match', 'message', { message: 'typedExtensionConfig' }),
  },
  forwardClientCertMatchMap: {
    1: routeProtoField('map', 'map', { message: 'forwardClientCertMatchMapEntry' }),
  },
  forwardClientCertMatchMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'forwardClientCertMatcherOnMatch' }),
  },
  forwardClientCertConfig: {
    1: routeProtoField('forward_client_cert_details', 'enum', { enumValues: { 0: 'SANITIZE', 1: 'FORWARD_ONLY', 2: 'APPEND_FORWARD', 3: 'SANITIZE_SET', 4: 'ALWAYS_FORWARD_ONLY' } }),
    2: routeProtoField('set_current_client_cert_details', 'message', { message: 'setCurrentClientCertDetails' }),
  },
  httpRequestHeaderMatchInput: {
    1: routeProtoField('header_name', 'string'),
  },
  udpMatcher: {
    1: routeProtoField('matcher_list', 'message', { message: 'udpMatcherList' }),
    2: routeProtoField('matcher_tree', 'message', { message: 'udpMatcherTree' }),
    3: routeProtoField('on_no_match', 'message', { message: 'udpMatcherOnMatch' }),
  },
  udpMatcherOnMatch: {
    1: routeProtoField('matcher', 'message', { message: 'udpMatcher' }),
    2: routeProtoField('action', 'message', { message: 'typedExtensionConfig' }),
    3: routeProtoField('keep_matching', 'bool'),
  },
  udpMatcherList: {
    1: routeProtoField('matchers', 'message', { message: 'udpMatcherField', repeated: true }),
  },
  udpMatcherField: {
    1: routeProtoField('predicate', 'message', { message: 'udpMatcherPredicate' }),
    2: routeProtoField('on_match', 'message', { message: 'udpMatcherOnMatch' }),
  },
  udpMatcherPredicate: {
    1: routeProtoField('single_predicate', 'message', { message: 'udpMatcherSinglePredicate' }),
    2: routeProtoField('or_matcher', 'message', { message: 'udpMatcherPredicateList' }),
    3: routeProtoField('and_matcher', 'message', { message: 'udpMatcherPredicateList' }),
    4: routeProtoField('not_matcher', 'message', { message: 'udpMatcherPredicate' }),
  },
  udpMatcherPredicateList: {
    1: routeProtoField('predicate', 'message', { message: 'udpMatcherPredicate', repeated: true }),
  },
  udpMatcherSinglePredicate: {
    1: routeProtoField('input', 'message', { message: 'typedExtensionConfig' }),
    2: routeProtoField('value_match', 'message', { message: 'stringMatcher' }),
    3: routeProtoField('custom_match', 'message', { message: 'typedExtensionConfig' }),
  },
  udpMatcherTree: {
    1: routeProtoField('input', 'message', { message: 'typedExtensionConfig' }),
    2: routeProtoField('exact_match_map', 'message', { message: 'udpMatcherMatchMap' }),
    3: routeProtoField('prefix_match_map', 'message', { message: 'udpMatcherMatchMap' }),
    4: routeProtoField('custom_match', 'message', { message: 'typedExtensionConfig' }),
  },
  udpMatcherMatchMap: {
    1: routeProtoField('map', 'map', { message: 'udpMatcherMatchMapEntry' }),
  },
  udpMatcherMatchMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'udpMatcherOnMatch' }),
  },
  udpMatcherRoute: {
    1: routeProtoField('cluster', 'string'),
  },
  udpMatcherFilterStateInput: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('field', 'string'),
  },
  udpMatcherDynamicMetadataInput: {
    1: routeProtoField('filter', 'string'),
    2: routeProtoField('path', 'message', { message: 'udpMatcherMetadataPathSegment', repeated: true }),
  },
  udpMatcherMetadataPathSegment: {
    1: routeProtoField('key', 'string'),
  },
  udpProxyConfig: {
    1: routeProtoField('stat_prefix', 'string'),
    2: routeProtoField('cluster', 'string'),
    3: routeProtoField('idle_timeout', 'message', { message: 'duration' }),
    4: routeProtoField('use_original_src_ip', 'bool'),
    5: routeProtoField('hash_policies', 'message', { message: 'udpProxyHashPolicy', repeated: true }),
    6: routeProtoField('upstream_socket_config', 'message', { message: 'udpSocketConfig' }),
    7: routeProtoField('use_per_packet_load_balancing', 'bool'),
    8: routeProtoField('access_log', 'message', { message: 'accessLog', repeated: true }),
    9: routeProtoField('matcher', 'message', { message: 'udpMatcher' }),
    10: routeProtoField('proxy_access_log', 'message', { message: 'empty', repeated: true }),
    11: routeProtoField('session_filters', 'message', { message: 'udpSessionFilter', repeated: true }),
    12: routeProtoField('tunneling_config', 'message', { message: 'udpTunnelingConfig' }),
    13: routeProtoField('access_log_options', 'message', { message: 'udpAccessLogOptions' }),
  },
  cidrRange: {
    1: routeProtoField('address_prefix', 'string'),
    2: routeProtoField('prefix_len', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  internalAddressConfig: {
    1: routeProtoField('unix_sockets', 'bool'),
    2: routeProtoField('cidr_ranges', 'message', { message: 'cidrRange', repeated: true }),
  },
  filterChainMatch: {
    3: routeProtoField('prefix_ranges', 'message', { message: 'cidrRange', repeated: true }),
    4: routeProtoField('address_suffix', 'string'),
    5: routeProtoField('suffix_len', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    6: routeProtoField('source_prefix_ranges', 'message', { message: 'cidrRange', repeated: true }),
    7: routeProtoField('source_ports', 'uint32', { repeated: true }),
    8: routeProtoField('destination_port', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    9: routeProtoField('transport_protocol', 'string'),
    10: routeProtoField('application_protocols', 'string', { repeated: true }),
    11: routeProtoField('server_names', 'string', { repeated: true }),
    12: routeProtoField('source_type', 'enum', { enumValues: { 0: 'ANY', 1: 'SAME_IP_OR_LOOPBACK', 2: 'EXTERNAL' } }),
    13: routeProtoField('direct_source_prefix_ranges', 'message', { message: 'cidrRange', repeated: true }),
  },
  networkFilter: {
    1: routeProtoField('name', 'string'),
    4: routeProtoField('typed_config', 'any'),
    5: routeProtoField('config_discovery', 'message', { message: 'empty' }),
  },
  listenerFilter: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('config', 'any'),
    3: routeProtoField('typed_config', 'any'),
    5: routeProtoField('config_discovery', 'message', { message: 'empty' }),
  },
  listenerProxyProtocol: {
    1: routeProtoField('rules', 'message', { message: 'listenerProxyProtocolRule', repeated: true }),
    2: routeProtoField('allow_requests_without_proxy_protocol', 'bool'),
    3: routeProtoField('pass_through_tlvs', 'message', { message: 'proxyProtocolPassThroughTlvs' }),
    4: routeProtoField('disallowed_versions', 'enum', { repeated: true, enumValues: { 0: 'V1', 1: 'V2' } }),
    5: routeProtoField('stat_prefix', 'string'),
    6: routeProtoField('tlv_location', 'enum', { enumValues: { 0: 'DYNAMIC_METADATA', 1: 'FILTER_STATE' } }),
  },
  listenerProxyProtocolRule: {
    1: routeProtoField('tlv_type', 'uint32'),
    2: routeProtoField('on_tlv_present', 'message', { message: 'listenerProxyProtocolKeyValuePair' }),
  },
  listenerProxyProtocolKeyValuePair: {
    1: routeProtoField('metadata_namespace', 'string'),
    2: routeProtoField('key', 'string'),
    3: routeProtoField('value_string_encoding', 'enum', { enumValues: { 0: 'UNSPECIFIED', 1: 'SANITIZED_UTF8', 2: 'BASE64' } }),
  },
  filterChain: {
    1: routeProtoField('filter_chain_match', 'message', { message: 'filterChainMatch' }),
    3: routeProtoField('filters', 'message', { message: 'networkFilter', repeated: true }),
    4: routeProtoField('use_proxy_proto', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    5: routeProtoField('metadata', 'message', { message: 'metadata' }),
    6: routeProtoField('transport_socket', 'message', { message: 'transportSocket' }),
    7: routeProtoField('name', 'string'),
    9: routeProtoField('transport_socket_connect_timeout', 'message', { message: 'duration' }),
  },
  transportSocket: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('typed_config', 'any'),
  },
  configSource: {
    1: routeProtoField('path', 'string'),
    2: routeProtoField('api_config_source', 'message', { message: 'empty' }),
    3: routeProtoField('ads', 'message', { message: 'empty' }),
    4: routeProtoField('initial_fetch_timeout', 'message', { message: 'duration' }),
    5: routeProtoField('self', 'message', { message: 'empty' }),
    6: routeProtoField('resource_api_version', 'enum', { enumValues: { 0: 'AUTO', 1: 'V2', 2: 'V3' } }),
    7: routeProtoField('authorities', 'message', { message: 'empty', repeated: true }),
    8: routeProtoField('path_config_source', 'message', { message: 'empty' }),
  },
  extensionConfigSource: {
    1: routeProtoField('config_source', 'message', { message: 'configSource' }),
    2: routeProtoField('default_config', 'any'),
    3: routeProtoField('apply_default_config_without_warming', 'bool'),
    4: routeProtoField('type_urls', 'string', { repeated: true }),
  },
  rdsConfig: {
    1: routeProtoField('config_source', 'message', { message: 'configSource' }),
    2: routeProtoField('route_config_name', 'string'),
  },
  httpFilter: {
    1: routeProtoField('name', 'string'),
    4: routeProtoField('typed_config', 'any'),
    5: routeProtoField('config_discovery', 'message', { message: 'empty' }),
    6: routeProtoField('is_optional', 'bool'),
    7: routeProtoField('disabled', 'bool'),
  },
  setFilterStateHttp: {
    1: routeProtoField('on_request_headers', 'message', { message: 'filterStateValue', repeated: true }),
    2: routeProtoField('clear_route_cache', 'bool'),
  },
  filterStateValue: {
    1: routeProtoField('object_key', 'string'),
    2: routeProtoField('format_string', 'message', { message: 'substitutionFormatString' }),
    3: routeProtoField('read_only', 'bool'),
    4: routeProtoField('shared_with_upstream', 'enum', { enumValues: { 0: 'NONE', 1: 'ONCE', 2: 'TRANSITIVE' } }),
    5: routeProtoField('skip_if_empty', 'bool'),
    6: routeProtoField('factory_key', 'string'),
  },
  substitutionFormatString: {
    1: routeProtoField('text_format', 'string'),
    2: routeProtoField('json_format', 'message', { message: 'struct' }),
    3: routeProtoField('omit_empty_values', 'bool'),
    4: routeProtoField('content_type', 'string'),
    5: routeProtoField('text_format_source', 'message', { message: 'dataSource' }),
  },
  accessLog: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('filter', 'message', { message: 'empty' }),
    4: routeProtoField('typed_config', 'any'),
  },
  fileAccessLog: {
    1: routeProtoField('path', 'string'),
    2: routeProtoField('format', 'string'),
    3: routeProtoField('json_format', 'message', { message: 'struct' }),
    4: routeProtoField('typed_json_format', 'message', { message: 'struct' }),
    5: routeProtoField('log_format', 'message', { message: 'substitutionFormatString' }),
  },
  udpAccessLogOptions: {
    1: routeProtoField('access_log_flush_interval', 'message', { message: 'duration' }),
    2: routeProtoField('flush_access_log_on_tunnel_connected', 'bool'),
  },
  filterStateMatcher: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('string_match', 'message', { message: 'stringMatcher' }),
    3: routeProtoField('address_match', 'message', { message: 'addressMatcher' }),
  },
  routerFilter: {
    1: routeProtoField('dynamic_stats', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    2: routeProtoField('start_child_span', 'bool'),
    3: routeProtoField('upstream_log', 'message', { message: 'empty', repeated: true }),
    4: routeProtoField('suppress_envoy_headers', 'bool'),
    5: routeProtoField('strict_check_headers', 'string', { repeated: true }),
    6: routeProtoField('respect_expected_rq_timeout', 'bool'),
    7: routeProtoField('suppress_grpc_request_failure_code_stats', 'bool'),
    8: routeProtoField('upstream_http_filters', 'message', { message: 'httpFilter', repeated: true }),
    9: routeProtoField('upstream_log_options', 'message', { message: 'empty' }),
    10: routeProtoField('reject_connect_request_early_data', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  http2ProtocolOptions: {
    1: routeProtoField('hpack_table_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('max_concurrent_streams', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('initial_stream_window_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    4: routeProtoField('initial_connection_window_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    5: routeProtoField('allow_connect', 'bool'),
  },
  schemeHeaderTransformation: {
    1: routeProtoField('scheme_to_overwrite', 'string'),
    2: routeProtoField('match_upstream', 'bool'),
  },
  httpProtocolOptions: {
    1: routeProtoField('idle_timeout', 'message', { message: 'duration' }),
    2: routeProtoField('max_headers_count', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('max_connection_duration', 'message', { message: 'duration' }),
    4: routeProtoField('max_stream_duration', 'message', { message: 'duration' }),
    5: routeProtoField('headers_with_underscores_action', 'enum', { enumValues: { 0: 'ALLOW', 1: 'REJECT_REQUEST', 2: 'DROP_HEADER' } }),
    6: routeProtoField('max_requests_per_connection', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    7: routeProtoField('max_response_headers_kb', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    8: routeProtoField('max_connection_duration_jitter', 'message', { message: 'percent' }),
  },
  hcmUpgradeConfig: {
    1: routeProtoField('upgrade_type', 'string'),
    2: routeProtoField('filters', 'message', { message: 'httpFilter', repeated: true }),
    3: routeProtoField('enabled', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  httpConnectionManager: {
    1: routeProtoField('codec_type', 'enum', { enumValues: { 0: 'AUTO', 1: 'HTTP1', 2: 'HTTP2', 3: 'HTTP3' } }),
    2: routeProtoField('stat_prefix', 'string'),
    6: routeProtoField('add_user_agent', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    25: routeProtoField('internal_address_config', 'message', { message: 'internalAddressConfig' }),
    3: routeProtoField('rds', 'message', { message: 'rdsConfig' }),
    4: routeProtoField('route_config', 'message', { message: 'routeConfiguration' }),
    31: routeProtoField('scoped_routes', 'message', { message: 'scopedRoutes' }),
    5: routeProtoField('http_filters', 'message', { message: 'httpFilter', repeated: true }),
    7: routeProtoField('tracing', 'message', { message: 'hcmTracing' }),
    13: routeProtoField('access_log', 'message', { message: 'accessLog', repeated: true }),
    9: routeProtoField('http2_protocol_options', 'message', { message: 'http2ProtocolOptions' }),
    12: routeProtoField('drain_timeout', 'message', { message: 'duration' }),
    10: routeProtoField('server_name', 'string'),
    14: routeProtoField('use_remote_address', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    15: routeProtoField('generate_request_id', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    16: routeProtoField('forward_client_cert_details', 'enum', { enumValues: { 0: 'SANITIZE', 1: 'FORWARD_ONLY', 2: 'APPEND_FORWARD', 3: 'SANITIZE_SET', 4: 'ALWAYS_FORWARD_ONLY' } }),
    17: routeProtoField('set_current_client_cert_details', 'message', { message: 'setCurrentClientCertDetails' }),
    18: routeProtoField('proxy_100_continue', 'bool'),
    19: routeProtoField('xff_num_trusted_hops', 'uint32'),
    20: routeProtoField('represent_ipv4_remote_address_as_ipv4_mapped_ipv6', 'bool'),
    21: routeProtoField('skip_xff_append', 'bool'),
    22: routeProtoField('via', 'string'),
    23: routeProtoField('upgrade_configs', 'message', { message: 'hcmUpgradeConfig', repeated: true }),
    24: routeProtoField('stream_idle_timeout', 'message', { message: 'duration' }),
    28: routeProtoField('request_timeout', 'message', { message: 'duration' }),
    29: routeProtoField('max_request_headers_kb', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    35: routeProtoField('common_http_protocol_options', 'message', { message: 'httpProtocolOptions' }),
    36: routeProtoField('http_protocol_options', 'message', { message: 'http1ProtocolOptions' }),
    30: routeProtoField('normalize_path', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    32: routeProtoField('preserve_external_request_id', 'bool'),
    33: routeProtoField('merge_slashes', 'bool'),
    34: routeProtoField('server_header_transformation', 'enum', { enumValues: { 0: 'OVERWRITE', 1: 'APPEND_IF_ABSENT', 2: 'PASS_THROUGH' } }),
    37: routeProtoField('always_set_request_id_in_response', 'bool'),
    39: routeProtoField('strip_matching_host_port', 'bool'),
    41: routeProtoField('request_headers_timeout', 'message', { message: 'duration' }),
    42: routeProtoField('strip_any_host_port', 'bool'),
    45: routeProtoField('path_with_escaped_slashes_action', 'enum', { enumValues: { 0: 'IMPLEMENTATION_SPECIFIC_DEFAULT', 1: 'KEEP_UNCHANGED', 2: 'REJECT_REQUEST', 3: 'UNESCAPE_AND_REDIRECT', 4: 'UNESCAPE_AND_FORWARD' } }),
    46: routeProtoField('original_ip_detection_extensions', 'message', { message: 'typedExtensionConfig', repeated: true }),
    47: routeProtoField('strip_trailing_host_dot', 'bool'),
    48: routeProtoField('scheme_header_transformation', 'message', { message: 'schemeHeaderTransformation' }),
    51: routeProtoField('append_x_forwarded_port', 'bool'),
    58: routeProtoField('http1_safe_max_connection_duration', 'bool'),
    62: routeProtoField('drain_timeout_jitter', 'message', { message: 'percent' }),
    60: routeProtoField('forward_client_cert_matcher', 'message', { message: 'forwardClientCertMatcher' }),
  },
  hcmTracing: {
    3: routeProtoField('client_sampling', 'message', { message: 'percent' }),
    4: routeProtoField('random_sampling', 'message', { message: 'percent' }),
    5: routeProtoField('overall_sampling', 'message', { message: 'percent' }),
    6: routeProtoField('verbose', 'bool'),
    7: routeProtoField('max_path_tag_length', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    8: routeProtoField('custom_tags', 'message', { message: 'customTag', repeated: true }),
    9: routeProtoField('provider', 'message', { message: 'tracingHttp' }),
    10: routeProtoField('spawn_upstream_span', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    11: routeProtoField('operation', 'string'),
    12: routeProtoField('upstream_operation', 'string'),
    13: routeProtoField('no_context_propagation', 'bool'),
  },
  routeTracing: {
    1: routeProtoField('client_sampling', 'message', { message: 'fractionalPercent' }),
    2: routeProtoField('random_sampling', 'message', { message: 'fractionalPercent' }),
    3: routeProtoField('overall_sampling', 'message', { message: 'fractionalPercent' }),
    4: routeProtoField('custom_tags', 'message', { message: 'customTag', repeated: true }),
    5: routeProtoField('operation', 'string'),
    6: routeProtoField('upstream_operation', 'string'),
  },
  customTag: {
    1: routeProtoField('tag', 'string'),
    2: routeProtoField('literal', 'message', { message: 'customTagLiteral' }),
    3: routeProtoField('environment', 'message', { message: 'customTagEnvironment' }),
    4: routeProtoField('request_header', 'message', { message: 'customTagHeader' }),
    5: routeProtoField('metadata', 'message', { message: 'customTagMetadata' }),
    6: routeProtoField('value', 'string'),
    7: routeProtoField('value_type', 'enum', { enumValues: { 0: 'UNSPECIFIED', 1: 'STRING', 2: 'INT', 3: 'DOUBLE', 4: 'BOOL' } }),
  },
  customTagLiteral: {
    1: routeProtoField('value', 'string'),
  },
  customTagEnvironment: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('default_value', 'string'),
  },
  customTagHeader: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('default_value', 'string'),
  },
  customTagMetadata: {
    1: routeProtoField('kind', 'message', { message: 'metadataKind' }),
    2: routeProtoField('metadata_key', 'message', { message: 'metadataKey' }),
    3: routeProtoField('default_value', 'string'),
  },
  metadataKind: {
    1: routeProtoField('request', 'message', { message: 'empty' }),
    2: routeProtoField('route', 'message', { message: 'empty' }),
    3: routeProtoField('cluster', 'message', { message: 'empty' }),
    4: routeProtoField('host', 'message', { message: 'empty' }),
  },
  tracingHttp: {
    1: routeProtoField('name', 'string'),
    3: routeProtoField('typed_config', 'any'),
  },
  openTelemetryConfig: {
    1: routeProtoField('grpc_service', 'message', { message: 'grpcService' }),
    2: routeProtoField('service_name', 'string'),
    3: routeProtoField('http_service', 'message', { message: 'empty' }),
    4: routeProtoField('resource_detectors', 'message', { message: 'typedExtensionConfig', repeated: true }),
    5: routeProtoField('sampler', 'message', { message: 'typedExtensionConfig' }),
    6: routeProtoField('max_cache_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    7: routeProtoField('set_telemetry_sdk_resource_attributes', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    8: routeProtoField('set_service_name_resource_attribute', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    9: routeProtoField('set_instrumentation_scope', 'bool'),
    10: routeProtoField('exporter', 'message', { message: 'typedExtensionConfig' }),
  },
  zipkinConfig: {
    1: routeProtoField('collector_cluster', 'string'),
    2: routeProtoField('collector_endpoint', 'string'),
    3: routeProtoField('trace_id_128bit', 'bool'),
    4: routeProtoField('shared_span_context', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    5: routeProtoField('collector_endpoint_version', 'enum', { enumValues: { 0: 'DEPRECATED_AND_UNAVAILABLE_DO_NOT_USE', 1: 'HTTP_JSON', 2: 'HTTP_PROTO', 3: 'GRPC' } }),
    6: routeProtoField('collector_hostname', 'string'),
    7: routeProtoField('split_spans_for_request', 'bool'),
    8: routeProtoField('trace_context_option', 'enum', { enumValues: { 0: 'USE_B3', 1: 'USE_B3_WITH_W3C_PROPAGATION' } }),
    9: routeProtoField('collector_service', 'message', { message: 'httpService' }),
    10: routeProtoField('timestamp_trace_ids', 'bool'),
  },
  datadogConfig: {
    1: routeProtoField('collector_cluster', 'string'),
    2: routeProtoField('service_name', 'string'),
    3: routeProtoField('collector_hostname', 'string'),
    4: routeProtoField('remote_config', 'message', { message: 'datadogRemoteConfig' }),
  },
  datadogRemoteConfig: {
    1: routeProtoField('polling_interval', 'message', { message: 'duration' }),
  },
  xrayConfig: {
    1: routeProtoField('daemon_endpoint', 'message', { message: 'address' }),
    2: routeProtoField('segment_name', 'string'),
    3: routeProtoField('sampling_rule_manifest', 'message', { message: 'dataSource' }),
    4: routeProtoField('segment_fields', 'message', { message: 'xraySegmentFields' }),
  },
  xraySegmentFields: {
    1: routeProtoField('origin', 'string'),
    2: routeProtoField('aws', 'struct'),
  },
  setCurrentClientCertDetails: {
    1: routeProtoField('subject', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    3: routeProtoField('cert', 'bool'),
    4: routeProtoField('dns', 'bool'),
    5: routeProtoField('uri', 'bool'),
    6: routeProtoField('chain', 'bool'),
    7: routeProtoField('format', 'enum', { enumValues: { 0: 'TEXT', 1: 'JSON' } }),
    8: routeProtoField('issuer', 'bool'),
  },
  tlsInspector: {
    1: routeProtoField('enable_ja3_fingerprinting', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    2: routeProtoField('initial_read_buffer_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('enable_ja4_fingerprinting', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    4: routeProtoField('close_connection_on_client_hello_parsing_errors', 'bool'),
    5: routeProtoField('max_client_hello_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  tcpProxy: {
    1: routeProtoField('stat_prefix', 'string'),
    2: routeProtoField('cluster', 'string'),
    9: routeProtoField('metadata_match', 'message', { message: 'metadata' }),
    11: routeProtoField('hash_policy', 'message', { message: 'tcpProxyHashPolicy', repeated: true }),
    19: routeProtoField('proxy_protocol_tlvs', 'message', { message: 'proxyProtocolTlvEntry', repeated: true }),
    23: routeProtoField('proxy_protocol_tlv_merge_policy', 'enum', {
      enumValues: {
        0: 'ADD_IF_ABSENT',
        1: 'OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD',
        2: 'APPEND_IF_EXISTS_OR_ADD',
      },
    }),
  },
  listener: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('address', 'message', { message: 'address' }),
    3: routeProtoField('filter_chains', 'message', { message: 'filterChain', repeated: true }),
    4: routeProtoField('use_original_dst', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    5: routeProtoField('per_connection_buffer_limit_bytes', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    6: routeProtoField('metadata', 'message', { message: 'metadata' }),
    8: routeProtoField('drain_type', 'enum', { enumValues: { 0: 'DEFAULT', 1: 'MODIFY_ONLY' } }),
    9: routeProtoField('listener_filters', 'message', { message: 'listenerFilter', repeated: true }),
    10: routeProtoField('transparent', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    11: routeProtoField('freebind', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    12: routeProtoField('tcp_fast_open_queue_length', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    13: routeProtoField('socket_options', 'message', { message: 'empty', repeated: true }),
    15: routeProtoField('listener_filters_timeout', 'message', { message: 'duration' }),
    16: routeProtoField('traffic_direction', 'enum', { enumValues: { 0: 'UNSPECIFIED', 1: 'INBOUND', 2: 'OUTBOUND' } }),
    17: routeProtoField('continue_on_listener_filters_timeout', 'bool'),
    18: routeProtoField('udp_listener_config', 'message', { message: 'udpListenerConfig' }),
    19: routeProtoField('api_listener', 'message', { message: 'empty' }),
    20: routeProtoField('connection_balance_config', 'message', { message: 'empty' }),
    21: routeProtoField('reuse_port', 'bool'),
    22: routeProtoField('access_log', 'message', { message: 'empty', repeated: true }),
    24: routeProtoField('tcp_backlog_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    25: routeProtoField('default_filter_chain', 'message', { message: 'filterChain' }),
    26: routeProtoField('bind_to_port', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    27: routeProtoField('internal_listener', 'message', { message: 'empty' }),
    28: routeProtoField('stat_prefix', 'string'),
    29: routeProtoField('enable_reuse_port', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    30: routeProtoField('enable_mptcp', 'bool'),
    31: routeProtoField('ignore_global_conn_limit', 'bool'),
    32: routeProtoField('filter_chain_matcher', 'message', { message: 'empty' }),
    33: routeProtoField('additional_addresses', 'message', { message: 'empty', repeated: true }),
    34: routeProtoField('max_connections_to_accept_per_socket_event', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    35: routeProtoField('bypass_overload_manager', 'bool'),
    36: routeProtoField('fcds_config', 'message', { message: 'empty' }),
    37: routeProtoField('tcp_keepalive', 'message', { message: 'empty' }),
    38: routeProtoField('per_connection_buffer_high_watermark_timeout', 'message', { message: 'duration' }),
    39: routeProtoField('stats_matcher', 'message', { message: 'empty' }),
  },
  int64Range: {
    1: routeProtoField('start', 'int64'),
    2: routeProtoField('end', 'int64'),
  },
  headerMatcher: {
    1: routeProtoField('name', 'string'),
    4: routeProtoField('exact_match', 'string'),
    6: routeProtoField('range_match', 'message', { message: 'int64Range' }),
    7: routeProtoField('present_match', 'bool'),
    8: routeProtoField('invert_match', 'bool'),
    9: routeProtoField('prefix_match', 'string'),
    10: routeProtoField('suffix_match', 'string'),
    11: routeProtoField('safe_regex_match', 'message', { message: 'regexMatcher' }),
    12: routeProtoField('contains_match', 'string'),
    13: routeProtoField('string_match', 'message', { message: 'stringMatcher' }),
    14: routeProtoField('treat_missing_header_as_empty', 'bool'),
  },
  queryParameterMatcher: {
    1: routeProtoField('name', 'string'),
    5: routeProtoField('string_match', 'message', { message: 'stringMatcher' }),
    6: routeProtoField('present_match', 'bool'),
  },
  metadataMatcher: {
    1: routeProtoField('filter', 'string'),
    2: routeProtoField('path', 'message', { message: 'metadataPathSegment', repeated: true }),
    3: routeProtoField('value', 'message', { message: 'valueMatcher' }),
    4: routeProtoField('invert', 'bool'),
  },
  metadataKey: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('path', 'message', { message: 'metadataPathSegment', repeated: true }),
  },
  metadataPathSegment: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('index', 'uint32'),
  },
  valueMatcher: {
    1: routeProtoField('null_match', 'message', { message: 'empty' }),
    2: routeProtoField('double_match', 'message', { message: 'doubleMatcher' }),
    3: routeProtoField('string_match', 'message', { message: 'stringMatcher' }),
    4: routeProtoField('bool_match', 'bool'),
    5: routeProtoField('present_match', 'bool'),
    6: routeProtoField('list_match', 'message', { message: 'listMatcher' }),
    7: routeProtoField('or_match', 'message', { message: 'orMatcher' }),
  },
  doubleMatcher: {
    1: routeProtoField('range', 'message', { message: 'doubleRange' }),
    2: routeProtoField('exact', 'double'),
  },
  doubleRange: {
    1: routeProtoField('start', 'double'),
    2: routeProtoField('end', 'double'),
  },
  listMatcher: { 1: routeProtoField('one_of', 'message', { message: 'valueMatcher' }) },
  orMatcher: { 1: routeProtoField('value_matchers', 'message', { message: 'valueMatcher', repeated: true }) },
  routeMatch: {
    1: routeProtoField('prefix', 'string'),
    2: routeProtoField('path', 'string'),
    4: routeProtoField('case_sensitive', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    6: routeProtoField('headers', 'message', { message: 'headerMatcher', repeated: true }),
    7: routeProtoField('query_parameters', 'message', { message: 'queryParameterMatcher', repeated: true }),
    8: routeProtoField('grpc', 'message', { message: 'empty' }),
    10: routeProtoField('safe_regex', 'message', { message: 'regexMatcher' }),
    12: routeProtoField('connect_matcher', 'message', { message: 'empty' }),
    14: routeProtoField('path_separated_prefix', 'string'),
    15: routeProtoField('path_match_policy', 'message', { message: 'typedExtensionConfig' }),
    13: routeProtoField('dynamic_metadata', 'message', { message: 'metadataMatcher', repeated: true }),
    16: routeProtoField('filter_state', 'message', { message: 'filterStateMatcher', repeated: true }),
  },
  headerValue: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'string'),
    3: routeProtoField('raw_value', 'base64'),
  },
  headerValueOption: {
    1: routeProtoField('header', 'message', { message: 'headerValue' }),
    2: routeProtoField('append', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    3: routeProtoField('append_action', 'enum', { enumValues: { 0: 'APPEND_IF_EXISTS_OR_ADD', 1: 'ADD_IF_ABSENT', 2: 'OVERWRITE_IF_EXISTS_OR_ADD', 3: 'OVERWRITE_IF_EXISTS' } }),
    4: routeProtoField('keep_empty_value', 'bool'),
  },
  requestMirrorPolicy: {
    1: routeProtoField('cluster', 'string'),
    3: routeProtoField('runtime_fraction', 'message', { message: 'runtimeFractionalPercent' }),
    4: routeProtoField('trace_sampled', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    5: routeProtoField('cluster_header', 'string'),
    6: routeProtoField('disable_shadow_host_suffix_append', 'bool'),
    7: routeProtoField('request_headers_mutations', 'message', { message: 'headerMutation', repeated: true }),
    8: routeProtoField('host_rewrite_literal', 'string'),
  },
  runtimeDouble: {
    1: routeProtoField('default_value', 'double'),
    2: routeProtoField('runtime_key', 'string'),
  },
  leastRequestLbConfig: {
    1: routeProtoField('choice_count', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('active_request_bias', 'message', { message: 'runtimeDouble' }),
    3: routeProtoField('slow_start_config', 'message', { message: 'slowStartConfig' }),
  },
  leastRequestExtension: {
    1: routeProtoField('choice_count', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('active_request_bias', 'message', { message: 'runtimeDouble' }),
    3: routeProtoField('slow_start_config', 'message', { message: 'slowStartConfig' }),
    4: routeProtoField('locality_lb_config', 'message', { message: 'localityLbConfig' }),
    6: routeProtoField('selection_method', 'enum', { enumValues: { 0: 'N_CHOICES', 1: 'FULL_SCAN' } }),
  },
  roundRobinLbConfig: {
    1: routeProtoField('slow_start_config', 'message', { message: 'slowStartConfig' }),
  },
  roundRobinExtension: {
    1: routeProtoField('slow_start_config', 'message', { message: 'slowStartConfig' }),
    2: routeProtoField('locality_lb_config', 'message', { message: 'localityLbConfig' }),
  },
  clientSideWeightedRoundRobinExtension: {
    1: routeProtoField('enable_oob_load_report', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    2: routeProtoField('oob_reporting_period', 'message', { message: 'duration' }),
    3: routeProtoField('blackout_period', 'message', { message: 'duration' }),
    4: routeProtoField('weight_expiration_period', 'message', { message: 'duration' }),
    5: routeProtoField('weight_update_period', 'message', { message: 'duration' }),
    6: routeProtoField('error_utilization_penalty', 'wrapper', { message: 'floatWrapper', wrappedKind: 'float' }),
    7: routeProtoField('metric_names_for_computing_utilization', 'string', { repeated: true }),
    8: routeProtoField('slow_start_config', 'message', { message: 'slowStartConfig' }),
    9: routeProtoField('oob_reporting_config', 'message', { message: 'orcaOobReportingConfig' }),
  },
  loadAwareLocalityExtension: {
    1: routeProtoField('endpoint_picking_policy', 'message', { message: 'loadBalancingPolicy' }),
    2: routeProtoField('weight_update_period', 'message', { message: 'duration' }),
    3: routeProtoField('metric_names_for_computing_utilization', 'string', { repeated: true }),
    4: routeProtoField('utilization_variance_threshold', 'wrapper', { message: 'doubleWrapper', wrappedKind: 'double' }),
    5: routeProtoField('smoothing_time_constant', 'message', { message: 'duration' }),
    6: routeProtoField('remote_probe_fraction', 'wrapper', { message: 'doubleWrapper', wrappedKind: 'double' }),
    7: routeProtoField('weight_expiration_period', 'message', { message: 'duration' }),
    8: routeProtoField('enable_oob_load_report', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    9: routeProtoField('oob_reporting_period', 'message', { message: 'duration' }),
    10: routeProtoField('oob_reporting_config', 'message', { message: 'orcaOobReportingConfig' }),
  },
  orcaOobReportingConfig: {
    1: routeProtoField('port_value', 'uint32'),
    2: routeProtoField('authority', 'string'),
    3: routeProtoField('transport_socket_match_criteria', 'message', { message: 'struct' }),
  },
  slowStartConfig: {
    1: routeProtoField('slow_start_window', 'message', { message: 'duration' }),
    2: routeProtoField('aggression', 'message', { message: 'runtimeDouble' }),
    3: routeProtoField('min_weight_percent', 'message', { message: 'percent' }),
  },
  randomLbExtension: {
    1: routeProtoField('locality_lb_config', 'message', { message: 'localityLbConfig' }),
  },
  pickFirstExtension: {
    1: routeProtoField('shuffle_address_list', 'bool'),
  },
  randomSubsettingExtension: {
    1: routeProtoField('subset_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('child_policy', 'message', { message: 'loadBalancingPolicy' }),
  },
  localityLbConfig: {
    1: routeProtoField('zone_aware_lb_config', 'message', { message: 'localityZoneAwareLbConfig' }),
    2: routeProtoField('locality_weighted_lb_config', 'message', { message: 'empty' }),
  },
  zoneAwareLbConfig: {
    1: routeProtoField('routing_enabled', 'message', { message: 'percent' }),
    2: routeProtoField('min_cluster_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    3: routeProtoField('fail_traffic_on_panic', 'bool'),
  },
  localityZoneAwareLbConfig: {
    1: routeProtoField('routing_enabled', 'message', { message: 'percent' }),
    2: routeProtoField('min_cluster_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    3: routeProtoField('fail_traffic_on_panic', 'bool'),
    4: routeProtoField('force_locality_direct_routing', 'bool'),
    5: routeProtoField('force_local_zone', 'message', { message: 'forceLocalZone' }),
    6: routeProtoField('locality_basis', 'enum', { enumValues: { 0: 'HEALTHY_HOSTS_NUM', 1: 'HEALTHY_HOSTS_WEIGHT' } }),
  },
  forceLocalZone: {
    1: routeProtoField('min_size', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  commonLbConfig: {
    1: routeProtoField('healthy_panic_threshold', 'message', { message: 'percent' }),
    2: routeProtoField('zone_aware_lb_config', 'message', { message: 'zoneAwareLbConfig' }),
    5: routeProtoField('consistent_hashing_lb_config', 'message', { message: 'legacyConsistentHashingLbConfig' }),
  },
  legacyConsistentHashingLbConfig: {
    1: routeProtoField('use_hostname_for_hashing', 'bool'),
    2: routeProtoField('hash_balance_factor', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  consistentHashingExtensionConfig: {
    1: routeProtoField('use_hostname_for_hashing', 'bool'),
    2: routeProtoField('hash_balance_factor', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('hash_policy', 'message', { message: 'routeHashPolicy', repeated: true }),
  },
  ringHashLbConfig: {
    1: routeProtoField('minimum_ring_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    3: routeProtoField('hash_function', 'enum', { enumValues: { 0: 'XX_HASH', 1: 'MURMUR_HASH_2' } }),
    4: routeProtoField('maximum_ring_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
  },
  maglevLbConfig: {
    1: routeProtoField('table_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
  },
  ringHashExtension: {
    1: routeProtoField('hash_function', 'enum', { enumValues: { 0: 'DEFAULT_HASH', 1: 'XX_HASH', 2: 'MURMUR_HASH_2' } }),
    2: routeProtoField('minimum_ring_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    3: routeProtoField('maximum_ring_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    4: routeProtoField('use_hostname_for_hashing', 'bool'),
    5: routeProtoField('hash_balance_factor', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    6: routeProtoField('consistent_hashing_lb_config', 'message', { message: 'consistentHashingExtensionConfig' }),
    7: routeProtoField('locality_weighted_lb_config', 'message', { message: 'empty' }),
  },
  maglevExtension: {
    1: routeProtoField('table_size', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    2: routeProtoField('consistent_hashing_lb_config', 'message', { message: 'consistentHashingExtensionConfig' }),
    3: routeProtoField('locality_weighted_lb_config', 'message', { message: 'empty' }),
  },
  clusterProvidedExtension: {},
  wrrLocalityExtension: {
    1: routeProtoField('endpoint_picking_policy', 'message', { message: 'loadBalancingPolicy' }),
  },
  overrideHostSource: {
    1: routeProtoField('header', 'string'),
    2: routeProtoField('metadata', 'message', { message: 'metadataKey' }),
  },
  overrideHostExtension: {
    1: routeProtoField('override_host_sources', 'message', { message: 'overrideHostSource', repeated: true }),
    2: routeProtoField('selected_host_key', 'message', { message: 'metadataKey' }),
    3: routeProtoField('fallback_policy', 'message', { message: 'loadBalancingPolicy' }),
  },
  subsetExtension: {
    1: routeProtoField('fallback_policy', 'enum', { enumValues: { 0: 'NO_FALLBACK', 1: 'ANY_ENDPOINT', 2: 'DEFAULT_SUBSET' } }),
    2: routeProtoField('default_subset', 'message', { message: 'struct' }),
    3: routeProtoField('subset_selectors', 'message', { message: 'subsetSelector', repeated: true }),
    4: routeProtoField('locality_weight_aware', 'bool'),
    5: routeProtoField('scale_locality_weight', 'bool'),
    6: routeProtoField('panic_mode_any', 'bool'),
    7: routeProtoField('list_as_any', 'bool'),
    8: routeProtoField('metadata_fallback_policy', 'enum', { enumValues: { 0: 'METADATA_NO_FALLBACK', 1: 'FALLBACK_LIST' } }),
    9: routeProtoField('subset_lb_policy', 'message', { message: 'loadBalancingPolicy' }),
    10: routeProtoField('allow_redundant_keys', 'bool'),
  },
  subsetSelector: {
    1: routeProtoField('keys', 'string', { repeated: true }),
    2: routeProtoField('fallback_policy', 'enum', { enumValues: { 0: 'NOT_DEFINED', 1: 'NO_FALLBACK', 2: 'ANY_ENDPOINT', 3: 'DEFAULT_SUBSET', 4: 'KEYS_SUBSET' } }),
    3: routeProtoField('fallback_keys_subset', 'string', { repeated: true }),
    4: routeProtoField('single_host_per_subset', 'bool'),
  },
  lbSubsetConfig: {
    1: routeProtoField('fallback_policy', 'enum', { enumValues: { 0: 'NO_FALLBACK', 1: 'ANY_ENDPOINT', 2: 'DEFAULT_SUBSET' } }),
    2: routeProtoField('default_subset', 'message', { message: 'struct' }),
    3: routeProtoField('subset_selectors', 'message', { message: 'subsetSelector', repeated: true }),
    4: routeProtoField('locality_weight_aware', 'bool'),
    5: routeProtoField('scale_locality_weight', 'bool'),
    6: routeProtoField('panic_mode_any', 'bool'),
    7: routeProtoField('list_as_any', 'bool'),
    8: routeProtoField('metadata_fallback_policy', 'enum', { enumValues: { 0: 'METADATA_NO_FALLBACK', 1: 'FALLBACK_LIST' } }),
    10: routeProtoField('allow_redundant_keys', 'bool'),
  },
  edsClusterConfig: {
    1: routeProtoField('eds_config', 'message', { message: 'configSource' }),
    2: routeProtoField('service_name', 'string'),
  },
  metadata: {
    1: routeProtoField('filter_metadata', 'map', { message: 'metadataFilterEntry' }),
    2: routeProtoField('typed_filter_metadata', 'map', { message: 'typedMetadataFilterEntry' }),
  },
  metadataFilterEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'struct' }),
  },
  typedMetadataFilterEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'any' }),
  },
  struct: {
    1: routeProtoField('fields', 'map', { message: 'structFieldEntry' }),
  },
  structFieldEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'message', { message: 'structValue' }),
  },
  structValue: {
    1: routeProtoField('null_value', 'uint32'),
    2: routeProtoField('number_value', 'double'),
    3: routeProtoField('string_value', 'string'),
    4: routeProtoField('bool_value', 'bool'),
    5: routeProtoField('struct_value', 'message', { message: 'struct' }),
    6: routeProtoField('list_value', 'message', { message: 'structList' }),
  },
  structList: {
    1: routeProtoField('values', 'message', { message: 'structValue', repeated: true }),
  },
  runtime: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('layer', 'message', { message: 'struct' }),
  },
  lbEndpoint: {
    1: routeProtoField('endpoint', 'message', { message: 'endpoint' }),
    2: routeProtoField('health_status', 'enum', { enumValues: { 0: 'UNKNOWN', 1: 'HEALTHY', 2: 'UNHEALTHY', 3: 'DRAINING', 4: 'TIMEOUT', 5: 'DEGRADED' } }),
    3: routeProtoField('metadata', 'message', { message: 'metadata' }),
    4: routeProtoField('load_balancing_weight', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  localityLbEndpoints: {
    1: routeProtoField('locality', 'message', { message: 'locality' }),
    2: routeProtoField('lb_endpoints', 'message', { message: 'lbEndpoint', repeated: true }),
    3: routeProtoField('load_balancing_weight', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    5: routeProtoField('priority', 'uint32'),
    6: routeProtoField('proximity', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    9: routeProtoField('metadata', 'message', { message: 'metadata' }),
  },
  locality: {
    1: routeProtoField('region', 'string'),
    2: routeProtoField('zone', 'string'),
    3: routeProtoField('sub_zone', 'string'),
  },
  clusterLoadAssignment: {
    1: routeProtoField('cluster_name', 'string'),
    2: routeProtoField('endpoints', 'message', { message: 'localityLbEndpoints', repeated: true }),
  },
  upstreamTlsContext: {
    1: routeProtoField('common_tls_context', 'message', { message: 'commonTlsContext' }),
    2: routeProtoField('sni', 'string'),
    3: routeProtoField('allow_renegotiation', 'bool'),
    4: routeProtoField('max_session_keys', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    5: routeProtoField('enforce_rsa_key_usage', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    6: routeProtoField('auto_host_sni', 'bool'),
    7: routeProtoField('auto_sni_san_validation', 'bool'),
  },
  certificateValidationContext: {
    1: routeProtoField('trusted_ca', 'message', { message: 'dataSource' }),
    2: routeProtoField('verify_certificate_hash', 'string', { repeated: true }),
    3: routeProtoField('verify_certificate_spki', 'string', { repeated: true }),
    9: routeProtoField('match_subject_alt_names', 'message', { message: 'stringMatcher', repeated: true }),
    10: routeProtoField('trust_chain_verification', 'enum', { enumValues: { 0: 'VERIFY_TRUST_CHAIN', 1: 'ACCEPT_UNTRUSTED' } }),
    15: routeProtoField('match_typed_subject_alt_names', 'message', { message: 'subjectAltNameMatcher', repeated: true }),
    17: routeProtoField('system_root_certs', 'message', { message: 'empty' }),
  },
  cluster: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('type', 'enum', { enumValues: { 0: 'STATIC', 1: 'STRICT_DNS', 2: 'LOGICAL_DNS', 3: 'EDS', 4: 'ORIGINAL_DST' } }),
    3: routeProtoField('eds_cluster_config', 'message', { message: 'edsClusterConfig' }),
    4: routeProtoField('connect_timeout', 'message', { message: 'duration' }),
    9: routeProtoField('max_requests_per_connection', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    10: routeProtoField('circuit_breakers', 'message', { message: 'circuitBreakers' }),
    19: routeProtoField('outlier_detection', 'message', { message: 'outlierDetection' }),
    6: routeProtoField('lb_policy', 'enum', { enumValues: { 0: 'ROUND_ROBIN', 1: 'LEAST_REQUEST', 2: 'RING_HASH', 3: 'RANDOM', 5: 'MAGLEV', 6: 'CLUSTER_PROVIDED', 7: 'LOAD_BALANCING_POLICY_CONFIG' } }),
    8: routeProtoField('health_checks', 'message', { message: 'healthCheck', repeated: true }),
    23: routeProtoField('ring_hash_lb_config', 'message', { message: 'ringHashLbConfig' }),
    16: routeProtoField('dns_refresh_rate', 'message', { message: 'duration' }),
    17: routeProtoField('dns_lookup_family', 'enum', { enumValues: { 0: 'AUTO', 1: 'V4_ONLY', 2: 'V6_ONLY', 3: 'V4_PREFERRED', 4: 'ALL' } }),
    39: routeProtoField('respect_dns_ttl', 'bool'),
    44: routeProtoField('dns_failure_refresh_rate', 'message', { message: 'refreshRate' }),
    58: routeProtoField('dns_jitter', 'message', { message: 'duration' }),
    14: routeProtoField('http2_protocol_options', 'message', { message: 'http2ProtocolOptions' }),
    24: routeProtoField('transport_socket', 'message', { message: 'transportSocket' }),
    25: routeProtoField('metadata', 'message', { message: 'metadata' }),
    26: routeProtoField('protocol_selection', 'enum', { enumValues: { 0: 'USE_CONFIGURED_PROTOCOL', 1: 'USE_DOWNSTREAM_PROTOCOL' } }),
    27: routeProtoField('common_lb_config', 'message', { message: 'commonLbConfig' }),
    29: routeProtoField('common_http_protocol_options', 'message', { message: 'httpProtocolOptions' }),
    22: routeProtoField('lb_subset_config', 'message', { message: 'lbSubsetConfig' }),
    33: routeProtoField('load_assignment', 'message', { message: 'clusterLoadAssignment' }),
    20: routeProtoField('cleanup_interval', 'message', { message: 'duration' }),
    34: routeProtoField('original_dst_lb_config', 'message', { message: 'originalDstLbConfig' }),
    36: routeProtoField('typed_extension_protocol_options', 'map', { message: 'typedExtensionProtocolOptionsMapEntry' }),
    37: routeProtoField('least_request_lb_config', 'message', { message: 'leastRequestLbConfig' }),
    38: routeProtoField('cluster_type', 'message', { message: 'clusterType' }),
    41: routeProtoField('load_balancing_policy', 'message', { message: 'loadBalancingPolicy' }),
    56: routeProtoField('round_robin_lb_config', 'message', { message: 'roundRobinLbConfig' }),
    52: routeProtoField('maglev_lb_config', 'message', { message: 'maglevLbConfig' }),
  },
  circuitBreakers: {
    1: routeProtoField('thresholds', 'message', { message: 'circuitBreakerThresholds', repeated: true }),
    2: routeProtoField('per_host_thresholds', 'message', { message: 'circuitBreakerThresholds', repeated: true }),
  },
  outlierDetection: {
    1: routeProtoField('consecutive_5xx', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    2: routeProtoField('interval', 'message', { message: 'duration' }),
    3: routeProtoField('base_ejection_time', 'message', { message: 'duration' }),
    4: routeProtoField('max_ejection_percent', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    5: routeProtoField('enforcing_consecutive_5xx', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    6: routeProtoField('enforcing_success_rate', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    7: routeProtoField('success_rate_minimum_hosts', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    8: routeProtoField('success_rate_request_volume', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    9: routeProtoField('success_rate_stdev_factor', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    10: routeProtoField('consecutive_gateway_failure', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    11: routeProtoField('enforcing_consecutive_gateway_failure', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    12: routeProtoField('split_external_local_origin_errors', 'bool'),
    13: routeProtoField('consecutive_local_origin_failure', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    14: routeProtoField('enforcing_consecutive_local_origin_failure', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    15: routeProtoField('enforcing_local_origin_success_rate', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    16: routeProtoField('failure_percentage_threshold', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    17: routeProtoField('enforcing_failure_percentage', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    18: routeProtoField('enforcing_failure_percentage_local_origin', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    19: routeProtoField('failure_percentage_minimum_hosts', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    20: routeProtoField('failure_percentage_request_volume', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    21: routeProtoField('max_ejection_time', 'message', { message: 'duration' }),
    22: routeProtoField('max_ejection_time_jitter', 'message', { message: 'duration' }),
    23: routeProtoField('successful_active_health_check_uneject_host', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    24: routeProtoField('monitors', 'message', { message: 'typedExtensionConfig', repeated: true }),
    25: routeProtoField('always_eject_one_host', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    26: routeProtoField('detect_degraded_hosts', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  circuitBreakerThresholds: {
    1: routeProtoField('priority', 'enum', { enumValues: { 0: 'DEFAULT', 1: 'HIGH' } }),
    2: routeProtoField('max_connections', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('max_pending_requests', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    4: routeProtoField('max_requests', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    5: routeProtoField('max_retries', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    6: routeProtoField('track_remaining', 'bool'),
    7: routeProtoField('max_connection_pools', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    8: routeProtoField('retry_budget', 'message', { message: 'retryBudget' }),
  },
  retryBudget: {},
  clusterType: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('typed_config', 'any'),
  },
  aggregateClusterConfig: {
    1: routeProtoField('clusters', 'string', { repeated: true }),
  },
  dynamicForwardProxyClusterConfig: {
    1: routeProtoField('dns_cache_config', 'message', { message: 'dynamicForwardProxyDnsCacheConfig' }),
    2: routeProtoField('allow_insecure_cluster_options', 'bool'),
    3: routeProtoField('allow_coalesced_connections', 'bool'),
    4: routeProtoField('sub_clusters_config', 'message', { message: 'empty' }),
  },
  dynamicForwardProxyDnsCacheConfig: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('dns_lookup_family', 'enum', { enumValues: { 0: 'AUTO', 1: 'V4_ONLY', 2: 'V6_ONLY', 3: 'V4_PREFERRED', 4: 'ALL' } }),
    3: routeProtoField('dns_refresh_rate', 'message', { message: 'duration' }),
    4: routeProtoField('host_ttl', 'message', { message: 'duration' }),
    5: routeProtoField('max_hosts', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    6: routeProtoField('dns_failure_refresh_rate', 'message', { message: 'refreshRate' }),
    7: routeProtoField('dns_cache_circuit_breaker', 'message', { message: 'dynamicForwardProxyDnsCacheCircuitBreakers' }),
    8: routeProtoField('use_tcp_for_dns_lookups', 'bool'),
    9: routeProtoField('dns_resolution_config', 'message', { message: 'empty' }),
    10: routeProtoField('preresolve_hostnames', 'message', { message: 'socketAddress', repeated: true }),
    11: routeProtoField('dns_query_timeout', 'message', { message: 'duration' }),
    12: routeProtoField('typed_dns_resolver_config', 'message', { message: 'typedExtensionConfig' }),
    13: routeProtoField('key_value_config', 'message', { message: 'empty' }),
    14: routeProtoField('dns_min_refresh_rate', 'message', { message: 'duration' }),
    15: routeProtoField('disable_dns_refresh_on_failure', 'bool'),
    16: routeProtoField('resolved_address_filter', 'message', { message: 'empty' }),
  },
  dynamicForwardProxyDnsCacheCircuitBreakers: {
    1: routeProtoField('max_pending_requests', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
  },
  originalDstLbConfig: {
    1: routeProtoField('use_http_header', 'bool'),
    2: routeProtoField('http_header_name', 'string'),
    3: routeProtoField('upstream_port_override', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    4: routeProtoField('metadata_key', 'message', { message: 'metadataKey' }),
  },
  originalDestinationClusterConfig: {
    1: routeProtoField('use_http_header', 'bool'),
    2: routeProtoField('http_header_name', 'string'),
    3: routeProtoField('upstream_port_override', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    4: routeProtoField('metadata_key', 'message', { message: 'metadataKey' }),
  },
  typedExtensionProtocolOptionsMapEntry: {
    1: routeProtoField('key', 'string'),
    2: routeProtoField('value', 'any'),
  },
  loadBalancingPolicy: {
    1: routeProtoField('policies', 'message', { message: 'loadBalancingPolicyItem', repeated: true }),
  },
  loadBalancingPolicyItem: {
    4: routeProtoField('typed_extension_config', 'message', { message: 'typedExtensionConfig' }),
  },
  explicitHttpConfig: {
    1: routeProtoField('http_protocol_options', 'message', { message: 'empty' }),
    2: routeProtoField('http2_protocol_options', 'message', { message: 'http2ProtocolOptions' }),
    3: routeProtoField('http3_protocol_options', 'message', { message: 'empty' }),
  },
  upstreamHttpProtocolOptions: {
    1: routeProtoField('common_http_protocol_options', 'message', { message: 'httpProtocolOptions' }),
    2: routeProtoField('upstream_http_protocol_options', 'message', { message: 'empty' }),
    3: routeProtoField('explicit_http_config', 'message', { message: 'explicitHttpConfig' }),
    4: routeProtoField('use_downstream_protocol_config', 'message', { message: 'empty' }),
    5: routeProtoField('auto_config', 'message', { message: 'empty' }),
    6: routeProtoField('http_filters', 'message', { message: 'empty', repeated: true }),
    9: routeProtoField('request_mirror_policies', 'message', { message: 'requestMirrorPolicy', repeated: true }),
    10: routeProtoField('hash_policy', 'message', { message: 'routeHashPolicy', repeated: true }),
  },
  http1ProtocolOptions: {
    1: routeProtoField('allow_absolute_url', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  systemRootCerts: {},
  endpoint: {
    1: routeProtoField('address', 'message', { message: 'address' }),
    3: routeProtoField('hostname', 'string'),
  },
  clusterWeight: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('weight', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('metadata_match', 'message', { message: 'metadata' }),
    4: routeProtoField('request_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    5: routeProtoField('response_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    6: routeProtoField('response_headers_to_remove', 'string', { repeated: true }),
    9: routeProtoField('request_headers_to_remove', 'string', { repeated: true }),
    10: routeProtoField('typed_per_filter_config', 'map', { message: 'typedFilterConfigMapEntry' }),
    11: routeProtoField('host_rewrite_literal', 'string'),
    12: routeProtoField('cluster_header', 'string'),
  },
  weightedCluster: {
    1: routeProtoField('clusters', 'message', { message: 'clusterWeight', repeated: true }),
    2: routeProtoField('runtime_key_prefix', 'string'),
    3: routeProtoField('total_weight', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    4: routeProtoField('header_name', 'string'),
    5: routeProtoField('use_hash_policy', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
  },
  redirectAction: {
    1: routeProtoField('host_redirect', 'string'),
    2: routeProtoField('path_redirect', 'string'),
    3: routeProtoField('response_code', 'enum', { enumValues: { 0: 'MOVED_PERMANENTLY', 1: 'FOUND', 2: 'SEE_OTHER', 3: 'TEMPORARY_REDIRECT', 4: 'PERMANENT_REDIRECT' } }),
    4: routeProtoField('https_redirect', 'bool'),
    5: routeProtoField('prefix_rewrite', 'string'),
    6: routeProtoField('strip_query', 'bool'),
    7: routeProtoField('scheme_redirect', 'string'),
    8: routeProtoField('port_redirect', 'uint32'),
    9: routeProtoField('regex_rewrite', 'message', { message: 'regexRewrite' }),
    10: routeProtoField('path_rewrite', 'string'),
  },
  directResponseAction: {
    1: routeProtoField('status', 'uint32'),
    2: routeProtoField('body', 'message', { message: 'dataSource' }),
  },
  routeUpgradeConfig: {
    1: routeProtoField('upgrade_type', 'string'),
    2: routeProtoField('enabled', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    3: routeProtoField('connect_config', 'message', { message: 'connectConfig' }),
  },
  connectConfig: {
    1: routeProtoField('proxy_protocol_config', 'message', { message: 'empty' }),
    2: routeProtoField('allow_post', 'bool'),
  },
  routeAction: {
    1: routeProtoField('cluster', 'string'),
    2: routeProtoField('cluster_header', 'string'),
    3: routeProtoField('weighted_clusters', 'message', { message: 'weightedCluster' }),
    4: routeProtoField('metadata_match', 'message', { message: 'metadata' }),
    5: routeProtoField('prefix_rewrite', 'string'),
    6: routeProtoField('host_rewrite_literal', 'string'),
    7: routeProtoField('auto_host_rewrite', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    8: routeProtoField('timeout', 'message', { message: 'duration' }),
    9: routeProtoField('retry_policy', 'message', { message: 'retryPolicy' }),
    13: routeProtoField('rate_limits', 'message', { message: 'rateLimit', repeated: true }),
    11: routeProtoField('priority', 'enum', { enumValues: { 0: 'DEFAULT', 1: 'HIGH' } }),
    14: routeProtoField('include_vh_rate_limits', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    17: routeProtoField('cors', 'message', { message: 'legacyCorsPolicy' }),
    20: routeProtoField('cluster_not_found_response_code', 'enum', { enumValues: { 0: 'SERVICE_UNAVAILABLE', 1: 'NOT_FOUND', 2: 'INTERNAL_SERVER_ERROR' } }),
    24: routeProtoField('idle_timeout', 'message', { message: 'duration' }),
    25: routeProtoField('upgrade_configs', 'message', { message: 'routeUpgradeConfig', repeated: true }),
    29: routeProtoField('host_rewrite_header', 'string'),
    30: routeProtoField('request_mirror_policies', 'message', { message: 'requestMirrorPolicy', repeated: true }),
    32: routeProtoField('regex_rewrite', 'message', { message: 'regexRewrite' }),
    33: routeProtoField('retry_policy_typed_config', 'message', { message: 'empty' }),
    35: routeProtoField('host_rewrite_path_regex', 'message', { message: 'regexRewrite' }),
    38: routeProtoField('append_x_forwarded_host', 'bool'),
    41: routeProtoField('path_rewrite_policy', 'message', { message: 'typedExtensionConfig' }),
    42: routeProtoField('flush_timeout', 'message', { message: 'duration' }),
    44: routeProtoField('host_rewrite', 'string'),
    45: routeProtoField('path_rewrite', 'string'),
    23: routeProtoField('max_grpc_timeout', 'message', { message: 'duration' }),
    28: routeProtoField('grpc_timeout_offset', 'message', { message: 'duration' }),
    36: routeProtoField('max_stream_duration', 'message', { message: 'routeMaxStreamDuration' }),
    15: routeProtoField('hash_policy', 'message', { message: 'routeHashPolicy', repeated: true }),
  },
  routeMaxStreamDuration: {
    1: routeProtoField('max_stream_duration', 'message', { message: 'duration' }),
    2: routeProtoField('grpc_timeout_header_max', 'message', { message: 'duration' }),
    3: routeProtoField('grpc_timeout_header_offset', 'message', { message: 'duration' }),
  },
  route: {
    1: routeProtoField('match', 'message', { message: 'routeMatch' }),
    2: routeProtoField('route', 'message', { message: 'routeAction' }),
    3: routeProtoField('redirect', 'message', { message: 'redirectAction' }),
    7: routeProtoField('direct_response', 'message', { message: 'directResponseAction' }),
    9: routeProtoField('request_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    10: routeProtoField('response_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    11: routeProtoField('response_headers_to_remove', 'string', { repeated: true }),
    12: routeProtoField('request_headers_to_remove', 'string', { repeated: true }),
    13: routeProtoField('typed_per_filter_config', 'map', { message: 'typedFilterConfigMapEntry' }),
    14: routeProtoField('name', 'string'),
    15: routeProtoField('tracing', 'message', { message: 'routeTracing' }),
    16: routeProtoField('per_request_buffer_limit_bytes', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    20: routeProtoField('request_body_buffer_limit', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
    24: routeProtoField('metadata', 'message', { message: 'metadata' }),
  },
  retryPolicy: {
    1: routeProtoField('retry_on', 'string'),
    2: routeProtoField('num_retries', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    3: routeProtoField('per_try_timeout', 'message', { message: 'duration' }),
    7: routeProtoField('retriable_status_codes', 'uint32', { repeated: true }),
    8: routeProtoField('retry_back_off', 'message', { message: 'retryBackOff' }),
    9: routeProtoField('retriable_headers', 'message', { message: 'headerMatcher', repeated: true }),
    10: routeProtoField('retriable_request_headers', 'message', { message: 'headerMatcher', repeated: true }),
  },
  retryBackOff: {
    1: routeProtoField('base_interval', 'message', { message: 'duration' }),
    2: routeProtoField('max_interval', 'message', { message: 'duration' }),
  },
  virtualHost: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('domains', 'string', { repeated: true }),
    3: routeProtoField('routes', 'message', { message: 'route', repeated: true }),
    4: routeProtoField('require_tls', 'enum', { enumValues: { 0: 'NONE', 1: 'EXTERNAL_ONLY', 2: 'ALL' } }),
    6: routeProtoField('rate_limits', 'message', { message: 'rateLimit', repeated: true }),
    8: routeProtoField('cors', 'message', { message: 'legacyCorsPolicy' }),
    7: routeProtoField('request_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    10: routeProtoField('response_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    11: routeProtoField('response_headers_to_remove', 'string', { repeated: true }),
    13: routeProtoField('request_headers_to_remove', 'string', { repeated: true }),
    14: routeProtoField('include_request_attempt_count', 'bool'),
    15: routeProtoField('typed_per_filter_config', 'map', { message: 'typedFilterConfigMapEntry' }),
    16: routeProtoField('retry_policy', 'message', { message: 'retryPolicy' }),
    18: routeProtoField('per_request_buffer_limit_bytes', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    19: routeProtoField('include_attempt_count_in_response', 'bool'),
    22: routeProtoField('request_mirror_policies', 'message', { message: 'requestMirrorPolicy', repeated: true }),
    23: routeProtoField('include_is_timeout_retry_header', 'bool'),
    24: routeProtoField('metadata', 'message', { message: 'metadata' }),
    25: routeProtoField('request_body_buffer_limit', 'wrapper', { message: 'uint64Wrapper', wrappedKind: 'uint64' }),
  },
  routeConfiguration: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('virtual_hosts', 'message', { message: 'virtualHost', repeated: true }),
    3: routeProtoField('internal_only_headers', 'string', { repeated: true }),
    4: routeProtoField('response_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    5: routeProtoField('response_headers_to_remove', 'string', { repeated: true }),
    6: routeProtoField('request_headers_to_add', 'message', { message: 'headerValueOption', repeated: true }),
    7: routeProtoField('validate_clusters', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    8: routeProtoField('request_headers_to_remove', 'string', { repeated: true }),
    9: routeProtoField('vhds', 'message', { message: 'vhds' }),
    10: routeProtoField('most_specific_header_mutations_wins', 'bool'),
    11: routeProtoField('max_direct_response_body_size_bytes', 'wrapper', { message: 'uint32Wrapper', wrappedKind: 'uint32' }),
    13: routeProtoField('request_mirror_policies', 'message', { message: 'requestMirrorPolicy', repeated: true }),
    14: routeProtoField('ignore_port_in_host_matching', 'bool'),
    15: routeProtoField('ignore_path_parameters_in_path_matching', 'bool'),
    16: routeProtoField('typed_per_filter_config', 'map', { message: 'typedFilterConfigMapEntry' }),
    17: routeProtoField('metadata', 'message', { message: 'empty' }),
    18: routeProtoField('vhost_header', 'string'),
  },
  vhds: {
    1: routeProtoField('config_source', 'message', { message: 'configSource' }),
  },
  scopedRoutes: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('scope_key_builder', 'message', { message: 'scopedScopeKeyBuilder' }),
    3: routeProtoField('rds_config_source', 'message', { message: 'configSource' }),
    4: routeProtoField('scoped_route_configurations_list', 'message', { message: 'scopedRouteConfigurationsList' }),
    5: routeProtoField('scoped_rds', 'message', { message: 'scopedRds' }),
  },
  scopedScopeKeyBuilder: {
    1: routeProtoField('fragments', 'message', { message: 'scopedFragmentBuilder', repeated: true }),
  },
  scopedFragmentBuilder: {
    1: routeProtoField('header_value_extractor', 'message', { message: 'scopedHeaderValueExtractor' }),
  },
  scopedHeaderValueExtractor: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('element_separator', 'string'),
    3: routeProtoField('index', 'uint32'),
    4: routeProtoField('element', 'message', { message: 'scopedKvElement' }),
  },
  scopedKvElement: {
    1: routeProtoField('separator', 'string'),
    2: routeProtoField('key', 'string'),
  },
  scopedRouteConfigurationsList: {
    1: routeProtoField('scoped_route_configurations', 'message', { message: 'scopedRouteConfiguration', repeated: true }),
  },
  scopedRouteConfiguration: {
    1: routeProtoField('name', 'string'),
    2: routeProtoField('route_configuration_name', 'string'),
    3: routeProtoField('key', 'message', { message: 'scopedRouteKey' }),
    4: routeProtoField('on_demand', 'bool'),
    5: routeProtoField('route_configuration', 'message', { message: 'routeConfiguration' }),
  },
  scopedRouteKey: {
    1: routeProtoField('fragments', 'message', { message: 'scopedRouteKeyFragment', repeated: true }),
  },
  scopedRouteKeyFragment: {
    1: routeProtoField('string_key', 'string'),
  },
  scopedRds: {
    1: routeProtoField('scoped_rds_config_source', 'message', { message: 'configSource' }),
    2: routeProtoField('srds_resources_locator', 'string'),
  },
};

function decodeProtoScalar(field: WireField, descriptor: RouteProtoField, path: string): unknown {
  if (descriptor.kind === 'struct') {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError(`${path} must be a length-delimited protobuf Struct`);
    }
    return decodeRuntimeStruct(decodeProtoObject(field.bytes, 'struct', path), path);
  }
  if (descriptor.kind === 'protobufValue') {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError(`${path} must be a length-delimited protobuf Value`);
    }
    return decodeRuntimeStructValue(decodeProtoObject(field.bytes, descriptor.message!, path), path);
  }
  if (descriptor.kind === 'any') {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError(`${path} must be a length-delimited protobuf Any`);
    }
    return decodeAny(field.bytes, path);
  }
  if (descriptor.kind === 'opaqueAny') {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError(`${path} must be a length-delimited protobuf Any`);
    }
    const value = decodeProtoObject(field.bytes, 'any', path);
    if (typeof value.type_url !== 'string' || value.type_url.length === 0) {
      throw new ConfigurationError(`${path}.type_url is required`);
    }
    return {
      '@type': value.type_url,
      ...(value.value === undefined ? {} : { value: value.value }),
    };
  }
  if (descriptor.kind === 'map') {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError(`${path} must be a length-delimited protobuf map entry`);
    }
    return decodeProtoObject(field.bytes, descriptor.message!, path);
  }
  if (descriptor.kind === 'message' || descriptor.kind === 'wrapper') {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError(`${path} must be a length-delimited protobuf field`);
    }
    const decoded = decodeProtoObject(field.bytes, descriptor.message!, path);
    if (descriptor.kind === 'message') return decoded;
    return decoded.value ?? (descriptor.wrappedKind === 'bool' ? false : 0);
  }
  if (descriptor.kind === 'string' || descriptor.kind === 'base64') {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError(`${path} must be a length-delimited protobuf field`);
    }
    if (descriptor.kind === 'base64') return field.bytes.toString('base64');
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(field.bytes);
    } catch {
      throw new ConfigurationError(`${path} must contain valid UTF-8`);
    }
  }
  if (descriptor.kind === 'double') {
    if (field.wireType !== 1 || field.bytes === undefined || field.bytes.length !== 8) {
      throw new ConfigurationError(`${path} must be a fixed64 protobuf field`);
    }
    const value = field.bytes.readDoubleLE(0);
    if (!Number.isFinite(value)) throw new ConfigurationError(`${path} must be finite`);
    return value;
  }
  if (descriptor.kind === 'float') {
    if (field.wireType !== 5 || field.bytes === undefined || field.bytes.length !== 4) {
      throw new ConfigurationError(`${path} must be a fixed32 protobuf field`);
    }
    return field.bytes.readFloatLE(0);
  }
  if (field.wireType !== 0 || field.value === undefined) {
    throw new ConfigurationError(`${path} must be a varint protobuf field`);
  }
  if (descriptor.kind === 'bool') return field.value !== 0n;
  if (descriptor.kind === 'enum') {
    const enumValue = descriptor.enumValues?.[Number(field.value)];
    if (enumValue === undefined) throw new ConfigurationError(`${path} contains an unsupported enum value`);
    return enumValue;
  }
  if (descriptor.kind === 'uint32') {
    if (field.value > 0xffff_ffffn) throw new ConfigurationError(`${path} exceeds the uint32 range`);
    return Number(field.value);
  }
  const isSigned = descriptor.kind === 'int32' || descriptor.kind === 'int64';
  let integerValue = field.value;
  if (isSigned && (integerValue & (1n << 63n)) !== 0n) integerValue -= 1n << 64n;
  if (descriptor.kind === 'int32' && (integerValue < -0x8000_0000n || integerValue > 0x7fff_ffffn)) {
    throw new ConfigurationError(`${path} exceeds the int32 range`);
  }
  if (!isSigned && integerValue > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new ConfigurationError(`${path} exceeds the safe integer range`);
  }
  if (integerValue >= BigInt(Number.MIN_SAFE_INTEGER) && integerValue <= BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number(integerValue);
  }
  return integerValue.toString();
}

function decodeAny(bytes: Buffer, path: string): Record<string, unknown> {
  const any = decodeProtoObject(bytes, 'any', path);
  const typeUrl = any.type_url;
  if (typeof typeUrl !== 'string' || typeUrl === '') throw new ConfigurationError(`${path}.type_url is required`);
  const typeName = typeUrl.split('/').at(-1);
  const payloadValue = any.value;
  const payload = typeof payloadValue === 'string' ? Buffer.from(payloadValue, 'base64') : Buffer.alloc(0);
  const payloadSchemas: Record<string, string> = {
    'envoy.config.core.v3.TypedExtensionConfig': 'typedExtensionConfig',
    'envoy.config.route.v3.FilterConfig': 'filterConfig',
    'envoy.extensions.filters.http.cors.v3.CorsPolicy': 'corsPolicy',
    'envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig': 'cdnLoopConfig',
    'envoy.extensions.filters.http.grpc_http1_bridge.v3.Config': 'grpcHttp1BridgeConfig',
    'envoy.extensions.filters.http.grpc_stats.v3.FilterConfig': 'grpcStatsFilterConfig',
    'envoy.extensions.filters.http.fault.v3.HTTPFault': 'httpFault',
    'envoy.extensions.filters.http.rbac.v3.RBAC': 'rbacFilter',
    'envoy.extensions.filters.http.rbac.v3.RBACPerRoute': 'rbacPerRoute',
    'envoy.config.rbac.v3.Action': 'rbacAction',
    'envoy.extensions.filters.http.credential_injector.v3.CredentialInjector': 'credentialInjector',
    'envoy.extensions.http.injected_credentials.generic.v3.Generic': 'genericInjectedCredential',
    'envoy.extensions.filters.http.grpc_web.v3.GrpcWeb': 'empty',
    'envoy.extensions.filters.http.ip_tagging.v3.IPTagging': 'ipTagging',
    'envoy.extensions.filters.http.set_metadata.v3.Config': 'setMetadataFilter',
    'envoy.extensions.filters.http.set_filter_state.v3.Config': 'setFilterStateHttp',
    'envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute': 'headerMutationPerRoute',
    'envoy.extensions.filters.http.header_mutation.v3.HeaderMutation': 'headerMutationFilter',
    'envoy.extensions.filters.http.header_to_metadata.v3.Config': 'headerToMetadataFilter',
    'envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata': 'jsonToMetadataFilter',
    'envoy.extensions.filters.http.basic_auth.v3.BasicAuth': 'basicAuthFilterConfig',
    'envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute': 'basicAuthPerRoute',
    'envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth': 'apiKeyAuthFilterConfig',
    'envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute': 'apiKeyAuthPerRoute',
    'envoy.extensions.filters.http.ext_authz.v3.ExtAuthz': 'extAuthzFilterConfig',
    'envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute': 'extAuthzPerRoute',
    'envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication': 'jwtAuthnFilterConfig',
    'envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig': 'jwtPerRouteConfig',
    'envoy.extensions.filters.http.oauth2.v3.OAuth2': 'oauth2Filter',
    'envoy.extensions.filters.http.oauth2.v3.OAuth2PerRoute': 'oauth2PerRoute',
    'envoy.extensions.filters.http.compressor.v3.CompressorPerRoute': 'compressorPerRoute',
    'envoy.extensions.filters.http.compressor.v3.Compressor': 'compressorFilter',
    'envoy.extensions.filters.http.buffer.v3.BufferPerRoute': 'bufferPerRoute',
    'envoy.extensions.filters.http.buffer.v3.Buffer': 'bufferFilter',
    'envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit': 'bodySizeLimitFilter',
    'envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit': 'localRateLimit',
    'envoy.extensions.filters.http.ratelimit.v3.RateLimit': 'rateLimitFilter',
    'envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute': 'rateLimitPerRoute',
    'envoy.extensions.filters.http.decompressor.v3.Decompressor': 'decompressorFilter',
    'envoy.extensions.filters.http.health_check.v3.HealthCheck': 'healthCheckFilter',
    'envoy.extensions.compression.gzip.compressor.v3.Gzip': 'gzipCompressor',
    'envoy.extensions.compression.gzip.decompressor.v3.Gzip': 'gzipDecompressor',
    'envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig': 'uriTemplateMatch',
    'envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig': 'uriTemplateRewrite',
    'envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager': 'httpConnectionManager',
    'envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig': 'forwardClientCertConfig',
    'envoy.config.trace.v3.OpenTelemetryConfig': 'openTelemetryConfig',
    'envoy.config.trace.v3.ZipkinConfig': 'zipkinConfig',
    'envoy.config.trace.v3.DatadogConfig': 'datadogConfig',
    'envoy.config.trace.v3.XRayConfig': 'xrayConfig',
    'envoy.extensions.http.original_ip_detection.xff.v3.XffConfig': 'originalIpDetectionXffConfig',
    'envoy.extensions.http.original_ip_detection.custom_header.v3.CustomHeaderConfig': 'originalIpDetectionCustomHeaderConfig',
    'envoy.type.matcher.v3.HttpRequestHeaderMatchInput': 'httpRequestHeaderMatchInput',
    'envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy': 'tcpProxy',
    'envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig': 'udpProxyConfig',
    'envoy.extensions.formatter.file_content.v3.FileContent': 'empty',
    'envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery': 'empty',
    'envoy.extensions.formatter.metadata.v3.Metadata': 'empty',
    'envoy.extensions.formatter.generic_secret.v3.GenericSecret': 'udpTunnelGenericSecretFormatterConfig',
    'envoy.extensions.formatter.cel.v3.Cel': 'udpTunnelCelFormatterConfig',
    'envoy.extensions.filters.udp.udp_proxy.session.http_capsule.v3.FilterConfig': 'udpHttpCapsuleFilterConfig',
    'envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig': 'udpExtAuthzFilterConfig',
    'envoy.extensions.filters.udp.udp_proxy.session.dynamic_forward_proxy.v3.FilterConfig': 'udpDynamicForwardProxyFilterConfig',
    'envoy.typescript.extensions.filters.udp.session.set_filter_state.v1.Config': 'udpSetFilterStateConfig',
    'envoy.extensions.access_loggers.file.v3.FileAccessLog': 'fileAccessLog',
    'envoy.extensions.filters.udp.udp_proxy.v3.Route': 'udpMatcherRoute',
    'envoy.extensions.matching.common_inputs.network.v3.SourceIPInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.SourcePortInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.DestinationIPInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.DirectSourceIPInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.SourceTypeInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.TransportProtocolInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.ApplicationProtocolInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.ServerNameInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.NetworkNamespaceInput': 'empty',
    'envoy.extensions.matching.common_inputs.network.v3.FilterStateInput': 'udpMatcherFilterStateInput',
    'envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput': 'udpMatcherDynamicMetadataInput',
    'envoy.extensions.matching.common_inputs.ssl.v3.UriSanInput': 'empty',
    'envoy.extensions.matching.common_inputs.ssl.v3.DnsSanInput': 'empty',
    'envoy.extensions.matching.common_inputs.ssl.v3.SubjectInput': 'empty',
    'envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext': 'upstreamTlsContext',
    'envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport': 'upstreamProxyProtocol',
    'envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer': 'rawBuffer',
    'envoy.extensions.upstreams.http.v3.HttpProtocolOptions': 'upstreamHttpProtocolOptions',
    'envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest': 'leastRequestExtension',
    'envoy.extensions.load_balancing_policies.cluster_provided.v3.ClusterProvided': 'clusterProvidedExtension',
    'envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin': 'roundRobinExtension',
    'envoy.extensions.load_balancing_policies.client_side_weighted_round_robin.v3.ClientSideWeightedRoundRobin': 'clientSideWeightedRoundRobinExtension',
    'envoy.extensions.load_balancing_policies.load_aware_locality.v3.LoadAwareLocality': 'loadAwareLocalityExtension',
    'envoy.extensions.load_balancing_policies.random.v3.Random': 'randomLbExtension',
    'envoy.extensions.load_balancing_policies.pick_first.v3.PickFirst': 'pickFirstExtension',
    'envoy.extensions.load_balancing_policies.random_subsetting.v3.RandomSubsetting': 'randomSubsettingExtension',
    'envoy.extensions.load_balancing_policies.ring_hash.v3.RingHash': 'ringHashExtension',
    'envoy.extensions.load_balancing_policies.maglev.v3.Maglev': 'maglevExtension',
    'envoy.extensions.load_balancing_policies.wrr_locality.v3.WrrLocality': 'wrrLocalityExtension',
    'envoy.extensions.load_balancing_policies.subset.v3.Subset': 'subsetExtension',
    'envoy.extensions.load_balancing_policies.override_host.v3.OverrideHost': 'overrideHostExtension',
    'envoy.extensions.clusters.aggregate.v3.ClusterConfig': 'aggregateClusterConfig',
    'envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig': 'dynamicForwardProxyClusterConfig',
    'envoy.extensions.clusters.original_dst.v3.OriginalDstCluster': 'originalDestinationClusterConfig',
    'envoy.extensions.filters.http.router.v3.Router': 'routerFilter',
    'envoy.extensions.filters.http.cors.v3.Cors': 'empty',
    'envoy.extensions.filters.http.csrf.v3.CsrfPolicy': 'csrfPolicy',
    'envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector': 'tlsInspector',
    'envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol': 'listenerProxyProtocol',
    'envoy.config.core.v3.PerHostConfig': 'proxyProtocolPerHostConfig',
    'envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext': 'downstreamTlsContext',
  };
  const schemaName = typeName === undefined ? undefined : payloadSchemas[typeName];
  if (schemaName === undefined) throw new ConfigurationError(`${path} uses unsupported Any type ${typeUrl}`);
  const decoded = decodeProtoObject(payload, schemaName, path);
  if (schemaName === 'filterConfig' && decoded.disabled !== true && typeof decoded.config === 'string') {
    decoded.config = decodeAny(Buffer.from(decoded.config, 'base64'), `${path}.config`);
  }
  return { '@type': typeUrl, ...decoded };
}

export function decodeTypedExtensionConfig(bytes: Buffer): Record<string, unknown> {
  const config = decodeProtoObject(bytes, 'typedExtensionConfig', 'TypedExtensionConfig');
  if (typeof config.name !== 'string' || config.name.length === 0) {
    throw new ConfigurationError('TypedExtensionConfig.name is required');
  }
  if (typeof config.typed_config !== 'object' || config.typed_config === null || Array.isArray(config.typed_config)) {
    throw new ConfigurationError('TypedExtensionConfig.typed_config is required');
  }
  return config;
}

function decodeProtoObject(bytes: Buffer, schemaName: string, path: string): Record<string, unknown> {
  const schema = envoyProtoSchemas[schemaName];
  if (schema === undefined) throw new ConfigurationError(`${path} references an unsupported protobuf message`);
  const output: Record<string, unknown> = {};
  for (const field of decodeFields(bytes, path)) {
    const descriptor = schema[field.number];
    if (descriptor === undefined) throw new ConfigurationError(`${path} contains unsupported protobuf field ${field.number}`);
    const value = decodeProtoScalar(field, descriptor, `${path}.${descriptor.name}`);
    if (descriptor.kind === 'map') {
      const entry = value as Record<string, unknown>;
      const mapKey = entry.key;
      if (typeof mapKey !== 'string'
        || (mapKey === '' && descriptor.message !== 'udpTunnelGenericSecretFormatterConfigMapEntry')) {
        throw new ConfigurationError(`${path}.${descriptor.name} map entry requires a non-empty key`);
      }
      const map = (output[descriptor.name] ??= {}) as Record<string, unknown>;
      Object.defineProperty(map, mapKey, {
        configurable: true,
        enumerable: true,
        value: entry.value,
        writable: true,
      });
      continue;
    }
    if (descriptor.repeated) {
      const existing = output[descriptor.name];
      if (existing === undefined) output[descriptor.name] = [value];
      else (existing as unknown[]).push(value);
    } else {
      output[descriptor.name] = value;
    }
  }
  return output;
}

export function decodeRouteConfiguration(bytes: Buffer): Record<string, unknown> {
  return decodeProtoObject(bytes, 'routeConfiguration', 'RouteConfiguration');
}

export function decodeVirtualHost(bytes: Buffer): Record<string, unknown> {
  return decodeProtoObject(bytes, 'virtualHost', 'VirtualHost');
}

export function decodeScopedRouteConfiguration(bytes: Buffer): Record<string, unknown> {
  return decodeProtoObject(bytes, 'scopedRouteConfiguration', 'ScopedRouteConfiguration');
}

export function decodeListener(bytes: Buffer): Record<string, unknown> {
  return decodeProtoObject(bytes, 'listener', 'Listener');
}

export function decodeCluster(bytes: Buffer): Record<string, unknown> {
  return decodeProtoObject(bytes, 'cluster', 'Cluster');
}

export function decodeSecret(bytes: Buffer): Record<string, unknown> {
  const secret = decodeProtoObject(bytes, 'secret', 'Secret');
  const name = secret.name;
  if (typeof name !== 'string' || name === '') throw new ConfigurationError('Secret.name is required');
  const typeFields = ['tls_certificate', 'session_ticket_keys', 'validation_context', 'generic_secret']
    .filter((field) => secret[field] !== undefined);
  if (typeFields.length !== 1) {
    throw new ConfigurationError('Secret must contain exactly one secret type');
  }
  return secret;
}

function decodeRuntimeStruct(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ConfigurationError(`${path} must be a protobuf Struct`);
  }
  const fields = (value as Record<string, unknown>).fields;
  if (fields === undefined) return {};
  if (typeof fields !== 'object' || fields === null || Array.isArray(fields)) {
    throw new ConfigurationError(`${path}.fields must be a protobuf map`);
  }
  return Object.fromEntries(Object.entries(fields).map(([key, entry]) => [
    key,
    decodeRuntimeStructValue(entry, `${path}.${key}`),
  ]));
}

function decodeRuntimeStructValue(value: unknown, path: string): unknown {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ConfigurationError(`${path} must be a protobuf Value`);
  }
  const record = value as Record<string, unknown>;
  const variants = ['null_value', 'number_value', 'string_value', 'bool_value', 'struct_value', 'list_value']
    .filter((variant) => record[variant] !== undefined);
  if (variants.length === 0) return null;
  if (variants.length !== 1) throw new ConfigurationError(`${path} must contain one protobuf Value kind`);
  const variant = variants[0];
  const selected = record[variant];
  if (variant === 'null_value') {
    if (selected !== 0) throw new ConfigurationError(`${path}.null_value must be NULL_VALUE`);
    return null;
  }
  if (variant === 'number_value') {
    if (typeof selected !== 'number' || !Number.isFinite(selected)) {
      throw new ConfigurationError(`${path}.number_value must be finite`);
    }
    return selected;
  }
  if (variant === 'string_value') {
    if (typeof selected !== 'string') throw new ConfigurationError(`${path}.string_value must be a string`);
    return selected;
  }
  if (variant === 'bool_value') {
    if (typeof selected !== 'boolean') throw new ConfigurationError(`${path}.bool_value must be a boolean`);
    return selected;
  }
  if (variant === 'struct_value') return decodeRuntimeStruct(selected, `${path}.struct_value`);
  if (typeof selected !== 'object' || selected === null || Array.isArray(selected)) {
    throw new ConfigurationError(`${path}.list_value must be a protobuf ListValue`);
  }
  const values = (selected as Record<string, unknown>).values;
  if (values === undefined) return [];
  if (!Array.isArray(values)) throw new ConfigurationError(`${path}.list_value.values must be an array`);
  return values.map((entry, index) => decodeRuntimeStructValue(entry, `${path}.list_value.values[${index}]`));
}

export function decodeProtobufValue(bytes: Buffer): unknown {
  return decodeRuntimeStructValue(decodeProtoObject(bytes, 'structValue', 'google.protobuf.Value'), 'google.protobuf.Value');
}

export function decodeRuntime(bytes: Buffer): XdsRuntimeResource {
  const runtime = decodeProtoObject(bytes, 'runtime', 'Runtime');
  const name = runtime.name;
  const layer = runtime.layer;
  if (typeof name !== 'string' || name.length === 0) {
    throw new ConfigurationError('Runtime.name is required');
  }
  if (typeof layer !== 'object' || layer === null || Array.isArray(layer)) {
    throw new ConfigurationError(`Runtime ${name}.layer is required`);
  }
  return { name, layer: decodeRuntimeStruct(layer, `Runtime ${name}.layer`) };
}
