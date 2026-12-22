import { isIP } from 'node:net';
import { ConfigurationError, endpointHashKeyFromMetadata, type Endpoint, type EndpointHealthStatus, type EndpointLocality, type NetworkAddress, type XdsNodeIdentity } from './config.js';

export const EDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment';
export const RDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.route.v3.RouteConfiguration';
export const VHDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.route.v3.VirtualHost';
export const SRDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.route.v3.ScopedRouteConfiguration';
export const LDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.listener.v3.Listener';
export const CDS_RESOURCE_TYPE_URL = 'type.googleapis.com/envoy.config.cluster.v3.Cluster';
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
  kind: RouteProtoScalar | 'message' | 'wrapper' | 'any' | 'map' | 'protobufValue';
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
    2: routeProtoField('pass_through_tlvs', 'message', { message: 'empty' }),
    3: routeProtoField('added_tlvs', 'message', { message: 'empty' }),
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
    4: routeProtoField('limit', 'message', { message: 'empty' }),
    5: routeProtoField('hits_addend', 'message', { message: 'rateLimitHitsAddend' }),
    6: routeProtoField('apply_on_stream_done', 'bool'),
    7: routeProtoField('x_ratelimit_option', 'uint32'),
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
  filterConfig: {
    1: routeProtoField('config', 'base64'),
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
    8: routeProtoField('access_log', 'message', { message: 'empty', repeated: true }),
    9: routeProtoField('matcher', 'message', { message: 'udpMatcher' }),
    10: routeProtoField('proxy_access_log', 'message', { message: 'empty', repeated: true }),
    11: routeProtoField('session_filters', 'message', { message: 'empty', repeated: true }),
    12: routeProtoField('tunneling_config', 'message', { message: 'empty' }),
    13: routeProtoField('access_log_options', 'message', { message: 'empty' }),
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
    3: routeProtoField('typed_config', 'any'),
    5: routeProtoField('config_discovery', 'message', { message: 'empty' }),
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
    9: routeProtoField('http2_protocol_options', 'message', { message: 'http2ProtocolOptions' }),
    12: routeProtoField('drain_timeout', 'message', { message: 'duration' }),
    10: routeProtoField('server_name', 'string'),
    14: routeProtoField('use_remote_address', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    15: routeProtoField('generate_request_id', 'wrapper', { message: 'boolWrapper', wrappedKind: 'bool' }),
    16: routeProtoField('forward_client_cert_details', 'enum', { enumValues: { 0: 'SANITIZE', 1: 'FORWARD_ONLY', 2: 'APPEND_FORWARD', 3: 'SANITIZE_SET', 4: 'ALWAYS_FORWARD_ONLY' } }),
    17: routeProtoField('set_current_client_cert_details', 'message', { message: 'setCurrentClientCertDetails' }),
    18: routeProtoField('proxy_100_continue', 'bool'),
    19: routeProtoField('xff_num_trusted_hops', 'uint32'),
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
    47: routeProtoField('strip_trailing_host_dot', 'bool'),
    48: routeProtoField('scheme_header_transformation', 'message', { message: 'schemeHeaderTransformation' }),
    51: routeProtoField('append_x_forwarded_port', 'bool'),
    58: routeProtoField('http1_safe_max_connection_duration', 'bool'),
    62: routeProtoField('drain_timeout_jitter', 'message', { message: 'percent' }),
    60: routeProtoField('forward_client_cert_matcher', 'message', { message: 'forwardClientCertMatcher' }),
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
    'envoy.config.route.v3.FilterConfig': 'filterConfig',
    'envoy.extensions.filters.http.cors.v3.CorsPolicy': 'corsPolicy',
    'envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig': 'cdnLoopConfig',
    'envoy.extensions.filters.http.grpc_http1_bridge.v3.Config': 'grpcHttp1BridgeConfig',
    'envoy.extensions.filters.http.grpc_stats.v3.FilterConfig': 'grpcStatsFilterConfig',
    'envoy.extensions.filters.http.set_filter_state.v3.Config': 'setFilterStateHttp',
    'envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute': 'headerMutationPerRoute',
    'envoy.extensions.filters.http.header_mutation.v3.HeaderMutation': 'headerMutationFilter',
    'envoy.extensions.filters.http.header_to_metadata.v3.Config': 'headerToMetadataFilter',
    'envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata': 'jsonToMetadataFilter',
    'envoy.extensions.filters.http.compressor.v3.CompressorPerRoute': 'compressorPerRoute',
    'envoy.extensions.filters.http.compressor.v3.Compressor': 'compressorFilter',
    'envoy.extensions.filters.http.buffer.v3.BufferPerRoute': 'bufferPerRoute',
    'envoy.extensions.filters.http.buffer.v3.Buffer': 'bufferFilter',
    'envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit': 'bodySizeLimitFilter',
    'envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit': 'localRateLimit',
    'envoy.extensions.filters.http.decompressor.v3.Decompressor': 'decompressorFilter',
    'envoy.extensions.filters.http.health_check.v3.HealthCheck': 'healthCheckFilter',
    'envoy.extensions.compression.gzip.compressor.v3.Gzip': 'gzipCompressor',
    'envoy.extensions.compression.gzip.decompressor.v3.Gzip': 'gzipDecompressor',
    'envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig': 'uriTemplateMatch',
    'envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig': 'uriTemplateRewrite',
    'envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager': 'httpConnectionManager',
    'envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig': 'forwardClientCertConfig',
    'envoy.type.matcher.v3.HttpRequestHeaderMatchInput': 'httpRequestHeaderMatchInput',
    'envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy': 'tcpProxy',
    'envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig': 'udpProxyConfig',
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
    'envoy.extensions.clusters.original_dst.v3.OriginalDstCluster': 'originalDestinationClusterConfig',
    'envoy.extensions.filters.http.router.v3.Router': 'routerFilter',
    'envoy.extensions.filters.http.cors.v3.Cors': 'empty',
    'envoy.extensions.filters.http.csrf.v3.CsrfPolicy': 'csrfPolicy',
    'envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector': 'tlsInspector',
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
      if (typeof mapKey !== 'string' || mapKey === '') {
        throw new ConfigurationError(`${path}.${descriptor.name} map entry requires a non-empty key`);
      }
      const map = (output[descriptor.name] ??= {}) as Record<string, unknown>;
      map[mapKey] = entry.value;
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
