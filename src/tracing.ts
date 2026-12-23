import { randomBytes } from 'node:crypto';
import { isIP } from 'node:net';

export interface HttpTraceContext {
  traceId: Buffer;
  spanId: Buffer;
  parentSpanId?: Buffer;
  traceState?: string;
  sampled: boolean;
  forceTrace?: boolean;
  debug?: boolean;
  shared?: boolean;
  traceDecisionLocked?: boolean;
  samplingPriority?: number;
  origin?: string;
  datadogTags?: Record<string, string>;
  operationTemplate?: string;
  startTimeUnixNano: bigint;
  startTimeMonotonicNs: bigint;
}

export interface HttpTraceSpanDetails {
  serviceName: string;
  operation: string;
  spanKind?: 'server' | 'client';
  method: string;
  path: string;
  scheme: string;
  authority?: string;
  protocol: string;
  statusCode: number;
  upstreamCluster?: string;
  peerAddress?: string;
  retryCount?: number;
  error?: boolean;
  routeName?: string;
  requestId?: string;
  userAgent?: string;
  requestContentLength?: number;
  responseContentLength?: number;
  localAddress?: string;
  localPort?: number;
  remoteAddress?: string;
  peerPort?: number;
  originalUrl?: string;
  customTags?: Array<{
    name: string;
    value: string;
    valueType: 'string' | 'int' | 'double' | 'bool';
  }>;
  durationNs: bigint;
}

function nonZeroRandomBytes(size: number): Buffer {
  let value = randomBytes(size);
  while (value.every((byte) => byte === 0)) value = randomBytes(size);
  return value;
}

export function parseTraceParent(value: string | undefined): {
  traceId: Buffer;
  parentSpanId: Buffer;
  sampled: boolean;
} | undefined {
  if (value === undefined) return undefined;
  const match = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(.*)$/.exec(value.trim());
  if (match === null) return undefined;
  const version = Number.parseInt(match[1]!, 16);
  const extraFields = match[5]!;
  if (version === 0xff || (version === 0 && extraFields !== '') || (version !== 0 && extraFields !== '' && !extraFields.startsWith('-'))) {
    return undefined;
  }
  const traceId = Buffer.from(match[2]!, 'hex');
  const parentSpanId = Buffer.from(match[3]!, 'hex');
  if (traceId.every((byte) => byte === 0) || parentSpanId.every((byte) => byte === 0)) return undefined;
  return {
    traceId,
    parentSpanId,
    sampled: (Number.parseInt(match[4]!, 16) & 1) === 1,
  };
}

export interface ParsedB3TraceContext {
  traceId?: Buffer;
  spanId?: Buffer;
  parentSpanId?: Buffer;
  sampled?: boolean;
  debug?: boolean;
}

function firstTraceHeaderValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

function parseB3Identifier(value: string | undefined, lengths: readonly number[]): Buffer | undefined {
  if (value === undefined || !lengths.includes(value.length) || !/^[0-9a-f]+$/i.test(value)) return undefined;
  const bytes = Buffer.from(value, 'hex');
  return bytes.every((byte) => byte === 0) ? undefined : bytes;
}

function parseB3SingleSampled(value: string | undefined): boolean | undefined {
  if (value === '1' || value === 'd') return true;
  if (value === '0') return false;
  return undefined;
}

function parseB3MultiSampled(value: string | undefined): boolean | undefined {
  if (value === undefined) return undefined;
  // Envoy accepts the legacy textual `true` form and treats other supplied values as unsampled.
  return value === '1' || value === 'true';
}

export function parseB3TraceContext(
  headers: Record<string, string | string[] | undefined>,
): ParsedB3TraceContext | undefined {
  const single = firstTraceHeaderValue(headers.b3);
  if (single !== undefined) {
    const parts = single.split('-');
    if (parts.length === 1) {
      const sampled = parseB3SingleSampled(parts[0]);
      return sampled === undefined
        ? undefined
        : { sampled, ...(parts[0] === 'd' ? { debug: true } : {}) };
    }
    if (parts.length < 2 || parts.length > 4) return undefined;
    const traceId = parseB3Identifier(parts[0], [16, 32]);
    const spanId = parseB3Identifier(parts[1], [16]);
    const parentSpanId = parts.length === 4 ? parseB3Identifier(parts[3], [16]) : undefined;
    if (traceId === undefined || spanId === undefined || (parts.length === 4 && parentSpanId === undefined)) return undefined;
    const sampled = parts.length < 3 ? undefined : parseB3SingleSampled(parts[2]);
    if (parts.length >= 3 && sampled === undefined) return undefined;
    return {
      traceId,
      spanId,
      ...(parentSpanId === undefined ? {} : { parentSpanId }),
      ...(sampled === undefined ? {} : { sampled }),
      ...(parts[2] === 'd' ? { debug: true } : {}),
    };
  }

  const traceIdValue = firstTraceHeaderValue(headers['x-b3-traceid']);
  const spanIdValue = firstTraceHeaderValue(headers['x-b3-spanid']);
  const parentIdValue = firstTraceHeaderValue(headers['x-b3-parentspanid']);
  const sampledValue = firstTraceHeaderValue(headers['x-b3-sampled']);
  const flags = firstTraceHeaderValue(headers['x-b3-flags']);
  const debug = flags === '1';
  const sampled = debug ? true : parseB3MultiSampled(sampledValue);
  if (traceIdValue === undefined && spanIdValue === undefined && parentIdValue === undefined
    && sampledValue === undefined && flags === undefined) return undefined;
  if (traceIdValue === undefined && spanIdValue === undefined) {
    return sampled === undefined && !debug ? undefined : { ...(sampled === undefined ? {} : { sampled }), ...(debug ? { debug: true } : {}) };
  }
  const traceId = parseB3Identifier(traceIdValue, [16, 32]);
  const spanId = parseB3Identifier(spanIdValue, [16]);
  const parentSpanId = parentIdValue === undefined ? undefined : parseB3Identifier(parentIdValue, [16]);
  if (traceId === undefined || spanId === undefined || (parentIdValue !== undefined && parentSpanId === undefined)) return undefined;
  return {
    traceId,
    spanId,
    ...(parentSpanId === undefined ? {} : { parentSpanId }),
    ...(sampled === undefined ? {} : { sampled }),
    ...(debug ? { debug: true } : {}),
  };
}

export interface ParsedDatadogTraceContext {
  traceId?: Buffer;
  parentSpanId?: Buffer;
  samplingPriority?: number;
  origin?: string;
  tags?: Record<string, string>;
}

const DATADOG_UINT64_MAX = (1n << 64n) - 1n;
const DATADOG_PROPAGATED_TAG_PREFIX = '_dd.p.';
const DATADOG_PROPAGATION_REJECTED_TAGS = new Set(['_dd.p.upstream_services']);

function isValidDatadogPropagatedTag(key: string, value: string): boolean {
  return key.startsWith(DATADOG_PROPAGATED_TAG_PREFIX)
    && /^[a-zA-Z0-9_.-]{1,200}$/.test(key)
    && !DATADOG_PROPAGATION_REJECTED_TAGS.has(key)
    && value.length <= 200
    && /^[\x20-\x7e]*$/.test(value)
    && !value.includes(',')
    && value === value.trim();
}

function parseDatadogIdentifier(value: string | undefined, allowZero = false): bigint | undefined {
  if (value === undefined || value.length === 0 || value.length > 20 || !/^[0-9]+$/.test(value)) return undefined;
  const identifier = BigInt(value);
  return (!allowZero && identifier === 0n) || identifier > DATADOG_UINT64_MAX ? undefined : identifier;
}

function parseDatadogSamplingPriority(value: string | undefined): number | undefined {
  if (value === undefined || !/^-?[0-9]+$/.test(value)) return undefined;
  const priority = Number(value);
  return Number.isInteger(priority) && priority >= -1 && priority <= 2 ? priority : undefined;
}

function parseDatadogTags(value: string | undefined): Record<string, string> {
  if (value === undefined || value.length > 512 || /[\u0000-\u001f\u007f]/.test(value)) return {};
  const tags: Record<string, string> = {};
  for (const tag of value.split(',')) {
    const separator = tag.indexOf('=');
    if (separator < 1) continue;
    const key = tag.slice(0, separator);
    const tagValue = tag.slice(separator + 1).trim();
    if (!isValidDatadogPropagatedTag(key, tagValue)) continue;
    if (key === '_dd.p.tid') {
      const traceId = datadogHexIdentifier(tagValue);
      if (traceId !== undefined) tags[key] = traceId.toString(16).padStart(16, '0');
    } else {
      tags[key] = tagValue;
    }
  }
  return tags;
}

function datadogHexIdentifier(value: string | undefined): bigint | undefined {
  if (value === undefined || !/^[0-9a-f]{16}$/i.test(value)) return undefined;
  const identifier = BigInt(`0x${value}`);
  return identifier === 0n ? undefined : identifier;
}

function datadogIdentifierBuffer(identifier: bigint): Buffer {
  const value = Buffer.alloc(8);
  value.writeBigUInt64BE(identifier);
  return value;
}

function parseDatadogOrigin(value: string | undefined): string | undefined {
  return value !== undefined && /^[a-zA-Z0-9_.-]{1,200}$/.test(value) ? value : undefined;
}

function parseDatadogTraceState(value: string | undefined): {
  samplingPriority?: number;
  origin?: string;
  tags: Record<string, string>;
} {
  const ddMember = value?.split(',').map((member) => member.trim()).find((member) => member.startsWith('dd='));
  if (ddMember === undefined) return { tags: {} };
  let samplingPriority: number | undefined;
  let origin: string | undefined;
  const tags: Record<string, string> = {};
  for (const item of ddMember.slice(3).split(';')) {
    const separator = item.indexOf(':');
    if (separator < 1) continue;
    const key = item.slice(0, separator);
    const itemValue = item.slice(separator + 1);
    if (key === 's') samplingPriority = parseDatadogSamplingPriority(itemValue);
    else if (key === 'o') origin = parseDatadogOrigin(itemValue.replaceAll('~', '='));
    else if (key.startsWith('t.') && key.length > 2) {
      const tagKey = `${DATADOG_PROPAGATED_TAG_PREFIX}${key.slice(2)}`;
      const tagValue = itemValue.replaceAll('~', '=');
      if (tagKey === '_dd.p.tid') {
        const traceId = datadogHexIdentifier(tagValue);
        if (traceId !== undefined) tags[tagKey] = traceId.toString(16).padStart(16, '0');
      } else if (isValidDatadogPropagatedTag(tagKey, tagValue)) {
        tags[tagKey] = tagValue;
      }
    }
  }
  return {
    ...(samplingPriority === undefined ? {} : { samplingPriority }),
    ...(origin === undefined ? {} : { origin }),
    tags,
  };
}

export function parseDatadogTraceContext(
  headers: Record<string, string | string[] | undefined>,
  traceState?: string,
): ParsedDatadogTraceContext | undefined {
  const traceIdValue = firstTraceHeaderValue(headers['x-datadog-trace-id']);
  const parentIdValue = firstTraceHeaderValue(headers['x-datadog-parent-id']);
  const state = parseDatadogTraceState(traceState);
  const samplingPriority = parseDatadogSamplingPriority(firstTraceHeaderValue(headers['x-datadog-sampling-priority']))
    ?? state.samplingPriority;
  const originValue = firstTraceHeaderValue(headers['x-datadog-origin']);
  const origin = parseDatadogOrigin(originValue) ?? state.origin;
  const tags = { ...state.tags, ...parseDatadogTags(firstTraceHeaderValue(headers['x-datadog-tags'])) };
  const hasDatadogIds = traceIdValue !== undefined || parentIdValue !== undefined;
  if (hasDatadogIds) {
    const lowTraceId = parseDatadogIdentifier(traceIdValue);
    const parentId = parseDatadogIdentifier(parentIdValue, true);
    if (lowTraceId === undefined || parentId === undefined) return undefined;
    const highTraceId = datadogHexIdentifier(tags['_dd.p.tid']) ?? 0n;
    const traceId = Buffer.alloc(16);
    traceId.writeBigUInt64BE(highTraceId, 0);
    traceId.writeBigUInt64BE(lowTraceId, 8);
    return {
      traceId,
      parentSpanId: datadogIdentifierBuffer(parentId),
      ...(samplingPriority === undefined ? {} : { samplingPriority }),
      ...(origin === undefined ? {} : { origin }),
      ...(Object.keys(tags).length === 0 ? {} : { tags }),
    };
  }
  if (samplingPriority === undefined && origin === undefined && Object.keys(tags).length === 0) return undefined;
  return {
    ...(samplingPriority === undefined ? {} : { samplingPriority }),
    ...(origin === undefined ? {} : { origin }),
    ...(Object.keys(tags).length === 0 ? {} : { tags }),
  };
}

function datadogSamplingPriority(context: HttpTraceContext): number {
  return context.samplingPriority ?? (context.sampled ? 2 : -1);
}

function serializeDatadogTags(tags: Record<string, string>): string | undefined {
  const entries = Object.entries(tags)
    .filter(([key, value]) => isValidDatadogPropagatedTag(key, value))
    .sort(([left], [right]) => left === '_dd.p.tid' ? -1 : right === '_dd.p.tid' ? 1 : left.localeCompare(right));
  const included: string[] = [];
  let includedLength = 0;
  for (const [key, value] of entries) {
    const entry = `${key}=${value}`;
    const candidateLength = includedLength + (included.length === 0 ? 0 : 1) + entry.length;
    if (candidateLength <= 512) {
      included.push(entry);
      includedLength = candidateLength;
    }
  }
  return included.length === 0 ? undefined : included.join(',');
}

export function datadogTraceHeaders(context: HttpTraceContext): Record<string, string> {
  const lowTraceId = context.traceId.length <= 8
    ? BigInt(`0x${context.traceId.toString('hex')}`)
    : context.traceId.readBigUInt64BE(context.traceId.length - 8);
  const highTraceId = context.traceId.length <= 8 ? 0n : context.traceId.readBigUInt64BE(context.traceId.length - 16);
  const tags = { ...(context.datadogTags ?? {}) };
  if (highTraceId === 0n) delete tags['_dd.p.tid'];
  else tags['_dd.p.tid'] = highTraceId.toString(16).padStart(16, '0');
  const priority = datadogSamplingPriority(context);
  const serializedTags = serializeDatadogTags(tags);
  return {
    'x-datadog-trace-id': lowTraceId.toString(10),
    'x-datadog-parent-id': BigInt(`0x${context.spanId.toString('hex')}`).toString(10),
    'x-datadog-sampling-priority': String(priority),
    ...(context.origin === undefined ? {} : { 'x-datadog-origin': context.origin }),
    ...(serializedTags === undefined ? {} : { 'x-datadog-tags': serializedTags }),
  };
}

export function datadogTraceState(context: HttpTraceContext): string {
  const fields = [`s:${datadogSamplingPriority(context)}`];
  const parentField = `p:${context.spanId.toString('hex').padStart(16, '0')}`;
  const encodedOrigin = context.origin?.replaceAll('=', '~');
  const highTraceId = context.traceId.length <= 8 ? 0n : context.traceId.readBigUInt64BE(context.traceId.length - 16);
  const highTraceIdField = highTraceId === 0n ? undefined : `t.tid:${highTraceId.toString(16).padStart(16, '0')}`;
  if (encodedOrigin !== undefined
    && /^[a-zA-Z0-9_.~-]{1,200}$/.test(encodedOrigin)
    && `dd=${[...fields, `o:${encodedOrigin}`, parentField, ...(highTraceIdField === undefined ? [] : [highTraceIdField])].join(';')}`.length <= 256) {
    fields.splice(1, 0, `o:${encodedOrigin}`);
  }
  fields.push(parentField);
  const propagatedTags = Object.entries(context.datadogTags ?? {})
    .filter(([key, value]) => key !== '_dd.p.tid' && isValidDatadogPropagatedTag(key, value) && !value.includes(';'))
    .sort(([left], [right]) => left.localeCompare(right));
  const appendField = (field: string): void => {
    const candidateFields = [...fields, field, ...(highTraceIdField === undefined ? [] : [highTraceIdField])];
    if (`dd=${candidateFields.join(';')}`.length <= 256) fields.push(field);
  };
  for (const [key, value] of propagatedTags) appendField(`t.${key.slice(DATADOG_PROPAGATED_TAG_PREFIX.length)}:${value.replaceAll('=', '~')}`);
  if (highTraceIdField !== undefined) fields.push(highTraceIdField);
  const ddMember = `dd=${fields.join(';')}`;
  const members = [ddMember];
  for (const member of context.traceState?.split(',').map((entry) => entry.trim()) ?? []) {
    if (member === '' || member.startsWith('dd=')) continue;
    if (members.length < 32 && `${members.join(',')},${member}`.length <= 512) members.push(member);
  }
  return members.join(',');
}

export function parseTraceState(value: string | undefined): string | undefined {
  if (value === undefined || value.length > 512 || /[^\x20-\x7e\t]/.test(value)) return undefined;
  const members = value.split(',');
  if (members.length > 32) return undefined;
  const normalizedMembers: string[] = [];
  const keys = new Set<string>();
  for (const rawMember of members) {
    const member = rawMember.replace(/^[ \t]+|[ \t]+$/g, '');
    if (member === '') continue;
    const separator = member.indexOf('=');
    if (separator < 1) return undefined;
    const key = member.slice(0, separator);
    const memberValue = member.slice(separator + 1);
    const simpleKey = /^[a-z0-9][a-z0-9_*/-]{0,255}$/.test(key);
    const multiTenantKey = /^([a-z0-9][a-z0-9_*/-]{0,240})@([a-z][a-z0-9_*/-]{0,13})$/.test(key);
    const validValue = memberValue.length <= 256
      && /^[\x20-\x2b\x2d-\x3c\x3e-\x7e]*[\x21-\x2b\x2d-\x3c\x3e-\x7e]$/.test(memberValue);
    if ((!simpleKey && !multiTenantKey) || !validValue || keys.has(key)) return undefined;
    keys.add(key);
    normalizedMembers.push(`${key}=${memberValue}`);
  }
  return normalizedMembers.length === 0 ? undefined : normalizedMembers.join(',');
}

export function createHttpTraceContext(
  parentTraceParent: string | undefined,
  traceState: string | undefined,
  sampled: boolean,
  options: { traceIdBytes?: 8 | 16; timestampTraceIds?: boolean } = {},
): HttpTraceContext {
  const parent = parseTraceParent(parentTraceParent);
  const wallStartNs = BigInt(Date.now()) * 1_000_000n;
  const spanId = nonZeroRandomBytes(8);
  const traceId = parent?.traceId ?? (options.traceIdBytes === undefined
    ? nonZeroTraceId(16, false, wallStartNs)
    : zipkinRootTraceId(spanId, options.traceIdBytes, options.timestampTraceIds === true, wallStartNs));
  return {
    traceId,
    spanId,
    ...(parent === undefined ? {} : { parentSpanId: parent.parentSpanId }),
    ...(traceState === undefined ? {} : { traceState }),
    sampled,
    startTimeUnixNano: wallStartNs,
    startTimeMonotonicNs: process.hrtime.bigint(),
  };
}

function zipkinRootTraceId(spanId: Buffer, size: 8 | 16, timestampPrefix: boolean, wallStartNs: bigint): Buffer {
  if (size === 8) return timestampPrefix ? nonZeroTraceId(8, true, wallStartNs) : Buffer.from(spanId);
  const highWord = timestampPrefix
    ? nonZeroTraceId(8, true, wallStartNs)
    : nonZeroRandomBytes(8);
  return Buffer.concat([highWord, spanId]);
}

function nonZeroTraceId(size: 8 | 16, timestampPrefix: boolean, wallStartNs: bigint): Buffer {
  if (!timestampPrefix) return nonZeroRandomBytes(size);
  const value = Buffer.alloc(size);
  value.writeUInt32BE(Number((wallStartNs / 1_000_000_000n) & 0xffff_ffffn), 0);
  randomBytes(size - 4).copy(value, 4);
  return value;
}

export function createChildHttpTraceContext(parent: HttpTraceContext): HttpTraceContext {
  let spanId = nonZeroRandomBytes(8);
  while (spanId.equals(parent.spanId)) spanId = nonZeroRandomBytes(8);
  return {
    traceId: Buffer.from(parent.traceId),
    spanId,
    parentSpanId: Buffer.from(parent.spanId),
    ...(parent.traceState === undefined ? {} : { traceState: parent.traceState }),
    sampled: parent.sampled,
    ...(parent.samplingPriority === undefined ? {} : { samplingPriority: parent.samplingPriority }),
    ...(parent.origin === undefined ? {} : { origin: parent.origin }),
    ...(parent.datadogTags === undefined ? {} : { datadogTags: { ...parent.datadogTags } }),
    ...(parent.debug === true ? { debug: true } : {}),
    startTimeUnixNano: BigInt(Date.now()) * 1_000_000n,
    startTimeMonotonicNs: process.hrtime.bigint(),
  };
}

export function traceParentHeader(context: HttpTraceContext): string {
  return `00-${context.traceId.toString('hex').padStart(32, '0')}-${context.spanId.toString('hex')}-${context.sampled ? '01' : '00'}`;
}

export function b3TraceHeaders(context: HttpTraceContext): Record<string, string> {
  return {
    'x-b3-traceid': context.traceId.toString('hex'),
    'x-b3-spanid': context.spanId.toString('hex'),
    'x-b3-sampled': context.sampled ? '1' : '0',
    ...(context.debug === true ? { 'x-b3-flags': '1' } : {}),
  };
}

export function traceSamplingValue(requestId: string | undefined): number | undefined {
  if (requestId === undefined || requestId.length < 8 || !/^[0-9a-f]{8}$/i.test(requestId.slice(0, 8))) return undefined;
  return Number.parseInt(requestId.slice(0, 8), 16) % 10_000;
}

function encodeVarint(value: bigint): Buffer {
  const output: number[] = [];
  let current = value < 0n ? BigInt.asUintN(64, value) : value;
  while (current > 0x7fn) {
    output.push(Number((current & 0x7fn) | 0x80n));
    current >>= 7n;
  }
  output.push(Number(current));
  return Buffer.from(output);
}

function encodeTag(field: number, wireType: 0 | 1 | 2): Buffer {
  return encodeVarint(BigInt((field << 3) | wireType));
}

function encodeBytesField(field: number, value: Uint8Array): Buffer {
  const bytes = Buffer.from(value);
  return Buffer.concat([encodeTag(field, 2), encodeVarint(BigInt(bytes.length)), bytes]);
}

function encodeStringField(field: number, value: string): Buffer {
  return encodeBytesField(field, Buffer.from(value, 'utf8'));
}

function encodeVarintField(field: number, value: bigint | number): Buffer {
  const integer = typeof value === 'number' ? BigInt(value) : value;
  return Buffer.concat([encodeTag(field, 0), encodeVarint(integer)]);
}

function encodeFixed64Field(field: number, value: bigint): Buffer {
  const encoded = Buffer.alloc(8);
  encoded.writeBigUInt64LE(value);
  return Buffer.concat([encodeTag(field, 1), encoded]);
}

function encodeStringAttribute(key: string, value: string): Buffer {
  const anyValue = encodeStringField(1, value);
  return Buffer.concat([encodeStringField(1, key), encodeBytesField(2, anyValue)]);
}

function encodeIntegerAttribute(key: string, value: number | bigint): Buffer {
  const anyValue = encodeVarintField(3, value);
  return Buffer.concat([encodeStringField(1, key), encodeBytesField(2, anyValue)]);
}

function encodeBooleanAttribute(key: string, value: boolean): Buffer {
  const anyValue = encodeVarintField(2, value ? 1 : 0);
  return Buffer.concat([encodeStringField(1, key), encodeBytesField(2, anyValue)]);
}

function encodeDoubleAttribute(key: string, value: number): Buffer {
  const encoded = Buffer.alloc(8);
  encoded.writeDoubleLE(value);
  const anyValue = Buffer.concat([encodeTag(4, 1), encoded]);
  return Buffer.concat([encodeStringField(1, key), encodeBytesField(2, anyValue)]);
}

function encodeCustomTagAttribute(tag: NonNullable<HttpTraceSpanDetails['customTags']>[number]): Buffer {
  if (tag.valueType === 'int' && /^[+-]?\d+$/.test(tag.value)) {
    try {
      const value = BigInt(tag.value);
      if (value >= -(1n << 63n) && value <= (1n << 63n) - 1n) return encodeIntegerAttribute(tag.name, value);
    } catch {}
  } else if (tag.valueType === 'double'
    && /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(tag.value)) {
    const value = Number(tag.value);
    if (Number.isFinite(value)) return encodeDoubleAttribute(tag.name, value);
  } else if (tag.valueType === 'bool') {
    const value = tag.value.toLowerCase();
    if (value === 'true' || value === '1') return encodeBooleanAttribute(tag.name, true);
    if (value === 'false' || value === '0') return encodeBooleanAttribute(tag.name, false);
  }
  return encodeStringAttribute(tag.name, tag.value);
}

function encodeResource(serviceName: string): Buffer {
  const attributes = [encodeStringAttribute('service.name', serviceName)];
  const fields = attributes.map((attribute) => encodeBytesField(1, attribute));
  return Buffer.concat(fields);
}

function encodeSpan(context: HttpTraceContext, details: HttpTraceSpanDetails): Buffer {
  const attributes = new Map<string, Buffer>([
    ['http.request.method', encodeStringAttribute('http.request.method', details.method)],
    ['http.response.status_code', encodeIntegerAttribute('http.response.status_code', details.statusCode)],
    ['url.path', encodeStringAttribute('url.path', details.path)],
    ['url.scheme', encodeStringAttribute('url.scheme', details.scheme)],
    ['network.protocol.version', encodeStringAttribute('network.protocol.version', details.protocol)],
    ['envoy.component', encodeStringAttribute('envoy.component', 'proxy')],
    ...(details.authority === undefined ? [] : [['server.address', encodeStringAttribute('server.address', details.authority)] as [string, Buffer]]),
    ...(details.upstreamCluster === undefined
      ? []
      : [['envoy.upstream_cluster', encodeStringAttribute('envoy.upstream_cluster', details.upstreamCluster)] as [string, Buffer]]),
    ...(details.peerAddress === undefined
      ? []
      : [['server.address', encodeStringAttribute('server.address', details.peerAddress)] as [string, Buffer]]),
    ...(details.retryCount === undefined
      ? []
      : [['retry.count', encodeStringAttribute('retry.count', String(details.retryCount))] as [string, Buffer]]),
    ...(details.error === true
      ? [['error', encodeStringAttribute('error', 'true')] as [string, Buffer]]
      : []),
    ...(details.routeName === undefined ? [] : [['envoy.route_name', encodeStringAttribute('envoy.route_name', details.routeName)] as [string, Buffer]]),
    ...(details.requestId === undefined ? [] : [['envoy.request_id', encodeStringAttribute('envoy.request_id', details.requestId)] as [string, Buffer]]),
    ...(details.userAgent === undefined ? [] : [['user_agent.original', encodeStringAttribute('user_agent.original', details.userAgent)] as [string, Buffer]]),
  ]);
  for (const tag of details.customTags ?? []) {
    if (tag.name !== '' && tag.value !== '') attributes.set(tag.name, encodeCustomTagAttribute(tag));
  }
  const start = context.startTimeUnixNano;
  const end = start + details.durationNs;
  const spanFields = [
    encodeBytesField(1, context.traceId),
    encodeBytesField(2, context.spanId),
    ...(context.traceState === undefined ? [] : [encodeStringField(3, context.traceState)]),
    ...(context.parentSpanId === undefined ? [] : [encodeBytesField(4, context.parentSpanId)]),
    encodeStringField(5, details.operation),
    encodeVarintField(6, details.spanKind === 'client' ? 3 : 2),
    encodeVarintField(7, start),
    encodeVarintField(8, end),
    ...Array.from(attributes.values(), (attribute) => encodeBytesField(9, attribute)),
    ...(details.statusCode >= 500
      || (details.spanKind === 'client' && details.statusCode >= 400)
      ? [encodeBytesField(15, Buffer.concat([
        encodeStringField(1, details.statusCode > 0 ? `HTTP ${details.statusCode}` : 'upstream request failed'),
        encodeVarintField(2, 2),
      ]))]
      : []),
  ];
  return Buffer.concat(spanFields);
}

export function encodeOtlpTraceExportRequest(context: HttpTraceContext, details: HttpTraceSpanDetails): Buffer {
  const scope = Buffer.concat([encodeStringField(1, 'envoy')]);
  const scopeSpans = Buffer.concat([
    encodeBytesField(1, scope),
    encodeBytesField(2, encodeSpan(context, details)),
  ]);
  const resourceSpans = Buffer.concat([
    encodeBytesField(1, encodeResource(details.serviceName)),
    encodeBytesField(2, scopeSpans),
  ]);
  return encodeBytesField(1, resourceSpans);
}

export type ZipkinCollectorEndpointVersion = 'HTTP_JSON' | 'HTTP_PROTO';

function zipkinEndpoint(
  serviceName: string,
  address: string | undefined,
  port: number | undefined,
): Record<string, string | number> | undefined {
  const endpoint: Record<string, string | number> = {};
  if (serviceName !== '') endpoint.serviceName = serviceName.toLowerCase();
  if (address !== undefined && isIP(address.split('%', 1)[0]!) === 4) endpoint.ipv4 = address.split('%', 1)[0]!;
  else if (address !== undefined && isIP(address.split('%', 1)[0]!) === 6) endpoint.ipv6 = address.split('%', 1)[0]!;
  if (port !== undefined && port > 0 && port <= 65_535) endpoint.port = port;
  return Object.keys(endpoint).length === 0 ? undefined : endpoint;
}

function zipkinTags(details: HttpTraceSpanDetails): Record<string, string> {
  const protocol = details.protocol === '2.0' || details.protocol === '2'
    ? 'HTTP/2'
    : details.protocol.startsWith('HTTP/') ? details.protocol : `HTTP/${details.protocol}`;
  const requestTarget = details.originalUrl ?? details.path;
  const url = details.authority === undefined
    ? requestTarget
    : `${details.scheme}://${details.authority}${requestTarget.startsWith('/') ? requestTarget : `/${requestTarget}`}`;
  const tags: Record<string, string> = {
    'http.method': details.method,
    'http.path': details.path,
    'http.url': url,
    'http.status_code': String(details.statusCode),
    'http.protocol': protocol,
    component: 'proxy',
    ...(details.authority === undefined ? {} : { 'http.host': details.authority }),
    ...(details.userAgent === undefined ? {} : { 'user_agent.original': details.userAgent }),
    ...(details.requestId === undefined ? {} : { 'x-request-id': details.requestId }),
    ...(details.upstreamCluster === undefined ? {} : { upstream_cluster: details.upstreamCluster }),
    ...(details.peerAddress === undefined ? {} : { 'peer.address': details.peerAddress }),
    ...(details.retryCount === undefined ? {} : { 'retry.count': String(details.retryCount) }),
    ...(details.routeName === undefined ? {} : { 'envoy.route_name': details.routeName }),
    ...(details.error === true || details.statusCode >= 500 ? { error: 'true' } : {}),
  };
  for (const tag of details.customTags ?? []) {
    if (tag.name !== '') tags[tag.name] = tag.value;
  }
  return tags;
}

function zipkinSpanFields(context: HttpTraceContext, details: HttpTraceSpanDetails): {
  traceId: string;
  id: string;
  parentId?: string;
  kind: 'CLIENT' | 'SERVER';
  name: string;
  timestamp: number;
  duration: number;
  localEndpoint?: Record<string, string | number>;
  remoteEndpoint?: Record<string, string | number>;
  tags: Record<string, string>;
  debug?: boolean;
  shared?: boolean;
} {
  const localEndpoint = zipkinEndpoint(details.serviceName, details.localAddress, details.localPort);
  const remoteEndpoint = zipkinEndpoint(details.upstreamCluster ?? '', details.remoteAddress ?? details.peerAddress, details.peerPort);
  const durationMicros = details.durationNs / 1_000n;
  return {
    traceId: context.traceId.toString('hex'),
    id: context.spanId.toString('hex'),
    ...(context.parentSpanId === undefined ? {} : { parentId: context.parentSpanId.toString('hex') }),
    kind: details.spanKind === 'client' ? 'CLIENT' : 'SERVER',
    name: details.operation.toLowerCase(),
    timestamp: Number(context.startTimeUnixNano / 1_000n),
    duration: Number(durationMicros > 0n ? durationMicros : 1n),
    ...(localEndpoint === undefined ? {} : { localEndpoint }),
    ...(remoteEndpoint === undefined ? {} : { remoteEndpoint }),
    tags: zipkinTags(details),
    ...(context.debug === true ? { debug: true } : {}),
    ...(context.shared === true ? { shared: true } : {}),
  };
}

function encodeZipkinIpBytes(address: string | undefined): Buffer | undefined {
  if (address === undefined) return undefined;
  const ip = address.split('%', 1)[0]!;
  if (isIP(ip) === 4) {
    return Buffer.from(ip.split('.').map((octet) => Number(octet)));
  }
  if (isIP(ip) !== 6) return undefined;
  const ipv4Tail = ip.match(/(?:^|:)(\d{1,3}(?:\.\d{1,3}){3})$/)?.[1];
  const normalized = ipv4Tail === undefined
    ? ip
    : `${ip.slice(0, ip.length - ipv4Tail.length)}${ipv4Tail.split('.').map((part) => Number(part).toString(16).padStart(2, '0')).join('').replace(/^(.{4})(.{4})$/, '$1:$2')}`;
  const halves = normalized.split('::');
  const parseWords = (part: string | undefined): number[] => part === undefined || part === ''
    ? []
    : part.split(':').map((word) => Number.parseInt(word, 16));
  const left = parseWords(halves[0]);
  const right = parseWords(halves[1]);
  const words = halves.length === 1
    ? left
    : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill(0), ...right];
  if (words.length !== 8 || words.some((word) => !Number.isInteger(word) || word < 0 || word > 0xffff)) return undefined;
  const bytes = Buffer.alloc(16);
  words.forEach((word, index) => bytes.writeUInt16BE(word, index * 2));
  return bytes;
}

function encodeZipkinEndpointProto(endpoint: Record<string, string | number>): Buffer {
  const fields: Buffer[] = [];
  if (typeof endpoint.serviceName === 'string' && endpoint.serviceName !== '') fields.push(encodeStringField(1, endpoint.serviceName));
  if (typeof endpoint.ipv4 === 'string') {
    const address = encodeZipkinIpBytes(endpoint.ipv4);
    if (address !== undefined) fields.push(encodeBytesField(2, address));
  }
  if (typeof endpoint.ipv6 === 'string') {
    const address = encodeZipkinIpBytes(endpoint.ipv6);
    if (address !== undefined) fields.push(encodeBytesField(3, address));
  }
  if (typeof endpoint.port === 'number') fields.push(encodeVarintField(4, endpoint.port));
  return Buffer.concat(fields);
}

function encodeZipkinSpanProto(context: HttpTraceContext, details: HttpTraceSpanDetails): Buffer {
  const span = zipkinSpanFields(context, details);
  const fields = [
    encodeBytesField(1, context.traceId),
    ...(context.parentSpanId === undefined ? [] : [encodeBytesField(2, context.parentSpanId)]),
    encodeBytesField(3, context.spanId),
    encodeVarintField(4, span.kind === 'CLIENT' ? 1 : 2),
    encodeStringField(5, span.name),
    encodeFixed64Field(6, context.startTimeUnixNano / 1_000n),
    encodeVarintField(7, BigInt(span.duration)),
    ...(span.localEndpoint === undefined ? [] : [encodeBytesField(8, encodeZipkinEndpointProto(span.localEndpoint))]),
    ...(span.remoteEndpoint === undefined ? [] : [encodeBytesField(9, encodeZipkinEndpointProto(span.remoteEndpoint))]),
    ...Object.entries(span.tags).map(([key, value]) => encodeBytesField(11, Buffer.concat([
      encodeStringField(1, key),
      encodeStringField(2, value),
    ]))),
    ...(span.debug === true ? [encodeVarintField(12, 1)] : []),
    ...(span.shared === true ? [encodeVarintField(13, 1)] : []),
  ];
  return Buffer.concat(fields);
}

export function encodeZipkinTraceExportRequest(
  context: HttpTraceContext,
  details: HttpTraceSpanDetails,
  endpointVersion: ZipkinCollectorEndpointVersion,
): Buffer {
  if (endpointVersion === 'HTTP_JSON') return Buffer.from(JSON.stringify([zipkinSpanFields(context, details)]));
  return encodeBytesField(1, encodeZipkinSpanProto(context, details));
}

type MessagePackValue = string | number | bigint | boolean | MessagePackValue[] | { [key: string]: MessagePackValue };

function messagePackLength(length: number, fixBase: number, fixLimit: number, tag8: number, tag16: number, tag32: number): Buffer {
  if (length <= fixLimit) return Buffer.from([fixBase | length]);
  if (length <= 0xff) return Buffer.from([tag8, length]);
  if (length <= 0xffff) {
    const output = Buffer.alloc(3);
    output[0] = tag16;
    output.writeUInt16BE(length, 1);
    return output;
  }
  if (length > 0xffff_ffff) throw new RangeError('MessagePack value is too large');
  const output = Buffer.alloc(5);
  output[0] = tag32;
  output.writeUInt32BE(length, 1);
  return output;
}

function messagePackContainerLength(length: number, fixBase: number, fixLimit: number, tag16: number, tag32: number): Buffer {
  if (length <= fixLimit) return Buffer.from([fixBase | length]);
  if (length <= 0xffff) {
    const output = Buffer.alloc(3);
    output[0] = tag16;
    output.writeUInt16BE(length, 1);
    return output;
  }
  if (length > 0xffff_ffff) throw new RangeError('MessagePack container is too large');
  const output = Buffer.alloc(5);
  output[0] = tag32;
  output.writeUInt32BE(length, 1);
  return output;
}

function encodeMessagePackInteger(value: bigint): Buffer {
  if (value >= 0n) {
    if (value <= 0x7fn) return Buffer.from([Number(value)]);
    if (value <= 0xffn) return Buffer.from([0xcc, Number(value)]);
    if (value <= 0xffffn) {
      const output = Buffer.alloc(3);
      output[0] = 0xcd;
      output.writeUInt16BE(Number(value), 1);
      return output;
    }
    if (value <= 0xffff_ffffn) {
      const output = Buffer.alloc(5);
      output[0] = 0xce;
      output.writeUInt32BE(Number(value), 1);
      return output;
    }
    if (value <= DATADOG_UINT64_MAX) {
      const output = Buffer.alloc(9);
      output[0] = 0xcf;
      output.writeBigUInt64BE(value, 1);
      return output;
    }
    throw new RangeError('MessagePack unsigned integer exceeds 64 bits');
  }
  if (value >= -32n) return Buffer.from([Number(BigInt.asUintN(8, value))]);
  if (value >= -128n) {
    const output = Buffer.alloc(2);
    output[0] = 0xd0;
    output.writeInt8(Number(value), 1);
    return output;
  }
  if (value >= -32_768n) {
    const output = Buffer.alloc(3);
    output[0] = 0xd1;
    output.writeInt16BE(Number(value), 1);
    return output;
  }
  if (value >= -2_147_483_648n) {
    const output = Buffer.alloc(5);
    output[0] = 0xd2;
    output.writeInt32BE(Number(value), 1);
    return output;
  }
  if (value >= -(1n << 63n)) {
    const output = Buffer.alloc(9);
    output[0] = 0xd3;
    output.writeBigInt64BE(value, 1);
    return output;
  }
  throw new RangeError('MessagePack signed integer is below 64 bits');
}

function encodeMessagePack(value: MessagePackValue): Buffer {
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    const header = messagePackLength(bytes.length, 0xa0, 31, 0xd9, 0xda, 0xdb);
    return Buffer.concat([header, bytes]);
  }
  if (typeof value === 'bigint') return encodeMessagePackInteger(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new RangeError('MessagePack numbers must be finite');
    const output = Buffer.alloc(9);
    output[0] = 0xcb;
    output.writeDoubleBE(value, 1);
    return output;
  }
  if (typeof value === 'boolean') return Buffer.from([value ? 0xc3 : 0xc2]);
  if (Array.isArray(value)) {
    const header = messagePackContainerLength(value.length, 0x90, 15, 0xdc, 0xdd);
    return Buffer.concat([header, ...value.map(encodeMessagePack)]);
  }
  const entries = Object.entries(value);
  const header = messagePackContainerLength(entries.length, 0x80, 15, 0xde, 0xdf);
  return Buffer.concat([header, ...entries.flatMap(([key, entryValue]) => [encodeMessagePack(key), encodeMessagePack(entryValue)])]);
}

function datadogHttpSpanError(details: HttpTraceSpanDetails): boolean {
  return details.error === true || (details.spanKind === 'client' ? details.statusCode >= 400 : details.statusCode >= 500);
}

export function encodeDatadogTraceExportRequest(context: HttpTraceContext, details: HttpTraceSpanDetails): Buffer {
  const lowTraceId = context.traceId.length <= 8
    ? BigInt(`0x${context.traceId.toString('hex')}`)
    : context.traceId.readBigUInt64BE(context.traceId.length - 8);
  const highTraceId = context.traceId.length <= 8 ? 0n : context.traceId.readBigUInt64BE(context.traceId.length - 16);
  const meta: Record<string, MessagePackValue> = { ...(context.datadogTags ?? {}) };
  if (highTraceId === 0n) delete meta['_dd.p.tid'];
  else meta['_dd.p.tid'] = highTraceId.toString(16).padStart(16, '0');
  if (context.origin !== undefined) meta['_dd.origin'] = context.origin;
  const requestTarget = details.originalUrl ?? details.path;
  const url = details.authority === undefined
    ? requestTarget
    : `${details.scheme}://${details.authority}${requestTarget.startsWith('/') ? requestTarget : `/${requestTarget}`}`;
  Object.assign(meta, {
    component: 'envoy.proxy',
    'http.method': details.method,
    'http.url': url,
    'http.status_code': String(details.statusCode),
    ...(details.authority === undefined ? {} : { 'http.host': details.authority }),
    ...(details.userAgent === undefined ? {} : { 'http.useragent': details.userAgent }),
    ...(details.requestId === undefined ? {} : { 'x-request-id': details.requestId }),
    ...(details.upstreamCluster === undefined ? {} : { 'envoy.upstream_cluster': details.upstreamCluster }),
    ...(details.peerAddress === undefined ? {} : { 'peer.address': details.peerAddress }),
    ...(details.retryCount === undefined ? {} : { 'retry.count': String(details.retryCount) }),
    ...(details.routeName === undefined ? {} : { 'envoy.route_name': details.routeName }),
  });
  const metrics: Record<string, MessagePackValue> = {
    _sampling_priority_v1: datadogSamplingPriority(context),
  };
  for (const tag of details.customTags ?? []) {
    if (tag.name === '' || tag.value === '') continue;
    if (tag.valueType === 'int' || tag.valueType === 'double') {
      const numeric = Number(tag.value);
      if (Number.isFinite(numeric)) {
        delete meta[tag.name];
        metrics[tag.name] = numeric;
        continue;
      }
    }
    delete metrics[tag.name];
    meta[tag.name] = tag.value;
  }
  const span = {
    name: 'envoy.proxy',
    service: details.serviceName,
    resource: details.operation,
    type: 'web',
    start: context.startTimeUnixNano,
    duration: details.durationNs > 0n ? details.durationNs : 0n,
    error: datadogHttpSpanError(details) ? 1n : 0n,
    trace_id: lowTraceId,
    span_id: BigInt(`0x${context.spanId.toString('hex')}`),
    parent_id: context.parentSpanId === undefined ? 0n : BigInt(`0x${context.parentSpanId.toString('hex')}`),
    meta,
    metrics,
  } satisfies { [key: string]: MessagePackValue };
  return encodeMessagePack([[span]]);
}
