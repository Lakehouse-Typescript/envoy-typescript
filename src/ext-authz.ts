import { ConfigurationError } from './error-definitions.js';
import { decodeProtobufValue } from './xds.js';

export interface ExtAuthzCheckRequest {
  requestId?: string;
  method: string;
  path: string;
  host: string;
  scheme: string;
  protocol?: string;
  headers: Readonly<Record<string, string>>;
  body?: Buffer;
  packAsBytes?: boolean;
  partialBody?: boolean;
  contextExtensions?: Readonly<Record<string, string>>;
  metadataContext?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  routeMetadataContext?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  sourceAddress?: { address: string; port: number };
  destinationAddress?: { address: string; port: number };
  includeHttpRequest?: boolean;
}

export interface ExtAuthzResponseHeader {
  key: string;
  value: string;
  append: boolean;
  appendAction?: 'APPEND_IF_EXISTS_OR_ADD' | 'ADD_IF_ABSENT' | 'OVERWRITE_IF_EXISTS_OR_ADD' | 'OVERWRITE_IF_EXISTS';
}

export interface ExtAuthzCheckResponse {
  allowed: boolean;
  error: boolean;
  status: number;
  body: Buffer;
  headers: ExtAuthzResponseHeader[];
  headersToRemove: string[];
  responseHeaders: ExtAuthzResponseHeader[];
  queryParametersToSet: Array<{ key: string; value: string }>;
  queryParametersToRemove: string[];
  dynamicMetadata?: Record<string, unknown>;
}

function encodeVarint(value: number | bigint): Buffer {
  let remaining = BigInt(value);
  const bytes: number[] = [];
  while (remaining > 0x7fn) {
    bytes.push(Number(remaining & 0x7fn) | 0x80);
    remaining >>= 7n;
  }
  bytes.push(Number(remaining));
  return Buffer.from(bytes);
}

function encodeBytesField(number: number, value: Buffer): Buffer {
  return Buffer.concat([encodeVarint((number << 3) | 2), encodeVarint(value.length), value]);
}

function encodeStringField(number: number, value: string): Buffer {
  return encodeBytesField(number, Buffer.from(value, 'utf8'));
}

function encodeVarintField(number: number, value: number): Buffer {
  return Buffer.concat([encodeVarint(number << 3), encodeVarint(value)]);
}

function encodeMapEntry(key: string, value: string): Buffer {
  return Buffer.concat([encodeStringField(1, key), encodeStringField(2, value)]);
}

function encodeDoubleField(number: number, value: number): Buffer {
  const encoded = Buffer.alloc(8);
  encoded.writeDoubleLE(value);
  return Buffer.concat([encodeVarint((number << 3) | 1), encoded]);
}

function encodeValue(value: unknown): Buffer {
  if (value === null || value === undefined) return Buffer.concat([encodeVarint(8), encodeVarint(0)]);
  if (typeof value === 'string') return encodeStringField(3, value);
  if (typeof value === 'boolean') return Buffer.concat([encodeVarint(32), encodeVarint(value ? 1 : 0)]);
  if (typeof value === 'number') return encodeDoubleField(2, value);
  if (Array.isArray(value)) {
    const values = value.map((entry) => encodeBytesField(1, encodeValue(entry)));
    return encodeBytesField(6, Buffer.concat(values));
  }
  if (typeof value === 'object') return encodeBytesField(5, encodeStruct(value as Record<string, unknown>));
  return encodeStringField(3, String(value));
}

function encodeStruct(value: Readonly<Record<string, unknown>>): Buffer {
  return Buffer.concat(Object.entries(value).map(([key, entryValue]) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, key),
    encodeBytesField(2, encodeValue(entryValue)),
  ]))));
}

function encodeMetadataContext(value: Readonly<Record<string, Readonly<Record<string, unknown>>>>): Buffer {
  return Buffer.concat(Object.entries(value).map(([namespace, fields]) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, namespace),
    encodeBytesField(2, encodeStruct(fields)),
  ]))));
}

function encodePeer(address: { address: string; port: number }): Buffer {
  const socketAddress = Buffer.concat([
    encodeStringField(2, address.address),
    encodeVarintField(3, address.port),
  ]);
  return encodeBytesField(1, encodeBytesField(1, socketAddress));
}

export function encodeExtAuthzCheckRequest(request: ExtAuthzCheckRequest): Buffer {
  const httpFields: Buffer[] = [
    ...(request.requestId === undefined ? [] : [encodeStringField(1, request.requestId)]),
    encodeStringField(2, request.method),
    encodeStringField(4, request.path),
    encodeStringField(5, request.host),
    encodeStringField(6, request.scheme),
    ...(request.protocol === undefined ? [] : [encodeStringField(10, request.protocol)]),
  ];
  for (const [key, value] of Object.entries(request.headers)) {
    httpFields.push(encodeBytesField(3, encodeMapEntry(key.toLowerCase(), value)));
  }
  if (request.body !== undefined || request.partialBody === true) {
    httpFields.push(encodeBytesField(3, encodeMapEntry('x-envoy-auth-partial-body', request.partialBody === true ? 'true' : 'false')));
  }
  if (request.body !== undefined && request.body.length > 0) {
    httpFields.push(request.packAsBytes === true
      ? encodeBytesField(12, request.body)
      : encodeStringField(11, request.body.toString('utf8')));
  }
  const attributes = [
    ...(request.sourceAddress === undefined ? [] : [encodeBytesField(1, encodePeer(request.sourceAddress))]),
    ...(request.destinationAddress === undefined ? [] : [encodeBytesField(2, encodePeer(request.destinationAddress))]),
    ...(request.includeHttpRequest === false ? [] : [encodeBytesField(4, encodeBytesField(2, Buffer.concat(httpFields)))]),
  ];
  for (const [key, value] of Object.entries(request.contextExtensions ?? {})) {
    attributes.push(encodeBytesField(10, encodeMapEntry(key, value)));
  }
  if (Object.keys(request.metadataContext ?? {}).length > 0) {
    attributes.push(encodeBytesField(11, encodeMetadataContext(request.metadataContext!)));
  }
  if (Object.keys(request.routeMetadataContext ?? {}).length > 0) {
    attributes.push(encodeBytesField(13, encodeMetadataContext(request.routeMetadataContext!)));
  }
  return encodeBytesField(1, Buffer.concat(attributes));
}

interface WireField {
  number: number;
  wireType: number;
  bytes?: Buffer;
  integer?: bigint;
}

function decodeVarint(bytes: Buffer, offset: number, path: string): { value: bigint; next: number } {
  let value = 0n;
  let shift = 0n;
  let cursor = offset;
  for (let index = 0; index < 10; index += 1) {
    if (cursor >= bytes.length) throw new ConfigurationError(`${path} contains a truncated protobuf varint`);
    const byte = bytes[cursor];
    cursor += 1;
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value, next: cursor };
    shift += 7n;
  }
  throw new ConfigurationError(`${path} contains an oversized protobuf varint`);
}

function decodeFields(bytes: Buffer, path: string): WireField[] {
  const fields: WireField[] = [];
  let cursor = 0;
  while (cursor < bytes.length) {
    const tag = decodeVarint(bytes, cursor, path);
    cursor = tag.next;
    const number = Number(tag.value >> 3n);
    const wireType = Number(tag.value & 7n);
    if (number <= 0) throw new ConfigurationError(`${path} contains an invalid protobuf field number`);
    if (wireType === 0) {
      const decoded = decodeVarint(bytes, cursor, path);
      cursor = decoded.next;
      fields.push({ number, wireType, integer: decoded.value });
    } else if (wireType === 2) {
      const length = decodeVarint(bytes, cursor, path);
      cursor = length.next;
      if (length.value > BigInt(bytes.length - cursor)) throw new ConfigurationError(`${path} contains a truncated protobuf field`);
      const end = cursor + Number(length.value);
      fields.push({ number, wireType, bytes: bytes.subarray(cursor, end) });
      cursor = end;
    } else if (wireType === 1) {
      if (bytes.length - cursor < 8) throw new ConfigurationError(`${path} contains a truncated fixed64 field`);
      cursor += 8;
    } else if (wireType === 5) {
      if (bytes.length - cursor < 4) throw new ConfigurationError(`${path} contains a truncated fixed32 field`);
      cursor += 4;
    } else {
      throw new ConfigurationError(`${path} contains an unsupported protobuf wire type`);
    }
  }
  return fields;
}

function bytesField(fields: readonly WireField[], number: number, path: string): Buffer | undefined {
  const field = fields.filter((candidate) => candidate.number === number).at(-1);
  if (field === undefined) return undefined;
  if (field.wireType !== 2 || field.bytes === undefined) throw new ConfigurationError(`${path} must be a length-delimited protobuf field`);
  return field.bytes;
}

function varintField(fields: readonly WireField[], number: number, path: string, fallback = 0): number {
  const field = fields.filter((candidate) => candidate.number === number).at(-1);
  if (field === undefined) return fallback;
  if (field.wireType !== 0 || field.integer === undefined) throw new ConfigurationError(`${path} must be a protobuf varint`);
  return Number(field.integer);
}

function stringField(fields: readonly WireField[], number: number, path: string, fallback = ''): string {
  const value = bytesField(fields, number, path);
  if (value === undefined) return fallback;
  return decodeUtf8(value, path);
}

function decodeUtf8(value: Buffer, path: string): string {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(value);
  } catch {
    throw new ConfigurationError(`${path} must contain valid UTF-8`);
  }
}

function parseQueryParameter(bytes: Buffer, path: string): { key: string; value: string } {
  const fields = decodeFields(bytes, path);
  const key = stringField(fields, 1, `${path}.key`);
  if (key === '') throw new ConfigurationError(`${path}.key is required`);
  return { key, value: stringField(fields, 2, `${path}.value`) };
}

function parseHeaderValueOption(bytes: Buffer, path: string, useAppendAction = false): ExtAuthzResponseHeader {
  const fields = decodeFields(bytes, path);
  const headerBytes = bytesField(fields, 1, `${path}.header`);
  if (headerBytes === undefined) throw new ConfigurationError(`${path}.header is required`);
  const headerFields = decodeFields(headerBytes, `${path}.header`);
  const key = stringField(headerFields, 1, `${path}.header.key`).toLowerCase();
  const valueBytes = bytesField(headerFields, 3, `${path}.header.raw_value`);
  const value = valueBytes === undefined
    ? stringField(headerFields, 2, `${path}.header.value`)
    : valueBytes.toString('latin1');
  const appendBytes = bytesField(fields, 2, `${path}.append`);
  const append = appendBytes === undefined
    ? false
    : varintField(decodeFields(appendBytes, `${path}.append`), 1, `${path}.append.value`, 0) !== 0;
  const appendAction = appendBytes !== undefined
    ? append
      ? 'APPEND_IF_EXISTS_OR_ADD'
      : 'OVERWRITE_IF_EXISTS_OR_ADD'
    : useAppendAction
      ? (['APPEND_IF_EXISTS_OR_ADD', 'ADD_IF_ABSENT', 'OVERWRITE_IF_EXISTS_OR_ADD', 'OVERWRITE_IF_EXISTS'] as const)[
        varintField(fields, 3, `${path}.append_action`, 0)
      ]
      : undefined;
  if (appendAction === undefined && useAppendAction) {
    throw new ConfigurationError(`${path}.append_action is not a supported header append action`);
  }
  return { key, value, append, ...(appendAction === undefined ? {} : { appendAction }) };
}

function repeatedBytes(fields: readonly WireField[], number: number, path: string): Buffer[] {
  return fields.filter((candidate) => candidate.number === number).map((field) => {
    if (field.wireType !== 2 || field.bytes === undefined) throw new ConfigurationError(`${path} must contain length-delimited protobuf fields`);
    return field.bytes;
  });
}

function parseHttpStatus(bytes: Buffer | undefined, path: string, fallback: number): number {
  if (bytes === undefined) return fallback;
  const status = varintField(decodeFields(bytes, path), 1, `${path}.code`, fallback);
  if (status !== 0 && (status < 100 || status > 599)) {
    throw new ConfigurationError(`${path}.code must be an HTTP status from 100 through 599`);
  }
  return status;
}

function parseGrpcFrame(bytes: Buffer): Buffer {
  if (bytes.length < 5) throw new ConfigurationError('ext_authz gRPC response has a truncated message frame');
  if (bytes[0] !== 0) throw new ConfigurationError('ext_authz gRPC response uses compressed messages');
  const length = bytes.readUInt32BE(1);
  if (length !== bytes.length - 5) throw new ConfigurationError('ext_authz gRPC response must contain exactly one message frame');
  return bytes.subarray(5);
}

export function decodeExtAuthzCheckResponse(framedBytes: Buffer): ExtAuthzCheckResponse {
  const response = decodeFields(parseGrpcFrame(framedBytes), 'ext_authz CheckResponse');
  const statusBytes = bytesField(response, 1, 'ext_authz CheckResponse.status');
  if (statusBytes === undefined) throw new ConfigurationError('ext_authz CheckResponse.status is required');
  const grpcStatusFields = decodeFields(statusBytes, 'ext_authz CheckResponse.status');
  const statusCode = varintField(grpcStatusFields, 1, 'ext_authz CheckResponse.status.code', 2);
  const deniedBytes = bytesField(response, 2, 'ext_authz CheckResponse.denied_response');
  const allowedBytes = bytesField(response, 3, 'ext_authz CheckResponse.ok_response');
  const errorBytes = bytesField(response, 5, 'ext_authz CheckResponse.error_response');
  const outerMetadataBytes = bytesField(response, 4, 'ext_authz dynamic metadata');
  if ([deniedBytes, allowedBytes, errorBytes].filter((entry) => entry !== undefined).length > 1) {
    throw new ConfigurationError('ext_authz CheckResponse contains multiple HTTP response variants');
  }
  if (statusCode === 0) {
    const headers: ExtAuthzResponseHeader[] = [];
    const headersToRemove: string[] = [];
    const responseHeaders: ExtAuthzResponseHeader[] = [];
    const queryParametersToSet: Array<{ key: string; value: string }> = [];
    const queryParametersToRemove: string[] = [];
    let dynamicMetadataBytes = outerMetadataBytes;
    if (allowedBytes !== undefined) {
      const fields = decodeFields(allowedBytes, 'ext_authz CheckResponse.ok_response');
      headers.push(...repeatedBytes(fields, 2, 'ext_authz allowed headers')
        .map((header, index) => parseHeaderValueOption(header, `ext_authz allowed headers[${index}]`)));
      headersToRemove.push(...repeatedBytes(fields, 5, 'ext_authz headers to remove').map((header) => header.toString('utf8')));
      responseHeaders.push(...repeatedBytes(fields, 6, 'ext_authz success response headers')
        .map((header, index) => parseHeaderValueOption(header, `ext_authz success response headers[${index}]`, true)));
      queryParametersToSet.push(...repeatedBytes(fields, 7, 'ext_authz query parameters to set')
        .map((parameter, index) => parseQueryParameter(parameter, `ext_authz query parameters to set[${index}]`)));
      queryParametersToRemove.push(...repeatedBytes(fields, 8, 'ext_authz query parameters to remove')
        .map((parameter, index) => decodeUtf8(parameter, `ext_authz query parameters to remove[${index}]`)));
      dynamicMetadataBytes = bytesField(fields, 3, 'ext_authz allowed dynamic metadata') ?? dynamicMetadataBytes;
    }
    return {
      allowed: true,
      error: false,
      status: 200,
      body: Buffer.alloc(0),
      headers,
      headersToRemove,
      responseHeaders,
      queryParametersToSet,
      queryParametersToRemove,
      ...(dynamicMetadataBytes === undefined ? {} : { dynamicMetadata: decodeStruct(dynamicMetadataBytes, 'ext_authz dynamic metadata') }),
    };
  }
  if (errorBytes !== undefined) {
    const fields = decodeFields(errorBytes, 'ext_authz CheckResponse.error_response');
    return {
      allowed: false,
      error: true,
      status: parseHttpStatus(bytesField(fields, 1, 'ext_authz error status'), 'ext_authz error status', 0),
      body: Buffer.from(stringField(fields, 3, 'ext_authz error body')),
      headers: repeatedBytes(fields, 2, 'ext_authz error headers').map((header, index) => parseHeaderValueOption(header, `ext_authz error headers[${index}]`)),
      headersToRemove: [],
      responseHeaders: [],
      queryParametersToSet: [],
      queryParametersToRemove: [],
      ...(outerMetadataBytes === undefined ? {} : { dynamicMetadata: decodeStruct(outerMetadataBytes, 'ext_authz dynamic metadata') }),
    };
  }
  if (deniedBytes !== undefined) {
    const fields = decodeFields(deniedBytes, 'ext_authz CheckResponse.denied_response');
    return {
      allowed: false,
      error: false,
      status: parseHttpStatus(bytesField(fields, 1, 'ext_authz denied status'), 'ext_authz denied status', 403),
      body: Buffer.from(stringField(fields, 3, 'ext_authz denied body')),
      headers: repeatedBytes(fields, 2, 'ext_authz denied headers').map((header, index) => parseHeaderValueOption(header, `ext_authz denied headers[${index}]`)),
      headersToRemove: [],
      responseHeaders: [],
      queryParametersToSet: [],
      queryParametersToRemove: [],
      ...(outerMetadataBytes === undefined ? {} : { dynamicMetadata: decodeStruct(outerMetadataBytes, 'ext_authz dynamic metadata') }),
    };
  }
  return {
    allowed: false,
    error: false,
    status: 403,
    body: Buffer.alloc(0),
    headers: [],
    headersToRemove: [],
    responseHeaders: [],
    queryParametersToSet: [],
    queryParametersToRemove: [],
    ...(outerMetadataBytes === undefined ? {} : { dynamicMetadata: decodeStruct(outerMetadataBytes, 'ext_authz dynamic metadata') }),
  };
}

function decodeStruct(bytes: Buffer, path: string): Record<string, unknown> {
  const value: Record<string, unknown> = {};
  for (const [index, entryBytes] of repeatedBytes(decodeFields(bytes, path), 1, path).entries()) {
    const entryPath = `${path}.fields[${index}]`;
    const fields = decodeFields(entryBytes, entryPath);
    const key = stringField(fields, 1, `${entryPath}.key`);
    const valueBytes = bytesField(fields, 2, `${entryPath}.value`);
    if (valueBytes === undefined) continue;
    value[key] = decodeProtobufValue(valueBytes);
  }
  return value;
}
