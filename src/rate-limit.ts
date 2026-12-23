import { ConfigurationError } from './error-definitions.js';
import { decodeProtobufValue, encodeGrpcFrame } from './xds.js';

export interface RateLimitRequestDescriptor {
  entries: ReadonlyArray<{ key: string; value: string }>;
  limit?: {
    requestsPerUnit: number;
    unit: 'UNKNOWN' | 'SECOND' | 'MINUTE' | 'HOUR' | 'DAY' | 'MONTH' | 'YEAR';
    unitMultiplier?: number;
  };
  hitsAddend?: number;
  isNegativeHits?: boolean;
}

export interface RateLimitServiceHeader {
  key: string;
  value: string;
}

export interface RateLimitDescriptorStatus {
  code: 'UNKNOWN' | 'OK' | 'OVER_LIMIT';
  currentLimit?: {
    requestsPerUnit: number;
    unit: 'SECOND' | 'MINUTE' | 'HOUR' | 'DAY' | 'WEEK' | 'MONTH' | 'YEAR' | 'UNKNOWN';
    name?: string;
    unitMultiplier: number;
  };
  limitRemaining?: number;
  durationUntilResetMs?: number;
}

export interface RateLimitServiceResponse {
  overallCode: 'UNKNOWN' | 'OK' | 'OVER_LIMIT';
  statuses: RateLimitDescriptorStatus[];
  responseHeadersToAdd: RateLimitServiceHeader[];
  requestHeadersToAdd: RateLimitServiceHeader[];
  rawBody: Buffer;
  dynamicMetadata?: Record<string, unknown>;
}

interface ProtobufField {
  number: number;
  wireType: number;
  value?: bigint;
  bytes?: Buffer;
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

function encodeDescriptor(descriptor: RateLimitRequestDescriptor): Buffer {
  const entries = descriptor.entries.map((entry) => encodeBytesField(1, Buffer.concat([
    encodeStringField(1, entry.key),
    encodeStringField(2, entry.value),
  ])));
  const fields = [...entries];
  if (descriptor.limit !== undefined) {
    const units = ['UNKNOWN', 'SECOND', 'MINUTE', 'HOUR', 'DAY', 'MONTH', 'YEAR'] as const;
    const limitFields = [
      encodeVarintField(1, descriptor.limit.requestsPerUnit),
      encodeVarintField(2, units.indexOf(descriptor.limit.unit)),
    ];
    if (descriptor.limit.unitMultiplier !== undefined && descriptor.limit.unitMultiplier !== 1) {
      limitFields.push(encodeBytesField(3, encodeVarintField(1, descriptor.limit.unitMultiplier)));
    }
    fields.push(encodeBytesField(2, Buffer.concat(limitFields)));
  }
  if (descriptor.hitsAddend !== undefined) {
    fields.push(encodeBytesField(3, encodeVarintField(1, descriptor.hitsAddend)));
  }
  if (descriptor.isNegativeHits === true) fields.push(encodeVarintField(4, 1));
  return Buffer.concat(fields);
}

export function encodeRateLimitRequest(
  domain: string,
  descriptors: ReadonlyArray<RateLimitRequestDescriptor>,
  hitsAddend?: number,
): Buffer {
  const fields = [encodeStringField(1, domain)];
  fields.push(...descriptors.map((descriptor) => encodeBytesField(2, encodeDescriptor(descriptor))));
  if (hitsAddend !== undefined && hitsAddend > 0) fields.push(encodeVarintField(3, hitsAddend));
  return encodeGrpcFrame(Buffer.concat(fields));
}

function readVarint(bytes: Buffer, offset: number, path: string): { value: bigint; offset: number } {
  let value = 0n;
  let shift = 0n;
  while (offset < bytes.length && shift <= 63n) {
    const byte = bytes[offset++]!;
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value, offset };
    shift += 7n;
  }
  throw new ConfigurationError(`${path} contains a truncated or oversized protobuf varint`);
}

function readFields(bytes: Buffer, path: string): ProtobufField[] {
  const fields: ProtobufField[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const tag = readVarint(bytes, offset, path);
    offset = tag.offset;
    const number = Number(tag.value >> 3n);
    const wireType = Number(tag.value & 7n);
    if (number === 0) throw new ConfigurationError(`${path} contains an invalid protobuf field number`);
    if (wireType === 0) {
      const value = readVarint(bytes, offset, path);
      offset = value.offset;
      fields.push({ number, wireType, value: value.value });
    } else if (wireType === 1) {
      if (offset + 8 > bytes.length) throw new ConfigurationError(`${path} contains a truncated fixed64 field`);
      fields.push({ number, wireType, bytes: bytes.subarray(offset, offset + 8) });
      offset += 8;
    } else if (wireType === 2) {
      const length = readVarint(bytes, offset, path);
      offset = length.offset;
      if (length.value > BigInt(bytes.length - offset)) {
        throw new ConfigurationError(`${path} contains a truncated length-delimited field`);
      }
      const end = offset + Number(length.value);
      fields.push({ number, wireType, bytes: bytes.subarray(offset, end) });
      offset = end;
    } else if (wireType === 5) {
      if (offset + 4 > bytes.length) throw new ConfigurationError(`${path} contains a truncated fixed32 field`);
      fields.push({ number, wireType, bytes: bytes.subarray(offset, offset + 4) });
      offset += 4;
    } else {
      throw new ConfigurationError(`${path} contains unsupported protobuf wire type ${wireType}`);
    }
  }
  return fields;
}

function stringField(fields: ProtobufField[], number: number): string | undefined {
  const field = fields.filter((entry) => entry.number === number).at(-1);
  if (field === undefined) return undefined;
  if (field.wireType !== 2 || field.bytes === undefined) {
    throw new ConfigurationError(`rate limit response field ${number} must be length-delimited`);
  }
  const value = field.bytes.toString('utf8');
  if (!Buffer.from(value, 'utf8').equals(field.bytes)) {
    throw new ConfigurationError(`rate limit response field ${number} contains invalid UTF-8`);
  }
  return value;
}

function bytesField(fields: ProtobufField[], number: number): Buffer | undefined {
  const field = fields.filter((entry) => entry.number === number).at(-1);
  if (field === undefined) return undefined;
  if (field.wireType !== 2 || field.bytes === undefined) {
    throw new ConfigurationError(`rate limit response field ${number} must be length-delimited`);
  }
  return field.bytes;
}

function uintField(fields: ProtobufField[], number: number): number | undefined {
  const field = fields.filter((entry) => entry.number === number).at(-1);
  if (field === undefined) return undefined;
  if (field.wireType !== 0 || field.value === undefined || field.value > 0xffff_ffffn) {
    throw new ConfigurationError(`rate limit response field ${number} must be a uint32`);
  }
  return Number(field.value);
}

function enumName(value: number | undefined): RateLimitDescriptorStatus['code'] {
  switch (value ?? 0) {
    case 1: return 'OK';
    case 2: return 'OVER_LIMIT';
    default: return 'UNKNOWN';
  }
}

function decodeHeader(bytes: Buffer): RateLimitServiceHeader {
  const fields = readFields(bytes, 'RateLimitResponse.header');
  const key = stringField(fields, 1) ?? '';
  const value = stringField(fields, 2) ?? '';
  if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(key)) {
    throw new ConfigurationError('rate limit service response contains an invalid HTTP header name');
  }
  if (/[\x00-\x08\x0a-\x1f\x7f]/.test(value)) {
    throw new ConfigurationError(`rate limit service response header ${JSON.stringify(key)} contains an invalid HTTP header value`);
  }
  return {
    key,
    value,
  };
}

function decodeDurationMs(bytes: Buffer): number {
  const fields = readFields(bytes, 'RateLimitResponse.DescriptorStatus.duration_until_reset');
  const secondsValue = fields.filter((field) => field.number === 1 && field.wireType === 0).at(-1)?.value ?? 0n;
  const nanosValue = fields.filter((field) => field.number === 2 && field.wireType === 0).at(-1)?.value ?? 0n;
  if (secondsValue > BigInt(Number.MAX_SAFE_INTEGER) || nanosValue > 999_999_999n) {
    throw new ConfigurationError('rate limit response duration exceeds the supported range');
  }
  return Number(secondsValue) * 1_000 + Number(nanosValue) / 1_000_000;
}

const rateLimitUnits = ['UNKNOWN', 'SECOND', 'MINUTE', 'HOUR', 'DAY', 'MONTH', 'YEAR', 'WEEK'] as const;

function decodeCurrentLimit(bytes: Buffer): NonNullable<RateLimitDescriptorStatus['currentLimit']> {
  const fields = readFields(bytes, 'RateLimitResponse.DescriptorStatus.current_limit');
  const unitValue = uintField(fields, 2) ?? 0;
  const unit = rateLimitUnits[unitValue] ?? 'UNKNOWN';
  const multiplierBytes = bytesField(fields, 4);
  const unitMultiplier = multiplierBytes === undefined
    ? 1
    : uintField(readFields(multiplierBytes, 'RateLimitResponse.RateLimit.unit_multiplier'), 1) ?? 1;
  return {
    requestsPerUnit: uintField(fields, 1) ?? 0,
    unit,
    ...(stringField(fields, 3) === undefined ? {} : { name: stringField(fields, 3)! }),
    unitMultiplier,
  };
}

function decodeDescriptorStatus(bytes: Buffer): RateLimitDescriptorStatus {
  const fields = readFields(bytes, 'RateLimitResponse.DescriptorStatus');
  const code = enumName(uintField(fields, 1));
  const currentLimitBytes = bytesField(fields, 2);
  const durationBytes = bytesField(fields, 4);
  const limitRemaining = uintField(fields, 3);
  return {
    code,
    ...(currentLimitBytes === undefined ? {} : { currentLimit: decodeCurrentLimit(currentLimitBytes) }),
    ...(limitRemaining === undefined ? {} : { limitRemaining }),
    ...(durationBytes === undefined ? {} : { durationUntilResetMs: decodeDurationMs(durationBytes) }),
  };
}

function decodeStruct(bytes: Buffer): Record<string, unknown> {
  const fields: Record<string, unknown> = {};
  for (const field of readFields(bytes, 'RateLimitResponse.dynamic_metadata')) {
    if (field.number !== 1) continue;
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError('rate limit response dynamic metadata entry must be length-delimited');
    }
    const entry = readFields(field.bytes, 'RateLimitResponse.dynamic_metadata.entry');
    const key = stringField(entry, 1);
    const value = bytesField(entry, 2);
    if (key !== undefined && value !== undefined) fields[key] = decodeProtobufValue(value);
  }
  return fields;
}

export function decodeRateLimitResponse(bytes: Buffer): RateLimitServiceResponse {
  const fields = readFields(bytes, 'RateLimitResponse');
  const overallCode = enumName(uintField(fields, 1));
  const statuses = fields.filter((field) => field.number === 2).map((field) => {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError('rate limit response statuses must be length-delimited');
    }
    return decodeDescriptorStatus(field.bytes);
  });
  const responseHeadersToAdd = fields.filter((field) => field.number === 3).map((field) => {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError('rate limit response response_headers_to_add must be length-delimited');
    }
    return decodeHeader(field.bytes);
  });
  const requestHeadersToAdd = fields.filter((field) => field.number === 4).map((field) => {
    if (field.wireType !== 2 || field.bytes === undefined) {
      throw new ConfigurationError('rate limit response request_headers_to_add must be length-delimited');
    }
    return decodeHeader(field.bytes);
  });
  const body = bytesField(fields, 5);
  const metadata = bytesField(fields, 6);
  return {
    overallCode,
    statuses,
    responseHeadersToAdd,
    requestHeadersToAdd,
    rawBody: body ?? Buffer.alloc(0),
    ...(metadata === undefined ? {} : { dynamicMetadata: decodeStruct(metadata) }),
  };
}

export function decodeRateLimitGrpcResponse(framedBytes: Buffer, maximumMessageBytes?: number): RateLimitServiceResponse {
  if (framedBytes.length < 5) throw new ConfigurationError('rate limit gRPC response has an incomplete message frame');
  if (framedBytes[0] !== 0) throw new ConfigurationError('rate limit gRPC response uses unsupported message compression');
  const messageLength = framedBytes.readUInt32BE(1);
  if (messageLength !== framedBytes.length - 5) {
    throw new ConfigurationError('rate limit gRPC response must contain exactly one complete message frame');
  }
  if (maximumMessageBytes !== undefined && maximumMessageBytes > 0 && messageLength > maximumMessageBytes) {
    throw new ConfigurationError(`rate limit gRPC response exceeds max_receive_message_length (${maximumMessageBytes} bytes)`);
  }
  return decodeRateLimitResponse(framedBytes.subarray(5));
}

