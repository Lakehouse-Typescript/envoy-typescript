import { envoyFieldError } from '../proto-fields.js';
import { ConfigurationError } from '../error-definitions.js';
import type { RuntimeFractionConfig } from '../config.js';

export type JsonObject = Record<string, unknown>;

export function object(value: unknown, path: string): JsonObject {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ConfigurationError(`${path} must be an object`);
  }
  return value as JsonObject;
}

export function array(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) {
    throw new ConfigurationError(`${path} must be an array`);
  }
  return value;
}

export function field(value: JsonObject, snakeName: string): unknown {
  const camelName = snakeName.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase());
  return value[snakeName] ?? value[camelName];
}

export function hasConfiguredValue(value: unknown): boolean {
  if (value === undefined || value === null || value === false || value === 0 || value === '') return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'object') return Object.keys(value).length > 0;
  return true;
}

export function rejectPresentFields(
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

export function rejectConfiguredFields(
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

export function validateProtoFields(value: JsonObject, path: string, schema: Parameters<typeof envoyFieldError>[2]): void {
  const error = envoyFieldError(value, path, schema);
  if (error !== undefined) throw new ConfigurationError(error);
}

export function oneof(value: JsonObject, path: string, fields: string[]): string {
  const selected = fields.filter((name) => field(value, name) !== undefined);
  if (selected.length !== 1) {
    throw new ConfigurationError(`${path} requires exactly one of ${fields.join(', ')}`);
  }
  return selected[0];
}

export function requiredString(value: unknown, path: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new ConfigurationError(`${path} must be a non-empty string`);
  }
  return value;
}

export function stringValue(value: unknown, path: string): string {
  if (typeof value !== 'string') throw new ConfigurationError(`${path} must be a string`);
  return value;
}

export function finiteNumber(value: unknown, path: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new ConfigurationError(`${path} must be a finite number`);
  }
  return value;
}

export function normalizeJsonValue(value: unknown, path: string): unknown {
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

export function booleanValue(value: unknown, path: string, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') throw new ConfigurationError(`${path} must be a boolean`);
  return value;
}

export function decodeBase64(value: unknown, path: string): Buffer {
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

export function optionalString(value: unknown, path: string, fallback: string): string {
  return value === undefined ? fallback : requiredString(value, path);
}

export function integer(value: unknown, path: string, minimum: number, maximum: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minimum || value > maximum) {
    throw new ConfigurationError(`${path} must be an integer from ${minimum} through ${maximum}`);
  }
  return value;
}

export function uintValue(value: unknown, path: string, maximum: number): number {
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

export function int64String(value: unknown, path: string): string {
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

export function parseBooleanWrapper(value: unknown, path: string): boolean {
  if (typeof value === 'boolean') return value;
  const wrapper = object(value, path);
  validateProtoFields(wrapper, path, 'boolValue');
  return booleanValue(field(wrapper, 'value'), `${path}.value`, false);
}

export function parseRuntimeFraction(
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

export function validateHttpHeaderValue(value: string, path: string): void {
  if (/[^	\x20-\x7E\x80-\xFF]/.test(value) || Buffer.byteLength(value, 'latin1') > 16_384) {
    throw new ConfigurationError(`${path} must be a valid HTTP header value of at most 16384 bytes`);
  }
}

export function parseRuntimeFeatureFlag(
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

export function parseUInt32Wrapper(value: unknown, path: string): number {
  if (typeof value === 'number' || typeof value === 'string') {
    return uintValue(value, path, 4_294_967_295);
  }
  const wrapper = object(value, path);
  validateProtoFields(wrapper, path, 'uint32Value');
  return uintValue(field(wrapper, 'value') ?? 0, `${path}.value`, 4_294_967_295);
}

export function parseUInt64Wrapper(value: unknown, path: string): string {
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

export function parseDuration(value: unknown, path: string, fallbackMs: number): number {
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

export function parseDurationWholeSeconds(value: unknown, path: string, fallbackSeconds: number): number {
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
