import { ConfigurationError } from './config.js';

const protobufUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export interface OrcaLoadReport {
  cpuUtilization: number;
  memUtilization: number;
  rps: bigint;
  requestCost: Record<string, number>;
  utilization: Record<string, number>;
  rpsFractional: number;
  eps: number;
  namedMetrics: Record<string, number>;
  applicationUtilization: number;
}

interface WireField {
  number: number;
  wireType: number;
  value?: bigint;
  bytes?: Buffer;
}

interface ParsedTag {
  number: number;
  wireType: number;
  nextOffset: number;
}

const maximumUint64 = (1n << 64n) - 1n;
const maximumUint32 = 0xffff_ffff;

function decodeVarint(bytes: Buffer, offset: number, path: string): { value: bigint; nextOffset: number } {
  let value = 0n;
  let cursor = offset;
  for (let index = 0; index < 10; index += 1) {
    if (cursor >= bytes.length) throw new ConfigurationError(path + ' contains a truncated protobuf varint');
    const byte = bytes[cursor]!;
    cursor += 1;
    if (index === 9 && byte > 1) throw new ConfigurationError(path + ' contains an oversized protobuf varint');
    value |= BigInt(byte & 0x7f) << BigInt(index * 7);
    if ((byte & 0x80) === 0) return { value, nextOffset: cursor };
  }
  throw new ConfigurationError(path + ' contains an oversized protobuf varint');
}

function decodeTag(bytes: Buffer, offset: number, path: string): ParsedTag {
  const tag = decodeVarint(bytes, offset, path);
  const number = Number(tag.value >> 3n);
  const wireType = Number(tag.value & 7n);
  if (!Number.isSafeInteger(number) || number < 1 || number > 0x1fff_ffff) {
    throw new ConfigurationError(path + ' contains an invalid protobuf field number');
  }
  if (wireType === 6 || wireType === 7) throw new ConfigurationError(path + ' contains an invalid protobuf wire type');
  return { number, wireType, nextOffset: tag.nextOffset };
}

function skipField(bytes: Buffer, offset: number, number: number, wireType: number, path: string): number {
  if (wireType === 0) return decodeVarint(bytes, offset, path).nextOffset;
  if (wireType === 1 || wireType === 5) {
    const length = wireType === 1 ? 8 : 4;
    if (offset + length > bytes.length) throw new ConfigurationError(path + ' contains a truncated fixed-width field');
    return offset + length;
  }
  if (wireType === 2) {
    const length = decodeVarint(bytes, offset, path);
    if (length.value > BigInt(bytes.length - length.nextOffset)) {
      throw new ConfigurationError(path + ' contains a truncated length-delimited field');
    }
    return length.nextOffset + Number(length.value);
  }
  if (wireType === 3) {
    let cursor = offset;
    while (cursor < bytes.length) {
      const tag = decodeTag(bytes, cursor, path);
      cursor = tag.nextOffset;
      if (tag.wireType === 4) {
        if (tag.number !== number) throw new ConfigurationError(path + ' contains a mismatched protobuf end-group field');
        return cursor;
      }
      cursor = skipField(bytes, cursor, tag.number, tag.wireType, path);
    }
    throw new ConfigurationError(path + ' contains an unterminated protobuf group');
  }
  if (wireType === 4) throw new ConfigurationError(path + ' contains an unexpected protobuf end-group field');
  throw new ConfigurationError(path + ' contains an unsupported protobuf wire type');
}

function decodeFields(bytes: Buffer, path: string): WireField[] {
  const fields: WireField[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const tag = decodeTag(bytes, offset, path);
    offset = tag.nextOffset;
    if (tag.wireType === 0) {
      const decoded = decodeVarint(bytes, offset, path);
      fields.push({ number: tag.number, wireType: tag.wireType, value: decoded.value });
      offset = decoded.nextOffset;
    } else if (tag.wireType === 1 || tag.wireType === 5) {
      const length = tag.wireType === 1 ? 8 : 4;
      if (offset + length > bytes.length) throw new ConfigurationError(path + ' contains a truncated fixed-width field');
      fields.push({ number: tag.number, wireType: tag.wireType, bytes: bytes.subarray(offset, offset + length) });
      offset += length;
    } else if (tag.wireType === 2) {
      const length = decodeVarint(bytes, offset, path);
      offset = length.nextOffset;
      if (length.value > BigInt(bytes.length - offset)) {
        throw new ConfigurationError(path + ' contains a truncated length-delimited field');
      }
      const end = offset + Number(length.value);
      fields.push({ number: tag.number, wireType: tag.wireType, bytes: bytes.subarray(offset, end) });
      offset = end;
    } else {
      offset = skipField(bytes, offset, tag.number, tag.wireType, path);
    }
  }
  return fields;
}

function lastField(fields: readonly WireField[], number: number, wireType: number): WireField | undefined {
  return fields.filter((field) => field.number === number && field.wireType === wireType).at(-1);
}

function doubleField(fields: readonly WireField[], number: number, path: string): number {
  const field = lastField(fields, number, 1);
  if (field?.bytes === undefined) return 0;
  if (field.bytes.length !== 8) throw new ConfigurationError(path + ' must be a fixed64 protobuf field');
  return field.bytes.readDoubleLE(0);
}

function stringField(fields: readonly WireField[], number: number, path: string): string {
  const field = lastField(fields, number, 2);
  if (field?.bytes === undefined) return '';
  try {
    return protobufUtf8.decode(field.bytes);
  } catch {
    throw new ConfigurationError(path + ' must contain valid UTF-8');
  }
}

function decodeMetricMapEntry(bytes: Buffer, path: string): { key: string; value: number } {
  const fields = decodeFields(bytes, path);
  return {
    key: stringField(fields, 1, path + '.key'),
    value: doubleField(fields, 2, path + '.value'),
  };
}

function setMetricMap(target: Record<string, number>, key: string, value: number): void {
  Object.defineProperty(target, key, { value, writable: true, enumerable: true, configurable: true });
}

export function decodeOrcaLoadReport(bytes: Buffer | Uint8Array): OrcaLoadReport {
  const fields = decodeFields(Buffer.from(bytes), 'OrcaLoadReport');
  const requestCost: Record<string, number> = Object.create(null) as Record<string, number>;
  const utilization: Record<string, number> = Object.create(null) as Record<string, number>;
  const namedMetrics: Record<string, number> = Object.create(null) as Record<string, number>;
  for (const field of fields) {
    if (field.wireType !== 2 || field.bytes === undefined) continue;
    const target = field.number === 4 ? requestCost : field.number === 5 ? utilization : field.number === 8 ? namedMetrics : undefined;
    if (target === undefined) continue;
    const entry = decodeMetricMapEntry(field.bytes, 'OrcaLoadReport.map');
    setMetricMap(target, entry.key, entry.value);
  }
  const rpsField = lastField(fields, 3, 0);
  const rps = rpsField?.value ?? 0n;
  if (rps > maximumUint64) throw new ConfigurationError('OrcaLoadReport.rps exceeds the uint64 range');
  return {
    cpuUtilization: doubleField(fields, 1, 'OrcaLoadReport.cpu_utilization'),
    memUtilization: doubleField(fields, 2, 'OrcaLoadReport.mem_utilization'),
    rps,
    requestCost,
    utilization,
    rpsFractional: doubleField(fields, 6, 'OrcaLoadReport.rps_fractional'),
    eps: doubleField(fields, 7, 'OrcaLoadReport.eps'),
    namedMetrics,
    applicationUtilization: doubleField(fields, 9, 'OrcaLoadReport.application_utilization'),
  };
}

function decodeBase64Header(value: string, path: string): Buffer {
  const unpadded = value.replace(/=+$/, '');
  const paddingLength = value.length - unpadded.length;
  const remainder = unpadded.length % 4;
  const validPadding = paddingLength === 0
    || (paddingLength === 1 && remainder === 3)
    || (paddingLength === 2 && remainder === 2);
  if (value.length === 0 || !/^[A-Za-z0-9+/]*$/.test(unpadded) || paddingLength > 2
    || !validPadding || remainder === 1 || (paddingLength > 0 && value.length % 4 !== 0)) {
    throw new ConfigurationError(path + ' must contain padded or unpadded base64');
  }
  return Buffer.from(unpadded, 'base64');
}

export function decodeOrcaLoadReportBase64(value: string): OrcaLoadReport {
  return decodeOrcaLoadReport(decodeBase64Header(value, 'ORCA binary header'));
}

function emptyReport(): OrcaLoadReport {
  return {
    cpuUtilization: 0,
    memUtilization: 0,
    rps: 0n,
    requestCost: Object.create(null) as Record<string, number>,
    utilization: Object.create(null) as Record<string, number>,
    rpsFractional: 0,
    eps: 0,
    namedMetrics: Object.create(null) as Record<string, number>,
    applicationUtilization: 0,
  };
}

function firstHeaderValue(value: unknown, path: string): string | Buffer | undefined {
  const first = Array.isArray(value) ? value[0] : value;
  if (first === undefined) return undefined;
  if (typeof first === 'string' || Buffer.isBuffer(first)) return first;
  throw new ConfigurationError(path + ' must be a string or byte buffer');
}

function findHeader(headers: Readonly<Record<string, unknown>>, name: string): string | Buffer | undefined {
  const entry = Object.entries(headers).find(([key]) => key.toLowerCase() === name);
  return entry === undefined ? undefined : firstHeaderValue(entry[1], name);
}

function headerText(value: string | Buffer): string {
  return Buffer.isBuffer(value) ? value.toString('latin1') : value;
}

function parseNativeMetric(report: OrcaLoadReport, name: string, valueText: string): void {
  const metricValue = Number(valueText);
  if (!/^[+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(valueText)
    || !Number.isFinite(metricValue) || metricValue < 0) {
    throw new ConfigurationError('ORCA native-text metric values must be finite and non-negative');
  }
  if (name === 'cpu_utilization') report.cpuUtilization = metricValue;
  else if (name === 'mem_utilization') report.memUtilization = metricValue;
  else if (name === 'application_utilization') report.applicationUtilization = metricValue;
  else if (name === 'eps') report.eps = metricValue;
  else if (name === 'rps_fractional') report.rpsFractional = metricValue;
  else if (name.startsWith('utilization.') && name.length > 'utilization.'.length) {
    setMetricMap(report.utilization, name.slice('utilization.'.length), metricValue);
  } else if (name.startsWith('named_metrics.') && name.length > 'named_metrics.'.length) {
    setMetricMap(report.namedMetrics, name.slice('named_metrics.'.length), metricValue);
  } else {
    throw new ConfigurationError('ORCA native-text header contains an unsupported metric name');
  }
}

function parseNativeTextHeader(value: string): OrcaLoadReport {
  const report = emptyReport();
  const seenNames = new Set<string>();
  for (const entry of value.split(',')) {
    const separator = entry.search(/[=:]/);
    if (separator < 0) throw new ConfigurationError('ORCA native-text header entries require a metric name and value');
    const name = entry.slice(0, separator).trim();
    const metricValue = entry.slice(separator + 1).trim();
    if (name === '') throw new ConfigurationError('ORCA native-text metric names must be non-empty');
    if (seenNames.has(name)) throw new ConfigurationError('ORCA native-text header contains a duplicate metric');
    seenNames.add(name);
    parseNativeMetric(report, name, metricValue);
  }
  return report;
}

function jsonField(object: Record<string, unknown>, snakeCase: string): unknown {
  if (Object.hasOwn(object, snakeCase)) return object[snakeCase];
  const camelCase = snakeCase.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase());
  return object[camelCase];
}

function parseJsonNumber(value: unknown, path: string, fallback = 0): number {
  if (value === undefined) return fallback;
  if (typeof value === 'number') return value;
  if (value === 'NaN') return Number.NaN;
  if (value === 'Infinity') return Number.POSITIVE_INFINITY;
  if (value === '-Infinity') return Number.NEGATIVE_INFINITY;
  throw new ConfigurationError(path + ' must be a protobuf JSON double');
}

function parseJsonMap(value: unknown, path: string): Record<string, number> {
  const output: Record<string, number> = Object.create(null) as Record<string, number>;
  if (value === undefined) return output;
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ConfigurationError(path + ' must be a JSON object');
  }
  for (const [key, entry] of Object.entries(value)) setMetricMap(output, key, parseJsonNumber(entry, path + '.' + key));
  return output;
}

function parseJsonRps(value: unknown): bigint {
  if (value === undefined) return 0n;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    const parsed = BigInt(value);
    if (parsed <= maximumUint64) return parsed;
  }
  throw new ConfigurationError('ORCA JSON rps must be an unsigned 64-bit integer');
}

function parseJsonHeader(value: string): OrcaLoadReport {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new ConfigurationError('ORCA JSON header must contain valid JSON');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new ConfigurationError('ORCA JSON header must contain a JSON object');
  }
  const object = parsed as Record<string, unknown>;
  return {
    cpuUtilization: parseJsonNumber(jsonField(object, 'cpu_utilization'), 'ORCA JSON cpu_utilization'),
    memUtilization: parseJsonNumber(jsonField(object, 'mem_utilization'), 'ORCA JSON mem_utilization'),
    rps: parseJsonRps(jsonField(object, 'rps')),
    requestCost: parseJsonMap(jsonField(object, 'request_cost'), 'ORCA JSON request_cost'),
    utilization: parseJsonMap(jsonField(object, 'utilization'), 'ORCA JSON utilization'),
    rpsFractional: parseJsonNumber(jsonField(object, 'rps_fractional'), 'ORCA JSON rps_fractional'),
    eps: parseJsonNumber(jsonField(object, 'eps'), 'ORCA JSON eps'),
    namedMetrics: parseJsonMap(jsonField(object, 'named_metrics'), 'ORCA JSON named_metrics'),
    applicationUtilization: parseJsonNumber(jsonField(object, 'application_utilization'), 'ORCA JSON application_utilization'),
  };
}

export function parseOrcaLoadReportHeaders(headers: Readonly<Record<string, unknown>>): OrcaLoadReport | undefined {
  const binary = findHeader(headers, 'endpoint-load-metrics-bin');
  if (binary !== undefined) {
    return decodeOrcaLoadReportBase64(headerText(binary));
  }
  const value = findHeader(headers, 'endpoint-load-metrics');
  if (value === undefined) return undefined;
  const text = headerText(value);
  if (text.startsWith('BIN ')) return decodeOrcaLoadReportBase64(text.slice(4));
  if (text.startsWith('TEXT ')) return parseNativeTextHeader(text.slice(5));
  if (text.startsWith('JSON ')) return parseJsonHeader(text.slice(5));
  throw new ConfigurationError('ORCA endpoint-load-metrics header must use BIN, TEXT, or JSON format');
}

function metricValues(report: OrcaLoadReport, metricName: string): number[] {
  const scalarMetrics: Record<string, number> = {
    cpu_utilization: report.cpuUtilization,
    mem_utilization: report.memUtilization,
    application_utilization: report.applicationUtilization,
    eps: report.eps,
    rps_fractional: report.rpsFractional,
  };
  const scalar = scalarMetrics[metricName];
  if (scalar !== undefined) return [scalar];
  for (const [prefix, map] of [
    ['named_metrics.', report.namedMetrics],
    ['utilization.', report.utilization],
    ['request_cost.', report.requestCost],
  ] as const) {
    if (!metricName.startsWith(prefix)) continue;
    const key = metricName.slice(prefix.length);
    if (key === '*') return Object.values(map);
    const value = map[key];
    return value === undefined ? [] : [value];
  }
  return [];
}

function maximumConfiguredUtilization(report: OrcaLoadReport, metricNames: readonly string[]): number {
  let maximum = 0;
  for (const metricName of metricNames) {
    for (const value of metricValues(report, metricName)) {
      if (!Number.isNaN(value)) maximum = Math.max(maximum, value);
    }
  }
  return maximum;
}

function preferredOrcaUtilization(
  report: OrcaLoadReport,
  metricNamesForComputingUtilization: readonly string[],
  useNamedMetricsFirst: boolean,
): number {
  const configuredMaximum = maximumConfiguredUtilization(report, metricNamesForComputingUtilization);
  if (useNamedMetricsFirst && configuredMaximum > 0) return configuredMaximum;
  if (report.applicationUtilization > 0) return report.applicationUtilization;
  if (configuredMaximum > 0) return configuredMaximum;
  return report.cpuUtilization;
}

export function calculateOrcaEndpointUtilization(
  report: OrcaLoadReport,
  metricNamesForComputingUtilization: readonly string[] = [],
  useNamedMetricsFirst = true,
): number | undefined {
  const utilization = preferredOrcaUtilization(
    report,
    metricNamesForComputingUtilization,
    useNamedMetricsFirst,
  );
  if (!Number.isFinite(utilization) || utilization <= 0) return undefined;
  return Math.min(1, utilization);
}

export function calculateOrcaEndpointWeight(
  report: OrcaLoadReport,
  metricNamesForComputingUtilization: readonly string[] = [],
  errorUtilizationPenalty = 1,
  useNamedMetricsFirst = true,
): number | undefined {
  if (!Number.isFinite(errorUtilizationPenalty) || errorUtilizationPenalty < 0) {
    throw new ConfigurationError('ORCA error utilization penalty must be finite and non-negative');
  }
  const qps = report.rpsFractional;
  if (!Number.isFinite(qps) || qps <= 0) return undefined;
  let utilization = preferredOrcaUtilization(report, metricNamesForComputingUtilization, useNamedMetricsFirst);
  utilization += errorUtilizationPenalty * report.eps / qps;
  if (Number.isNaN(utilization) || utilization <= 0) return undefined;
  const weight = qps / utilization;
  if (Number.isNaN(weight) || weight < 0) return undefined;
  return Math.trunc(Math.min(maximumUint32, weight));
}
