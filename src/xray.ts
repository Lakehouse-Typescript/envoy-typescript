import { randomBytes } from 'node:crypto';
import type { HttpTraceContext, HttpTraceSpanDetails } from './tracing.js';

const DEFAULT_FIXED_TARGET = 1;
const DEFAULT_RATE = 0.05;

export interface XRaySamplingRule {
  host?: string;
  httpMethod?: string;
  urlPath?: string;
  fixedTarget: number;
  rate: number;
}

export interface XRaySamplingManifest {
  defaultRule: XRaySamplingRule;
  rules: XRaySamplingRule[];
}

export interface ParsedXRayTraceContext {
  traceId: Buffer;
  parentSpanId?: Buffer;
  sampled?: boolean;
}

export interface XRaySegmentOptions {
  segmentName: string;
  origin?: string;
  aws?: Record<string, unknown>;
  forwardedFor?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function parseRule(value: unknown, description: string): XRaySamplingRule {
  if (!isRecord(value)) throw new Error(`${description} must be an object`);
  const fixedTarget = value.fixed_target;
  const rate = value.rate;
  if (typeof fixedTarget !== 'number' || !Number.isInteger(fixedTarget) || fixedTarget < 0 || fixedTarget > 0xffff_ffff) {
    throw new Error(`${description}.fixed_target must be an unsigned 32-bit integer`);
  }
  if (typeof rate !== 'number' || !Number.isFinite(rate) || rate < 0 || rate > 1) {
    throw new Error(`${description}.rate must be between 0 and 1`);
  }
  for (const key of ['host', 'http_method', 'url_path'] as const) {
    if (value[key] !== undefined && typeof value[key] !== 'string') {
      throw new Error(`${description}.${key} must be a string`);
    }
  }
  return {
    ...(typeof value.host === 'string' ? { host: value.host } : {}),
    ...(typeof value.http_method === 'string' ? { httpMethod: value.http_method } : {}),
    ...(typeof value.url_path === 'string' ? { urlPath: value.url_path } : {}),
    fixedTarget,
    rate,
  };
}

export function defaultXRaySamplingManifest(): XRaySamplingManifest {
  return {
    defaultRule: { fixedTarget: DEFAULT_FIXED_TARGET, rate: DEFAULT_RATE },
    rules: [],
  };
}

export function parseXRaySamplingManifest(value: string): XRaySamplingManifest {
  if (value === '') return defaultXRaySamplingManifest();
  let document: unknown;
  try {
    document = JSON.parse(value) as unknown;
  } catch {
    return defaultXRaySamplingManifest();
  }
  if (!isRecord(document) || document.version !== 2) return defaultXRaySamplingManifest();
  try {
    const defaultRule = parseRule(document.default, 'default');
    if (document.rules === undefined) return { defaultRule, rules: [] };
    if (!Array.isArray(document.rules)) return defaultXRaySamplingManifest();
    return {
      defaultRule,
      rules: document.rules.map((rule, index) => parseRule(rule, `rules[${index}]`)),
    };
  } catch {
    return defaultXRaySamplingManifest();
  }
}

function wildcardMatches(pattern: string, value: string): boolean {
  let expression = '^';
  for (const character of pattern) {
    if (character === '*') expression += '.*';
    else if (character === '?') expression += '.';
    else expression += character.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');
  }
  expression += '$';
  return new RegExp(expression, 'u').test(value);
}

export class XRaySamplingStrategy {
  private readonly usedCounts = new Map<XRaySamplingRule, { used: number; resetAt: number }>();

  constructor(private readonly manifest = defaultXRaySamplingManifest()) {}

  shouldSample(host: string, httpMethod: string, urlPath: string, now = performance.now()): boolean {
    const rule = this.manifest.rules.find((candidate) =>
      (candidate.host === undefined || wildcardMatches(candidate.host, host))
      && (candidate.httpMethod === undefined || wildcardMatches(candidate.httpMethod, httpMethod))
      && (candidate.urlPath === undefined || wildcardMatches(candidate.urlPath, urlPath)))
      ?? this.manifest.defaultRule;
    const reservoir = this.usedCounts.get(rule) ?? { used: 0, resetAt: now };
    if (now - reservoir.resetAt > 1_000) {
      reservoir.used = 0;
      reservoir.resetAt = now;
    }
    if (reservoir.used < rule.fixedTarget) {
      reservoir.used += 1;
      this.usedCounts.set(rule, reservoir);
      return true;
    }
    this.usedCounts.set(rule, reservoir);
    return Math.random() * 100 < rule.rate * 100;
  }
}

function firstHeaderValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

export function parseXRayTraceContext(
  headers: Record<string, string | string[] | undefined>,
): ParsedXRayTraceContext | undefined {
  const value = firstHeaderValue(headers['x-amzn-trace-id']);
  if (value === undefined || value.length > 1_024) return undefined;
  const fields = new Map<string, string>();
  for (const field of value.split(';')) {
    const separator = field.indexOf('=');
    if (separator <= 0) continue;
    const key = field.slice(0, separator).trim();
    const fieldValue = field.slice(separator + 1).trim();
    if (!fields.has(key)) fields.set(key, fieldValue);
  }
  const root = fields.get('Root');
  const match = root === undefined ? null : /^1-([0-9a-f]{8})-([0-9a-f]{24})$/i.exec(root);
  if (match === null) return undefined;
  const traceId = Buffer.from(`${match[1]}${match[2]}`, 'hex');
  const parentValue = fields.get('Parent');
  const parentMatch = parentValue === undefined ? null : /^[0-9a-f]{16}$/i.exec(parentValue);
  const sampledValue = fields.get('Sampled');
  return {
    traceId,
    ...(parentMatch === null ? {} : { parentSpanId: Buffer.from(parentMatch[0], 'hex') }),
    ...(sampledValue === '1' ? { sampled: true } : sampledValue === '0' ? { sampled: false } : {}),
  };
}

export function createXRayTraceId(now = Date.now()): Buffer {
  const traceId = Buffer.alloc(16);
  traceId.writeUInt32BE(Math.floor(now / 1_000) >>> 0, 0);
  let randomId = randomBytes(12);
  while (randomId.every((byte) => byte === 0)) randomId = randomBytes(12);
  randomId.copy(traceId, 4);
  return traceId;
}

export function xRayTraceId(context: HttpTraceContext): string {
  const value = context.traceId.length === 16
    ? context.traceId.toString('hex')
    : context.traceId.length > 16
      ? context.traceId.subarray(context.traceId.length - 16).toString('hex')
      : context.traceId.toString('hex').padStart(32, '0');
  return `1-${value.slice(0, 8)}-${value.slice(8)}`;
}

export function xRayTraceHeader(context: HttpTraceContext): string {
  return `Root=${xRayTraceId(context)};Parent=${context.spanId.toString('hex').padStart(16, '0')};Sampled=${context.sampled ? '1' : '0'}`;
}

function annotationValue(value: HttpTraceSpanDetails['customTags'] extends Array<infer T> | undefined ? T : never): unknown {
  if (value.valueType === 'int' || value.valueType === 'double') {
    const number = Number(value.value);
    return Number.isFinite(number) ? number : undefined;
  }
  if (value.valueType === 'bool') {
    if (value.value === 'true') return true;
    if (value.value === 'false') return false;
    return undefined;
  }
  return value.value;
}

function validContentLength(value: number | undefined): number | undefined {
  return value !== undefined && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

export function encodeXRayDaemonMessage(
  context: HttpTraceContext,
  details: HttpTraceSpanDetails,
  options: XRaySegmentOptions,
): Buffer {
  const requestUrl = `${details.scheme}://${details.authority ?? ''}${details.originalUrl ?? details.path}`;
  const request: Record<string, unknown> = {
    url: requestUrl,
    method: details.method,
  };
  if (details.userAgent !== undefined && details.userAgent !== '') request.user_agent = details.userAgent;
  const clientIp = options.forwardedFor?.split(',')[0]?.trim() || details.peerAddress;
  if (clientIp !== undefined && clientIp !== '') request.client_ip = clientIp;
  if (options.forwardedFor !== undefined && options.forwardedFor.split(',')[0]?.trim() !== '') {
    request.x_forwarded_for = true;
  } else if (details.peerAddress !== undefined) {
    request.x_forwarded_for = false;
  }
  const requestContentLength = validContentLength(details.requestContentLength);
  if (requestContentLength !== undefined) request.content_length = requestContentLength;

  const response: Record<string, unknown> = {};
  if (details.statusCode > 0) response.status = details.statusCode;
  const responseContentLength = validContentLength(details.responseContentLength);
  if (responseContentLength !== undefined) response.content_length = responseContentLength;

  const annotations: Record<string, unknown> = {
    direction: details.spanKind === 'client' ? 'egress' : 'ingress',
  };
  for (const tag of details.customTags ?? []) {
    if (tag.name === '') continue;
    const value = annotationValue(tag);
    if (value !== undefined) annotations[tag.name] = value;
  }
  if (details.upstreamCluster !== undefined) annotations.upstream_cluster = details.upstreamCluster;
  if (details.routeName !== undefined) annotations.route_name = details.routeName;
  if (details.protocol !== '') annotations['http.protocol'] = `HTTP/${details.protocol}`;

  const startTime = Number(context.startTimeUnixNano) / 1_000_000_000;
  const endTime = Number(context.startTimeUnixNano + details.durationNs) / 1_000_000_000;
  const segment: Record<string, unknown> = {
    id: context.spanId.toString('hex').padStart(16, '0'),
    name: details.spanKind === 'client' ? details.operation : options.segmentName,
    start_time: startTime,
    trace_id: xRayTraceId(context),
    end_time: Math.max(startTime, endTime),
    http: { request, response },
    aws: options.aws ?? {},
    annotations,
  };
  if (context.parentSpanId !== undefined) segment.parent_id = context.parentSpanId.toString('hex').padStart(16, '0');
  if (details.spanKind === 'client') segment.type = 'subsegment';
  if (options.origin !== undefined && options.origin !== '') segment.origin = options.origin;
  const status = details.statusCode;
  if (details.error === true || status >= 500) segment.fault = true;
  else if (status >= 400) segment.error = true;
  if (status === 429) segment.throttle = true;

  return Buffer.from(`${JSON.stringify({ format: 'json', version: 1 })}\n${JSON.stringify(segment)}`, 'utf8');
}
