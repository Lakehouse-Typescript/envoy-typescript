import type { RouteHashPolicy } from './config.js';
import { rewriteWithSafeRegex } from './regex.js';
import { xxHash64, xxHash64Sequence } from './consistent-hash.js';

export interface GeneratedHashCookie {
  value: string;
  setCookie: string;
}

export interface RouteHashInput {
  headers: Record<string, string | string[] | number | undefined>;
  url?: string;
  sourceIp?: string;
  rawHeaders?: readonly string[];
  filterState?: ReadonlyMap<string, bigint>;
  createCookie?: (policy: Extract<RouteHashPolicy, { kind: 'cookie' }>) => GeneratedHashCookie | undefined;
}

export interface RouteHashResult {
  hash?: bigint;
  generatedCookies: string[];
}

function headerValues(input: RouteHashInput, name: string): string[] | undefined {
  const normalizedName = name.toLowerCase();
  const value = Object.entries(input.headers).find(([headerName]) => headerName.toLowerCase() === normalizedName)?.[1];
  if (value === undefined) return undefined;
  const normalizedValues = Array.isArray(value) ? value.map(String) : [String(value)];
  if (input.rawHeaders === undefined) return normalizedValues;
  const rawValues: string[] = [];
  for (let index = 0; index < input.rawHeaders.length; index += 2) {
    if (input.rawHeaders[index].toLowerCase() === normalizedName) rawValues.push(input.rawHeaders[index + 1]);
  }
  if (rawValues.length === 0) return normalizedValues;
  const coalesced = rawValues.length === 1 ? rawValues[0] : rawValues.join(', ');
  return normalizedValues.length === 1 && normalizedValues[0] === coalesced ? rawValues : normalizedValues;
}

function cookieValue(input: RouteHashInput, name: string): string | undefined {
  const values = headerValues(input, 'cookie');
  if (values === undefined) return undefined;
  for (const line of values) {
    for (const part of line.split(';')) {
      const separator = part.indexOf('=');
      if (separator < 0 || part.slice(0, separator).trimStart() !== name) continue;
      let value = part.slice(separator + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
      return value === '' ? undefined : value;
    }
  }
  return undefined;
}

function queryParameterValue(url: string | undefined, name: string): string | undefined {
  if (url === undefined) return undefined;
  const questionIndex = url.indexOf('?');
  if (questionIndex < 0) return undefined;
  const query = url.slice(questionIndex + 1);
  for (const item of query.split('&')) {
    const separator = item.indexOf('=');
    const parameterName = separator < 0 ? item : item.slice(0, separator);
    if (parameterName === name) return separator < 0 ? '' : item.slice(separator + 1);
  }
  return undefined;
}

function policyHash(
  policy: RouteHashPolicy,
  input: RouteHashInput,
): { hash?: bigint; generatedCookie?: string } {
  if (policy.kind === 'header') {
    const values = headerValues(input, policy.name);
    if (values === undefined) return {};
    const hashValues = policy.regexRewrite === undefined
      ? values
      : values.map((value) => rewriteWithSafeRegex(policy.regexRewrite!.pattern, policy.regexRewrite!.substitution, value));
    hashValues.sort((left, right) => Buffer.compare(Buffer.from(left, 'utf8'), Buffer.from(right, 'utf8')));
    return { hash: xxHash64Sequence(hashValues) };
  }
  if (policy.kind === 'cookie') {
    const value = cookieValue(input, policy.name);
    if (value !== undefined) return { hash: xxHash64(value) };
    if (policy.ttlSeconds === undefined || input.createCookie === undefined) return {};
    const generated = input.createCookie(policy);
    if (generated === undefined || generated.value === '') return {};
    return { hash: xxHash64(generated.value), generatedCookie: generated.setCookie };
  }
  if (policy.kind === 'source_ip') {
    return policy.sourceIp && input.sourceIp !== undefined && input.sourceIp !== ''
      ? { hash: xxHash64(input.sourceIp) }
      : {};
  }
  if (policy.kind === 'query_parameter') {
    const value = queryParameterValue(input.url, policy.name);
    return value === undefined ? {} : { hash: xxHash64(value) };
  }
  const hash = input.filterState?.get(policy.key);
  return hash === undefined ? {} : { hash };
}

export function generateRouteHash(policies: readonly RouteHashPolicy[], input: RouteHashInput): RouteHashResult {
  let hash: bigint | undefined;
  const generatedCookies: string[] = [];
  for (const policy of policies) {
    const result = policyHash(policy, input);
    const nextHash = result.hash;
    if (nextHash !== undefined) {
      const rotated = hash === undefined ? 0n : (hash << 1n | hash >> 63n) & ((1n << 64n) - 1n);
      hash = rotated ^ nextHash;
    }
    if (result.generatedCookie !== undefined) generatedCookies.push(result.generatedCookie);
    if (policy.terminal && hash !== undefined) break;
  }
  return { ...(hash === undefined ? {} : { hash }), generatedCookies };
}
