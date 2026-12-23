import type { ApiKeyAuthConfig, ApiKeyAuthPerRouteConfig } from './config.js';

export type ApiKeyAuthHeaders = Record<string, string | string[] | undefined>;

export type ApiKeyAuthDecision =
  | { kind: 'allowed'; client: string }
  | { kind: 'missing_key_sources' }
  | { kind: 'missing_credentials' }
  | { kind: 'missing_api_key' }
  | { kind: 'unknown_api_key' }
  | { kind: 'client_not_allowed' };

const invalidUtf8 = '\uD800';
const fatalUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

interface QueryParameterValue {
  value: string;
  encoded: string;
  validUtf8: boolean;
}

interface QueryParameterGroup {
  key: string;
  encodedKey: string;
  validUtf8: boolean;
  values: QueryParameterValue[];
}

function firstHeaderValue(headers: ApiKeyAuthHeaders, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

function percentDecode(value: string): { value: string; validUtf8: boolean } {
  const encoded = Buffer.from(value, 'utf8');
  const decoded: number[] = [];
  for (let index = 0; index < encoded.length; index += 1) {
    const byte = encoded[index]!;
    if (byte !== 0x25 || index + 2 >= encoded.length) {
      decoded.push(byte);
      continue;
    }
    const high = encoded[index + 1]!;
    const low = encoded[index + 2]!;
    const hex = (character: number): number => {
      if (character >= 0x30 && character <= 0x39) return character - 0x30;
      if (character >= 0x41 && character <= 0x46) return character - 0x41 + 10;
      if (character >= 0x61 && character <= 0x66) return character - 0x61 + 10;
      return -1;
    };
    const highValue = hex(high);
    const lowValue = hex(low);
    if (highValue < 0 || lowValue < 0) {
      decoded.push(byte);
      continue;
    }
    decoded.push(highValue * 16 + lowValue);
    index += 2;
  }
  try {
    return { value: fatalUtf8Decoder.decode(Buffer.from(decoded)), validUtf8: true };
  } catch {
    return { value: invalidUtf8, validUtf8: false };
  }
}

function queryParameters(path: string): Map<string, QueryParameterGroup> {
  const queryIndex = path.indexOf('?');
  if (queryIndex < 0) return new Map();
  const parameters = new Map<string, QueryParameterGroup>();
  const query = path.slice(queryIndex + 1);
  let start = 0;
  while (start < query.length) {
    const end = query.indexOf('&', start);
    const parameterEnd = end < 0 ? query.length : end;
    const parameter = query.slice(start, parameterEnd);
    const equals = parameter.indexOf('=');
    const encodedKey = equals < 0 ? parameter : parameter.slice(0, equals);
    const encodedValue = equals < 0 ? '' : parameter.slice(equals + 1);
    const key = percentDecode(encodedKey);
    const value = percentDecode(encodedValue);
    const group = parameters.get(key.value);
    const parameterValue = { ...value, encoded: encodedValue };
    if (group === undefined) {
      parameters.set(key.value, {
        key: key.value,
        encodedKey,
        validUtf8: key.validUtf8,
        values: [parameterValue],
      });
    } else {
      group.values.push(parameterValue);
    }
    start = parameterEnd + 1;
  }
  return parameters;
}

function cookieValues(headers: ApiKeyAuthHeaders): Array<[string, string]> {
  const cookieHeader = headers.cookie;
  const values = Array.isArray(cookieHeader) ? cookieHeader : cookieHeader === undefined ? [] : [cookieHeader];
  const cookies: Array<[string, string]> = [];
  for (const header of values) {
    for (const part of header.split(';')) {
      const firstNonSpace = part.search(/[^ ]/);
      const equals = part.indexOf('=');
      if (equals < 0 || firstNonSpace < 0) continue;
      const name = part.slice(firstNonSpace, equals);
      let value = part.slice(equals + 1);
      if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
        value = value.slice(1, -1);
      }
      cookies.push([name, value]);
    }
  }
  return cookies;
}

function extractKey(
  source: ApiKeyAuthConfig['keySources'][number],
  headers: ApiKeyAuthHeaders,
): string | undefined {
  if (source.header !== '') {
    const value = firstHeaderValue(headers, source.header);
    if (value === undefined) return undefined;
    return value.startsWith('Bearer ') ? value.slice(7) : value;
  }
  if (source.query !== '') {
    const path = firstHeaderValue(headers, ':path') ?? '';
    return queryParameters(path).get(source.query)?.values[0]?.value;
  }
  const cookie = cookieValues(headers).find(([name]) => name === source.cookie);
  return cookie?.[1];
}

function removeCookie(headers: ApiKeyAuthHeaders, name: string): void {
  const remaining = cookieValues(headers)
    .filter(([cookieName]) => cookieName !== name)
    .map(([cookieName, value]) => `${cookieName}=${value}`);
  if (remaining.length === 0) delete headers.cookie;
  else headers.cookie = remaining.join('; ');
}

function removeQueryParameter(headers: ApiKeyAuthHeaders, name: string): void {
  const path = firstHeaderValue(headers, ':path');
  if (path === undefined) return;
  const queryIndex = path.indexOf('?');
  if (queryIndex < 0) return;
  const parameters = queryParameters(path);
  parameters.delete(name);
  const query = [...parameters.entries()]
    .flatMap(([, group]) => group.values.map((value) =>
      `${group.validUtf8 ? group.key : group.encodedKey}=${value.validUtf8 ? value.value : value.encoded}`))
    .join('&');
  headers[':path'] = query === '' ? path.slice(0, queryIndex) : `${path.slice(0, queryIndex)}?${query}`;
}

function removeConfiguredKeySources(
  sources: ApiKeyAuthConfig['keySources'],
  headers: ApiKeyAuthHeaders,
): void {
  for (const source of sources) {
    if (source.header !== '') delete headers[source.header];
    else if (source.query !== '') removeQueryParameter(headers, source.query);
    else removeCookie(headers, source.cookie);
  }
}

export function authenticateApiKey(
  config: ApiKeyAuthConfig,
  routeConfig: Extract<ApiKeyAuthPerRouteConfig, { disabled: false }> | undefined,
  headers: ApiKeyAuthHeaders,
): ApiKeyAuthDecision {
  const route = routeConfig?.config;
  const keySources = route !== undefined && route.keySources.length > 0 ? route.keySources : config.keySources;
  const credentials = route !== undefined && route.credentials.length > 0 ? route.credentials : config.credentials;
  const forwarding = route?.forwarding ?? config.forwarding;

  if (keySources.length === 0) return { kind: 'missing_key_sources' };
  if (credentials.length === 0) return { kind: 'missing_credentials' };

  let key: string | undefined;
  for (const source of keySources) {
    const candidate = extractKey(source, headers);
    if (candidate !== undefined && candidate !== '') {
      key = candidate;
      break;
    }
  }
  if (key === undefined) return { kind: 'missing_api_key' };

  const client = credentials.find((credential) => credential.key === key)?.client;
  if (client === undefined) return { kind: 'unknown_api_key' };
  if (route !== undefined && route.allowedClients.length > 0 && !route.allowedClients.includes(client)) {
    return { kind: 'client_not_allowed' };
  }

  if (forwarding !== undefined) {
    if (forwarding.header !== '') headers[forwarding.header] = client;
    if (forwarding.hideCredentials) removeConfiguredKeySources(keySources, headers);
  }
  return { kind: 'allowed', client };
}
