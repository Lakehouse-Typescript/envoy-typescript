import type { IncomingHttpHeaders } from 'node:http';
import type { HeaderToMetadataConfig, HeaderToMetadataRule, HeaderToMetadataValue } from './config.js';
import { rewriteWithSafeRegex } from './regex.js';
import { decodeProtobufValue } from './xds.js';

function decodeHeaderToMetadataBase64(value: string): Buffer | undefined {
  const paddingLength = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  const unpadded = paddingLength === 0 ? value : value.slice(0, -paddingLength);
  const remainder = unpadded.length % 4;
  if (!/^[A-Za-z0-9+/]*$/.test(unpadded) || remainder === 1) return undefined;
  if (remainder > 1) {
    const lastValue = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
      .indexOf(unpadded.at(-1)!);
    if (remainder === 2 && (lastValue & 0x0f) !== 0
      || remainder === 3 && (lastValue & 0x03) !== 0) return undefined;
  }
  const decoded = Buffer.from(unpadded, 'base64');
  return decoded.length === Math.floor(unpadded.length * 3 / 4) ? decoded : undefined;
}

function headerToMetadataCookieValue(headers: IncomingHttpHeaders, cookieName: string): string | undefined {
  const headerValue = headers.cookie;
  const cookieHeaders = Array.isArray(headerValue) ? headerValue : headerValue === undefined ? [] : [headerValue];
  for (const cookieHeader of cookieHeaders) {
    for (const entry of cookieHeader.split(';')) {
      const separator = entry.indexOf('=');
      if (separator < 0) continue;
      const firstNonSpace = entry.search(/[^ ]/);
      const nameStart = firstNonSpace < 0 ? entry.length : firstNonSpace;
      if (entry.slice(nameStart, separator) !== cookieName) continue;
      let value = entry.slice(separator + 1);
      if (value.length >= 2 && value[0] === '"' && value.at(-1) === '"') value = value.slice(1, -1);
      return value.length === 0 ? undefined : value;
    }
  }
  return undefined;
}

function headerToMetadataValue(headers: IncomingHttpHeaders, rule: HeaderToMetadataRule): string | undefined {
  if (rule.cookie !== undefined) return headerToMetadataCookieValue(headers, rule.cookie);
  if (rule.header === undefined) return undefined;
  const value = headers[rule.header.toLowerCase()];
  if (value === undefined) return undefined;
  return Array.isArray(value) ? value.join(',') : value;
}

export function applyHeaderToMetadataRules(
  inputHeaders: IncomingHttpHeaders,
  inputMetadata: Map<string, Record<string, unknown>>,
  config: HeaderToMetadataConfig,
  direction: 'request' | 'response',
  recordCounter?: (name: string, amount: number) => void,
): { headers: IncomingHttpHeaders; dynamicMetadata: Map<string, Record<string, unknown>>; removedHeaders: string[] } {
  const headers: IncomingHttpHeaders = { ...inputHeaders };
  const dynamicMetadata = new Map(inputMetadata);
  const rules = direction === 'request' ? config.requestRules : config.responseRules;
  const statPrefix = config.statPrefix === undefined || config.statPrefix === ''
    ? undefined
    : `http_filter_name.${config.statPrefix}.`;
  const increment = (name: string): void => {
    if (statPrefix !== undefined) recordCounter?.(`${statPrefix}${name}`, 1);
  };
  const removedHeaders: string[] = [];
  for (const rule of rules) {
    increment(`${direction}_rules_processed`);
    const sourceValue = headerToMetadataValue(headers, rule);
    const isPresent = sourceValue !== undefined;
    if (rule.remove && isPresent && rule.header !== undefined) {
      delete headers[rule.header.toLowerCase()];
      removedHeaders.push(rule.header.toLowerCase());
    }
    let pair: HeaderToMetadataValue | undefined;
    if (isPresent) {
      pair = rule.onHeaderPresent;
    } else if (rule.onHeaderMissing !== undefined) {
      pair = rule.onHeaderMissing;
      increment(`${direction}_header_not_found`);
    }
    if (pair === undefined) continue;
    let value = pair.value !== undefined && pair.value.length > 0 ? pair.value : sourceValue ?? '';
    if (pair.regexValueRewrite !== undefined && !(pair.value !== undefined && pair.value.length > 0)) {
      const originalValue = value;
      value = rewriteWithSafeRegex(pair.regexValueRewrite.pattern, pair.regexValueRewrite.substitution, value);
      if (originalValue.length > 0 && value.length === 0) increment(`${direction}_regex_substitution_failed`);
    }
    if (value.length === 0) continue;
    if (Buffer.byteLength(value, 'utf8') >= 8_192) {
      increment(`${direction}_header_value_too_long`);
      continue;
    }
    let decoded = value;
    if (pair.encode === 'BASE64') {
      const bytes = decodeHeaderToMetadataBase64(decoded);
      if (bytes === undefined || bytes.length === 0) {
        increment(`${direction}_base64_decode_failed`);
        continue;
      }
      decoded = bytes.toString('utf8');
      if (pair.type === 'PROTOBUF_VALUE') {
        try {
          const protobufValue = decodeProtobufValue(bytes);
          const namespace = pair.metadataNamespace || 'envoy.filters.http.header_to_metadata';
          dynamicMetadata.set(namespace, { ...(dynamicMetadata.get(namespace) ?? {}), [pair.key]: protobufValue });
          increment(`${direction}_metadata_added`);
        } catch {
          continue;
        }
        continue;
      }
    }
    let metadataValue: unknown = decoded;
    if (pair.type === 'NUMBER') {
      const trimmed = decoded.trim();
      if (trimmed === '' || !/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(trimmed)) continue;
      const numberValue = Number(trimmed);
      if (!Number.isFinite(numberValue)) continue;
      metadataValue = numberValue;
    } else if (pair.type === 'PROTOBUF_VALUE') {
      const bytes = Buffer.from(decoded, 'latin1');
      try {
        metadataValue = decodeProtobufValue(bytes);
      } catch {
        continue;
      }
    }
    const namespace = pair.metadataNamespace || 'envoy.filters.http.header_to_metadata';
    dynamicMetadata.set(namespace, { ...(dynamicMetadata.get(namespace) ?? {}), [pair.key]: metadataValue });
    increment(`${direction}_metadata_added`);
  }
  return { headers, dynamicMetadata, removedHeaders };
}
