import type { IncomingHttpHeaders } from 'node:http';
import { TextDecoder } from 'node:util';
import type { JsonToMetadataKeyValue, JsonToMetadataMatchRules } from './config.js';
import { safeRegexMatches } from './regex.js';

const defaultNamespace = 'envoy.filters.http.json_to_metadata';
const maximumMetadataValueBytes = 8_192;

class ParsedJsonNumber {
  constructor(readonly value: number, readonly source: string, readonly int64: boolean) {}
}

type JsonToMetadataOutcome = 'success' | 'mismatched_content_type' | 'no_body' | 'invalid_json_body';

function parseJson(body: Uint8Array): unknown {
  const text = new TextDecoder('utf-8', { fatal: true }).decode(body);
  return JSON.parse(text, (_key: string, value: unknown, context?: { source?: string }) => {
    if (typeof value !== 'number' || context?.source === undefined) return value;
    const source = context.source;
    const integerToken = /^-?(?:0|[1-9]\d*)$/.test(source);
    let int64 = false;
    if (integerToken) {
      try {
        const integer = BigInt(source);
        int64 = integer >= -(1n << 63n) && integer <= (1n << 63n) - 1n;
      } catch {
        int64 = false;
      }
    }
    return new ParsedJsonNumber(value, source, int64);
  });
}

function headerValue(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  if (Array.isArray(value)) return value.map(String).join(',');
  return typeof value === 'string' ? value : undefined;
}

export function jsonToMetadataContentTypeAllowed(
  headers: IncomingHttpHeaders,
  config: JsonToMetadataMatchRules,
): boolean {
  const contentType = headerValue(headers, 'content-type') ?? '';
  return contentType === ''
    ? config.allowEmptyContentType
    : config.allowContentTypes.includes(contentType)
      || (config.allowContentTypesRegex !== undefined && safeRegexMatches(config.allowContentTypesRegex, contentType));
}

function metadataPairValue(value: unknown): unknown {
  if (value instanceof ParsedJsonNumber) return value.value;
  if (Array.isArray(value)) return value.map(metadataPairValue);
  if (typeof value !== 'object' || value === null) return value;
  return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, metadataPairValue(child)]));
}

function objectValue(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && !(value instanceof ParsedJsonNumber);
}

function stringValue(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'boolean') return value ? '1' : '0';
  if (!(value instanceof ParsedJsonNumber)) return undefined;
  if (value.int64) return value.source;
  if (!Number.isFinite(value.value)) return undefined;
  return Object.is(value.value, -0) ? '-0.000000' : value.value.toFixed(6);
}

function numberValue(value: unknown): number | undefined {
  if (typeof value === 'boolean') return value ? 1 : 0;
  if (value instanceof ParsedJsonNumber) return Number.isFinite(value.value) ? value.value : undefined;
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(trimmed)) return undefined;
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function presentValue(value: unknown, pair: JsonToMetadataKeyValue): unknown | undefined {
  if (value === null || value === undefined || Array.isArray(value) || objectValue(value)) return undefined;
  if (pair.type === 'PROTOBUF_VALUE') {
    if (typeof value === 'string' && Buffer.byteLength(value, 'utf8') > maximumMetadataValueBytes) return undefined;
    if (value instanceof ParsedJsonNumber) return value.value;
    return value;
  }
  if (pair.type === 'NUMBER') return numberValue(value);
  const formatted = stringValue(value);
  if (formatted === undefined || formatted === '' || Buffer.byteLength(formatted, 'utf8') > maximumMetadataValueBytes) {
    return undefined;
  }
  return formatted;
}

function applyPair(
  metadata: Map<string, Record<string, unknown>>,
  existingMetadata: ReadonlyMap<string, Record<string, unknown>>,
  pair: JsonToMetadataKeyValue | undefined,
  value: unknown,
): void {
  if (pair === undefined) return;
  const namespace = pair.metadataNamespace || defaultNamespace;
  if (pair.preserveExistingMetadataValue && Object.hasOwn(existingMetadata.get(namespace) ?? {}, pair.key)) return;
  metadata.set(namespace, { ...(metadata.get(namespace) ?? {}), [pair.key]: metadataPairValue(value) });
}

function applyMissingRules(
  rules: JsonToMetadataMatchRules['rules'],
  metadata: Map<string, Record<string, unknown>>,
  existingMetadata: ReadonlyMap<string, Record<string, unknown>>,
): void {
  for (const rule of rules) applyPair(metadata, existingMetadata, rule.onMissing, rule.onMissing?.value);
}

function applyErrorRules(
  rules: JsonToMetadataMatchRules['rules'],
  metadata: Map<string, Record<string, unknown>>,
  existingMetadata: ReadonlyMap<string, Record<string, unknown>>,
): void {
  for (const rule of rules) applyPair(metadata, existingMetadata, rule.onError, rule.onError?.value);
}

export function applyJsonToMetadataRules(
  headers: IncomingHttpHeaders,
  body: Uint8Array | undefined,
  inputMetadata: ReadonlyMap<string, Record<string, unknown>>,
  config: JsonToMetadataMatchRules,
  direction: 'request' | 'response',
  statPrefix: string,
  recordCounter?: (name: string, amount: number) => void,
): { dynamicMetadata: Map<string, Record<string, unknown>>; outcome: JsonToMetadataOutcome } {
  const dynamicMetadata = new Map(inputMetadata);
  const contentTypeAllowed = jsonToMetadataContentTypeAllowed(headers, config);
  let outcome: JsonToMetadataOutcome = 'success';
  if (!contentTypeAllowed) {
    applyErrorRules(config.rules, dynamicMetadata, inputMetadata);
    outcome = 'mismatched_content_type';
  } else if (body === undefined || body.byteLength === 0) {
    applyMissingRules(config.rules, dynamicMetadata, inputMetadata);
    outcome = 'no_body';
  } else {
    let parsed: unknown;
    try {
      parsed = parseJson(body);
    } catch {
      applyErrorRules(config.rules, dynamicMetadata, inputMetadata);
      outcome = 'invalid_json_body';
      parsed = undefined;
    }
    if (outcome !== 'invalid_json_body') {
      if (!objectValue(parsed)) {
        applyMissingRules(config.rules, dynamicMetadata, inputMetadata);
      } else {
        for (const rule of config.rules) {
          let parent: Record<string, unknown> | undefined = parsed;
          for (const selector of rule.selectors.slice(0, -1)) {
            const selected: unknown = parent?.[selector];
            parent = objectValue(selected) ? selected : undefined;
            if (parent === undefined) break;
          }
          const selectedValue = parent?.[rule.selectors.at(-1)!];
          const converted = selectedValue === undefined || rule.onPresent === undefined
            ? undefined
            : rule.onPresent.value !== undefined
              ? metadataPairValue(rule.onPresent.value)
              : presentValue(selectedValue, rule.onPresent);
          if (converted === undefined) {
            applyPair(dynamicMetadata, inputMetadata, rule.onMissing, rule.onMissing?.value);
          } else {
            applyPair(dynamicMetadata, inputMetadata, rule.onPresent, converted);
          }
        }
      }
      outcome = 'success';
    }
  }
  recordCounter?.(`http.${statPrefix}.json_to_metadata.${direction === 'request' ? 'rq' : 'resp'}.${outcome}`, 1);
  return { dynamicMetadata, outcome };
}
