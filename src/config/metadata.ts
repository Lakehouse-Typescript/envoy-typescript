import { ConfigurationError } from '../error-definitions.js';
import type { EndpointHealthStatus, FilterMetadata, ProxyProtocolTlv } from '../config.js';
import {
  type JsonObject, array, decodeBase64, field, object, uintValue, validateProtoFields,
} from './fields.js';

export function parseEndpointHealthStatus(value: unknown, path: string): EndpointHealthStatus {
  const statuses: EndpointHealthStatus[] = ['UNKNOWN', 'HEALTHY', 'UNHEALTHY', 'DRAINING', 'TIMEOUT', 'DEGRADED'];
  if (value === undefined) return 'UNKNOWN';
  if (typeof value === 'string' && statuses.includes(value as EndpointHealthStatus)) {
    return value as EndpointHealthStatus;
  }
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < statuses.length) {
    return statuses[value];
  }
  throw new ConfigurationError(`${path} must be a valid HealthStatus enum value`);
}

export function endpointHashKeyFromMetadata(value: unknown, path = 'metadata'): string | undefined {
  if (value === undefined || value === null) return undefined;
  const metadata = object(value, path);
  validateProtoFields(metadata, path, 'endpointMetadata');
  const filterMetadataValue = field(metadata, 'filter_metadata');
  if (filterMetadataValue === undefined) return undefined;
  const filterMetadata = object(filterMetadataValue, `${path}.filter_metadata`);
  const envoyLbValue = field(filterMetadata, 'envoy.lb');
  if (envoyLbValue === undefined) return undefined;
  const envoyLb = object(envoyLbValue, `${path}.filter_metadata.envoy.lb`);
  const values = field(envoyLb, 'fields');
  const hashKeyValue = field(values === undefined ? envoyLb : object(values, `${path}.filter_metadata.envoy.lb.fields`), 'hash_key');
  if (typeof hashKeyValue === 'string') return hashKeyValue === '' ? undefined : hashKeyValue;
  if (typeof hashKeyValue !== 'object' || hashKeyValue === null || Array.isArray(hashKeyValue)) return undefined;
  const normalizedValue = object(hashKeyValue, `${path}.filter_metadata.envoy.lb.hash_key`);
  const stringValue = field(normalizedValue, 'string_value');
  return typeof stringValue === 'string' && stringValue !== '' ? stringValue : undefined;
}

function normalizeMetadataValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalizeMetadataValue);
  if (typeof value !== 'object' || value === null) return value;
  const objectValue = value as JsonObject;
  const keys = Object.keys(objectValue);
  if (keys.length === 1) {
    const key = keys[0];
    if (key === 'null_value') return null;
    if (key === 'string_value' || key === 'number_value' || key === 'bool_value') return objectValue[key];
    if (key === 'struct_value') return normalizeStructFields(objectValue[key], 'metadata.struct_value');
    if (key === 'list_value') {
      const list = objectValue[key];
      if (Array.isArray(list)) return list.map(normalizeMetadataValue);
      if (typeof list === 'object' && list !== null && Array.isArray((list as JsonObject).values)) {
        return ((list as JsonObject).values as unknown[]).map(normalizeMetadataValue);
      }
    }
  }
  return normalizeStructFields(objectValue, 'metadata');
}

export function normalizeStructFields(value: unknown, path: string): Record<string, unknown> {
  const struct = object(value, path);
  const fieldsValue = field(struct, 'fields');
  const fields = Object.keys(struct).length === 1 && typeof fieldsValue === 'object' && fieldsValue !== null && !Array.isArray(fieldsValue)
    ? object(fieldsValue, `${path}.fields`)
    : struct;
  return Object.fromEntries(Object.entries(fields).map(([key, entry]) => [key, normalizeMetadataValue(entry)]));
}

export function parseFilterMetadata(value: unknown, path: string): FilterMetadata | undefined {
  if (value === undefined || value === null) return undefined;
  const metadata = object(value, path);
  validateProtoFields(metadata, path, 'metadata');
  const filterMetadataValue = field(metadata, 'filter_metadata');
  if (filterMetadataValue === undefined) return undefined;
  const filterMetadata = object(filterMetadataValue, `${path}.filter_metadata`);
  if (Object.keys(filterMetadata).some((namespace) => namespace.length === 0)) {
    throw new ConfigurationError(`${path}.filter_metadata namespace keys must be non-empty`);
  }
  return Object.fromEntries(Object.entries(filterMetadata).map(([namespace, namespaceValue]) => [
    namespace,
    normalizeStructFields(namespaceValue, `${path}.filter_metadata.${namespace}`),
  ]));
}

export function endpointProxyProtocolAddedTlvsFromMetadata(
  value: unknown,
  path = 'metadata',
): ProxyProtocolTlv[] | undefined {
  if (value === undefined || value === null) return undefined;
  const metadata = object(value, path);
  validateProtoFields(metadata, path, 'metadata');
  const typedMetadataValue = field(metadata, 'typed_filter_metadata');
  if (typedMetadataValue === undefined) return undefined;
  const typedMetadata = object(typedMetadataValue, `${path}.typed_filter_metadata`);
  const proxyProtocolValue = field(typedMetadata, 'envoy.transport_sockets.proxy_protocol');
  if (proxyProtocolValue === undefined) return undefined;
  const proxyProtocolPath = `${path}.typed_filter_metadata.envoy.transport_sockets.proxy_protocol`;
  const proxyProtocol = object(proxyProtocolValue, proxyProtocolPath);
  const typeUrl = field(proxyProtocol, '@type') ?? field(proxyProtocol, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.config.core.v3.PerHostConfig') {
    throw new ConfigurationError(`${proxyProtocolPath} must identify envoy.config.core.v3.PerHostConfig`);
  }
  validateProtoFields(proxyProtocol, proxyProtocolPath, 'proxyProtocolPerHostConfig');
  const values = field(proxyProtocol, 'added_tlvs');
  if (values === undefined) return undefined;
  const addedTlvs = array(values, `${proxyProtocolPath}.added_tlvs`).map((entryValue, index) => {
    const entryPath = `${proxyProtocolPath}.added_tlvs[${index}]`;
    const entry = object(entryValue, entryPath);
    validateProtoFields(entry, entryPath, 'proxyProtocolTlvEntry');
    return {
      type: uintValue(field(entry, 'type'), `${entryPath}.type`, 255),
      value: field(entry, 'value') === undefined
        ? Buffer.alloc(0)
        : decodeBase64(field(entry, 'value'), `${entryPath}.value`),
    };
  });
  return addedTlvs.length === 0 ? undefined : addedTlvs;
}

export function lbMetadataFromCoreMetadata(value: unknown, path: string): Record<string, unknown> | undefined {
  if (value === undefined || value === null) return undefined;
  const metadata = object(value, path);
  validateProtoFields(metadata, path, 'metadata');
  const filterMetadataValue = field(metadata, 'filter_metadata');
  if (filterMetadataValue === undefined) return undefined;
  const filterMetadata = object(filterMetadataValue, `${path}.filter_metadata`);
  const envoyLbValue = field(filterMetadata, 'envoy.lb');
  if (envoyLbValue === undefined) return undefined;
  return normalizeStructFields(envoyLbValue, `${path}.filter_metadata.envoy.lb`);
}

export function parseMetadataMatch(value: unknown, path: string): Record<string, unknown> | undefined {
  return lbMetadataFromCoreMetadata(value, path);
}
