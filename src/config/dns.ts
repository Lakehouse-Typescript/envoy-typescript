import { ConfigurationError } from '../error-definitions.js';
import type { Cluster, DynamicForwardProxyDnsCacheConfig } from '../config.js';
import {
  booleanValue, field, hasConfiguredValue, object, parseDuration, parseUInt32Wrapper,
  rejectPresentFields, requiredString, stringValue, validateProtoFields,
} from './fields.js';

export function parseDnsLookupFamily(value: unknown, path: string): Cluster['dnsLookupFamily'] {
  const families = ['AUTO', 'V4_ONLY', 'V6_ONLY', 'V4_PREFERRED', 'ALL'] as const;
  if (value === undefined) return 'AUTO';
  if (typeof value === 'string' && families.includes(value as (typeof families)[number])) {
    return value as (typeof families)[number];
  }
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < families.length) {
    return families[value];
  }
  throw new ConfigurationError(`${path} must be a supported DNS lookup family`);
}

export function parseDynamicForwardProxyDnsCacheConfig(value: unknown, path: string): DynamicForwardProxyDnsCacheConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'dynamicForwardProxyDnsCacheConfig');
  for (const unsupported of [
    'dns_resolution_config',
    'key_value_config',
    'preresolve_hostnames',
    'resolved_address_filter',
    'typed_dns_resolver_config',
    'use_tcp_for_dns_lookups',
  ]) {
    if (hasConfiguredValue(field(config, unsupported))) {
      throw new ConfigurationError(`${path}.${unsupported} requires its DNS resolver or cache extension`);
    }
  }
  const name = requiredString(field(config, 'name'), `${path}.name`);
  if (name === '') throw new ConfigurationError(`${path}.name must be non-empty`);
  const dnsLookupFamily = parseDnsLookupFamily(field(config, 'dns_lookup_family'), `${path}.dns_lookup_family`) ?? 'AUTO';
  const dnsRefreshRateMs = parseDuration(field(config, 'dns_refresh_rate'), `${path}.dns_refresh_rate`, 60_000);
  if (dnsRefreshRateMs < 1) throw new ConfigurationError(`${path}.dns_refresh_rate must be at least 1ms`);
  const dnsMinRefreshRateMs = parseDuration(field(config, 'dns_min_refresh_rate'), `${path}.dns_min_refresh_rate`, 5_000);
  if (dnsMinRefreshRateMs < 1_000) throw new ConfigurationError(`${path}.dns_min_refresh_rate must be at least 1s`);
  const hostTtlMs = parseDuration(field(config, 'host_ttl'), `${path}.host_ttl`, 300_000);
  if (hostTtlMs <= 0) throw new ConfigurationError(`${path}.host_ttl must be greater than zero`);
  const maxHostsValue = field(config, 'max_hosts');
  const maxHosts = maxHostsValue === undefined ? 1_024 : parseUInt32Wrapper(maxHostsValue, `${path}.max_hosts`);
  if (maxHosts === 0) throw new ConfigurationError(`${path}.max_hosts must be greater than zero`);
  const dnsFailureRefreshRate = parseDnsFailureRefreshRate(
    field(config, 'dns_failure_refresh_rate'),
    `${path}.dns_failure_refresh_rate`,
  );
  const dnsCacheCircuitBreakerValue = field(config, 'dns_cache_circuit_breaker');
  let maxPendingRequests = 1_024;
  if (dnsCacheCircuitBreakerValue !== undefined) {
    const breakerPath = `${path}.dns_cache_circuit_breaker`;
    const breaker = object(dnsCacheCircuitBreakerValue, breakerPath);
    validateProtoFields(breaker, breakerPath, 'dynamicForwardProxyDnsCacheCircuitBreakers');
    const configuredMaximum = field(breaker, 'max_pending_requests');
    if (configuredMaximum !== undefined) {
      maxPendingRequests = parseUInt32Wrapper(configuredMaximum, `${breakerPath}.max_pending_requests`);
      if (maxPendingRequests === 0) {
        throw new ConfigurationError(`${breakerPath}.max_pending_requests must be greater than zero`);
      }
    }
  }
  return {
    name,
    dnsLookupFamily,
    dnsRefreshRateMs,
    dnsMinRefreshRateMs,
    hostTtlMs,
    maxHosts,
    disableDnsRefreshOnFailure: booleanValue(
      field(config, 'disable_dns_refresh_on_failure'),
      `${path}.disable_dns_refresh_on_failure`,
      false,
    ),
    dnsFailureRefreshBaseIntervalMs: dnsFailureRefreshRate?.baseIntervalMs ?? dnsRefreshRateMs,
    dnsFailureRefreshMaxIntervalMs: dnsFailureRefreshRate?.maxIntervalMs ?? dnsRefreshRateMs,
    dnsQueryTimeoutMs: parseDuration(field(config, 'dns_query_timeout'), `${path}.dns_query_timeout`, 5_000),
    maxPendingRequests,
  };
}

export function parseDnsFailureRefreshRate(
  value: unknown,
  path: string,
): { baseIntervalMs: number; maxIntervalMs: number } | undefined {
  if (value === undefined) return undefined;
  const config = object(value, path);
  validateProtoFields(config, path, 'refreshRate');
  const baseIntervalMs = parseDuration(field(config, 'base_interval'), `${path}.base_interval`, -1);
  if (baseIntervalMs <= 1) {
    throw new ConfigurationError(`${path}.base_interval must be greater than 1ms`);
  }
  const defaultMaxIntervalMs = baseIntervalMs * 10;
  if (!Number.isSafeInteger(defaultMaxIntervalMs)) {
    throw new ConfigurationError(`${path}.base_interval is too large to derive max_interval`);
  }
  const maxIntervalMs = parseDuration(field(config, 'max_interval'), `${path}.max_interval`, defaultMaxIntervalMs);
  if (maxIntervalMs <= 1 || maxIntervalMs < baseIntervalMs) {
    throw new ConfigurationError(`${path}.max_interval must be at least base_interval`);
  }
  return { baseIntervalMs, maxIntervalMs };
}

export function parseEdsClusterConfig(
  value: unknown,
  path: string,
  clusterName: string,
): { resourceName: string; initialFetchTimeoutMs: number } {
  const config = object(value, path);
  validateProtoFields(config, path, 'edsClusterConfig');
  const edsConfigValue = field(config, 'eds_config');
  const edsConfigPath = `${path}.eds_config`;
  const edsConfig = object(edsConfigValue, edsConfigPath);
  validateProtoFields(edsConfig, edsConfigPath, 'configSource');
  rejectPresentFields(edsConfig, edsConfigPath, ['authorities'], 'xDS authority configuration');
  const adsConfig = field(edsConfig, 'ads');
  if (adsConfig !== undefined && Object.keys(object(adsConfig, `${edsConfigPath}.ads`)).length > 0) {
    throw new ConfigurationError(`${edsConfigPath}.ads must be an empty AggregatedConfigSource`);
  }
  if (adsConfig === undefined
    || field(edsConfig, 'api_config_source') !== undefined
    || field(edsConfig, 'path') !== undefined
    || field(edsConfig, 'path_config_source') !== undefined
    || field(edsConfig, 'self') !== undefined) {
    throw new ConfigurationError(`${edsConfigPath} must use the bootstrap ADS source`);
  }
  const apiVersion = field(edsConfig, 'resource_api_version');
  if (apiVersion !== undefined && apiVersion !== 'AUTO' && apiVersion !== 'V3' && apiVersion !== 0 && apiVersion !== 2) {
    throw new ConfigurationError(`${edsConfigPath}.resource_api_version must be V3`);
  }
  const serviceNameValue = field(config, 'service_name');
  const serviceName = serviceNameValue === undefined
    ? clusterName
    : stringValue(serviceNameValue, `${path}.service_name`);
  return {
    resourceName: serviceName === '' ? clusterName : serviceName,
    initialFetchTimeoutMs: parseDuration(
      field(edsConfig, 'initial_fetch_timeout'),
      `${edsConfigPath}.initial_fetch_timeout`,
      15_000,
    ),
  };
}
