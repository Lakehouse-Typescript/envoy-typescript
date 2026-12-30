import { ConfigurationError } from '../error-definitions.js';
import {
  array, booleanValue, field, object, parseUInt32Wrapper, rejectPresentFields,
  validateProtoFields,
} from './fields.js';

export function parseRoutingPriority(value: unknown, path: string): 'DEFAULT' | 'HIGH' {
  if (value === undefined || value === 0 || value === 'DEFAULT') return 'DEFAULT';
  if (value === 1 || value === 'HIGH') return 'HIGH';
  throw new ConfigurationError(`${path} must be DEFAULT or HIGH`);
}

export function parseCircuitBreakerLimits(value: unknown, path: string): {
  maxConnections: { DEFAULT: number; HIGH: number };
  maxConnectionsPerHost: { DEFAULT?: number; HIGH?: number };
  maxConnectionPools: { DEFAULT?: number; HIGH?: number };
  maxPendingRequests: { DEFAULT: number; HIGH: number };
  maxRequests: { DEFAULT: number; HIGH: number };
  maxRetries: { DEFAULT: number; HIGH: number };
} {
  const result = {
    maxConnections: { DEFAULT: 1_024, HIGH: 1_024 },
    maxConnectionsPerHost: {} as { DEFAULT?: number; HIGH?: number },
    maxConnectionPools: {} as { DEFAULT?: number; HIGH?: number },
    maxPendingRequests: { DEFAULT: 1_024, HIGH: 1_024 },
    maxRequests: { DEFAULT: 1_024, HIGH: 1_024 },
    maxRetries: { DEFAULT: 3, HIGH: 3 },
  };
  if (value === undefined || value === null) return result;
  const circuitBreakers = object(value, path);
  validateProtoFields(circuitBreakers, path, 'circuitBreakers');
  const perHostValue = field(circuitBreakers, 'per_host_thresholds');
  if (perHostValue !== undefined) {
    const perHostThresholds = array(perHostValue, `${path}.per_host_thresholds`);
    const seenPerHostPriorities = new Set<'DEFAULT' | 'HIGH'>();
    for (let index = 0; index < perHostThresholds.length; index += 1) {
      const thresholdPath = `${path}.per_host_thresholds[${index}]`;
      const threshold = object(perHostThresholds[index], thresholdPath);
      validateProtoFields(threshold, thresholdPath, 'circuitBreakerThresholds');
      rejectPresentFields(threshold, thresholdPath, [
        'max_connection_pools',
        'max_pending_requests',
        'max_requests',
        'max_retries',
        'retry_budget',
      ], 'per-host connection limits and circuit-breaker statistics behavior');
      const trackRemaining = field(threshold, 'track_remaining');
      if (trackRemaining !== undefined) {
        booleanValue(trackRemaining, `${thresholdPath}.track_remaining`, false);
      }
      const priority = parseRoutingPriority(field(threshold, 'priority'), `${thresholdPath}.priority`);
      const maxConnectionsValue = field(threshold, 'max_connections');
      if (!seenPerHostPriorities.has(priority)) {
        if (maxConnectionsValue === undefined) delete result.maxConnectionsPerHost[priority];
        else result.maxConnectionsPerHost[priority] = parseUInt32Wrapper(
          maxConnectionsValue,
          `${thresholdPath}.max_connections`,
        );
      }
      seenPerHostPriorities.add(priority);
    }
  }
  const thresholdsValue = field(circuitBreakers, 'thresholds');
  if (thresholdsValue === undefined) return result;
  const thresholds = array(thresholdsValue, `${path}.thresholds`);
  const seen = new Set<'DEFAULT' | 'HIGH'>();
  for (let index = 0; index < thresholds.length; index += 1) {
    const thresholdPath = `${path}.thresholds[${index}]`;
    const threshold = object(thresholds[index], thresholdPath);
    validateProtoFields(threshold, thresholdPath, 'circuitBreakerThresholds');
    rejectPresentFields(threshold, thresholdPath, [
      'retry_budget',
    ], 'connection, pending-request, retry, and circuit-breaker statistics behavior');
    const trackRemaining = field(threshold, 'track_remaining');
    if (trackRemaining !== undefined
      && booleanValue(trackRemaining, `${thresholdPath}.track_remaining`, false)) {
      throw new ConfigurationError(`${thresholdPath}.track_remaining requires circuit-breaker statistics`);
    }
    const priority = parseRoutingPriority(field(threshold, 'priority'), `${thresholdPath}.priority`);
    const maxConnectionsValue = field(threshold, 'max_connections');
    const maxConnections = maxConnectionsValue === undefined
      ? 1_024
      : parseUInt32Wrapper(maxConnectionsValue, `${thresholdPath}.max_connections`);
    const maxConnectionPoolsValue = field(threshold, 'max_connection_pools');
    const maxConnectionPools = maxConnectionPoolsValue === undefined
      ? undefined
      : parseUInt32Wrapper(maxConnectionPoolsValue, `${thresholdPath}.max_connection_pools`);
    const maxPendingRequestsValue = field(threshold, 'max_pending_requests');
    const maxPendingRequests = maxPendingRequestsValue === undefined
      ? 1_024
      : parseUInt32Wrapper(maxPendingRequestsValue, `${thresholdPath}.max_pending_requests`);
    const maxRequestsValue = field(threshold, 'max_requests');
    const maxRequests = maxRequestsValue === undefined
      ? 1_024
      : parseUInt32Wrapper(maxRequestsValue, `${thresholdPath}.max_requests`);
    const maxRetriesValue = field(threshold, 'max_retries');
    const maxRetries = maxRetriesValue === undefined
      ? 3
      : parseUInt32Wrapper(maxRetriesValue, `${thresholdPath}.max_retries`);
    if (!seen.has(priority)) {
      result.maxConnections[priority] = maxConnections;
      if (maxConnectionPools === undefined) delete result.maxConnectionPools[priority];
      else result.maxConnectionPools[priority] = maxConnectionPools;
      result.maxPendingRequests[priority] = maxPendingRequests;
      result.maxRequests[priority] = maxRequests;
      result.maxRetries[priority] = maxRetries;
    }
    seen.add(priority);
  }
  return result;
}
