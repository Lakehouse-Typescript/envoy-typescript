import type { SetMetadataConfig } from './config.js';

function isMetadataStruct(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function copyMetadataValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(copyMetadataValue);
  if (isMetadataStruct(value)) {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, copyMetadataValue(entry)]));
  }
  return value;
}

function mergeMetadataStruct(
  existing: Record<string, unknown>,
  incoming: Record<string, unknown>,
): Record<string, unknown> {
  const merged = { ...existing };
  for (const [key, incomingValue] of Object.entries(incoming)) {
    const existingValue = merged[key];
    if (Array.isArray(existingValue) && Array.isArray(incomingValue)) {
      merged[key] = [...existingValue, ...incomingValue.map(copyMetadataValue)];
    } else if (isMetadataStruct(existingValue) && isMetadataStruct(incomingValue)) {
      merged[key] = mergeMetadataStruct(existingValue, incomingValue);
    } else {
      merged[key] = copyMetadataValue(incomingValue);
    }
  }
  return merged;
}

export function applySetMetadata(
  config: SetMetadataConfig,
  inputMetadata: ReadonlyMap<string, Record<string, unknown>>,
  recordOverwriteDenied?: () => void,
): Map<string, Record<string, unknown>> {
  const dynamicMetadata = new Map(inputMetadata);
  for (const entry of config.entries) {
    if (entry.value === undefined) continue;
    const existing = dynamicMetadata.get(entry.metadataNamespace);
    if (existing === undefined) {
      dynamicMetadata.set(entry.metadataNamespace, copyMetadataValue(entry.value) as Record<string, unknown>);
    } else if (entry.allowOverwrite) {
      dynamicMetadata.set(entry.metadataNamespace, mergeMetadataStruct(existing, entry.value));
    } else {
      recordOverwriteDenied?.();
    }
  }
  return dynamicMetadata;
}

export function applySetTypedMetadata(
  config: SetMetadataConfig,
  inputMetadata: ReadonlyMap<string, Record<string, unknown>>,
  recordOverwriteDenied?: () => void,
): Map<string, Record<string, unknown>> {
  const typedDynamicMetadata = new Map(inputMetadata);
  for (const entry of config.entries) {
    if (entry.typedValue === undefined) continue;
    const existing = typedDynamicMetadata.get(entry.metadataNamespace);
    if (existing === undefined || entry.allowOverwrite) {
      typedDynamicMetadata.set(
        entry.metadataNamespace,
        copyMetadataValue(entry.typedValue) as Record<string, unknown>,
      );
    } else {
      recordOverwriteDenied?.();
    }
  }
  return typedDynamicMetadata;
}
