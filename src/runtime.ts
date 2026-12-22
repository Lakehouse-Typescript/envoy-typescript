import type { RuntimeLayerConfig, RuntimeLayerValue } from './config.js';

export interface RuntimeSnapshotEntry {
  layer_values: string[];
  final_value: string;
}

export interface RuntimeSnapshot {
  layers: string[];
  entries: Record<string, RuntimeSnapshotEntry>;
}

export function runtimeSnapshot(layers: readonly RuntimeLayerConfig[]): RuntimeSnapshot {
  const keys = [...new Set(layers.flatMap((layer) => Object.keys(layer.values)))].sort();
  const entries = Object.fromEntries(keys.map((key) => {
    const layerValues = layers.map((layer) => layer.values[key]?.raw ?? '');
    let finalValue = '';
    for (const value of layerValues) {
      if (value.length > 0) finalValue = value;
    }
    return [key, { layer_values: layerValues, final_value: finalValue }];
  }));
  return { layers: layers.map((layer) => layer.name), entries };
}

function runtimeValueFractionPerMillion(value: RuntimeLayerValue, defaultPerMillion: number): number {
  if (value.fractionalPercent !== undefined) {
    const { numerator, denominator } = value.fractionalPercent;
    if (numerator > denominator) return 1_000_000;
    return Math.floor(numerator * 1_000_000 / denominator);
  }
  if (value.unsignedInteger === undefined) return defaultPerMillion;
  if (value.unsignedInteger > 100) return 1_000_000;
  return value.unsignedInteger * 10_000;
}

export function runtimeFractionPerMillion(
  layers: readonly RuntimeLayerConfig[],
  runtimeKey: string,
  defaultPerMillion: number,
): number {
  let activeValue: RuntimeLayerValue | undefined;
  for (const layer of layers) {
    const value = layer.values[runtimeKey];
    if (value !== undefined) activeValue = value;
  }
  return activeValue === undefined
    ? defaultPerMillion
    : runtimeValueFractionPerMillion(activeValue, defaultPerMillion);
}

export function runtimeInteger(
  layers: readonly RuntimeLayerConfig[],
  runtimeKey: string,
  defaultValue: number,
): number {
  let activeValue: RuntimeLayerValue | undefined;
  for (const layer of layers) {
    const value = layer.values[runtimeKey];
    if (value !== undefined) activeValue = value;
  }
  return activeValue?.unsignedInteger ?? defaultValue;
}

export function runtimeBoolean(
  layers: readonly RuntimeLayerConfig[],
  runtimeKey: string,
  defaultValue: boolean,
): boolean {
  let activeValue: RuntimeLayerValue | undefined;
  for (const layer of layers) {
    const value = layer.values[runtimeKey];
    if (value !== undefined) activeValue = value;
  }
  if (activeValue?.booleanValue !== undefined) return activeValue.booleanValue;
  if (activeValue?.raw === 'true') return true;
  if (activeValue?.raw === 'false') return false;
  return defaultValue;
}
