import type { EndpointLocality } from './config.js';

export interface LoadAwareLocalityGroupInput {
  key: string;
  hostCount: number;
  utilizationSamples: Array<{ utilization: number; lastReportAt: number }>;
}

export interface LoadAwareLocalitySettings {
  weightUpdatePeriodMs: number;
  smoothingTimeConstantMs: number;
  utilizationVarianceThreshold: number;
  remoteProbeFraction: number;
  weightExpirationPeriodMs: number;
}

export interface LoadAwareLocalityWeightState {
  signature: string;
  updatedAt: number;
  ewmaUtilization: Map<string, number>;
  localityWeights: Map<string, number>;
  allLocal: boolean;
  allOverloaded: boolean;
  localPreferred: boolean;
  probeActive: boolean;
  spillActive: boolean;
  staleLocalityCount: number;
}

export function localityIdentityKey(locality?: EndpointLocality): string {
  return JSON.stringify([locality?.region ?? '', locality?.zone ?? '', locality?.subZone ?? '']);
}

export function computeLoadAwareLocalityWeights(
  groups: readonly LoadAwareLocalityGroupInput[],
  localLocalityKey: string | undefined,
  settings: LoadAwareLocalitySettings,
  now: number,
  signature: string,
  previous?: LoadAwareLocalityWeightState,
): LoadAwareLocalityWeightState {
  if (previous !== undefined && previous.signature === signature
    && now - previous.updatedAt < settings.weightUpdatePeriodMs) return previous;

  const alpha = 1 - Math.exp(-settings.weightUpdatePeriodMs / settings.smoothingTimeConstantMs);
  const ewmaUtilization = new Map<string, number>();
  const utilizations = new Map<string, number>();
  const staleLocalities = new Set<string>();
  for (const group of groups) {
    const freshSamples = group.utilizationSamples.filter((sample) =>
      settings.weightExpirationPeriodMs === 0
      || now - sample.lastReportAt <= settings.weightExpirationPeriodMs);
    if (freshSamples.length > 0) {
      const average = freshSamples.reduce((sum, sample) => sum + sample.utilization, 0) / freshSamples.length;
      const oldUtilization = previous?.ewmaUtilization.get(group.key);
      const smoothed = oldUtilization === undefined
        ? average
        : alpha * average + (1 - alpha) * oldUtilization;
      ewmaUtilization.set(group.key, smoothed);
      utilizations.set(group.key, smoothed);
      continue;
    }
    const oldUtilization = previous?.ewmaUtilization.get(group.key);
    if (oldUtilization !== undefined) {
      ewmaUtilization.set(group.key, oldUtilization);
      utilizations.set(group.key, oldUtilization);
      staleLocalities.add(group.key);
    } else {
      utilizations.set(group.key, 0);
    }
  }

  const localityWeights = new Map<string, number>();
  let totalHosts = 0;
  for (const group of groups) {
    totalHosts += group.hostCount;
    const utilization = utilizations.get(group.key) ?? 0;
    const weight = staleLocalities.has(group.key)
      ? group.hostCount
      : group.hostCount * Math.max(0, 1 - utilization);
    localityWeights.set(group.key, weight);
  }

  let allLocal = false;
  let allOverloaded = false;
  let localPreferred = false;
  let probeActive = false;
  let spillActive = false;
  const totalBaseWeight = [...localityWeights.values()].reduce((sum, weight) => sum + weight, 0);
  if (totalBaseWeight === 0 && totalHosts > 0) {
    for (const group of groups) localityWeights.set(group.key, group.hostCount);
    allOverloaded = true;
  } else if (totalBaseWeight > 0 && localLocalityKey !== undefined) {
    const localGroup = groups.find((group) => group.key === localLocalityKey);
    const localHostCount = localGroup?.hostCount ?? 0;
    const remoteGroups = groups.filter((group) => group.key !== localLocalityKey);
    const remoteHosts = remoteGroups.reduce((sum, group) => sum + group.hostCount, 0);
    if (localHostCount > 0 && remoteHosts > 0) {
      const remoteUtilizationSum = remoteGroups.reduce(
        (sum, group) => sum + (utilizations.get(group.key) ?? 0) * group.hostCount,
        0,
      );
      const remoteAverage = remoteUtilizationSum / remoteHosts;
      const localUtilization = utilizations.get(localLocalityKey) ?? 0;
      if (localUtilization <= remoteAverage + settings.utilizationVarianceThreshold) {
        for (const group of groups) localityWeights.set(group.key, group.key === localLocalityKey ? 1 : 0);
        allLocal = true;
        localPreferred = true;
      } else {
        spillActive = true;
      }

      if (settings.remoteProbeFraction > 0) {
        const total = [...localityWeights.values()].reduce((sum, weight) => sum + weight, 0);
        const remoteWeight = total - (localityWeights.get(localLocalityKey) ?? 0);
        const remoteTarget = total * settings.remoteProbeFraction;
        if (remoteWeight < remoteTarget) {
          const takeFromLocal = Math.min(
            remoteTarget - remoteWeight,
            localityWeights.get(localLocalityKey) ?? 0,
          );
          localityWeights.set(localLocalityKey, (localityWeights.get(localLocalityKey) ?? 0) - takeFromLocal);
          for (const group of remoteGroups) {
            localityWeights.set(
              group.key,
              (localityWeights.get(group.key) ?? 0) + takeFromLocal * group.hostCount / remoteHosts,
            );
          }
          probeActive = true;
          allLocal = false;
        }
      }
    }
  }

  return {
    signature,
    updatedAt: now,
    ewmaUtilization,
    localityWeights,
    allLocal,
    allOverloaded,
    localPreferred,
    probeActive,
    spillActive,
    staleLocalityCount: staleLocalities.size,
  };
}
