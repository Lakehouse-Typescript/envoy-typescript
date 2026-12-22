import type { Endpoint, LbSubsetFallbackPolicy, LbSubsetSelector, SubsetLbConfig } from './config.js';

export interface SubsetEndpointSelection {
  endpointIndices: number[];
  singleHostPerSubset: boolean;
  usesGlobalFallbackPolicy: boolean;
}

function singleHostEndpoint(endpoints: Endpoint[], endpointIndices: number[]): number[] {
  let selectedIndex: number | undefined;
  let selectedPriority = Number.POSITIVE_INFINITY;
  for (const index of endpointIndices) {
    const priority = endpoints[index]?.priority ?? 0;
    if (priority < selectedPriority) {
      selectedIndex = index;
      selectedPriority = priority;
    }
  }
  return selectedIndex === undefined ? [] : [selectedIndex];
}

function metadataValueMatches(endpointValue: unknown, criteriaValue: unknown, listAsAny: boolean): boolean {
  if (listAsAny && Array.isArray(endpointValue)) {
    return endpointValue.some((value) => metadataValueMatches(value, criteriaValue, false));
  }
  if (Array.isArray(endpointValue) || Array.isArray(criteriaValue)) {
    if (!Array.isArray(endpointValue) || !Array.isArray(criteriaValue) || endpointValue.length !== criteriaValue.length) return false;
    return endpointValue.every((value, index) => metadataValueMatches(value, criteriaValue[index], false));
  }
  if (typeof endpointValue !== 'object' || endpointValue === null
    || typeof criteriaValue !== 'object' || criteriaValue === null) {
    return Object.is(endpointValue, criteriaValue);
  }
  const endpointEntries = Object.entries(endpointValue);
  const criteriaEntries = Object.entries(criteriaValue);
  return endpointEntries.length === criteriaEntries.length
    && criteriaEntries.every(([key, value]) => Object.hasOwn(endpointValue, key)
      && metadataValueMatches((endpointValue as Record<string, unknown>)[key], value, false));
}

function endpointMatchesMetadata(endpoint: Endpoint, criteria: Record<string, unknown>, listAsAny: boolean): boolean {
  const endpointMetadata = endpoint.lbMetadata ?? {};
  return Object.entries(criteria).every(([key, value]) => Object.hasOwn(endpointMetadata, key)
    && metadataValueMatches(endpointMetadata[key], value, listAsAny));
}

function matchingSelector(
  selectors: LbSubsetSelector[],
  criteria: Record<string, unknown>,
  allowRedundantKeys: boolean,
): { selector: LbSubsetSelector; criteria: Record<string, unknown> } | undefined {
  const criteriaKeys = Object.keys(criteria);
  const exact = selectors.find((selector) => selector.keys.length === criteriaKeys.length
    && selector.keys.every((key) => Object.hasOwn(criteria, key)));
  if (exact !== undefined) return { selector: exact, criteria };
  if (!allowRedundantKeys) return undefined;
  const matching = selectors
    .map((selector, index) => ({ selector, index }))
    .filter(({ selector }) => selector.keys.every((key) => Object.hasOwn(criteria, key)))
    .sort((left, right) => right.selector.keys.length - left.selector.keys.length || left.index - right.index)[0];
  if (matching === undefined) return undefined;
  return {
    selector: matching.selector,
    criteria: Object.fromEntries(matching.selector.keys.map((key) => [key, criteria[key]])),
  };
}

function fallbackSubset(
  endpoints: Endpoint[],
  indices: number[],
  config: SubsetLbConfig,
  fallbackPolicy: LbSubsetFallbackPolicy,
): SubsetEndpointSelection {
  if (fallbackPolicy === 'ANY_ENDPOINT') {
    return { endpointIndices: indices, singleHostPerSubset: false, usesGlobalFallbackPolicy: false };
  }
  if (fallbackPolicy !== 'DEFAULT_SUBSET') {
    return { endpointIndices: [], singleHostPerSubset: false, usesGlobalFallbackPolicy: false };
  }
  const defaultSubset = config.defaultSubset ?? {};
  return {
    endpointIndices: indices.filter((index) =>
      endpointMatchesMetadata(endpoints[index], defaultSubset, config.listAsAny)),
    singleHostPerSubset: false,
    usesGlobalFallbackPolicy: false,
  };
}

function resolveOneMetadata(
  endpoints: Endpoint[],
  config: SubsetLbConfig,
  criteria: Record<string, unknown>,
): SubsetEndpointSelection {
  const indices = endpoints.map((_, index) => index);
  const selectorMatch = matchingSelector(config.subsetSelectors, criteria, config.allowRedundantKeys);
  if (selectorMatch === undefined) {
    return {
      ...fallbackSubset(endpoints, indices, config, config.fallbackPolicy),
      usesGlobalFallbackPolicy: true,
    };
  }

  const { selector, criteria: selectedCriteria } = selectorMatch;
  const endpointIndices = indices.filter((index) =>
    endpointMatchesMetadata(endpoints[index], selectedCriteria, config.listAsAny));
  if (endpointIndices.length > 0) {
    return {
      endpointIndices: selector.singleHostPerSubset ? singleHostEndpoint(endpoints, endpointIndices) : endpointIndices,
      singleHostPerSubset: selector.singleHostPerSubset,
      usesGlobalFallbackPolicy: false,
    };
  }

  if (selector.fallbackPolicy === 'ANY_ENDPOINT') {
    return fallbackSubset(endpoints, indices, config, 'ANY_ENDPOINT');
  }
  if (selector.fallbackPolicy === 'DEFAULT_SUBSET') {
    return fallbackSubset(endpoints, indices, config, 'DEFAULT_SUBSET');
  }
  if (selector.fallbackPolicy === 'KEYS_SUBSET') {
    const reducedCriteria = Object.fromEntries(selector.fallbackKeysSubset.map((key) => [key, selectedCriteria[key]]));
    return resolveOneMetadata(endpoints, config, reducedCriteria);
  }
  if (selector.fallbackPolicy === 'NOT_DEFINED') {
    return {
      ...fallbackSubset(endpoints, indices, config, config.fallbackPolicy),
      usesGlobalFallbackPolicy: true,
    };
  }
  return { endpointIndices: [], singleHostPerSubset: false, usesGlobalFallbackPolicy: false };
}

export function selectSubsetEndpoints(
  endpoints: Endpoint[],
  config: SubsetLbConfig | undefined,
  routeMetadata: Record<string, unknown> | undefined,
): SubsetEndpointSelection | undefined {
  if (config === undefined) return undefined;
  const metadata = routeMetadata ?? {};
  const indices = endpoints.map((_, index) => index);
  if (config.metadataFallbackPolicy === 'FALLBACK_LIST') {
    if (Object.hasOwn(metadata, 'fallback_list')) {
      const fallbackList = metadata.fallback_list;
      const base = Object.fromEntries(Object.entries(metadata).filter(([key]) => key !== 'fallback_list'));
      if (!Array.isArray(fallbackList) || fallbackList.length === 0) {
        return resolveOneMetadata(endpoints, config, base);
      }
      let usesGlobalFallbackPolicy = false;
      for (const item of fallbackList) {
        const override = typeof item === 'object' && item !== null && !Array.isArray(item)
          ? item as Record<string, unknown>
          : {};
        const result = resolveOneMetadata(endpoints, config, { ...base, ...override });
        if (result.endpointIndices.length > 0) return result;
      if (result.usesGlobalFallbackPolicy
        && config.fallbackPolicy === 'DEFAULT_SUBSET'
        && config.panicModeAny) {
        return {
          endpointIndices: indices,
          singleHostPerSubset: false,
          usesGlobalFallbackPolicy: false,
        };
      }
        usesGlobalFallbackPolicy ||= result.usesGlobalFallbackPolicy;
      }
      return { endpointIndices: [], singleHostPerSubset: false, usesGlobalFallbackPolicy };
    }
  }
  return resolveOneMetadata(endpoints, config, metadata);
}
