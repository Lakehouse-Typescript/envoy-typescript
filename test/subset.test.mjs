import assert from 'node:assert/strict';
import test from 'node:test';
import { selectSubsetEndpoints } from '../dist/subset.js';

function endpoint(lbMetadata, priority = 0) {
  return { lbMetadata, priority };
}

function subsetConfig(overrides = {}) {
  return {
    fallbackPolicy: 'NO_FALLBACK',
    subsetSelectors: [{
      keys: ['version'],
      fallbackPolicy: 'NOT_DEFINED',
      fallbackKeysSubset: [],
      singleHostPerSubset: false,
    }],
    allowRedundantKeys: false,
    localityWeightAware: false,
    scaleLocalityWeight: false,
    panicModeAny: false,
    listAsAny: false,
    metadataFallbackPolicy: 'METADATA_NO_FALLBACK',
    ...overrides,
  };
}

test('selects matching subset endpoints and chooses the most specific redundant-key selector', () => {
  const endpoints = [
    endpoint({ version: 'v1', stage: 'stable' }),
    endpoint({ version: 'v1' }),
  ];
  const config = subsetConfig({
    subsetSelectors: [
      { keys: ['version'], fallbackPolicy: 'NOT_DEFINED', fallbackKeysSubset: [], singleHostPerSubset: false },
      { keys: ['version', 'stage'], fallbackPolicy: 'NOT_DEFINED', fallbackKeysSubset: [], singleHostPerSubset: false },
    ],
    allowRedundantKeys: true,
  });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, {
    version: 'v1',
    stage: 'stable',
    redundant: true,
  }), {
    endpointIndices: [0],
    singleHostPerSubset: false,
    usesGlobalFallbackPolicy: false,
  });
});

test('uses list-valued endpoint metadata when list-as-any is enabled', () => {
  const endpoints = [endpoint({ version: ['v1', 'v2'] })];
  const config = subsetConfig({ listAsAny: true });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, { version: 'v2' })?.endpointIndices, [0]);
  assert.deepEqual(selectSubsetEndpoints(endpoints, subsetConfig(), { version: 'v2' })?.endpointIndices, []);
});

test('retries a reduced selector for keys-subset fallback', () => {
  const endpoints = [
    endpoint({ version: 'v1' }),
    endpoint({ version: 'v1', stage: 'stable' }),
  ];
  const config = subsetConfig({
    subsetSelectors: [
      { keys: ['version'], fallbackPolicy: 'NOT_DEFINED', fallbackKeysSubset: [], singleHostPerSubset: false },
      { keys: ['version', 'stage'], fallbackPolicy: 'KEYS_SUBSET', fallbackKeysSubset: ['version'], singleHostPerSubset: false },
    ],
  });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, { version: 'v1', stage: 'canary' })?.endpointIndices, [0, 1]);
});

test('tries fallback-list metadata in order and does not return to the original criteria', () => {
  const endpoints = [endpoint({ version: 'stable' }), endpoint({ version: 'canary' })];
  const config = subsetConfig({ metadataFallbackPolicy: 'FALLBACK_LIST' });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, {
    version: 'missing',
    fallback_list: [{ version: 'canary' }, { version: 'stable' }],
  })?.endpointIndices, [1]);
  assert.deepEqual(selectSubsetEndpoints(endpoints, config, {
    version: 'stable',
    fallback_list: [{ version: 'missing' }],
  })?.endpointIndices, []);
});

test('applies panic-mode-any before trying later metadata fallback variants', () => {
  const endpoints = [endpoint({ version: 'stable' }), endpoint({ version: 'canary' })];
  const config = subsetConfig({
    fallbackPolicy: 'DEFAULT_SUBSET',
    defaultSubset: { version: 'missing' },
    panicModeAny: true,
    metadataFallbackPolicy: 'FALLBACK_LIST',
  });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, {
    version: 'unknown',
    fallback_list: [{ version: 'also-unknown' }, { version: 'canary' }],
  })?.endpointIndices, [0, 1]);
});

test('applies global default-subset fallback', () => {
  const endpoints = [endpoint({ version: 'stable' }), endpoint({ version: 'canary' })];
  const config = subsetConfig({
    fallbackPolicy: 'DEFAULT_SUBSET',
    defaultSubset: { version: 'stable' },
  });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, { version: 'missing' })?.endpointIndices, [0]);
});

test('treats an empty default subset as all endpoints', () => {
  const endpoints = [endpoint({ version: 'stable' }), endpoint({ version: 'canary' })];
  const config = subsetConfig({ fallbackPolicy: 'DEFAULT_SUBSET' });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, { stage: 'preview' })?.endpointIndices, [0, 1]);
});

test('applies global any-endpoint fallback when selector metadata is unavailable', () => {
  const endpoints = [endpoint({ version: 'stable' }), endpoint({ version: 'canary' })];
  const config = subsetConfig({ fallbackPolicy: 'ANY_ENDPOINT' });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, { stage: 'preview' }), {
    endpointIndices: [0, 1],
    singleHostPerSubset: false,
    usesGlobalFallbackPolicy: true,
  });
});

test('applies selector-specific any-endpoint and default-subset fallbacks', () => {
  const endpoints = [endpoint({ version: 'stable' }), endpoint({ version: 'canary' })];
  const anyEndpoint = subsetConfig({
    subsetSelectors: [{
      keys: ['version'],
      fallbackPolicy: 'ANY_ENDPOINT',
      fallbackKeysSubset: [],
      singleHostPerSubset: false,
    }],
  });
  assert.deepEqual(selectSubsetEndpoints(endpoints, anyEndpoint, { version: 'preview' })?.endpointIndices, [0, 1]);

  const defaultSubset = subsetConfig({
    fallbackPolicy: 'ANY_ENDPOINT',
    subsetSelectors: [{
      keys: ['version'],
      fallbackPolicy: 'DEFAULT_SUBSET',
      fallbackKeysSubset: [],
      singleHostPerSubset: false,
    }],
  });
  assert.deepEqual(selectSubsetEndpoints(endpoints, defaultSubset, { version: 'preview' })?.endpointIndices, [0, 1]);
});

test('keeps an explicit selector no-fallback result within that selector', () => {
  const endpoints = [endpoint({ version: 'stable' })];
  const config = subsetConfig({
    fallbackPolicy: 'ANY_ENDPOINT',
    subsetSelectors: [{
      keys: ['version'],
      fallbackPolicy: 'NO_FALLBACK',
      fallbackKeysSubset: [],
      singleHostPerSubset: false,
    }],
  });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, { version: 'preview' }), {
    endpointIndices: [],
    singleHostPerSubset: false,
    usesGlobalFallbackPolicy: false,
  });
});

test('single-host subsets prefer the first host in the highest priority', () => {
  const endpoints = [
    endpoint({ version: 'v1' }, 2),
    endpoint({ version: 'v1' }, 0),
    endpoint({ version: 'v1' }, 0),
  ];
  const config = subsetConfig({
    subsetSelectors: [{
      keys: ['version'],
      fallbackPolicy: 'NOT_DEFINED',
      fallbackKeysSubset: [],
      singleHostPerSubset: true,
    }],
  });

  assert.deepEqual(selectSubsetEndpoints(endpoints, config, { version: 'v1' }), {
    endpointIndices: [1],
    singleHostPerSubset: true,
    usesGlobalFallbackPolicy: false,
  });
});

test('marks global default-subset selection for panic-mode fallback', () => {
  const config = subsetConfig({
    fallbackPolicy: 'DEFAULT_SUBSET',
    defaultSubset: { version: 'missing' },
    panicModeAny: true,
  });

  assert.deepEqual(selectSubsetEndpoints([endpoint({ version: 'stable' })], config, { version: 'unknown' }), {
    endpointIndices: [],
    singleHostPerSubset: false,
    usesGlobalFallbackPolicy: true,
  });
});
