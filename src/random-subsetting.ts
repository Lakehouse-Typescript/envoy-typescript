import { xxHash64Sequence } from './consistent-hash.js';

export interface RandomSubsettingEndpoint {
  endpointIndex: number;
  key: string;
}

export function selectRandomSubsetEndpointIndices(
  endpoints: readonly RandomSubsettingEndpoint[],
  subsetSize: number,
  clientIdentity: string,
): number[] {
  if (subsetSize <= 0 || endpoints.length === 0) return [];
  if (subsetSize >= endpoints.length) return endpoints.map((endpoint) => endpoint.endpointIndex);

  const selected = [...endpoints]
    .map((endpoint) => ({
      ...endpoint,
      score: xxHash64Sequence([clientIdentity, endpoint.key]),
    }))
    .sort((left, right) => left.score > right.score
      ? -1
      : left.score < right.score
        ? 1
        : Buffer.compare(Buffer.from(left.key, 'utf8'), Buffer.from(right.key, 'utf8'))
          || left.endpointIndex - right.endpointIndex)
    .slice(0, subsetSize);
  const selectedIndices = new Set(selected.map((endpoint) => endpoint.endpointIndex));
  return endpoints
    .filter((endpoint) => selectedIndices.has(endpoint.endpointIndex))
    .map((endpoint) => endpoint.endpointIndex);
}
