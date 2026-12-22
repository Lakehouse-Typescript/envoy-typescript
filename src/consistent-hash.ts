const mask64 = (1n << 64n) - 1n;
const prime1 = 11_400_714_785_074_694_791n;
const prime2 = 14_029_467_366_897_019_727n;
const prime3 = 1_609_587_929_392_839_161n;
const prime4 = 9_650_029_242_287_828_579n;
const prime5 = 2_870_177_450_012_600_261n;

function rotateLeft64(value: bigint, distance: bigint): bigint {
  return ((value << distance) | (value >> (64n - distance))) & mask64;
}

function xxHashRound(accumulator: bigint, input: bigint): bigint {
  return rotateLeft64((accumulator + input * prime2) & mask64, 31n) * prime1 & mask64;
}

function xxHashMergeRound(accumulator: bigint, value: bigint): bigint {
  let merged = accumulator ^ xxHashRound(0n, value);
  return (merged * prime1 + prime4) & mask64;
}

export function xxHash64(input: string | Buffer, seed = 0n): bigint {
  const bytes = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  const length = bytes.length;
  let offset = 0;
  let hash: bigint;

  if (length >= 32) {
    let v1 = (seed + prime1 + prime2) & mask64;
    let v2 = (seed + prime2) & mask64;
    let v3 = seed & mask64;
    let v4 = (seed - prime1) & mask64;
    const limit = length - 32;
    while (offset <= limit) {
      v1 = xxHashRound(v1, bytes.readBigUInt64LE(offset));
      v2 = xxHashRound(v2, bytes.readBigUInt64LE(offset + 8));
      v3 = xxHashRound(v3, bytes.readBigUInt64LE(offset + 16));
      v4 = xxHashRound(v4, bytes.readBigUInt64LE(offset + 24));
      offset += 32;
    }
    hash = (rotateLeft64(v1, 1n) + rotateLeft64(v2, 7n) + rotateLeft64(v3, 12n) + rotateLeft64(v4, 18n)) & mask64;
    hash = xxHashMergeRound(hash, v1);
    hash = xxHashMergeRound(hash, v2);
    hash = xxHashMergeRound(hash, v3);
    hash = xxHashMergeRound(hash, v4);
  } else {
    hash = (seed + prime5) & mask64;
  }

  hash = (hash + BigInt(length)) & mask64;
  while (offset + 8 <= length) {
    const lane = xxHashRound(0n, bytes.readBigUInt64LE(offset));
    hash ^= lane;
    hash = (rotateLeft64(hash, 27n) * prime1 + prime4) & mask64;
    offset += 8;
  }
  if (offset + 4 <= length) {
    hash ^= BigInt(bytes.readUInt32LE(offset)) * prime1 & mask64;
    hash = (rotateLeft64(hash, 23n) * prime2 + prime3) & mask64;
    offset += 4;
  }
  while (offset < length) {
    hash ^= BigInt(bytes[offset]) * prime5 & mask64;
    hash = rotateLeft64(hash, 11n) * prime1 & mask64;
    offset += 1;
  }
  hash ^= hash >> 33n;
  hash = hash * prime2 & mask64;
  hash ^= hash >> 29n;
  hash = hash * prime3 & mask64;
  hash ^= hash >> 32n;
  return hash & mask64;
}

export function xxHash64Sequence(values: readonly string[]): bigint {
  let seed = 0n;
  for (const value of values) seed = xxHash64(value, seed);
  return seed;
}

const murmurMultiplier = 0xc6a4a7935bd1e995n;

export function murmurHash2(input: string | Buffer, seed = 0xc70f6907n): bigint {
  const bytes = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  const length = bytes.length;
  const alignedLength = length & ~7;
  let hash = (seed ^ (BigInt(length) * murmurMultiplier & mask64)) & mask64;
  for (let offset = 0; offset < alignedLength; offset += 8) {
    let data = bytes.readBigUInt64LE(offset) * murmurMultiplier & mask64;
    data ^= data >> 47n;
    data = data * murmurMultiplier & mask64;
    hash ^= data;
    hash = hash * murmurMultiplier & mask64;
  }
  if (alignedLength !== length) {
    let data = 0n;
    for (let index = length - 1; index >= alignedLength; index -= 1) {
      data = (data << 8n) | BigInt(bytes[index]);
    }
    hash ^= data;
    hash = hash * murmurMultiplier & mask64;
  }
  hash ^= hash >> 47n;
  hash = hash * murmurMultiplier & mask64;
  hash ^= hash >> 47n;
  return hash & mask64;
}

export interface ConsistentHashHost {
  endpointIndex: number;
  key: string;
  weight: number;
}

export type ConsistentHashTable =
  | { kind: 'ring'; entries: Array<{ hash: bigint; endpointIndex: number }> }
  | { kind: 'maglev'; entries: number[] };

export function createRingHashTable(
  hosts: readonly ConsistentHashHost[],
  minimumRingSize: number,
  maximumRingSize: number,
  hashFunction: 'XX_HASH' | 'MURMUR_HASH_2',
): ConsistentHashTable {
  const eligibleHosts = hosts.filter((host) => host.weight > 0);
  if (eligibleHosts.length === 0) return { kind: 'ring', entries: [] };
  const totalWeight = eligibleHosts.reduce((total, host) => total + host.weight, 0);
  const normalized = eligibleHosts.map((host) => ({ ...host, weight: host.weight / totalWeight }));
  const minimumNormalizedWeight = normalized.reduce((minimum, host) => Math.min(minimum, host.weight), Infinity);
  const scale = Math.min(
    Math.ceil(minimumNormalizedWeight * minimumRingSize) / minimumNormalizedWeight,
    maximumRingSize,
  );
  let currentHashes = 0;
  let targetHashes = 0;
  const entries: Array<{ hash: bigint; endpointIndex: number; order: number }> = [];
  for (const host of normalized) {
    targetHashes += scale * host.weight;
    let replica = 0;
    while (currentHashes < targetHashes) {
      const key = `${host.key}_${replica}`;
      entries.push({
        hash: hashFunction === 'MURMUR_HASH_2' ? murmurHash2(key) : xxHash64(key),
        endpointIndex: host.endpointIndex,
        order: entries.length,
      });
      replica += 1;
      currentHashes += 1;
    }
  }
  entries.sort((left, right) => left.hash < right.hash ? -1 : left.hash > right.hash ? 1 : left.order - right.order);
  return { kind: 'ring', entries: entries.map(({ hash, endpointIndex }) => ({ hash, endpointIndex })) };
}

export function createMaglevTable(hosts: readonly ConsistentHashHost[], tableSize: number): ConsistentHashTable {
  const eligibleHosts = hosts.filter((host) => host.weight > 0);
  if (eligibleHosts.length === 0) return { kind: 'maglev', entries: [] };
  if (eligibleHosts.length === 1) return { kind: 'maglev', entries: [eligibleHosts[0].endpointIndex] };
  const totalWeight = eligibleHosts.reduce((total, host) => total + host.weight, 0);
  const normalized = eligibleHosts
    .map((host) => ({ ...host, weight: host.weight / totalWeight }))
    .sort((left, right) => Buffer.compare(Buffer.from(left.key, 'utf8'), Buffer.from(right.key, 'utf8'))
      || left.endpointIndex - right.endpointIndex);
  const maximumNormalizedWeight = normalized.reduce((maximum, host) => Math.max(maximum, host.weight), 0);
  const state = normalized.map((host) => {
    const keyHash = xxHash64(host.key);
    return {
      host,
      offset: Number(keyHash % BigInt(tableSize)),
      skip: Number((xxHash64(host.key, 1n) % BigInt(tableSize - 1)) + 1n),
      next: 0,
      currentPermutation: 0,
      targetWeight: 0,
    };
  });
  for (const entry of state) entry.currentPermutation = entry.offset;
  const table = new Array<number>(tableSize).fill(-1);
  let tableIndex = 0;
  for (let iteration = 1; tableIndex < tableSize; iteration += 1) {
    for (const entry of state) {
      if (tableIndex >= tableSize) break;
      if (iteration * entry.host.weight < entry.targetWeight) continue;
      entry.targetWeight += maximumNormalizedWeight;
      let position = entry.currentPermutation;
      while (table[position] !== -1) {
        entry.next += 1;
        position = (position + entry.skip) % tableSize;
      }
      table[position] = entry.host.endpointIndex;
      entry.next += 1;
      entry.currentPermutation = (position + entry.skip) % tableSize;
      tableIndex += 1;
    }
  }
  return { kind: 'maglev', entries: table };
}

export function selectConsistentHashEndpoint(
  table: ConsistentHashTable,
  hash: bigint,
  attempt = 0,
): number | undefined {
  if (table.entries.length === 0) return undefined;
  if (table.kind === 'maglev') {
    const adjustedHash = attempt === 0 ? hash : hash ^ (mask64 - BigInt(attempt) + 1n);
    return table.entries[Number((adjustedHash & mask64) % BigInt(table.entries.length))];
  }
  const target = hash & mask64;
  let low = 0;
  let high = table.entries.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if (table.entries[middle].hash < target) low = middle + 1;
    else high = middle;
  }
  const ringIndex = low === table.entries.length ? 0 : low;
  return table.entries[(ringIndex + attempt) % table.entries.length]?.endpointIndex;
}
