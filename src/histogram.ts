import { safeRegexMatches } from './regex.js';
import type { CorsOriginMatcher, HistogramBucketSetting } from './config.js';

export const ENVOY_HISTOGRAM_BUCKETS = [
  0.5,
  1,
  5,
  10,
  25,
  50,
  100,
  250,
  500,
  1_000,
  2_500,
  5_000,
  10_000,
  30_000,
  60_000,
  300_000,
  600_000,
  1_800_000,
  3_600_000,
] as const;

export const ENVOY_HISTOGRAM_QUANTILES = [0, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 0.995, 0.999, 1] as const;
export const ENVOY_HISTOGRAM_PERCENTILES = ENVOY_HISTOGRAM_QUANTILES;

const CIRCLLHIST_MIN_EXPONENT = -128;
const CIRCLLHIST_MAX_EXPONENT = 127;
const CIRCLLHIST_BUCKETS_PER_EXPONENT = 90;

interface CircllhistBin {
  key: number;
  lowerBound: number;
  width: number;
}

function circllhistMidpoint(lowerBound: number, width: number): number {
  if (lowerBound === 0 || width === 0) return lowerBound;
  const upperBound = lowerBound + width;
  return lowerBound + width * (lowerBound / (lowerBound + upperBound));
}

function circllhistBinForKey(key: number): Pick<CircllhistBin, 'lowerBound' | 'width'> {
  if (key === -1) return { lowerBound: 0, width: 0 };
  const exponent = Math.floor(key / CIRCLLHIST_BUCKETS_PER_EXPONENT) + CIRCLLHIST_MIN_EXPONENT;
  const significantDigit = key % CIRCLLHIST_BUCKETS_PER_EXPONENT + 10;
  const magnitude = 10 ** exponent;
  return {
    lowerBound: (significantDigit / 10) * magnitude,
    width: magnitude / 10,
  };
}

function circllhistBin(value: number): CircllhistBin | null {
  if (value === 0) return { key: -1, lowerBound: 0, width: 0 };

  let exponent = Math.floor(Math.log10(value));
  if (exponent < CIRCLLHIST_MIN_EXPONENT) return { key: -1, lowerBound: 0, width: 0 };
  if (exponent > CIRCLLHIST_MAX_EXPONENT) return null;

  let scaled = value / (10 ** exponent);
  while (scaled < 1 && exponent > CIRCLLHIST_MIN_EXPONENT) {
    exponent -= 1;
    scaled *= 10;
  }
  while (scaled >= 10 && exponent < CIRCLLHIST_MAX_EXPONENT) {
    exponent += 1;
    scaled /= 10;
  }

  let significantDigit = Math.floor(scaled * 10 + 1e-13);
  if (significantDigit >= 100) {
    exponent += 1;
    significantDigit = 10;
  }
  if (exponent < CIRCLLHIST_MIN_EXPONENT) return { key: -1, lowerBound: 0, width: 0 };
  if (exponent > CIRCLLHIST_MAX_EXPONENT || significantDigit < 10) return null;

  const magnitude = 10 ** exponent;
  return {
    key: (exponent - CIRCLLHIST_MIN_EXPONENT) * CIRCLLHIST_BUCKETS_PER_EXPONENT + significantDigit - 10,
    lowerBound: (significantDigit / 10) * magnitude,
    width: magnitude / 10,
  };
}

export interface HistogramBucket {
  upper_bound: number;
  interval: number;
  cumulative: number;
}

export interface HistogramDetailBucket {
  lower_bound: number;
  width: number;
  count: number;
}

export interface HistogramQuantileValue {
  interval: number | null;
  cumulative: number;
}

export interface HistogramSnapshot {
  name: string;
  used: boolean;
  buckets: number[];
  intervalCount: number;
  intervalSum: number;
  cumulativeCount: number;
  cumulativeSum: number;
  intervalQuantiles: Array<number | null>;
  cumulativeQuantiles: Array<number | null>;
  intervalBuckets: number[];
  cumulativeBuckets: number[];
  intervalDetails: HistogramDetailBucket[];
  cumulativeDetails: HistogramDetailBucket[];
}

export type HistogramBucketMode = 'summary' | 'cumulative' | 'disjoint' | 'detailed';

function stringMatcherMatches(matcher: CorsOriginMatcher, value: string): boolean {
  if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, value);
  const actual = matcher.ignoreCase ? value.toLowerCase() : value;
  const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
  if (matcher.kind === 'exact') return actual === expected;
  if (matcher.kind === 'prefix') return actual.startsWith(expected);
  if (matcher.kind === 'suffix') return actual.endsWith(expected);
  return actual.includes(expected);
}

export function histogramJsonRecord(snapshots: HistogramSnapshot[], mode: HistogramBucketMode): Record<string, unknown> {
  if (mode === 'summary') {
    return {
      histograms: {
        supported_quantiles: ENVOY_HISTOGRAM_QUANTILES.map((quantile) => quantile * 100),
        computed_quantiles: snapshots.map((histogram) => ({
          name: histogram.name,
          values: ENVOY_HISTOGRAM_QUANTILES.map((quantile) => {
            const index = ENVOY_HISTOGRAM_PERCENTILES.indexOf(quantile);
            return {
              interval: histogram.intervalQuantiles[index] ?? null,
              cumulative: histogram.cumulativeQuantiles[index] ?? null,
            };
          }),
        })),
      },
    };
  }
  if (mode === 'cumulative' || mode === 'disjoint') {
    return {
      histograms: snapshots.map((histogram) => ({
        name: histogram.name,
        buckets: histogram.buckets.map((upperBound, index) => {
          const interval = histogram.intervalBuckets[index]!;
          const cumulative = histogram.cumulativeBuckets[index]!;
          if (mode === 'cumulative') return { upper_bound: upperBound, interval, cumulative };
          const previousInterval = index === 0 ? 0 : histogram.intervalBuckets[index - 1]!;
          const previousCumulative = index === 0 ? 0 : histogram.cumulativeBuckets[index - 1]!;
          return {
            upper_bound: upperBound,
            interval: interval - previousInterval,
            cumulative: cumulative - previousCumulative,
          };
        }),
      })),
    };
  }
  return {
    histograms: {
      supported_percentiles: ENVOY_HISTOGRAM_PERCENTILES.map((quantile) => quantile * 100),
      details: snapshots.map((histogram) => ({
        name: histogram.name,
        totals: histogram.cumulativeDetails,
        intervals: histogram.intervalDetails,
        percentiles: histogram.cumulativeQuantiles.map((cumulative, index) => ({
          interval: histogram.intervalQuantiles[index] ?? null,
          cumulative,
        })),
      })),
    },
  };
}

export function histogramText(snapshots: HistogramSnapshot[], mode: HistogramBucketMode): string {
  return snapshots.map((histogram) => {
    if (mode === 'summary') {
      const summary = ENVOY_HISTOGRAM_QUANTILES.map((quantile, index) => {
        const percentileIndex = ENVOY_HISTOGRAM_PERCENTILES.indexOf(quantile);
        const intervalValue = histogram.intervalQuantiles[percentileIndex];
        const cumulativeValue = histogram.cumulativeQuantiles[percentileIndex];
        const interval = intervalValue === null ? 'nan' : String(intervalValue);
        const cumulative = cumulativeValue === null ? 'nan' : String(cumulativeValue);
        return `P${quantile * 100}(${interval},${cumulative})`;
      }).join(' ');
      return `${histogram.name}: ${summary}`;
    }
    if (mode === 'detailed') {
      const details = (buckets: HistogramDetailBucket[]): string => buckets
        .map(({ lower_bound, width, count }) => `${lower_bound},${width}:${count}`)
        .join(', ');
      const summary = ENVOY_HISTOGRAM_PERCENTILES.map((quantile, index) => {
        const intervalValue = histogram.intervalQuantiles[index];
        const cumulativeValue = histogram.cumulativeQuantiles[index];
        const interval = intervalValue === null ? 'nan' : String(intervalValue);
        const cumulative = cumulativeValue === null ? 'nan' : String(cumulativeValue);
        return `P${quantile * 100}(${interval},${cumulative})`;
      }).join(' ');
      return `${histogram.name}:\n  totals=${details(histogram.cumulativeDetails)}\n  intervals=${details(histogram.intervalDetails)}\n  summary=${summary}`;
    }
    const buckets = histogram.buckets.map((upperBound, index) => {
      const intervalCount = histogram.intervalBuckets[index]!;
      const cumulativeCount = histogram.cumulativeBuckets[index]!;
      const interval = mode === 'disjoint' && index > 0
        ? intervalCount - histogram.intervalBuckets[index - 1]!
        : intervalCount;
      const cumulative = mode === 'disjoint' && index > 0
        ? cumulativeCount - histogram.cumulativeBuckets[index - 1]!
        : cumulativeCount;
      return `B${upperBound}(${interval},${cumulative})`;
    }).join(' ');
    return `${histogram.name}: ${buckets}`;
  }).join('\n');
}

export function histogramPrometheus(snapshots: HistogramSnapshot[], summary: boolean): string {
  return snapshots.flatMap((histogram) => {
    const metric = `envoy_${histogram.name.replace(/[^a-zA-Z0-9_]/g, '_')}`;
    if (summary) {
      const lines = [`# TYPE ${metric} summary`];
      for (let index = 0; index < ENVOY_HISTOGRAM_QUANTILES.length; index += 1) {
        const percentileIndex = ENVOY_HISTOGRAM_PERCENTILES.indexOf(ENVOY_HISTOGRAM_QUANTILES[index]!);
        const value = histogram.intervalQuantiles[percentileIndex];
        lines.push(`${metric}{quantile="${ENVOY_HISTOGRAM_QUANTILES[index]}"} ${value ?? 'nan'}`);
      }
      lines.push(`${metric}_sum ${histogram.intervalSum}`, `${metric}_count ${histogram.intervalCount}`);
      return lines;
    }
    const lines = [`# TYPE ${metric} histogram`];
    for (let index = 0; index < histogram.buckets.length; index += 1) {
      lines.push(`${metric}_bucket{le="${histogram.buckets[index]}"} ${histogram.cumulativeBuckets[index]}`);
    }
    lines.push(
      `${metric}_bucket{le="+Inf"} ${histogram.cumulativeCount}`,
      `${metric}_sum ${histogram.cumulativeSum}`,
      `${metric}_count ${histogram.cumulativeCount}`,
    );
    return lines;
  }).join('\n');
}

class BoundedDistribution {
  private readonly logarithmicBuckets = new Map<number, number>();
  private readonly bucketCounts: number[];
  private count = 0;

  constructor(private readonly bucketBounds: number[]) {
    this.bucketCounts = Array<number>(bucketBounds.length).fill(0);
  }

  record(value: number): void {
    const normalized = Number.isFinite(value) ? Math.max(0, value) : 0;
    this.count += 1;
    const bin = circllhistBin(normalized);
    if (bin !== null) {
      this.logarithmicBuckets.set(bin.key, (this.logarithmicBuckets.get(bin.key) ?? 0) + 1);
    }
    for (let index = 0; index < this.bucketBounds.length; index += 1) {
      if (bin === null || bin.lowerBound > this.bucketBounds[index]!) continue;
      this.bucketCounts[index] = this.bucketCounts[index]! + 1;
    }
  }

  sampleCount(): number {
    return this.count;
  }

  sampleSum(): number {
    let sum = 0;
    for (const [key, count] of [...this.logarithmicBuckets.entries()].sort(([left], [right]) => left - right)) {
      const bin = circllhistBinForKey(key);
      sum += circllhistMidpoint(bin.lowerBound, bin.width) * count;
    }
    return sum;
  }

  computedBuckets(): number[] {
    return [...this.bucketCounts];
  }

  merge(other: BoundedDistribution): void {
    this.count += other.count;
    for (const [key, count] of other.logarithmicBuckets) {
      this.logarithmicBuckets.set(key, (this.logarithmicBuckets.get(key) ?? 0) + count);
    }
    for (let index = 0; index < this.bucketCounts.length; index += 1) {
      this.bucketCounts[index] = this.bucketCounts[index]! + other.bucketCounts[index]!;
    }
  }

  quantile(quantile: number): number | null {
    const bins = [...this.logarithmicBuckets.entries()].sort(([left], [right]) => left - right);
    const totalCount = bins.reduce((total, [, count]) => total + count, 0);
    if (totalCount === 0) return null;

    const target = quantile * totalCount;
    let lowerCount = 0;
    for (const [key, count] of bins) {
      const upperCount = lowerCount + count;
      const bin = circllhistBinForKey(key);
      if (upperCount >= target) {
        if (bin.width === 0) return bin.lowerBound;
        const sampleRank = target === lowerCount ? 1 : Math.ceil(target - lowerCount);
        return bin.lowerBound + (sampleRank / (count + 1)) * bin.width;
      }
      lowerCount = upperCount;
    }
    return null;
  }

  details(): HistogramDetailBucket[] {
    return [...this.logarithmicBuckets.entries()]
      .sort(([left], [right]) => left - right)
      .map(([key, count]) => {
        const bin = circllhistBinForKey(key);
        return { lower_bound: bin.lowerBound, width: bin.width, count };
      });
  }
}

class HistogramState {
  interval: BoundedDistribution;
  pendingInterval: BoundedDistribution;
  cumulative: BoundedDistribution;
  used = false;

  constructor(readonly buckets: number[]) {
    this.interval = new BoundedDistribution(buckets);
    this.pendingInterval = new BoundedDistribution(buckets);
    this.cumulative = new BoundedDistribution(buckets);
  }

  record(value: number): void {
    this.pendingInterval.record(value);
    this.used = true;
  }

  flush(): void {
    this.interval = this.pendingInterval;
    this.cumulative.merge(this.pendingInterval);
    this.pendingInterval = new BoundedDistribution(this.buckets);
  }
}

export class HistogramRegistry {
  private readonly values = new Map<string, HistogramState>();
  private readonly bucketSettings: HistogramBucketSetting[];

  constructor(bucketSettings: HistogramBucketSetting[] = []) {
    this.bucketSettings = bucketSettings.map((setting) => ({
      ...setting,
      buckets: [...setting.buckets].sort((left, right) => left - right),
    }));
  }

  private bucketsFor(name: string): number[] {
    for (const setting of this.bucketSettings) {
      if (setting.buckets.length === 0) continue;
      if (stringMatcherMatches(setting.match, name)) return setting.buckets;
    }
    return [...ENVOY_HISTOGRAM_BUCKETS];
  }

  record(name: string, value: number): void {
    let histogram = this.values.get(name);
    if (histogram === undefined) {
      histogram = new HistogramState(this.bucketsFor(name));
      this.values.set(name, histogram);
    }
    histogram.record(value);
  }

  flush(): void {
    for (const histogram of this.values.values()) histogram.flush();
  }

  snapshot(): HistogramSnapshot[] {
    return [...this.values.entries()]
      .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)
      .map(([name, histogram]) => ({
        name,
        used: histogram.used,
        buckets: [...histogram.buckets],
        intervalCount: histogram.interval.sampleCount(),
        intervalSum: histogram.interval.sampleSum(),
        cumulativeCount: histogram.cumulative.sampleCount(),
        cumulativeSum: histogram.cumulative.sampleSum(),
        intervalQuantiles: ENVOY_HISTOGRAM_PERCENTILES.map((quantile) => histogram.interval.quantile(quantile)),
        cumulativeQuantiles: ENVOY_HISTOGRAM_PERCENTILES.map((quantile) => histogram.cumulative.quantile(quantile)),
        intervalBuckets: histogram.interval.computedBuckets(),
        cumulativeBuckets: histogram.cumulative.computedBuckets(),
        intervalDetails: histogram.interval.details(),
        cumulativeDetails: histogram.cumulative.details(),
      }));
  }
}
