import assert from 'node:assert/strict';
import test from 'node:test';
import {
  ENVOY_HISTOGRAM_QUANTILES,
  ENVOY_HISTOGRAM_PERCENTILES,
  HistogramRegistry,
  histogramJsonRecord,
  histogramPrometheus,
  histogramText,
} from '../dist/histogram.js';

test('keeps cumulative histogram totals and flushes bounded interval samples', () => {
  const registry = new HistogramRegistry();
  registry.record('http.ingress.downstream_rq_time', 1.25);
  registry.record('http.ingress.downstream_rq_time', 12.5);

  let [histogram] = registry.snapshot();
  assert.equal(histogram.used, true);
  assert.equal(histogram.intervalCount, 0);
  assert.equal(histogram.cumulativeCount, 0);
  assert.ok(histogram.intervalQuantiles.every((value) => value === null));
  assert.ok(histogram.cumulativeQuantiles.every((value) => value === null));
  const unflushedSummary = histogramJsonRecord([histogram], 'summary');
  assert.deepEqual(unflushedSummary.histograms.computed_quantiles[0].values[0], {
    interval: null,
    cumulative: null,
  });
  assert.match(histogramText([histogram], 'summary'), /P0\(nan,nan\)/);
  assert.match(histogramPrometheus([histogram], true), /quantile="0"} nan/);

  registry.flush();

  [histogram] = registry.snapshot();
  assert.equal(histogram.name, 'http.ingress.downstream_rq_time');
  assert.equal(histogram.intervalCount, 2);
  assert.equal(histogram.cumulativeCount, 2);
  assert.equal(histogram.intervalSum, 13.728);
  assert.equal(histogram.cumulativeSum, 13.728);
  assert.equal(histogram.intervalBuckets[2], 1);
  assert.equal(histogram.intervalBuckets[4], 2);
  assert.equal(histogram.cumulativeBuckets[4], 2);
  assert.equal(histogram.intervalQuantiles.length, ENVOY_HISTOGRAM_PERCENTILES.length);
  assert.ok(histogram.intervalQuantiles[0] <= histogram.intervalQuantiles.at(-1));

  registry.flush();
  [histogram] = registry.snapshot();
  assert.equal(histogram.intervalCount, 0);
  assert.equal(histogram.intervalSum, 0);
  assert.equal(histogram.cumulativeCount, 2);
});

test('renders histogram summary, bucket, detailed, and Prometheus records', () => {
  const registry = new HistogramRegistry();
  registry.record('cluster.backend.upstream_rq_time', 12);
  registry.record('cluster.backend.upstream_rq_time', 14);
  registry.flush();
  const [histogram] = registry.snapshot();

  const summary = histogramJsonRecord([histogram], 'summary');
  assert.deepEqual(summary.histograms.supported_quantiles, [0, 25, 50, 75, 90, 95, 99, 99.5, 99.9, 100]);
  assert.equal(summary.histograms.computed_quantiles[0].name, 'cluster.backend.upstream_rq_time');
  assert.equal(summary.histograms.computed_quantiles[0].values.length, ENVOY_HISTOGRAM_QUANTILES.length);
  assert.equal(summary.histograms.computed_quantiles[0].values.at(-1).cumulative, 14.5);

  const detailed = histogramJsonRecord([histogram], 'detailed');
  assert.deepEqual(detailed.histograms.supported_percentiles, [0, 25, 50, 75, 90, 95, 99, 99.5, 99.9, 100]);
  assert.equal(detailed.histograms.details[0].percentiles.length, ENVOY_HISTOGRAM_PERCENTILES.length);

  const buckets = histogramJsonRecord([histogram], 'disjoint');
  assert.equal(buckets.histograms[0].buckets[4].interval, 2);
  assert.equal(buckets.histograms[0].buckets[4].cumulative, 2);
  assert.match(histogramText([histogram], 'summary'), /P100\(/);
  assert.match(histogramText([histogram], 'cumulative'), /B25\(2,2\)/);
  assert.match(histogramText([histogram], 'detailed'), /totals=.*intervals=.*summary=/s);
  assert.match(histogramPrometheus([histogram], false), /# TYPE envoy_cluster_backend_upstream_rq_time histogram/);
  assert.match(histogramPrometheus([histogram], true), /quantile="0\.999"/);
});

test('uses Envoy Circllhist bins for detailed output, sums, and quantiles', () => {
  const registry = new HistogramRegistry();
  for (const value of [0, 1.2, 1.24, 1.3, 2.99]) registry.record('server.latency', value);
  registry.flush();

  const [histogram] = registry.snapshot();
  assert.deepEqual(histogram.intervalDetails, [
    { lower_bound: 0, width: 0, count: 1 },
    { lower_bound: 1.2, width: 0.1, count: 2 },
    { lower_bound: 1.3, width: 0.1, count: 1 },
    { lower_bound: 2.9, width: 0.1, count: 1 },
  ]);
  assert.ok(Math.abs(histogram.intervalSum - 6.793300690521029) < 1e-12);
  assert.equal(histogram.intervalQuantiles[0], 0);
  assert.ok(Math.abs(histogram.intervalQuantiles[2] - 1.2666666666666666) < 1e-12);
  assert.ok(Math.abs(histogram.intervalQuantiles.at(-1) - 2.95) < 1e-12);

  const boundaryRegistry = new HistogramRegistry([
    { match: { kind: 'exact', value: 'server.edge', ignoreCase: false }, buckets: [1.25] },
  ]);
  boundaryRegistry.record('server.edge', 1.24);
  boundaryRegistry.flush();
  assert.deepEqual(boundaryRegistry.snapshot()[0].intervalBuckets, [1]);
});

test('applies the first matching custom bucket rule to histogram output', () => {
  const registry = new HistogramRegistry([
    { match: { kind: 'prefix', value: 'cluster.backend.', ignoreCase: false }, buckets: [10, 1] },
    { match: { kind: 'exact', value: 'cluster.backend.upstream_rq_time', ignoreCase: false }, buckets: [100] },
  ]);
  registry.record('cluster.backend.upstream_rq_time', 0.5);
  registry.record('cluster.backend.upstream_rq_time', 2);
  registry.record('cluster.backend.upstream_rq_time', 15);
  registry.flush();

  const [histogram] = registry.snapshot();
  assert.deepEqual(histogram.buckets, [1, 10]);
  assert.deepEqual(histogram.intervalBuckets, [1, 2]);
  assert.deepEqual(histogram.intervalDetails, [
    { lower_bound: 0.5, width: 0.01, count: 1 },
    { lower_bound: 2, width: 0.1, count: 1 },
    { lower_bound: 15, width: 1, count: 1 },
  ]);
  const cumulative = histogramJsonRecord([histogram], 'cumulative');
  assert.deepEqual(cumulative.histograms[0].buckets.map(({ upper_bound }) => upper_bound), [1, 10]);
  assert.match(histogramPrometheus([histogram], false), /_bucket\{le="10"\} 2/);
});
