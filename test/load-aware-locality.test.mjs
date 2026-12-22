import assert from 'node:assert/strict';
import test from 'node:test';
import { computeLoadAwareLocalityWeights } from '../dist/load-aware-locality.js';

const settings = {
  weightUpdatePeriodMs: 100,
  smoothingTimeConstantMs: 100,
  utilizationVarianceThreshold: 0,
  remoteProbeFraction: 0,
  weightExpirationPeriodMs: 1_000,
};

function sample(utilization, lastReportAt = 0) {
  return { utilization, lastReportAt };
}

test('weights localities by host count and available utilization headroom', () => {
  const result = computeLoadAwareLocalityWeights([
    { key: 'a', hostCount: 2, utilizationSamples: [sample(0.2)] },
    { key: 'b', hostCount: 3, utilizationSamples: [sample(0.6)] },
  ], undefined, settings, 0, 'two-localities');

  assert.equal(result.localityWeights.get('a'), 1.6);
  assert.ok(Math.abs(result.localityWeights.get('b') - 1.2) < 1e-12);
  assert.equal(result.allOverloaded, false);
});

test('prefers a locality within the variance threshold and keeps remote probes active', () => {
  const result = computeLoadAwareLocalityWeights([
    { key: 'local', hostCount: 2, utilizationSamples: [sample(0.3)] },
    { key: 'remote-a', hostCount: 1, utilizationSamples: [sample(0.4)] },
    { key: 'remote-b', hostCount: 3, utilizationSamples: [sample(0.4)] },
  ], 'local', {
    ...settings,
    utilizationVarianceThreshold: 0.11,
    remoteProbeFraction: 0.1,
  }, 0, 'local-and-remote');

  assert.equal(result.localityWeights.get('local'), 0.9);
  assert.equal(result.localityWeights.get('remote-a'), 0.025);
  assert.ok(Math.abs(result.localityWeights.get('remote-b') - 0.075) < 1e-12);
  assert.equal(result.localPreferred, true);
  assert.equal(result.probeActive, true);
  assert.equal(result.allLocal, false);
});

test('spills from an overloaded local locality and falls back to host counts when all are full', () => {
  const spill = computeLoadAwareLocalityWeights([
    { key: 'local', hostCount: 2, utilizationSamples: [sample(0.8)] },
    { key: 'remote', hostCount: 1, utilizationSamples: [sample(0.2)] },
  ], 'local', { ...settings, utilizationVarianceThreshold: 0.1 }, 0, 'spill');
  assert.equal(spill.spillActive, true);
  assert.ok(spill.localityWeights.get('remote') > spill.localityWeights.get('local'));

  const full = computeLoadAwareLocalityWeights([
    { key: 'a', hostCount: 2, utilizationSamples: [sample(1)] },
    { key: 'b', hostCount: 3, utilizationSamples: [sample(1)] },
  ], undefined, settings, 0, 'all-full');
  assert.equal(full.localityWeights.get('a'), 2);
  assert.equal(full.localityWeights.get('b'), 3);
  assert.equal(full.allOverloaded, true);
});

test('keeps the configured minimum remote probe fraction while local load spills', () => {
  const result = computeLoadAwareLocalityWeights([
    { key: 'local', hostCount: 25, utilizationSamples: [sample(0.9)] },
    { key: 'remote', hostCount: 1, utilizationSamples: [sample(0.5)] },
  ], 'local', {
    ...settings,
    utilizationVarianceThreshold: 0.1,
    remoteProbeFraction: 0.2,
  }, 0, 'spill-with-probe');

  assert.equal(result.spillActive, true);
  assert.equal(result.probeActive, true);
  const total = [...result.localityWeights.values()].reduce((sum, weight) => sum + weight, 0);
  assert.ok(Math.abs(result.localityWeights.get('remote') / total - 0.2) < 1e-12);
});

test('smooths fresh utilization, retains stale locality state, and observes the update period', () => {
  const initial = computeLoadAwareLocalityWeights([
    { key: 'local', hostCount: 1, utilizationSamples: [sample(0.8)] },
  ], undefined, settings, 0, 'one-locality');
  const cached = computeLoadAwareLocalityWeights([
    { key: 'local', hostCount: 1, utilizationSamples: [sample(0.2, 50)] },
  ], undefined, settings, 50, 'one-locality', initial);
  assert.equal(cached, initial);

  const smoothed = computeLoadAwareLocalityWeights([
    { key: 'local', hostCount: 1, utilizationSamples: [sample(0.2, 100)] },
  ], undefined, settings, 100, 'one-locality', initial);
  assert.ok(Math.abs(smoothed.ewmaUtilization.get('local') - (Math.E ** -1 * 0.8 + (1 - Math.E ** -1) * 0.2)) < 1e-12);

  const stale = computeLoadAwareLocalityWeights([
    { key: 'local', hostCount: 1, utilizationSamples: [] },
  ], undefined, { ...settings, weightExpirationPeriodMs: 1 }, 200, 'one-locality', smoothed);
  assert.equal(stale.localityWeights.get('local'), 1);
  assert.equal(stale.staleLocalityCount, 1);
  assert.equal(stale.ewmaUtilization.get('local'), smoothed.ewmaUtilization.get('local'));
});
