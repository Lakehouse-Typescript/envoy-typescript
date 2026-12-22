import assert from 'node:assert/strict';
import test from 'node:test';
import { OutlierDetector } from '../dist/outlier-detection.js';

function detectorConfig(overrides = {}) {
  return {
    consecutive5xx: 5,
    intervalMs: 1_000,
    baseEjectionTimeMs: 100,
    maxEjectionPercent: 100,
    enforcingConsecutive5xx: 100,
    enforcingSuccessRate: 100,
    successRateMinimumHosts: 5,
    successRateRequestVolume: 100,
    successRateStdevFactor: 1_900,
    consecutiveGatewayFailure: 5,
    enforcingConsecutiveGatewayFailure: 0,
    splitExternalLocalOriginErrors: false,
    consecutiveLocalOriginFailure: 5,
    enforcingConsecutiveLocalOriginFailure: 100,
    enforcingLocalOriginSuccessRate: 100,
    failurePercentageThreshold: 85,
    enforcingFailurePercentage: 0,
    enforcingFailurePercentageLocalOrigin: 0,
    failurePercentageMinimumHosts: 5,
    failurePercentageRequestVolume: 50,
    maxEjectionTimeMs: 300_000,
    maxEjectionTimeJitterMs: 0,
    successfulActiveHealthCheckUnejectHost: true,
    alwaysEjectOneHost: false,
    detectDegradedHosts: false,
    ...overrides,
  };
}

test('ejects after consecutive 5xx responses and restores the host after its backoff', () => {
  const detector = new OutlierDetector(detectorConfig({ consecutive5xx: 2 }), ['bad', 'good'], () => {});
  detector.recordHttpResponse('bad', 500, false, 1_000);
  assert.equal(detector.isEjected('bad'), false);
  detector.recordHttpResponse('bad', 503, false, 1_001);
  assert.equal(detector.isEjected('bad'), true);
  detector.sweep(1_101);
  assert.equal(detector.isEjected('bad'), false);
});

test('applies gateway enforcement, maximum ejection percentage, and always-eject-one-host', () => {
  const unenforcedGateway = new OutlierDetector(detectorConfig({
    consecutive5xx: 0,
    consecutiveGatewayFailure: 1,
    enforcingConsecutiveGatewayFailure: 0,
  }), ['bad', 'good'], () => {});
  unenforcedGateway.recordHttpResponse('bad', 503, false, 1_000);
  assert.equal(unenforcedGateway.isEjected('bad'), false);

  const capped = new OutlierDetector(detectorConfig({
    consecutive5xx: 1,
    maxEjectionPercent: 10,
  }), ['bad', 'good'], () => {});
  capped.recordHttpResponse('bad', 500, false, 1_000);
  assert.equal(capped.isEjected('bad'), false);

  const alwaysEject = new OutlierDetector(detectorConfig({
    consecutive5xx: 1,
    maxEjectionPercent: 0,
    alwaysEjectOneHost: true,
  }), ['bad', 'good'], () => {});
  alwaysEject.recordHttpResponse('bad', 500, false, 1_000);
  assert.equal(alwaysEject.isEjected('bad'), true);
});

test('uses separate local-origin counters when external and local errors are split', () => {
  const detector = new OutlierDetector(detectorConfig({
    consecutive5xx: 0,
    consecutiveLocalOriginFailure: 2,
    splitExternalLocalOriginErrors: true,
  }), ['bad', 'good'], () => {});
  detector.recordHttpResponse('bad', 500, false, 1_000);
  assert.equal(detector.isEjected('bad'), false);
  detector.recordLocalOriginFailure('good', 503, 1_001);
  assert.equal(detector.isEjected('good'), false);
  detector.recordLocalOriginFailure('good', 504, 1_002);
  assert.equal(detector.isEjected('good'), true);
});

test('separates HTTP connection success from final TCP success', () => {
  const detector = new OutlierDetector(detectorConfig({ consecutive5xx: 2 }), ['host'], () => {});
  detector.recordHttpResponse('host', 500, false, 1_000);
  detector.recordLocalOriginConnectSuccess('host');
  detector.recordHttpResponse('host', 500, false, 1_001);
  assert.equal(detector.isEjected('host'), true);

  const finalTcpSuccess = new OutlierDetector(detectorConfig({ consecutive5xx: 2 }), ['host'], () => {});
  finalTcpSuccess.recordHttpResponse('host', 500, false, 1_000);
  finalTcpSuccess.recordLocalOriginFinalSuccess('host');
  finalTcpSuccess.recordHttpResponse('host', 500, false, 1_001);
  assert.equal(finalTcpSuccess.isEjected('host'), false);
});

test('uses successful HTTP connection outcomes for split local-origin detection', () => {
  const consecutive = new OutlierDetector(detectorConfig({
    consecutive5xx: 0,
    consecutiveLocalOriginFailure: 2,
    splitExternalLocalOriginErrors: true,
  }), ['host'], () => {});
  consecutive.recordLocalOriginFailure('host', 503, 1_000);
  consecutive.recordLocalOriginConnectSuccess('host');
  consecutive.recordLocalOriginFailure('host', 503, 1_001);
  assert.equal(consecutive.isEjected('host'), false);

  const rate = new OutlierDetector(detectorConfig({
    consecutive5xx: 0,
    splitExternalLocalOriginErrors: true,
    successRateMinimumHosts: 2,
    successRateRequestVolume: 1,
    successRateStdevFactor: 0,
  }), ['good', 'bad'], () => {});
  rate.recordLocalOriginConnectSuccess('good');
  rate.recordLocalOriginFailure('bad', 503);
  rate.sweep(2_000);
  assert.equal(rate.isEjected('bad'), true);
});

test('uses interval-based success-rate and failure-percentage detection', () => {
  const detector = new OutlierDetector(detectorConfig({
    successRateMinimumHosts: 2,
    successRateRequestVolume: 1,
    successRateStdevFactor: 0,
    failurePercentageMinimumHosts: 2,
    failurePercentageRequestVolume: 1,
    failurePercentageThreshold: 50,
    enforcingFailurePercentage: 100,
  }), ['good', 'bad'], () => {});
  detector.recordHttpResponse('good', 200, false, 1_000);
  detector.recordHttpResponse('bad', 500, false, 1_001);
  detector.sweep(2_000);
  assert.equal(detector.isEjected('bad'), true);
});

test('degrades hosts from response headers and lets active health checks uneject ejected hosts', () => {
  const detector = new OutlierDetector(detectorConfig({
    consecutive5xx: 1,
    detectDegradedHosts: true,
    baseEjectionTimeMs: 100,
    maxEjectionTimeMs: 100,
  }), ['ejected', 'degraded', 'good'], () => {});
  detector.recordHttpResponse('ejected', 500, false, 1_000);
  detector.recordHttpResponse('degraded', 200, true, 1_000);
  assert.equal(detector.isEjected('ejected'), true);
  assert.equal(detector.isDegraded('degraded'), true);
  detector.successfulActiveHealthCheck('ejected', 1_010);
  assert.equal(detector.isEjected('ejected'), false);
  detector.sweep(1_100);
  assert.equal(detector.isDegraded('degraded'), false);
});

test('prioritizes 5xx ejection over degraded response marking', () => {
  const detector = new OutlierDetector(detectorConfig({
    consecutive5xx: 1,
    detectDegradedHosts: true,
  }), ['host'], () => {});
  detector.recordHttpResponse('host', 503, true, 1_000);
  assert.equal(detector.isEjected('host'), true);
  assert.equal(detector.isDegraded('host'), false);
});

test('keeps ejected state when successful active-health unejection is disabled', () => {
  const detector = new OutlierDetector(detectorConfig({
    consecutive5xx: 1,
    successfulActiveHealthCheckUnejectHost: false,
  }), ['bad', 'good'], () => {});
  detector.recordHttpResponse('bad', 500, false, 1_000);
  detector.successfulActiveHealthCheck('bad', 1_010);
  assert.equal(detector.isEjected('bad'), true);
});
