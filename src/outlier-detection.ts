import type { OutlierDetectionConfig } from './config.js';

interface OutlierHostState {
  consecutive5xx: number;
  consecutiveGatewayFailures: number;
  consecutiveLocalOriginFailures: number;
  externalTotal: number;
  externalSuccesses: number;
  localTotal: number;
  localSuccesses: number;
  ejectedUntil?: number;
  degradedUntil?: number;
  ejectionBackoff: number;
  degradationBackoff: number;
  lastEjectionBackoffDecayAt?: number;
  lastDegradationBackoffDecayAt?: number;
  ejectionJitterMs: number;
  degradationJitterMs: number;
}

type ConsecutiveDetection = '5xx' | 'gateway' | 'local-origin';

export class OutlierDetector {
  private readonly hosts = new Map<string, OutlierHostState>();

  constructor(
    private readonly config: OutlierDetectionConfig,
    hostKeys: string[],
    private readonly onStateChange: () => void,
  ) {
    this.syncHosts(hostKeys);
  }

  syncHosts(hostKeys: string[]): void {
    const retained = new Set(hostKeys);
    let changed = false;
    for (const key of this.hosts.keys()) {
      if (retained.has(key)) continue;
      this.hosts.delete(key);
      changed = true;
    }
    for (const key of retained) {
      if (this.hosts.has(key)) continue;
      this.hosts.set(key, this.createHostState());
      changed = true;
    }
    if (changed) this.onStateChange();
  }

  isEjected(hostKey: string): boolean {
    return this.hosts.get(hostKey)?.ejectedUntil !== undefined;
  }

  isDegraded(hostKey: string): boolean {
    return this.hosts.get(hostKey)?.degradedUntil !== undefined;
  }

  recordHttpResponse(hostKey: string, statusCode: number, degradedHeader = false, now = Date.now()): void {
    const host = this.hosts.get(hostKey);
    if (host === undefined) return;
    host.externalTotal += 1;
    if (statusCode >= 500) {
      const gatewayFailure = statusCode === 502 || statusCode === 503 || statusCode === 504;
      if (gatewayFailure) {
        host.consecutiveGatewayFailures += 1;
        if (this.config.consecutiveGatewayFailure > 0
          && host.consecutiveGatewayFailures >= this.config.consecutiveGatewayFailure) {
          this.detectConsecutiveFailure(hostKey, host, 'gateway', this.config.enforcingConsecutiveGatewayFailure, now);
        }
      } else {
        host.consecutiveGatewayFailures = 0;
      }
      host.consecutive5xx += 1;
      if (this.config.consecutive5xx > 0 && host.consecutive5xx >= this.config.consecutive5xx) {
        this.detectConsecutiveFailure(hostKey, host, '5xx', this.config.enforcingConsecutive5xx, now);
      }
      return;
    }
    host.externalSuccesses += 1;
    host.consecutive5xx = 0;
    host.consecutiveGatewayFailures = 0;
    if (this.config.detectDegradedHosts && degradedHeader) this.degrade(host, now);
  }

  recordLocalOriginFailure(hostKey: string, statusCode: 502 | 503 | 504 = 503, now = Date.now()): void {
    const host = this.hosts.get(hostKey);
    if (host === undefined) return;
    if (!this.config.splitExternalLocalOriginErrors) {
      this.recordHttpResponse(hostKey, statusCode, false, now);
      return;
    }
    host.localTotal += 1;
    host.consecutiveLocalOriginFailures += 1;
    if (this.config.consecutiveLocalOriginFailure > 0
      && host.consecutiveLocalOriginFailures >= this.config.consecutiveLocalOriginFailure) {
      this.detectConsecutiveFailure(
        hostKey,
        host,
        'local-origin',
        this.config.enforcingConsecutiveLocalOriginFailure,
        now,
      );
    }
  }

  recordLocalOriginConnectSuccess(hostKey: string): void {
    const host = this.hosts.get(hostKey);
    if (host === undefined) return;
    if (!this.config.splitExternalLocalOriginErrors) return;
    host.localTotal += 1;
    host.localSuccesses += 1;
    host.consecutiveLocalOriginFailures = 0;
  }

  recordLocalOriginFinalSuccess(hostKey: string): void {
    const host = this.hosts.get(hostKey);
    if (host === undefined) return;
    if (!this.config.splitExternalLocalOriginErrors) {
      this.recordHttpResponse(hostKey, 200);
      return;
    }
    this.recordLocalOriginConnectSuccess(hostKey);
  }

  successfulActiveHealthCheck(hostKey: string, now = Date.now()): void {
    if (!this.config.successfulActiveHealthCheckUnejectHost) return;
    const host = this.hosts.get(hostKey);
    if (host?.ejectedUntil === undefined) return;
    delete host.ejectedUntil;
    host.consecutive5xx = 0;
    host.consecutiveGatewayFailures = 0;
    host.consecutiveLocalOriginFailures = 0;
    host.lastEjectionBackoffDecayAt = now;
    this.onStateChange();
  }

  sweep(now = Date.now()): void {
    let changed = false;
    for (const host of this.hosts.values()) {
      if (host.ejectedUntil !== undefined && host.ejectedUntil <= now) {
        delete host.ejectedUntil;
        host.consecutive5xx = 0;
        host.consecutiveGatewayFailures = 0;
        host.consecutiveLocalOriginFailures = 0;
        host.lastEjectionBackoffDecayAt = now;
        changed = true;
      }
      if (host.degradedUntil !== undefined && host.degradedUntil <= now) {
        delete host.degradedUntil;
        host.lastDegradationBackoffDecayAt = now;
        changed = true;
      }
    }

    changed = this.detectRateOutliers('external', now) || changed;
    if (this.config.splitExternalLocalOriginErrors) {
      changed = this.detectRateOutliers('local', now) || changed;
    }

    for (const host of this.hosts.values()) {
      if (host.ejectedUntil === undefined
        && host.lastEjectionBackoffDecayAt !== undefined
        && now - host.lastEjectionBackoffDecayAt >= this.config.intervalMs) {
        if (host.ejectionBackoff > 0) host.ejectionBackoff -= 1;
        host.lastEjectionBackoffDecayAt = now;
      }
      if (host.degradedUntil === undefined
        && host.lastDegradationBackoffDecayAt !== undefined
        && now - host.lastDegradationBackoffDecayAt >= this.config.intervalMs) {
        if (host.degradationBackoff > 0) host.degradationBackoff -= 1;
        host.lastDegradationBackoffDecayAt = now;
      }
      host.externalTotal = 0;
      host.externalSuccesses = 0;
      host.localTotal = 0;
      host.localSuccesses = 0;
    }
    if (changed) this.onStateChange();
  }

  private detectRateOutliers(monitor: 'external' | 'local', now: number): boolean {
    const minimumHosts = monitor === 'external'
      ? this.config.successRateMinimumHosts
      : this.config.successRateMinimumHosts;
    const minimumVolume = this.config.successRateRequestVolume;
    const failureMinimumHosts = this.config.failurePercentageMinimumHosts;
    const failureMinimumVolume = this.config.failurePercentageRequestVolume;
    const eligible: Array<{ key: string; successRate: number; volume: number }> = [];
    for (const [key, host] of this.hosts) {
      if (host.ejectedUntil !== undefined) continue;
      const total = monitor === 'external' ? host.externalTotal : host.localTotal;
      const successes = monitor === 'external' ? host.externalSuccesses : host.localSuccesses;
      if (total > 0) eligible.push({ key, successRate: successes * 100 / total, volume: total });
    }

    let changed = false;
    const successRateHosts = eligible.filter(({ volume }) => volume >= minimumVolume);
    if (successRateHosts.length >= minimumHosts && successRateHosts.length > 0) {
      const mean = successRateHosts.reduce((sum, host) => sum + host.successRate, 0) / successRateHosts.length;
      const variance = successRateHosts.reduce((sum, host) => sum + (host.successRate - mean) ** 2, 0)
        / successRateHosts.length;
      const threshold = mean - Math.sqrt(variance) * this.config.successRateStdevFactor / 1_000;
      const enforcement = monitor === 'external'
        ? this.config.enforcingSuccessRate
        : this.config.enforcingLocalOriginSuccessRate;
      for (const candidate of successRateHosts) {
        if (candidate.successRate < threshold) {
          changed = this.tryEject(candidate.key, enforcement, now) || changed;
        }
      }
    }

    const failureHosts = eligible.filter(({ volume }) => volume >= failureMinimumVolume);
    if (failureHosts.length >= failureMinimumHosts && failureHosts.length > 0) {
      const enforcement = monitor === 'external'
        ? this.config.enforcingFailurePercentage
        : this.config.enforcingFailurePercentageLocalOrigin;
      for (const candidate of failureHosts) {
        if (100 - candidate.successRate >= this.config.failurePercentageThreshold) {
          changed = this.tryEject(candidate.key, enforcement, now) || changed;
        }
      }
    }
    return changed;
  }

  private detectConsecutiveFailure(
    hostKey: string,
    host: OutlierHostState,
    type: ConsecutiveDetection,
    enforcement: number,
    now: number,
  ): void {
    if (type === '5xx') host.consecutive5xx = 0;
    if (type === 'gateway') host.consecutiveGatewayFailures = 0;
    if (type === 'local-origin') host.consecutiveLocalOriginFailures = 0;
    this.tryEject(hostKey, enforcement, now);
  }

  private tryEject(hostKey: string, enforcement: number, now: number): boolean {
    const host = this.hosts.get(hostKey);
    if (host === undefined || host.ejectedUntil !== undefined) return false;
    if (enforcement <= 0 || Math.random() * 100 >= enforcement) return false;
    const currentEjections = [...this.hosts.values()].filter((candidate) => candidate.ejectedUntil !== undefined).length;
    const ejectedPercent = (currentEjections + 1) * 100 / this.hosts.size;
    if (ejectedPercent > this.config.maxEjectionPercent
      && !(this.config.alwaysEjectOneHost && currentEjections === 0)) return false;
    if (host.ejectionBackoff * this.config.baseEjectionTimeMs
      < this.config.maxEjectionTimeMs + this.config.baseEjectionTimeMs) {
      host.ejectionBackoff += 1;
    }
    host.ejectionJitterMs = this.randomJitter(this.config.maxEjectionTimeJitterMs);
    const durationMs = Math.min(
      host.ejectionBackoff * this.config.baseEjectionTimeMs,
      this.config.maxEjectionTimeMs,
    ) + host.ejectionJitterMs;
    host.ejectedUntil = now + durationMs;
    this.onStateChange();
    return true;
  }

  private degrade(host: OutlierHostState, now: number): void {
    if (host.degradedUntil !== undefined) return;
    if (host.degradationBackoff * this.config.baseEjectionTimeMs
      < this.config.maxEjectionTimeMs + this.config.baseEjectionTimeMs) {
      host.degradationBackoff += 1;
    }
    host.degradationJitterMs = this.randomJitter(this.config.maxEjectionTimeJitterMs);
    host.degradedUntil = now + Math.min(
      host.degradationBackoff * this.config.baseEjectionTimeMs,
      this.config.maxEjectionTimeMs,
    ) + host.degradationJitterMs;
    this.onStateChange();
  }

  private randomJitter(maximumMs: number): number {
    if (maximumMs <= 0) return 0;
    return Math.floor(Math.random() * (maximumMs + 1));
  }

  private createHostState(): OutlierHostState {
    return {
      consecutive5xx: 0,
      consecutiveGatewayFailures: 0,
      consecutiveLocalOriginFailures: 0,
      externalTotal: 0,
      externalSuccesses: 0,
      localTotal: 0,
      localSuccesses: 0,
      ejectionBackoff: 0,
      degradationBackoff: 0,
      ejectionJitterMs: 0,
      degradationJitterMs: 0,
    };
  }
}
