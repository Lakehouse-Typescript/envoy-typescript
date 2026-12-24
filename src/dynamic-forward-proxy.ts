import { lookup as dnsLookup } from 'node:dns';
import { isIP } from 'node:net';
import type { DynamicForwardProxyDnsCacheConfig } from './config.js';

interface DnsHostEntry {
  addresses?: string[];
  nextAddressIndex: number;
  lastUsedAt: number;
  refreshAt: number;
  failureCount: number;
  refreshTimer?: NodeJS.Timeout;
  pending?: Promise<string | undefined>;
}

type HostnameResolver = (host: string, timeoutMs: number) => Promise<string[]>;

export class DynamicForwardProxyDnsCache {
  private readonly entries = new Map<string, DnsHostEntry>();
  private pendingRequests = 0;
  private disposed = false;

  constructor(
    readonly config: DynamicForwardProxyDnsCacheConfig,
    private readonly hostnameResolver: HostnameResolver = resolveSystemHostname,
  ) {}

  resolveAddress(hostValue: string, port = 0): string | Promise<string | undefined> | undefined {
    if (this.disposed) return undefined;
    const host = normalizeDnsCacheHostname(hostValue);
    if (host === undefined) return undefined;
    if (isIP(host) !== 0) return host;

    const now = Date.now();
    this.removeExpiredHosts(now);
    const cacheKey = `${host}\u0000${port}`;
    let entry = this.entries.get(cacheKey);
    if (entry?.pending !== undefined) {
      entry.lastUsedAt = now;
      if ((entry.addresses?.length ?? 0) > 0) return this.takeAddress(entry);
      return entry.pending;
    }
    if (entry !== undefined && (entry.addresses?.length ?? 0) > 0) {
      entry.lastUsedAt = now;
      if (now >= entry.refreshAt) void this.startResolution(cacheKey, host, entry);
      return this.takeAddress(entry);
    }
    if (entry !== undefined && now < entry.refreshAt) {
      entry.lastUsedAt = now;
      return undefined;
    }
    if (this.pendingRequests >= this.config.maxPendingRequests) return undefined;
    if (entry === undefined) {
      if (this.entries.size >= this.config.maxHosts) this.evictLeastRecentlyUsedHost();
      if (this.entries.size >= this.config.maxHosts) return undefined;
      entry = { nextAddressIndex: 0, lastUsedAt: now, refreshAt: 0, failureCount: 0 };
      this.entries.set(cacheKey, entry);
    }
    entry.lastUsedAt = now;
    return this.startResolution(cacheKey, host, entry);
  }

  private startResolution(cacheKey: string, host: string, entry: DnsHostEntry): Promise<string | undefined> {
    if (this.disposed) return Promise.resolve(undefined);
    if (this.pendingRequests >= this.config.maxPendingRequests) return Promise.resolve(undefined);
    if (entry.refreshTimer !== undefined) clearTimeout(entry.refreshTimer);
    entry.refreshTimer = undefined;
    this.pendingRequests += 1;
    let pending: Promise<string | undefined>;
    pending = this.resolveHostname(host).then((addresses) => {
      if (this.disposed) return undefined;
      if (entry.pending !== pending) return addresses[0];
      const now = Date.now();
      if (addresses.length > 0) {
        entry.addresses = addresses;
        entry.nextAddressIndex = 0;
        entry.failureCount = 0;
        entry.refreshAt = now + Math.max(this.config.dnsRefreshRateMs, this.config.dnsMinRefreshRateMs);
        this.scheduleRefresh(cacheKey, host, entry, entry.refreshAt - now);
        return this.takeAddress(entry);
      }
      entry.failureCount += 1;
      if (this.config.disableDnsRefreshOnFailure) {
        if ((entry.addresses?.length ?? 0) === 0) this.deleteEntry(cacheKey, entry);
        else {
          entry.refreshAt = Number.POSITIVE_INFINITY;
          const remainingTtl = Math.max(0, this.config.hostTtlMs - (now - entry.lastUsedAt));
          this.scheduleRefresh(cacheKey, host, entry, remainingTtl);
        }
      } else {
        const backoff = Math.min(
          this.config.dnsFailureRefreshBaseIntervalMs * 2 ** Math.min(20, entry.failureCount - 1),
          this.config.dnsFailureRefreshMaxIntervalMs,
        );
        const remainingTtl = Math.max(0, this.config.hostTtlMs - (now - entry.lastUsedAt));
        const delay = Math.min(backoff, remainingTtl);
        entry.refreshAt = now + delay;
        this.scheduleRefresh(cacheKey, host, entry, delay);
      }
      return undefined;
    }).finally(() => {
      if (entry.pending === pending) entry.pending = undefined;
      this.pendingRequests = Math.max(0, this.pendingRequests - 1);
    });
    entry.pending = pending;
    return pending;
  }

  private takeAddress(entry: DnsHostEntry): string | undefined {
    const addresses = entry.addresses;
    if (addresses === undefined || addresses.length === 0) return undefined;
    const address = addresses[entry.nextAddressIndex % addresses.length];
    entry.nextAddressIndex = (entry.nextAddressIndex + 1) % addresses.length;
    return address;
  }

  private resolveHostname(host: string): Promise<string[]> {
    return Promise.resolve().then(() => this.hostnameResolver(host, this.config.dnsQueryTimeoutMs)).then((records) => {
      const ipv4 = records.filter((address) => isIP(address) === 4);
      const ipv6 = records.filter((address) => isIP(address) === 6);
      switch (this.config.dnsLookupFamily) {
        case 'V4_ONLY': return ipv4;
        case 'V6_ONLY': return ipv6;
        case 'V4_PREFERRED': return ipv4.length > 0 ? ipv4 : ipv6;
        case 'AUTO':
        case 'ALL':
          return records.filter((address) => isIP(address) !== 0);
      }
    }).catch(() => []);
  }

  private removeExpiredHosts(now: number): void {
    for (const [cacheKey, entry] of this.entries) {
      if (entry.pending === undefined && now - entry.lastUsedAt >= this.config.hostTtlMs) {
        this.deleteEntry(cacheKey, entry);
      }
    }
  }

  private scheduleRefresh(cacheKey: string, host: string, entry: DnsHostEntry, delayMs: number): void {
    if (entry.refreshTimer !== undefined) clearTimeout(entry.refreshTimer);
    entry.refreshTimer = setTimeout(() => {
      entry.refreshTimer = undefined;
      if (this.entries.get(cacheKey) !== entry) return;
      if (entry.pending !== undefined) {
        this.scheduleRefresh(cacheKey, host, entry, Math.max(1, this.config.dnsMinRefreshRateMs));
        return;
      }
      const now = Date.now();
      const age = now - entry.lastUsedAt;
      if (age >= this.config.hostTtlMs) {
        this.deleteEntry(cacheKey, entry);
        return;
      }
      if (this.pendingRequests >= this.config.maxPendingRequests) {
        const retryDelay = Math.max(1, this.config.dnsMinRefreshRateMs);
        this.scheduleRefresh(cacheKey, host, entry, Math.min(retryDelay, this.config.hostTtlMs - age));
        return;
      }
      if (entry.refreshAt === Number.POSITIVE_INFINITY) {
        this.scheduleRefresh(cacheKey, host, entry, this.config.hostTtlMs - age);
        return;
      }
      void this.startResolution(cacheKey, host, entry);
    }, Math.max(0, delayMs));
    entry.refreshTimer.unref();
  }

  private deleteEntry(cacheKey: string, entry: DnsHostEntry): void {
    if (entry.refreshTimer !== undefined) clearTimeout(entry.refreshTimer);
    entry.refreshTimer = undefined;
    if (this.entries.get(cacheKey) === entry) this.entries.delete(cacheKey);
  }

  dispose(): void {
    this.disposed = true;
    for (const entry of this.entries.values()) {
      if (entry.refreshTimer !== undefined) clearTimeout(entry.refreshTimer);
      entry.refreshTimer = undefined;
    }
    this.entries.clear();
  }

  private evictLeastRecentlyUsedHost(): void {
    let oldestHost: string | undefined;
    let oldestUse = Number.POSITIVE_INFINITY;
    for (const [cacheKey, entry] of this.entries) {
      if (entry.pending !== undefined) continue;
      if (entry.lastUsedAt < oldestUse) {
        oldestHost = cacheKey;
        oldestUse = entry.lastUsedAt;
      }
    }
    const entry = oldestHost === undefined ? undefined : this.entries.get(oldestHost);
    if (oldestHost !== undefined && entry !== undefined) this.deleteEntry(oldestHost, entry);
  }
}

function resolveSystemHostname(host: string, timeoutMs: number): Promise<string[]> {
  return new Promise((resolve) => {
    let settled = false;
    let timeout: NodeJS.Timeout | undefined;
    const finish = (addresses: string[]): void => {
      if (settled) return;
      settled = true;
      if (timeout !== undefined) clearTimeout(timeout);
      resolve(addresses);
    };
    if (timeoutMs > 0) {
      timeout = setTimeout(() => finish([]), timeoutMs);
      timeout.unref();
    }
    dnsLookup(host, { all: true, family: 0, verbatim: true }, (error, records) => {
      if (error !== null) {
        finish([]);
        return;
      }
      finish(records.map((record) => record.address));
    });
  });
}

function normalizeDnsCacheHostname(value: string): string | undefined {
  let host = value.trim();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host === '' || /[\s/\\\0]/.test(host)) return undefined;
  if (isIP(host) !== 0) return host;
  if (host.includes(':')) return undefined;
  return host.replace(/\.$/, '').toLowerCase();
}
