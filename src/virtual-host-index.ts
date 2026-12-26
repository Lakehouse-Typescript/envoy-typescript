import type { VirtualHost } from './config.js';

export class VirtualHostIndex {
  private readonly domains = new Map<string, VirtualHost>();
  private readonly suffixLengths: number[];
  private readonly prefixLengths: number[];

  constructor(
    hosts: readonly VirtualHost[],
    readonly dynamicHosts?: ReadonlyMap<string, VirtualHost>,
  ) {
    const suffixes = new Set<number>();
    const prefixes = new Set<number>();
    const add = (host: VirtualHost): void => {
      for (const domain of host.domains) {
        if (this.domains.has(domain)) continue;
        this.domains.set(domain, host);
        if (domain.startsWith('*.')) suffixes.add(domain.length - 1);
        else if (domain.endsWith('.*')) prefixes.add(domain.length - 1);
      }
    };
    // VHDS wins ties, but an exact static domain still beats a dynamic wildcard.
    dynamicHosts?.forEach(add);
    hosts.forEach(add);
    this.suffixLengths = [...suffixes].sort((a, b) => b - a);
    this.prefixLengths = [...prefixes].sort((a, b) => b - a);
  }

  select(host: string): VirtualHost | undefined {
    const exact = this.domains.get(host);
    if (exact !== undefined) return exact;
    // Probe only configured lengths, longest first. The wildcard must consume at least one character.
    for (const length of this.suffixLengths) {
      if (host.length <= length || host[host.length - length] !== '.') continue;
      const match = this.domains.get(`*${host.slice(-length)}`);
      if (match !== undefined) return match;
    }
    for (const length of this.prefixLengths) {
      if (host.length <= length || host[length - 1] !== '.') continue;
      const match = this.domains.get(`${host.slice(0, length)}*`);
      if (match !== undefined) return match;
    }
    return this.domains.get('*');
  }
}
