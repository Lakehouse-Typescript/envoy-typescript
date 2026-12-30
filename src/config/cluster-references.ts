import { ConfigurationError } from '../error-definitions.js';
import type {
  Cluster, DynamicForwardProxyDnsCacheConfig, HttpListener, ProxyListener, UdpMatcher,
  UdpMatcherOnMatch,
} from '../config.js';
import { oauth2ConfigsInHttpListener } from './secret-references.js';

export function validateClusterReferences(
  clusters: Cluster[],
  allowMissing = false,
  localClusterName?: string,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  if (localClusterName !== undefined) {
    const localCluster = clustersByName.get(localClusterName);
    if (localCluster === undefined) {
      throw new ConfigurationError(`cluster_manager.local_cluster_name references unknown static cluster ${localClusterName}`);
    }
    if (localCluster.discoveryType === 'AGGREGATE') {
      throw new ConfigurationError(`cluster_manager.local_cluster_name ${localClusterName} must reference a non-aggregate cluster`);
    }
    if (localCluster.endpoints.some((endpoint) => (endpoint.priority ?? 0) !== 0)) {
      throw new ConfigurationError(`cluster_manager.local_cluster_name ${localClusterName} must contain only priority-zero endpoints`);
    }
  }
  const active = new Set<string>();
  const complete = new Set<string>();
  const visit = (clusterName: string, chain: string[]): void => {
    const cluster = clustersByName.get(clusterName);
    if (cluster === undefined || cluster.discoveryType !== 'AGGREGATE' || complete.has(clusterName)) return;
    if (active.has(clusterName)) {
      throw new ConfigurationError(`aggregate cluster references form a cycle ${[...chain, clusterName].join(' -> ')}`);
    }
    active.add(clusterName);
    for (const childName of cluster.aggregateChildren ?? []) {
      if (!clustersByName.has(childName)) {
        if (allowMissing) continue;
        throw new ConfigurationError(`aggregate cluster ${clusterName} references unknown child cluster ${childName}`);
      }
      visit(childName, [...chain, clusterName]);
    }
    active.delete(clusterName);
    complete.add(clusterName);
  };
  for (const cluster of clusters) visit(cluster.name, []);
}

export function validateJwtRemoteJwksClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clusterNames = new Set(clusters.map((cluster) => cluster.name));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind !== 'jwt_authn' || !filter.enabled) continue;
        for (const provider of Object.values(filter.config.providers)) {
          const remoteJwks = provider.remoteJwks;
          if (remoteJwks === undefined || clusterNames.has(remoteJwks.httpUri.cluster) || allowMissing) continue;
          throw new ConfigurationError(
            `listener ${listener.name} JWT remote_jwks references unknown cluster ${remoteJwks.httpUri.cluster}`,
          );
        }
      }
    }
  }
}

export function validateExtAuthzClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind !== 'ext_authz' || !filter.enabled) continue;
        const cluster = clustersByName.get(filter.config.service.cluster);
        if (cluster === undefined) {
          if (allowMissing) continue;
          throw new ConfigurationError(
            `listener ${listener.name} external authorization references unknown cluster ${filter.config.service.cluster}`,
          );
        }
        if (filter.config.service.kind === 'grpc' && cluster.upstreamProtocol !== 'HTTP2') {
          throw new ConfigurationError(
            `listener ${listener.name} external authorization gRPC service cluster ${cluster.name} must use HTTP/2`,
          );
        }
      }
    }
  }
}

export function validateOAuth2ClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clusterNames = new Set(clusters.map((cluster) => cluster.name));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      for (const config of oauth2ConfigsInHttpListener(chain)) {
        const cluster = config.tokenEndpoint.cluster;
        if (clusterNames.has(cluster) || allowMissing) continue;
        throw new ConfigurationError(`listener ${listener.name} OAuth2 token_endpoint references unknown cluster ${cluster}`);
      }
    }
  }
}

export function validateHttpRateLimitClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      const filterSets = [
        chain.httpFilters ?? [],
        ...chain.upgradeConfigs.map((upgrade) => upgrade.filters ?? []),
      ];
      const filters = filterSets.flat();
      for (const filter of filters) {
        if (filter.kind !== 'rate_limit' || !filter.enabled) continue;
        const cluster = clustersByName.get(filter.config.serviceCluster);
        if (cluster === undefined) {
          if (allowMissing) continue;
          throw new ConfigurationError(
            `listener ${listener.name} rate-limit service references unknown cluster ${filter.config.serviceCluster}`,
          );
        }
        if (cluster.upstreamProtocol !== 'HTTP2') {
          throw new ConfigurationError(
            `listener ${listener.name} rate-limit service cluster ${cluster.name} must use HTTP/2`,
          );
        }
      }
    }
  }
}

export function validateHttpTracingClusterReferences(
  listeners: readonly ProxyListener[],
  clusters: readonly Cluster[],
  allowMissing = false,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  for (const listener of listeners) {
    const chains: HttpListener[] = [];
    if (listener.mode === 'http') chains.push(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') chains.push(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') chains.push(listener.defaultFilterChain);
    for (const chain of chains) {
      const clusterName = chain.tracing?.provider?.serviceCluster;
      if (clusterName === undefined) continue;
      const cluster = clustersByName.get(clusterName);
      if (cluster === undefined) {
        if (allowMissing) continue;
        throw new ConfigurationError(`listener ${listener.name} tracing provider references unknown cluster ${clusterName}`);
      }
      if (chain.tracing?.provider?.kind === 'opentelemetry' && cluster.upstreamProtocol !== 'HTTP2') {
        throw new ConfigurationError(`listener ${listener.name} tracing provider cluster ${cluster.name} must use HTTP/2`);
      }
    }
  }
}

export function validateUdpProxyClusters(
  clusters: readonly Cluster[],
  listeners: readonly ProxyListener[],
  allowMissing = false,
): void {
  const clustersByName = new Map(clusters.map((cluster) => [cluster.name, cluster]));
  const dnsCacheConfigs = new Map<string, DynamicForwardProxyDnsCacheConfig>();
  const registerDnsCacheConfig = (config: DynamicForwardProxyDnsCacheConfig): void => {
    const existing = dnsCacheConfigs.get(config.name);
    if (existing !== undefined && JSON.stringify(existing) !== JSON.stringify(config)) {
      throw new ConfigurationError(
        `UDP Dynamic Forward Proxy DNS cache ${config.name} must use identical settings across filters and clusters`,
      );
    }
    dnsCacheConfigs.set(config.name, config);
  };
  for (const cluster of clusters) {
    if (cluster.discoveryType === 'DYNAMIC_FORWARD_PROXY' && cluster.dynamicForwardProxyDnsCache !== undefined) {
      registerDnsCacheConfig(cluster.dynamicForwardProxyDnsCache);
    }
  }
  for (const listener of listeners) {
    if (listener.mode !== 'udp') continue;
    for (const filter of listener.udpProxy.sessionFilters) {
      if (filter.kind === 'dynamic_forward_proxy') registerDnsCacheConfig(filter.dnsCacheConfig);
      if (filter.kind === 'discovery' && filter.defaultConfig?.kind === 'dynamic_forward_proxy') {
        registerDnsCacheConfig(filter.defaultConfig.dnsCacheConfig);
      }
    }
  }
  const matcherClusters = (matcher: UdpMatcher): string[] => {
    const output: string[] = [];
    const addOnMatch = (onMatch: UdpMatcherOnMatch | undefined): void => {
      if (onMatch === undefined) return;
      if (onMatch.kind === 'route') output.push(onMatch.cluster);
      else addMatcher(onMatch.matcher);
    };
    const addMatcher = (value: UdpMatcher): void => {
      addOnMatch(value.onNoMatch);
      if (value.kind === 'tree') {
        for (const onMatch of value.matches.values()) addOnMatch(onMatch);
      } else {
        for (const entry of value.matchers) addOnMatch(entry.onMatch);
      }
    };
    addMatcher(matcher);
    return output;
  };
  for (const listener of listeners) {
    if (listener.mode !== 'udp') continue;
    const visited = new Set<string>();
    const inspect = (clusterName: string): void => {
      if (visited.has(clusterName)) return;
      visited.add(clusterName);
      const cluster = clustersByName.get(clusterName);
      if (cluster === undefined) {
        if (allowMissing) return;
        throw new ConfigurationError(`listener ${listener.name} references unknown cluster ${clusterName}`);
      }
      if (listener.udpProxy.tunnelingConfig !== undefined) {
        if (cluster.upstreamProtocol !== 'HTTP2') {
          throw new ConfigurationError(`listener ${listener.name} UDP tunnel cluster ${clusterName} must use HTTP/2`);
        }
      } else {
        if (cluster.upstreamTls !== undefined) {
          throw new ConfigurationError(`listener ${listener.name} UDP proxy cluster ${clusterName} requires datagram transport without upstream TLS`);
        }
        if (cluster.endpoints.some((endpoint) => endpoint.kind !== 'socket_address')) {
          throw new ConfigurationError(`listener ${listener.name} UDP proxy cluster ${clusterName} requires socket-address endpoints`);
        }
      }
      if (cluster.discoveryType === 'AGGREGATE') {
        for (const childName of cluster.aggregateChildren ?? []) inspect(childName);
      }
    };
    const routeClusters = [
      ...(listener.udpProxy.cluster === undefined ? [] : [listener.udpProxy.cluster]),
      ...(listener.udpProxy.matcher === undefined ? [] : matcherClusters(listener.udpProxy.matcher)),
    ];
    for (const clusterName of routeClusters) inspect(clusterName);
    const dynamicFilterConfigs = listener.udpProxy.sessionFilters.flatMap((filter) => {
      if (filter.kind === 'dynamic_forward_proxy') return [filter];
      if (filter.kind === 'discovery' && filter.defaultConfig?.kind === 'dynamic_forward_proxy') {
        return [filter.defaultConfig];
      }
      return [];
    });
    const hasDynamicFilterDiscovery = listener.udpProxy.sessionFilters.some((filter) =>
      filter.kind === 'discovery'
        && filter.typeUrls.includes('type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.dynamic_forward_proxy.v3.FilterConfig'));
    for (const clusterName of routeClusters) {
      const cluster = clustersByName.get(clusterName);
      if (cluster?.discoveryType !== 'DYNAMIC_FORWARD_PROXY') continue;
      if (listener.udpProxy.tunnelingConfig !== undefined) {
        throw new ConfigurationError(`listener ${listener.name} cannot combine a dynamic forward proxy cluster with UDP tunneling`);
      }
      if (dynamicFilterConfigs.length === 0 && !hasDynamicFilterDiscovery && !allowMissing) {
        throw new ConfigurationError(`listener ${listener.name} dynamic forward proxy cluster ${clusterName} requires the UDP dynamic forward proxy session filter`);
      }
      const matchingFilter = dynamicFilterConfigs.every((filter) =>
        JSON.stringify(filter.dnsCacheConfig) === JSON.stringify(cluster.dynamicForwardProxyDnsCache));
      if (!matchingFilter && dynamicFilterConfigs.length > 0) {
        throw new ConfigurationError(`listener ${listener.name} UDP dynamic forward proxy filter DNS cache config must match cluster ${clusterName}`);
      }
    }
    for (const filter of listener.udpProxy.sessionFilters) {
      const extAuthz = filter.kind === 'ext_authz'
        ? filter
        : filter.kind === 'discovery' ? filter.defaultConfig : undefined;
      if (extAuthz?.kind !== 'ext_authz') continue;
      const cluster = clustersByName.get(extAuthz.service.cluster);
      if (cluster === undefined) {
        if (allowMissing) continue;
        throw new ConfigurationError(
          `listener ${listener.name} UDP session external authorization references unknown cluster ${extAuthz.service.cluster}`,
        );
      }
      if (cluster.upstreamProtocol !== 'HTTP2') {
        throw new ConfigurationError(
          `listener ${listener.name} UDP session external authorization cluster ${cluster.name} must use HTTP/2`,
        );
      }
    }
  }
}
