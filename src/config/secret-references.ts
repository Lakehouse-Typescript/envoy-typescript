import { ConfigurationError } from '../error-definitions.js';
import type {
  Cluster, DownstreamTlsConfig, EnvoySecretConfig, HttpListener, OAuth2Config,
  OAuth2PerRouteConfig, ProxyListener, SdsSecretReference, VirtualHost,
} from '../config.js';

function tlsConfigurationsInListener(listener: ProxyListener): Array<DownstreamTlsConfig | undefined> {
  if (listener.mode === 'udp') return [];
  const chains = [
    listener,
    ...(listener.filterChains ?? []),
    ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
  ];
  return chains.map((chain) => chain.tls);
}

export function oauth2ConfigsInHttpListener(listener: HttpListener): OAuth2Config[] {
  const configs: OAuth2Config[] = [];
  const addPerRoute = (perRoute: OAuth2PerRouteConfig | undefined): void => {
    if (perRoute?.disabled === false) configs.push(perRoute.config);
  };
  const addRoutes = (virtualHosts: readonly VirtualHost[]): void => {
    for (const virtualHost of virtualHosts) {
      addPerRoute(virtualHost.oauth2PerRouteConfig);
      for (const route of virtualHost.routes) {
        addPerRoute(route.oauth2PerRouteConfig);
        if (route.action.kind === 'weighted_clusters') {
          for (const cluster of route.action.clusters) addPerRoute(cluster.oauth2PerRouteConfig);
        }
      }
    }
  };
  addPerRoute(listener.oauth2PerRouteConfig);
  addRoutes(listener.virtualHosts);
  for (const scope of listener.scopedRoutes?.scopes ?? []) {
    if (scope.routeConfiguration === undefined) continue;
    addPerRoute(scope.routeConfiguration.oauth2PerRouteConfig);
    addRoutes(scope.routeConfiguration.virtualHosts);
  }
  const filters = [
    ...(listener.httpFilters ?? []),
    ...listener.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
  ];
  for (const filter of filters) {
    if (filter.kind === 'oauth2' && filter.enabled && filter.config !== undefined) configs.push(filter.config);
  }
  return configs;
}

export function oauth2SecretReferences(listeners: readonly ProxyListener[]): SdsSecretReference[] {
  const references: SdsSecretReference[] = [];
  for (const listener of listeners) {
    if (listener.mode === 'udp') continue;
    const chains = [
      listener,
      ...(listener.filterChains ?? []),
      ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
    ];
    for (const chain of chains) {
      if (chain.mode !== 'http') continue;
      for (const config of oauth2ConfigsInHttpListener(chain)) {
        references.push(config.hmacSecret);
        if (config.tokenSecret !== undefined) references.push(config.tokenSecret);
      }
    }
  }
  return references;
}

export function tlsSecretReferences(
  clusters: readonly Cluster[],
  listeners: readonly ProxyListener[],
): SdsSecretReference[] {
  const references: SdsSecretReference[] = [];
  for (const cluster of clusters) {
    if (cluster.upstreamTls?.certificateSecret !== undefined) references.push(cluster.upstreamTls.certificateSecret);
    if (cluster.upstreamTls?.validationSecret !== undefined) references.push(cluster.upstreamTls.validationSecret);
  }
  for (const listener of listeners) {
    for (const tls of tlsConfigurationsInListener(listener)) {
      for (const certificate of tls?.certificates ?? []) {
        if (certificate.certificateSecret !== undefined) references.push(certificate.certificateSecret);
      }
      if (tls?.validationSecret !== undefined) references.push(tls.validationSecret);
      if (tls?.sessionTicketKeysSecret !== undefined) references.push(tls.sessionTicketKeysSecret);
    }
    if (listener.mode === 'udp') {
      for (const reference of Object.values(listener.udpProxy.tunnelingConfig?.genericSecretConfigs ?? {})) {
        references.push(reference);
      }
      continue;
    }
    const chains = [
      listener,
      ...(listener.filterChains ?? []),
      ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
    ];
    for (const chain of chains) {
      if (chain.mode !== 'http') continue;
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind === 'credential_injector' && filter.enabled) {
          references.push(filter.config.credential.secret);
        }
      }
      for (const config of oauth2ConfigsInHttpListener(chain)) {
        if (config.tokenSecret !== undefined) references.push(config.tokenSecret);
        references.push(config.hmacSecret);
      }
    }
  }
  return references;
}

export function validateStaticTlsSecretReferences(
  clusters: readonly Cluster[],
  listeners: readonly ProxyListener[],
  secrets: readonly EnvoySecretConfig[],
): void {
  const staticSecrets = new Map(secrets.map((secret) => [secret.name, secret]));
  const validate = (reference: SdsSecretReference | undefined, expectedKind: EnvoySecretConfig['kind']): void => {
    if (reference === undefined || reference.source !== 'static') return;
    const secret = staticSecrets.get(reference.name);
    if (secret === undefined) throw new ConfigurationError(`static SDS secret ${reference.name} is not defined`);
    if (secret.kind !== expectedKind) {
      throw new ConfigurationError(`static SDS secret ${reference.name} must contain ${expectedKind}`);
    }
  };
  for (const cluster of clusters) {
    validate(cluster.upstreamTls?.certificateSecret, 'tls_certificate');
    validate(cluster.upstreamTls?.validationSecret, 'validation_context');
  }
  for (const listener of listeners) {
    for (const tls of tlsConfigurationsInListener(listener)) {
      for (const certificate of tls?.certificates ?? []) validate(certificate.certificateSecret, 'tls_certificate');
      validate(tls?.validationSecret, 'validation_context');
      validate(tls?.sessionTicketKeysSecret, 'session_ticket_keys');
    }
    if (listener.mode === 'udp') {
      for (const reference of Object.values(listener.udpProxy.tunnelingConfig?.genericSecretConfigs ?? {})) {
        validate(reference, 'generic_secret');
        if (reference.source !== 'static') continue;
        const secret = staticSecrets.get(reference.name);
        if (secret?.kind === 'generic_secret' && secret.secret === undefined) {
          throw new ConfigurationError(`static SDS secret ${reference.name} must contain generic_secret.secret`);
        }
      }
      continue;
    }
    const chains = [
      listener,
      ...(listener.filterChains ?? []),
      ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
    ];
    for (const chain of chains) {
      if (chain.mode !== 'http') continue;
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind !== 'credential_injector' || !filter.enabled) continue;
        const reference = filter.config.credential.secret;
        validate(reference, 'generic_secret');
        if (reference.source !== 'static') continue;
        const secret = staticSecrets.get(reference.name);
        if (secret?.kind === 'generic_secret' && secret.secret === undefined) {
          throw new ConfigurationError(`static SDS secret ${reference.name} must contain generic_secret.secret`);
        }
      }
      for (const config of oauth2ConfigsInHttpListener(chain)) {
        validate(config.hmacSecret, 'generic_secret');
        validate(config.tokenSecret, 'generic_secret');
        for (const reference of [config.hmacSecret, config.tokenSecret]) {
          if (reference?.source !== 'static') continue;
          const secret = staticSecrets.get(reference.name);
          if (secret?.kind !== 'generic_secret') continue;
          const supportsMultipleValues = reference === config.tokenSecret && config.authType === 'PRIVATE_KEY_JWT';
          if (!supportsMultipleValues && secret.secret === undefined) {
            throw new ConfigurationError(`static SDS secret ${reference.name} must contain generic_secret.secret`);
          }
          if (supportsMultipleValues && secret.secret === undefined && secret.secrets?.private_key === undefined) {
            throw new ConfigurationError(`static SDS secret ${reference.name} must contain generic_secret.secret or generic_secret.secrets.private_key`);
          }
        }
      }
    }
  }
}
