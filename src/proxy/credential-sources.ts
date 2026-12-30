import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import {
  ConfigurationError, oauth2SecretReferences, type EnvoySecretConfig, type HttpListener,
  type HttpTracingConfig, type JwtProviderConfig, type NetworkAddress, type ProxyFilterChain,
  type ProxyListener, type SdsSecretReference, type TlsDataSource, type VirtualHost,
  type BasicAuthPerRouteConfig,
} from '../config.js';
import { loadBasicAuthUsers } from '../basic-auth.js';
import { loadJwtJwks } from '../jwt-authn.js';
import { parseXRaySamplingManifest, XRaySamplingStrategy } from '../xray.js';

export interface OAuth2SecretValues {
  secret?: Buffer;
  entries: ReadonlyMap<string, Buffer>;
}

export async function loadTlsDataSource(source: TlsDataSource, name: string, allowEmptyEnvironmentValue = false): Promise<Buffer> {
  if (source.kind === 'inline') return source.value;
  if (source.kind === 'environment_variable') {
    const value = process.env[source.name];
    if (value === undefined || (value.length === 0 && !allowEmptyEnvironmentValue)) {
      throw new ConfigurationError(`${name} requires a non-empty environment variable ${JSON.stringify(source.name)}`);
    }
    return Buffer.from(value, 'utf8');
  }
  try {
    return await readFile(source.path);
  } catch (error) {
    const detail = error instanceof Error ? `: ${error.message}` : '';
    throw new ConfigurationError(`unable to read ${name} file ${JSON.stringify(source.path)}${detail}`);
  }
}

export type HttpTracingProvider = NonNullable<HttpTracingConfig['provider']>;
type XRayTracingProvider = HttpTracingProvider & {
  kind: 'xray';
  daemonEndpoint: NetworkAddress;
  segmentName: string;
};

export interface XRaySamplingStrategyEntry {
  signature: string;
  provider: XRayTracingProvider;
  strategy: XRaySamplingStrategy;
}

export interface XRaySamplingStrategyStage {
  byKey: Map<string, XRaySamplingStrategyEntry>;
  byProvider: WeakMap<HttpTracingProvider, XRaySamplingStrategy>;
}

function xrayTracingProviderBindings(
  listeners: readonly ProxyListener[],
): Array<{ key: string; provider: XRayTracingProvider }> {
  const bindings: Array<{ key: string; provider: XRayTracingProvider }> = [];
  const add = (listener: HttpListener, key: string): void => {
    const provider = listener.tracing?.provider;
    if (provider?.kind !== 'xray') return;
    bindings.push({ key, provider: provider as XRayTracingProvider });
  };
  for (const listener of listeners) {
    if (listener.mode === 'http') add(listener, `${listener.name}:main`);
    for (const [index, chain] of (listener.filterChains ?? []).entries()) {
      if (chain.mode === 'http') add(chain, `${listener.name}:filter:${index}`);
    }
    if (listener.defaultFilterChain?.mode === 'http') add(listener.defaultFilterChain, `${listener.name}:default`);
  }
  return bindings;
}

export async function stageXRaySamplingStrategies(
  listeners: readonly ProxyListener[],
  previous: Map<string, XRaySamplingStrategyEntry>,
): Promise<XRaySamplingStrategyStage> {
  const byKey = new Map<string, XRaySamplingStrategyEntry>();
  const byProvider = new WeakMap<HttpTracingProvider, XRaySamplingStrategy>();
  for (const { key, provider } of xrayTracingProviderBindings(listeners)) {
    const samplingBytes = provider.samplingRuleManifest === undefined
      ? Buffer.alloc(0)
      : await loadTlsDataSource(provider.samplingRuleManifest, `X-Ray sampling rule manifest for listener ${key}`, true);
    const signature = `${JSON.stringify(provider)}:${createHash('sha256').update(samplingBytes).digest('hex')}`;
    const existing = previous.get(key);
    const strategy = existing?.signature === signature
      ? existing.strategy
      : new XRaySamplingStrategy(parseXRaySamplingManifest(samplingBytes.toString('utf8')));
    byKey.set(key, { signature, provider, strategy });
    byProvider.set(provider, strategy);
  }
  return { byKey, byProvider };
}

function credentialSecretReferences(listeners: readonly ProxyListener[]): SdsSecretReference[] {
  const references: SdsSecretReference[] = [];
  for (const listener of listeners) {
    if (listener.mode === 'udp') {
      for (const reference of Object.values(listener.udpProxy.tunnelingConfig?.genericSecretConfigs ?? {})) {
        references.push(reference);
      }
      continue;
    }
    const chains: Array<HttpListener | ProxyFilterChain> = [
      ...(listener.mode === 'http' ? [listener as HttpListener] : []),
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
    }
  }
  return references;
}

export async function loadCredentialSecretValues(
  listeners: readonly ProxyListener[],
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): Promise<Map<string, Buffer>> {
  const values = new Map<string, Buffer>();
  for (const reference of credentialSecretReferences(listeners)) {
    if (values.has(reference.name)) continue;
    const secret = secrets.get(reference.name);
    if (secret === undefined) {
      if (reference.source === 'static') {
        throw new ConfigurationError(`static SDS secret ${reference.name} is not defined`);
      }
      continue;
    }
    if (secret.kind !== 'generic_secret') {
      throw new ConfigurationError(`SDS secret ${reference.name} must contain generic_secret`);
    }
    if (secret.secret === undefined) {
      throw new ConfigurationError(`SDS secret ${reference.name} must contain generic_secret.secret`);
    }
    values.set(reference.name, await loadTlsDataSource(secret.secret, `generic SDS secret ${reference.name}`));
  }
  return values;
}

export async function loadOAuth2SecretValues(
  listeners: readonly ProxyListener[],
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): Promise<Map<string, OAuth2SecretValues>> {
  const values = new Map<string, OAuth2SecretValues>();
  for (const reference of oauth2SecretReferences(listeners)) {
    if (values.has(reference.name)) continue;
    const secret = secrets.get(reference.name);
    if (secret === undefined) {
      if (reference.source === 'static') {
        throw new ConfigurationError(`static SDS secret ${reference.name} is not defined`);
      }
      continue;
    }
    if (secret.kind !== 'generic_secret') {
      throw new ConfigurationError(`SDS secret ${reference.name} must contain generic_secret`);
    }
    const entries = new Map<string, Buffer>();
    if (secret.secrets !== undefined) {
      for (const [entryName, source] of Object.entries(secret.secrets)) {
        entries.set(entryName, await loadTlsDataSource(source, `generic SDS secret ${reference.name}.${entryName}`));
      }
    }
    const scalar = secret.secret === undefined
      ? undefined
      : await loadTlsDataSource(secret.secret, `generic SDS secret ${reference.name}`);
    if (scalar === undefined && entries.size === 0) {
      if (reference.source === 'static') {
        throw new ConfigurationError(`static SDS secret ${reference.name} must contain a value`);
      }
      continue;
    }
    values.set(reference.name, { ...(scalar === undefined ? {} : { secret: scalar }), entries });
  }
  return values;
}

function basicAuthUserSources(listeners: readonly ProxyListener[]): Set<TlsDataSource> {
  const sources = new Set<TlsDataSource>();
  const addPerRouteSource = (config: BasicAuthPerRouteConfig | undefined): void => {
    if (config?.disabled === false) sources.add(config.config.users);
  };
  const addHttpListenerSources = (listener: HttpListener): void => {
    addPerRouteSource(listener.basicAuthPerRouteConfig);
    const filters = [...(listener.httpFilters ?? []), ...listener.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? [])];
    for (const filter of filters) {
      if (filter.kind === 'basic_auth' && filter.enabled) sources.add(filter.config.users);
    }
    const addVirtualHostSources = (virtualHosts: readonly VirtualHost[]): void => {
      for (const virtualHost of virtualHosts) {
        addPerRouteSource(virtualHost.basicAuthPerRouteConfig);
        for (const route of virtualHost.routes) {
          addPerRouteSource(route.basicAuthPerRouteConfig);
          if (route.action.kind === 'weighted_clusters') {
            for (const cluster of route.action.clusters) addPerRouteSource(cluster.basicAuthPerRouteConfig);
          }
        }
      }
    };
    addVirtualHostSources(listener.virtualHosts);
    for (const scope of listener.scopedRoutes?.scopes ?? []) {
      if (scope.routeConfiguration === undefined) continue;
      addPerRouteSource(scope.routeConfiguration.basicAuthPerRouteConfig);
      addVirtualHostSources(scope.routeConfiguration.virtualHosts);
    }
  };
  for (const listener of listeners) {
    if (listener.mode === 'http') addHttpListenerSources(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') addHttpListenerSources(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') addHttpListenerSources(listener.defaultFilterChain);
  }
  return sources;
}

export async function loadBasicAuthUserSources(listeners: readonly ProxyListener[]): Promise<void> {
  await Promise.all([...basicAuthUserSources(listeners)].map((source) => loadBasicAuthUsers(source)));
}

function jwtAuthnJwksSources(listeners: readonly ProxyListener[]): Set<TlsDataSource> {
  const sources = new Set<TlsDataSource>();
  const addHttpListenerSources = (listener: HttpListener): void => {
    const filters = [...(listener.httpFilters ?? []), ...listener.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? [])];
    for (const filter of filters) {
      if (filter.kind !== 'jwt_authn' || !filter.enabled) continue;
      for (const provider of Object.values(filter.config.providers)) {
        if (provider.localJwks !== undefined) sources.add(provider.localJwks);
      }
    }
  };
  for (const listener of listeners) {
    if (listener.mode === 'http') addHttpListenerSources(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') addHttpListenerSources(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') addHttpListenerSources(listener.defaultFilterChain);
  }
  return sources;
}

export function jwtAuthnRemoteProviders(listeners: readonly ProxyListener[]): JwtProviderConfig[] {
  const providers = new Map<string, JwtProviderConfig>();
  const addHttpListenerSources = (listener: HttpListener): void => {
    const filters = [...(listener.httpFilters ?? []), ...listener.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? [])];
    for (const filter of filters) {
      if (filter.kind !== 'jwt_authn' || !filter.enabled) continue;
      for (const provider of Object.values(filter.config.providers)) {
        if (provider.remoteJwks === undefined) continue;
        providers.set(JSON.stringify(provider.remoteJwks), provider);
      }
    }
  };
  for (const listener of listeners) {
    if (listener.mode === 'http') addHttpListenerSources(listener);
    for (const chain of listener.filterChains ?? []) {
      if (chain.mode === 'http') addHttpListenerSources(chain);
    }
    if (listener.defaultFilterChain?.mode === 'http') addHttpListenerSources(listener.defaultFilterChain);
  }
  return [...providers.values()];
}

export async function loadJwtAuthnJwksSources(listeners: readonly ProxyListener[]): Promise<void> {
  await Promise.all([...jwtAuthnJwksSources(listeners)].map((source) => loadJwtJwks(source)));
}
