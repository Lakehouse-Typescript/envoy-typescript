import { compileSafeRegex } from './regex.js';

export interface ConfigDumpResourceSnapshot {
  resource: Record<string, unknown>;
  versionInfo: string;
  lastUpdated: string;
}

export interface ConfigDumpScopedRoutesSnapshot {
  name: string;
  versionInfo: string;
  scopedRouteConfigs: readonly unknown[];
  lastUpdated: string;
}

export interface ConfigDumpState {
  bootstrap?: unknown;
  bootstrapLastUpdated: string;
  dynamicClusters: readonly ConfigDumpResourceSnapshot[];
  dynamicListeners: readonly ConfigDumpResourceSnapshot[];
  dynamicRoutes: readonly ConfigDumpResourceSnapshot[];
  dynamicScopedRoutes?: readonly ConfigDumpScopedRoutesSnapshot[];
  dynamicEndpoints: readonly ConfigDumpResourceSnapshot[];
  dynamicSecrets?: readonly ConfigDumpResourceSnapshot[];
  dynamicEcdsFilters?: readonly ConfigDumpResourceSnapshot[];
  cdsVersionInfo: string;
  ldsVersionInfo: string;
  rdsVersionInfo: string;
}

const typeUrls = {
  bootstrap: 'type.googleapis.com/envoy.admin.v3.BootstrapConfigDump',
  cluster: 'type.googleapis.com/envoy.config.cluster.v3.Cluster',
  clusters: 'type.googleapis.com/envoy.admin.v3.ClustersConfigDump',
  endpoint: 'type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment',
  endpoints: 'type.googleapis.com/envoy.admin.v3.EndpointsConfigDump',
  ecds: 'type.googleapis.com/envoy.admin.v3.EcdsConfigDump',
  extensionConfig: 'type.googleapis.com/envoy.config.core.v3.TypedExtensionConfig',
  listener: 'type.googleapis.com/envoy.config.listener.v3.Listener',
  listeners: 'type.googleapis.com/envoy.admin.v3.ListenersConfigDump',
  routes: 'type.googleapis.com/envoy.admin.v3.RoutesConfigDump',
  route: 'type.googleapis.com/envoy.config.route.v3.RouteConfiguration',
  scopedRoutes: 'type.googleapis.com/envoy.admin.v3.ScopedRoutesConfigDump',
  secrets: 'type.googleapis.com/envoy.admin.v3.SecretsConfigDump',
  secret: 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret',
} as const;

const resourceTypeUrls = new Map<string, string>([
  ['static_clusters', 'type.googleapis.com/envoy.admin.v3.ClustersConfigDump.StaticCluster'],
  ['dynamic_active_clusters', 'type.googleapis.com/envoy.admin.v3.ClustersConfigDump.DynamicCluster'],
  ['dynamic_warming_clusters', 'type.googleapis.com/envoy.admin.v3.ClustersConfigDump.DynamicCluster'],
  ['static_endpoint_configs', 'type.googleapis.com/envoy.admin.v3.EndpointsConfigDump.StaticEndpointConfig'],
  ['dynamic_endpoint_configs', 'type.googleapis.com/envoy.admin.v3.EndpointsConfigDump.DynamicEndpointConfig'],
  ['static_listeners', 'type.googleapis.com/envoy.admin.v3.ListenersConfigDump.StaticListener'],
  ['dynamic_listeners', 'type.googleapis.com/envoy.admin.v3.ListenersConfigDump.DynamicListener'],
  ['static_route_configs', 'type.googleapis.com/envoy.admin.v3.RoutesConfigDump.StaticRouteConfig'],
  ['dynamic_route_configs', 'type.googleapis.com/envoy.admin.v3.RoutesConfigDump.DynamicRouteConfig'],
  ['inline_scoped_route_configs', 'type.googleapis.com/envoy.admin.v3.ScopedRoutesConfigDump.InlineScopedRouteConfigs'],
  ['dynamic_scoped_route_configs', 'type.googleapis.com/envoy.admin.v3.ScopedRoutesConfigDump.DynamicScopedRouteConfigs'],
  ['static_secrets', 'type.googleapis.com/envoy.admin.v3.SecretsConfigDump.StaticSecret'],
  ['dynamic_active_secrets', 'type.googleapis.com/envoy.admin.v3.SecretsConfigDump.DynamicSecret'],
  ['dynamic_warming_secrets', 'type.googleapis.com/envoy.admin.v3.SecretsConfigDump.DynamicSecret'],
  ['ecds_filters', 'type.googleapis.com/envoy.admin.v3.EcdsConfigDump.EcdsFilterConfig'],
]);

const resourceFields = new Set(resourceTypeUrls.keys());

const resourceFieldsByType = new Map<unknown, readonly string[]>([
  [typeUrls.clusters, ['static_clusters', 'dynamic_active_clusters', 'dynamic_warming_clusters']],
  [typeUrls.endpoints, ['static_endpoint_configs', 'dynamic_endpoint_configs']],
  [typeUrls.listeners, ['static_listeners', 'dynamic_listeners']],
  [typeUrls.routes, ['static_route_configs', 'dynamic_route_configs']],
  [typeUrls.scopedRoutes, ['inline_scoped_route_configs', 'dynamic_scoped_route_configs']],
  [typeUrls.secrets, ['static_secrets', 'dynamic_active_secrets', 'dynamic_warming_secrets']],
  [typeUrls.ecds, ['ecds_filters']],
]);

type JsonObject = Record<string, unknown>;
type MaskNode = Map<string, MaskNode>;

export class ConfigDumpError extends Error {
  constructor(message: string, readonly statusCode: 400 | 404) {
    super(message);
    this.name = 'ConfigDumpError';
  }
}

function object(value: unknown): JsonObject | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as JsonObject
    : undefined;
}

function field(value: JsonObject | undefined, name: string): unknown {
  if (value === undefined) return undefined;
  if (Object.hasOwn(value, name)) return value[name];
  const camelName = name.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase());
  if (Object.hasOwn(value, camelName)) return value[camelName];
  const snakeName = name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
  return value[snakeName];
}

function values(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function cloneValue(value: unknown): unknown {
  if (Buffer.isBuffer(value)) return Buffer.from(value);
  if (Array.isArray(value)) return value.map(cloneValue);
  const source = object(value);
  if (source !== undefined) {
    return Object.fromEntries(Object.entries(source).map(([key, entry]) => [key, cloneValue(entry)]));
  }
  return value;
}

function redactDataSource(value: unknown): unknown {
  const source = object(value);
  if (source === undefined) return '[redacted]';
  const output = cloneValue(source) as JsonObject;
  const inlineStringName = matchingFieldName(source, 'inline_string');
  const inlineBytesName = matchingFieldName(source, 'inline_bytes');
  if (inlineStringName !== undefined) output[inlineStringName] = '[redacted]';
  if (inlineBytesName !== undefined) output[inlineBytesName] = Buffer.from('[redacted]').toString('base64');
  return output;
}

function redactApiKeyCredentials(value: unknown): unknown[] {
  return values(value).map((credentialValue) => {
    const credential = object(credentialValue);
    if (credential === undefined) return cloneValue(credentialValue);
    const output = cloneValue(credential) as JsonObject;
    const keyName = matchingFieldName(credential, 'key');
    if (keyName !== undefined) output[keyName] = '[redacted]';
    return output;
  });
}

function redactSensitiveValues(value: unknown, parentKey = ''): unknown {
  const normalizedKey = parentKey.replace(/_/g, '').toLowerCase();
  if (normalizedKey === 'privatekey' || normalizedKey === 'password' || normalizedKey === 'localjwks') return redactDataSource(value);
  if (normalizedKey === 'secret') return redactDataSource(value);
  if (normalizedKey === 'users') {
    const source = object(value);
    if (source !== undefined && ['filename', 'inline_bytes', 'inline_string', 'environment_variable']
      .some((name) => matchingFieldName(source, name) !== undefined)) return redactDataSource(value);
  }
  if (normalizedKey === 'credentials' && Array.isArray(value)) return redactApiKeyCredentials(value);
  if (normalizedKey === 'keys' && Array.isArray(value)) return value.map(redactDataSource);
  if (normalizedKey === 'secrets') {
    const source = object(value);
    if (source !== undefined) {
      return Object.fromEntries(Object.entries(source).map(([key, entry]) => [key, redactDataSource(entry)]));
    }
  }
  if (Array.isArray(value)) return value.map((entry) => redactSensitiveValues(entry));
  const source = object(value);
  if (source === undefined) return value;
  return Object.fromEntries(Object.entries(source).map(([key, entry]) => [
    key,
    redactSensitiveValues(entry, key),
  ]));
}

function asAny(typeUrl: string, value: unknown): JsonObject {
  const source = object(cloneValue(value)) ?? {};
  return { ...source, '@type': typeUrl };
}

function resourceSnapshot(
  configField: string,
  typeUrl: string,
  resources: readonly ConfigDumpResourceSnapshot[],
): JsonObject[] {
  return resources.map((snapshot) => ({
    version_info: snapshot.versionInfo,
    [configField]: asAny(typeUrl, redactSensitiveValues(snapshot.resource)),
    last_updated: snapshot.lastUpdated,
  }));
}

function staticResources(bootstrap: unknown): JsonObject {
  return object(field(object(bootstrap), 'static_resources')) ?? {};
}

function staticClusters(
  bootstrap: unknown,
  dynamicNames: ReadonlySet<string>,
  lastUpdated: string,
): JsonObject[] {
  return values(field(staticResources(bootstrap), 'clusters'))
    .filter((value) => {
      const clusterName = field(object(value), 'name');
      return typeof clusterName !== 'string' || !dynamicNames.has(clusterName);
    })
    .map((cluster) => ({
      cluster: asAny(typeUrls.cluster, redactSensitiveValues(cluster)),
      last_updated: lastUpdated,
    }));
}

function staticListeners(
  bootstrap: unknown,
  dynamicNames: ReadonlySet<string>,
  lastUpdated: string,
): JsonObject[] {
  return values(field(staticResources(bootstrap), 'listeners'))
    .filter((value) => {
      const listenerName = field(object(value), 'name');
      return typeof listenerName !== 'string' || !dynamicNames.has(listenerName);
    })
    .map((listener) => ({
      listener: asAny(typeUrls.listener, redactSensitiveValues(listener)),
      last_updated: lastUpdated,
    }));
}

function staticSecrets(bootstrap: unknown, lastUpdated: string): JsonObject[] {
  return values(field(staticResources(bootstrap), 'secrets')).map((secret) => ({
    name: field(object(secret), 'name') ?? '',
    last_updated: lastUpdated,
    secret: asAny(typeUrls.secret, redactSensitiveValues(secret)),
  }));
}

function dynamicSecrets(resources: readonly ConfigDumpResourceSnapshot[]): JsonObject[] {
  return resources.map((snapshot) => ({
    name: field(object(snapshot.resource), 'name') ?? '',
    version_info: snapshot.versionInfo,
    last_updated: snapshot.lastUpdated,
    secret: asAny(typeUrls.secret, redactSensitiveValues(snapshot.resource)),
  }));
}

function routeConfigsFromListener(listener: unknown): unknown[] {
  const source = object(listener);
  const configs: unknown[] = [];
  const chains = [
    ...values(field(source, 'filter_chains')),
    ...(object(field(source, 'default_filter_chain')) === undefined ? [] : [field(source, 'default_filter_chain')]),
  ];
  for (const chainValue of chains) {
    for (const filterValue of values(field(object(chainValue), 'filters'))) {
      const filter = object(filterValue);
      const typeConfig = object(field(filter, 'typed_config'));
      if (field(filter, 'name') !== 'envoy.filters.network.http_connection_manager' || typeConfig === undefined) continue;
      const routeConfig = field(typeConfig, 'route_config');
      if (object(routeConfig) !== undefined) configs.push(routeConfig);
    }
  }
  return configs;
}

function scopedRouteConfigSetsFromListener(listener: unknown): Array<{ name: string; scopedRouteConfigs: unknown[] }> {
  const source = object(listener);
  const configs: Array<{ name: string; scopedRouteConfigs: unknown[] }> = [];
  const chains = [
    ...values(field(source, 'filter_chains')),
    ...(object(field(source, 'default_filter_chain')) === undefined ? [] : [field(source, 'default_filter_chain')]),
  ];
  for (const chainValue of chains) {
    for (const filterValue of values(field(object(chainValue), 'filters'))) {
      const filter = object(filterValue);
      const typeConfig = object(field(filter, 'typed_config'));
      if (field(filter, 'name') !== 'envoy.filters.network.http_connection_manager' || typeConfig === undefined) continue;
      const scopedRoutes = object(field(typeConfig, 'scoped_routes'));
      const routesList = object(field(scopedRoutes, 'scoped_route_configurations_list'));
      const scopedRouteConfigs = values(field(routesList, 'scoped_route_configurations'));
      if (scopedRouteConfigs.length === 0) continue;
      configs.push({
        name: String(field(scopedRoutes, 'name') ?? ''),
        scopedRouteConfigs,
      });
    }
  }
  return configs;
}

function inlineScopedRouteConfigs(
  bootstrap: unknown,
  lastUpdated: string,
  dynamicListeners: readonly ConfigDumpResourceSnapshot[],
): JsonObject[] {
  const staticConfigs = values(field(staticResources(bootstrap), 'listeners'))
    .flatMap((listener) => scopedRouteConfigSetsFromListener(listener)
      .map((config) => ({ ...config, lastUpdated })));
  const dynamicConfigs = dynamicListeners.flatMap((snapshot) => scopedRouteConfigSetsFromListener(snapshot.resource)
    .map((config) => ({ ...config, lastUpdated: snapshot.lastUpdated })));
  return [...staticConfigs, ...dynamicConfigs].map((config) => ({
    name: config.name,
    scoped_route_configs: config.scopedRouteConfigs.map((routeConfig) =>
      asAny('type.googleapis.com/envoy.config.route.v3.ScopedRouteConfiguration', redactSensitiveValues(routeConfig))),
    last_updated: config.lastUpdated,
  }));
}

function routeConfigSnapshot(routeConfig: unknown, lastUpdated: string): JsonObject {
  return {
      route_config: asAny(typeUrls.route, redactSensitiveValues(routeConfig)),
      last_updated: lastUpdated,
  };
}

function staticRoutes(
  bootstrap: unknown,
  lastUpdated: string,
  dynamicListeners: readonly ConfigDumpResourceSnapshot[],
): JsonObject[] {
  const bootstrapRoutes = values(field(staticResources(bootstrap), 'listeners'))
    .flatMap(routeConfigsFromListener)
    .map((routeConfig) => routeConfigSnapshot(routeConfig, lastUpdated));
  const inlineDynamicRoutes = dynamicListeners.flatMap((snapshot) =>
    routeConfigsFromListener(snapshot.resource).map((routeConfig) => routeConfigSnapshot(routeConfig, snapshot.lastUpdated)),
  );
  return [...bootstrapRoutes, ...inlineDynamicRoutes];
}

function staticEndpoints(bootstrap: unknown, dynamicClusterNames: ReadonlySet<string>): JsonObject[] {
  const configs: JsonObject[] = [];
  for (const clusterValue of values(field(staticResources(bootstrap), 'clusters'))) {
    const cluster = object(clusterValue);
    const name = field(cluster, 'name');
    if (typeof name === 'string' && dynamicClusterNames.has(name)) continue;
    const assignment = field(cluster, 'load_assignment');
    if (object(assignment) !== undefined) {
      configs.push({ endpoint_config: asAny(typeUrls.endpoint, redactSensitiveValues(assignment)) });
    }
  }
  return configs;
}

function dynamicListeners(resources: readonly ConfigDumpResourceSnapshot[]): JsonObject[] {
  return resources.map((snapshot) => {
    const listener = asAny(typeUrls.listener, redactSensitiveValues(snapshot.resource));
    return {
      name: field(object(snapshot.resource), 'name') ?? '',
      active_state: {
        version_info: snapshot.versionInfo,
        listener,
        last_updated: snapshot.lastUpdated,
      },
    };
  });
}

function dynamicScopedRouteConfigs(resources: readonly ConfigDumpScopedRoutesSnapshot[]): JsonObject[] {
  return resources.map((snapshot) => ({
    name: snapshot.name,
    version_info: snapshot.versionInfo,
    scoped_route_configs: snapshot.scopedRouteConfigs.map((routeConfig) =>
      asAny('type.googleapis.com/envoy.config.route.v3.ScopedRouteConfiguration', redactSensitiveValues(routeConfig))),
    last_updated: snapshot.lastUpdated,
  }));
}

function createConfigs(state: ConfigDumpState): JsonObject[] {
  const bootstrap = state.bootstrap;
  const clusters = staticClusters(
    bootstrap,
    new Set(state.dynamicClusters.map((entry) => String(field(object(entry.resource), 'name') ?? ''))),
    state.bootstrapLastUpdated,
  );
  const listeners = staticListeners(
    bootstrap,
    new Set(state.dynamicListeners.map((entry) => String(field(object(entry.resource), 'name') ?? ''))),
    state.bootstrapLastUpdated,
  );
  const configs: JsonObject[] = [];
  if (bootstrap !== undefined) {
    configs.push(asAny(typeUrls.bootstrap, {
      bootstrap: redactSensitiveValues(bootstrap),
      last_updated: state.bootstrapLastUpdated,
    }));
  }
  configs.push(asAny(typeUrls.clusters, {
    version_info: state.cdsVersionInfo,
    static_clusters: clusters,
    dynamic_active_clusters: resourceSnapshot('cluster', typeUrls.cluster, state.dynamicClusters),
    dynamic_warming_clusters: [],
  }));
  if ((state.dynamicEcdsFilters?.length ?? 0) > 0) {
    configs.push(asAny(typeUrls.ecds, {
      ecds_filters: resourceSnapshot('ecds_filter', typeUrls.extensionConfig, state.dynamicEcdsFilters ?? []),
    }));
  }
  configs.push(asAny(typeUrls.listeners, {
    version_info: state.ldsVersionInfo,
    static_listeners: listeners,
    dynamic_listeners: dynamicListeners(state.dynamicListeners),
  }));
  configs.push(asAny(typeUrls.scopedRoutes, {
    inline_scoped_route_configs: inlineScopedRouteConfigs(bootstrap, state.bootstrapLastUpdated, state.dynamicListeners),
    dynamic_scoped_route_configs: dynamicScopedRouteConfigs(state.dynamicScopedRoutes ?? []),
  }));
  configs.push(asAny(typeUrls.routes, {
    version_info: state.rdsVersionInfo,
    static_route_configs: staticRoutes(bootstrap, state.bootstrapLastUpdated, state.dynamicListeners),
    dynamic_route_configs: resourceSnapshot('route_config', typeUrls.route, state.dynamicRoutes),
  }));
  configs.push(asAny(typeUrls.secrets, {
    static_secrets: staticSecrets(bootstrap, state.bootstrapLastUpdated),
    dynamic_active_secrets: dynamicSecrets(state.dynamicSecrets ?? []),
    dynamic_warming_secrets: [],
  }));
  return configs;
}

function fieldMaskTree(mask: string): MaskNode {
  const root: MaskNode = new Map();
  for (const rawPath of mask.split(',')) {
    const path = rawPath.trim();
    if (path.length === 0) throw new Error('mask must contain non-empty field paths');
    if (path === '*') {
      root.set('*', new Map());
      continue;
    }
    let node = root;
    for (const part of path.split('.')) {
      const name = part.trim();
      if (name.length === 0) throw new Error(`mask path ${path} contains an empty field name`);
      let child = node.get(name);
      if (child === undefined) {
        child = new Map();
        node.set(name, child);
      }
      node = child;
    }
    node.set('*', new Map());
  }
  return root;
}

function matchingFieldName(value: JsonObject, name: string): string | undefined {
  if (Object.hasOwn(value, name)) return name;
  const camelName = name.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase());
  if (Object.hasOwn(value, camelName)) return camelName;
  const snakeName = name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
  if (Object.hasOwn(value, snakeName)) return snakeName;
  return undefined;
}

function applyMask(value: unknown, tree: MaskNode): unknown {
  if (tree.has('*')) return cloneValue(value);
  if (Array.isArray(value)) return value.map((entry) => applyMask(entry, tree));
  const source = object(value);
  if (source === undefined || tree.size === 0) return cloneValue(value);
  const output: JsonObject = {};
  for (const [fieldName, child] of tree) {
    const actualName = matchingFieldName(source, fieldName);
    if (actualName === undefined) continue;
    output[actualName] = child.size === 0 ? cloneValue(source[actualName]) : applyMask(source[actualName], child);
  }
  if (Object.hasOwn(source, '@type')) output['@type'] = source['@type'];
  return output;
}

function resourceName(value: unknown): string | undefined {
  const entry = object(value);
  if (entry === undefined) return undefined;
  const directName = field(entry, 'name');
  if (typeof directName === 'string') return directName;
  for (const fieldName of ['cluster', 'listener', 'route_config', 'endpoint_config', 'secret', 'ecds_filter']) {
    const config = object(field(entry, fieldName));
    const name = field(config, fieldName === 'endpoint_config' ? 'cluster_name' : 'name');
    if (typeof name === 'string') return name;
  }
  return undefined;
}

function filterConfigByName(
  config: JsonObject,
  matcher: (name: string) => boolean,
): { value: JsonObject; matched: boolean } {
  const typeUrl = config['@type'];
  if (typeUrl === typeUrls.bootstrap) return { value: config, matched: true };

  const fields = resourceFieldsByType.get(typeUrl);
  if (fields === undefined) return { value: config, matched: false };

  let matched = false;
  const output = cloneValue(config) as JsonObject;
  for (const fieldName of fields) {
    const items = resourceArray(config, fieldName);
    if (items === undefined) continue;
    const filtered = items.filter((item) => {
      const name = resourceName(item);
      return name !== undefined && matcher(name);
    });
    output[fieldName] = filtered;
    matched ||= filtered.length > 0;
  }
  return { value: output, matched };
}

function resourceArray(value: JsonObject, resource: string): unknown[] | undefined {
  const items = field(value, resource);
  return Array.isArray(items) ? items : undefined;
}

export function createConfigDump(state: ConfigDumpState, query: URLSearchParams): JsonObject {
  let configs = createConfigs(state);
  if (configDumpIncludesEndpoints(query)
    && !configs.some((config) => config['@type'] === typeUrls.endpoints)) {
    const listenersIndex = configs.findIndex((config) => config['@type'] === typeUrls.listeners);
    configs.splice(listenersIndex < 0 ? configs.length : listenersIndex, 0, endpointConfigDump(state));
  }
  const resourceValue = query.get('resource');
  const maskQueryValue = query.get('mask');
  const nameRegexValue = query.get('name_regex');
  const resource = resourceValue === '' ? null : resourceValue;
  const maskValue = maskQueryValue === '' ? null : maskQueryValue;
  const nameRegex = nameRegexValue === '' ? null : nameRegexValue;
  const nameMatcher = nameRegex === null ? undefined : compileSafeRegex(nameRegex);

  if (resource !== null) {
    const resourceTypeUrl = resourceTypeUrls.get(resource);
    if (!resourceFields.has(resource) || resourceTypeUrl === undefined) {
      throw new ConfigDumpError(`${resource} not found in config dump`, 404);
    }
    let resourceFound = false;
    configs = configs.flatMap((config) => {
      const items = resourceArray(config, resource);
      if (items === undefined) return [];
      resourceFound = true;
      return items
        .filter((item) => {
          if (nameMatcher === undefined) return true;
          const name = resourceName(item);
          return name !== undefined && nameMatcher.testExact(name);
        })
        .map((item) => asAny(resourceTypeUrl, item));
    });
    if (!resourceFound) throw new ConfigDumpError(`${resource} not found in config dump`, 404);
  } else if (nameMatcher !== undefined) {
    const matchedConfigs: JsonObject[] = [];
    for (const config of configs) {
      const filtered = filterConfigByName(config, (name) => nameMatcher.testExact(name));
      if (filtered.matched) matchedConfigs.push(object(filtered.value) ?? config);
    }
    configs = matchedConfigs;
  }

  if (maskValue !== null) {
    const tree = fieldMaskTree(maskValue);
    configs = configs.map((config) => object(applyMask(config, tree)) ?? { '@type': config['@type'] });
  }
  return { configs };
}

export function configDumpIncludesEndpoints(query: URLSearchParams): boolean {
  return query.has('include_eds');
}

export function endpointConfigDump(
  state: ConfigDumpState,
): JsonObject {
  const bootstrap = state.bootstrap;
  const dynamicClusterNames = new Set(state.dynamicClusters.map((entry) => String(field(object(entry.resource), 'name') ?? '')));
  const staticConfigs = staticEndpoints(bootstrap, dynamicClusterNames).map((entry) => ({
    ...entry,
    last_updated: state.bootstrapLastUpdated,
  }));
  const dynamicConfigs = resourceSnapshot('endpoint_config', typeUrls.endpoint, state.dynamicEndpoints);
  return asAny(typeUrls.endpoints, {
    static_endpoint_configs: staticConfigs,
    dynamic_endpoint_configs: dynamicConfigs,
  });
}

/** Match ConfigDumpError and optionally narrow its statusCode. */
export function isConfigDumpError<
  Value extends ConfigDumpError['statusCode'],
>(
  error: unknown, status: Value, ...others: Value[]
): error is ConfigDumpError & { readonly statusCode: Value };
export function isConfigDumpError(
  error: unknown, ...statuses: ConfigDumpError['statusCode'][]
): error is ConfigDumpError;
export function isConfigDumpError(
  error: unknown, ...statuses: ConfigDumpError['statusCode'][]
): error is ConfigDumpError {
  return error instanceof ConfigDumpError &&
    (statuses.length === 0 || statuses.includes(error.statusCode));
}
