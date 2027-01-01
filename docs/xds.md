# Cluster, listener, route, virtual-host, endpoint, secret, and runtime discovery with xDS

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

The proxy supports Envoy v1.40.2 CDS clusters, LDS listeners, RDS route
configurations with on-demand VHDS virtual hosts, EDS endpoint assignments, TLS
secrets, RTDS runtime layers, and UDP session-filter ECDS resources delivered
through State-of-the-World and Delta updates over the Aggregated Discovery
Service. UDP ECDS supports HTTP capsule, external authorization, and Dynamic
Forward Proxy filters. Global load reporting uses a bootstrap LRS gRPC source,
and a static HTTP/2 cluster connects to the management server.

## Bootstrap configuration

Configure a node identity, a static HTTP/2 management cluster, and the ADS gRPC
source. Static routes can refer to an EDS cluster by name. An HTTP connection
manager can select its RDS resource through `rds.route_config_name`.

```yaml
node:
  id: edge-a
  cluster: storefront
  metadata:
    role: edge
    region: eu-central
  locality:
    region: eu-central
    zone: zone-a
    sub_zone: rack-7
  user_agent_name: envoy-typescript
  user_agent_version: 0.1.0
  client_features:
    - envoy.lb.does_not_support_overprovisioning

static_resources:
  clusters:
    - name: xds-management
      type: STATIC
      connect_timeout: 5s
      http2_protocol_options: {}
      load_assignment:
        cluster_name: xds-management
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: 127.0.0.1
                      port_value: 18000

    - name: application
      type: EDS
      connect_timeout: 5s
      eds_cluster_config:
        eds_config:
          ads: {}
          resource_api_version: V3
          initial_fetch_timeout: 15s
        service_name: application-v1

dynamic_resources:
  cds_config:
    ads: {}
    resource_api_version: V3
    initial_fetch_timeout: 15s
  lds_config:
    ads: {}
    resource_api_version: V3
    initial_fetch_timeout: 15s
  ads_config:
    api_type: GRPC
    transport_api_version: V3
    set_node_on_first_message_only: true
    grpc_services:
      - envoy_grpc:
          cluster_name: xds-management
          authority: xds.example.test
          max_receive_message_length: 4194304
```

For an RDS-backed HTTP connection manager, configure the route source alongside
the usual HTTP filters and codec settings.

```yaml
rds:
  route_config_name: storefront-routes
  config_source:
    ads: {}
    resource_api_version: V3
    initial_fetch_timeout: 15s
```

An RDS `RouteConfiguration` can include VHDS for request-time virtual-host
discovery. VHDS uses the same bootstrap ADS connection with Delta gRPC.

```yaml
vhds:
  config_source:
    ads: {}
    resource_api_version: V3
```

`service_name` selects the EDS resource name. When it is omitted or empty, the
cluster name is used. The ADS management cluster uses the regular upstream
cluster settings, including TLS and mutual TLS when configured.

The bootstrap node identity is encoded into the first DiscoveryRequest on each
stream. It includes the node ID and cluster, metadata, locality, user-agent
identity, and client features. When
`set_node_on_first_message_only` is `false`, node identity is included in each
request.

Set `ads_config.api_type` to `DELTA_GRPC` to use the Delta ADS method. The
existing `GRPC` value selects State-of-the-World discovery. Delta discovery uses
the same management cluster, node identity, and shared ADS stream.

CDS and LDS can select a resource collection with
`dynamic_resources.cds_resources_locator` and
`dynamic_resources.lds_resources_locator`. Each locator names the matching v3
resource type with an `xdstp://` URI. Query parameters form the locator's exact
context, and its effective URI is normalized with sorted context parameters.
The first occurrence of a repeated query key supplies its value.

Scoped route discovery can select a collection with
`HttpConnectionManager.scoped_routes.scoped_rds.srds_resources_locator`. Each
scoped-route provider selects resource variants using its own locator context,
so multiple listeners can share ADS while using separate scope collections.

Use `bootstrap.node_context_params` to add selected node fields to the locator
context. These values use the `xds.node.` prefix, and node metadata fields are
flattened with their JSON-encoded values. Locator query parameters take
precedence for matching keys. Type-specific entries in
`node.dynamic_parameters` and the effective locator context are included in the
resource locator's dynamic parameters.

Delta resources can include dynamic parameter constraints with exact-value,
presence, OR, AND, and NOT matching. The matching variant is selected from the
locator's dynamic parameters, and variant-specific removals and cache entries
track the same constraints.

## Runtime updates

Add an RTDS layer under `layered_runtime.layers` and select its Runtime resource
name. The layer uses the shared ADS source and accepts the same `GRPC` or
`DELTA_GRPC` transport selected by `ads_config.api_type`.

```yaml
layered_runtime:
  layers:
    - name: base
      static_layer:
        service:
          enabled: false
          timeout_ms: 100
    - name: remote-flags
      rtds_layer:
        name: runtime-v1
        rtds_config:
          ads: {}
          resource_api_version: V3
          initial_fetch_timeout: 15s
```

The first RTDS response supplies values for its named layer. Subsequent
responses replace that layer's values, and resource removal clears the layer
so lower runtime layers become active. The proxy starts after the configured
initial fetch timeout with values received so far. The admin `/runtime` endpoint
shows each layer and the effective value for each runtime key.

## Load reporting

Configure `cluster_manager.load_stats_config` with a gRPC service and a
bootstrap HTTP/2 cluster. The service opens an independent stream to the v3 Load Reporting
Service. Its initial request carries the node identity and the
`envoy.lrs.supports_send_all_clusters` feature.

```yaml
cluster_manager:
  load_stats_config:
    api_type: GRPC
    transport_api_version: V3
    grpc_services:
      - envoy_grpc:
          cluster_name: xds-management
          authority: control.example.test
```

The management response selects cluster names or all known clusters, a report
interval, and optional endpoint granularity. Reports include issued, successful,
error, and in-progress request counts grouped by endpoint locality and priority.
Endpoint addresses are included when endpoint granularity is enabled. EDS
clusters also report their configured service name. Stream reconnects retry
after five seconds.

## Secret updates

Downstream and upstream TLS contexts can resolve a certificate with
`tls_certificate_sds_secret_configs` and a trust bundle with
`validation_context_sds_secret_config`. References with `sds_config.ads` join
the shared ADS stream. The SDS source accepts `resource_api_version: V3` and an
`initial_fetch_timeout`, which defaults to 15 seconds. If a reference omits
`sds_config`, it resolves from `static_resources.secrets`.

Downstream TLS contexts can reference multiple certificate secrets. Each
configured reference retains its certificate-selection slot as SDS resources
arrive and rotate, so SNI and client key-type selection use the current
certificate for that slot.

SDS responses support `TlsCertificate`, `CertificateValidationContext`, and
`GenericSecret` resources. Generic secrets can supply HTTP credential injection,
and accepted secret updates refresh the credential value used by subsequent
requests. Accepted certificate updates rotate downstream TLS contexts and
refresh upstream TLS connection pools. Validation-context updates apply to
downstream client-certificate checks and upstream server-certificate
verification, including Envoy's `VERIFY_TRUST_CHAIN` and `ACCEPT_UNTRUSTED`
modes. `ACCEPT_UNTRUSTED` permits peer certificate chains irrespective of trust
verification, while downstream `require_client_certificate` continues to
require a presented client certificate. Validation contexts also support
certificate SHA-256 and SPKI pins, plus legacy and typed subject alternative
name matchers for downstream and upstream peers. Matcher lists use any-match
semantics, and typed SAN matchers take precedence when both forms are present.
Accepted validation-context updates apply to new TLS handshakes and upstream
connections. A rejected response retains the last
accepted TLS configuration and is NACKed with the active resource version. The admin configuration dump
includes accepted dynamic secrets and redacts private keys and generic secret
data.

## Cluster updates

The `dynamic_resources.cds_config` source subscribes to the v3 `Cluster` type
URL through ADS with an empty resource-name list. Bootstrap clusters remain
active alongside the clusters managed by CDS, including the static management
cluster. Use distinct cluster names across both sets.

Each accepted CDS response replaces the complete CDS-managed cluster set.
Cluster resources use the same validation and runtime model as static clusters,
including STATIC, STRICT_DNS, LOGICAL_DNS, and EDS types, HTTP/1 and HTTP/2 selection, upstream TLS,
supported load-balancing settings, and endpoint assignments. Replacements are
published atomically, and in-flight requests and connections finish with the
cluster runtime they already selected.

Aggregate cluster resources can reference bootstrap or CDS-managed children.
Their ordered child graph is validated with each CDS snapshot, and nested
aggregates retain the child-priority order used for traffic selection.

Bootstrap listeners can reference cluster names delivered through CDS. HTTP
route tables with `validate_clusters: true` are checked against the accepted
cluster set. Resources omitted from an accepted CDS snapshot retire from new
traffic while their established work completes. A rejected snapshot is NACKed
with the last accepted resource version while the active cluster set continues
to serve traffic.

When a CDS resource uses EDS, its service name is added to the shared ADS EDS
subscription. Its `eds_config.initial_fetch_timeout` controls the first
assignment wait, with the 15-second Envoy default. Endpoint updates use the
same health and load-balancing behavior as other EDS clusters.

## Endpoint updates

The proxy subscribes to the sorted set of configured EDS resource names using
the v3 `ClusterLoadAssignment` type URL. Each response is validated and applied
atomically, then ACKed with its nonce. A rejected assignment receives a NACK
with the previously accepted resource version while the active endpoint set
continues serving traffic. Accepted resource versions are retained when the
ADS stream reconnects.

State-of-the-World EDS responses can contain one or several subscribed
assignments. Assignments that are absent from a response retain their current
state. An empty response is acknowledged and leaves the current endpoint sets
unchanged. Delta EDS updates carry changed resources and explicit removals.

Endpoint assignments support direct IP TCP socket addresses, ports, endpoint
hostnames, health status, endpoint and locality load-balancing weights, locality
identity, and priority levels from 0 through 128. Priority levels participate
in regular and aggregate cluster selection with healthy load first, degraded
load for remaining capacity, and Envoy's 1.4 overprovisioning factor.
Locality-weighted clusters schedule within the selected priority and adjust each
locality weight using its healthy or degraded host availability. The endpoint
health statuses `UNKNOWN`, `HEALTHY`, `UNHEALTHY`, `DRAINING`, `TIMEOUT`, and
`DEGRADED` feed the same endpoint selection behavior used for static endpoint
sets. Zone-aware clusters use priority-zero locality membership from source and
upstream assignments to choose local traffic and residual cross-zone capacity.

## Route updates

Each HTTP filter chain subscribes to its configured
`rds.route_config_name` with the v3 `RouteConfiguration` type URL. RDS
resources, CDS clusters, and EDS assignments use the same ADS stream, with
independent resource names, versions, nonces, and ACK/NACK requests for each
resource type.

Route configurations use the same route validator and runtime routing path as
static route tables. They support virtual-host domains, path and path-separated
prefixes, exact paths, safe regular expressions, URI-template matching and
rewrites, header and query matchers, gRPC and CONNECT matching, virtual-host TLS
requirements with HTTPS redirects, cluster and weighted-cluster actions,
redirects, direct responses, retry policies, retry attempt-count headers and
timeout-retry indicators, mirrors, path and host rewrites, scoped CORS and gzip
compressor settings, and ordered request/response header mutations. A valid
route update is published atomically
across the filter chains subscribed to that resource. A rejected update is
NACKed with the last accepted resource version while the active route table
continues serving traffic.

For a route configuration with VHDS, the proxy keeps its RDS virtual hosts and
loads additional virtual hosts on demand over Delta ADS. For an unmatched
request authority, the VHDS subscription requests the alias
`<route_config_name>/<authority>`. The management server can return a resource
under a canonical name and include that alias. Dynamic virtual hosts join the
route table with VHDS precedence. Empty resource responses resolve unknown
aliases with the ordinary no-route response, and Delta removals withdraw the
corresponding dynamic virtual host.

Route configurations can set `internal_only_headers` to keep selected headers
available to internal requests while sanitizing external requests before HTTP
filters run. This setting is honored by inline, RDS, and scoped RDS route tables.

State-of-the-World RDS responses are complete snapshots. A subscribed route name
omitted from a response clears that route table. Route resource versions remain
independent from CDS and EDS versions and are retained across ADS stream
reconnects.

## Listener updates

The `dynamic_resources.lds_config` source subscribes to the v3 `Listener` type
URL through ADS with an empty resource-name list. A State-of-the-World LDS
response is a complete snapshot of dynamic listeners. New listeners are bound
as they arrive, updates replace the matching listener by name, and omitted
listeners are removed while established connections drain. Delta LDS updates
maintain the accepted listener set as individual resources change. Static and
dynamic listeners can run together. When LDS is configured, bootstrap may start
with only static clusters and wait for the first listener update.

HTTP listeners delivered through LDS use the same route and filter validation
as static listeners. RDS names discovered in listener resources are added to
the shared ADS subscriptions automatically.

## Startup and reconnect behavior

The CDS config source, each EDS cluster, each RDS config source, each VHDS
subscription, and the LDS config source have an `initial_fetch_timeout`. The
default is 15 seconds. The proxy waits for initial resources until those timers
expire, after which the listener is ready with accepted assignments, route
tables, and dynamic listeners received so far. A value of `0s` keeps the initial
fetch open until its first resource update or an xDS update error. The first
VHDS response completes the initial load for its route configuration, including
an empty response while the virtual host list is empty.

ADS streams reconnect with an exponential delay that starts at 500 milliseconds
and grows to 30 seconds. Reconnect requests carry the last accepted version for
their resource type and include node identity on the new stream's first request.

## Delta subscriptions

Delta ADS requests carry per-type subscribe and unsubscribe changes. CDS and LDS
use wildcard subscriptions, while EDS, RDS, SDS, and RTDS use their configured
resource names. Resource versions are retained independently and sent as
`initial_resource_versions` when a stream reconnects. Accepted aliases resolve
explicit EDS, RDS, SDS, and RTDS subscriptions to their primary resources.

Delta CDS and LDS can also subscribe to Envoy `xdstp://` resource collections
through `dynamic_resources.cds_resources_locator` and
`dynamic_resources.lds_resources_locator`. The locator query parameters are sent
with each collection subscription as dynamic parameters. For example, a locator
ending in `?region=eu-central&shard=blue` sends both values with the Delta
request. These fields use the shared ADS source and `DELTA_GRPC` transport.

Resources can include dynamic-parameter constraints to select a resource
variant. Constraints support exact values, key existence, and nested AND, OR,
and NOT expressions. The proxy applies the variant that matches the configured
locator parameters. Variant-specific removals use the same matching rules, and
accepted resource versions remain available across ADS reconnects.

Each Delta response is merged into the accepted per-resource cache and then
validated through the same runtime update path as State-of-the-World discovery.
Valid resource additions and replacements apply atomically. Explicit removals
clear their active resource state. A rejected response is NACKed with its nonce
while the active configuration stays in service.

Delta resource TTLs refresh on resource updates and heartbeat messages. When a
TTL expires, the resource is removed from the accepted set and its runtime
configuration is updated accordingly.

## Envoy references

- [Envoy v1.40.2 xDS protocol](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-docs/xds_protocol)
- [Envoy v1.40.2 Load Reporting Service API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/service/load_stats/v3/lrs.proto)
- [Envoy v1.40.2 load report API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/endpoint/v3/load_report.proto)
- [Envoy v1.40.2 CDS cluster configuration](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/cluster/v3/cluster.proto)
- [Envoy v1.40.2 ClusterLoadAssignment API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/endpoint/v3/endpoint.proto)
- [Envoy v1.40.2 RouteConfiguration API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/route/v3/route.proto)
- [Envoy v1.40.2 Listener API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/listener/v3/listener.proto)
- [Envoy v1.40.2 TLS Secret API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/transport_sockets/tls/v3/secret.proto)
- [Envoy v1.40.2 Runtime Discovery Service API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/service/runtime/v3/rtds.proto)
- [Envoy v1.40.2 bootstrap RuntimeLayer API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/bootstrap/v3/bootstrap.proto)
