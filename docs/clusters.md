# Upstream clusters

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Static clusters connect routes to literal upstream socket addresses. Endpoint
weights guide round-robin selection, and least-request selection can account
for in-flight work while honoring configured endpoint weights.

`lb_policy: RANDOM` samples uniformly from the eligible endpoints in the chosen
priority and health set. Endpoint weights remain available to round-robin and
least-request policies, while random selection follows Envoy's uniform host
selection behavior.

## Unix-domain endpoints

Listeners, admin endpoints, and static or EDS upstream endpoints can use an
Envoy `pipe` address. HTTP/1, HTTP/2, TCP proxying, TLS, and active health checks
use the configured socket path. A listener `mode` sets filesystem socket
permissions. On Linux, a path beginning with `@` uses the abstract namespace.
TCP health checks configured with PROXY protocol v2 send the LOCAL header before
their probe payload.

```yaml
address:
  pipe:
    path: /run/application/backend.sock
    mode: 432
```

The mode value is decimal in JSON and YAML numeric configuration, so `432`
represents octal `0660`. Filesystem socket paths use their path string directly.

```yaml
clusters:
  - name: application
    type: STATIC
    connect_timeout: 5s
    load_balancing_policy:
      policies:
        - typed_extension_config:
            name: envoy.load_balancing_policies.least_request
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest
              choice_count: 2
              selection_method: N_CHOICES
              active_request_bias:
                default_value: 1.0
    load_assignment:
      cluster_name: application
      endpoints:
        - lb_endpoints:
            - load_balancing_weight: 1
              endpoint:
                address:
                  socket_address:
                    address: 127.0.0.1
                    port_value: 8080
            - load_balancing_weight: 3
              endpoint:
                address:
                  socket_address:
                    address: 127.0.0.1
                    port_value: 8081
```

For equal endpoint weights, `N_CHOICES` samples the configured number of
endpoints and selects the one with the fewest active requests. `FULL_SCAN`
compares every endpoint and chooses uniformly among ties.

For unequal weights, Envoy's earliest-deadline scheduler uses each endpoint's
configured weight divided by `(active requests + 1)^active_request_bias`.
`active_request_bias` defaults to `1.0` when omitted. A value of zero uses the
configured endpoint weights directly, independently of active request counts.

The ordered `load_balancing_policy.policies` list follows Envoy's fallback-chain
contract. The proxy selects the first supported extension in configuration
order. Keep a supported policy in each list, and place it after newer policy
types when the same configuration should work across clients with different
extension support.

The legacy cluster fields remain available with `lb_policy: LEAST_REQUEST` and
`least_request_lb_config`. That form supports `choice_count` and
`active_request_bias` for static endpoint sets.

See the [Envoy v1.40.2 least-request API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/least_request/v3/least_request.proto)
and [least-request implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/extensions/load_balancing_policies/least_request/least_request_lb.cc)
for the configuration and scheduling behavior.

## Random subsetting

The typed `envoy.load_balancing_policies.random_subsetting` policy selects a
stable set of endpoints for each proxy and priority with rendezvous hashing.
`subset_size` sets the maximum number of endpoints in that set, and
`child_policy` selects an endpoint from the set.

```yaml
node:
  id: edge-proxy-a

clusters:
  - name: application
    load_balancing_policy:
      policies:
        - typed_extension_config:
            name: envoy.load_balancing_policies.random_subsetting
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.random_subsetting.v3.RandomSubsetting
              subset_size: { value: 3 }
              child_policy:
                policies:
                  - typed_extension_config:
                      name: envoy.load_balancing_policies.round_robin
                      typed_config:
                        "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin
```

Endpoint membership follows `node.id`, cluster name, and endpoint identity.
This keeps a proxy's selection stable across requests and membership updates,
while rendezvous hashing limits movement when endpoints are added. A process-
stable identity is used when `node.id` is omitted. Setting `node.id` gives
stable subset assignments across restarts.

See the [Envoy v1.40.2 random-subsetting API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/random_subsetting/v3/random_subsetting.proto)
for the policy fields and rendezvous-hashing design.

## Pick First load balancing

The typed `envoy.load_balancing_policies.pick_first` policy selects the first
eligible endpoint in each priority. `shuffle_address_list` optionally shuffles
the endpoint order once per membership revision. The cached order stays stable
as endpoint health changes, and selection follows that order as availability
changes.

```yaml
clusters:
  - name: application
    load_balancing_policy:
      policies:
        - typed_extension_config:
            name: envoy.load_balancing_policies.pick_first
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.pick_first.v3.PickFirst
              shuffle_address_list: true
```

See the [Envoy v1.40.2 Pick First API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/pick_first/v3/pick_first.proto)
for the policy field and its default.

## Slow start

Round-robin and least-request policies can gradually increase traffic to newly
healthy endpoints with `slow_start_config`. The setting is available on the
typed policy extensions and on the legacy `round_robin_lb_config` and
`least_request_lb_config` fields.

```yaml
load_balancing_policy:
  policies:
    - typed_extension_config:
        name: envoy.load_balancing_policies.round_robin
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin
          slow_start_config:
            slow_start_window: 30s
            aggression: { default_value: 1.0 }
            min_weight_percent: { value: 10 }
```

During the configured window, an endpoint's effective weight is its configured
weight multiplied by
`max(min_weight_percent / 100, (elapsed_seconds / window_seconds)^(1 / aggression))`.
Aggression defaults to `1.0`, which gives a linear ramp, and the minimum weight
defaults to `10%`. Endpoints retain their ramp age across cluster membership
updates, and an endpoint that returns to healthy status starts a fresh ramp.

See the [Envoy v1.40.2 slow-start API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/common/v3/common.proto)
for the shared configuration fields and formula.

## Client-side weighted round robin

Client-side weighted round robin derives endpoint weights from ORCA load
reports carried in upstream response headers or trailers. Per-request reporting
is the default collection mode. The proxy accepts the binary
`endpoint-load-metrics-bin` header and the `BIN`, `TEXT`, and `JSON` encodings
of `endpoint-load-metrics`.

```yaml
load_balancing_policy:
  policies:
    - typed_extension_config:
        name: envoy.load_balancing_policies.client_side_weighted_round_robin
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.client_side_weighted_round_robin.v3.ClientSideWeightedRoundRobin
          blackout_period: 10s
          weight_expiration_period: 180s
          weight_update_period: 1s
          enable_oob_load_report: true
          oob_reporting_period: 10s
          oob_reporting_config:
            port_value: 9443
            authority: backend-orca.example.test
          error_utilization_penalty: { value: 1.0 }
          metric_names_for_computing_utilization: [named_metrics.pool]
```

The weight calculation uses `rps_fractional` as queries per second and applies
`error_utilization_penalty` to the `eps / rps_fractional` error rate. Utilization
is selected from the configured metric names first, followed by
`application_utilization`, then `cpu_utilization`. Until an endpoint supplies a fresh,
usable report, it receives the median weight of endpoints with usable reports.
`blackout_period` sets how long continuous reports are observed before their
weight takes effect, `weight_expiration_period` sets the freshness window, and
weight updates run at the configured period with a 100 ms minimum.

The policy consumes per-request reports from response headers and trailers, and
can also open an out-of-band HTTP/2 gRPC stream to each endpoint. Set
`enable_oob_load_report` to `true` and choose the report cadence with
`oob_reporting_period`. The reporting connection uses the endpoint port unless
`oob_reporting_config.port_value` selects a dedicated port. The optional
`authority` value sets the stream's HTTP/2 `:authority` header. When omitted,
the endpoint hostname or dialed address is used, followed by the cluster name.
Each endpoint's reports feed the same weight calculation and freshness rules.
When the reporting stream closes, the client establishes a fresh stream with
capped backoff.

See the [Envoy v1.40.2 client-side weighted round-robin API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/client_side_weighted_round_robin/v3/client_side_weighted_round_robin.proto)
for the policy fields and reporting behavior.

## Load-aware locality

The `envoy.load_balancing_policies.load_aware_locality` policy uses ORCA
utilization reports to distribute traffic across endpoint localities according
to their available headroom. Its required `endpoint_picking_policy` chooses an
endpoint inside the selected locality. Set `node.locality` in the bootstrap to
identify the local locality for local preference and remote probing.

```yaml
node:
  locality: { region: eu, zone: zone-a }
static_resources:
  clusters:
    - name: application
      load_balancing_policy:
        policies:
          - typed_extension_config:
              name: envoy.load_balancing_policies.load_aware_locality
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.load_aware_locality.v3.LoadAwareLocality
                endpoint_picking_policy:
                  policies:
                    - typed_extension_config:
                        name: envoy.load_balancing_policies.round_robin
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin
                weight_update_period: 1s
                smoothing_time_constant: 5s
                utilization_variance_threshold: { value: 0.1 }
                remote_probe_fraction: { value: 0.03 }
                weight_expiration_period: 180s
                metric_names_for_computing_utilization: [named_metrics.pool]
                enable_oob_load_report: true
                oob_reporting_period: 10s
```

At each weight update, locality headroom is calculated from eligible host
counts and fresh ORCA utilization. EWMA smoothing uses
`weight_update_period / smoothing_time_constant`, and stale locality reports
use host-count weights. When every locality is fully utilized, host counts
provide the routing weights. A local locality with utilization within
`utilization_variance_threshold` of the remote average receives local
preference. `remote_probe_fraction` reserves a share of traffic for remote
localities, distributed by their eligible host counts.

Per-request ORCA reports from upstream response headers and trailers feed the
locality weights. `enable_oob_load_report` also enables endpoint-specific
HTTP/2 gRPC report streams using `oob_reporting_period` and the optional
`oob_reporting_config` port and authority. The endpoint policy applies its
configured strategy within each chosen locality.

See the [Envoy v1.40.2 load-aware locality API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/load_aware_locality/v3/load_aware_locality.proto)
and [implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/extensions/load_balancing_policies/load_aware_locality/load_aware_locality_lb.cc)
for the policy fields and routing behavior.

## Locality-weighted selection

Set `common_lb_config.locality_weighted_lb_config` to distribute traffic among
the localities provided by the assignment. Each `LocalityLbEndpoints` entry can
include a `locality` and a `load_balancing_weight`.

```yaml
common_lb_config:
  locality_weighted_lb_config: {}
load_assignment:
  cluster_name: application
  endpoints:
    - locality: { region: eu, zone: zone-a }
      load_balancing_weight: 1
      lb_endpoints:
        - endpoint:
            address: { socket_address: { address: 127.0.0.1, port_value: 8080 } }
    - locality: { region: eu, zone: zone-b }
      load_balancing_weight: 2
      lb_endpoints:
        - endpoint:
            address: { socket_address: { address: 127.0.0.1, port_value: 8081 } }
```

Envoy selects a priority first, then schedules a locality using its configured
weight adjusted by locality health and the 1.4 overprovisioning factor. The
selected endpoint is then chosen by the cluster's round-robin, least-request,
or random policy. Healthy and degraded endpoints use separate locality
schedules.

The `envoy.load_balancing_policies.wrr_locality` extension configures locality
selection and an endpoint-picking policy together. Its nested policy can use
the same supported endpoint strategies, including least request.

```yaml
load_balancing_policy:
  policies:
    - typed_extension_config:
        name: envoy.load_balancing_policies.wrr_locality
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.wrr_locality.v3.WrrLocality
          endpoint_picking_policy:
            policies:
              - typed_extension_config:
                  name: envoy.load_balancing_policies.least_request
                  typed_config:
                    "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest
                    selection_method: FULL_SCAN
```

See the [Envoy v1.40.2 weighted round-robin locality API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/wrr_locality/v3/wrr_locality.proto)
for the nested endpoint-picking policy definition.

## Override Host selection

The typed `envoy.load_balancing_policies.override_host` policy selects an
endpoint address supplied by an ordered list of request headers and dynamic
metadata paths. A source value can contain one `IP:Port` address or a
comma-separated list. IPv6 addresses use brackets, such as
`[2001:db8::10]:8080`. The policy matches values against the cluster's current
endpoint set, so requests select among configured endpoints.

```yaml
load_balancing_policy:
  policies:
    - typed_extension_config:
        name: envoy.load_balancing_policies.override_host
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.override_host.v3.OverrideHost
          override_host_sources:
            - header: x-selected-hosts
            - metadata:
                key: envoy.lb
                path:
                  - key: endpoint_picker
                  - key: selected_hosts
          selected_host_key:
            key: envoy.lb
            path:
              - key: selected_host
          fallback_policy:
            policies:
              - typed_extension_config:
                  name: envoy.load_balancing_policies.least_request
                  typed_config:
                    "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest
                    selection_method: FULL_SCAN
```

Sources are read in configuration order, and addresses within each value keep
their listed order. A matching address is selected for the request. Additional
addresses are available to subsequent retry attempts, and the configured
fallback policy selects a host when source address matching fails or the
list is exhausted. `selected_host_key` writes the chosen endpoint address to request
dynamic metadata for later filters and response formatting.
In a nested fallback chain, each reached policy writes its own selected-host
key as the selection returns through the wrappers.

Place header sources behind a trusted filter that controls the address values.
This keeps request routing aligned with the endpoints intended for the cluster.

See the [Envoy v1.40.2 Override Host API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/override_host/v3/override_host.proto)
and [implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/extensions/load_balancing_policies/override_host/load_balancer.cc)
for the source format, retry behavior, and selected-host metadata contract.

## Zone-aware routing

Zone-aware routing uses the source cluster's healthy host distribution and the
upstream cluster's healthy host capacity to keep traffic local while balancing
requests across zones. Configure `cluster_manager.local_cluster_name` with a
static cluster that represents the source service, then set
`common_lb_config.zone_aware_lb_config` on the upstream cluster. Endpoints in
both clusters carry their locality in the load assignment.

```yaml
node:
  locality: { zone: zone-a }
cluster_manager:
  local_cluster_name: source-service
static_resources:
  clusters:
    - name: source-service
      type: STATIC
      connect_timeout: 5s
      load_assignment:
        cluster_name: source-service
        endpoints:
          - locality: { zone: zone-a }
            lb_endpoints:
              - endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: 8080 } } }
          - locality: { zone: zone-b }
            lb_endpoints:
              - endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: 8081 } } }
    - name: application
      type: STATIC
      connect_timeout: 5s
      common_lb_config:
        zone_aware_lb_config:
          routing_enabled: { value: 100 }
          min_cluster_size: { value: 2 }
      load_assignment:
        cluster_name: application
        endpoints:
          - locality: { zone: zone-a }
            lb_endpoints:
              - endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: 8082 } } }
          - locality: { zone: zone-b }
            lb_endpoints:
              - endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: 8083 } } }
```

The proxy zone can come from `node.locality.zone`. The CLI option
`--service-zone` and the `EnvoyProxy` constructor's `serviceZone` option provide
an explicit value. Zone-aware routing runs at priority zero, defaults to
considering every request, and uses a minimum upstream size of six healthy
hosts. Its `routing_enabled`, `min_cluster_size`, and
`fail_traffic_on_panic` fields configure request sampling, the healthy-host
threshold, and panic handling. The configured endpoint policy handles each
pick that skips locality routing.

The round-robin, least-request, and random typed load-balancing policies accept
`locality_lb_config.zone_aware_lb_config`. That extension form also supports
`locality_basis: HEALTHY_HOSTS_WEIGHT`, `force_locality_direct_routing`, and
`force_local_zone.min_size`.

## Subset load balancing

Subset load balancing selects endpoints by matching route metadata against
endpoint metadata in the `envoy.lb` namespace. A typed subset policy wraps an
endpoint policy, so the selected subset continues to use the configured
round-robin, least-request, or random behavior.

```yaml
clusters:
  - name: application
    load_balancing_policy:
      policies:
        - typed_extension_config:
            name: envoy.load_balancing_policies.subset
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.subset.v3.Subset
              fallback_policy: DEFAULT_SUBSET
              default_subset: { version: stable }
              subset_selectors:
                - keys: [version, stage]
                  fallback_policy: KEYS_SUBSET
                  fallback_keys_subset: [version]
              subset_lb_policy:
                policies:
                  - typed_extension_config:
                      name: envoy.load_balancing_policies.round_robin
                      typed_config:
                        "@type": type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin
    load_assignment:
      cluster_name: application
      endpoints:
        - lb_endpoints:
            - endpoint:
                address: { socket_address: { address: 127.0.0.1, port_value: 8080 } }
              metadata:
                filter_metadata:
                  envoy.lb: { version: v1, stage: stable }
```

Routes provide selection criteria through `metadata_match`. The same field is
available on weighted-cluster entries, whose values override matching route
values for the selected cluster.

```yaml
route:
  cluster: application
  metadata_match:
    filter_metadata:
      envoy.lb: { version: v1, stage: stable }
```

Selectors match their configured key sets. `allow_redundant_keys` allows a
selector to match when route metadata includes additional keys, choosing the
most specific matching selector. `list_as_any` matches a requested value found
among an endpoint metadata list. `single_host_per_subset` selects one endpoint
from a matching subset, preferring the lowest numeric priority.

Global and selector-level fallback policies support `NO_FALLBACK`,
`ANY_ENDPOINT`, and `DEFAULT_SUBSET`. A selector can also use `KEYS_SUBSET` to
retry using its configured `fallback_keys_subset`. With `panic_mode_any`, an
empty global default subset can use any cluster endpoint. The
`metadata_fallback_policy: FALLBACK_LIST` setting tries route metadata variants
in the order supplied in `envoy.lb.fallback_list`, merging each listed override
with the route criteria before selection. An empty `default_subset` matches all
cluster endpoints.

`locality_weight_aware` carries the assignment's locality weights into subset
selection. `scale_locality_weight` adjusts each locality weight by its selected
host share, keeping locality distribution aligned with the resulting subset.
TCP proxy routes can pass the same criteria with `TcpProxy.metadata_match`.

The legacy cluster form uses `lb_subset_config` alongside `lb_policy`:

```yaml
lb_policy: ROUND_ROBIN
lb_subset_config:
  fallback_policy: DEFAULT_SUBSET
  default_subset: { version: stable }
  subset_selectors:
    - keys: [version]
```

See the [Envoy v1.40.2 subset policy API](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/load_balancing_policies/subset/v3/subset.proto)
and [cluster subset configuration](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/cluster/v3/cluster.proto)
for the policy fields and matching behavior.

## HTTP request circuit breakers

Clusters can tune HTTP/1.1 and HTTP/2 upstream pools and parallel requests
separately for the `DEFAULT` and `HIGH` routing priorities. Each route can set
its priority in the route action, and matching requests use the corresponding
cluster pool and threshold.

```yaml
clusters:
  - name: application
    circuit_breakers:
      thresholds:
        - priority: DEFAULT
          max_connections: { value: 64 }
          max_connection_pools: { value: 16 }
          max_pending_requests: { value: 128 }
          max_requests: { value: 128 }
          max_retries: { value: 8 }
        - priority: HIGH
          max_connections: { value: 32 }
          max_pending_requests: { value: 64 }
          max_requests: { value: 32 }
          max_retries: { value: 4 }
```

When a priority threshold is omitted, its `max_connections`,
`max_pending_requests`, and `max_requests` limits default to 1024, and its
`max_retries` limit defaults to 3. `max_connection_pools` defaults to unlimited.
The first threshold for a priority takes effect. `per_host_thresholds` applies
its `max_connections` value to each endpoint for the selected priority, with an
unlimited default. HTTP/1.1 pools reuse upstream sockets and HTTP/2 pools reuse
sessions, with separate pool state for `DEFAULT` and `HIGH`. `max_connections`
is shared across the cluster's connection pools within each priority, while
`max_connection_pools` caps the number of host pools supported at once for that
priority. At the pool limit, an idle pool is evicted before a new pool is
created. When every existing pool is carrying active work, the proxy reports
the saturated capacity with a local 503, an `upstream overflow` body, and the
`x-envoy-overloaded: true` response header. `max_pending_requests` bounds
requests waiting for an available socket or HTTP/2 stream. A selected host pool
can establish its first connection when needed. Each selected HTTP request
attempt holds one `max_requests` slot until it completes.

`max_retries` caps concurrent retries for a cluster priority. A retry reserves
a slot when scheduled, holds it through backoff and the upstream attempt, and
releases it when the attempt ends. When retry capacity is full, the current
upstream response is returned to the client.

Route priority is configured with `route.priority`.

```yaml
routes:
  - match: { prefix: /priority }
    route:
      cluster: application
      priority: HIGH
```

The same HTTP behavior is available for static and CDS cluster resources. See
the [Envoy v1.40.2 circuit-breaker API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/cluster/v3/circuit_breaker.proto)
for the threshold fields and defaults.

## TCP connection circuit breakers

TCP proxy filter chains use the cluster's `DEFAULT` circuit-breaker threshold.
`max_connections` limits active TCP upstream connections, and
`max_pending_requests` bounds downstream TCP connections waiting for upstream
capacity. `per_host_thresholds.max_connections` applies the configured
per-endpoint cap to active TCP connections as well. A selected host pool can
establish its first connection when the cluster connection limit is full.
Queued connections start as pool capacity returns. A full pending queue is
reported by closing the new downstream TCP connection.

## Passive outlier detection

`outlier_detection` evaluates HTTP responses and TCP connection outcomes for
each endpoint. Consecutive 5xx detection defaults to five failures, with
ejection enabled by default. Consecutive gateway-failure detection also
defaults to five responses with status 502, 503, or 504, and its enforcement
defaults to zero. TCP connection failures feed consecutive 5xx detection.

```yaml
clusters:
  - name: application
    outlier_detection:
      consecutive_5xx: 3
      consecutive_gateway_failure: 2
      enforcing_consecutive_gateway_failure: 100
      max_ejection_percent: 50
      interval: 10s
      base_ejection_time: 30s
      max_ejection_time: 300s
      detect_degraded_hosts: true
```

`split_external_local_origin_errors` separates upstream response failures from
local connection failures. With the setting enabled,
`consecutive_local_origin_failure` defaults to five and its enforcement
defaults to 100 percent. Successful and failed requests also feed the
interval-based success-rate and failure-percentage detectors. Success-rate
detection defaults to at least five endpoints with 100 requests per interval,
and uses a standard-deviation factor of 1900. Failure-percentage detection
defaults to at least five endpoints with 50 requests per interval and an
85-percent failure threshold. Its enforcement defaults to zero.

Ejected endpoints are treated as unhealthy for priority, locality, and
load-balancer selection. The default maximum ejection percentage is 10. Each
successive ejection increases that endpoint's recovery time from the
30-second base up to the configured maximum, which defaults to 300 seconds or
the base duration when that is larger. `max_ejection_time_jitter` can add
recovery-time variation. `always_eject_one_host` allows one ejection when the
configured percentage would otherwise prevent the first ejection.

When `detect_degraded_hosts` is enabled, an HTTP response carrying
`x-envoy-degraded` moves the endpoint into the degraded selection lane. Its
degraded period follows the same recovery backoff. A successful active health
check clears outlier ejection by default. Set
`successful_active_health_check_uneject_host: false` to retain the ejection
until its recovery interval completes.

See the [Envoy v1.40.2 outlier-detection API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/cluster/v3/outlier_detection.proto)
and [outlier-detection overview](https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/outlier)
for the configuration contract and detection algorithms.

## Active health checks

Clusters can run up to eight named active health checks per endpoint. HTTP/1,
HTTP/2, TCP, and gRPC checks use the cluster's endpoint set, including DNS and
xDS-delivered endpoints. A cluster with several checks keeps an endpoint in the
healthy lane while checks pass, uses the degraded lane when a check reports
`x-envoy-degraded`, and removes it from selection after an unhealthy result.

Each entry in `lb_endpoints` has its own probe results, even when two entries
use the same address. In `/clusters?format=json`, the entry's `pending_active_hc`
flag clears once every configured check has returned its first result.

```yaml
clusters:
  - name: application
    type: STATIC
    connect_timeout: 5s
    health_checks:
      - name: readiness
        timeout: 1s
        interval: 5s
        unhealthy_threshold: { value: 3 }
        healthy_threshold: { value: 2 }
        no_traffic_interval: 30s
        no_traffic_healthy_interval: 60s
        http_health_check:
          path: /ready
          service_name_matcher: { prefix: application- }
          expected_statuses: [{ start: 200, end: 300 }]
          retriable_statuses: [{ start: 500, end: 600 }]
          receive: [{ text: "5245414459" }]
    load_assignment:
      cluster_name: application
      endpoints:
        - lb_endpoints:
            - endpoint:
                address:
                  socket_address: { address: 127.0.0.1, port_value: 8080 }
```

HTTP checks default to `GET` and an expected `200` response. Configured
status ranges replace the default expected status, and retriable ranges count
toward `unhealthy_threshold`. Ordered `receive` payloads use fuzzy matching in
the response buffer, and `send` supplies a request body for supported methods.
Request headers can be added or removed for each probe. A response can identify
its service with `x-envoy-upstream-healthchecked-cluster`, report degraded
capacity with `x-envoy-degraded`, or request immediate unhealthy handling with
`x-envoy-immediate-health-check-fail`.

TCP checks support connection probes, ordered send and receive payloads, and
Proxy Protocol v1 or v2 prefaces. gRPC checks send the standard
`grpc.health.v1.Health/Check` request over an HTTP/2 cluster and use the
configured service name and authority. A gRPC endpoint passes when the response
reports `SERVING` and gRPC status zero.

Health-check intervals include initial and recurring jitter, standard,
healthy-edge, unhealthy-edge, unhealthy, and no-traffic intervals. Successful
checks restore an unhealthy endpoint after its healthy threshold. Connection
reuse is enabled by default, with an alternate health-check port and per-check
TLS ALPN settings available where the cluster transport uses TLS. Health
results feed priority, locality, zone-aware, aggregate, and HTTP health-filter
selection. Named checks expose attempt, success, failure, network-failure, and
service-verification counters under the cluster health-check stats.

Static bootstrap and CDS cluster resources carry health-check configuration
through the shared cluster model. See the
[Envoy v1.40.2 health-check API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/core/v3/health_check.proto)
for the wire-level configuration contract.

## RingHash and Maglev

RingHash and Maglev use a request hash to keep matching requests on a stable
upstream host. Route hash policies can use request headers, cookies, source IP,
query parameters, or hashable filter state.

```yaml
clusters:
  - name: application
    type: STATIC
    connect_timeout: 5s
    lb_policy: RING_HASH
    ring_hash_lb_config:
      minimum_ring_size: { value: 1024 }
      maximum_ring_size: { value: 8388608 }
      hash_function: XX_HASH
    common_lb_config:
      consistent_hashing_lb_config:
        use_hostname_for_hashing: false
        hash_balance_factor: { value: 150 }
    load_assignment:
      cluster_name: application
      endpoints:
        - lb_endpoints:
            - endpoint:
                address:
                  socket_address: { address: 127.0.0.1, port_value: 8080 }
              metadata:
                filter_metadata:
                  envoy.lb:
                    hash_key: application-shard-a
            - endpoint:
                address:
                  socket_address: { address: 127.0.0.1, port_value: 8081 }
```

```yaml
route:
  cluster: application
  hash_policy:
    - header:
        header_name: x-tenant
      terminal: true
```

An HTTP route action can define an ordered list of hash policies. Header values
are rewritten when configured, sorted, and hashed. Query policies use the
first raw value for a case-sensitive parameter name. Cookie policies use a
supplied cookie value, or create a response cookie when a TTL is configured. A
zero TTL creates a session cookie. Connection-property policies can hash the
downstream source IP, and filter-state policies read a hashable value by key.

Envoy combines available policy hashes in order. A terminal policy stops
evaluation after the combined hash becomes available. A missing value leaves
the accumulated hash available to following policies.

The host key comes from the `envoy.lb.hash_key` string in endpoint metadata.
When that key is empty or absent, `use_hostname_for_hashing` selects the
endpoint hostname, and the socket address is used when hostname hashing is
disabled or the hostname is absent.

RingHash defaults to a 1024-entry minimum ring and an 8,388,608-entry maximum.
Its hash function can be `XX_HASH` or `MURMUR_HASH_2`. Maglev defaults to a
65,537-entry table and accepts prime table sizes up to 5,000,011. The typed
RingHash and Maglev load-balancing policies also accept
`consistent_hashing_lb_config.hash_policy` and `hash_balance_factor`.

Hash policy selection follows Envoy's policy specificity. A typed RingHash or
Maglev consistent-hashing policy takes precedence, followed by the cluster's
upstream `HttpProtocolOptions.hash_policy`, then the route's hash policy. A
weighted-cluster route can use its route hash for cluster selection by setting
`weighted_clusters.use_hash_policy`.

The TCP proxy accepts one `hash_policy` entry. Its `source_ip` policy hashes the
downstream connection address, and its `filter_state` policy reads a hashable
value by key. Consistent-hash cluster policies take precedence over the TCP
proxy policy when configured.

`hash_balance_factor` sets a weighted concurrent-load bound for consistent
hashing. When a selected host is over its bound, the proxy probes alternatives
using a deterministic shuffle seeded by the request hash. Its minimum value is
100.

See the [Envoy v1.40.2 route hash policy API](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/route/v3/route_components.proto),
[consistent hashing API](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/load_balancing_policies/common/v3/common.proto),
[RingHash API](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/load_balancing_policies/ring_hash/v3/ring_hash.proto),
and [Maglev API](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/load_balancing_policies/maglev/v3/maglev.proto)
for the corresponding v3 configuration fields.

## DNS clusters

`STRICT_DNS` and `LOGICAL_DNS` clusters accept hostnames in their load
assignments and use the system DNS resolver. Lookups run asynchronously and
refresh every five seconds by default. `dns_refresh_rate` sets another interval,
`dns_jitter` spreads refreshes over time, and `dns_failure_refresh_rate` sets a
base interval and optional maximum interval for exponential retry backoff.
`dns_lookup_family` selects `AUTO`, `V4_ONLY`, `V6_ONLY`, `V4_PREFERRED`, or
`ALL` address behavior.

```yaml
clusters:
  - name: application
    type: STRICT_DNS
    connect_timeout: 5s
    dns_refresh_rate: 5s
    dns_lookup_family: V4_PREFERRED
    load_assignment:
      cluster_name: application
      endpoints:
        - lb_endpoints:
            - endpoint:
                address:
                  socket_address:
                    address: application.example.test
                    port_value: 8080
```

`STRICT_DNS` makes each returned IP address an endpoint host. Successful
refreshes publish the current host set, while existing work finishes on the
runtime it already selected. A failed lookup retains the last resolved hosts
for that name and uses the configured failure interval.

`LOGICAL_DNS` keeps one logical endpoint for each configured hostname.
Upstream connections resolve that name using the selected address family, and
reusable HTTP/1.1 agents and HTTP/2 sessions keep their existing connections
available as new connections resolve the name.

The [Envoy v1.40.2 service-discovery guide](https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/service_discovery.html)
describes strict and logical DNS discovery behavior.

## Original destination clusters

An `ORIGINAL_DST` cluster creates upstream hosts from request destination values.
Dynamic metadata selected by `metadata_key` takes precedence, followed by the
first value of the configured HTTP header. The header defaults to
`x-envoy-original-dst-host` when `use_http_header` is enabled. Values use an IP
address and port, with IPv6 addresses written in brackets. The optional
`upstream_port_override` applies to either source.

```yaml
clusters:
  - name: original-destination
    type: ORIGINAL_DST
    lb_policy: CLUSTER_PROVIDED
    cleanup_interval: 5s
    connect_timeout: 5s
    original_dst_lb_config:
      use_http_header: true
      http_header_name: x-forwarded-destination
      upstream_port_override:
        value: 8443
      metadata_key:
        key: routing
        path:
          - key: destination
```

The cluster also accepts the typed `envoy.clusters.original_dst` extension
configuration. Dynamic hosts use the cluster's existing HTTP connection pools,
and idle hosts are retired on the configured cleanup interval. Unless the request
overrides the destination, Linux transparent connections use their recovered
original socket destination, while other connections use the accepted socket's local IP and
port. TCP proxy connections use this same socket destination path. Original
destination clusters can be used directly or as children of an aggregate
cluster.

## Aggregate clusters

Aggregate clusters combine child clusters in an ordered failover list. The
aggregate load balancer flattens each child's endpoint priorities in that order,
then distributes traffic using separate healthy and degraded priority loads.
Healthy capacity receives traffic first, with degraded capacity carrying the
remaining load. Child priorities use Envoy's default overprovisioning factor
of 1.4. If every priority is in panic, load is spread by host count. The
selected child applies its own endpoint load-balancing policy, HTTP protocol,
TLS settings, and connection timeout. Aggregate clusters can contain other
aggregate clusters, and the child list must resolve to a cycle-free set of
cluster names.

```yaml
clusters:
  - name: primary
    type: EDS
    connect_timeout: 0.5s
    eds_cluster_config:
      eds_config:
        ads: {}
      service_name: primary-v1

  - name: secondary
    type: STRICT_DNS
    connect_timeout: 2s
    load_assignment:
      cluster_name: secondary
      endpoints:
        - lb_endpoints:
            - endpoint:
                address:
                  socket_address:
                    address: secondary.example.test
                    port_value: 8080

  - name: application
    connect_timeout: 0.25s
    lb_policy: CLUSTER_PROVIDED
    cluster_type:
      name: envoy.clusters.aggregate
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.clusters.aggregate.v3.ClusterConfig
        clusters:
          - primary
          - secondary
```

`LocalityLbEndpoints.priority` is preserved for static and EDS assignments.
Priority zero is selected first, and lower-priority endpoints receive traffic
as higher priorities have less available capacity. Priority values range from
0 through 128. Use contiguous levels beginning at zero when possible. Within
each priority, healthy endpoint capacity is selected before degraded capacity,
with Envoy's panic behavior applying when healthy and degraded capacity is low.
The same aggregate selection works for HTTP routes, tunnels, TCP listeners,
and CDS-delivered aggregate clusters.

Aggregate clusters accept the typed `envoy.load_balancing_policies.cluster_provided`
policy through `load_balancing_policy`. When both policy forms are configured,
Envoy gives `load_balancing_policy` precedence over the legacy `lb_policy` enum.

The [Envoy v1.40.2 aggregate cluster guide](https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/aggregate_cluster)
describes priority linearization and health-score distribution.

## EDS clusters

An EDS cluster receives endpoint assignments over gRPC ADS while its listener
and route remain in the static bootstrap. Use a static HTTP/2 cluster for the
management server and set `eds_cluster_config.eds_config.ads` on the EDS
cluster. The EDS `service_name` selects the resource delivered by the server.

The [endpoint discovery guide](xds.md) includes a complete bootstrap example,
node identity settings, endpoint fields, ACK and NACK behavior, startup timing,
and stream reconnection.

## CDS clusters

CDS delivers cluster resources through the same ADS stream. Static bootstrap
clusters continue serving alongside the CDS-managed cluster snapshot, and EDS
clusters delivered through CDS subscribe to their endpoint assignments
automatically. DNS clusters delivered through CDS begin asynchronous name
resolution as their resources are accepted. See the [xDS guide](xds.md) for
bootstrap setup, update behavior, and cluster lifecycle details.
