# Admin interface

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Configure `bootstrap.admin.address` to start the HTTP admin listener. The
listener is separate from data-plane listeners and supports an ephemeral port
with `port_value: 0`. The library exposes its bound address through
`proxy.adminAddress()`, and the CLI prints the address at startup.

Admin listeners can also use an Envoy `pipe` address for local IPC. Filesystem
socket permissions can be set with `mode`, and Linux abstract paths use a leading
`@`. For pipe listeners, `adminAddress()` returns the socket path as `address`
and omits `port`.

```yaml
admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 9901
  allow_paths:
  - exact: /ready
  - exact: /init_dump
  - exact: /server_info
  - exact: /runtime
  - prefix: /config_dump
  - prefix: /stats
```

When `allow_paths` contains matchers, the listener serves paths that match at
least one entry. An exact `/stats` matcher can be paired with a prefix matcher
when statistics are queried with parameters or through `/stats/prometheus`.
By default, the admin interface exposes all implemented endpoints. Add path matchers to restrict access.

## Endpoints

- `/` provides a small HTML index, and `/help` lists the supported paths and
  methods.
- `/ready` returns `LIVE` with status 200 after proxy startup and configured xDS
  initial fetches complete or reach their initial fetch timeouts. Startup and
  shutdown states return status 503.
- `/init_dump` returns pending initial xDS configuration targets in the Envoy
  v3 `UnreadyTargetsDumps` JSON shape. Target names include their component,
  with `*` representing an initial wildcard subscription. Use the `mask` query
  parameter to select a component such as `cluster`, `listener`, `endpoint`,
  `route`, `secret`, `runtime`, or `extension_config` for ECDS session filters.

For example, while an initial CDS response is pending, `/init_dump` returns
`{ "unready_targets_dumps": [{ "name": "init manager dynamic configuration", "target_names": ["cluster:*"] }] }`.
The pending entry clears when the resource arrives or its configured initial
fetch timeout expires.
- `/server_info` returns JSON with the proxy version, lifecycle state, uptime,
  and configured node identity.
- `/runtime` returns the configured runtime layer names and each key's value in
  every layer, with the final active value included for convenient inspection.
- `/config_dump` returns the loaded bootstrap, cluster, listener, scoped-route,
  and route configuration. Use `include_eds` to add endpoint
  assignments, `resource` to select a repeated resource field and return each
  matching entry as its own typed config, `mask` to select fields, and
  `name_regex` to match configuration names. Loaded UDP session-filter ECDS
  resources appear in the Envoy `EcdsConfigDump` shape under `ecds_filters`.
- Static entries include update timestamps, and dynamic xDS entries include
  response versions and update timestamps. TLS private keys and passwords are
  redacted in the JSON response.
- `/clusters` lists active static and CDS clusters, circuit-breaker thresholds,
  and endpoint addresses, weights, priorities, locality, and health. Text output
  follows Envoy's cluster and host field layout. Use `format=json` for the Envoy
  v3 `Clusters` message, and `filter` for partial RE2 cluster-name matching.
  Host details include the source health status, active health-check and
  outlier flags, request success/error/timeout/total counters, and the live
  `rq_active` gauge.
- `POST /healthcheck/fail` and `POST /healthcheck/ok` force matching inbound
  HTTP health-check filter requests to fail or resume normal filter evaluation.
  Both controls are available when an enabled health-check filter is configured.
- `/stats` returns counters as `name: value` lines. Use `format=json` for
  `{ "stats": [{ "name": "...", "value": 1, "type": "COUNTER" }] }` entries or
  `format=prometheus` for Prometheus text exposition.
- `/stats/prometheus` is the Prometheus text exposition endpoint.

Histogram statistics appear after a request records a sample. Text and JSON
formats show percentile summaries by default. Select a histogram view with
`histogram_buckets`.

- `summary` reports the supported percentiles and their interval and cumulative
  values.
- `cumulative` reports cumulative counts for each upper bound.
- `disjoint` reports counts for each interval between upper bounds.
- `detailed` reports populated Circllhist bins and percentile summaries.

For example, `/stats?format=json&histogram_buckets=detailed` returns detailed
histogram data in JSON. Prometheus uses cumulative buckets by default and also
supports percentile summaries with `histogram_buckets=summary`.

Histogram intervals flush every five seconds by default. Set
`stats_flush_interval` to a cadence of at least `1ms` and below `5m`. Set
`stats_flush_on_admin: true` to flush when
`/stats` is queried. These settings are mutually exclusive.

Customize bucket upper bounds with
`bootstrap.stats_config.histogram_bucket_settings`. Rules use Envoy string
matchers and the first matching rule with bucket values applies to a histogram.
Bucket values are positive, unique, and normalized into ascending order. The
Envoy default upper bounds are `0.5`, `1`, `5`, `10`,
`25`, `50`, `100`, `250`, `500`, `1000`, `2500`, `5000`, `10000`, `30000`,
`60000`, `300000`, `600000`, `1800000`, and `3600000`.

The `bins` setting is retained and range-validated for Envoy-compatible
configuration. Histogram storage grows with populated Circllhist bins.

Stats support `usedonly`, a partial-match RE2 `filter`, and `invert_filter`.
For example, `/stats?format=json&filter=health_check&usedonly` returns only
recorded health-check counters. JSON entries identify counters and gauges with
their `type`. Prometheus counter names use the `envoy_` prefix, replace
punctuation with underscores, and end in `_total`. Gauge names use the same
prefix and punctuation normalization.

The global statistics registry contains counters and the live UDP
`downstream_sess_active` gauge. Cluster host inspection also reports per-host
HTTP request counters and the live `rq_active` gauge.

The admin listener can be bound to a loopback address and limited with
`allow_paths` for focused operational access.
