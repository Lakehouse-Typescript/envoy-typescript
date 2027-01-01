# HTTP request mirroring

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Static HTTP routes can send a copy of each selected request to one or more
shadow clusters. Mirror policies can be configured on a route action, virtual
host, route configuration, or primary cluster.

The closest non-empty route policy list takes precedence across route,
virtual-host, and route-configuration settings. Policies configured on the
primary cluster take precedence over the route policy list.

```yaml
route:
  cluster: application
  request_mirror_policies:
    - cluster: application-shadow
      runtime_fraction:
        default_value:
          numerator: 10
          denominator: HUNDRED
      request_headers_mutations:
        - remove: x-internal-token
        - append:
            header:
              key: x-shadow-request
              value: 'true'
        - remove_on_match:
            key_matcher:
              prefix: x-private-
```

Each policy selects either a static `cluster` or a `cluster_header`. Header
selection uses the first raw request-header value. HTTP/1 `:authority` selection
uses the incoming `Host` value. When `runtime_fraction` is configured, its
`default_value` sets the fixed sampling percentage. By default, policies mirror
every eligible request. A configured `runtime_key`
resolves through the layered runtime configuration and uses `default_value` as
its fallback.

Header mutations run in their configured order and support `remove`, `append`,
and `remove_on_match`. A `host_rewrite_literal` sets the shadow request host and
disables the `-shadow` suffix. Otherwise the suffix is appended to the host,
with any port preserved. `disable_shadow_host_suffix_append` keeps the selected
host value unchanged.

Mirrors use the request method and body with the path after HTTP filters have run.
The router applies route path rewrites to the primary upstream path. The primary
response continues independently while the shadow request streams, and the shadow
response is discarded. Each shadow stream uses the effective request-body
buffer limit for the selected route.

Cluster policies use the typed upstream HTTP protocol extension and override
route-level policies for that primary cluster.

```yaml
typed_extension_protocol_options:
  envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
    '@type': type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
    request_mirror_policies:
      - cluster: audit-shadow
```

See the Envoy v1.40.2 [request mirror policy API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/route/v3/route_components.proto)
and [shadow writer](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/common/router/shadow_writer_impl.cc)
for the upstream configuration and request handling contracts.
