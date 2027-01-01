# Configure a route

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Start the local upstream and build the proxy as shown in the
[quick start](../README.md#quick-start).
Save this configuration as `routes.yaml` in the repository root.

```yaml
static_resources:
  listeners:
    - name: local_http
      address:
        socket_address:
          address: 127.0.0.1
          port_value: 10001
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: local_http
                codec_type: HTTP1
                route_config:
                  name: local_routes
                  virtual_hosts:
                    - name: application
                      domains: ["*"]
                      routes:
                        - match:
                            path: /health
                          direct_response:
                            status: 200
                            body:
                              inline_string: ready
                        - match:
                            prefix: /
                          route:
                            cluster: application
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: application
      type: STATIC
      connect_timeout: 5s
      load_assignment:
        cluster_name: application
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: 127.0.0.1
                      port_value: 8080
```

Start the proxy and send requests in another terminal.

```sh
npm start -- --config-path routes.yaml
```

```sh
curl --fail --show-error http://127.0.0.1:10001/health
curl --fail --show-error http://127.0.0.1:10001/
```

The first response is `ready`. The second is returned by the upstream.
Routes are evaluated in order, so the exact health path precedes the
catch-all prefix. See [static clusters](clusters.md) for endpoint configuration
and [HTTP filters](http-filters.md) for request processing.

Large virtual hosts index case-sensitive paths and prefixes. Requests still
use the first matching rule in configuration order. An earlier prefix with
a matching header can win over a later exact path. A route update builds a
fresh index on the next request, and each lookup evaluates the current
headers, query parameters and metadata.

For a service with a single public URL, use an exact path and a
[`prefix_rewrite`](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/route/v3/route_components.proto#envoy-v3-api-field-config-route-v3-routeaction-prefix-rewrite).
For example, `match: { path: /receipts/latest }` and
`route: { cluster: application, prefix_rewrite: /orders/current }` send
`/receipts/latest?currency=EUR` upstream as `/orders/current?currency=EUR`.

## Select a route table with scoped routes

HTTP connection managers can choose an inline route configuration from ordered
request-header fragments. Each scope key lists one string for every configured
fragment, and the matching scope supplies the virtual hosts used for that
request.

```yaml
scoped_routes:
  name: tenant_routes
  scope_key_builder:
    fragments:
      - header_value_extractor:
          name: x-tenant
          element_separator: ";"
          element:
            separator: "="
            key: tenant
  scoped_route_configurations_list:
    scoped_route_configurations:
      - name: gold_tenant
        key:
          fragments:
            - string_key: gold
        route_configuration:
          virtual_hosts:
            - name: tenant_application
              domains: ["*"]
              routes:
                - match:
                    prefix: /
                  direct_response:
                    status: 200
```

With `x-tenant: tier=standard;tenant=gold`, the `tenant` element supplies the
`gold` key fragment. Header extractors can select a zero-based element index or
the first value associated with a configured key-value element. Key-value
extraction reads the first header value, skips empty elements, and selects the
first matching key. Index extractors join repeated header values with commas
before splitting them.
The proxy selects a scope once all required fragments are present and match
a configured key. A missing fragment leaves the scope unset.
Inline scope definitions are available through
`/config_dump?resource=inline_scoped_route_configs`.

### Load scoped routes from ADS

An HTTP connection manager can discover scopes through SRDS and load each
scope's route table through RDS. Set `rds_config_source` on `scoped_routes` for
named route configurations. A scope can also include an inline
`route_configuration`.

```yaml
scoped_routes:
  name: tenant_routes
  scope_key_builder:
    fragments:
      - header_value_extractor:
          name: x-tenant
          index: 0
  rds_config_source:
    ads: {}
    resource_api_version: V3
  scoped_rds:
    scoped_rds_config_source:
      ads: {}
      resource_api_version: V3
      initial_fetch_timeout: 5s
```

An SRDS resource can name a route table and defer its RDS request until the
scope is selected by setting `on_demand`.

```yaml
name: gold_tenant
key:
  fragments:
    - string_key: gold
route_configuration_name: gold_tenant_routes
on_demand: true
```

SRDS accepts State-of-the-World and Delta ADS. Delta ADS can use
`srds_resources_locator` with an xdstp collection URL to select scoped route
resources by locator parameters. Dynamic scopes appear in
`/config_dump?resource=dynamic_scoped_route_configs`, while their RDS route
tables appear in `/config_dump?resource=dynamic_route_configs`.

## Set route and stream deadlines

`route.timeout` sets the upstream response deadline and defaults to 15 seconds.
For gRPC routes, `max_grpc_timeout` uses the `grpc-timeout` request header as
the deadline and applies the configured maximum. `grpc_timeout_offset` subtracts
time from that deadline when it remains positive. The
`x-envoy-upstream-rq-timeout-ms` request header takes precedence over these
route values.

`common_http_protocol_options.max_stream_duration` sets a full-stream deadline
for the HTTP connection manager. A route can set its own
`max_stream_duration.max_stream_duration` value, including `0s` to disable the
connection-manager value for that route. The route's
`max_stream_duration.grpc_timeout_header_max` and
`max_stream_duration.grpc_timeout_header_offset` apply a gRPC deadline cap and
offset to the full-stream deadline. The effective deadline is forwarded in the
upstream `grpc-timeout` header for gRPC requests.

```yaml
common_http_protocol_options:
  max_stream_duration: 30s
route_config:
  virtual_hosts:
    - name: application
      domains: ["*"]
      routes:
        - match:
            prefix: /rpc
          route:
            cluster: application
            max_stream_duration:
              max_stream_duration: 10s
              grpc_timeout_header_max: 8s
              grpc_timeout_header_offset: 0.100s
```
