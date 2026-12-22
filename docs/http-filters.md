# HTTP filters

On this page

- [Request path handling](#request-path-handling)
- [Authority normalization](#authority-normalization)
- [HTTP scheme handling](#http-scheme-handling)
- [HTTP stream idle timeouts](#http-stream-idle-timeouts)
- [HTTP request timeouts](#http-request-timeouts)
- [HTTP request header timeouts](#http-request-header-timeouts)
- [HTTP connection maximum duration](#http-connection-maximum-duration)
- [HTTP service identity headers](#http-service-identity-headers)
- [IP Tagging](#ip-tagging)
- [HTTP/2 connection draining](#http2-connection-draining)
- [Request and response compression](#request-and-response-compression)
- [Request and response decompression](#request-and-response-decompression)
- [Request body buffering](#request-body-buffering)
- [Body Size Limit](#body-size-limit)
- [HTTP fault injection](#http-fault-injection)
- [Local rate limits](#local-rate-limits)
- [gRPC HTTP/1 Bridge](#grpc-http1-bridge)
- [gRPC-Web](#grpc-web)
- [gRPC Stats](#grpc-stats)
- [Header-to-Metadata](#header-to-metadata)
- [JSON-to-Metadata](#json-to-metadata)
- [Set-Metadata](#set-metadata)
- [Set-Filter-State](#set-filter-state)
- [Credential injection](#credential-injection)
- [CSRF protection](#csrf-protection)
- [CDN Loop](#cdn-loop)
- [HTTP RBAC](#http-rbac)
- [Health checks](#health-checks)
- [Header mutation](#header-mutation)
- [Query parameters](#query-parameters)
- [Trailers](#trailers)
- [Formatter operators](#formatter-operators)
- [Downstream addresses](#downstream-addresses)
- [Scoped header additions](#scoped-header-additions)

HTTP filters run in the order configured by the HTTP connection manager for
requests. Response filters run in reverse order, following Envoy's encoder
lifecycle. The router is the final filter in the chain.

The current filter set includes the gRPC HTTP/1 Bridge, gRPC-Web, gRPC Stats,
Header-to-Metadata, JSON-to-Metadata, Set-Metadata, Set-Filter-State, IP Tagging, credential injection, CSRF
protection, CDN Loop, health checks, CORS, request and response compression and
decompression, request buffering and size limits, HTTP fault injection, local
rate limits, and header mutation. See
[CORS configuration](cors.md) for scoped policies, origin checks, and preflight
responses.

## Credential injection

The HTTP credential injector adds a workload credential to outbound requests.
Its generic credential provider reads a `generic_secret.secret` value from a
static secret or an ADS SDS resource. The data source can use inline data, a
file, or a process environment variable. Environment-backed values are read
when the proxy starts. SDS updates replace the credential used for subsequent
requests.

The configured header defaults to `Authorization`. Set `header` to use another
header, and set `header_value_prefix` to add a scheme such as `Bearer `. With
`overwrite` disabled, a request that already contains the configured header
keeps its value. `allow_request_without_credential` controls whether a request
continues upstream when the credential is unavailable or cannot be written as
an HTTP header. Its default value is `false`.

Add the secret under `static_resources.secrets`.

```yaml
secrets:
- name: workload-token
  generic_secret:
    secret:
      inline_string: opaque-token
```

Add the injector to the HCM `http_filters` list before the router.

```yaml
- name: envoy.filters.http.credential_injector
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector
    overwrite: true
    credential:
      name: workload-credential
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic
        credential:
          name: workload-token
        header: Authorization
        header_value_prefix: "Bearer "
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

## CSRF protection

The CSRF filter checks the source origin on POST, PUT, DELETE, and PATCH
requests. It reads the `Origin` header and falls back to the host and port in
`Referer`. Envoy compares host-and-port values, which lets the policy follow
the same behavior across HTTP and HTTPS schemes. A successful check continues
through the ordered HTTP filter chain. A failed check returns HTTP 403 with
`Invalid origin`.

Add the filter before the router and provide a `CsrfPolicy` with the required
`filter_enabled` fraction.

```yaml
- name: envoy.filters.http.csrf
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy
    filter_enabled:
      default_value: { numerator: 100, denominator: HUNDRED }
    shadow_enabled:
      default_value: { numerator: 0, denominator: HUNDRED }
    additional_origins:
      - exact: trusted.example.test
      - suffix: .partner.example.test
```

`additional_origins` uses Envoy string matchers against the normalized source
host-and-port. `shadow_enabled` evaluates and records origin outcomes while
allowing the request to continue when enforcement is sampled off. Runtime keys
on both fractional settings use the configured default fractions when no
runtime value is present.

`typed_per_filter_config` can supply a policy at route-configuration,
virtual-host, route, and weighted-cluster scopes. The most specific configured
policy applies to the request. The filter records `missing_source_origin`,
`request_invalid`, and `request_valid` under `<stat_prefix>.csrf.*`.

## CDN Loop

The CDN Loop filter validates the incoming `cdn-loop` list, counts entries that
match its configured CDN identifier, and appends that identifier before route
handling. Matching uses the case-sensitive identifier and accepts CDN entries
with optional parameters.

`cdn_id` identifies the current CDN. `max_allowed_occurrences` sets the largest
number of matching entries accepted in the incoming list and defaults to `0`.
The filter returns HTTP 400 when the list has invalid syntax and HTTP 502 when
the matching count exceeds the configured limit.

```yaml
http_filters:
- name: envoy.filters.http.cdn_loop
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig
    cdn_id: edge.example.test
    max_allowed_occurrences: 1
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

## HTTP stream idle timeouts

The HTTP connection manager uses a five-minute `stream_idle_timeout` by default.
Request data, request trailers, and downstream response writes reset the timer.
An expired stream returns HTTP 408 while request decoding is incomplete and
HTTP 504 after request decoding has completed. If the downstream response has
started, the stream closes when it becomes idle.

A route action's `idle_timeout` replaces the connection-manager value for that
route. Set it to `0s` to disable the route's stream idle timeout.

```yaml
stream_idle_timeout: 300s
route_config:
  virtual_hosts:
  - name: api
    domains: [api.example.test]
    routes:
    - match:
        prefix: /stream
      route:
        cluster: backend
        idle_timeout: 45s
```

The same timeout behavior applies to HTTP/1.1 and HTTP/2 streams, including
configured upgrade and CONNECT tunnels. Its timer begins when the Node HTTP
server delivers the parsed request to the HTTP connection manager.

## HTTP connection idle timeout

`common_http_protocol_options.idle_timeout` limits how long a downstream
connection stays open without active requests. It defaults to one hour, and
`0s` disables the timeout. The timer is suspended while HTTP/1.1 requests or
HTTP/2 streams are active and starts again when the connection becomes idle.

On expiry, HTTP/1.1 connections enter drain and close after the configured
`drain_timeout`. HTTP/2 sessions send an initial GOAWAY immediately and begin
their close sequence after `drain_timeout`, capped at 30 seconds. Each
expiration increments `http.<stat_prefix>.downstream_cx_idle_timeout`.

```yaml
common_http_protocol_options:
  idle_timeout: 3600s
drain_timeout: 5s
```

## HTTP request timeouts

The HTTP connection manager's `request_timeout` sets an absolute limit for
receiving and decoding a request. It is disabled by default and does not reset
when request data arrives. The timer starts when the parsed request reaches the
connection manager and stays active while the request body passes through
decoding filters. It clears when the request has been processed for upstream
forwarding or when a response begins.

An expired timeout returns HTTP 408 while request decoding is incomplete and
HTTP 504 after the complete request has arrived. The behavior covers HTTP/1.1
and HTTP/2, including CONNECT and configured upgrades.

```yaml
request_timeout: 30s
```

## HTTP request header timeouts

For HTTP/1 filter chains, `request_headers_timeout` limits the time to receive
the complete request headers. The timer starts with the first header byte and
is disabled by default. Set `codec_type` to `HTTP1` when configuring a nonzero
value. Each filter chain uses its own duration. An expired timeout returns
HTTP 408, closes the downstream connection, and increments
`http.<stat_prefix>.downstream_rq_header_timeout`.

```yaml
codec_type: HTTP1
request_headers_timeout: 5s
```

## HTTP connection maximum duration

Set `common_http_protocol_options.max_connection_duration` to start a graceful
drain after a downstream connection has been established for the configured
duration. The setting applies to HTTP/1.1 and HTTP/2 connections. The duration
can include per-connection variation with
`max_connection_duration_jitter`, which extends each limit by a random amount
up to the configured percentage. The duration limit increments
`http.<stat_prefix>.downstream_cx_max_duration_reached` when it expires.

HTTP/2 connections send a shutdown GOAWAY at the duration limit, then complete
their configured `drain_timeout` before beginning graceful session close.
HTTP/1.1 connections use the same drain period before closing after active
responses finish. Set `http1_safe_max_connection_duration: true` to let existing
HTTP/1.1 traffic continue until its next request. That request receives a
`Connection: close` response and the connection closes when the response ends.

```yaml
common_http_protocol_options:
  max_connection_duration: 1800s
  max_connection_duration_jitter:
    value: 10
drain_timeout: 5s
http1_safe_max_connection_duration: true
```

## HTTP service identity headers

Set `add_user_agent: true` to apply the bootstrap node identity to each request
before HTTP filters run. The connection manager fills `user-agent` from
`bootstrap.node.cluster` when the request has no value, and sets
`x-envoy-downstream-service-cluster` to that cluster. When
`bootstrap.node.id` has a value, the connection manager sets
`x-envoy-downstream-service-node` to the node ID. The setting defaults to
`false`. With `use_remote_address: true`, matching peers in
Peers matching `internal_address_config.cidr_ranges` and Unix-socket peers
selected by `internal_address_config.unix_sockets` are marked with
`x-envoy-internal` and retain their incoming service-node value. Edge requests
have incoming service-cluster and service-node values cleared before the
configured identity is applied.

```yaml
node:
  id: edge-a
  cluster: storefront
static_resources:
  listeners:
  - filters:
    - typed_config:
        add_user_agent: true
```

## HTTP/2 connection draining

When a listener is replaced or the proxy stops, each HTTP/2 session enters its
configured grace period. The `drain_timeout` setting defaults to five seconds.
After the grace period, the session sends GOAWAY and closes gracefully while
active streams finish. `drain_timeout_jitter` adds a per-session delay up to the
configured percentage of that grace period. The listener retains its 30-second
close window for streams that remain active through shutdown.

```yaml
drain_timeout: 5s
drain_timeout_jitter:
  value: 10
```

## IP Tagging

The IP Tagging filter compares the trusted downstream address with configured
IPv4 and IPv6 CIDR ranges. Matching tag names are written to
`x-envoy-ip-tags`, or to a configured header. The HCM clears the default
header on external requests before the filter chain. Internally classified
requests retain their trusted default-header values, then matching tags append
in filter order. A configured header uses the `SANITIZE` action by default.
`APPEND_IF_EXISTS_OR_ADD` keeps existing values and appends the matched tags.
`request_type` selects `BOTH`, `INTERNAL`, or `EXTERNAL` requests using the
HCM's `x-envoy-internal` classification. The filter supports the runtime key
`ip_tagging.http_filter_enabled`, which defaults to fully enabled. Its
counters include `http.<stat_prefix>.ip_tagging.total`, `no_hit`, and one
`<tag>.hit` counter per configured tag.

```yaml
http_filters:
- name: envoy.filters.http.ip_tagging
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ip_tagging.v3.IPTagging
    request_type: BOTH
    ip_tags:
    - ip_tag_name: trusted-network
      ip_list:
      - address_prefix: 10.0.0.0
        prefix_len: 8
      - address_prefix: 2001:db8::
        prefix_len: 32
    ip_tag_header:
      header: x-network-tags
      action: APPEND_IF_EXISTS_OR_ADD
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

IP Tagging runs in the configured filter order. Route matching and weighted
cluster selection use its generated header values.

## HTTP RBAC

The HTTP RBAC filter evaluates policies in lexicographic policy-name order.
Each policy combines an OR-list of permissions with an OR-list of principals.
Nested AND, OR, and NOT rules compose request headers, URL paths and
URI-template patterns, destination and downstream IP addresses, destination
ports, requested server names, TLS peer principals, and dynamic or route
metadata.

`rules.action: ALLOW` permits matching policies. `DENY` blocks matching
policies, and `LOG` permits every request while setting
`envoy.common.access_log_hint` to the match result. `shadow_rules` evaluates a
second policy set and reports its result while requests continue through the
configured enforcement rules. `track_per_rule_stats` adds policy-specific
counters alongside the filter's `allowed`, `denied`, `shadow_allowed`, and
`shadow_denied` counters.

The `matcher` and `shadow_matcher` fields support ordered matcher lists and
exact or longest-prefix matcher trees. Request headers, source and destination
addresses and ports, requested server names, peer-certificate SAN or subject
values, dynamic metadata, and network namespace values can supply matcher input.
When no namespace path is configured, the network-namespace input is empty.
Matcher actions use the same ALLOW, DENY, and LOG decisions as rules. The
`keep_matching` option continues
evaluation through later list entries and the configured `on_no_match` action.

Route-configuration, virtual-host, route, and weighted-cluster
`typed_per_filter_config` entries can replace the filter configuration or
disable RBAC at that scope. More-specific route settings take precedence.

```yaml
http_filters:
- name: envoy.filters.http.rbac
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC
    rules:
      action: ALLOW
      policies:
        catalog-reader:
          permissions:
          - and_rules:
              rules:
              - header:
                  name: ":method"
                  string_match:
                    exact: GET
              - url_path:
                  path:
                    prefix: /catalog
          principals:
          - any: true
- name: envoy.filters.http.router
```

## HTTP scheme handling

The HCM makes `:scheme` available to route matching and request filters. HTTP/2
requests retain the downstream `:scheme`, while HTTP/1 requests use the scheme
from an absolute request target or a valid `x-forwarded-proto` value, then
falling back to downstream transport security. HTTP/1 absolute-form request
targets are enabled by default, and `http_protocol_options.allow_absolute_url`
controls that behavior. Their authority is used for host routing and their
path and query are used for route matching. Schemes are validated as `http` or
`https`. In edge mode with `use_remote_address: true` and zero trusted hops,
absolute HTTPS requests over plaintext receive a 403 response. The forwarded-
protocol header follows downstream transport security.

Set `scheme_to_overwrite` to provide one scheme to route matching, filters, and
upstream requests. This also updates `x-forwarded-proto`. Set `match_upstream`
to make HTTP/2 upstream requests use the selected upstream transport scheme.
When both fields are configured, `scheme_to_overwrite` sets the request scheme.

```yaml
scheme_header_transformation:
  scheme_to_overwrite: https
```

## Upgrade-specific filter chains

An HTTP connection manager can define an ordered filter chain for a WebSocket
or custom upgrade type. The chain uses the same supported HTTP filters as the
default chain and ends with the router. An empty `filters` list uses the
default HTTP filter chain. Route-level upgrade settings continue to control
whether a protocol is enabled for a route.

```yaml
upgrade_configs:
- upgrade_type: websocket
  filters:
  - name: envoy.filters.http.header_mutation
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation
      mutations:
        request_mutations:
        - append:
            header:
              key: x-upgrade-request
              value: websocket
  - name: envoy.filters.http.router
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

Upgrade filter chains are selected for HTTP/1 upgrades, HTTP/1 CONNECT, and
HTTP/2 CONNECT requests. Their request filters run in order and response
filters run in reverse order.

## gRPC HTTP/1 Bridge

The gRPC HTTP/1 Bridge connects HTTP/1 clients to gRPC services. Place it before
the router in the HTTP connection manager filter chain.

```yaml
http_filters:
- name: envoy.filters.http.grpc_http1_bridge
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_http1_bridge.v3.Config
    upgrade_protobuf_to_grpc: true
    ignore_query_parameters: true
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

With `upgrade_protobuf_to_grpc` enabled, `application/x-protobuf` request
bodies receive the gRPC message frame before forwarding, and the response frame
header is removed for the HTTP/1 client. `ignore_query_parameters` removes query
parameters from the forwarded gRPC path while preserving the route selected for
the incoming request.

The bridge buffers a complete gRPC response within the listener's
`per_connection_buffer_limit_bytes` setting, which defaults to 1 MiB. It
publishes `grpc-status` and `grpc-message` as response headers and maps a
nonzero gRPC status to HTTP 503.

## gRPC-Web

The gRPC-Web filter bridges browser requests to gRPC services. Add it before the
router in the HTTP connection manager filter chain.

```yaml
http_filters:
- name: envoy.filters.http.grpc_web
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

The filter accepts `application/grpc-web` and `application/grpc-web+proto`
requests, along with their `application/grpc-web-text` and
`application/grpc-web-text+proto` base64 variants. It converts request headers
for the upstream gRPC service and streams text request decoding. A text response
is selected when `Accept` is `application/grpc-web-text` or
`application/grpc-web-text+proto`.

Responses use `application/grpc-web+proto` or
`application/grpc-web-text+proto`. Upstream gRPC trailers are represented as a
final gRPC-Web trailer frame in the response body. Non-gRPC HTTP responses carry
mapped `grpc-status` and percent-encoded `grpc-message` metadata.

## gRPC Stats

The gRPC Stats filter records cluster-scoped message, status, and outcome
metrics for gRPC and Connect requests. Place it before the router in the HTTP
connection manager filter chain.

```yaml
http_filters:
- name: envoy.filters.http.grpc_stats
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig
    emit_filter_state: true
    stats_for_all_methods: { value: true }
    enable_upstream_stats: true
    replace_dots_in_grpc_service_name: true
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

By default, metrics aggregate under `cluster.<cluster>.grpc`. Set
`individual_method_stats_allowlist.services` to add service and method names to
metrics for selected methods, or set `stats_for_all_methods.value` to `true` to
record per-method metrics for every method. Methods outside an allowlist use
the aggregate metrics. Per-method message counters are named
`request_message_count` and `response_message_count`. Response status counters
use the gRPC status value, with `success`, `failure`, and `total` counters for
call outcomes. The method path is captured at the filter's configured position
in the filter chain.

With `stats_for_all_methods` enabled,
`replace_dots_in_grpc_service_name` changes dots in the service component to
underscores. `enable_upstream_stats` records an `upstream_rq_time` histogram
under the same metric prefix. `emit_filter_state` retains per-request message
counts under the `envoy.filters.http.grpc_stats` filter-state key.

## Header-to-Metadata

The Header-to-Metadata filter extracts request and response headers or cookie
values into dynamic metadata. Rules support values from present and missing
headers, constant values, regular-expression rewrites, string, number, and
protobuf value types, base64 decoding, and header removal. An omitted namespace
uses `envoy.filters.http.header_to_metadata`.

```yaml
http_filters:
- name: envoy.filters.http.header_to_metadata
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.header_to_metadata.v3.Config
    request_rules:
    - header: x-tenant
      remove: true
      on_header_present:
        metadata_namespace: envoy.lb
        key: tenant
    - header: x-tenant
      on_header_missing:
        metadata_namespace: envoy.lb
        key: tenant
        value: public
    response_rules:
    - header: x-private-result
      remove: true
      on_header_present:
        key: result
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

Route metadata matchers can use values populated by request Header-to-Metadata
and Set-Metadata filters before the router filter. All configured dynamic
metadata matchers must match for the route to be selected. Use
`present_match: true` to match a set metadata value, with `invert: true` to
invert the result.

```yaml
match:
  prefix: /
  dynamic_metadata:
  - filter: envoy.lb
    path:
    - key: tenant
    value:
      string_match:
        exact: blue
```

## JSON-to-Metadata

The JSON-to-Metadata filter reads nested properties from JSON request and
response bodies and writes values to dynamic metadata. Request metadata is
available to route matchers. Extracted request and response values are also
available to formatters and later filters at their position in the filter
chain.

Each rule selects an ordered path of object keys. `on_present` writes the
selected JSON scalar or a configured constant. `PROTOBUF_VALUE` keeps the
selected scalar's JSON type, `STRING` formats strings, booleans, and numbers,
and `NUMBER` converts numbers, booleans, or numeric strings to a number.
`on_missing` supplies a value for a missing key or a conversion error.
`on_error` supplies a value for a content-type mismatch or a body parsing
error. `preserve_existing_metadata_value`
keeps an existing key in the selected namespace. An empty namespace uses
`envoy.filters.http.json_to_metadata`.

`allow_content_types` defaults to `application/json`, including when the list
is empty. `allow_content_types_regex` adds a regular-expression match, and
`allow_empty_content_type` enables requests or responses with no content-type
header. Request bodies are buffered for extraction before route selection.
Eligible response bodies are buffered for extraction so their metadata is
available to response filters. Responses outside the configured content types
continue through the stream unless an earlier response filter can make their
content type eligible.

```yaml
http_filters:
- name: envoy.filters.http.json_to_metadata
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata
    request_rules:
      rules:
      - selectors:
        - key: tenant
        - key: id
        on_present:
          metadata_namespace: envoy.lb
          key: tenant_id
          type: STRING
        on_missing:
          metadata_namespace: envoy.lb
          key: tenant_id
          value: public
          type: STRING
        on_error:
          metadata_namespace: envoy.lb
          key: tenant_id
          value: invalid
          type: STRING
    response_rules:
      allow_content_types:
      - application/json
      rules:
      - selectors:
        - key: result
        on_present:
          metadata_namespace: envoy.response
          key: result
          type: PROTOBUF_VALUE
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

Route, virtual-host, route-configuration, and weighted-cluster scopes can
provide a filter-specific `typed_per_filter_config`. The most specific
configuration supplies the rules for that route. An `envoy.config.route.v3.FilterConfig`
entry can enable or disable the filter for its scope.

The filter records request outcomes under
`http.<stat_prefix>.json_to_metadata.rq.*` and response outcomes under
`http.<stat_prefix>.json_to_metadata.resp.*`. Outcomes include `success`,
`mismatched_content_type`, `no_body`, and `invalid_json_body`.

## Set-Metadata

The Set-Metadata filter adds configured values to dynamic metadata for the
request. Entries are grouped by namespace, and `allow_overwrite` controls how
an entry combines with metadata already stored in that namespace. The default
is `false`, which preserves an existing namespace. With `allow_overwrite: true`,
objects merge recursively and arrays append. Scalar values use the configured
value when merged. Typed `Any` values replace an existing typed value when
overwrite is allowed.

```yaml
http_filters:
- name: envoy.filters.http.set_metadata
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.set_metadata.v3.Config
    metadata:
    - metadata_namespace: envoy.billing
      value:
        plan: gold
        features:
          - reports
    - metadata_namespace: envoy.request_flags
      allow_overwrite: true
      value:
        labels: [priority, authenticated]
    - metadata_namespace: envoy.request_identity
      allow_overwrite: true
      typed_value:
        "@type": type.googleapis.com/google.protobuf.StringValue
        value: trusted
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

The filter also supports the legacy top-level `metadata_namespace` and `value`
fields. Untyped Set-Metadata values are available to later request filters,
formatters, and route metadata matchers. A namespace collision with overwrite
disabled increments
`http.<stat_prefix>.set_metadata.overwrite_denied`.

## Set-Filter-State

The Set-Filter-State filter evaluates ordered values into generic string filter
state. `format_string` supports text and JSON formats. Text values can use
request-header and filter-state formatter operators. Missing text formatter
values render as `-` by default, and `omit_empty_values: true` renders them as
empty strings. JSON format keeps configured number and boolean values typed,
and evaluates formatter operators inside string values. With
`omit_empty_values: true`, missing JSON values are omitted from objects and
arrays. `skip_if_empty` leaves the key unchanged when the complete value
formats to an empty string. Set `clear_route_cache` when a route uses the state
written by the filter.

```yaml
http_filters:
- name: envoy.filters.http.set_filter_state
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config
    clear_route_cache: true
    on_request_headers:
    - object_key: tenant
      factory_key: envoy.string
      format_string:
        text_format_source:
          inline_string: "%REQ(x-tenant)%"
    - object_key: copied_tenant
      factory_key: envoy.string
      format_string:
        text_format_source:
          inline_string: "%FILTER_STATE(tenant)%"
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

Routes can match filter state with `string_match`. Every configured filter-state
matcher must match for the route to be selected.

```yaml
match:
  path: /tenant
  filter_state:
  - key: copied_tenant
    string_match:
      exact: blue
```

JSON formatting can combine formatter values with typed constants.

```yaml
- object_key: request-context
  factory_key: envoy.string
  format_string:
    json_format:
      tenant: "%REQ(x-tenant)%"
      limits:
        retries: 2
        enabled: true
      tags: ["edge", "%REQ(x-region)%"]
    omit_empty_values: true
```

## Request and response compression

The HTTP compressor filter provides streaming gzip compression for eligible
request and upstream response bodies, plus gzip encoding for direct-response
bodies. Each configured direction defaults to a minimum length of 30 bytes. Its
default content types include HTML, plain text, CSS, JavaScript, JSON, XML, SVG,
XHTML, and gRPC-Web media types.
Configure request and response directions with content-type matchers and minimum
lengths. Response settings also support ETag handling and status exclusions.

```yaml
http_filters:
- name: envoy.filters.http.compressor
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor
    compressor_library:
      name: envoy.compression.gzip.compressor
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip
        compression_level: DEFAULT_COMPRESSION
    request_direction_config:
      common_config:
        min_content_length: 30
        content_type_matcher:
        - prefix: application/
    response_direction_config:
      common_config:
        min_content_length: 30
        content_type_matcher:
        - prefix: text/
      remove_accept_encoding_header: true
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

The filter compresses eligible request bodies before sending them upstream and
captures the downstream `Accept-Encoding` value before an optional upstream
header removal. Compressed request and response bodies carry
`Content-Encoding: gzip`. Compressed responses include `Vary: Accept-Encoding`
and stream without the original `Content-Length`. Strong ETags are removed by
default or can be weakened with `weaken_etag_on_compress`. Compression
eligibility follows the `Cache-Control: no-transform` directive, existing
content encodings, configured response-code exclusions, content-type matchers,
and the minimum length.

A route, virtual host, route configuration, or weighted cluster can provide a
`CompressorPerRoute` setting for its selected traffic. A per-route override can
enable response compression and select a gzip library configuration.
Response-direction overrides can choose whether the downstream
`Accept-Encoding` header is sent upstream.

## Request and response decompression

The HTTP decompressor filter provides streaming gzip decoding for matching
request and upstream response bodies. Both directions are enabled by default.
When response decoding is enabled, the request direction advertises gzip in
`Accept-Encoding` by default. The filter removes the first matching gzip coding
from `Content-Encoding`, preserves any remaining coding values, and clears the
encoded `Content-Length` before forwarding the decoded body.

`Cache-Control: no-transform` is respected in each direction by default. Each
direction can enable `ignore_no_transform_header` to decode those messages. The
gzip decoder defaults to a 15-bit window, a 4096-byte output chunk, and a
maximum inflate ratio of 100.

Decoded requests and responses include `x-envoy-decompressor-envoy.compression.gzip.decompressor-compressed-bytes`
and `x-envoy-decompressor-envoy.compression.gzip.decompressor-uncompressed-bytes`
trailers with the per-message byte totals. Direction counters are rooted at
`<stat_prefix>.decompressor.envoy.compression.gzip.decompressor.gzip.request.*`
and `.response.*`, with `decompressed`, `not_decompressed`,
`total_compressed_bytes`, and `total_uncompressed_bytes` counters.

```yaml
http_filters:
- name: envoy.filters.http.decompressor
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.decompressor.v3.Decompressor
    decompressor_library:
      name: envoy.compression.gzip.decompressor
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.compression.gzip.decompressor.v3.Gzip
        window_bits: 15
        chunk_size: 4096
        max_inflate_ratio: 100
    request_direction_config:
      advertise_accept_encoding: true
      common_config:
        ignore_no_transform_header: false
    response_direction_config:
      common_config:
        ignore_no_transform_header: false
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

## Request body buffering

The Buffer filter waits for a complete request body before continuing to later
filters and forwarding the request upstream. `max_request_bytes` sets the body
limit. Requests that exceed it receive HTTP 413. A per-route setting can disable
buffering or replace the global limit at route-configuration, virtual-host,
route, or weighted-cluster scope.

```yaml
http_filters:
- name: envoy.filters.http.buffer
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer
    max_request_bytes: 1048576
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

For routes that carry streaming bodies or HTTP upgrades, use a route-level
`BufferPerRoute` setting to keep request data flowing through the filter chain:

```yaml
typed_per_filter_config:
  envoy.filters.http.buffer:
    "@type": type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute
    disabled: true
```

When a request has no `Content-Length`, Buffer populates it after the body is
complete. The layered runtime key
`envoy.reloadable_features.buffer_filter_populate_content_length` controls this
behavior. Buffer applies its size limit at its configured filter position, so
placing it after request decompression measures the decoded body. Placing it
before request compression lets later filters transform the retained body while
preserving retry and mirror replay.

## Body Size Limit

The Body Size Limit filter enforces `max_request_bytes` while request data flows
through the configured filter chain. A request with a larger `Content-Length`
receives HTTP 413 during header decoding. Requests without a declared length are
checked as their body streams. A zero or omitted limit disables enforcement.

Place the filter before the router and set its UInt64 request-size limit.

```yaml
http_filters:
- name: envoy.filters.http.body_size_limit
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit
    max_request_bytes: 1048576
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

The route `FilterConfig` can disable the filter for a route-configuration,
virtual-host, route, or weighted-cluster scope.

```yaml
typed_per_filter_config:
  envoy.filters.http.body_size_limit:
    "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
    disabled: true
```

The filter measures request bytes at its configured position. Placing it after
request decompression measures the decoded body, and placing it before request
compression measures the incoming body. Enforcement remains streaming for
requests with and without `Content-Length`.

## HTTP fault injection

The HTTP fault filter injects sampled request delays and HTTP or gRPC aborts,
and can pace response bodies to a configured throughput. Faults can be scoped
by request headers, downstream service nodes, and destination cluster. Per-route
settings at route-configuration, virtual-host, route, and weighted-cluster
scopes provide traffic-specific behavior. The configured response body defaults
to `fault filter abort` for aborts.

On direct cluster routes, `upstream_cluster` matches the cluster configured on
the route.

Response pacing also applies to data returned through configured CONNECT and
upgrade tunnels, including bytes received alongside the upstream handshake.

`percentage` uses Envoy fractional-percent denominators. Requests can lower the
configured sample rate with `x-envoy-fault-delay-request-percentage`,
`x-envoy-fault-abort-request-percentage`, and
`x-envoy-fault-throughput-response-percentage`. Header delay uses
`x-envoy-fault-delay-request` in milliseconds. Header abort uses
`x-envoy-fault-abort-request` for an HTTP status or
`x-envoy-fault-abort-grpc-request` for a gRPC status. Header response limits use
`x-envoy-fault-throughput-response` in KiB/s.

The filter supports the Envoy runtime keys for fault sampling, delay duration,
HTTP and gRPC abort status, response-limit sampling, and maximum active faults.
`max_active_faults` bounds concurrent injected faults. Delay and abort operations
increment `http.<listener_stat_prefix>.fault.delays_injected` and
`http.<listener_stat_prefix>.fault.aborts_injected`. Response pacing increments
`http.<listener_stat_prefix>.fault.response_rl_injected`, and capacity events
increment `http.<listener_stat_prefix>.fault.faults_overflow`.

```yaml
http_filters:
- name: envoy.filters.http.fault
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
    delay:
      fixed_delay: 0.025s
      percentage: { numerator: 10, denominator: HUNDRED }
    abort:
      http_status: 503
      response_body: "service unavailable"
      percentage: { numerator: 2, denominator: HUNDRED }
    response_rate_limit:
      fixed_limit: { limit_kbps: 256 }
      percentage: { numerator: 5, denominator: HUNDRED }
    max_active_faults: { value: 100 }
    headers:
    - name: x-test-fault
      string_match: { exact: enabled }
    filter_metadata:
      source: fault-filter
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

## Local rate limits

The local rate-limit filter applies a token bucket to each request that passes
its enabled fraction. Configure `filter_enabled` and `filter_enforced` to set
the sampling and enforcement percentages. Both default to zero percent. Each
filter configuration shares its bucket across the requests it handles in the
proxy process. Set
`local_rate_limit_per_downstream_connection: true` for a bucket per downstream
connection. A per-filter override can replace the bucket at route-configuration,
virtual-host, route, or weighted-cluster scope.

Enforced denials return the configured HTTP status, which defaults to 429, and
the body `local_rate_limited`, with `x-envoy-ratelimited: true` in the response.
gRPC requests receive HTTP 200 with `grpc-status: 14` by default. Set
`rate_limited_as_resource_exhausted: true` to use `grpc-status: 8`
(`RESOURCE_EXHAUSTED`). gRPC-Web requests receive mapped gRPC-Web status
metadata.
The filter can add request headers for rate-limited requests that continue
upstream and response headers for enforced denials. With
`enable_retry_after_header: true`, HTTP 429 denials include the remaining bucket
reset time, rounded up to at least one second, unless a response header already
sets `retry-after`. Set `enable_x_ratelimit_headers: DRAFT_VERSION_03` to emit
`x-ratelimit-limit`, `x-ratelimit-remaining`, and `x-ratelimit-reset` from the
selected bucket. Counters use the form
`http.<listener_stat_prefix>.<filter_stat_prefix>.http_local_rate_limit.*`.

Descriptor entries select token buckets by complete ordered key and value
lists. An empty configured value creates a bounded per-value bucket, and
`shadow_mode: true` records a rate-limited decision while letting the request
continue. `always_consume_default_token_bucket` controls whether the default
bucket is also consumed for requests with a matching descriptor. Its default
is `true`.

The filter-level `rate_limits` field can generate descriptors directly. Route
and virtual-host `rate_limits` policies generate descriptors when the filter's
`descriptors` are configured. Matching stages select the policies, and
`vh_rate_limits` controls virtual-host policy inclusion. Descriptor actions can
use generic keys, request headers, query parameters, header and query matches,
source and destination clusters, direct or masked downstream addresses, and
dynamic, route-entry, or selected-cluster metadata. Metadata actions can use
nested key and list paths, default values, and `skip_if_absent` to shape each
descriptor.
Request-header, query-parameter, and metadata actions can assign independent
buckets to request values. `remote_address_match` applies a CIDR matcher to the
trusted downstream address and supports formatted descriptor values with a
default value.

The `extension` action supports Envoy's built-in HTTP matching inputs for
request headers, dynamic metadata, source and destination IP addresses and
ports, direct source IP, local source type, SNI, and TLS certificate URI SANs,
DNS SANs, and subject. The input extension name becomes the descriptor key.
Matching inputs follow Envoy's behavior for available, empty, and missing
values.

Each generated descriptor can set `hits_addend` to a fixed `number` or a
single substitution `format`. A positive addend spends that many tokens from
the matched descriptor bucket. Set `is_negative_hits: true` to return tokens,
up to the bucket's configured capacity. A policy without `hits_addend` spends
one token. Formatted values are converted to whole token counts and support
request values such as `%REQ(x-usage)%`.

```yaml
rate_limits:
- actions:
  - request_headers:
      header_name: x-tenant
      descriptor_key: tenant
  hits_addend:
    format: '%REQ(x-usage)%'
```

```yaml
http_filters:
- name: envoy.filters.http.local_ratelimit
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
    stat_prefix: api
    token_bucket:
      max_tokens: 100
      tokens_per_fill: 10
      fill_interval: 1s
    filter_enabled:
      default_value:
        numerator: 100
        denominator: HUNDRED
    filter_enforced:
      default_value:
        numerator: 100
        denominator: HUNDRED
    enable_retry_after_header: true
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

```yaml
http_filters:
- name: envoy.filters.http.local_ratelimit
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
    stat_prefix: clients
    filter_enabled:
      default_value: { numerator: 100, denominator: HUNDRED }
    filter_enforced:
      default_value: { numerator: 100, denominator: HUNDRED }
    always_consume_default_token_bucket: { value: false }
    descriptors:
    - entries:
      - key: user_id
      token_bucket: { max_tokens: 60, tokens_per_fill: 60, fill_interval: 60s }
route_config:
  virtual_hosts:
  - name: api
    domains: [api.example.test]
    routes:
    - match: { prefix: /api }
      route:
        cluster: backend
        rate_limits:
        - actions:
          - request_headers: { header_name: x-user-id, descriptor_key: user_id }
```

## Health checks

The HTTP health-check filter matches requests with Envoy header matchers before
route selection. With `pass_through_mode: false`, a matching request receives a
local 200 response when each named cluster meets its configured minimum healthy
percentage. Endpoint health statuses group `UNKNOWN` and `HEALTHY` as healthy,
`DEGRADED` as degraded, and `UNHEALTHY`, `DRAINING`, and `TIMEOUT` as unhealthy.
Degraded endpoints count toward the minimum. An empty cluster meets a zero-percent
minimum. Matching requests include the `x-envoy-upstream-healthchecked-cluster`
response header, using `node.cluster` from the bootstrap configuration.

Static endpoint statuses also guide upstream selection. Healthy endpoints receive
traffic first, with degraded endpoints receiving spillover when healthy capacity is
insufficient. When availability falls below the cluster's healthy-panic threshold,
Envoy's panic behavior uses the configured cluster hosts. The threshold defaults to
50 percent and can be configured with `common_lb_config.healthy_panic_threshold`.
`common_lb_config.zone_aware_lb_config.fail_traffic_on_panic` makes panic-mode
selection fail locally.

With `pass_through_mode: true`, matching requests continue through the HTTP
filter chain and router until a cached response is available. A positive
`cache_time` starts a repeating interval that clears cache eligibility. Each
pass-through response updates the cached status and degraded marker when its
response headers are encoded. Cache hits return an empty local response with the
cached status.

Health-check counters are rooted at `<stat_prefix>.health_check.` and include
`request_total`, `ok`, `failed`, `cached_response`, and
`failed_cluster_not_found`, `failed_cluster_empty`, and
`failed_cluster_unhealthy`.

```yaml
node:
  cluster: edge
http_filters:
- name: envoy.filters.http.health_check
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck
    pass_through_mode: false
    headers:
    - name: :path
      exact_match: /healthz
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

## Request path handling

The HTTP connection manager can normalize request paths before routing and
filter processing. `normalize_path` applies RFC 3986 path normalization,
including dot-segment removal and percent-encoding normalization.
`merge_slashes` combines adjacent path slashes. Both settings default to
`false`, preserving the incoming path unless enabled.

`path_with_escaped_slashes_action` controls `%2F`, `%2f`, `%5C`, and `%5c`
sequences before path normalization and slash merging. The Envoy default is
`KEEP_UNCHANGED`. `REJECT_REQUEST` returns 400, `UNESCAPE_AND_REDIRECT`
returns a 307 redirect to the transformed path, and `UNESCAPE_AND_FORWARD`
forwards the unescaped path. Request query strings are preserved. The same
settings apply to HTTP/1.1 and HTTP/2 path-form requests.

```yaml
filters:
- name: envoy.filters.network.http_connection_manager
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
    stat_prefix: ingress
    normalize_path: true
    merge_slashes: true
    path_with_escaped_slashes_action: UNESCAPE_AND_FORWARD
```

## Authority normalization

The HTTP connection manager can normalize the request Host or HTTP/2
`:authority` before HTTP filters and routing. `strip_matching_host_port`
removes a valid port when it matches the listener's local port.
`strip_any_host_port` removes any valid port. The port options default to
`false`, and only one can be configured. `strip_trailing_host_dot` removes a
trailing host dot before port handling, including a dot immediately before a
port. These transformations also shape the upstream Host header.

For CONNECT requests, a stripped port is restored for the upstream authority
when filters leave the authority portless. A port supplied by a filter remains
in effect.

```yaml
filters:
- name: envoy.filters.network.http_connection_manager
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
    stat_prefix: ingress
    strip_matching_host_port: true
    strip_trailing_host_dot: true
```

## Header mutation

The header mutation filter applies request and response header operations in
their configured order. It supports `remove`, `append`, and `remove_on_match`.
An `append` operation accepts the Envoy `HeaderValueOption` append actions.

```yaml
http_filters:
- name: envoy.filters.http.header_mutation
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation
    mutations:
      request_mutations:
      - append:
          header:
            key: x-edge-zone
            value: zone-a
          append_action: OVERWRITE_IF_EXISTS_OR_ADD
      - remove_on_match:
          key_matcher:
            prefix: x-internal-
      - remove: x-private-token
      response_mutations:
      - append:
          header:
            key: x-proxy-region
            value: region-a
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

Request operations are applied before the router forwards a request. Response
operations run as the response passes back through the filter chain. Header
mutation actions remain ordered within each filter, and multiple filters follow
the configured decoder order and reverse encoder order.

Header mutation filter configuration can be scoped to the route configuration,
virtual host, and route entry. Global filter mutations run first. With the
default `most_specific_header_mutations_wins: false`, scoped mutations run from
route entry to route configuration. Setting the field to `true` runs them from
route configuration to route entry. A route-specific `FilterConfig` can disable
the filter for that route.

## Query parameters

Request mutations also support ordered query-parameter `remove` and `append`
actions. Append actions include `APPEND_IF_EXISTS_OR_ADD`, `ADD_IF_ABSENT`,
`OVERWRITE_IF_EXISTS`, and `OVERWRITE_IF_EXISTS_OR_ADD`. Existing query values
are percent-decoded before mutation, and appended values are percent-encoded
using Envoy's default query-parameter encoding behavior. Append values support
request-header substitutions such as `%REQ(x-tenant)%`.

```yaml
query_parameter_mutations:
- remove: legacy
- append:
    record:
      key: tenant
      value: "%REQ(x-tenant)%"
    action: OVERWRITE_IF_EXISTS_OR_ADD
```

## Trailers

Header mutation filters also support `request_trailers_mutations` and
`response_trailers_mutations`. Trailer operations use the same ordered
`remove`, `append`, and `remove_on_match` rules as header operations. Request
trailer filters run in decoder order, while response trailer filters run in
encoder order. Trailer values are forwarded across HTTP/1 and HTTP/2, including
request retries and mirrors.

## Formatter operators

Header and trailer append values support built-in HTTP formatter operators.
`%REQ` and `%REQUEST_HEADER` read request headers, `%RESP` and
`%RESPONSE_HEADER` read response headers, and `%TRAILER` and
`%RESPONSE_TRAILER` read response trailers. These operators accept an optional
fallback header and maximum output length, as in
`%REQ(x-tenant?x-default):32%`.

`%PATH(X:Y)%` reads the request path. `X` selects `WQ` (with the query) or
`NQ` (without the query), defaulting to `WQ`. `Y` selects `ORIG`, `PATH`, or
`ORIG_OR_PATH`, defaulting to `ORIG_OR_PATH`.
`%QUERY_PARAM(name)%` reads the first matching query parameter, while
`%QUERY_PARAMS(ORIG)%` (the default) preserves the full query string and
`%QUERY_PARAMS(DECODED)%` URL-decodes its names and values. `%PROTOCOL%` emits
the downstream HTTP protocol. `%ROUTE_NAME%` emits the selected route's name,
and `%RESPONSE_CODE%` emits the response status code in response headers and
trailers. `%ROUTE_NAME%` is available after route selection. During request
header formatting, `%RESPONSE_CODE%` expands to an empty string.

`%DYNAMIC_METADATA(namespace:key:...)%` reads dynamic metadata set by earlier
filters. `%METADATA(DYNAMIC:namespace:key:...)%` is the equivalent spelling.
`%METADATA(ROUTE:...)%`, `%METADATA(VIRTUAL_HOST:...)%`,
`%METADATA(LISTENER:...)%`, and
`%METADATA(LISTENER_FILTER_CHAIN:...)%` read metadata from their selected
configuration scopes. `%METADATA(CLUSTER:...)%` and
`%METADATA(UPSTREAM_HOST:...)%` read metadata from the selected upstream
cluster and endpoint. Nested keys use `:` separators. Missing values emit
`-`. A maximum output length truncates metadata strings while retaining the
complete JSON representation of structured values. `%%` emits a literal
percent sign. Query-parameter append values use these request-aware operators
as well.

## Downstream addresses

The downstream remote operators resolve the client address with the HTTP
connection manager's `use_remote_address` and `xff_num_trusted_hops` settings.
With `use_remote_address` enabled, zero trusted hops selects the direct socket
address, and a positive hop count selects that numbered address from the right
side of XFF. With `use_remote_address` disabled, zero trusted hops selects the
last XFF address, and a positive hop count selects the next address beyond the
configured trusted hops. An XFF list without enough addresses uses the direct
socket address.
The direct downstream connection operators expose socket addresses and ports
through `%DOWNSTREAM_DIRECT_REMOTE_ADDRESS%`,
`%DOWNSTREAM_DIRECT_LOCAL_ADDRESS%`, `%DOWNSTREAM_DIRECT_REMOTE_PORT%`, and
`%DOWNSTREAM_DIRECT_LOCAL_PORT%`. The corresponding `*_ADDRESS_WITHOUT_PORT`
operators return an address without its port, with an optional IPv4 or IPv6
prefix length for CIDR masking. The standard local operators expose the local
downstream socket address and port.

## Scoped header additions

The same operators work in `request_headers_to_add` and
`response_headers_to_add` on weighted clusters, routes, virtual hosts, and the
route configuration. Header additions at each scope run in Envoy order, so a
later value can read a header added at an earlier scope.

```yaml
request_trailers_mutations:
- remove: x-internal-signature
- append:
    header:
      key: x-proxy-zone
      value: "%REQ(x-zone?x-default)%"
response_trailers_mutations:
- append:
    header:
      key: x-response-source
      value: "%RESP(x-origin)%/%TRAILER(x-upstream-source)%"
```

Further HTTP filter behavior continues to grow through the roadmap.
