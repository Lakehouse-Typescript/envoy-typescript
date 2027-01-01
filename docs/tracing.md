# HTTP tracing

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

[Zipkin](#zipkin) · [Datadog](#datadog) · [AWS X-Ray](#aws-x-ray) · [OpenTelemetry](#opentelemetry)

HTTP listeners can create server spans and export them with OpenTelemetry OTLP
gRPC, Zipkin HTTP JSON and protobuf, or Datadog Agent MessagePack. Exporter endpoints, load-balancing
policies, and TLS settings follow their cluster configurations.

```yaml
static_resources:
  clusters:
    - name: trace-collector
      type: STATIC
      connect_timeout: 1s
      http2_protocol_options: {}
      load_assignment:
        cluster_name: trace-collector
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: 127.0.0.1
                      port_value: 4317
  listeners:
    - name: public-http
      address:
        socket_address:
          address: 127.0.0.1
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                '@type': type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress
                codec_type: AUTO
                tracing:
                  client_sampling: { value: 100 }
                  random_sampling: { value: 5 }
                  overall_sampling: { value: 100 }
                  spawn_upstream_span: true
                  upstream_operation: '%REQ(:METHOD)% %PATH(NQ:PATH)%'
                  provider:
                    name: envoy.tracers.opentelemetry
                    typed_config:
                      '@type': type.googleapis.com/envoy.config.trace.v3.OpenTelemetryConfig
                      service_name: edge-gateway
                      grpc_service:
                        envoy_grpc:
                          cluster_name: trace-collector
                          authority: otel-collector.example.test
                route_config:
                  name: local
                  virtual_hosts:
                    - name: app
                      domains: ['*']
                      routes:
                        - match: { prefix: '/' }
                          route: { cluster: app }
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

## Zipkin

The Zipkin provider exports HTTP JSON or protobuf spans to a collector cluster.
It supports the modern `collector_service` HTTP service configuration and the
legacy collector cluster and endpoint fields. HTTP service request headers can
use the HTTP formatter operators supported by the proxy.

```yaml
tracing:
  spawn_upstream_span: { value: true }
  provider:
    name: envoy.tracers.zipkin
    typed_config:
      '@type': type.googleapis.com/envoy.config.trace.v3.ZipkinConfig
      collector_endpoint_version: HTTP_JSON
      trace_id_128bit: true
      trace_context_option: USE_B3_WITH_W3C_PROPAGATION
      collector_service:
        http_uri:
          uri: http://zipkin-collector.example.test:9411/api/v2/spans
          cluster: zipkin-collector
          timeout: 5s
        request_headers_to_add:
          - header: { key: x-collector-token, value: '%REQ(x-token)%' }
```

Zipkin supports B3 multi-header and single-header extraction, B3 propagation,
and optional dual B3 and W3C propagation. New trace IDs use 64 bits by default,
with `trace_id_128bit` and `timestamp_trace_ids` controlling their format.
`shared_span_context` defaults to true. With `spawn_upstream_span` enabled,
each upstream attempt exports a child client span.

`collector_endpoint_version` selects `HTTP_JSON` or `HTTP_PROTO`. Collector
requests use the configured path, authority, timeout, and request headers.
Accepted Zipkin responses contribute to the `spans_sent` counter.

## Datadog

The Datadog provider sends v0.4 MessagePack spans to `/v0.4/traces` on the
configured collector cluster. `service_name` sets the service value, and
`collector_hostname` optionally selects the HTTP authority used for delivery.
The default authority is the collector cluster name.

```yaml
tracing:
  spawn_upstream_span: { value: true }
  provider:
    name: envoy.tracers.datadog
    typed_config:
      '@type': type.googleapis.com/envoy.config.trace.v3.DatadogConfig
      collector_cluster: datadog-agent
      service_name: edge-gateway
      collector_hostname: agent.datadog.test
```

Datadog and W3C trace context are propagated together. Datadog decimal trace
and span IDs, sampling priority, origin, and `_dd.p.*` propagated tags are
retained for upstream requests. W3C `dd=t.*` values map to the corresponding
Datadog trace tags, and `=` values use `~` in `tracestate`. The high 64 bits
of a 128-bit trace ID use the `_dd.p.tid` tag. Exported spans include HTTP
metadata, the configured operation as the resource, and configured custom
tags. Numeric custom tags are written as Datadog metrics.

## AWS X-Ray

The X-Ray provider sends JSON segment documents to the X-Ray daemon over UDP.
`segment_name` names server segments. The default daemon endpoint is
`127.0.0.1:2000`, and `daemon_endpoint` can select another UDP socket address.
`segment_fields.origin` and `segment_fields.aws` add resource identity and AWS
metadata to each segment.

```yaml
tracing:
  spawn_upstream_span: { value: true }
  provider:
    name: envoy.tracers.xray
    typed_config:
      '@type': type.googleapis.com/envoy.config.trace.v3.XRayConfig
      segment_name: edge-gateway
      daemon_endpoint:
        socket_address:
          address: 127.0.0.1
          port_value: 2000
          protocol: UDP
      segment_fields:
        origin: AWS::AppMesh::Proxy
        aws:
          region: eu-central-1
```

X-Ray trace IDs use the AWS `1-<epoch>-<random>` format. Incoming
`x-amzn-trace-id` context is honored and updated for upstream requests. Server
segments include HTTP request and response fields, annotations, direction,
origin, and AWS metadata. With `spawn_upstream_span` enabled, upstream attempts
are exported as child subsegments.

`sampling_rule_manifest` accepts an Envoy data source containing a version 2
JSON manifest. It can be supplied inline or through a file or environment
variable. The default rule samples one request per second and five percent of
additional requests. Rules are evaluated in order and can match `host`,
`http_method`, and `url_path` with `*` and `?` wildcards. A valid `Sampled` value
from incoming X-Ray context is carried to the current segment and upstream
requests.

## OpenTelemetry

`service_name` becomes the OpenTelemetry resource attribute. The default value
is `unknown_service:envoy`. Each sampled request exports a server span after
the response completes. With `spawn_upstream_span` enabled, every upstream
attempt exports a child client span, including CONNECT and upgrade tunnel
attempts. Retries receive their own span and a `retry.count` attribute. Client
spans use `router <cluster> egress` as their default operation name.

Span attributes include the HTTP method, response status, path, scheme,
protocol version, authority, route name, request ID, and user agent when those
values are available. Client spans also include the upstream cluster and peer
address. Response status codes of 500 or higher mark server spans as errors.
Client spans also mark 4xx responses as errors.

The HCM sampling fields use percentage values from 0 through 100. Their default
is 100 percent. The runtime keys `tracing.client_enabled`,
`tracing.random_sampling`, and `tracing.global_enabled` can adjust the
corresponding sampling decisions. A valid sampled W3C `traceparent` carries its
sampling decision into the span, subject to `overall_sampling`. Otherwise,
`x-client-trace-id` selects `client_sampling` and other requests use
`random_sampling`. Internal `x-envoy-force-trace` requests enter the forced
sampling path.

Routes can provide their own `tracing` block with `client_sampling`,
`random_sampling`, and `overall_sampling` as Envoy `FractionalPercent` values.
The route values take effect for requests matching that route, and omitted
route sampling fields default to 100 percent. A route `operation` can format a
route-specific server span name and takes precedence over the HCM `operation`.
Route `upstream_operation` takes precedence over the HCM value and formats the
name of each client span.

HCM and route tracing support literal, environment-variable, request-header,
metadata, and formatter custom tags. A route tag takes precedence when a route
and HCM define the same tag name. Metadata tags can read request dynamic
metadata, route metadata, upstream cluster metadata, or upstream host metadata,
and can provide a default value for missing metadata. Formatters use the HTTP
access-log substitution syntax, with unresolved operators resolving to an empty
value. Empty resolved values are omitted from the span.

OpenTelemetry custom tags default to string attributes. Set `value_type` to
`INT`, `DOUBLE`, or `BOOL` for native OTLP values. Each value that passes
conversion uses the selected type. Other values retain their string form.

```yaml
tracing:
  custom_tags:
    - tag: tenant
      request_header:
        name: x-tenant
        default_value: public
    - tag: deployment
      environment:
        name: DEPLOYMENT_NAME
        default_value: local
```

W3C `traceparent` and `tracestate` context is carried to upstream requests. With
`spawn_upstream_span`, the active attempt's child context is propagated.
`no_context_propagation: true` continues exporting configured spans while
keeping those context headers out of upstream requests. HCM and route upstream
operations use the HTTP header formatter operators.

Export activity is available through the counters
`http.<stat_prefix>.tracing.spans_sent` and
`http.<stat_prefix>.tracing.export_failure`.
