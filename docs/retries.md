# HTTP retries

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Static route and virtual-host retry policies follow the Envoy v1.40.2 route
configuration model. A route policy takes precedence over its virtual-host
policy. The selected policy controls retry conditions, attempt count, per-try
timeout, response matchers, and backoff.

Duration fields use protobuf seconds strings, including fractional values such
as `0.250s` for 250 milliseconds.

```yaml
routes:
  - match:
      prefix: /api/
    request_body_buffer_limit: 1048576
    route:
      cluster: backend
      timeout: 5s
      retry_policy:
        retry_on: 5xx,connect-failure
        num_retries: 2
        per_try_timeout: 1s
        retry_back_off:
          base_interval: 0.025s
          max_interval: 0.250s
```

The supported HTTP conditions include `5xx`, `gateway-error`, `connect-failure`,
`envoy-ratelimited`, `retriable-4xx`, `retriable-status-codes`,
`retriable-headers`, `reset`, and `reset-before-request`. Response-header and
request-header matchers can scope retry decisions, and custom HTTP status codes
can be enabled with `retriable_status_codes`.

gRPC retry conditions include `cancelled`, `deadline-exceeded`,
`resource-exhausted`, `unavailable`, and `internal`. Route retry policies accept
these alongside HTTP conditions, and `x-envoy-retry-grpc-on` adds request-scoped
conditions. The router evaluates gRPC status from upstream response headers, and
passes gRPC trailers through to the downstream stream.

The default retry count is one. The default backoff starts at 25 ms and caps at
ten times the base interval. Configured intervals use Envoy-style jittered
exponential backoff.

Client request headers can extend the selected route policy. `x-envoy-retry-on`
adds retry conditions, `x-envoy-max-retries` sets the request retry count,
`x-envoy-retriable-status-codes` adds status match values, and
`x-envoy-retriable-header-names` adds response-header presence matchers. The
`retriable-status-codes` and `retriable-headers` conditions enable their
respective matcher lists. `x-envoy-upstream-rq-per-try-timeout-ms` overrides the
per-try timeout, and `x-envoy-upstream-rq-timeout-ms` supplies the total request
timeout. Router control values are consumed at the proxy boundary.

Router `strict_check_headers` can validate retry conditions, retry counts, and
request timeout values before upstream dispatch.

Request bodies are streamed to the initial upstream attempt while bytes are
retained up to the effective request-body buffer limit. When the request body
exceeds that limit, its initial upstream attempt continues and the body is
released from retry buffering. `request_body_buffer_limit` supports larger
retry bodies, and the legacy `per_request_buffer_limit_bytes` value is capped
by the listener's `per_connection_buffer_limit_bytes` setting.

See the [Envoy v1.40.2 route API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/route/v3/route_components.proto)
and [router implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/common/router/retry_state_impl.cc)
for the configuration and retry-state contract.
