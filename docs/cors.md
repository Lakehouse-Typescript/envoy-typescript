# CORS

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

The HTTP CORS filter handles browser preflight requests and adds CORS response
headers for requests from allowed origins. Add it before the router in the HTTP
connection manager.

```yaml
http_filters:
- name: envoy.filters.http.cors
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.cors.v3.Cors
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

Configure a typed `CorsPolicy` at route-configuration, virtual-host, route, or
weighted-cluster scope.

```yaml
typed_per_filter_config:
  envoy.filters.http.cors:
    "@type": type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy
    allow_origin_string_match:
    - exact: https://app.example.test
    allow_methods: GET, POST, PUT
    allow_headers: authorization, content-type
    expose_headers: x-request-id
    max_age: "600"
    allow_credentials: true
```

More-specific policies are considered first. Origin matching uses the first
nonempty matcher list, while other fields use the first configured value. Route
and virtual-host `cors` fields remain available as a fallback when typed CORS
policies are absent.

Allowed simple requests receive `access-control-allow-origin`, with credentials
and exposed headers added when configured. Valid preflight requests receive a
direct 200 response with the configured methods, headers, max age, and private
network permission. A wildcard methods or headers value echoes the requested
value. `forward_not_matching_preflights` controls whether a preflight with an
unmatched origin continues upstream.

`filter_enabled` and `shadow_enabled` accept Envoy fractional percentages. In
shadow mode, origin validity is recorded while the request continues through
the normal route. A `runtime_key` resolves through layered runtime values, with
the configured default percentage used when that key is unset.
