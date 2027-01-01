# HTTP/2 upstream clusters

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Static HTTP clusters can use HTTP/2 for upstream requests. Cleartext clusters
connect with HTTP/2 prior knowledge. TLS clusters negotiate `h2` with ALPN and
can use server-certificate validation, a client certificate, or both.

## Select HTTP/2

The typed HTTP protocol extension is the current Envoy configuration form:

```yaml
typed_extension_protocol_options:
  envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
    "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
    explicit_http_config:
      http2_protocol_options:
        max_concurrent_streams: 256
```

Envoy's legacy cluster field is also supported:

```yaml
http2_protocol_options:
  max_concurrent_streams: 256
```

Both forms select HTTP/2 for the cluster. The default upstream HTTP protocol
is HTTP/1.1. The supported HTTP/2 settings are
`hpack_table_size`, `max_concurrent_streams`, `initial_stream_window_size`,
and `initial_connection_window_size`. Their defaults follow Envoy v1.40.2.

The proxy maintains reusable HTTP/2 sessions per endpoint and route priority,
follows each upstream's concurrent-stream setting, and opens more sessions as
capacity is needed. Cluster circuit breakers set per-priority limits for
connections and host pools, per-host connection thresholds, and requests
waiting for a stream.

## TLS and mutual TLS

An upstream TLS transport socket can provide an SNI name and trust bundle:

```yaml
transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
    sni: service.internal.example
    common_tls_context:
      validation_context:
        trusted_ca:
          filename: ./certs/upstream-ca.pem
      alpn_protocols:
        - h2
```

To authenticate the proxy to the upstream with mutual TLS, add a client
certificate and its private key:

```yaml
common_tls_context:
  tls_certificates:
    - certificate_chain:
        filename: ./certs/client-chain.pem
      private_key:
        filename: ./certs/client-key.pem
  validation_context:
    trusted_ca:
      filename: ./certs/upstream-ca.pem
  alpn_protocols:
    - h2
```

`auto_host_sni` uses the endpoint's configured `hostname`. When
`auto_sni_san_validation` is enabled, the upstream certificate is checked
against the SNI name and a trusted CA or system root certificate source is
required. Automatic SNI validation uses that name for SAN matching.

Upstream validation contexts also support `verify_certificate_hash`,
`verify_certificate_spki`, the legacy `match_subject_alt_names` list, and typed
`match_typed_subject_alt_names` entries for `EMAIL`, `DNS`, `URI`,
`IP_ADDRESS`, and `OTHER_NAME`. Typed matchers select both a SAN type and an
Envoy string matcher. `OTHER_NAME` matchers include the SAN's dotted OID.
Matcher lists use any-match semantics, and typed entries take precedence when
both SAN fields are configured. Pair SAN matchers with a trusted CA or system
root source to validate the server's certificate chain alongside its identity.
These checks apply to upstream HTTP/1, HTTP/2, TCP, and TLS health-check
connections, including validation contexts delivered through SDS.

## Upstream PROXY protocol

Wrap an upstream raw or TLS transport socket with Envoy's upstream PROXY
protocol transport. Version 1 uses a text header, and version 2 uses the binary
format:

```yaml
transport_socket:
  name: envoy.transport_sockets.upstream_proxy_protocol
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport
    config:
      version: V2
    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        sni: service.internal.example
        common_tls_context:
          validation_context:
            trusted_ca:
              filename: ./certs/upstream-ca.pem
          alpn_protocols: [h2]
```

HTTP/1 and HTTP/2 requests carry the downstream connection's address tuple in
the upstream header. HTTP/1 sockets and HTTP/2 sessions are pooled by that
tuple, so a request keeps the address identity associated with its downstream
connection. TCP proxy connections use the downstream socket tuple. Active
HTTP/1, HTTP/2, and TCP health checks and out-of-band ORCA reporting use the
same cluster transport. When the downstream address tuple is absent,
version 1 uses its upstream socket addresses and version 2 sends a LOCAL
header. The PROXY header is written before the upstream TLS handshake.

## gRPC streams

HTTP/2 gRPC requests are routed as ordinary HTTP streams. Their gRPC-framed
request and response bodies pass through unchanged. The HTTP/2 request includes
`te: trailers`, and upstream response trailers such as `grpc-status` and
`grpc-message` are forwarded to the downstream stream.

The same upstream HTTP/2 transport can serve HTTP/1.1 downstream requests. For
gRPC clients, use HTTP/2 on the downstream listener as well.

## References

- [HTTP upstream protocol options](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/upstreams/http/v3/http_protocol_options.proto)
- [HTTP/2 protocol options](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/core/v3/protocol.proto)
- [Upstream TLS context](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/transport_sockets/tls/v3/tls.proto)
- [Upstream PROXY protocol transport](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/transport_sockets/proxy_protocol/v3/upstream_proxy_protocol.proto)
