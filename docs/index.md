# Guides

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Configure the proxy by following the request path from listeners through filters and clusters.

## Start here

- [Library use](library.md) · Start the proxy and update its configuration.
- [Admin interface](admin.md) · Configure readiness, server information, configuration dumps, and statistics.
- [Capabilities](capabilities.md) · Review supported behavior.
- [Architecture](architecture.md) · Understand runtime boundaries and configuration updates.
- [Listener filter-chain matching](filter-chain-matching.md) · Select chains by connection properties.

## HTTP routing

- [Configure a route](routing.md) · Add a direct response and forward requests to an upstream.
- [HTTP filters](http-filters.md) · Configure authentication, request processing,
  buffering, and mutations.
- [HTTP access logging](access-logging.md) · Write formatted request records to
  local files.
- [HTTP tracing](tracing.md) · Export sampled spans over OTLP gRPC, Zipkin, Datadog, and AWS X-Ray.
- [CORS](cors.md) · Set origin and preflight policies.
- [URI-template rewrites](uri-template-rewrites.md) · Match paths and reuse captured values.
- [HTTP retries](retries.md) · Configure retry conditions and backoff.
- [Request mirroring](mirroring.md) · Copy requests to shadow clusters.

## Connections and clusters

- [Upstream clusters](clusters.md) · Configure static, DNS, EDS, ORIGINAL_DST, and aggregate clusters with priority-aware failover.
- [HTTP/2 listeners](http2-listeners.md) · Configure downstream codecs and flow control.
- [HTTP/2 CONNECT and upgrades](http2-connect.md) · Configure bidirectional streams.
- [Downstream TLS](tls-listeners.md) · Configure listener certificates and ALPN.
- [PROXY protocol](proxy-protocol.md) · Restore listener addresses and format or forward selected v2 TLVs upstream.
- [HTTP/2 upstream clusters](upstream-http2.md) · Configure upstream sessions and TLS.
- [UDP proxy](udp-proxy.md) · Configure UDP listeners, session routing and authorization, load balancing, statistics, and file access logs.

## Dynamic discovery

- [Cluster, listener, route, virtual-host, endpoint, and secret discovery with xDS](xds.md) · Deliver CDS clusters, LDS listeners, RDS route tables, on-demand VHDS virtual hosts, EDS assignments, and TLS secrets over ADS.
