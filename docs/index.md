# Guides

Configure the proxy by following the request path from listeners through filters and clusters.

## Start here

- [Library use](library.md) — Start the proxy and update its configuration.
- [Admin interface](admin.md) — Configure readiness, server information, configuration dumps, and statistics.
- [Capabilities](capabilities.md) — Review supported behavior.
- [Architecture](architecture.md) — Understand runtime boundaries and configuration updates.
- [Listener filter-chain matching](filter-chain-matching.md) — Select chains by connection properties.

## HTTP routing

- [Configure a route](routing.md) — Add a direct response and forward requests to an upstream.
- [HTTP filters](http-filters.md) — Configure request processing, buffering,
  and mutations.
- [CORS](cors.md) — Set origin and preflight policies.
- [URI-template rewrites](uri-template-rewrites.md) — Match paths and reuse captured values.
- [HTTP retries](retries.md) — Configure retry conditions and backoff.
- [Request mirroring](mirroring.md) — Copy requests to shadow clusters.

## Connections and clusters

- [Upstream clusters](clusters.md) — Configure static, DNS, EDS, ORIGINAL_DST, and aggregate clusters with priority-aware failover.
- [HTTP/2 listeners](http2-listeners.md) — Configure downstream codecs and flow control.
- [HTTP/2 CONNECT and upgrades](http2-connect.md) — Configure bidirectional streams.
- [Downstream TLS](tls-listeners.md) — Configure listener certificates and ALPN.
- [HTTP/2 upstream clusters](upstream-http2.md) — Configure upstream sessions and TLS.
- [UDP proxy](udp-proxy.md) — Configure UDP listeners, upstream sessions, load balancing, and statistics.

## Dynamic discovery

- [Cluster, listener, route, virtual-host, endpoint, and secret discovery with xDS](xds.md) — Deliver CDS clusters, LDS listeners, RDS route tables, on-demand VHDS virtual hosts, EDS assignments, and TLS secrets over ADS.
