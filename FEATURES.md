# Envoy TypeScript features

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Guide](GUIDE.md)

## Route requests

- Match HTTP requests by path and authority, apply filters and forward traffic over HTTP/1.1 or HTTP/2.
- Proxy TCP connections and carry gRPC streams over HTTP/2.

## Manage upstreams

- Configure static or DNS-discovered endpoints and order failover across clusters.
- Schedule health checks and inspect the proxy through its administration interface.

## Load configuration

- Inspect the bootstrap configuration before opening listeners.
- Receive listener, route, cluster and endpoint updates through gRPC discovery streams.

[Inspect a bootstrap before starting the proxy](GUIDE.md#inspect-a-bootstrap-before-starting-the-proxy) · [Cluster guide](docs/clusters.md) · [Admin interface](docs/admin.md)
