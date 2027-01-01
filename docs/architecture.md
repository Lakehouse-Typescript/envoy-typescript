# Architecture

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

The proxy follows Envoy's listener, filter, route, and cluster model. A bootstrap
configuration creates listeners and clusters. A listener accepts downstream
traffic and runs its configured filter chain. HTTP connection management
selects a virtual host and route, then dispatches the request through a cluster
to an upstream endpoint or produces a configured redirect or direct response.
The connection manager also prepares forwarded and request-ID headers before
route matching, applies safe regular expressions and path rewrites, and applies
response server-header behavior when encoding a reply.

## Runtime boundaries

- Bootstrap parsing converts YAML or JSON into a validated runtime configuration.
- Listener management owns bound sockets and their protocol handlers.
- Network filters process connection streams, including the TCP proxy filter.
- HTTP filters process request and response streams inside HTTP connection management.
- Route selection maps request properties to a direct response or an upstream cluster.
- Cluster management selects endpoints and owns upstream connection resources.
- Configuration generations prepare replacement cluster resources before routes and clusters are published together.

The runtime uses Node.js networking primitives and TypeScript component
interfaces. These boundaries keep configuration, protocol handling, routing,
and endpoint selection independently testable as compatibility expands.

## Request flow

For HTTP traffic, the runtime accepts a downstream request, selects a virtual
host from its authority, and matches routes in configuration order. Configured
decoder filters then run in order before the router returns a direct response
or redirect, or forwards the request to a selected cluster endpoint. Response
filters run in reverse order before headers return to the downstream connection.

For TCP traffic, a listener selects the configured TCP proxy filter, opens a
connection to the selected cluster endpoint, and pipes both byte streams until
either side closes.

## Live configuration updates

`EnvoyProxy.updateConfig` accepts the normalized configuration shape used by
the constructor. It stages replacement cluster runtimes and upstream TLS
resources before publishing the updated route and cluster generation. Requests
already using a cluster retain its resources through completion, while new
requests resolve routes and clusters from the published generation. Bound
listener addresses and transport settings remain active throughout the update.
