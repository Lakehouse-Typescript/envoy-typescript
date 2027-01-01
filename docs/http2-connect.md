# HTTP/2 CONNECT and upgrades

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

The HTTP/2 listener supports RFC 8441 extended CONNECT when
`http2_protocol_options.allow_connect` is enabled. Configure upgrade types on
the HTTP connection manager or route to select the protocols that can be
forwarded.

Each HCM upgrade type can define an ordered HTTP filter chain for its handshake.
An empty list uses the default chain. The same chain selection applies to
HTTP/1 upgrades and CONNECT requests. See [HTTP filters](http-filters.md#upgrade-specific-filter-chains)
for a filter-chain example.

```yaml
codec_type: HTTP2
http2_protocol_options:
  allow_connect: true
upgrade_configs:
- upgrade_type: websocket
```

Classic CONNECT routes use `connect_matcher` with the `CONNECT` upgrade type.
HTTP/1.1 upgrades, extended CONNECT requests, and classic CONNECT streams can
route to static HTTP/1.1 and HTTP/2 clusters. Route-level upgrade settings
selectively enable or disable a protocol for a route.

For HTTP/2 upstream clusters, the protocol options can enable extended CONNECT
on the upstream connection as well.

```yaml
http2_protocol_options:
  allow_connect: true
```

Once the upstream accepts the handshake, request and response bytes flow as a
bidirectional stream. Route path rewrites, host rewrites, header mutations, CORS
response handling, and configured connection timeouts remain in effect.
