# HTTP/2 downstream listeners

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

The HTTP connection manager can serve HTTP/2 requests over downstream TLS or
cleartext prior knowledge. `codec_type: AUTO` negotiates HTTP/2 through TLS ALPN
and retains HTTP/1.1 fallback. On plaintext listeners, `AUTO` selects HTTP/2
from its connection preface and serves HTTP/1.1 requests through the HTTP/1
codec. `codec_type: HTTP2` selects HTTP/2 directly, while `codec_type: HTTP1`
keeps an HTTP/1.1 listener. When omitted, `codec_type` defaults to `AUTO`.

Use these TLS ALPN protocols to advertise both HTTP codecs explicitly:

```yaml
alpn_protocols:
  - h2
  - http/1.1
```

For TLS listeners using `AUTO` or `HTTP2`, an omitted ALPN list uses the codec
server defaults. Cleartext HTTP/2 clients use the standard prior-knowledge
connection preface.

## HTTP/2 protocol settings

The HTTP/2 downstream codec applies these settings. The defaults follow Envoy
v1.40.2.

| Envoy field | Default | Runtime behavior |
| --- | ---: | --- |
| `hpack_table_size` | 4096 bytes | Advertised HPACK dynamic-table limit |
| `max_concurrent_streams` | 1024 | Advertised concurrent-stream limit |
| `initial_stream_window_size` | 16 MiB | Stream-level receive flow-control window |
| `initial_connection_window_size` | 24 MiB | Connection-level receive flow-control window |

For example, the HTTP connection manager can set an application-specific stream
limit and flow-control windows:

```yaml
codec_type: AUTO
http2_protocol_options:
  max_concurrent_streams: 256
  initial_stream_window_size: 2097152
  initial_connection_window_size: 4194304
```

The downstream HTTP/2 server maps `:authority` to the HTTP `Host` header before
forwarding requests to static HTTP/1.1 upstream clusters. Routing continues to
use the request method, authority, path, and regular headers.

## Filter-chain selection

The TLS inspector can select a chain using the client's offered `h2` or
`http/1.1` protocol. Configure matching ALPN criteria when multiple chains
serve different HTTP codecs.

See [listener filter-chain matching](filter-chain-matching.md) and
[downstream TLS listeners](tls-listeners.md) for listener setup.
