# Listener filter-chain matching

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Listeners can select among multiple static filter chains using Envoy's
`FilterChainMatch` criteria. A listener can also define a `default_filter_chain`
to serve remaining connections.

## Match criteria

The proxy evaluates criteria in Envoy's selection order:

1. Destination port
2. Destination IP prefix
3. Server name (SNI)
4. Transport protocol
5. Application protocol (ALPN)
6. Direct source IP prefix
7. Source type
8. Source IP prefix
9. Source port

At each stage, an exact value takes precedence over an unconfigured value.
CIDR matching prefers the longest matching prefix. Exact server names take
precedence over wildcard names, and the most-specific wildcard match is chosen.
ALPN criteria match protocols offered by the client.

The TLS inspector listener filter provides SNI, transport-protocol, and ALPN
information to the selection process. It can also be configured with the
listener filter timeout and ClientHello size settings.

## Listener structure

Filter chains within a listener use one network-filter type, either the HTTP
connection manager or the TCP proxy. HTTP connection managers use HTTP/1.1 or
HTTP/2 codecs. Filter chains also share one transport
security mode, either plaintext or downstream TLS. Each chain can define its
own match criteria and TLS credentials.

Place these fields on the listener and its filter-chain entry respectively.

```yaml
listener_filters:
  - name: envoy.filters.listener.tls_inspector
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector
```

```yaml
filter_chain_match:
  server_names: [api.example.test]
  transport_protocol: tls
  application_protocols: [http/1.1]
```

When the listener filter chain contains SNI, transport-protocol, or ALPN
criteria, include the TLS inspector on the listener. Define criteria so each
matching connection resolves to one configured chain. Use the default chain to
serve remaining connections.

For complete downstream TLS transport-socket settings, see
[Downstream TLS listeners](tls-listeners.md).
