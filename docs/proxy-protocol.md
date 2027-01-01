# PROXY protocol

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

PROXY protocol listeners restore the source and destination addresses supplied
by a trusted upstream proxy. The restored source and destination participate in
filter-chain matching, and TLS inspection receives the original client bytes
after the PROXY header is consumed.

Place the listener filter before the TLS inspector when a listener accepts TLS
traffic:

```yaml
listener_filters:
  - name: envoy.filters.listener.proxy_protocol
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol
      disallowed_versions: [V1]
      pass_through_tlvs:
        match_type: INCLUDE
        tlv_type: [224]
  - name: envoy.filters.listener.tls_inspector
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector
```

The listener accepts PROXY protocol v1 and v2 by default. Set
`allow_requests_without_proxy_protocol` to `true` to make the PROXY header optional
for incoming connections. `disallowed_versions` selects the
versions the listener processes. Listener `pass_through_tlvs` selects v2 TLVs
stored with the connection for upstream propagation.

## TCP proxy TLV merge

The TCP proxy filter can add its own v2 TLVs with `proxy_protocol_tlvs` and
select how they combine with TLVs stored by the listener filter:

```yaml
proxy_protocol_tlvs:
  - type: 224
    value: Y29ubmVjdGlvbi12YWx1ZQ==
  - type: 225
    format_string:
      text_format: "%DOWNSTREAM_REMOTE_ADDRESS%|%UPSTREAM_CLUSTER%|%UPSTREAM_HOST%"
proxy_protocol_tlv_merge_policy: OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD
```

`ADD_IF_ABSENT` keeps incoming TLVs when the listener stored PROXY state and
uses the configured entries when that state is absent. `OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD`
places configured entries first and retains incoming entries with other types.
`APPEND_IF_EXISTS_OR_ADD` preserves incoming entries followed by configured
entries, including repeated types.

## Upstream headers

Wrap a raw or TLS cluster transport socket to send a PROXY header upstream:

```yaml
transport_socket:
  name: envoy.transport_sockets.upstream_proxy_protocol
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport
    config:
      version: V2
      pass_through_tlvs:
        match_type: INCLUDE
        tlv_type: [224]
      added_tlvs:
        - type: 225
          value: Y2x1c3Rlci12YWx1ZQ==
        - type: 226
          format_string:
            json_format:
              cluster: "%UPSTREAM_CLUSTER%"
              host: "%UPSTREAM_HOST%"
    transport_socket:
      name: envoy.transport_sockets.raw_buffer
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer
```

Dynamic `format_string` entries use the existing substitution formatter and
write the rendered UTF-8 text into the TLV value. Text and JSON formats can
read request headers, metadata, filter state, addresses, byte counts, duration,
and selected upstream cluster and host values when those values are available
in the connection context.

Endpoint-level static TLVs use the
`envoy.transport_sockets.proxy_protocol` typed filter metadata namespace. An
endpoint TLV takes precedence over a cluster TLV and over a passed-through TLV
with the same type. Distinct types from each source appear together in the v2
header.

PROXY v1 carries address tuples. PROXY v2 carries address tuples and TLVs. The
header is written before an upstream TLS handshake, and HTTP/1 and HTTP/2 pools
include the emitted address and TLV values in their connection identity.

## References

- [Listener PROXY protocol filter](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/filters/listener/proxy_protocol/v3/proxy_protocol.proto)
- [Core PROXY protocol configuration](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/core/v3/proxy_protocol.proto)
- [Upstream PROXY protocol transport](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/transport_sockets/proxy_protocol/v3/upstream_proxy_protocol.proto)
