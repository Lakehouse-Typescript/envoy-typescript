# Upstream contract

The compatibility baseline is Envoy v1.40.2. This release provides the
versioned behavior and API surface used to guide the implementation.

## Primary references

- [Envoy v1.40.2 release](https://github.com/envoyproxy/envoy/releases/tag/v1.40.2)
- [Envoy v1.40.2 API definitions](https://github.com/envoyproxy/envoy/tree/v1.40.2/api)
- [Filter-chain match API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/listener/v3/listener_components.proto)
- [Filter-chain selection implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/common/listener_manager/filter_chain_manager_impl.cc)
- [TLS inspector API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/filters/listener/tls_inspector/v3/tls_inspector.proto)
- [TLS inspector implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/extensions/filters/listener/tls_inspector/tls_inspector.cc)
- [HTTP connection manager API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto)
- [HTTP header manipulation and dynamic values](https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_conn_man/headers)
- [Substitution formatter operators](https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/advanced/substitution_formatter)
- [HTTP/2 protocol options API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/config/core/v3/protocol.proto)
- [HTTP upstream protocol options API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/upstreams/http/v3/http_protocol_options.proto)
- [Override Host load-balancing policy API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/load_balancing_policies/override_host/v3/override_host.proto)
- [Override Host load-balancing implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/extensions/load_balancing_policies/override_host/load_balancer.cc)
- [Upstream TLS context API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/transport_sockets/tls/v3/tls.proto)
- [TLS validation context API](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/transport_sockets/tls/v3/common.proto)
- [HTTP/2 codec implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/common/http/http2/codec_impl.cc)
- [Upstream HTTP/2 connection pool implementation](https://github.com/envoyproxy/envoy/tree/v1.40.2/source/common/http/http2)
- [HTTP connection manager implementation](https://github.com/envoyproxy/envoy/blob/v1.40.2/source/common/http/conn_manager_impl.cc)
- [Envoy data-plane API overview](https://github.com/envoyproxy/data-plane-api/blob/main/README.md)
- [Envoy configuration overview](https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/overview/overview)
- [Envoy architecture overview](https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/intro/intro)
- [xDS protocol overview](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-docs/xds_protocol)

The API definitions describe the configuration and discovery contracts. Envoy's
v1.40.2 implementation is the behavioral reference for request processing,
protocol handling, defaults, and edge cases.

The tagged API tree is included in
[`upstream/envoy-v1.40.2/api`](upstream/envoy-v1.40.2/api). Its source revision
and license are recorded in that directory's [README](upstream/envoy-v1.40.2/README.md).
