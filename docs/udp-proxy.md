# UDP proxy

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

[Configure a listener](#configure-a-listener) · [Session routing](#session-routing) · [HTTP capsule filters and tunneling](#http-capsule-filters-and-tunneling) · [UDP session authorization](#udp-session-authorization) · [UDP Dynamic Forward Proxy](#udp-dynamic-forward-proxy) · [UDP session-filter discovery](#udp-session-filter-discovery) · [Original source address](#original-source-address) · [File access logging](#file-access-logging) · [Circuit breakers and statistics](#circuit-breakers-and-statistics)

UDP listeners forward datagrams to a configured upstream cluster. The proxy keeps a session for each downstream remote address and port within the listener socket, so upstream replies return to the client that created the session.

## Configure a listener

This example listens on UDP port `1234` and forwards datagrams to a static UDP service on port `1235`.

```yaml
static_resources:
  listeners:
    - name: udp_listener
      address:
        socket_address:
          protocol: UDP
          address: 127.0.0.1
          port_value: 1234
      udp_listener_config:
        downstream_socket_config:
          max_rx_datagram_size: 9000
      listener_filters:
        - name: envoy.filters.udp_listener.udp_proxy
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig
            stat_prefix: service
            cluster: service_udp
            idle_timeout: 60s
            upstream_socket_config:
              max_rx_datagram_size: 9000
  clusters:
    - name: service_udp
      type: STATIC
      connect_timeout: 1s
      lb_policy: ROUND_ROBIN
      load_assignment:
        cluster_name: service_udp
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: 127.0.0.1
                      port_value: 1235
```

The UDP proxy filter uses the type URL `type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig`. Its `stat_prefix` is required. Select a single upstream with `cluster` or choose a cluster with `matcher`.

Use socket-address endpoints for the upstream UDP service. Set the downstream and upstream `max_rx_datagram_size` values for the largest datagrams the listener and service should receive. Each value defaults to 1500 bytes.

## Session routing

The default idle timeout is one minute. Downstream datagrams refresh the session, as do successful upstream sends and upstream replies. When the timeout elapses, the proxy releases the session’s upstream sockets and a later datagram starts a fresh upstream flow.

With the default setting, the load balancer selects an upstream host when a session starts and keeps that host for later datagrams in the session. Set `use_per_packet_load_balancing: true` to select a host for each datagram.

`hash_policies` accepts one source-IP policy or one constant-key policy. These policies provide the hash input for `RING_HASH` and `MAGLEV` clusters. A constant key can place related UDP flows on the same hash-selected host.

Matcher routing evaluates each new UDP session using network inputs. Matcher lists support ordered predicates and logical combinations, and matcher trees support exact and longest-prefix lookups. Nested matchers can combine these structures. Route actions select the upstream cluster for the session, while `on_no_match` supplies a fallback route. Destination-IP matching uses the bound listener address, and destination-port matching uses the runtime bound port.

This example routes local clients by source port and uses a default cluster for other source IPs or ports.

```yaml
matcher:
  matcher_list:
    matchers:
      - predicate:
          single_predicate:
            input:
              name: envoy.matching.inputs.source_ip
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput
            value_match:
              exact: 127.0.0.1
        on_match:
          matcher:
            matcher_tree:
              input:
                name: envoy.matching.inputs.source_port
                typed_config:
                  "@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourcePortInput
              exact_match_map:
                map:
                  "5353":
                    action:
                      name: route
                      typed_config:
                        "@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route
                        cluster: dns_service
            on_no_match:
              action:
                name: route
                typed_config:
                  "@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route
                  cluster: default_service
  on_no_match:
    action:
      name: route
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route
        cluster: default_service
```

Runtime network inputs include source and destination IP and port, direct source IP, source type, and transport protocol. UDP matcher actions use the `envoy.extensions.filters.udp.udp_proxy.v3.Route` type URL.

## HTTP capsule filters and tunneling

The static `envoy.filters.udp.session.http_capsule` filter encodes downstream UDP datagrams as HTTP Datagram capsules and decodes upstream capsules back into UDP datagrams. Session filters run in their configured order for each UDP session.

Configure `tunneling_config` to send UDP sessions through an HTTP/2 proxy using the CONNECT-UDP protocol. The selected upstream cluster uses HTTP/2, and each UDP session receives its own extended CONNECT stream on the shared upstream HTTP/2 connection.

Tunnel request headers support Envoy's CEL, file-content, query-free request-header, metadata, and generic-secret formatter extensions. Use `%CEL(expression)%` or `%TYPED_CEL(expression)%` for source and destination addresses, connection state, metadata, and filter state. The CEL runtime provides standard expressions and string predicates, while string conversion, concatenation, and additional string functions can be enabled in `cel_config`. Use `%FILE_CONTENT(path)%`, `%REQ_WITHOUT_QUERY(header?fallback)%`, `%METADATA(...)%`, or `%SECRET(name)%` for the other formatter extensions. A configured file is loaded during startup and refreshed asynchronously as each tunnel opens, so updates are reflected in subsequent UDP sessions. Each session uses the latest successful read, including during a file refresh error. Generic secrets can come from static bootstrap secrets or rotate through ADS/SDS.

```yaml
session_filters:
  - name: envoy.filters.udp.session.http_capsule
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.http_capsule.v3.FilterConfig
tunneling_config:
  proxy_host: masque.example.test
  proxy_port: 8443
  target_host: dns.example.test
  default_target_port: 53
  retry_options:
    max_connect_attempts: 3
    backoff_options:
      base_interval: 0.1s
      max_interval: 1s
  buffer_options:
    max_buffered_datagrams: 512
    max_buffered_bytes: 65536
  formatters:
    - name: envoy.formatter.cel
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.formatter.cel.v3.Cel
        cel_config:
          enable_string_conversion: true
          enable_string_concat: true
          enable_string_functions: true
    - name: envoy.formatter.file_content
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.formatter.file_content.v3.FileContent
    - name: envoy.formatter.req_without_query
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery
    - name: envoy.formatter.generic_secret
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.formatter.generic_secret.v3.GenericSecret
        secret_configs:
          workload-token:
            name: workload-token
            sds_config:
              ads: {}
  headers_to_add:
    - header:
        key: x-downstream-address
        value: '%DOWNSTREAM_REMOTE_ADDRESS%'
    - header:
        key: x-session-address
        value: '%CEL(source.address + ":" + string(source.port))%'
    - header:
        key: x-request-path
        value: '%REQ_WITHOUT_QUERY(:path)%'
    - header:
        key: x-workload-token
        value: '%SECRET(workload-token)%'
access_log_options:
  flush_access_log_on_tunnel_connected: true
```

For a static generic secret, set `secret_configs.<lookup>.name` to a
`static_resources.secrets[].name` value with a `generic_secret.secret` data source.
An ADS-backed `sds_config` enables secret rotation for new UDP tunnel sessions.

Enable HTTP/2 on the selected cluster with the common HTTP protocol extension.

```yaml
typed_extension_protocol_options:
  envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
    "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
    explicit_http_config:
      http2_protocol_options:
        allow_connect: true
```

Tunnel request headers support the built-in formatter operators. `proxy_host` sets the proxy authority, while `target_host` and `default_target_port` form the CONNECT-UDP target path. `buffer_options` enables bounded buffering during connection setup and HTTP/2 backpressure. Its defaults are 1024 datagrams and 16 KiB when the block is present. `use_post: true` selects POST tunneling and defaults `post_path` to `/`.

Set `propagate_response_headers` or `propagate_response_trailers` to expose the upstream response maps to the session filter chain. The filter-state keys are `envoy.udp_proxy.propagate_response_headers` and `envoy.udp_proxy.propagate_response_trailers`.

The HTTP capsule filter can also be used with a UDP datagram upstream when capsule framing is useful for that service.

Session identity uses the remote address family, IP address, and port within a listener socket. For a wildcard listener, the listener socket is the local-address scope used for session identity.

## UDP session authorization

Use the UDP session external-authorization filter to check a new UDP session with an Envoy gRPC authorization service. The filter sends the source and destination peer addresses in an `Authorization.Check` request. Its cluster must use HTTP/2.

```yaml
session_filters:
  - name: envoy.filters.udp.session.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig
      stat_prefix: dns_policy
      grpc_service:
        envoy_grpc:
          cluster_name: authz
          authority: authz.example.test
        timeout: 500ms
        initial_metadata:
          - key: x-auth-source
            value: udp-proxy
      failure_mode_allow: false
      buffer_options:
        max_buffered_datagrams: 512
        max_buffered_bytes: 65536
```

Add an `authz` cluster with `http2_protocol_options` and the authorization service endpoint. When the service allows a session, buffered datagrams are replayed in order. A denied check closes the session. Set `failure_mode_allow: true` to forward traffic after an authorization service error.

`buffer_options` keeps datagrams received while a check is pending. Its limits apply to each session. The default behavior discards datagrams received during the check. Each configured authorization filter runs in order before the session forwards traffic. The filter records `total`, `active`, `ok`, `denied`, `error`, `failure_mode_allowed`, and `buffer_overflow` counters under `udp.session.ext_authz.<stat_prefix>`.

## UDP Dynamic Forward Proxy

Dynamic Forward Proxy routes UDP sessions to a host and port in filter state.
The `envoy.filters.udp.session.dynamic_forward_proxy` filter reads the string
`envoy.upstream.dynamic_host` and the uint32 `envoy.upstream.dynamic_port`
values. Place a filter-state producer before it in the session-filter chain.
The included `envoy.typescript.filters.udp.session.set_filter_state` extension
sets constant string and uint32 values when a session starts.

Configure the same named `dns_cache_config` on the DFP filter and cluster. This
shares DNS results and applies one cache policy to the filter and upstream
cluster.

```yaml
session_filters:
  - name: envoy.typescript.filters.udp.session.set_filter_state
    typed_config:
      "@type": type.googleapis.com/envoy.typescript.extensions.filters.udp.session.set_filter_state.v1.Config
      values:
        - key: envoy.upstream.dynamic_host
          string_value: service.example.test
        - key: envoy.upstream.dynamic_port
          uint32_value: 9000
  - name: envoy.filters.udp.session.dynamic_forward_proxy
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.dynamic_forward_proxy.v3.FilterConfig
      stat_prefix: service
      dns_cache_config:
        name: udp_service_cache
        dns_lookup_family: V4_PREFERRED
        dns_refresh_rate: 60s
        dns_min_refresh_rate: 5s
        host_ttl: 5m
        max_hosts: { value: 1024 }
      buffer_options:
        max_buffered_datagrams: { value: 1024 }
        max_buffered_bytes: { value: 16384 }
clusters:
  - name: dynamic_udp
    lb_policy: CLUSTER_PROVIDED
    cluster_type:
      name: envoy.clusters.dynamic_forward_proxy
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig
        dns_cache_config:
          name: udp_service_cache
          dns_lookup_family: V4_PREFERRED
          dns_refresh_rate: 60s
          dns_min_refresh_rate: 5s
          host_ttl: 5m
          max_hosts: { value: 1024 }
```

Set the UDP listener `cluster` or matcher route to `dynamic_udp`. A DNS cache
lookup follows `dns_lookup_family`, `dns_refresh_rate`, `dns_min_refresh_rate`,
`host_ttl`, `max_hosts`, `dns_query_timeout`, and the pending-request circuit
breaker. The system resolver provides the address list. `AUTO` follows system
resolver ordering, while family-specific settings select matching addresses.
The proxy selects resolved addresses across new sessions and keeps an
established session on its selected target.

`buffer_options` retains datagrams while a new DNS lookup is pending. When the
block is present, its defaults are 1024 datagrams and 16 KiB per session. The
`buffer_overflow` counter is available under
`udp.session.dynamic_forward_proxy.<stat_prefix>`.

## UDP session-filter discovery

HTTP capsule, external authorization, and Dynamic Forward Proxy session filters
can receive their filter configuration through ECDS on the bootstrap ADS
stream. The filter `name` is the ECDS resource name, and `type_urls` lists the
filter configuration type.

```yaml
session_filters:
  - name: envoy.filters.udp.session.ext_authz
    config_discovery:
      config_source:
        ads: {}
        resource_api_version: V3
        initial_fetch_timeout: 15s
      default_config:
        "@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig
        stat_prefix: dns_policy
        grpc_service:
          envoy_grpc:
            cluster_name: authz
          timeout: 500ms
        buffer_options: {}
      apply_default_config_without_warming: true
      type_urls:
        - type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.session.ext_authz.v3.FilterConfig
```

`default_config` supplies the initial filter behavior after an unsuccessful
initial delivery or timeout. Setting
`apply_default_config_without_warming: true` makes it available immediately
while the ECDS response is pending. SotW and Delta ADS updates are supported.
A delivered configuration applies to newly created UDP sessions, and existing
sessions keep their filter chain configuration.

## Original source address

Set `use_original_src_ip: true` to preserve the downstream source IP on
upstream datagrams.

```yaml
use_original_src_ip: true
```

This setting uses Linux transparent UDP sockets and requires `CAP_NET_ADMIN` for
the proxy process. The upstream source port is ephemeral, and each datagram uses
the downstream peer IP as its source address. Configure return-path routing so
upstream replies to the preserved address reach the proxy.

## File access logging

The UDP proxy writes one final access log for each session when its idle timeout
expires or the listener closes. Configure one or more file access logs with text
or JSON formats. Common values include the session start time and duration, the
downstream remote and local addresses, the number of bytes received from the
client, the number of bytes sent to the client, the selected cluster, and the
selected upstream host.

```yaml
access_log:
  - name: envoy.access_loggers.file
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
      path: /var/log/envoy/udp-sessions.log
      log_format:
        text_format_source:
          inline_string: '%START_TIME% %DOWNSTREAM_REMOTE_ADDRESS% %UPSTREAM_CLUSTER% %UPSTREAM_HOST% received=%BYTES_RECEIVED% sent=%BYTES_SENT% duration_ms=%DURATION%\n'
```

Set `access_log_options.access_log_flush_interval` to add periodic records for
long-lived sessions. Each record reports byte totals accumulated since the
session began, and the session receives a final record when it closes.

```yaml
access_log_options:
  access_log_flush_interval: 10s
```

Text and JSON formats use the configured access-log formatter values. JSON
format values are rendered as strings.

## Circuit breakers and statistics

UDP upstream sessions use the cluster’s `circuit_breakers.thresholds[].max_connections` limit. Per-host connection limits also apply. Idle expiry releases capacity for later sessions.

The proxy emits downstream counters under `udp.<stat_prefix>`, including `downstream_sess_rx_datagrams`, `downstream_sess_rx_bytes`, `downstream_sess_tx_datagrams`, `downstream_sess_tx_bytes`, `downstream_sess_no_route`, `downstream_sess_total`, and `idle_timeout`. The `downstream_sess_active` gauge reports current listener sessions.

Cluster counters include `upstream_cx_overflow`, `upstream_cx_none_healthy`, `upstream_cx_rx_bytes_total`, and `upstream_cx_tx_bytes_total`. UDP session counters under `cluster.<cluster_name>.udp` include `sess_rx_datagrams`, `sess_rx_datagrams_dropped`, `sess_rx_errors`, `sess_tx_datagrams`, and `sess_tx_errors`.
