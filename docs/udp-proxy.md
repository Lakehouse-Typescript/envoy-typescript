# UDP proxy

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

Session identity uses the remote address family, IP address, and port within a listener socket. For a wildcard listener, the listener socket is the local-address scope used for session identity.

## Circuit breakers and statistics

UDP upstream sessions use the cluster’s `circuit_breakers.thresholds[].max_connections` limit. Per-host connection limits also apply. Idle expiry releases capacity for later sessions.

The proxy emits downstream counters under `udp.<stat_prefix>`, including `downstream_sess_rx_datagrams`, `downstream_sess_rx_bytes`, `downstream_sess_tx_datagrams`, `downstream_sess_tx_bytes`, `downstream_sess_no_route`, `downstream_sess_total`, and `idle_timeout`. The `downstream_sess_active` gauge reports current listener sessions.

Cluster counters include `upstream_cx_overflow`, `upstream_cx_none_healthy`, `upstream_cx_rx_bytes_total`, and `upstream_cx_tx_bytes_total`. UDP session counters under `cluster.<cluster_name>.udp` include `sess_rx_datagrams`, `sess_rx_datagrams_dropped`, `sess_rx_errors`, `sess_tx_datagrams`, and `sess_tx_errors`.
