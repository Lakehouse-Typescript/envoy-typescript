export function httpBootstrap(upstreamPort, listenerPort = 0) {
  return {
    static_resources: {
      listeners: [
        {
          name: 'http_listener',
          address: { socket_address: { address: '127.0.0.1', port_value: listenerPort } },
          filter_chains: [
            {
              filters: [
                {
                  name: 'envoy.filters.network.http_connection_manager',
                  typed_config: {
                    '@type': 'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
                    stat_prefix: 'ingress',
                    codec_type: 'HTTP1',
                    route_config: {
                      name: 'local_routes',
                      virtual_hosts: [
                        {
                          name: 'api',
                          domains: ['api.example.test'],
                          routes: [
                            { match: { path: '/health' }, direct_response: { status: 204 } },
                            {
                              match: {
                                prefix: '/api',
                                headers: [{ name: ':method', string_match: { exact: 'POST' } }],
                                query_parameters: [{ name: 'limit', string_match: { exact: '2' } }],
                              },
                              route: {
                                cluster: 'backend',
                                timeout: '3s',
                                prefix_rewrite: '/service',
                                host_rewrite_literal: 'upstream.example.test',
                              },
                            },
                            { match: { path_separated_prefix: '/v1' }, direct_response: { status: 202 } },
                          ],
                        },
                      ],
                    },
                    http_filters: [
                      {
                        name: 'envoy.filters.http.router',
                        typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router' },
                      },
                    ],
                  },
                },
              ],
            },
          ],
        },
      ],
      clusters: [
        {
          name: 'backend',
          type: 'STATIC',
          connect_timeout: '5s',
          lb_policy: 'ROUND_ROBIN',
          load_assignment: {
            cluster_name: 'backend',
            endpoints: [
              {
                lb_endpoints: [
                  {
                    endpoint: {
                      address: { socket_address: { address: '127.0.0.1', port_value: upstreamPort } },
                    },
                  },
                ],
              },
            ],
          },
        },
      ],
    },
  };
}

export function tcpBootstrap(upstreamPort, listenerPort = 0) {
  return {
    static_resources: {
      listeners: [
        {
          name: 'tcp_listener',
          address: { socket_address: { address: '127.0.0.1', port_value: listenerPort } },
          filter_chains: [
            {
              filters: [
                {
                  name: 'envoy.filters.network.tcp_proxy',
                  typed_config: {
                    '@type': 'type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy',
                    stat_prefix: 'tcp',
                    cluster: 'backend',
                  },
                },
              ],
            },
          ],
        },
      ],
      clusters: [
        {
          name: 'backend',
          type: 'STATIC',
          connect_timeout: '5s',
          load_assignment: {
            cluster_name: 'backend',
            endpoints: [
              {
                lb_endpoints: [
                  {
                    endpoint: {
                      address: { socket_address: { address: '127.0.0.1', port_value: upstreamPort } },
                    },
                  },
                ],
              },
            ],
          },
        },
      ],
    },
  };
}
