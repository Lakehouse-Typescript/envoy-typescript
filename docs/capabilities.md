# Capabilities

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

- Static YAML and JSON bootstraps with multiple filter chains per listener,
  Envoy match precedence, optional default chains, and TLS inspection for SNI,
  transport protocol, and ALPN selection.
- HTTP/1.1 listeners with inline virtual hosts, exact and wildcard domains,
  authority- or header-selected hosts, ordered exact, prefix,
  path-separated-prefix, safe-regex, and URI-template path routing,
  exact/prefix/suffix/contains/presence/range/regex header matching,
  exact/prefix/suffix/contains/presence/regex query matching, direct responses,
  optional path-parameter-aware routing, whole-path, prefix, regex, and
  URI-template path rewrites, redirects, literal, header, path-regex, formatted,
  and upstream-host rewrites, and inherited request/response header mutations
  with request-aware path, query, protocol, route-name, response-status, and
  direct downstream socket-address formatters, plus dynamic, route, virtual-host,
  listener, filter-chain, cluster, and selected upstream-host metadata. Routes
  can match gRPC content types, and configured HTTP/1 upgrades and CONNECT routes can
  establish byte tunnels to static HTTP clusters.
- HTTP connection-manager scoped routes that derive ordered scope keys from
  indexed or key-value request-header extraction and select inline or xDS route
  configurations per request. SRDS supports State-of-the-World and Delta ADS,
  named RDS route configurations with eager or on-demand loading, Delta xdstp
  collection locators, and dynamic scoped-route config dumps.
- HTTP/2 downstream over TLS and cleartext prior knowledge with HTTP connection
  manager `AUTO` and `HTTP2` codecs, HTTP/1.1 fallback for `AUTO`, Envoy default
  HPACK and flow-control values, and configurable stream and connection windows.
  HTTP/2 requests route to HTTP/1.1 or HTTP/2 upstream clusters. HTTP/2
  extended CONNECT, classic CONNECT, WebSocket, and configured custom upgrades
  can bridge across HTTP/1.1 and HTTP/2 upstreams.
- HTTP/2 upstream sessions for static, DNS, EDS, and aggregate-selected child
  clusters, with endpoint-level connection reuse, concurrent-stream limits,
  gRPC-framed body forwarding, and response
  trailer forwarding.
- HTTP connection-manager access logging to local files with per-stream text
  and JSON records, request and response header formatting, path and query
  operators, protocol, response status, route name, start time, duration, and
  downstream socket addresses.
- HTTP request tracing with HCM sampling and runtime controls, W3C trace-context
  propagation, OpenTelemetry server spans exported through configured HTTP/2
  gRPC clusters, and Zipkin spans exported through configured HTTP JSON or
  protobuf collectors with B3 propagation, plus Datadog v0.4 MessagePack spans
  sent to configured Agent clusters with Datadog and W3C context propagation,
  plus AWS X-Ray segment documents sent to the configured daemon over UDP with
  local sampling rules and `x-amzn-trace-id` propagation.
- Upstream `max_requests_per_connection` for HTTP/1.1 sockets and HTTP/2
  sessions, configured through the legacy cluster field or common HTTP protocol
  options.
- HTTP connection manager behavior for forwarded headers, request IDs, `Via`
  headers, response `Server` headers, and local or upstream `100 Continue`
  handling, plus bootstrap service identity headers with `add_user_agent` and
  configured internal-address ranges for request classification and edge header
  sanitation. Original IP detection supports XFF hop and trusted-CIDR settings,
  along with custom-header detection and configured rejection status.
  External-address forwarding follows the trusted XFF hop settings.
  Inbound HTTP/1.1 and HTTP/2 requests enforce `max_request_headers_kb`
  and `common_http_protocol_options.max_headers_count`, defaulting to 60 KiB and
  100 headers. Unconfigured limits follow
  `envoy.reloadable_features.max_request_headers_size_kb` and
  `envoy.reloadable_features.max_request_headers_count`. Size overages receive
  HTTP 431, while count overages receive HTTP 431 for HTTP/1.1 and reset the
  HTTP/2 stream. `common_http_protocol_options.headers_with_underscores_action`
  supports `ALLOW`, `REJECT_REQUEST`, and `DROP_HEADER` for request headers and
  trailers across HTTP/1.1 and HTTP/2. Rejections return HTTP 400 for HTTP/1.1
  and reset the HTTP/2 stream. Dropped fields are removed before filter handling,
  and both actions report their HTTP connection-manager counters. Downstream
  `max_requests_per_connection` closes HTTP/1.1 keep-alive after the configured
  request count and sends HTTP/2 GOAWAY while allowing existing streams to finish.
  Listener replacement and proxy shutdown wait the configured HTTP/2
  `drain_timeout` grace period (five seconds by default), then send GOAWAY and
  close sessions gracefully. `drain_timeout_jitter` adds a per-session delay up
  to the configured percentage. The existing 30-second listener-close window
  bounds the time available for active streams to finish. Downstream
  `common_http_protocol_options.max_connection_duration` supports per-connection
  jitter, HTTP/1.1 safe draining, HTTP/2 GOAWAY, configured drain grace, and the
  `downstream_cx_max_duration_reached` counter.
  `common_http_protocol_options.idle_timeout` defaults to one hour, supports
  `0s` to disable the timeout, and closes HTTP/1.1 and HTTP/2 connections after
  they stay idle for the configured period. HTTP/2 uses GOAWAY
  and graceful session close, and expirations increment
  `downstream_cx_idle_timeout`.
  Request paths support RFC 3986 normalization, slash merging, and configurable
  escaped-slash handling before routing. Request authorities support trailing-dot
  cleanup and matching or any host-port stripping before
  filters and routing, with CONNECT port restoration for upstream requests.
  The HCM exposes request `:scheme` values to routing and filters, supports
  `scheme_header_transformation` overwrite and upstream-match modes, and keeps
  `x-forwarded-proto` aligned with downstream TLS unless a scheme is overwritten.
  HTTP/1 absolute-form targets use Envoy's default-enabled `allow_absolute_url`
  setting, with authority-based host routing, path and query matching, and
  validated URL schemes.
  HTTP stream idle timeouts default to five minutes, reset on request and
  response activity, and honor route-level `idle_timeout` overrides, including
  `0s` to disable the route timeout. Idle streams receive HTTP 408 during request
  decoding or HTTP 504 while a completed request awaits a response. Once a
  response has started, an idle stream closes. This applies to HTTP/1.1, HTTP/2,
  upgrades and CONNECT tunnels. The HCM `request_timeout` sets a fixed deadline
  across HTTP/1.1 and HTTP/2. It covers request body decoding filters and stays
  fixed as data arrives. It returns HTTP 408 during request receipt or HTTP 504
  after the complete request arrives.
  Route upstream response deadlines support `timeout`, gRPC `max_grpc_timeout`
  and `grpc_timeout_offset`, plus the overriding
  `x-envoy-upstream-rq-timeout-ms` header. Full-stream deadlines support the
  HCM `common_http_protocol_options.max_stream_duration`, route-level
  `max_stream_duration`, and gRPC deadline caps and offsets, including
  forwarding the effective `grpc-timeout` upstream.
  HTTP/1 filter chains support `request_headers_timeout` from the first header
  byte, with per-chain durations, HTTP 408 responses, and downstream timeout
  counters.
  Router responses include the upstream service-time header, with
  router-generated Envoy headers configurable through `suppress_envoy_headers`.
- Ordered HTTP filter chains for CORS, request/response header mutations, and
  query-parameter mutations. Header mutation actions follow their configured order
  across route-configuration, virtual-host, and route scopes. Response filters run
  in reverse filter order. The HTTP health-check filter supports header matching
  before route selection, local responses, pass-through response-status caching,
  per-cluster minimum healthy percentages, static endpoint health statuses, empty
  clusters, response headers, and health-check counters. Static endpoint statuses
  feed round-robin and least-request selection with separate healthy and degraded
  load, degraded spillover, and healthy-panic behavior. Static and EDS endpoint
  priorities feed priority-aware selection with Envoy's 1.4 overprovisioning and
  healthy-before-degraded load distribution. Clusters run active HTTP/1, HTTP/2,
  TCP, and gRPC health checks with thresholds, interval scheduling, payload
  matching, service identity, degraded responses, and health-aware endpoint
  selection.
- The gRPC-Web HTTP filter bridges binary and base64-text proto requests to
  gRPC upstreams, converts request headers, streams text decoding, and represents
  upstream gRPC trailers in the response body. Non-gRPC HTTP responses include
  mapped `grpc-status` and percent-encoded `grpc-message` metadata.
- The gRPC Stats HTTP filter records cluster-scoped gRPC and Connect message,
  status, and outcome counters, optional method-level metrics, optional
  per-request filter state, and an optional upstream request-time histogram.
- The gRPC HTTP/1 Bridge frames optional protobuf requests, removes configured
  query parameters from forwarded gRPC paths, promotes response trailer metadata
  to HTTP/1 response headers, maps nonzero gRPC status to HTTP 503, and enforces
  the listener's response buffering limit.
- The IP Tagging HTTP filter matches static IPv4 and IPv6 CIDR lists, classifies
  internal and external requests, sanitizes external default-tag header values,
  preserves trusted internal values, supports configured header actions, applies
  its runtime enablement flag, and exposes per-tag counters.
- The HTTP credential injector adds workload credentials from static or ADS
  generic SDS secrets, with configurable header names, prefixes, overwrite
  behavior, and fallback behavior for missing credentials.
- Static bootstrap and LDS updates decode HTTP filter configs for credential
  injection, gRPC-Web, IP Tagging, Set-Metadata, fault injection, and HTTP RBAC.
  RDS route updates decode RBAC per-route settings.
- HTTP external authorization calls cluster-backed HTTP or Envoy gRPC services.
  It supports request-header selection, request-body checks, context extensions,
  route metadata, failure-mode handling, response-header policies, removal of
  selected request headers, gRPC query-parameter updates and removals, route
  selection refresh after configured request-header and query mutations,
  per-route controls, and authorization outcome statistics.
- HTTP API Key Auth validates keys from request headers, query parameters, or
  cookies and forwards the associated client identity. It supports source
  precedence, credential and source overrides across route scopes, client
  allowlists, credential removal, xDS decoding, config-dump redaction, and
  allowed, unauthorized, and forbidden counters. Envoy v1.40.2 marks the API
  as work-in-progress.
- HTTP Basic Auth validates `{SHA}` htpasswd user data from inline, file, and
  environment-variable data sources. It supports custom credential and username
  headers, dynamic username metadata, `allow_missing`, request-URI challenge
  realms, success and denial counters, and weighted-cluster, route,
  virtual-host, route-configuration, and scoped-route user overrides.
- HTTP JWT AuthN verifies RSA, RSA-PSS, ECDSA, EdDSA, and HMAC JWTs against
  inline, file, environment-backed, or remote JWKS. Remote JWKS retrieval uses
  configured clusters, cache durations, retry policies, and asynchronous refresh.
  Verified JWTs can use a bounded provider-specific LRU cache with configurable
  entry and token-size limits.
  Providers can publish JOSE-header metadata and restrict subject claims with
  Envoy string matchers. Selected space-delimited string claims can be normalized
  to lists in payload metadata for route matching.
  The filter supports provider and
  audience requirements, route rules and named per-route requirements, header,
  query-parameter, and cookie extraction, expiration checks, verified-payload
  and JOSE-header dynamic metadata, verified claim headers, payload forwarding,
  source-token forwarding control, and success and denial counters.
- HTTP OAuth2 authorization-code flow with S256 PKCE, CSRF state validation,
  cluster-backed token exchange, URL-encoded, Basic, TLS client, and
  `PRIVATE_KEY_JWT` authentication, signed token cookies, refresh-token grants,
  OpenID Connect logout redirects, token forwarding, retry policies, host
  allowlists, cookie chunking, pass-through and failure matchers, route-scoped
  full replacements and disablement, xDS decoding, config-dump redaction, and
  filter statistics. Runtime migration settings support CBC-compatible writes,
  GCM writes, and legacy CBC reads.
- The HTTP CSRF filter checks the source origin on state-changing requests using
  the `Origin` header and `Referer` fallback. It supports Envoy string matchers
  for additional origins, runtime enforcement and shadow sampling, policy
  overrides through weighted-cluster, route, virtual-host, and route-configuration
  scopes, HTTP 403 responses, and origin outcome counters.
- The HTTP CDN Loop filter validates incoming CDN identifiers and parameters,
  appends the configured CDN identifier, and applies the configured occurrence
  limit with HTTP 400 and 502 local responses.
- The Header-to-Metadata HTTP filter extracts request and response header or
  cookie values into dynamic metadata. Rules support present and missing values,
  constants, regular-expression rewrites, string, number, and protobuf value
  types, base64 decoding, and header removal. The Set-Metadata HTTP filter adds
  configured namespace values with recursive object merging, array appending,
  typed Any values, and overwrite control. Untyped request metadata from both
  filters is available to dynamic metadata route matchers.
- The JSON-to-Metadata HTTP filter extracts nested values from request and
  response JSON bodies into dynamic metadata. It supports configurable content
  types, protobuf, string, and number conversions, fallback values, metadata
  preservation, and weighted-cluster, route, virtual-host, and route-configuration
  overrides. Request metadata is available to dynamic route matchers, and
  response metadata is available to response header filters.
- The Set-Filter-State HTTP filter writes ordered text- or JSON-formatted
  generic string values, supports typed JSON constants, empty-value handling,
  and route-cache refresh, and exposes state to later `FILTER_STATE` formatters
  and string route matchers.
- The HTTP RBAC filter evaluates ordered ALLOW, DENY, and LOG policy sets with
  nested request-header, path, address, port, SNI, TLS principal, and metadata
  matchers. Matcher inputs include request headers, connection values,
  certificate identities, and dynamic metadata. URI-template permissions,
  matcher lists and trees, shadow policy
  evaluation, `keep_matching` continuation, per-policy counters, and
  route-configuration, virtual-host, route, and weighted-cluster overrides are
  supported.
- Passive outlier detection for HTTP and TCP upstreams with consecutive 5xx,
  gateway-failure, and local-origin detection; interval-based success-rate and
  failure-percentage analysis; maximum ejection, recovery backoff, jitter, and
  degraded-host selection.
- HTTP request and response compression and decompression with the Envoy gzip
  compressor and decompressor filters. Both directions stream for HTTP/1.1 and
  HTTP/2, and decompressor settings include request advertisement, no-transform
  overrides, inflate-ratio limits, byte-total trailers, and direction counters.
  Compressor settings support route-configuration, virtual-host, route, and
  weighted-cluster scopes. Compressor and decompressor direction flags resolve
  layered runtime keys with their configured default values, including the
  legacy compressor response flag when the response direction is unset.
- HTTP request buffering with a configurable request-size limit, HTTP 413
  responses, route-configuration, virtual-host, route, and weighted-cluster
  overrides, layered runtime control of generated content lengths, and replay
  through retries and request mirrors.
- The Body Size Limit HTTP filter enforces UInt64 request-size limits on
  streamed bodies and declared content lengths, follows filter order around
  request transformations, supports route-configuration, virtual-host, route,
  and weighted-cluster disablement, and returns HTTP 413 on overages.
- HTTP fault injection with sampled request delays, HTTP and gRPC aborts,
  header-controlled settings, request-header and cluster matching, scoped
  overrides, response throughput pacing, runtime controls, active-fault limits,
  dynamic metadata, and fault counters.
- HTTP local rate limits with token buckets shared across the proxy process or
  scoped to downstream connections, runtime enable and enforce sampling,
  route-configuration, virtual-host, route, and weighted-cluster overrides,
  request and response headers, gRPC local replies, `x-envoy-ratelimited`,
  retry-after and `X-RateLimit` headers, native gRPC `RESOURCE_EXHAUSTED`
  selection, descriptor-specific and bounded dynamic buckets, fixed and formatted
  hit addends with refunds capped at bucket capacity, shadow mode, dynamic and
  route-entry and selected-cluster metadata descriptors, trusted downstream CIDR
  matching, built-in HTTP matching-input extensions for headers, metadata,
  addresses, local source type, SNI, and certificate identity, policy generation
  from route and virtual-host rules, and rate-limit counters.
- HTTP global rate limits over HTTP/2 gRPC services, request-type selection,
  staged route and virtual-host policies, per-route domains and policy
  precedence, static and dynamic descriptor limit overrides, request and
  descriptor hit addends, filter-state addends, descriptor-level X-RateLimit
  options, response headers and dynamic metadata, failure-mode handling,
  sampled enforcement, gRPC `RESOURCE_EXHAUSTED` replies, `Retry-After`,
  response-derived stream-completion checks, xDS route decoding, and counters.
- HTTP CORS policies across route configuration, virtual-host, route, and
  weighted-cluster scopes, with preflight handling, origin matching, sampling,
  and response headers.
- Route configuration for alternate virtual-host headers, path-parameter
  matching, optional cluster validation and missing-cluster response codes, and
  inline response-body limits.
- Route and virtual-host retry policies with client-supplied retry conditions,
  attempt counts, status and response-header controls, and strict router-header
  checks. Retries use Envoy-style jittered backoff, per-try and total request
  timeouts, and bounded request-body replay. Requests above the configured
  retry buffer limit continue through their initial upstream attempt.
- Per-priority HTTP/1.1 and HTTP/2 upstream connection pools with
  `max_connections`, `max_connection_pools`, and `max_pending_requests` limits
  for `DEFAULT` and `HIGH` routes, plus per-host `max_connections` thresholds.
  Pools reuse sockets or sessions, isolate priority capacity, evict idle pools
  at the configured pool limit, and report saturated capacity with
  `x-envoy-overloaded`. HTTP request circuit breakers also apply separate
  `max_requests` and concurrent `max_retries` limits, releasing retry capacity
  across attempts. TCP proxy pools apply the `DEFAULT` connection and
  pending-connection limits, including per-host connection limits and the
  selected-host pool connection allowance.
- gRPC response-header retries for Envoy's five supported gRPC retry statuses,
  configured through route policies or `x-envoy-retry-grpc-on`.
- TCP proxy listeners with bidirectional streams.
- UDP proxy listeners with static and matcher-tree cluster routing. Ordered
  matcher lists support logical predicates and nested matchers, while exact and
  longest-prefix trees select per-session UDP `Route` actions. Runtime network
  inputs include source and destination IPs and ports, direct source IP, source
  type, and transport protocol. Sessions keep their selected
  cluster and upstream host by default, with per-packet host selection available.
  Source-IP and constant-key hash policies work with `RING_HASH` and `MAGLEV`.
  Idle-session expiry, circuit-breaker accounting, the `downstream_sess_active`
  gauge, and configurable downstream and upstream datagram receive sizes are
  supported. File access logs support text and JSON formats with final and
  periodic session records. Sessions use the remote source address and port
  within their listener socket. Linux transparent source binding is available
  with `use_original_src_ip` when the process has `CAP_NET_ADMIN`. HTTP capsule
  session filters transform UDP datagrams in both directions. UDP session
  filters support ECDS updates over shared ADS SotW and Delta streams, with
  defaults and per-session update snapshots. UDP session external authorization
  checks source and destination addresses with gRPC before forwarding and can
  retain bounded pending datagrams. UDP Dynamic Forward Proxy uses typed host
  and port filter state, shared named DNS caches, address-family selection,
  cached refresh, and bounded DNS-pending buffers. UDP tunneling uses pooled
  HTTP/2 CONNECT-UDP or POST streams with retry settings, bounded buffering,
  request headers with CEL, file-content, query-free request-header, metadata,
  and generic-secret formatters, and tunnel-connected access-log flushing.
- Envoy `pipe` addresses for listeners, admin endpoints, and static or EDS
  upstreams, including filesystem permissions, Linux abstract paths, TLS,
  HTTP/1, HTTP/2, TCP proxying, and active health checks.
- Downstream TLS for HTTP/1.1, HTTP/2, and TCP listeners using PEM certificate
  and key material from inline data, files, or SDS, with configurable TLS
  protocol bounds and ALPN. Multiple certificates support DNS SNI selection,
  ECDSA/RSA client-key negotiation, no-SNI selection, full scans on configured
  SNI mismatch, SDS rotation, and `require_sni` checks against configured
  certificate names. Session timeout and independent stateful and stateless
  session-resumption controls are available for TLS listeners, together with
  ordered 80-byte session-ticket key rings loaded inline or through SDS, with
  overlapping decryption keys for rotation across HTTP/1.1, HTTP/2, and TCP,
  configurable client or server cipher-order preference and ordered TLS 1.0–1.2
  cipher-suite, ECDH group, and TLS signature-algorithm lists.
- HTTP connection managers can sanitize, forward, append, or replace XFCC
  values across HTTP/1.1 and HTTP/2, with text or JSON details from downstream
  TLS client certificates. Request-header matcher lists and exact or prefix
  matcher trees can select forwarding behavior per request.
- Upstream TLS and mutual TLS for static, DNS, EDS, and aggregate-selected HTTP
  and TCP clusters, with SDS certificates and validation contexts, SNI, trusted
  CA bundles, client certificates, automatic SNI SAN validation, and configured
  TLS protocol bounds, cipher-suite, ECDH group, and TLS signature-algorithm lists.
  Upstream PROXY protocol v1 and v2 wrappers support raw and TLS inner sockets
  for HTTP/1, HTTP/2, and TCP data-plane connections, active health checks, and
  out-of-band ORCA reporting, preserving downstream address tuples and isolating
  HTTP connection pools by address identity.
  Listener PROXY protocol filters restore v1 and v2 address tuples before TLS
  inspection and can select v2 TLVs for propagation. Upstream v2 transport
  sockets combine passed-through TLVs with cluster and endpoint static values,
  with endpoint values taking precedence by type. TCP proxy and upstream
  transport configurations can also format TLVs from stream context with text
  or JSON substitutions, including request headers, metadata, addresses, and
  selected upstream cluster and host values.
  TLS contexts also accept Envoy's `FIPS_202205`, `CNSA1_202603`, and
  `CNSA2_202603` compliance profiles with runtime capability checks.
- Envoy `VERIFY_TRUST_CHAIN` and `ACCEPT_UNTRUSTED` modes for downstream and
  upstream TLS, including validation contexts delivered through SDS and
  combined default and SDS validation contexts.
- SHA-256 certificate and SPKI pin validation for downstream and upstream TLS,
  including pin updates delivered through SDS.
- Legacy and typed subject alternative name matching for downstream and
  upstream TLS, including DNS wildcard matching, otherName OID and ASN.1 value
  matching, and validation-context updates delivered through SDS.
- A bootstrap admin listener with `allow_paths`, `/ready`, `/server_info`,
  `/config_dump`, `/clusters`, and filtered counter, gauge, and histogram
  statistics in text, JSON, and Prometheus formats. Configuration dumps include
  static and accepted xDS snapshots, optional EDS resources, resource and field
  selection, name filtering, and TLS secret redaction. Cluster inspection
  includes circuit-breaker thresholds, static and CDS cluster identity, endpoint health
  and locality, per-host HTTP request counters, and a live request gauge. Admin
  health-check controls can fail and restore matching inbound health checks.

- HTTP/2 extended CONNECT is enabled with `http2_protocol_options.allow_connect`
  on an HTTP/2 listener. Route-level `upgrade_configs` controls which WebSocket
  or custom upgrade protocols are forwarded. HCM upgrade configurations can
  select an ordered HTTP filter chain for each upgrade type, with the default
  chain used when the configured list is empty. See [HTTP/2 CONNECT and upgrades](http2-connect.md)
  for configuration and protocol behavior.
- Static clusters with weighted round-robin, least-request, and uniform random
  selection, including weighted least-request endpoints with active-request bias
  and ordered extension fallback. Round-robin and least-request support
  configurable slow-start traffic ramps for newly healthy endpoints.
  Subset selection matches endpoint `envoy.lb` metadata with route and
  weighted-cluster criteria, using typed or legacy configuration, selector and
  cluster fallback policies, metadata fallback lists, list-valued endpoint
  metadata, single-host subsets, and locality-weight scaling.
  Random subsetting selects stable per-priority endpoint sets with rendezvous
  hashing and delegates endpoint picks to its configured child policy.
  Pick First selects the first eligible endpoint, with an optional cached
  address shuffle refreshed when endpoint membership changes.
  Locality-weighted selection uses EDS or static
  locality weights, health-adjusted locality schedules, and independent healthy
  and degraded locality lanes. The typed weighted round-robin locality policy
  composes locality selection with nested endpoint-picking policies. Zone-aware
  selection uses the configured source cluster and proxy zone to prefer local
  priority-zero capacity, balance cross-zone spillover, and honor cluster-size
  and panic settings. Override Host selection accepts ordered request-header
  and dynamic-metadata address sources, carries listed addresses across retries,
  records the selected host in dynamic metadata, and applies its configured
  fallback policy when the source address list is empty or exhausted. Load-aware
  locality selection uses per-request and out-of-band ORCA utilization, EWMA
  smoothing, locality headroom weights, bootstrap node locality preference,
  configurable remote probes, and nested endpoint-picking policies.
- STRICT_DNS and LOGICAL_DNS clusters with asynchronous system-resolver lookups,
  configurable address-family selection, periodic refresh, jitter, failure
  backoff, and connection handling for both discovery types.
- ORIGINAL_DST clusters with metadata-first and first-header destination
  selection, typed and legacy configuration, upstream port overrides, dynamic
  upstream hosts, idle-host cleanup, and transparent Linux socket destination
  recovery for HTTP and TCP connections, including aggregate child selection.
- Ordered aggregate clusters with nested child lists, priority linearization,
  health-score failover, and child-specific HTTP, TLS, and load-balancing
  behavior across bootstrap and CDS clusters, with legacy and typed
  ClusterProvided policy configuration.
- CDS v3 cluster snapshots, dynamic EDS v3 endpoint assignments, RDS v3 route
  configurations with on-demand VHDS virtual hosts, and LDS v3 listener resources over gRPC ADS SotW and Delta,
  with static management clusters, node identity and metadata, atomic updates,
  independent per-type ACK/NACK versions, startup fetch timers, reconnects, and
  Delta CDS/LDS xdstp resource locators with dynamic-parameter variant matching.
- Weighted HTTP route clusters with request-header selection, runtime-keyed
  weights, and per-cluster request/response header mutations.
- HTTP request mirroring with static and runtime-keyed sampling, ordered header
  mutations, host rewrites, and primary-cluster policy overrides.
- Runtime-keyed fractional percentages for route matching, mirroring, and CORS.
- CORS filter and shadow sampling with static defaults and runtime-keyed values.
- Bootstrap static and admin runtime layers with layered `/runtime` inspection.
- Shutdown, listener address reporting, and restart after shutdown.

See the [roadmap](../ROADMAP.md) for compatibility milestones and planned features.
