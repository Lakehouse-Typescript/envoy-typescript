# Roadmap

The project is growing into a TypeScript implementation of Envoy's network
proxy data plane, following the v1.40.2 configuration and protocol contracts.

## Configuration and proxy foundation

- [x] Parse Envoy YAML and JSON bootstrap configuration.
- [x] Validate supported static listeners, HTTP routes, clusters, and endpoints.
- [x] Select static scoped route configurations with ordered request-header extraction keys.
- [x] Add SRDS over State-of-the-World and Delta ADS, scoped RDS route tables, on-demand scope loading, provider-specific xdstp collection locators across listeners and LDS updates, and dynamic scoped-route config dumps.
- [x] Support Envoy `pipe` addresses on listeners, admin endpoints, and static or EDS upstreams, including Linux abstract paths and filesystem socket modes.
- [x] Honor route-config path-parameter matching, alternate virtual-host headers, cluster validation and missing-cluster response codes, and direct-response body limits.
- [x] Serve HTTP/1.1 listeners with ordered route matching and direct responses.
- [x] Implement redirects, whole-path/prefix/regex rewrites, host rewrite modes, authority- and header-based virtual-host lookup, and inherited header mutations.
- [x] Match URI-template route patterns with named path variables.
- [x] Match paths, optional path parameters, headers, and query parameters with Envoy-style safe regular expressions.
- [x] Apply forwarded-header behavior from the HTTP connection manager, including trusted client address selection, `x-envoy-external-address`, and `x-forwarded-port` trust semantics, plus request IDs, `Via`, response `Server` headers, and `100 Continue` handling.
- [x] Normalize request paths before HTTP filtering and routing with RFC 3986 normalization, slash merging, and escaped-slash actions.
- [x] Normalize HTTP Host and authority values before filtering and routing with HCM trailing-dot and host-port settings.
- [x] Add router upstream service-time responses and configurable suppression of router-generated Envoy headers.
- [x] Match gRPC content types and establish configured HTTP/1 CONNECT and upgrade tunnels to static HTTP clusters.
- [x] Proxy requests to static HTTP upstream clusters.
- [x] Proxy TCP filter chains to static upstream clusters.
- [x] Implement weighted round-robin, least-request, and random selection with `N_CHOICES` and `FULL_SCAN`, weighted endpoints, and active-request bias for static endpoints.
- [x] Ramp round-robin and least-request endpoint weights with the configured slow-start window, aggression, and minimum weight.
- [x] Apply static endpoint health statuses to round-robin and least-request selection with degraded spillover and healthy-panic behavior.
- [x] Complete bootstrap validation from the Envoy v1.40.2 API definitions.
- [x] Add downstream TLS transport sockets to HTTP/1.1 and TCP listeners.
- [x] Select multiple downstream TLS certificates by SNI and client key type,
      with no-SNI and configured SNI-mismatch scans, and rotate each SDS
      certificate slot.
- [x] Require downstream SNI to match a configured certificate name, including
      SAN, common-name, and wildcard patterns.
- [x] Apply downstream TLS session timeouts and independent stateful and
      stateless session-resumption settings, with configurable client or server
      cipher-order preference.
- [x] Apply Envoy TLS cipher-suite lists to upstream and downstream TLS contexts.
- [x] Apply Envoy ECDH group lists and FIPS-aware defaults to upstream and downstream TLS contexts.
- [x] Apply ordered TLS signature-algorithm lists and Envoy defaults to upstream and downstream TLS contexts.
- [x] Apply Envoy TLS compliance profiles to upstream and downstream TLS contexts with runtime capability checks.
- [x] Match static listener filter chains with Envoy v1.40.2 precedence and TLS inspection.
- [x] Apply validated route and cluster updates atomically while listeners are serving traffic.

## HTTP data plane

- [ ] Implement the HTTP connection manager lifecycle and HTTP filter chain.
- [x] Enforce request header size and `common_http_protocol_options.max_headers_count` across HTTP/1.1 and HTTP/2 with runtime-aware defaults, HTTP 431 responses, and HTTP/2 stream resets.
- [x] Apply HTTP stream idle timeout defaults, activity resets, and route overrides across HTTP/1.1, HTTP/2, upgrades, and CONNECT.
- [x] Apply route upstream response deadlines, legacy gRPC caps and offsets, and HCM or route-level full-stream deadlines with modern gRPC header controls.
- [x] Apply the HTTP connection manager's absolute `request_timeout` across HTTP/1.1, HTTP/2, upgrades, and CONNECT.
- [x] Apply HTTP/1 `request_headers_timeout` from the first header byte with per-filter-chain durations and timeout counters.
- [x] Apply HCM service identity, original IP detection, internal/external request classification, and internal-only header sanitation before routing and HTTP filters.
- [x] Apply HTTP connection manager scheme transformations to request routing, filters, forwarded-protocol headers, and HTTP/2 upstream requests.
- [x] Add HTTP connection-manager request-completion access logs to local files with explicit text and JSON formats across HTTP/1 and HTTP/2.
- [x] Apply HCM XFCC forwarding modes and text/JSON downstream certificate details across HTTP/1.1 and HTTP/2.
- [x] Select HCM XFCC forwarding modes and certificate details per request with request-header matcher lists and exact/prefix matcher trees.
- [x] Apply HTTP/1 absolute-target settings with Envoy defaults, URI authority routing, and scheme validation.
- [x] Apply `common_http_protocol_options.headers_with_underscores_action` to HTTP/1.1 and HTTP/2 request headers and trailers, with protocol-specific rejection, field dropping, and counters.
- [x] Enforce downstream `common_http_protocol_options.max_requests_per_connection` with HTTP/1.1 connection close and graceful HTTP/2 GOAWAY.
- [x] Drain downstream HTTP connections at `common_http_protocol_options.max_connection_duration`, with per-connection jitter and HTTP/1.1 safe handling.
- [x] Apply `common_http_protocol_options.idle_timeout` across HTTP/1.1 and HTTP/2 with Envoy's one-hour default, `0s` disablement, active-request tracking, graceful draining, and timeout counters.
- [x] Apply configured HTTP/2 graceful session close during listener replacement and proxy shutdown.
- [x] Add weighted clusters with runtime-keyed weights and per-cluster request/response header behavior.
- [x] Add configured HTTP/1 upgrades with route-level enablement, rejection, and raw byte handoff.
- [x] Apply ordered HCM upgrade-specific HTTP filter chains to HTTP/1 upgrades and CONNECT, HTTP/2 CONNECT, and use the default chain for empty upgrade filter lists.
- [x] Add route and virtual-host retries with bounded body replay, status and header conditions, connection retries, dynamic request controls, strict header checks, and per-try timeouts.
- [x] Add HTTP request mirroring across route, virtual-host, route-configuration, and primary-cluster policies.
- [x] Add the HTTP CORS filter with scoped policies, static and runtime-keyed filter/shadow sampling, preflight handling, and response headers.
- [x] Add HTTP CSRF origin checks for state-changing requests, Envoy host-and-port comparison, additional-origin matchers, runtime enforcement and shadow sampling, scoped policy overrides, and counters.
- [x] Add the HTTP CDN Loop filter with typed identifiers, list and parameter validation, occurrence limits, header propagation, and HTTP/1 and HTTP/2 local responses.
- [x] Add the gRPC HTTP/1 Bridge with optional protobuf framing, forwarded-path query removal, response trailer metadata, gRPC status mapping, buffer limits, and HTTP/1 and HTTP/2 coverage.
- [x] Add the gRPC-Web HTTP filter with binary and base64-text proto bridging, streamed text request decoding, response trailer frames, HTTP error metadata, and LDS xDS decoding.
- [x] Add the gRPC Stats HTTP filter with aggregate and selected method metrics, gRPC and Connect frame counts, status outcomes, optional upstream timing, and per-request filter state.
- [x] Add the Header-to-Metadata HTTP filter with request and response rules, dynamic metadata route matching, value conversion, and header removal.
- [x] Add the JSON-to-Metadata HTTP filter with request and response body extraction, content-type matching, value conversion, metadata preservation, route selection, and scoped overrides.
- [x] Add the Set-Metadata HTTP filter with typed and untyped namespace values, overwrite behavior, request dynamic metadata route matching, and LDS xDS decoding.
- [x] Add HTTP Set-Filter-State with ordered text and JSON values, formatter operators, empty-value handling, route-cache refresh, and string filter-state route matching.
- [x] Add the IP Tagging HTTP filter with static IPv4 and IPv6 CIDR lists, request-type selection, header actions, runtime enablement, route matching, and LDS xDS decoding.
- [x] Add HTTP RBAC with rules-based and matcher-list/tree ALLOW, DENY, and LOG actions, `keep_matching` continuation, URI-template permissions, shadow policies, request and connection matchers, metadata matching, scoped overrides, xDS decoding, and policy counters.
- [x] Apply layered runtime fractions to HTTP route matching, request mirroring, and CORS sampling.
- [x] Add the HTTP compressor filter with streaming gzip requests and responses, content negotiation, ETag handling, scoped per-route settings, and layered runtime direction flags.
- [x] Add the HTTP decompressor filter with streaming gzip requests and responses, runtime direction flags, request-side encoding advertisement, no-transform settings, inflate-ratio limits, byte-total trailers, and direction counters.
- [x] Add the HTTP Buffer filter with request-size limits, scoped overrides, runtime-controlled content-length population, and buffered request replay.
- [x] Add the Body Size Limit HTTP filter with UInt64 limits, streaming enforcement, content-length checks, ordered request transformations, and scoped route disablement.
- [x] Add the HTTP fault filter with sampled request delays, HTTP and gRPC aborts, header controls, scoped overrides, runtime settings, response throughput limits, active-fault limits, metadata, xDS decoding, and counters.
- [x] Add the HTTP local rate-limit filter with process-wide and per-connection token buckets, runtime sampling, scoped overrides, static and dynamic descriptor buckets, dynamic, route-entry, and selected-cluster metadata actions, built-in HTTP matching-input descriptor extensions, trusted downstream CIDR matching, route and virtual-host descriptor policies, fixed and formatted hit addends with capped token refunds, shadow mode, native gRPC status selection, X-RateLimit headers, local replies, response headers, and counters.
- [x] Add the global HTTP rate-limit filter with HTTP/2 gRPC service calls, staged route and virtual-host policies, per-route domain overrides, descriptor limit overrides and hit addends, request filter-state addends, descriptor-level X-RateLimit options, response headers and dynamic metadata, failure modes, sampled enforcement, gRPC status replies, retry-after headers, stream-completion checks, xDS decoding, and counters.
- [x] Add HTTP external authorization over HTTP and Envoy gRPC with cluster-backed services, request-header selection and removal, gRPC query-parameter updates and removals, route-cache refresh with configurable header matching, body buffering, context extensions, route metadata, failure-mode handling, response-header policies, per-route controls, xDS decoding, and authorization statistics.
- [x] Add the Envoy v1.40.2 API Key Auth filter with header, query, and cookie sources, credential lookup, client forwarding and allowlists, credential removal, route-scoped overrides, pathless CONNECT safety, xDS decoding, config-dump redaction, and counters.
- [x] Add HTTP Basic Auth with inline, file, environment-backed, and xDS htpasswd user sources, custom authentication and forwarded-username headers, dynamic metadata, `allow_missing`, challenge realms, scoped user overrides, and counters.
- [x] Add HTTP JWT AuthN with local JWKS data sources, RSA, RSA-PSS, ECDSA, EdDSA, and HMAC verification, issuer, audience, and subject checks, route requirements, token extraction and forwarding controls, verified-payload and JOSE-header metadata, normalized payload claims, claim headers, bounded per-provider JWT caching, per-route requirements, xDS decoding, config redaction, and counters.
- [x] Add remote JWKS fetching through configured clusters, caching, retries, and asynchronous refresh for HTTP JWT AuthN.
- [x] Add HTTP OAuth2 authorization-code flow with S256 PKCE, CSRF validation, cluster-backed token exchange, four client authentication modes, signed and encrypted token cookies, refresh grants, OpenID Connect logout, token forwarding, retries, redirect host allowlists, chunking, per-route replacements and disablement, xDS decoding, config-dump redaction, and statistics.
- [x] Add the HTTP health-check filter with request-header matching, local replies, pass-through status caching, per-cluster healthy percentages, static endpoint health statuses, empty-cluster handling, and health-check counters.
- [x] Add HTTP credential injection from inline, file, environment-backed, and ADS generic SDS secrets, with configurable request-header overwrite, missing-credential handling, and LDS xDS decoding.
- [x] Apply ordered request and response header, trailer, and query-parameter mutations through the HTTP filter chain, with request-context formatting for path, query, protocol, route, status, dynamic metadata, route, virtual-host, listener, filter-chain, cluster, and upstream-host metadata, and XFF-aware or direct downstream addresses.
- [x] Apply HTTP header mutation filter settings across route-configuration, virtual-host, and route scopes with Envoy precedence.
- [x] Apply named-variable URI-template rewrites to upstream request paths.
- [x] Add downstream HTTP/2 over TLS and cleartext prior knowledge with `AUTO` HTTP/1.1 fallback and configurable flow-control windows.
- [x] Add pooled HTTP/2 upstream sessions for static clusters, TLS and mutual TLS transports, gRPC body forwarding, and response trailers.
- [x] Enforce upstream `max_requests_per_connection` across HTTP/1.1 sockets and HTTP/2 sessions from cluster and common HTTP protocol options.
- [x] Bridge extended CONNECT and classic CONNECT across HTTP/1.1 and HTTP/2 downstream and upstream streams.
- [x] Retry HTTP/2 requests on configured gRPC status codes.
- [x] Add HTTP server tracing with HCM and route sampling, runtime overrides,
      W3C context propagation, OTLP gRPC export, route span operations, HCM and
      route custom tags, metadata sources, formatter values, typed OTLP attributes,
      and per-attempt upstream client spans with retry context propagation.
- [x] Add Zipkin HTTP JSON and protobuf tracing export, B3 and dual B3/W3C
      propagation, configurable trace IDs, collector service headers, and
      per-attempt upstream client spans.
- [x] Add Datadog v0.4 MessagePack tracing export, Datadog and W3C context
      propagation, 128-bit trace IDs, and per-attempt upstream client spans.
- [x] Add AWS X-Ray daemon export, local sampling manifests, segment fields,
      `x-amzn-trace-id` propagation, and per-attempt upstream subsegments.
- [ ] Add additional tracing exporter providers.
- [ ] Add additional HTTP filters and request/response normalization.

## Upstream clusters

- [x] Add EDS cluster configuration and atomically apply v3 endpoint assignments to static routes.
- [x] Add STRICT_DNS and LOGICAL_DNS clusters with system resolver lookups,
      refresh settings, address-family selection, and connection lifecycle handling.
- [x] Add typed and legacy ORIGINAL_DST cluster routing with request metadata and HTTP-header overrides, port overrides, transparent Linux socket destination recovery, aggregate-child selection, dynamic hosts, and idle-host cleanup.
- [x] Add nested aggregate cluster selection, priority linearization, and child-cluster failover.
- [x] Accept typed ClusterProvided load-balancing policy configuration for aggregate clusters with Envoy field precedence.
- [x] Add endpoint priority failover for static and EDS assignments.
- [x] Add locality-weighted selection for static and EDS assignments with health-adjusted weights and separate healthy and degraded lanes.
- [x] Add the typed weighted round-robin locality policy with nested endpoint-picking policies.
- [x] Add locality-aware routing with Envoy zone-aware and locality-weighted modes.
- [x] Add typed and legacy subset load balancing with route, weighted-cluster, TCP proxy, endpoint, fallback, and locality metadata behavior.
- [x] Add RingHash and Maglev load balancing with route, upstream, typed load-balancer, and TCP proxy hash policies.
- [x] Add the typed Override Host policy with ordered request-header and dynamic-metadata sources, retry sequencing, selected-host metadata, and fallback routing.
- [x] Add per-request client-side weighted round robin with ORCA reports, cached endpoint weights, blackout and expiry periods, and median fallback.
- [x] Add out-of-band ORCA reporting with per-endpoint HTTP/2 gRPC streams,
      configured report cadence and authority, automatic reconnects, and
      ORCA-driven endpoint weights.
- [x] Add load-aware locality selection with nested endpoint policies, ORCA
      utilization reports, EWMA smoothing, local preference, remote probes, and
      per-locality headroom weights.
- [x] Add typed random subsetting with rendezvous-hashed per-priority endpoint
      sets, stable node identity, and nested child-policy selection.
- [x] Add typed Pick First selection with optional address shuffling that stays
      stable through health updates and refreshes when endpoint membership changes.
- [ ] Add the remaining load-balancing policies.
- [x] Add active HTTP/1, HTTP/2, TCP, and gRPC health checks with thresholds,
      jittered intervals, service verification, degraded responses, and
      health-aware endpoint selection.
- [x] Add HTTP request circuit breakers with per-priority `max_requests` and
      concurrent `max_retries` limits.
- [x] Add per-priority HTTP/1.1 and HTTP/2 upstream connection pools with
      `max_connections`, per-host connection, and `max_pending_requests`
      circuit breakers.
- [x] Apply TCP upstream connection, per-host, and pending-connection limits
      from the `DEFAULT` circuit-breaker threshold.
- [x] Add per-cluster passive outlier detection for HTTP and TCP traffic, including
      consecutive failures, interval-based success rates and failure percentages,
      ejection recovery, and degraded-host selection.
- [x] Add concurrent connection-pool limits.
- [x] Add upstream TLS and mutual TLS transport sockets for static HTTP and TCP clusters.
- [x] Add upstream PROXY protocol v1 and v2 wrappers for raw and TLS HTTP/1, HTTP/2, TCP, active health-check, and out-of-band ORCA connections, with downstream address forwarding, address-aware HTTP pools, and dynamically formatted cluster TLVs.
- [x] Parse inbound PROXY protocol v1 and v2 before listener TLS inspection, restore effective addresses for filter-chain matching, and pass selected v2 TLVs through upstream transport sockets.
- [x] Merge static and dynamically formatted TCP proxy v2 TLVs with listener-provided TLVs using `ADD_IF_ABSENT`, `OVERWRITE_BY_TYPE_IF_EXISTS_OR_ADD`, and `APPEND_IF_EXISTS_OR_ADD` policies.
- [x] Apply Envoy `VERIFY_TRUST_CHAIN` and `ACCEPT_UNTRUSTED` behavior to downstream and upstream TLS, including SDS validation contexts.
- [x] Merge downstream and upstream default certificate validation contexts with SDS-delivered validation updates.
- [x] Validate peer certificates with configured SHA-256 certificate and SPKI pin lists across downstream TLS, upstream HTTP/1, HTTP/2, TCP, and SDS updates.
- [x] Match legacy and typed subject alternative name constraints for downstream and upstream TLS, including typed SAN kinds, DNS wildcards, and SDS validation-context updates.
- [x] Validate upstream DNS SAN identity against the actual requested SNI with `auto_sni_san_validation`.
- [ ] Add upstream transport filters and additional certificate validation and provider behavior.

## Dynamic configuration

- [x] Add ADS gRPC transport for EDS v3 State-of-the-World endpoint assignments.
- [x] Add ADS gRPC subscriptions for RDS v3 State-of-the-World route configurations.
- [x] Add RDS-backed VHDS virtual-host discovery over Delta ADS with on-demand aliases and resource removals.
- [x] Add ADS gRPC subscriptions for LDS v3 listener snapshots, additions, updates, and removals.
- [x] Add ADS gRPC subscriptions for CDS v3 cluster snapshots and dynamic EDS dependencies.
- [x] Add ADS v3 State-of-the-World SDS subscriptions for downstream and upstream TLS certificate and validation-context secrets.
- [x] Add ADS RTDS runtime layers with State-of-the-World and Delta updates, removals, and initial-fetch timeout handling.
- [x] Use SDS generic secrets for HTTP credential injection.
- [x] Apply inline and SDS session-ticket key rings to downstream TLS listeners,
      including ordered rotation across TLS 1.2 and TLS 1.3.
- [x] Add Delta ADS per-resource versions, aliases, TTLs, reconnect state, subscriptions, updates, and removals.
- [x] Add Delta CDS and LDS xdstp resource locators with query parameters,
      subscribe/unsubscribe messages, nested variant constraints, and
      constraint-matched removals.
- [x] Add global LRS reporting with management-selected clusters and locality and endpoint granularity.
- [x] Add configuration readiness signals through `/ready` and `/init_dump`, including pending xDS targets and initial-fetch timeouts.

## Operations and compatibility

- [x] Add a bootstrap admin listener with `allow_paths`, `/ready`, `/server_info`, health-check controls, `/config_dump`, and filtered text, JSON, and Prometheus counter and histogram statistics.
- [x] Add `/clusters` inspection with static and CDS cluster identity, circuit-breaker thresholds, endpoint health, locality, per-host HTTP request counters, and live request gauges.
- [x] Add static, admin, and RTDS runtime layers, read-only `/runtime` inspection, and runtime-keyed request-mirror sampling.
- [x] Add histogram statistics.
- [x] Add UDP proxy listeners with static and matcher-tree cluster routing, session-pinned and per-packet load balancing, hash policies, idle expiry, and datagram size controls.
- [x] Add Linux UDP transparent source binding with `use_original_src_ip` and per-packet source IP selection.
- [x] Add UDP file access logging with text and JSON formats, periodic and final session records, byte totals, local and remote addresses, upstream host values, and LDS decoding.
- [x] Add reusable static UDP session-filter chains with HTTP capsule encoding/decoding, per-session HTTP/2 CONNECT-UDP or POST tunnels, pooled streams, retries, buffering, request headers, tunnel-connected access-log flushing, and ordered UDP ExtAuthZ checks with address-only requests, failure handling, bounded buffering, and counters.
- [x] Add UDP session-filter ECDS resources over shared ADS SotW and Delta, including defaults, initial-fetch readiness, resource updates and removals, and new-session config snapshots.
- [x] Add UDP Dynamic Forward Proxy with shared named DNS caches, typed host and port state, cache refresh, bounded lookups, ECDS support, and session buffering.
- [ ] Extend UDP tunnel formatter coverage to dynamic-module plugins.
- [x] Add a local Envoy v1.40.2 differential fixture runner for cluster-free HTTP direct responses, route matcher constraints, cleartext HTTP/2, gRPC RDS updates, CDS cluster delivery, replacement and removal, EDS endpoint delivery, replacement, and empty-cluster behavior, and TLS SNI filter-chain selection.
- [ ] Add HTTP/3 and supported network filters.
- [ ] Add Envoy conformance fixtures for configuration, routing, protocols, and xDS.
- [x] Publish a verified feature matrix and operational guides for each supported area.
