# Downstream TLS listeners

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

HTTP and TCP listeners can terminate TLS with a PEM certificate and private
key. Supply either file paths or inline data through the listener filter chain's
`transport_socket` configuration. HTTP connection managers can use HTTP/1.1 or
HTTP/2 codecs over the selected TLS connection.

## HTTP/1.1 listener

```yaml
static_resources:
  listeners:
    - name: secure_ingress
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_certificates:
                  - certificate_chain:
                      filename: ./certs/server.crt
                    private_key:
                      filename: ./certs/server.key
                alpn_protocols:
                  - http/1.1
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: secure_ingress
                codec_type: HTTP1
                route_config:
                  name: secure_routes
                  virtual_hosts:
                    - name: application
                      domains: ["example.test"]
                      routes:
                        - match:
                            prefix: /
                          route:
                            cluster: application
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: application
      type: STATIC
      connect_timeout: 5s
      load_assignment:
        cluster_name: application
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: 127.0.0.1
                      port_value: 8080
```

Certificate and key paths are resolved from the process working directory.
Inline credentials use `inline_string` or base64-encoded `inline_bytes` in each
data source. Set `environment_variable` to read a named process environment
variable as UTF-8 data when the proxy starts.

## TLS protocol and ALPN settings

Envoy's default TLS protocol range is TLS 1.2 through TLS 1.3. The listener
configuration can set `tls_params.tls_minimum_protocol_version` and
`tls_params.tls_maximum_protocol_version` to select another supported range.
`TLS_AUTO` follows the runtime's TLS 1.2–1.3 defaults.

`tls_params.cipher_suites` accepts an ordered list of TLS 1.0–1.2 cipher
suite names for upstream and downstream contexts. An omitted or empty list
uses the Envoy default profile for the runtime's FIPS mode. TLS 1.3 cipher
suites follow the TLS library's TLS 1.3 configuration.

`tls_params.ecdh_curves` accepts an ordered list of TLS group names for
upstream and downstream contexts. Names are validated against the TLS runtime
when the configuration is loaded. An omitted or empty list uses Envoy's
`X25519`, `P-256` profile outside FIPS mode and `P-256` in FIPS mode.

`tls_params.signature_algorithms` accepts an ordered list of TLS signature
algorithm names for upstream and downstream contexts. Names are validated
against the TLS runtime when the configuration is loaded. An omitted or empty
list uses Envoy's documented BoringSSL signature preference list.

Set one `tls_params.compliance_policies` value to apply an Envoy TLS profile
after the other TLS parameters. `FIPS_202205` selects TLS 1.2–1.3, approved
AES-GCM cipher suites, P-256/P-384 groups, and the profile's signature set.
`CNSA1_202603` selects AES-256-GCM, P-384, the profile's signature set, and
ML-KEM-1024 when available. `CNSA2_202603` selects TLS 1.3, AES-256-GCM,
ML-KEM-1024, and the profile's signature set. Profile capabilities are checked
against the TLS runtime during configuration loading.

HTTP/1.1 listeners can advertise `http/1.1` through `alpn_protocols`. HTTP/2
listeners can advertise `h2`, and `AUTO` listeners can advertise both HTTP
protocols. TCP listeners can advertise application-specific protocol names. An
omitted ALPN list uses the server's codec defaults. See
[HTTP/2 downstream listeners](http2-listeners.md) for codec configuration.

The selected credentials can be loaded from inline data, files, environment
variables, or an SDS resource. File-backed and environment-backed static
credentials are loaded when the proxy starts, and
SDS certificate and validation-context updates are applied while the proxy is
running. See [xDS secret updates](xds.md#secret-updates) for SDS configuration
and rotation behavior.

## TLS session resumption

Downstream TLS contexts can set `session_timeout` to limit how long a TLS
session can be resumed. Envoy durations use whole seconds for this setting.
`disable_stateless_session_resumption: true` disables session tickets while
keeping server-side session-ID resumption available. Set
`disable_stateful_session_resumption: true` to disable the server-side session
cache while leaving session tickets available. Setting both options to `true`
disables both resumption paths.

Configure `session_ticket_keys.keys` with one or more 80-byte data sources to
apply an ordered ticket-key ring. The first key encrypts new tickets, and every
key remains available for decryption during rotation. Configure
`session_ticket_keys_sds_secret_config` to load the same key ring through SDS,
with secret updates applied to active HTTP/1.1, HTTP/2, and TCP TLS listeners.

`prefer_client_ciphers: true` follows the cipher suite order sent by the
client. The default follows the configured server cipher order.

## Multiple downstream certificates

A downstream TLS context can configure multiple certificate and key pairs in
`tls_certificates`, or multiple names in `tls_certificate_sds_secret_configs`.
HTTP/1.1, HTTP/2, and TCP listeners select a certificate for each new TLS
connection. The leaf certificate's DNS SANs provide its SNI patterns, with the
subject common name used when DNS SANs are absent.

For a client that sends SNI, selection checks an exact DNS name before a
one-label wildcard. When matching certificates offer different key types, an
ECDSA certificate on P-256, P-384, or P-521 is preferred when supported by the
client, followed by RSA. When multiple certificates share a name and key type,
the first configured certificate is selected.

When a client omits SNI, the listener scans the certificates for a compatible key
type. `full_scan_certs_on_sni_mismatch` enables the same key-type scan when the
client sends an unmatched SNI name. With the default
`false` setting, the first configured certificate is used as the fallback for
an unmatched SNI name.

Set `require_sni: true` to require a client SNI name that matches a configured
certificate DNS SAN or, when DNS SANs are absent, its subject common name.
Certificate wildcard names match one DNS label. This requirement applies to
new TLS handshakes, including connections that use the full-scan setting.

Certificate validation contexts accept Envoy's `VERIFY_TRUST_CHAIN` and
`ACCEPT_UNTRUSTED` modes. `ACCEPT_UNTRUSTED` permits peer certificate chains
irrespective of trust verification. Downstream listeners preserve the
`require_client_certificate` setting and request a client certificate when the
validation context selects this mode.

Validation contexts can pin peer certificates with `verify_certificate_hash`
using a hexadecimal SHA-256 certificate fingerprint, or
`verify_certificate_spki` using a base64-encoded SHA-256 hash of the DER-encoded
Subject Public Key Info. Entries in either list are alternatives, and a match
in either list satisfies pin validation. A configured CA or system-root source
continues to require a trusted certificate chain alongside the pin check.

Validation contexts can also match certificate subject alternative names with
`match_typed_subject_alt_names`. Each entry selects `EMAIL`, `DNS`, `URI`,
`IP_ADDRESS`, or `OTHER_NAME`, with an Envoy string matcher for the value.
`OTHER_NAME` entries also identify the dotted object identifier in `oid`.
Matcher entries use any-match semantics. When typed and legacy
`match_subject_alt_names` entries are both present, the typed entries take
precedence. Exact DNS matchers recognize a wildcard in the certificate's
left-most label and match one DNS label. Prefix, suffix, contains, and safe
regular-expression matchers compare the SAN value as a string.

A configured SAN matcher requests a client certificate and requires a SAN
match. Pair SAN matching with `trusted_ca` or system roots to verify the
certificate issuer as well as its identity. SAN matcher updates delivered over
SDS take effect with the accepted validation-context update.

Downstream and upstream TLS contexts can combine a default validation context
with an SDS-delivered validation context. Set both
`combined_validation_context.default_validation_context` and
`combined_validation_context.validation_context_sds_secret_config`. A dynamic
`trusted_ca` value becomes the merged context's CA source when present.
Certificate hash and SAN matcher entries from both contexts are retained, and
typed SAN matchers take precedence over legacy SAN matchers in the merged
policy. Accepted SDS updates refresh the merged policy for new handshakes and
upstream connections.

## Forward client-certificate identity

HTTP connection managers can carry downstream TLS client-certificate identity
to upstream services in the `x-forwarded-client-cert` header. Configure the
forwarding mode and selected fields on the HTTP connection manager.

```yaml
forward_client_cert_details: SANITIZE_SET
set_current_client_cert_details:
  subject: true
  dns: true
  uri: true
  issuer: true
  format: JSON
```

`SANITIZE` clears inherited XFCC entries at the start of each request. `FORWARD_ONLY`
forwards the existing value for requests with a downstream client certificate.
`APPEND_FORWARD` adds the current certificate to prior entries, and
`SANITIZE_SET` writes the current certificate as the request's XFCC value.
`ALWAYS_FORWARD_ONLY` carries the existing value on every request.

`set_current_client_cert_details` selects certificate subject, issuer, DNS SAN,
URI SAN, leaf certificate, and peer-provided certificate-chain fields. `Hash`
is the SHA-256 fingerprint of the downstream client certificate. `By` includes
URI SANs from the proxy's local certificate. `TEXT` is the default format and
encodes PEM data in the header. `JSON` uses an array of per-hop objects and
standard JSON escaping for PEM data. When `APPEND_FORWARD` receives an existing
JSON array, it appends a JSON object to keep the header format consistent.

Use `forward_client_cert_matcher` to select forwarding behavior for each
request. Matcher lists support request-header string matches, boolean predicate
composition, and nested matchers. Matcher trees support exact and prefix
request-header values. Each action can set its forwarding mode and certificate
detail fields, with static HCM settings as the fallback when the selected
action is absent.

```yaml
forward_client_cert_matcher:
  matcher_list:
    matchers:
    - predicate:
        single_predicate:
          input:
            name: envoy.matching.inputs.request_headers
            typed_config:
              "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
              header_name: x-forwarded-client-cert
          value_match:
            contains: trusted-client
      on_match:
        action:
          name: forward_client_cert
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig
            forward_client_cert_details: APPEND_FORWARD
            set_current_client_cert_details:
              uri: true
  on_no_match:
    action:
      name: forward_client_cert
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig
        forward_client_cert_details: SANITIZE_SET
        set_current_client_cert_details:
          uri: true
```
