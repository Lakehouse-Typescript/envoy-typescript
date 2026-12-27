# Envoy TypeScript — HTTP, gRPC, and TCP proxy

Route HTTP, gRPC, and TCP traffic with an Envoy-compatible proxy written in TypeScript. Configure listeners, filters, and upstream clusters using the Envoy v1.40.2 configuration model.

Node.js 22.0.0+ · [`npm install envoy-typescript`][lh-pkg] ·
[Ecosystem][lh-hub]

[Quick start](#quick-start) · [Proxy configuration](#proxy-configuration) · [Features](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/FEATURES.md) · [Guides](#guides) · [Development](#development) · [License](#license)

## Quick start

The installed command is `envoy`. Its aliases are `envoy-ts` and `envoy-typescript`.

Use Node.js 22 or newer. This example sends traffic from the proxy on port `10000` to a local HTTP server on port `8080`. Start that server in one terminal.

```sh
node --input-type=module <<'EOF'
import { createServer } from 'node:http';
createServer((_, response) => response.end('Hello from the upstream'))
  .listen(8080, '127.0.0.1');
EOF
```

In a second terminal, build the proxy from the repository root and load the [example configuration](examples/bootstrap.yaml).

```sh
npm ci
npm run build
npm start -- --config-path examples/bootstrap.yaml
```

Keep both processes running. In a third terminal, send a request to the proxy listener.

```sh
curl --fail --show-error http://127.0.0.1:10000/
```

The response is `Hello from the upstream`. To check each hop, run
`curl --fail http://127.0.0.1:8080/` directly. Both requests should return
the same body. Keep both processes running for the timing check below.

To measure a request through the proxy, run the command below while both
processes are running. Repeat it with port `8080` for the direct route.
The two times are in seconds and include connection setup. Press Ctrl+C in each server terminal when you finish.

```sh
curl --fail --silent --show-error -o /dev/null -w 'first byte %{time_starttransfer}  total %{time_total}\n' http://127.0.0.1:10000/
```

## Proxy configuration

The runtime supports static bootstrap configuration, HTTP/1.1 and HTTP/2 routing
and proxying, buffered request bodies, HTTP path and authority normalization,
CORS, gRPC streams over HTTP/2, TCP proxy filter chains, downstream and upstream
TLS, static and DNS-discovered upstream clusters, ordered aggregate-cluster failover,
CDS cluster discovery, EDS endpoint assignments, RDS route tables, on-demand VHDS
virtual hosts, LDS listeners, SDS certificates, validation contexts, generic HTTP
credential secrets, and RTDS runtime layers through gRPC ADS with
State-of-the-World or Delta discovery. Global LRS reports cluster, locality, and
endpoint load through its own gRPC stream. Active HTTP, TCP, and gRPC health checks
feed endpoint priority and healthy/degraded load balancing. Passive outlier
detection ejects endpoints using consecutive failures, interval-based success
rates and failure percentages, and configurable recovery backoff. Per-priority
HTTP request circuit breakers apply concurrent
request and retry limits, while HTTP/1.1 socket pools and HTTP/2 session pools
bound connections and pending requests for each route priority. TCP proxy pools
apply upstream connection and pending-connection limits. HTTP overflow responses
include `x-envoy-overloaded`. The architecture is built to grow across Envoy
listeners, filters, clusters, discovery, transport security, and observability.

## Guides

[Guide index](docs/index.md)

- [Architecture](docs/architecture.md)
- [Configure a route](docs/routing.md)
- [Upstream clusters](docs/clusters.md)
- [Cluster and endpoint discovery with xDS](docs/xds.md)
- [HTTP filters](docs/http-filters.md)
- [TLS listeners](docs/tls-listeners.md)
- [Library use](docs/library.md)
- [Admin interface](docs/admin.md)
- [Capabilities](docs/capabilities.md)

## Schedule slow health checks

A probe starts at 0 ms with `timeoutMs: 500`. If the endpoint stays silent,
the probe records a timeout at about 500 ms. With traffic present, an
unhealthy threshold of one, `unhealthyIntervalMs: 2000` and zero jitter, the
next probe starts around 2,500 ms. The interval starts when the probe finishes.

While failures accumulate toward the threshold, `unhealthyEdgeIntervalMs`
sets the delay. Before traffic arrives, the no-traffic intervals apply.

## Inspect a bootstrap before starting the proxy

Pass YAML text to `parseBootstrap` or an already parsed object to
`normalizeBootstrap`. Both return a `ProxyConfig` with normalized listener
addresses. From the checkout, use the bundled bootstrap. Install
`npm install envoy-typescript yaml` to follow the same example in a separate project.

```js
import { readFile } from 'node:fs/promises';
import { parse } from 'yaml';
import { normalizeBootstrap, parseBootstrap } from 'envoy-typescript';

const text = await readFile('./examples/bootstrap.yaml', 'utf8');
const config = parseBootstrap(text);
for (const { address } of config.listeners) {
  console.log(address.kind === 'pipe' ? address.path : [address.host, address.port]);
}
const parsed = normalizeBootstrap(parse(text));
console.log(parsed.listeners[0].address);
```

## Resource cleanup

Use `await using` with `EnvoyProxy` to call `stop()` on scope exit.

Keep the proxy in scope while routing traffic. Leaving the scope waits for the same
shutdown operation as an explicit stop.

## Narrow caught errors

Import `isConfigDumpError` from `envoy-typescript/errors`.
`isConfigDumpError(error, 404)` narrows `error.statusCode` to `404`. Pass
several values to match any of them, or just `error` to match the class.

## Development

```sh
npm install
npm run check
npm test
```

The install step builds the native TLS session-ticket adapter with the
`node-gyp` shipped with npm. A C++20 compiler toolchain and Python 3 support the
build across Node.js releases.

Run the local Envoy v1.40.2 differential fixtures with a matching Envoy binary.

```sh
ENVOY_BINARY=/path/to/envoy-1.40.2-linux-x86_64 npm run conformance
```

The conformance command validates each bootstrap with Envoy and compares HTTP
responses from both implementations. Current fixtures cover cluster-free direct
responses, HTTP/2, route matching, TLS SNI, RDS
updates, CDS cluster lifecycle, and EDS endpoint delivery, replacement, and
empty-cluster behavior. It runs separately from the standard test suite.

See [UPSTREAM.md](UPSTREAM.md) for the upstream contract and [ROADMAP.md](ROADMAP.md) for project direction.

### Trace a rate-limit decision

The local gRPC fixture checks the descriptor sent for a route, the service
decision and the response headers. It also exercises policies that run when
the stream ends.

```sh
npm run build
node --test test/rate-limit.test.mjs
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

[lh-pkg]: https://www.npmjs.com/package/envoy-typescript
[lh-hub]: https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs
