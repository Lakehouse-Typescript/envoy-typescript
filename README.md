# Envoy TypeScript

Run an Envoy-compatible proxy for HTTP, gRPC and TCP in Node.js. Start with listeners and upstream clusters in YAML, then update live routes and endpoints through xDS.

Node.js 22.0+ · [`envoy-typescript` on npm](https://www.npmjs.com/package/envoy-typescript) · [Quick start](#quick-start) · [Install from source](#install-from-source) · [CLI](#command-line) · [Features](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/FEATURES.md) · [Guide](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/GUIDE.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE)

To embed the proxy in an application, run `npm install envoy-typescript`.

## Quick start

Send a request through a local proxy and check that the Node.js server replies with `Hello from the upstream`. Open three terminals and start the server in the first one.

```sh
node --input-type=module <<'EOF'
import { createServer } from 'node:http';
createServer((_, response) => response.end('Hello from the upstream'))
  .listen(8080, '127.0.0.1');
EOF
```

In the second terminal, build and start the proxy from the repository root. The [sample configuration](examples/bootstrap.yaml) sends traffic from port `10000` to the server on `8080`.

```sh
npm ci
npm run build
npm start -- --config-path examples/bootstrap.yaml
```

In the third terminal, call the proxy.

```sh
curl --fail --show-error http://127.0.0.1:10000/
```

The server replies `Hello from the upstream`. Press Ctrl+C in the first two terminals to stop both processes.

## Command line

After `npm run build`, use `node dist/bin.js --help` for options or `node dist/bin.js --version` to check the version. The installed command is `envoy`.

Use `--config-path` for the bootstrap file and `--service-zone` for the local zone. The [Istio routing demo](https://github.com/Lakehouse-Typescript/istio-typescript) sends two requests through the proxy and uses a header to choose the backend.

## Install from source

### Run the local CLI

After `npm install` and `npm run build` in the repository root, use these commands to see the options and version for `envoy`.

```sh
npm run --silent cli -- --help
npm run --silent cli -- --version
```

### Test the npm archive

Pack the checkout and install the archive in a temporary project. The final command prints the version of `envoy` from that project.

```sh
npm install
app=$(mktemp -d)
npm pack --silent --pack-destination "$app"
npm --prefix "$app" install "$app"/*.tgz
"$app/node_modules/.bin/envoy" --version
```

## Guides

[Configure routes](docs/routing.md) · [Discover clusters with xDS](docs/xds.md) · [Inspect the bootstrap](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/GUIDE.md#inspect-a-bootstrap-before-starting-the-proxy) · [Development](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/GUIDE.md#development)
