# Envoy TypeScript — HTTP, gRPC and TCP proxy for Node.js

Route traffic through an Envoy-compatible proxy. Configure listeners and upstream clusters in YAML, then use xDS to update routes and endpoints while the proxy runs.

Node.js 22.0+ · [`envoy-typescript` on npm](https://www.npmjs.com/package/envoy-typescript) · [Quick start](#quick-start) · [Features](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/FEATURES.md) · [Guide](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/GUIDE.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE)

Install the library with `npm install envoy-typescript` or run the sample proxy from source.

## Quick start

Start a local HTTP server on port `8080`.

```sh
node --input-type=module <<'EOF'
import { createServer } from 'node:http';
createServer((_, response) => response.end('Hello from the upstream'))
  .listen(8080, '127.0.0.1');
EOF
```

In a second terminal, run the proxy from this checkout. The [sample configuration](examples/bootstrap.yaml) forwards requests from port `10000` to the server.

```sh
npm ci
npm run build
npm start -- --config-path examples/bootstrap.yaml
```

Send a request from a third terminal.

```sh
curl --fail --show-error http://127.0.0.1:10000/
```

You’ll see `Hello from the upstream`. Press Ctrl+C in each server terminal to finish.

## Guides

[Configure routes](docs/routing.md) · [Discover clusters with xDS](docs/xds.md) · [Inspect the bootstrap](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/GUIDE.md#inspect-a-bootstrap-before-starting-the-proxy) · [Development](https://github.com/Lakehouse-Typescript/envoy-typescript/blob/main/GUIDE.md#development)
