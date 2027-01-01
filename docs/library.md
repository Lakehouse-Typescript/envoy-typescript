# Library use

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

Run this example from the repository root to load `examples/bootstrap.yaml`.

On this page

- [Live configuration updates](#live-configuration-updates)

```ts
import { EnvoyProxy, readBootstrap } from 'envoy-typescript';

const config = await readBootstrap('examples/bootstrap.yaml');
const proxy = new EnvoyProxy(config);
const listeners = await proxy.start();

process.stdout.write(`Serving on port ${listeners[0].port}\n`);
await proxy.stop();
```

Zone-aware routing can use the proxy zone from `node.locality.zone` or an
explicit `serviceZone` option, which takes precedence.

```ts
const zoneAwareProxy = new EnvoyProxy(config, { serviceZone: 'zone-a' });
```

When `bootstrap.admin.address` is configured, `proxy.adminAddress()` returns
its bound address after startup. This address is reported separately from the
data-plane listener list returned by `start()`.

## Live configuration updates

Use `updateConfig` to publish a normalized configuration returned by
`normalizeBootstrap`, `parseBootstrap`, or `readBootstrap` while the proxy is running.

```ts
const nextConfig = await readBootstrap('examples/bootstrap.yaml');
await proxy.updateConfig(nextConfig);
```

The proxy prepares replacement cluster resources before publishing the new route and
cluster generation. Requests already using a cluster finish with their existing upstream
resources, and subsequent requests use the published configuration. The listener layout
and transport settings remain active during the update.
