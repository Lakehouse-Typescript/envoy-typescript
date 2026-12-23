#!/usr/bin/env node

import { main } from './cli.js';

main().catch((error: unknown) => {
  const detail = error instanceof Error ? error.message : String(error);
  process.stderr.write(`envoy-typescript: ${detail}\n`);
  process.exitCode = 1;
});
