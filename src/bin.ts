#!/usr/bin/env node
import { cliName } from './cli-name.js';

import { main } from './cli.js';

main().catch((error: unknown) => {
  const detail = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${cliName}: ${detail}\n`);
  process.exitCode = 1;
});
