#!/usr/bin/env node

import { pathToFileURL } from 'node:url';
import { readBootstrap } from './config.js';
import { EnvoyProxy } from './proxy.js';

function usage(): void {
  process.stdout.write('Usage: envoy-typescript --config-path <bootstrap.yaml> [--service-zone <zone>]\n');
}

function parseArguments(args: string[]): {
  configPath?: string;
  serviceZone?: string;
  help: boolean;
  error?: string;
} {
  let configPath: string | undefined;
  let serviceZone: string | undefined;
  let help = false;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === '--help' || argument === '-h') {
      help = true;
    } else if (argument === '--config-path' || argument === '-c') {
      const value = args[index + 1];
      if (value === undefined || value.startsWith('--')) {
        return { help, error: `${argument} requires a bootstrap path` };
      }
      configPath = value;
      index += 1;
    } else if (argument.startsWith('--config-path=')) {
      configPath = argument.slice('--config-path='.length);
    } else if (argument === '--service-zone') {
      const value = args[index + 1];
      if (value === undefined || value.startsWith('--') || value.length === 0) {
        return { help, error: '--service-zone requires a zone name' };
      }
      serviceZone = value;
      index += 1;
    } else if (argument.startsWith('--service-zone=')) {
      serviceZone = argument.slice('--service-zone='.length);
      if (serviceZone.length === 0) return { help, error: '--service-zone requires a zone name' };
    }
  }
  return {
    ...(configPath === undefined ? {} : { configPath }),
    ...(serviceZone === undefined ? {} : { serviceZone }),
    help,
  };
}

export async function main(args = process.argv.slice(2)): Promise<void> {
  const options = parseArguments(args);
  if (options.help || options.error || !options.configPath) {
    usage();
    if (!options.help) process.exitCode = 2;
    if (options.error) process.stderr.write(`${options.error}\n`);
    return;
  }
  const config = await readBootstrap(options.configPath);
  const proxy = new EnvoyProxy(config, options.serviceZone === undefined ? {} : { serviceZone: options.serviceZone });
  const addresses = await proxy.start();
  for (const listener of addresses) {
    process.stdout.write(`${listener.name} listening on ${listener.address}:${listener.port}\n`);
  }
  const adminAddress = proxy.adminAddress();
  if (adminAddress !== undefined) {
    process.stdout.write(`${adminAddress.name} listening on ${adminAddress.address}:${adminAddress.port}\n`);
  }
  let stopping = false;
  const stop = async (): Promise<void> => {
    if (stopping) return;
    stopping = true;
    await proxy.stop();
  };
  process.once('SIGINT', () => void stop().then(() => { process.exitCode = 0; }));
  process.once('SIGTERM', () => void stop().then(() => { process.exitCode = 0; }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error: unknown) => {
    const detail = error instanceof Error ? error.message : String(error);
    process.stderr.write(`envoy-typescript: ${detail}\n`);
    process.exitCode = 1;
  });
}
