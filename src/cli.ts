#!/usr/bin/env node
import { createRequire } from 'node:module';
import { cliName } from './cli-name.js';

import { readBootstrap } from './config.js';
import { EnvoyProxy } from './proxy.js';

function usage(): void {
  process.stdout.write(`Usage: ${cliName} --config-path <bootstrap.yaml> [--service-zone <zone>]

Options:
  --config-path <file>   Read the bootstrap configuration
  --service-zone <zone>  Set the local service zone
  -h, --help             Show this help
  --version              Print the installed version

Example:
  ${cliName} --config-path bootstrap.yaml --service-zone local
`);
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
    } else {
      return { help, error: `Unknown argument ${argument}` };
    }
  }
  return {
    ...(configPath === undefined ? {} : { configPath }),
    ...(serviceZone === undefined ? {} : { serviceZone }),
    help,
  };
}

export async function main(args = process.argv.slice(2)): Promise<void> {
  if (args.length === 1 && args[0] === '--version') {
    const { version } = createRequire(import.meta.url)('../package.json') as { version: string };
    console.log(version);
    return;
  }
  const options = parseArguments(args);
  if (options.help || options.error || !options.configPath) {
    if (options.help) {
      usage();
    } else {
      const reason = options.error ?? 'Provide --config-path <bootstrap.yaml>';
      process.stderr.write(`${cliName}: ${reason}. Run ${cliName} --help for usage.\n`);
      process.exitCode = 2;
    }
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
