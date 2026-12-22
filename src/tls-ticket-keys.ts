import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import type { Server as TlsServer } from 'node:tls';
import { ConfigurationError } from './config.js';

interface NativeTicketKeyBinding {
  attach(context: unknown, keys: Buffer[]): boolean;
}

interface InternalTlsServer extends TlsServer {
  _sharedCreds?: {
    context?: {
      _external?: unknown;
    };
  };
}

let nativeBinding: NativeTicketKeyBinding | undefined;

function loadNativeBinding(): NativeTicketKeyBinding {
  if (nativeBinding !== undefined) return nativeBinding;
  const addonPath = fileURLToPath(new URL('../build/Release/envoy_ticket_keys.node', import.meta.url));
  try {
    const loaded = createRequire(import.meta.url)(addonPath) as Partial<NativeTicketKeyBinding>;
    if (typeof loaded.attach !== 'function') throw new Error('the native addon has no attach function');
    nativeBinding = { attach: loaded.attach };
    return nativeBinding;
  } catch (error) {
    const detail = error instanceof Error ? ` (${error.message})` : '';
    throw new ConfigurationError(
      `downstream TLS session ticket keys need the native addon built during npm install${detail}`,
    );
  }
}

export function installDownstreamSessionTicketKeys(
  server: TlsServer,
  keys: Buffer[] | undefined,
): void {
  if (keys === undefined) return;
  const nativeContext = (server as InternalTlsServer)._sharedCreds?.context?._external;
  if (nativeContext === undefined) {
    throw new ConfigurationError('the downstream TLS server does not expose its native secure context');
  }
  const installed = loadNativeBinding().attach(nativeContext, keys);
  if (!installed) throw new ConfigurationError('could not install downstream TLS session ticket keys');
}
