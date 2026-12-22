import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { isIP, type Socket } from 'node:net';

interface OriginalDestinationAddress {
  address: string;
  port: number;
}

interface NativeOriginalDestinationBinding {
  getOriginalDestination(fileDescriptor: number): OriginalDestinationAddress | null;
}

interface InternalSocket extends Socket {
  _handle?: { fd?: number };
}

let nativeBinding: NativeOriginalDestinationBinding | null | undefined;

function loadNativeBinding(): NativeOriginalDestinationBinding | undefined {
  if (nativeBinding !== undefined) return nativeBinding ?? undefined;
  const addonPath = fileURLToPath(new URL('../build/Release/envoy_ticket_keys.node', import.meta.url));
  try {
    const loaded = createRequire(import.meta.url)(addonPath) as Partial<NativeOriginalDestinationBinding>;
    nativeBinding = typeof loaded.getOriginalDestination === 'function'
      ? { getOriginalDestination: loaded.getOriginalDestination }
      : null;
  } catch {
    nativeBinding = null;
  }
  return nativeBinding ?? undefined;
}

function isValidOriginalDestination(value: OriginalDestinationAddress | null | undefined): value is OriginalDestinationAddress {
  return value !== null && value !== undefined
    && isIP(value.address) !== 0
    && Number.isInteger(value.port)
    && value.port >= 0
    && value.port <= 65_535;
}

export function originalDestinationForSocket(socket: Socket): OriginalDestinationAddress | undefined {
  const fileDescriptor = (socket as InternalSocket)._handle?.fd;
  if (fileDescriptor !== undefined && fileDescriptor >= 0) {
    try {
      const originalDestination = loadNativeBinding()?.getOriginalDestination(fileDescriptor);
      if (isValidOriginalDestination(originalDestination)) return originalDestination;
    } catch {
    }
  }
  const address = socket.localAddress;
  const port = socket.localPort;
  if (address === undefined || port === undefined || isIP(address) === 0) return undefined;
  return { address, port };
}
