import { createRequire } from 'node:module';
import { Socket as DgramSocket, createSocket as createUdpSocket } from 'node:dgram';
import { fileURLToPath } from 'node:url';

interface NativeTransparentUdpBinding {
  supportsTransparentUdpSource(family: 'udp4' | 'udp6'): boolean;
  createTransparentUdpSocket(family: 'udp4' | 'udp6'): number;
  sendUdpDatagramWithSource(
    fileDescriptor: number,
    payload: Buffer,
    destinationAddress: string,
    destinationPort: number,
    sourceAddress: string,
  ): number;
}

let nativeBinding: NativeTransparentUdpBinding | null | undefined;

function loadNativeBinding(): NativeTransparentUdpBinding | undefined {
  if (nativeBinding !== undefined) return nativeBinding ?? undefined;
  const addonPath = fileURLToPath(new URL('../build/Release/envoy_ticket_keys.node', import.meta.url));
  try {
    const loaded = createRequire(import.meta.url)(addonPath) as Partial<NativeTransparentUdpBinding>;
    nativeBinding = typeof loaded.supportsTransparentUdpSource === 'function'
      && typeof loaded.createTransparentUdpSocket === 'function'
      && typeof loaded.sendUdpDatagramWithSource === 'function'
      ? {
        supportsTransparentUdpSource: loaded.supportsTransparentUdpSource,
        createTransparentUdpSocket: loaded.createTransparentUdpSocket,
        sendUdpDatagramWithSource: loaded.sendUdpDatagramWithSource,
      }
      : null;
  } catch {
    nativeBinding = null;
  }
  return nativeBinding ?? undefined;
}

export function supportsTransparentUdpSource(family: 'udp4' | 'udp6'): boolean {
  return loadNativeBinding()?.supportsTransparentUdpSource(family) ?? false;
}

export function createTransparentUdpSocket(family: 'udp4' | 'udp6'): {
  socket: DgramSocket;
  fileDescriptor: number;
  isListening: boolean;
} {
  const binding = loadNativeBinding();
  if (binding === undefined) throw new Error('the native transparent UDP socket support is unavailable');
  const fileDescriptor = binding.createTransparentUdpSocket(family);
  const socket = createUdpSocket(family);
  let isListening = false;
  socket.once('listening', () => {
    isListening = true;
  });
  try {
    socket.bind({ fd: fileDescriptor });
  } catch (error) {
    try {
      socket.close();
    } catch {
    }
    throw error;
  }
  return { socket, fileDescriptor, isListening };
}

export function sendUdpDatagramWithSource(
  fileDescriptor: number,
  payload: Buffer,
  destinationAddress: string,
  destinationPort: number,
  sourceAddress: string,
): void {
  const binding = loadNativeBinding();
  if (binding === undefined) throw new Error('the native transparent UDP socket support is unavailable');
  const sentBytes = binding.sendUdpDatagramWithSource(
    fileDescriptor,
    payload,
    destinationAddress,
    destinationPort,
    sourceAddress,
  );
  if (sentBytes !== payload.length) {
    throw new Error(`transparent UDP send transmitted ${sentBytes} of ${payload.length} bytes`);
  }
}
