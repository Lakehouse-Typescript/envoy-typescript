import { isIP } from 'node:net';
import type { Socket } from 'node:net';
import { ipAddressBytes } from './ip.js';

const proxyV1Signature = Buffer.from('PROXY ');
const proxyV2Signature = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);
const maximumV1HeaderLength = 107;

export interface ProxyProtocolAddressTuple {
  sourceAddress: string;
  sourcePort: number;
  destinationAddress: string;
  destinationPort: number;
}

export interface ParsedProxyProtocolHeader {
  version: 'V1' | 'V2';
  addresses?: ProxyProtocolAddressTuple;
  tlvs: Array<{ type: number; value: Buffer }>;
}

type HeaderParseResult =
  | { kind: 'incomplete' }
  | { kind: 'none' }
  | { kind: 'malformed' }
  | { kind: 'header'; header: ParsedProxyProtocolHeader; length: number };

function bufferStartsWithPrefix(buffer: Buffer, signature: Buffer): boolean {
  if (buffer.length > signature.length) return false;
  return buffer.equals(signature.subarray(0, buffer.length));
}

function parsePort(value: string): number | undefined {
  if (!/^\d+$/.test(value)) return undefined;
  const port = Number(value);
  return port <= 65_535 ? port : undefined;
}

function isUnicastAddress(address: string): boolean {
  const family = isIP(address);
  const bytes = ipAddressBytes(address);
  if (family === 4 && bytes !== undefined) return bytes[0]! > 0 && bytes[0]! < 224;
  return family === 6 && bytes !== undefined && bytes[0] !== 0xff && bytes.some((byte) => byte !== 0);
}

function parseV1(buffer: Buffer): HeaderParseResult {
  const lineEnd = buffer.indexOf('\r\n');
  if (lineEnd === -1) return buffer.length >= maximumV1HeaderLength ? { kind: 'malformed' } : { kind: 'incomplete' };
  if (lineEnd + 2 > maximumV1HeaderLength) return { kind: 'malformed' };
  const fields = buffer.subarray(0, lineEnd).toString('ascii').split(' ');
  if (fields[0] !== 'PROXY') return { kind: 'malformed' };
  if (fields.length === 2 && fields[1] === 'UNKNOWN') {
    return { kind: 'header', header: { version: 'V1', tlvs: [] }, length: lineEnd + 2 };
  }
  if (fields.length !== 6 || (fields[1] !== 'TCP4' && fields[1] !== 'TCP6')) return { kind: 'malformed' };
  const sourceAddress = fields[2]!;
  const destinationAddress = fields[3]!;
  const sourcePort = parsePort(fields[4]!);
  const destinationPort = parsePort(fields[5]!);
  const expectedFamily = fields[1] === 'TCP4' ? 4 : 6;
  if (isIP(sourceAddress) !== expectedFamily || isIP(destinationAddress) !== expectedFamily
    || !isUnicastAddress(sourceAddress) || !isUnicastAddress(destinationAddress)
    || sourcePort === undefined || destinationPort === undefined) return { kind: 'malformed' };
  return {
    kind: 'header',
    header: {
      version: 'V1',
      addresses: { sourceAddress, sourcePort, destinationAddress, destinationPort },
      tlvs: [],
    },
    length: lineEnd + 2,
  };
}

function parseV2Tlvs(buffer: Buffer, offset: number, end: number): Array<{ type: number; value: Buffer }> | undefined {
  const tlvs: Array<{ type: number; value: Buffer }> = [];
  while (offset < end) {
    if (offset + 3 > end) return undefined;
    const type = buffer[offset]!;
    const length = buffer.readUInt16BE(offset + 1);
    offset += 3;
    if (offset + length > end) return undefined;
    tlvs.push({ type, value: Buffer.from(buffer.subarray(offset, offset + length)) });
    offset += length;
  }
  return tlvs;
}

function parseV2(buffer: Buffer): HeaderParseResult {
  if (buffer.length < 16) return { kind: 'incomplete' };
  const versionCommand = buffer[12]!;
  const addressProtocol = buffer[13]!;
  if ((versionCommand >> 4) !== 2) return { kind: 'malformed' };
  const command = versionCommand & 0x0f;
  if (command !== 0 && command !== 1) return { kind: 'malformed' };
  const payloadLength = buffer.readUInt16BE(14);
  const fullLength = 16 + payloadLength;
  if (buffer.length < fullLength) return { kind: 'incomplete' };

  let addressLength = 0;
  let addresses: ProxyProtocolAddressTuple | undefined;
  if (command === 0) {
    return { kind: 'header', header: { version: 'V2', tlvs: [] }, length: fullLength };
  }
  if (command === 1) {
    const family = addressProtocol >> 4;
    const transport = addressProtocol & 0x0f;
    if (transport !== 1 && transport !== 2) return { kind: 'malformed' };
    if (family === 1) {
      addressLength = 12;
      if (payloadLength < addressLength) return { kind: 'malformed' };
      addresses = {
        sourceAddress: [...buffer.subarray(16, 20)].join('.'),
        destinationAddress: [...buffer.subarray(20, 24)].join('.'),
        sourcePort: buffer.readUInt16BE(24),
        destinationPort: buffer.readUInt16BE(26),
      };
      if (!isUnicastAddress(addresses.sourceAddress) || !isUnicastAddress(addresses.destinationAddress)) {
        return { kind: 'malformed' };
      }
    } else if (family === 2) {
      addressLength = 36;
      if (payloadLength < addressLength) return { kind: 'malformed' };
      addresses = {
        sourceAddress: formatIpv6(buffer.subarray(16, 32)),
        destinationAddress: formatIpv6(buffer.subarray(32, 48)),
        sourcePort: buffer.readUInt16BE(48),
        destinationPort: buffer.readUInt16BE(50),
      };
      if (!isUnicastAddress(addresses.sourceAddress) || !isUnicastAddress(addresses.destinationAddress)) {
        return { kind: 'malformed' };
      }
    } else {
      return { kind: 'malformed' };
    }
  } else if (addressProtocol !== 0) {
    return { kind: 'malformed' };
  }
  const tlvs = parseV2Tlvs(buffer, 16 + addressLength, fullLength);
  if (tlvs === undefined) return { kind: 'malformed' };
  return {
    kind: 'header',
    header: {
      version: 'V2',
      ...(addresses === undefined ? {} : { addresses }),
      tlvs,
    },
    length: fullLength,
  };
}

function formatIpv6(bytes: Buffer): string {
  if (bytes.subarray(0, 10).every((byte) => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return `::ffff:${[...bytes.subarray(12)].join('.')}`;
  }
  const groups: number[] = [];
  for (let offset = 0; offset < 16; offset += 2) groups.push(bytes.readUInt16BE(offset));
  let bestStart = -1;
  let bestLength = 1;
  for (let index = 0; index < groups.length;) {
    if (groups[index] !== 0) {
      index += 1;
      continue;
    }
    let end = index + 1;
    while (end < groups.length && groups[end] === 0) end += 1;
    if (end - index > bestLength) {
      bestStart = index;
      bestLength = end - index;
    }
    index = end;
  }
  if (bestStart === -1) return groups.map((group) => group.toString(16)).join(':');
  const left = groups.slice(0, bestStart).map((group) => group.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLength).map((group) => group.toString(16)).join(':');
  return `${left}::${right}`;
}

function parseHeader(buffer: Buffer, disallowedVersions: ReadonlySet<'V1' | 'V2'>): HeaderParseResult {
  if (buffer.length === 0) return { kind: 'incomplete' };
  const v1Allowed = !disallowedVersions.has('V1');
  const v2Allowed = !disallowedVersions.has('V2');
  const v1Prefix = v1Allowed && bufferStartsWithPrefix(buffer, proxyV1Signature);
  const v2Prefix = v2Allowed && bufferStartsWithPrefix(buffer, proxyV2Signature);
  const isV1 = v1Allowed && buffer.length >= proxyV1Signature.length
    && buffer.subarray(0, proxyV1Signature.length).equals(proxyV1Signature);
  const isV2 = v2Allowed && buffer.length >= proxyV2Signature.length
    && buffer.subarray(0, proxyV2Signature.length).equals(proxyV2Signature);
  if (isV1) return parseV1(buffer);
  if (isV2) return parseV2(buffer);
  return v1Prefix || v2Prefix ? { kind: 'incomplete' } : { kind: 'none' };
}

export function readProxyProtocolHeader(
  socket: Socket,
  options: {
    allowRequestsWithoutProxyProtocol: boolean;
    disallowedVersions: ReadonlySet<'V1' | 'V2'>;
    timeoutMs: number;
    continueOnTimeout: boolean;
  },
): Promise<ParsedProxyProtocolHeader | undefined> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let bufferedLength = 0;
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    const finish = (header?: ParsedProxyProtocolHeader, error?: Error): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
      if (error !== undefined) reject(error);
      else resolve(header);
    };
    const restore = (buffer: Buffer): void => {
      socket.pause();
      if (buffer.length > 0) socket.unshift(buffer);
    };
    const onError = (error: Error): void => finish(undefined, error);
    const onEnd = (): void => finish(undefined, new Error('incomplete PROXY protocol header'));
    const onData = (chunk: Buffer): void => {
      chunks.push(chunk);
      bufferedLength += chunk.length;
      const buffer = Buffer.concat(chunks, bufferedLength);
      const parsed = parseHeader(buffer, options.disallowedVersions);
      if (parsed.kind === 'incomplete') {
        if (bufferedLength > 65_551) {
          restore(buffer);
          finish(undefined, new Error('PROXY protocol header exceeds the maximum size'));
        }
        return;
      }
      if (parsed.kind === 'none') {
        restore(buffer);
        finish(undefined, options.allowRequestsWithoutProxyProtocol
          ? undefined
          : new Error('PROXY protocol header is required'));
        return;
      }
      if (parsed.kind === 'malformed') {
        restore(buffer);
        finish(undefined, new Error('malformed PROXY protocol header'));
        return;
      }
      restore(buffer.subarray(parsed.length));
      finish(parsed.header);
    };
    if (options.timeoutMs > 0) {
      timer = setTimeout(() => {
        if (options.allowRequestsWithoutProxyProtocol && options.continueOnTimeout) {
          const buffer = Buffer.concat(chunks, bufferedLength);
          restore(buffer);
          finish();
        } else {
          finish(undefined, new Error('timed out reading PROXY protocol header'));
        }
      }, options.timeoutMs);
    }
    socket.on('error', onError);
    socket.once('end', onEnd);
    socket.on('data', onData);
    socket.resume();
  });
}
