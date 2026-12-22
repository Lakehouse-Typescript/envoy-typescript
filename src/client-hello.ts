import type { Socket } from 'node:net';

export interface ClientHelloInfo {
  transportProtocol: 'tls' | 'raw_buffer';
  serverName?: string;
  applicationProtocols: string[];
  cipherSuites?: number[];
  signatureAlgorithms?: number[];
  supportedGroups?: number[];
  supportedVersions?: number[];
  malformed: boolean;
  timedOut?: boolean;
}

type ParseResult = { kind: 'incomplete' } | { kind: 'malformed' } | { kind: 'complete'; info: ClientHelloInfo };

function readNameList(buffer: Buffer, start: number, end: number): string | undefined {
  if (start + 2 > end) return undefined;
  const listLength = buffer.readUInt16BE(start);
  let offset = start + 2;
  const listEnd = offset + listLength;
  if (listEnd > end) return undefined;
  while (offset < listEnd) {
    if (offset + 3 > listEnd) return undefined;
    const nameType = buffer[offset];
    const nameLength = buffer.readUInt16BE(offset + 1);
    offset += 3;
    if (offset + nameLength > listEnd) return undefined;
    if (nameType === 0) {
      if (nameLength === 0) return undefined;
      return buffer.subarray(offset, offset + nameLength).toString('ascii').toLowerCase();
    }
    offset += nameLength;
  }
  return undefined;
}

function readApplicationProtocols(buffer: Buffer, start: number, end: number): string[] | undefined {
  if (start + 2 > end) return undefined;
  const listLength = buffer.readUInt16BE(start);
  let offset = start + 2;
  const listEnd = offset + listLength;
  if (listEnd > end) return undefined;
  const protocols: string[] = [];
  while (offset < listEnd) {
    const protocolLength = buffer[offset];
    offset += 1;
    if (protocolLength === 0 || offset + protocolLength > listEnd) return undefined;
    protocols.push(buffer.subarray(offset, offset + protocolLength).toString('latin1'));
    offset += protocolLength;
  }
  return protocols;
}

function readUint16Vector(buffer: Buffer, start: number, end: number): number[] | undefined {
  if (start + 2 > end) return undefined;
  const vectorLength = buffer.readUInt16BE(start);
  let offset = start + 2;
  const vectorEnd = offset + vectorLength;
  if (vectorEnd !== end || vectorLength === 0 || vectorLength % 2 !== 0) return undefined;
  const values: number[] = [];
  while (offset < vectorEnd) {
    values.push(buffer.readUInt16BE(offset));
    offset += 2;
  }
  return values;
}

function readSupportedVersions(buffer: Buffer, start: number, end: number): number[] | undefined {
  if (start + 1 > end) return undefined;
  const vectorLength = buffer[start]!;
  let offset = start + 1;
  const vectorEnd = offset + vectorLength;
  if (vectorEnd !== end || vectorLength === 0 || vectorLength % 2 !== 0) return undefined;
  const versions: number[] = [];
  while (offset < vectorEnd) {
    versions.push(buffer.readUInt16BE(offset));
    offset += 2;
  }
  return versions;
}

function parseClientHelloBody(body: Buffer): ClientHelloInfo | undefined {
  let offset = 0;
  if (body.length < 34) return undefined;
  offset += 34;
  if (offset >= body.length) return undefined;
  const sessionIdLength = body[offset];
  offset += 1 + sessionIdLength;
  if (offset > body.length) return undefined;
  if (offset + 2 > body.length) return undefined;
  const cipherSuitesLength = body.readUInt16BE(offset);
  if (cipherSuitesLength === 0 || cipherSuitesLength % 2 !== 0) return undefined;
  if (offset + 2 + cipherSuitesLength > body.length) return undefined;
  const cipherSuites: number[] = [];
  for (let suiteOffset = offset + 2; suiteOffset < offset + 2 + cipherSuitesLength; suiteOffset += 2) {
    cipherSuites.push(body.readUInt16BE(suiteOffset));
  }
  offset += 2 + cipherSuitesLength;
  if (offset >= body.length) return undefined;
  const compressionMethodsLength = body[offset];
  if (compressionMethodsLength === 0 || offset + 1 + compressionMethodsLength > body.length) return undefined;
  offset += 1 + compressionMethodsLength;
  if (offset === body.length) {
    return { transportProtocol: 'tls', applicationProtocols: [], cipherSuites, malformed: false };
  }
  if (offset + 2 > body.length) return undefined;
  const extensionsLength = body.readUInt16BE(offset);
  offset += 2;
  const extensionsEnd = offset + extensionsLength;
  if (extensionsEnd !== body.length) return undefined;

  let serverName: string | undefined;
  let applicationProtocols: string[] = [];
  let signatureAlgorithms: number[] | undefined;
  let supportedGroups: number[] | undefined;
  let supportedVersions: number[] | undefined;
  while (offset < extensionsEnd) {
    if (offset + 4 > extensionsEnd) return undefined;
    const extensionType = body.readUInt16BE(offset);
    const extensionLength = body.readUInt16BE(offset + 2);
    offset += 4;
    const extensionEnd = offset + extensionLength;
    if (extensionEnd > extensionsEnd) return undefined;
    if (extensionType === 0) {
      if (serverName !== undefined) return undefined;
      serverName = readNameList(body, offset, extensionEnd);
      if (serverName === undefined) return undefined;
    } else if (extensionType === 16) {
      if (applicationProtocols.length > 0) return undefined;
      const parsedProtocols = readApplicationProtocols(body, offset, extensionEnd);
      if (parsedProtocols === undefined) return undefined;
      applicationProtocols = parsedProtocols;
    } else if (extensionType === 13) {
      if (signatureAlgorithms !== undefined) return undefined;
      signatureAlgorithms = readUint16Vector(body, offset, extensionEnd);
      if (signatureAlgorithms === undefined) return undefined;
    } else if (extensionType === 10) {
      if (supportedGroups !== undefined) return undefined;
      supportedGroups = readUint16Vector(body, offset, extensionEnd);
      if (supportedGroups === undefined) return undefined;
    } else if (extensionType === 43) {
      if (supportedVersions !== undefined) return undefined;
      supportedVersions = readSupportedVersions(body, offset, extensionEnd);
      if (supportedVersions === undefined) return undefined;
    }
    offset = extensionEnd;
  }
  return {
    transportProtocol: 'tls',
    ...(serverName === undefined ? {} : { serverName }),
    applicationProtocols,
    cipherSuites,
    ...(signatureAlgorithms === undefined ? {} : { signatureAlgorithms }),
    ...(supportedGroups === undefined ? {} : { supportedGroups }),
    ...(supportedVersions === undefined ? {} : { supportedVersions }),
    malformed: false,
  };
}

function parseClientHello(buffer: Buffer, maxClientHelloSize: number): ParseResult {
  if (buffer.length === 0) return { kind: 'incomplete' };
  if (buffer[0] !== 22) {
    return { kind: 'complete', info: { transportProtocol: 'raw_buffer', applicationProtocols: [], malformed: false } };
  }
  if (buffer.length < 5) return { kind: 'incomplete' };

  const handshakeParts: Buffer[] = [];
  let handshakeLength = 0;
  let recordOffset = 0;
  while (recordOffset < buffer.length) {
    if (buffer.length < recordOffset + 5) return { kind: 'incomplete' };
    const contentType = buffer[recordOffset];
    const majorVersion = buffer[recordOffset + 1];
    const recordLength = buffer.readUInt16BE(recordOffset + 3);
    if (contentType !== 22 || majorVersion !== 3 || recordLength === 0 || recordLength > 18_432) {
      return { kind: 'malformed' };
    }
    const recordEnd = recordOffset + 5 + recordLength;
    if (buffer.length < recordEnd) return { kind: 'incomplete' };
    handshakeParts.push(buffer.subarray(recordOffset + 5, recordEnd));
    handshakeLength += recordLength;
    if (handshakeLength + 4 > maxClientHelloSize) return { kind: 'malformed' };
    recordOffset = recordEnd;

    if (handshakeLength < 4) continue;
    const handshake = Buffer.concat(handshakeParts, handshakeLength);
    if (handshake[0] !== 1) return { kind: 'malformed' };
    const clientHelloLength = handshake.readUIntBE(1, 3);
    if (clientHelloLength + 4 > maxClientHelloSize) return { kind: 'malformed' };
    if (handshakeLength < clientHelloLength + 4) continue;
    const info = parseClientHelloBody(handshake.subarray(4, clientHelloLength + 4));
    return info === undefined ? { kind: 'malformed' } : { kind: 'complete', info };
  }
  return { kind: 'incomplete' };
}

export function inspectClientHello(
  socket: Socket,
  options: { maxClientHelloSize: number; timeoutMs: number; continueOnTimeout: boolean },
): Promise<ClientHelloInfo | undefined> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let bufferedLength = 0;
    let settled = false;
    const finish = (info: ClientHelloInfo | undefined, error?: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
      if (error !== undefined) reject(error);
      else resolve(info);
    };
    const onError = (error: Error): void => finish(undefined, error);
    const onEnd = (): void => finish({ transportProtocol: 'raw_buffer', applicationProtocols: [], malformed: true });
    const onData = (chunk: Buffer): void => {
      chunks.push(chunk);
      bufferedLength += chunk.length;
      const buffer = Buffer.concat(chunks, bufferedLength);
      const parsed = parseClientHello(buffer, options.maxClientHelloSize);
      if (parsed.kind === 'incomplete') {
        if (bufferedLength > options.maxClientHelloSize + 5) {
          socket.pause();
          socket.unshift(buffer);
          finish({ transportProtocol: 'raw_buffer', applicationProtocols: [], malformed: true });
        }
        return;
      }
      socket.pause();
      socket.unshift(buffer);
      if (parsed.kind === 'malformed') {
        finish({ transportProtocol: 'raw_buffer', applicationProtocols: [], malformed: true });
      } else {
        finish(parsed.info);
      }
    };
    const timer = options.timeoutMs === 0 ? undefined : setTimeout(() => {
      socket.pause();
      if (bufferedLength > 0) socket.unshift(Buffer.concat(chunks, bufferedLength));
      finish(options.continueOnTimeout
        ? undefined
        : { transportProtocol: 'raw_buffer', applicationProtocols: [], malformed: true, timedOut: true });
    }, options.timeoutMs);
    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
    socket.resume();
  });
}
