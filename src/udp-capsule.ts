const maximumDatagramLength = 65_535;
const maximumQuicVarint = (1n << 62n) - 1n;

interface QuicVarint {
  value: bigint;
  byteLength: number;
}

function quicVarintByteLength(firstByte: number): number {
  return 1 << (firstByte >> 6);
}

function readQuicVarint(buffer: Buffer): QuicVarint | undefined {
  if (buffer.length === 0) return undefined;
  const byteLength = quicVarintByteLength(buffer[0]!);
  if (buffer.length < byteLength) return undefined;
  let value = BigInt(buffer[0]! & 0x3f);
  for (let index = 1; index < byteLength; index += 1) {
    value = (value << 8n) | BigInt(buffer[index]!);
  }
  return { value, byteLength };
}

function encodeQuicVarint(value: bigint): Buffer {
  if (value < 0n || value > maximumQuicVarint) throw new RangeError('QUIC variable integer is out of range');
  const byteLength = value < 64n ? 1 : value < 16_384n ? 2 : value < 1_073_741_824n ? 4 : 8;
  const output = Buffer.allocUnsafe(byteLength);
  let remaining = value;
  for (let index = byteLength - 1; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  output[0] = output[0]! | (byteLength === 1 ? 0 : byteLength === 2 ? 0x40 : byteLength === 4 ? 0x80 : 0xc0);
  return output;
}

export function encodedUdpDatagramCapsuleLength(datagramLength: number): number {
  if (!Number.isSafeInteger(datagramLength) || datagramLength < 0) {
    throw new RangeError('UDP datagram length is out of range');
  }
  const payloadLength = datagramLength + 1;
  return 2 + encodeQuicVarint(BigInt(payloadLength)).length + datagramLength;
}

export function encodeUdpDatagramCapsule(datagram: Buffer): Buffer {
  const payloadLength = datagram.length + 1;
  const capsuleLength = encodeQuicVarint(BigInt(payloadLength));
  return Buffer.concat([Buffer.from([0]), capsuleLength, Buffer.from([0]), datagram]);
}

export class UdpDatagramCapsuleDecoder {
  private header = Buffer.alloc(0);
  private capsuleType: bigint | undefined;
  private remainingBytes = 0n;
  private collectPayload = false;
  private payload: Buffer[] = [];
  private payloadLength = 0;

  push(input: Buffer): Buffer[] {
    const output: Buffer[] = [];
    let offset = 0;
    while (offset < input.length || this.header.length > 0 && this.capsuleType === undefined) {
      if (this.capsuleType === undefined) {
        const parsedType = this.readHeaderVarint(input, offset);
        if (parsedType === undefined) break;
        offset += parsedType.byteLength;
        this.capsuleType = parsedType.value;
      }
      if (this.remainingBytes === 0n && this.payload.length === 0 && this.payloadLength === 0) {
        const parsedLength = this.readHeaderVarint(input, offset);
        if (parsedLength === undefined) break;
        offset += parsedLength.byteLength;
        this.remainingBytes = parsedLength.value;
        this.collectPayload = this.capsuleType === 0n && parsedLength.value <= BigInt(maximumDatagramLength + 8);
        if (this.collectPayload) this.payload = [];
        if (this.remainingBytes === 0n) {
          this.finishCapsule(output);
          continue;
        }
      }
      const availableBytes = input.length - offset;
      if (availableBytes === 0) break;
      const take = Number(this.remainingBytes < BigInt(availableBytes) ? this.remainingBytes : BigInt(availableBytes));
      if (this.collectPayload) {
        this.payload.push(input.subarray(offset, offset + take));
        this.payloadLength += take;
      }
      offset += take;
      this.remainingBytes -= BigInt(take);
      if (this.remainingBytes === 0n) this.finishCapsule(output);
    }
    return output;
  }

  private readHeaderVarint(input: Buffer, offset: number): QuicVarint | undefined {
    const available = input.subarray(offset);
    const candidate = this.header.length === 0
      ? available
      : Buffer.concat([this.header, available.subarray(0, Math.max(0, 8 - this.header.length))]);
    const parsed = readQuicVarint(candidate);
    if (parsed === undefined) {
      this.header = Buffer.from(candidate);
      return undefined;
    }
    const consumedFromInput = Math.max(0, parsed.byteLength - this.header.length);
    this.header = Buffer.alloc(0);
    return { value: parsed.value, byteLength: consumedFromInput };
  }

  private finishCapsule(output: Buffer[]): void {
    if (this.capsuleType === 0n && this.collectPayload && this.payloadLength > 0) {
      const payload = this.payload.length === 1 ? this.payload[0]! : Buffer.concat(this.payload, this.payloadLength);
      const contextId = readQuicVarint(payload);
      if (contextId !== undefined && contextId.byteLength <= payload.length && contextId.value === 0n) {
        output.push(Buffer.from(payload.subarray(contextId.byteLength)));
      }
    }
    this.capsuleType = undefined;
    this.remainingBytes = 0n;
    this.collectPayload = false;
    this.payload = [];
    this.payloadLength = 0;
  }
}
