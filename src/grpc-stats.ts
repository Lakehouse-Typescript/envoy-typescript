import type { GrpcStatsConfig } from './config.js';

export interface GrpcMethodName {
  service: string;
  method: string;
}

export class GrpcFrameCounter {
  private readonly header = Buffer.allocUnsafe(5);
  private headerBytes = 0;
  private payloadBytesRemaining = 0;
  private messageCount = 0;
  private stopped = false;
  private connectStatusFrame = false;
  private connectStatusParts: Buffer[] = [];
  private connectStatusBytes = 0;
  private connectStatusFailed = false;

  constructor(private readonly connectResponse = false) {}

  get count(): number {
    return this.messageCount;
  }

  get connectSuccess(): boolean {
    return this.connectStatusFrame && !this.connectStatusFailed;
  }

  inspect(chunk: Buffer): number {
    if (this.stopped) return 0;
    let delta = 0;
    let offset = 0;
    while (offset < chunk.length && !this.stopped) {
      if (this.payloadBytesRemaining > 0) {
        const size = Math.min(this.payloadBytesRemaining, chunk.length - offset);
        if (this.connectResponse && this.connectStatusFrame && !this.connectStatusFailed) {
          this.connectStatusParts.push(Buffer.from(chunk.subarray(offset, offset + size)));
          this.connectStatusBytes += size;
        }
        this.payloadBytesRemaining -= size;
        offset += size;
        if (this.payloadBytesRemaining === 0 && this.connectResponse && this.connectStatusFrame) {
          this.finishConnectStatusFrame();
          this.stopped = true;
        }
        continue;
      }

      if (this.headerBytes === 0) {
        const flag = chunk[offset]!;
        if (!this.connectResponse && (flag & 0xfe) !== 0) return delta;
        this.header[0] = flag;
        this.headerBytes = 1;
        offset += 1;
        this.connectStatusFrame = this.connectResponse && (flag & 0x80) !== 0;
        if (!this.connectStatusFrame) {
          this.messageCount += 1;
          delta += 1;
        } else {
          this.connectStatusParts = [];
          this.connectStatusBytes = 0;
          this.connectStatusFailed = false;
        }
      }

      const copied = Math.min(5 - this.headerBytes, chunk.length - offset);
      chunk.copy(this.header, this.headerBytes, offset, offset + copied);
      this.headerBytes += copied;
      offset += copied;
      if (this.headerBytes !== 5) continue;

      const length = this.header.readUInt32BE(1);
      this.headerBytes = 0;
      this.payloadBytesRemaining = length;
      if (this.connectStatusFrame) {
        if (length === 0) {
          this.finishConnectStatusFrame();
          this.stopped = true;
        }
      } else if (length === 0) {
        this.payloadBytesRemaining = 0;
      }
    }
    return delta;
  }

  private finishConnectStatusFrame(): void {
    if (this.connectStatusFailed) return;
    try {
      const value: unknown = JSON.parse(Buffer.concat(this.connectStatusParts, this.connectStatusBytes).toString('utf8'));
      this.connectStatusFailed = value === null
        || typeof value !== 'object'
        || Array.isArray(value)
        || (() => {
          if (!Object.hasOwn(value, 'error')) return false;
          const error = (value as Record<string, unknown>).error;
          return error !== null
            && typeof error === 'object'
            && !Array.isArray(error)
            && Object.hasOwn(error, 'code');
        })();
    } catch {
      this.connectStatusFailed = true;
    }
    this.connectStatusParts = [];
  }
}

export interface GrpcStatsFilterState {
  requestMessageCount: number;
  responseMessageCount: number;
  serializeAsString(): string;
}

export class GrpcStatsState implements GrpcStatsFilterState {
  requestMessageCount = 0;
  responseMessageCount = 0;

  serializeAsString(): string {
    return `${this.requestMessageCount},${this.responseMessageCount}`;
  }
}

export function grpcMethodName(pathValue: string | undefined): GrpcMethodName | undefined {
  if (pathValue === undefined) return undefined;
  const path = pathValue.split('?', 1)[0]!;
  const parts = path.split('/').filter((part) => part !== '');
  if (parts.length !== 2) return undefined;
  return { service: parts[0]!, method: parts[1]! };
}

export function grpcStatsMetricPrefix(config: GrpcStatsConfig, clusterName: string, pathValue: string | undefined): string {
  const method = grpcMethodName(pathValue);
  let methodStatsEnabled = config.statsForAllMethods;
  if (!methodStatsEnabled && method !== undefined && config.individualMethodStatsAllowlist !== undefined) {
    methodStatsEnabled = config.individualMethodStatsAllowlist.some((service) =>
      service.name === method.service && service.methodNames.includes(method.method));
  }
  if (!methodStatsEnabled || method === undefined) return `cluster.${clusterName}.grpc.`;
  const service = config.statsForAllMethods && config.replaceDotsInGrpcServiceName
    ? method.service.replaceAll('.', '_')
    : method.service;
  return `cluster.${clusterName}.grpc.${service}.${method.method}.`;
}

export function isGrpcContentType(contentType: string | undefined): boolean {
  if (contentType === undefined) return false;
  const normalized = contentType.trim();
  return normalized === 'application/grpc' || normalized.startsWith('application/grpc+');
}

export function isConnectStreamingContentType(contentType: string | undefined): boolean {
  return contentType?.trim().startsWith('application/connect+') ?? false;
}
