import { Transform } from 'node:stream';
import { performance } from 'node:perf_hooks';
import { encodeGrpcFrame } from '../xds.js';

export class HttpRequestBodyTooLargeError extends Error {
  constructor() {
    super('request too long');
    this.name = 'HttpRequestBodyTooLargeError';
  }
}

function grpcWebInvalidBase64Error(): Error {
  const error = new Error('Bad gRPC-web request, invalid base64 data.');
  error.name = 'GrpcWebBase64Error';
  return error;
}

export function requestBodyTransformErrorMessage(error: Error | undefined): string {
  if (error instanceof HttpRequestBodyTooLargeError) return 'request too long';
  return error?.name === 'GrpcWebBase64Error'
    ? 'Bad gRPC-web request, invalid base64 data.'
    : 'request body decompression failed';
}

export function requestBodyTransformErrorStatus(error: Error | undefined): number {
  return error instanceof HttpRequestBodyTooLargeError ? 413 : 400;
}

export function requestContentLengthExceedsLimit(contentLength: string | undefined, maxRequestBytes: string): boolean {
  if (contentLength === undefined || !/^\d+$/.test(contentLength)) return false;
  return BigInt(contentLength) > BigInt(maxRequestBytes);
}

export function createBodySizeLimitTransform(maxRequestBytes: string): Transform {
  const limit = BigInt(maxRequestBytes);
  let requestBytes = 0n;
  return new Transform({
    transform(chunkValue: Buffer | string, _encoding, callback) {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      requestBytes += BigInt(chunk.length);
      if (requestBytes > limit) {
        callback(new HttpRequestBodyTooLargeError());
        return;
      }
      callback(null, chunk);
    },
  });
}

function validGrpcWebBase64Quartet(quartet: string): boolean {
  return /^[A-Za-z0-9+/]{4}$/.test(quartet)
    || /^[A-Za-z0-9+/]{3}=$/.test(quartet)
    || /^[A-Za-z0-9+/]{2}==$/.test(quartet);
}

export function decodeGrpcWebBase64(body: Buffer): Buffer {
  const input = body.toString('latin1');
  if (input.length % 4 !== 0) throw grpcWebInvalidBase64Error();
  const output: Buffer[] = [];
  let padded = false;
  for (let offset = 0; offset < input.length; offset += 4) {
    const quartet = input.slice(offset, offset + 4);
    if (padded || !validGrpcWebBase64Quartet(quartet)) throw grpcWebInvalidBase64Error();
    output.push(Buffer.from(quartet, 'base64'));
    padded = quartet.includes('=');
  }
  return Buffer.concat(output);
}

export function createGrpcWebTextDecoder(): Transform {
  let pending = '';
  let padded = false;
  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      const input = Buffer.isBuffer(chunk) ? chunk.toString('latin1') : Buffer.from(chunk).toString('latin1');
      if (padded && input.length > 0) {
        callback(grpcWebInvalidBase64Error());
        return;
      }
      const combined = pending + input;
      const completeLength = Math.floor(combined.length / 4) * 4;
      const complete = combined.slice(0, completeLength);
      pending = combined.slice(completeLength);
      const decoded: Buffer[] = [];
      for (let offset = 0; offset < complete.length; offset += 4) {
        const quartet = complete.slice(offset, offset + 4);
        if (padded || !validGrpcWebBase64Quartet(quartet)
          || quartet.includes('=') && offset + 4 !== complete.length || quartet.includes('=') && pending.length > 0) {
          callback(grpcWebInvalidBase64Error());
          return;
        }
        decoded.push(Buffer.from(quartet, 'base64'));
        padded = quartet.includes('=');
      }
      callback(null, Buffer.concat(decoded));
    },
    flush(callback) {
      if (pending.length > 0) callback(grpcWebInvalidBase64Error());
      else callback();
    },
  });
}

export function createGrpcWebTextEncoder(): Transform {
  let pending = Buffer.alloc(0);
  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      const input = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const combined = pending.length === 0 ? input : Buffer.concat([pending, input]);
      const completeLength = combined.length - combined.length % 3;
      pending = Buffer.from(combined.subarray(completeLength));
      callback(null, combined.subarray(0, completeLength).toString('base64'));
    },
    flush(callback) {
      callback(null, pending.length === 0 ? undefined : pending.toString('base64'));
    },
  });
}

export function createFaultRateLimitTransform(rateKbps: number): Transform {
  const bytesPerSecond = Math.max(1, rateKbps * 1024);
  const tokenCapacity = bytesPerSecond;
  const fillIntervalMs = 50;
  let tokens = Math.floor(tokenCapacity * fillIntervalMs / 1000);
  let lastFilledAt = performance.now();
  let timer: NodeJS.Timeout | undefined;
  return new Transform({
    transform(chunkValue: Buffer | string, _encoding, callback) {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      let offset = 0;
      const writeAvailableTokens = (): void => {
        const now = performance.now();
        tokens = Math.min(tokenCapacity, tokens + (now - lastFilledAt) * bytesPerSecond / 1000);
        lastFilledAt = now;
        const availableBytes = Math.floor(tokens);
        if (availableBytes > 0) {
          const count = Math.min(availableBytes, chunk.length - offset);
          tokens -= count;
          this.push(chunk.subarray(offset, offset + count));
          offset += count;
        }
        if (offset === chunk.length) {
          callback();
          return;
        }
        timer = setTimeout(() => {
          timer = undefined;
          writeAvailableTokens();
        }, fillIntervalMs);
      };
      writeAvailableTokens();
    },
    destroy(error, callback) {
      if (timer !== undefined) clearTimeout(timer);
      timer = undefined;
      callback(error);
    },
  });
}

export function createGrpcFrameEncoder(maxBytes: number): Transform {
  const chunks: Buffer[] = [];
  let size = 0;
  return new Transform({
    transform(chunkValue: Buffer | string, _encoding, callback) {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      if (size + chunk.length > maxBytes || size + chunk.length > 0xffff_ffff) {
        callback(new HttpRequestBodyTooLargeError());
        return;
      }
      chunks.push(Buffer.from(chunk));
      size += chunk.length;
      callback();
    },
    flush(callback) {
      callback(null, encodeGrpcFrame(Buffer.concat(chunks, size)));
    },
  });
}

export function createGrpcFrameStripper(): Transform {
  let bytesToStrip = 5;
  return new Transform({
    transform(chunkValue: Buffer | string, _encoding, callback) {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      const count = Math.min(bytesToStrip, chunk.length);
      bytesToStrip -= count;
      callback(null, chunk.subarray(count));
    },
  });
}
