import { ServerResponse, type IncomingHttpHeaders, type IncomingMessage } from 'node:http';
import type { Http2ServerRequest, Http2ServerResponse } from 'node:http2';
import { Duplex } from 'node:stream';
import { performance } from 'node:perf_hooks';

export type ProxyHttpRequest = IncomingMessage | Http2ServerRequest;
export type ProxyHttpResponse = ServerResponse | Http2ServerResponse;
export const http2RequestsEndedWithHeaders = new WeakSet<object>();

export class HttpStreamIdleTimeout {
  private timer?: NodeJS.Timeout;
  private maxDurationTimer?: NodeJS.Timeout;
  private deadline = 0;
  private readonly startedAt: number;
  private timeoutMs: number;
  private active = true;
  private requestComplete: boolean;
  private responseStarted = false;
  private expired = false;
  private disposed = false;
  private cancelUpstream?: () => void;
  private readonly restoreMethods: Array<() => void> = [];

  constructor(
    private readonly request: ProxyHttpRequest,
    private readonly response: ProxyHttpResponse | Duplex,
    timeoutMs: number,
    private readonly onTimeout: (status: 408 | 504, responseStarted: boolean, reason: 'idle' | 'max_duration') => void,
  ) {
    this.timeoutMs = timeoutMs;
    this.startedAt = performance.now();
    this.requestComplete = request.readableEnded;
    this.observeEvents(request, new Set(['data', 'end', 'trailers']));
    if (response instanceof Duplex) {
      this.observeEvents(response, new Set(['data']));
      this.observeWritable(response, true);
      response.once('close', () => this.dispose());
    } else {
      this.observeWritable(response, false);
      response.once('finish', () => this.dispose());
      response.once('close', () => this.dispose());
    }
    request.once('aborted', () => this.dispose());
    this.arm();
  }

  get hasExpired(): boolean {
    return this.expired;
  }

  setTimeout(timeoutMs: number): void {
    if (!this.active || this.expired) return;
    this.timeoutMs = timeoutMs;
    this.arm();
  }

  noteActivity(): void {
    this.touch();
  }

  setMaxDuration(timeoutMs: number | undefined): void {
    if (!this.active || this.expired) return;
    if (this.maxDurationTimer !== undefined) clearTimeout(this.maxDurationTimer);
    this.maxDurationTimer = undefined;
    if (timeoutMs === undefined) return;
    const durationDeadline = this.startedAt + timeoutMs;
    const schedule = (): void => {
      const remainingMs = durationDeadline - performance.now();
      if (remainingMs <= 0) {
        this.expired = true;
        this.maxDurationTimer = undefined;
        this.dispose();
        this.onTimeout(this.requestComplete ? 504 : 408, this.responseStarted, 'max_duration');
        return;
      }
      this.maxDurationTimer = setTimeout(() => {
        this.maxDurationTimer = undefined;
        schedule();
      }, Math.min(remainingMs, 2_147_483_647));
    };
    schedule();
  }

  setCancelUpstream(cancel: () => void): void {
    this.cancelUpstream = cancel;
    if (this.expired) cancel();
  }

  cancelUpstreamRequest(): void {
    this.cancelUpstream?.();
  }

  private observeEvents(target: object, activityEvents: Set<string>): void {
    const originalEmit = (target as unknown as { emit: (...args: unknown[]) => boolean }).emit;
    const originalDescriptor = Object.getOwnPropertyDescriptor(target, 'emit');
    Object.defineProperty(target, 'emit', {
      configurable: true,
      writable: true,
      value: (event: unknown, ...args: unknown[]): boolean => {
        if (typeof event === 'string' && activityEvents.has(event)) {
          if (event === 'end') this.requestComplete = true;
          this.touch();
        }
        return Reflect.apply(originalEmit, target, [event, ...args]) as boolean;
      },
    });
    this.restoreMethods.push(() => {
      if (originalDescriptor === undefined) delete (target as { emit?: unknown }).emit;
      else Object.defineProperty(target, 'emit', originalDescriptor);
    });
  }

  private observeWritable(target: object, isRawConnection: boolean): void {
    const wrap = (methodName: string, startsResponse: boolean): void => {
      const targetMethods = target as unknown as Record<string, unknown>;
      const originalMethod = targetMethods[methodName];
      if (typeof originalMethod !== 'function') return;
      const originalDescriptor = Object.getOwnPropertyDescriptor(target, methodName);
      Object.defineProperty(target, methodName, {
        configurable: true,
        writable: true,
        value: (...args: unknown[]): unknown => {
          if (startsResponse) this.responseStarted = true;
          if (methodName !== 'write' || this.hasNonEmptyChunk(args[0])) this.touch();
          return Reflect.apply(originalMethod, target, args);
        },
      });
      this.restoreMethods.push(() => {
        if (originalDescriptor === undefined) delete targetMethods[methodName];
        else Object.defineProperty(target, methodName, originalDescriptor);
      });
    };
    wrap('write', true);
    if (!isRawConnection) {
      wrap('writeHead', true);
      wrap('flushHeaders', true);
      wrap('addTrailers', false);
    }
    wrap('end', true);
  }

  private hasNonEmptyChunk(chunk: unknown): boolean {
    if (typeof chunk === 'string') return chunk.length > 0;
    if (Buffer.isBuffer(chunk)) return chunk.length > 0;
    if (ArrayBuffer.isView(chunk)) return chunk.byteLength > 0;
    return chunk !== undefined && chunk !== null;
  }

  private touch(): void {
    if (this.active && !this.expired && this.timeoutMs > 0) this.arm();
  }

  private arm(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = undefined;
    if (!this.active || this.timeoutMs <= 0) return;
    this.deadline = performance.now() + this.timeoutMs;
    this.schedule();
  }

  private schedule(): void {
    const remainingMs = this.deadline - performance.now();
    if (remainingMs <= 0) {
      this.expired = true;
      this.timer = undefined;
      this.dispose();
      this.onTimeout(this.requestComplete ? 504 : 408, this.responseStarted, 'idle');
      return;
    }
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.schedule();
    }, Math.min(remainingMs, 2_147_483_647));
  }

  private dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.active = false;
    if (this.timer) clearTimeout(this.timer);
    this.timer = undefined;
    if (this.maxDurationTimer !== undefined) clearTimeout(this.maxDurationTimer);
    this.maxDurationTimer = undefined;
    for (const restore of this.restoreMethods.splice(0)) restore();
  }
}

export class HttpRequestTimeout {
  private timer?: NodeJS.Timeout;
  private active: boolean;
  private expired = false;
  private responseStarted = false;
  private disposed = false;
  private requestComplete: boolean;
  private cancelUpstream?: () => void;
  private readonly restoreMethods: Array<() => void> = [];

  constructor(
    request: ProxyHttpRequest,
    response: ProxyHttpResponse | Duplex,
    timeoutMs: number,
    private readonly onTimeout: (requestComplete: boolean, responseStarted: boolean) => void,
  ) {
    this.active = timeoutMs > 0;
    this.requestComplete = request.readableEnded
      || 'complete' in request && request.complete
      || isHttp2Request(request) && http2RequestsEndedWithHeaders.has(request.stream);
    if (!this.active) return;
    const onRequestEnd = (): void => { this.requestComplete = true; };
    const onAbort = (): void => this.dispose();
    const onResponseFinish = (): void => this.dispose();
    const onResponseClose = (): void => this.dispose();
    request.once('end', onRequestEnd);
    request.once('aborted', onAbort);
    response.once('finish', onResponseFinish);
    response.once('close', onResponseClose);
    this.restoreMethods.push(
      () => request.removeListener('end', onRequestEnd),
      () => request.removeListener('aborted', onAbort),
      () => response.removeListener('finish', onResponseFinish),
      () => response.removeListener('close', onResponseClose),
    );
    this.observeWritable(response, response instanceof Duplex);
    this.arm(timeoutMs);
  }

  get hasExpired(): boolean {
    return this.expired;
  }

  disarm(): void {
    this.dispose();
  }

  setCancelUpstream(cancel: () => void): void {
    this.cancelUpstream = cancel;
    if (this.expired) cancel();
  }

  cancelUpstreamRequest(): void {
    this.cancelUpstream?.();
  }

  private observeWritable(target: object, isRawConnection: boolean): void {
    const wrap = (methodName: string): void => {
      const targetMethods = target as unknown as Record<string, unknown>;
      const originalMethod = targetMethods[methodName];
      if (typeof originalMethod !== 'function') return;
      const originalDescriptor = Object.getOwnPropertyDescriptor(target, methodName);
      Object.defineProperty(target, methodName, {
        configurable: true,
        writable: true,
        value: (...args: unknown[]): unknown => {
          this.responseStarted = true;
          this.dispose();
          return Reflect.apply(originalMethod, target, args);
        },
      });
      this.restoreMethods.push(() => {
        if (originalDescriptor === undefined) delete targetMethods[methodName];
        else Object.defineProperty(target, methodName, originalDescriptor);
      });
    };
    wrap('write');
    if (!isRawConnection) {
      wrap('writeHead');
      wrap('flushHeaders');
    }
    wrap('end');
  }

  private arm(timeoutMs: number): void {
    const deadline = performance.now() + timeoutMs;
    const schedule = (): void => {
      const remainingMs = deadline - performance.now();
      if (remainingMs <= 0) {
        this.expired = true;
        this.timer = undefined;
        const requestComplete = this.requestComplete;
        const responseStarted = this.responseStarted;
        this.dispose();
        this.cancelUpstreamRequest();
        this.onTimeout(requestComplete, responseStarted);
        return;
      }
      this.timer = setTimeout(() => {
        this.timer = undefined;
        schedule();
      }, Math.min(remainingMs, 2_147_483_647));
    };
    schedule();
  }

  private dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.active = false;
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    for (const restore of this.restoreMethods.splice(0)) restore();
  }
}

export function firstHeaderValue(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

export function isHttp2Request(request: ProxyHttpRequest): request is Http2ServerRequest {
  return request.httpVersionMajor === 2;
}

export function dropHeadersWithUnderscores(
  rawHeaders: string[],
  headers: IncomingHttpHeaders,
): number {
  let dropped = 0;
  let targetIndex = 0;
  for (let sourceIndex = 0; sourceIndex + 1 < rawHeaders.length; sourceIndex += 2) {
    const name = rawHeaders[sourceIndex];
    const value = rawHeaders[sourceIndex + 1];
    if (name.includes('_')) {
      dropped += 1;
      continue;
    }
    rawHeaders[targetIndex] = name;
    rawHeaders[targetIndex + 1] = value;
    targetIndex += 2;
  }
  rawHeaders.length = targetIndex;
  for (const name of Object.keys(headers)) {
    if (name.includes('_')) delete headers[name];
  }
  return dropped;
}
