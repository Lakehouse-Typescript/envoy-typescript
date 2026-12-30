import { randomInt } from 'node:crypto';
import type { Server as HttpServer } from 'node:http';
import type { Server as TcpServer, Socket } from 'node:net';
import { Socket as DgramSocket } from 'node:dgram';
import { performance } from 'node:perf_hooks';
import type { HttpListener } from '../config.js';

export function close(server: HttpServer | TcpServer | DgramSocket): Promise<void> {
  return new Promise((resolve) => {
    if (server instanceof DgramSocket) {
      try {
        server.close(() => resolve());
      } catch {
        resolve();
      }
      return;
    }
    if (!server.listening) {
      resolve();
      return;
    }
    server.close(() => resolve());
    if ('closeAllConnections' in server && typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
  });
}

export function serverIsListening(server: HttpServer | TcpServer | DgramSocket): boolean {
  if (!(server instanceof DgramSocket)) return server.listening;
  try {
    server.address();
    return true;
  } catch {
    return false;
  }
}

export function http2DrainGraceMs(listener: HttpListener): number {
  const maximumDrainMs = 30_000;
  const baseDrainMs = Math.min(listener.drainTimeoutMs, maximumDrainMs);
  const maximumJitterMs = Math.min(
    maximumDrainMs - baseDrainMs,
    Math.ceil(listener.drainTimeoutMs * listener.drainTimeoutJitterPercent / 100),
  );
  return baseDrainMs + (maximumJitterMs === 0 ? 0 : randomInt(0, maximumJitterMs + 1));
}

function randomMillisecondsAtMost(maximumMs: number): number {
  if (maximumMs <= 0) return 0;
  if (maximumMs < 2 ** 48 - 1) return randomInt(0, maximumMs + 1);
  return Math.floor(Math.random() * (maximumMs + 1));
}

export function jitteredConnectionDurationMs(durationMs: number, jitterPercent: number): number {
  const maximumJitterMs = Math.ceil(durationMs * (jitterPercent / 100));
  return durationMs + randomMillisecondsAtMost(maximumJitterMs);
}

export function httpConnectionDrainGraceMs(listener: HttpListener): number {
  const maximumJitterMs = Math.ceil(listener.drainTimeoutMs * (listener.drainTimeoutJitterPercent / 100));
  return listener.drainTimeoutMs + randomMillisecondsAtMost(maximumJitterMs);
}

export function scheduleDeadlineTimeout(deadline: number, callback: () => void): () => void {
  let timer: NodeJS.Timeout | undefined;
  let cancelled = false;
  const schedule = (): void => {
    if (cancelled) return;
    const remainingMs = deadline - performance.now();
    if (remainingMs <= 0) {
      timer = undefined;
      callback();
      return;
    }
    timer = setTimeout(schedule, Math.min(remainingMs, 2_147_483_647));
    timer.unref();
  };
  if (deadline <= performance.now()) {
    timer = setTimeout(() => {
      timer = undefined;
      if (!cancelled) callback();
    }, 0);
    timer.unref();
  } else {
    schedule();
  }
  return () => {
    cancelled = true;
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
  };
}

export function socketConnectionKey(socket: Socket): string {
  return [socket.localAddress ?? '', socket.localPort ?? '', socket.remoteAddress ?? '', socket.remotePort ?? ''].join('\u0000');
}
