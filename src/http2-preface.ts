import type { Socket } from 'node:net';

const http2ConnectionPreface = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');

export function inspectHttp2Preface(socket: Socket): Promise<boolean> {
  return new Promise((resolve, reject) => {
    let buffered: Buffer = Buffer.alloc(0);
    let settled = false;
    const finish = (isHttp2: boolean, error?: Error, restore = true): void => {
      if (settled) return;
      settled = true;
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
      socket.off('close', onClose);
      if (restore) {
        socket.pause();
        if (buffered.length > 0) socket.unshift(buffered);
      }
      if (error !== undefined) reject(error);
      else resolve(isHttp2);
    };
    const onError = (error: Error): void => finish(false, error, false);
    const onEnd = (): void => finish(false, undefined, false);
    const onClose = (): void => finish(false, undefined, false);
    const onData = (chunk: Buffer): void => {
      buffered = buffered.length === 0 ? chunk : Buffer.concat([buffered, chunk]);
      const comparedLength = Math.min(buffered.length, http2ConnectionPreface.length);
      if (!buffered.subarray(0, comparedLength).equals(http2ConnectionPreface.subarray(0, comparedLength))) {
        finish(false);
        return;
      }
      if (buffered.length >= http2ConnectionPreface.length) finish(true);
    };
    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
    socket.once('close', onClose);
    socket.resume();
  });
}
