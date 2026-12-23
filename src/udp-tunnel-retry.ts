export function udpTunnelRetryDelayMs(
  baseIntervalMs: number,
  maxIntervalMs: number,
  attempt: number,
  random: () => number = Math.random,
): number {
  const exponent = Math.min(53, Math.max(0, attempt - 1));
  const intervalLimitMs = Math.min(maxIntervalMs, baseIntervalMs * (2 ** exponent));
  return Math.floor(random() * intervalLimitMs);
}
