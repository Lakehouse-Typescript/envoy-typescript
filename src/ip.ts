import { isIP } from 'node:net';

export interface IpPrefix {
  addressPrefix: string;
  prefixLength: number;
}

interface ParsedIpAddress {
  family: 4 | 6;
  value: bigint;
}

function parseIPv4(value: string): bigint | undefined {
  const parts = value.split('.');
  if (parts.length !== 4) return undefined;
  let address = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return undefined;
    const octet = Number(part);
    if (octet > 255) return undefined;
    address = (address << 8n) | BigInt(octet);
  }
  return address;
}

function parseIPv6(value: string): bigint | undefined {
  let normalized = value.toLowerCase();
  const embeddedIPv4 = /(?:^|:)(\d+\.\d+\.\d+\.\d+)$/.exec(normalized);
  if (embeddedIPv4) {
    const ipv4 = parseIPv4(embeddedIPv4[1]);
    if (ipv4 === undefined) return undefined;
    const high = Number((ipv4 >> 16n) & 0xffffn).toString(16);
    const low = Number(ipv4 & 0xffffn).toString(16);
    normalized = `${normalized.slice(0, -embeddedIPv4[1].length)}${high}:${low}`;
  }

  const halves = normalized.split('::');
  if (halves.length > 2) return undefined;
  const left = halves[0] === '' ? [] : halves[0].split(':');
  const right = halves.length === 1 || halves[1] === '' ? [] : halves[1].split(':');
  if (halves.length === 1 && left.length !== 8) return undefined;
  const zeroCount = 8 - left.length - right.length;
  if (zeroCount < (halves.length === 2 ? 1 : 0)) return undefined;
  const parts = [...left, ...Array.from({ length: zeroCount }, () => '0'), ...right];
  if (parts.length !== 8) return undefined;
  let address = 0n;
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return undefined;
    address = (address << 16n) | BigInt(`0x${part}`);
  }
  return address;
}

function parseIpAddress(value: string): ParsedIpAddress | undefined {
  const family = isIP(value);
  if (family === 4) {
    const parsed = parseIPv4(value);
    return parsed === undefined ? undefined : { family: 4, value: parsed };
  }
  if (family === 6) {
    const parsed = parseIPv6(value);
    return parsed === undefined ? undefined : { family: 6, value: parsed };
  }
  return undefined;
}

export function ipAddressBytes(value: string): Buffer | undefined {
  const parsed = parseIpAddress(value);
  if (parsed === undefined) return undefined;
  const bytes = Buffer.alloc(parsed.family === 4 ? 4 : 16);
  let remaining = parsed.value;
  for (let index = bytes.length - 1; index >= 0; index -= 1) {
    bytes[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return bytes;
}

export function ipv4AddressFromMappedIpv6(value: string): string | undefined {
  const parsed = parseIpAddress(value);
  if (parsed?.family !== 6 || !isIPv4Mapped(parsed.value)) return undefined;
  return formatIPv4(mappedIPv4(parsed.value));
}

function isIPv4Mapped(value: bigint): boolean {
  return value >> 32n === 0xffffn;
}

function mappedIPv4(value: bigint): bigint {
  return value & 0xffff_ffffn;
}

function mappedIPv6(value: bigint): bigint {
  return (0xffffn << 32n) | value;
}

function formatIPv4(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => Number((value >> shift) & 0xffn)).join('.');
}

function formatIPv6(value: bigint): string {
  if (isIPv4Mapped(value)) return `::ffff:${formatIPv4(mappedIPv4(value))}`;
  const groups = Array.from({ length: 8 }, (_unused, index) => Number((value >> BigInt((7 - index) * 16)) & 0xffffn));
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
  if (bestStart < 0) return groups.map((group) => group.toString(16)).join(':');
  const before = groups.slice(0, bestStart).map((group) => group.toString(16)).join(':');
  const after = groups.slice(bestStart + bestLength).map((group) => group.toString(16)).join(':');
  return `${before}::${after}`;
}

export function ipAddressWithoutPort(addressValue: string | undefined, prefixLength?: number): string | undefined {
  if (addressValue === undefined) return undefined;
  const address = parseIpAddress(addressValue);
  if (address === undefined) return prefixLength === undefined ? addressValue : undefined;
  if (prefixLength === undefined) return addressValue;
  const width = address.family === 4 ? 32 : 128;
  if (!Number.isInteger(prefixLength) || prefixLength < 0 || prefixLength > width) return undefined;
  const shift = BigInt(width - prefixLength);
  const maskedValue = address.value >> shift << shift;
  const maskedAddress = address.family === 4 ? formatIPv4(maskedValue) : formatIPv6(maskedValue);
  return `${maskedAddress}/${prefixLength}`;
}

function comparableAddresses(address: ParsedIpAddress, prefix: ParsedIpAddress, prefixLength: number): {
  address: ParsedIpAddress;
  prefix: ParsedIpAddress;
  prefixLength: number;
} | undefined {
  if (address.family === prefix.family) return { address, prefix, prefixLength };
  if (address.family === 6 && prefix.family === 4 && isIPv4Mapped(address.value)) {
    return {
      address: { family: 4, value: mappedIPv4(address.value) },
      prefix,
      prefixLength,
    };
  }
  if (address.family === 4 && prefix.family === 6 && prefixLength >= 96 && isIPv4Mapped(prefix.value)) {
    return {
      address: { family: 6, value: mappedIPv6(address.value) },
      prefix,
      prefixLength,
    };
  }
  return undefined;
}

export function ipAddressMatchesPrefix(addressValue: string | undefined, prefix: IpPrefix): boolean {
  if (addressValue === undefined) return false;
  const address = parseIpAddress(addressValue);
  const configuredPrefix = parseIpAddress(prefix.addressPrefix);
  if (address === undefined || configuredPrefix === undefined) return false;
  const comparable = comparableAddresses(address, configuredPrefix, prefix.prefixLength);
  if (comparable === undefined) return false;
  const width = comparable.address.family === 4 ? 32 : 128;
  if (comparable.prefixLength > width) return false;
  const shift = BigInt(width - comparable.prefixLength);
  return (comparable.address.value >> shift) === (comparable.prefix.value >> shift);
}

export function ipAddressIsLoopback(value: string | undefined): boolean {
  if (value === undefined) return false;
  const address = parseIpAddress(value);
  if (address === undefined) return false;
  if (address.family === 4) return (address.value >> 24n) === 127n;
  if (address.value === 1n) return true;
  return isIPv4Mapped(address.value) && (mappedIPv4(address.value) >> 24n) === 127n;
}

export function ipAddressIsEnvoyInternal(value: string | undefined): boolean {
  if (value === undefined) return false;
  const address = parseIpAddress(value);
  if (address === undefined) return false;
  if (address.family === 4) {
    const firstOctet = Number(address.value >> 24n);
    const secondOctet = Number((address.value >> 16n) & 0xffn);
    return firstOctet === 10
      || (firstOctet === 172 && secondOctet >= 16 && secondOctet <= 31)
      || (firstOctet === 192 && secondOctet === 168)
      || address.value === 0x7f00_0001n;
  }
  return (address.value >> 120n) === 0xfdn || address.value === 1n;
}

export function ipAddressesEqual(leftValue: string | undefined, rightValue: string | undefined): boolean {
  if (leftValue === undefined || rightValue === undefined) return false;
  const left = parseIpAddress(leftValue);
  const right = parseIpAddress(rightValue);
  if (left === undefined || right === undefined) return false;
  if (left.family === right.family) return left.value === right.value;
  if (left.family === 6 && right.family === 4) return isIPv4Mapped(left.value) && mappedIPv4(left.value) === right.value;
  return isIPv4Mapped(right.value) && mappedIPv4(right.value) === left.value;
}
