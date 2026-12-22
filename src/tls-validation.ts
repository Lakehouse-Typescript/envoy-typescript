import { createHash, X509Certificate } from 'node:crypto';
import type { CorsOriginMatcher, SubjectAltNameMatcher } from './config.js';
import { safeRegexMatches } from './regex.js';

interface DerElement {
  tag: number;
  valueStart: number;
  end: number;
  next: number;
}

export interface CertificateSubjectAltName {
  type?: SubjectAltNameMatcher['sanType'];
  value: string;
  oid?: string;
}

export function certificateMatchesPins(
  certificateDer: Buffer | undefined,
  certificateHashes: readonly string[],
  spkiHashes: readonly string[],
): boolean {
  if (certificateHashes.length === 0 && spkiHashes.length === 0) return true;
  if (certificateDer === undefined) return false;
  try {
    const certificate = new X509Certificate(certificateDer);
    const certificateHash = createHash('sha256').update(certificate.raw).digest('hex');
    if (certificateHashes.includes(certificateHash)) return true;
    if (spkiHashes.length === 0) return false;
    const spki = certificate.publicKey.export({ type: 'spki', format: 'der' });
    const spkiHash = createHash('sha256').update(spki).digest('base64');
    return spkiHashes.includes(spkiHash);
  } catch {
    return false;
  }
}

export function certificateMatchesSubjectAltNames(
  certificateDer: Buffer | undefined,
  legacyMatchers: readonly CorsOriginMatcher[],
  typedMatchers: readonly SubjectAltNameMatcher[],
): boolean {
  if (legacyMatchers.length === 0 && typedMatchers.length === 0) return true;
  if (certificateDer === undefined) return false;
  try {
    const sans = readCertificateSubjectAltNames(certificateDer);
    if (typedMatchers.length > 0) {
      return typedMatchers.some((matcher) => sans.some((san) => (
        san.type === matcher.sanType
        && (matcher.sanType !== 'OTHER_NAME' || san.oid === matcher.oid)
        && typedSanMatcherMatches(matcher, san.value)
      )));
    }
    return legacyMatchers.some((matcher) => sans.some((san) => stringMatcherMatches(matcher, san.value)));
  } catch {
    return false;
  }
}

export function certificateDnsNamePatterns(certificateDer: Buffer): string[] {
  const sans = readCertificateSubjectAltNames(certificateDer);
  const dnsNames = sans.filter((san) => san.type === 'DNS').map((san) => san.value);
  return dnsNames.length > 0 ? dnsNames : readCertificateCommonNames(certificateDer);
}

export function certificateSubjectAltNames(certificateDer: Buffer): CertificateSubjectAltName[] {
  return readCertificateSubjectAltNames(certificateDer);
}

function readDerElement(buffer: Buffer, offset: number, limit: number): DerElement {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset + 2 > limit || limit > buffer.length) {
    throw new Error('invalid DER element bounds');
  }
  const tag = buffer[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new Error('unsupported high-tag-number DER encoding');
  let length = buffer[offset + 1]!;
  let valueStart = offset + 2;
  if ((length & 0x80) !== 0) {
    const lengthOctets = length & 0x7f;
    if (lengthOctets === 0 || lengthOctets > 4 || valueStart + lengthOctets > limit) {
      throw new Error('invalid DER length');
    }
    length = 0;
    for (let index = 0; index < lengthOctets; index += 1) {
      if (index === 0 && buffer[valueStart + index] === 0) throw new Error('non-canonical DER length');
      length = length * 256 + buffer[valueStart + index]!;
    }
    if (length < 128) throw new Error('non-canonical DER length');
    valueStart += lengthOctets;
  }
  const end = valueStart + length;
  if (end > limit) throw new Error('DER element exceeds its parent');
  return { tag, valueStart, end, next: end };
}

function readDerChildren(buffer: Buffer, start: number, end: number): DerElement[] {
  const elements: DerElement[] = [];
  for (let offset = start; offset < end;) {
    const element = readDerElement(buffer, offset, end);
    elements.push(element);
    offset = element.next;
  }
  return elements;
}

function readCertificateSubjectAltNames(certificateDer: Buffer): CertificateSubjectAltName[] {
  const certificate = readDerElement(certificateDer, 0, certificateDer.length);
  if (certificate.tag !== 0x30 || certificate.next !== certificateDer.length) throw new Error('invalid certificate sequence');
  const certificateFields = readDerChildren(certificateDer, certificate.valueStart, certificate.end);
  const tbsCertificate = certificateFields[0];
  if (tbsCertificate === undefined || tbsCertificate.tag !== 0x30) throw new Error('certificate has no TBSCertificate');
  const tbsFields = readDerChildren(certificateDer, tbsCertificate.valueStart, tbsCertificate.end);
  const extensionFields = tbsFields.filter((element) => element.tag === 0xa3);
  if (extensionFields.length > 1) throw new Error('duplicate certificate extensions field');
  const extensions = extensionFields[0];
  if (extensions === undefined) return [];
  const extensionsWrapper = readDerChildren(certificateDer, extensions.valueStart, extensions.end);
  const extensionSequence = extensionsWrapper[0];
  if (extensionSequence === undefined || extensionSequence.tag !== 0x30 || extensionsWrapper.length !== 1) {
    throw new Error('invalid certificate extensions');
  }

  let subjectAltNames: CertificateSubjectAltName[] | undefined;
  for (const extension of readDerChildren(certificateDer, extensionSequence.valueStart, extensionSequence.end)) {
    if (extension.tag !== 0x30) throw new Error('invalid certificate extension');
    const fields = readDerChildren(certificateDer, extension.valueStart, extension.end);
    const oid = fields[0];
    if (fields.length < 2 || fields.length > 3 || oid?.tag !== 0x06) throw new Error('invalid certificate extension fields');
    const value = fields.at(-1);
    if (fields.length === 3 && fields[1]?.tag !== 0x01) throw new Error('invalid certificate extension critical flag');
    if (value?.tag !== 0x04) throw new Error('invalid certificate extension value');
    if (!certificateDer.subarray(oid.valueStart, oid.end).equals(Buffer.from([0x55, 0x1d, 0x11]))) continue;
    if (subjectAltNames !== undefined) throw new Error('duplicate subjectAltName extension');
    const encodedSans = certificateDer.subarray(value.valueStart, value.end);
    const sanSequence = readDerElement(encodedSans, 0, encodedSans.length);
    if (sanSequence.tag !== 0x30 || sanSequence.next !== encodedSans.length) throw new Error('invalid subjectAltName sequence');
    subjectAltNames = readDerChildren(encodedSans, sanSequence.valueStart, sanSequence.end)
      .map((san) => decodeGeneralName(encodedSans, san));
  }
  return subjectAltNames ?? [];
}

function readCertificateCommonNames(certificateDer: Buffer): string[] {
  const certificate = readDerElement(certificateDer, 0, certificateDer.length);
  if (certificate.tag !== 0x30 || certificate.next !== certificateDer.length) throw new Error('invalid certificate sequence');
  const certificateFields = readDerChildren(certificateDer, certificate.valueStart, certificate.end);
  const tbsCertificate = certificateFields[0];
  if (tbsCertificate === undefined || tbsCertificate.tag !== 0x30) throw new Error('certificate has no TBSCertificate');
  const tbsFields = readDerChildren(certificateDer, tbsCertificate.valueStart, tbsCertificate.end);
  const firstField = tbsFields[0];
  const versionOffset = firstField?.tag === 0xa0 ? 1 : 0;
  const subject = tbsFields[versionOffset + 4];
  if (subject === undefined || subject.tag !== 0x30) throw new Error('certificate has no subject');
  const commonNames: string[] = [];
  for (const rdn of readDerChildren(certificateDer, subject.valueStart, subject.end)) {
    if (rdn.tag !== 0x31) throw new Error('invalid certificate subject');
    for (const attribute of readDerChildren(certificateDer, rdn.valueStart, rdn.end)) {
      if (attribute.tag !== 0x30) throw new Error('invalid certificate subject attribute');
      const fields = readDerChildren(certificateDer, attribute.valueStart, attribute.end);
      const oid = fields[0];
      const value = fields[1];
      if (fields.length !== 2 || oid?.tag !== 0x06) throw new Error('invalid certificate subject attribute');
      if (!certificateDer.subarray(oid.valueStart, oid.end).equals(Buffer.from([0x55, 0x04, 0x03]))) continue;
      commonNames.push(decodeX509String(certificateDer, value!));
    }
  }
  return commonNames;
}

function decodeX509String(buffer: Buffer, element: DerElement): string {
  const value = buffer.subarray(element.valueStart, element.end);
  switch (element.tag) {
    case 0x0c:
      return value.toString('utf8');
    case 0x1e:
      if (value.length % 2 !== 0) throw new Error('invalid BMPString subject value');
      return decodeBmpString(value);
    case 0x1c:
      if (value.length % 4 !== 0) throw new Error('invalid UniversalString subject value');
      return decodeUniversalString(value);
    case 0x12:
    case 0x13:
    case 0x14:
    case 0x16:
    case 0x1a:
    case 0x1b:
      return value.toString('latin1');
    default:
      throw new Error('unsupported certificate subject string type');
  }
}

function decodeGeneralName(buffer: Buffer, element: DerElement): CertificateSubjectAltName {
  switch (element.tag) {
    case 0x81:
      return { type: 'EMAIL', value: buffer.subarray(element.valueStart, element.end).toString('latin1') };
    case 0x82:
      return { type: 'DNS', value: buffer.subarray(element.valueStart, element.end).toString('latin1') };
    case 0x86:
      return { type: 'URI', value: buffer.subarray(element.valueStart, element.end).toString('latin1') };
    case 0x87:
      return { type: 'IP_ADDRESS', value: formatIpAddress(buffer.subarray(element.valueStart, element.end)) };
    case 0xa0:
      return decodeOtherName(buffer, element);
    default:
      return { value: '' };
  }
}

function decodeOtherName(buffer: Buffer, element: DerElement): CertificateSubjectAltName {
  const fields = readDerChildren(buffer, element.valueStart, element.end);
  const oidElement = fields[0];
  const explicitValue = fields[1];
  if (oidElement?.tag !== 0x06 || explicitValue?.tag !== 0xa0 || fields.length !== 2) {
    throw new Error('invalid otherName SAN');
  }
  const valueElements = readDerChildren(buffer, explicitValue.valueStart, explicitValue.end);
  if (valueElements.length !== 1) throw new Error('invalid otherName value');
  return {
    type: 'OTHER_NAME',
    oid: decodeObjectIdentifier(buffer.subarray(oidElement.valueStart, oidElement.end)),
    value: decodeOtherNameValue(buffer, valueElements[0]!),
  };
}

function decodeObjectIdentifier(encoded: Buffer): string {
  if (encoded.length === 0) throw new Error('empty object identifier');
  const subidentifiers: bigint[] = [];
  let subidentifier = 0n;
  let open = false;
  for (const octet of encoded) {
    subidentifier = (subidentifier << 7n) | BigInt(octet & 0x7f);
    open = (octet & 0x80) !== 0;
    if (!open) {
      subidentifiers.push(subidentifier);
      subidentifier = 0n;
    }
  }
  if (open || subidentifiers.length === 0) throw new Error('invalid object identifier');
  const firstCombined = subidentifiers.shift()!;
  const firstArc = firstCombined < 40n ? 0n : firstCombined < 80n ? 1n : 2n;
  const secondArc = firstCombined - firstArc * 40n;
  return [firstArc, secondArc, ...subidentifiers].join('.');
}

function decodeOtherNameValue(buffer: Buffer, element: DerElement): string {
  const value = buffer.subarray(element.valueStart, element.end);
  switch (element.tag) {
    case 0x01:
      if (value.length !== 1) throw new Error('invalid BOOLEAN otherName');
      return value[0] === 0 ? 'false' : 'true';
    case 0x02:
    case 0x0a:
      if (value.length === 0) throw new Error('invalid INTEGER otherName');
      return decodeSignedInteger(value).toString();
    case 0x05:
      if (value.length !== 0) throw new Error('invalid NULL otherName');
      return '';
    case 0x06:
      return decodeObjectIdentifier(value);
    case 0x0c:
      return value.toString('utf8');
    case 0x1e:
      if (value.length % 2 !== 0) throw new Error('invalid BMPString otherName');
      return decodeBmpString(value);
    case 0x1c:
      if (value.length % 4 !== 0) throw new Error('invalid UniversalString otherName');
      return decodeUniversalString(value);
    case 0x03:
      return value.length > 0 ? value.subarray(1).toString('latin1') : '';
    case 0x04:
    case 0x0d:
    case 0x11:
    case 0x12:
    case 0x13:
    case 0x14:
    case 0x16:
    case 0x17:
    case 0x18:
    case 0x19:
    case 0x1a:
    case 0x1b:
    case 0x30:
    case 0x31:
      return value.toString('latin1');
    default:
      return '';
  }
}

function decodeSignedInteger(encoded: Buffer): bigint {
  let value = 0n;
  for (const octet of encoded) value = (value << 8n) | BigInt(octet);
  if ((encoded[0]! & 0x80) !== 0) value -= 1n << BigInt(encoded.length * 8);
  return value;
}

function decodeBmpString(encoded: Buffer): string {
  let value = '';
  for (let offset = 0; offset < encoded.length; offset += 2) {
    value += String.fromCharCode(encoded.readUInt16BE(offset));
  }
  return value;
}

function decodeUniversalString(encoded: Buffer): string {
  let value = '';
  for (let offset = 0; offset < encoded.length; offset += 4) {
    const codePoint = encoded.readUInt32BE(offset);
    if (codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff)) throw new Error('invalid UniversalString code point');
    value += String.fromCodePoint(codePoint);
  }
  return value;
}

function formatIpAddress(encoded: Buffer): string {
  if (encoded.length === 4) return [...encoded].join('.');
  if (encoded.length !== 16) return '';
  if (encoded.subarray(0, 10).every((octet) => octet === 0)
    && encoded[10] === 0xff && encoded[11] === 0xff) {
    return `::ffff:${[...encoded.subarray(12)].join('.')}`;
  }
  const words = Array.from({ length: 8 }, (_, index) => encoded.readUInt16BE(index * 2));
  let bestStart = -1;
  let bestLength = 1;
  for (let start = 0; start < words.length;) {
    if (words[start] !== 0) {
      start += 1;
      continue;
    }
    let end = start;
    while (end < words.length && words[end] === 0) end += 1;
    if (end - start > bestLength) {
      bestStart = start;
      bestLength = end - start;
    }
    start = end;
  }
  if (bestStart < 0) return words.map((word) => word.toString(16)).join(':');
  const before = words.slice(0, bestStart).map((word) => word.toString(16)).join(':');
  const after = words.slice(bestStart + bestLength).map((word) => word.toString(16)).join(':');
  if (before.length === 0 && after.length === 0) return '::';
  if (before.length === 0) return `::${after}`;
  if (after.length === 0) return `${before}::`;
  return `${before}::${after}`;
}

function typedSanMatcherMatches(matcher: SubjectAltNameMatcher, value: string): boolean {
  if (matcher.sanType === 'DNS' && matcher.matcher.kind === 'exact') {
    return dnsNameMatches(matcher.matcher.value, value);
  }
  return stringMatcherMatches(matcher.matcher, value);
}

function stringMatcherMatches(matcher: CorsOriginMatcher, value: string): boolean {
  if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, value);
  const actual = matcher.ignoreCase ? value.toLowerCase() : value;
  const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
  switch (matcher.kind) {
    case 'exact': return actual === expected;
    case 'prefix': return actual.startsWith(expected);
    case 'suffix': return actual.endsWith(expected);
    case 'contains': return actual.includes(expected);
  }
}

export function dnsNameMatches(dnsName: string, certificatePattern: string): boolean {
  const name = dnsName.toLowerCase();
  const pattern = certificatePattern.toLowerCase();
  if (name === pattern) return true;
  const nameSeparator = name.indexOf('.');
  const patternSeparator = pattern.indexOf('.');
  if (nameSeparator < 0 || patternSeparator < 0) return false;
  const nameLabel = name.slice(0, nameSeparator);
  const patternLabel = pattern.slice(0, patternSeparator);
  const nameSuffix = name.slice(nameSeparator + 1);
  const patternSuffix = pattern.slice(patternSeparator + 1);
  if (nameSuffix !== patternSuffix || patternLabel.startsWith('xn--')) return false;
  const wildcardCount = [...patternLabel].filter((character) => character === '*').length;
  if (wildcardCount === 0) return false;
  if (wildcardCount !== 1 || patternLabel.length > nameLabel.length + 1) return false;
  const [prefix, suffix = ''] = patternLabel.split('*');
  return nameLabel.startsWith(prefix!) && nameLabel.endsWith(suffix);
}
