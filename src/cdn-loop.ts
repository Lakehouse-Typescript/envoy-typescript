const tokenPunctuation = new Set("!#$%&'*+-.^_`|~");

function isTokenCharacter(character: string): boolean {
  return /^[A-Za-z0-9]$/.test(character) || tokenPunctuation.has(character);
}

function isObsText(code: number): boolean {
  return code >= 0x80 && code <= 0xff;
}

function skipOptionalWhitespace(value: string, start: number): number {
  let index = start;
  while (value[index] === ' ' || value[index] === '\t') index += 1;
  return index;
}

function parseToken(value: string, start: number): number | undefined {
  let index = start;
  while (index < value.length && isTokenCharacter(value[index]!)) index += 1;
  return index === start ? undefined : index;
}

function parseCdnId(value: string, start: number): { cdnId: string; next: number } | undefined {
  let index = start;
  if (value[index] === '[') {
    index += 1;
    while (index < value.length && /^[0-9A-Fa-f:.]$/.test(value[index]!)) index += 1;
    if (value[index] !== ']') return undefined;
    index += 1;
  } else {
    const tokenEnd = parseToken(value, index);
    if (tokenEnd === undefined) return undefined;
    index = tokenEnd;
  }

  if (value[index] === ':') {
    index += 1;
    while (index < value.length && /^[0-9]$/.test(value[index]!)) index += 1;
  }
  return { cdnId: value.slice(start, index), next: index };
}

function parseQuotedString(value: string, start: number): number | undefined {
  if (value[start] !== '"') return undefined;
  let index = start + 1;
  while (index < value.length && value[index] !== '"') {
    const code = value.charCodeAt(index);
    if (code === 0x5c) {
      if (index + 1 >= value.length) return undefined;
      const escapedCode = value.charCodeAt(index + 1);
      if (!(escapedCode === 0x09 || escapedCode === 0x20 || (escapedCode >= 0x21 && escapedCode <= 0x7e)
        || isObsText(escapedCode))) return undefined;
      index += 2;
      continue;
    }
    if (!(code === 0x09 || code === 0x20 || code === 0x21 || (code >= 0x23 && code <= 0x5b)
      || (code >= 0x5d && code <= 0x7e) || isObsText(code))) return undefined;
    index += 1;
  }
  return value[index] === '"' ? index + 1 : undefined;
}

function parseParameter(value: string, start: number): number | undefined {
  const nameEnd = parseToken(value, start);
  if (nameEnd === undefined || value[nameEnd] !== '=') return undefined;
  const valueStart = nameEnd + 1;
  if (valueStart >= value.length) return undefined;
  if (value[valueStart] === '"') return parseQuotedString(value, valueStart);
  return parseToken(value, valueStart);
}

function parseCdnInfo(value: string, start: number): { cdnId: string; next: number } | undefined {
  const parsedId = parseCdnId(value, start);
  if (parsedId === undefined) return undefined;
  let index = skipOptionalWhitespace(value, parsedId.next);
  while (value[index] === ';') {
    index = skipOptionalWhitespace(value, index + 1);
    const parameterEnd = parseParameter(value, index);
    if (parameterEnd === undefined) return undefined;
    index = skipOptionalWhitespace(value, parameterEnd);
  }
  return { cdnId: parsedId.cdnId, next: index };
}

export function parseCdnLoopIdentifier(value: string): string | undefined {
  const parsed = parseCdnId(value, 0);
  return parsed !== undefined && parsed.next === value.length ? parsed.cdnId : undefined;
}

export function countCdnLoopOccurrences(header: string, cdnId: string): number | undefined {
  if (cdnId === '') return undefined;
  let index = skipOptionalWhitespace(header, 0);
  let occurrences = 0;
  while (index < header.length) {
    if (header[index] === ',') {
      index = skipOptionalWhitespace(header, index + 1);
      continue;
    }
    const parsedInfo = parseCdnInfo(header, index);
    if (parsedInfo === undefined) return undefined;
    if (parsedInfo.cdnId === cdnId) occurrences += 1;
    index = skipOptionalWhitespace(header, parsedInfo.next);
    if (index < header.length) {
      if (header[index] !== ',') return undefined;
      index = skipOptionalWhitespace(header, index + 1);
    }
  }
  return occurrences;
}
