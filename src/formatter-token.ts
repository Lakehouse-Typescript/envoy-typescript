export interface FormatterTokenMatch {
  command: string;
  argument?: string;
  length?: string;
}

function findCelFormatterTokenEnd(template: string, start: number): number | undefined {
  const commandMatch = /^%(?:TYPED_CEL|CEL)\(/.exec(template.slice(start));
  if (commandMatch === null) return undefined;

  const openParen = start + commandMatch[0].length - 1;
  let depth = 1;
  let quote: '"' | "'" | undefined;
  let quoteLength = 0;
  let rawString = false;
  let inLineComment = false;
  let inBlockComment = false;
  for (let index = openParen + 1; index < template.length; index += 1) {
    const character = template[index]!;
    const next = template[index + 1];

    if (inLineComment) {
      if (character === '\n' || character === '\r') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (character === '*' && next === '/') {
        inBlockComment = false;
        index += 1;
      }
      continue;
    }
    if (quote !== undefined) {
      if (!rawString && character === '\\') {
        index += 1;
        continue;
      }
      if (character === quote && (quoteLength === 1 || template.slice(index, index + 3) === quote.repeat(3))) {
        index += quoteLength - 1;
        quote = undefined;
        quoteLength = 0;
        rawString = false;
      }
      continue;
    }
    if (character === '/' && next === '/') {
      inLineComment = true;
      index += 1;
      continue;
    }
    if (character === '/' && next === '*') {
      inBlockComment = true;
      index += 1;
      continue;
    }
    if (character === '"' || character === "'") {
      quote = character;
      quoteLength = template.slice(index, index + 3) === character.repeat(3) ? 3 : 1;
      const prefixIndex = index - 1;
      const prefix = template[prefixIndex];
      rawString = (prefix === 'r' || prefix === 'R')
        && (prefixIndex === 0 || !/[A-Za-z0-9_]/.test(template[prefixIndex - 1]!));
      continue;
    }
    if (character === '(') {
      depth += 1;
      continue;
    }
    if (character !== ')') continue;

    depth -= 1;
    if (depth !== 0) continue;
    const suffix = /^(?::[0-9]+)?%/.exec(template.slice(index + 1));
    if (suffix === null) return undefined;
    return index + 1 + suffix[0].length;
  }
  return undefined;
}

export function findFormatterTokenEnd(template: string, start: number): number | undefined {
  if (template[start] !== '%') return undefined;
  if (/^%(?:TYPED_CEL|CEL)\(/.test(template.slice(start))) {
    return findCelFormatterTokenEnd(template, start);
  }
  const end = template.indexOf('%', start + 1);
  return end < 0 ? undefined : end + 1;
}

export function parseFormatterToken(token: string): FormatterTokenMatch | undefined {
  const celMatch = /^(CEL|TYPED_CEL)\(([\s\S]*)\)(?::([0-9]+))?$/.exec(token);
  if (celMatch !== null) {
    return {
      command: celMatch[1]!,
      argument: celMatch[2]!,
      ...(celMatch[3] === undefined ? {} : { length: celMatch[3] }),
    };
  }
  const match = /^([A-Z_]+)(?:\(([^()]*)\))?(?::([0-9]+))?$/.exec(token);
  if (match === null) return undefined;
  return {
    command: match[1]!,
    ...(match[2] === undefined ? {} : { argument: match[2] }),
    ...(match[3] === undefined ? {} : { length: match[3] }),
  };
}
