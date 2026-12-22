import { compileSafeRegex } from './regex.js';

export interface UriTemplateMatchPattern {
  template: string;
  regex: string;
  captureNames: string[];
}

export type UriTemplateRewriteSegment =
  | { kind: 'literal'; value: string }
  | { kind: 'variable'; name: string };

export interface UriTemplateRewritePolicy {
  template: string;
  segments: UriTemplateRewriteSegment[];
}

type TemplateOperator = '*' | '**';

type TemplateMatchItem =
  | { kind: 'literal'; value: string }
  | { kind: 'operator'; value: TemplateOperator };

type TemplateSegment =
  | { kind: 'literal'; value: string }
  | { kind: 'operator'; value: TemplateOperator }
  | { kind: 'variable'; name: string; match: TemplateMatchItem[]; prefix: string; suffix: string };

interface ParsedPrefix<T> {
  value: T;
  remainder: string;
}

const pathCharacterPunctuation = "-._~%!$&'()+,;:@=*";
const pathCharacterClass = "a-zA-Z0-9\\-._~%!$&'()+,;:@=*";
const variableNamePattern = /^[A-Za-z][A-Za-z0-9_]*$/;
const maximumTemplateLength = 256;
const maximumCaptureCount = 5;
const maximumCaptureNameLength = 16;

function invalidTemplate(message: string): Error {
  return new Error('invalid URI template: ' + message);
}

function isPathCharacter(character: string): boolean {
  const code = character.charCodeAt(0);
  return code >= 0x30 && code <= 0x39
    || code >= 0x41 && code <= 0x5a
    || code >= 0x61 && code <= 0x7a
    || pathCharacterPunctuation.includes(character);
}

function validateTemplateLength(pattern: string, label: string): void {
  if (pattern.length < 1 || pattern.length > maximumTemplateLength) {
    throw invalidTemplate(label + ' must contain between 1 and ' + maximumTemplateLength + ' characters');
  }
}

function validatePrintablePathTemplate(pattern: string): void {
  if (!pattern.startsWith('/') || [...pattern].some((character) => {
    const code = character.charCodeAt(0);
    return code < 0x21 || code > 0x7e;
  })) {
    throw invalidTemplate('match templates must start with / and contain printable ASCII characters');
  }
}

function parseLiteralPrefix(pattern: string): ParsedPrefix<string> {
  const slash = pattern.indexOf('/');
  const value = slash === -1 ? pattern : pattern.slice(0, slash);
  if (value.length === 0 || [...value].some((character) => !isPathCharacter(character))) {
    throw invalidTemplate('invalid path literal');
  }
  return { value, remainder: slash === -1 ? '' : pattern.slice(slash) };
}

function parseOperatorPrefix(pattern: string): ParsedPrefix<TemplateOperator> {
  if (pattern.startsWith('**')) return { value: '**', remainder: pattern.slice(2) };
  if (pattern.startsWith('*')) return { value: '*', remainder: pattern.slice(1) };
  throw invalidTemplate('invalid path operator');
}

function parseVariableName(value: string): string {
  if (!variableNamePattern.test(value)) throw invalidTemplate('invalid variable name');
  return value;
}

function parseVariableMatch(pattern: string): TemplateMatchItem[] {
  const items: TemplateMatchItem[] = [];
  let remaining = pattern;
  while (remaining.length > 0) {
    if (remaining.startsWith('*')) {
      const parsed = parseOperatorPrefix(remaining);
      items.push({ kind: 'operator', value: parsed.value });
      remaining = parsed.remainder;
    } else {
      const parsed = parseLiteralPrefix(remaining);
      items.push({ kind: 'literal', value: parsed.value });
      remaining = parsed.remainder;
    }
    if (remaining.length > 0) {
      if (!remaining.startsWith('/') || remaining.length === 1) {
        throw invalidTemplate('invalid variable match pattern');
      }
      remaining = remaining.slice(1);
    }
  }
  return items;
}

function parseVariable(value: string): { name: string; match: TemplateMatchItem[] } {
  if (!value.startsWith('{') || !value.endsWith('}') || value.length < 3) {
    throw invalidTemplate('unmatched variable bracket');
  }
  const contents = value.slice(1, -1);
  const equals = contents.indexOf('=');
  const name = parseVariableName(equals === -1 ? contents : contents.slice(0, equals));
  const matchPattern = equals === -1 ? undefined : contents.slice(equals + 1);
  if (matchPattern === '') throw invalidTemplate('empty variable match pattern');
  return { name, match: matchPattern === undefined ? [] : parseVariableMatch(matchPattern) };
}

function parseMixedVariable(pattern: string): ParsedPrefix<TemplateSegment> {
  const variableStart = pattern.indexOf('{');
  const variableEnd = pattern.indexOf('}', variableStart + 1);
  if (variableStart === -1 || variableEnd === -1) throw invalidTemplate('unmatched variable bracket');
  const slash = pattern.indexOf('/', variableEnd + 1);
  const segmentEnd = slash === -1 ? pattern.length : slash;
  const prefix = pattern.slice(0, variableStart);
  const suffix = pattern.slice(variableEnd + 1, segmentEnd);
  if (prefix.length > 0 && [...prefix].some((character) => !isPathCharacter(character))) {
    throw invalidTemplate('invalid variable prefix');
  }
  if (suffix.length > 0 && [...suffix].some((character) => !isPathCharacter(character))) {
    throw invalidTemplate('invalid variable suffix');
  }
  const parsedVariable = parseVariable(pattern.slice(variableStart, variableEnd + 1));
  return {
    value: { kind: 'variable', ...parsedVariable, prefix, suffix },
    remainder: slash === -1 ? '' : pattern.slice(slash),
  };
}

function validateNoOperatorAfterTextGlob(segments: TemplateSegment[]): void {
  let sawTextGlob = false;
  for (const segment of segments) {
    const items = segment.kind === 'operator'
      ? [{ kind: 'operator' as const, value: segment.value }]
      : segment.kind === 'variable'
        ? segment.match.length === 0
          ? [{ kind: 'operator' as const, value: '*' as const }]
          : segment.match
        : [];
    for (const item of items) {
      if (item.kind !== 'operator') continue;
      if (sawTextGlob) throw invalidTemplate('operators after ** are not supported');
      if (item.value === '**') sawTextGlob = true;
    }
  }
}

function parseMatchPattern(pattern: string): { segments: TemplateSegment[]; suffix: string } {
  validateTemplateLength(pattern, 'match template');
  validatePrintablePathTemplate(pattern);
  const segments: TemplateSegment[] = [];
  let remainder = pattern.slice(1);
  let suffix = '';

  while (remainder.length > 0) {
    if (remainder.startsWith('*')) {
      const parsed = parseOperatorPrefix(remainder);
      segments.push({ kind: 'operator', value: parsed.value });
      remainder = parsed.remainder;
    } else if (remainder.startsWith('{')) {
      const end = remainder.indexOf('}');
      if (end === -1) throw invalidTemplate('unmatched variable bracket');
      const parsedVariable = parseVariable(remainder.slice(0, end + 1));
      segments.push({ kind: 'variable', ...parsedVariable, prefix: '', suffix: '' });
      remainder = remainder.slice(end + 1);
    } else {
      const segmentEnd = remainder.indexOf('/');
      const segment = segmentEnd === -1 ? remainder : remainder.slice(0, segmentEnd);
      if (segment.includes('{') && segment.includes('}')) {
        const parsed = parseMixedVariable(remainder);
        segments.push(parsed.value);
        remainder = parsed.remainder;
      } else {
        const parsed = parseLiteralPrefix(remainder);
        segments.push({ kind: 'literal', value: parsed.value });
        remainder = parsed.remainder;
      }
    }

    if (remainder.length > 0) {
      if (remainder === '/') {
        segments.push({ kind: 'literal', value: '' });
        remainder = '';
      } else if (remainder.startsWith('/')) {
        remainder = remainder.slice(1);
      } else {
        const parsed = parseLiteralPrefix(remainder);
        suffix = parsed.value;
        remainder = parsed.remainder;
        if (remainder.length > 0) throw invalidTemplate('prefix matches are not supported');
      }
    }
  }

  const captureNames: string[] = [];
  for (const segment of segments) {
    if (segment.kind !== 'variable') continue;
    if (segment.name.length > maximumCaptureNameLength) throw invalidTemplate('variable names may contain at most 16 characters');
    if (captureNames.includes(segment.name)) throw invalidTemplate('variable names must be unique');
    captureNames.push(segment.name);
    if (captureNames.length > maximumCaptureCount) throw invalidTemplate('match templates may contain at most 5 variables');
  }
  validateNoOperatorAfterTextGlob(segments);
  return { segments, suffix };
}

function escapeTemplateLiteral(value: string): string {
  return value.replace(/[.$()+]/g, '\\$&');
}

function operatorRegex(operator: TemplateOperator): string {
  return operator === '*' ? '[' + pathCharacterClass + ']+' : '[' + pathCharacterClass + '/]*';
}

function matchItemRegex(item: TemplateMatchItem): string {
  return item.kind === 'operator' ? operatorRegex(item.value) : escapeTemplateLiteral(item.value);
}

function segmentRegex(segment: TemplateSegment): string {
  if (segment.kind === 'literal') return escapeTemplateLiteral(segment.value);
  if (segment.kind === 'operator') return operatorRegex(segment.value);
  const variablePattern = segment.match.length === 0
    ? operatorRegex('*')
    : segment.match.map(matchItemRegex).join('/');
  return escapeTemplateLiteral(segment.prefix)
    + '(?P<' + segment.name + '>' + variablePattern + ')'
    + escapeTemplateLiteral(segment.suffix);
}

export function compileUriTemplateMatch(template: string): UriTemplateMatchPattern {
  const parsed = parseMatchPattern(template);
  const regex = '/' + parsed.segments.map(segmentRegex).join('/') + escapeTemplateLiteral(parsed.suffix);
  try {
    compileSafeRegex(regex);
  } catch (error) {
    throw invalidTemplate(error instanceof Error ? error.message : 'generated matcher is invalid');
  }
  const captureNames = parsed.segments
    .filter((segment): segment is Extract<TemplateSegment, { kind: 'variable' }> => segment.kind === 'variable')
    .map((segment) => segment.name);
  return { template, regex, captureNames };
}

function isRewriteLiteralCharacter(character: string): boolean {
  return character === '/' || isPathCharacter(character);
}

export function parseUriTemplateRewrite(
  template: string,
  matchPattern: UriTemplateMatchPattern,
): UriTemplateRewritePolicy {
  validateTemplateLength(template, 'rewrite template');
  if (!template.startsWith('/')) throw invalidTemplate('rewrite templates must start with /');
  if (template.includes('//')) throw invalidTemplate('rewrite templates cannot contain repeated slashes');

  const segments: UriTemplateRewriteSegment[] = [];
  const captures = new Set(matchPattern.captureNames);
  let index = 0;
  while (index < template.length) {
    if (template[index] === '}') throw invalidTemplate('unmatched variable bracket in rewrite template');
    if (template[index] === '{') {
      const close = template.indexOf('}', index + 1);
      if (close === -1) throw invalidTemplate('unmatched variable bracket in rewrite template');
      const name = parseVariableName(template.slice(index + 1, close));
      if (!captures.has(name)) throw invalidTemplate('rewrite variable ' + name + ' is absent from the match template');
      segments.push({ kind: 'variable', name });
      index = close + 1;
      continue;
    }

    const start = index;
    while (index < template.length && template[index] !== '{' && template[index] !== '}') {
      if (!isRewriteLiteralCharacter(template[index]!)) throw invalidTemplate('invalid rewrite literal');
      index += 1;
    }
    if (index > start) segments.push({ kind: 'literal', value: template.slice(start, index) });
  }
  return { template, segments };
}

export function rewriteUriTemplatePath(
  path: string,
  matchPattern: UriTemplateMatchPattern,
  rewritePolicy: UriTemplateRewritePolicy,
): string | undefined {
  const matcher = compileSafeRegex(matchPattern.regex).matcher(path);
  if (!matcher.matches()) return undefined;
  let rewritten = '';
  for (const segment of rewritePolicy.segments) {
    rewritten += segment.kind === 'literal' ? segment.value : matcher.group(segment.name) ?? '';
  }
  return rewritten || undefined;
}
