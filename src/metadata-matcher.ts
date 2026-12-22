import type { CorsOriginMatcher, DynamicMetadataMatcher, DynamicMetadataValueMatcher } from './config.js';
import { safeRegexMatches } from './regex.js';

function stringMatcherMatches(matcher: CorsOriginMatcher, value: string): boolean {
  if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, value);
  const actual = matcher.ignoreCase ? value.toLowerCase() : value;
  const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
  if (matcher.kind === 'exact') return actual === expected;
  if (matcher.kind === 'prefix') return actual.startsWith(expected);
  if (matcher.kind === 'suffix') return actual.endsWith(expected);
  return actual.includes(expected);
}

function dynamicMetadataValueMatches(value: unknown, matcher: DynamicMetadataValueMatcher): boolean {
  if (matcher.kind === 'null') return value === null;
  if (matcher.kind === 'bool') return value === matcher.value;
  if (matcher.kind === 'present') return matcher.value && value !== undefined;
  if (matcher.kind === 'double_exact') return typeof value === 'number' && value === matcher.value;
  if (matcher.kind === 'double_range') {
    return typeof value === 'number' && value >= matcher.start && value < matcher.end;
  }
  if (matcher.kind === 'string') return typeof value === 'string' && stringMatcherMatches(matcher.matcher, value);
  if (matcher.kind === 'list') {
    return Array.isArray(value) && value.some((entry) => dynamicMetadataValueMatches(entry, matcher.matcher));
  }
  return matcher.matchers.some((entry) => dynamicMetadataValueMatches(value, entry));
}

export function dynamicMetadataMatcherMatches(
  matcher: DynamicMetadataMatcher,
  dynamicMetadata: ReadonlyMap<string, Record<string, unknown>>,
): boolean {
  let value: unknown = dynamicMetadata.get(matcher.filter);
  let found = value !== undefined;
  for (const segment of matcher.path) {
    if (typeof segment === 'string' || segment.kind === 'key') {
      const key = typeof segment === 'string' ? segment : segment.key;
      if (typeof value !== 'object' || value === null || Array.isArray(value) || !Object.hasOwn(value, key)) {
        found = false;
        break;
      }
      value = (value as Record<string, unknown>)[key];
    } else {
      if (!Array.isArray(value) || segment.index >= value.length) {
        found = false;
        break;
      }
      value = value[segment.index];
    }
  }
  if (!found) value = undefined;
  const matched = found && dynamicMetadataValueMatches(value, matcher.matcher);
  return matcher.invert ? !matched : matched;
}
