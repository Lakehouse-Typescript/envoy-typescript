import { RE2JS } from 're2js';

const compiledExpressions = new Map<string, RE2JS>();
const maximumCachedExpressions = 256;

export function compileSafeRegex(pattern: string): RE2JS {
  const cached = compiledExpressions.get(pattern);
  if (cached) return cached;

  const compiled = RE2JS.compile(pattern);
  if (compiledExpressions.size >= maximumCachedExpressions) {
    const oldest = compiledExpressions.keys().next().value;
    if (oldest !== undefined) compiledExpressions.delete(oldest);
  }
  compiledExpressions.set(pattern, compiled);
  return compiled;
}

export function safeRegexMatches(pattern: string, value: string): boolean {
  return compileSafeRegex(pattern).testExact(value);
}

export function rewriteWithSafeRegex(pattern: string, substitution: string, value: string): string {
  const compiled = compileSafeRegex(pattern);
  const groupCount = compiled.groupCount();
  return compiled.matcher(value).replaceAll((...arguments_: unknown[]) => {
    const fullMatch = String(arguments_[0]);
    const groups = arguments_.slice(1, groupCount + 1);
    let output = '';
    for (let index = 0; index < substitution.length; index += 1) {
      const character = substitution[index];
      if (character !== '\\') {
        output += character;
        continue;
      }
      const next = substitution[index + 1];
      if (next === '\\') {
        output += '\\';
        index += 1;
      } else if (next !== undefined && /[0-9]/.test(next)) {
        const group = Number(next);
        output += group === 0 ? fullMatch : String(groups[group - 1] ?? '');
        index += 1;
      }
    }
    return output;
  });
}
