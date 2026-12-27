import {
  celEnv,
  celFunc,
  celList,
  celMethod,
  celType,
  isCelError,
  isCelList,
  isCelMap,
  isCelUint,
  listType,
  objectType,
  parse,
  plan,
  CelScalar,
  type CelInput,
  type CelValue,
} from '@bufbuild/cel';
import { compileSafeRegex } from './regex.js';

export interface CelFormatterConfig {
  enableStringConversion: boolean;
  enableStringConcat: boolean;
  enableStringFunctions: boolean;
}

export type CelFormatterAttributes = Readonly<Record<string, CelInput>>;

type CelEvaluator = (attributes: CelFormatterAttributes) => string | undefined;

const stringType = CelScalar.STRING;
const boolType = CelScalar.BOOL;
const intType = CelScalar.INT;
const uintType = CelScalar.UINT;
const doubleType = CelScalar.DOUBLE;
const bytesType = CelScalar.BYTES;
const listAnyType = listType(CelScalar.DYN);
const timestampType = objectType('google.protobuf.Timestamp');
const durationType = objectType('google.protobuf.Duration');
const maximumCelRegexProgramSize = 100;

function disabledCelFeature(name: string): never {
  throw new Error(`CEL ${name} is disabled`);
}

function containsCelComprehension(value: unknown, visited = new Set<object>()): boolean {
  if (value === null || typeof value !== 'object') return false;
  if (visited.has(value)) return false;
  visited.add(value);
  if (Array.isArray(value)) return value.some((entry) => containsCelComprehension(entry, visited));
  const node = value as { exprKind?: { case?: string } };
  if (node.exprKind?.case === 'comprehensionExpr') return true;
  return Object.values(value).some((entry) => containsCelComprehension(entry, visited));
}

function validateCelRegexPatterns(value: unknown, visited = new Set<object>()): void {
  if (value === null || typeof value !== 'object' || visited.has(value)) return;
  visited.add(value);
  if (Array.isArray(value)) {
    for (const entry of value) validateCelRegexPatterns(entry, visited);
    return;
  }
  const node = value as {
    exprKind?: {
      case?: string;
      value?: unknown;
    };
  };
  if (node.exprKind?.case === 'callExpr') {
    const call = node.exprKind.value as {
      function?: string;
      target?: unknown;
      args?: unknown[];
    };
    const patternExpression = call.function === 'matches'
      ? call.target === undefined ? call.args?.[1] : call.args?.[0]
      : undefined;
    const patternNode = patternExpression !== undefined && patternExpression !== null
      ? patternExpression as { exprKind?: { case?: string; value?: unknown } }
      : undefined;
    if (patternNode?.exprKind?.case === 'constExpr') {
      const constant = patternNode.exprKind.value as { constantKind?: { case?: string; value?: unknown } };
      if (constant.constantKind?.case === 'stringValue' && typeof constant.constantKind.value === 'string') {
        const compiled = compileSafeRegex(constant.constantKind.value);
        if (compiled.programSize() > maximumCelRegexProgramSize) {
          throw new Error('CEL regular expression exceeds max allowed size');
        }
      }
    }
  }
  for (const entry of Object.values(value)) validateCelRegexPatterns(entry, visited);
}

export function parseEnvoyCelExpression(expression: string): ReturnType<typeof parse> {
  const parsed = parse(expression);
  if (containsCelComprehension(parsed.expr)) disabledCelFeature('comprehensions');
  validateCelRegexPatterns(parsed.expr);
  return parsed;
}

function envoyCelFunctions(config: CelFormatterConfig) {
  const functions = [];
  functions.push(celFunc('_+_', [listAnyType, listAnyType], listAnyType, () => disabledCelFeature('list concatenation')));
  if (!config.enableStringConcat) {
    functions.push(celFunc('_+_', [stringType, stringType], stringType, () => disabledCelFeature('string concatenation')));
  }
  if (!config.enableStringConversion) {
    for (const type of [stringType, boolType, intType, uintType, doubleType, bytesType, timestampType, durationType]) {
      functions.push(celFunc('string', [type], stringType, () => disabledCelFeature('string conversion')));
    }
  }
  if (config.enableStringFunctions) {
    functions.push(
      celMethod('replace', stringType, [stringType, stringType], stringType, function (oldValue, newValue) {
        if (oldValue === '') return this;
        return this.split(oldValue).join(newValue);
      }),
      celMethod('split', stringType, [stringType], listType(stringType), function (separator) {
        return celList(this.split(separator));
      }),
      celMethod('lowerAscii', stringType, [], stringType, function () {
        return this.replace(/[A-Z]/g, (character) => String.fromCharCode(character.charCodeAt(0) + 32));
      }),
      celMethod('upperAscii', stringType, [], stringType, function () {
        return this.replace(/[a-z]/g, (character) => String.fromCharCode(character.charCodeAt(0) - 32));
      }),
    );
  }
  return functions;
}

function formatCelValue(value: CelValue): string {
  if (value === null) return 'NULL';
  if (typeof value === 'string' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  if (typeof value === 'number') return String(value);
  if (value instanceof Uint8Array) return Buffer.from(value).toString('latin1');
  if (isCelUint(value)) return value.value.toString();
  if (isCelList(value)) return 'CelList value';
  if (isCelMap(value)) return 'CelMap value';
  const typeName = celType(value).name;
  if (typeName === 'google.protobuf.Timestamp' && 'message' in value) {
    const message = value.message as { seconds?: bigint; nanos?: number };
    const seconds = Number(message.seconds ?? 0n);
    const base = new Date(seconds * 1000).toISOString().slice(0, 19);
    const nanos = String(message.nanos ?? 0).padStart(9, '0').replace(/0+$/, '');
    return `${base}${nanos.length === 0 ? '' : `.${nanos}`}+00:00`;
  }
  if (typeName === 'google.protobuf.Duration' && 'message' in value) {
    const message = value.message as { seconds?: bigint; nanos?: number };
    const seconds = Number(message.seconds ?? 0n);
    const nanos = Number(message.nanos ?? 0) / 1_000_000_000;
    return `${seconds + nanos}s`;
  }
  return `${typeName} value`;
}

function createEnvoyCelPlan(expression: string, config: CelFormatterConfig): CelEvaluator {
  const env = celEnv({
    funcs: envoyCelFunctions(config),
    re2: {
      compile(pattern) {
        const compiled = compileSafeRegex(pattern);
        if (compiled.programSize() > maximumCelRegexProgramSize) {
          throw new Error('CEL regular expression exceeds max allowed size');
        }
        return { test: (text: string) => compiled.test(text) };
      },
    },
  });
  const evaluate = plan(env, parseEnvoyCelExpression(expression));
  return (attributes) => {
    try {
      const value = evaluate(attributes);
      return isCelError(value) ? undefined : formatCelValue(value);
    } catch {
      return undefined;
    }
  };
}

export class CelFormatterRuntime {
  private readonly plans = new Map<string, CelEvaluator>();

  constructor(private readonly config: CelFormatterConfig) {}

  evaluate(expression: string, attributes: CelFormatterAttributes): string | undefined {
    try {
      let evaluator = this.plans.get(expression);
      if (evaluator === undefined) {
        evaluator = createEnvoyCelPlan(expression, this.config);
        this.plans.set(expression, evaluator);
      }
      return evaluator(attributes);
    } catch {
      return undefined;
    }
  }
}

export function toCelFormatterAttributes(values: ReadonlyMap<string, unknown>): Record<string, CelInput> {
  const attributes: Record<string, CelInput> = {};
  for (const [key, value] of values) {
    Object.defineProperty(attributes, key, {
      configurable: true,
      enumerable: true,
      value: toCelFormatterValue(value),
      writable: true,
    });
  }
  return attributes;
}

export function toCelFormatterValue(value: unknown): CelInput {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'bigint') {
    return value;
  }
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) ? BigInt(value) : value;
  }
  if (value instanceof Uint8Array) return value;
  if (Array.isArray(value)) return value.map(toCelFormatterValue);
  if (value instanceof Map) {
    const result: Record<string, CelInput> = {};
    for (const [key, entry] of value) {
      if (typeof key !== 'string') continue;
      Object.defineProperty(result, key, {
        configurable: true,
        enumerable: true,
        value: toCelFormatterValue(entry),
        writable: true,
      });
    }
    return result;
  }
  if (typeof value === 'object') {
    const result: Record<string, CelInput> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (entry === undefined) continue;
      Object.defineProperty(result, key, {
        configurable: true,
        enumerable: true,
        value: toCelFormatterValue(entry),
        writable: true,
      });
    }
    return result;
  }
  return null;
}
