import { constants, createHmac, createPublicKey, timingSafeEqual, verify as verifySignature, type KeyObject } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { IncomingHttpHeaders } from 'node:http';
import type { JwtProviderConfig, TlsDataSource } from './config.js';
import { safeRegexMatches } from './regex.js';

export interface JwtTokenSource {
  token: string;
  headerName?: string;
  parameterName?: string;
  cookieName?: string;
}

export interface VerifiedJwt {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  token: string;
  sourceHeaderName?: string;
  sourceParameterName?: string;
  sourceCookieName?: string;
}

export type JwtVerificationResult =
  | { kind: 'allowed'; jwt: VerifiedJwt }
  | { kind: 'missing' }
  | { kind: 'invalid'; detail: string; audienceFailure?: boolean };

interface ParsedJwk {
  kid?: string;
  alg?: string;
  kty: string;
  key?: KeyObject;
  secret?: Buffer;
}

export interface ParsedJwks {
  keys: ParsedJwk[];
}

const jwksCache = new WeakMap<TlsDataSource, Promise<ParsedJwks>>();

async function readDataSource(source: TlsDataSource): Promise<Buffer> {
  if (source.kind === 'inline') return source.value;
  if (source.kind === 'environment_variable') {
    const value = process.env[source.name];
    if (value === undefined) throw new Error(`JWT JWKS requires environment variable ${JSON.stringify(source.name)}`);
    return Buffer.from(value, 'utf8');
  }
  try {
    return await readFile(source.path);
  } catch (error) {
    const detail = error instanceof Error ? `: ${error.message}` : '';
    throw new Error(`JWT JWKS file ${JSON.stringify(source.path)} could not be read${detail}`);
  }
}

function decodeBase64Url(value: unknown, label: string): Buffer {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) {
    throw new Error(`JWT ${label} must be canonical base64url`);
  }
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.toString('base64url') !== value) throw new Error(`JWT ${label} must be canonical base64url`);
  return decoded;
}

function objectRecord(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`JWT ${label} must be a JSON object`);
  return value as Record<string, unknown>;
}

export function parseJwtJwks(contents: Buffer): ParsedJwks {
  let decoded: unknown;
  try {
    decoded = JSON.parse(contents.toString('utf8')) as unknown;
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'invalid JSON';
    throw new Error(`JWT JWKS is invalid: ${detail}`);
  }
  const document = objectRecord(decoded, 'JWKS');
  if (!Array.isArray(document.keys) || document.keys.length === 0) throw new Error('JWT JWKS must contain a non-empty keys array');
  const keys: ParsedJwk[] = [];
  for (const [index, value] of document.keys.entries()) {
    const jwk = objectRecord(value, `JWK ${index}`);
    const kty = jwk.kty;
    if (typeof kty !== 'string') throw new Error(`JWT JWKS key ${index} must specify kty`);
    if (typeof jwk.use === 'string' && jwk.use !== 'sig') continue;
    if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes('verify')) continue;
    const key: ParsedJwk = {
      kty,
      ...(typeof jwk.kid === 'string' ? { kid: jwk.kid } : {}),
      ...(typeof jwk.alg === 'string' ? { alg: jwk.alg } : {}),
    };
    if (kty === 'oct') {
      if (typeof jwk.k !== 'string') throw new Error(`JWT JWKS key ${index} must specify k`);
      key.secret = decodeBase64Url(jwk.k, `JWKS key ${index} secret`);
    } else {
      try {
        key.key = createPublicKey({ key: jwk as Parameters<typeof createPublicKey>[0] extends { key: infer J } ? J : never, format: 'jwk' });
      } catch (error) {
        const detail = error instanceof Error ? error.message : 'unsupported JWK';
        throw new Error(`JWT JWKS key ${index} is invalid: ${detail}`);
      }
    }
    keys.push(key);
  }
  if (keys.length === 0) throw new Error('JWT JWKS contains no verification keys');
  return { keys };
}

export function loadJwtJwks(source: TlsDataSource): Promise<ParsedJwks> {
  const existing = jwksCache.get(source);
  if (existing !== undefined) return existing;
  const pending = readDataSource(source).then(parseJwtJwks);
  jwksCache.set(source, pending);
  void pending.catch(() => {
    if (jwksCache.get(source) === pending) jwksCache.delete(source);
  });
  return pending;
}

function parseJwtSegment(value: string, label: string): Record<string, unknown> {
  const decoded = decodeBase64Url(value, label);
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded.toString('utf8')) as unknown;
  } catch {
    throw new Error(`JWT ${label} must contain valid JSON`);
  }
  return objectRecord(parsed, label);
}

function digestForAlgorithm(algorithm: string): string | undefined {
  const match = /^(?:RS|PS|ES|HS)(256|384|512)$/.exec(algorithm);
  return match?.[1] === undefined ? undefined : `sha${match[1]}`;
}

function rawEcdsaSignatureToDer(signature: Buffer): Buffer | undefined {
  if (signature.length === 0 || signature.length % 2 !== 0) return undefined;
  const width = signature.length / 2;
  const encodeInteger = (raw: Buffer): Buffer => {
    let start = 0;
    while (start < raw.length - 1 && raw[start] === 0) start += 1;
    let value = raw.subarray(start);
    if ((value[0]! & 0x80) !== 0) value = Buffer.concat([Buffer.from([0]), value]);
    return Buffer.concat([Buffer.from([0x02, value.length]), value]);
  };
  const body = Buffer.concat([
    encodeInteger(signature.subarray(0, width)),
    encodeInteger(signature.subarray(width)),
  ]);
  const length = body.length < 128
    ? Buffer.from([body.length])
    : Buffer.from([0x81, body.length]);
  return Buffer.concat([Buffer.from([0x30]), length, body]);
}

function verifyJwsSignature(
  algorithm: string,
  signingInput: Buffer,
  signature: Buffer,
  key: ParsedJwk,
): boolean {
  if (key.alg !== undefined && key.alg !== algorithm) return false;
  if (algorithm.startsWith('HS')) {
    if (key.kty !== 'oct' || key.secret === undefined) return false;
    if (key.secret.length < Number(algorithm.slice(2)) / 8) return false;
    const digest = digestForAlgorithm(algorithm);
    if (digest === undefined) return false;
    const actual = createHmac(digest, key.secret).update(signingInput).digest();
    return actual.length === signature.length && timingSafeEqual(actual, signature);
  }
  if (key.key === undefined) return false;
  if (algorithm === 'EdDSA') {
    return key.kty === 'OKP' && verifySignature(null, signingInput, key.key, signature);
  }
  const digest = digestForAlgorithm(algorithm);
  if (digest === undefined) return false;
  if (algorithm.startsWith('RS')) {
    if (key.kty !== 'RSA') return false;
    return verifySignature(digest, signingInput, key.key, signature);
  }
  if (algorithm.startsWith('PS')) {
    if (key.kty !== 'RSA') return false;
    const saltLength = Number(algorithm.slice(2)) / 8;
    return verifySignature(digest, signingInput, {
      key: key.key,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength,
    }, signature);
  }
  if (algorithm.startsWith('ES')) {
    if (key.kty !== 'EC') return false;
    const derSignature = rawEcdsaSignatureToDer(signature);
    return derSignature !== undefined && verifySignature(digest, signingInput, key.key, derSignature);
  }
  return false;
}

function audiencesFromPayload(payload: Record<string, unknown>): string[] {
  if (typeof payload.aud === 'string') return [payload.aud];
  if (Array.isArray(payload.aud)) return payload.aud.filter((value): value is string => typeof value === 'string');
  return [];
}

function jwtSubjectMatches(matcher: NonNullable<JwtProviderConfig['subjectMatcher']>, subject: string): boolean {
  if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, subject);
  const actual = matcher.ignoreCase ? subject.toLowerCase() : subject;
  const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
  if (matcher.kind === 'exact') return actual === expected;
  if (matcher.kind === 'prefix') return actual.startsWith(expected);
  if (matcher.kind === 'suffix') return actual.endsWith(expected);
  return actual.includes(expected);
}

function checkClaims(
  provider: JwtProviderConfig,
  payload: Record<string, unknown>,
  audiencesOverride: readonly string[] | undefined,
  nowSeconds: number,
): Extract<JwtVerificationResult, { kind: 'invalid' }> | undefined {
  const skew = provider.clockSkewSeconds;
  if (payload.iss !== undefined && typeof payload.iss !== 'string') {
    return { kind: 'invalid', detail: 'Jwt issuer is invalid' };
  }
  if (payload.aud !== undefined
    && typeof payload.aud !== 'string'
    && (!Array.isArray(payload.aud) || payload.aud.some((audience) => typeof audience !== 'string'))) {
    return { kind: 'invalid', detail: 'Jwt audience is invalid' };
  }
  if (payload.sub !== undefined && typeof payload.sub !== 'string') {
    return { kind: 'invalid', detail: 'Jwt subject is invalid' };
  }
  if (provider.issuer !== '' && payload.iss !== provider.issuer) {
    return { kind: 'invalid', detail: 'Jwt issuer is not allowed' };
  }
  const acceptedAudiences = audiencesOverride ?? provider.audiences;
  if (acceptedAudiences.length > 0 && !audiencesFromPayload(payload).some((audience) => acceptedAudiences.includes(audience))) {
    return { kind: 'invalid', detail: 'Jwt audience is not allowed', audienceFailure: true };
  }
  if (provider.subjectMatcher !== undefined
    && !jwtSubjectMatches(provider.subjectMatcher, typeof payload.sub === 'string' ? payload.sub : '')) {
    return { kind: 'invalid', detail: 'Jwt subject is not allowed' };
  }
  if ((provider.requireExpiration || provider.maxLifetimeSeconds !== undefined) && typeof payload.exp !== 'number') {
    return { kind: 'invalid', detail: 'Jwt has no expiration' };
  }
  if (payload.exp !== undefined) {
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) return { kind: 'invalid', detail: 'Jwt has an invalid expiration' };
    if (nowSeconds > payload.exp + skew) return { kind: 'invalid', detail: 'Jwt is expired' };
    if (provider.maxLifetimeSeconds !== undefined && payload.exp - nowSeconds > provider.maxLifetimeSeconds) {
      return { kind: 'invalid', detail: 'Jwt lifetime exceeds the maximum' };
    }
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) return { kind: 'invalid', detail: 'Jwt has an invalid not-before time' };
    if (nowSeconds + skew < payload.nbf) return { kind: 'invalid', detail: 'Jwt is not yet valid' };
  }
  return undefined;
}

type CachedJwt = Pick<VerifiedJwt, 'header' | 'payload'>;

export class JwtTokenCache {
  private readonly entries = new Map<string, CachedJwt>();

  constructor(
    private readonly sizeLimit: number,
    private readonly maxTokenSize: number,
  ) {}

  get size(): number {
    return this.entries.size;
  }

  lookup(
    token: string,
    provider: JwtProviderConfig,
    audiencesOverride: readonly string[] | undefined,
    nowMs: number,
    sourceHeaderName?: string,
    sourceParameterName?: string,
  ): JwtVerificationResult | undefined {
    if (Buffer.byteLength(token, 'utf8') > this.maxTokenSize) return undefined;
    const cached = this.entries.get(token);
    if (cached === undefined) return undefined;
    this.entries.delete(token);
    this.entries.set(token, cached);
    const claimError = checkClaims(provider, cached.payload, audiencesOverride, Math.floor(nowMs / 1_000));
    if (claimError !== undefined) {
      if (claimError.detail === 'Jwt is expired') this.entries.delete(token);
      return claimError;
    }
    return {
      kind: 'allowed',
      jwt: {
        header: cached.header,
        payload: cached.payload,
        token,
        ...(sourceHeaderName === undefined ? {} : { sourceHeaderName }),
        ...(sourceParameterName === undefined ? {} : { sourceParameterName }),
      },
    };
  }

  insert(jwt: VerifiedJwt): void {
    if (Buffer.byteLength(jwt.token, 'utf8') > this.maxTokenSize || this.sizeLimit <= 0) return;
    this.entries.delete(jwt.token);
    this.entries.set(jwt.token, { header: jwt.header, payload: jwt.payload });
    while (this.entries.size > this.sizeLimit) {
      const oldestToken = this.entries.keys().next().value as string | undefined;
      if (oldestToken === undefined) break;
      this.entries.delete(oldestToken);
    }
  }
}

export function verifyJwtToken(
  token: string,
  provider: JwtProviderConfig,
  jwks: ParsedJwks,
  audiencesOverride?: readonly string[],
  nowMs = Date.now(),
  sourceHeaderName?: string,
  sourceParameterName?: string,
  tokenCache?: JwtTokenCache,
): JwtVerificationResult {
  const cachedResult = tokenCache?.lookup(token, provider, audiencesOverride, nowMs, sourceHeaderName, sourceParameterName);
  if (cachedResult !== undefined) return cachedResult;
  const segments = token.split('.');
  if (segments.length !== 3 || segments.some((segment) => segment === '')) {
    return { kind: 'invalid', detail: 'Jwt is malformed' };
  }
  try {
    const header = parseJwtSegment(segments[0]!, 'header');
    const payload = parseJwtSegment(segments[1]!, 'payload');
    const algorithm = header.alg;
    if (typeof algorithm !== 'string' || algorithm === 'none') return { kind: 'invalid', detail: 'Jwt algorithm is not supported' };
    if (header.b64 === false || header.crit !== undefined) {
      return { kind: 'invalid', detail: 'Jwt uses unsupported critical header parameters' };
    }
    if (header.kid !== undefined && typeof header.kid !== 'string') {
      return { kind: 'invalid', detail: 'Jwt key id is invalid' };
    }
    const signature = decodeBase64Url(segments[2]!, 'signature');
    const signingInput = Buffer.from(`${segments[0]}.${segments[1]}`, 'ascii');
    const kid = typeof header.kid === 'string' ? header.kid : undefined;
    const matchingKeys = jwks.keys.filter((key) => (kid === undefined || key.kid === kid)
      && (key.kty === 'oct' || key.key !== undefined));
    if (!matchingKeys.some((key) => verifyJwsSignature(algorithm, signingInput, signature, key))) {
      return { kind: 'invalid', detail: 'Jwt signature verification failed' };
    }
    const claimError = checkClaims(provider, payload, audiencesOverride, Math.floor(nowMs / 1_000));
    if (claimError !== undefined) return claimError;
    const jwt: VerifiedJwt = {
      header,
      payload,
      token,
      ...(sourceHeaderName === undefined ? {} : { sourceHeaderName }),
      ...(sourceParameterName === undefined ? {} : { sourceParameterName }),
    };
    tokenCache?.insert(jwt);
    return {
      kind: 'allowed',
      jwt,
    };
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'JWT is invalid';
    return { kind: 'invalid', detail };
  }
}

function headerValues(headers: IncomingHttpHeaders, name: string): string[] {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value : value === undefined ? [] : [value];
}

export function extractJwtTokens(
  provider: JwtProviderConfig,
  headers: IncomingHttpHeaders,
  requestTarget: string,
): JwtTokenSource[] {
  const tokens: JwtTokenSource[] = [];
  const hasExplicitLocations = provider.fromHeaders.length > 0 || provider.fromParams.length > 0 || provider.fromCookies.length > 0;
  const fromHeaders = hasExplicitLocations ? provider.fromHeaders : [{ name: 'authorization', valuePrefix: 'Bearer ' }];
  const fromParams = hasExplicitLocations ? provider.fromParams : ['access_token'];
  for (const header of fromHeaders) {
    for (const value of headerValues(headers, header.name)) {
      let token = value;
      if (header.valuePrefix !== '') {
        const prefixIndex = value.indexOf(header.valuePrefix);
        if (prefixIndex < 0) continue;
        const afterPrefix = prefixIndex + header.valuePrefix.length;
        const tokenStart = value.slice(afterPrefix).search(/[A-Za-z0-9_.-]/);
        token = tokenStart < 0 ? value : value.slice(afterPrefix + tokenStart);
      }
      if (token !== '') tokens.push({ token, headerName: header.name });
    }
  }
  const queryIndex = requestTarget.indexOf('?');
  if (queryIndex >= 0) {
    const query = requestTarget.slice(queryIndex + 1).split('#', 1)[0] ?? '';
    let parameters: URLSearchParams;
    try {
      parameters = new URLSearchParams(query);
    } catch {
      parameters = new URLSearchParams();
    }
    for (const name of fromParams) {
      const token = parameters.get(name);
      if (token !== null && token !== '') tokens.push({ token, parameterName: name });
    }
  }
  if (provider.fromCookies.length > 0) {
    const cookies = new Map<string, string>();
    for (const value of headerValues(headers, 'cookie')) {
      for (const pair of value.split(';')) {
        const separator = pair.indexOf('=');
        if (separator < 0) continue;
        const name = pair.slice(0, separator).trim();
        if (!provider.fromCookies.includes(name)) continue;
        if (cookies.has(name)) continue;
        cookies.set(name, pair.slice(separator + 1).trim());
      }
    }
    for (const name of provider.fromCookies) {
      const token = cookies.get(name);
      if (token !== undefined && token !== '') tokens.push({ token, cookieName: name });
    }
  }
  const unique = new Map<string, JwtTokenSource>();
  for (const token of tokens) {
    const sourceKey = `${token.headerName ?? ''}\u0000${token.parameterName ?? ''}\u0000${token.cookieName ?? ''}`;
    const key = `${token.token}\u0000${sourceKey}`;
    if (!unique.has(key)) unique.set(key, token);
  }
  return [...unique.values()];
}
