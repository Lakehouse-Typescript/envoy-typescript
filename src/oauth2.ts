import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  randomBytes,
  createSign,
  timingSafeEqual,
} from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import type { OAuth2AuthType, OAuth2Config, OAuth2CookieConfig, OAuth2TokenCookieChunking } from './config.js';

const gcmCookiePrefix = 'gcm.';
const gcmIvLength = 12;
const gcmTagLength = 16;
const maxReadableTokenCookieChunks = 16;

export type OAuth2Cookies = Map<string, string>;

export interface OAuth2TokenCookieRead {
  value: string;
  singlePresent: boolean;
  chunksPresent: boolean;
  malformed: boolean;
  count: number;
}

export interface OAuth2TokenGrant {
  kind: 'authorization_code' | 'refresh_token';
  code?: string;
  redirectUri?: string;
  codeVerifier?: string;
  refreshToken?: string;
}

export interface OAuth2ClientCredentials {
  secret?: string;
  privateKey?: string | Buffer;
  keyId?: string;
}

export interface OAuth2TokenRequest {
  headers: Record<string, string>;
  body: Buffer;
}

export interface OAuth2TokenResponse {
  accessToken: string;
  idToken: string;
  refreshToken: string;
  expiresInSeconds: number;
}

export function parseOAuth2Cookies(headers: IncomingHttpHeaders): OAuth2Cookies {
  const cookies: OAuth2Cookies = new Map();
  const raw = headers.cookie;
  const values = Array.isArray(raw) ? raw : raw === undefined ? [] : [raw];
  for (const header of values) {
    for (const part of header.split(';')) {
      const equals = part.indexOf('=');
      if (equals < 0) continue;
      const name = part.slice(0, equals).trim();
      if (name === '') continue;
      let value = part.slice(equals + 1).trim();
      if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
      cookies.set(name, value);
    }
  }
  return cookies;
}

export function serializeOAuth2Cookies(cookies: ReadonlyMap<string, string>): string {
  return [...cookies].map(([name, value]) => `${name}=${value}`).join('; ');
}

export function readOAuth2TokenCookie(cookies: ReadonlyMap<string, string>, name: string): OAuth2TokenCookieRead {
  const singlePresent = cookies.has(name);
  const countName = `${name}_chunks`;
  const chunksPresent = cookies.has(countName);
  const result: OAuth2TokenCookieRead = {
    value: '',
    singlePresent,
    chunksPresent,
    malformed: false,
    count: 0,
  };
  if (chunksPresent) {
    const rawCount = cookies.get(countName) ?? '';
    const parsedCount = /^(?:[2-9]|1[0-6])$/.test(rawCount) ? Number(rawCount) : undefined;
    if (parsedCount !== undefined) {
      let value = '';
      let complete = true;
      for (let index = 0; index < parsedCount; index += 1) {
        const chunk = cookies.get(`${name}_${index}`);
        if (chunk === undefined) {
          complete = false;
          break;
        }
        value += chunk;
      }
      if (complete && value !== '') {
        result.value = value;
        result.count = parsedCount;
        return result;
      }
    }
    result.malformed = true;
  }
  result.value = cookies.get(name) ?? '';
  return result;
}

export function removeOAuth2TokenCookie(cookies: OAuth2Cookies, name: string, read: OAuth2TokenCookieRead): void {
  if (read.singlePresent) cookies.delete(name);
  if (read.chunksPresent) cookies.delete(`${name}_chunks`);
  const chunkPattern = new RegExp(`^${escapeRegExp(name)}_[0-9]+$`);
  for (const cookieName of cookies.keys()) {
    if (chunkPattern.test(cookieName)) cookies.delete(cookieName);
  }
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function tokenCookieTail(cookie: OAuth2CookieConfig, domain: string, maxAgeSeconds: number, name: string): string {
  const sameSite = cookie.sameSite === 'STRICT'
    ? '; SameSite=Strict'
    : cookie.sameSite === 'LAX'
      ? '; SameSite=Lax'
      : cookie.sameSite === 'NONE' ? '; SameSite=None' : '';
  const partitioned = cookie.partitioned ? '; Partitioned' : '';
  const cookieDomain = domain === '' ? '' : `; Domain=${domain}`;
  return `; Path=${cookie.path}; Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}${cookieDomain}; Secure; HttpOnly${sameSite}${partitioned}`;
}

export function buildOAuth2SetCookie(
  name: string,
  value: string,
  cookie: OAuth2CookieConfig,
  domain: string,
  maxAgeSeconds: number,
): string {
  return `${name}=${value}${tokenCookieTail(cookie, domain, maxAgeSeconds, name)}`;
}

export function buildOAuth2DeleteCookie(name: string, cookie: OAuth2CookieConfig, domain: string): string {
  const cookieDomain = domain === '' ? '' : `; Domain=${domain}`;
  const secure = name.startsWith('__Secure-') || name.startsWith('__Host-') ? '; Secure' : '';
  return `${name}=deleted; Path=${cookie.path}; Expires=Thu, 01 Jan 1970 00:00:00 GMT${cookieDomain}${secure}`;
}

export function writeOAuth2TokenCookies(
  name: string,
  value: string,
  cookie: OAuth2CookieConfig,
  domain: string,
  maxAgeSeconds: number,
  chunking?: OAuth2TokenCookieChunking,
): string[] | undefined {
  const tail = tokenCookieTail(cookie, domain, maxAgeSeconds, name);
  if (chunking === undefined || Buffer.byteLength(name, 'utf8') + 1 + Buffer.byteLength(value, 'utf8') + Buffer.byteLength(tail, 'utf8') <= chunking.maxCookieSize) {
    return [buildOAuth2SetCookie(name, value, cookie, domain, maxAgeSeconds)];
  }
  const chunkNameLength = Buffer.byteLength(name, 'utf8') + 3;
  const chunkCapacity = chunking.maxCookieSize - chunkNameLength - 1 - Buffer.byteLength(tail, 'utf8');
  if (chunkCapacity <= 0) return undefined;
  const bytes = Buffer.from(value, 'utf8');
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += chunkCapacity) {
    let end = Math.min(bytes.length, offset + chunkCapacity);
    while (end > offset && end < bytes.length && (bytes[end]! & 0xc0) === 0x80) end -= 1;
    if (end === offset) end = Math.min(bytes.length, offset + chunkCapacity);
    chunks.push(bytes.subarray(offset, end).toString('utf8'));
  }
  if (chunks.length > chunking.maxChunks || chunks.length > maxReadableTokenCookieChunks) return undefined;
  const countCookieName = `${name}_chunks`;
  if (Buffer.byteLength(countCookieName, 'utf8') + 1 + String(chunks.length).length + Buffer.byteLength(tail, 'utf8') > chunking.maxCookieSize) {
    return undefined;
  }
  const output = chunks.map((chunk, index) => buildOAuth2SetCookie(`${name}_${index}`, chunk, cookie, domain, maxAgeSeconds));
  output.push(buildOAuth2SetCookie(`${name}_chunks`, String(chunks.length), cookie, domain, maxAgeSeconds));
  return output;
}

function encryptionKey(secret: string | Uint8Array): Buffer {
  return createHash('sha256').update(secret).digest();
}

export function encryptOAuth2Token(plaintext: string, secret: string | Uint8Array, useGcmEncryption = true): string {
  if (!useGcmEncryption) {
    const iv = randomBytes(16);
    const cipher = createCipheriv('aes-256-cbc', encryptionKey(secret), iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, encrypted]).toString('base64url');
  }
  const iv = randomBytes(gcmIvLength);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey(secret), iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return `${gcmCookiePrefix}${Buffer.concat([iv, encrypted, cipher.getAuthTag()]).toString('base64url')}`;
}

export function decryptOAuth2Token(
  ciphertext: string,
  secret: string | Uint8Array,
  allowLegacyCbc = false,
): string | undefined {
  if (ciphertext.startsWith(gcmCookiePrefix)) {
    const encoded = ciphertext.slice(gcmCookiePrefix.length);
    if (!/^[A-Za-z0-9_-]+$/.test(encoded) || encoded.length % 4 === 1) return undefined;
    const bytes = Buffer.from(encoded, 'base64url');
    if (bytes.toString('base64url') !== encoded || bytes.length <= gcmIvLength + gcmTagLength) return undefined;
    const iv = bytes.subarray(0, gcmIvLength);
    const tag = bytes.subarray(bytes.length - gcmTagLength);
    const encrypted = bytes.subarray(gcmIvLength, bytes.length - gcmTagLength);
    try {
      const decipher = createDecipheriv('aes-256-gcm', encryptionKey(secret), iv);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
    } catch {
      return undefined;
    }
  }
  if (!allowLegacyCbc || !/^[A-Za-z0-9_-]+$/.test(ciphertext) || ciphertext.length % 4 === 1) return undefined;
  const bytes = Buffer.from(ciphertext, 'base64url');
  if (bytes.toString('base64url') !== ciphertext || bytes.length <= 16 || (bytes.length - 16) % 16 !== 0) return undefined;
  try {
    const decipher = createDecipheriv('aes-256-cbc', encryptionKey(secret), bytes.subarray(0, 16));
    return Buffer.concat([decipher.update(bytes.subarray(16)), decipher.final()]).toString('utf8');
  } catch {
    return undefined;
  }
}

export function oauth2CookieHmac(
  secret: string | Uint8Array,
  domain: string,
  expires: string,
  accessToken: string,
  idToken: string,
  refreshToken: string,
): string {
  const payload = [domain, expires, accessToken, idToken, refreshToken].join('\n');
  return createHmac('sha256', secret).update(payload).digest('base64');
}

function constantEqual(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left, 'utf8');
  const rightBytes = Buffer.from(right, 'utf8');
  return leftBytes.length === rightBytes.length && timingSafeEqual(leftBytes, rightBytes);
}

export function validateOAuth2CookieHmac(
  received: string,
  secret: string | Uint8Array,
  domain: string,
  expires: string,
  accessToken: string,
  idToken: string,
  refreshToken: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): boolean {
  if (!/^\d+$/.test(expires) || !Number.isSafeInteger(Number(expires)) || Number(expires) <= nowSeconds) return false;
  return matchOAuth2CookieHmac(received, secret, domain, expires, accessToken, idToken, refreshToken);
}

export function matchOAuth2CookieHmac(
  received: string,
  secret: string | Uint8Array,
  domain: string,
  expires: string,
  accessToken: string,
  idToken: string,
  refreshToken: string,
): boolean {
  if (!/^\d+$/.test(expires) || !Number.isSafeInteger(Number(expires))) return false;
  const payload = [domain, expires, accessToken, idToken, refreshToken].join('\n');
  const digest = createHmac('sha256', secret).update(payload).digest();
  const currentEncoding = digest.toString('base64');
  if (constantEqual(received, currentEncoding)) return true;
  const legacyHexEncoding = Buffer.from(digest.toString('hex'), 'ascii').toString('base64');
  return constantEqual(received, legacyHexEncoding);
}

export function generateOAuth2CsrfToken(secret: string | Uint8Array, nonce = randomBytes(16).toString('hex')): string {
  const mac = createHmac('sha256', secret).update(nonce).digest('base64');
  return `${nonce}.${mac}`;
}

export function validateOAuth2CsrfToken(secret: string | Uint8Array, value: string): boolean {
  const separator = value.indexOf('.');
  if (separator <= 0) return false;
  const nonce = value.slice(0, separator);
  const receivedMac = value.slice(separator + 1);
  if (receivedMac === '') return false;
  const expectedMac = createHmac('sha256', secret).update(nonce).digest('base64');
  return constantEqual(receivedMac, expectedMac);
}

export function oauth2CsrfCookieMatches(expected: string, received: string): boolean {
  return constantEqual(expected, received);
}

export interface OAuth2State {
  url: string;
  csrf_token: string;
  flow_id: string;
}

export function encodeOAuth2State(state: OAuth2State): string {
  return Buffer.from(JSON.stringify(state), 'utf8').toString('base64url');
}

export function decodeOAuth2State(value: string): OAuth2State | undefined {
  if (!/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) return undefined;
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) return undefined;
  try {
    const parsed = JSON.parse(bytes.toString('utf8')) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined;
    const object = parsed as Record<string, unknown>;
    if (typeof object.url !== 'string' || typeof object.csrf_token !== 'string'
      || (object.flow_id !== undefined && typeof object.flow_id !== 'string')) return undefined;
    return { url: object.url, csrf_token: object.csrf_token, flow_id: typeof object.flow_id === 'string' ? object.flow_id : '' };
  } catch {
    return undefined;
  }
}

export function oauth2HostAllowed(urlValue: string, allowedDomains: readonly string[]): boolean {
  if (allowedDomains.length === 0) return true;
  let url: URL;
  try { url = new URL(urlValue); } catch { return false; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
  const parsedHost = url.hostname.toLowerCase();
  const host = parsedHost.startsWith('[') && parsedHost.endsWith(']') ? parsedHost.slice(1, -1) : parsedHost;
  return allowedDomains.some((domainValue) => {
    const domain = domainValue.toLowerCase();
    return domain.startsWith('*.') ? host !== domain.slice(2) && host.endsWith(`.${domain.slice(2)}`) : host === domain;
  });
}

export function jwtExpirationSeconds(token: string): number | undefined {
  const parts = token.split('.');
  if (parts.length !== 3 || !/^[A-Za-z0-9_-]+$/.test(parts[1] ?? '')) return undefined;
  try {
    const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as unknown;
    if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) return undefined;
    const exp = (payload as Record<string, unknown>).exp;
    return typeof exp === 'number' && Number.isSafeInteger(exp) && exp > 0 ? exp : undefined;
  } catch {
    return undefined;
  }
}

function digestName(algorithm: OAuth2Config['privateKeyJwtConfig']['signingAlgorithm']): string {
  return `sha${algorithm.slice(-3)}`;
}

function privateKeyJwtAssertion(config: OAuth2Config, credentials: OAuth2ClientCredentials, nowSeconds: number): string {
  if (credentials.privateKey === undefined) throw new Error('OAuth2 PRIVATE_KEY_JWT requires a private key');
  const algorithm = config.privateKeyJwtConfig.signingAlgorithm;
  const header = {
    alg: algorithm,
    ...(credentials.keyId === undefined || credentials.keyId === '' ? {} : { kid: credentials.keyId }),
    typ: 'JWT',
  };
  const lifetime = Math.floor(config.privateKeyJwtConfig.assertionLifetimeMs / 1000);
  const payload = {
    iss: config.clientId,
    sub: config.clientId,
    aud: config.privateKeyJwtConfig.assertionAudience || config.tokenEndpoint.uri,
    iat: nowSeconds,
    exp: nowSeconds + lifetime,
    jti: randomBytes(16).toString('base64url'),
  };
  const input = `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}`;
  const key = createPrivateKey(credentials.privateKey);
  const signer = createSign(digestName(algorithm));
  signer.update(input);
  signer.end();
  const signature = signer.sign({
    key,
    ...(algorithm.startsWith('ES') ? { dsaEncoding: 'ieee-p1363' as const } : {}),
  });
  return `${input}.${signature.toString('base64url')}`;
}

export function buildOAuth2TokenRequest(
  config: OAuth2Config,
  credentials: OAuth2ClientCredentials,
  grant: OAuth2TokenGrant,
  nowSeconds = Math.floor(Date.now() / 1000),
): OAuth2TokenRequest {
  const parameters = new URLSearchParams();
  if (grant.kind === 'authorization_code') {
    if (grant.code === undefined || grant.redirectUri === undefined || grant.codeVerifier === undefined) {
      throw new Error('OAuth2 authorization-code exchange is missing required values');
    }
    parameters.set('grant_type', 'authorization_code');
    parameters.set('code', grant.code);
    parameters.set('redirect_uri', grant.redirectUri);
    parameters.set('code_verifier', grant.codeVerifier);
  } else {
    if (grant.refreshToken === undefined || grant.refreshToken === '') throw new Error('OAuth2 refresh-token exchange is missing the refresh token');
    parameters.set('grant_type', 'refresh_token');
    parameters.set('refresh_token', grant.refreshToken);
  }

  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
  if (config.authType === 'URL_ENCODED_BODY') {
    if (credentials.secret === undefined) throw new Error('OAuth2 client secret is unavailable');
    parameters.set('client_id', config.clientId);
    parameters.set('client_secret', credentials.secret);
  } else if (config.authType === 'BASIC_AUTH') {
    if (credentials.secret === undefined) throw new Error('OAuth2 client secret is unavailable');
    headers.authorization = `Basic ${Buffer.from(`${config.clientId}:${credentials.secret}`, 'utf8').toString('base64')}`;
  } else if (config.authType === 'PRIVATE_KEY_JWT') {
    const assertion = privateKeyJwtAssertion(config, credentials, nowSeconds);
    parameters.set('client_id', config.clientId);
    parameters.set('client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
    parameters.set('client_assertion', assertion);
  } else if (config.authType === 'TLS_CLIENT_AUTH') {
    parameters.set('client_id', config.clientId);
  }
  return { headers, body: Buffer.from(parameters.toString(), 'utf8') };
}

export function parseOAuth2TokenResponse(value: Buffer, config: OAuth2Config): OAuth2TokenResponse {
  let response: unknown;
  try { response = JSON.parse(value.toString('utf8')) as unknown; } catch { throw new Error('OAuth2 token endpoint returned invalid JSON'); }
  if (typeof response !== 'object' || response === null || Array.isArray(response)) {
    throw new Error('OAuth2 token endpoint response must be a JSON object');
  }
  const object = response as Record<string, unknown>;
  if (typeof object.access_token !== 'string' || object.access_token === '') {
    throw new Error('OAuth2 token endpoint response is missing access_token');
  }
  const expiresIn = object.expires_in === undefined
    ? config.defaultExpiresInMs / 1000
    : typeof object.expires_in === 'number' && Number.isFinite(object.expires_in) && object.expires_in >= 0
      ? Math.floor(object.expires_in)
      : undefined;
  if (expiresIn === undefined || expiresIn <= 0) throw new Error('OAuth2 token endpoint response is missing a positive expires_in');
  if (object.id_token !== undefined && typeof object.id_token !== 'string') throw new Error('OAuth2 token endpoint id_token must be a string');
  if (object.refresh_token !== undefined && typeof object.refresh_token !== 'string') throw new Error('OAuth2 token endpoint refresh_token must be a string');
  return {
    accessToken: object.access_token,
    idToken: typeof object.id_token === 'string' ? object.id_token : '',
    refreshToken: typeof object.refresh_token === 'string' ? object.refresh_token : '',
    expiresInSeconds: expiresIn,
  };
}

export function oauth2CookieConfig(
  config: OAuth2Config,
  key: keyof OAuth2Config['cookieConfigs'],
): OAuth2CookieConfig {
  return config.cookieConfigs[key] ?? { sameSite: 'DISABLED', path: '/', partitioned: false };
}

export function oauth2AuthTypeRequiresSecret(authType: OAuth2AuthType): boolean {
  return authType !== 'TLS_CLIENT_AUTH';
}
