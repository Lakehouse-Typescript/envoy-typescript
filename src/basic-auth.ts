import { createHash, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { TlsDataSource } from './config.js';

export type BasicAuthUserMap = ReadonlyMap<string, string>;

export type BasicAuthCheckResult =
  | { kind: 'allowed'; username: string }
  | { kind: 'missing' }
  | { kind: 'invalid_scheme' }
  | { kind: 'invalid_format' }
  | { kind: 'invalid_credentials' };

const basicAuthUserCache = new WeakMap<TlsDataSource, Promise<BasicAuthUserMap>>();

export function parseBasicAuthUsers(contents: Uint8Array): Map<string, string> {
  const users = new Map<string, string>();
  const lines = Buffer.from(contents).toString('utf8').split('\n');
  for (const line of lines) {
    if (line === '' || line.startsWith('#')) continue;
    const colonIndex = line.indexOf(':');
    if (colonIndex < 0) throw new Error('basic auth: invalid htpasswd format, username:password is expected');
    const username = line.slice(0, colonIndex);
    let hash = line.slice(colonIndex + 1);
    if (username === '' || hash === '') throw new Error('basic auth: empty user name or password');
    if (users.has(username)) throw new Error('basic auth: duplicate users');
    if (!hash.startsWith('{SHA}')) {
      throw new Error('basic auth: unsupported htpasswd format: please use {SHA}');
    }
    hash = hash.slice(5);
    if (hash.length !== 28) throw new Error('basic auth: invalid htpasswd format, invalid SHA hash length');
    users.set(username, hash);
  }
  return users;
}

async function readBasicAuthDataSource(source: TlsDataSource): Promise<Buffer> {
  if (source.kind === 'inline') return source.value;
  if (source.kind === 'environment_variable') {
    const value = process.env[source.name];
    if (value === undefined) {
      throw new Error(`basic auth users require environment variable ${JSON.stringify(source.name)}`);
    }
    return Buffer.from(value, 'utf8');
  }
  try {
    return await readFile(source.path);
  } catch (error) {
    const detail = error instanceof Error ? `: ${error.message}` : '';
    throw new Error(`basic auth users file ${JSON.stringify(source.path)} could not be read${detail}`);
  }
}

export function loadBasicAuthUsers(source: TlsDataSource): Promise<BasicAuthUserMap> {
  const existing = basicAuthUserCache.get(source);
  if (existing !== undefined) return existing;
  const pending = readBasicAuthDataSource(source).then(parseBasicAuthUsers);
  basicAuthUserCache.set(source, pending);
  return pending;
}

export function checkBasicAuthCredentials(
  users: BasicAuthUserMap,
  authorization: string | undefined,
): BasicAuthCheckResult {
  if (authorization === undefined || authorization === '') return { kind: 'missing' };
  if (!authorization.startsWith('Basic ')) return { kind: 'invalid_scheme' };
  const token = authorization.slice(6);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(token) || token.length % 4 === 1) return { kind: 'invalid_format' };
  const credentials = Buffer.from(token, 'base64');
  const colonIndex = credentials.indexOf(0x3a);
  if (colonIndex < 0) return { kind: 'invalid_format' };
  const username = credentials.subarray(0, colonIndex).toString('utf8');
  const password = credentials.subarray(colonIndex + 1);
  const expected = users.get(username);
  if (expected === undefined) return { kind: 'invalid_credentials' };
  const actualHash = createHash('sha1').update(password).digest('base64');
  const actualBytes = Buffer.from(actualHash, 'ascii');
  const expectedBytes = Buffer.from(expected, 'ascii');
  if (actualBytes.length !== expectedBytes.length || !timingSafeEqual(actualBytes, expectedBytes)) {
    return { kind: 'invalid_credentials' };
  }
  return { kind: 'allowed', username };
}

export function basicAuthFailureMessage(kind: Exclude<BasicAuthCheckResult['kind'], 'allowed'>): string {
  if (kind === 'missing') return 'User authentication failed. Missing username and password.';
  if (kind === 'invalid_scheme') return "User authentication failed. Expected 'Basic' authentication scheme.";
  if (kind === 'invalid_format') return 'User authentication failed. Invalid basic credential format.';
  return 'User authentication failed. Invalid username/password combination.';
}

export function escapeBasicAuthRealm(realm: string): string {
  return realm.replace(/[\\"]/g, (character) => `\\${character}`);
}
