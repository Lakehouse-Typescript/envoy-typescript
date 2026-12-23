import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  basicAuthFailureMessage,
  checkBasicAuthCredentials,
  escapeBasicAuthRealm,
  loadBasicAuthUsers,
  parseBasicAuthUsers,
} from '../dist/basic-auth.js';

const shaPassword = (password) => createHash('sha1').update(password).digest('base64');

test('parses Envoy SHA htpasswd entries and ignores blank and comment lines', () => {
  const users = parseBasicAuthUsers(Buffer.from(`\n# operators\nalice:{SHA}${shaPassword('secret')}\n`));
  assert.equal(users.get('alice'), shaPassword('secret'));
  assert.equal(users.size, 1);
});

test('rejects malformed, duplicate, empty, and unsupported htpasswd entries', () => {
  assert.throws(() => parseBasicAuthUsers(Buffer.from('missing-separator')), /invalid htpasswd format/);
  assert.throws(() => parseBasicAuthUsers(Buffer.from(':{SHA}not-a-hash')), /empty user name or password/);
  assert.throws(() => parseBasicAuthUsers(Buffer.from('alice:')), /empty user name or password/);
  assert.throws(() => parseBasicAuthUsers(Buffer.from('alice:plain')), /unsupported htpasswd format/);
  assert.throws(() => parseBasicAuthUsers(Buffer.from('alice:{SHA}short')), /invalid SHA hash length/);
  assert.throws(() => parseBasicAuthUsers(Buffer.from(`alice:{SHA}${shaPassword('secret')}\nalice:{SHA}${shaPassword('other')}`)), /duplicate users/);
});

test('checks Basic credentials with Envoy scheme and allow-missing distinctions', () => {
  const users = parseBasicAuthUsers(Buffer.from(`alice:{SHA}${shaPassword('correct:horse')}`));
  assert.deepEqual(checkBasicAuthCredentials(users, `Basic ${Buffer.from('alice:correct:horse').toString('base64')}`), {
    kind: 'allowed',
    username: 'alice',
  });
  assert.deepEqual(checkBasicAuthCredentials(users, undefined), { kind: 'missing' });
  assert.deepEqual(checkBasicAuthCredentials(users, 'Bearer token'), { kind: 'invalid_scheme' });
  assert.deepEqual(checkBasicAuthCredentials(users, 'Basic ???'), { kind: 'invalid_format' });
  assert.deepEqual(checkBasicAuthCredentials(users, `Basic ${Buffer.from('alice:wrong').toString('base64')}`), {
    kind: 'invalid_credentials',
  });
  assert.equal(basicAuthFailureMessage('missing'), 'User authentication failed. Missing username and password.');
});

test('loads Basic Auth users from files and environment variables', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'envoy-typescript-basic-auth-'));
  const filePath = join(directory, 'users.htpasswd');
  const contents = `alice:{SHA}${shaPassword('secret')}`;
  const variableName = `ENVOY_TYPESCRIPT_BASIC_AUTH_${process.pid}_${Date.now()}`;
  try {
    await writeFile(filePath, contents);
    process.env[variableName] = contents;
    assert.equal((await loadBasicAuthUsers({ kind: 'filename', path: filePath })).get('alice'), shaPassword('secret'));
    assert.equal((await loadBasicAuthUsers({ kind: 'environment_variable', name: variableName })).get('alice'), shaPassword('secret'));
  } finally {
    delete process.env[variableName];
    await rm(directory, { recursive: true, force: true });
  }
});

test('escapes Basic Auth realms as quoted HTTP challenge values', () => {
  assert.equal(escapeBasicAuthRealm('edge "private" \\ route'), 'edge \\"private\\" \\\\ route');
});
