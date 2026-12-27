import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  ConfigDumpError, isConfigDumpError,
} from 'envoy-typescript/errors';

test('isConfigDumpError matches the public class and statusCode', () => {
  const error = new ConfigDumpError('Unknown resource', 404);
  assert.ok(isConfigDumpError(error));
  assert.ok(isConfigDumpError(error, 404));
  assert.ok(isConfigDumpError(error, -1, 404));
  assert.equal(isConfigDumpError(error, -1), false);
  assert.equal(isConfigDumpError({ statusCode: 404 }), false);
  assert.equal(isConfigDumpError(null), false);
});
