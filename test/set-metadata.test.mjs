import assert from 'node:assert/strict';
import test from 'node:test';
import { applySetMetadata, applySetTypedMetadata } from '../dist/set-metadata.js';

test('sets dynamic metadata in an empty namespace and preserves the input map', () => {
  const input = new Map([['existing', { keep: true }]]);
  const result = applySetMetadata({
    entries: [{
      metadataNamespace: 'envoy.billing',
      allowOverwrite: false,
      value: { plan: 'gold', nested: { active: true } },
    }],
  }, input);

  assert.equal(input.has('envoy.billing'), false);
  assert.deepEqual(result.get('existing'), { keep: true });
  assert.deepEqual(result.get('envoy.billing'), { plan: 'gold', nested: { active: true } });
});

test('merges configured values and arrays when namespace overwrite is enabled', () => {
  const result = applySetMetadata({
    entries: [{
      metadataNamespace: 'envoy.billing',
      allowOverwrite: true,
      value: { plan: 'gold', nested: { added: 'yes', tags: ['new'] } },
    }],
  }, new Map([['envoy.billing', { plan: 'free', nested: { keep: 'yes', tags: ['old'] } }]]));

  assert.deepEqual(result.get('envoy.billing'), {
    plan: 'gold',
    nested: { keep: 'yes', added: 'yes', tags: ['old', 'new'] },
  });
});

test('keeps an existing namespace when overwrite is disabled', () => {
  let overwriteDenied = 0;
  const result = applySetMetadata({
    entries: [{ metadataNamespace: 'envoy.billing', allowOverwrite: false, value: { plan: 'gold' } }],
  }, new Map([['envoy.billing', { plan: 'free' }]]), () => { overwriteDenied += 1; });

  assert.deepEqual(result.get('envoy.billing'), { plan: 'free' });
  assert.equal(overwriteDenied, 1);
});

test('sets typed metadata and replaces an existing typed value when allowed', () => {
  let overwriteDenied = 0;
  const configuredValue = {
    '@type': 'type.googleapis.com/google.protobuf.StringValue',
    value: 'configured',
  };
  const result = applySetTypedMetadata({
    entries: [
      {
        metadataNamespace: 'envoy.identity',
        allowOverwrite: true,
        typedValue: configuredValue,
      },
      {
        metadataNamespace: 'envoy.flags',
        allowOverwrite: false,
        typedValue: { '@type': 'type.googleapis.com/google.protobuf.BoolValue', value: true },
      },
    ],
  }, new Map([
    ['envoy.identity', { '@type': 'type.googleapis.com/google.protobuf.StringValue', value: 'existing' }],
    ['envoy.flags', { '@type': 'type.googleapis.com/google.protobuf.BoolValue', value: false }],
  ]), () => { overwriteDenied += 1; });

  assert.deepEqual(result.get('envoy.identity'), configuredValue);
  assert.deepEqual(result.get('envoy.flags'), {
    '@type': 'type.googleapis.com/google.protobuf.BoolValue',
    value: false,
  });
  assert.equal(overwriteDenied, 1);
});
