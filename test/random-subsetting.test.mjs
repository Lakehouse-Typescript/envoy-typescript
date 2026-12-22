import assert from 'node:assert/strict';
import test from 'node:test';
import { selectRandomSubsetEndpointIndices } from '../dist/random-subsetting.js';

function endpointList(keys) {
  return keys.map((key, endpointIndex) => ({ endpointIndex, key }));
}

test('selects a deterministic subset that is independent of endpoint ordering', () => {
  const endpoints = endpointList(['backend-a', 'backend-b', 'backend-c', 'backend-d', 'backend-e']);
  const selected = selectRandomSubsetEndpointIndices(endpoints, 3, 'node-a');
  const reordered = selectRandomSubsetEndpointIndices([...endpoints].reverse(), 3, 'node-a');

  assert.equal(selected.length, 3);
  assert.deepEqual(new Set(reordered), new Set(selected));
  assert.notDeepEqual(
    new Set(selectRandomSubsetEndpointIndices(endpoints, 3, 'node-b')),
    new Set(selected),
  );
});

test('keeps the selected hosts when a newly added endpoint ranks below them', () => {
  const endpoints = endpointList(['backend-a', 'backend-b', 'backend-c', 'backend-d', 'backend-e']);
  const selected = new Set(selectRandomSubsetEndpointIndices(endpoints, 3, 'node-a'));
  let preserved = false;

  for (let candidate = 0; candidate < 100; candidate += 1) {
    const expanded = [...endpoints, { endpointIndex: endpoints.length, key: `new-backend-${candidate}` }];
    const next = new Set(selectRandomSubsetEndpointIndices(expanded, 3, 'node-a'));
    if (next.size === selected.size && [...selected].every((index) => next.has(index))) {
      preserved = true;
      break;
    }
  }

  assert.equal(preserved, true);
});

test('returns every endpoint when the requested subset is larger than membership', () => {
  const endpoints = endpointList(['backend-a', 'backend-b']);
  assert.deepEqual(selectRandomSubsetEndpointIndices(endpoints, 8, 'node-a'), [0, 1]);
});
