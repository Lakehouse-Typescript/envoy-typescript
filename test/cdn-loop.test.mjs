import assert from 'node:assert/strict';
import test from 'node:test';
import { countCdnLoopOccurrences, parseCdnLoopIdentifier } from '../dist/cdn-loop.js';

test('parses CDN identifiers with tokens, IP literals, and numeric ports', () => {
  assert.equal(parseCdnLoopIdentifier('edge.example.test'), 'edge.example.test');
  assert.equal(parseCdnLoopIdentifier('edge.example.test:8443'), 'edge.example.test:8443');
  assert.equal(parseCdnLoopIdentifier('[2001:db8::1]:443'), '[2001:db8::1]:443');
  assert.equal(parseCdnLoopIdentifier('edge.example.test:'), 'edge.example.test:');
  assert.equal(parseCdnLoopIdentifier('edge.example.test/path'), undefined);
  assert.equal(parseCdnLoopIdentifier('[invalid]'), undefined);
});

test('counts exact CDN identifiers in CDN-Loop lists with parameters and whitespace', () => {
  assert.equal(countCdnLoopOccurrences('edge, other, edge;foo=bar;note="two words"', 'edge'), 2);
  assert.equal(countCdnLoopOccurrences(' ,\t edge , , other, ', 'edge'), 1);
  assert.equal(countCdnLoopOccurrences('[2001:db8::1]:443;region=eu', '[2001:db8::1]:443'), 1);
  assert.equal(countCdnLoopOccurrences('EDGE, edge', 'edge'), 1);
  assert.equal(countCdnLoopOccurrences('', 'edge'), 0);
});

test('rejects malformed CDN-Loop list and parameter syntax', () => {
  for (const header of [
    ';',
    '[bad-header',
    'edge;missing',
    'edge;param=',
    'edge;param="unterminated',
    'edge;param="bad\nvalue"',
    'edge other',
    'edge/path',
  ]) {
    assert.equal(countCdnLoopOccurrences(header, 'edge'), undefined, header);
  }
});
