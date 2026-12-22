import assert from 'node:assert/strict';
import test from 'node:test';
import { compileSafeRegex } from '../dist/regex.js';
import {
  compileUriTemplateMatch,
  parseUriTemplateRewrite,
  rewriteUriTemplatePath,
} from '../dist/uri-template.js';

test('matches Envoy URI-template glob, variable, and mixed-literal patterns', () => {
  const cases = [
    ['/api/users/{id}/{path=**}', '/api/users/21334/profile.json'],
    ['/videos/{language=lang/*}/*', '/videos/lang/en/video.m4s'],
    ['/content/{format}/{lang}/{id}/{file}.vtt', '/content/hls/en-us/12345/en_193913.vtt'],
    ['/videos/*/{id}/{format}/{rendition}/{segment=**}.ts', '/videos/lib/132939/hls/13/segment_00001.ts'],
    ['/**.mpd', '/content/123/india/dash/55/manifest.mpd'],
    ['/api/v{version}/users/{id}.json', '/api/v2/users/456.json'],
  ];

  for (const [template, path] of cases) {
    const matcher = compileUriTemplateMatch(template);
    assert.equal(compileSafeRegex(matcher.regex).testExact(path), true, template);
  }
});

test('keeps path globs within path separators and text globs at the end of operator sequences', () => {
  const singleSegment = compileUriTemplateMatch('/files/*');
  assert.equal(compileSafeRegex(singleSegment.regex).testExact('/files/readme.txt'), true);
  assert.equal(compileSafeRegex(singleSegment.regex).testExact('/files/reports/readme.txt'), false);

  assert.throws(() => compileUriTemplateMatch('/**/files/*'), /operators after \*\* are not supported/);
  assert.throws(() => compileUriTemplateMatch('/{path=**}/{file}'), /operators after \*\* are not supported/);
});

test('rewrites only variables declared by the route matcher', () => {
  const match = compileUriTemplateMatch('/region/{region}/bucket/{name}/{method=**}');
  const rewrite = parseUriTemplateRewrite('/{region}/bucket-{name}/{method}', match);
  assert.equal(
    rewriteUriTemplatePath('/region/eu/bucket/prod-storage/object.pdf', match, rewrite),
    '/eu/bucket-prod-storage/object.pdf',
  );

  const mixedMatch = compileUriTemplateMatch('/content/{format}/{lang}/{id}/{file}.vtt');
  const mixedRewrite = parseUriTemplateRewrite('/{lang}/{format}/{file}.vtt', mixedMatch);
  assert.equal(
    rewriteUriTemplatePath('/content/hls/en-us/12345/en_193913.vtt', mixedMatch, mixedRewrite),
    '/en-us/hls/en_193913.vtt',
  );

  assert.throws(() => parseUriTemplateRewrite('/users/{missing}', match), /absent from the match template/);
  assert.throws(() => parseUriTemplateRewrite('/users//{region}', match), /repeated slashes/);
});

test('validates Envoy URI-template capture count, names, and path syntax', () => {
  assert.throws(() => compileUriTemplateMatch('users/{id}'), /must start with/);
  assert.throws(() => compileUriTemplateMatch('/users//{id}'), /invalid path literal/);
  assert.throws(() => compileUriTemplateMatch('/users/{id}/{id}'), /variable names must be unique/);
  assert.throws(() => compileUriTemplateMatch('/users/{123}'), /invalid variable name/);
  assert.throws(() => compileUriTemplateMatch('/{one}/{two}/{three}/{four}/{five}/{six}'), /at most 5 variables/);
  assert.throws(() => compileUriTemplateMatch('/{name12345678901234}'), /at most 16 characters/);
  assert.throws(() => compileUriTemplateMatch('/users/{id'), /unmatched variable bracket/);
  assert.throws(() => compileUriTemplateMatch('/path/é'), /printable ASCII/);

  assert.doesNotThrow(() => compileUriTemplateMatch('/' + 'a'.repeat(255)));
  assert.throws(() => compileUriTemplateMatch('/' + 'a'.repeat(256)), /between 1 and 256 characters/);
});
