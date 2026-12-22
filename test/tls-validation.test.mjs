import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { X509Certificate } from 'node:crypto';
import test from 'node:test';
import { certificateDnsNamePatterns, certificateMatchesSubjectAltNames } from '../dist/tls-validation.js';

const sanCertificate = new X509Certificate(await readFile(new URL('./fixtures/san-server.crt', import.meta.url)));
const cnOnlyCertificate = new X509Certificate(await readFile(new URL('./fixtures/cn-only-server.crt', import.meta.url)));

function exact(value, ignoreCase = false) {
  return { kind: 'exact', value, ignoreCase };
}

function typed(sanType, matcher, oid) {
  return { sanType, matcher, ...(oid === undefined ? {} : { oid }) };
}

test('matches typed DNS, email, URI, IP address, and otherName SANs', () => {
  const certificateDer = sanCertificate.raw;
  const cases = [
    typed('DNS', exact('localhost')),
    typed('DNS', exact('api.example.test')),
    typed('EMAIL', exact('PROXY@EXAMPLE.TEST', true)),
    typed('URI', exact('spiffe://example.test/workload')),
    typed('IP_ADDRESS', exact('127.0.0.1')),
    typed('OTHER_NAME', exact('proxy@example.test'), '1.3.6.1.4.1.311.20.2.3'),
  ];
  for (const matcher of cases) {
    assert.equal(certificateMatchesSubjectAltNames(certificateDer, [], [matcher]), true, matcher.sanType);
  }
  assert.equal(certificateMatchesSubjectAltNames(
    certificateDer,
    [],
    [typed('OTHER_NAME', exact('proxy@example.test'), '1.2.3.4')],
  ), false);
});

test('applies Envoy wildcard rules to exact DNS matchers', () => {
  const certificateDer = sanCertificate.raw;
  assert.equal(certificateMatchesSubjectAltNames(certificateDer, [], [typed('DNS', exact('api.example.test'))]), true);
  assert.equal(certificateMatchesSubjectAltNames(certificateDer, [], [typed('DNS', exact('a.b.example.test'))]), false);
  assert.equal(certificateMatchesSubjectAltNames(certificateDer, [], [typed('DNS', exact('example.test'))]), false);
});

test('extracts downstream certificate DNS patterns from SAN entries', () => {
  assert.deepEqual(certificateDnsNamePatterns(sanCertificate.raw), ['localhost', '*.example.test']);
});

test('uses the subject common name when a downstream certificate has no DNS SAN', () => {
  assert.deepEqual(certificateDnsNamePatterns(cnOnlyCertificate.raw), ['cn-only.example.test']);
});

test('supports legacy SAN string matchers and string matcher patterns', () => {
  const certificateDer = sanCertificate.raw;
  assert.equal(certificateMatchesSubjectAltNames(certificateDer, [exact('spiffe://example.test/workload')], []), true);
  assert.equal(certificateMatchesSubjectAltNames(certificateDer, [exact('missing.example.test')], []), false);
  assert.equal(certificateMatchesSubjectAltNames(
    certificateDer,
    [],
    [typed('EMAIL', { kind: 'prefix', value: 'proxy@', ignoreCase: false })],
  ), true);
  assert.equal(certificateMatchesSubjectAltNames(
    certificateDer.subarray(0, certificateDer.length - 4),
    [],
    [typed('DNS', exact('localhost'))],
  ), false);
});
