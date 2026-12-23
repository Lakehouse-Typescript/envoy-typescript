import assert from 'node:assert/strict';
import test from 'node:test';
import {
  UdpDatagramCapsuleDecoder,
  encodeUdpDatagramCapsule,
  encodedUdpDatagramCapsuleLength,
} from '../dist/udp-capsule.js';

test('encodes UDP datagrams as HTTP capsule datagrams with context zero', () => {
  assert.deepEqual(
    encodeUdpDatagramCapsule(Buffer.from('abc')),
    Buffer.from([0x00, 0x04, 0x00, 0x61, 0x62, 0x63]),
  );
});

test('reports encoded capsule lengths across QUIC varint boundaries', () => {
  for (const datagramLength of [0, 1, 62, 63, 16_382, 16_383, 65_535]) {
    assert.equal(
      encodedUdpDatagramCapsuleLength(datagramLength),
      encodeUdpDatagramCapsule(Buffer.alloc(datagramLength)).length,
    );
  }
  assert.throws(() => encodedUdpDatagramCapsuleLength(-1), RangeError);
  assert.throws(() => encodedUdpDatagramCapsuleLength(1.5), RangeError);
});

test('decodes capsules across every byte boundary and emits multiple datagrams', () => {
  const first = encodeUdpDatagramCapsule(Buffer.from('first'));
  const second = encodeUdpDatagramCapsule(Buffer.from('second'));
  const decoder = new UdpDatagramCapsuleDecoder();
  const output = [];
  for (const byte of Buffer.concat([first, second])) output.push(...decoder.push(Buffer.from([byte])));
  assert.deepEqual(output.map((datagram) => datagram.toString()), ['first', 'second']);
});

test('ignores unknown capsule types and non-zero UDP context identifiers', () => {
  const decoder = new UdpDatagramCapsuleDecoder();
  const unknown = Buffer.from([0x01, 0x03, 0x61, 0x62, 0x63]);
  const wrongContext = Buffer.from([0x00, 0x04, 0x01, 0x61, 0x62, 0x63]);
  const expected = encodeUdpDatagramCapsule(Buffer.from('accepted'));
  assert.deepEqual(decoder.push(Buffer.concat([unknown, wrongContext, expected])).map((value) => value.toString()), ['accepted']);
});

test('skips large unknown capsules incrementally and keeps following capsule framing', () => {
  const decoder = new UdpDatagramCapsuleDecoder();
  const largeUnknownHeader = Buffer.from([0x01, 0x40, 0x40]);
  const ignored = Buffer.alloc(64, 0x7f);
  const accepted = encodeUdpDatagramCapsule(Buffer.from('after-unknown'));
  assert.deepEqual(decoder.push(Buffer.concat([largeUnknownHeader, ignored.subarray(0, 17)])).length, 0);
  assert.deepEqual(decoder.push(Buffer.concat([ignored.subarray(17), accepted])).map((value) => value.toString()), ['after-unknown']);
});
