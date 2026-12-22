import assert from 'node:assert/strict';
import test from 'node:test';
import {
  GrpcFrameCounter,
  GrpcStatsState,
  grpcMethodName,
  grpcStatsMetricPrefix,
  isConnectStreamingContentType,
  isGrpcContentType,
} from '../dist/grpc-stats.js';
import { encodeGrpcFrame } from '../dist/xds.js';

function connectStatusFrame(payload) {
  const header = Buffer.alloc(5);
  header[0] = 0x80;
  header.writeUInt32BE(payload.length, 1);
  return Buffer.concat([header, payload]);
}

test('counts gRPC frames across header and payload chunk boundaries', () => {
  const counter = new GrpcFrameCounter();
  const first = encodeGrpcFrame(Buffer.from('first'));
  const second = encodeGrpcFrame(Buffer.alloc(0));

  assert.equal(counter.inspect(first.subarray(0, 1)), 1);
  assert.equal(counter.inspect(first.subarray(1, 4)), 0);
  assert.equal(counter.inspect(first.subarray(4, 7)), 0);
  assert.equal(counter.inspect(first.subarray(7)), 0);
  assert.equal(counter.inspect(Buffer.concat([second, encodeGrpcFrame(Buffer.from('third'))])), 2);
  assert.equal(counter.count, 3);
});

test('counts only supported gRPC frame flags', () => {
  const counter = new GrpcFrameCounter();
  const invalid = Buffer.concat([Buffer.from([0x80, 0, 0, 0, 0]), encodeGrpcFrame(Buffer.from('ignored'))]);
  assert.equal(counter.inspect(invalid), 0);
  assert.equal(counter.inspect(encodeGrpcFrame(Buffer.from('counted'))), 1);
  assert.equal(counter.count, 1);
});

test('excludes the Connect end frame from message counts and reads its success status', () => {
  const counter = new GrpcFrameCounter(true);
  const response = Buffer.concat([
    encodeGrpcFrame(Buffer.from('message')),
    connectStatusFrame(Buffer.from('{"metadata":{"ok":"true"}}')),
    encodeGrpcFrame(Buffer.from('ignored')),
  ]);

  assert.equal(counter.inspect(response), 1);
  assert.equal(counter.count, 1);
  assert.equal(counter.connectSuccess, true);
});

test('treats an invalid or error Connect end frame as a failed call', () => {
  const invalidJson = new GrpcFrameCounter(true);
  invalidJson.inspect(connectStatusFrame(Buffer.from('{')));
  assert.equal(invalidJson.connectSuccess, false);

  const failedStatus = new GrpcFrameCounter(true);
  failedStatus.inspect(connectStatusFrame(Buffer.from('{"error":{"code":"unavailable"}}')));
  assert.equal(failedStatus.connectSuccess, false);

  const errorWithoutCode = new GrpcFrameCounter(true);
  errorWithoutCode.inspect(connectStatusFrame(Buffer.from('{"error":null}')));
  assert.equal(errorWithoutCode.connectSuccess, true);
});

test('resolves gRPC service and method names from paths', () => {
  assert.deepEqual(grpcMethodName('/helloworld.Greeter/SayHello?debug=1'), {
    service: 'helloworld.Greeter',
    method: 'SayHello',
  });
  assert.equal(grpcMethodName('/not/a/method/path'), undefined);
  assert.equal(grpcMethodName(undefined), undefined);
});

test('keeps method metrics aggregated by default and applies configured method selection', () => {
  const base = {
    emitFilterState: false,
    statsForAllMethods: false,
    enableUpstreamStats: false,
    replaceDotsInGrpcServiceName: false,
  };
  assert.equal(grpcStatsMetricPrefix(base, 'backend', '/helloworld.Greeter/SayHello'), 'cluster.backend.grpc.');
  assert.equal(grpcStatsMetricPrefix({
    ...base,
    individualMethodStatsAllowlist: [{ name: 'helloworld.Greeter', methodNames: ['SayHello'] }],
  }, 'backend', '/helloworld.Greeter/SayHello'), 'cluster.backend.grpc.helloworld.Greeter.SayHello.');
  assert.equal(grpcStatsMetricPrefix({
    ...base,
    statsForAllMethods: true,
    replaceDotsInGrpcServiceName: true,
  }, 'backend', '/helloworld.Greeter/SayHello'), 'cluster.backend.grpc.helloworld_Greeter.SayHello.');
});

test('serializes per-request message counts as gRPC filter state', () => {
  const state = new GrpcStatsState();
  state.requestMessageCount = 2;
  state.responseMessageCount = 3;
  assert.equal(state.serializeAsString(), '2,3');
});

test('recognizes gRPC and Connect streaming content types', () => {
  assert.equal(isGrpcContentType('application/grpc+proto'), true);
  assert.equal(isGrpcContentType('application/grpc-web+proto'), false);
  assert.equal(isGrpcContentType('application/grpc; charset=utf-8'), false);
  assert.equal(isGrpcContentType('Application/grpc'), false);
  assert.equal(isConnectStreamingContentType('application/connect+proto'), true);
  assert.equal(isConnectStreamingContentType('Application/connect+proto'), false);
  assert.equal(isConnectStreamingContentType('application/grpc'), false);
});
