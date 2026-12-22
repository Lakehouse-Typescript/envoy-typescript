import { constants as cryptoConstants, createHash, getFips, randomBytes, randomInt, randomUUID, X509Certificate } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns';
import type { EventEmitter } from 'node:events';
import { chmod, readFile } from 'node:fs/promises';
import { Agent, createServer as createHttpServer, request as httpRequest, ServerResponse, STATUS_CODES, type ClientRequest, type ClientRequestArgs, type IncomingHttpHeaders, type IncomingMessage, type Server as HttpServer } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { connect as connectHttp2, createServer as createHttp2Server, createSecureServer as createHttp2SecureServer, constants as http2Constants, type ClientHttp2Session, type ClientHttp2Stream, type Http2ServerRequest, type Http2ServerResponse, type ServerHttp2Session, type ServerHttp2Stream } from 'node:http2';
import { connect as connectTcp, createServer as createTcpServer, isIP, type LookupFunction, type Server as TcpServer, type Socket } from 'node:net';
import { createRequire } from 'node:module';
import { createGunzip, createGzip, gunzipSync, gzipSync } from 'node:zlib';
import { Duplex, PassThrough, Readable, Transform, type Writable } from 'node:stream';
import { checkServerIdentity as defaultCheckServerIdentity, connect as connectUpstreamTls, createSecureContext, createServer as createTlsServer, TLSSocket, type ConnectionOptions, type SecureContext, type Server as TlsServer, type TlsOptions } from 'node:tls';
import { isDeepStrictEqual } from 'node:util';
import { Socket as DgramSocket, createSocket as createUdpSocket, type RemoteInfo } from 'node:dgram';
import { networkInterfaces } from 'node:os';
import { performance } from 'node:perf_hooks';
import { selectRandomSubsetEndpointIndices } from './random-subsetting.js';
import { countCdnLoopOccurrences } from './cdn-loop.js';

const processLoadBalancingClientIdentity = randomUUID();
import { bootstrapConfigSource, ConfigurationError, httpRouteConfigurations, parseRuntimeLayerValues, parseXdsCluster, parseXdsListener, parseXdsRouteConfiguration, parseXdsScopedRouteConfiguration, parseXdsSecret, parseXdsVirtualHost, validateClusterReferences, validateEndpointHealthCheckCompatibility, validateUdpProxyClusters, type ActiveHealthCheck, type BodySizeLimitPerRouteConfig, type Cluster, type ClusterLoadBalancingPolicy, type CompressorPerRouteConfig, type CorsOriginMatcher, type CorsPerFilterConfig, type CorsPolicy, type DownstreamTlsConfig, type Endpoint, type EndpointHealthStatus, type EnvoySecretConfig, type FilterMetadata, type FilterStateMatcher, type ForwardClientCertAction, type ForwardClientCertMatcher, type ForwardClientCertMatcherOnMatch, type ForwardClientCertMatcherPredicate, type GrpcStatsConfig, type GzipCompressorConfig, type GzipDecompressorConfig, type HeaderAddition, type HeaderKeyMatcher, type HeaderMatch, type HeaderMutationLayer, type HeaderMutationOperation, type HeaderMutationPerRouteConfig, type HttpCompressorConfig, type HttpCsrfConfig, type HttpDecompressorConfig, type HttpFaultConfig, type HttpFilterConfig, type HttpHealthCheckConfig, type HttpListener, type HttpLocalRateLimitConfig, type HttpLocalRateLimitDescriptor, type HttpRateLimitAction, type HttpRateLimitDescriptorEntry, type HttpRateLimitPolicy, type HttpRoute, type HttpUpgradeConfig, type JsonToMetadataPerRouteConfig, type ListenerFilterChainMatch, type ListenerFilterSettings, type LrsConfig, type MetadataKey, type MetadataPathSegment, type NetworkAddress, type OverrideHostLoadBalancingPolicy, type ProxyConfig, type ProxyFilterChain, type ProxyListener, type QueryParameterMatch, type QueryParameterMutationOperation, type RequestMirrorHeaderMutation, type RequestMirrorPolicy, type RetryPolicy, type RouteHashPolicy, type RuntimeLayerConfig, type SdsSecretReference, type ScopedRouteHeaderValueExtractor, type SetFilterStateValue, type TcpProxyHashPolicy, type TlsDataSource, type TlsTrustChainVerification, type UdpListener, type UdpMatcher, type UdpMatcherContext, type UdpMatcherInput, type UdpMatcherOnMatch, type UdpMatcherPredicate, type UpstreamTlsConfig, type VirtualHost, type WeightedCluster, type XdsResourceLocator } from './config.js';
import { applyHeaderToMetadataRules } from './header-to-metadata.js';
import { applyJsonToMetadataRules, jsonToMetadataContentTypeAllowed } from './json-to-metadata.js';
import { injectGenericCredential } from './credential-injector.js';
import { applyIpTagging } from './ip-tagging.js';
import { applySetMetadata, applySetTypedMetadata } from './set-metadata.js';
import type { HttpFaultFraction } from './config.js';
import { applyHttpRbac, resolveHttpRbacMatcherInputValue, type HttpRbacRequestContext } from './rbac.js';
import type { HttpRouteAction } from './config.js';
import { dynamicMetadataMatcherMatches } from './metadata-matcher.js';
import { originalDestinationForSocket } from './original-destination.js';
import { createMaglevTable, createRingHashTable, selectConsistentHashEndpoint, xxHash64, type ConsistentHashTable } from './consistent-hash.js';
import { selectSubsetEndpoints } from './subset.js';
import { ConfigDumpError, createConfigDump, type ConfigDumpResourceSnapshot } from './config-dump.js';
import { generateRouteHash, type GeneratedHashCookie, type RouteHashResult } from './hash-policy.js';
import { HistogramRegistry, histogramJsonRecord, histogramPrometheus, histogramText, type HistogramBucketMode } from './histogram.js';
import { inspectClientHello, type ClientHelloInfo } from './client-hello.js';
import { inspectHttp2Preface } from './http2-preface.js';
import { ipAddressIsLoopback, ipAddressMatchesPrefix, ipAddressesEqual, ipAddressWithoutPort } from './ip.js';
import { compileSafeRegex, rewriteWithSafeRegex, safeRegexMatches } from './regex.js';
import { OutlierDetector } from './outlier-detection.js';
import { GrpcFrameCounter, GrpcStatsState, grpcMethodName, grpcStatsMetricPrefix, isConnectStreamingContentType, isGrpcContentType, type GrpcStatsFilterState } from './grpc-stats.js';
import { calculateOrcaEndpointUtilization, calculateOrcaEndpointWeight, decodeOrcaLoadReport, parseOrcaLoadReportHeaders } from './orca.js';
import { computeLoadAwareLocalityWeights, localityIdentityKey, type LoadAwareLocalityWeightState } from './load-aware-locality.js';
import { runtimeBoolean, runtimeFractionPerMillion, runtimeInteger, runtimeSnapshot } from './runtime.js';
import { rewriteUriTemplatePath } from './uri-template.js';
import { certificateDnsNamePatterns, certificateMatchesPins, certificateMatchesSubjectAltNames, certificateSubjectAltNames, dnsNameMatches } from './tls-validation.js';
import { installDownstreamSessionTicketKeys } from './tls-ticket-keys.js';
import {
  CDS_RESOURCE_TYPE_URL,
  EDS_RESOURCE_TYPE_URL,
  LDS_RESOURCE_TYPE_URL,
  RDS_RESOURCE_TYPE_URL,
  SRDS_RESOURCE_TYPE_URL,
  RTDS_RESOURCE_TYPE_URL,
  SDS_RESOURCE_TYPE_URL,
  VHDS_RESOURCE_TYPE_URL,
  clusterLoadAssignmentResourceName,
  decodeCluster,
  decodeClusterLoadAssignment,
  decodeClusterLoadAssignmentConfig,
  decodeDeltaDiscoveryResponse,
  decodeDiscoveryResponse,
  decodeListener,
  decodeLoadStatsResponse,
  decodeRuntime,
  decodeRouteConfiguration,
  decodeVirtualHost,
  decodeScopedRouteConfiguration,
  decodeSecret,
  encodeDeltaDiscoveryRequest,
  encodeDiscoveryRequest,
  encodeGrpcFrame,
  encodeLoadStatsRequest,
  encodeOrcaLoadReportRequest,
  xdsDynamicParameterConstraintsMatch,
  xdsResourceVariantKey,
  type LrsClusterStats,
  type LrsServerResponse,
  type XdsDynamicParameterConstraints,
} from './xds.js';

type ProxyHttpRequest = IncomingMessage | Http2ServerRequest;
type ProxyHttpResponse = ServerResponse | Http2ServerResponse;
type UpstreamRequest = ClientRequest | ClientHttp2Stream | QueuedHttp2UpstreamRequest;
type HttpBodyTransform =
  | { kind: 'body_size_limit'; maxRequestBytes: string }
  | { kind: 'compress'; config: GzipCompressorConfig }
  | { kind: 'decompress'; config: GzipDecompressorConfig; statsPrefix: string }
  | { kind: 'fault_rate_limit'; rateKbps: number }
  | { kind: 'grpc_frame_encode'; maxBytes: number }
  | { kind: 'grpc_frame_strip' }
  | { kind: 'grpc_web_text_decode' }
  | { kind: 'grpc_web_text_encode' };
type BufferRequestBodyResult =
  | { kind: 'buffered'; body: Buffer }
  | { kind: 'too_large'; source?: 'buffer' | 'body_size_limit'; message?: string }
  | { kind: 'transform_error'; error: Error }
  | { kind: 'aborted' };

class HttpRequestBodyTooLargeError extends Error {
  constructor() {
    super('request too long');
    this.name = 'HttpRequestBodyTooLargeError';
  }
}
interface DecompressionByteTotals {
  statsPrefix: string;
  compressedBytes: number;
  uncompressedBytes: number;
}
const http2RequestsEndedWithHeaders = new WeakSet<object>();
const packageVersion = (createRequire(import.meta.url)('../package.json') as { version: string }).version;
const httpResponseHeaders = new WeakMap<object, IncomingHttpHeaders>();
const httpResponseHeaderCallbacks = new WeakMap<object, (status: number, headers: IncomingHttpHeaders) => void>();
const gzipDecompressorLibraryName = 'envoy.compression.gzip.decompressor';
const gzipDecompressorTrailerPrefix = `x-envoy-decompressor-${gzipDecompressorLibraryName}`;
const grpcWebRequestContentTypes = new Set([
  'application/grpc-web',
  'application/grpc-web+proto',
  'application/grpc-web-text',
  'application/grpc-web-text+proto',
]);
type Http2ClientResponse = ClientHttp2Stream & {
  statusCode?: number;
  statusMessage?: string;
  headers: IncomingHttpHeaders;
  trailers: IncomingHttpHeaders;
  complete: boolean;
  headersOnly?: boolean;
  readonly aborted: boolean;
};
type UpstreamResponse = IncomingMessage | Http2ClientResponse;

class HttpStreamIdleTimeout {
  private timer?: NodeJS.Timeout;
  private maxDurationTimer?: NodeJS.Timeout;
  private deadline = 0;
  private readonly startedAt: number;
  private timeoutMs: number;
  private active = true;
  private requestComplete: boolean;
  private responseStarted = false;
  private expired = false;
  private disposed = false;
  private cancelUpstream?: () => void;
  private readonly restoreMethods: Array<() => void> = [];

  constructor(
    private readonly request: ProxyHttpRequest,
    private readonly response: ProxyHttpResponse | Duplex,
    timeoutMs: number,
    private readonly onTimeout: (status: 408 | 504, responseStarted: boolean, reason: 'idle' | 'max_duration') => void,
  ) {
    this.timeoutMs = timeoutMs;
    this.startedAt = performance.now();
    this.requestComplete = request.readableEnded;
    this.observeEvents(request, new Set(['data', 'end', 'trailers']));
    if (response instanceof Duplex) {
      this.observeEvents(response, new Set(['data']));
      this.observeWritable(response, true);
      response.once('close', () => this.dispose());
    } else {
      this.observeWritable(response, false);
      response.once('finish', () => this.dispose());
      response.once('close', () => this.dispose());
    }
    request.once('aborted', () => this.dispose());
    this.arm();
  }

  get hasExpired(): boolean {
    return this.expired;
  }

  setTimeout(timeoutMs: number): void {
    if (!this.active || this.expired) return;
    this.timeoutMs = timeoutMs;
    this.arm();
  }

  noteActivity(): void {
    this.touch();
  }

  setMaxDuration(timeoutMs: number | undefined): void {
    if (!this.active || this.expired) return;
    if (this.maxDurationTimer !== undefined) clearTimeout(this.maxDurationTimer);
    this.maxDurationTimer = undefined;
    if (timeoutMs === undefined) return;
    const durationDeadline = this.startedAt + timeoutMs;
    const schedule = (): void => {
      const remainingMs = durationDeadline - performance.now();
      if (remainingMs <= 0) {
        this.expired = true;
        this.maxDurationTimer = undefined;
        this.dispose();
        this.onTimeout(this.requestComplete ? 504 : 408, this.responseStarted, 'max_duration');
        return;
      }
      this.maxDurationTimer = setTimeout(() => {
        this.maxDurationTimer = undefined;
        schedule();
      }, Math.min(remainingMs, 2_147_483_647));
    };
    schedule();
  }

  setCancelUpstream(cancel: () => void): void {
    this.cancelUpstream = cancel;
    if (this.expired) cancel();
  }

  cancelUpstreamRequest(): void {
    this.cancelUpstream?.();
  }

  private observeEvents(target: object, activityEvents: Set<string>): void {
    const originalEmit = (target as unknown as { emit: (...args: unknown[]) => boolean }).emit;
    const originalDescriptor = Object.getOwnPropertyDescriptor(target, 'emit');
    Object.defineProperty(target, 'emit', {
      configurable: true,
      writable: true,
      value: (event: unknown, ...args: unknown[]): boolean => {
        if (typeof event === 'string' && activityEvents.has(event)) {
          if (event === 'end') this.requestComplete = true;
          this.touch();
        }
        return Reflect.apply(originalEmit, target, [event, ...args]) as boolean;
      },
    });
    this.restoreMethods.push(() => {
      if (originalDescriptor === undefined) delete (target as { emit?: unknown }).emit;
      else Object.defineProperty(target, 'emit', originalDescriptor);
    });
  }

  private observeWritable(target: object, isRawConnection: boolean): void {
    const wrap = (methodName: string, startsResponse: boolean): void => {
      const targetMethods = target as unknown as Record<string, unknown>;
      const originalMethod = targetMethods[methodName];
      if (typeof originalMethod !== 'function') return;
      const originalDescriptor = Object.getOwnPropertyDescriptor(target, methodName);
      Object.defineProperty(target, methodName, {
        configurable: true,
        writable: true,
        value: (...args: unknown[]): unknown => {
          if (startsResponse) this.responseStarted = true;
          if (methodName !== 'write' || this.hasNonEmptyChunk(args[0])) this.touch();
          return Reflect.apply(originalMethod, target, args);
        },
      });
      this.restoreMethods.push(() => {
        if (originalDescriptor === undefined) delete targetMethods[methodName];
        else Object.defineProperty(target, methodName, originalDescriptor);
      });
    };
    wrap('write', true);
    if (!isRawConnection) {
      wrap('writeHead', true);
      wrap('flushHeaders', true);
      wrap('addTrailers', false);
    }
    wrap('end', true);
  }

  private hasNonEmptyChunk(chunk: unknown): boolean {
    if (typeof chunk === 'string') return chunk.length > 0;
    if (Buffer.isBuffer(chunk)) return chunk.length > 0;
    if (ArrayBuffer.isView(chunk)) return chunk.byteLength > 0;
    return chunk !== undefined && chunk !== null;
  }

  private touch(): void {
    if (this.active && !this.expired && this.timeoutMs > 0) this.arm();
  }

  private arm(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = undefined;
    if (!this.active || this.timeoutMs <= 0) return;
    this.deadline = performance.now() + this.timeoutMs;
    this.schedule();
  }

  private schedule(): void {
    const remainingMs = this.deadline - performance.now();
    if (remainingMs <= 0) {
      this.expired = true;
      this.timer = undefined;
      this.dispose();
      this.onTimeout(this.requestComplete ? 504 : 408, this.responseStarted, 'idle');
      return;
    }
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.schedule();
    }, Math.min(remainingMs, 2_147_483_647));
  }

  private dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.active = false;
    if (this.timer) clearTimeout(this.timer);
    this.timer = undefined;
    if (this.maxDurationTimer !== undefined) clearTimeout(this.maxDurationTimer);
    this.maxDurationTimer = undefined;
    for (const restore of this.restoreMethods.splice(0)) restore();
  }
}

class HttpRequestTimeout {
  private timer?: NodeJS.Timeout;
  private active: boolean;
  private expired = false;
  private responseStarted = false;
  private disposed = false;
  private requestComplete: boolean;
  private cancelUpstream?: () => void;
  private readonly restoreMethods: Array<() => void> = [];

  constructor(
    request: ProxyHttpRequest,
    response: ProxyHttpResponse | Duplex,
    timeoutMs: number,
    private readonly onTimeout: (requestComplete: boolean, responseStarted: boolean) => void,
  ) {
    this.active = timeoutMs > 0;
    this.requestComplete = request.readableEnded
      || 'complete' in request && request.complete
      || isHttp2Request(request) && http2RequestsEndedWithHeaders.has(request.stream);
    if (!this.active) return;
    const onRequestEnd = (): void => { this.requestComplete = true; };
    const onAbort = (): void => this.dispose();
    const onResponseFinish = (): void => this.dispose();
    const onResponseClose = (): void => this.dispose();
    request.once('end', onRequestEnd);
    request.once('aborted', onAbort);
    response.once('finish', onResponseFinish);
    response.once('close', onResponseClose);
    this.restoreMethods.push(
      () => request.removeListener('end', onRequestEnd),
      () => request.removeListener('aborted', onAbort),
      () => response.removeListener('finish', onResponseFinish),
      () => response.removeListener('close', onResponseClose),
    );
    this.observeWritable(response, response instanceof Duplex);
    this.arm(timeoutMs);
  }

  get hasExpired(): boolean {
    return this.expired;
  }

  disarm(): void {
    this.dispose();
  }

  setCancelUpstream(cancel: () => void): void {
    this.cancelUpstream = cancel;
    if (this.expired) cancel();
  }

  cancelUpstreamRequest(): void {
    this.cancelUpstream?.();
  }

  private observeWritable(target: object, isRawConnection: boolean): void {
    const wrap = (methodName: string): void => {
      const targetMethods = target as unknown as Record<string, unknown>;
      const originalMethod = targetMethods[methodName];
      if (typeof originalMethod !== 'function') return;
      const originalDescriptor = Object.getOwnPropertyDescriptor(target, methodName);
      Object.defineProperty(target, methodName, {
        configurable: true,
        writable: true,
        value: (...args: unknown[]): unknown => {
          this.responseStarted = true;
          this.dispose();
          return Reflect.apply(originalMethod, target, args);
        },
      });
      this.restoreMethods.push(() => {
        if (originalDescriptor === undefined) delete targetMethods[methodName];
        else Object.defineProperty(target, methodName, originalDescriptor);
      });
    };
    wrap('write');
    if (!isRawConnection) {
      wrap('writeHead');
      wrap('flushHeaders');
    }
    wrap('end');
  }

  private arm(timeoutMs: number): void {
    const deadline = performance.now() + timeoutMs;
    const schedule = (): void => {
      const remainingMs = deadline - performance.now();
      if (remainingMs <= 0) {
        this.expired = true;
        this.timer = undefined;
        const requestComplete = this.requestComplete;
        const responseStarted = this.responseStarted;
        this.dispose();
        this.cancelUpstreamRequest();
        this.onTimeout(requestComplete, responseStarted);
        return;
      }
      this.timer = setTimeout(() => {
        this.timer = undefined;
        schedule();
      }, Math.min(remainingMs, 2_147_483_647));
    };
    schedule();
  }

  private dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.active = false;
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    for (const restore of this.restoreMethods.splice(0)) restore();
  }
}

class QueuedHttp2UpstreamRequest extends Duplex {
  headersSent = false;

  private stream?: ClientHttp2Stream;
  private pendingWrite?: {
    chunk: unknown;
    encoding: BufferEncoding;
    callback: (error?: Error | null) => void;
  };
  private pendingFinal?: (error?: Error | null) => void;
  private readRequested = false;
  private readingStream = false;

  constructor(private readonly onCancel: () => void) {
    super();
  }

  bind(stream: ClientHttp2Stream): void {
    if (this.destroyed) {
      stream.destroy();
      return;
    }
    this.stream = stream;
    this.headersSent = true;
    stream.once('error', (error) => {
      if (!this.destroyed) this.destroy(error);
    });
    stream.once('close', () => this.handleStreamClose());
    this.startReadingStream();
    this.flushPendingWrite();
    this.flushPendingFinal();
  }

  _read(): void {
    this.readRequested = true;
    this.startReadingStream();
  }

  _write(chunk: unknown, encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    if (this.stream === undefined) {
      this.pendingWrite = { chunk, encoding, callback };
      return;
    }
    this.stream.write(chunk as Uint8Array | string, encoding, callback);
  }

  _final(callback: (error?: Error | null) => void): void {
    if (this.stream === undefined) {
      this.pendingFinal = callback;
      return;
    }
    if (this.stream.destroyed) {
      callback();
      return;
    }
    this.stream.end(callback);
  }

  _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
    this.onCancel();
    const pendingWrite = this.pendingWrite;
    this.pendingWrite = undefined;
    const pendingFinal = this.pendingFinal;
    this.pendingFinal = undefined;
    pendingWrite?.callback(error);
    pendingFinal?.(error);
    if (this.stream !== undefined && !this.stream.destroyed) this.stream.destroy(error ?? undefined);
    callback(error);
  }

  private flushPendingWrite(): void {
    if (this.stream === undefined || this.pendingWrite === undefined) return;
    const pendingWrite = this.pendingWrite;
    this.pendingWrite = undefined;
    this.stream.write(pendingWrite.chunk as Uint8Array | string, pendingWrite.encoding, (error) => {
      pendingWrite.callback(error);
      if (error === undefined) this.flushPendingFinal();
    });
  }

  private flushPendingFinal(): void {
    if (this.stream === undefined || this.pendingFinal === undefined) return;
    const pendingFinal = this.pendingFinal;
    this.pendingFinal = undefined;
    if (this.stream.destroyed) {
      pendingFinal();
      return;
    }
    this.stream.end(pendingFinal);
  }

  private startReadingStream(): void {
    if (!this.readRequested || this.stream === undefined || this.readingStream) return;
    this.readingStream = true;
    this.stream.on('data', (chunk) => {
      if (!this.push(chunk)) this.stream?.pause();
    });
    this.stream.once('end', () => {
      if (!this.readableEnded) this.push(null);
    });
    this.stream.resume();
  }

  private handleStreamClose(): void {
    if (this.destroyed) return;
    if (this.pendingWrite !== undefined) {
      this.destroy(new Error('upstream HTTP/2 stream closed before the request completed'));
      return;
    }
    if (this.pendingFinal !== undefined) {
      const pendingFinal = this.pendingFinal;
      this.pendingFinal = undefined;
      pendingFinal();
    }
    if (!this.readableEnded) this.push(null);
    if (!this.writableEnded) this.end();
  }
}

class UpstreamConnectionBreakerOverflowError extends Error {
  readonly code = 'UPSTREAM_CIRCUIT_BREAKER_OVERFLOW';

  constructor() {
    super('upstream connection breaker overflow');
    this.name = 'UpstreamConnectionBreakerOverflowError';
  }
}

function isUpstreamConnectionBreakerOverflowError(error: unknown): boolean {
  return error instanceof UpstreamConnectionBreakerOverflowError
    || (typeof error === 'object' && error !== null
      && 'code' in error && error.code === 'UPSTREAM_CIRCUIT_BREAKER_OVERFLOW');
}

function createUpstreamConnectionBreakerOverflowRequest(): UpstreamRequest {
  const request = new PassThrough();
  setImmediate(() => {
    if (!request.destroyed) request.destroy(new UpstreamConnectionBreakerOverflowError());
  });
  return request as unknown as UpstreamRequest;
}

type AgentWithAddRequest = Agent & {
  addRequest(request: ClientRequest, options: ClientRequestArgs): void;
  retireHostConnections(hostConnectionKey: string): void;
};

const addRequestToAgent = (Agent.prototype as unknown as AgentWithAddRequest).addRequest;

function totalAgentSocketCount(agent: Agent): number {
  return [...Object.values(agent.sockets), ...Object.values(agent.freeSockets)]
    .reduce((total, sockets) => total + (sockets?.length ?? 0), 0);
}

function retireAgentHostConnections(agent: Agent | undefined, hostConnectionKey: string): void {
  if (agent === undefined) return;
  (agent as AgentWithAddRequest).retireHostConnections(hostConnectionKey);
}

function totalAgentPendingRequestCount(agent: Agent): number {
  return Object.values(agent.requests).reduce((total, requests) => total + (requests?.length ?? 0), 0);
}

function upstreamHostAddressIdentity(host: string, port: number): string {
  return `${host.toLowerCase()}\u0000${port}`;
}

type UpstreamPoolPriority = 'DEFAULT' | 'HIGH';

interface UpstreamConnectionPoolRecord {
  isIdle: () => boolean;
  evict: () => void;
}

class UpstreamConnectionPoolLimiter {
  private readonly pools: Record<UpstreamPoolPriority, Map<string, UpstreamConnectionPoolRecord>> = {
    DEFAULT: new Map(),
    HIGH: new Map(),
  };

  constructor(private readonly limits: { DEFAULT?: number; HIGH?: number }) {}

  acquire(priority: UpstreamPoolPriority, key: string, record: UpstreamConnectionPoolRecord): boolean {
    const pools = this.pools[priority];
    if (pools.has(key)) return true;
    const limit = this.limits[priority] ?? Number.POSITIVE_INFINITY;
    if (pools.size >= limit) {
      const idlePool = [...pools.entries()].find(([, candidate]) => candidate.isIdle());
      if (idlePool === undefined) return false;
      pools.delete(idlePool[0]);
      idlePool[1].evict();
    }
    pools.set(key, record);
    return true;
  }

  release(priority: UpstreamPoolPriority, key: string): void {
    this.pools[priority].delete(key);
  }

  clear(): void {
    this.pools.DEFAULT.clear();
    this.pools.HIGH.clear();
  }
}

function totalHttp2SessionCount(
  sessions: Map<number, Http2UpstreamSession[]>,
  priority: 'DEFAULT' | 'HIGH',
): number {
  return [...sessions.values()]
    .flat()
    .filter((entry) => entry.priority === priority && !entry.session.closed)
    .length;
}

function runtimeHttp1Agent(runtime: ClusterRuntime, priority: 'DEFAULT' | 'HIGH'): Agent {
  return runtime.httpsAgents?.[priority] ?? runtime.http1Agents[priority];
}

function totalPendingUpstreamRequestCount(runtime: ClusterRuntime, priority: 'DEFAULT' | 'HIGH'): number {
  return totalAgentPendingRequestCount(runtimeHttp1Agent(runtime, priority))
    + runtime.http2PendingRequests[priority].length
    + runtime.tcpPendingConnections[priority].length;
}

function addTlsPeerCertificateValidator(
  agent: Agent,
  verifyTlsPeerCertificate: (socket: TLSSocket) => boolean,
): void {
  const createConnection = agent.createConnection.bind(agent);
  agent.createConnection = (...args: Parameters<Agent['createConnection']>) => {
    const socket = createConnection(...args);
    if (socket instanceof TLSSocket) {
      socket.once('secureConnect', () => {
        if (!verifyTlsPeerCertificate(socket)) socket.destroy(new Error('upstream TLS certificate validation failed'));
      });
    }
    return socket;
  };
}

function createUpstreamHttp1Agent(
  cluster: Cluster,
  priority: 'DEFAULT' | 'HIGH',
  connectionPoolLimiter: UpstreamConnectionPoolLimiter,
  lookup?: LookupFunction,
  tlsOptions?: ConnectionOptions,
  additionalConnectionCount: () => number = () => 0,
  additionalPendingRequestCount: () => number = () => 0,
  activeConnectionsByHost: Map<string, number> = new Map(),
  isHttp1SocketObserved: (socket: Socket) => boolean = () => true,
  verifyTlsPeerCertificate?: (socket: TLSSocket) => boolean,
): Agent {
  const maxConnections = cluster.circuitBreakerMaxConnections[priority];
  const maxPendingRequests = cluster.circuitBreakerMaxPendingRequests[priority];
  const options = {
    keepAlive: true,
    maxSockets: Number.POSITIVE_INFINITY,
    maxTotalSockets: Math.max(1, maxConnections + cluster.endpoints.length),
    ...(lookup === undefined ? {} : { lookup }),
  };
  const agent: Agent = tlsOptions === undefined
    ? new Agent(options)
    : new HttpsAgent({ ...tlsOptions, ...options });
  if (tlsOptions !== undefined && verifyTlsPeerCertificate !== undefined) {
    addTlsPeerCertificateValidator(agent, verifyTlsPeerCertificate);
  }
  const managedAgent = agent as AgentWithAddRequest;
  const getAgentName = managedAgent.getName.bind(managedAgent);
  const maxRequestsPerConnection = cluster.maxRequestsPerConnection ?? 0;
  const requestPoolGenerations = new Map<string, { generation: number; assignedRequests: number }>();
  const poolNamesByIdentity = new Map<string, Set<string>>();
  const poolIdentitiesByHost = new Map<string, Set<string>>();
  const retiredPoolNames = new Set<string>();
  managedAgent.getName = (requestOptions): string => {
    const agentOptions = requestOptions as ClientRequestArgs & {
      envoyHostConnectionKey?: string;
      envoyRequestPoolGeneration?: number;
    };
    const hostConnectionKey = agentOptions.envoyHostConnectionKey;
    const name = getAgentName(requestOptions);
    const hostName = hostConnectionKey === undefined ? name : `${name}\u0000${hostConnectionKey}`;
    return agentOptions.envoyRequestPoolGeneration === undefined
      ? hostName
      : `${hostName}\u0000request-generation:${agentOptions.envoyRequestPoolGeneration}`;
  };
  const managedPoolIdentities = new Set<string>();
  const observedPoolSockets = new WeakSet<Socket>();
  const poolNamesForIdentity = (identity: string): string[] => [...(poolNamesByIdentity.get(identity) ?? [])];
  const poolNamesForHost = (hostConnectionKey: string): string[] => [
    ...(poolIdentitiesByHost.get(hostConnectionKey) ?? []),
  ].flatMap(poolNamesForIdentity);
  const rememberPoolName = (identity: string, hostConnectionKey: string, name: string): void => {
    let names = poolNamesByIdentity.get(identity);
    if (names === undefined) {
      names = new Set<string>();
      poolNamesByIdentity.set(identity, names);
    }
    names.add(name);
    let identities = poolIdentitiesByHost.get(hostConnectionKey);
    if (identities === undefined) {
      identities = new Set<string>();
      poolIdentitiesByHost.set(hostConnectionKey, identities);
    }
    identities.add(identity);
  };
  const forgetPoolIdentity = (identity: string, hostConnectionKey: string): void => {
    for (const name of poolNamesForIdentity(identity)) retiredPoolNames.delete(name);
    poolNamesByIdentity.delete(identity);
    const identities = poolIdentitiesByHost.get(hostConnectionKey);
    identities?.delete(identity);
    if (identities?.size === 0) poolIdentitiesByHost.delete(hostConnectionKey);
  };
  const destroyAgent = managedAgent.destroy.bind(managedAgent);
  managedAgent.retireHostConnections = (hostConnectionKey): void => {
    for (const poolName of poolNamesForHost(hostConnectionKey)) {
      retiredPoolNames.add(poolName);
      const freeSockets = managedAgent.freeSockets[poolName] ?? [];
      for (const socket of freeSockets) socket.destroy();
    }
  };
  managedAgent.destroy = function destroyManagedAgent(): void {
    destroyAgent();
    for (const identity of managedPoolIdentities) connectionPoolLimiter.release(priority, identity);
    managedPoolIdentities.clear();
    poolNamesByIdentity.clear();
    poolIdentitiesByHost.clear();
    retiredPoolNames.clear();
    requestPoolGenerations.clear();
  };
  managedAgent.addRequest = function addRequestWithCircuitBreakers(request, requestOptions): void {
    const hostConnectionKey = (requestOptions as ClientRequestArgs & { envoyHostConnectionKey?: string })
      .envoyHostConnectionKey
      ?? upstreamHostAddressIdentity(
        requestOptions.host ?? requestOptions.hostname ?? '',
        Number(requestOptions.port ?? (requestOptions.protocol === 'https:' ? 443 : 80)),
      );
    const poolIdentity = `${getAgentName(requestOptions)}\u0000${hostConnectionKey}`;
    let effectiveRequestOptions = requestOptions;
    let assignedGeneration: number | undefined;
    if (maxRequestsPerConnection > 0) {
      let generation = requestPoolGenerations.get(poolIdentity);
      if (generation === undefined || generation.assignedRequests >= maxRequestsPerConnection) {
        generation = {
          generation: (generation?.generation ?? -1) + 1,
          assignedRequests: 0,
        };
      }
      generation.assignedRequests += 1;
      assignedGeneration = generation.generation;
      requestPoolGenerations.set(poolIdentity, generation);
      effectiveRequestOptions = {
        ...requestOptions,
        envoyRequestPoolGeneration: generation.generation,
      } as ClientRequestArgs;
    }
    const releaseRequestSlot = (): void => {
      if (assignedGeneration === undefined) return;
      const generation = requestPoolGenerations.get(poolIdentity);
      if (generation?.generation === assignedGeneration && generation.assignedRequests > 0) {
        generation.assignedRequests -= 1;
      }
      assignedGeneration = undefined;
    };
    const name = this.getName(effectiveRequestOptions);
    if (!connectionPoolLimiter.acquire(priority, poolIdentity, {
      isIdle: () => poolNamesForIdentity(poolIdentity).every((poolName) =>
        (this.sockets[poolName]?.length ?? 0) === 0
          && (this.requests[poolName]?.length ?? 0) === 0),
      evict: () => {
        managedPoolIdentities.delete(poolIdentity);
        const freeSocketPools = this.freeSockets as unknown as Record<string, Socket[] | undefined>;
        const activeSocketPools = this.sockets as unknown as Record<string, Socket[] | undefined>;
        const pendingRequestPools = this.requests as unknown as Record<string, ClientRequest[] | undefined>;
        for (const poolName of poolNamesForIdentity(poolIdentity)) {
          const freeSockets = freeSocketPools[poolName] ?? [];
          delete freeSocketPools[poolName];
          for (const socket of freeSockets) socket.destroy();
          if ((activeSocketPools[poolName]?.length ?? 0) === 0) delete activeSocketPools[poolName];
          if ((pendingRequestPools[poolName]?.length ?? 0) === 0) delete pendingRequestPools[poolName];
        }
        forgetPoolIdentity(poolIdentity, hostConnectionKey);
      },
    })) {
      releaseRequestSlot();
      setImmediate(() => {
        if (request.destroyed) return;
        request.emit('error', new UpstreamConnectionBreakerOverflowError());
        request.destroy();
      });
      return;
    }
    rememberPoolName(poolIdentity, hostConnectionKey, name);
    managedPoolIdentities.add(poolIdentity);
    const releasePoolIfEmpty = (): void => {
      if (poolNamesForIdentity(poolIdentity).some((poolName) =>
        (this.sockets[poolName]?.length ?? 0) > 0
          || (this.freeSockets[poolName]?.length ?? 0) > 0
          || (this.requests[poolName]?.length ?? 0) > 0)) return;
      managedPoolIdentities.delete(poolIdentity);
      connectionPoolLimiter.release(priority, poolIdentity);
      forgetPoolIdentity(poolIdentity, hostConnectionKey);
    };
    request.once('socket', (socket) => {
      socket.once('free', () => {
        if (retiredPoolNames.has(name)) socket.destroy();
      });
      if (retiredPoolNames.has(name)) {
        setImmediate(() => {
          for (const poolSocket of this.freeSockets[name] ?? []) {
            if (poolSocket !== socket) poolSocket.destroy();
          }
        });
      }
      if (observedPoolSockets.has(socket)) return;
      observedPoolSockets.add(socket);
      socket.once('close', releasePoolIfEmpty);
      socket.once('agentRemove', releasePoolIfEmpty);
    });
    request.once('error', () => setImmediate(releasePoolIfEmpty));
    const hasFreeSocket = (this.freeSockets[name]?.length ?? 0) > 0;
    const hostPoolNames = poolNamesForHost(hostConnectionKey);
    const hostSockets = hostPoolNames.reduce((count, poolName) => count + (this.sockets[poolName]?.length ?? 0), 0);
    const totalSockets = totalAgentSocketCount(this);
    const totalConnections = totalSockets + additionalConnectionCount();
    const notYetObservedSockets = hostPoolNames.flatMap((poolName) => [
      ...(this.sockets[poolName] ?? []),
      ...(this.freeSockets[poolName] ?? []),
    ]).filter((socket) => !isHttp1SocketObserved(socket)).length;
    const hostConnectionCount = (activeConnectionsByHost.get(hostConnectionKey) ?? 0)
      + notYetObservedSockets;
    const maxConnectionsPerHost = cluster.circuitBreakerMaxConnectionsPerHost[priority]
      ?? Number.POSITIVE_INFINITY;
    const hostLimitReached = hostConnectionCount >= maxConnectionsPerHost && hostSockets > 0;
    const requiresQueuedSocket = !hasFreeSocket
      && (hostSockets >= this.maxSockets
        || totalSockets >= this.maxTotalSockets
        || (totalConnections >= maxConnections && hostSockets > 0)
        || hostLimitReached);
    const queueIsFull = requiresQueuedSocket
      && totalAgentPendingRequestCount(this) + additionalPendingRequestCount() >= maxPendingRequests;
    if (queueIsFull) {
      releaseRequestSlot();
      setImmediate(() => {
        if (request.destroyed) return;
        request.emit('error', new UpstreamConnectionBreakerOverflowError());
        request.destroy();
      });
      return;
    }
    if (maxRequestsPerConnection > 0
      && requestPoolGenerations.get(poolIdentity)?.assignedRequests === maxRequestsPerConnection) {
      retiredPoolNames.add(name);
    }
    if (requiresQueuedSocket) {
      const maxTotalSockets = this.maxTotalSockets;
      this.maxTotalSockets = Math.min(maxTotalSockets, totalSockets);
      try {
        addRequestToAgent.call(this, request, effectiveRequestOptions);
      } finally {
        this.maxTotalSockets = maxTotalSockets;
      }
      return;
    }
    addRequestToAgent.call(this, request, effectiveRequestOptions);
  };
  return agent;
}

function upstreamResponseHeadersOnly(response: UpstreamResponse): boolean {
  return 'headersOnly' in response && response.headersOnly === true;
}

interface ClusterRuntime {
  config: Cluster;
  sourceConfig: Cluster;
  connectionPoolLimiter: UpstreamConnectionPoolLimiter;
  http1Agents: { DEFAULT: Agent; HIGH: Agent };
  httpsAgents?: { DEFAULT: HttpsAgent; HIGH: HttpsAgent };
  observedHttp1Sockets: WeakSet<Socket>;
  tlsOptions?: ConnectionOptions;
  lookup?: LookupFunction;
  http2Sessions: Map<number, Http2UpstreamSession[]>;
  activeConnectionsByHost: Map<string, number>;
  http2PendingRequests: {
    DEFAULT: PendingHttp2UpstreamRequest[];
    HIGH: PendingHttp2UpstreamRequest[];
  };
  tcpActiveConnectionsByPriority: { DEFAULT: number; HIGH: number };
  tcpActiveConnectionsByHostKey: Map<string, number>;
  tcpPendingConnections: {
    DEFAULT: PendingTcpUpstreamConnection[];
    HIGH: PendingTcpUpstreamConnection[];
  };
  drainingEndpointIndexes: Set<number>;
  originalDestinationLastUsedAt: Map<string, number>;
  originalDestinationCleanupTimer?: NodeJS.Timeout;
  endpointSlowStartStartedAtByKey: Map<string, number>;
  currentWeights: number[];
  activeRequests: number[];
  hostRequestStats: Map<string, HostRequestStats>;
  activeRequestsByTrafficPriority: { DEFAULT: number; HIGH: number };
  activeRetriesByTrafficPriority: { DEFAULT: number; HIGH: number };
  activeConnections: number[];
  weightedLeastRequestSchedulers: Map<string, EdfScheduler>;
  localitySchedulers: Map<string, { signature: string; scheduler: EdfScheduler }>;
  loadAwareLocalityStates: Map<string, LoadAwareLocalityWeightState>;
  orcaEndpointWeights: Map<string, OrcaEndpointReportSample>;
  orcaPriorityWeightCaches: Map<string, { updatedAt: number; weights: Map<number, number> }>;
  orcaOobSessions: Map<string, OrcaOobEndpointSession>;
  consistentHashTables: Map<string, ConsistentHashTable>;
  randomSubsettingEndpointSets: Map<string, Set<number>>;
  pickFirstEndpointOrders: Map<number, number[]>;
  pickFirstMembershipRevision: number;
  leastRequestSchedulerSeed: number;
  healthCheckStates: Map<string, ActiveHealthCheckState>;
  outlierEndpointKeys: string[];
  outlierDetector?: OutlierDetector;
  outlierSweepTimer?: NodeJS.Timeout;
  trafficSeen: boolean;
  retired: boolean;
}

function endpointHostConnectionKey(runtime: ClusterRuntime, endpointIndex: number): string {
  return runtime.outlierEndpointKeys[endpointIndex]
    ?? activeHealthEndpointIdentity(runtime.config.endpoints[endpointIndex]);
}

function adjustActiveHostConnectionCount(runtime: ClusterRuntime, hostConnectionKey: string, delta: number): void {
  const nextCount = (runtime.activeConnectionsByHost.get(hostConnectionKey) ?? 0) + delta;
  if (nextCount <= 0) runtime.activeConnectionsByHost.delete(hostConnectionKey);
  else runtime.activeConnectionsByHost.set(hostConnectionKey, nextCount);
}

interface HostRequestStats {
  rqError: number;
  rqSuccess: number;
  rqTimeout: number;
  rqTotal: number;
}

interface OrcaEndpointReportSample {
  weight?: number;
  weightFirstReportAt?: number;
  weightLastReportAt?: number;
  utilization?: number;
  utilizationLastReportAt?: number;
}

interface OrcaOobEndpointSession {
  endpointKey: string;
  endpointIndex: number;
  receiveBuffer: Buffer;
  retryAttempt: number;
  reconnectAfterReport: boolean;
  stopped: boolean;
  initialTimer?: NodeJS.Timeout;
  retryTimer?: NodeJS.Timeout;
  inactivityTimer?: NodeJS.Timeout;
  session?: ClientHttp2Session;
  stream?: ClientHttp2Stream;
}

function clientSideWeightedRoundRobinPolicy(
  policy: ClusterLoadBalancingPolicy | undefined,
): ClusterLoadBalancingPolicy['clientSideWeightedRoundRobin'] {
  if (policy?.clientSideWeightedRoundRobin !== undefined) return policy.clientSideWeightedRoundRobin;
  if (policy?.loadAwareLocality !== undefined) {
    return clientSideWeightedRoundRobinPolicy(policy.loadAwareLocality.endpointPickingPolicy);
  }
  if (policy?.overrideHost !== undefined) {
    return clientSideWeightedRoundRobinPolicy(policy.overrideHost.fallbackPolicy);
  }
  return undefined;
}

function orcaOobReportingPolicy(
  policy: ClusterLoadBalancingPolicy | undefined,
): { oobReportingPeriodMs: number; oobReportingPort?: number; oobReportingAuthority?: string } | undefined {
  const loadAware = policy?.loadAwareLocality;
  if (loadAware?.enableOobLoadReport === true) return loadAware;
  const clientSide = clientSideWeightedRoundRobinPolicy(policy);
  if (clientSide?.enableOobLoadReport === true) return clientSide;
  return undefined;
}

interface LrsSelectionState extends LrsServerResponse {}

interface ActiveHealthCheckState {
  id: string;
  endpointKey: string;
  endpointOrdinal: number;
  checkerIndex: number;
  config: ActiveHealthCheck;
  degraded: boolean;
  timer?: NodeJS.Timeout;
  timeoutTimer?: NodeJS.Timeout;
  consecutiveFailures: number;
  consecutiveSuccesses: number;
  unhealthy: boolean;
  disposed: boolean;
  httpAgent?: Agent;
  httpsAgent?: HttpsAgent;
  http2Session?: ClientHttp2Session;
  tcpSocket?: Socket;
  tcpProxyProtocolSent?: boolean;
  cancelProbe?: () => void;
}

interface ActiveHealthCheckResult {
  success: boolean;
  network: boolean;
  retriable: boolean;
  degraded?: boolean;
}

interface DnsClusterState {
  clusterName: string;
  sourceConfig: Cluster;
  runtime: ClusterRuntime;
  enabled: boolean;
  failureCount: number;
  resolvedEndpointsByTarget: Map<number, Endpoint[]>;
  pending?: Promise<void>;
  timer?: NodeJS.Timeout;
}

interface XdsSubscriptionState {
  resourceNames: string[];
  resourceLocators?: XdsResourceLocator[];
  versionInfo: string;
  deltaSnapshot?: boolean;
}

interface XdsDeltaCachedResource {
  name: string;
  typeUrl: string;
  value: Buffer;
  version: string;
  aliases: string[];
  dynamicParameterConstraints?: XdsDynamicParameterConstraints;
}

interface XdsDeltaTtlState {
  expiresAt: number;
  timer: NodeJS.Timeout;
}

interface Http2UpstreamSession {
  session: ClientHttp2Session;
  endpointIndex: number;
  priority: 'DEFAULT' | 'HIGH';
  poolKey: string;
  hostConnectionKey: string;
  ready: boolean;
  draining: boolean;
  activeStreams: number;
  requestsStarted: number;
  maxConcurrentStreams: number;
  readyCallbacks: Set<() => void>;
}

interface PendingHttp2UpstreamRequest {
  request: QueuedHttp2UpstreamRequest;
  endpointIndex: number;
  method: string;
  path: string;
  headers: IncomingHttpHeaders;
  onResponse: (response: UpstreamResponse) => void;
  reportOutlier: boolean;
  onRequestStarted?: () => void;
  matchUpstreamScheme: boolean;
  protocol?: string;
  getRequestTrailers?: () => IncomingHttpHeaders;
}

interface PendingTcpUpstreamConnection {
  downstream: Socket;
  endpointKey: string;
}

type PriorityHostAvailability = 'HEALTHY' | 'DEGRADED' | 'ALL';

interface ClusterPriorityCandidate {
  runtime: ClusterRuntime;
  priority: number;
  endpointIndices: number[];
  healthyCount: number;
  degradedCount: number;
  healthyAvailability: number;
  degradedAvailability: number;
}

interface SelectedClusterPriority {
  candidate: ClusterPriorityCandidate;
  availability: PriorityHostAvailability;
}

interface SelectedUpstream {
  runtime: ClusterRuntime;
  endpointIndex: number;
}

interface RequestHashContext {
  route: HttpRoute;
  request: ProxyHttpRequest;
  requestHeaders: IncomingHttpHeaders;
  responseContext?: CorsRequestContext;
  subsetMetadata?: Record<string, unknown>;
  overrideHostStates?: Map<OverrideHostLoadBalancingPolicy, OverrideHostRequestState>;
}

interface OverrideHostRequestState {
  hosts: string[];
  nextHostIndex: number;
}

interface OverrideHostSelection {
  endpointIndex: number;
  policies: OverrideHostLoadBalancingPolicy[];
}

interface TcpProxyHashContext {
  sourceIp?: string;
  filterState?: ReadonlyMap<string, bigint>;
  hashPolicy?: TcpProxyHashPolicy;
  subsetMetadata?: Record<string, unknown>;
  downstreamSocket?: Socket;
}

interface CorsRequestContext {
  origin?: string;
  originAllowed: boolean;
  policies: CorsPolicy[];
  attemptCount?: number;
  includeAttemptCountInResponse?: boolean;
  routeName?: string;
  responseCode?: number;
  downstreamRemote?: FormatterDownstreamAddress;
  filterState?: Map<string, bigint>;
  stringFilterState?: Map<string, string>;
  dynamicMetadata?: Map<string, Record<string, unknown>>;
  typedDynamicMetadata?: Map<string, Record<string, unknown>>;
  routeMetadata?: FilterMetadata;
  virtualHostMetadata?: FilterMetadata;
  listenerMetadata?: FilterMetadata;
  listenerFilterChainMetadata?: FilterMetadata;
  clusterMetadata?: FilterMetadata;
  upstreamHostMetadata?: FilterMetadata;
  generatedHashCookies?: string[];
  hashCookiesApplied?: boolean;
  responseFilterCount?: number;
  httpFilters?: HttpFilterConfig[];
  strictCheckHeaders?: string[];
  suppressEnvoyHeaders?: boolean;
  request?: ProxyHttpRequest;
  requestHeaders?: IncomingHttpHeaders;
  responseHeaders?: IncomingHttpHeaders;
  faultResponseRateLimits?: Map<HttpFilterConfig, number>;
  releaseFault?: () => void;
  grpcWebRequest?: { textResponse: boolean };
  grpcWebFilter?: HttpFilterConfig;
  grpcHttp1Bridge?: {
    filter: Extract<HttpFilterConfig, { kind: 'grpc_http1_bridge' }>;
    frameResponse: boolean;
    maxBufferBytes: number;
  };
  acceptEncoding?: string;
  compressorConfig?: HttpCompressorConfig;
  compressorEnabled?: boolean;
  compressorRemoveAcceptEncodingHeader?: boolean;
  requestBodyTransforms?: HttpBodyTransform[];
  bufferedRequestBody?: Buffer;
  bufferedRequestDecompressionMetrics?: DecompressionByteTotals[];
  responseBodyTransforms?: HttpBodyTransform[];
  faultReleaseHookAttached?: boolean;
  requestDecompressionMetrics?: DecompressionByteTotals[];
  responseDecompressionMetrics?: DecompressionByteTotals[];
  requestDecompressionTotalsReported?: boolean;
  responseDecompressionTotalsReported?: boolean;
  healthCheckRequest?: boolean;
  healthCheckClusterName?: string;
  healthCheckDegraded?: boolean;
  healthCheckResponseRecorded?: boolean;
  recordHealthCheckResponse?: (status: number, headers: IncomingHttpHeaders) => void;
  recordCounter?: (name: string, amount: number) => void;
  recordHistogram?: (name: string, durationMs: number) => void;
  grpcStatsFilterSnapshots?: GrpcStatsFilterSnapshot[];
  grpcStatsRequests?: GrpcStatsRequestState[];
  grpcStatsFilterState?: Map<string, GrpcStatsFilterState>;
  localRateLimitResponseFilter?: Extract<HttpFilterConfig, { kind: 'local_rate_limit' }>;
  localRateLimitRetryAfterSeconds?: number;
  localRateLimitBucketContexts?: Map<Extract<HttpFilterConfig, { kind: 'local_rate_limit' }>, LocalRateLimitBucketContext>;
}

interface GrpcStatsFilterSnapshot {
  config: GrpcStatsConfig;
  path?: string;
  contentType?: string;
  hasConnectProtocolVersion: boolean;
}

interface GrpcStatsRequestState {
  config: GrpcStatsConfig;
  metricPrefix: string;
  kind: 'grpc' | 'connect_unary' | 'connect_streaming';
  requestCounter: GrpcFrameCounter;
  responseCounter: GrpcFrameCounter;
  filterState?: GrpcStatsState;
  requestBodySeen: boolean;
  unaryRequestRecorded: boolean;
  responseBodySeen: boolean;
  responseFramesEnabled: boolean;
  upstreamRequestFinishedAt?: number;
}

function initializeGrpcStatsRequests(context: CorsRequestContext | undefined, clusterName: string): void {
  if (context?.grpcStatsFilterSnapshots === undefined) return;
  const requests: GrpcStatsRequestState[] = [];
  for (const snapshot of context.grpcStatsFilterSnapshots) {
    const method = grpcMethodName(snapshot.path);
    if (method === undefined) continue;
    const kind = isGrpcContentType(snapshot.contentType)
      ? 'grpc'
      : isConnectStreamingContentType(snapshot.contentType)
        ? 'connect_streaming'
        : snapshot.hasConnectProtocolVersion
          ? 'connect_unary'
          : undefined;
    if (kind === undefined) continue;
    requests.push({
      config: snapshot.config,
      metricPrefix: grpcStatsMetricPrefix(snapshot.config, clusterName, snapshot.path),
      kind,
      requestCounter: new GrpcFrameCounter(),
      responseCounter: new GrpcFrameCounter(kind === 'connect_streaming'),
      requestBodySeen: false,
      unaryRequestRecorded: false,
      responseBodySeen: false,
      responseFramesEnabled: kind === 'connect_streaming',
    });
  }
  context.grpcStatsRequests = requests;
}

function updateGrpcStatsFilterState(context: CorsRequestContext, state: GrpcStatsRequestState): void {
  if (!state.config.emitFilterState) return;
  state.filterState ??= new GrpcStatsState();
  state.filterState.requestMessageCount = state.kind === 'connect_unary'
    ? Number(state.unaryRequestRecorded)
    : state.requestCounter.count;
  state.filterState.responseMessageCount = state.kind === 'connect_unary'
    ? Number(state.responseBodySeen)
    : state.responseCounter.count;
  context.grpcStatsFilterState ??= new Map();
  context.grpcStatsFilterState.set('envoy.filters.http.grpc_stats', state.filterState);
}

function recordGrpcStatsMessageCount(
  context: CorsRequestContext,
  state: GrpcStatsRequestState,
  direction: 'request' | 'response',
  amount: number,
): void {
  if (amount <= 0) return;
  context.recordCounter?.(`${state.metricPrefix}${direction}_message_count`, amount);
  updateGrpcStatsFilterState(context, state);
}

function observeGrpcStatsRequestChunk(context: CorsRequestContext | undefined, chunk: Buffer): void {
  for (const state of context?.grpcStatsRequests ?? []) {
    state.requestBodySeen = true;
    if (state.kind === 'connect_unary') continue;
    recordGrpcStatsMessageCount(context!, state, 'request', state.requestCounter.inspect(chunk));
  }
}

function finishGrpcStatsRequestBody(context: CorsRequestContext | undefined): void {
  for (const state of context?.grpcStatsRequests ?? []) {
    if (state.kind !== 'connect_unary' || !state.requestBodySeen || state.unaryRequestRecorded) continue;
    state.unaryRequestRecorded = true;
    recordGrpcStatsMessageCount(context!, state, 'request', 1);
  }
}

function noteGrpcStatsUpstreamRequestFinished(context: CorsRequestContext | undefined): void {
  const finishedAt = performance.now();
  for (const state of context?.grpcStatsRequests ?? []) state.upstreamRequestFinishedAt = finishedAt;
}

function chargeGrpcStatsOutcome(context: CorsRequestContext, state: GrpcStatsRequestState, success: boolean): void {
  context.recordCounter?.(`${state.metricPrefix}${success ? 'success' : 'failure'}`, 1);
  context.recordCounter?.(`${state.metricPrefix}total`, 1);
}

function chargeGrpcStatsStatus(context: CorsRequestContext, state: GrpcStatsRequestState, status: string | undefined): void {
  if (status === undefined) return;
  context.recordCounter?.(`${state.metricPrefix}${status}`, 1);
  chargeGrpcStatsOutcome(context, state, status === '0');
}

function observeGrpcStatsResponseStart(context: CorsRequestContext | undefined, response: UpstreamResponse): void {
  if (context?.grpcStatsRequests === undefined) return;
  const headers = response.headers;
  const status = response.statusCode ?? Number(firstHeaderValue(headers, ':status') ?? 0);
  const grpcStatus = firstHeaderValue(headers, 'grpc-status');
  const grpcResponse = (status === 200 && isGrpcContentType(firstHeaderValue(headers, 'content-type')))
    || (upstreamResponseHeadersOnly(response) && grpcStatus !== undefined);
  for (const state of context.grpcStatsRequests) {
    state.responseFramesEnabled = state.kind === 'connect_streaming' || (state.kind === 'grpc' && grpcResponse);
    if (state.kind === 'connect_unary') {
      chargeGrpcStatsOutcome(context, state, status === 200);
    } else if (grpcStatus !== undefined) {
      chargeGrpcStatsStatus(context, state, grpcStatus);
    }
  }
}

function observeGrpcStatsResponseChunk(context: CorsRequestContext | undefined, chunk: Buffer): void {
  for (const state of context?.grpcStatsRequests ?? []) {
    if (state.kind === 'connect_unary') {
      state.responseBodySeen = true;
      continue;
    }
    if (!state.responseFramesEnabled) continue;
    recordGrpcStatsMessageCount(context!, state, 'response', state.responseCounter.inspect(chunk));
  }
}

function finishGrpcStatsResponse(context: CorsRequestContext | undefined, response: UpstreamResponse): void {
  if (context?.grpcStatsRequests === undefined) return;
  const trailers = copyTrailerFields(response.trailers ?? {});
  const grpcStatus = firstHeaderValue(trailers, 'grpc-status');
  for (const state of context.grpcStatsRequests) {
    if (state.kind === 'connect_unary') {
      if (state.responseBodySeen) {
        recordGrpcStatsMessageCount(context, state, 'response', 1);
        updateGrpcStatsFilterState(context, state);
      }
    } else if (state.kind === 'grpc') {
      chargeGrpcStatsStatus(context, state, grpcStatus);
    } else {
      chargeGrpcStatsOutcome(context, state, state.responseCounter.connectSuccess);
    }
    if (state.config.enableUpstreamStats && state.upstreamRequestFinishedAt !== undefined) {
      context.recordHistogram?.(
        `${state.metricPrefix}upstream_rq_time`,
        Math.max(0, performance.now() - state.upstreamRequestFinishedAt),
      );
    }
  }
}

interface HealthCheckReplyOptions {
  cached?: boolean;
  degraded?: boolean;
  missingCluster?: boolean;
  emptyCluster?: boolean;
  unhealthyCluster?: boolean;
}

interface HealthCheckFilterReply {
  status: number;
  options: HealthCheckReplyOptions;
}

interface CachedHealthCheckResponse {
  status: number;
  degraded: boolean;
  useCachedResponse: boolean;
  nextInvalidationAt: number;
}

interface FormatterDownstreamAddress {
  address?: string;
  port?: number;
}

interface CorsDecodeResult {
  context?: CorsRequestContext;
  preflightResponseHeaders?: IncomingHttpHeaders;
  healthCheckReply?: HealthCheckFilterReply;
  localRateLimitReply?: { status: number; body: Buffer };
  faultReply?: HttpFaultReply;
  faultCancelled?: boolean;
  rbacDenied?: boolean;
  credentialDenied?: boolean;
  csrfDenied?: boolean;
  cdnLoopReply?: { status: number; body: Buffer };
}

interface HttpFaultReply {
  status: number;
  body: Buffer;
  grpcStatus?: number;
}

interface LocalRateLimitBucketState {
  tokens: number;
  lastRefillAtMs: number;
}

interface LocalRateLimitBucketContext {
  limit: number;
  state: LocalRateLimitBucketState;
  tokensPerMs: number;
}

interface LocalRateLimitBucketSet {
  defaultBucket?: LocalRateLimitBucketState;
  descriptorBuckets: WeakMap<HttpLocalRateLimitDescriptor, LocalRateLimitBucketState>;
  dynamicDescriptorBuckets: WeakMap<HttpLocalRateLimitDescriptor, Map<string, LocalRateLimitBucketState>>;
}

function localRateLimitBucketValues(context: LocalRateLimitBucketContext): {
  limit: number;
  remaining: number;
  resetSeconds: number;
} {
  const now = performance.now();
  const elapsedMs = Math.max(0, now - context.state.lastRefillAtMs);
  context.state.tokens = Math.min(
    context.limit,
    context.state.tokens + elapsedMs * context.tokensPerMs,
  );
  context.state.lastRefillAtMs = now;
  const nextTokenAvailableMs = context.state.tokens >= 1
    ? 0
    : Math.floor((1 - context.state.tokens) / context.tokensPerMs);
  return {
    limit: context.limit,
    remaining: Math.floor(context.state.tokens),
    resetSeconds: Math.ceil(nextTokenAvailableMs / 1_000),
  };
}

type RateLimitDescriptorActionResult =
  | { kind: 'append'; entry: HttpRateLimitDescriptorEntry }
  | { kind: 'omit' }
  | { kind: 'skip' };

interface HttpLocalRateLimitRequestDescriptor {
  entries: HttpRateLimitDescriptorEntry[];
  hitsAddend?: number;
  isNegativeHits: boolean;
}

function localRateLimitDescriptorMatches(
  configuredEntries: HttpRateLimitDescriptorEntry[],
  requestEntries: HttpRateLimitDescriptorEntry[],
): boolean {
  return configuredEntries.length === requestEntries.length
    && configuredEntries.every((configured, index) => configured.key === requestEntries[index].key
      && (configured.value === '' || configured.value === requestEntries[index].value));
}

function rateLimitQueryParameterMatches(path: string, matchers: QueryParameterMatch[]): boolean {
  const queryIndex = path.indexOf('?');
  const params = new URLSearchParams(queryIndex === -1 ? '' : path.slice(queryIndex + 1));
  return matchers.every((matcher) => {
    const values = params.getAll(matcher.name);
    if (matcher.kind === 'present') return (values.length > 0) === matcher.present;
    const value = values[0];
    if (value === undefined) return false;
    if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, value);
    const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
    const actual = matcher.ignoreCase ? value.toLowerCase() : value;
    return stringMatches(matcher.kind, actual, expected);
  });
}

function rateLimitRequestHeaderValue(
  headerName: string,
  request: ProxyHttpRequest,
  effectiveHeaders: IncomingHttpHeaders,
): string | undefined {
  if (headerName === ':method') return request.method ?? '';
  if (headerName === ':authority') return authorityHeader(effectiveHeaders) || authorityHeader(request.headers) || undefined;
  if (headerName === ':path') return firstHeaderValue(effectiveHeaders, ':path') ?? request.url;
  if (headerName === ':scheme') return firstHeaderValue(effectiveHeaders, ':scheme') ?? requestScheme(request, effectiveHeaders);
  return firstHeaderValue(effectiveHeaders, headerName) ?? firstHeaderValue(request.headers, headerName);
}

function populateRateLimitDescriptor(
  policy: HttpRateLimitPolicy,
  request: ProxyHttpRequest,
  effectiveHeaders: IncomingHttpHeaders,
  route: HttpRoute | undefined,
  weightedCluster: WeightedCluster | undefined,
  downstreamRemote: FormatterDownstreamAddress,
  dynamicMetadata: ReadonlyMap<string, Record<string, unknown>>,
  metadataContext: Pick<HeaderMutationFormatterContext, 'routeMetadata' | 'virtualHostMetadata' | 'listenerMetadata' | 'listenerFilterChainMetadata' | 'clusterMetadata'>,
  sourceClusterName: string,
): HttpLocalRateLimitRequestDescriptor | undefined {
  const entries: HttpRateLimitDescriptorEntry[] = [];
  const requestPath = firstHeaderValue(effectiveHeaders, ':path') ?? request.url ?? '/';
  const authority = authorityHeader(effectiveHeaders) || authorityHeader(request.headers);
  let matcherContext: HttpRbacRequestContext | undefined;
  const getMatcherContext = (): HttpRbacRequestContext => {
    if (matcherContext !== undefined) return matcherContext;
    const socket = requestSocket(request);
    const tlsSocket = socket instanceof TLSSocket ? socket : undefined;
    let uriSubjectAltNames: string[] | undefined;
    let dnsSubjectAltNames: string[] | undefined;
    let certificateSubject: string | undefined;
    const peerCertificate = tlsSocket?.getPeerCertificate(true);
    if (peerCertificate?.raw !== undefined && peerCertificate.raw.length > 0) {
      try {
        const certificate = new X509Certificate(peerCertificate.raw);
        const subjectAltNames = certificateSubjectAltNames(peerCertificate.raw);
        uriSubjectAltNames = subjectAltNames.filter((san) => san.type === 'URI').map((san) => san.value);
        dnsSubjectAltNames = subjectAltNames.filter((san) => san.type === 'DNS').map((san) => san.value);
        certificateSubject = certificate.subject === '' ? undefined : certificate.subject;
      } catch {
        uriSubjectAltNames = undefined;
        dnsSubjectAltNames = undefined;
      }
    }
    matcherContext = {
      headerMatches: () => false,
      path: requestPath,
      ...(socket.localAddress === undefined ? {} : { destinationAddress: socket.localAddress }),
      ...(socket.localPort === undefined ? {} : { destinationPort: socket.localPort }),
      ...(downstreamRemote.port === undefined ? {} : { sourcePort: downstreamRemote.port }),
      ...(downstreamRemote.address === undefined ? {} : {
        sourceAddress: downstreamRemote.address,
        remoteAddress: downstreamRemote.address,
      }),
      ...(socket.remoteAddress === undefined ? {} : { directRemoteAddress: socket.remoteAddress }),
      ...(typeof tlsSocket?.servername === 'string' ? { requestedServerName: tlsSocket.servername } : {}),
      requestHeaderValue: (name) => rateLimitRequestHeaderValue(name, request, effectiveHeaders),
      ...(uriSubjectAltNames === undefined ? {} : { uriSubjectAltNames }),
      ...(dnsSubjectAltNames === undefined ? {} : { dnsSubjectAltNames }),
      ...(certificateSubject === undefined ? {} : { certificateSubject }),
      tlsConnection: tlsSocket !== undefined,
      authenticatedPrincipalNames: [],
      dynamicMetadata,
    };
    return matcherContext;
  };
  for (const action of policy.actions) {
    let result: RateLimitDescriptorActionResult;
    switch (action.kind) {
      case 'source_cluster':
        result = { kind: 'append', entry: { key: 'source_cluster', value: sourceClusterName } };
        break;
      case 'destination_cluster': {
        const clusterName = route?.action.kind === 'cluster'
          ? route.action.cluster
          : route?.action.kind === 'weighted_clusters'
            ? weightedCluster?.name
            : undefined;
        result = clusterName === undefined
          ? { kind: 'skip' }
          : { kind: 'append', entry: { key: 'destination_cluster', value: clusterName } };
        break;
      }
      case 'request_headers': {
        const value = rateLimitRequestHeaderValue(action.headerName, request, effectiveHeaders);
        result = value === undefined
          ? action.skipIfAbsent ? { kind: 'omit' } : { kind: 'skip' }
          : { kind: 'append', entry: { key: action.descriptorKey, value } };
        break;
      }
      case 'query_parameters': {
        const params = new URLSearchParams(requestPath.split('?', 2)[1] ?? '');
        const value = params.get(action.queryParameterName);
        result = value === null
          ? action.skipIfAbsent ? { kind: 'omit' } : { kind: 'skip' }
          : { kind: 'append', entry: { key: action.descriptorKey, value } };
        break;
      }
      case 'dynamic_metadata': {
        const metadataValue = dynamicMetadataString(dynamicMetadata, action.metadataKey);
        const value = metadataValue === undefined || metadataValue.length === 0
          ? action.defaultValue
          : metadataValue;
        result = value === undefined
          ? { kind: 'skip' }
          : { kind: 'append', entry: { key: action.descriptorKey, value } };
        break;
      }
      case 'metadata': {
        const metadataValue = action.source === 'DYNAMIC'
          ? dynamicMetadataString(dynamicMetadata, action.metadataKey)
          : action.source === 'ROUTE_ENTRY'
            ? metadataValueAtPath(route?.metadata?.[action.metadataKey.namespace], action.metadataKey.path)
            : metadataValueAtPath(metadataContext.clusterMetadata?.[action.metadataKey.namespace], action.metadataKey.path);
        const value = typeof metadataValue === 'string' && metadataValue.length > 0
          ? metadataValue
          : action.defaultValue;
        result = value === undefined
          ? action.skipIfAbsent ? { kind: 'omit' } : { kind: 'skip' }
          : { kind: 'append', entry: { key: action.descriptorKey, value } };
        break;
      }
      case 'extension': {
        const value = resolveHttpRbacMatcherInputValue(action.input, getMatcherContext());
        result = value === undefined
          ? { kind: 'skip' }
          : value.length === 0
            ? { kind: 'omit' }
            : { kind: 'append', entry: { key: action.descriptorKey, value } };
        break;
      }
      case 'generic_key':
        result = { kind: 'append', entry: { key: action.descriptorKey, value: action.descriptorValue } };
        break;
      case 'header_value_match': {
        const matched = headerMatches(
          request,
          effectiveHeaders,
          action.headers,
          request.method ?? '',
          authority,
          requestPath,
          true,
        );
        result = matched === action.expectMatch
          ? { kind: 'append', entry: { key: action.descriptorKey, value: action.descriptorValue } }
          : { kind: 'skip' };
        break;
      }
      case 'query_parameter_value_match': {
        const matched = rateLimitQueryParameterMatches(requestPath, action.queryParameters);
        result = matched === action.expectMatch
          ? { kind: 'append', entry: { key: action.descriptorKey, value: action.descriptorValue } }
          : { kind: 'skip' };
        break;
      }
      case 'remote_address': {
        const address = downstreamRemote.address;
        result = address !== undefined && isIP(address) !== 0
          ? { kind: 'append', entry: { key: 'remote_address', value: address } }
          : { kind: 'skip' };
        break;
      }
      case 'masked_remote_address': {
        const address = downstreamRemote.address;
        if (address === undefined || isIP(address) === 0) {
          result = { kind: 'skip' };
        } else {
          const prefixLength = isIP(address) === 4 ? action.v4PrefixMaskLen : action.v6PrefixMaskLen;
          const maskedAddress = ipAddressWithoutPort(address, prefixLength);
          result = maskedAddress === undefined
            ? { kind: 'skip' }
            : { kind: 'append', entry: { key: 'masked_remote_address', value: maskedAddress } };
        }
        break;
      }
      case 'remote_address_match': {
        const address = downstreamRemote.address;
        if (address === undefined || isIP(address) === 0) {
          result = { kind: 'skip' };
          break;
        }
        const matched = action.ranges.some((range) => ipAddressMatchesPrefix(address, range));
        if (action.invertMatch ? matched : !matched) {
          result = { kind: 'skip' };
          break;
        }
        const formattedValue = formatHeaderMutationTemplate(action.descriptorValue, {
          request,
          requestHeaders: effectiveHeaders,
          dynamicMetadata,
          ...metadataContext,
          routeName: route?.name,
          downstreamRemote,
          target: 'request_headers',
        });
        const value = formattedValue.length > 0 ? formattedValue : action.defaultValue;
        result = value === undefined
          ? { kind: 'skip' }
          : { kind: 'append', entry: { key: action.descriptorKey, value } };
        break;
      }
    }
    if (result.kind === 'skip') return undefined;
    if (result.kind === 'append') entries.push(result.entry);
  }
  const hitsAddend = policy.hitsAddend;
  if (hitsAddend === undefined) return { entries, isNegativeHits: false };
  if (hitsAddend.kind === 'number') {
    return { entries, hitsAddend: hitsAddend.value, isNegativeHits: hitsAddend.isNegativeHits };
  }
  const formattedValue = formatHeaderMutationTemplate(hitsAddend.value, {
    request,
    requestHeaders: effectiveHeaders,
    dynamicMetadata,
    ...metadataContext,
    routeName: route?.name,
    downstreamRemote,
    target: 'request_headers',
  }).trim();
  if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(formattedValue)) return undefined;
  const parsedHitsAddend = Number(formattedValue);
  if (!Number.isFinite(parsedHitsAddend) || parsedHitsAddend < 0 || parsedHitsAddend > 1_000_000_000) return undefined;
  return {
    entries,
    hitsAddend: Math.trunc(parsedHitsAddend),
    isNegativeHits: hitsAddend.isNegativeHits,
  };
}

function populateLocalRateLimitRequestDescriptors(
  config: HttpLocalRateLimitConfig,
  request: ProxyHttpRequest,
  effectiveHeaders: IncomingHttpHeaders,
  route: HttpRoute | undefined,
  virtualHost: VirtualHost | undefined,
  weightedCluster: WeightedCluster | undefined,
  downstreamRemote: FormatterDownstreamAddress,
  dynamicMetadata: ReadonlyMap<string, Record<string, unknown>>,
  metadataContext: Pick<HeaderMutationFormatterContext, 'routeMetadata' | 'virtualHostMetadata' | 'listenerMetadata' | 'listenerFilterChainMetadata' | 'clusterMetadata'>,
  sourceClusterName: string,
): HttpLocalRateLimitRequestDescriptor[] {
  if (config.descriptors.length === 0) return [];
  let policies: HttpRateLimitPolicy[];
  if (config.rateLimits.length > 0) {
    policies = config.rateLimits;
  } else {
    const routePolicies = route?.rateLimits ?? [];
    const vhostPolicies = virtualHost?.rateLimits ?? [];
    policies = routePolicies.filter((policy) => policy.stage === config.stage && policy.disableKey === undefined);
    const includeVhostPolicies = route?.includeVhRateLimits === true || config.vhRateLimits === 'INCLUDE';
    if (includeVhostPolicies || (config.vhRateLimits === 'OVERRIDE' && routePolicies.length === 0)) {
      policies = [...policies, ...vhostPolicies.filter((policy) => policy.stage === config.stage && policy.disableKey === undefined)];
    }
  }
  const descriptors: HttpLocalRateLimitRequestDescriptor[] = [];
  for (const policy of policies) {
    if (config.rateLimits.length === 0 && policy.stage !== config.stage) continue;
    const descriptor = populateRateLimitDescriptor(
      policy,
      request,
      effectiveHeaders,
      route,
      weightedCluster,
      downstreamRemote,
      dynamicMetadata,
      metadataContext,
      sourceClusterName,
    );
    if (descriptor !== undefined) descriptors.push(descriptor);
  }
  return descriptors;
}

function endpointAuthorityHost(host: string): string {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

function nodeSocketPath(path: string): string {
  return path.startsWith('@') ? `\0${path.slice(1)}` : path;
}

function displayNetworkAddress(address: NetworkAddress): string {
  if (address.kind === 'pipe') return address.path.startsWith('\0') ? `@${address.path.slice(1)}` : address.path;
  return `${endpointAuthorityHost(address.host)}:${address.port}`;
}

function parseOriginalDestinationAddress(value: string): { host: string; port: number } | undefined {
  let host: string;
  let portText: string;
  if (value.startsWith('[')) {
    const closingBracket = value.indexOf(']');
    if (closingBracket < 0 || value[closingBracket + 1] !== ':') return undefined;
    host = value.slice(1, closingBracket);
    portText = value.slice(closingBracket + 2);
  } else {
    const separator = value.lastIndexOf(':');
    if (separator <= 0) return undefined;
    host = value.slice(0, separator);
    portText = value.slice(separator + 1);
  }
  if (isIP(host) === 0 || !/^\d+$/.test(portText)) return undefined;
  const port = Number(portText);
  if (!Number.isInteger(port) || port > 65_535) return undefined;
  return { host, port };
}

function metadataValueAtPath(value: unknown, path: readonly MetadataPathSegment[]): unknown {
  let current = value;
  for (const segment of path) {
    if (segment.kind === 'key') {
      if (current === null || typeof current !== 'object' || Array.isArray(current)
        || !Object.hasOwn(current, segment.key)) return undefined;
      current = (current as Record<string, unknown>)[segment.key];
    } else {
      if (!Array.isArray(current) || segment.index >= current.length) return undefined;
      current = current[segment.index];
    }
  }
  return current;
}

function dynamicMetadataString(
  dynamicMetadata: ReadonlyMap<string, Record<string, unknown>> | undefined,
  metadataKey: MetadataKey,
): string | undefined {
  const value = metadataValueAtPath(dynamicMetadata?.get(metadataKey.namespace), metadataKey.path);
  return typeof value === 'string' ? value : undefined;
}

function setDynamicMetadataString(
  dynamicMetadata: Map<string, Record<string, unknown>> | undefined,
  metadataKey: MetadataKey | undefined,
  value: string,
): void {
  if (dynamicMetadata === undefined || metadataKey === undefined || metadataKey.path[0]?.kind !== 'key') return;
  const assignAtPath = (
    current: unknown,
    path: readonly MetadataPathSegment[],
    position: number,
  ): unknown => {
    const segment = path[position];
    if (segment === undefined) return value;
    const isLast = position === path.length - 1;
    if (segment.kind === 'key') {
      const output = current !== null && typeof current === 'object' && !Array.isArray(current)
        ? { ...(current as Record<string, unknown>) }
        : {};
      if (isLast) output[segment.key] = value;
      else output[segment.key] = assignAtPath(output[segment.key], path, position + 1);
      return output;
    }
    const output = Array.isArray(current) ? [...current] : [];
    while (output.length <= segment.index) output.push(null);
    if (isLast) output[segment.index] = value;
    else output[segment.index] = assignAtPath(output[segment.index], path, position + 1);
    return output;
  };
  const currentNamespace = dynamicMetadata.get(metadataKey.namespace);
  const updatedNamespace = assignAtPath(currentNamespace, metadataKey.path, 0);
  if (updatedNamespace !== null && typeof updatedNamespace === 'object' && !Array.isArray(updatedNamespace)) {
    dynamicMetadata.set(metadataKey.namespace, updatedNamespace as Record<string, unknown>);
  }
}

function networkAddressIdentity(address: NetworkAddress): string {
  return address.kind === 'pipe'
    ? `pipe\0${address.path}`
    : `socket_address\0${address.host.toLowerCase()}\0${address.port}`;
}

function endpointAddressIdentity(endpoint: Endpoint): string {
  return `${networkAddressIdentity(endpoint)}\0${endpoint.hostname ?? ''}`;
}

function endpointDefaultAuthority(endpoint: Endpoint): string {
  if (endpoint.kind === 'pipe') return endpoint.hostname ?? 'localhost';
  return `${endpointAuthorityHost(endpoint.hostname ?? endpoint.host)}:${endpoint.port}`;
}

function endpointAuthorityUrl(endpoint: Endpoint, scheme: 'http' | 'https', port?: number): string {
  const authority = endpoint.kind === 'pipe'
    ? endpoint.hostname ?? 'localhost'
    : `${endpointAuthorityHost(endpoint.hostname ?? endpoint.host)}:${port ?? endpoint.port}`;
  return `${scheme}://${authority}`;
}

function endpointSocketOptions(endpoint: Endpoint, port = endpoint.kind === 'socket_address' ? endpoint.port : undefined):
  { path: string } | { host: string; port: number } {
  if (endpoint.kind === 'pipe') return { path: nodeSocketPath(endpoint.path) };
  return { host: endpoint.host, port: port ?? endpoint.port };
}

type DnsLookupFamily = NonNullable<Cluster['dnsLookupFamily']>;

function orderDnsAddresses(
  addresses: Array<{ address: string; family: number }>,
  family: DnsLookupFamily,
): Array<{ address: string; family: number }> {
  if (family === 'ALL') return addresses;
  const ipv4 = addresses.filter((entry) => entry.family === 4);
  const ipv6 = addresses.filter((entry) => entry.family === 6);
  if (family === 'V4_ONLY') return ipv4;
  if (family === 'V6_ONLY') return ipv6;
  if (family === 'V4_PREFERRED') return ipv4.length > 0 ? ipv4 : ipv6;
  return ipv6.length > 0 ? ipv6 : ipv4;
}

function lookupDnsHost(host: string, family: DnsLookupFamily): Promise<Array<{ address: string; family: number }>> {
  return new Promise((resolve, reject) => {
    dnsLookup(host, { all: true, family: 0, verbatim: true }, (error, addresses) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(orderDnsAddresses(addresses, family));
    });
  });
}

function createClusterDnsLookup(family: DnsLookupFamily): LookupFunction {
  return (host, options, callback) => {
    dnsLookup(host, { all: true, family: 0, verbatim: true }, (error, addresses) => {
      if (error) {
        callback(error, options.all ? [] : '', 0);
        return;
      }
      const ordered = orderDnsAddresses(addresses, family);
      const first = ordered[0];
      if (first === undefined) {
        const notFound = Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: 'ENOTFOUND' });
        callback(notFound, options.all ? [] : '', 0);
      } else if (options.all) {
        callback(null, ordered);
      } else {
        callback(null, first.address, first.family);
      }
    });
  };
}

function dnsEndpointIdentity(endpoint: Endpoint): string {
  return endpointAddressIdentity(endpoint);
}

function activeHealthEndpointIdentity(endpoint: Endpoint): string {
  return `${dnsEndpointIdentity(endpoint)}\u0000${endpoint.priority ?? 0}\u0000${JSON.stringify(endpoint.locality ?? {})}`;
}

function runtimeEndpointKeys(endpoints: Endpoint[]): string[] {
  const ordinals = new Map<string, number>();
  return endpoints.map((endpoint) => {
    const identity = activeHealthEndpointIdentity(endpoint);
    const ordinal = ordinals.get(identity) ?? 0;
    ordinals.set(identity, ordinal + 1);
    return `${identity}\u0000${ordinal}`;
  });
}

function endpointIsHealthyForSlowStart(status: EndpointHealthStatus): boolean {
  return status === 'UNKNOWN' || status === 'HEALTHY';
}

function encodeProxyProtocolV2HealthCheckHeader(): Buffer {
  return Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x20, 0x00, 0x00, 0x00]);
}

function createHealthPayloadMatcher(segments: Buffer[], maximumBytes = 0): { push: (chunk: Buffer) => boolean; matched: () => boolean } {
  const expected = segments.filter((segment) => segment.length > 0);
  let nextSegment = 0;
  let pending = Buffer.alloc(0);
  let bytesSeen = 0;
  return {
    push(chunk): boolean {
      if (nextSegment >= expected.length) return true;
      const allowed = maximumBytes === 0 ? chunk.length : Math.max(0, maximumBytes - bytesSeen);
      const accepted = chunk.subarray(0, allowed);
      bytesSeen += accepted.length;
      const data = Buffer.concat([pending, accepted]);
      let remainder = data;
      while (nextSegment < expected.length) {
        const segment = expected[nextSegment];
        const matchIndex = remainder.indexOf(segment);
        if (matchIndex < 0) break;
        remainder = remainder.subarray(matchIndex + segment.length);
        nextSegment += 1;
      }
      if (nextSegment < expected.length) {
        const overlap = Math.max(0, expected[nextSegment].length - 1);
        pending = overlap === 0 ? Buffer.alloc(0) : remainder.subarray(Math.max(0, remainder.length - overlap));
      } else {
        pending = Buffer.alloc(0);
      }
      return nextSegment >= expected.length;
    },
    matched: () => nextSegment >= expected.length,
  };
}

function healthCheckStatusMatches(status: number, ranges: ActiveHealthCheck['checker'] extends infer T
  ? T extends { kind: 'http'; expectedStatuses: infer R } ? R : never
  : never): boolean {
  if (ranges.length === 0) return status === 200;
  return ranges.some((range) => status >= range.start && status < range.end);
}

function encodeProtoVarint(value: number): Buffer {
  const parts: number[] = [];
  let current = BigInt(value);
  while (current > 0x7fn) {
    parts.push(Number((current & 0x7fn) | 0x80n));
    current >>= 7n;
  }
  parts.push(Number(current));
  return Buffer.from(parts);
}

function encodeGrpcHealthRequest(serviceName: string | undefined): Buffer {
  const service = serviceName === undefined || serviceName === '' ? Buffer.alloc(0) : Buffer.from(serviceName, 'utf8');
  const payload = service.length === 0
    ? Buffer.alloc(0)
    : Buffer.concat([Buffer.from([0x0a]), encodeProtoVarint(service.length), service]);
  const frame = Buffer.alloc(5);
  frame.writeUInt32BE(payload.length, 1);
  return Buffer.concat([frame, payload]);
}

function grpcHealthResponseIsServing(frame: Buffer): boolean {
  if (frame.length < 5 || frame[0] !== 0 || frame.readUInt32BE(1) !== frame.length - 5) return false;
  const payload = frame.subarray(5);
  let offset = 0;
  while (offset < payload.length) {
    let key = 0n;
    let shift = 0n;
    while (offset < payload.length) {
      const byte = payload[offset++];
      key |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) break;
      shift += 7n;
      if (shift > 63n) return false;
    }
    const fieldNumber = Number(key >> 3n);
    const wireType = Number(key & 7n);
    if (fieldNumber === 1 && wireType === 0) {
      let status = 0n;
      shift = 0n;
      while (offset < payload.length) {
        const byte = payload[offset++];
        status |= BigInt(byte & 0x7f) << shift;
        if ((byte & 0x80) === 0) return status === 1n;
        shift += 7n;
        if (shift > 63n) return false;
      }
      return false;
    }
    if (wireType === 0) {
      while (offset < payload.length && (payload[offset++] & 0x80) !== 0) {}
    } else if (wireType === 1) {
      offset += 8;
    } else if (wireType === 2) {
      let length = 0n;
      shift = 0n;
      while (offset < payload.length) {
        const byte = payload[offset++];
        length |= BigInt(byte & 0x7f) << shift;
        if ((byte & 0x80) === 0) break;
        shift += 7n;
        if (shift > 63n) return false;
      }
      offset += Number(length);
    } else if (wireType === 5) {
      offset += 4;
    } else {
      return false;
    }
    if (offset > payload.length) return false;
  }
  return false;
}

function normalizeHttp2Headers(headers: IncomingHttpHeaders): IncomingHttpHeaders {
  const normalized: IncomingHttpHeaders = {};
  for (const [name, value] of Object.entries(headers)) {
    if (name.startsWith(':') || value === undefined) continue;
    if (typeof value === 'number' || typeof value === 'boolean') normalized[name] = String(value);
    else normalized[name] = value;
  }
  return normalized;
}

function http2UpstreamRequestHeaders(
  cluster: Cluster,
  endpoint: Endpoint,
  method: string,
  path: string,
  headers: IncomingHttpHeaders,
  protocol?: string,
  matchUpstreamScheme = false,
): IncomingHttpHeaders {
  const authority = firstHeaderValue(headers, 'host')
    ?? endpointDefaultAuthority(endpoint);
  const classicConnect = method === 'CONNECT' && protocol === undefined;
  const output: IncomingHttpHeaders = classicConnect
    ? { ':method': 'CONNECT', ':authority': authority }
    : {
      ':method': method,
      ':path': path || '/',
      ':scheme': matchUpstreamScheme
        ? cluster.upstreamTls === undefined ? 'http' : 'https'
        : firstHeaderValue(headers, ':scheme') ?? (cluster.upstreamTls === undefined ? 'http' : 'https'),
      ':authority': authority,
      ...(protocol === undefined ? {} : { ':protocol': protocol }),
    };
  for (const [name, value] of Object.entries(headers)) {
    const normalizedName = name.toLowerCase();
    if (value === undefined || normalizedName.startsWith(':') || normalizedName === 'host' || hopByHopHeaders.has(normalizedName)) continue;
    output[normalizedName] = value;
  }
  if (isGrpcRequest(headers)) output.te = 'trailers';
  return output;
}

type EndpointSelectionMetric = 'request' | 'connection';

interface EdfSchedulerEntry {
  deadline: number;
  order: number;
  endpointIndex: number;
}

interface EdfScheduler {
  currentTime: number;
  nextOrder: number;
  heap: EdfSchedulerEntry[];
}

interface UdpProxySession {
  key: string;
  remoteAddress: string;
  remotePort: number;
  family: string;
  upstreamSockets: Map<string, UdpUpstreamSocket>;
  clusterName?: string;
  selectedEndpoint?: { runtime: ClusterRuntime; endpointIndex: number; endpoint: NetworkAddress };
  lastActivityAt: number;
  idleTimer?: NodeJS.Timeout;
}

interface UdpUpstreamSocket {
  socket: DgramSocket;
  runtimeName: string;
  ready: boolean;
  queuedDatagrams: Buffer[];
  released: boolean;
  release: () => void;
}

function udpMatcherInputValue(input: UdpMatcherInput, context: UdpMatcherContext): string | undefined {
  if (typeof input !== 'string') {
    if (input.kind === 'filter_state') {
      return context.filterState.get(input.field === undefined ? input.key : `${input.key}.${input.field}`);
    }
    let value = context.dynamicMetadata.get(input.filter);
    for (const segment of input.path) {
      if (typeof segment === 'string' || segment.kind === 'key') {
        const key = typeof segment === 'string' ? segment : segment.key;
        if (value instanceof Map) value = value.get(key);
        else if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
          value = (value as Record<string, unknown>)[key];
        } else return undefined;
      } else if (Array.isArray(value) && segment.index < value.length) {
        value = value[segment.index];
      } else {
        return undefined;
      }
    }
    if (typeof value === 'string') return value;
    if (typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) return String(value);
    return undefined;
  }
  switch (input) {
    case 'source_ip':
    case 'direct_source_ip':
      return context.sourceIp;
    case 'source_port':
      return String(context.sourcePort);
    case 'destination_ip':
      return context.destinationIp;
    case 'destination_port':
      return String(context.destinationPort);
    case 'source_type':
      return context.sourceType;
    case 'transport_protocol':
      return context.transportProtocol;
    case 'application_protocol':
      return context.applicationProtocol;
    case 'server_name':
      return context.serverName;
    case 'network_namespace':
      return context.networkNamespace;
  }
}

function udpMatcherPredicateMatches(predicate: UdpMatcherPredicate, context: UdpMatcherContext): boolean {
  if (predicate.kind === 'or') return predicate.predicates.some((entry) => udpMatcherPredicateMatches(entry, context));
  if (predicate.kind === 'and') return predicate.predicates.every((entry) => udpMatcherPredicateMatches(entry, context));
  if (predicate.kind === 'not') return !udpMatcherPredicateMatches(predicate.predicate, context);
  if (predicate.kind !== 'single') return false;
  const value = udpMatcherInputValue(predicate.input, context);
  return value !== undefined && stringMatcherMatches(predicate.matcher, value);
}

function evaluateUdpMatcher(matcher: UdpMatcher, context: UdpMatcherContext): string | undefined {
  const evaluateOnMatch = (onMatch: UdpMatcherOnMatch | undefined): string | undefined => {
    if (onMatch === undefined) return undefined;
    const selectedCluster = onMatch.kind === 'route'
      ? onMatch.cluster
      : evaluateUdpMatcher(onMatch.matcher, context);
    return onMatch.keepMatching ? undefined : selectedCluster;
  };

  if (matcher.kind === 'list') {
    for (const entry of matcher.matchers) {
      if (!udpMatcherPredicateMatches(entry.predicate, context)) continue;
      const selectedCluster = evaluateOnMatch(entry.onMatch);
      if (selectedCluster !== undefined) return selectedCluster;
    }
    return evaluateOnMatch(matcher.onNoMatch);
  }

  const value = udpMatcherInputValue(matcher.input, context);
  if (value !== undefined) {
    let selected = matcher.matches.get(value);
    if (selected === undefined && matcher.matchType === 'prefix') {
      let longestPrefixLength = -1;
      for (const [prefix, onMatch] of matcher.matches) {
        if (!value.startsWith(prefix)) continue;
        if (prefix.length > longestPrefixLength) {
          longestPrefixLength = prefix.length;
          selected = onMatch;
        }
      }
    }
    const selectedCluster = evaluateOnMatch(selected);
    if (selectedCluster !== undefined) return selectedCluster;
  }
  return evaluateOnMatch(matcher.onNoMatch);
}

interface RunningListener {
  name: string;
  udpStatPrefix?: string;
  server: HttpServer | TcpServer | DgramSocket;
  sockets: Set<Socket>;
  udpSessions: Map<string, UdpProxySession>;
  http1ParserServers: Set<HttpServer>;
  tlsServers: Map<ProxyFilterChain, TlsServer[]>;
  tlsCertificateMetadata: Map<ProxyFilterChain, DownstreamTlsCertificateMetadata[]>;
  http2Sessions: Map<ServerHttp2Session, HttpListener>;
  http2DrainTimers: Map<ServerHttp2Session, () => void>;
  http2ConnectionDurationTimers: Map<ServerHttp2Session, () => void>;
  http2ConnectionIdleTimers: Map<ServerHttp2Session, () => void>;
  http2DrainStarted: WeakSet<object>;
}

interface Http1ConnectionState {
  safeDrain: boolean;
  expired: boolean;
  closeAfterResponse: boolean;
  responses: Set<ServerResponse>;
  activeRequests: number;
  idleDrainStarted: boolean;
  cancelDurationTimer?: () => void;
  cancelDrainTimer?: () => void;
  cancelIdleTimer?: () => void;
  cancelIdleDrainTimer?: () => void;
}

interface DownstreamTlsCertificateMetadata {
  available: boolean;
  keyType?: string;
  curve?: string;
  serverNames: string[];
}

interface DownstreamTlsOptions {
  certificateOptions: TlsOptions[];
  certificateMetadata: DownstreamTlsCertificateMetadata[];
  sessionTicketKeys?: Buffer[];
}

export interface BoundListener {
  name: string;
  address: string;
  port?: number;
}

function runningListenerAddress(listener: RunningListener | undefined): BoundListener | undefined {
  if (listener === undefined) return undefined;
  let address: ReturnType<RunningListener['server']['address']>;
  try {
    address = listener.server.address();
  } catch {
    return undefined;
  }
  if (address === null) return undefined;
  if (typeof address === 'string') {
    return { name: listener.name, address: address.startsWith('\0') ? `@${address.slice(1)}` : address };
  }
  return { name: listener.name, address: address.address, port: address.port };
}

function formatAdminDuration(milliseconds: number): string {
  const totalNanoseconds = Math.max(0, Math.floor(milliseconds * 1_000_000));
  const seconds = Math.floor(totalNanoseconds / 1_000_000_000);
  const nanoseconds = totalNanoseconds % 1_000_000_000;
  if (nanoseconds === 0) return `${seconds}s`;
  const fraction = String(nanoseconds).padStart(9, '0').replace(/0+$/, '');
  return `${seconds}.${fraction}s`;
}

function prometheusCounterName(name: string): string {
  const normalized = `envoy_${name.replace(/[^a-zA-Z0-9_:]/g, '_')}`;
  return normalized.endsWith('_total') ? normalized : `${normalized}_total`;
}

function prometheusGaugeName(name: string): string {
  return `envoy_${name.replace(/[^a-zA-Z0-9_:]/g, '_')}`;
}

function cloneConfigValue<T>(value: T): T {
  if (Buffer.isBuffer(value)) return Buffer.from(value) as T;
  if (Array.isArray(value)) return value.map((entry) => cloneConfigValue(entry)) as T;
  if (value instanceof Map) {
    return new Map([...value].map(([key, entry]) => [cloneConfigValue(key), cloneConfigValue(entry)])) as T;
  }
  if (typeof value === 'object' && value !== null) {
    const copy: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) copy[key] = cloneConfigValue(entry);
    return copy as T;
  }
  return value;
}

function listenerUpdateShape(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(listenerUpdateShape);
  if (typeof value !== 'object' || value === null) return value;
  const objectValue = value as Record<string, unknown>;
  const shape: Record<string, unknown> = {};
  const dynamicRouteFields = new Set([
    'virtualHosts',
    'ignorePortInHostMatching',
    'ignorePathParametersInPathMatching',
    'vhostHeader',
    'validateClusters',
    'vhdsRouteConfigurationName',
    'vhdsInitialFetchTimeoutMs',
    'corsConfig',
    'csrfPerRouteConfig',
    'faultPerRouteConfig',
    'bufferPerRouteConfig',
    'bodySizeLimitPerRouteConfig',
    'localRateLimitPerRouteConfig',
    'rbacPerRouteConfig',
    'compressorPerRouteConfig',
    'headerMutationPerRouteConfig',
  ]);
  for (const [key, entry] of Object.entries(objectValue)) {
    if (objectValue.mode === 'http' && key === 'scopedRoutes') {
      shape[key] = scopedRoutesUpdateShape(entry);
      continue;
    }
    if (objectValue.mode === 'http'
      && (key === 'virtualHosts'
        || key === 'internalOnlyHeaders'
        || (objectValue.rdsResourceName !== undefined && dynamicRouteFields.has(key)))) continue;
    shape[key] = listenerUpdateShape(entry);
  }
  return shape;
}

function scopedRoutesUpdateShape(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(scopedRoutesUpdateShape);
  if (typeof value !== 'object' || value === null) return value;
  const shape: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (key === 'routeConfiguration') continue;
    if (key === 'scopes' && (value as Record<string, unknown>).dynamic === true) continue;
    shape[key] = scopedRoutesUpdateShape(entry);
  }
  return shape;
}

function validateConfigUpdate(current: ProxyConfig, next: ProxyConfig, allowListenerChanges = false): void {
  if (!Array.isArray(next?.listeners) || (!allowListenerChanges && next.listeners.length === 0) || !Array.isArray(next.clusters)) {
    throw new ConfigurationError('configuration updates require a normalized proxy configuration');
  }
  if (next.xdsAds?.apiType !== 'DELTA_GRPC' && next.listeners.some((listener) => listener.mode === 'http'
    && [listener, ...listenerFilterChains(listener), ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])]
      .some((chain) => chain.mode === 'http' && chain.scopedRoutes?.srdsResourcesLocator !== undefined))) {
    throw new ConfigurationError('scoped_rds.srds_resources_locator requires ads_config.api_type DELTA_GRPC');
  }
  const currentListeners = new Map(current.listeners.map((listener) => [listener.name, listener]));
  const nextListeners = new Map(next.listeners.map((listener) => [listener.name, listener]));
  if (currentListeners.size !== current.listeners.length || nextListeners.size !== next.listeners.length) {
    throw new ConfigurationError('configuration updates require unique listener names');
  }
  if (!allowListenerChanges && currentListeners.size !== nextListeners.size) {
    throw new ConfigurationError('configuration updates must preserve the configured listeners');
  }
  if (!allowListenerChanges) {
    for (const [name, currentListener] of currentListeners) {
      const nextListener = nextListeners.get(name);
      if (nextListener === undefined) {
        throw new ConfigurationError(`configuration updates must preserve listener ${name}`);
      }
      if (!isDeepStrictEqual(listenerUpdateShape(currentListener), listenerUpdateShape(nextListener))) {
        throw new ConfigurationError(`listener ${name} changes transport or filter-chain settings that cannot be updated while serving traffic`);
      }
    }
  }
  const clusterNames = new Set(next.clusters.map((cluster) => cluster.name));
  if (clusterNames.size !== next.clusters.length) {
    throw new ConfigurationError('configuration updates require unique cluster names');
  }
  for (const cluster of next.clusters) {
    validateEndpointHealthCheckCompatibility(cluster.endpoints, cluster.healthChecks, `clusters[${cluster.name}]`);
  }
  validateClusterReferences(next.clusters, next.xdsAds?.cdsInitialFetchTimeoutMs !== undefined, next.localClusterName);
  validateUdpProxyClusters(next.clusters, next.listeners, next.xdsAds?.cdsInitialFetchTimeoutMs !== undefined);
  if (next.lrsConfig !== undefined) {
    const lrsCluster = next.clusters.find((cluster) => cluster.name === next.lrsConfig!.clusterName);
    if (lrsCluster === undefined) {
      throw new ConfigurationError(`bootstrap.cluster_manager.load_stats_config references unknown cluster ${next.lrsConfig.clusterName}`);
    }
    if (lrsCluster.edsResourceName !== undefined) {
      throw new ConfigurationError('bootstrap.cluster_manager.load_stats_config must use a static cluster');
    }
    if (lrsCluster.upstreamProtocol !== 'HTTP2') {
      throw new ConfigurationError('bootstrap.cluster_manager.load_stats_config cluster must use HTTP/2');
    }
  }
}

const hopByHopHeaders = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

const routerControlHeaders = [
  'x-envoy-retry-on',
  'x-envoy-retry-grpc-on',
  'x-envoy-max-retries',
  'x-envoy-retriable-status-codes',
  'x-envoy-retriable-header-names',
  'x-envoy-hedge-on-per-try-timeout',
  'x-envoy-upstream-rq-timeout-ms',
  'x-envoy-upstream-rq-per-try-timeout-ms',
];

const httpRetryOnTokens = new Set([
  '5xx',
  'gateway-error',
  'connect-failure',
  'envoy-ratelimited',
  'retriable-4xx',
  'refused-stream',
  'retriable-status-codes',
  'retriable-headers',
  'reset',
  'reset-before-request',
]);

const strictRetryOnTokens = new Set([...httpRetryOnTokens, 'http3-post-connect-failure']);
const grpcRetryOnTokens = new Set(['cancelled', 'deadline-exceeded', 'resource-exhausted', 'unavailable', 'internal']);

function edfEntryComesBefore(left: EdfSchedulerEntry, right: EdfSchedulerEntry): boolean {
  return left.deadline < right.deadline || (left.deadline === right.deadline && left.order < right.order);
}

function createWeightedEdfScheduler(
  items: Array<{ index: number; weight: number }>,
  seed: number,
  nextOrder: number,
): EdfScheduler {
  const picks = seed % 429_496_729;
  const weights = items.map((item) => item.weight + 1e-13);
  const weightTotal = weights.reduce((total, weight) => total + weight, 0);
  const targetPickTime = picks / weightTotal;
  const weightsByIndex = new Map(items.map((item) => [item.index, item.weight]));
  let picksSoFar = 0;
  let currentTime = 0;
  const heap = items.map((item, schedulerIndex) => {
    let floorPicks = Math.floor((weights[schedulerIndex] * picks) / weightTotal);
    if (floorPicks > 0 && floorPicks / weights[schedulerIndex] >= targetPickTime) floorPicks -= 1;
    const pickTime = floorPicks / weights[schedulerIndex];
    currentTime = Math.max(currentTime, pickTime);
    picksSoFar += floorPicks;
    return {
      deadline: (floorPicks + 1) / weights[schedulerIndex],
      order: item.index,
      endpointIndex: item.index,
    };
  });
  for (let index = Math.floor(heap.length / 2) - 1; index >= 0; index -= 1) {
    siftEdfDown(heap, index);
  }
  const scheduler = { currentTime, nextOrder, heap };
  while (picksSoFar < picks) {
    const selected = popEdfEntry(scheduler);
    if (selected === undefined) break;
    scheduler.currentTime = Math.max(scheduler.currentTime, selected.deadline);
    const weight = weightsByIndex.get(selected.endpointIndex);
    if (weight === undefined) break;
    pushEdfEntry(scheduler, {
      deadline: scheduler.currentTime + 1 / weight,
      order: scheduler.nextOrder,
      endpointIndex: selected.endpointIndex,
    });
    scheduler.nextOrder += 1;
    picksSoFar += 1;
  }
  return scheduler;
}

function pushEdfEntry(scheduler: EdfScheduler, entry: EdfSchedulerEntry): void {
  const heap = scheduler.heap;
  heap.push(entry);
  let index = heap.length - 1;
  while (index > 0) {
    const parent = Math.floor((index - 1) / 2);
    if (edfEntryComesBefore(heap[parent], heap[index])) break;
    [heap[parent], heap[index]] = [heap[index], heap[parent]];
    index = parent;
  }
}

function popEdfEntry(scheduler: EdfScheduler): EdfSchedulerEntry | undefined {
  const heap = scheduler.heap;
  if (heap.length === 0) return undefined;
  const first = heap[0];
  const last = heap.pop();
  if (heap.length > 0 && last !== undefined) {
    heap[0] = last;
    siftEdfDown(heap, 0);
  }
  return first;
}

function siftEdfDown(heap: EdfSchedulerEntry[], startIndex: number): void {
  let index = startIndex;
  while (true) {
    const left = index * 2 + 1;
    const right = left + 1;
    let earliest = index;
    if (left < heap.length && edfEntryComesBefore(heap[left], heap[earliest])) earliest = left;
    if (right < heap.length && edfEntryComesBefore(heap[right], heap[earliest])) earliest = right;
    if (earliest === index) return;
    [heap[index], heap[earliest]] = [heap[earliest], heap[index]];
    index = earliest;
  }
}

function authorityHeader(headers: IncomingHttpHeaders): string {
  const authority = headers[':authority'];
  const host = typeof authority === 'string' ? authority : headers.host;
  return typeof host === 'string' ? host : '';
}

function csrfHostAndPort(absoluteUrl: string): string {
  if (absoluteUrl === '') return '';
  try {
    const parsed = new URL(absoluteUrl);
    const authority = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(absoluteUrl)?.[1];
    if (authority === undefined || parsed.hostname === '') return absoluteUrl;
    const userInfoEnd = authority.lastIndexOf('@');
    return authority.slice(userInfoEnd + 1);
  } catch {
    return absoluteUrl;
  }
}

function csrfSourceOrigin(headers: IncomingHttpHeaders): string {
  const origin = firstHeaderValue(headers, 'origin') ?? '';
  if (origin === 'null') return '';
  const parsedOrigin = csrfHostAndPort(origin);
  if (parsedOrigin !== '') return parsedOrigin;
  return csrfHostAndPort(firstHeaderValue(headers, 'referer') ?? '');
}

function csrfTargetOrigin(request: ProxyHttpRequest, headers: IncomingHttpHeaders): string {
  const host = authorityHeader(headers);
  if (host === '') return '';
  const scheme = firstHeaderValue(headers, ':scheme') ?? requestScheme(request, headers);
  return csrfHostAndPort(`${scheme}://${host}`);
}

function csrfOriginIsValid(config: HttpCsrfConfig, sourceOrigin: string, targetOrigin: string): boolean {
  return sourceOrigin === targetOrigin
    || config.additionalOrigins.some((matcher) => stringMatcherMatches(matcher, sourceOrigin));
}

function firstHeaderValue(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

function grpcStatusIs5xx(status: string | undefined): boolean {
  if (status === undefined || !/^\d+$/.test(status)) return true;
  return [2, 4, 13, 14, 15].includes(Number(status));
}

function corsPoliciesForRoute(
  listener: HttpListener,
  virtualHost: VirtualHost,
  route: HttpRoute,
  weightedCluster?: WeightedCluster,
): CorsPolicy[] {
  const typedConfigs = [
    weightedCluster?.corsConfig,
    route.corsConfig,
    virtualHost.corsConfig,
    listener.corsConfig,
  ].filter((config): config is CorsPerFilterConfig => config !== undefined);
  if (typedConfigs.length > 0) {
    if (typedConfigs.find((config) => config.disabled !== undefined)?.disabled === true) return [];
    const typedPolicies = typedConfigs.flatMap((config) => config.policy === undefined ? [] : [config.policy]);
    if (typedPolicies.length > 0) return typedPolicies;
  }
  return [route.legacyCorsPolicy, virtualHost.legacyCorsPolicy]
    .filter((policy): policy is CorsPolicy => policy !== undefined);
}

function corsFractionIncludes(fraction: number): boolean {
  if (fraction <= 0) return false;
  if (fraction >= 1_000_000) return true;
  return Math.random() * 1_000_000 < fraction;
}

function faultPercentageWithHeader(
  headers: IncomingHttpHeaders,
  headerName: string,
  configured: HttpFaultFraction,
): number {
  const rawValue = firstHeaderValue(headers, headerName);
  if (rawValue === undefined || !/^\d+$/.test(rawValue)) return configured.fractionPerMillion;
  const numerator = Number(rawValue);
  if (!Number.isSafeInteger(numerator)) return configured.fractionPerMillion;
  return Math.floor(Math.min(numerator, configured.numerator) * 1_000_000 / configured.denominator);
}

function faultHeaderInteger(headers: IncomingHttpHeaders, name: string): number | undefined {
  const value = firstHeaderValue(headers, name);
  if (value === undefined || !/^\d+$/.test(value)) return undefined;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) return undefined;
  return parsed;
}

function waitForHttpFaultDelay(request: ProxyHttpRequest, durationMs: number): Promise<boolean> {
  if (request.aborted) return Promise.resolve(false);
  const start = performance.now();
  return new Promise((resolve) => {
    let timer: NodeJS.Timeout | undefined;
    let settled = false;
    const finish = (elapsed: boolean): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      request.removeListener('aborted', onAborted);
      resolve(elapsed);
    };
    const onAborted = (): void => finish(false);
    const schedule = (): void => {
      const remaining = durationMs - (performance.now() - start);
      if (remaining <= 0) {
        finish(true);
        return;
      }
      timer = setTimeout(schedule, Math.min(remaining, 2_147_483_647));
    };
    request.once('aborted', onAborted);
    schedule();
  });
}

function releaseHttpFaultWhenResponseEnds(response: Writable, context: CorsRequestContext | undefined): void {
  if (context?.releaseFault === undefined || context.faultReleaseHookAttached === true) return;
  context.faultReleaseHookAttached = true;
  response.once('finish', context.releaseFault);
  response.once('close', context.releaseFault);
}

function stringMatcherMatches(matcher: CorsOriginMatcher, value: string): boolean {
  if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, value);
  const actual = matcher.ignoreCase ? value.toLowerCase() : value;
  const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
  return stringMatches(matcher.kind, actual, expected);
}

function corsOriginAllowed(policies: CorsPolicy[], origin: string): boolean {
  const allowOrigins = policies.find((policy) => policy.allowOrigins.length > 0)?.allowOrigins ?? [];
  return allowOrigins.some((matcher) => stringMatcherMatches(matcher, '*') || stringMatcherMatches(matcher, origin));
}

function corsStringField(policies: CorsPolicy[], field: 'allowMethods' | 'allowHeaders' | 'exposeHeaders' | 'maxAge'): string | undefined {
  return policies.find((policy) => {
    const value = policy[field];
    return value !== undefined && value.length > 0;
  })?.[field];
}

function corsBooleanField(
  policies: CorsPolicy[],
  field: 'allowCredentials' | 'allowPrivateNetworkAccess' | 'forwardNotMatchingPreflights',
): boolean | undefined {
  return policies.find((policy) => policy[field] !== undefined)?.[field];
}

function corsPreflightHeaders(
  context: CorsRequestContext,
  requestHeaders: IncomingHttpHeaders,
): IncomingHttpHeaders {
  const headers: IncomingHttpHeaders = {};
  if (context.originAllowed) headers['access-control-allow-origin'] = context.origin;
  if (corsBooleanField(context.policies, 'allowCredentials') === true) {
    headers['access-control-allow-credentials'] = 'true';
  }
  const allowMethods = corsStringField(context.policies, 'allowMethods');
  if (allowMethods !== undefined) {
    headers['access-control-allow-methods'] = allowMethods === '*'
      ? firstHeaderValue(requestHeaders, 'access-control-request-method') ?? ''
      : allowMethods;
  }
  const allowHeaders = corsStringField(context.policies, 'allowHeaders');
  if (allowHeaders !== undefined) {
    headers['access-control-allow-headers'] = allowHeaders === '*'
      ? firstHeaderValue(requestHeaders, 'access-control-request-headers') ?? ''
      : allowHeaders;
  }
  const maxAge = corsStringField(context.policies, 'maxAge');
  if (maxAge !== undefined) headers['access-control-max-age'] = maxAge;
  if (corsBooleanField(context.policies, 'allowPrivateNetworkAccess') === true
    && firstHeaderValue(requestHeaders, 'access-control-request-private-network') === 'true') {
    headers['access-control-allow-private-network'] = 'true';
  }
  return headers;
}

function decodeCorsRequest(
  listener: HttpListener,
  virtualHost: VirtualHost,
  route: HttpRoute,
  weightedCluster: WeightedCluster | undefined,
  runtimeLayers: ProxyConfig['runtimeLayers'],
  request: ProxyHttpRequest,
  requestHeaders: IncomingHttpHeaders,
  recordOrigin: (allowed: boolean) => void,
): CorsDecodeResult {
  const policies = corsPoliciesForRoute(listener, virtualHost, route, weightedCluster);
  if (policies.length === 0) return {};
  const selectedPolicy = policies[0];
  const filterEnabledFraction = selectedPolicy.filterEnabledRuntimeKey === undefined
    ? selectedPolicy.filterEnabledFraction ?? 1_000_000
    : runtimeFractionPerMillion(
      runtimeLayers ?? [],
      selectedPolicy.filterEnabledRuntimeKey,
      selectedPolicy.filterEnabledFraction ?? 1_000_000,
    );
  const shadowEnabledFraction = selectedPolicy.shadowEnabledRuntimeKey === undefined
    ? selectedPolicy.shadowEnabledFraction ?? 0
    : runtimeFractionPerMillion(
      runtimeLayers ?? [],
      selectedPolicy.shadowEnabledRuntimeKey,
      selectedPolicy.shadowEnabledFraction ?? 0,
    );
  const enabled = corsFractionIncludes(filterEnabledFraction);
  const shadowEnabled = !enabled && corsFractionIncludes(shadowEnabledFraction);
  if (!enabled && !shadowEnabled) return {};

  const origin = firstHeaderValue(requestHeaders, 'origin');
  if (origin === undefined || origin.length === 0) return {};
  const originAllowed = corsOriginAllowed(policies, origin);
  recordOrigin(originAllowed);
  if (shadowEnabled) return {};

  const context: CorsRequestContext = { origin, originAllowed, policies };
  const requestedMethod = firstHeaderValue(requestHeaders, 'access-control-request-method');
  if (request.method !== 'OPTIONS' || requestedMethod === undefined || requestedMethod.length === 0) {
    return { context };
  }
  const forwardNotMatching = corsBooleanField(policies, 'forwardNotMatchingPreflights') ?? true;
  if (!originAllowed && forwardNotMatching) return { context };
  return { context, preflightResponseHeaders: corsPreflightHeaders(context, requestHeaders) };
}

function applyCorsResponseHeaders(
  headers: IncomingHttpHeaders,
  context: CorsRequestContext | undefined,
): IncomingHttpHeaders {
  if (context === undefined || context.origin === undefined || !context.originAllowed) return headers;
  const output = { ...headers, 'access-control-allow-origin': context.origin };
  if (corsBooleanField(context.policies, 'allowCredentials') === true) {
    output['access-control-allow-credentials'] = 'true';
  }
  const exposeHeaders = corsStringField(context.policies, 'exposeHeaders');
  if (exposeHeaders !== undefined) output['access-control-expose-headers'] = exposeHeaders;
  return output;
}

function appendGeneratedHashCookies(
  headers: IncomingHttpHeaders,
  context: CorsRequestContext | undefined,
): IncomingHttpHeaders {
  if (context === undefined || context.hashCookiesApplied === true || context.generatedHashCookies?.length === 0) {
    return headers;
  }
  const cookies = context.generatedHashCookies;
  if (cookies === undefined) return headers;
  context.hashCookiesApplied = true;
  const existing = headers['set-cookie'];
  return {
    ...headers,
    'set-cookie': [
      ...(existing === undefined ? [] : Array.isArray(existing) ? existing : [existing]),
      ...cookies,
    ],
  };
}

function appendHttpResponseHeader(headers: IncomingHttpHeaders, name: string, value: string): IncomingHttpHeaders {
  const existing = headers[name];
  return {
    ...headers,
    [name]: existing === undefined ? value : Array.isArray(existing) ? [...existing, value] : [existing, value],
  };
}

function applyRouterAttemptHeaders(
  headers: IncomingHttpHeaders,
  virtualHost: VirtualHost,
  attemptCount: number,
  isTimeoutRetry = false,
): IncomingHttpHeaders {
  let output = headers;
  if (virtualHost.includeRequestAttemptCount) {
    output = { ...output, 'x-envoy-attempt-count': String(attemptCount) };
  }
  if (attemptCount > 1 && virtualHost.includeIsTimeoutRetryHeader) {
    output = { ...output, 'x-envoy-is-timeout-retry': isTimeoutRetry ? 'true' : 'false' };
  }
  return output;
}

function applyHttpFilterResponseHeaders(
  listener: HttpListener,
  headers: IncomingHttpHeaders,
  corsContext: CorsRequestContext | undefined,
  responseCode?: number,
  rawResponseHeaders?: IncomingHttpHeaders,
  bodyLength?: number,
  responseIsUpgrade = false,
  responseBody?: Uint8Array,
): IncomingHttpHeaders {
  if (responseCode !== undefined && corsContext !== undefined) corsContext.responseCode = responseCode;
  if (responseCode !== undefined && corsContext?.recordHealthCheckResponse !== undefined
    && corsContext.healthCheckResponseRecorded !== true) {
    corsContext.healthCheckResponseRecorded = true;
    corsContext.recordHealthCheckResponse(responseCode, headers);
  }
  const formatterResponseCode = responseCode ?? corsContext?.responseCode;
  let output = headers;
  if (corsContext?.includeAttemptCountInResponse === true && (corsContext.attemptCount ?? 0) > 0) {
    output = { ...output, 'x-envoy-attempt-count': String(corsContext.attemptCount) };
  }
  const filters = corsContext?.httpFilters ?? listener.httpFilters;
  if (filters === undefined) {
    return appendGeneratedHashCookies(applyCorsResponseHeaders(output, corsContext), corsContext);
  }
  if (corsContext !== undefined) {
    corsContext.responseBodyTransforms = [];
  }
  const reachedFilters = filters.slice(0, corsContext?.responseFilterCount ?? filters.length);
  for (const filter of [...reachedFilters].reverse()) {
    if (filter.kind === 'cors' && filter.enabled) {
      output = applyCorsResponseHeaders(output, corsContext);
    } else if (filter.kind === 'fault' && filter.enabled && corsContext !== undefined) {
      const rateKbps = corsContext.faultResponseRateLimits?.get(filter);
      if (rateKbps !== undefined && rateKbps > 0) {
        corsContext.responseBodyTransforms?.push({ kind: 'fault_rate_limit', rateKbps });
      }
    } else if (filter.kind === 'local_rate_limit') {
      const config = filter.config;
      const bucketContext = corsContext?.localRateLimitBucketContexts?.get(filter);
      if (config.enableXRateLimitHeaders && bucketContext !== undefined) {
        const bucketValues = localRateLimitBucketValues(bucketContext);
        output = appendHttpResponseHeader(output, 'x-ratelimit-limit', String(bucketValues.limit));
        output = appendHttpResponseHeader(output, 'x-ratelimit-remaining', String(bucketValues.remaining));
        output = appendHttpResponseHeader(output, 'x-ratelimit-reset', String(bucketValues.resetSeconds));
      }
      if (filter === corsContext?.localRateLimitResponseFilter) {
        output = applyHeaderMutations(output, [{
          requestAdditions: [],
          requestRemovals: [],
          responseAdditions: config.responseHeadersToAdd,
          responseRemovals: [],
        }], 'response', {
          request: corsContext.request,
          requestHeaders: corsContext.requestHeaders,
          responseHeaders: output,
          routeName: corsContext.routeName,
          responseCode: formatterResponseCode,
          downstreamRemote: corsContext.downstreamRemote,
          target: 'response_headers',
        });
        if (config.enableRetryAfterHeader && config.status === 429
          && corsContext.localRateLimitRetryAfterSeconds !== undefined
          && firstHeaderValue(output, 'retry-after') === undefined) {
          output = { ...output, 'retry-after': String(corsContext.localRateLimitRetryAfterSeconds) };
        }
      }
    } else if (filter.kind === 'compressor' && filter.enabled && corsContext?.compressorEnabled !== false) {
      const config = corsContext?.compressorConfig ?? filter.config;
      const compressionEnabled = (corsContext?.compressorEnabled ?? config.responseEnabled) && config.responseEnabled;
      if (!compressionEnabled) continue;
      const contentEncoding = firstHeaderValue(output, 'content-encoding');
      const contentType = firstHeaderValue(output, 'content-type');
      const normalizedContentType = contentType?.split(';', 1)[0].trim();
      const contentTypeAllowed = normalizedContentType === undefined
        || config.contentTypes.some((matcher) => stringMatcherMatches(matcher, normalizedContentType));
      const cacheControl = (firstHeaderValue(output, 'cache-control') ?? '').split(',').map((item) => item.trim().toLowerCase());
      const hasNoTransform = cacheControl.some((directive) => directive.split('=', 1)[0].trim() === 'no-transform');
      const etag = firstHeaderValue(output, 'etag');
      const etagAllowed = config.weakenEtagOnCompress || !config.disableOnEtagHeader || etag === undefined;
      const statusAllowed = formatterResponseCode === undefined || !config.uncompressibleResponseCodes.includes(formatterResponseCode);
      const transferEncoding = firstHeaderValue(rawResponseHeaders ?? {}, 'transfer-encoding') ?? '';
      const transferEncodingAllowed = !transferEncoding.split(',').some((encoding) =>
        ['gzip', 'br', 'deflate', 'compress', 'zstd'].includes(encoding.trim().toLowerCase()));
      const rawHeaders = rawResponseHeaders ?? output;
      const method = corsContext?.request?.method?.toUpperCase();
      const isUpgrade = responseIsUpgrade || formatterResponseCode === 101 || method === 'CONNECT'
        || (firstHeaderValue(rawHeaders, 'connection') ?? '').split(',').some((token) => token.trim().toLowerCase() === 'upgrade')
        && firstHeaderValue(rawHeaders, 'upgrade') !== undefined;
      const contentLengthValue = firstHeaderValue(output, 'content-length');
      const contentLength = contentLengthValue === undefined ? undefined : /^\d+$/.test(contentLengthValue)
        ? Number(contentLengthValue)
        : Number.NaN;
      const lengthAllowed = contentLength === undefined || Number.isFinite(contentLength) && contentLength >= config.minContentLength;
      const isCompressible = !isUpgrade
        && !hasNoTransform
        && contentEncoding === undefined
        && statusAllowed
        && contentTypeAllowed
        && etagAllowed
        && lengthAllowed;
      if (isCompressible) {
        const varyValue = firstHeaderValue(output, 'vary');
        const varyTokens = varyValue?.split(',').map((value) => value.trim().toLowerCase()) ?? [];
        if (!varyTokens.includes('*') && !varyTokens.includes('accept-encoding')) {
          output = { ...output, vary: varyValue === undefined || varyValue === '' ? 'Accept-Encoding' : `${varyValue}, Accept-Encoding` };
        }
        const acceptEncoding = corsContext?.acceptEncoding;
        const effectiveBodyLength = bodyLength ?? contentLength;
        const bodyAllowed = effectiveBodyLength !== 0 && method !== 'HEAD'
          && formatterResponseCode !== 204 && formatterResponseCode !== 304
          && !(formatterResponseCode !== undefined && formatterResponseCode >= 100 && formatterResponseCode < 200);
        if (bodyAllowed && acceptEncoding !== undefined && acceptsGzip(acceptEncoding) && transferEncodingAllowed) {
          output = { ...output, 'content-encoding': 'gzip' };
          delete output['content-length'];
          if (etag !== undefined) {
            if (config.weakenEtagOnCompress && !/^W\//i.test(etag)) output.etag = `W/${etag}`;
            else if (!config.weakenEtagOnCompress && !/^W\//i.test(etag)) delete output.etag;
          }
          if (corsContext !== undefined) {
            corsContext.responseBodyTransforms?.push({ kind: 'compress', config: config.gzip });
          }
        }
      }
    } else if (filter.kind === 'grpc_web' && filter.enabled && corsContext?.grpcWebRequest !== undefined
      && filter === corsContext.grpcWebFilter) {
      output = {
        ...output,
        'content-type': corsContext.grpcWebRequest.textResponse
          ? 'application/grpc-web-text+proto'
          : 'application/grpc-web+proto',
      };
      delete output['content-length'];
      if (corsContext.grpcWebRequest.textResponse) {
        corsContext.responseBodyTransforms?.push({ kind: 'grpc_web_text_encode' });
      }
    } else if (filter.kind === 'grpc_http1_bridge' && filter.enabled
      && corsContext?.grpcHttp1Bridge?.filter === filter
      && corsContext.grpcHttp1Bridge.frameResponse) {
      corsContext.responseBodyTransforms?.push({ kind: 'grpc_frame_strip' });
    } else if (filter.kind === 'header_to_metadata' && filter.enabled && corsContext !== undefined) {
      const result = applyHeaderToMetadataRules(
        output,
        corsContext.dynamicMetadata ?? new Map(),
        filter.config,
        'response',
        corsContext.recordCounter,
      );
      output = result.headers;
      corsContext.dynamicMetadata = result.dynamicMetadata;
    } else if (filter.kind === 'health_check' && filter.enabled && corsContext?.healthCheckRequest) {
      output = {
        ...output,
        'x-envoy-upstream-healthchecked-cluster': corsContext.healthCheckClusterName ?? '',
        ...(corsContext.healthCheckDegraded ? { 'x-envoy-degraded': '' } : {}),
      };
    } else if (filter.kind === 'decompressor' && filter.enabled) {
      const config = filter.config;
      const method = corsContext?.request?.method?.toUpperCase();
      const contentLengthValue = firstHeaderValue(output, 'content-length');
      const contentLength = contentLengthValue === undefined ? undefined : /^\d+$/.test(contentLengthValue)
        ? Number(contentLengthValue)
        : Number.NaN;
      const responseHasBody = method !== 'HEAD'
        && method !== 'CONNECT'
        && !responseIsUpgrade
        && formatterResponseCode !== 204
        && formatterResponseCode !== 304
        && !(formatterResponseCode !== undefined && formatterResponseCode >= 100 && formatterResponseCode < 200)
        && bodyLength !== 0
        && contentLength !== 0;
      const canTransform = responseHasBody
        && config.responseEnabled
        && (config.responseIgnoreNoTransformHeader || !hasCacheControlNoTransform(output))
        && contentEncodingMatches(output);
      if (responseHasBody) recordDecompressorOutcome(corsContext, listener, 'response', canTransform);
      if (canTransform) {
        delete output['content-length'];
        removeFirstContentEncoding(output);
        corsContext?.responseBodyTransforms?.push({
          kind: 'decompress',
          config: config.gzip,
          statsPrefix: gzipDecompressorStatsPrefix(listener, 'response'),
        });
      }
    } else if (filter.kind === 'json_to_metadata' && filter.enabled && filter.config.responseRules !== undefined
      && corsContext !== undefined) {
      let bodyForFilter = responseBody;
      if (bodyForFilter !== undefined && (corsContext.responseBodyTransforms?.length ?? 0) > 0) {
        try {
          bodyForFilter = transformBodySync(Buffer.from(bodyForFilter), corsContext.responseBodyTransforms);
        } catch {
          bodyForFilter = Buffer.from('{');
        }
      }
      const result = applyJsonToMetadataRules(
        output,
        bodyForFilter,
        corsContext.dynamicMetadata ?? new Map(),
        filter.config.responseRules,
        'response',
        listener.statPrefix,
        corsContext.recordCounter,
      );
      corsContext.dynamicMetadata = result.dynamicMetadata;
    } else if (filter.kind === 'header_mutation' && filter.enabled) {
      output = applyHeaderMutations(output, [filter.mutations], 'response', {
        request: corsContext?.request,
        requestHeaders: corsContext?.requestHeaders,
        responseHeaders: output,
        dynamicMetadata: corsContext?.dynamicMetadata,
        routeMetadata: corsContext?.routeMetadata,
        virtualHostMetadata: corsContext?.virtualHostMetadata,
        listenerMetadata: corsContext?.listenerMetadata,
        listenerFilterChainMetadata: corsContext?.listenerFilterChainMetadata,
        clusterMetadata: corsContext?.clusterMetadata,
        upstreamHostMetadata: corsContext?.upstreamHostMetadata,
        routeName: corsContext?.routeName,
        responseCode: formatterResponseCode,
        downstreamRemote: corsContext?.downstreamRemote,
        target: 'response_headers',
      });
    }
  }
  output = appendGeneratedHashCookies(output, corsContext);
  if (corsContext !== undefined) corsContext.responseHeaders = output;
  return output;
}

function responseFilterContext(
  listener: HttpListener,
  context: CorsRequestContext | undefined,
  requestHeaders: IncomingHttpHeaders | undefined,
  runtimeLayers: readonly RuntimeLayerConfig[] = [],
): CorsRequestContext | undefined {
  if (context !== undefined) return context;
  const filters = listener.httpFilters?.map((filter) => resolveHttpFilterRuntime(filter, runtimeLayers));
  const compressor = filters?.find((filter) => filter.kind === 'compressor');
  const decompressor = filters?.find((filter) => filter.kind === 'decompressor');
  const healthCheck = filters?.find((filter) => filter.kind === 'health_check');
  const jsonToMetadata = filters?.find((filter) => filter.kind === 'json_to_metadata');
  if (filters === undefined
    || compressor?.kind !== 'compressor'
      && decompressor?.kind !== 'decompressor'
      && healthCheck?.kind !== 'health_check'
      && jsonToMetadata?.kind !== 'json_to_metadata') return undefined;
  const acceptEncoding = requestHeaders === undefined ? undefined : firstHeaderValue(requestHeaders, 'accept-encoding');
  return {
    originAllowed: false,
    policies: [],
    responseFilterCount: filters.length,
    httpFilters: filters,
    ...(compressor?.kind === 'compressor' ? {
      compressorConfig: compressor.config,
      compressorEnabled: compressor.enabled && compressor.config.responseEnabled,
      compressorRemoveAcceptEncodingHeader: compressor.config.removeAcceptEncodingHeader,
    } : {}),
    ...(acceptEncoding === undefined ? {} : { acceptEncoding }),
  };
}

function resolveRuntimeEnabled(
  enabled: boolean,
  runtimeKey: string | undefined,
  runtimeLayers: readonly RuntimeLayerConfig[],
): boolean {
  return runtimeKey === undefined ? enabled : runtimeBoolean(runtimeLayers, runtimeKey, enabled);
}

function resolveHttpFilterRuntime(
  filter: HttpFilterConfig,
  runtimeLayers: readonly RuntimeLayerConfig[],
): HttpFilterConfig {
  if (filter.kind === 'compressor') {
    return {
      ...filter,
      config: {
        ...filter.config,
        requestEnabled: resolveRuntimeEnabled(
          filter.config.requestEnabled,
          filter.config.requestEnabledRuntimeKey,
          runtimeLayers,
        ),
        responseEnabled: resolveRuntimeEnabled(
          filter.config.responseEnabled,
          filter.config.responseEnabledRuntimeKey,
          runtimeLayers,
        ),
      },
    };
  }
  if (filter.kind === 'decompressor') {
    return {
      ...filter,
      config: {
        ...filter.config,
        requestEnabled: resolveRuntimeEnabled(
          filter.config.requestEnabled,
          filter.config.requestEnabledRuntimeKey,
          runtimeLayers,
        ),
        responseEnabled: resolveRuntimeEnabled(
          filter.config.responseEnabled,
          filter.config.responseEnabledRuntimeKey,
          runtimeLayers,
        ),
      },
    };
  }
  return filter;
}

function acceptsGzip(value: string): boolean {
  let explicitGzip: number | undefined;
  let wildcard: number | undefined;
  for (const item of value.split(',')) {
    const [encodingPart, ...parameters] = item.trim().split(';');
    const encoding = encodingPart.trim().toLowerCase();
    if (encoding === '') continue;
    let quality = 1;
    for (const parameter of parameters) {
      const match = /^\s*q\s*=\s*(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)\s*$/i.exec(parameter);
      if (parameter.trim().toLowerCase().startsWith('q=')) {
        quality = match === null ? 0 : Number(match[1]);
        break;
      }
    }
    if (encoding === 'gzip' && explicitGzip === undefined) explicitGzip = quality;
    if (encoding === '*' && wildcard === undefined) wildcard = quality;
  }
  return (explicitGzip ?? wildcard ?? 0) > 0;
}

function httpFilterChain(listener: HttpListener, context: CorsRequestContext | undefined): HttpFilterConfig[] | undefined {
  return context?.httpFilters ?? listener.httpFilters;
}

function copyTrailerFields(trailers: IncomingHttpHeaders): IncomingHttpHeaders {
  const output: IncomingHttpHeaders = {};
  for (const [name, value] of Object.entries(trailers)) {
    if (value !== undefined && !name.startsWith(':')) output[name.toLowerCase()] = value;
  }
  return output;
}

function gzipDecompressorStatsPrefix(listener: HttpListener, direction: 'request' | 'response'): string {
  return `${listener.statPrefix}.decompressor.${gzipDecompressorLibraryName}.gzip.${direction}.`;
}

function gzipDecompressorTrailerNames(): string[] {
  return [
    `${gzipDecompressorTrailerPrefix}-compressed-bytes`,
    `${gzipDecompressorTrailerPrefix}-uncompressed-bytes`,
  ];
}

function recordDecompressorOutcome(
  context: CorsRequestContext | undefined,
  listener: HttpListener,
  direction: 'request' | 'response',
  decompressed: boolean,
): void {
  const counter = decompressed ? 'decompressed' : 'not_decompressed';
  context?.recordCounter?.(`${gzipDecompressorStatsPrefix(listener, direction)}${counter}`, 1);
}

function appendTrailerValue(trailers: IncomingHttpHeaders, name: string, value: string): void {
  const existing = trailers[name];
  if (existing === undefined) trailers[name] = value;
  else if (Array.isArray(existing)) trailers[name] = [...existing, value];
  else trailers[name] = [existing, value];
}

function addDecompressorTrailers(
  trailers: IncomingHttpHeaders,
  context: CorsRequestContext | undefined,
  direction: 'request' | 'response',
  statsPrefix: string,
  requestMetrics?: DecompressionByteTotals[],
): IncomingHttpHeaders {
  const metrics = direction === 'request'
    ? requestMetrics ?? context?.requestDecompressionMetrics
    : context?.responseDecompressionMetrics;
  const totals = metrics?.find((metric) => metric.statsPrefix === statsPrefix);
  if (totals === undefined) return trailers;
  const [compressedName, uncompressedName] = gzipDecompressorTrailerNames();
  appendTrailerValue(trailers, compressedName, String(totals.compressedBytes));
  appendTrailerValue(trailers, uncompressedName, String(totals.uncompressedBytes));
  return trailers;
}

function reportDecompressionTotals(
  context: CorsRequestContext | undefined,
  direction: 'request' | 'response',
): void {
  if (context === undefined) return;
  const reported = direction === 'request'
    ? context.requestDecompressionTotalsReported
    : context.responseDecompressionTotalsReported;
  if (reported) return;
  const metrics = direction === 'request'
    ? context?.requestDecompressionMetrics
    : context?.responseDecompressionMetrics;
  if (metrics === undefined || metrics.length === 0) return;
  for (const totals of metrics) {
    context.recordCounter?.(`${totals.statsPrefix}total_compressed_bytes`, totals.compressedBytes);
    context.recordCounter?.(`${totals.statsPrefix}total_uncompressed_bytes`, totals.uncompressedBytes);
  }
  if (direction === 'request') context.requestDecompressionTotalsReported = true;
  else context.responseDecompressionTotalsReported = true;
}

function applyHttpFilterRequestTrailers(
  listener: HttpListener,
  trailers: IncomingHttpHeaders,
  context: CorsRequestContext | undefined,
  requestMetrics?: DecompressionByteTotals[],
): IncomingHttpHeaders {
  let output = copyTrailerFields(trailers);
  const filters = httpFilterChain(listener, context);
  if (filters === undefined) return output;
  for (const filter of filters) {
    if (filter.kind === 'decompressor' && filter.enabled && filter.config.requestEnabled) {
      output = addDecompressorTrailers(output, context, 'request', gzipDecompressorStatsPrefix(listener, 'request'), requestMetrics);
    } else if (filter.kind === 'header_mutation' && filter.enabled) {
      output = applyHeaderMutationOperations(output, filter.mutations.requestTrailerOperations, {
        request: context?.request,
        requestHeaders: context?.requestHeaders,
        dynamicMetadata: context?.dynamicMetadata,
        filterState: context?.stringFilterState,
        routeMetadata: context?.routeMetadata,
        virtualHostMetadata: context?.virtualHostMetadata,
        listenerMetadata: context?.listenerMetadata,
        listenerFilterChainMetadata: context?.listenerFilterChainMetadata,
        clusterMetadata: context?.clusterMetadata,
        upstreamHostMetadata: context?.upstreamHostMetadata,
        routeName: context?.routeName,
        responseCode: context?.responseCode,
        downstreamRemote: context?.downstreamRemote,
        target: 'request_trailers',
      });
    }
  }
  return output;
}

function applyHttpFilterResponseTrailers(
  listener: HttpListener,
  trailers: IncomingHttpHeaders,
  context: CorsRequestContext | undefined,
): IncomingHttpHeaders {
  let output = copyTrailerFields(trailers);
  const filters = httpFilterChain(listener, context);
  if (filters === undefined) return output;
  const reachedFilters = filters.slice(0, context?.responseFilterCount ?? filters.length);
  for (const filter of [...reachedFilters].reverse()) {
    if (filter.kind === 'decompressor' && filter.enabled && filter.config.responseEnabled) {
      output = addDecompressorTrailers(output, context, 'response', gzipDecompressorStatsPrefix(listener, 'response'));
    } else if (filter.kind === 'header_mutation' && filter.enabled) {
      output = applyHeaderMutationOperations(output, filter.mutations.responseTrailerOperations, {
        request: context?.request,
        requestHeaders: context?.requestHeaders,
        responseHeaders: context?.responseHeaders,
        responseTrailers: output,
        dynamicMetadata: context?.dynamicMetadata,
        filterState: context?.stringFilterState,
        routeMetadata: context?.routeMetadata,
        virtualHostMetadata: context?.virtualHostMetadata,
        listenerMetadata: context?.listenerMetadata,
        listenerFilterChainMetadata: context?.listenerFilterChainMetadata,
        clusterMetadata: context?.clusterMetadata,
        upstreamHostMetadata: context?.upstreamHostMetadata,
        routeName: context?.routeName,
        responseCode: context?.responseCode,
        downstreamRemote: context?.downstreamRemote,
        target: 'response_trailers',
      });
    }
  }
  return output;
}

function trailerHeaderNames(value: IncomingHttpHeaders['trailer'] | string | undefined): string[] {
  const values = value === undefined ? [] : Array.isArray(value) ? value : [value];
  return [...new Set(values.flatMap((entry) => entry.split(',')).map((entry) => entry.trim().toLowerCase()).filter((entry) => entry !== ''))];
}

function trailerMutationNames(filters: HttpFilterConfig[] | undefined, direction: 'request' | 'response'): string[] {
  const names: string[] = [];
  for (const filter of filters ?? []) {
    if (filter.kind !== 'header_mutation' || !filter.enabled) continue;
    const operations = direction === 'request'
      ? filter.mutations.requestTrailerOperations
      : filter.mutations.responseTrailerOperations;
    for (const operation of operations ?? []) {
      if (operation.kind === 'append') names.push(operation.header.name);
      else if (operation.kind === 'remove') names.push(operation.name);
    }
  }
  return [...new Set(names)];
}

function requestTrailerState(
  request: ProxyHttpRequest,
  listener: HttpListener,
  requestHeaders: IncomingHttpHeaders,
  context: CorsRequestContext | undefined,
): { names: string[]; mayHaveTrailers: boolean; getTrailers: (metrics?: DecompressionByteTotals[]) => IncomingHttpHeaders } {
  const filters = httpFilterChain(listener, context);
  const names = [...new Set([
    ...trailerHeaderNames(requestHeaders.trailer),
    ...trailerMutationNames(filters, 'request'),
    ...((context?.requestBodyTransforms ?? []).some((transform) => transform.kind === 'decompress')
      ? gzipDecompressorTrailerNames()
      : []),
  ])];
  const hasTrailerMutations = (filters ?? []).some((filter) =>
    filter.kind === 'header_mutation' && filter.enabled && (filter.mutations.requestTrailerOperations?.length ?? 0) > 0);
  return {
    names,
    mayHaveTrailers: isHttp2Request(request) || names.length > 0 || hasTrailerMutations,
    getTrailers: (metrics) => {
      const incoming = copyTrailerFields(request.trailers ?? {});
      const hasDecompression = (context?.requestBodyTransforms ?? []).some((transform) => transform.kind === 'decompress')
        || (context?.bufferedRequestDecompressionMetrics?.length ?? 0) > 0;
      return Object.keys(incoming).length === 0 && !hasDecompression
        ? incoming
        : applyHttpFilterRequestTrailers(listener, incoming, context, metrics);
    },
  };
}

function prepareUpstreamRequestTrailerHeaders(
  headers: IncomingHttpHeaders,
  upstreamProtocol: Cluster['upstreamProtocol'],
  trailerNames: string[],
  mayHaveTrailers: boolean,
): IncomingHttpHeaders {
  const output = { ...headers };
  if (upstreamProtocol === 'HTTP1' && mayHaveTrailers) {
    delete output['content-length'];
    if (trailerNames.length > 0) output.trailer = trailerNames.join(', ');
  }
  return output;
}

function prepareDownstreamResponseTrailerHeaders(
  headers: IncomingHttpHeaders,
  upstreamHeaders: IncomingHttpHeaders,
  upstreamProtocol: Cluster['upstreamProtocol'],
  request: ProxyHttpRequest,
  listener: HttpListener,
  context: CorsRequestContext | undefined,
): IncomingHttpHeaders {
  if (isHttp2Request(request)) return headers;
  const names = [...new Set([
    ...trailerHeaderNames(headers.trailer),
    ...trailerHeaderNames(upstreamHeaders.trailer),
    ...trailerMutationNames(httpFilterChain(listener, context), 'response'),
    ...((context?.responseBodyTransforms ?? []).some((transform) => transform.kind === 'decompress')
      ? gzipDecompressorTrailerNames()
      : []),
  ])];
  const mayHaveTrailers = names.length > 0 || upstreamProtocol === 'HTTP2';
  if (mayHaveTrailers) delete headers['content-length'];
  if (names.length > 0) headers.trailer = names.join(', ');
  return headers;
}

function firstRequestHeaderValue(
  request: ProxyHttpRequest,
  name: string,
  headers: IncomingHttpHeaders = request.headers,
): string | undefined {
  const normalizedName = name.toLowerCase();
  if (headers[normalizedName] !== request.headers[normalizedName]) {
    return firstHeaderValue(headers, normalizedName);
  }
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    if (request.rawHeaders[index].toLowerCase() === normalizedName) return request.rawHeaders[index + 1];
  }
  if (normalizedName === ':authority') return firstHeaderValue(headers, ':authority') ?? firstHeaderValue(headers, 'host');
  return firstHeaderValue(headers, normalizedName);
}

function headerText(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value.join(',') : value;
}

function unsignedHeaderValue(headers: IncomingHttpHeaders, name: string): number | undefined {
  const value = headerText(headers, name);
  if (value === undefined || !/^\d+$/.test(value)) return undefined;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : undefined;
}

function strictRouterHeaderError(
  listener: HttpListener,
  headers: IncomingHttpHeaders,
  strictCheckHeaders = listener.strictCheckHeaders,
): { name: string; value: string } | undefined {
  const integerHeaders = new Set([
    'x-envoy-upstream-rq-timeout-ms',
    'x-envoy-upstream-rq-per-try-timeout-ms',
    'x-envoy-max-retries',
  ]);
  for (const name of strictCheckHeaders ?? []) {
    const value = headerText(headers, name);
    if (value === undefined) continue;
    let valid: boolean;
    if (integerHeaders.has(name)) {
      valid = /^\d+$/.test(value);
      if (valid) {
        try {
          valid = BigInt(value) <= (1n << 64n) - 1n;
        } catch {
          valid = false;
        }
      }
    } else {
      const allowedTokens = name === 'x-envoy-retry-on' ? strictRetryOnTokens : grpcRetryOnTokens;
      valid = value.split(',').map((token) => token.trim()).filter(Boolean).every((token) => allowedTokens.has(token));
    }
    if (!valid) return { name, value };
  }
  return undefined;
}

function stripRouterControlHeaders(headers: IncomingHttpHeaders): IncomingHttpHeaders {
  const output: IncomingHttpHeaders = { ...headers };
  for (const name of routerControlHeaders) delete output[name];
  return output;
}

function requestRetryPolicy(policy: RetryPolicy | undefined, headers: IncomingHttpHeaders): RetryPolicy | undefined {
  const retryOnHeader = headerText(headers, 'x-envoy-retry-on');
  const requestedRetryOn = retryOnHeader === undefined
    ? []
    : retryOnHeader.split(',').map((token) => token.trim()).filter((token) => httpRetryOnTokens.has(token));
  const retryGrpcOnHeader = headerText(headers, 'x-envoy-retry-grpc-on');
  const requestedGrpcRetryOn = retryGrpcOnHeader === undefined
    ? []
    : retryGrpcOnHeader.split(',').map((token) => token.trim()).filter((token) => grpcRetryOnTokens.has(token));
  const perTryTimeoutHeader = unsignedHeaderValue(headers, 'x-envoy-upstream-rq-per-try-timeout-ms');
  if (policy === undefined && retryOnHeader === undefined && retryGrpcOnHeader === undefined && perTryTimeoutHeader === undefined) return undefined;

  const basePolicy: RetryPolicy = policy ?? {
    retryOn: [],
    numRetries: 1,
    perTryTimeoutMs: 0,
    baseIntervalMs: 25,
    maxIntervalMs: 250,
    retriableStatusCodes: [],
    retriableHeaders: [],
    retriableRequestHeaders: [],
  };
  const retryOn = [...new Set([...basePolicy.retryOn, ...requestedRetryOn, ...requestedGrpcRetryOn])];
  const maxRetries = unsignedHeaderValue(headers, 'x-envoy-max-retries');
  const retriableStatusCodes = [...basePolicy.retriableStatusCodes];
  const statusCodesHeader = headerText(headers, 'x-envoy-retriable-status-codes');
  if (statusCodesHeader !== undefined) {
    for (const value of statusCodesHeader.split(',')) {
      const token = value.trim();
      if (!/^\d+$/.test(token)) continue;
      const code = Number(token);
      if (Number.isInteger(code) && code >= 0 && code <= 4_294_967_295) retriableStatusCodes.push(code);
    }
  }
  const retriableHeaders = [...basePolicy.retriableHeaders];
  const headerNamesValue = headerText(headers, 'x-envoy-retriable-header-names');
  if (headerNamesValue !== undefined) {
    for (const value of headerNamesValue.split(',')) {
      const name = value.trim().toLowerCase();
      if (!/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) continue;
      retriableHeaders.push({
        name,
        kind: 'present',
        value: '',
        present: true,
        invert: false,
        missingAsEmpty: false,
        ignoreCase: false,
      });
    }
  }
  const perTryTimeoutMs = perTryTimeoutHeader ?? basePolicy.perTryTimeoutMs;
  return {
    ...basePolicy,
    retryOn,
    numRetries: retryOn.length > 0 && maxRetries !== undefined ? maxRetries : basePolicy.numRetries,
    perTryTimeoutMs,
    retriableStatusCodes,
    retriableHeaders,
  };
}

function grpcTimeoutHeaderMs(headers: IncomingHttpHeaders): number | undefined {
  const value = firstHeaderValue(headers, 'grpc-timeout');
  const match = value === undefined ? null : /^(\d{1,8})([HMSmun])$/.exec(value);
  if (match === null) return undefined;
  const amount = Number(match[1]);
  const unit = match[2];
  const milliseconds = unit === 'H'
    ? amount * 3_600_000
    : unit === 'M'
      ? amount * 60_000
      : unit === 'S'
        ? amount * 1_000
        : unit === 'm'
          ? amount
          : unit === 'u'
            ? Math.ceil(amount / 1_000)
            : Math.ceil(amount / 1_000_000);
  return Number.isSafeInteger(milliseconds) ? milliseconds : undefined;
}

function formatGrpcTimeoutHeader(timeoutMs: number): string {
  const maximumValue = 99_999_999;
  let value = Math.max(0, Math.trunc(timeoutMs));
  let unit = 'm';
  if (value > maximumValue) {
    value = Math.floor(value / 1_000);
    unit = 'S';
  }
  if (value > maximumValue) {
    value = Math.floor(value / 60);
    unit = 'M';
  }
  if (value > maximumValue) {
    value = Math.min(maximumValue, Math.floor(value / 60));
    unit = 'H';
  }
  return `${value}${unit}`;
}

function usesRouteMaxStreamDuration(action: HttpRouteAction): boolean {
  return (action.kind === 'cluster' || action.kind === 'weighted_clusters')
    && (action.maxStreamDurationMs !== undefined
      || action.grpcTimeoutHeaderMaxMs !== undefined
      || action.grpcTimeoutHeaderOffsetMs !== undefined);
}

function routeMaxStreamDurationMs(
  action: Extract<HttpRouteAction, { kind: 'cluster' | 'weighted_clusters' }>,
  headers: IncomingHttpHeaders,
  connectionManagerMaxStreamDurationMs: number | undefined,
): number | undefined {
  const grpcTimeoutMs = grpcTimeoutHeaderMs(headers);
  if (grpcTimeoutMs !== undefined && action.grpcTimeoutHeaderMaxMs !== undefined) {
    let timeoutMs = grpcTimeoutMs;
    const maximumMs = action.grpcTimeoutHeaderMaxMs;
    if (maximumMs > 0 && (timeoutMs === 0 || timeoutMs > maximumMs)) timeoutMs = maximumMs;
    if (timeoutMs !== 0 && action.grpcTimeoutHeaderOffsetMs !== undefined) {
      timeoutMs = action.grpcTimeoutHeaderOffsetMs < timeoutMs
        ? timeoutMs - action.grpcTimeoutHeaderOffsetMs
        : 0;
    }
    return timeoutMs;
  }
  if (action.maxStreamDurationMs !== undefined) {
    return action.maxStreamDurationMs === 0 ? undefined : action.maxStreamDurationMs;
  }
  return connectionManagerMaxStreamDurationMs === 0 ? undefined : connectionManagerMaxStreamDurationMs;
}

function requestTimeoutMs(route: HttpRoute, headers: IncomingHttpHeaders): number {
  let configuredTimeout = 0;
  if (route.action.kind === 'cluster' || route.action.kind === 'weighted_clusters') {
    const action = route.action;
    const usesNewTimeouts = usesRouteMaxStreamDuration(action);
    configuredTimeout = usesNewTimeouts ? 0 : action.timeoutMs;
    if (!usesNewTimeouts && action.maxGrpcTimeoutMs !== undefined && isGrpcRequest(headers)) {
      let grpcTimeoutMs = grpcTimeoutHeaderMs(headers) ?? 0;
      if (action.grpcTimeoutOffsetMs !== undefined && action.grpcTimeoutOffsetMs < grpcTimeoutMs) {
        grpcTimeoutMs -= action.grpcTimeoutOffsetMs;
      }
      if (action.maxGrpcTimeoutMs > 0 && (grpcTimeoutMs === 0 || grpcTimeoutMs > action.maxGrpcTimeoutMs)) {
        grpcTimeoutMs = action.maxGrpcTimeoutMs;
      }
      configuredTimeout = grpcTimeoutMs;
    }
  }
  return unsignedHeaderValue(headers, 'x-envoy-upstream-rq-timeout-ms') ?? configuredTimeout;
}

function appendViaHeader(headers: IncomingHttpHeaders, via: string): IncomingHttpHeaders {
  if (via.length === 0) return headers;
  const output: IncomingHttpHeaders = { ...headers };
  const current = output.via;
  if (current === undefined) output.via = via;
  else output.via = `${Array.isArray(current) ? current.join(', ') : current}, ${via}`;
  return output;
}

function formatRequestHeaderTemplate(template: string, headers: IncomingHttpHeaders, request: ProxyHttpRequest): string {
  return template.replace(/%REQ\(([^)]+)\)%/gi, (_token, selector: string) => {
    const [name, alternate] = selector.split('?');
    const normalizedName = name.toLowerCase();
    const value = requestHeaderTemplateValue(normalizedName, headers, request);
    if (value !== undefined) return value;
    return alternate === undefined ? '' : firstHeaderValue(headers, alternate.toLowerCase()) ?? '';
  });
}

interface HeaderMutationFormatterContext {
  request?: ProxyHttpRequest;
  requestHeaders?: IncomingHttpHeaders;
  responseHeaders?: IncomingHttpHeaders;
  responseTrailers?: IncomingHttpHeaders;
  dynamicMetadata?: ReadonlyMap<string, Record<string, unknown>>;
  filterState?: ReadonlyMap<string, string>;
  missingValueFallback?: string;
  routeMetadata?: FilterMetadata;
  virtualHostMetadata?: FilterMetadata;
  listenerMetadata?: FilterMetadata;
  listenerFilterChainMetadata?: FilterMetadata;
  clusterMetadata?: FilterMetadata;
  upstreamHostMetadata?: FilterMetadata;
  routeName?: string;
  responseCode?: number;
  downstreamRemote?: FormatterDownstreamAddress;
  target?: 'request_headers' | 'response_headers' | 'request_trailers' | 'response_trailers';
}

function formatterHeaderValues(
  headers: IncomingHttpHeaders | undefined,
  name: string,
  request: ProxyHttpRequest | undefined,
): string[] | undefined {
  if (headers === undefined) return undefined;
  if (name.startsWith(':') && request !== undefined) {
    const value = requestHeaderTemplateValue(name, headers, request);
    if (value !== undefined) return [value];
  }
  const value = headers[name.toLowerCase()];
  if (value === undefined) return undefined;
  return Array.isArray(value) ? value.map(String) : [String(value)];
}

function formatDynamicMetadataJson(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null) return 'null';
  if (Array.isArray(value)) return `[${value.map(formatDynamicMetadataJson).join(', ')}]`;
  if (typeof value === 'object') {
    const fields = Object.entries(value as Record<string, unknown>)
      .filter(([, fieldValue]) => fieldValue !== undefined)
      .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)
      .map(([key, fieldValue]) => `${JSON.stringify(key)}: ${formatDynamicMetadataJson(fieldValue)}`);
    return `{${fields.join(', ')}}`;
  }
  const serialized = JSON.stringify(value);
  return serialized ?? String(value);
}

function formatMetadataPath(
  metadata: ReadonlyMap<string, Record<string, unknown>> | FilterMetadata | undefined,
  path: string,
): { value: string; truncate: boolean; missing: boolean; typedValue?: unknown } {
  const [namespace, ...keys] = path.split(':');
  let value: unknown = namespace === undefined || metadata === undefined
    ? undefined
    : metadata instanceof Map
      ? metadata.get(namespace)
      : Object.prototype.hasOwnProperty.call(metadata, namespace)
        ? (metadata as FilterMetadata)[namespace]
        : undefined;
  if (value === undefined) return { value: '-', truncate: false, missing: true };
  for (const key of keys) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)
      || !Object.prototype.hasOwnProperty.call(value, key)) {
      return { value: '-', truncate: false, missing: true };
    }
    value = (value as Record<string, unknown>)[key];
    if (value === undefined || value === null) return { value: '-', truncate: false, missing: true };
  }
  if (typeof value === 'string') return { value, truncate: true, missing: false, typedValue: value };
  return { value: formatDynamicMetadataJson(value), truncate: false, missing: false, typedValue: value };
}

interface HeaderMutationSingleOperator {
  command: string;
  argument?: string;
  value: string;
  missing: boolean;
  typedValue?: unknown;
}

interface HeaderMutationTemplateResult {
  value: string;
  singleOperator?: HeaderMutationSingleOperator;
}

function formatHeaderMutationTemplate(
  template: string,
  context: HeaderMutationFormatterContext,
): string {
  return formatHeaderMutationTemplateDetailed(template, context).value;
}

function formatHeaderMutationTemplateDetailed(
  template: string,
  context: HeaderMutationFormatterContext,
): HeaderMutationTemplateResult {
  let output = '';
  let operatorCount = 0;
  let hasLiteralContent = false;
  let singleOperator: HeaderMutationSingleOperator | undefined;
  for (let index = 0; index < template.length;) {
    if (template[index] !== '%') {
      output += template[index];
      hasLiteralContent = true;
      index += 1;
      continue;
    }
    if (template[index + 1] === '%') {
      output += '%';
      hasLiteralContent = true;
      index += 2;
      continue;
    }
    const end = template.indexOf('%', index + 1);
    if (end < 0) {
      output += template.slice(index);
      hasLiteralContent = true;
      break;
    }
    const token = template.slice(index + 1, end);
    const match = /^([A-Z_]+)(?:\(([^()]*)\))?(?::([0-9]+))?$/.exec(token);
    if (!match) {
      output += template.slice(index, end + 1);
      hasLiteralContent = true;
      index = end + 1;
      continue;
    }
    const command = match[1];
    let replacement = '';
    let shouldTruncate = true;
    let replacementIsMissing = false;
    let replacementTypedValue: unknown;
    if (command === 'REQ' || command === 'REQUEST_HEADER'
      || command === 'RESP' || command === 'RESPONSE_HEADER'
      || command === 'TRAILER' || command === 'RESPONSE_TRAILER') {
      const [name, fallbackName] = (match[2] ?? '').split('?');
      const headers = command === 'REQ' || command === 'REQUEST_HEADER'
        ? context.requestHeaders
        : command === 'RESP' || command === 'RESPONSE_HEADER'
          ? context.responseHeaders
          : context.responseTrailers;
      let values = formatterHeaderValues(headers, name, context.request);
      if (values === undefined && fallbackName !== undefined) {
        values = formatterHeaderValues(headers, fallbackName, context.request);
      }
      if (values === undefined) replacementIsMissing = true;
      else replacement = values[0] ?? '';
    } else if (command === 'FILTER_STATE') {
      const value = context.filterState?.get(match[2] ?? '');
      replacementIsMissing = value === undefined;
      replacement = value ?? '';
    } else if (command === 'PATH') {
      const [queryMode, source] = (match[2] ?? '').split(':');
      const requestPath = formatterRequestPath(context, source || 'ORIG_OR_PATH');
      if (requestPath !== undefined) {
        const parts = requestTargetParts(requestPath);
        replacement = queryMode === 'NQ' ? parts.path : `${parts.path}${parts.query}`;
      } else replacementIsMissing = true;
    } else if (command === 'QUERY_PARAM') {
      const value = formatterQueryParameter(context, match[2] ?? '');
      replacementIsMissing = value === undefined;
      replacement = value ?? '';
    } else if (command === 'QUERY_PARAMS') {
      replacement = formatterQueryParameters(context, match[2] === 'DECODED');
    } else if (command === 'DYNAMIC_METADATA') {
      const formatted = formatMetadataPath(context.dynamicMetadata, match[2] ?? '');
      replacement = formatted.value;
      shouldTruncate = formatted.truncate;
      replacementIsMissing = formatted.missing;
      replacementTypedValue = formatted.typedValue;
    } else if (command === 'METADATA') {
      const [type, ...metadataPath] = (match[2] ?? '').split(':');
      const metadata = type === 'DYNAMIC'
        ? context.dynamicMetadata
        : type === 'ROUTE'
          ? context.routeMetadata
          : type === 'VIRTUAL_HOST'
            ? context.virtualHostMetadata
            : type === 'LISTENER'
              ? context.listenerMetadata
              : type === 'LISTENER_FILTER_CHAIN'
                ? context.listenerFilterChainMetadata
                : type === 'CLUSTER'
                  ? context.clusterMetadata
                  : type === 'UPSTREAM_HOST'
                    ? context.upstreamHostMetadata
                : undefined;
      const formatted = formatMetadataPath(metadata, metadataPath.join(':'));
      replacement = formatted.value;
      shouldTruncate = formatted.truncate;
      replacementIsMissing = formatted.missing;
      replacementTypedValue = formatted.typedValue;
    } else if (command === 'PROTOCOL' && context.request !== undefined) {
      replacement = isHttp2Request(context.request) ? 'HTTP/2' : `HTTP/${context.request.httpVersion}`;
    } else if (command === 'PROTOCOL') {
      replacementIsMissing = true;
    } else if (command === 'DOWNSTREAM_DIRECT_REMOTE_ADDRESS') {
      const socket = context.request === undefined ? undefined : requestSocket(context.request);
      replacement = formatterSocketAddress(socket?.remoteAddress, socket?.remotePort);
      replacementIsMissing = replacement === '';
    } else if (command === 'DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT') {
      replacement = formatterAddressWithoutPort(
        context.request === undefined ? undefined : requestSocket(context.request).remoteAddress,
        match[2],
      );
      replacementIsMissing = replacement === '';
    } else if (command === 'DOWNSTREAM_DIRECT_REMOTE_PORT' && context.request !== undefined) {
      const port = requestSocket(context.request).remotePort;
      replacement = port === undefined ? '' : String(port);
      replacementIsMissing = port === undefined;
    } else if (command === 'DOWNSTREAM_DIRECT_REMOTE_PORT') {
      replacementIsMissing = true;
    } else if (command === 'DOWNSTREAM_DIRECT_LOCAL_ADDRESS') {
      const socket = context.request === undefined ? undefined : requestSocket(context.request);
      replacement = formatterSocketAddress(socket?.localAddress, socket?.localPort);
      replacementIsMissing = replacement === '';
    } else if (command === 'DOWNSTREAM_DIRECT_LOCAL_ADDRESS_WITHOUT_PORT') {
      replacement = formatterAddressWithoutPort(
        context.request === undefined ? undefined : requestSocket(context.request).localAddress,
        match[2],
      );
      replacementIsMissing = replacement === '';
    } else if (command === 'DOWNSTREAM_DIRECT_LOCAL_PORT' && context.request !== undefined) {
      const port = requestSocket(context.request).localPort;
      replacement = port === undefined ? '' : String(port);
      replacementIsMissing = port === undefined;
    } else if (command === 'DOWNSTREAM_DIRECT_LOCAL_PORT') {
      replacementIsMissing = true;
    } else if (command === 'DOWNSTREAM_REMOTE_ADDRESS') {
      replacement = formatterSocketAddress(context.downstreamRemote?.address, context.downstreamRemote?.port);
      replacementIsMissing = replacement === '';
    } else if (command === 'DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT') {
      replacement = formatterAddressWithoutPort(context.downstreamRemote?.address, match[2]);
      replacementIsMissing = replacement === '';
    } else if (command === 'DOWNSTREAM_REMOTE_PORT') {
      const port = context.downstreamRemote?.port;
      replacement = port === undefined ? '' : String(port);
      replacementIsMissing = port === undefined;
    } else if (command === 'DOWNSTREAM_LOCAL_ADDRESS') {
      const socket = context.request === undefined ? undefined : requestSocket(context.request);
      replacement = formatterSocketAddress(socket?.localAddress, socket?.localPort);
      replacementIsMissing = replacement === '';
    } else if (command === 'DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT') {
      replacement = formatterAddressWithoutPort(
        context.request === undefined ? undefined : requestSocket(context.request).localAddress,
        match[2],
      );
      replacementIsMissing = replacement === '';
    } else if (command === 'DOWNSTREAM_LOCAL_PORT' && context.request !== undefined) {
      const port = requestSocket(context.request).localPort;
      replacement = port === undefined ? '' : String(port);
      replacementIsMissing = port === undefined;
    } else if (command === 'DOWNSTREAM_LOCAL_PORT') {
      replacementIsMissing = true;
    } else if (command === 'ROUTE_NAME') {
      replacementIsMissing = context.routeName === undefined;
      replacement = context.routeName ?? '';
    } else if (command === 'RESPONSE_CODE' && context.responseCode !== undefined) {
      replacement = String(context.responseCode);
    } else if (command === 'RESPONSE_CODE') {
      replacementIsMissing = true;
    }
    const operatorValue = replacement;
    if (replacementIsMissing && context.missingValueFallback !== undefined) {
      replacement = context.missingValueFallback;
    }
    if (match[3] !== undefined && shouldTruncate) replacement = replacement.slice(0, Number(match[3]));
    operatorCount += 1;
    if (operatorCount === 1) {
      singleOperator = {
        command,
        ...(match[2] === undefined ? {} : { argument: match[2] }),
        value: match[3] !== undefined && shouldTruncate ? operatorValue.slice(0, Number(match[3])) : operatorValue,
        missing: replacementIsMissing,
        ...(match[3] === undefined && replacementTypedValue === undefined ? {} : { typedValue: replacementTypedValue }),
      };
    }
    output += replacement;
    index = end + 1;
  }
  return {
    value: output,
    ...(operatorCount === 1 && !hasLiteralContent ? { singleOperator } : {}),
  };
}

const omittedJsonFormatValue = Symbol('omitted-json-format-value');
type FormattedJsonValue = unknown | typeof omittedJsonFormatValue;

const numericJsonFormatterCommands = new Set([
  'DOWNSTREAM_DIRECT_REMOTE_PORT',
  'DOWNSTREAM_DIRECT_LOCAL_PORT',
  'DOWNSTREAM_REMOTE_PORT',
  'DOWNSTREAM_LOCAL_PORT',
  'RESPONSE_CODE',
]);

function formatSetFilterStateJsonValue(
  value: unknown,
  context: HeaderMutationFormatterContext,
  omitEmptyValues: boolean,
  isRoot = false,
): FormattedJsonValue {
  if (value === null) return omitEmptyValues ? omittedJsonFormatValue : null;
  if (Array.isArray(value)) {
    const formatted: unknown[] = [];
    for (const entry of value) {
      const formattedEntry = formatSetFilterStateJsonValue(entry, context, omitEmptyValues);
      if (formattedEntry !== omittedJsonFormatValue) formatted.push(formattedEntry);
    }
    return formatted;
  }
  if (typeof value === 'object') {
    const formatted: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value).sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)) {
      const formattedEntry = formatSetFilterStateJsonValue(entry, context, omitEmptyValues);
      if (formattedEntry !== omittedJsonFormatValue) formatted[key] = formattedEntry;
    }
    if (!isRoot && omitEmptyValues && Object.keys(formatted).length === 0) return omittedJsonFormatValue;
    return formatted;
  }
  if (typeof value !== 'string' || !value.includes('%')) return value;

  const formatted = formatHeaderMutationTemplateDetailed(value, {
    ...context,
    missingValueFallback: omitEmptyValues ? '' : '-',
  });
  const operator = formatted.singleOperator;
  if (operator === undefined) return formatted.value;
  if (operator.missing) return omitEmptyValues ? omittedJsonFormatValue : null;
  if (operator.typedValue !== undefined) return operator.typedValue;
  if (numericJsonFormatterCommands.has(operator.command)) {
    const numericValue = Number(operator.value);
    if (Number.isFinite(numericValue)) return numericValue;
  }
  return operator.value;
}

function formatSetFilterStateJson(
  format: Record<string, unknown>,
  context: HeaderMutationFormatterContext,
  omitEmptyValues: boolean,
): string {
  const value = formatSetFilterStateJsonValue(format, context, omitEmptyValues, true);
  const serialized = JSON.stringify(value === omittedJsonFormatValue ? {} : value);
  return `${serialized ?? '{}'}\n`;
}

function applySetFilterStateValues(
  values: readonly SetFilterStateValue[],
  filterState: Map<string, string>,
  context: HeaderMutationFormatterContext,
): void {
  for (const value of values) {
    const formatterContext = { ...context, filterState };
    const formatted = value.jsonFormat === undefined
      ? formatHeaderMutationTemplate(value.formatString ?? '', {
        ...formatterContext,
        missingValueFallback: value.omitEmptyValues ? '' : '-',
      })
      : formatSetFilterStateJson(value.jsonFormat, formatterContext, value.omitEmptyValues);
    if (value.skipIfEmpty && formatted === '') continue;
    filterState.set(value.key, formatted);
  }
}

function formatterSocketAddress(address: string | undefined, port: number | undefined): string {
  if (address === undefined) return '';
  if (port === undefined) return address;
  return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`;
}

function formatterAddressWithoutPort(address: string | undefined, prefixLength: string | undefined): string {
  if (address === undefined) return '';
  const output = ipAddressWithoutPort(address, prefixLength === undefined ? undefined : Number(prefixLength));
  return output ?? '';
}

function formatterRequestPath(
  context: HeaderMutationFormatterContext,
  source: string,
): string | undefined {
  const originalPath = context.requestHeaders === undefined
    ? undefined
    : firstHeaderValue(context.requestHeaders, 'x-envoy-original-path');
  const currentPath = (context.requestHeaders === undefined
    ? undefined
    : firstHeaderValue(context.requestHeaders, ':path')) ?? context.request?.url;
  if (source === 'ORIG') return originalPath;
  if (source === 'PATH') return currentPath;
  return originalPath ?? currentPath;
}

function formatterQueryParameter(
  context: HeaderMutationFormatterContext,
  parameterName: string,
): string | undefined {
  const requestPath = formatterRequestPath(context, 'PATH');
  if (requestPath === undefined) return undefined;
  const { query } = requestTargetParts(requestPath);
  if (query.length === 0) return undefined;
  for (const parameter of query.slice(1).split('&')) {
    if (parameter.length === 0) continue;
    const equals = parameter.indexOf('=');
    const encodedName = equals === -1 ? parameter : parameter.slice(0, equals);
    if (decodeQueryParameterValue(encodedName) !== parameterName) continue;
    return decodeQueryParameterValue(equals === -1 ? '' : parameter.slice(equals + 1));
  }
  return undefined;
}

function formatterQueryParameters(
  context: HeaderMutationFormatterContext,
  decoded: boolean,
): string {
  const requestPath = formatterRequestPath(context, 'PATH');
  if (requestPath === undefined) return '';
  const { query } = requestTargetParts(requestPath);
  if (query.length === 0) return '';
  const parameters = query.slice(1);
  if (!decoded) return parameters;
  return parameters.split('&').map((parameter) => {
    const equals = parameter.indexOf('=');
    if (equals === -1) return decodeQueryParameterValue(parameter);
    return `${decodeQueryParameterValue(parameter.slice(0, equals))}=${decodeQueryParameterValue(parameter.slice(equals + 1))}`;
  }).join('&');
}

function requestHeaderTemplateValue(
  name: string,
  headers: IncomingHttpHeaders,
  request: ProxyHttpRequest,
): string | undefined {
  if (name === ':method') return firstHeaderValue(headers, name) ?? request.method;
  if (name === ':path') return firstHeaderValue(headers, name) ?? request.url;
  if (name === ':authority') return authorityHeader(headers) || authorityHeader(request.headers);
  if (name === ':scheme') return firstHeaderValue(headers, name) ?? requestScheme(request, headers);
  if (name === ':protocol') return firstHeaderValue(headers, name) ?? firstHeaderValue(request.headers, name);
  return firstHeaderValue(headers, name);
}

function requestScheme(request: ProxyHttpRequest, headers: IncomingHttpHeaders = request.headers): string {
  const downstreamScheme = requestSocket(request) instanceof TLSSocket ? 'https' : 'http';
  if (isHttp2Request(request)) return request.scheme || downstreamScheme;
  const absoluteTargetScheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(request.url ?? '')?.[1]?.toLowerCase();
  if (absoluteTargetScheme === 'http' || absoluteTargetScheme === 'https') return absoluteTargetScheme;
  const forwardedProto = firstHeaderValue(headers, 'x-forwarded-proto')?.split(',')[0]?.trim().toLowerCase();
  if (forwardedProto === 'http' || forwardedProto === 'https') return forwardedProto;
  return downstreamScheme;
}

function shouldMatchUpstreamScheme(listener: HttpListener): boolean {
  const transformation = listener.schemeHeaderTransformation;
  return transformation?.matchUpstream === true && transformation.schemeToOverwrite === undefined;
}

function rewriteRequestHost(
  headers: IncomingHttpHeaders,
  route: HttpRoute,
  weightedCluster: WeightedCluster | undefined,
  endpoint: Endpoint,
  request: ProxyHttpRequest,
  suppressEnvoyHeaders = false,
): void {
  if (route.action.kind !== 'cluster' && route.action.kind !== 'weighted_clusters') return;
  let rewrittenHost = weightedCluster?.hostRewriteLiteral;
  if (route.action.hostRewriteLiteral !== undefined && route.action.hostRewriteLiteral.length > 0) {
    rewrittenHost = route.action.hostRewriteLiteral;
  } else if (route.action.hostRewriteHeader !== undefined) {
    rewrittenHost = firstHeaderValue(headers, route.action.hostRewriteHeader) || rewrittenHost;
  } else if (route.action.hostRewritePathRegex !== undefined) {
    const path = requestTargetParts(request.url ?? '/').path;
    const candidate = rewriteWithSafeRegex(route.action.hostRewritePathRegex.pattern, route.action.hostRewritePathRegex.substitution, path);
    if (candidate.length > 0) rewrittenHost = candidate;
  } else if (route.action.hostRewrite !== undefined) {
    const candidate = formatRequestHeaderTemplate(route.action.hostRewrite, headers, request);
    if (candidate.length > 0) rewrittenHost = candidate;
  } else if (route.action.autoHostRewrite && endpoint.hostname) {
    rewrittenHost = endpoint.hostname;
  }
  const originalHost = headers.host;
  if (rewrittenHost !== undefined && rewrittenHost.length > 0) {
    if (typeof originalHost === 'string' && originalHost.length > 0) {
      if (!suppressEnvoyHeaders) headers['x-envoy-original-host'] = originalHost;
      if (route.action.appendXForwardedHost) {
        const priorForwardedHostValue = headers['x-forwarded-host'];
        const priorForwardedHost = Array.isArray(priorForwardedHostValue)
          ? priorForwardedHostValue.join(',')
          : priorForwardedHostValue ?? '';
        const lastForwardedHost = priorForwardedHost.split(',').at(-1)?.trim();
        if (lastForwardedHost !== originalHost) {
          headers['x-forwarded-host'] = priorForwardedHost ? `${priorForwardedHost},${originalHost}` : originalHost;
        }
      }
    }
    headers.host = rewrittenHost;
  }
}

function upstreamServiceTimeHeaders(
  headers: IncomingHttpHeaders,
  requestCompleteAt: bigint | undefined,
  suppressEnvoyHeaders: boolean | undefined,
): IncomingHttpHeaders {
  if (suppressEnvoyHeaders === true || requestCompleteAt === undefined) return headers;
  const elapsedMilliseconds = (process.hrtime.bigint() - requestCompleteAt) / 1_000_000n;
  return { ...headers, 'x-envoy-upstream-service-time': elapsedMilliseconds.toString() };
}

function hostHeader(
  request: ProxyHttpRequest,
  ignorePort: boolean,
  alternateHeader?: string,
  effectiveHeaders: IncomingHttpHeaders = request.headers,
): string | undefined {
  let host: string | undefined;
  if (alternateHeader !== undefined) {
    for (let index = 0; index < request.rawHeaders.length; index += 2) {
      if (request.rawHeaders[index].toLowerCase() === alternateHeader) {
        host = request.rawHeaders[index + 1];
        break;
      }
    }
    host ??= firstHeaderValue(request.headers, alternateHeader);
    if (host === undefined) return undefined;
  } else {
    const value = authorityHeader(effectiveHeaders);
    if (value === '') return undefined;
    host = value;
  }
  if (ignorePort) {
    if (host.startsWith('[')) {
      const bracket = host.indexOf(']');
      if (bracket !== -1 && /^:\d+$/.test(host.slice(bracket + 1))) host = host.slice(0, bracket + 1);
    } else {
      const colon = host.lastIndexOf(':');
      if (colon > -1 && /^\d+$/.test(host.slice(colon + 1))) host = host.slice(0, colon);
    }
  }
  return host.toLowerCase();
}

function isLoopbackAddress(address: string): boolean {
  const normalized = address.toLowerCase();
  return normalized === '::1' || normalized.startsWith('::ffff:127.') || /^127\./.test(normalized);
}

function isHttp2Request(request: ProxyHttpRequest): request is Http2ServerRequest {
  return request.httpVersionMajor === 2;
}

function dropHeadersWithUnderscores(
  rawHeaders: string[],
  headers: IncomingHttpHeaders,
): number {
  let dropped = 0;
  let targetIndex = 0;
  for (let sourceIndex = 0; sourceIndex + 1 < rawHeaders.length; sourceIndex += 2) {
    const name = rawHeaders[sourceIndex];
    const value = rawHeaders[sourceIndex + 1];
    if (name.includes('_')) {
      dropped += 1;
      continue;
    }
    rawHeaders[targetIndex] = name;
    rawHeaders[targetIndex + 1] = value;
    targetIndex += 2;
  }
  rawHeaders.length = targetIndex;
  for (const name of Object.keys(headers)) {
    if (name.includes('_')) delete headers[name];
  }
  return dropped;
}

function requestHeaderListSizeBytes(request: ProxyHttpRequest): number {
  let total = 0;
  for (let index = 0; index + 1 < request.rawHeaders.length; index += 2) {
    total += Buffer.byteLength(request.rawHeaders[index], 'latin1');
    total += Buffer.byteLength(request.rawHeaders[index + 1], 'latin1');
  }
  if (!isHttp2Request(request)) total += Buffer.byteLength(request.url ?? '', 'latin1');
  return total;
}

function effectiveRequestHeadersKb(
  listener: HttpListener,
  runtimeLayers: ProxyConfig['runtimeLayers'],
): number {
  return listener.maxRequestHeadersKbRuntimeDefault === true
    ? runtimeInteger(
      runtimeLayers ?? [],
      'envoy.reloadable_features.max_request_headers_size_kb',
      listener.maxRequestHeadersKb,
    )
    : listener.maxRequestHeadersKb;
}

function requestHeadersTooLarge(
  listener: HttpListener,
  request: ProxyHttpRequest,
  runtimeLayers: ProxyConfig['runtimeLayers'],
): boolean {
  return requestHeaderListSizeBytes(request) > effectiveRequestHeadersKb(listener, runtimeLayers) * 1_024;
}

function effectiveRequestHeadersCount(
  listener: HttpListener,
  runtimeLayers: ProxyConfig['runtimeLayers'],
): number {
  return listener.maxRequestHeadersCountRuntimeDefault === true
    ? runtimeInteger(
      runtimeLayers ?? [],
      'envoy.reloadable_features.max_request_headers_count',
      listener.maxRequestHeadersCount,
    )
    : listener.maxRequestHeadersCount;
}

function requestHeadersCountExceeded(
  listener: HttpListener,
  request: ProxyHttpRequest,
  runtimeLayers: ProxyConfig['runtimeLayers'],
): boolean {
  return request.rawHeaders.length / 2 > effectiveRequestHeadersCount(listener, runtimeLayers);
}

function requestTrailerListSizeBytes(request: ProxyHttpRequest): number {
  let total = 0;
  for (let index = 0; index + 1 < request.rawTrailers.length; index += 2) {
    total += Buffer.byteLength(request.rawTrailers[index], 'latin1');
    total += Buffer.byteLength(request.rawTrailers[index + 1], 'latin1');
  }
  return total;
}

function requestSocket(request: ProxyHttpRequest): Socket {
  return isHttp2Request(request) ? request.stream.session?.socket ?? request.socket : request.socket;
}

function parseForwardedAddress(value: string): FormatterDownstreamAddress | undefined {
  let address = value.trim();
  let port: number | undefined;
  if (address.startsWith('[')) {
    const closingBracket = address.indexOf(']');
    if (closingBracket < 0) return undefined;
    const portSuffix = address.slice(closingBracket + 1);
    address = address.slice(1, closingBracket);
    if (portSuffix !== '') {
      if (!/^:\d+$/.test(portSuffix)) return undefined;
      port = Number(portSuffix.slice(1));
    }
  } else if (isIP(address) === 0) {
    const separator = address.lastIndexOf(':');
    if (separator <= 0 || !/^\d+$/.test(address.slice(separator + 1)) || isIP(address.slice(0, separator)) === 0) {
      return undefined;
    }
    port = Number(address.slice(separator + 1));
    address = address.slice(0, separator);
  }
  if (isIP(address) === 0 || (port !== undefined && port > 65_535)) return undefined;
  return { address, ...(port === undefined ? {} : { port }) };
}

function formatterDownstreamRemoteAddress(
  request: ProxyHttpRequest,
  listener: HttpListener,
): FormatterDownstreamAddress {
  const socket = requestSocket(request);
  const directAddress = socket.remoteAddress;
  const direct = {
    ...(directAddress === undefined ? {} : { address: directAddress }),
    ...(socket.remotePort === undefined ? {} : { port: socket.remotePort }),
  };
  const trustedHops = listener.xffNumTrustedHops;
  const offsetFromRight = trustedHops > 0
    ? trustedHops + (listener.useRemoteAddress ? 0 : 1)
    : listener.useRemoteAddress ? 0 : 1;
  if (offsetFromRight === 0) return direct;
  const xffValue = request.headers['x-forwarded-for'];
  const xffValues = xffValue === undefined ? [] : Array.isArray(xffValue) ? xffValue : [xffValue];
  const entries = xffValues.flatMap((entry) => String(entry).split(',').map((item) => item.trim()).filter(Boolean));
  const selected = entries[entries.length - offsetFromRight];
  return selected === undefined ? direct : parseForwardedAddress(selected) ?? direct;
}

type HttpPathPolicyResult =
  | { kind: 'continue' }
  | { kind: 'reject'; status?: number }
  | { kind: 'redirect'; location: string };

interface RequestTargetPathParts {
  prefix: string;
  path: string;
  suffix: string;
}

function splitRequestTargetPath(target: string): RequestTargetPathParts | undefined {
  const absoluteUri = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/.exec(target);
  const prefix = absoluteUri?.[0] ?? '';
  const value = target.slice(prefix.length);
  const queryStart = value.indexOf('?');
  const suffixStart = queryStart === -1 ? value.length : queryStart;
  const path = value.slice(0, suffixStart);
  if (path !== '*' && path !== '' && !path.startsWith('/')) return undefined;
  return { prefix, path, suffix: value.slice(suffixStart) };
}

type AbsoluteHttp1RequestTarget =
  | { kind: 'absolute'; scheme: string; authority: string }
  | { kind: 'invalid' };

function absoluteHttp1RequestTarget(request: ProxyHttpRequest): AbsoluteHttp1RequestTarget | undefined {
  if (isHttp2Request(request) || request.method === 'CONNECT') return undefined;
  const target = request.url;
  const schemePrefix = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(target ?? '');
  if (schemePrefix === null) return undefined;
  try {
    const parsed = new URL(target!);
    if (parsed.host === '') return { kind: 'invalid' };
    return { kind: 'absolute', scheme: schemePrefix[1].toLowerCase(), authority: parsed.host };
  } catch {
    return { kind: 'invalid' };
  }
}

function normalizeRfc3986Path(path: string): string {
  if (path === '*') return path;
  const pathWithoutParametersOnDotSegments = path
    .split('/')
    .map((segment) => {
      if (segment.startsWith('..;')) return '..';
      if (segment.startsWith('.;')) return '.';
      return segment;
    })
    .join('/');

  let canonicalPath = '';
  for (let index = 0; index < pathWithoutParametersOnDotSegments.length;) {
    const character = String.fromCodePoint(pathWithoutParametersOnDotSegments.codePointAt(index)!);
    index += character.length;
    if (character === '%') {
      const encodedByte = pathWithoutParametersOnDotSegments.slice(index, index + 2);
      if (/^2[eE]$/.test(encodedByte)) {
        canonicalPath += '.';
        index += 2;
      } else if (/^[0-9A-Fa-f]{2}$/.test(encodedByte)) {
        canonicalPath += `%${encodedByte}`;
        index += 2;
      } else {
        canonicalPath += '%';
      }
      continue;
    }
    if (character === '\\') {
      canonicalPath += '/';
      continue;
    }
    if (character.codePointAt(0)! > 0x7f) {
      canonicalPath += [...Buffer.from(character, 'utf8')]
        .map((byte) => `%${byte.toString(16).toUpperCase().padStart(2, '0')}`)
        .join('');
      continue;
    }
    if (/[\u0000-\u0020"#<>?^`{|}\u007f]/.test(character)) {
      canonicalPath += `%${character.codePointAt(0)!.toString(16).toUpperCase().padStart(2, '0')}`;
      continue;
    }
    canonicalPath += character;
  }

  if (!canonicalPath.startsWith('/')) canonicalPath = `/${canonicalPath}`;
  let input = canonicalPath;
  let output = '';
  while (input.length > 0) {
    if (input.startsWith('../')) input = input.slice(3);
    else if (input.startsWith('./')) input = input.slice(2);
    else if (input.startsWith('/./')) input = input.slice(2);
    else if (input === '/.') input = '/';
    else if (input.startsWith('/../')) {
      input = input.slice(3);
      output = output.slice(0, output.lastIndexOf('/'));
    } else if (input === '/..') {
      input = '/';
      output = output.slice(0, output.lastIndexOf('/'));
    } else if (input === '.' || input === '..') input = '';
    else {
      const nextSegmentStart = input.startsWith('/') ? input.indexOf('/', 1) : input.indexOf('/');
      if (nextSegmentStart === -1) {
        output += input;
        input = '';
      } else {
        output += input.slice(0, nextSegmentStart);
        input = input.slice(nextSegmentStart);
      }
    }
  }
  return output || '/';
}

function applyHttpPathPolicy(request: ProxyHttpRequest, listener: HttpListener): HttpPathPolicyResult {
  if (request.method === 'CONNECT'
    && (!isHttp2Request(request) || firstHeaderValue(request.headers, ':protocol') === undefined)) {
    return { kind: 'continue' };
  }
  const absoluteTarget = absoluteHttp1RequestTarget(request);
  if (absoluteTarget?.kind === 'invalid') return { kind: 'reject', status: 400 };
  if (absoluteTarget?.kind === 'absolute') {
    if (!listener.allowAbsoluteUrl || (absoluteTarget.scheme !== 'http' && absoluteTarget.scheme !== 'https')) {
      return { kind: 'reject', status: 400 };
    }
    if (absoluteTarget.scheme === 'https'
      && listener.useRemoteAddress
      && listener.xffNumTrustedHops === 0
      && !(requestSocket(request) instanceof TLSSocket)) {
      return { kind: 'reject', status: 403 };
    }
  }
  const target = request.url;
  if (target === undefined) return { kind: 'continue' };
  const targetParts = splitRequestTargetPath(target);
  if (targetParts === undefined) return { kind: 'continue' };
  const hasEscapedSlash = /%(?:2f|5c)/i.test(targetParts.path);
  let path = targetParts.path;
  let redirect = false;
  if (hasEscapedSlash) {
    if (listener.pathWithEscapedSlashesAction === 'REJECT_REQUEST') return { kind: 'reject' };
    if (listener.pathWithEscapedSlashesAction === 'UNESCAPE_AND_REDIRECT'
      || listener.pathWithEscapedSlashesAction === 'UNESCAPE_AND_FORWARD') {
      path = path.replace(/%2f/ig, '/').replace(/%5c/ig, '\\');
      redirect = listener.pathWithEscapedSlashesAction === 'UNESCAPE_AND_REDIRECT';
    }
  }
  if (listener.normalizePath) {
    path = normalizeRfc3986Path(path);
  }
  if (listener.mergeSlashes && path !== '*') path = path.replace(/\/{2,}/g, '/');
  const updatedTarget = `${targetParts.prefix}${path}${targetParts.suffix}`;
  if (updatedTarget !== target) request.url = updatedTarget;
  if (redirect && isGrpcRequest(request.headers)) return { kind: 'reject' };
  if (redirect) return { kind: 'redirect', location: `${path}${targetParts.suffix}` };
  return { kind: 'continue' };
}

function writeHttpPathPolicyResponse(
  response: ProxyHttpResponse,
  result: Exclude<HttpPathPolicyResult, { kind: 'continue' }>,
  listener: HttpListener,
  requestHeaders: IncomingHttpHeaders,
): void {
  if (result.kind === 'reject') {
    responseError(response, result.status ?? 400, '', listener, requestHeaders);
    return;
  }
  const headers = applyHttpFilterResponseHeaders(listener, {
    location: result.location,
    'content-length': '0',
  }, undefined, 307);
  writeHttpResponseHead(response, 307, applyServerHeader(applyRequestIdResponse(headers, requestHeaders, listener), listener));
  response.end();
}

function writeSocketPathPolicyResponse(
  socket: Duplex,
  result: Exclude<HttpPathPolicyResult, { kind: 'continue' }>,
  listener: HttpListener,
  requestHeaders: IncomingHttpHeaders,
): void {
  if (result.kind === 'reject') {
    connectErrorResponse(socket, result.status ?? 400, '', listener, requestHeaders);
    return;
  }
  const headers = applyHttpFilterResponseHeaders(listener, {
    location: result.location,
    'content-length': '0',
  }, undefined, 307);
  socketHttpResponse(socket, 307, applyServerHeader(applyRequestIdResponse(headers, requestHeaders, listener), listener), Buffer.alloc(0));
}

interface XfccCertificateDetails {
  by: string[];
  hash: string;
  subject?: string;
  cert?: string;
  chain?: string[];
  uri: string[];
  dns: string[];
  issuer?: string;
}

function certificatePem(certificateDer: Buffer): string {
  const encoded = certificateDer.toString('base64');
  const lines = encoded.match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
}

function forwardClientCertMatcherHeaderValue(request: ProxyHttpRequest, headerName: string): string | undefined {
  let value = request.headers[headerName];
  if (headerName === ':method') value = request.method;
  else if (headerName === ':path') value = request.headers[':path'] ?? request.url;
  else if (headerName === ':authority') {
    value = request.headers[':authority']
      ?? (isHttp2Request(request) ? request.authority : undefined)
      ?? request.headers.host;
  } else if (headerName === ':scheme') {
    value = request.headers[':scheme'] ?? requestScheme(request);
  } else {
    const repeatedValues: string[] = [];
    for (let index = 0; index < request.rawHeaders.length; index += 2) {
      if (request.rawHeaders[index].toLowerCase() === headerName) repeatedValues.push(request.rawHeaders[index + 1]);
    }
    if (repeatedValues.length > 0) return repeatedValues.join(',');
  }
  return Array.isArray(value) ? value.join(',') : value;
}

function forwardClientCertMatcherPredicateMatches(
  predicate: ForwardClientCertMatcherPredicate,
  request: ProxyHttpRequest,
): boolean {
  if (predicate.kind === 'or') {
    return predicate.predicates.some((entry) => forwardClientCertMatcherPredicateMatches(entry, request));
  }
  if (predicate.kind === 'and') {
    return predicate.predicates.every((entry) => forwardClientCertMatcherPredicateMatches(entry, request));
  }
  if (predicate.kind === 'not') {
    return !forwardClientCertMatcherPredicateMatches(predicate.predicate, request);
  }
  const value = forwardClientCertMatcherHeaderValue(request, predicate.headerName);
  return value !== undefined && stringMatcherMatches(predicate.matcher, value);
}

function evaluateForwardClientCertMatcherOnMatch(
  onMatch: ForwardClientCertMatcherOnMatch | undefined,
  request: ProxyHttpRequest,
): ForwardClientCertAction | undefined {
  if (onMatch === undefined) return undefined;
  const action = onMatch.kind === 'action'
    ? onMatch.action
    : evaluateForwardClientCertMatcher(onMatch.matcher, request);
  return onMatch.keepMatching ? undefined : action;
}

function evaluateForwardClientCertMatcher(
  matcher: ForwardClientCertMatcher,
  request: ProxyHttpRequest,
): ForwardClientCertAction | undefined {
  if (matcher.kind === 'list') {
    for (const entry of matcher.matchers) {
      if (!forwardClientCertMatcherPredicateMatches(entry.predicate, request)) continue;
      const action = evaluateForwardClientCertMatcherOnMatch(entry.onMatch, request);
      if (action !== undefined) return action;
    }
    return evaluateForwardClientCertMatcherOnMatch(matcher.onNoMatch, request);
  }

  const value = forwardClientCertMatcherHeaderValue(request, matcher.headerName);
  if (value !== undefined) {
    let selected = matcher.matches.get(value);
    if (selected === undefined && matcher.matchType === 'prefix') {
      let longestPrefixLength = -1;
      for (const [prefix, onMatch] of matcher.matches) {
        if (!value.startsWith(prefix) || prefix.length <= longestPrefixLength) continue;
        longestPrefixLength = prefix.length;
        selected = onMatch;
      }
    }
    const action = evaluateForwardClientCertMatcherOnMatch(selected, request);
    if (action !== undefined) return action;
  }
  return evaluateForwardClientCertMatcherOnMatch(matcher.onNoMatch, request);
}

function forwardedClientCertificateDetails(
  request: ProxyHttpRequest,
  listener: HttpListener,
  config = listener.setCurrentClientCertDetails,
): XfccCertificateDetails | undefined {
  const socket = requestSocket(request);
  if (!(socket instanceof TLSSocket)) return undefined;
  const peerCertificate = socket.getPeerCertificate(true);
  const certificateDer = peerCertificate?.raw;
  if (certificateDer === undefined || certificateDer.length === 0) return undefined;

  const clientCertificate = new X509Certificate(certificateDer);
  const clientSans = certificateSubjectAltNames(certificateDer);
  const proxyCertificate = socket.getX509Certificate();
  const by = proxyCertificate === undefined
    ? []
    : certificateSubjectAltNames(proxyCertificate.raw)
      .filter((san) => san.type === 'URI')
      .map((san) => san.value);
  const uri = clientSans.filter((san) => san.type === 'URI').map((san) => san.value);
  const dns = clientSans.filter((san) => san.type === 'DNS').map((san) => san.value);
  let chain: string[] | undefined;
  let cert: string | undefined;
  if (config?.cert === true || config?.chain === true) {
    const rawChain: Buffer[] = [];
    const seen = new Set<string>();
    let current = peerCertificate;
    while (current?.raw !== undefined && current.raw.length > 0) {
      const fingerprint = current.raw.toString('base64');
      if (seen.has(fingerprint)) break;
      seen.add(fingerprint);
      rawChain.push(current.raw);
      const issuer = current.issuerCertificate;
      if (issuer === undefined || issuer === current) break;
      current = issuer;
    }
    if (config.cert === true) cert = certificatePem(certificateDer);
    if (config.chain === true) chain = rawChain.map(certificatePem);
  }
  return {
    by,
    hash: createHash('sha256').update(certificateDer).digest('hex'),
    ...(config?.subject === true && clientCertificate.subject !== '' ? { subject: clientCertificate.subject } : {}),
    ...(cert === undefined ? {} : { cert }),
    ...(chain === undefined ? {} : { chain }),
    uri: config?.uri === true ? uri : [],
    dns: config?.dns === true ? dns : [],
    ...(config?.issuer === true && clientCertificate.issuer !== '' ? { issuer: clientCertificate.issuer } : {}),
  };
}

function encodeXfccTextValue(value: string, alwaysQuote = false): string {
  if (!alwaysQuote && !/[;,=\"]/.test(value)) return value;
  return `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;
}

function textXfccEntry(details: XfccCertificateDetails): string {
  const fields: string[] = [];
  for (const value of details.by) fields.push(`By=${encodeXfccTextValue(value)}`);
  fields.push(`Hash=${details.hash}`);
  if (details.subject !== undefined) fields.push(`Subject=${encodeXfccTextValue(details.subject, true)}`);
  for (const value of details.uri) fields.push(`URI=${encodeXfccTextValue(value)}`);
  for (const value of details.dns) fields.push(`DNS=${encodeXfccTextValue(value)}`);
  if (details.cert !== undefined) fields.push(`Cert=${encodeXfccTextValue(encodeURIComponent(details.cert), true)}`);
  if (details.chain !== undefined) {
    fields.push(`Chain=${encodeXfccTextValue(encodeURIComponent(details.chain.join('')), true)}`);
  }
  if (details.issuer !== undefined) fields.push(`Issuer=${encodeXfccTextValue(details.issuer, true)}`);
  return fields.join(';');
}

function jsonXfccEntry(details: XfccCertificateDetails): Record<string, string | string[]> {
  return {
    ...(details.by.length === 0 ? {} : { by: details.by }),
    hash: details.hash,
    ...(details.subject === undefined ? {} : { subject: details.subject }),
    ...(details.uri.length === 0 ? {} : { uri: details.uri }),
    ...(details.dns.length === 0 ? {} : { dns: details.dns }),
    ...(details.cert === undefined ? {} : { cert: details.cert }),
    ...(details.chain === undefined || details.chain.length === 0 ? {} : { chain: details.chain }),
    ...(details.issuer === undefined ? {} : { issuer: details.issuer }),
  };
}

function setXfccHeader(
  headers: IncomingHttpHeaders,
  details: XfccCertificateDetails,
  format: 'TEXT' | 'JSON',
  existingHeader?: string,
): void {
  if (existingHeader === undefined || existingHeader === '') {
    headers['x-forwarded-client-cert'] = format === 'JSON'
      ? JSON.stringify([jsonXfccEntry(details)])
      : textXfccEntry(details);
    return;
  }
  if (existingHeader.startsWith('[') && existingHeader.endsWith(']')) {
    try {
      const existing = JSON.parse(existingHeader) as unknown;
      if (Array.isArray(existing)) {
        headers['x-forwarded-client-cert'] = JSON.stringify([...existing, jsonXfccEntry(details)]);
        return;
      }
    } catch {
      // Preserve malformed existing values as text while appending the current certificate entry.
    }
  }
  headers['x-forwarded-client-cert'] = `${existingHeader},${textXfccEntry(details)}`;
}

function applyForwardClientCertDetails(
  request: ProxyHttpRequest,
  listener: HttpListener,
  headers: IncomingHttpHeaders,
): void {
  const matcherAction = listener.forwardClientCertMatcher === undefined
    ? undefined
    : evaluateForwardClientCertMatcher(listener.forwardClientCertMatcher, request);
  const mode = matcherAction?.forwardClientCertDetails ?? listener.forwardClientCertDetails ?? 'SANITIZE';
  const setCurrentClientCertDetails = matcherAction === undefined
    ? listener.setCurrentClientCertDetails
    : matcherAction.setCurrentClientCertDetails;
  const currentValue = headers['x-forwarded-client-cert'];
  const existingHeader = Array.isArray(currentValue) ? currentValue.join(',') : currentValue;
  const socket = requestSocket(request);
  const peerCertificate = socket instanceof TLSSocket ? socket.getPeerCertificate() : undefined;
  const hasClientCertificate = peerCertificate?.raw !== undefined && peerCertificate.raw.length > 0;
  if (mode === 'SANITIZE') {
    delete headers['x-forwarded-client-cert'];
    return;
  }
  if (mode === 'ALWAYS_FORWARD_ONLY') return;
  if (!hasClientCertificate) {
    delete headers['x-forwarded-client-cert'];
    return;
  }
  if (mode === 'FORWARD_ONLY') return;
  const details = forwardedClientCertificateDetails(request, listener, setCurrentClientCertDetails);
  if (details === undefined) {
    delete headers['x-forwarded-client-cert'];
    return;
  }
  if (mode === 'SANITIZE_SET') {
    setXfccHeader(headers, details, setCurrentClientCertDetails?.format ?? 'TEXT');
    return;
  }
  setXfccHeader(headers, details, setCurrentClientCertDetails?.format ?? 'TEXT', existingHeader);
}

function hcmRequestHeaders(
  request: ProxyHttpRequest,
  listener: HttpListener,
  serviceCluster: string,
  serviceNode: string | undefined,
): IncomingHttpHeaders {
  const headers: IncomingHttpHeaders = { ...request.headers };
  applyForwardClientCertDetails(request, listener, headers);
  const socket = requestSocket(request);
  const http2Request = isHttp2Request(request);
  const absoluteTarget = absoluteHttp1RequestTarget(request);
  if (absoluteTarget?.kind === 'absolute' && listener.allowAbsoluteUrl) {
    headers.host = absoluteTarget.authority;
  }
  if (http2Request) {
    const authority = request.authority || authorityHeader(headers);
    if (authority !== '') headers.host = authority;
    delete headers[':authority'];
    delete headers[':method'];
    delete headers[':path'];
    delete headers[':protocol'];
    delete headers[':scheme'];
  }
  const authority = authorityHeader(headers);
  if (authority !== '') {
    headers.host = normalizeHostAuthority(authority, listener, socket.localPort).authority;
  }
  const expect = headers.expect;
  if (!listener.proxy100Continue && typeof expect === 'string' && expect.toLowerCase() === '100-continue') {
    delete headers.expect;
  }
  const connectionScheme = socket instanceof TLSSocket ? 'https' : 'http';
  if (listener.useRemoteAddress) {
    if (!listener.skipXffAppend && socket.remoteAddress) {
      const remoteAddress = isLoopbackAddress(socket.remoteAddress) && socket.localAddress
        ? socket.localAddress
        : socket.remoteAddress;
      const rawPriorValues: string[] = [];
      for (let index = 0; index < request.rawHeaders.length; index += 2) {
        if (request.rawHeaders[index].toLowerCase() === 'x-forwarded-for') rawPriorValues.push(request.rawHeaders[index + 1]);
      }
      const priorValue = headers['x-forwarded-for'];
      const prior = rawPriorValues.length > 0
        ? rawPriorValues.join(',')
        : Array.isArray(priorValue)
          ? priorValue.join(',')
          : priorValue ?? '';
      headers['x-forwarded-for'] = prior ? `${prior},${remoteAddress}` : remoteAddress;
    }
    if (listener.xffNumTrustedHops === 0 || headers['x-forwarded-proto'] === undefined) {
      headers['x-forwarded-proto'] = connectionScheme;
    }
  } else if (headers['x-forwarded-proto'] === undefined) {
    headers['x-forwarded-proto'] = connectionScheme;
  }
  const schemeToOverwrite = listener.schemeHeaderTransformation?.schemeToOverwrite;
  if (schemeToOverwrite !== undefined) headers['x-forwarded-proto'] = schemeToOverwrite;
  headers[':scheme'] = schemeToOverwrite ?? requestScheme(request, headers);
  const requestId = headers['x-request-id'];
  const firstRequestId = Array.isArray(requestId) ? requestId[0] : requestId;
  if (listener.generateRequestId && (!firstRequestId || (listener.useRemoteAddress && !listener.preserveExternalRequestId))) {
    headers['x-request-id'] = randomUUID();
  }
  if (listener.appendXForwardedPort && headers['x-forwarded-port'] === undefined && socket.localPort !== undefined) {
    headers['x-forwarded-port'] = String(socket.localPort);
  }
  const requestHasForwardedFor = request.headers['x-forwarded-for'] !== undefined;
  const remoteIsInternal = (listener.internalAddressConfig?.unixSockets === true && listener.address.kind === 'pipe')
    || listener.internalAddressConfig?.cidrRanges.some((prefix) =>
      ipAddressMatchesPrefix(socket.remoteAddress, prefix),
    ) === true;
  const internalRequest = listener.useRemoteAddress && !requestHasForwardedFor && remoteIsInternal;
  const edgeRequest = listener.useRemoteAddress
    && !internalRequest;
  delete headers['x-envoy-internal'];
  if (internalRequest) headers['x-envoy-internal'] = 'true';
  if (!internalRequest) {
    delete headers['x-envoy-ip-tags'];
    for (const headerName of listener.internalOnlyHeaders ?? []) delete headers[headerName];
  }
  if (edgeRequest) {
    delete headers['x-envoy-downstream-service-cluster'];
    delete headers['x-envoy-downstream-service-node'];
  }
  if (listener.addUserAgent === true) {
    headers['x-envoy-downstream-service-cluster'] = serviceCluster;
    const userAgent = firstHeaderValue(headers, 'user-agent');
    if (userAgent === undefined || userAgent === '') headers['user-agent'] = serviceCluster;
    if (serviceNode !== undefined && serviceNode.length > 0) {
      headers['x-envoy-downstream-service-node'] = serviceNode;
    }
  }
  return appendViaHeader(headers, listener.via);
}

interface RequestTargetParts {
  path: string;
  query: string;
}

function requestTargetParts(target: string): RequestTargetParts {
  const absoluteUri = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/.exec(target);
  let value = absoluteUri ? target.slice(absoluteUri[0].length) : target;
  if (value === '' || value.startsWith('?') || value.startsWith('#')) value = `/${value}`;
  const queryStart = value.indexOf('?');
  let path = queryStart === -1 ? value : value.slice(0, queryStart);
  const fragmentStart = path.indexOf('#');
  if (fragmentStart !== -1) path = path.slice(0, fragmentStart);
  return {
    path: path || '/',
    query: queryStart === -1 ? '' : value.slice(queryStart),
  };
}

function decodeQueryParameterValue(value: string): string {
  return value.replace(/(?:%[0-9a-f]{2})+/gi, (encoded) => {
    try {
      return decodeURIComponent(encoded);
    } catch {
      return encoded.replace(/%([0-9a-f]{2})/gi, (_match, byte: string) => String.fromCharCode(Number.parseInt(byte, 16)));
    }
  });
}

function encodeQueryParameterValue(value: string): string {
  let encoded = '';
  for (const character of value) {
    const codePoint = character.codePointAt(0)!;
    if (codePoint > 0x7f || /[A-Za-z0-9*._-]/.test(character)) {
      encoded += character;
    } else {
      for (const byte of Buffer.from(character, 'utf8')) encoded += `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
    }
  }
  return encoded;
}

function applyQueryParameterMutations(
  requestTarget: string,
  mutations: QueryParameterMutationOperation[] | undefined,
  headers: IncomingHttpHeaders,
  request: ProxyHttpRequest,
  routeName?: string,
  downstreamRemote?: FormatterDownstreamAddress,
  dynamicMetadata?: ReadonlyMap<string, Record<string, unknown>>,
  metadataContext?: Pick<HeaderMutationFormatterContext, 'routeMetadata' | 'virtualHostMetadata' | 'listenerMetadata' | 'listenerFilterChainMetadata'>,
): string {
  if (mutations === undefined || mutations.length === 0) return requestTarget;
  interface QueryParameterValueState {
    encodedValue: string;
  }
  interface QueryParameterState {
    encodedName: string;
    values: QueryParameterValueState[];
  }
  const queryStart = requestTarget.indexOf('?');
  const parameters = new Map<string, QueryParameterState>();
  if (queryStart !== -1) {
    const query = requestTarget.slice(queryStart + 1);
    let start = 0;
    while (start < query.length) {
      const separator = query.indexOf('&', start);
      const end = separator === -1 ? query.length : separator;
      const parameter = query.slice(start, end);
      const equals = parameter.indexOf('=');
      const encodedName = equals === -1 ? parameter : parameter.slice(0, equals);
      const name = decodeQueryParameterValue(encodedName);
      const encodedValue = equals === -1 ? '' : parameter.slice(equals + 1);
      const existing = parameters.get(name);
      const entry = existing ?? { encodedName, values: [] };
      entry.values.push({ encodedValue });
      if (existing === undefined) parameters.set(name, entry);
      if (separator === -1) break;
      start = separator + 1;
    }
  }

  for (const mutation of mutations) {
    if (mutation.kind === 'remove') {
      parameters.delete(mutation.key);
      continue;
    }
    const existing = parameters.get(mutation.key);
    if (mutation.action === 'ADD_IF_ABSENT' && existing !== undefined) continue;
    if (mutation.action === 'OVERWRITE_IF_EXISTS' && existing === undefined) continue;
    const value = formatHeaderMutationTemplate(mutation.value, {
      request,
      requestHeaders: headers,
      dynamicMetadata,
      ...metadataContext,
      routeName,
      downstreamRemote,
      target: 'request_headers',
    });
    const valueState = { encodedValue: encodeQueryParameterValue(value) };
    if (mutation.action === 'APPEND_IF_EXISTS_OR_ADD') {
      if (existing === undefined) {
        parameters.set(mutation.key, {
          encodedName: encodeQueryParameterValue(mutation.key),
          values: [valueState],
        });
      } else {
        existing.values.push(valueState);
      }
    } else {
      parameters.set(mutation.key, {
        encodedName: existing?.encodedName ?? encodeQueryParameterValue(mutation.key),
        values: [valueState],
      });
    }
  }

  let output = queryStart === -1 ? requestTarget : requestTarget.slice(0, queryStart);
  let first = true;
  for (const { encodedName, values } of parameters.values()) {
    for (const value of values) {
      output += `${first ? '?' : '&'}${encodedName}=${value.encodedValue}`;
      first = false;
    }
  }
  return output;
}

function queryParameters(pathAndQuery: string): Map<string, string[]> {
  const queryStart = pathAndQuery.indexOf('?');
  const parameters = new Map<string, string[]>();
  if (queryStart === -1) return parameters;
  for (const parameter of pathAndQuery.slice(queryStart + 1).split('&')) {
    if (parameter.length === 0) continue;
    const separator = parameter.indexOf('=');
    const name = separator === -1 ? parameter : parameter.slice(0, separator);
    const value = separator === -1 ? '' : parameter.slice(separator + 1);
    const values = parameters.get(name);
    if (values) values.push(value);
    else parameters.set(name, [value]);
  }
  return parameters;
}

function selectVirtualHost(virtualHosts: VirtualHost[], host: string): VirtualHost | undefined {
  for (const virtualHost of virtualHosts) {
    if (virtualHost.domains.includes(host)) return virtualHost;
  }
  let bestSuffix: VirtualHost | undefined;
  let bestSuffixLength = -1;
  let bestPrefix: VirtualHost | undefined;
  let bestPrefixLength = -1;
  for (const virtualHost of virtualHosts) {
    for (const domain of virtualHost.domains) {
      if (domain.startsWith('*.')) {
        const suffix = domain.slice(1);
        if (host.length > suffix.length && host.endsWith(suffix) && suffix.length > bestSuffixLength) {
          bestSuffix = virtualHost;
          bestSuffixLength = suffix.length;
        }
      } else if (domain.endsWith('.*')) {
        const prefix = domain.slice(0, -1);
        if (host.length > prefix.length && host.startsWith(prefix) && prefix.length > bestPrefixLength) {
          bestPrefix = virtualHost;
          bestPrefixLength = prefix.length;
        }
      }
    }
  }
  if (bestSuffix) return bestSuffix;
  if (bestPrefix) return bestPrefix;
  return virtualHosts.find((virtualHost) => virtualHost.domains.includes('*'));
}

function selectVirtualHostRoute(
  virtualHost: VirtualHost | undefined,
  request: ProxyHttpRequest,
  effectiveHeaders: IncomingHttpHeaders,
  ignorePathParameters: boolean,
  runtimeLayers: ProxyConfig['runtimeLayers'],
  grpcWebFilterEnabled = false,
  preferEffectiveHeaderMatches = false,
  dynamicMetadata: ReadonlyMap<string, Record<string, unknown>> = new Map(),
  filterState: ReadonlyMap<string, string> = new Map(),
): HttpRoute | undefined {
  if (virtualHost === undefined) return undefined;
  const forwardedScheme = firstHeaderValue(effectiveHeaders, 'x-forwarded-proto')
    ?.split(',')[0]
    ?.trim()
    .toLowerCase();
  const isInternalRequest = firstHeaderValue(effectiveHeaders, 'x-envoy-internal')?.trim().toLowerCase() === 'true';
  const requiresTls = forwardedScheme !== undefined
    && forwardedScheme !== ''
    && forwardedScheme !== 'https'
    && (virtualHost.requireTls === 'ALL' || virtualHost.requireTls === 'EXTERNAL_ONLY' && !isInternalRequest);
  if (requiresTls) {
    return {
      match: {
        kind: 'prefix',
        value: '',
        caseSensitive: true,
        grpc: false,
        headers: [],
        queryParameters: [],
        dynamicMetadata: [],
      },
      action: { kind: 'redirect', status: 301, scheme: 'https', stripQuery: false },
      ...(virtualHost.headerMutationLayers === undefined ? {} : { headerMutationLayers: virtualHost.headerMutationLayers }),
    };
  }
  return virtualHost.routes.find((candidate) => routeMatches(
    candidate,
    request,
    effectiveHeaders,
    ignorePathParameters,
    runtimeLayers,
    grpcWebFilterEnabled,
    preferEffectiveHeaderMatches,
    dynamicMetadata,
    filterState,
  ));
}

interface HttpRequestFilterPreview {
  headers: IncomingHttpHeaders;
  dynamicMetadata: Map<string, Record<string, unknown>>;
  filterState: Map<string, string>;
  preferEffectiveHeaderMatches: boolean;
  ipTaggingRuntimeEnabled: Map<HttpFilterConfig, boolean>;
  credentialDenied: boolean;
  bufferedRequestBody?: Buffer;
  bufferFailure?: Exclude<BufferRequestBodyResult, { kind: 'buffered' }>;
  jsonToMetadataPerRouteConfig?: JsonToMetadataPerRouteConfig;
}

function previewRequestHttpFilters(
  listener: HttpListener,
  request: ProxyHttpRequest,
  headers: IncomingHttpHeaders,
  runtimeLayers: ProxyConfig['runtimeLayers'],
  credentialValues: ReadonlyMap<string, Buffer>,
  upgradeType?: string,
  bufferedRequestBody?: Buffer,
  bodyBufferFailed = false,
  jsonToMetadataPerRouteConfig?: JsonToMetadataPerRouteConfig,
): HttpRequestFilterPreview {
  const configuredHttpFilters = upgradeFilterConfig(listener, upgradeType)?.filters ?? listener.httpFilters;
  const hasRequestPath = request.method !== 'CONNECT'
    || isHttp2Request(request) && firstHeaderValue(request.headers, ':protocol') !== undefined;
  let effectiveHeaders: IncomingHttpHeaders = {
    ...headers,
    ...(hasRequestPath && request.url !== undefined ? { ':path': request.url } : {}),
  };
  let preferEffectiveHeaderMatches = request.headers['x-envoy-ip-tags'] !== undefined
    && headers['x-envoy-ip-tags'] === undefined;
  let dynamicMetadata = new Map<string, Record<string, unknown>>();
  let previewBody = bufferedRequestBody;
  let previewBodyBufferFailed = bodyBufferFailed;
  const previewBodyTransforms: HttpBodyTransform[] = [];
  const filterState = new Map<string, string>();
  let routeFilterState = new Map<string, string>();
  const ipTaggingRuntimeEnabled = new Map<HttpFilterConfig, boolean>();
  let credentialDenied = false;
  const downstreamRemote = formatterDownstreamRemoteAddress(request, listener);
  const remoteAddress = downstreamRemote.address;
  for (const configuredFilter of configuredHttpFilters ?? []) {
    const filter = resolveHttpFilterRuntime(configuredFilter, runtimeLayers ?? []);
    if (filter.kind === 'router') break;
    if ('enabled' in filter && !filter.enabled) {
      if (filter.kind === 'ip_tagging') ipTaggingRuntimeEnabled.set(filter, false);
      continue;
    }
    if (filter.kind === 'header_to_metadata') {
      const result = applyHeaderToMetadataRules(effectiveHeaders, dynamicMetadata, filter.config, 'request');
      effectiveHeaders = result.headers;
      dynamicMetadata = result.dynamicMetadata;
      if (result.removedHeaders.length > 0) preferEffectiveHeaderMatches = true;
    } else if (filter.kind === 'json_to_metadata') {
      if (jsonToMetadataPerRouteConfig?.disabled === true) continue;
      const config = jsonToMetadataPerRouteConfig?.disabled === false
        ? jsonToMetadataPerRouteConfig.config
        : filter.config;
      if (config.requestRules !== undefined) {
        if (previewBody !== undefined && previewBodyTransforms.length > 0) {
          try {
            previewBody = transformBodySync(previewBody, previewBodyTransforms);
          } catch {
            previewBody = Buffer.from('{');
            previewBodyBufferFailed = true;
          }
          previewBodyTransforms.length = 0;
        }
        const result = applyJsonToMetadataRules(
          effectiveHeaders,
          previewBodyBufferFailed ? Buffer.from('{') : previewBody,
          dynamicMetadata,
          config.requestRules,
          'request',
          listener.statPrefix,
        );
        dynamicMetadata = result.dynamicMetadata;
      }
    } else if (filter.kind === 'set_metadata') {
      dynamicMetadata = applySetMetadata(filter.config, dynamicMetadata);
    } else if (filter.kind === 'set_filter_state' && filter.enabled) {
      applySetFilterStateValues(filter.config.values, filterState, {
        request,
        requestHeaders: effectiveHeaders,
        dynamicMetadata,
        listenerMetadata: listener.listenerMetadata,
        listenerFilterChainMetadata: listener.filterChainMetadata,
        downstreamRemote,
      });
      if (filter.config.clearRouteCache) routeFilterState = new Map(filterState);
    } else if (filter.kind === 'ip_tagging') {
      const fraction = runtimeFractionPerMillion(runtimeLayers ?? [], 'ip_tagging.http_filter_enabled', 1_000_000);
      const runtimeEnabled = randomInt(1_000_000) < fraction;
      ipTaggingRuntimeEnabled.set(filter, runtimeEnabled);
      const result = applyIpTagging(
        filter.config,
        effectiveHeaders,
        remoteAddress,
        firstHeaderValue(effectiveHeaders, 'x-envoy-internal')?.trim().toLowerCase() === 'true',
        runtimeEnabled,
        listener.statPrefix,
      );
      effectiveHeaders = result.headers;
      if (result.headersChanged) preferEffectiveHeaderMatches = true;
    } else if (filter.kind === 'credential_injector') {
      const currentValue = effectiveHeaders[filter.config.credential.headerName];
      const result = injectGenericCredential(
        effectiveHeaders,
        filter.config,
        credentialValues.get(filter.config.credential.secret.name),
      );
      effectiveHeaders = result.headers;
      const injectedValue = effectiveHeaders[filter.config.credential.headerName];
      if (Array.isArray(currentValue) || currentValue !== injectedValue) preferEffectiveHeaderMatches = true;
      credentialDenied = result.denied;
      if (credentialDenied) break;
    } else if (filter.kind === 'grpc_http1_bridge') {
      const requestPath = firstHeaderValue(effectiveHeaders, ':path');
      const upgradedProtobuf = filter.config.upgradeProtobufToGrpc
        && requestPath !== undefined
        && firstHeaderValue(effectiveHeaders, 'content-type') === 'application/x-protobuf';
      if (upgradedProtobuf) {
        effectiveHeaders['content-type'] = 'application/grpc';
        delete effectiveHeaders['content-length'];
        preferEffectiveHeaderMatches = true;
      }
      if (!isHttp2Request(request) && upgradedProtobuf && requestHasBody(request, effectiveHeaders)) {
        previewBodyTransforms.push({
          kind: 'grpc_frame_encode',
          maxBytes: listener.perConnectionBufferLimitBytes ?? 1_048_576,
        });
      }
    } else if (filter.kind === 'body_size_limit') {
      previewBodyTransforms.push({ kind: 'body_size_limit', maxRequestBytes: filter.config.maxRequestBytes });
    } else if (filter.kind === 'compressor') {
      if (filter.config.requestEnabled && requestCompressionEligible(request, effectiveHeaders, filter.config)) {
        effectiveHeaders['content-encoding'] = 'gzip';
        delete effectiveHeaders['content-length'];
        previewBodyTransforms.push({ kind: 'compress', config: filter.config.gzip });
      }
    } else if (filter.kind === 'decompressor') {
      const shouldDecompress = requestDecompressionEligible(request, headers, effectiveHeaders, filter.config);
      if (filter.config.responseEnabled && filter.config.advertiseAcceptEncoding) {
        effectiveHeaders['accept-encoding'] = addEncodingToAcceptEncoding(
          firstHeaderValue(effectiveHeaders, 'accept-encoding'),
          'gzip',
        );
      }
      if (shouldDecompress) {
        removeFirstContentEncoding(effectiveHeaders);
        delete effectiveHeaders['content-length'];
        previewBodyTransforms.push({ kind: 'decompress', config: filter.config.gzip, statsPrefix: '' });
      }
    } else if (filter.kind === 'grpc_web') {
      const contentType = firstHeaderValue(effectiveHeaders, 'content-type');
      if (contentType !== undefined && grpcWebRequestContentTypes.has(contentType)) {
        const textRequest = contentType === 'application/grpc-web-text'
          || contentType === 'application/grpc-web-text+proto';
        delete effectiveHeaders['content-length'];
        effectiveHeaders['content-type'] = 'application/grpc';
        effectiveHeaders.te = 'trailers';
        if ((firstHeaderValue(effectiveHeaders, 'grpc-accept-encoding') ?? '') === '') {
          effectiveHeaders['grpc-accept-encoding'] = 'identity';
        }
        if (textRequest) previewBodyTransforms.push({ kind: 'grpc_web_text_decode' });
      }
    }
  }
  return {
    headers: effectiveHeaders,
    dynamicMetadata,
    filterState: routeFilterState,
    preferEffectiveHeaderMatches,
    ipTaggingRuntimeEnabled,
    credentialDenied,
    ...(bufferedRequestBody === undefined ? {} : { bufferedRequestBody }),
  };
}

function jsonToMetadataHasRequestRules(
  config: JsonToMetadataPerRouteConfig | undefined,
): boolean {
  return config?.disabled === false
    && config.config.requestRules !== undefined
    && config.config.requestRules.rules.length > 0;
}

function listenerHasJsonToMetadataRequestRules(
  listener: HttpListener,
  upgradeType?: string,
): boolean {
  const filters = upgradeFilterConfig(listener, upgradeType)?.filters ?? listener.httpFilters ?? [];
  if (filters.some((filter) => filter.kind === 'json_to_metadata' && filter.enabled
    && filter.config.requestRules !== undefined
    && filter.config.requestRules.rules.length > 0)) return true;
  if (jsonToMetadataHasRequestRules(listener.jsonToMetadataPerRouteConfig)) return true;
  for (const virtualHost of listener.virtualHosts) {
    if (jsonToMetadataHasRequestRules(virtualHost.jsonToMetadataPerRouteConfig)) return true;
    for (const route of virtualHost.routes) {
      if (jsonToMetadataHasRequestRules(route.jsonToMetadataPerRouteConfig)) return true;
      if (route.action.kind === 'weighted_clusters'
        && route.action.clusters.some((cluster) => jsonToMetadataHasRequestRules(cluster.jsonToMetadataPerRouteConfig))) return true;
    }
  }
  return false;
}

async function previewRequestHttpFiltersWithBody(
  listener: HttpListener,
  request: ProxyHttpRequest,
  headers: IncomingHttpHeaders,
  runtimeLayers: ProxyConfig['runtimeLayers'],
  credentialValues: ReadonlyMap<string, Buffer>,
  upgradeType?: string,
): Promise<HttpRequestFilterPreview> {
  let bufferedRequestBody: Buffer | undefined;
  let bufferFailure: Exclude<BufferRequestBodyResult, { kind: 'buffered' }> | undefined;
  if (listenerHasJsonToMetadataRequestRules(listener, upgradeType) && requestHasBody(request, headers)) {
    const result = await bufferRequestBody(
      request,
      [],
      Number.MAX_SAFE_INTEGER,
      () => undefined,
    );
    if (result.kind === 'buffered') bufferedRequestBody = result.body;
    else bufferFailure = result;
  }
  const preview = previewRequestHttpFilters(
    listener,
    request,
    headers,
    runtimeLayers,
    credentialValues,
    upgradeType,
    bufferedRequestBody,
    bufferFailure !== undefined,
  );
  if (bufferFailure !== undefined) preview.bufferFailure = bufferFailure;
  return preview;
}

function refreshRouteForJsonToMetadataPerRouteConfig(
  listener: HttpListener,
  request: ProxyHttpRequest,
  headers: IncomingHttpHeaders,
  runtimeLayers: ProxyConfig['runtimeLayers'],
  credentialValues: ReadonlyMap<string, Buffer>,
  preview: HttpRequestFilterPreview,
  virtualHost: VirtualHost | undefined,
  initialRoute: HttpRoute | undefined,
  upgradeType?: string,
): { preview: HttpRequestFilterPreview; route: HttpRoute | undefined; weightedCluster: WeightedCluster | undefined } {
  const initialWeightedCluster = initialRoute?.action.kind === 'weighted_clusters'
    ? selectWeightedCluster(initialRoute.action, preview.headers, request, initialRoute.hashPolicies ?? [], runtimeLayers)
    : undefined;
  const jsonToMetadataPerRouteConfig = [
    initialWeightedCluster?.jsonToMetadataPerRouteConfig,
    initialRoute?.jsonToMetadataPerRouteConfig,
    virtualHost?.jsonToMetadataPerRouteConfig,
    listener.jsonToMetadataPerRouteConfig,
  ].find((config): config is JsonToMetadataPerRouteConfig => config !== undefined);
  if (jsonToMetadataPerRouteConfig === undefined) {
    return { preview, route: initialRoute, weightedCluster: initialWeightedCluster };
  }
  const refreshedPreview = previewRequestHttpFilters(
    listener,
    request,
    headers,
    runtimeLayers,
    credentialValues,
    upgradeType,
    preview.bufferedRequestBody,
    preview.bufferFailure !== undefined,
    jsonToMetadataPerRouteConfig,
  );
  refreshedPreview.jsonToMetadataPerRouteConfig = jsonToMetadataPerRouteConfig;
  if (preview.bufferFailure !== undefined) refreshedPreview.bufferFailure = preview.bufferFailure;
  const route = selectVirtualHostRoute(
    virtualHost,
    request,
    refreshedPreview.headers,
    listener.ignorePathParametersInPathMatching,
    runtimeLayers,
    (upgradeFilterConfig(listener, upgradeType)?.filters ?? listener.httpFilters)?.some((filter) =>
      filter.kind === 'grpc_web' && filter.enabled) === true,
    listener.addUserAgent === true || listener.useRemoteAddress || refreshedPreview.preferEffectiveHeaderMatches,
    refreshedPreview.dynamicMetadata,
    refreshedPreview.filterState,
  );
  const weightedCluster = route?.action.kind === 'weighted_clusters'
    ? selectWeightedCluster(route.action, refreshedPreview.headers, request, route.hashPolicies ?? [], runtimeLayers)
    : undefined;
  return { preview: refreshedPreview, route, weightedCluster };
}

function headerMatches(
  request: ProxyHttpRequest,
  effectiveHeaders: IncomingHttpHeaders,
  matchers: HeaderMatch[],
  method: string,
  authority: string,
  path: string,
  preferEffectiveHeaders = false,
): boolean {
  return matchers.every((matcher) => {
    let value: string | string[] | undefined;
    if (matcher.name === ':method') value = method;
    else if (matcher.name === ':authority') value = authority;
    else if (matcher.name === ':path') value = path;
    else if (matcher.name === ':scheme') value = effectiveHeaders[':scheme'] ?? requestScheme(request, effectiveHeaders);
    else if (matcher.name === 'host') value = effectiveHeaders.host;
    else if (matcher.name === 'x-forwarded-for' || matcher.name === 'x-forwarded-proto' || matcher.name === 'x-request-id') value = effectiveHeaders[matcher.name];
    else if (preferEffectiveHeaders) value = effectiveHeaders[matcher.name];
    else {
      const rawValues: string[] = [];
      for (let index = 0; index < request.rawHeaders.length; index += 2) {
        if (request.rawHeaders[index].toLowerCase() === matcher.name) rawValues.push(request.rawHeaders[index + 1]);
      }
      value = rawValues.length > 0 ? rawValues.join(',') : request.headers[matcher.name];
    }
    const wasPresent = value !== undefined;
    if (matcher.kind === 'present') {
      const isPresent = wasPresent || matcher.missingAsEmpty;
      return matcher.invert ? isPresent !== matcher.present : isPresent === matcher.present;
    }
    if (!wasPresent && !matcher.missingAsEmpty) return matcher.invert;
    const normalizedValue = Array.isArray(value) ? value.join(',') : value ?? '';
    let matched: boolean;
    if (matcher.kind === 'range') {
      matched = false;
      if (/^[+-]?\d+$/.test(normalizedValue)) {
        const value = BigInt(normalizedValue);
        const min = -(1n << 63n);
        const max = (1n << 63n) - 1n;
        if (value >= min && value <= max && matcher.range !== undefined) {
          matched = value >= BigInt(matcher.range.start) && value < BigInt(matcher.range.end);
        }
      }
    } else if (matcher.kind === 'regex') {
      matched = safeRegexMatches(matcher.regex!, normalizedValue);
    } else {
      const actual = matcher.ignoreCase ? normalizedValue.toLowerCase() : normalizedValue;
      const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
      matched = stringMatches(matcher.kind, actual, expected);
    }
    return matcher.invert ? !matched : matched;
  });
}

function retryRequestHeadersMatch(
  policy: RetryPolicy,
  request: ProxyHttpRequest,
  effectiveHeaders: IncomingHttpHeaders,
): boolean {
  if (policy.retriableRequestHeaders.length === 0) return true;
  const target = requestTargetParts(firstHeaderValue(effectiveHeaders, ':path') ?? request.url ?? '/');
  return policy.retriableRequestHeaders.some((matcher) => headerMatches(
    request,
    effectiveHeaders,
    [matcher],
    request.method ?? '',
    authorityHeader(effectiveHeaders) || authorityHeader(request.headers),
    `${target.path}${target.query}`,
  ));
}

function responseHeaderMatch(headers: IncomingHttpHeaders, matcher: HeaderMatch): boolean {
  const value = headers[matcher.name];
  const wasPresent = value !== undefined;
  if (matcher.kind === 'present') {
    const isPresent = wasPresent || matcher.missingAsEmpty;
    return matcher.invert ? isPresent !== matcher.present : isPresent === matcher.present;
  }
  if (!wasPresent && !matcher.missingAsEmpty) return matcher.invert;
  const text = Array.isArray(value) ? value.join(',') : value ?? '';
  let matched: boolean;
  if (matcher.kind === 'range') {
    matched = false;
    if (/^[+-]?\d+$/.test(text) && matcher.range !== undefined) {
      const parsed = BigInt(text);
      const minimum = -(1n << 63n);
      const maximum = (1n << 63n) - 1n;
      matched = parsed >= minimum && parsed <= maximum
        && parsed >= BigInt(matcher.range.start)
        && parsed < BigInt(matcher.range.end);
    }
  } else if (matcher.kind === 'regex') {
    matched = safeRegexMatches(matcher.regex!, text);
  } else {
    const actual = matcher.ignoreCase ? text.toLowerCase() : text;
    const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
    matched = stringMatches(matcher.kind, actual, expected);
  }
  return matcher.invert ? !matched : matched;
}

function retryPolicyMatchesResponse(policy: RetryPolicy, status: number, headers: IncomingHttpHeaders): boolean {
  const conditions = new Set(policy.retryOn);
  if (headers['x-envoy-ratelimited'] !== undefined) return conditions.has('envoy-ratelimited');
  const grpcStatusHeader = firstHeaderValue(headers, 'grpc-status');
  const grpcStatus = grpcStatusHeader !== undefined && /^\d+$/.test(grpcStatusHeader)
    ? Number(grpcStatusHeader)
    : undefined;
  return (conditions.has('5xx') && status >= 500 && status <= 599)
    || (conditions.has('gateway-error') && [502, 503, 504].includes(status))
    || (conditions.has('retriable-4xx') && status === 409)
    || (conditions.has('retriable-status-codes') && policy.retriableStatusCodes.includes(status))
    || (conditions.has('retriable-headers') && policy.retriableHeaders.some((matcher) => responseHeaderMatch(headers, matcher)))
    || (grpcStatus === 1 && conditions.has('cancelled'))
    || (grpcStatus === 4 && conditions.has('deadline-exceeded'))
    || (grpcStatus === 8 && conditions.has('resource-exhausted'))
    || (grpcStatus === 14 && conditions.has('unavailable'))
    || (grpcStatus === 13 && conditions.has('internal'));
}

function requestBodyBufferLimit(route: HttpRoute, virtualHost: VirtualHost, listener: HttpListener): number {
  const perConnectionLimit = listener.perConnectionBufferLimitBytes ?? 1_048_576;
  if (route.requestBodyBufferLimit !== undefined) return route.requestBodyBufferLimit;
  if (virtualHost.requestBodyBufferLimit !== undefined) return virtualHost.requestBodyBufferLimit;
  if (route.legacyRequestBodyBufferLimit !== undefined) {
    return Math.min(route.legacyRequestBodyBufferLimit, perConnectionLimit);
  }
  if (virtualHost.legacyRequestBodyBufferLimit !== undefined) {
    return Math.min(virtualHost.legacyRequestBodyBufferLimit, perConnectionLimit);
  }
  return perConnectionLimit;
}

function retryDelayMs(policy: RetryPolicy, retryNumber: number): number {
  const exponentialMultiplier = 2 ** retryNumber - 1;
  const upperBoundExclusive = Math.min(policy.baseIntervalMs * exponentialMultiplier, policy.maxIntervalMs);
  return upperBoundExclusive <= 0 ? 0 : Math.floor(Math.random() * upperBoundExclusive);
}

function stringMatches(kind: 'exact' | 'prefix' | 'suffix' | 'contains', actual: string, expected: string): boolean {
  if (kind === 'exact') return actual === expected;
  if (kind === 'prefix') return actual.startsWith(expected);
  if (kind === 'suffix') return actual.endsWith(expected);
  return actual.includes(expected);
}

function queryParametersMatch(pathAndQuery: string, matchers: HttpRoute['match']['queryParameters']): boolean {
  const parameters = queryParameters(pathAndQuery);
  return matchers.every((matcher) => {
    const values = parameters.get(matcher.name) ?? [];
    if (matcher.kind === 'present') return (values.length > 0) === matcher.present;
    const value = values[0];
    if (value === undefined) return false;
    if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, value);
    const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
    const actual = matcher.ignoreCase ? value.toLowerCase() : value;
    return stringMatches(matcher.kind, actual, expected);
  });
}

function isGrpcRequest(headers: IncomingHttpHeaders): boolean {
  const contentType = headers['content-type'];
  const values = Array.isArray(contentType) ? contentType : contentType === undefined ? [] : [contentType];
  return values.some((value) => {
    const normalized = value.trim().toLowerCase();
    return normalized === 'application/grpc'
      || normalized.startsWith('application/grpc+')
      || normalized.startsWith('application/grpc;');
  });
}

function grpcTimeoutStatus(
  headers: IncomingHttpHeaders,
  runtimeLayers: readonly RuntimeLayerConfig[] | undefined,
): number | undefined {
  if (!isGrpcRequest(headers)) return undefined;
  return runtimeBoolean(
    runtimeLayers ?? [],
    'envoy.reloadable_features.grpc_timeout_returns_deadline_exceeded',
    false,
  ) ? 4 : undefined;
}

function isGrpcWebRequest(headers: IncomingHttpHeaders): boolean {
  const contentType = firstHeaderValue(headers, 'content-type');
  return contentType !== undefined && grpcWebRequestContentTypes.has(contentType);
}

function routeMatches(
  route: HttpRoute,
  request: ProxyHttpRequest,
  effectiveHeaders: IncomingHttpHeaders,
  ignorePathParameters: boolean,
  runtimeLayers: ProxyConfig['runtimeLayers'],
  grpcWebFilterEnabled = false,
  preferEffectiveHeaderMatches = false,
  dynamicMetadata: ReadonlyMap<string, Record<string, unknown>> = new Map(),
  filterState: ReadonlyMap<string, string> = new Map(),
): boolean {
  const target = requestTargetParts(firstHeaderValue(effectiveHeaders, ':path') ?? request.url ?? '/');
  const parameterStart = ignorePathParameters ? target.path.indexOf(';') : -1;
  const routePath = parameterStart === -1 ? target.path : target.path.slice(0, parameterStart);
  const path = route.match.caseSensitive ? routePath : routePath.toLowerCase();
  const expected = route.match.caseSensitive ? route.match.value : route.match.value.toLowerCase();
  const pathMatches = route.match.kind === 'connect'
    ? request.method === 'CONNECT' || request.method === 'CONNECT-UDP'
    : route.match.kind === 'regex'
      ? safeRegexMatches(route.match.regex!, routePath)
      : route.match.kind === 'uri_template'
        ? route.match.uriTemplate !== undefined && safeRegexMatches(route.match.uriTemplate.regex, routePath)
      : route.match.kind === 'path'
        ? path === expected
        : route.match.kind === 'path_separated_prefix'
          ? path === expected || path.startsWith(`${expected}/`)
          : path.startsWith(expected);
  const predicatesMatch = pathMatches
    && (!route.match.grpc || isGrpcRequest(effectiveHeaders)
      || grpcWebFilterEnabled && isGrpcWebRequest(effectiveHeaders))
    && headerMatches(request, effectiveHeaders, route.match.headers, request.method ?? '', authorityHeader(effectiveHeaders) || authorityHeader(request.headers), `${target.path}${target.query}`, preferEffectiveHeaderMatches)
    && queryParametersMatch(`${target.path}${target.query}`, route.match.queryParameters)
    && (route.match.dynamicMetadata ?? []).every((matcher) => dynamicMetadataMatcherMatches(matcher, dynamicMetadata))
    && (route.match.filterState ?? []).every((matcher) => {
      const value = filterState.get(matcher.key);
      return value !== undefined && stringMatcherMatches(matcher.matcher, value);
    });
  if (!predicatesMatch) return false;
  const runtimeFraction = route.match.runtimeFraction;
  if (runtimeFraction === undefined) return true;
  const fractionPerMillion = runtimeFraction.runtimeKey === undefined
    ? runtimeFraction.fractionPerMillion
    : runtimeFractionPerMillion(runtimeLayers ?? [], runtimeFraction.runtimeKey, runtimeFraction.fractionPerMillion);
  return randomInt(1_000_000) < fractionPerMillion;
}

function hasRoutePathRewrite(route: HttpRoute): boolean {
  return (route.action.kind === 'cluster' || route.action.kind === 'weighted_clusters')
    && (route.action.prefixRewrite !== undefined
      || route.action.regexRewrite !== undefined
      || route.action.uriTemplateRewrite !== undefined
      || route.action.pathRewrite !== undefined && route.action.pathRewrite.length > 0);
}

function serializeHttp1Response(status: number, headers: IncomingHttpHeaders, statusMessage?: string, closeConnection = false): Buffer {
  const lines = [`HTTP/1.1 ${status} ${statusMessage || STATUS_CODES[status] || 'Response'}`];
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || (closeConnection && name.toLowerCase() === 'connection')) continue;
    const values = Array.isArray(value) ? value : [value];
    for (const headerValue of values) lines.push(`${name}: ${headerValue}`);
  }
  if (closeConnection) lines.push('connection: close');
  return Buffer.from(`${lines.join('\r\n')}\r\n\r\n`);
}

function connectErrorResponse(
  socket: Duplex,
  status: number,
  message: string,
  listener: HttpListener,
  requestHeaders: IncomingHttpHeaders,
  corsContext?: CorsRequestContext,
  rawBody?: Buffer,
  grpcStatus?: number,
): void {
  if (socket.destroyed) return;
  const body = rawBody ?? Buffer.from(message.length > 0 ? `${message}\n` : '');
  const grpcFaultReply = grpcStatus !== undefined;
  const grpcRequestReply = !grpcFaultReply && isGrpcRequest(requestHeaders);
  const grpcReply = grpcFaultReply || grpcRequestReply;
  const responseBody = grpcReply ? Buffer.alloc(0) : body;
  const outputStatus = grpcReply ? 200 : status;
  const filterContext = responseFilterContext(listener, corsContext, requestHeaders);
  const headers = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, {
    ...(grpcReply
      ? {
        'content-type': 'application/grpc',
        'grpc-status': String(grpcStatus ?? grpcStatusFromHttpStatus(status)),
        ...(body.length === 0 ? {} : { 'grpc-message': encodeGrpcWebMessage(body) }),
      }
      : body.length > 0 ? { 'content-type': 'text/plain; charset=utf-8' } : {}),
    ...(corsContext?.localRateLimitResponseFilter === undefined ? {} : { 'x-envoy-ratelimited': 'true' }),
    'content-length': String(responseBody.length),
  }, filterContext, outputStatus, undefined, responseBody.length), requestHeaders, listener), listener);
  socket.write(serializeHttp1Response(outputStatus, stripHopByHop(headers), undefined, true));
  pipeBufferedResponseBody(responseBody, socket, filterContext);
}

function stripHopByHop(headers: IncomingHttpHeaders): IncomingHttpHeaders {
  const output: IncomingHttpHeaders = { ...headers };
  const connection = headers.connection;
  if (typeof connection === 'string') {
    for (const name of connection.split(',')) delete output[name.trim().toLowerCase()];
  }
  for (const name of hopByHopHeaders) delete output[name];
  return output;
}

function requestUpgradeType(request: IncomingMessage): string | undefined {
  const values: string[] = [];
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    if (request.rawHeaders[index].toLowerCase() === 'upgrade') values.push(request.rawHeaders[index + 1]);
  }
  if (values.length !== 1) return undefined;
  const type = values[0].trim();
  if (type === '' || type.includes(',')) return undefined;
  return type.toLowerCase();
}

function upgradeFilterConfig(listener: HttpListener, upgradeType: string | undefined): HttpUpgradeConfig | undefined {
  if (upgradeType === undefined) return undefined;
  const config = listener.upgradeConfigs.find((candidate) => candidate.upgradeType === upgradeType);
  return (config?.filters?.length ?? 0) > 0 ? config : undefined;
}

function upgradeEnabled(listener: HttpListener, route: HttpRoute, upgradeType: string): boolean {
  const routeConfigs: HttpUpgradeConfig[] = route.action.kind === 'cluster' || route.action.kind === 'weighted_clusters'
    ? route.action.upgradeConfigs
    : [];
  const routeConfig = routeConfigs.find((config) => config.upgradeType === upgradeType);
  if (routeConfig !== undefined) return routeConfig.enabled;
  return listener.upgradeConfigs.some((config) => config.upgradeType === upgradeType && config.enabled);
}

function socketHttpResponse(
  socket: Duplex,
  status: number,
  headers: IncomingHttpHeaders,
  body: Uint8Array,
  context?: CorsRequestContext,
): void {
  if (socket.destroyed) return;
  socket.write(serializeHttp1Response(status, stripHopByHop(headers), undefined, true));
  pipeBufferedResponseBody(body, socket, context);
}

function applyHeaderMutations(
  headers: IncomingHttpHeaders,
  layers: HeaderMutationLayer[] | undefined,
  direction: 'request' | 'response',
  formatterContext?: HeaderMutationFormatterContext,
): IncomingHttpHeaders {
  const output: IncomingHttpHeaders = { ...headers };
  for (const layer of layers ?? []) {
    const removals = direction === 'request' ? layer.requestRemovals : layer.responseRemovals;
    const additions = direction === 'request' ? layer.requestAdditions : layer.responseAdditions;
    const keyRemovals = direction === 'request' ? layer.requestKeyRemovals : layer.responseKeyRemovals;
    const operations = direction === 'request' ? layer.requestOperations : layer.responseOperations;
    for (const name of removals) delete output[name];
    for (const matcher of keyRemovals ?? []) {
      for (const name of Object.keys(output)) {
        if (headerKeyMatches(matcher, name)) delete output[name];
      }
    }
    const hadHeader = new Map(additions.map(({ name }) => [name, output[name] !== undefined]));
    const overwrites: Array<{ name: string; value: string }> = [];
    const appends: Array<{ name: string; value: string }> = [];
    for (const addition of additions) {
      const context = headerMutationFormatterContext(formatterContext, direction === 'request' ? 'request_headers' : 'response_headers', output);
      const value = addition.formatValue ? formatHeaderMutationTemplate(addition.value, context) : addition.value;
      if (value.length === 0 && !addition.keepEmptyValue) continue;
      if (addition.appendAction === 'ADD_IF_ABSENT') {
        if (!hadHeader.get(addition.name)) appends.push({ name: addition.name, value });
      } else if (addition.appendAction === 'OVERWRITE_IF_EXISTS') {
        if (hadHeader.get(addition.name)) overwrites.push({ name: addition.name, value });
      } else if (addition.appendAction === 'OVERWRITE_IF_EXISTS_OR_ADD') {
        overwrites.push({ name: addition.name, value });
      } else {
        appends.push({ name: addition.name, value });
      }
    }
    for (const { name, value } of overwrites) output[name] = value;
    for (const { name, value } of appends) {
      const current = output[name];
      if (current === undefined) output[name] = value;
      else output[name] = Array.isArray(current) ? [...current, value] : [current, value];
    }
    applyHeaderMutationOperations(output, operations, {
      ...formatterContext,
      target: direction === 'request' ? 'request_headers' : 'response_headers',
    });
  }
  return output;
}

function applyRequestHeaderMutations(
  headers: IncomingHttpHeaders,
  layers: HeaderMutationLayer[] | undefined,
  context: CorsRequestContext | undefined,
): IncomingHttpHeaders {
  const output = applyHeaderMutations(headers, layers, 'request', {
    request: context?.request,
    requestHeaders: headers,
    dynamicMetadata: context?.dynamicMetadata,
    filterState: context?.stringFilterState,
    routeMetadata: context?.routeMetadata,
    virtualHostMetadata: context?.virtualHostMetadata,
    listenerMetadata: context?.listenerMetadata,
    listenerFilterChainMetadata: context?.listenerFilterChainMetadata,
    clusterMetadata: context?.clusterMetadata,
    upstreamHostMetadata: context?.upstreamHostMetadata,
    routeName: context?.routeName,
    downstreamRemote: context?.downstreamRemote,
    target: 'request_headers',
  });
  if (context !== undefined) context.requestHeaders = output;
  return output;
}

function applyResponseHeaderMutations(
  headers: IncomingHttpHeaders,
  layers: HeaderMutationLayer[] | undefined,
  context: CorsRequestContext | undefined,
  responseCode?: number,
): IncomingHttpHeaders {
  if (responseCode !== undefined && context !== undefined) context.responseCode = responseCode;
  return applyHeaderMutations(headers, layers, 'response', {
    request: context?.request,
    requestHeaders: context?.requestHeaders,
    responseHeaders: headers,
    dynamicMetadata: context?.dynamicMetadata,
    filterState: context?.stringFilterState,
    routeMetadata: context?.routeMetadata,
    virtualHostMetadata: context?.virtualHostMetadata,
    listenerMetadata: context?.listenerMetadata,
    listenerFilterChainMetadata: context?.listenerFilterChainMetadata,
    clusterMetadata: context?.clusterMetadata,
    upstreamHostMetadata: context?.upstreamHostMetadata,
    routeName: context?.routeName,
    responseCode: responseCode ?? context?.responseCode,
    downstreamRemote: context?.downstreamRemote,
    target: 'response_headers',
  });
}

function applyHeaderMutationOperations(
  headers: IncomingHttpHeaders,
  operations: HeaderMutationOperation[] | undefined,
  formatterContext?: HeaderMutationFormatterContext,
): IncomingHttpHeaders {
  const output = headers;
  for (const operation of operations ?? []) {
    if (operation.kind === 'remove') {
      delete output[operation.name];
    } else if (operation.kind === 'remove_on_match') {
      for (const name of Object.keys(output)) {
        if (headerKeyMatches(operation.matcher, name)) delete output[name];
      }
    } else {
      const context = headerMutationFormatterContext(formatterContext, formatterContext?.target, output);
      const value = operation.header.formatValue
        ? formatHeaderMutationTemplate(operation.header.value, context)
        : operation.header.value;
      applyOrderedHeaderAddition(output, { ...operation.header, value });
    }
  }
  return output;
}

function headerMutationFormatterContext(
  context: HeaderMutationFormatterContext | undefined,
  target: HeaderMutationFormatterContext['target'],
  headers: IncomingHttpHeaders,
): HeaderMutationFormatterContext {
  const output = { ...context, target };
  if (target === 'request_headers') output.requestHeaders = headers;
  else if (target === 'response_headers') output.responseHeaders = headers;
  else if (target === 'response_trailers') output.responseTrailers = headers;
  return output;
}

function applyOrderedHeaderAddition(headers: IncomingHttpHeaders, addition: HeaderAddition): void {
  if (addition.value.length === 0 && !addition.keepEmptyValue) return;
  const current = headers[addition.name];
  if (addition.appendAction === 'ADD_IF_ABSENT') {
    if (current === undefined) headers[addition.name] = addition.value;
    return;
  }
  if (addition.appendAction === 'OVERWRITE_IF_EXISTS') {
    if (current !== undefined) headers[addition.name] = addition.value;
    return;
  }
  if (addition.appendAction === 'OVERWRITE_IF_EXISTS_OR_ADD' || current === undefined) {
    headers[addition.name] = addition.value;
    return;
  }
  headers[addition.name] = Array.isArray(current) ? [...current, addition.value] : [current, addition.value];
}

function headerKeyMatches(matcher: HeaderKeyMatcher, headerName: string): boolean {
  if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, headerName);
  const actual = matcher.ignoreCase ? headerName.toLowerCase() : headerName;
  const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
  return stringMatches(matcher.kind, actual, expected);
}

function applyRequestMirrorHeaderMutations(
  headers: IncomingHttpHeaders,
  mutations: RequestMirrorHeaderMutation[],
  formatterContext?: HeaderMutationFormatterContext,
): IncomingHttpHeaders {
  let output: IncomingHttpHeaders = { ...headers };
  for (const mutation of mutations) {
    if (mutation.kind === 'remove') {
      delete output[mutation.name];
    } else if (mutation.kind === 'append') {
      output = applyHeaderMutations(output, [{
        requestAdditions: [mutation.header],
        requestRemovals: [],
        responseAdditions: [],
        responseRemovals: [],
      }], 'request', formatterContext);
    } else {
      for (const name of Object.keys(output)) {
        if (headerKeyMatches(mutation.matcher, name)) delete output[name];
      }
    }
  }
  return output;
}

function shadowAppendedHost(host: string): string {
  const portStart = host.startsWith('[') ? host.indexOf(']') + 1 : host.lastIndexOf(':');
  if (portStart > 0 && /^:\d+$/.test(host.slice(portStart))) {
    return `${host.slice(0, portStart)}-shadow${host.slice(portStart)}`;
  }
  return `${host}-shadow`;
}

function applyServerHeader(
  headers: IncomingHttpHeaders,
  listener: HttpListener,
): IncomingHttpHeaders {
  const output: IncomingHttpHeaders = { ...headers };
  if (listener.serverHeaderTransformation === 'OVERWRITE'
    || (listener.serverHeaderTransformation === 'APPEND_IF_ABSENT' && output.server === undefined)) {
    output.server = listener.serverName;
  }
  return appendViaHeader(output, listener.via);
}

function applyRequestIdResponse(
  headers: IncomingHttpHeaders,
  requestHeaders: IncomingHttpHeaders,
  listener: HttpListener,
): IncomingHttpHeaders {
  const requestId = requestHeaders['x-request-id'];
  const value = Array.isArray(requestId) ? requestId[0] : requestId;
  if (value !== undefined && (listener.alwaysSetRequestIdInResponse || requestHeaders['x-envoy-force-trace'] !== undefined)) {
    return { ...headers, 'x-request-id': value };
  }
  return headers;
}

function randomHash64(): bigint {
  return randomBytes(8).readBigUInt64LE(0);
}

class Mt19937 {
  private readonly state = new Uint32Array(624);
  private index = 624;

  constructor(seed: bigint) {
    this.state[0] = Number(seed & 0xffff_ffffn);
    for (let index = 1; index < this.state.length; index += 1) {
      const previous = this.state[index - 1];
      this.state[index] = (Math.imul(1_812_433_253, previous ^ (previous >>> 30)) + index) >>> 0;
    }
  }

  next(): number {
    if (this.index >= this.state.length) this.twist();
    let value = this.state[this.index++];
    value ^= value >>> 11;
    value ^= (value << 7) & 0x9d2c_5680;
    value ^= (value << 15) & 0xefc6_0000;
    value ^= value >>> 18;
    return value >>> 0;
  }

  private twist(): void {
    for (let index = 0; index < 227; index += 1) {
      const value = (this.state[index] & 0x8000_0000) | (this.state[index + 1] & 0x7fff_ffff);
      this.state[index] = this.state[index + 397] ^ (value >>> 1) ^ ((value & 1) === 0 ? 0 : 0x9908_b0df);
    }
    for (let index = 227; index < 623; index += 1) {
      const value = (this.state[index] & 0x8000_0000) | (this.state[index + 1] & 0x7fff_ffff);
      this.state[index] = this.state[index - 227] ^ (value >>> 1) ^ ((value & 1) === 0 ? 0 : 0x9908_b0df);
    }
    const finalValue = (this.state[623] & 0x8000_0000) | (this.state[0] & 0x7fff_ffff);
    this.state[623] = this.state[396] ^ (finalValue >>> 1) ^ ((finalValue & 1) === 0 ? 0 : 0x9908_b0df);
    this.index = 0;
  }
}

function mtUniformInt(random: Mt19937, maximumExclusive: number): number {
  const divisor = Math.floor(4_294_967_296 / maximumExclusive);
  let value = maximumExclusive;
  while (value >= maximumExclusive) value = Math.floor(random.next() / divisor);
  return value;
}

function generatedRouteHashCookie(
  policy: Extract<RouteHashPolicy, { kind: 'cookie' }>,
  request: ProxyHttpRequest,
): GeneratedHashCookie | undefined {
  const socket = requestSocket(request);
  if (socket.remoteAddress === undefined || socket.localAddress === undefined) return undefined;
  const remote = formatterSocketAddress(socket.remoteAddress, socket.remotePort);
  const local = formatterSocketAddress(socket.localAddress, socket.localPort);
  const value = xxHash64(`${remote}${local}`).toString(16).padStart(16, '0');
  const setCookie = [
    `${policy.name}="${value}"`,
    ...(policy.ttlSeconds === undefined || policy.ttlSeconds === 0 ? [] : [`Max-Age=${policy.ttlSeconds}`]),
    ...(policy.path === undefined || policy.path === '' ? [] : [`Path=${policy.path}`]),
    ...policy.attributes.map(({ name, value: attributeValue }) => attributeValue === ''
      ? name
      : `${name}=${attributeValue}`),
    'HttpOnly',
  ].join('; ');
  return { value, setCookie };
}

function routeSubsetMetadata(route: HttpRoute, weightedCluster: WeightedCluster | undefined): Record<string, unknown> | undefined {
  const routeMetadata = route.metadataMatch;
  const clusterMetadata = weightedCluster?.metadataMatch;
  if (routeMetadata === undefined && clusterMetadata === undefined) return undefined;
  return { ...(routeMetadata ?? {}), ...(clusterMetadata ?? {}) };
}

function selectWeightedCluster(
  action: Extract<HttpRoute['action'], { kind: 'weighted_clusters' }>,
  headers: IncomingHttpHeaders,
  request: ProxyHttpRequest,
  hashPolicies: readonly RouteHashPolicy[],
  runtimeLayers: ProxyConfig['runtimeLayers'],
): WeightedCluster | undefined {
  const clusters = action.runtimeKeyPrefix === undefined
    ? action.clusters
    : action.clusters.map((cluster) => ({
      ...cluster,
      weight: runtimeInteger(runtimeLayers ?? [], `${action.runtimeKeyPrefix}.${cluster.name}`, cluster.weight),
    }));
  const totalWeight = clusters.reduce((total, cluster) => total + cluster.weight, 0);
  if (totalWeight === 0 || totalWeight > 4_294_967_295) return undefined;
  let selectedValue: number | undefined;
  const routeHash = action.useHashPolicy && hashPolicies.length > 0
    ? generateRouteHash(hashPolicies, {
      headers,
      url: firstHeaderValue(headers, ':path') ?? request.url,
      sourceIp: requestSocket(request).remoteAddress,
      rawHeaders: request.rawHeaders,
    }).hash
    : undefined;
  if (action.headerName) {
    const rawValues: string[] = [];
    for (let index = 0; index < request.rawHeaders.length; index += 2) {
      if (request.rawHeaders[index].toLowerCase() === action.headerName) rawValues.push(request.rawHeaders[index + 1]);
    }
    const effectiveHeaderValue = headers[action.headerName];
    const headerValue = rawValues.length === 1
      ? rawValues[0]
      : rawValues.length === 0 && typeof effectiveHeaderValue === 'string'
        ? effectiveHeaderValue
        : undefined;
    if (headerValue !== undefined && /^\d+$/.test(headerValue)) {
      const parsed = BigInt(headerValue);
      const maxUint64 = (1n << 64n) - 1n;
      if (parsed <= maxUint64) selectedValue = Number(parsed % BigInt(totalWeight));
    }
  }
  if (selectedValue === undefined && routeHash !== undefined) {
    selectedValue = Number(routeHash % BigInt(totalWeight));
  }
  if (selectedValue === undefined) selectedValue = randomInt(totalWeight);
  let boundary = 0;
  for (const cluster of clusters) {
    boundary += cluster.weight;
    if (selectedValue < boundary) return cluster;
  }
  throw new Error('weighted cluster selection failed');
}

function listen(server: HttpServer | TcpServer | DgramSocket, address: NetworkAddress): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error): void => {
      server.off('listening', onListening);
      reject(error);
    };
    const onListening = (): void => {
      server.off('error', onError);
      if (server instanceof DgramSocket || address.kind !== 'pipe' || address.mode === 0 || address.path.startsWith('@')) {
        resolve();
        return;
      }
      void chmod(address.path, address.mode).then(resolve, (error: unknown) => {
        server.close(() => reject(error));
      });
    };
    server.once('error', onError);
    server.once('listening', onListening);
    if (server instanceof DgramSocket) {
      if (address.kind !== 'socket_address') {
        server.off('listening', onListening);
        server.off('error', onError);
        reject(new ConfigurationError('UDP listeners require a socket address'));
        return;
      }
      server.bind(address.port, address.host);
    } else if (address.kind === 'pipe') server.listen({ path: nodeSocketPath(address.path) });
    else server.listen(address.port, address.host);
  });
}

async function loadTlsDataSource(source: TlsDataSource, name: string): Promise<Buffer> {
  if (source.kind === 'inline') return source.value;
  if (source.kind === 'environment_variable') {
    const value = process.env[source.name];
    if (value === undefined || value.length === 0) {
      throw new ConfigurationError(`${name} requires a non-empty environment variable ${JSON.stringify(source.name)}`);
    }
    return Buffer.from(value, 'utf8');
  }
  try {
    return await readFile(source.path);
  } catch (error) {
    const detail = error instanceof Error ? `: ${error.message}` : '';
    throw new ConfigurationError(`unable to read ${name} file ${JSON.stringify(source.path)}${detail}`);
  }
}

function credentialSecretReferences(listeners: readonly ProxyListener[]): SdsSecretReference[] {
  const references: SdsSecretReference[] = [];
  for (const listener of listeners) {
    if (listener.mode === 'udp') continue;
    const chains: Array<HttpListener | ProxyFilterChain> = [
      ...(listener.mode === 'http' ? [listener as HttpListener] : []),
      ...(listener.filterChains ?? []),
      ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
    ];
    for (const chain of chains) {
      if (chain.mode !== 'http') continue;
      const filters = [
        ...(chain.httpFilters ?? []),
        ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
      ];
      for (const filter of filters) {
        if (filter.kind === 'credential_injector' && filter.enabled) {
          references.push(filter.config.credential.secret);
        }
      }
    }
  }
  return references;
}

async function loadCredentialSecretValues(
  listeners: readonly ProxyListener[],
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): Promise<Map<string, Buffer>> {
  const values = new Map<string, Buffer>();
  for (const reference of credentialSecretReferences(listeners)) {
    if (values.has(reference.name)) continue;
    const secret = secrets.get(reference.name);
    if (secret === undefined) {
      if (reference.source === 'static') {
        throw new ConfigurationError(`static SDS secret ${reference.name} is not defined`);
      }
      continue;
    }
    if (secret.kind !== 'generic_secret') {
      throw new ConfigurationError(`SDS secret ${reference.name} must contain generic_secret`);
    }
    if (secret.secret === undefined) {
      throw new ConfigurationError(`SDS secret ${reference.name} must contain generic_secret.secret`);
    }
    values.set(reference.name, await loadTlsDataSource(secret.secret, `generic SDS secret ${reference.name}`));
  }
  return values;
}

function downstreamClientCertificatePolicy(
  config: DownstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): {
  requestCertificate: boolean;
  requireClientCertificate: boolean;
  verifyClientCertificate: boolean;
  verifyTrustChain: boolean;
  verifyCertificateHash: string[];
  verifyCertificateSpki: string[];
  matchSubjectAltNames: CorsOriginMatcher[];
  matchTypedSubjectAltNames: DownstreamTlsConfig['matchTypedSubjectAltNames'];
} {
  const secret = config.validationSecret === undefined ? undefined : secrets.get(config.validationSecret.name);
  if (secret !== undefined && secret.kind !== 'validation_context') {
    throw new ConfigurationError(`SDS secret ${config.validationSecret!.name} must contain validation_context`);
  }
  const validationSecret = secret?.kind === 'validation_context' ? secret : undefined;
  const combinedValidationContext = config.combinedValidationContext === true;
  const validationSecretMissing = config.validationSecret !== undefined
    && validationSecret === undefined
    && !combinedValidationContext;
  const trustChainVerification = combinedValidationContext
    ? validationSecret?.trustChainVerification === 'ACCEPT_UNTRUSTED'
      ? 'ACCEPT_UNTRUSTED'
      : config.trustChainVerification
    : validationSecret?.trustChainVerification ?? config.trustChainVerification;
  const configuredVerification = validationSecretMissing
    ? true
    : combinedValidationContext
      ? config.verifyClientCertificate || validationSecret?.verifyServerCertificate === true
      : validationSecret?.verifyServerCertificate ?? config.verifyClientCertificate;
  const acceptUntrusted = trustChainVerification === 'ACCEPT_UNTRUSTED';
  const verifyTrustChain = (combinedValidationContext
    ? config.verifyTrustChain || validationSecret?.verifyTrustChain === true
    : validationSecret?.verifyTrustChain ?? config.verifyTrustChain) && !acceptUntrusted;
  const verifyCertificateHash = acceptUntrusted
    ? []
    : combinedValidationContext
      ? [...config.verifyCertificateHash, ...(validationSecret?.verifyCertificateHash ?? [])]
      : validationSecret?.verifyCertificateHash ?? config.verifyCertificateHash;
  const verifyCertificateSpki = acceptUntrusted
    ? []
    : combinedValidationContext
      ? [...config.verifyCertificateSpki, ...(validationSecret?.verifyCertificateSpki ?? [])]
      : validationSecret?.verifyCertificateSpki ?? config.verifyCertificateSpki;
  const combinedTypedSubjectAltNames = combinedValidationContext
    ? [...config.matchTypedSubjectAltNames, ...(validationSecret?.matchTypedSubjectAltNames ?? [])]
    : validationSecret?.matchTypedSubjectAltNames ?? config.matchTypedSubjectAltNames;
  const matchSubjectAltNames = acceptUntrusted
    ? []
    : combinedValidationContext
      ? combinedTypedSubjectAltNames.length > 0
        ? []
        : [...config.matchSubjectAltNames, ...(validationSecret?.matchSubjectAltNames ?? [])]
      : validationSecret?.matchSubjectAltNames ?? config.matchSubjectAltNames;
  const matchTypedSubjectAltNames = acceptUntrusted
    ? []
    : combinedTypedSubjectAltNames;
  const requiresClientCertificate = !acceptUntrusted && (
    verifyCertificateHash.length > 0
    || verifyCertificateSpki.length > 0
    || matchSubjectAltNames.length > 0
    || matchTypedSubjectAltNames.length > 0
  );
  return {
    requestCertificate: config.requireClientCertificate || configuredVerification || acceptUntrusted,
    requireClientCertificate: config.requireClientCertificate || requiresClientCertificate,
    verifyClientCertificate: configuredVerification && !acceptUntrusted,
    verifyTrustChain,
    verifyCertificateHash,
    verifyCertificateSpki,
    matchSubjectAltNames,
    matchTypedSubjectAltNames,
  };
}

function downstreamPeerCertificateIsAllowed(
  policy: ReturnType<typeof downstreamClientCertificatePolicy>,
  socket: TLSSocket,
): boolean {
  const certificate = socket.getPeerCertificate();
  const certificateDer = certificate === undefined || certificate === null ? undefined : certificate.raw;
  const hasPeerCertificate = certificateDer !== undefined && certificateDer !== null;
  if (policy.requireClientCertificate && !hasPeerCertificate) return false;
  if (!hasPeerCertificate || !policy.verifyClientCertificate) return true;
  if (policy.verifyTrustChain && !socket.authorized) return false;
  return certificateMatchesPins(certificateDer, policy.verifyCertificateHash, policy.verifyCertificateSpki)
    && certificateMatchesSubjectAltNames(
      certificateDer,
      policy.matchSubjectAltNames,
      policy.matchTypedSubjectAltNames,
    );
}

function upstreamCertificateValidationPolicy(
  config: UpstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): {
  verifyTrustChain: boolean;
  verifyCertificateHash: string[];
  verifyCertificateSpki: string[];
  matchSubjectAltNames: CorsOriginMatcher[];
  matchTypedSubjectAltNames: UpstreamTlsConfig['matchTypedSubjectAltNames'];
  trustChainVerification: TlsTrustChainVerification;
} {
  const secret = config.validationSecret === undefined ? undefined : secrets.get(config.validationSecret.name);
  if (secret !== undefined && secret.kind !== 'validation_context') {
    throw new ConfigurationError(`SDS secret ${config.validationSecret!.name} must contain validation_context`);
  }
  const validationSecret = secret?.kind === 'validation_context' ? secret : undefined;
  const combinedValidationContext = config.combinedValidationContext === true;
  const trustChainVerification = combinedValidationContext
    ? validationSecret?.trustChainVerification === 'ACCEPT_UNTRUSTED'
      ? 'ACCEPT_UNTRUSTED'
      : config.trustChainVerification
    : validationSecret?.trustChainVerification ?? config.trustChainVerification;
  const combinedTypedSubjectAltNames = combinedValidationContext
    ? [...config.matchTypedSubjectAltNames, ...(validationSecret?.matchTypedSubjectAltNames ?? [])]
    : validationSecret?.matchTypedSubjectAltNames ?? config.matchTypedSubjectAltNames;
  return {
    verifyTrustChain: combinedValidationContext
      ? config.verifyTrustChain || validationSecret?.verifyTrustChain === true
      : validationSecret?.verifyTrustChain ?? config.verifyTrustChain,
    verifyCertificateHash: trustChainVerification === 'ACCEPT_UNTRUSTED'
      ? []
      : combinedValidationContext
        ? [...config.verifyCertificateHash, ...(validationSecret?.verifyCertificateHash ?? [])]
        : validationSecret?.verifyCertificateHash ?? config.verifyCertificateHash,
    verifyCertificateSpki: trustChainVerification === 'ACCEPT_UNTRUSTED'
      ? []
      : combinedValidationContext
        ? [...config.verifyCertificateSpki, ...(validationSecret?.verifyCertificateSpki ?? [])]
        : validationSecret?.verifyCertificateSpki ?? config.verifyCertificateSpki,
    matchSubjectAltNames: trustChainVerification === 'ACCEPT_UNTRUSTED' || config.autoSniSanValidation
      ? []
      : combinedValidationContext
        ? combinedTypedSubjectAltNames.length > 0
          ? []
          : [...config.matchSubjectAltNames, ...(validationSecret?.matchSubjectAltNames ?? [])]
        : validationSecret?.matchSubjectAltNames ?? config.matchSubjectAltNames,
    matchTypedSubjectAltNames: trustChainVerification === 'ACCEPT_UNTRUSTED' || config.autoSniSanValidation
      ? []
      : combinedTypedSubjectAltNames,
    trustChainVerification,
  };
}

function upstreamPeerCertificateIsAllowed(
  config: UpstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
  socket: TLSSocket,
): boolean {
  const policy = upstreamCertificateValidationPolicy(config, secrets);
  if (policy.trustChainVerification === 'ACCEPT_UNTRUSTED') return true;
  if (policy.verifyTrustChain && !socket.authorized) return false;
  return certificateMatchesPins(
    socket.getPeerCertificate().raw,
    policy.verifyCertificateHash,
    policy.verifyCertificateSpki,
  ) && certificateMatchesSubjectAltNames(
    socket.getPeerCertificate().raw,
    policy.matchSubjectAltNames,
    policy.matchTypedSubjectAltNames,
  );
}

async function downstreamTlsOptions(
  config: DownstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): Promise<DownstreamTlsOptions> {
  let validationSecret: Extract<EnvoySecretConfig, { kind: 'validation_context' }> | undefined;
  if (config.validationSecret !== undefined) {
    const secret = secrets.get(config.validationSecret.name);
    if (secret !== undefined) {
      if (secret.kind !== 'validation_context') {
        throw new ConfigurationError(`SDS secret ${config.validationSecret.name} must contain validation_context`);
      }
      validationSecret = secret;
    }
  }
  let sessionTicketKeySources = config.sessionTicketKeySources;
  if (config.sessionTicketKeysSecret !== undefined) {
    const secret = secrets.get(config.sessionTicketKeysSecret.name);
    if (secret !== undefined && secret.kind !== 'session_ticket_keys') {
      throw new ConfigurationError(`SDS secret ${config.sessionTicketKeysSecret.name} must contain session_ticket_keys`);
    }
    if (secret?.kind === 'session_ticket_keys') sessionTicketKeySources = secret.keys;
  }
  const sessionTicketKeys = sessionTicketKeySources === undefined
    ? undefined
    : await Promise.all(sessionTicketKeySources.map(async (source, index) => {
      const key = await loadTlsDataSource(source, `downstream TLS session ticket key ${index + 1}`);
      if (key.byteLength !== 80) {
        throw new ConfigurationError(`downstream TLS session ticket key ${index + 1} must contain exactly 80 bytes`);
      }
      return key;
    }));
  const certificates: Array<{
    cert?: Buffer;
    key?: Buffer;
    keyType?: string;
    curve?: string;
    serverNames: string[];
  }> = [];
  for (const [index, source] of config.certificates.entries()) {
    let certificateSecret: Extract<EnvoySecretConfig, { kind: 'tls_certificate' }> | undefined;
    if (source.certificateSecret !== undefined) {
      const secret = secrets.get(source.certificateSecret.name);
      if (secret !== undefined && secret.kind !== 'tls_certificate') {
        throw new ConfigurationError(`SDS secret ${source.certificateSecret.name} must contain tls_certificate`);
      }
      if (secret?.kind === 'tls_certificate') certificateSecret = secret;
    }
    const certificateChain = source.certificateChain ?? certificateSecret?.certificateChain;
    const privateKey = source.privateKey ?? certificateSecret?.privateKey;
    if (certificateChain === undefined || privateKey === undefined) {
      certificates.push({ serverNames: [] });
      continue;
    }
    const certificateIndex = config.certificates.length < 2 ? '' : ` ${index + 1}`;
    const [cert, key] = await Promise.all([
      loadTlsDataSource(certificateChain, `downstream TLS certificate chain${certificateIndex}`),
      loadTlsDataSource(privateKey, `downstream TLS private key${certificateIndex}`),
    ]);
    const leaf = new X509Certificate(cert);
    const keyType = leaf.publicKey.asymmetricKeyType ?? 'unknown';
    const curve = leaf.publicKey.asymmetricKeyDetails?.namedCurve;
    if (keyType !== 'rsa' && keyType !== 'rsa-pss' && keyType !== 'ec') {
      throw new ConfigurationError(`downstream TLS certificate ${index + 1} uses unsupported key type ${keyType}`);
    }
    if (keyType === 'ec' && curve !== 'prime256v1' && curve !== 'secp256r1'
      && curve !== 'secp384r1' && curve !== 'secp521r1') {
      throw new ConfigurationError(`downstream TLS certificate ${index + 1} uses unsupported ECDSA curve ${curve ?? 'unknown'}`);
    }
    certificates.push({
      cert,
      key,
      keyType,
      ...(curve === undefined ? {} : { curve }),
      serverNames: certificateDnsNamePatterns(leaf.raw),
    });
  }
  const validationSecretMissing = config.validationSecret !== undefined
    && validationSecret === undefined
    && config.combinedValidationContext !== true;
  const trustedCa = config.combinedValidationContext === true
    ? validationSecret?.trustedCa ?? config.trustedCa
    : config.trustedCa ?? validationSecret?.trustedCa;
  const ca = validationSecretMissing
    ? []
    : trustedCa === undefined ? undefined : await loadTlsDataSource(trustedCa, 'downstream TLS trusted CA');
  const clientCertificatePolicy = downstreamClientCertificatePolicy(config, secrets);
  const commonOptions: TlsOptions = {
    ...(ca === undefined ? {} : { ca }),
    ...(clientCertificatePolicy.requestCertificate ? { requestCert: true } : {}),
    rejectUnauthorized: false,
    minVersion: config.minVersion,
    maxVersion: config.maxVersion,
    ciphers: tlsCipherSuiteList(config.cipherSuites),
    ecdhCurve: tlsEcdhCurveList(config.ecdhCurves),
    sigalgs: tlsSignatureAlgorithmList(config.signatureAlgorithms),
    honorCipherOrder: config.compliancePolicy === 'CNSA1_202603' || !config.preferClientCiphers,
    sessionTimeout: config.sessionTimeoutSeconds ?? defaultDownstreamSessionTimeoutSeconds,
    ...(config.disableStatelessSessionResumption
      ? { secureOptions: cryptoConstants.SSL_OP_NO_TICKET }
      : {}),
    ...(config.alpnProtocols.length > 0 ? { ALPNProtocols: config.alpnProtocols } : {}),
  };
  const certificateOptions = certificates.length === 0
    ? [commonOptions]
    : certificates.map((certificate) => ({
      ...commonOptions,
      ...(certificate.cert === undefined || certificate.key === undefined
        ? {}
        : { cert: certificate.cert, key: certificate.key }),
    }));
  return {
    certificateOptions,
    certificateMetadata: certificates.map((certificate) => ({
      available: certificate.cert !== undefined && certificate.key !== undefined,
      ...(certificate.keyType === undefined ? {} : { keyType: certificate.keyType }),
      ...(certificate.curve === undefined ? {} : { curve: certificate.curve }),
      serverNames: certificate.serverNames,
    })),
    ...(sessionTicketKeys === undefined ? {} : { sessionTicketKeys }),
  };
}

interface CachedDownstreamSession {
  sessionData: Buffer;
  expiresAt: number;
}

const maxCachedDownstreamSessionsPerTlsServer = 20_480;
const defaultDownstreamSessionTimeoutSeconds = 7_200;
const defaultNonFipsTlsCipherSuites = [
  'ECDHE-ECDSA-AES128-GCM-SHA256',
  'ECDHE-ECDSA-CHACHA20-POLY1305',
  'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-RSA-CHACHA20-POLY1305',
  'ECDHE-ECDSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES256-GCM-SHA384',
];
const defaultFipsTlsCipherSuites = [
  'ECDHE-ECDSA-AES128-GCM-SHA256',
  'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-ECDSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES256-GCM-SHA384',
];
const defaultNonFipsTlsEcdhCurves = ['X25519', 'P-256'];
const defaultFipsTlsEcdhCurves = ['P-256'];
const defaultTlsSignatureAlgorithms = [
  'ecdsa_secp256r1_sha256',
  'rsa_pss_rsae_sha256',
  'rsa_pkcs1_sha256',
  'ecdsa_secp384r1_sha384',
  'rsa_pss_rsae_sha384',
  'rsa_pkcs1_sha384',
  'rsa_pss_rsae_sha512',
  'rsa_pkcs1_sha512',
  'rsa_pkcs1_sha1',
];

function tlsCipherSuiteList(cipherSuites?: string[]): string {
  const selectedSuites = cipherSuites ?? (getFips() === 1 ? defaultFipsTlsCipherSuites : defaultNonFipsTlsCipherSuites);
  return selectedSuites.join(':');
}

function tlsEcdhCurveList(ecdhCurves?: string[]): string {
  const selectedCurves = ecdhCurves ?? (getFips() === 1 ? defaultFipsTlsEcdhCurves : defaultNonFipsTlsEcdhCurves);
  return selectedCurves.join(':');
}

function tlsSignatureAlgorithmList(signatureAlgorithms?: string[]): string {
  return (signatureAlgorithms ?? defaultTlsSignatureAlgorithms).join(':');
}

function configureDownstreamSessionCache(server: TlsServer, config: DownstreamTlsConfig): void {
  if (config.disableStatefulSessionResumption) return;

  const sessionCache = new Map<string, CachedDownstreamSession>();
  const sessionTimeoutMs = (config.sessionTimeoutSeconds ?? defaultDownstreamSessionTimeoutSeconds) * 1_000;
  server.on('newSession', (sessionId, sessionData, callback) => {
    const now = performance.now();
    for (const [key, entry] of sessionCache) {
      if (entry.expiresAt <= now) sessionCache.delete(key);
    }
    const key = sessionId.toString('hex');
    sessionCache.delete(key);
    sessionCache.set(key, { sessionData: Buffer.from(sessionData), expiresAt: now + sessionTimeoutMs });
    while (sessionCache.size > maxCachedDownstreamSessionsPerTlsServer) {
      const oldestKey = sessionCache.keys().next().value;
      if (oldestKey === undefined) break;
      sessionCache.delete(oldestKey);
    }
    callback();
  });
  server.on('resumeSession', (sessionId, callback) => {
    const key = sessionId.toString('hex');
    const entry = sessionCache.get(key);
    if (entry === undefined || entry.expiresAt <= performance.now()) {
      sessionCache.delete(key);
      callback(null);
      return;
    }
    sessionCache.delete(key);
    sessionCache.set(key, entry);
    callback(null, entry.sessionData);
  });
}

function certificateSupportsClientHello(
  certificate: DownstreamTlsCertificateMetadata,
  clientHello: ClientHelloInfo | undefined,
): boolean {
  if (clientHello === undefined) return true;
  const algorithms = clientHello.signatureAlgorithms;
  const groups = clientHello.supportedGroups;
  if (certificate.keyType === 'ec') {
    const curveGroup = certificate.curve === undefined
      ? undefined
      : ({
        prime256v1: 23,
        secp256r1: 23,
        secp384r1: 24,
        secp521r1: 25,
      } as Record<string, number>)[certificate.curve];
    const supportsCurve = groups === undefined || curveGroup === undefined || groups.includes(curveGroup);
    const supportsSignature = algorithms === undefined
      || algorithms.some((algorithm) => [0x0203, 0x0403, 0x0503, 0x0603].includes(algorithm));
    return supportsCurve && supportsSignature;
  }
  if (certificate.keyType === 'rsa' || certificate.keyType === 'rsa-pss') {
    return algorithms === undefined
      || algorithms.some((algorithm) => [0x0201, 0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b].includes(algorithm));
  }
  return true;
}

function selectCompatibleDownstreamCertificate(
  indexes: readonly number[],
  certificates: readonly DownstreamTlsCertificateMetadata[],
  clientHello: ClientHelloInfo | undefined,
): number | undefined {
  const available = indexes.filter((index) => certificates[index]?.available === true);
  if (available.length === 0) return undefined;
  if (clientHello === undefined) return available[0];

  const firstEcdsa = available.find((index) => certificates[index]?.keyType === 'ec'
    && certificateSupportsClientHello(certificates[index]!, clientHello));
  if (firstEcdsa !== undefined) return firstEcdsa;
  const firstRsa = available.find((index) => (certificates[index]?.keyType === 'rsa'
    || certificates[index]?.keyType === 'rsa-pss')
    && certificateSupportsClientHello(certificates[index]!, clientHello));
  if (firstRsa !== undefined) return firstRsa;
  return undefined;
}

function selectDownstreamCertificateIndex(
  config: DownstreamTlsConfig,
  certificates: readonly DownstreamTlsCertificateMetadata[],
  clientHello: ClientHelloInfo | undefined,
): number {
  const allIndexes = certificates.map((_certificate, index) => index);
  const fallbackIndex = certificates.findIndex((certificate) => certificate.available);
  const firstCertificateIndex = fallbackIndex < 0 ? 0 : fallbackIndex;
  if (clientHello?.serverName === undefined || clientHello.serverName.length === 0) {
    return selectCompatibleDownstreamCertificate(allIndexes, certificates, clientHello) ?? firstCertificateIndex;
  }

  const serverName = clientHello.serverName.toLowerCase();
  const exactMatches = certificates.flatMap((certificate, index) => certificate.available
    && certificate.serverNames.some((pattern) => pattern.toLowerCase() === serverName) ? [index] : []);
  const exactSelection = selectCompatibleDownstreamCertificate(exactMatches, certificates, clientHello);
  if (exactSelection !== undefined) return exactSelection;

  const wildcardMatches = certificates.flatMap((certificate, index) => {
    if (!certificate.available) return [];
    const matchingPatterns = certificate.serverNames.filter((pattern) => pattern.includes('*')
      && dnsNameMatches(serverName, pattern));
    return matchingPatterns.length === 0
      ? []
      : [{ index, specificity: Math.max(...matchingPatterns.map((pattern) => pattern.length)) }];
  });
  if (wildcardMatches.length > 0) {
    const specificity = Math.max(...wildcardMatches.map((match) => match.specificity));
    const wildcardSelection = selectCompatibleDownstreamCertificate(
      wildcardMatches.filter((match) => match.specificity === specificity).map((match) => match.index),
      certificates,
      clientHello,
    );
    if (wildcardSelection !== undefined) return wildcardSelection;
  }

  if (config.fullScanCertsOnSniMismatch) {
    return selectCompatibleDownstreamCertificate(allIndexes, certificates, clientHello) ?? firstCertificateIndex;
  }
  return firstCertificateIndex;
}

async function upstreamTlsOptions(
  config: UpstreamTlsConfig,
  secrets: ReadonlyMap<string, EnvoySecretConfig>,
): Promise<ConnectionOptions | undefined> {
  let certificateSecret: Extract<EnvoySecretConfig, { kind: 'tls_certificate' }> | undefined;
  if (config.certificateSecret !== undefined) {
    const secret = secrets.get(config.certificateSecret.name);
    if (secret === undefined) return undefined;
    if (secret.kind !== 'tls_certificate') {
      throw new ConfigurationError(`SDS secret ${config.certificateSecret.name} must contain tls_certificate`);
    }
    certificateSecret = secret;
  }
  let validationSecret: Extract<EnvoySecretConfig, { kind: 'validation_context' }> | undefined;
  if (config.validationSecret !== undefined) {
    const secret = secrets.get(config.validationSecret.name);
    if (secret === undefined && config.combinedValidationContext !== true) return undefined;
    if (secret !== undefined && secret.kind !== 'validation_context') {
      throw new ConfigurationError(`SDS secret ${config.validationSecret.name} must contain validation_context`);
    }
    if (secret !== undefined) validationSecret = secret;
  }
  const certificateChain = config.certificateChain ?? certificateSecret?.certificateChain;
  const privateKey = config.privateKey ?? certificateSecret?.privateKey;
  const trustedCa = config.combinedValidationContext === true
    ? validationSecret?.trustedCa ?? config.trustedCa
    : config.trustedCa ?? validationSecret?.trustedCa;
  const policy = upstreamCertificateValidationPolicy(config, secrets);
  if (config.autoSniSanValidation && !policy.verifyTrustChain) {
    throw new ConfigurationError('upstream TLS auto_sni_san_validation requires a configured certificate trust source');
  }
  const verifyServerCertificate = policy.verifyTrustChain && policy.trustChainVerification !== 'ACCEPT_UNTRUSTED';
  const [cert, key, ca] = await Promise.all([
    certificateChain === undefined ? undefined : loadTlsDataSource(certificateChain, 'upstream TLS client certificate chain'),
    privateKey === undefined ? undefined : loadTlsDataSource(privateKey, 'upstream TLS client private key'),
    trustedCa === undefined ? undefined : loadTlsDataSource(trustedCa, 'upstream TLS trusted CA'),
  ]);
  if (certificateChain === undefined !== (privateKey === undefined)) {
    throw new ConfigurationError('upstream TLS SDS certificate must contain both certificate_chain and private_key');
  }
  return {
    ...(cert === undefined ? {} : { cert }),
    ...(key === undefined ? {} : { key }),
    ...(ca === undefined
      ? policy.verifyCertificateHash.length + policy.verifyCertificateSpki.length > 0 && !policy.verifyTrustChain ? { ca: [] } : {}
      : { ca }),
    rejectUnauthorized: verifyServerCertificate,
    minVersion: config.minVersion,
    maxVersion: config.maxVersion,
    ciphers: tlsCipherSuiteList(config.cipherSuites),
    ecdhCurve: tlsEcdhCurveList(config.ecdhCurves),
    sigalgs: tlsSignatureAlgorithmList(config.signatureAlgorithms),
    checkServerIdentity: config.autoSniSanValidation && policy.trustChainVerification !== 'ACCEPT_UNTRUSTED'
      ? defaultCheckServerIdentity
      : () => undefined,
  };
}

function close(server: HttpServer | TcpServer | DgramSocket): Promise<void> {
  return new Promise((resolve) => {
    if (server instanceof DgramSocket) {
      try {
        server.close(() => resolve());
      } catch {
        resolve();
      }
      return;
    }
    if (!server.listening) {
      resolve();
      return;
    }
    server.close(() => resolve());
    if ('closeAllConnections' in server && typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
  });
}

function serverIsListening(server: HttpServer | TcpServer | DgramSocket): boolean {
  if (!(server instanceof DgramSocket)) return server.listening;
  try {
    server.address();
    return true;
  } catch {
    return false;
  }
}

function closeListener(listener: RunningListener): Promise<void> {
  const closing = close(listener.server);
  const parserServersClosing = closeHttp1ParserServers(listener);
  for (const session of listener.udpSessions.values()) {
    if (session.idleTimer !== undefined) clearTimeout(session.idleTimer);
    for (const upstream of session.upstreamSockets.values()) {
      try {
        upstream.socket.close();
      } catch {}
      upstream.release();
    }
  }
  listener.udpSessions.clear();
  for (const cancelTimer of listener.http2DrainTimers.values()) cancelTimer();
  listener.http2DrainTimers.clear();
  for (const cancelTimer of listener.http2ConnectionDurationTimers.values()) cancelTimer();
  listener.http2ConnectionDurationTimers.clear();
  for (const cancelTimer of listener.http2ConnectionIdleTimers.values()) cancelTimer();
  listener.http2ConnectionIdleTimers.clear();
  for (const socket of listener.sockets) socket.destroy();
  return Promise.all([closing, parserServersClosing]).then(() => undefined);
}

function closeHttp1ParserServers(listener: RunningListener): Promise<void> {
  const servers = [...listener.http1ParserServers];
  listener.http1ParserServers.clear();
  return Promise.all(servers.map((server) => new Promise<void>((resolve) => {
    server.close(() => resolve());
  }))).then(() => undefined);
}

function http2DrainGraceMs(listener: HttpListener): number {
  const maximumDrainMs = 30_000;
  const baseDrainMs = Math.min(listener.drainTimeoutMs, maximumDrainMs);
  const maximumJitterMs = Math.min(
    maximumDrainMs - baseDrainMs,
    Math.ceil(listener.drainTimeoutMs * listener.drainTimeoutJitterPercent / 100),
  );
  return baseDrainMs + (maximumJitterMs === 0 ? 0 : randomInt(0, maximumJitterMs + 1));
}

function randomMillisecondsAtMost(maximumMs: number): number {
  if (maximumMs <= 0) return 0;
  if (maximumMs < 2 ** 48 - 1) return randomInt(0, maximumMs + 1);
  return Math.floor(Math.random() * (maximumMs + 1));
}

function jitteredConnectionDurationMs(durationMs: number, jitterPercent: number): number {
  const maximumJitterMs = Math.ceil(durationMs * (jitterPercent / 100));
  return durationMs + randomMillisecondsAtMost(maximumJitterMs);
}

function httpConnectionDrainGraceMs(listener: HttpListener): number {
  const maximumJitterMs = Math.ceil(listener.drainTimeoutMs * (listener.drainTimeoutJitterPercent / 100));
  return listener.drainTimeoutMs + randomMillisecondsAtMost(maximumJitterMs);
}

function scheduleDeadlineTimeout(deadline: number, callback: () => void): () => void {
  let timer: NodeJS.Timeout | undefined;
  let cancelled = false;
  const schedule = (): void => {
    if (cancelled) return;
    const remainingMs = deadline - performance.now();
    if (remainingMs <= 0) {
      timer = undefined;
      callback();
      return;
    }
    timer = setTimeout(schedule, Math.min(remainingMs, 2_147_483_647));
    timer.unref();
  };
  if (deadline <= performance.now()) {
    timer = setTimeout(() => {
      timer = undefined;
      if (!cancelled) callback();
    }, 0);
    timer.unref();
  } else {
    schedule();
  }
  return () => {
    cancelled = true;
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
  };
}

function startHttp2SessionDrain(
  listener: Pick<RunningListener, 'http2ConnectionIdleTimers' | 'http2DrainTimers' | 'http2DrainStarted'>,
  session: ServerHttp2Session,
  httpListener: HttpListener,
): void {
  if (session.closed || session.destroyed) return;
  const idleTimer = listener.http2ConnectionIdleTimers.get(session);
  if (idleTimer !== undefined) idleTimer();
  listener.http2ConnectionIdleTimers.delete(session);
  if (!listener.http2DrainStarted.has(session)) {
    listener.http2DrainStarted.add(session);
    try {
      session.goaway(http2Constants.NGHTTP2_NO_ERROR, 0x7fffffff);
    } catch {
      session.destroy();
      return;
    }
  }
  if (listener.http2DrainTimers.has(session)) return;
  const cancelTimer = scheduleDeadlineTimeout(performance.now() + http2DrainGraceMs(httpListener), () => {
    listener.http2DrainTimers.delete(session);
    if (!session.closed && !session.destroyed) {
      try {
        session.close();
      } catch {
        session.destroy();
      }
    }
  });
  listener.http2DrainTimers.set(session, cancelTimer);
}

function beginHttp2SessionDrain(listener: RunningListener): Promise<void> {
  const closingSessions: Promise<void>[] = [];
  for (const [session, httpListener] of listener.http2Sessions) {
    if (session.closed || session.destroyed) continue;
    closingSessions.push(new Promise((resolve) => session.once('close', resolve)));
    startHttp2SessionDrain(listener, session, httpListener);
  }
  return Promise.all(closingSessions).then(() => undefined);
}

function beginListenerDrain(listener: RunningListener, closeNonHttp2Immediately = false): Promise<void> {
  if (listener.server instanceof DgramSocket) return closeListener(listener);
  if (!listener.server.listening) return closeHttp1ParserServers(listener);
  const http2SessionsClosed = beginHttp2SessionDrain(listener);
  const http2Sockets = new Set<string>();
  for (const session of listener.http2Sessions.keys()) {
    try {
      http2Sockets.add(socketConnectionKey(session.socket as Socket));
    } catch {
      continue;
    }
  }
  if (closeNonHttp2Immediately) {
    for (const socket of listener.sockets) {
      if (!http2Sockets.has(socketConnectionKey(socket))) socket.destroy();
    }
  }
  let finishHardClose: (() => void) | undefined;
  const hardCloseDeadline = new Promise<void>((resolve) => { finishHardClose = resolve; });
  const timer = setTimeout(() => {
    for (const socket of listener.sockets) socket.destroy();
    finishHardClose?.();
  }, 30_000);
  const serverClosed = new Promise<void>((resolve) => {
    listener.server.close(() => {
      resolve();
    });
  });
  return Promise.race([Promise.all([serverClosed, http2SessionsClosed]).then(() => undefined), hardCloseDeadline])
    .finally(async () => {
      clearTimeout(timer);
      await closeHttp1ParserServers(listener);
    });
}

function listenerAddressConflicts(left: NetworkAddress, right: NetworkAddress): boolean {
  if (left.kind === 'pipe' || right.kind === 'pipe') {
    return left.kind === 'pipe' && right.kind === 'pipe' && left.path === right.path;
  }
  if ((left.protocol ?? 'TCP') !== (right.protocol ?? 'TCP')) return false;
  if (left.port === 0 || right.port === 0 || left.port !== right.port) return false;
  if (left.host === right.host) return true;
  const leftAnyV4 = left.host === '0.0.0.0';
  const rightAnyV4 = right.host === '0.0.0.0';
  const leftAnyV6 = left.host === '::';
  const rightAnyV6 = right.host === '::';
  return leftAnyV4 || rightAnyV4 || leftAnyV6 || rightAnyV6;
}

function trackSockets(server: HttpServer | TcpServer): Set<Socket> {
  const sockets = new Set<Socket>();
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  return sockets;
}

function socketConnectionKey(socket: Socket): string {
  return [socket.localAddress ?? '', socket.localPort ?? '', socket.remoteAddress ?? '', socket.remotePort ?? ''].join('\u0000');
}

function listenerFilterChains(listener: ProxyListener): ProxyFilterChain[] {
  if (listener.mode === 'udp') return [];
  return listener.filterChains ?? [listener as ProxyFilterChain];
}

function filterChainMatch(chain: ProxyFilterChain): ListenerFilterChainMatch {
  return chain.filterChainMatch;
}

function chooseHighestScore<T>(values: T[], score: (value: T) => number): T[] {
  let highestScore = -1;
  const selected: T[] = [];
  for (const value of values) {
    const currentScore = score(value);
    if (currentScore < 0) continue;
    if (currentScore > highestScore) {
      highestScore = currentScore;
      selected.length = 0;
      selected.push(value);
    } else if (currentScore === highestScore) {
      selected.push(value);
    }
  }
  return selected;
}

function chooseExactOrUnspecified<T>(
  values: T[],
  actual: string | number | undefined,
  configured: (value: T) => string | number | undefined,
): T[] {
  const exact = actual === undefined
    ? []
    : values.filter((value) => configured(value) === actual);
  return exact.length > 0 ? exact : values.filter((value) => configured(value) === undefined);
}

function chooseExactOrAbsent<T>(
  values: T[],
  actual: number | undefined,
  configured: (value: T) => number[],
): T[] {
  const exact = actual === undefined
    ? []
    : values.filter((value) => configured(value).includes(actual));
  return exact.length > 0 ? exact : values.filter((value) => configured(value).length === 0);
}

function chooseMostSpecificPrefix<T>(
  values: T[],
  address: string | undefined,
  configured: (value: T) => ListenerFilterChainMatch['destinationPrefixes'],
): T[] {
  return chooseHighestScore(values, (value) => {
    const prefixes = configured(value);
    if (prefixes.length === 0) return 0;
    let bestPrefixLength = -1;
    for (const prefix of prefixes) {
      if (ipAddressMatchesPrefix(address, prefix)) bestPrefixLength = Math.max(bestPrefixLength, prefix.prefixLength);
    }
    return bestPrefixLength;
  });
}

function serverNameSpecificity(match: ListenerFilterChainMatch, serverName: string | undefined): number {
  if (match.serverNames.length === 0) return 0;
  if (serverName === undefined || serverName.length === 0) return -1;
  let best = -1;
  for (const configuredName of match.serverNames) {
    if (configuredName === serverName) best = Number.MAX_SAFE_INTEGER;
    else if (configuredName.startsWith('*.')) {
      const suffix = configuredName.slice(1);
      if (serverName.length > suffix.length && serverName.endsWith(suffix)) {
        best = Math.max(best, suffix.length);
      }
    }
  }
  return best;
}

function chooseApplicationProtocol<T extends ProxyFilterChain>(
  values: T[],
  requestedProtocols: string[],
): T[] {
  for (const protocol of requestedProtocols) {
    const exact = values.filter((value) => filterChainMatch(value).applicationProtocols.includes(protocol));
    if (exact.length > 0) return exact;
  }
  return values.filter((value) => filterChainMatch(value).applicationProtocols.length === 0);
}

function chooseSourceType<T extends ProxyFilterChain>(
  values: T[],
  remoteAddress: string | undefined,
  localAddress: string | undefined,
): T[] {
  const localConnection = ipAddressIsLoopback(remoteAddress) || ipAddressesEqual(remoteAddress, localAddress);
  const preferredType = localConnection ? 'SAME_IP_OR_LOOPBACK' : 'EXTERNAL';
  const specific = values.filter((value) => filterChainMatch(value).sourceType === preferredType);
  return specific.length > 0
    ? specific
    : values.filter((value) => filterChainMatch(value).sourceType === 'ANY');
}

function selectFilterChain(
  listener: ProxyListener,
  socket: Socket,
  inspection?: ClientHelloInfo,
): ProxyFilterChain | undefined {
  let candidates = listenerFilterChains(listener);
  const defaultFilterChain = listener.defaultFilterChain;
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseExactOrUnspecified(candidates, socket.localPort, (chain) => filterChainMatch(chain).destinationPort);
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseMostSpecificPrefix(candidates, socket.localAddress, (chain) => filterChainMatch(chain).destinationPrefixes);
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseHighestScore(candidates, (chain) => serverNameSpecificity(filterChainMatch(chain), inspection?.serverName));
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseExactOrUnspecified(candidates, inspection?.transportProtocol, (chain) => filterChainMatch(chain).transportProtocol);
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseApplicationProtocol(candidates, inspection?.applicationProtocols ?? []);
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseMostSpecificPrefix(candidates, socket.remoteAddress, (chain) => filterChainMatch(chain).directSourcePrefixes);
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseSourceType(candidates, socket.remoteAddress, socket.localAddress);
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseMostSpecificPrefix(candidates, socket.remoteAddress, (chain) => filterChainMatch(chain).sourcePrefixes);
  if (candidates.length === 0) return defaultFilterChain;
  candidates = chooseExactOrAbsent(candidates, socket.remotePort, (chain) => filterChainMatch(chain).sourcePorts);
  if (candidates.length === 0) return defaultFilterChain;
  return candidates.length === 1 ? candidates[0] : undefined;
}

function responseError(
  response: ProxyHttpResponse,
  status: number,
  message: string,
  listener?: HttpListener,
  requestHeaders?: IncomingHttpHeaders,
  corsContext?: CorsRequestContext,
  rawBody?: Buffer,
  grpcStatus?: number,
): void {
  if (response.destroyed) return;
  if (response.headersSent) {
    response.destroy();
    return;
  }
  const body = rawBody ?? Buffer.from(message.length > 0 ? `${message}\n` : '');
  const filterContext = listener === undefined ? corsContext : responseFilterContext(listener, corsContext, requestHeaders);
  const grpcWebReply = grpcWebResponseFilterReached(filterContext);
  const grpcLocalRateLimitReply = !grpcWebReply
    && grpcStatus === undefined
    && corsContext?.localRateLimitResponseFilter !== undefined
    && requestHeaders !== undefined
    && isGrpcRequest(requestHeaders);
  const grpcFaultReply = grpcStatus !== undefined;
  const grpcHttpErrorReply = !grpcWebReply
    && !grpcLocalRateLimitReply
    && !grpcFaultReply
    && requestHeaders !== undefined
    && isGrpcRequest(requestHeaders);
  const grpcReply = grpcLocalRateLimitReply || grpcFaultReply || grpcHttpErrorReply;
  const outputStatus = grpcReply ? 200 : status;
  const responseBody = grpcReply ? Buffer.alloc(0) : body;
  const responseHeaders: IncomingHttpHeaders = grpcFaultReply
    ? {
      'content-type': 'application/grpc',
      'grpc-status': String(grpcStatus),
      ...(body.length === 0 ? {} : { 'grpc-message': encodeGrpcWebMessage(body) }),
      'content-length': '0',
    }
    : grpcLocalRateLimitReply
    ? {
      'content-type': 'application/grpc',
      'grpc-status': corsContext?.localRateLimitResponseFilter?.config.rateLimitedAsResourceExhausted === true ? '8' : '14',
      ...(message.length === 0 ? {} : { 'grpc-message': encodeGrpcWebMessage(message) }),
      ...(corsContext?.localRateLimitResponseFilter === undefined ? {} : { 'x-envoy-ratelimited': 'true' }),
      'content-length': '0',
    }
    : grpcHttpErrorReply
    ? {
      'content-type': 'application/grpc',
      'grpc-status': grpcStatusFromHttpStatus(status),
      ...(body.length === 0 ? {} : { 'grpc-message': encodeGrpcWebMessage(body) }),
      'content-length': '0',
    }
    : {
      ...(responseBody.length > 0 ? { 'content-type': 'text/plain; charset=utf-8' } : {}),
      ...(corsContext?.localRateLimitResponseFilter === undefined ? {} : { 'x-envoy-ratelimited': 'true' }),
      ...(status === 503 && message === 'upstream overflow'
        && (corsContext?.suppressEnvoyHeaders ?? listener?.suppressEnvoyHeaders) !== true
        ? { 'x-envoy-overloaded': 'true' }
        : {}),
      'content-length': String(responseBody.byteLength),
    };
  const outputHeaders = listener
    ? applyServerHeader(requestHeaders ? applyRequestIdResponse(responseHeaders, requestHeaders, listener) : responseHeaders, listener)
    : responseHeaders;
  const filteredHeaders = listener === undefined
    ? applyCorsResponseHeaders(outputHeaders, filterContext)
    : applyHttpFilterResponseHeaders(
      listener,
      outputHeaders,
      filterContext,
      outputStatus,
      undefined,
      responseBody.byteLength,
      false,
      responseBody,
    );
  if (grpcWebReply) {
    const grpcWebHeaders = grpcWebLocalResponseHeaders(filteredHeaders, status, grpcFaultReply ? body : message);
    if (grpcFaultReply) grpcWebHeaders['grpc-status'] = String(grpcStatus);
    writeHttpResponseHead(response, outputStatus, grpcWebHeaders);
    response.end();
    return;
  }
  writeHttpResponseHead(response, outputStatus, filteredHeaders);
  pipeBufferedResponseBody(responseBody, response, filterContext);
}

function grpcStatusFromHttpStatus(status: number): string {
  if (status === 400) return '13';
  if (status === 401) return '16';
  if (status === 403) return '7';
  if (status === 404) return '12';
  if ([429, 502, 503, 504].includes(status)) return '14';
  return '2';
}

function grpcWebResponseFilterReached(context: CorsRequestContext | undefined): boolean {
  if (context?.grpcWebRequest === undefined || context.grpcWebFilter === undefined || context.httpFilters === undefined) {
    return false;
  }
  const filterIndex = context.httpFilters.indexOf(context.grpcWebFilter);
  return filterIndex >= 0 && filterIndex < (context.responseFilterCount ?? context.httpFilters.length);
}

function encodeGrpcWebMessage(message: string | Uint8Array): string {
  let output = '';
  const bytes = typeof message === 'string' ? Buffer.from(message, 'utf8') : Buffer.from(message);
  for (const byte of bytes) {
    const character = String.fromCharCode(byte);
    output += /^[A-Za-z0-9._~-]$/.test(character)
      ? character
      : `%${byte.toString(16).padStart(2, '0').toUpperCase()}`;
  }
  return output;
}

function grpcWebLocalResponseHeaders(
  headers: IncomingHttpHeaders,
  status: number,
  message: string | Uint8Array,
): IncomingHttpHeaders {
  const messageBytes = typeof message === 'string' ? Buffer.from(message, 'utf8') : Buffer.from(message);
  const output: IncomingHttpHeaders = {
    ...headers,
    'grpc-status': grpcStatusFromHttpStatus(status),
    'content-length': '0',
  };
  if (messageBytes.length > 0) output['grpc-message'] = encodeGrpcWebMessage(messageBytes);
  else delete output['grpc-message'];
  return output;
}

function grpcWebResponseNeedsHttpErrorTranslation(
  status: number,
  headers: IncomingHttpHeaders,
  headersOnly: boolean,
): boolean {
  if (headersOnly && firstHeaderValue(headers, 'grpc-status') !== undefined) return false;
  const contentType = firstHeaderValue(headers, 'content-type')?.split(';', 1)[0].trim().toLowerCase();
  if (status === 200 && contentType !== undefined
    && (contentType === 'application/grpc' || contentType.startsWith('application/grpc+'))) return false;
  if (status === 200 && (contentType === 'application/grpc-web' || contentType === 'application/grpc-web+proto')) return false;
  return true;
}

function collectGrpcWebErrorBody(response: UpstreamResponse): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let length = 0;
    let settled = false;
    const finish = (error?: Error): void => {
      if (settled) return;
      settled = true;
      response.removeListener('data', onData);
      response.removeListener('end', onEnd);
      response.removeListener('aborted', onAborted);
      response.removeListener('error', onError);
      if (error !== undefined) reject(error);
      else resolve(Buffer.concat(chunks, length));
    };
    const onData = (chunkValue: Buffer | string): void => {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      const remaining = Math.max(0, 16_384 - length);
      if (remaining > 0) {
        const part = chunk.subarray(0, remaining);
        chunks.push(part);
        length += part.length;
      }
    };
    const onEnd = (): void => finish();
    const onAborted = (): void => finish(new Error('upstream response ended before completion'));
    const onError = (error: Error): void => finish(error);
    response.on('data', onData);
    response.once('end', onEnd);
    response.once('aborted', onAborted);
    response.once('error', onError);
  });
}

function writeGrpcWebHttpErrorResponse(
  response: ProxyHttpResponse,
  status: number,
  headers: IncomingHttpHeaders,
  body: Buffer,
): void {
  if (response.destroyed || response.writableEnded) return;
  writeHttpResponseHead(response, status, grpcWebLocalResponseHeaders(headers, status, body));
  response.end();
}

function writeHttpResponseHead(response: ProxyHttpResponse, status: number, headers: IncomingHttpHeaders): void {
  httpResponseHeaders.set(response, headers);
  const writeHead = response.writeHead as unknown as (statusCode: number, responseHeaders: IncomingHttpHeaders) => void;
  writeHead.call(response, status, headers);
  const onHeaders = httpResponseHeaderCallbacks.get(response);
  if (onHeaders !== undefined) {
    httpResponseHeaderCallbacks.delete(response);
    onHeaders(status, headers);
  }
}

function responseRequiresJsonToMetadataBuffer(
  listener: HttpListener,
  context: CorsRequestContext | undefined,
  headers: IncomingHttpHeaders,
): boolean {
  const filters = context?.httpFilters ?? listener.httpFilters ?? [];
  const reachedFilters = filters.slice(0, context?.responseFilterCount ?? filters.length);
  return reachedFilters.some((filter, index) => {
    if (filter.kind !== 'json_to_metadata' || !filter.enabled || filter.config.responseRules === undefined) return false;
    if (jsonToMetadataContentTypeAllowed(headers, filter.config.responseRules)) return true;
    return reachedFilters.slice(index + 1).some((laterFilter) => responseFilterMayChangeContentType(laterFilter));
  });
}

function responseFilterMayChangeContentType(filter: HttpFilterConfig): boolean {
  if ('enabled' in filter && !filter.enabled) return false;
  if (filter.kind === 'grpc_web') return true;
  if (filter.kind === 'header_to_metadata') {
    return filter.config.responseRules.some((rule) => rule.header === 'content-type' && rule.remove);
  }
  if (filter.kind !== 'header_mutation') return false;
  const mutations = filter.mutations;
  return mutations.responseAdditions.some((header) => header.name === 'content-type')
    || mutations.responseRemovals.includes('content-type')
    || mutations.responseKeyRemovals?.some((matcher) => headerKeyMatches(matcher, 'content-type')) === true
    || mutations.responseOperations?.some((operation) => operation.kind === 'remove'
      ? operation.name === 'content-type'
      : operation.kind === 'append'
        ? operation.header.name === 'content-type'
        : headerKeyMatches(operation.matcher, 'content-type')) === true;
}

function bufferUpstreamResponseForJsonToMetadata(
  response: UpstreamResponse,
  onActivity?: () => void,
): Promise<UpstreamResponse & { bufferedBody: Buffer }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let bodyLength = 0;
    let settled = false;
    onActivity?.();
    const cleanup = (): void => {
      response.removeListener('data', onData);
      response.removeListener('end', onEnd);
      response.removeListener('aborted', onAborted);
      response.removeListener('error', onError);
      response.removeListener('trailers', onTrailers);
    };
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const onData = (chunkValue: Buffer | string): void => {
      onActivity?.();
      if (settled) return;
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      chunks.push(Buffer.from(chunk));
      bodyLength += chunk.length;
    };
    const onEnd = (): void => {
      onActivity?.();
      if (settled) return;
      settled = true;
      cleanup();
      const body = Buffer.concat(chunks, bodyLength);
      const buffered = Object.assign(Readable.from([body]), {
        bufferedBody: body,
        statusCode: response.statusCode,
        statusMessage: response.statusMessage,
        headers: { ...response.headers },
        trailers: copyTrailerFields(response.trailers ?? {}),
        complete: true,
        headersOnly: false,
        aborted: false,
      }) as UpstreamResponse & { bufferedBody: Buffer };
      resolve(buffered);
    };
    const onAborted = (): void => fail(new Error('upstream response ended before completion'));
    const onError = (error: Error): void => fail(error);
    const onTrailers = (): void => onActivity?.();
    response.on('data', onData);
    response.once('end', onEnd);
    response.once('aborted', onAborted);
    response.once('error', onError);
    response.on('trailers', onTrailers);
  });
}

function prepareGrpcResponseHeaders(
  response: ProxyHttpResponse,
  request: ProxyHttpRequest,
  requestHeaders: IncomingHttpHeaders,
  responseHeaders: IncomingHttpHeaders,
  corsContext?: CorsRequestContext,
): IncomingHttpHeaders {
  if (corsContext?.grpcHttp1Bridge !== undefined) return responseHeaders;
  if (corsContext?.grpcWebRequest !== undefined || isHttp2Request(request) || !isGrpcRequest(requestHeaders)) return responseHeaders;
  delete responseHeaders['content-length'];
  responseHeaders.trailer = 'grpc-status, grpc-message';
  return responseHeaders;
}

class GrpcHttp1BridgeResponseBufferLimitError extends Error {
  constructor() {
    super('gRPC HTTP/1 Bridge response exceeded its buffer limit');
    this.name = 'GrpcHttp1BridgeResponseBufferLimitError';
  }
}

function bufferGrpcHttp1BridgeResponse(
  response: UpstreamResponse,
  maxBytes: number,
  stripFrameHeader: boolean,
  onActivity?: () => void,
): Promise<UpstreamResponse & { bufferedBody: Buffer }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let bodyLength = 0;
    let settled = false;
    onActivity?.();
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    response.on('data', (chunkValue: Buffer | string) => {
      onActivity?.();
      if (settled) return;
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      if (chunk.length > maxBytes - bodyLength) {
        fail(new GrpcHttp1BridgeResponseBufferLimitError());
        response.destroy();
        return;
      }
      chunks.push(Buffer.from(chunk));
      bodyLength += chunk.length;
    });
    response.once('aborted', () => fail(new Error('upstream response ended before completion')));
    response.once('error', fail);
    response.once('trailers', () => onActivity?.());
    response.once('end', () => {
      onActivity?.();
      if (settled) return;
      settled = true;
      const body = Buffer.concat(chunks, bodyLength);
      const trailers = copyTrailerFields(response.trailers ?? {});
      const headers: IncomingHttpHeaders = { ...response.headers };
      const grpcStatus = firstHeaderValue(trailers, 'grpc-status');
      const grpcMessage = firstHeaderValue(trailers, 'grpc-message');
      let statusCode = response.statusCode ?? 502;
      if (grpcStatus !== undefined) {
        headers['grpc-status'] = grpcStatus;
        if (grpcMessage === undefined) delete headers['grpc-message'];
        else headers['grpc-message'] = grpcMessage;
        const parsedGrpcStatus = /^\d+$/.test(grpcStatus) ? BigInt(grpcStatus) : undefined;
        if (parsedGrpcStatus === undefined || parsedGrpcStatus !== 0n) statusCode = 503;
      }
      if (Object.keys(trailers).length > 0) {
        headers['content-length'] = String(Math.max(0, body.length - (stripFrameHeader ? Math.min(5, body.length) : 0)));
      }
      const buffered = Object.assign(Readable.from([body]), {
        bufferedBody: body,
        statusCode,
        statusMessage: response.statusMessage,
        headers,
        trailers: {},
        complete: true,
        headersOnly: false,
        aborted: false,
      }) as UpstreamResponse & { bufferedBody: Buffer };
      resolve(buffered);
    });
  });
}

function pipeUpstreamResponse(
  response: ProxyHttpResponse,
  upstreamResponse: UpstreamResponse,
  mutateTrailers: (trailers: IncomingHttpHeaders) => IncomingHttpHeaders = (trailers) => trailers,
  context?: CorsRequestContext,
): void {
  observeGrpcStatsResponseStart(context, upstreamResponse);
  upstreamResponse.on('data', (chunk: Buffer | string) => {
    observeGrpcStatsResponseChunk(context, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  });
  upstreamResponse.once('end', () => finishGrpcStatsResponse(context, upstreamResponse));
  if (context?.grpcWebRequest !== undefined) {
    pipeGrpcWebResponse(response, upstreamResponse, mutateTrailers, context);
    return;
  }
  pipeResponseBody(upstreamResponse, response, context, () => {
    reportDecompressionTotals(context, 'response');
    const upstreamTrailers = copyTrailerFields(upstreamResponse.trailers ?? {});
    const trailers = mutateTrailers(upstreamTrailers);
    if (Object.keys(trailers).length > 0 && !response.destroyed && !response.writableEnded) {
      response.addTrailers(trailers);
    }
  });
}

function grpcWebTrailerFrame(trailers: IncomingHttpHeaders): Buffer | undefined {
  const lines: string[] = [];
  for (const [rawName, rawValue] of Object.entries(trailers)) {
    if (rawValue === undefined || rawName.startsWith(':')) continue;
    const name = rawName.toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) continue;
    const values = Array.isArray(rawValue) ? rawValue : [rawValue];
    for (const value of values) {
      const normalized = String(value);
      if (/[\r\n]/.test(normalized)) continue;
      lines.push(`${name}:${normalized}\r\n`);
    }
  }
  if (lines.length === 0) return undefined;
  const payload = Buffer.from(lines.join(''), 'utf8');
  if (payload.length > 4_294_967_295) throw new RangeError('gRPC-Web trailer frame is too large');
  const frame = Buffer.allocUnsafe(payload.length + 5);
  frame[0] = 0x80;
  frame.writeUInt32BE(payload.length, 1);
  payload.copy(frame, 5);
  return frame;
}

function pipeGrpcWebResponse(
  response: ProxyHttpResponse,
  upstreamResponse: UpstreamResponse,
  mutateTrailers: (trailers: IncomingHttpHeaders) => IncomingHttpHeaders,
  context: CorsRequestContext,
): void {
  const transforms = createHttpBodyTransformStreams(
    context.responseBodyTransforms ?? [],
    (metrics) => { context.responseDecompressionMetrics = metrics; },
  );
  const first = transforms[0];
  const last = transforms.at(-1);
  bindResponseBodyPipelineCleanup(upstreamResponse, transforms, response);
  let previous: NodeJS.ReadableStream = upstreamResponse;
  for (const transform of transforms) {
    if (previous === upstreamResponse) previous.pipe(transform, { end: false });
    else previous.pipe(transform);
    previous = transform;
  }
  if (last !== undefined) {
    last.once('end', () => reportDecompressionTotals(context, 'response'));
    last.pipe(response);
  } else {
    upstreamResponse.once('end', () => reportDecompressionTotals(context, 'response'));
    upstreamResponse.pipe(response, { end: false });
  }

  upstreamResponse.once('end', () => {
    const trailers = mutateTrailers(copyTrailerFields(upstreamResponse.trailers ?? {}));
    const hasHeadersOnlyStatus = firstHeaderValue(upstreamResponse.headers, 'grpc-status') !== undefined;
    let frame: Buffer | undefined;
    try {
      if (!upstreamResponseHeadersOnly(upstreamResponse) && !hasHeadersOnlyStatus) {
        frame = grpcWebTrailerFrame(trailers);
      }
    } catch (error) {
      upstreamResponse.destroy(error instanceof Error ? error : undefined);
      response.destroy(error instanceof Error ? error : undefined);
      return;
    }
    if (first !== undefined) {
      if (frame === undefined) first.end();
      else first.end(frame);
      return;
    }
    if (response.destroyed || response.writableEnded) return;
    if (frame === undefined) response.end();
    else response.end(frame);
  });
}

function pipeResponseBody(
  upstreamResponse: UpstreamResponse,
  response: Writable,
  context?: CorsRequestContext,
  onEnd?: () => void,
): void {
  pipeReadableResponseBody(upstreamResponse, response, context, onEnd);
}

function pipeBufferedResponseBody(
  body: Uint8Array,
  response: Writable,
  context?: CorsRequestContext,
  onEnd?: () => void,
): void {
  if ((context?.responseBodyTransforms?.length ?? 0) === 0) {
    reportDecompressionTotals(context, 'response');
    onEnd?.();
    response.end(Buffer.from(body));
    return;
  }
  pipeReadableResponseBody(Readable.from([Buffer.from(body)]), response, context, onEnd);
}

function pipeReadableResponseBody(
  source: Readable,
  response: Writable,
  context?: CorsRequestContext,
  onEnd?: () => void,
): void {
  const finish = (): void => {
    reportDecompressionTotals(context, 'response');
    onEnd?.();
  };
  const transforms = createHttpBodyTransformStreams(
    context?.responseBodyTransforms ?? [],
    (metrics) => { if (context !== undefined) context.responseDecompressionMetrics = metrics; },
  );
  bindResponseBodyPipelineCleanup(source, transforms, response);
  if (transforms.length === 0) {
    source.once('end', finish);
    source.pipe(response);
    return;
  }
  let previous: NodeJS.ReadableStream = source;
  for (const transform of transforms) {
    previous.pipe(transform);
    previous = transform;
  }
  previous.once('end', finish);
  previous.pipe(response);
}

function pipeFaultLimitedTunnelResponse(
  source: Readable,
  response: Writable,
  context?: CorsRequestContext,
  initialBytes?: Uint8Array,
): void {
  const transforms = (context?.responseBodyTransforms ?? [])
    .filter((transform): transform is Extract<HttpBodyTransform, { kind: 'fault_rate_limit' }> => transform.kind === 'fault_rate_limit')
    .map((transform) => createFaultRateLimitTransform(transform.rateKbps));
  if (transforms.length === 0) {
    if (initialBytes !== undefined && initialBytes.byteLength > 0) response.write(Buffer.from(initialBytes));
    source.pipe(response);
    return;
  }

  const input = new PassThrough();
  if (initialBytes !== undefined && initialBytes.byteLength > 0) input.write(Buffer.from(initialBytes));
  let previous: NodeJS.ReadableStream = input;
  for (const transform of transforms) {
    transform.once('error', (error) => response.destroy(error));
    previous.pipe(transform);
    previous = transform;
  }
  bindResponseBodyPipelineCleanup(source, [input, ...transforms], response);
  previous.pipe(response);
  source.pipe(input);
}

function bindResponseBodyPipelineCleanup(
  source: Readable,
  transforms: readonly Transform[],
  response: Writable,
): void {
  let finished = false;
  let cleaned = false;
  response.once('finish', () => { finished = true; });
  const cleanup = (): void => {
    if (finished || cleaned) return;
    cleaned = true;
    source.unpipe();
    for (const transform of transforms) {
      transform.unpipe();
      transform.destroy();
    }
    if (!source.destroyed) source.destroy();
  };
  const fail = (error: Error): void => {
    cleanup();
    if (!response.destroyed) response.destroy(error);
  };
  source.once('error', fail);
  for (const transform of transforms) transform.once('error', fail);
  response.once('close', cleanup);
}

function gzipOptions(config: GzipCompressorConfig): {
  level: number;
  strategy: number;
  windowBits: number;
  memLevel: number;
  chunkSize: number;
} {
  return {
    level: config.level,
    strategy: config.strategy,
    windowBits: config.windowBits,
    memLevel: config.memoryLevel,
    chunkSize: config.chunkSize,
  };
}

function maxInflatedBytes(compressedBytes: number, maxInflateRatio: number): number {
  if (compressedBytes <= 0) return 1;
  return Math.max(1, Math.min(Number.MAX_SAFE_INTEGER, compressedBytes * maxInflateRatio));
}

function gzipDecompressorOptions(config: GzipDecompressorConfig): { windowBits: number; chunkSize: number } {
  return { windowBits: config.windowBits, chunkSize: config.chunkSize };
}

function grpcWebInvalidBase64Error(): Error {
  const error = new Error('Bad gRPC-web request, invalid base64 data.');
  error.name = 'GrpcWebBase64Error';
  return error;
}

function requestBodyTransformErrorMessage(error: Error | undefined): string {
  if (error instanceof HttpRequestBodyTooLargeError) return 'request too long';
  return error?.name === 'GrpcWebBase64Error'
    ? 'Bad gRPC-web request, invalid base64 data.'
    : 'request body decompression failed';
}

function requestBodyTransformErrorStatus(error: Error | undefined): number {
  return error instanceof HttpRequestBodyTooLargeError ? 413 : 400;
}

function requestContentLengthExceedsLimit(contentLength: string | undefined, maxRequestBytes: string): boolean {
  if (contentLength === undefined || !/^\d+$/.test(contentLength)) return false;
  return BigInt(contentLength) > BigInt(maxRequestBytes);
}

function createBodySizeLimitTransform(maxRequestBytes: string): Transform {
  const limit = BigInt(maxRequestBytes);
  let requestBytes = 0n;
  return new Transform({
    transform(chunkValue: Buffer | string, _encoding, callback) {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      requestBytes += BigInt(chunk.length);
      if (requestBytes > limit) {
        callback(new HttpRequestBodyTooLargeError());
        return;
      }
      callback(null, chunk);
    },
  });
}

function validGrpcWebBase64Quartet(quartet: string): boolean {
  return /^[A-Za-z0-9+/]{4}$/.test(quartet)
    || /^[A-Za-z0-9+/]{3}=$/.test(quartet)
    || /^[A-Za-z0-9+/]{2}==$/.test(quartet);
}

function decodeGrpcWebBase64(body: Buffer): Buffer {
  const input = body.toString('latin1');
  if (input.length % 4 !== 0) throw grpcWebInvalidBase64Error();
  const output: Buffer[] = [];
  let padded = false;
  for (let offset = 0; offset < input.length; offset += 4) {
    const quartet = input.slice(offset, offset + 4);
    if (padded || !validGrpcWebBase64Quartet(quartet)) throw grpcWebInvalidBase64Error();
    output.push(Buffer.from(quartet, 'base64'));
    padded = quartet.includes('=');
  }
  return Buffer.concat(output);
}

function createGrpcWebTextDecoder(): Transform {
  let pending = '';
  let padded = false;
  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      const input = Buffer.isBuffer(chunk) ? chunk.toString('latin1') : Buffer.from(chunk).toString('latin1');
      if (padded && input.length > 0) {
        callback(grpcWebInvalidBase64Error());
        return;
      }
      const combined = pending + input;
      const completeLength = Math.floor(combined.length / 4) * 4;
      const complete = combined.slice(0, completeLength);
      pending = combined.slice(completeLength);
      const decoded: Buffer[] = [];
      for (let offset = 0; offset < complete.length; offset += 4) {
        const quartet = complete.slice(offset, offset + 4);
        if (padded || !validGrpcWebBase64Quartet(quartet)
          || quartet.includes('=') && offset + 4 !== complete.length || quartet.includes('=') && pending.length > 0) {
          callback(grpcWebInvalidBase64Error());
          return;
        }
        decoded.push(Buffer.from(quartet, 'base64'));
        padded = quartet.includes('=');
      }
      callback(null, Buffer.concat(decoded));
    },
    flush(callback) {
      if (pending.length > 0) callback(grpcWebInvalidBase64Error());
      else callback();
    },
  });
}

function createGrpcWebTextEncoder(): Transform {
  let pending = Buffer.alloc(0);
  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      const input = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const combined = pending.length === 0 ? input : Buffer.concat([pending, input]);
      const completeLength = combined.length - combined.length % 3;
      pending = Buffer.from(combined.subarray(completeLength));
      callback(null, combined.subarray(0, completeLength).toString('base64'));
    },
    flush(callback) {
      callback(null, pending.length === 0 ? undefined : pending.toString('base64'));
    },
  });
}

function createFaultRateLimitTransform(rateKbps: number): Transform {
  const bytesPerSecond = Math.max(1, rateKbps * 1024);
  const tokenCapacity = bytesPerSecond;
  const fillIntervalMs = 50;
  let tokens = Math.floor(tokenCapacity * fillIntervalMs / 1000);
  let lastFilledAt = performance.now();
  let timer: NodeJS.Timeout | undefined;
  return new Transform({
    transform(chunkValue: Buffer | string, _encoding, callback) {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      let offset = 0;
      const writeAvailableTokens = (): void => {
        const now = performance.now();
        tokens = Math.min(tokenCapacity, tokens + (now - lastFilledAt) * bytesPerSecond / 1000);
        lastFilledAt = now;
        const availableBytes = Math.floor(tokens);
        if (availableBytes > 0) {
          const count = Math.min(availableBytes, chunk.length - offset);
          tokens -= count;
          this.push(chunk.subarray(offset, offset + count));
          offset += count;
        }
        if (offset === chunk.length) {
          callback();
          return;
        }
        timer = setTimeout(() => {
          timer = undefined;
          writeAvailableTokens();
        }, fillIntervalMs);
      };
      writeAvailableTokens();
    },
    destroy(error, callback) {
      if (timer !== undefined) clearTimeout(timer);
      timer = undefined;
      callback(error);
    },
  });
}

function createGrpcFrameEncoder(maxBytes: number): Transform {
  const chunks: Buffer[] = [];
  let size = 0;
  return new Transform({
    transform(chunkValue: Buffer | string, _encoding, callback) {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      if (size + chunk.length > maxBytes || size + chunk.length > 0xffff_ffff) {
        callback(new HttpRequestBodyTooLargeError());
        return;
      }
      chunks.push(Buffer.from(chunk));
      size += chunk.length;
      callback();
    },
    flush(callback) {
      callback(null, encodeGrpcFrame(Buffer.concat(chunks, size)));
    },
  });
}

function createGrpcFrameStripper(): Transform {
  let bytesToStrip = 5;
  return new Transform({
    transform(chunkValue: Buffer | string, _encoding, callback) {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      const count = Math.min(bytesToStrip, chunk.length);
      bytesToStrip -= count;
      callback(null, chunk.subarray(count));
    },
  });
}

function createHttpBodyTransformStreams(
  transforms: readonly HttpBodyTransform[],
  onDecompressionMetrics?: (metrics: DecompressionByteTotals[]) => void,
): Transform[] {
  const streams: Transform[] = [];
  const metrics = transforms.flatMap((transform) => transform.kind === 'decompress'
    ? [{ statsPrefix: transform.statsPrefix, compressedBytes: 0, uncompressedBytes: 0 }]
    : []);
  onDecompressionMetrics?.(metrics);
  let metricIndex = 0;
  for (const transform of transforms) {
    if (transform.kind === 'body_size_limit') {
      streams.push(createBodySizeLimitTransform(transform.maxRequestBytes));
      continue;
    }
    if (transform.kind === 'compress') {
      streams.push(createGzip(gzipOptions(transform.config)));
      continue;
    }
    if (transform.kind === 'grpc_web_text_decode') {
      streams.push(createGrpcWebTextDecoder());
      continue;
    }
    if (transform.kind === 'grpc_web_text_encode') {
      streams.push(createGrpcWebTextEncoder());
      continue;
    }
    if (transform.kind === 'fault_rate_limit') {
      streams.push(createFaultRateLimitTransform(transform.rateKbps));
      continue;
    }
    if (transform.kind === 'grpc_frame_encode') {
      streams.push(createGrpcFrameEncoder(transform.maxBytes));
      continue;
    }
    if (transform.kind === 'grpc_frame_strip') {
      streams.push(createGrpcFrameStripper());
      continue;
    }
    const metric = metrics[metricIndex++]!;
    const countCompressedBytes = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        metric.compressedBytes += chunk.length;
        callback(null, chunk);
      },
    });
    const gunzip = createGunzip(gzipDecompressorOptions(transform.config));
    const checkInflateRatio = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        metric.uncompressedBytes += chunk.length;
        if (metric.uncompressedBytes > maxInflatedBytes(metric.compressedBytes, transform.config.maxInflateRatio)) {
          callback(new Error('gzip decompression ratio exceeded'));
          return;
        }
        callback(null, chunk);
      },
    });
    streams.push(countCompressedBytes, gunzip, checkInflateRatio);
  }
  return streams;
}

function transformBodySync(
  body: Buffer,
  transforms: readonly HttpBodyTransform[] | undefined,
  onDecompressionMetrics?: (metrics: DecompressionByteTotals[]) => void,
): Buffer {
  let output = body;
  const metrics: DecompressionByteTotals[] = [];
  for (const transform of transforms ?? []) {
    if (transform.kind === 'body_size_limit') {
      if (BigInt(output.length) > BigInt(transform.maxRequestBytes)) throw new HttpRequestBodyTooLargeError();
    } else if (transform.kind === 'compress') {
      output = gzipSync(output, gzipOptions(transform.config));
    } else if (transform.kind === 'decompress') {
      const compressedBytes = output.length;
      const maxOutputLength = maxInflatedBytes(compressedBytes, transform.config.maxInflateRatio);
      output = gunzipSync(output, {
        ...gzipDecompressorOptions(transform.config),
        maxOutputLength,
      });
      if (output.length > maxOutputLength) {
        throw new Error('gzip decompression ratio exceeded');
      }
      const metric = { statsPrefix: transform.statsPrefix, compressedBytes, uncompressedBytes: output.length };
      metrics.push(metric);
    } else if (transform.kind === 'fault_rate_limit') {
      continue;
    } else if (transform.kind === 'grpc_frame_encode') {
      if (output.length > transform.maxBytes || output.length > 0xffff_ffff) {
        throw new HttpRequestBodyTooLargeError();
      }
      output = encodeGrpcFrame(output);
    } else if (transform.kind === 'grpc_frame_strip') {
      output = output.subarray(Math.min(5, output.length));
    } else if (transform.kind === 'grpc_web_text_decode') {
      output = decodeGrpcWebBase64(output);
    } else {
      output = Buffer.from(output.toString('base64'));
    }
  }
  onDecompressionMetrics?.(metrics);
  return output;
}

function bufferRequestBody(
  request: ProxyHttpRequest,
  transforms: readonly HttpBodyTransform[],
  maxRequestBytes: number,
  onDecompressionMetrics: (metrics: DecompressionByteTotals[]) => void,
): Promise<BufferRequestBodyResult> {
  return new Promise((resolve) => {
    const bodyTransforms = createHttpBodyTransformStreams(transforms, onDecompressionMetrics);
    const output = bodyTransforms.at(-1) ?? request;
    const chunks: Buffer[] = [];
    let bodyLength = 0;
    let settled = false;

    const cleanup = (destroyTransforms: boolean): void => {
      request.removeListener('aborted', onAborted);
      request.removeListener('error', onRequestError);
      request.removeListener('data', onBodyChunk);
      request.removeListener('end', onBodyEnd);
      output.removeListener('data', onBodyChunk);
      output.removeListener('end', onOutputEnd);
      for (const transform of bodyTransforms) {
        transform.removeListener('error', onTransformError);
        if (destroyTransforms) transform.destroy();
      }
    };
    const finish = (result: BufferRequestBodyResult, drainRequest = false): void => {
      if (settled) return;
      settled = true;
      if (drainRequest) {
        request.pause();
        request.unpipe();
      }
      cleanup(drainRequest);
      resolve(result);
    };
    const onBodyChunk = (chunkValue: Buffer | string): void => {
      if (settled) return;
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      if (bodyLength + chunk.length > maxRequestBytes) {
        finish({ kind: 'too_large' }, true);
        return;
      }
      chunks.push(chunk);
      bodyLength += chunk.length;
    };
    const onOutputEnd = (): void => {
      finish({ kind: 'buffered', body: Buffer.concat(chunks, bodyLength) });
    };
    const onBodyEnd = (): void => {
      if (bodyTransforms.length === 0) onOutputEnd();
    };
    const onAborted = (): void => finish({ kind: 'aborted' }, true);
    const onRequestError = (error: Error): void => finish({ kind: 'transform_error', error }, true);
    const onTransformError = (error: Error): void => finish({ kind: 'transform_error', error }, true);

    if (request.aborted || request.destroyed) {
      finish({ kind: 'aborted' });
      return;
    }
    request.once('aborted', onAborted);
    request.once('error', onRequestError);
    output.on('data', onBodyChunk);
    output.once('end', onOutputEnd);
    for (const transform of bodyTransforms) transform.once('error', onTransformError);
    if (bodyTransforms.length === 0) {
      request.once('end', onBodyEnd);
      if (request.readableEnded) onOutputEnd();
      else request.resume();
      return;
    }
    for (let index = 0; index < bodyTransforms.length - 1; index += 1) {
      bodyTransforms[index].pipe(bodyTransforms[index + 1]);
    }
    request.pipe(bodyTransforms[0]);
    if (request.readableEnded) bodyTransforms[0].end();
  });
}

function bufferExistingRequestBody(
  body: Buffer,
  transforms: readonly HttpBodyTransform[],
  maxRequestBytes: number,
  onDecompressionMetrics: (metrics: DecompressionByteTotals[]) => void,
): Promise<BufferRequestBodyResult> {
  if (transforms.length === 0) {
    return Promise.resolve(body.length > maxRequestBytes
      ? { kind: 'too_large' }
      : { kind: 'buffered', body });
  }
  return new Promise((resolve) => {
    const source = new PassThrough();
    const bodyTransforms = createHttpBodyTransformStreams(transforms, onDecompressionMetrics);
    const output = bodyTransforms.at(-1)!;
    const chunks: Buffer[] = [];
    let bodyLength = 0;
    let settled = false;

    const cleanup = (destroyTransforms: boolean): void => {
      source.removeListener('error', onSourceError);
      output.removeListener('data', onBodyChunk);
      output.removeListener('end', onOutputEnd);
      for (const transform of bodyTransforms) {
        transform.removeListener('error', onTransformError);
        if (destroyTransforms) transform.destroy();
      }
      if (destroyTransforms) source.destroy();
    };
    const finish = (result: BufferRequestBodyResult, destroyTransforms = false): void => {
      if (settled) return;
      settled = true;
      cleanup(destroyTransforms);
      resolve(result);
    };
    const onBodyChunk = (chunkValue: Buffer | string): void => {
      if (settled) return;
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      if (bodyLength + chunk.length > maxRequestBytes) {
        finish({ kind: 'too_large' }, true);
        return;
      }
      chunks.push(chunk);
      bodyLength += chunk.length;
    };
    const onOutputEnd = (): void => finish({ kind: 'buffered', body: Buffer.concat(chunks, bodyLength) });
    const onTransformError = (error: Error): void => finish({ kind: 'transform_error', error }, true);
    const onSourceError = (error: Error): void => finish({ kind: 'transform_error', error }, true);

    output.on('data', onBodyChunk);
    output.once('end', onOutputEnd);
    source.once('error', onSourceError);
    for (const transform of bodyTransforms) transform.once('error', onTransformError);
    for (let index = 0; index < bodyTransforms.length - 1; index += 1) {
      bodyTransforms[index].pipe(bodyTransforms[index + 1]);
    }
    source.pipe(bodyTransforms[0]);
    source.end(body);
  });
}

function requestCompressionEligible(
  request: ProxyHttpRequest,
  headers: IncomingHttpHeaders,
  config: HttpCompressorConfig,
): boolean {
  if (isHttp2Request(request) && http2RequestsEndedWithHeaders.has(request.stream)) return false;
  if (request.method?.toUpperCase() === 'CONNECT'
    || isHttp2Request(request) && firstHeaderValue(headers, ':protocol') !== undefined) return false;
  const connectionTokens = (firstHeaderValue(headers, 'connection') ?? '')
    .split(',')
    .map((token) => token.trim().toLowerCase());
  if (connectionTokens.includes('upgrade') && firstHeaderValue(headers, 'upgrade') !== undefined) return false;
  if (firstHeaderValue(headers, 'content-encoding') !== undefined) return false;
  const transferEncoding = firstHeaderValue(headers, 'transfer-encoding') ?? '';
  const transferEncodings = transferEncoding.split(',').map((token) => token.trim().toLowerCase());
  if (transferEncodings.some((encoding) => ['gzip', 'br', 'deflate', 'compress', 'zstd'].includes(encoding))) return false;
  const contentLengthValue = firstHeaderValue(headers, 'content-length');
  if (contentLengthValue !== undefined) {
    if (!/^\d+$/.test(contentLengthValue) || Number(contentLengthValue) < config.requestMinContentLength) return false;
  } else if (!isHttp2Request(request) && transferEncoding.length === 0) {
    return false;
  }
  const contentType = firstHeaderValue(headers, 'content-type')?.split(';', 1)[0].trim();
  return contentType === undefined
    || config.requestContentTypes.some((matcher) => stringMatcherMatches(matcher, contentType));
}

function requestHasBody(request: ProxyHttpRequest, headers: IncomingHttpHeaders): boolean {
  if (isHttp2Request(request) && http2RequestsEndedWithHeaders.has(request.stream)) return false;
  if (request.method?.toUpperCase() === 'CONNECT') return false;
  if ((firstHeaderValue(headers, 'connection') ?? '').split(',').some((token) => token.trim().toLowerCase() === 'upgrade')
    && firstHeaderValue(headers, 'upgrade') !== undefined) return false;
  const contentLength = firstHeaderValue(headers, 'content-length');
  if (contentLength !== undefined) return /^\d+$/.test(contentLength) && Number(contentLength) > 0;
  if ((firstHeaderValue(headers, 'transfer-encoding') ?? '').length > 0) return true;
  return isHttp2Request(request);
}

function requestDecompressionEligible(
  request: ProxyHttpRequest,
  originalHeaders: IncomingHttpHeaders,
  headers: IncomingHttpHeaders,
  config: HttpDecompressorConfig,
): boolean {
  if (!config.requestEnabled || !requestHasBody(request, originalHeaders)) return false;
  if (!config.requestIgnoreNoTransformHeader && hasCacheControlNoTransform(headers)) return false;
  return contentEncodingMatches(headers);
}

function hasCacheControlNoTransform(headers: IncomingHttpHeaders): boolean {
  const header = headers['cache-control'];
  const values = Array.isArray(header) ? header : header === undefined ? [] : [header];
  return values.some((value: string) => value.split(',').some((directive: string) =>
    directive.trim().split('=', 1)[0].trim().toLowerCase() === 'no-transform'));
}

function contentEncodingMatches(headers: IncomingHttpHeaders): boolean {
  const encoding = firstHeaderValue(headers, 'content-encoding')?.split(',', 1)[0].trim();
  return encoding?.toLowerCase() === 'gzip';
}

function removeFirstContentEncoding(headers: IncomingHttpHeaders): void {
  const value = firstHeaderValue(headers, 'content-encoding');
  if (value === undefined) return;
  const separator = value.indexOf(',');
  if (separator === -1) delete headers['content-encoding'];
  else {
    const remaining = value.slice(separator + 1).trim();
    if (remaining === '') delete headers['content-encoding'];
    else headers['content-encoding'] = remaining;
  }
}

function addEncodingToAcceptEncoding(value: string | undefined, encoding: string): string {
  const items = (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  const withoutEncoding = items.filter((item) => item.split(';', 1)[0].trim().toLowerCase() !== encoding.toLowerCase());
  withoutEncoding.push(encoding);
  return withoutEncoding.join(',');
}

function compressResponseBody(body: Uint8Array, context: CorsRequestContext | undefined): Uint8Array {
  const output = transformBodySync(
    Buffer.from(body),
    context?.responseBodyTransforms,
    (metrics) => { if (context !== undefined) context.responseDecompressionMetrics = metrics; },
  );
  reportDecompressionTotals(context, 'response');
  return output;
}

function flushUpstreamHeaders(request: UpstreamRequest): void {
  if ('flushHeaders' in request && typeof request.flushHeaders === 'function') request.flushHeaders();
}

function addUpstreamRequestTrailers(request: UpstreamRequest, trailers: IncomingHttpHeaders): void {
  if ('addTrailers' in request && typeof request.addTrailers === 'function' && Object.keys(trailers).length > 0) {
    request.addTrailers(trailers);
  }
}

function endUpstreamRequest(request: UpstreamRequest, trailers: IncomingHttpHeaders, body?: Buffer): void {
  addUpstreamRequestTrailers(request, trailers);
  if (body === undefined) request.end();
  else request.end(body);
}

function pipeRequestBody(
  request: ProxyHttpRequest,
  upstreamRequest: UpstreamRequest,
  getTrailers: () => IncomingHttpHeaders,
  transforms: readonly HttpBodyTransform[] = [],
  onTransformError?: (error: Error) => void,
  context?: CorsRequestContext,
  requestTrailersExceedLimit?: () => boolean,
  onRequestBodyDecoded?: () => void,
  onRequestChunk?: (chunk: Buffer) => void,
): () => void {
  let ended = false;
  let stopped = false;
  const bodyTransforms = createHttpBodyTransformStreams(
    transforms,
    (metrics) => {
      if (context !== undefined) {
        context.requestDecompressionMetrics = [...(context.bufferedRequestDecompressionMetrics ?? []), ...metrics];
      }
    },
  );
  const finish = (body?: Buffer): void => {
    if (ended || upstreamRequest.destroyed) return;
    ended = true;
    if (requestTrailersExceedLimit?.() === true) {
      upstreamRequest.destroy();
      return;
    }
    reportDecompressionTotals(context, 'request');
    endUpstreamRequest(upstreamRequest, getTrailers(), body);
    onRequestBodyDecoded?.();
  };
  if (bodyTransforms.length === 0) {
    if (context?.bufferedRequestBody !== undefined) {
      onRequestChunk?.(context.bufferedRequestBody);
      finish(context.bufferedRequestBody);
      return () => undefined;
    }
    const observeChunk = onRequestChunk === undefined
      ? undefined
      : (chunk: Buffer | string): void => onRequestChunk(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    if (observeChunk !== undefined) request.on('data', observeChunk);
    request.once('end', finish);
    if (observeChunk !== undefined) request.once('end', () => request.off('data', observeChunk));
    request.pipe(upstreamRequest, { end: false });
    if (request.readableEnded) finish();
  } else {
    for (let index = 0; index < bodyTransforms.length; index += 1) {
      const transform = bodyTransforms[index];
      transform.once('error', (error: Error) => {
        onTransformError?.(error);
        upstreamRequest.destroy(error);
      });
      const next = bodyTransforms[index + 1];
      if (next === undefined) {
        transform.once('end', finish);
        transform.pipe(upstreamRequest, { end: false });
      } else {
        transform.pipe(next);
      }
    }
    if (context?.bufferedRequestBody !== undefined) {
      onRequestChunk?.(context.bufferedRequestBody);
      bodyTransforms[0].end(context.bufferedRequestBody);
    } else {
      const observeChunk = onRequestChunk === undefined
        ? undefined
        : (chunk: Buffer | string): void => onRequestChunk(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      if (observeChunk !== undefined) request.on('data', observeChunk);
      if (observeChunk !== undefined) request.once('end', () => request.off('data', observeChunk));
      request.pipe(bodyTransforms[0]);
      if (request.readableEnded) bodyTransforms[0].end();
    }
  }
  return () => {
    if (stopped) return;
    stopped = true;
    request.unpipe(bodyTransforms[0] ?? upstreamRequest);
    for (const transform of bodyTransforms) {
      transform.unpipe();
      transform.destroy();
    }
  };
}

function upstreamHeadersSent(request: UpstreamRequest): boolean {
  return 'headersSent' in request ? request.headersSent : true;
}

function authorityPortStart(authority: string): number {
  if (authority.startsWith('[')) {
    const bracket = authority.indexOf(']');
    return bracket !== -1 && /^:\d+$/.test(authority.slice(bracket + 1)) ? bracket + 1 : -1;
  }
  const colon = authority.lastIndexOf(':');
  return colon > -1 && /^\d+$/.test(authority.slice(colon + 1)) ? colon : -1;
}

function authorityPort(authority: string): number | undefined {
  const portStart = authorityPortStart(authority);
  if (portStart === -1) return undefined;
  const port = Number(authority.slice(portStart + 1));
  return Number.isInteger(port) && port >= 0 && port <= 4_294_967_295 ? port : undefined;
}

function stripTrailingHostDot(authority: string): string {
  const dotIndex = authority.lastIndexOf('.');
  if (dotIndex === -1) return authority;
  if (dotIndex === authority.length - 1) return authority.slice(0, -1);
  if (authority[dotIndex + 1] === ':') {
    return `${authority.slice(0, dotIndex)}${authority.slice(dotIndex + 1)}`;
  }
  return authority;
}

function normalizeHostAuthority(
  authority: string,
  listener: HttpListener,
  listenerPort: number | undefined,
): { authority: string; strippedPort?: number } {
  const normalized = listener.stripTrailingHostDot ? stripTrailingHostDot(authority) : authority;
  if (listener.stripHostPort === 'none') return { authority: normalized };
  const port = authorityPort(normalized);
  if (port === undefined || (listener.stripHostPort === 'matching' && port !== listenerPort)) {
    return { authority: normalized };
  }
  return { authority: stripAuthorityPort(normalized), strippedPort: port };
}

function restoreConnectHostPort(
  request: ProxyHttpRequest,
  listener: HttpListener,
  headers: IncomingHttpHeaders,
): void {
  if (request.method !== 'CONNECT' && request.method !== 'CONNECT-UDP') return;
  const originalAuthority = isHttp2Request(request)
    ? request.authority || authorityHeader(request.headers)
    : authorityHeader(request.headers);
  const strippedPort = normalizeHostAuthority(originalAuthority, listener, requestSocket(request).localPort).strippedPort;
  const currentHost = headers.host;
  if (strippedPort === undefined || typeof currentHost !== 'string' || authorityPort(currentHost) !== undefined) return;
  headers.host = authorityWithPort(currentHost, strippedPort);
}

function authorityWithPort(authority: string, port: number): string {
  const portStart = authorityPortStart(authority);
  const host = portStart === -1 ? authority : authority.slice(0, portStart);
  return `${host}:${port}`;
}

function stripAuthorityPort(authority: string): string {
  const portStart = authorityPortStart(authority);
  return portStart === -1 ? authority : authority.slice(0, portStart);
}

function redirectLocation(
  route: HttpRoute,
  request: ProxyHttpRequest,
  effectiveHeaders: IncomingHttpHeaders,
): string {
  if (route.action.kind !== 'redirect') throw new Error('redirect route action required');
  const action = route.action;
  const requestTarget = requestTargetParts(request.url ?? '/');
  const forwardedProto = effectiveHeaders['x-forwarded-proto'];
  const sourceScheme = (Array.isArray(forwardedProto) ? forwardedProto[0] : forwardedProto)?.split(',')[0]?.trim() || 'http';
  const scheme = action.scheme ?? sourceScheme;
  let authority = action.host ? action.host : authorityHeader(effectiveHeaders) || authorityHeader(request.headers);
  if (action.port !== undefined) authority = authorityWithPort(authority, action.port);
  else if (action.scheme !== undefined && ((sourceScheme === 'http' && authority.endsWith(':80')) || (sourceScheme === 'https' && authority.endsWith(':443')))) {
    authority = stripAuthorityPort(authority);
  }

  let path: string;
  if (action.pathKind === 'literal') {
    path = action.pathValue ?? '';
    if (!path.includes('?') && !action.stripQuery) path += requestTarget.query;
  } else if (action.pathKind === 'prefix') {
    const suffix = requestTarget.path.slice(route.match.value.length);
    path = `${action.pathValue ?? ''}${suffix}${action.stripQuery ? '' : requestTarget.query}`;
  } else if (action.pathKind === 'path_rewrite') {
    path = `${action.pathValue || requestTarget.path}${action.stripQuery ? '' : requestTarget.query}`;
  } else if (action.pathKind === 'regex' && action.regexRewrite !== undefined) {
    const rewrittenPath = rewriteWithSafeRegex(action.regexRewrite.pattern, action.regexRewrite.substitution, requestTarget.path);
    path = `${rewrittenPath || requestTarget.path}${action.stripQuery ? '' : requestTarget.query}`;
  } else {
    path = `${requestTarget.path}${action.stripQuery ? '' : requestTarget.query}`;
  }
  return `${scheme}://${authority}${path}`;
}

export interface EnvoyProxyOptions {
  serviceZone?: string;
}

export class EnvoyProxy {
  private clusters = new Map<string, ClusterRuntime>();
  private readonly retiredClusters = new Set<ClusterRuntime>();
  private readonly dnsClusterStates = new Map<string, DnsClusterState>();
  private readonly listeners: RunningListener[] = [];
  private adminListener?: RunningListener;
  private readonly counters = new Map<string, number>();
  private histograms: HistogramRegistry;
  private histogramFlushTimer?: NodeJS.Timeout;
  private readonly healthCheckResponseCache = new WeakMap<HttpHealthCheckConfig, CachedHealthCheckResponse>();
  private readonly localRateLimitBuckets = new WeakMap<HttpLocalRateLimitConfig, LocalRateLimitBucketSet>();
  private readonly activeHttpFaults = new Map<string, number>();
  private readonly localRateLimitConnectionBuckets = new WeakMap<Socket, WeakMap<HttpLocalRateLimitConfig, LocalRateLimitBucketSet>>();
  private xdsStream?: ClientHttp2Stream;
  private xdsReceiveBuffer: Buffer<ArrayBufferLike> = Buffer.alloc(0);
  private xdsReconnectTimer?: NodeJS.Timeout;
  private xdsReconnectAttempt = 0;
  private xdsStopped = true;
  private xdsNodeSent = false;
  private readonly xdsSubscriptions = new Map<string, XdsSubscriptionState>();
  private readonly xdsDeltaResources = new Map<string, Map<string, XdsDeltaCachedResource>>();
  private readonly xdsDeltaTtls = new Map<string, XdsDeltaTtlState>();
  private readonly xdsDeltaSentResourceNames = new Map<string, Set<string>>();
  private readonly xdsDeltaSentResourceLocators = new Map<string, Map<string, XdsResourceLocator>>();
  private readonly xdsVhdsRouteConfigurationSources = new Map<string, Record<string, unknown>>();
  private readonly xdsVhdsRouteConfigurationValidateClusters = new Map<string, boolean>();
  private readonly vhdsVirtualHostsByRouteConfiguration = new Map<string, Map<string, VirtualHost>>();
  private readonly vhdsAnsweredAliases = new Set<string>();
  private readonly vhdsWaiters = new Map<string, Set<() => void>>();
  private readonly dynamicClusterNames = new Set<string>();
  private readonly dynamicListenerNames = new Set<string>();
  private readonly dynamicSecretNames = new Set<string>();
  private xdsFrameChain: Promise<void> = Promise.resolve();
  private lrsStream?: ClientHttp2Stream;
  private lrsStreamTargetRuntime?: ClusterRuntime;
  private lrsStreamConfig?: LrsConfig;
  private lrsReceiveBuffer: Buffer<ArrayBufferLike> = Buffer.alloc(0);
  private lrsRetryTimer?: NodeJS.Timeout;
  private lrsReportTimer?: NodeJS.Timeout;
  private lrsStopped = true;
  private lrsSelection?: LrsSelectionState;
  private readonly lrsHostCountersByCluster = new Map<string, Map<string, HostRequestStats>>();
  private readonly lrsClusterPeriodStartedAt = new Map<string, number>();
  private readonly lrsTrackedClusterRuntimes = new Map<string, ClusterRuntime>();
  private xdsInitialFetch: Promise<void> = Promise.resolve();
  private readonly xdsInitialResources = new Set<string>();
  private readonly xdsInitialTimers = new Map<string, NodeJS.Timeout>();
  private readonly bootstrapSource: unknown | undefined;
  private readonly bootstrapLastUpdated: string;
  private readonly configDumpClusters = new Map<string, ConfigDumpResourceSnapshot>();
  private readonly configDumpListeners = new Map<string, ConfigDumpResourceSnapshot>();
  private readonly configDumpRoutes = new Map<string, ConfigDumpResourceSnapshot>();
  private readonly configDumpScopedRoutes = new Map<string, {
    name: string;
    versionInfo: string;
    scopedRouteConfigs: Record<string, unknown>[];
    lastUpdated: string;
  }>();
  private readonly configDumpEndpoints = new Map<string, ConfigDumpResourceSnapshot>();
  private readonly configDumpSecrets = new Map<string, ConfigDumpResourceSnapshot>();
  private readonly onDemandRdsResourceNames = new Set<string>();
  private readonly onDemandRdsWaiters = new Map<string, Set<(routeConfiguration: ReturnType<typeof parseXdsRouteConfiguration> | undefined) => void>>();
  private readonly tlsSecrets = new Map<string, EnvoySecretConfig>();
  private readonly genericCredentialValues = new Map<string, Buffer>();
  private resolveXdsInitialFetch?: () => void;
  private starting = false;
  private lifecycleOperation: Promise<void> = Promise.resolve();
  private started = false;
  private draining = false;
  private adminHealthCheckFailed = false;
  private currentEpochStartedAt?: number;
  private allEpochUptimeMs = 0;
  private readonly serviceZone?: string;
  private readonly loadBalancingClientIdentity: string;

  constructor(private config: ProxyConfig, options: EnvoyProxyOptions = {}) {
    this.bootstrapSource = bootstrapConfigSource(config);
    this.bootstrapLastUpdated = new Date().toISOString();
    this.config = cloneConfigValue(config);
    this.loadBalancingClientIdentity = this.config.node?.id || processLoadBalancingClientIdentity;
    this.histograms = new HistogramRegistry(this.config.histogramBucketSettings ?? []);
    for (const secret of this.config.staticSecrets ?? []) this.tlsSecrets.set(secret.name, secret);
    const serviceZone = options.serviceZone ?? this.config.nodeLocality?.zone;
    if (serviceZone !== undefined && (typeof serviceZone !== 'string' || serviceZone.length === 0)) {
      throw new ConfigurationError('serviceZone must be a non-empty zone name');
    }
    this.serviceZone = serviceZone;
    for (const cluster of this.config.clusters) {
      validateEndpointHealthCheckCompatibility(cluster.endpoints, cluster.healthChecks, `clusters[${cluster.name}]`);
    }
    this.clusters = new Map(this.config.clusters.map((cluster) => [cluster.name, this.createClusterRuntime(cluster)]));
    this.initializeHealthCheckResponseCache(this.config);
  }

  private getHcmRequestHeaders(request: ProxyHttpRequest, listener: HttpListener): IncomingHttpHeaders {
    return hcmRequestHeaders(request, listener, this.config.clusterName ?? '', this.config.node?.id);
  }

  private async listenerForScopedRequest(listener: HttpListener, request: ProxyHttpRequest): Promise<HttpListener> {
    const scopedRoutes = listener.scopedRoutes;
    if (scopedRoutes === undefined) return listener;
    const scopeKey: string[] = [];
    for (const extractor of scopedRoutes.fragments) {
      const values: string[] = [];
      for (let index = 0; index + 1 < request.rawHeaders.length; index += 2) {
        if (request.rawHeaders[index]!.toLowerCase() === extractor.headerName) {
          values.push(request.rawHeaders[index + 1]!);
        }
      }
      if (values.length === 0) {
        scopeKey.length = 0;
        break;
      }
      const source = extractor.extraction.kind === 'index' ? values.join(',') : values[0]!;
      const elements = extractor.elementSeparator === '' ? [source] : source.split(extractor.elementSeparator);
      if (extractor.extraction.kind === 'index') {
        const value = elements[extractor.extraction.index];
        if (value === undefined) {
          scopeKey.length = 0;
          break;
        }
        scopeKey.push(value);
        continue;
      }
      const extraction = extractor.extraction;
      const value = elements.find((element) => {
        if (element === '') return false;
        const separatorIndex = element.indexOf(extraction.separator);
        const key = separatorIndex === -1 ? element : element.slice(0, separatorIndex);
        return key === extraction.key;
      });
      if (value === undefined) {
        scopeKey.length = 0;
        break;
      }
      const separatorIndex = value.indexOf(extraction.separator);
      scopeKey.push(separatorIndex === -1 ? '' : value.slice(separatorIndex + extraction.separator.length));
    }
    const scope = scopeKey.length === scopedRoutes.fragments.length
      ? scopedRoutes.scopes.find((candidate) => candidate.key.length === scopeKey.length
        && candidate.key.every((fragment, index) => fragment === scopeKey[index]))
      : undefined;
    let routeConfiguration = scope?.routeConfiguration;
    if (scope?.onDemand === true && scope.routeConfigurationName !== undefined && routeConfiguration === undefined) {
      routeConfiguration = await this.loadOnDemandScopedRouteConfiguration(scope.routeConfigurationName);
    }
    const scopedListener: HttpListener = {
      ...listener,
      virtualHosts: routeConfiguration?.virtualHosts ?? [],
      internalOnlyHeaders: routeConfiguration?.internalOnlyHeaders ?? [],
      ignorePortInHostMatching: routeConfiguration?.ignorePortInHostMatching ?? false,
      ignorePathParametersInPathMatching: routeConfiguration?.ignorePathParametersInPathMatching ?? false,
      validateClusters: routeConfiguration?.validateClusters ?? false,
      ...(routeConfiguration?.vhdsEnabled === true
        ? {
          vhdsRouteConfigurationName: routeConfiguration.name,
          vhdsInitialFetchTimeoutMs: routeConfiguration.vhdsInitialFetchTimeoutMs ?? 15_000,
        }
        : { vhdsRouteConfigurationName: undefined, vhdsInitialFetchTimeoutMs: undefined }),
    };
    delete scopedListener.vhostHeader;
    delete scopedListener.corsConfig;
    delete scopedListener.csrfPerRouteConfig;
    delete scopedListener.faultPerRouteConfig;
    delete scopedListener.bufferPerRouteConfig;
    delete scopedListener.bodySizeLimitPerRouteConfig;
    delete scopedListener.localRateLimitPerRouteConfig;
    delete scopedListener.rbacPerRouteConfig;
    delete scopedListener.compressorPerRouteConfig;
    delete scopedListener.headerMutationPerRouteConfig;
    if (routeConfiguration === undefined) return scopedListener;
    if (routeConfiguration.vhostHeader !== undefined) scopedListener.vhostHeader = routeConfiguration.vhostHeader;
    if (routeConfiguration.corsConfig !== undefined) scopedListener.corsConfig = routeConfiguration.corsConfig;
    if (routeConfiguration.csrfPerRouteConfig !== undefined) scopedListener.csrfPerRouteConfig = routeConfiguration.csrfPerRouteConfig;
    if (routeConfiguration.faultPerRouteConfig !== undefined) scopedListener.faultPerRouteConfig = routeConfiguration.faultPerRouteConfig;
    if (routeConfiguration.bufferPerRouteConfig !== undefined) scopedListener.bufferPerRouteConfig = routeConfiguration.bufferPerRouteConfig;
    if (routeConfiguration.bodySizeLimitPerRouteConfig !== undefined) scopedListener.bodySizeLimitPerRouteConfig = routeConfiguration.bodySizeLimitPerRouteConfig;
    if (routeConfiguration.localRateLimitPerRouteConfig !== undefined) scopedListener.localRateLimitPerRouteConfig = routeConfiguration.localRateLimitPerRouteConfig;
    if (routeConfiguration.rbacPerRouteConfig !== undefined) scopedListener.rbacPerRouteConfig = routeConfiguration.rbacPerRouteConfig;
    if (routeConfiguration.compressorPerRouteConfig !== undefined) scopedListener.compressorPerRouteConfig = routeConfiguration.compressorPerRouteConfig;
    if (routeConfiguration.headerMutationPerRouteConfig !== undefined) scopedListener.headerMutationPerRouteConfig = routeConfiguration.headerMutationPerRouteConfig;
    return scopedListener;
  }

  updateConfig(config: ProxyConfig): Promise<void> {
    const nextConfig = cloneConfigValue(config);
    const update = this.lifecycleOperation.then(() => this.applyConfigUpdate(nextConfig));
    this.lifecycleOperation = update.then(() => undefined, () => undefined);
    return update;
  }

  start(): Promise<BoundListener[]> {
    const operation = this.lifecycleOperation.then(() => this.startProxy());
    this.lifecycleOperation = operation.then(() => undefined, () => undefined);
    return operation;
  }

  private async startProxy(): Promise<BoundListener[]> {
    if (this.started) throw new Error('proxy is already started');
    const opened: RunningListener[] = [];
    let openedAdmin: RunningListener | undefined;
    try {
      const genericCredentialValues = await loadCredentialSecretValues(this.config.listeners, this.tlsSecrets);
      this.genericCredentialValues.clear();
      for (const [name, value] of genericCredentialValues) this.genericCredentialValues.set(name, value);
      await this.prepareUpstreamTls();
      for (const listener of this.config.listeners) {
        const running = await this.createListener(listener);
        try {
          await listen(running.server, listener.address);
        } catch (error) {
          await closeListener(running);
          throw error;
        }
        opened.push(running);
      }
      if (this.config.admin?.address !== undefined) {
        openedAdmin = this.createAdminListener();
        try {
          await listen(openedAdmin.server, this.config.admin.address);
        } catch (error) {
          await closeListener(openedAdmin);
          openedAdmin = undefined;
          throw error;
        }
      }
    } catch (error) {
      await Promise.all([
        ...opened.map(closeListener),
        ...(openedAdmin === undefined ? [] : [closeListener(openedAdmin)]),
      ]);
      this.destroyAgents();
      throw error;
    }
    this.listeners.push(...opened);
    this.adminListener = openedAdmin;
    this.draining = false;
    this.adminHealthCheckFailed = false;
    this.started = true;
    this.starting = true;
    this.currentEpochStartedAt = performance.now();
    this.startLoadReporting();
    this.startHistogramFlush();
    try {
      await this.syncDnsSubscriptions();
      await this.startXdsSubscriptions();
      this.syncActiveHealthChecks();
      this.syncOutlierDetectionTimers();
      this.syncOrcaOobReporting();
    } finally {
      this.starting = false;
    }
    return this.addresses();
  }

  addresses(): BoundListener[] {
    return this.listeners.flatMap((listener) => {
      const address = runningListenerAddress(listener);
      return address === undefined ? [] : [address];
    });
  }

  adminAddress(): BoundListener | undefined {
    return runningListenerAddress(this.adminListener);
  }

  private createAdminListener(): RunningListener {
    const server = createHttpServer((request, response) => this.handleAdminRequest(request, response));
    return {
      name: 'admin',
      server,
      sockets: trackSockets(server),
      udpSessions: new Map(),
      http1ParserServers: new Set(),
      tlsServers: new Map(),
      tlsCertificateMetadata: new Map(),
      http2Sessions: new Map(),
      http2DrainTimers: new Map(),
      http2ConnectionDurationTimers: new Map(),
      http2ConnectionIdleTimers: new Map(),
      http2DrainStarted: new WeakSet(),
    };
  }

  private handleAdminRequest(request: IncomingMessage, response: ServerResponse): void {
    const target = requestTargetParts(request.url ?? '/');
    const allowPaths = this.config.admin?.allowPaths;
    const healthCheckControl = target.path === '/healthcheck/fail' || target.path === '/healthcheck/ok';
    const respond = (status: number, body: string, contentType = 'text/plain; charset=utf-8'): void => {
      response.statusCode = status;
      response.setHeader('content-type', contentType);
      if (status === 405) response.setHeader('allow', healthCheckControl ? 'POST' : 'GET, HEAD');
      request.resume();
      response.end(request.method === 'HEAD' ? undefined : body);
    };

    if (allowPaths !== undefined && allowPaths.length > 0
      && !allowPaths.some((matcher) => stringMatcherMatches(matcher, target.path))) {
      respond(403, 'Forbidden');
      return;
    }
    if (healthCheckControl) {
      if (request.method !== 'POST') {
        respond(400, 'Invalid Request');
        return;
      }
      if (!this.hasHealthCheckFilter()) {
        respond(404, 'Not Found');
        return;
      }
      this.adminHealthCheckFailed = target.path === '/healthcheck/fail';
      respond(200, this.adminHealthCheckFailed ? 'health check failed' : 'health check restored');
      return;
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      respond(405, 'Method Not Allowed');
      return;
    }
    if (target.path === '/') {
      const links = [
        ['/help', 'Available admin endpoints'],
        ['/ready', 'Readiness'],
        ['/init_dump', 'Unready initialization targets'],
        ['/server_info', 'Server information'],
        ['/runtime', 'Runtime values'],
        ['/config_dump', 'Loaded configuration'],
        ['/clusters', 'Cluster status'],
        ['/stats', 'Statistics'],
        ['/stats/prometheus', 'Prometheus statistics'],
      ];
      const body = `<!doctype html><html><head><meta charset="utf-8"><title>Admin interface</title></head><body><h1>Admin interface</h1><ul>${links
        .map(([path, label]) => `<li><a href="${path}">${label}</a></li>`).join('')}</ul>${this.hasHealthCheckFilter()
          ? '<p>POST /healthcheck/fail · POST /healthcheck/ok</p>'
          : ''}</body></html>`;
      respond(200, body, 'text/html; charset=utf-8');
      return;
    }
    if (target.path === '/help') {
      respond(200, [
        'GET /',
        'GET /help',
        'GET /ready',
        'GET /init_dump[?mask=cluster|listener|endpoint|route|secret|runtime]',
        'GET /server_info',
        'GET /runtime',
        'GET /config_dump[?include_eds][&resource=field][&mask=fields][&name_regex=regex]',
        'GET /clusters[?format=text|json][&filter=regex]',
        'GET /stats[?format=text|json|prometheus][&filter=regex][&usedonly][&invert_filter][&histogram_buckets=summary|cumulative|disjoint|detailed]',
        'GET /stats/prometheus[?filter=regex][&usedonly][&invert_filter][&histogram_buckets=summary|cumulative]',
        ...(this.hasHealthCheckFilter() ? [
          'POST /healthcheck/fail',
          'POST /healthcheck/ok',
        ] : []),
      ].join('\n'));
      return;
    }
    if (target.path === '/ready') {
      const state = this.adminServerState();
      respond(state === 'LIVE' ? 200 : 503, state);
      return;
    }
    if (target.path === '/init_dump') {
      const query = new URLSearchParams(target.query.startsWith('?') ? target.query.slice(1) : target.query);
      respond(200, JSON.stringify({ unready_targets_dumps: this.adminUnreadyTargets(query.get('mask') ?? undefined) }), 'application/json; charset=utf-8');
      return;
    }
    if (target.path === '/server_info') {
      respond(200, JSON.stringify(this.adminServerInfo()), 'application/json; charset=utf-8');
      return;
    }
    if (target.path === '/runtime') {
      respond(200, JSON.stringify(runtimeSnapshot(this.config.runtimeLayers ?? [])), 'application/json; charset=utf-8');
      return;
    }
    if (target.path === '/config_dump') {
      const query = new URLSearchParams(target.query.startsWith('?') ? target.query.slice(1) : target.query);
      try {
        const configDump = createConfigDump({
          bootstrap: this.bootstrapSource,
          bootstrapLastUpdated: this.bootstrapLastUpdated,
          dynamicClusters: [...this.configDumpClusters.values()],
          dynamicListeners: [...this.configDumpListeners.values()],
          dynamicRoutes: [...this.configDumpRoutes.values()],
          dynamicScopedRoutes: [...this.configDumpScopedRoutes.values()],
          dynamicEndpoints: [...this.configDumpEndpoints.values()],
          dynamicSecrets: [...this.configDumpSecrets.values()],
          cdsVersionInfo: this.xdsSubscriptions.get(CDS_RESOURCE_TYPE_URL)?.versionInfo ?? '',
          ldsVersionInfo: this.xdsSubscriptions.get(LDS_RESOURCE_TYPE_URL)?.versionInfo ?? '',
          rdsVersionInfo: this.xdsSubscriptions.get(RDS_RESOURCE_TYPE_URL)?.versionInfo ?? '',
        }, query);
        respond(200, JSON.stringify(configDump), 'application/json; charset=utf-8');
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        respond(error instanceof ConfigDumpError ? error.statusCode : 400, message);
      }
      return;
    }
    if (target.path.startsWith('/clusters')) {
      const query = new URLSearchParams(target.query.startsWith('?') ? target.query.slice(1) : target.query);
      const format = query.get('format') ?? 'text';
      const filter = query.get('filter');
      let clusterFilter: ReturnType<typeof compileSafeRegex> | undefined;
      if (filter !== null && filter.length > 0) {
        try {
          clusterFilter = compileSafeRegex(filter);
        } catch {
          respond(400, 'Invalid re2 regex');
          return;
        }
      }
      const clusterStatuses = this.adminClusterStatuses(clusterFilter);
      if (format === 'json') {
        respond(200, JSON.stringify({ cluster_statuses: clusterStatuses }), 'application/json; charset=utf-8');
        return;
      }
      respond(200, this.adminClusterText(clusterStatuses));
      return;
    }
    if (target.path !== '/stats' && target.path !== '/stats/prometheus') {
      respond(404, 'Not Found');
      return;
    }

    const query = new URLSearchParams(target.query.startsWith('?') ? target.query.slice(1) : target.query);
    const filter = query.get('filter');
    const invertFilter = query.has('invert_filter');
    if (invertFilter && filter === null) {
      respond(400, 'invert_filter requires filter');
      return;
    }
    let statsFilter: ReturnType<typeof compileSafeRegex> | undefined;
    if (filter !== null) {
      try {
        statsFilter = compileSafeRegex(filter);
      } catch {
        respond(400, 'invalid stats filter regular expression');
        return;
      }
    }
    const format = target.path === '/stats/prometheus' ? 'prometheus' : query.get('format') ?? 'text';
    if (format !== 'text' && format !== 'json' && format !== 'prometheus') {
      respond(400, 'stats format must be text, json, or prometheus');
      return;
    }
    const requestedHistogramMode = query.get('histogram_buckets') ?? (format === 'prometheus' ? 'cumulative' : 'summary');
    if (requestedHistogramMode !== 'summary' && requestedHistogramMode !== 'cumulative'
      && requestedHistogramMode !== 'disjoint' && requestedHistogramMode !== 'detailed') {
      respond(400, 'histogram_buckets must be summary, cumulative, disjoint, or detailed');
      return;
    }
    const histogramMode: HistogramBucketMode = requestedHistogramMode;
    if (format === 'prometheus' && histogramMode !== 'summary' && histogramMode !== 'cumulative') {
      respond(400, 'Prometheus histogram_buckets must be summary or cumulative');
      return;
    }
    if (this.config.statsFlushOnAdmin === true) this.histograms.flush();
    const usedOnly = query.has('usedonly');
    const udpSessionGauges = new Map<string, number>();
    for (const [prefix, value] of this.activeHttpFaults) {
      udpSessionGauges.set(`${prefix}.active_faults`, value);
    }
    for (const listener of this.listeners) {
      if (listener.udpStatPrefix === undefined) continue;
      const name = `udp.${listener.udpStatPrefix}.downstream_sess_active`;
      udpSessionGauges.set(name, (udpSessionGauges.get(name) ?? 0) + listener.udpSessions.size);
    }
    for (const runtime of this.clusters.values()) {
      const policy = runtime.config.lbPolicyConfig?.clientSideWeightedRoundRobin;
      if (policy?.enableOobLoadReport !== true) continue;
      udpSessionGauges.set(`cluster.${runtime.config.name}.lb_orca_oob.active_sessions`, runtime.orcaOobSessions.size);
    }
    const stats: Array<{ name: string; value: number; type: 'COUNTER' | 'GAUGE' }> = [
      ...[...this.counters.entries()].map(([name, value]) => ({ name, value, type: 'COUNTER' as const })),
      ...[...udpSessionGauges.entries()].map(([name, value]) => ({ name, value, type: 'GAUGE' as const })),
    ].sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0)
      .filter(({ name, value }) => {
        if (usedOnly && value === 0) return false;
        if (statsFilter === undefined) return true;
        const matches = statsFilter.matcher(name).find();
        return invertFilter ? !matches : matches;
      });
    const histograms = this.histograms.snapshot().filter((histogram) => {
      if (usedOnly && !histogram.used) return false;
      if (statsFilter === undefined) return true;
      const matches = statsFilter.matcher(histogram.name).find();
      return invertFilter ? !matches : matches;
    });
    if (format === 'json') {
      const jsonStats: Array<Record<string, unknown>> = stats.map(({ name, value, type }) => ({ name, value, type }));
      if (histograms.length > 0) jsonStats.push(histogramJsonRecord(histograms, histogramMode));
      respond(200, JSON.stringify({ stats: jsonStats }), 'application/json; charset=utf-8');
      return;
    }
    if (format === 'prometheus') {
      const counterBody = stats.flatMap(({ name, value, type }) => {
        const metric = type === 'COUNTER' ? prometheusCounterName(name) : prometheusGaugeName(name);
        return [`# TYPE ${metric} ${type.toLowerCase()}`, `${metric} ${value}`];
      }).join('\n');
      const histogramBody = histogramPrometheus(histograms, histogramMode === 'summary');
      const body = [counterBody, histogramBody].filter((section) => section !== '').join('\n');
      respond(200, body, 'text/plain; version=0.0.4; charset=utf-8');
      return;
    }
    const counterBody = stats.map(({ name, value }) => `${name}: ${value}`).join('\n');
    const histogramBody = histogramText(histograms, histogramMode);
    respond(200, [counterBody, histogramBody].filter((section) => section !== '').join('\n'));
  }

  private adminServerState(): 'LIVE' | 'DRAINING' | 'INITIALIZING' {
    if (this.draining) return 'DRAINING';
    return this.started && !this.starting ? 'LIVE' : 'INITIALIZING';
  }

  private adminUnreadyTargets(mask?: string): Array<{ name: string; target_names: string[] }> {
    const componentByTypeUrl = new Map([
      [CDS_RESOURCE_TYPE_URL, 'cluster'],
      [LDS_RESOURCE_TYPE_URL, 'listener'],
      [EDS_RESOURCE_TYPE_URL, 'endpoint'],
      [RDS_RESOURCE_TYPE_URL, 'route'],
      [SDS_RESOURCE_TYPE_URL, 'secret'],
      [RTDS_RESOURCE_TYPE_URL, 'runtime'],
    ]);
    const requestedComponents = mask === undefined || mask.trim() === ''
      ? undefined
      : new Set(mask.split(',').map((component) => component.trim().toLowerCase()).filter((component) => component !== ''));
    const targetNames = new Set<string>();
    for (const resourceKey of this.xdsInitialResources) {
      const separator = resourceKey.indexOf('\u0000');
      if (separator === -1) continue;
      const typeUrl = resourceKey.slice(0, separator);
      const resourceName = resourceKey.slice(separator + 1);
      const component = componentByTypeUrl.get(typeUrl);
      if (component === undefined || (requestedComponents !== undefined && !requestedComponents.has(component))) continue;
      targetNames.add(`${component}:${resourceName === '' ? '*' : resourceName}`);
    }
    return targetNames.size === 0
      ? []
      : [{ name: 'init manager dynamic configuration', target_names: [...targetNames].sort() }];
  }

  private adminServerInfo(): Record<string, unknown> {
    const node = this.config.node;
    const nodeInfo: Record<string, unknown> = {};
    if (node?.id !== undefined) nodeInfo.id = node.id;
    if (node?.cluster !== undefined) nodeInfo.cluster = node.cluster;
    if (node?.metadata !== undefined) nodeInfo.metadata = node.metadata;
    if (node?.dynamicParameters !== undefined) {
      nodeInfo.dynamic_parameters = Object.fromEntries(Object.entries(node.dynamicParameters).map(([typeUrl, params]) => [
        typeUrl,
        { params },
      ]));
    }
    if (node?.locality !== undefined) {
      nodeInfo.locality = {
        ...(node.locality.region === undefined ? {} : { region: node.locality.region }),
        ...(node.locality.zone === undefined ? {} : { zone: node.locality.zone }),
        ...(node.locality.subZone === undefined ? {} : { sub_zone: node.locality.subZone }),
      };
    }
    if (node?.userAgentName !== undefined) nodeInfo.user_agent_name = node.userAgentName;
    if (node?.userAgentVersion !== undefined) nodeInfo.user_agent_version = node.userAgentVersion;
    if (node?.userAgentBuildVersion !== undefined) {
      nodeInfo.user_agent_build_version = {
        ...(node.userAgentBuildVersion.version === undefined ? {} : {
          version: {
            major_number: node.userAgentBuildVersion.version.majorNumber,
            minor_number: node.userAgentBuildVersion.version.minorNumber,
            patch: node.userAgentBuildVersion.version.patch,
          },
        }),
        ...(node.userAgentBuildVersion.metadata === undefined ? {} : { metadata: node.userAgentBuildVersion.metadata }),
      };
    }
    if (node?.clientFeatures !== undefined) nodeInfo.client_features = node.clientFeatures;
    const now = performance.now();
    const currentEpochUptime = this.currentEpochStartedAt === undefined
      ? 0
      : Math.max(0, now - this.currentEpochStartedAt);
    return {
      version: `envoy-typescript/${packageVersion}`,
      state: this.adminServerState(),
      uptime_current_epoch: formatAdminDuration(currentEpochUptime),
      uptime_all_epochs: formatAdminDuration(this.allEpochUptimeMs + currentEpochUptime),
      node: nodeInfo,
    };
  }

  private adminClusterStatuses(filter?: ReturnType<typeof compileSafeRegex>): Array<Record<string, unknown>> {
    return this.config.clusters.flatMap((cluster) => {
      const runtime = this.clusters.get(cluster.name);
      if (runtime === undefined || (filter !== undefined && !filter.matcher(cluster.name).find())) return [];
      const thresholds = (['DEFAULT', 'HIGH'] as const).map((priority) => ({
        ...(priority === 'DEFAULT' ? {} : { priority }),
        max_connections: runtime.config.circuitBreakerMaxConnections[priority],
        ...(runtime.config.circuitBreakerMaxConnectionPools[priority] === undefined
          ? {}
          : { max_connection_pools: runtime.config.circuitBreakerMaxConnectionPools[priority] }),
        max_pending_requests: runtime.config.circuitBreakerMaxPendingRequests[priority],
        max_requests: runtime.config.circuitBreakerMaxRequests[priority],
        max_retries: runtime.config.circuitBreakerMaxRetries[priority],
      }));
      const perHostThresholds = (['DEFAULT', 'HIGH'] as const).flatMap((priority) => {
        const maxConnections = runtime.config.circuitBreakerMaxConnectionsPerHost[priority];
        if (maxConnections === undefined) return [];
        return [{
          ...(priority === 'DEFAULT' ? {} : { priority }),
          max_connections: maxConnections,
        }];
      });
      const addedViaApi = this.dynamicClusterNames.has(runtime.config.name);
      return [{
        name: runtime.config.name,
        ...(addedViaApi ? { added_via_api: true } : {}),
        host_statuses: this.adminClusterHosts(runtime).map(({ hostRuntime, endpoint, endpointIndex }) => {
          const endpointKey = hostRuntime.outlierEndpointKeys[endpointIndex];
          const endpointIdentity = activeHealthEndpointIdentity(endpoint);
          const activeChecks = [...hostRuntime.healthCheckStates.values()]
            .filter((state) => state.endpointKey === endpointIdentity);
          const failedActiveHealthCheck = activeChecks.some((state) => state.unhealthy);
          const failedActiveDegradedCheck = activeChecks.some((state) => state.degraded);
          const pendingActiveHealthCheck = activeChecks.some((state) => !state.disposed
            && state.consecutiveFailures === 0
            && state.consecutiveSuccesses === 0
            && !state.unhealthy
            && !state.degraded);
          const failedOutlierCheck = endpointKey !== undefined
            && hostRuntime.outlierDetector?.isEjected(endpointKey) === true;
          const failedDegradedOutlierDetection = endpointKey !== undefined
            && hostRuntime.outlierDetector?.isDegraded(endpointKey) === true;
          const edsHealthStatus = endpoint.healthStatus === 'UNKNOWN' || endpoint.healthStatus === 'HEALTHY'
            ? 'HEALTHY'
            : endpoint.healthStatus === 'TIMEOUT'
              ? 'UNHEALTHY'
              : endpoint.healthStatus;
          const healthStatus: Record<string, unknown> = {
            ...(failedActiveHealthCheck ? { failed_active_health_check: true } : {}),
            ...(failedOutlierCheck ? { failed_outlier_check: true } : {}),
            eds_health_status: edsHealthStatus,
            ...(failedActiveDegradedCheck ? { failed_active_degraded_check: true } : {}),
            ...(pendingActiveHealthCheck ? { pending_active_hc: true } : {}),
            ...(failedDegradedOutlierDetection ? { failed_degraded_outlier_detection: true } : {}),
          };
          const activeRequests = hostRuntime.activeRequests[endpointIndex] ?? 0;
          const requestStats = endpointKey === undefined
            ? undefined
            : hostRuntime.hostRequestStats.get(endpointKey);
          const stats = [
            { name: 'rq_error', type: 'COUNTER', ...(requestStats?.rqError ? { value: requestStats.rqError } : {}) },
            { name: 'rq_success', type: 'COUNTER', ...(requestStats?.rqSuccess ? { value: requestStats.rqSuccess } : {}) },
            { name: 'rq_timeout', type: 'COUNTER', ...(requestStats?.rqTimeout ? { value: requestStats.rqTimeout } : {}) },
            { name: 'rq_total', type: 'COUNTER', ...(requestStats?.rqTotal ? { value: requestStats.rqTotal } : {}) },
            { name: 'rq_active', type: 'GAUGE', ...(activeRequests === 0 ? {} : { value: activeRequests }) },
          ];
          return {
            address: endpoint.kind === 'pipe'
              ? { pipe: { path: endpoint.path, ...(endpoint.mode === 0 ? {} : { mode: endpoint.mode }) } }
              : { socket_address: { address: endpoint.host, port_value: endpoint.port } },
            stats,
            health_status: healthStatus,
            weight: endpoint.weight,
            ...(endpoint.hostname === undefined ? {} : { hostname: endpoint.hostname }),
            ...(endpoint.priority === undefined || endpoint.priority === 0 ? {} : { priority: endpoint.priority }),
            ...(endpoint.locality === undefined ? {} : {
              locality: {
                ...(endpoint.locality.region === undefined ? {} : { region: endpoint.locality.region }),
                ...(endpoint.locality.zone === undefined ? {} : { zone: endpoint.locality.zone }),
                ...(endpoint.locality.subZone === undefined ? {} : { sub_zone: endpoint.locality.subZone }),
              },
            }),
          };
        }),
        circuit_breakers: {
          thresholds,
          ...(perHostThresholds.length === 0 ? {} : { per_host_thresholds: perHostThresholds }),
        },
        observability_name: runtime.config.name,
        ...(runtime.config.discoveryType === 'EDS' && runtime.config.edsResourceName !== undefined
          ? { eds_service_name: runtime.config.edsResourceName }
          : {}),
      }];
    });
  }

  private adminClusterHosts(
    runtime: ClusterRuntime,
    visiting = new Set<string>(),
  ): Array<{ hostRuntime: ClusterRuntime; endpoint: Endpoint; endpointIndex: number }> {
    if (runtime.sourceConfig.discoveryType === 'AGGREGATE') {
      if (visiting.has(runtime.config.name)) return [];
      visiting.add(runtime.config.name);
      const hosts = (runtime.sourceConfig.aggregateChildren ?? []).flatMap((childName) => {
        const child = this.clusters.get(childName);
        return child === undefined ? [] : this.adminClusterHosts(child, visiting);
      });
      visiting.delete(runtime.config.name);
      return hosts;
    }
    return runtime.config.endpoints.map((endpoint, endpointIndex) => ({
      hostRuntime: runtime,
      endpoint,
      endpointIndex,
    }));
  }

  private adminClusterText(clusterStatuses: Array<Record<string, unknown>>): string {
    const lines: string[] = [];
    for (const cluster of clusterStatuses) {
      const clusterName = String(cluster.name);
      lines.push(`${clusterName}::observability_name::${String(cluster.observability_name)}`);
      const circuitBreakers = cluster.circuit_breakers as {
        thresholds: Array<Record<string, unknown>>;
        per_host_thresholds?: Array<Record<string, unknown>>;
      };
      for (const threshold of circuitBreakers.thresholds) {
        const priority = threshold.priority === 'HIGH' ? 'high' : 'default';
        lines.push(`${clusterName}::${priority}_priority::max_connections::${String(threshold.max_connections)}`);
        if (typeof threshold.max_connection_pools === 'number') {
          lines.push(`${clusterName}::${priority}_priority::max_connection_pools::${threshold.max_connection_pools}`);
        }
        lines.push(`${clusterName}::${priority}_priority::max_pending_requests::${String(threshold.max_pending_requests)}`);
        lines.push(`${clusterName}::${priority}_priority::max_requests::${String(threshold.max_requests)}`);
        lines.push(`${clusterName}::${priority}_priority::max_retries::${String(threshold.max_retries)}`);
      }
      for (const threshold of circuitBreakers.per_host_thresholds ?? []) {
        const priority = threshold.priority === 'HIGH' ? 'high' : 'default';
        lines.push(`${clusterName}::${priority}_priority::per_host_max_connections::${String(threshold.max_connections)}`);
      }
      lines.push(`${clusterName}::added_via_api::${String(cluster.added_via_api === true)}`);
      if (typeof cluster.eds_service_name === 'string') {
        lines.push(`${clusterName}::eds_service_name::${cluster.eds_service_name}`);
      }
      const hosts = cluster.host_statuses as Array<Record<string, unknown>>;
      for (const host of hosts) {
        const address = host.address as {
          socket_address?: { address: string; port_value: number };
          pipe?: { path: string };
        };
        const stats = host.stats as Array<{ name: string; value: number }>;
        const hostAddress = address.pipe?.path
          ?? (address.socket_address === undefined
            ? ''
            : `${endpointAuthorityHost(address.socket_address.address)}:${address.socket_address.port_value}`);
        const healthStatus = host.health_status as Record<string, unknown>;
        const healthFlags = [
          ...(healthStatus.failed_active_health_check === true ? ['failed_active_hc'] : []),
          ...(healthStatus.failed_outlier_check === true ? ['failed_outlier_check'] : []),
          ...(healthStatus.eds_health_status === 'UNHEALTHY' || healthStatus.eds_health_status === 'DRAINING'
            ? [healthStatus.eds_health_status === 'DRAINING' ? 'eds_status_draining' : 'failed_eds_health']
            : []),
          ...(healthStatus.failed_active_degraded_check === true ? ['degraded_active_hc'] : []),
          ...(healthStatus.eds_health_status === 'DEGRADED' ? ['degraded_eds_health'] : []),
          ...(healthStatus.failed_degraded_outlier_detection === true ? ['degraded_outlier_detection'] : []),
          ...(healthStatus.pending_dynamic_removal === true ? ['pending_dynamic_removal'] : []),
          ...(healthStatus.pending_active_hc === true ? ['pending_active_hc'] : []),
          ...(healthStatus.excluded_via_immediate_hc_fail === true ? ['excluded_via_immediate_hc_fail'] : []),
          ...(healthStatus.active_hc_timeout === true ? ['active_hc_timeout'] : []),
        ];
        for (const stat of stats) {
          lines.push(`${clusterName}::${hostAddress}::${stat.name}::${stat.value ?? 0}`);
        }
        lines.push(`${clusterName}::${hostAddress}::hostname::${String(host.hostname ?? '')}`);
        lines.push(`${clusterName}::${hostAddress}::health_flags::${healthFlags.length === 0 ? 'healthy' : `/${healthFlags.join('/')}`}`);
        lines.push(`${clusterName}::${hostAddress}::weight::${String(host.weight)}`);
        const locality = host.locality as { region?: string; zone?: string; sub_zone?: string } | undefined;
        lines.push(`${clusterName}::${hostAddress}::region::${locality?.region ?? ''}`);
        lines.push(`${clusterName}::${hostAddress}::zone::${locality?.zone ?? ''}`);
        lines.push(`${clusterName}::${hostAddress}::sub_zone::${locality?.sub_zone ?? ''}`);
        lines.push(`${clusterName}::${hostAddress}::canary::false`);
        lines.push(`${clusterName}::${hostAddress}::priority::${String(host.priority ?? 0)}`);
      }
    }
    return lines.join('\n');
  }

  private hasHealthCheckFilter(): boolean {
    return this.config.listeners.some((listener) => {
      const chains = [
        listener,
        ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain]),
      ];
      return chains.some((chain) => chain.mode === 'http'
        && chain.httpFilters?.some((filter) => filter.kind === 'health_check' && filter.enabled) === true);
    });
  }

  stop(): Promise<void> {
    const operation = this.lifecycleOperation.then(() => this.stopProxy());
    this.lifecycleOperation = operation.then(() => undefined, () => undefined);
    return operation;
  }

  private async stopProxy(): Promise<void> {
    this.draining = true;
    this.stopActiveHealthChecks();
    this.stopOrcaOobReporting();
    this.stopOutlierDetectionTimers();
    this.stopXdsSubscriptions();
    this.stopLoadReporting();
    this.stopHistogramFlush();
    this.stopDnsSubscriptions();
    const listeners = this.listeners.splice(0);
    if (this.adminListener !== undefined) listeners.push(this.adminListener);
    this.adminListener = undefined;
    await Promise.all(listeners.map((listener) => beginListenerDrain(listener, true)));
    if (this.currentEpochStartedAt !== undefined) {
      this.allEpochUptimeMs += Math.max(0, performance.now() - this.currentEpochStartedAt);
      this.currentEpochStartedAt = undefined;
    }
    this.destroyAgents();
    this.started = false;
    this.draining = false;
  }

  private createClusterRuntime(cluster: Cluster, previousRuntime?: ClusterRuntime): ClusterRuntime {
    const isDns = cluster.discoveryType === 'STRICT_DNS' || cluster.discoveryType === 'LOGICAL_DNS';
    const runtimeConfig = cluster.discoveryType === 'STRICT_DNS' || cluster.discoveryType === 'ORIGINAL_DST'
      ? { ...cluster, endpoints: [] }
      : cluster;
    const lookup = isDns ? createClusterDnsLookup(cluster.dnsLookupFamily ?? 'AUTO') : undefined;
    const http2Sessions = new Map<number, Http2UpstreamSession[]>();
    const activeConnectionsByHost = new Map<string, number>();
    const observedHttp1Sockets = new WeakSet<Socket>();
    const connectionPoolLimiter = new UpstreamConnectionPoolLimiter(cluster.circuitBreakerMaxConnectionPools);
    const http2PendingRequests = { DEFAULT: [], HIGH: [] } as ClusterRuntime['http2PendingRequests'];
    const tcpActiveConnectionsByPriority = { DEFAULT: 0, HIGH: 0 };
    const tcpPendingConnections = { DEFAULT: [], HIGH: [] } as ClusterRuntime['tcpPendingConnections'];
    const createHttp1Agent = (priority: 'DEFAULT' | 'HIGH'): Agent => createUpstreamHttp1Agent(
      runtimeConfig,
      priority,
      connectionPoolLimiter,
      lookup,
      undefined,
      () => tcpActiveConnectionsByPriority[priority] + totalHttp2SessionCount(http2Sessions, priority),
      () => http2PendingRequests[priority].length + tcpPendingConnections[priority].length,
      activeConnectionsByHost,
      (socket) => observedHttp1Sockets.has(socket),
    );
    const endpointKeys = runtimeEndpointKeys(runtimeConfig.endpoints);
    const hasSameOrcaPolicy = previousRuntime !== undefined
      && isDeepStrictEqual(previousRuntime.config.lbPolicyConfig, runtimeConfig.lbPolicyConfig);
    const runtime: ClusterRuntime = {
      config: runtimeConfig,
      sourceConfig: cluster,
      connectionPoolLimiter,
      http1Agents: {
        DEFAULT: createHttp1Agent('DEFAULT'),
        HIGH: createHttp1Agent('HIGH'),
      },
      observedHttp1Sockets,
      ...(lookup === undefined ? {} : { lookup }),
      http2Sessions,
      activeConnectionsByHost,
      http2PendingRequests,
      tcpActiveConnectionsByPriority,
      tcpActiveConnectionsByHostKey: new Map(),
      tcpPendingConnections,
      drainingEndpointIndexes: new Set(),
      originalDestinationLastUsedAt: new Map(),
      endpointSlowStartStartedAtByKey: new Map(),
      currentWeights: runtimeConfig.endpoints.map(() => 0),
      activeRequests: runtimeConfig.endpoints.map(() => 0),
      hostRequestStats: new Map(endpointKeys.map((key) => [
        key,
        previousRuntime?.hostRequestStats.get(key) === undefined
          ? { rqError: 0, rqSuccess: 0, rqTimeout: 0, rqTotal: 0 }
          : { ...previousRuntime.hostRequestStats.get(key)! },
      ])),
      activeRequestsByTrafficPriority: { DEFAULT: 0, HIGH: 0 },
      activeRetriesByTrafficPriority: { DEFAULT: 0, HIGH: 0 },
      activeConnections: runtimeConfig.endpoints.map(() => 0),
      weightedLeastRequestSchedulers: new Map(),
      localitySchedulers: new Map(),
      loadAwareLocalityStates: hasSameOrcaPolicy
        ? new Map(previousRuntime.loadAwareLocalityStates)
        : new Map(),
      orcaEndpointWeights: hasSameOrcaPolicy ? new Map(previousRuntime.orcaEndpointWeights) : new Map(),
      orcaPriorityWeightCaches: new Map(),
      orcaOobSessions: new Map(),
      consistentHashTables: new Map(),
      randomSubsettingEndpointSets: new Map(),
      pickFirstEndpointOrders: new Map(),
      pickFirstMembershipRevision: 0,
      leastRequestSchedulerSeed: randomInt(0, 4_294_967_296),
      healthCheckStates: new Map(),
      outlierEndpointKeys: endpointKeys,
      trafficSeen: false,
      retired: false,
    };
    if (runtimeConfig.outlierDetection !== undefined) {
      runtime.outlierDetector = new OutlierDetector(
        runtimeConfig.outlierDetection,
        runtime.outlierEndpointKeys,
        () => this.invalidateEndpointSelectionCaches(runtime),
      );
    }
    const previousIndicesByKey = new Map(
      previousRuntime?.outlierEndpointKeys.map((key, index) => [key, index]) ?? [],
    );
    const now = performance.now();
    for (const [index, key] of runtime.outlierEndpointKeys.entries()) {
      if (!endpointIsHealthyForSlowStart(this.endpointHealthStatus(runtime, index))) continue;
      const previousIndex = previousIndicesByKey.get(key);
      const previousStart = previousRuntime?.endpointSlowStartStartedAtByKey.get(key);
      const previousWasHealthy = (previousRuntime?.config.slowStart?.windowMs ?? 0) > 0
        && previousRuntime !== undefined
        && previousIndex !== undefined
        && endpointIsHealthyForSlowStart(this.endpointHealthStatus(previousRuntime, previousIndex));
      runtime.endpointSlowStartStartedAtByKey.set(
        key,
        previousWasHealthy && previousStart !== undefined ? previousStart : now,
      );
    }
    return runtime;
  }

  private updateUpstreamHttp1AgentConnectionCapacities(runtime: ClusterRuntime): void {
    for (const priority of ['DEFAULT', 'HIGH'] as const) {
      const maxTotalSockets = Math.max(
        1,
        runtime.config.circuitBreakerMaxConnections[priority] + runtime.config.endpoints.length,
      );
      runtime.http1Agents[priority].maxTotalSockets = maxTotalSockets;
      const httpsAgent = runtime.httpsAgents?.[priority];
      if (httpsAgent !== undefined) httpsAgent.maxTotalSockets = maxTotalSockets;
    }
  }

  private createRuntimeHttp1Agent(
    runtime: ClusterRuntime,
    priority: 'DEFAULT' | 'HIGH',
    tlsOptions?: ConnectionOptions,
  ): Agent {
    const tlsConfig = runtime.config.upstreamTls;
    return createUpstreamHttp1Agent(
      runtime.config,
      priority,
      runtime.connectionPoolLimiter,
      runtime.lookup,
      tlsOptions,
      () => runtime.tcpActiveConnectionsByPriority[priority]
        + totalHttp2SessionCount(runtime.http2Sessions, priority),
      () => runtime.http2PendingRequests[priority].length + runtime.tcpPendingConnections[priority].length,
      runtime.activeConnectionsByHost,
      (socket) => runtime.observedHttp1Sockets.has(socket),
      tlsConfig === undefined ? undefined : (socket) => upstreamPeerCertificateIsAllowed(tlsConfig, this.tlsSecrets, socket),
    );
  }

  private async applyConfigUpdate(nextConfig: ProxyConfig, allowListenerChanges = false): Promise<void> {
    if (this.started && !isDeepStrictEqual(this.config.admin, nextConfig.admin)) {
      throw new ConfigurationError('bootstrap.admin settings must remain unchanged while serving traffic');
    }
    if (this.started && (
      !isDeepStrictEqual(this.config.statsFlushIntervalMs, nextConfig.statsFlushIntervalMs)
      || !isDeepStrictEqual(this.config.statsFlushOnAdmin, nextConfig.statsFlushOnAdmin)
      || !isDeepStrictEqual(this.config.histogramBucketSettings, nextConfig.histogramBucketSettings)
    )) {
      throw new ConfigurationError('bootstrap stats settings must remain unchanged while serving traffic');
    }
    validateConfigUpdate(this.config, nextConfig, allowListenerChanges);
    const currentClusters = this.clusters;
    const nextClusters = new Map<string, ClusterRuntime>();
    const newlyCreated = new Set<ClusterRuntime>();
    for (const cluster of nextConfig.clusters) {
      const current = currentClusters.get(cluster.name);
      if (current !== undefined && isDeepStrictEqual(current.sourceConfig, cluster)) {
        nextClusters.set(cluster.name, current);
      } else {
        const runtime = this.createClusterRuntime(cluster, current);
        newlyCreated.add(runtime);
        nextClusters.set(cluster.name, runtime);
      }
    }

    const nextSecrets = new Map((nextConfig.staticSecrets ?? []).map((secret) => [secret.name, secret]));
    for (const name of this.dynamicSecretNames) {
      const secret = this.tlsSecrets.get(name);
      if (secret !== undefined) nextSecrets.set(name, secret);
    }
    let nextGenericCredentialValues: Map<string, Buffer>;

    try {
      nextGenericCredentialValues = await loadCredentialSecretValues(nextConfig.listeners, nextSecrets);
      await this.prepareUpstreamTls(nextClusters);
      if (allowListenerChanges && this.started) await this.reconcileListeners(nextConfig.listeners);
    } catch (error) {
      for (const runtime of newlyCreated) this.destroyRuntime(runtime);
      throw error;
    }

    this.config = nextConfig;
    this.genericCredentialValues.clear();
    for (const [name, value] of nextGenericCredentialValues) this.genericCredentialValues.set(name, value);
    if (!this.started) this.histograms = new HistogramRegistry(nextConfig.histogramBucketSettings ?? []);
    this.clusters = nextClusters;
    this.initializeHealthCheckResponseCache(nextConfig);
    for (const runtime of currentClusters.values()) {
      if (nextClusters.get(runtime.config.name) === runtime) continue;
      runtime.retired = true;
      this.retiredClusters.add(runtime);
      this.stopOrcaOobReportingForRuntime(runtime);
      this.destroyRetiredRuntimeIfIdle(runtime);
    }
    await this.syncDnsSubscriptions();
    this.refreshEdsSubscription();
    this.refreshRdsSubscription();
    this.refreshVhdsSubscription();
    this.refreshSrdsSubscription();
    await this.refreshSdsSubscription();
    if (this.started && !this.starting) this.syncLoadReporting();
    if (this.started && !this.starting) {
      this.syncActiveHealthChecks();
      this.syncOutlierDetectionTimers();
      this.syncOrcaOobReporting();
    }
  }

  private async reconcileListeners(nextListeners: ProxyListener[]): Promise<void> {
    const currentConfig = new Map(this.config.listeners.map((listener) => [listener.name, listener]));
    const currentRunning = new Map(this.listeners.map((listener) => [listener.name, listener]));
    const nextRunning = new Map<string, RunningListener>();
    const staged: Array<{ config: ProxyListener; running: RunningListener; previous?: RunningListener }> = [];
    const retiring = new Map<string, RunningListener>();
    const started = new Set<RunningListener>();
    const drainedBeforeBind = new Set<RunningListener>();

    for (const [name, running] of currentRunning) {
      const next = nextListeners.find((listener) => listener.name === name);
      const current = currentConfig.get(name);
      if (next === undefined || current === undefined
        || !isDeepStrictEqual(listenerUpdateShape(current), listenerUpdateShape(next))) {
        retiring.set(name, running);
      }
    }

    try {
      for (const listener of nextListeners) {
        const current = currentConfig.get(listener.name);
        const running = currentRunning.get(listener.name);
        if (current !== undefined && running !== undefined
          && isDeepStrictEqual(listenerUpdateShape(current), listenerUpdateShape(listener))) {
          nextRunning.set(listener.name, running);
          continue;
        }
        const created = await this.createListener(listener);
        staged.push({
          config: listener,
          running: created,
          ...(running === undefined ? {} : { previous: running }),
        });
      }

      for (const entry of staged) {
        const conflicts = [...retiring.values()].filter((old) => {
          const oldConfig = currentConfig.get(old.name);
          return oldConfig !== undefined && listenerAddressConflicts(oldConfig.address, entry.config.address);
        });
        for (const old of conflicts) {
          if (drainedBeforeBind.has(old)) continue;
          beginListenerDrain(old);
          drainedBeforeBind.add(old);
        }
        try {
          await listen(entry.running.server, entry.config.address);
          started.add(entry.running);
          nextRunning.set(entry.config.name, entry.running);
        } catch (error) {
          throw error;
        }
      }

      const nextListenerNames = new Set(nextListeners.map((listener) => listener.name));
      for (const [name, running] of retiring) {
        if (nextRunning.get(name) === running) continue;
        if (!drainedBeforeBind.has(running)) beginListenerDrain(running);
      }
      this.listeners.splice(0, this.listeners.length, ...nextListeners.flatMap((listener) => {
        const running = nextRunning.get(listener.name);
        return running === undefined ? [] : [running];
      }));
      for (const name of this.dynamicListenerNames) {
        if (!nextListenerNames.has(name)) this.dynamicListenerNames.delete(name);
      }
    } catch (error) {
      for (const entry of staged) {
        if (started.has(entry.running)) await closeListener(entry.running);
      }
      for (const old of drainedBeforeBind) {
        const oldConfig = currentConfig.get(old.name);
        if (oldConfig === undefined || serverIsListening(old.server)) continue;
        try {
          await listen(old.server, oldConfig.address);
        } catch {
          throw new ConfigurationError(`listener ${old.name} could not be restored after a replacement bind failed`);
        }
      }
      throw error;
    }
  }

  private refreshRdsSubscription(): void {
    const resourceTimeouts = new Map<string, number>();
    for (const listener of this.config.listeners) {
      if (listener.mode !== 'http') continue;
      const routeListeners = [listener, ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])];
      for (const routeListener of routeListeners) {
        if (routeListener.mode !== 'http') continue;
        if (routeListener.rdsResourceName !== undefined) {
          resourceTimeouts.set(
            routeListener.rdsResourceName,
            Math.max(resourceTimeouts.get(routeListener.rdsResourceName) ?? 0, routeListener.rdsInitialFetchTimeoutMs ?? 15_000),
          );
        }
        for (const scope of routeListener.scopedRoutes?.scopes ?? []) {
          const resourceName = scope.routeConfigurationName;
          if (resourceName === undefined || (scope.onDemand === true && !this.onDemandRdsResourceNames.has(resourceName))) continue;
          resourceTimeouts.set(
            resourceName,
            Math.max(resourceTimeouts.get(resourceName) ?? 0, routeListener.scopedRoutes?.rdsInitialFetchTimeoutMs ?? 15_000),
          );
        }
      }
    }
    const nextNames = new Set(resourceTimeouts.keys());
    for (const name of this.configDumpRoutes.keys()) {
      if (!nextNames.has(name)) this.configDumpRoutes.delete(name);
    }
    if (this.config.xdsAds === undefined) return;
    if (resourceTimeouts.size === 0) {
      const subscription = this.xdsSubscriptions.get(RDS_RESOURCE_TYPE_URL);
      for (const resourceName of subscription?.resourceNames ?? []) {
        this.markXdsInitialResourceReady(RDS_RESOURCE_TYPE_URL, resourceName);
      }
      if (this.config.xdsAds.apiType === 'DELTA_GRPC' && subscription !== undefined && subscription.resourceNames.length > 0) {
        subscription.resourceNames = [];
        this.dropUnsubscribedXdsDeltaResources(RDS_RESOURCE_TYPE_URL, new Set());
        if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, RDS_RESOURCE_TYPE_URL);
      }
      return;
    }
    const resourceNames = [...resourceTimeouts.keys()].sort();
    let subscription = this.xdsSubscriptions.get(RDS_RESOURCE_TYPE_URL);
    if (subscription === undefined) {
      subscription = { resourceNames: [], versionInfo: '' };
      this.xdsSubscriptions.set(RDS_RESOURCE_TYPE_URL, subscription);
    }
    const previousNames = new Set(subscription.resourceNames);
    for (const resourceName of previousNames) {
      if (!nextNames.has(resourceName)) this.markXdsInitialResourceReady(RDS_RESOURCE_TYPE_URL, resourceName);
    }
    for (const resourceName of resourceNames) {
      if (previousNames.has(resourceName)) continue;
      this.trackXdsInitialResource(RDS_RESOURCE_TYPE_URL, resourceName, resourceTimeouts.get(resourceName) ?? 15_000);
    }
    if (subscription.resourceNames.length === resourceNames.length
      && subscription.resourceNames.every((name, index) => name === resourceNames[index])) return;
    subscription.resourceNames = resourceNames;
    if (this.config.xdsAds.apiType === 'DELTA_GRPC') {
      this.dropUnsubscribedXdsDeltaResources(RDS_RESOURCE_TYPE_URL, nextNames);
    }
    if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, RDS_RESOURCE_TYPE_URL);
  }

  private activeVhdsRouteConfigurationNames(): Set<string> {
    return new Set(this.activeVhdsRouteConfigurationTimeouts().keys());
  }

  private activeVhdsRouteConfigurationTimeouts(): Map<string, number> {
    const timeouts = new Map<string, number>();
    const addRouteConfiguration = (name: string, timeout: number | undefined): void => {
      timeouts.set(name, Math.max(timeouts.get(name) ?? 0, timeout ?? 15_000));
    };
    for (const listener of this.config.listeners) {
      if (listener.mode !== 'http') continue;
      const routeListeners = [listener, ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])];
      for (const routeListener of routeListeners) {
        if (routeListener.mode !== 'http') continue;
        if (routeListener.vhdsRouteConfigurationName !== undefined) {
          addRouteConfiguration(routeListener.vhdsRouteConfigurationName, routeListener.vhdsInitialFetchTimeoutMs);
        }
        for (const scope of routeListener.scopedRoutes?.scopes ?? []) {
          if (scope.routeConfiguration?.vhdsEnabled === true) {
            addRouteConfiguration(scope.routeConfiguration.name, scope.routeConfiguration.vhdsInitialFetchTimeoutMs);
          }
        }
      }
    }
    return timeouts;
  }

  private refreshVhdsSubscription(): void {
    const activeRouteTimeouts = this.activeVhdsRouteConfigurationTimeouts();
    const activeRouteNames = new Set(activeRouteTimeouts.keys());
    if (this.starting) {
      const initialResourcePrefix = `${VHDS_RESOURCE_TYPE_URL}\u0000`;
      for (const resourceKey of [...this.xdsInitialResources]) {
        if (!resourceKey.startsWith(initialResourcePrefix)) continue;
        const routeName = resourceKey.slice(initialResourcePrefix.length);
        if (!activeRouteNames.has(routeName)) this.markXdsInitialResourceReady(VHDS_RESOURCE_TYPE_URL, routeName);
      }
    }
    for (const routeName of this.xdsVhdsRouteConfigurationSources.keys()) {
      if (activeRouteNames.has(routeName)) continue;
      this.xdsVhdsRouteConfigurationSources.delete(routeName);
      this.xdsVhdsRouteConfigurationValidateClusters.delete(routeName);
    }
    for (const routeName of this.vhdsVirtualHostsByRouteConfiguration.keys()) {
      if (!activeRouteNames.has(routeName)) this.vhdsVirtualHostsByRouteConfiguration.delete(routeName);
    }
    for (const alias of this.vhdsAnsweredAliases) {
      if (![...activeRouteNames].some((routeName) => alias.startsWith(`${routeName}/`))) {
        this.vhdsAnsweredAliases.delete(alias);
      }
    }
    for (const [alias, waiters] of this.vhdsWaiters) {
      if ([...activeRouteNames].some((routeName) => alias.startsWith(`${routeName}/`))) continue;
      this.vhdsWaiters.delete(alias);
      for (const resolve of waiters) resolve();
    }

    let subscription = this.xdsSubscriptions.get(VHDS_RESOURCE_TYPE_URL);
    if (activeRouteNames.size === 0) {
      if (subscription === undefined || subscription.resourceNames.length === 0) return;
      subscription.resourceNames = [];
      if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, VHDS_RESOURCE_TYPE_URL);
      return;
    }
    if (this.config.xdsAds?.apiType !== 'DELTA_GRPC') return;
    if (this.starting) {
      for (const [routeName, timeout] of activeRouteTimeouts) {
        this.trackXdsInitialResource(VHDS_RESOURCE_TYPE_URL, routeName, timeout);
      }
    }
    const isNewSubscription = subscription === undefined;
    if (subscription === undefined) {
      subscription = { resourceNames: [], versionInfo: '' };
      this.xdsSubscriptions.set(VHDS_RESOURCE_TYPE_URL, subscription);
    }
    const nextNames = subscription.resourceNames.filter((alias) =>
      [...activeRouteNames].some((routeName) => alias.startsWith(`${routeName}/`))).sort();
    const changed = nextNames.length !== subscription.resourceNames.length
      || nextNames.some((name, index) => name !== subscription!.resourceNames[index]);
    if (!isNewSubscription && !changed) return;
    subscription.resourceNames = nextNames;
    if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, VHDS_RESOURCE_TYPE_URL);
  }

  private requestVhdsVirtualHost(routeConfigurationName: string, host: string): Promise<void> {
    const alias = `${routeConfigurationName}/${host}`;
    if (this.vhdsAnsweredAliases.has(alias)) return Promise.resolve();
    let waiters = this.vhdsWaiters.get(alias);
    if (waiters === undefined) {
      waiters = new Set();
      this.vhdsWaiters.set(alias, waiters);
    }
    const result = new Promise<void>((resolve) => waiters!.add(resolve));
    let subscription = this.xdsSubscriptions.get(VHDS_RESOURCE_TYPE_URL);
    if (subscription === undefined) {
      subscription = { resourceNames: [], versionInfo: '' };
      this.xdsSubscriptions.set(VHDS_RESOURCE_TYPE_URL, subscription);
    }
    if (!subscription.resourceNames.includes(alias)) {
      subscription.resourceNames = [...subscription.resourceNames, alias].sort();
    }
    if (this.xdsStream === undefined) this.openXdsStream();
    else this.sendXdsDiscoveryRequest(this.xdsStream, VHDS_RESOURCE_TYPE_URL);
    return result;
  }

  private async selectVirtualHostForRequest(listener: HttpListener, host: string): Promise<VirtualHost | undefined> {
    const routeConfigurationName = listener.vhdsRouteConfigurationName;
    const select = (): VirtualHost | undefined => {
      const dynamicVirtualHosts = routeConfigurationName === undefined
        ? []
        : [...(this.vhdsVirtualHostsByRouteConfiguration.get(routeConfigurationName)?.values() ?? [])];
      return selectVirtualHost([...dynamicVirtualHosts, ...listener.virtualHosts], host);
    };
    const selected = select();
    if (selected !== undefined || routeConfigurationName === undefined) return selected;
    await this.requestVhdsVirtualHost(routeConfigurationName, host);
    const afterUpdate = select();
    return afterUpdate;
  }

  private applyVhdsDiscoverySnapshot(
    resources: Array<Pick<XdsDeltaCachedResource, 'typeUrl' | 'value' | 'name' | 'aliases'>>,
    updatedNames: Set<string>,
  ): void {
    const activeRouteNames = this.activeVhdsRouteConfigurationNames();
    const nextHostsByRoute = new Map<string, Map<string, VirtualHost>>();
    for (const resource of resources) {
      if (resource.typeUrl !== VHDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`xDS resource type_url must be ${VHDS_RESOURCE_TYPE_URL}`);
      }
      const routeConfigurationNames = [...activeRouteNames]
        .filter((name) => resource.name.startsWith(`${name}/`)
          || resource.aliases.some((alias) => alias.startsWith(`${name}/`)))
        .sort((left, right) => right.length - left.length);
      if (routeConfigurationNames.length === 0) continue;
      const decodedVirtualHost = decodeVirtualHost(resource.value);
      if (typeof decodedVirtualHost.name !== 'string' || decodedVirtualHost.name === '') {
        throw new ConfigurationError(`VHDS resource ${resource.name}.name is required`);
      }
      for (const name of routeConfigurationNames) {
        const routeConfigurationSource = this.xdsVhdsRouteConfigurationSources.get(name);
        if (routeConfigurationSource === undefined) continue;
        const virtualHost = parseXdsVirtualHost(
          decodedVirtualHost,
          routeConfigurationSource,
          `VHDS resource ${resource.name}`,
        );
        if (this.xdsVhdsRouteConfigurationValidateClusters.get(name) === true) {
          const clusterNames = new Set(this.config.clusters.map((cluster) => cluster.name));
          for (const route of virtualHost.routes) {
            const routeClusters = route.action.kind === 'cluster'
              ? [route.action.cluster]
              : route.action.kind === 'weighted_clusters'
                ? route.action.clusters.map(({ name: clusterName }) => clusterName)
                : [];
            const mirrorClusters = (route.requestMirrorPolicies ?? [])
              .flatMap((policy) => policy.cluster === undefined ? [] : [policy.cluster]);
            for (const clusterName of [...routeClusters, ...mirrorClusters]) {
              if (!clusterNames.has(clusterName)) {
                throw new ConfigurationError(`VHDS resource ${resource.name} references unknown cluster ${clusterName}`);
              }
            }
          }
        }
        const routeHosts = nextHostsByRoute.get(name) ?? new Map<string, VirtualHost>();
        routeHosts.set(virtualHost.name, virtualHost);
        nextHostsByRoute.set(name, routeHosts);
      }
    }
    this.vhdsVirtualHostsByRouteConfiguration.clear();
    for (const [routeName, hosts] of nextHostsByRoute) this.vhdsVirtualHostsByRouteConfiguration.set(routeName, hosts);
    for (const updatedName of updatedNames) {
      this.vhdsAnsweredAliases.add(updatedName);
      const waiters = this.vhdsWaiters.get(updatedName);
      if (waiters === undefined) continue;
      this.vhdsWaiters.delete(updatedName);
      for (const resolve of waiters) resolve();
    }
  }

  private loadOnDemandScopedRouteConfiguration(
    resourceName: string,
  ): Promise<ReturnType<typeof parseXdsRouteConfiguration> | undefined> {
    for (const listener of this.config.listeners) {
      if (listener.mode !== 'http') continue;
      const routeListeners = [listener, ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])];
      for (const routeListener of routeListeners) {
        if (routeListener.mode !== 'http') continue;
        const loaded = routeListener.scopedRoutes?.scopes.find((scope) =>
          scope.routeConfigurationName === resourceName && scope.routeConfiguration !== undefined)?.routeConfiguration;
        if (loaded !== undefined) return Promise.resolve(loaded);
      }
    }
    if (this.config.xdsAds === undefined) return Promise.resolve(undefined);

    const waiters = this.onDemandRdsWaiters.get(resourceName) ?? new Set();
    this.onDemandRdsWaiters.set(resourceName, waiters);
    const result = new Promise<ReturnType<typeof parseXdsRouteConfiguration> | undefined>((resolve) => waiters.add(resolve));
    this.onDemandRdsResourceNames.add(resourceName);
    this.refreshRdsSubscription();
    return result;
  }

  private refreshSrdsSubscription(): void {
    if (this.config.xdsAds === undefined) return;
    let resourceTimeout = 0;
    let hasDynamicScopedRoutes = false;
    const resourceLocatorsByKey = new Map<string, XdsResourceLocator>();
    for (const listener of this.config.listeners) {
      if (listener.mode !== 'http') continue;
      const routeListeners = [listener, ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])];
      for (const routeListener of routeListeners) {
        if (routeListener.mode !== 'http' || routeListener.scopedRoutes?.dynamic !== true) continue;
        hasDynamicScopedRoutes = true;
        resourceTimeout = Math.max(resourceTimeout, routeListener.scopedRoutes.scopedRdsInitialFetchTimeoutMs ?? 15_000);
        const locator = routeListener.scopedRoutes.srdsResourcesLocator;
        if (locator !== undefined) resourceLocatorsByKey.set(this.xdsResourceLocatorKey(locator), locator);
      }
    }
    const subscription = this.xdsSubscriptions.get(SRDS_RESOURCE_TYPE_URL);
    if (!hasDynamicScopedRoutes) {
      if (subscription === undefined || (subscription.resourceLocators?.length ?? 0) === 0) return;
      if (subscription !== undefined) {
        subscription.resourceLocators = [];
        if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, SRDS_RESOURCE_TYPE_URL);
      }
      return;
    }
    const resourceLocators = [...resourceLocatorsByKey.values()];
    if (subscription === undefined) {
      this.xdsSubscriptions.set(SRDS_RESOURCE_TYPE_URL, {
        resourceNames: [],
        ...(resourceLocators.length === 0 ? {} : { resourceLocators }),
        versionInfo: '',
      });
      this.trackXdsInitialResource(SRDS_RESOURCE_TYPE_URL, '', resourceTimeout);
      if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, SRDS_RESOURCE_TYPE_URL);
      return;
    }
    const previousKeys = (subscription.resourceLocators ?? []).map((locator) => this.xdsResourceLocatorKey(locator)).sort();
    const nextKeys = resourceLocators.map((locator) => this.xdsResourceLocatorKey(locator)).sort();
    if (previousKeys.length === nextKeys.length && previousKeys.every((key, index) => key === nextKeys[index])) return;
    subscription.resourceLocators = resourceLocators;
    if (this.config.xdsAds.apiType === 'DELTA_GRPC') {
      this.dropUnsubscribedXdsDeltaResources(
        SRDS_RESOURCE_TYPE_URL,
        new Set(),
        resourceLocators,
      );
    }
    if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, SRDS_RESOURCE_TYPE_URL);
  }

  private srdsSubscriptionLocators(): XdsResourceLocator[] {
    const resourceLocatorsByKey = new Map<string, XdsResourceLocator>();
    for (const listener of this.config.listeners) {
      if (listener.mode !== 'http') continue;
      const routeListeners = [listener, ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])];
      for (const routeListener of routeListeners) {
        if (routeListener.mode !== 'http' || routeListener.scopedRoutes?.dynamic !== true) continue;
        const locator = routeListener.scopedRoutes.srdsResourcesLocator;
        if (locator !== undefined) resourceLocatorsByKey.set(this.xdsResourceLocatorKey(locator), locator);
      }
    }
    return [...resourceLocatorsByKey.values()];
  }

  private async refreshSdsSubscription(): Promise<void> {
    const resourceTimeouts = this.dynamicSdsSecretResourceTimeouts();
    const nextNames = new Set(resourceTimeouts.keys());
    const previous = this.xdsSubscriptions.get(SDS_RESOURCE_TYPE_URL);
    if (this.config.xdsAds === undefined) return;
    if (resourceTimeouts.size > 0 && previous === undefined) {
      this.xdsSubscriptions.set(SDS_RESOURCE_TYPE_URL, { resourceNames: [], versionInfo: '' });
    }
    const subscription = this.xdsSubscriptions.get(SDS_RESOURCE_TYPE_URL);
    if (subscription === undefined) return;
    const previousNames = new Set(subscription.resourceNames);
    let removedSecret = false;
    for (const name of previousNames) {
      if (nextNames.has(name)) continue;
      this.markXdsInitialResourceReady(SDS_RESOURCE_TYPE_URL, name);
      this.configDumpSecrets.delete(name);
      removedSecret = this.dynamicSecretNames.delete(name) || removedSecret;
    }
    const resourceNames = [...nextNames].sort();
    for (const resourceName of resourceNames) {
      if (previousNames.has(resourceName)) continue;
      this.trackXdsInitialResource(
        SDS_RESOURCE_TYPE_URL,
        resourceName,
        resourceTimeouts.get(resourceName) ?? 15_000,
      );
    }
    if (subscription.resourceNames.length === resourceNames.length
      && subscription.resourceNames.every((name, index) => name === resourceNames[index])) return;
    subscription.resourceNames = resourceNames;
    if (this.config.xdsAds.apiType === 'DELTA_GRPC') {
      this.dropUnsubscribedXdsDeltaResources(SDS_RESOURCE_TYPE_URL, nextNames);
    }
    if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, SDS_RESOURCE_TYPE_URL);
    if (removedSecret) {
      const nextSecrets = new Map((this.config.staticSecrets ?? []).map((secret) => [secret.name, secret]));
      for (const name of this.dynamicSecretNames) {
        const secret = this.tlsSecrets.get(name);
        if (secret !== undefined) nextSecrets.set(name, secret);
      }
      await this.applyTlsSecretSnapshot(nextSecrets);
    }
  }

  private refreshEdsSubscription(): void {
    const resourceTimeouts = new Map<string, number>();
    for (const cluster of this.config.clusters) {
      if (cluster.edsResourceName === undefined) continue;
      resourceTimeouts.set(
        cluster.edsResourceName,
        Math.max(resourceTimeouts.get(cluster.edsResourceName) ?? 0, cluster.edsInitialFetchTimeoutMs ?? 15_000),
      );
    }
    const activeNames = new Set(resourceTimeouts.keys());
    for (const name of this.configDumpEndpoints.keys()) {
      if (!activeNames.has(name)) this.configDumpEndpoints.delete(name);
    }
    if (this.config.xdsAds === undefined) return;
    const subscription = this.xdsSubscriptions.get(EDS_RESOURCE_TYPE_URL);
    if (resourceTimeouts.size === 0) {
      for (const resourceName of subscription?.resourceNames ?? []) {
        this.markXdsInitialResourceReady(EDS_RESOURCE_TYPE_URL, resourceName);
      }
      if (this.config.xdsAds.apiType === 'DELTA_GRPC' && subscription !== undefined && subscription.resourceNames.length > 0) {
        subscription.resourceNames = [];
        this.dropUnsubscribedXdsDeltaResources(EDS_RESOURCE_TYPE_URL, new Set());
        if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, EDS_RESOURCE_TYPE_URL);
      }
      return;
    }
    const resourceNames = [...resourceTimeouts.keys()].sort();
    let currentSubscription = subscription;
    if (currentSubscription === undefined) {
      currentSubscription = { resourceNames: [], versionInfo: '' };
      this.xdsSubscriptions.set(EDS_RESOURCE_TYPE_URL, currentSubscription);
    }
    const previousNames = new Set(currentSubscription.resourceNames);
    const nextNames = new Set(resourceNames);
    for (const resourceName of previousNames) {
      if (!nextNames.has(resourceName)) this.markXdsInitialResourceReady(EDS_RESOURCE_TYPE_URL, resourceName);
    }
    for (const resourceName of resourceNames) {
      if (previousNames.has(resourceName)) continue;
      this.trackXdsInitialResource(
        EDS_RESOURCE_TYPE_URL,
        resourceName,
        resourceTimeouts.get(resourceName) ?? 15_000,
      );
    }
    if (currentSubscription.resourceNames.length === resourceNames.length
      && currentSubscription.resourceNames.every((name, index) => name === resourceNames[index])) return;
    currentSubscription.resourceNames = resourceNames;
    if (this.config.xdsAds.apiType === 'DELTA_GRPC') {
      this.dropUnsubscribedXdsDeltaResources(EDS_RESOURCE_TYPE_URL, nextNames);
    }
    if (this.xdsStream !== undefined) this.sendXdsDiscoveryRequest(this.xdsStream, EDS_RESOURCE_TYPE_URL);
  }

  private async syncDnsSubscriptions(): Promise<void> {
    if (!this.started) return;
    const wanted = new Map<string, ClusterRuntime>();
    for (const [name, runtime] of this.clusters) {
      if (runtime.sourceConfig.discoveryType === 'STRICT_DNS' || runtime.sourceConfig.discoveryType === 'LOGICAL_DNS') {
        wanted.set(name, runtime);
      }
    }
    for (const [name, state] of this.dnsClusterStates) {
      const runtime = wanted.get(name);
      if (runtime === state.runtime && isDeepStrictEqual(runtime.sourceConfig, state.sourceConfig)) continue;
      state.enabled = false;
      if (state.timer !== undefined) clearTimeout(state.timer);
      this.dnsClusterStates.delete(name);
    }
    const initialRefreshes: Promise<void>[] = [];
    for (const [name, runtime] of wanted) {
      let state = this.dnsClusterStates.get(name);
      if (state === undefined) {
        state = {
          clusterName: name,
          sourceConfig: runtime.sourceConfig,
          runtime,
          enabled: true,
          failureCount: 0,
          resolvedEndpointsByTarget: new Map(),
        };
        this.dnsClusterStates.set(name, state);
      } else {
        state.enabled = true;
      }
      if (state.pending !== undefined) initialRefreshes.push(state.pending);
      else if (state.timer === undefined) initialRefreshes.push(this.refreshDnsCluster(state));
    }
    await Promise.all(initialRefreshes);
  }

  private stopDnsSubscriptions(): void {
    for (const state of this.dnsClusterStates.values()) {
      state.enabled = false;
      if (state.timer !== undefined) clearTimeout(state.timer);
      state.timer = undefined;
    }
  }

  private async refreshDnsCluster(state: DnsClusterState): Promise<void> {
    if (state.pending !== undefined) return state.pending;
    const pending = this.performDnsRefresh(state);
    state.pending = pending;
    try {
      await pending;
    } finally {
      if (state.pending === pending) state.pending = undefined;
    }
  }

  private async performDnsRefresh(state: DnsClusterState): Promise<void> {
    if (!state.enabled || this.dnsClusterStates.get(state.clusterName) !== state) return;
    const source = state.sourceConfig;
    const family = source.dnsLookupFamily ?? 'AUTO';
    let failed = false;
    if (source.discoveryType === 'STRICT_DNS') {
      const updates = await Promise.all(source.endpoints.map(async (endpoint, index) => {
        if (endpoint.kind === 'pipe' || isIP(endpoint.host) !== 0) {
          return { index, endpoint, addresses: [endpoint], failed: false };
        }
        try {
          const addresses = await lookupDnsHost(endpoint.host, family);
          return {
            index,
            endpoint,
            addresses: addresses.map(({ address }) => ({
              ...endpoint,
              host: address,
              ...(endpoint.hostname === undefined ? { hostname: endpoint.host } : {}),
            })),
            failed: false,
          };
        } catch {
          return { index, endpoint, addresses: [] as Endpoint[], failed: true };
        }
      }));
      for (const update of updates) {
        if (update.failed) {
          failed = true;
          continue;
        }
        const distinct = new Map<string, Endpoint>();
        for (const endpoint of update.addresses) distinct.set(networkAddressIdentity(endpoint), endpoint);
        state.resolvedEndpointsByTarget.set(update.index, [...distinct.values()]);
      }
      if (!state.enabled || this.dnsClusterStates.get(state.clusterName) !== state) return;
      const resolved = source.endpoints.flatMap((_endpoint, index) => state.resolvedEndpointsByTarget.get(index) ?? []);
      this.updateStrictDnsEndpoints(state.runtime, resolved);
    } else {
      const results = await Promise.all(source.endpoints.map(async (endpoint) => {
        if (endpoint.kind === 'pipe' || isIP(endpoint.host) !== 0) return true;
        try {
          await lookupDnsHost(endpoint.host, family);
          return true;
        } catch {
          return false;
        }
      }));
      failed = results.some((result) => !result);
    }
    if (!state.enabled || this.dnsClusterStates.get(state.clusterName) !== state) return;
    if (failed) state.failureCount += 1;
    else state.failureCount = 0;
    const refreshRateMs = source.dnsRefreshRateMs ?? 5_000;
    const failureBaseMs = source.dnsFailureRefreshBaseIntervalMs ?? refreshRateMs;
    const failureMaxMs = source.dnsFailureRefreshMaxIntervalMs ?? failureBaseMs;
    const interval = failed
      ? Math.min(failureBaseMs * Math.pow(2, Math.min(20, state.failureCount - 1)), failureMaxMs)
      : refreshRateMs;
    const jitter = source.dnsJitterMs ?? 0;
    const delay = interval + (jitter > 0 ? Math.floor(Math.random() * jitter) : 0);
    state.timer = setTimeout(() => {
      state.timer = undefined;
      void this.refreshDnsCluster(state);
    }, delay);
    state.timer.unref();
  }

  private updateStrictDnsEndpoints(runtime: ClusterRuntime, desired: Endpoint[]): void {
    const endpoints = [...runtime.config.endpoints];
    const previousEndpointCount = endpoints.length;
    const previousSlowStartTimes = runtime.endpointSlowStartStartedAtByKey;
    const previousSlowStartEligibility = new Map<string, boolean>();
    const previousIndexesByKey = new Map<string, number>();
    for (const [index, key] of runtime.outlierEndpointKeys.entries()) {
      previousIndexesByKey.set(key, index);
      previousSlowStartEligibility.set(
        key,
        !runtime.drainingEndpointIndexes.has(index)
          && endpointIsHealthyForSlowStart(this.endpointHealthStatus(runtime, index)),
      );
    }
    const indexesByIdentity = new Map<string, number[]>();
    for (const [index, endpoint] of endpoints.entries()) {
      const identity = dnsEndpointIdentity(endpoint);
      const indexes = indexesByIdentity.get(identity) ?? [];
      indexes.push(index);
      indexesByIdentity.set(identity, indexes);
    }
    const nextActiveIndexes = new Set<number>();
    let changed = false;
    let membershipChanged = false;
    for (const endpoint of desired) {
      const indexes = indexesByIdentity.get(dnsEndpointIdentity(endpoint));
      const index = indexes?.shift();
      if (index === undefined) {
        const nextIndex = endpoints.length;
        endpoints.push(endpoint);
        runtime.currentWeights.push(0);
        runtime.activeRequests.push(0);
        runtime.activeConnections.push(0);
        nextActiveIndexes.add(nextIndex);
        changed = true;
        membershipChanged = true;
      } else {
        if (!isDeepStrictEqual(endpoints[index], endpoint)) changed = true;
        endpoints[index] = endpoint;
        if (runtime.drainingEndpointIndexes.delete(index)) {
          changed = true;
          membershipChanged = true;
        }
        nextActiveIndexes.add(index);
      }
    }
    for (let index = 0; index < previousEndpointCount; index += 1) {
      if (!nextActiveIndexes.has(index) && !runtime.drainingEndpointIndexes.has(index)) {
        runtime.drainingEndpointIndexes.add(index);
        changed = true;
        membershipChanged = true;
      }
    }
    if (!changed) return;
    runtime.config = { ...runtime.config, endpoints };
    runtime.outlierEndpointKeys = runtimeEndpointKeys(endpoints);
    runtime.randomSubsettingEndpointSets.clear();
    if (membershipChanged) {
      runtime.pickFirstMembershipRevision += 1;
      runtime.pickFirstEndpointOrders.clear();
    }
    this.syncHostRequestStats(runtime, runtime.outlierEndpointKeys);
    runtime.outlierDetector?.syncHosts(runtime.outlierEndpointKeys);
    const nextSlowStartTimes = new Map<string, number>();
    const now = performance.now();
    for (const index of nextActiveIndexes) {
      const key = runtime.outlierEndpointKeys[index];
      if (key === undefined || !endpointIsHealthyForSlowStart(this.endpointHealthStatus(runtime, index))) continue;
      const previousStart = previousSlowStartTimes.get(key);
      const preservePrevious = previousSlowStartEligibility.get(key) === true
        && previousIndexesByKey.has(key)
        && previousStart !== undefined;
      nextSlowStartTimes.set(key, preservePrevious ? previousStart : now);
    }
    runtime.endpointSlowStartStartedAtByKey = nextSlowStartTimes;
    this.updateUpstreamHttp1AgentConnectionCapacities(runtime);
    runtime.weightedLeastRequestSchedulers.clear();
    runtime.localitySchedulers.clear();
    runtime.consistentHashTables.clear();
    this.compactDrainingEndpoints(runtime);
    this.drainPendingTcpUpstreamConnections(runtime, 'DEFAULT');
    this.drainPendingTcpUpstreamConnections(runtime, 'HIGH');
    if (this.started) this.reconcileActiveHealthChecks(runtime);
    if (this.started) this.reconcileOrcaOobReporting(runtime);
  }

  private compactDrainingEndpoints(runtime: ClusterRuntime): void {
    if (runtime.drainingEndpointIndexes.size === 0) return;
    const oldEndpoints = runtime.config.endpoints;
    const nextEndpoints: Endpoint[] = [];
    const nextWeights: number[] = [];
    const nextRequests: number[] = [];
    const nextConnections: number[] = [];
    const nextSessions = new Map<number, Http2UpstreamSession[]>();
    const indexMap = new Map<number, number>();
    const retainedDraining = new Set<number>();
    for (let index = 0; index < oldEndpoints.length; index += 1) {
      const draining = runtime.drainingEndpointIndexes.has(index);
      const canRemove = draining && runtime.activeRequests[index] === 0 && runtime.activeConnections[index] === 0;
      if (canRemove) {
        const endpoint = oldEndpoints[index];
        if (endpoint?.kind === 'socket_address') {
          const hostKey = upstreamHostAddressIdentity(endpoint.host, endpoint.port);
          const endpointKey = runtime.outlierEndpointKeys[index];
          retireAgentHostConnections(runtime.http1Agents.DEFAULT, hostKey);
          retireAgentHostConnections(runtime.http1Agents.HIGH, hostKey);
          retireAgentHostConnections(runtime.httpsAgents?.DEFAULT, hostKey);
          retireAgentHostConnections(runtime.httpsAgents?.HIGH, hostKey);
          runtime.originalDestinationLastUsedAt.delete(hostKey);
          if (endpointKey !== undefined) {
            runtime.endpointSlowStartStartedAtByKey.delete(endpointKey);
            runtime.orcaEndpointWeights.delete(endpointKey);
          }
        }
        for (const session of runtime.http2Sessions.get(index) ?? []) session.session.destroy();
        continue;
      }
      const nextIndex = nextEndpoints.length;
      indexMap.set(index, nextIndex);
      nextEndpoints.push(oldEndpoints[index]);
      nextWeights.push(runtime.currentWeights[index] ?? 0);
      nextRequests.push(runtime.activeRequests[index] ?? 0);
      nextConnections.push(runtime.activeConnections[index] ?? 0);
      if (draining) retainedDraining.add(nextIndex);
      const sessions = runtime.http2Sessions.get(index);
      if (sessions !== undefined) {
        for (const session of sessions) session.endpointIndex = nextIndex;
        nextSessions.set(nextIndex, sessions);
      }
    }
    if (indexMap.size === oldEndpoints.length) return;
    runtime.config = { ...runtime.config, endpoints: nextEndpoints };
    runtime.outlierEndpointKeys = runtimeEndpointKeys(nextEndpoints);
    runtime.randomSubsettingEndpointSets.clear();
    runtime.pickFirstMembershipRevision += 1;
    runtime.pickFirstEndpointOrders.clear();
    this.syncHostRequestStats(runtime, runtime.outlierEndpointKeys);
    runtime.outlierDetector?.syncHosts(runtime.outlierEndpointKeys);
    this.updateUpstreamHttp1AgentConnectionCapacities(runtime);
    runtime.currentWeights = nextWeights;
    runtime.activeRequests = nextRequests;
    runtime.activeConnections = nextConnections;
    runtime.http2Sessions.clear();
    for (const [index, sessions] of nextSessions) runtime.http2Sessions.set(index, sessions);
    runtime.drainingEndpointIndexes = retainedDraining;
    runtime.weightedLeastRequestSchedulers.clear();
    runtime.localitySchedulers.clear();
    runtime.consistentHashTables.clear();
    if (this.started) this.reconcileOrcaOobReporting(runtime);
  }

  private startXdsSubscriptions(): Promise<void> {
    const adsConfig = this.config.xdsAds;
    const resourceTimeoutsByType = new Map<string, Map<string, number>>();
    const addResource = (typeUrl: string, resourceName: string, timeout: number): void => {
      const resourceTimeouts = resourceTimeoutsByType.get(typeUrl) ?? new Map<string, number>();
      resourceTimeouts.set(resourceName, Math.max(resourceTimeouts.get(resourceName) ?? 0, timeout));
      resourceTimeoutsByType.set(typeUrl, resourceTimeouts);
    };
    if (adsConfig?.cdsInitialFetchTimeoutMs !== undefined) {
      addResource(CDS_RESOURCE_TYPE_URL, '', adsConfig.cdsInitialFetchTimeoutMs);
    }
    for (const cluster of this.config.clusters) {
      if (cluster.edsResourceName === undefined) continue;
      addResource(EDS_RESOURCE_TYPE_URL, cluster.edsResourceName, cluster.edsInitialFetchTimeoutMs ?? 15_000);
    }
    for (const listener of this.config.listeners) {
      if (listener.mode !== 'http') continue;
      const routeListeners = [listener, ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])];
      for (const routeListener of routeListeners) {
        if (routeListener.mode !== 'http') continue;
        if (routeListener.rdsResourceName !== undefined) {
          addResource(RDS_RESOURCE_TYPE_URL, routeListener.rdsResourceName, routeListener.rdsInitialFetchTimeoutMs ?? 15_000);
        }
        if (routeListener.scopedRoutes?.dynamic === true) {
          addResource(SRDS_RESOURCE_TYPE_URL, '', routeListener.scopedRoutes.scopedRdsInitialFetchTimeoutMs ?? 15_000);
        }
        for (const scope of routeListener.scopedRoutes?.scopes ?? []) {
          if (scope.routeConfigurationName === undefined) continue;
          addResource(
            RDS_RESOURCE_TYPE_URL,
            scope.routeConfigurationName,
            routeListener.scopedRoutes?.rdsInitialFetchTimeoutMs ?? 15_000,
          );
        }
      }
    }
    if (adsConfig?.ldsInitialFetchTimeoutMs !== undefined) {
      addResource(LDS_RESOURCE_TYPE_URL, '', adsConfig.ldsInitialFetchTimeoutMs);
    }
    for (const [resourceName, timeout] of this.dynamicSdsSecretResourceTimeouts()) {
      addResource(SDS_RESOURCE_TYPE_URL, resourceName, timeout);
    }
    for (const layer of this.config.runtimeLayers ?? []) {
      if (layer.kind !== 'rtds' || layer.resourceName === undefined) continue;
      addResource(RTDS_RESOURCE_TYPE_URL, layer.resourceName, layer.initialFetchTimeoutMs ?? 15_000);
    }
    if (adsConfig === undefined || resourceTimeoutsByType.size === 0) return Promise.resolve();

    this.xdsStopped = false;
    this.xdsSubscriptions.clear();
    this.xdsInitialResources.clear();
    this.xdsInitialTimers.clear();
    this.xdsInitialFetch = new Promise((resolve) => { this.resolveXdsInitialFetch = resolve; });
    this.xdsFrameChain = Promise.resolve();
    this.xdsReceiveBuffer = Buffer.alloc(0);
    this.xdsNodeSent = false;
    for (const [typeUrl, resourceTimeouts] of resourceTimeoutsByType) {
      const resourceNames = typeUrl === CDS_RESOURCE_TYPE_URL || typeUrl === LDS_RESOURCE_TYPE_URL || typeUrl === SRDS_RESOURCE_TYPE_URL
        ? []
        : [...resourceTimeouts.keys()].sort();
      const resourceLocators = typeUrl === CDS_RESOURCE_TYPE_URL
        ? adsConfig.cdsResourcesLocator === undefined ? [] : [adsConfig.cdsResourcesLocator]
        : typeUrl === LDS_RESOURCE_TYPE_URL
          ? adsConfig.ldsResourcesLocator === undefined ? [] : [adsConfig.ldsResourcesLocator]
          : typeUrl === SRDS_RESOURCE_TYPE_URL
            ? this.srdsSubscriptionLocators()
            : [];
      this.xdsSubscriptions.set(typeUrl, {
        resourceNames,
        ...(resourceLocators.length === 0 ? {} : { resourceLocators }),
        versionInfo: '',
      });
      for (const [resourceName, timeout] of resourceTimeouts) {
        this.trackXdsInitialResource(typeUrl, resourceName, timeout);
      }
    }
    this.openXdsStream();
    return this.xdsInitialFetch;
  }

  private xdsResourceKey(typeUrl: string, resourceName: string): string {
    return `${typeUrl}\u0000${resourceName}`;
  }

  private dynamicSdsSecretResourceTimeouts(): Map<string, number> {
    const timeouts = new Map<string, number>();
    const addReference = (reference: SdsSecretReference | undefined): void => {
      if (reference === undefined || reference.source !== 'ads') return;
      timeouts.set(reference.name, Math.max(timeouts.get(reference.name) ?? 0, reference.initialFetchTimeoutMs));
    };
    for (const cluster of this.config.clusters) {
      addReference(cluster.upstreamTls?.certificateSecret);
      addReference(cluster.upstreamTls?.validationSecret);
    }
    for (const listener of this.config.listeners) {
      if (listener.mode === 'udp') continue;
      const chains = [listener, ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])];
      for (const chain of chains) {
        if (chain.mode === 'http') {
          const filters = [
            ...(chain.httpFilters ?? []),
            ...chain.upgradeConfigs.flatMap((upgrade) => upgrade.filters ?? []),
          ];
          for (const filter of filters) {
            if (filter.kind === 'credential_injector' && filter.enabled) {
              addReference(filter.config.credential.secret);
            }
          }
        }
        for (const certificate of chain.tls?.certificates ?? []) addReference(certificate.certificateSecret);
        addReference(chain.tls?.validationSecret);
        addReference(chain.tls?.sessionTicketKeysSecret);
      }
    }
    return timeouts;
  }

  private trackXdsInitialResource(typeUrl: string, resourceName: string, timeout: number): void {
    const resourceKey = this.xdsResourceKey(typeUrl, resourceName);
    if (this.xdsInitialResources.has(resourceKey)) return;
    this.xdsInitialResources.add(resourceKey);
    if (timeout === 0) return;
    const timer = setTimeout(() => this.markXdsInitialResourceReady(typeUrl, resourceName), timeout);
    this.xdsInitialTimers.set(resourceKey, timer);
  }

  private stopXdsSubscriptions(): void {
    this.xdsStopped = true;
    if (this.xdsReconnectTimer !== undefined) clearTimeout(this.xdsReconnectTimer);
    this.xdsReconnectTimer = undefined;
    for (const timer of this.xdsInitialTimers.values()) clearTimeout(timer);
    this.xdsInitialTimers.clear();
    this.xdsInitialResources.clear();
    for (const ttlState of this.xdsDeltaTtls.values()) clearTimeout(ttlState.timer);
    this.xdsDeltaTtls.clear();
    this.xdsDeltaResources.clear();
    this.xdsDeltaSentResourceNames.clear();
    this.xdsSubscriptions.clear();
    this.xdsVhdsRouteConfigurationSources.clear();
    this.xdsVhdsRouteConfigurationValidateClusters.clear();
    this.vhdsVirtualHostsByRouteConfiguration.clear();
    this.vhdsAnsweredAliases.clear();
    for (const waiters of this.vhdsWaiters.values()) for (const resolve of waiters) resolve();
    this.vhdsWaiters.clear();
    this.resolveXdsInitialFetch?.();
    this.resolveXdsInitialFetch = undefined;
    const stream = this.xdsStream;
    this.xdsStream = undefined;
    if (stream !== undefined && !stream.destroyed) stream.close(http2Constants.NGHTTP2_CANCEL);
  }

  private startLoadReporting(): void {
    if (this.config.lrsConfig === undefined) return;
    this.lrsStopped = false;
    this.openLoadStatsStream();
  }

  private stopLoadReporting(): void {
    this.lrsStopped = true;
    if (this.lrsRetryTimer !== undefined) clearTimeout(this.lrsRetryTimer);
    if (this.lrsReportTimer !== undefined) clearTimeout(this.lrsReportTimer);
    this.lrsRetryTimer = undefined;
    this.lrsReportTimer = undefined;
    this.lrsSelection = undefined;
    this.lrsHostCountersByCluster.clear();
    this.lrsClusterPeriodStartedAt.clear();
    this.lrsTrackedClusterRuntimes.clear();
    const stream = this.lrsStream;
    this.lrsStream = undefined;
    this.lrsStreamTargetRuntime = undefined;
    this.lrsStreamConfig = undefined;
    this.lrsReceiveBuffer = Buffer.alloc(0);
    if (stream !== undefined) this.terminateLoadStatsStream(stream);
  }

  private syncLoadReporting(): void {
    const config = this.config.lrsConfig;
    if (config === undefined) {
      if (!this.lrsStopped || this.lrsStream !== undefined || this.lrsRetryTimer !== undefined) {
        this.stopLoadReporting();
      }
      return;
    }
    this.lrsStopped = false;
    const targetRuntime = this.clusters.get(config.clusterName);
    if (this.lrsStream !== undefined
      && this.lrsStreamTargetRuntime === targetRuntime
      && this.lrsStreamConfig !== undefined
      && isDeepStrictEqual(this.lrsStreamConfig, config)) {
      return;
    }
    if (this.lrsRetryTimer !== undefined) clearTimeout(this.lrsRetryTimer);
    this.lrsRetryTimer = undefined;
    const stream = this.lrsStream;
    if (stream !== undefined) this.closeLoadStatsStream(stream, false);
    this.openLoadStatsStream();
  }

  private openLoadStatsStream(): void {
    if (!this.started || this.lrsStopped || this.lrsStream !== undefined) return;
    const config = this.config.lrsConfig;
    if (config === undefined) return;
    const runtime = this.clusters.get(config.clusterName);
    if (runtime === undefined) {
      this.scheduleLoadStatsReconnect();
      return;
    }
    const selectedUpstream = this.selectUpstream(runtime, 'connection');
    if (selectedUpstream === undefined || selectedUpstream.runtime.config.upstreamProtocol !== 'HTTP2') {
      this.scheduleLoadStatsReconnect();
      return;
    }
    const headers: IncomingHttpHeaders = {
      host: config.authority ?? config.clusterName,
      'content-type': 'application/grpc',
      'grpc-accept-encoding': 'identity',
      te: 'trailers',
    };
    let stream: ClientHttp2Stream | undefined;
    try {
      const request = this.sendUpstreamRequest(
        selectedUpstream.runtime,
        selectedUpstream.endpointIndex,
        'POST',
        '/envoy.service.load_stats.v3.LoadReportingService/StreamLoadStats',
        headers,
        (response) => {
          if (stream === undefined || this.lrsStream !== stream) return;
          if (response.statusCode !== 200) {
            this.closeLoadStatsStream(stream);
            return;
          }
          response.once('trailers', () => {
            const status = firstHeaderValue(response.trailers, 'grpc-status');
            if (status !== undefined && status !== '0') this.closeLoadStatsStream(stream!);
          });
        },
      );
      stream = request as ClientHttp2Stream;
      this.lrsStream = stream;
      this.lrsStreamTargetRuntime = selectedUpstream.runtime;
      this.lrsStreamConfig = config;
      this.lrsReceiveBuffer = Buffer.alloc(0);
      stream.on('data', (chunk: Buffer | Uint8Array) => this.receiveLoadStatsBytes(stream!, Buffer.from(chunk)));
      stream.once('error', () => this.closeLoadStatsStream(stream!));
      stream.once('close', () => this.closeLoadStatsStream(stream!));
      stream.write(encodeGrpcFrame(encodeLoadStatsRequest(config.node)));
    } catch {
      if (stream !== undefined) this.closeLoadStatsStream(stream);
      else this.scheduleLoadStatsReconnect();
    }
  }

  private receiveLoadStatsBytes(stream: ClientHttp2Stream, chunk: Buffer): void {
    if (this.lrsStream !== stream || this.lrsStopped) return;
    this.lrsReceiveBuffer = this.lrsReceiveBuffer.length === 0
      ? chunk
      : Buffer.concat([this.lrsReceiveBuffer, chunk]);
    while (this.lrsReceiveBuffer.length >= 5) {
      if (this.lrsReceiveBuffer[0] !== 0) {
        this.closeLoadStatsStream(stream);
        return;
      }
      const messageLength = this.lrsReceiveBuffer.readUInt32BE(1);
      const maximumMessageLength = this.config.lrsConfig?.maxReceiveMessageLength ?? 0;
      if (maximumMessageLength > 0 && messageLength > maximumMessageLength) {
        this.closeLoadStatsStream(stream);
        return;
      }
      if (this.lrsReceiveBuffer.length < 5 + messageLength) return;
      const message = this.lrsReceiveBuffer.subarray(5, 5 + messageLength);
      this.lrsReceiveBuffer = this.lrsReceiveBuffer.subarray(5 + messageLength);
      try {
        this.handleLoadStatsResponse(stream, decodeLoadStatsResponse(message));
      } catch {
        this.closeLoadStatsStream(stream);
        return;
      }
    }
  }

  private handleLoadStatsResponse(stream: ClientHttp2Stream, response: LrsServerResponse): void {
    if (this.lrsStream !== stream) return;
    const selectedClusterNames = [...new Set(response.sendAllClusters
      ? [...this.clusters.keys()]
      : response.clusters)];
    const selected = new Set(selectedClusterNames);
    const now = performance.now();
    for (const name of [...this.lrsHostCountersByCluster.keys()]) {
      if (selected.has(name)) continue;
      this.lrsHostCountersByCluster.delete(name);
      this.lrsClusterPeriodStartedAt.delete(name);
      this.lrsTrackedClusterRuntimes.delete(name);
    }
    for (const name of selectedClusterNames) {
      const runtime = this.clusters.get(name);
      if (runtime === undefined || runtime.config.discoveryType === 'AGGREGATE') continue;
      if (this.lrsTrackedClusterRuntimes.get(name) === runtime
        && this.lrsHostCountersByCluster.has(name)) continue;
      this.lrsHostCountersByCluster.set(name, this.snapshotLoadStatsCounters(runtime));
      this.lrsClusterPeriodStartedAt.set(name, now);
      this.lrsTrackedClusterRuntimes.set(name, runtime);
    }
    this.lrsSelection = response;
    if (this.lrsReportTimer !== undefined) clearTimeout(this.lrsReportTimer);
    this.scheduleLoadStatsReport(stream, response.loadReportingIntervalMs);
  }

  private scheduleLoadStatsReport(stream: ClientHttp2Stream, intervalMs: number): void {
    if (this.lrsReportTimer !== undefined) clearTimeout(this.lrsReportTimer);
    const deadline = performance.now() + intervalMs;
    const schedule = (): void => {
      if (this.lrsStream !== stream || this.lrsStopped) return;
      const remaining = deadline - performance.now();
      if (remaining > 0) {
        this.lrsReportTimer = setTimeout(schedule, Math.min(remaining, 2_147_000_000));
        return;
      }
      this.lrsReportTimer = undefined;
      this.sendLoadStatsReport(stream);
    };
    this.lrsReportTimer = setTimeout(schedule, Math.min(intervalMs, 2_147_000_000));
  }

  private sendLoadStatsReport(stream: ClientHttp2Stream): void {
    const config = this.config.lrsConfig;
    const selection = this.lrsSelection;
    if (this.lrsStream !== stream || config === undefined || selection === undefined || this.lrsStopped) return;
    try {
      stream.write(encodeGrpcFrame(encodeLoadStatsRequest(config.node, this.buildLoadStatsReport(selection))));
    } catch {
      this.closeLoadStatsStream(stream);
      return;
    }
    this.scheduleLoadStatsReport(stream, selection.loadReportingIntervalMs);
  }

  private buildLoadStatsReport(selection: LrsSelectionState): LrsClusterStats[] {
    const clusterNames = selection.sendAllClusters
      ? [...this.clusters.keys()]
      : selection.clusters;
    const now = performance.now();
    const reports: LrsClusterStats[] = [];
    for (const clusterName of [...new Set(clusterNames)]) {
      const runtime = this.clusters.get(clusterName);
      if (runtime === undefined || runtime.config.discoveryType === 'AGGREGATE') continue;
      let baseline = this.lrsHostCountersByCluster.get(clusterName);
      if (baseline === undefined || this.lrsTrackedClusterRuntimes.get(clusterName) !== runtime) {
        baseline = this.snapshotLoadStatsCounters(runtime);
        this.lrsHostCountersByCluster.set(clusterName, baseline);
        this.lrsClusterPeriodStartedAt.set(clusterName, now);
        this.lrsTrackedClusterRuntimes.set(clusterName, runtime);
      }
      const existingBaseline = baseline;
      const nextBaseline = new Map<string, HostRequestStats>();
      const localityStats = new Map<string, LrsClusterStats['localities'][number]>();
      for (const [endpointIndex, endpoint] of runtime.config.endpoints.entries()) {
        const endpointKey = runtime.outlierEndpointKeys[endpointIndex];
        if (endpointKey === undefined) continue;
        const current = runtime.hostRequestStats.get(endpointKey) ?? {
          rqError: 0,
          rqSuccess: 0,
          rqTimeout: 0,
          rqTotal: 0,
        };
        const previous = existingBaseline.get(endpointKey) ?? current;
        const totalIssuedRequests = Math.max(0, current.rqTotal - previous.rqTotal);
        const totalSuccessfulRequests = Math.max(0, current.rqSuccess - previous.rqSuccess);
        const totalErrorRequests = Math.max(0, current.rqError - previous.rqError);
        const totalRequestsInProgress = Math.max(0,
          (runtime.activeRequests[endpointIndex] ?? 0) + (runtime.activeConnections[endpointIndex] ?? 0));
        nextBaseline.set(endpointKey, { ...current });
        if (totalIssuedRequests === 0 && totalSuccessfulRequests === 0
          && totalErrorRequests === 0 && totalRequestsInProgress === 0) continue;

        const locality = endpoint.locality ?? {};
        const priority = endpoint.priority ?? 0;
        const localityKey = JSON.stringify([
          locality.region ?? '',
          locality.zone ?? '',
          locality.subZone ?? '',
          priority,
        ]);
        let stats = localityStats.get(localityKey);
        if (stats === undefined) {
          stats = {
            locality: { ...locality },
            priority,
            totalSuccessfulRequests: 0,
            totalRequestsInProgress: 0,
            totalErrorRequests: 0,
            totalIssuedRequests: 0,
            endpoints: [],
          };
          localityStats.set(localityKey, stats);
        }
        stats.totalSuccessfulRequests += totalSuccessfulRequests;
        stats.totalRequestsInProgress += totalRequestsInProgress;
        stats.totalErrorRequests += totalErrorRequests;
        stats.totalIssuedRequests += totalIssuedRequests;
        if (selection.reportEndpointGranularity) {
          stats.endpoints.push({
            ...endpoint,
            totalSuccessfulRequests,
            totalRequestsInProgress,
            totalErrorRequests,
            totalIssuedRequests,
          });
        }
      }
      this.lrsHostCountersByCluster.set(clusterName, nextBaseline);
      const intervalStartedAt = this.lrsClusterPeriodStartedAt.get(clusterName) ?? now;
      const clusterServiceName = runtime.config.discoveryType === 'EDS'
        && runtime.config.edsResourceName !== undefined
        && runtime.config.edsResourceName !== clusterName
        ? runtime.config.edsResourceName
        : undefined;
      reports.push({
        clusterName,
        ...(clusterServiceName === undefined ? {} : { clusterServiceName }),
        loadReportIntervalMs: Math.max(1, now - intervalStartedAt),
        localities: [...localityStats.values()],
      });
      this.lrsClusterPeriodStartedAt.set(clusterName, now);
    }
    return reports;
  }

  private snapshotLoadStatsCounters(runtime: ClusterRuntime): Map<string, HostRequestStats> {
    return new Map(runtime.outlierEndpointKeys.map((endpointKey) => [
      endpointKey,
      { ...(runtime.hostRequestStats.get(endpointKey) ?? {
        rqError: 0,
        rqSuccess: 0,
        rqTimeout: 0,
        rqTotal: 0,
      }) },
    ]));
  }

  private closeLoadStatsStream(stream: ClientHttp2Stream, reconnect = true): void {
    if (this.lrsStream !== stream) return;
    this.lrsStream = undefined;
    this.lrsStreamTargetRuntime = undefined;
    this.lrsStreamConfig = undefined;
    this.lrsReceiveBuffer = Buffer.alloc(0);
    if (this.lrsReportTimer !== undefined) clearTimeout(this.lrsReportTimer);
    this.lrsReportTimer = undefined;
    this.terminateLoadStatsStream(stream);
    if (reconnect) this.scheduleLoadStatsReconnect();
  }

  private terminateLoadStatsStream(stream: ClientHttp2Stream): void {
    const handle = stream as unknown as {
      close?: (code?: number) => void;
      destroy?: () => void;
      destroyed: boolean;
    };
    if (handle.destroyed) return;
    if (typeof handle.close === 'function') handle.close(http2Constants.NGHTTP2_CANCEL);
    else handle.destroy?.();
  }

  private scheduleLoadStatsReconnect(): void {
    if (!this.started || this.lrsStopped || this.lrsRetryTimer !== undefined) return;
    this.lrsRetryTimer = setTimeout(() => {
      this.lrsRetryTimer = undefined;
      this.openLoadStatsStream();
    }, 5_000);
  }

  private openXdsStream(): void {
    if (!this.started || this.xdsStopped || this.xdsStream !== undefined) return;
    const adsConfig = this.config.xdsAds;
    const activeSubscriptionTypes = [...this.xdsSubscriptions].filter(([typeUrl, subscription]) =>
      subscription.resourceNames.length > 0 || (subscription.resourceLocators?.length ?? 0) > 0
        || typeUrl === CDS_RESOURCE_TYPE_URL
        || typeUrl === LDS_RESOURCE_TYPE_URL
        || typeUrl === SRDS_RESOURCE_TYPE_URL);
    if (adsConfig === undefined || activeSubscriptionTypes.length === 0) return;
    const clusterRuntime = this.clusters.get(adsConfig.clusterName);
    if (clusterRuntime === undefined) {
      this.markAllXdsInitialResourcesReady();
      this.scheduleXdsReconnect();
      return;
    }
    const selectedUpstream = this.selectUpstream(clusterRuntime, 'connection');
    if (selectedUpstream === undefined || selectedUpstream.runtime.config.upstreamProtocol !== 'HTTP2') {
      this.markAllXdsInitialResourcesReady();
      this.scheduleXdsReconnect();
      return;
    }
    const runtime = selectedUpstream.runtime;
    const endpointIndex = selectedUpstream.endpointIndex;
    const headers: IncomingHttpHeaders = {
      host: adsConfig.authority ?? adsConfig.clusterName,
      'content-type': 'application/grpc',
      'grpc-accept-encoding': 'identity',
      te: 'trailers',
    };
    // The node identity belongs on the first request of each gRPC stream.
    this.xdsNodeSent = false;
    this.xdsDeltaSentResourceNames.clear();
    this.xdsDeltaSentResourceLocators.clear();
    let stream: ClientHttp2Stream | undefined;
    try {
      const request = this.sendUpstreamRequest(
        runtime,
        endpointIndex,
        'POST',
        adsConfig.apiType === 'DELTA_GRPC'
          ? '/envoy.service.discovery.v3.AggregatedDiscoveryService/DeltaAggregatedResources'
          : '/envoy.service.discovery.v3.AggregatedDiscoveryService/StreamAggregatedResources',
        headers,
        (response) => {
          if (stream === undefined || this.xdsStream !== stream) return;
          if (response.statusCode !== 200) {
            this.closeXdsStream(stream);
            return;
          }
          response.once('trailers', () => {
            const status = firstHeaderValue(response.trailers, 'grpc-status');
            if (status !== undefined && status !== '0') this.closeXdsStream(stream!);
          });
        },
      );
      stream = request as ClientHttp2Stream;
      this.xdsStream = stream;
      stream.on('data', (chunk: Buffer | Uint8Array) => this.receiveXdsBytes(stream!, Buffer.from(chunk)));
      stream.once('error', () => this.closeXdsStream(stream!));
      stream.once('close', () => this.closeXdsStream(stream!));
      for (const [typeUrl, subscription] of activeSubscriptionTypes) {
        if (subscription.resourceNames.length > 0 || (subscription.resourceLocators?.length ?? 0) > 0
          || typeUrl === CDS_RESOURCE_TYPE_URL
          || typeUrl === LDS_RESOURCE_TYPE_URL
          || typeUrl === SRDS_RESOURCE_TYPE_URL) {
          this.sendXdsDiscoveryRequest(stream, typeUrl);
        }
      }
    } catch {
      if (stream !== undefined) this.closeXdsStream(stream);
      else {
        this.markAllXdsInitialResourcesReady();
        this.scheduleXdsReconnect();
      }
    }
  }

  private receiveXdsBytes(stream: ClientHttp2Stream, chunk: Buffer): void {
    if (this.xdsStream !== stream || this.xdsStopped) return;
    this.xdsReceiveBuffer = this.xdsReceiveBuffer.length === 0
      ? chunk
      : Buffer.concat([this.xdsReceiveBuffer, chunk]);
    while (this.xdsReceiveBuffer.length >= 5) {
      if (this.xdsReceiveBuffer[0] !== 0) {
        this.closeXdsStream(stream);
        return;
      }
      const messageLength = this.xdsReceiveBuffer.readUInt32BE(1);
      const maximumMessageLength = this.config.xdsAds?.maxReceiveMessageLength ?? 0;
      if (maximumMessageLength > 0 && messageLength > maximumMessageLength) {
        this.closeXdsStream(stream);
        return;
      }
      if (this.xdsReceiveBuffer.length < 5 + messageLength) return;
      const message = this.xdsReceiveBuffer.subarray(5, 5 + messageLength);
      this.xdsReceiveBuffer = this.xdsReceiveBuffer.subarray(5 + messageLength);
      this.xdsFrameChain = this.xdsFrameChain.then(() => this.handleXdsDiscoveryResponse(stream, message)).catch(() => {
        this.closeXdsStream(stream);
      });
    }
  }

  private async handleXdsDiscoveryResponse(stream: ClientHttp2Stream, bytes: Buffer): Promise<void> {
    if (this.xdsStream !== stream || this.xdsStopped) return;
    if (this.config.xdsAds?.apiType === 'DELTA_GRPC') {
      await this.handleXdsDeltaDiscoveryResponse(stream, bytes);
      return;
    }
    let response: ReturnType<typeof decodeDiscoveryResponse> | undefined;
    let responseTypeUrl: string | undefined;
    try {
      response = decodeDiscoveryResponse(bytes);
      responseTypeUrl = response.typeUrl;
      const subscription = this.xdsSubscriptions.get(response.typeUrl);
      if (subscription === undefined) throw new ConfigurationError(`DiscoveryResponse.type_url ${response.typeUrl} is not subscribed`);
      if (response.nonce === '') throw new ConfigurationError('DiscoveryResponse.nonce is required');
      if (response.typeUrl === EDS_RESOURCE_TYPE_URL) {
        await this.applyEdsDiscoveryResponse(response, subscription);
      } else if (response.typeUrl === CDS_RESOURCE_TYPE_URL) {
        await this.applyCdsDiscoveryResponse(response);
      } else if (response.typeUrl === RDS_RESOURCE_TYPE_URL) {
        await this.applyRdsDiscoveryResponse(response, subscription);
      } else if (response.typeUrl === SRDS_RESOURCE_TYPE_URL) {
        await this.applySrdsDiscoveryResponse(response);
      } else if (response.typeUrl === LDS_RESOURCE_TYPE_URL) {
        await this.applyLdsDiscoveryResponse(response);
      } else if (response.typeUrl === SDS_RESOURCE_TYPE_URL) {
        await this.applySdsDiscoveryResponse(response, subscription);
      } else if (response.typeUrl === RTDS_RESOURCE_TYPE_URL) {
        await this.applyRuntimeDiscoveryResponse(response, subscription);
      } else {
        throw new ConfigurationError(`DiscoveryResponse.type_url ${response.typeUrl} has no supported handler`);
      }
      subscription.versionInfo = response.versionInfo;
      this.xdsReconnectAttempt = 0;
      this.sendXdsDiscoveryRequest(stream, response.typeUrl, response.nonce);
    } catch (error) {
      if (response?.nonce !== undefined && responseTypeUrl !== undefined
        && this.xdsSubscriptions.has(responseTypeUrl) && this.xdsStream === stream) {
        const message = error instanceof Error ? error.message : String(error);
        this.markXdsInitialResourcesReady(responseTypeUrl);
        this.sendXdsDiscoveryRequest(stream, responseTypeUrl, response.nonce, message);
        return;
      }
      throw error;
    }
  }

  private async handleXdsDeltaDiscoveryResponse(stream: ClientHttp2Stream, bytes: Buffer): Promise<void> {
    let response: ReturnType<typeof decodeDeltaDiscoveryResponse> | undefined;
    try {
      response = decodeDeltaDiscoveryResponse(bytes);
      const subscription = this.xdsSubscriptions.get(response.typeUrl);
      if (subscription === undefined) {
        throw new ConfigurationError(`DeltaDiscoveryResponse.type_url ${response.typeUrl} is not subscribed`);
      }
      await this.applyXdsDeltaDiscoveryResponse(response, subscription);
      subscription.versionInfo = response.systemVersionInfo;
      this.xdsReconnectAttempt = 0;
      this.sendXdsDiscoveryRequest(stream, response.typeUrl, response.nonce);
    } catch (error) {
      if (response !== undefined && this.xdsSubscriptions.has(response.typeUrl) && this.xdsStream === stream) {
        const message = error instanceof Error ? error.message : String(error);
        this.markXdsInitialResourcesReady(response.typeUrl);
        this.sendXdsDiscoveryRequest(stream, response.typeUrl, response.nonce, message);
        return;
      }
      throw error;
    }
  }

  private async applyXdsDeltaDiscoveryResponse(
    response: ReturnType<typeof decodeDeltaDiscoveryResponse>,
    subscription: XdsSubscriptionState,
  ): Promise<void> {
    const current = this.xdsDeltaResources.get(response.typeUrl) ?? new Map<string, XdsDeltaCachedResource>();
    const next = new Map(current);
    const updatedNames = new Set<string>();
    const ttlUpdates = new Map<string, { resourceName: string; ttlMs?: number } | undefined>();
    let hasContentChange = false;

    for (const resource of response.resources) {
      if (resource.typeUrl !== undefined && resource.typeUrl !== response.typeUrl) {
        throw new ConfigurationError(`DeltaDiscoveryResponse resource ${resource.name} has type_url ${resource.typeUrl}, expected ${response.typeUrl}`);
      }
      if (resource.dynamicParameterConstraints !== undefined
        && (subscription.resourceLocators?.length ?? 0) === 0) {
        throw new ConfigurationError(`DeltaDiscoveryResponse resource ${resource.name} has dynamic parameter constraints without a resource locator subscription`);
      }
      if (!this.xdsDeltaConstraintMatchesLocators(resource.dynamicParameterConstraints, subscription.resourceLocators ?? [])) continue;
      const variantKey = xdsResourceVariantKey(resource.name, resource.dynamicParameterConstraints);
      const prior = next.get(variantKey);
      if (resource.value === undefined) {
        if (response.typeUrl === VHDS_RESOURCE_TYPE_URL && resource.ttlMs === undefined) {
          updatedNames.add(resource.name);
          for (const alias of resource.aliases) updatedNames.add(alias);
          continue;
        }
        if (resource.ttlMs === undefined || prior === undefined) {
          throw new ConfigurationError(`DeltaDiscoveryResponse TTL heartbeat for ${resource.name} has no cached resource`);
        }
        next.set(variantKey, {
          ...prior,
          ...(resource.version === '' ? {} : { version: resource.version }),
          ...(resource.aliases.length === 0 ? {} : { aliases: resource.aliases }),
        });
        ttlUpdates.set(variantKey, { resourceName: resource.name, ttlMs: resource.ttlMs });
        updatedNames.add(resource.name);
        for (const alias of resource.aliases) updatedNames.add(alias);
        continue;
      }
      const innerResourceName = this.xdsDeltaInnerResourceName(response.typeUrl, resource.value);
      if (response.typeUrl !== VHDS_RESOURCE_TYPE_URL && innerResourceName !== resource.name) {
        throw new ConfigurationError(`DeltaDiscoveryResponse resource name ${resource.name} does not match its resource name ${innerResourceName}`);
      }
      next.set(variantKey, {
        name: resource.name,
        typeUrl: resource.typeUrl ?? response.typeUrl,
        value: resource.value,
        version: resource.version,
        aliases: resource.aliases,
        ...(resource.dynamicParameterConstraints === undefined
          ? {}
          : { dynamicParameterConstraints: resource.dynamicParameterConstraints }),
      });
      ttlUpdates.set(variantKey, {
        resourceName: resource.name,
        ...(resource.ttlMs === undefined ? {} : { ttlMs: resource.ttlMs }),
      });
      updatedNames.add(resource.name);
      for (const alias of resource.aliases) updatedNames.add(alias);
      hasContentChange = true;
    }

    for (const resourceName of response.removedResourceNames) {
      if (resourceName.dynamicParameterConstraints !== undefined
        && (subscription.resourceLocators?.length ?? 0) === 0) {
        throw new ConfigurationError(`DeltaDiscoveryResponse removal for ${resourceName.name} has dynamic parameter constraints without a resource locator subscription`);
      }
      if (!this.xdsDeltaConstraintMatchesLocators(
        resourceName.dynamicParameterConstraints,
        subscription.resourceLocators ?? [],
      )) continue;
      const variantKey = xdsResourceVariantKey(resourceName.name, resourceName.dynamicParameterConstraints);
      const prior = next.get(variantKey);
      if (!next.delete(variantKey)) continue;
      ttlUpdates.set(variantKey, undefined);
      updatedNames.add(resourceName.name);
      for (const alias of prior?.aliases ?? []) updatedNames.add(alias);
      hasContentChange = true;
    }

    if (hasContentChange) {
      const matchingResources = [...next.values()].filter((resource) =>
        this.xdsDeltaConstraintMatchesLocators(resource.dynamicParameterConstraints, subscription.resourceLocators ?? []));
      if (response.typeUrl !== SRDS_RESOURCE_TYPE_URL) {
        const matchingNames = new Set<string>();
        for (const resource of matchingResources) {
          if (matchingNames.has(resource.name)) {
            throw new ConfigurationError(`DeltaDiscoveryResponse contains multiple matching resource variants for ${resource.name}`);
          }
          matchingNames.add(resource.name);
        }
      }
      const snapshot = {
        versionInfo: response.systemVersionInfo,
        typeUrl: response.typeUrl,
        nonce: response.nonce,
        resources: matchingResources.map((resource) => ({
          typeUrl: resource.typeUrl,
          value: resource.value,
          versionInfo: resource.version,
          name: resource.name,
          aliases: resource.aliases,
          ...(resource.dynamicParameterConstraints === undefined
            ? {}
            : { dynamicParameterConstraints: resource.dynamicParameterConstraints }),
        })),
      };
      const effectiveSubscription = {
        ...subscription,
        deltaSnapshot: true,
        resourceNames: subscription.resourceNames.filter((name) =>
          [...current.values(), ...next.values()].some((resource) =>
            resource.name === name || resource.aliases.includes(name))),
      };
      if (response.typeUrl === EDS_RESOURCE_TYPE_URL) {
        await this.applyEdsDiscoveryResponse(snapshot, effectiveSubscription);
      } else if (response.typeUrl === CDS_RESOURCE_TYPE_URL) {
        await this.applyCdsDiscoveryResponse(snapshot);
      } else if (response.typeUrl === RDS_RESOURCE_TYPE_URL) {
        await this.applyRdsDiscoveryResponse(snapshot, effectiveSubscription);
      } else if (response.typeUrl === SRDS_RESOURCE_TYPE_URL) {
        await this.applySrdsDiscoveryResponse(snapshot);
      } else if (response.typeUrl === LDS_RESOURCE_TYPE_URL) {
        await this.applyLdsDiscoveryResponse(snapshot);
      } else if (response.typeUrl === SDS_RESOURCE_TYPE_URL) {
        await this.applySdsDiscoveryResponse(snapshot, effectiveSubscription);
      } else if (response.typeUrl === RTDS_RESOURCE_TYPE_URL) {
        await this.applyRuntimeDiscoveryResponse(snapshot, effectiveSubscription, true);
      } else if (response.typeUrl !== VHDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`DeltaDiscoveryResponse.type_url ${response.typeUrl} has no supported handler`);
      }
    }

    this.xdsDeltaResources.set(response.typeUrl, next);
    if (response.typeUrl === VHDS_RESOURCE_TYPE_URL && (hasContentChange || updatedNames.size > 0)) {
      this.applyVhdsDiscoverySnapshot([...next.values()], updatedNames);
    }
    for (const [variantKey, update] of ttlUpdates) {
      if (update?.ttlMs === undefined) this.clearXdsDeltaTtl(response.typeUrl, variantKey);
      else this.scheduleXdsDeltaTtl(response.typeUrl, variantKey, update.ttlMs);
    }
    const wildcard = subscription.resourceNames.length === 0
      && (response.typeUrl === CDS_RESOURCE_TYPE_URL
        || response.typeUrl === LDS_RESOURCE_TYPE_URL
        || response.typeUrl === SRDS_RESOURCE_TYPE_URL);
    if (wildcard) this.markXdsInitialResourceReady(response.typeUrl, '');
    else {
      for (const resourceName of updatedNames) {
        if (subscription.resourceNames.includes(resourceName)) {
          this.markXdsInitialResourceReady(response.typeUrl, resourceName);
        }
        const resource = [...next.values(), ...current.values()].find((candidate) => candidate.name === resourceName);
        for (const alias of resource?.aliases ?? []) {
          if (subscription.resourceNames.includes(alias)) this.markXdsInitialResourceReady(response.typeUrl, alias);
        }
      }
    }
    if (response.typeUrl === VHDS_RESOURCE_TYPE_URL) {
      this.markXdsInitialResourcesReady(VHDS_RESOURCE_TYPE_URL);
    }
  }

  private xdsDeltaInnerResourceName(typeUrl: string, value: Buffer): string {
    if (typeUrl === EDS_RESOURCE_TYPE_URL) return clusterLoadAssignmentResourceName(value);
    if (typeUrl === CDS_RESOURCE_TYPE_URL) return parseXdsCluster(decodeCluster(value)).name;
    if (typeUrl === LDS_RESOURCE_TYPE_URL) {
      return parseXdsListener(
        decodeListener(value),
        0,
        this.config.xdsAds?.node,
        this.config.xdsAds?.nodeContextParams,
      ).name;
    }
    if (typeUrl === RDS_RESOURCE_TYPE_URL) return parseXdsRouteConfiguration(decodeRouteConfiguration(value)).name;
    if (typeUrl === VHDS_RESOURCE_TYPE_URL) {
      const name = decodeVirtualHost(value).name;
      if (typeof name !== 'string' || name === '') throw new ConfigurationError('VirtualHost.name is required');
      return name;
    }
    if (typeUrl === SRDS_RESOURCE_TYPE_URL) return parseXdsScopedRouteConfiguration(decodeScopedRouteConfiguration(value)).name;
    if (typeUrl === SDS_RESOURCE_TYPE_URL) return parseXdsSecret(decodeSecret(value), 0).name;
    if (typeUrl === RTDS_RESOURCE_TYPE_URL) return decodeRuntime(value).name;
    throw new ConfigurationError(`DeltaDiscoveryResponse.type_url ${typeUrl} has no supported handler`);
  }

  private scheduleXdsDeltaTtl(typeUrl: string, resourceVariantKey: string, ttlMs: number): void {
    this.clearXdsDeltaTtl(typeUrl, resourceVariantKey);
    const expiresAt = Date.now() + ttlMs;
    const schedule = (): void => {
      const remaining = expiresAt - Date.now();
      if (remaining <= 0) {
        const ttlKey = this.xdsDeltaResourceKey(typeUrl, resourceVariantKey);
        this.xdsDeltaTtls.delete(ttlKey);
        void this.expireXdsDeltaResource(typeUrl, resourceVariantKey).catch(() => undefined);
        return;
      }
      const timer = setTimeout(schedule, Math.min(remaining, 2_147_000_000));
      timer.unref();
      this.xdsDeltaTtls.set(this.xdsDeltaResourceKey(typeUrl, resourceVariantKey), { expiresAt, timer });
    };
    schedule();
  }

  private async expireXdsDeltaResource(typeUrl: string, resourceVariantKey: string): Promise<void> {
    const current = this.xdsDeltaResources.get(typeUrl);
    const resource = current?.get(resourceVariantKey);
    if (resource === undefined) return;
    const subscription = this.xdsSubscriptions.get(typeUrl);
    if (subscription === undefined) return;
    const response = {
      systemVersionInfo: subscription.versionInfo,
      resources: [],
      removedResourceNames: [{
        name: resource.name,
        ...(resource.dynamicParameterConstraints === undefined
          ? {}
          : { dynamicParameterConstraints: resource.dynamicParameterConstraints }),
      }],
      typeUrl,
      nonce: '',
    };
    await this.applyXdsDeltaDiscoveryResponse(response, subscription);
  }

  private async applySdsDiscoveryResponse(
    response: ReturnType<typeof decodeDiscoveryResponse>,
    subscription: XdsSubscriptionState,
  ): Promise<void> {
    const requestedNames = new Set(subscription.resourceNames);
    const seenNames = new Set<string>();
    const dynamicSecrets = new Map<string, EnvoySecretConfig>();
    const snapshots = new Map<string, ConfigDumpResourceSnapshot>();
    const lastUpdated = new Date().toISOString();
    for (const [index, resource] of response.resources.entries()) {
      if (resource.typeUrl !== SDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`xDS resource type_url must be ${SDS_RESOURCE_TYPE_URL}`);
      }
      const decodedSecret = decodeSecret(resource.value);
      const secret = parseXdsSecret(decodedSecret, index);
      if (seenNames.has(secret.name)) {
        throw new ConfigurationError(`DiscoveryResponse contains duplicate SDS resource ${secret.name}`);
      }
      seenNames.add(secret.name);
      if (!requestedNames.has(secret.name)) continue;
      dynamicSecrets.set(secret.name, secret);
      snapshots.set(secret.name, {
        resource: decodedSecret,
        versionInfo: resource.versionInfo ?? response.versionInfo,
        lastUpdated,
      });
      for (const alias of resource.aliases ?? []) {
        if (!requestedNames.has(alias)) continue;
        dynamicSecrets.set(alias, { ...secret, name: alias });
        snapshots.set(alias, {
          resource: decodedSecret,
          versionInfo: resource.versionInfo ?? response.versionInfo,
          lastUpdated,
        });
      }
    }

    const nextSecrets = new Map<string, EnvoySecretConfig>();
    for (const secret of this.config.staticSecrets ?? []) nextSecrets.set(secret.name, secret);
    for (const [name, secret] of dynamicSecrets) nextSecrets.set(name, secret);
    await this.applyTlsSecretSnapshot(nextSecrets);

    this.dynamicSecretNames.clear();
    for (const name of dynamicSecrets.keys()) this.dynamicSecretNames.add(name);
    this.configDumpSecrets.clear();
    for (const [name, snapshot] of snapshots) this.configDumpSecrets.set(name, snapshot);
    for (const resourceName of subscription.resourceNames) {
      this.markXdsInitialResourceReady(SDS_RESOURCE_TYPE_URL, resourceName);
    }
  }

  private async applyRuntimeDiscoveryResponse(
    response: ReturnType<typeof decodeDiscoveryResponse>,
    subscription: XdsSubscriptionState,
    deltaSnapshot = false,
  ): Promise<void> {
    const requestedNames = new Set(subscription.resourceNames);
    const seenNames = new Set<string>();
    const valuesByName = new Map<string, RuntimeLayerConfig['values']>();
    for (const resource of response.resources) {
      if (resource.typeUrl !== RTDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`xDS resource type_url must be ${RTDS_RESOURCE_TYPE_URL}`);
      }
      const runtime = decodeRuntime(resource.value);
      if (seenNames.has(runtime.name)) {
        throw new ConfigurationError(`DiscoveryResponse contains duplicate RTDS resource ${runtime.name}`);
      }
      seenNames.add(runtime.name);
      for (const alias of resource.aliases ?? []) {
        if (seenNames.has(alias)) {
          throw new ConfigurationError(`DiscoveryResponse contains duplicate RTDS resource name or alias ${alias}`);
        }
        seenNames.add(alias);
      }
      const values = parseRuntimeLayerValues(runtime.layer, `Runtime resource ${runtime.name}.layer`);
      if (!requestedNames.has(runtime.name) && !(resource.aliases ?? []).some((alias) => requestedNames.has(alias))) continue;
      valuesByName.set(runtime.name, values);
      for (const alias of resource.aliases ?? []) {
        valuesByName.set(alias, values);
      }
    }

    const nextLayers = (this.config.runtimeLayers ?? []).map((layer) => {
      if (layer.kind !== 'rtds' || layer.resourceName === undefined) return layer;
      if (deltaSnapshot && !requestedNames.has(layer.resourceName)) return layer;
      return { ...layer, values: valuesByName.get(layer.resourceName) ?? {} };
    });
    this.config.runtimeLayers = nextLayers;
    if (!deltaSnapshot) {
      for (const resourceName of subscription.resourceNames) {
        this.markXdsInitialResourceReady(RTDS_RESOURCE_TYPE_URL, resourceName);
      }
    }
  }

  private async applyCdsDiscoveryResponse(
    response: ReturnType<typeof decodeDiscoveryResponse>,
  ): Promise<void> {
    const dynamicClusters: Cluster[] = [];
    const configDumpSnapshots = new Map<string, ConfigDumpResourceSnapshot>();
    const resourceNames = new Set<string>();
    const lastUpdated = new Date().toISOString();
    for (const [index, resource] of response.resources.entries()) {
      if (resource.typeUrl !== CDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`xDS resource type_url must be ${CDS_RESOURCE_TYPE_URL}`);
      }
      const decodedCluster = decodeCluster(resource.value);
      const cluster = parseXdsCluster(decodedCluster, index);
      if (resourceNames.has(cluster.name)) {
        throw new ConfigurationError(`DiscoveryResponse contains duplicate CDS resource ${cluster.name}`);
      }
      resourceNames.add(cluster.name);
      dynamicClusters.push(cluster);
      configDumpSnapshots.set(cluster.name, {
        resource: decodedCluster,
        versionInfo: resource.versionInfo ?? response.versionInfo,
        lastUpdated,
      });
    }

    const staticClusters = this.config.clusters.filter((cluster) => !this.dynamicClusterNames.has(cluster.name));
    const staticClusterNames = new Set(staticClusters.map((cluster) => cluster.name));
    for (const cluster of dynamicClusters) {
      if (staticClusterNames.has(cluster.name)) {
        throw new ConfigurationError(`CDS resource ${cluster.name} duplicates a static cluster name`);
      }
    }

    const currentEdsAssignments = new Map<string, Endpoint[]>();
    for (const cluster of this.config.clusters) {
      if (cluster.edsResourceName !== undefined) currentEdsAssignments.set(cluster.edsResourceName, cluster.endpoints);
    }
    for (const cluster of dynamicClusters) {
      if (cluster.edsResourceName === undefined) continue;
      const endpoints = currentEdsAssignments.get(cluster.edsResourceName);
      if (endpoints !== undefined) cluster.endpoints = endpoints;
      if (cluster.upstreamTls?.autoSniSanValidation
        && cluster.upstreamTls.sni === undefined
        && cluster.endpoints.some((endpoint) => endpoint.hostname === undefined)) {
        throw new ConfigurationError(`CDS resource ${cluster.name} requires endpoint.hostname for auto_sni_san_validation`);
      }
    }

    const nextConfig = cloneConfigValue(this.config);
    nextConfig.clusters = [...staticClusters, ...dynamicClusters];
    validateClusterReferences(nextConfig.clusters, false, nextConfig.localClusterName);
    validateUdpProxyClusters(
      nextConfig.clusters,
      nextConfig.listeners,
      nextConfig.xdsAds?.cdsInitialFetchTimeoutMs !== undefined,
    );
    const clusterNames = new Set(nextConfig.clusters.map((cluster) => cluster.name));
    for (const listener of nextConfig.listeners) {
      if (listener.mode === 'tcp') {
        const clusterName = listener.cluster;
        if (!clusterNames.has(clusterName) && this.config.xdsAds?.cdsInitialFetchTimeoutMs === undefined) {
          throw new ConfigurationError(`listener ${listener.name} references unknown cluster ${clusterName}`);
        }
        continue;
      }
      if (listener.mode === 'udp') continue;
      const routeListeners = [listener, ...listenerFilterChains(listener),
        ...(listener.defaultFilterChain?.mode === 'http' ? [listener.defaultFilterChain] : [])];
      for (const routeListener of routeListeners) {
        if (routeListener.mode !== 'http') continue;
        for (const routeConfiguration of httpRouteConfigurations(routeListener)) {
          if (!routeConfiguration.validateClusters) continue;
          for (const host of routeConfiguration.virtualHosts) {
            for (const route of host.routes) {
              const routeClusters = route.action.kind === 'cluster'
                ? [route.action.cluster]
                : route.action.kind === 'weighted_clusters'
                  ? route.action.clusters.map(({ name }) => name)
                  : [];
              const mirrorClusters = (route.requestMirrorPolicies ?? [])
                .flatMap((policy) => policy.cluster === undefined ? [] : [policy.cluster]);
              for (const clusterName of [...routeClusters, ...mirrorClusters]) {
                if (!clusterNames.has(clusterName)) {
                  throw new ConfigurationError(`CDS resource set leaves route reference to unknown cluster ${clusterName}`);
                }
              }
            }
          }
        }
      }
    }

    if (this.starting) await this.applyConfigUpdate(nextConfig);
    else await this.updateConfig(nextConfig);
    this.dynamicClusterNames.clear();
    for (const cluster of dynamicClusters) this.dynamicClusterNames.add(cluster.name);
    this.configDumpClusters.clear();
    for (const [name, snapshot] of configDumpSnapshots) this.configDumpClusters.set(name, snapshot);
    this.markXdsInitialResourceReady(CDS_RESOURCE_TYPE_URL, '');
  }

  private async applyLdsDiscoveryResponse(
    response: ReturnType<typeof decodeDiscoveryResponse>,
  ): Promise<void> {
    const listeners: ProxyListener[] = [];
    const configDumpSnapshots = new Map<string, ConfigDumpResourceSnapshot>();
    const resourceNames = new Set<string>();
    const lastUpdated = new Date().toISOString();
    for (let index = 0; index < response.resources.length; index += 1) {
      const resource = response.resources[index];
      if (resource.typeUrl !== LDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`xDS resource type_url must be ${LDS_RESOURCE_TYPE_URL}`);
      }
      const decodedListener = decodeListener(resource.value);
      const listener = parseXdsListener(
        decodedListener,
        index,
        this.config.xdsAds?.node,
        this.config.xdsAds?.nodeContextParams,
      );
      if (this.config.xdsAds?.apiType !== 'DELTA_GRPC' && listener.mode === 'http'
        && [listener, ...listenerFilterChains(listener), ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])]
          .some((chain) => chain.mode === 'http' && chain.scopedRoutes?.srdsResourcesLocator !== undefined)) {
        throw new ConfigurationError(`LDS resource ${listener.name} uses scoped_rds.srds_resources_locator without Delta ADS`);
      }
      if (resourceNames.has(listener.name)) {
        throw new ConfigurationError(`DiscoveryResponse contains duplicate LDS resource ${listener.name}`);
      }
      resourceNames.add(listener.name);
      listeners.push(listener);
      configDumpSnapshots.set(listener.name, {
        resource: decodedListener,
        versionInfo: resource.versionInfo ?? response.versionInfo,
        lastUpdated,
      });
    }

    const staticListeners = this.config.listeners.filter((listener) => !this.dynamicListenerNames.has(listener.name));
    const staticNames = new Set(staticListeners.map((listener) => listener.name));
    for (const listener of listeners) {
      if (staticNames.has(listener.name)) {
        throw new ConfigurationError(`LDS resource ${listener.name} duplicates a static listener name`);
      }
    }
    validateUdpProxyClusters(
      this.config.clusters,
      listeners,
      this.config.xdsAds?.cdsInitialFetchTimeoutMs !== undefined,
    );
    const clusterNames = new Set(this.config.clusters.map((cluster) => cluster.name));
    for (const listener of listeners) {
      if (listener.mode === 'tcp') {
        const clusterName = listener.cluster;
        if (!clusterNames.has(clusterName) && this.config.xdsAds?.cdsInitialFetchTimeoutMs === undefined) {
          throw new ConfigurationError(`listener ${listener.name} references unknown cluster ${clusterName}`);
        }
        continue;
      }
      if (listener.mode === 'udp') continue;
      for (const routeConfiguration of httpRouteConfigurations(listener)) {
        if (!routeConfiguration.validateClusters) continue;
        for (const host of routeConfiguration.virtualHosts) {
          for (const route of host.routes) {
            const routeClusters = route.action.kind === 'cluster'
              ? [route.action.cluster]
              : route.action.kind === 'weighted_clusters'
                ? route.action.clusters.map(({ name }) => name)
                : [];
            const mirrorClusters = (route.requestMirrorPolicies ?? [])
              .flatMap((policy) => policy.cluster === undefined ? [] : [policy.cluster]);
            for (const clusterName of [...routeClusters, ...mirrorClusters]) {
              if (!clusterNames.has(clusterName)) {
                throw new ConfigurationError(`listener ${listener.name} references unknown cluster ${clusterName}`);
              }
            }
          }
        }
      }
    }
    const nextConfig = cloneConfigValue(this.config);
    nextConfig.listeners = [...staticListeners, ...listeners];
    const previousListenersByName = new Map(this.config.listeners.map((listener) => [listener.name, listener]));
    for (const listener of listeners) {
      this.preserveDynamicScopedRoutes(listener, previousListenersByName.get(listener.name));
    }
    if (this.starting) await this.applyConfigUpdate(nextConfig, true);
    else {
      const update = this.lifecycleOperation.then(() => this.applyConfigUpdate(nextConfig, true));
      this.lifecycleOperation = update.then(() => undefined, () => undefined);
      await update;
    }
    this.dynamicListenerNames.clear();
    for (const listener of listeners) this.dynamicListenerNames.add(listener.name);
    this.configDumpListeners.clear();
    for (const [name, snapshot] of configDumpSnapshots) this.configDumpListeners.set(name, snapshot);
    this.markXdsInitialResourceReady(LDS_RESOURCE_TYPE_URL, '');
  }

  private preserveDynamicScopedRoutes(nextListener: ProxyListener, previousListener: ProxyListener | undefined): void {
    if (previousListener === undefined) return;
    const providerKey = (target: ProxyListener): string | undefined => {
      if (target.mode !== 'http' || target.scopedRoutes?.dynamic !== true) return undefined;
      const locator = target.scopedRoutes.srdsResourcesLocator;
      return JSON.stringify([
        target.scopedRoutes.name,
        locator === undefined ? undefined : this.xdsResourceLocatorKey(locator),
      ]);
    };
    const previousTargets = [previousListener, ...listenerFilterChains(previousListener),
      ...(previousListener.defaultFilterChain === undefined ? [] : [previousListener.defaultFilterChain])];
    const previousByKey = new Map<string, HttpListener>();
    for (const target of previousTargets) {
      const key = providerKey(target);
      if (key !== undefined && target.mode === 'http') previousByKey.set(key, target);
    }
    const nextTargets = [nextListener, ...listenerFilterChains(nextListener),
      ...(nextListener.defaultFilterChain === undefined ? [] : [nextListener.defaultFilterChain])];
    for (const target of nextTargets) {
      const key = providerKey(target);
      const previous = key === undefined ? undefined : previousByKey.get(key);
      if (target.mode !== 'http' || previous?.mode !== 'http'
        || target.scopedRoutes?.dynamic !== true || previous.scopedRoutes?.dynamic !== true) continue;
      target.scopedRoutes.scopes = cloneConfigValue(previous.scopedRoutes.scopes);
    }
  }

  private async applySrdsDiscoveryResponse(
    response: ReturnType<typeof decodeDiscoveryResponse>,
  ): Promise<void> {
    const decodedScopes: Array<{
      scope: ReturnType<typeof parseXdsScopedRouteConfiguration>;
      resource: Record<string, unknown>;
      dynamicParameterConstraints?: XdsDynamicParameterConstraints;
    }> = [];
    const lastUpdated = new Date().toISOString();
    for (const resource of response.resources) {
      if (resource.typeUrl !== SRDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`xDS resource type_url must be ${SRDS_RESOURCE_TYPE_URL}`);
      }
      const decodedScope = decodeScopedRouteConfiguration(resource.value);
      const scope = parseXdsScopedRouteConfiguration(decodedScope);
      decodedScopes.push({
        scope,
        resource: decodedScope,
        ...(resource.dynamicParameterConstraints === undefined
          ? {}
          : { dynamicParameterConstraints: resource.dynamicParameterConstraints }),
      });
    }

    const nextConfig = cloneConfigValue(this.config);
    const clusterNames = new Set(nextConfig.clusters.map((cluster) => cluster.name));
    const nextConfigDump = new Map<string, {
      name: string;
      versionInfo: string;
      scopedRouteConfigs: Record<string, unknown>[];
      lastUpdated: string;
    }>();
    for (const listener of nextConfig.listeners) {
      if (listener.mode !== 'http') continue;
      const targets = [listener, ...listenerFilterChains(listener).filter((chain) => chain.mode === 'http'),
        ...(listener.defaultFilterChain?.mode === 'http' ? [listener.defaultFilterChain] : [])];
      for (const [targetIndex, target] of targets.entries()) {
        const scopedRoutes = target.scopedRoutes;
        if (scopedRoutes?.dynamic !== true) continue;
        const locator = scopedRoutes.srdsResourcesLocator;
        const matchingScopes = decodedScopes.filter((candidate) => candidate.dynamicParameterConstraints === undefined
          || (locator !== undefined
            && xdsDynamicParameterConstraintsMatch(candidate.dynamicParameterConstraints, locator.dynamicParameters)));
        const seenScopeNames = new Set<string>();
        const scopeKeys = new Set<string>();
        for (const { scope } of matchingScopes) {
          if (seenScopeNames.has(scope.name)) {
            throw new ConfigurationError(`SRDS subscription ${scopedRoutes.name} contains duplicate scope ${scope.name}`);
          }
          seenScopeNames.add(scope.name);
          const keyIdentity = JSON.stringify(scope.key);
          if (scopeKeys.has(keyIdentity)) {
            throw new ConfigurationError(`SRDS subscription ${scopedRoutes.name} contains duplicate scope key ${keyIdentity}`);
          }
          scopeKeys.add(keyIdentity);
        }
        const nextScopes = matchingScopes.map(({ scope }) => {
          if (scope.key.length !== scopedRoutes.fragments.length) {
            throw new ConfigurationError(`SRDS scope ${scope.name} has ${scope.key.length} key fragments, expected ${scopedRoutes.fragments.length}`);
          }
          if (scope.routeConfigurationName === undefined) return scope;
          if (scopedRoutes.rdsInitialFetchTimeoutMs === undefined) {
            throw new ConfigurationError(`SRDS scope ${scope.name} uses route_configuration_name without scoped_routes.rds_config_source`);
          }
          const previousScope = scopedRoutes.scopes.find((candidate) =>
            candidate.name === scope.name
            && candidate.routeConfigurationName === scope.routeConfigurationName
            && candidate.routeConfiguration !== undefined);
          return previousScope === undefined ? scope : { ...scope, routeConfiguration: previousScope.routeConfiguration };
        });
        for (const scope of nextScopes) {
          const routeConfiguration = scope.routeConfiguration;
          if (routeConfiguration === undefined || !routeConfiguration.validateClusters) continue;
          for (const host of routeConfiguration.virtualHosts) {
            for (const route of host.routes) {
              const routeClusters = route.action.kind === 'cluster'
                ? [route.action.cluster]
                : route.action.kind === 'weighted_clusters'
                  ? route.action.clusters.map(({ name }) => name)
                  : [];
              const mirrorClusters = (route.requestMirrorPolicies ?? [])
                .flatMap((policy) => policy.cluster === undefined ? [] : [policy.cluster]);
              for (const clusterName of [...routeClusters, ...mirrorClusters]) {
                if (!clusterNames.has(clusterName)) {
                  throw new ConfigurationError(`SRDS scope ${scope.name} references unknown cluster ${clusterName}`);
                }
              }
            }
          }
        }
        scopedRoutes.scopes = nextScopes;
        nextConfigDump.set(`${listener.name}\0${targetIndex}\0${scopedRoutes.name}`, {
          name: scopedRoutes.name,
          versionInfo: response.versionInfo,
          scopedRouteConfigs: matchingScopes.map(({ resource }) => resource),
          lastUpdated,
        });
      }
    }

    const demandedNames = new Set(nextConfig.listeners.flatMap((listener) => listener.mode === 'http'
      ? [listener, ...listenerFilterChains(listener), ...(listener.defaultFilterChain === undefined ? [] : [listener.defaultFilterChain])]
        .filter((target): target is HttpListener => target.mode === 'http')
        .flatMap((target) => target.scopedRoutes?.scopes ?? [])
        .flatMap((scope) => scope.onDemand === true && scope.routeConfigurationName !== undefined ? [scope.routeConfigurationName] : [])
      : []));
    for (const resourceName of this.onDemandRdsResourceNames) {
      if (demandedNames.has(resourceName)) continue;
      this.onDemandRdsResourceNames.delete(resourceName);
      const waiters = this.onDemandRdsWaiters.get(resourceName);
      if (waiters !== undefined) {
        this.onDemandRdsWaiters.delete(resourceName);
        for (const resolve of waiters) resolve(undefined);
      }
    }

    if (this.starting) await this.applyConfigUpdate(nextConfig);
    else await this.updateConfig(nextConfig);
    this.configDumpScopedRoutes.clear();
    for (const [name, snapshot] of nextConfigDump) this.configDumpScopedRoutes.set(name, snapshot);
    this.markXdsInitialResourceReady(SRDS_RESOURCE_TYPE_URL, '');
  }

  private async applyEdsDiscoveryResponse(
    response: ReturnType<typeof decodeDiscoveryResponse>,
    subscription: XdsSubscriptionState,
  ): Promise<void> {
    const resourceNames = new Set(subscription.resourceNames);
    const seenResourceNames = new Set<string>();
    const assignments = subscription.deltaSnapshot
      ? new Map<string, Endpoint[]>([...resourceNames].map((name) => [name, []]))
      : new Map<string, Endpoint[]>();
    const configDumpSnapshots = new Map<string, ConfigDumpResourceSnapshot>();
    const lastUpdated = new Date().toISOString();
    for (const resource of response.resources) {
      if (resource.typeUrl !== EDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`xDS resource type_url must be ${EDS_RESOURCE_TYPE_URL}`);
      }
      const resourceName = clusterLoadAssignmentResourceName(resource.value);
      if (seenResourceNames.has(resourceName)) {
        throw new ConfigurationError(`DiscoveryResponse contains duplicate EDS resource ${resourceName}`);
      }
      seenResourceNames.add(resourceName);
      const aliases = resource.aliases ?? [];
      if (!resourceNames.has(resourceName) && !aliases.some((alias) => resourceNames.has(alias))) continue;
      const assignment = decodeClusterLoadAssignment(resource.value);
      assignments.set(assignment.resourceName, assignment.endpoints);
      for (const alias of aliases) {
        if (resourceNames.has(alias)) assignments.set(alias, assignment.endpoints);
      }
      configDumpSnapshots.set(resourceName, {
        resource: decodeClusterLoadAssignmentConfig(resource.value),
        versionInfo: resource.versionInfo ?? response.versionInfo,
        lastUpdated,
      });
    }
    if (assignments.size === 0) return;
    const nextConfig = cloneConfigValue(this.config);
    for (const cluster of nextConfig.clusters) {
      if (cluster.edsResourceName === undefined || !resourceNames.has(cluster.edsResourceName)) continue;
      const endpoints = assignments.get(cluster.edsResourceName);
      if (endpoints === undefined) continue;
      if (cluster.upstreamTls?.autoSniSanValidation
        && cluster.upstreamTls.sni === undefined
        && endpoints.some((endpoint) => endpoint.hostname === undefined)) {
        throw new ConfigurationError(`EDS resource ${cluster.edsResourceName} requires endpoint.hostname for auto_sni_san_validation`);
      }
      cluster.endpoints = endpoints;
    }
    if (this.starting) await this.applyConfigUpdate(nextConfig);
    else await this.updateConfig(nextConfig);
    for (const resourceName of resourceNames) this.configDumpEndpoints.delete(resourceName);
    for (const [name, snapshot] of configDumpSnapshots) this.configDumpEndpoints.set(name, snapshot);
    for (const resourceName of assignments.keys()) {
      if (resourceNames.has(resourceName)) this.markXdsInitialResourceReady(EDS_RESOURCE_TYPE_URL, resourceName);
    }
  }

  private async applyRdsDiscoveryResponse(
    response: ReturnType<typeof decodeDiscoveryResponse>,
    subscription: XdsSubscriptionState,
  ): Promise<void> {
    const resourceNames = new Set(subscription.resourceNames);
    const seenResourceNames = new Set<string>();
    const routeConfigurations = new Map<string, ReturnType<typeof parseXdsRouteConfiguration>>();
    const configDumpSnapshots = new Map<string, ConfigDumpResourceSnapshot>();
    const lastUpdated = new Date().toISOString();
    for (const resource of response.resources) {
      if (resource.typeUrl !== RDS_RESOURCE_TYPE_URL) {
        throw new ConfigurationError(`xDS resource type_url must be ${RDS_RESOURCE_TYPE_URL}`);
      }
      const decodedRouteConfig = decodeRouteConfiguration(resource.value);
      const routeConfig = parseXdsRouteConfiguration(decodedRouteConfig);
      if (routeConfig.vhdsEnabled && this.config.xdsAds?.apiType !== 'DELTA_GRPC') {
        throw new ConfigurationError(`RDS resource ${routeConfig.name} uses VHDS and requires ads_config.api_type DELTA_GRPC`);
      }
      if (seenResourceNames.has(routeConfig.name)) {
        throw new ConfigurationError(`DiscoveryResponse contains duplicate RDS resource ${routeConfig.name}`);
      }
      seenResourceNames.add(routeConfig.name);
      const aliases = resource.aliases ?? [];
      if (!resourceNames.has(routeConfig.name) && !aliases.some((alias) => resourceNames.has(alias))) continue;
      routeConfigurations.set(routeConfig.name, routeConfig);
      for (const alias of aliases) routeConfigurations.set(alias, routeConfig);
      configDumpSnapshots.set(routeConfig.name, {
        resource: decodedRouteConfig,
        versionInfo: resource.versionInfo ?? response.versionInfo,
        lastUpdated,
      });
    }

    const nextConfig = cloneConfigValue(this.config);
    const clusterNames = new Set(nextConfig.clusters.map((cluster) => cluster.name));
    for (const listener of nextConfig.listeners) {
      if (listener.mode !== 'http') continue;
      const targets = [listener, ...listenerFilterChains(listener).filter((chain) => chain.mode === 'http'),
        ...(listener.defaultFilterChain?.mode === 'http' ? [listener.defaultFilterChain] : [])];
      for (const target of targets) {
        if (target.rdsResourceName !== undefined && resourceNames.has(target.rdsResourceName)) {
          const routeConfig = routeConfigurations.get(target.rdsResourceName);
          target.virtualHosts = routeConfig?.virtualHosts ?? [];
          if (routeConfig?.vhdsEnabled === true) {
            target.vhdsRouteConfigurationName = routeConfig.name;
            target.vhdsInitialFetchTimeoutMs = routeConfig.vhdsInitialFetchTimeoutMs ?? 15_000;
          } else {
            delete target.vhdsRouteConfigurationName;
            delete target.vhdsInitialFetchTimeoutMs;
          }
          target.internalOnlyHeaders = routeConfig?.internalOnlyHeaders ?? [];
          target.ignorePortInHostMatching = routeConfig?.ignorePortInHostMatching ?? false;
          target.ignorePathParametersInPathMatching = routeConfig?.ignorePathParametersInPathMatching ?? false;
          target.vhostHeader = routeConfig?.vhostHeader;
          target.validateClusters = routeConfig?.validateClusters ?? false;
          target.corsConfig = routeConfig?.corsConfig;
          target.csrfPerRouteConfig = routeConfig?.csrfPerRouteConfig;
          target.faultPerRouteConfig = routeConfig?.faultPerRouteConfig;
          target.bufferPerRouteConfig = routeConfig?.bufferPerRouteConfig;
          target.bodySizeLimitPerRouteConfig = routeConfig?.bodySizeLimitPerRouteConfig;
          target.localRateLimitPerRouteConfig = routeConfig?.localRateLimitPerRouteConfig;
          target.rbacPerRouteConfig = routeConfig?.rbacPerRouteConfig;
          target.compressorPerRouteConfig = routeConfig?.compressorPerRouteConfig;
          target.headerMutationPerRouteConfig = routeConfig?.headerMutationPerRouteConfig;
          if (target.validateClusters) {
            for (const host of target.virtualHosts) {
              for (const route of host.routes) {
                const routeClusters = route.action.kind === 'cluster'
                  ? [route.action.cluster]
                  : route.action.kind === 'weighted_clusters'
                    ? route.action.clusters.map(({ name }) => name)
                    : [];
                const mirrorClusters = (route.requestMirrorPolicies ?? [])
                  .flatMap((policy) => policy.cluster === undefined ? [] : [policy.cluster]);
                for (const clusterName of [...routeClusters, ...mirrorClusters]) {
                  if (!clusterNames.has(clusterName)) {
                    throw new ConfigurationError(`RDS resource ${target.rdsResourceName} references unknown cluster ${clusterName}`);
                  }
                }
              }
            }
          }
        }
        for (const scope of target.scopedRoutes?.scopes ?? []) {
          const scopeRouteName = scope.routeConfigurationName;
          if (scopeRouteName === undefined || !resourceNames.has(scopeRouteName)) continue;
          const routeConfig = routeConfigurations.get(scopeRouteName);
          if (routeConfig === undefined) delete scope.routeConfiguration;
          else scope.routeConfiguration = routeConfig;
          if (routeConfig === undefined || !routeConfig.validateClusters) continue;
          for (const host of routeConfig.virtualHosts) {
            for (const route of host.routes) {
              const routeClusters = route.action.kind === 'cluster'
                ? [route.action.cluster]
                : route.action.kind === 'weighted_clusters'
                  ? route.action.clusters.map(({ name }) => name)
                  : [];
              const mirrorClusters = (route.requestMirrorPolicies ?? [])
                .flatMap((policy) => policy.cluster === undefined ? [] : [policy.cluster]);
              for (const clusterName of [...routeClusters, ...mirrorClusters]) {
                if (!clusterNames.has(clusterName)) {
                  throw new ConfigurationError(`RDS resource ${scopeRouteName} referenced by SRDS scope ${scope.name} references unknown cluster ${clusterName}`);
                }
              }
            }
          }
        }
      }
    }
    if (this.starting) await this.applyConfigUpdate(nextConfig);
    else await this.updateConfig(nextConfig);
    const activeRouteConfigurationNames = this.activeVhdsRouteConfigurationNames();
    const seenRouteConfigurationNames = new Set<string>();
    for (const routeConfig of routeConfigurations.values()) {
      if (!routeConfig.vhdsEnabled || !activeRouteConfigurationNames.has(routeConfig.name)
        || seenRouteConfigurationNames.has(routeConfig.name)) continue;
      seenRouteConfigurationNames.add(routeConfig.name);
      const snapshot = configDumpSnapshots.get(routeConfig.name);
      if (snapshot !== undefined) {
        this.xdsVhdsRouteConfigurationSources.set(routeConfig.name, snapshot.resource);
        this.xdsVhdsRouteConfigurationValidateClusters.set(routeConfig.name, routeConfig.validateClusters);
      }
    }
    const cachedVhdsResources = this.xdsDeltaResources.get(VHDS_RESOURCE_TYPE_URL);
    if (cachedVhdsResources !== undefined && cachedVhdsResources.size > 0) {
      this.applyVhdsDiscoverySnapshot([...cachedVhdsResources.values()], new Set());
    }
    this.refreshVhdsSubscription();
    this.configDumpRoutes.clear();
    for (const [name, snapshot] of configDumpSnapshots) this.configDumpRoutes.set(name, snapshot);
    for (const resourceName of routeConfigurations.keys()) {
      const routeConfiguration = routeConfigurations.get(resourceName);
      if (routeConfiguration === undefined) continue;
      const waiters = this.onDemandRdsWaiters.get(resourceName);
      if (waiters === undefined) continue;
      this.onDemandRdsWaiters.delete(resourceName);
      for (const resolve of waiters) resolve(routeConfiguration);
    }
    for (const resourceName of subscription.resourceNames) {
      this.markXdsInitialResourceReady(RDS_RESOURCE_TYPE_URL, resourceName);
    }
  }

  private sendXdsDiscoveryRequest(
    stream: ClientHttp2Stream,
    typeUrl: string,
    responseNonce?: string,
    errorMessage?: string,
  ): void {
    if (this.xdsStream !== stream || stream.destroyed) return;
    const adsConfig = this.config.xdsAds;
    if (adsConfig === undefined) return;
    const subscription = this.xdsSubscriptions.get(typeUrl);
    if (subscription === undefined) return;
    const includeNode = !adsConfig.setNodeOnFirstMessageOnly || !this.xdsNodeSent;
    if (adsConfig.apiType === 'DELTA_GRPC') {
      const previousNames = this.xdsDeltaSentResourceNames.get(typeUrl);
      const desiredNames = new Set(subscription.resourceNames);
      const desiredLocators = new Map((subscription.resourceLocators ?? [])
        .map((locator) => [this.xdsResourceLocatorKey(locator), locator]));
      const previousLocators = this.xdsDeltaSentResourceLocators.get(typeUrl);
      const wildcard = desiredNames.size === 0
        && desiredLocators.size === 0
        && (previousNames === undefined
          || (previousNames.size === 0 && (previousLocators?.size ?? 0) === 0))
        && (typeUrl === CDS_RESOURCE_TYPE_URL
          || typeUrl === LDS_RESOURCE_TYPE_URL
          || typeUrl === SRDS_RESOURCE_TYPE_URL);
      const resourceNamesSubscribe = previousNames === undefined
        ? (wildcard ? [] : [...desiredNames])
        : [...desiredNames].filter((name) => !previousNames.has(name));
      const resourceNamesUnsubscribe = previousNames === undefined
        ? []
        : [...previousNames].filter((name) => !desiredNames.has(name));
      const resourceLocatorsSubscribe = previousLocators === undefined
        ? [...desiredLocators.values()]
        : [...desiredLocators].filter(([key]) => !previousLocators.has(key)).map(([, locator]) => locator);
      const resourceLocatorsUnsubscribe = previousLocators === undefined
        ? []
        : [...previousLocators].filter(([key]) => !desiredLocators.has(key)).map(([, locator]) => locator);
      const cachedResources = this.xdsDeltaResources.get(typeUrl) ?? new Map<string, XdsDeltaCachedResource>();
      const initialResourceVersions = previousNames === undefined
        ? new Map([...cachedResources.values()]
          .filter((resource) => wildcard
            || desiredNames.has(resource.name)
            || resource.aliases.some((alias) => desiredNames.has(alias))
            || this.xdsDeltaResourceMatchesLocators(resource, [...desiredLocators.values()]))
          .map((resource) => [resource.name, resource.version]))
        : undefined;
      const message = encodeDeltaDiscoveryRequest({
        typeUrl,
        resourceNamesSubscribe,
        resourceNamesUnsubscribe,
        resourceLocatorsSubscribe,
        resourceLocatorsUnsubscribe,
        ...(initialResourceVersions === undefined ? {} : { initialResourceVersions }),
        ...(responseNonce === undefined ? {} : { responseNonce }),
        ...(includeNode ? { node: adsConfig.node } : {}),
        ...(errorMessage === undefined ? {} : { errorMessage }),
      });
      try {
        stream.write(encodeGrpcFrame(message));
        if (includeNode) this.xdsNodeSent = true;
        this.xdsDeltaSentResourceNames.set(typeUrl, desiredNames);
        this.xdsDeltaSentResourceLocators.set(typeUrl, desiredLocators);
        if (resourceNamesUnsubscribe.length > 0 || resourceLocatorsUnsubscribe.length > 0) {
          this.dropUnsubscribedXdsDeltaResources(typeUrl, desiredNames, [...desiredLocators.values()], wildcard);
        }
      } catch {
        this.closeXdsStream(stream);
      }
      return;
    }
    const message = encodeDiscoveryRequest({
      versionInfo: subscription.versionInfo,
      resourceNames: subscription.resourceNames,
      typeUrl,
      ...(responseNonce === undefined ? {} : { responseNonce }),
      ...(includeNode ? { node: adsConfig.node } : {}),
      ...(errorMessage === undefined ? {} : { errorMessage }),
    });
    try {
      stream.write(encodeGrpcFrame(message));
      if (includeNode) this.xdsNodeSent = true;
    } catch {
      this.closeXdsStream(stream);
    }
  }

  private dropUnsubscribedXdsDeltaResources(
    typeUrl: string,
    desiredNames: Set<string>,
    desiredLocators: XdsResourceLocator[] = [],
    wildcard = false,
  ): void {
    const resources = this.xdsDeltaResources.get(typeUrl);
    if (resources === undefined) return;
    for (const [resourceKey, resource] of resources) {
      if (wildcard
        || desiredNames.has(resource.name)
        || resource.aliases.some((alias) => desiredNames.has(alias))
        || this.xdsDeltaResourceMatchesLocators(resource, desiredLocators)) continue;
      resources.delete(resourceKey);
      this.clearXdsDeltaTtl(typeUrl, resourceKey);
    }
  }

  private xdsResourceLocatorKey(locator: XdsResourceLocator): string {
    const parameters = Object.entries(locator.dynamicParameters)
      .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
    return JSON.stringify([locator.name, parameters]);
  }

  private xdsDeltaResourceMatchesLocators(resource: XdsDeltaCachedResource, locators: XdsResourceLocator[]): boolean {
    if (locators.length === 0) return false;
    return this.xdsDeltaConstraintMatchesLocators(resource.dynamicParameterConstraints, locators);
  }

  private xdsDeltaConstraintMatchesLocators(
    constraints: XdsDynamicParameterConstraints | undefined,
    locators: XdsResourceLocator[],
  ): boolean {
    if (constraints === undefined) return true;
    return locators.some((locator) => xdsDynamicParameterConstraintsMatch(constraints, locator.dynamicParameters));
  }

  private clearXdsDeltaTtl(typeUrl: string, resourceVariantKey: string): void {
    const ttlKey = this.xdsDeltaResourceKey(typeUrl, resourceVariantKey);
    const state = this.xdsDeltaTtls.get(ttlKey);
    if (state !== undefined) clearTimeout(state.timer);
    this.xdsDeltaTtls.delete(ttlKey);
  }

  private xdsDeltaResourceKey(typeUrl: string, resourceVariantKey: string): string {
    return `${typeUrl}\u0000${resourceVariantKey}`;
  }

  private closeXdsStream(stream: ClientHttp2Stream): void {
    if (this.xdsStream !== stream) return;
    this.xdsStream = undefined;
    this.xdsReceiveBuffer = Buffer.alloc(0);
    this.markAllXdsInitialResourcesReady();
    this.scheduleXdsReconnect();
    if (!stream.closed && !stream.destroyed) stream.close(http2Constants.NGHTTP2_CANCEL);
  }

  private scheduleXdsReconnect(): void {
    if (!this.started || this.xdsStopped || this.xdsReconnectTimer !== undefined) return;
    const delay = Math.min(30_000, 500 * 2 ** Math.min(this.xdsReconnectAttempt, 6));
    this.xdsReconnectAttempt += 1;
    this.xdsReconnectTimer = setTimeout(() => {
      this.xdsReconnectTimer = undefined;
      this.openXdsStream();
    }, delay);
  }

  private markXdsInitialResourceReady(typeUrl: string, resourceName: string): void {
    const resourceKey = this.xdsResourceKey(typeUrl, resourceName);
    if (!this.xdsInitialResources.delete(resourceKey)) return;
    const timer = this.xdsInitialTimers.get(resourceKey);
    if (timer !== undefined) clearTimeout(timer);
    this.xdsInitialTimers.delete(resourceKey);
    if (this.xdsInitialResources.size === 0) {
      for (const remainingTimer of this.xdsInitialTimers.values()) clearTimeout(remainingTimer);
      this.xdsInitialTimers.clear();
      this.resolveXdsInitialFetch?.();
      this.resolveXdsInitialFetch = undefined;
    }
  }

  private markXdsInitialResourcesReady(typeUrl: string): void {
    const prefix = `${typeUrl}\u0000`;
    for (const resourceKey of [...this.xdsInitialResources]) {
      if (resourceKey.startsWith(prefix)) {
        this.markXdsInitialResourceReady(typeUrl, resourceKey.slice(prefix.length));
      }
    }
  }

  private markAllXdsInitialResourcesReady(): void {
    for (const resourceKey of [...this.xdsInitialResources]) {
      const separatorIndex = resourceKey.indexOf('\u0000');
      if (separatorIndex < 0) continue;
      this.markXdsInitialResourceReady(resourceKey.slice(0, separatorIndex), resourceKey.slice(separatorIndex + 1));
    }
  }

  private syncActiveHealthChecks(): void {
    if (!this.started) return;
    for (const runtime of this.clusters.values()) this.reconcileActiveHealthChecks(runtime);
  }

  private stopActiveHealthChecks(): void {
    for (const runtime of [...this.clusters.values(), ...this.retiredClusters]) {
      for (const state of runtime.healthCheckStates.values()) this.disposeActiveHealthCheckState(state);
      runtime.healthCheckStates.clear();
    }
  }

  private syncOutlierDetectionTimers(): void {
    for (const runtime of this.clusters.values()) {
      if (runtime.outlierDetector === undefined || runtime.outlierSweepTimer !== undefined) continue;
      const intervalMs = runtime.config.outlierDetection?.intervalMs;
      if (intervalMs === undefined) continue;
      runtime.outlierSweepTimer = setInterval(() => runtime.outlierDetector?.sweep(), intervalMs);
      runtime.outlierSweepTimer.unref();
    }
  }

  private stopOutlierDetectionTimers(): void {
    for (const runtime of [...this.clusters.values(), ...this.retiredClusters]) {
      if (runtime.outlierSweepTimer === undefined) continue;
      clearInterval(runtime.outlierSweepTimer);
      runtime.outlierSweepTimer = undefined;
    }
  }

  private invalidateEndpointSelectionCaches(runtime: ClusterRuntime): void {
    runtime.weightedLeastRequestSchedulers.clear();
    runtime.localitySchedulers.clear();
    runtime.consistentHashTables.clear();
  }

  private reconcileActiveHealthChecks(runtime: ClusterRuntime): void {
    if (!this.started || runtime.retired) return;
    if (runtime.config.upstreamTls !== undefined && runtime.tlsOptions === undefined) {
      for (const state of runtime.healthCheckStates.values()) this.disposeActiveHealthCheckState(state);
      runtime.healthCheckStates.clear();
      return;
    }
    const wanted = new Map<string, Omit<ActiveHealthCheckState, 'degraded' | 'timer' | 'timeoutTimer' | 'consecutiveFailures' | 'consecutiveSuccesses' | 'unhealthy' | 'disposed'>>();
    const endpointOrdinals = new Map<string, number>();
    for (const endpoint of runtime.config.endpoints) {
      const endpointKey = activeHealthEndpointIdentity(endpoint);
      const endpointOrdinal = endpointOrdinals.get(endpointKey) ?? 0;
      endpointOrdinals.set(endpointKey, endpointOrdinal + 1);
      runtime.config.healthChecks.forEach((config, checkerIndex) => {
        const id = `${checkerIndex}\u0000${endpointKey}\u0000${endpointOrdinal}`;
        wanted.set(id, { id, endpointKey, endpointOrdinal, checkerIndex, config });
      });
    }
    for (const [id, state] of runtime.healthCheckStates) {
      if (wanted.has(id)) continue;
      this.disposeActiveHealthCheckState(state);
      runtime.healthCheckStates.delete(id);
    }
    for (const [id, desired] of wanted) {
      if (runtime.healthCheckStates.has(id)) continue;
      const state: ActiveHealthCheckState = {
        ...desired,
        degraded: false,
        consecutiveFailures: 0,
        consecutiveSuccesses: 0,
        unhealthy: false,
        disposed: false,
      };
      runtime.healthCheckStates.set(id, state);
      const initialDelay = state.config.initialJitterMs > 0
        ? Math.floor(Math.random() * state.config.initialJitterMs)
        : 0;
      this.scheduleActiveHealthCheck(runtime, state, initialDelay);
    }
  }

  private disposeActiveHealthCheckState(state: ActiveHealthCheckState): void {
    if (state.disposed) return;
    state.disposed = true;
    if (state.timer !== undefined) clearTimeout(state.timer);
    if (state.timeoutTimer !== undefined) clearTimeout(state.timeoutTimer);
    state.cancelProbe?.();
    state.httpAgent?.destroy();
    state.httpsAgent?.destroy();
    state.http2Session?.destroy();
    state.tcpSocket?.destroy();
    state.timer = undefined;
    state.timeoutTimer = undefined;
    state.httpAgent = undefined;
    state.httpsAgent = undefined;
    state.http2Session = undefined;
    state.tcpSocket = undefined;
    state.tcpProxyProtocolSent = false;
    state.cancelProbe = undefined;
  }

  private scheduleActiveHealthCheck(runtime: ClusterRuntime, state: ActiveHealthCheckState, delayMs: number): void {
    if (state.disposed || runtime.retired || !this.started) return;
    state.timer = setTimeout(() => {
      state.timer = undefined;
      void this.runActiveHealthCheck(runtime, state);
    }, Math.max(0, delayMs));
    state.timer.unref();
  }

  private findActiveHealthEndpoint(runtime: ClusterRuntime, state: ActiveHealthCheckState): Endpoint | undefined {
    let ordinal = 0;
    for (const endpoint of runtime.config.endpoints) {
      if (activeHealthEndpointIdentity(endpoint) !== state.endpointKey) continue;
      if (ordinal === state.endpointOrdinal) return endpoint;
      ordinal += 1;
    }
    return undefined;
  }

  private async runActiveHealthCheck(runtime: ClusterRuntime, state: ActiveHealthCheckState): Promise<void> {
    if (state.disposed || runtime.retired || runtime.healthCheckStates.get(state.id) !== state) return;
    const endpoint = this.findActiveHealthEndpoint(runtime, state);
    if (endpoint === undefined) {
      this.reconcileActiveHealthChecks(runtime);
      return;
    }
    const healthCheckCounterPrefix = `cluster.${runtime.config.name}.health_check${state.config.name ? `.name.${state.config.name}` : ''}`;
    this.incrementCounter(`${healthCheckCounterPrefix}.attempt`);
    let result: ActiveHealthCheckResult;
    try {
      result = await this.performActiveHealthCheck(runtime, state, endpoint);
    } catch {
      result = { success: false, network: true, retriable: false };
    }
    if (state.disposed || runtime.retired || runtime.healthCheckStates.get(state.id) !== state) return;
    const outcome = this.recordActiveHealthCheckResult(runtime, state, result);
    const delay = this.activeHealthCheckInterval(runtime, state, outcome);
    this.scheduleActiveHealthCheck(runtime, state, delay);
  }

  private recordActiveHealthCheckResult(
    runtime: ClusterRuntime,
    state: ActiveHealthCheckState,
    result: ActiveHealthCheckResult,
  ): { health: 'HEALTHY' | 'UNHEALTHY'; pending: boolean } {
    const counterPrefix = `cluster.${runtime.config.name}.health_check${state.config.name ? `.name.${state.config.name}` : ''}`;
    const endpointKey = `${state.endpointKey}\u0000${state.endpointOrdinal}`;
    const endpointIndex = runtime.outlierEndpointKeys.indexOf(endpointKey);
    const previousEndpointHealth = endpointIndex < 0
      ? undefined
      : this.endpointHealthStatus(runtime, endpointIndex);
    let changed = false;
    let pending = false;
    const previousDegraded = state.degraded;
    if (result.success) {
      this.incrementCounter(`${counterPrefix}.success`);
      state.degraded = result.degraded ?? false;
      state.consecutiveFailures = 0;
      if (state.unhealthy) {
        state.consecutiveSuccesses += 1;
        if (state.consecutiveSuccesses >= state.config.healthyThreshold) {
          state.unhealthy = false;
          state.consecutiveSuccesses = 0;
          changed = true;
        } else {
          pending = true;
        }
      } else {
        state.consecutiveSuccesses = 0;
      }
    } else {
      this.incrementCounter(`${counterPrefix}.failure`);
      if (result.network) this.incrementCounter(`${counterPrefix}.network_failure`);
      state.consecutiveSuccesses = 0;
      if (!state.unhealthy) {
        if (!result.network && !result.retriable) {
          state.unhealthy = true;
          state.consecutiveFailures = 0;
          changed = true;
        } else {
          state.consecutiveFailures += 1;
          if (state.consecutiveFailures >= state.config.unhealthyThreshold) {
            state.unhealthy = true;
            state.consecutiveFailures = 0;
            changed = true;
          } else {
            pending = true;
          }
        }
      }
    }
    if (result.success && !state.unhealthy) {
      runtime.outlierDetector?.successfulActiveHealthCheck(
        endpointKey,
      );
    }
    if (endpointIndex >= 0
      && previousEndpointHealth !== undefined
      && !endpointIsHealthyForSlowStart(previousEndpointHealth)
      && endpointIsHealthyForSlowStart(this.endpointHealthStatus(runtime, endpointIndex))) {
      const currentKey = runtime.outlierEndpointKeys[endpointIndex];
      if (currentKey !== undefined) runtime.endpointSlowStartStartedAtByKey.set(currentKey, performance.now());
    }
    if (changed || previousDegraded !== state.degraded) {
      runtime.weightedLeastRequestSchedulers.clear();
      runtime.localitySchedulers.clear();
      runtime.consistentHashTables.clear();
    }
    return { health: result.success ? 'HEALTHY' : 'UNHEALTHY', pending };
  }

  private activeHealthCheckInterval(
    runtime: ClusterRuntime,
    state: ActiveHealthCheckState,
    outcome: { health: 'HEALTHY' | 'UNHEALTHY'; pending: boolean },
  ): number {
    const config = state.config;
    let interval: number;
    if (!runtime.trafficSeen) {
      interval = outcome.health === 'HEALTHY' && !outcome.pending
        ? config.noTrafficHealthyIntervalMs
        : config.noTrafficIntervalMs;
    } else if (outcome.health === 'UNHEALTHY') {
      interval = outcome.pending ? config.unhealthyEdgeIntervalMs : config.unhealthyIntervalMs;
    } else {
      interval = outcome.pending ? config.healthyEdgeIntervalMs : config.intervalMs;
    }
    const percentJitter = Math.floor(interval * config.intervalJitterPercent / 100);
    if (percentJitter > 0) interval += Math.floor(Math.random() * percentJitter);
    if (config.intervalJitterMs > 0) interval += Math.floor(Math.random() * config.intervalJitterMs);
    return Math.max(1, interval);
  }

  private performActiveHealthCheck(
    runtime: ClusterRuntime,
    state: ActiveHealthCheckState,
    endpoint: Endpoint,
  ): Promise<ActiveHealthCheckResult> {
    if (state.config.checker.kind === 'http') {
      return state.config.checker.codecClientType === 'HTTP2'
        ? this.performHttp2HealthCheck(runtime, state, endpoint, false)
        : this.performHttpHealthCheck(runtime, state, endpoint);
    }
    if (state.config.checker.kind === 'tcp') return this.performTcpHealthCheck(runtime, state, endpoint);
    return this.performHttp2HealthCheck(runtime, state, endpoint, true);
  }

  private performHttpHealthCheck(
    runtime: ClusterRuntime,
    state: ActiveHealthCheckState,
    endpoint: Endpoint,
  ): Promise<ActiveHealthCheckResult> {
    const config = state.config;
    const checker = config.checker;
    if (checker.kind !== 'http') return Promise.resolve({ success: false, network: true, retriable: false });
    return new Promise((resolve) => {
      let settled = false;
      const finish = (result: ActiveHealthCheckResult): void => {
        if (settled) return;
        settled = true;
        if (state.timeoutTimer !== undefined) clearTimeout(state.timeoutTimer);
        state.timeoutTimer = undefined;
        state.cancelProbe = undefined;
        resolve(result);
      };
      const port = endpoint.kind === 'socket_address' ? config.altPort ?? endpoint.port : undefined;
      const headers: IncomingHttpHeaders = {
        host: checker.host ?? endpoint.hostname ?? runtime.config.name,
        'user-agent': 'envoy-health-checker',
        accept: '*/*',
      };
      for (const name of checker.requestHeadersToRemove) delete headers[name];
      for (const addition of checker.requestHeadersToAdd) applyOrderedHeaderAddition(headers, addition);
      if (checker.send !== undefined) headers['content-length'] = String(checker.send.length);
      const addressOptions = endpoint.kind === 'pipe'
        ? { socketPath: nodeSocketPath(endpoint.path) }
        : { hostname: endpoint.host, port };
      const tlsOptions = runtime.tlsOptions === undefined ? {} : {
        ...runtime.tlsOptions,
        ...(this.upstreamServername(runtime, endpoint) === undefined ? {} : { servername: this.upstreamServername(runtime, endpoint) }),
        ...(config.alpnProtocols === undefined ? {} : { ALPNProtocols: config.alpnProtocols }),
      };
      const httpsAgent = runtime.tlsOptions === undefined || !config.reuseConnection
        ? false
        : state.httpsAgent ?? (() => {
          const agent = new HttpsAgent({
            ...tlsOptions,
            keepAlive: true,
            ...(runtime.lookup === undefined ? {} : { lookup: runtime.lookup }),
          });
          const tlsConfig = runtime.config.upstreamTls;
          if (tlsConfig !== undefined) {
            addTlsPeerCertificateValidator(agent, (socket) => upstreamPeerCertificateIsAllowed(tlsConfig, this.tlsSecrets, socket));
          }
          state.httpsAgent = agent;
          return agent;
        })();
      const requestOptions = {
        ...addressOptions,
        method: checker.method,
        path: checker.path,
        headers,
        ...(endpoint.kind === 'socket_address' && runtime.lookup !== undefined ? { lookup: runtime.lookup } : {}),
        ...(runtime.tlsOptions === undefined
          ? { agent: config.reuseConnection ? (state.httpAgent ??= new Agent({ keepAlive: true, ...(runtime.lookup === undefined ? {} : { lookup: runtime.lookup }) })) : false }
          : { agent: httpsAgent }),
        ...(runtime.tlsOptions === undefined ? {} : tlsOptions),
      };
      const request = runtime.tlsOptions === undefined
        ? httpRequest(requestOptions, (response) => {
          const matcher = createHealthPayloadMatcher(checker.receive, checker.responseBufferSize);
          if (checker.receive.length === 0) response.resume();
          response.on('data', (chunk: Buffer) => {
            if (checker.receive.length > 0) matcher.push(Buffer.from(chunk));
          });
          response.once('end', () => {
            const status = response.statusCode ?? 0;
            const bodyMatches = checker.receive.length === 0 || matcher.matched();
            if (!bodyMatches) {
              finish({ success: false, network: false, retriable: false });
              return;
            }
            const expected = healthCheckStatusMatches(status, checker.expectedStatuses);
            const retriable = !expected && checker.retriableStatuses.some((range) => status >= range.start && status < range.end);
            const immediateFail = response.headers['x-envoy-immediate-health-check-fail'] !== undefined;
            const serviceName = firstHeaderValue(response.headers, 'x-envoy-upstream-healthchecked-cluster') ?? '';
            const serviceMatches = checker.serviceNameMatcher === undefined
              || stringMatcherMatches(checker.serviceNameMatcher, serviceName);
            if (expected && checker.serviceNameMatcher !== undefined) {
              this.incrementCounter(`cluster.${runtime.config.name}.health_check${config.name ? `.name.${config.name}` : ''}.verify_cluster`);
            }
            finish({
              success: expected && serviceMatches,
              network: false,
              retriable: !expected && retriable && !immediateFail,
              degraded: expected && serviceMatches && response.headers['x-envoy-degraded'] !== undefined,
            });
          });
          response.once('error', () => finish({ success: false, network: true, retriable: false }));
        })
        : httpsRequest(requestOptions, (response) => {
          const matcher = createHealthPayloadMatcher(checker.receive, checker.responseBufferSize);
          if (checker.receive.length === 0) response.resume();
          response.on('data', (chunk: Buffer) => {
            if (checker.receive.length > 0) matcher.push(Buffer.from(chunk));
          });
          response.once('end', () => {
            const status = response.statusCode ?? 0;
            const bodyMatches = checker.receive.length === 0 || matcher.matched();
            if (!bodyMatches) {
              finish({ success: false, network: false, retriable: false });
              return;
            }
            const expected = healthCheckStatusMatches(status, checker.expectedStatuses);
            const retriable = !expected && checker.retriableStatuses.some((range) => status >= range.start && status < range.end);
            const immediateFail = response.headers['x-envoy-immediate-health-check-fail'] !== undefined;
            const serviceName = firstHeaderValue(response.headers, 'x-envoy-upstream-healthchecked-cluster') ?? '';
            const serviceMatches = checker.serviceNameMatcher === undefined
              || stringMatcherMatches(checker.serviceNameMatcher, serviceName);
            if (expected && checker.serviceNameMatcher !== undefined) {
              this.incrementCounter(`cluster.${runtime.config.name}.health_check${config.name ? `.name.${config.name}` : ''}.verify_cluster`);
            }
            finish({
              success: expected && serviceMatches,
              network: false,
              retriable: !expected && retriable && !immediateFail,
              degraded: expected && serviceMatches && response.headers['x-envoy-degraded'] !== undefined,
            });
          });
          response.once('error', () => finish({ success: false, network: true, retriable: false }));
        });
      state.cancelProbe = () => {
        request.destroy();
        finish({ success: false, network: true, retriable: false });
      };
      state.timeoutTimer = setTimeout(() => {
        request.destroy();
        finish({ success: false, network: true, retriable: false });
      }, config.timeoutMs);
      state.timeoutTimer.unref();
      request.once('error', () => finish({ success: false, network: true, retriable: false }));
      if (checker.send !== undefined) request.end(checker.send);
      else request.end();
    });
  }

  private performHttp2HealthCheck(
    runtime: ClusterRuntime,
    state: ActiveHealthCheckState,
    endpoint: Endpoint,
    grpc: boolean,
  ): Promise<ActiveHealthCheckResult> {
    const config = state.config;
    const checker = config.checker;
    const authorityValue = checker.kind === 'grpc'
      ? checker.authority ?? endpoint.hostname ?? runtime.config.name
      : checker.kind === 'http'
        ? checker.host ?? endpoint.hostname ?? runtime.config.name
        : runtime.config.name;
    const scheme = runtime.tlsOptions === undefined ? 'http' : 'https';
    let session = state.http2Session;
    if (session === undefined || session.destroyed || session.closed) {
      const address = endpointAuthorityUrl(
        endpoint,
        scheme,
        endpoint.kind === 'socket_address' ? config.altPort ?? endpoint.port : undefined,
      );
      const tlsSettings = runtime.tlsOptions === undefined ? {} : {
        ...runtime.tlsOptions,
        ALPNProtocols: config.alpnProtocols === undefined || config.alpnProtocols.length === 0
          ? ['h2']
          : config.alpnProtocols,
        ...(this.upstreamServername(runtime, endpoint) === undefined ? {} : { servername: this.upstreamServername(runtime, endpoint) }),
      };
      session = connectHttp2(address, {
        ...tlsSettings,
        ...(endpoint.kind === 'socket_address' && runtime.lookup !== undefined ? { lookup: runtime.lookup } : {}),
        ...(endpoint.kind === 'pipe'
          ? {
            createConnection: () => runtime.tlsOptions === undefined
              ? connectTcp({ path: nodeSocketPath(endpoint.path) })
              : connectUpstreamTls({
                path: nodeSocketPath(endpoint.path),
                ...runtime.tlsOptions,
                ALPNProtocols: config.alpnProtocols === undefined || config.alpnProtocols.length === 0
                  ? ['h2']
                  : config.alpnProtocols,
                ...(this.upstreamServername(runtime, endpoint) === undefined
                  ? {}
                  : { servername: this.upstreamServername(runtime, endpoint) }),
              }),
          }
          : {}),
        peerMaxConcurrentStreams: 1,
      });
      state.http2Session = session;
      const healthCheckTls = runtime.config.upstreamTls;
      if (healthCheckTls !== undefined) {
        session.once('connect', () => {
          if (session!.socket instanceof TLSSocket
            && !upstreamPeerCertificateIsAllowed(healthCheckTls, this.tlsSecrets, session!.socket)) {
            session!.destroy(new Error('upstream TLS certificate validation failed'));
          }
        });
      }
      session.on('error', () => undefined);
      session.once('close', () => {
        if (state.http2Session === session) state.http2Session = undefined;
      });
    }
    return new Promise((resolve) => {
      let settled = false;
      const finish = (result: ActiveHealthCheckResult): void => {
        if (settled) return;
        settled = true;
        if (state.timeoutTimer !== undefined) clearTimeout(state.timeoutTimer);
        state.timeoutTimer = undefined;
        state.cancelProbe = undefined;
        if (!config.reuseConnection && state.http2Session === session) {
          state.http2Session = undefined;
          session!.destroy();
        }
        resolve(result);
      };
      const headers: IncomingHttpHeaders = {
        ':method': grpc ? 'POST' : checker.kind === 'http' ? checker.method : 'GET',
        ':path': grpc ? '/grpc.health.v1.Health/Check' : checker.kind === 'http' ? checker.path : '/',
        ':authority': authorityValue,
        'user-agent': 'envoy-health-checker',
      };
      let body: Buffer | undefined;
      if (grpc && checker.kind === 'grpc') {
        headers['content-type'] = 'application/grpc';
        headers.te = 'trailers';
        headers['grpc-timeout'] = `${Math.min(config.timeoutMs, 99_999_999)}m`;
        for (const addition of checker.initialMetadata) applyOrderedHeaderAddition(headers, addition);
        body = encodeGrpcHealthRequest(checker.serviceName);
      } else if (checker.kind === 'http') {
        headers.accept = '*/*';
        for (const name of checker.requestHeadersToRemove) delete headers[name];
        for (const addition of checker.requestHeadersToAdd) applyOrderedHeaderAddition(headers, addition);
        body = checker.send;
        if (body !== undefined) headers['content-length'] = String(body.length);
      }
      const stream = session!.request(headers);
      const matcher = checker.kind === 'http' ? createHealthPayloadMatcher(checker.receive, checker.responseBufferSize) : undefined;
      let responseStatus: number | undefined;
      let grpcStatus: string | undefined;
      let responseDegraded = false;
      let responseServiceName = '';
      let responseImmediateFail = false;
      let grpcBody = Buffer.alloc(0);
      stream.once('response', (responseHeaders) => {
        const status = responseHeaders[':status'];
        responseStatus = typeof status === 'number' ? status : typeof status === 'string' ? Number(status) : undefined;
        const grpcHeaderStatus = responseHeaders['grpc-status'];
        if (grpcHeaderStatus !== undefined) grpcStatus = String(grpcHeaderStatus);
        responseDegraded = responseHeaders['x-envoy-degraded'] !== undefined;
        responseServiceName = firstHeaderValue(responseHeaders, 'x-envoy-upstream-healthchecked-cluster') ?? '';
        responseImmediateFail = responseHeaders['x-envoy-immediate-health-check-fail'] !== undefined;
      });
      stream.on('data', (chunk: Buffer) => {
        const bytes = Buffer.from(chunk);
        if (matcher !== undefined) matcher.push(bytes);
        else if (grpcBody.length + bytes.length <= 65_536) grpcBody = Buffer.concat([grpcBody, bytes]);
        else finish({ success: false, network: true, retriable: false });
      });
      stream.once('trailers', (trailers) => {
        const status = trailers['grpc-status'];
        if (status !== undefined) grpcStatus = String(status);
      });
      stream.once('end', () => {
        if (grpc) {
          const success = responseStatus === 200 && grpcStatus === '0' && grpcHealthResponseIsServing(grpcBody);
          finish({ success, network: !success, retriable: false });
          return;
        }
        if (checker.kind !== 'http') {
          finish({ success: false, network: true, retriable: false });
          return;
        }
        const bodyMatches = checker.receive.length === 0 || matcher?.matched() === true;
        if (!bodyMatches) {
          finish({ success: false, network: false, retriable: false });
          return;
        }
        const status = responseStatus ?? 0;
        const expected = healthCheckStatusMatches(status, checker.expectedStatuses);
        const retriable = !expected && checker.retriableStatuses.some((range) => status >= range.start && status < range.end);
        const serviceMatches = checker.serviceNameMatcher === undefined
          || stringMatcherMatches(checker.serviceNameMatcher, responseServiceName);
        if (expected && checker.serviceNameMatcher !== undefined) {
          this.incrementCounter(`cluster.${runtime.config.name}.health_check${config.name ? `.name.${config.name}` : ''}.verify_cluster`);
        }
        finish({
          success: expected && serviceMatches,
          network: false,
          retriable: !expected && retriable && !responseImmediateFail,
          degraded: expected && serviceMatches && responseDegraded,
        });
      });
      stream.once('error', () => finish({ success: false, network: true, retriable: false }));
      stream.once('aborted', () => finish({ success: false, network: true, retriable: false }));
      state.cancelProbe = () => {
        stream.close(http2Constants.NGHTTP2_CANCEL);
        finish({ success: false, network: true, retriable: false });
      };
      state.timeoutTimer = setTimeout(() => {
        stream.close(http2Constants.NGHTTP2_CANCEL);
        finish({ success: false, network: true, retriable: false });
      }, config.timeoutMs);
      state.timeoutTimer.unref();
      if (body !== undefined) stream.end(body);
      else stream.end();
    });
  }

  private performTcpHealthCheck(
    runtime: ClusterRuntime,
    state: ActiveHealthCheckState,
    endpoint: Endpoint,
  ): Promise<ActiveHealthCheckResult> {
    const config = state.config;
    const checker = config.checker;
    if (checker.kind !== 'tcp') return Promise.resolve({ success: false, network: true, retriable: false });
    return new Promise((resolve) => {
      let settled = false;
      const matcher = createHealthPayloadMatcher(checker.receive);
      let targetSocket: Socket | undefined;
      const onData = (chunk: Buffer): void => {
        if (matcher.push(Buffer.from(chunk))) finish(true, false);
      };
      const onError = (): void => finish(false);
      const onClose = (): void => {
        if (!settled) finish(false);
      };
      const onConnect = (): void => beginRequest();
      const finish = (success: boolean, network = !success): void => {
        if (settled) return;
        settled = true;
        if (state.timeoutTimer !== undefined) clearTimeout(state.timeoutTimer);
        state.timeoutTimer = undefined;
        state.cancelProbe = undefined;
        const socket = targetSocket;
        if (socket !== undefined) {
          socket.removeListener('data', onData);
          socket.removeListener('error', onError);
          socket.removeListener('close', onClose);
          socket.removeListener(runtime.tlsOptions === undefined ? 'connect' : 'secureConnect', onConnect);
        }
        if (socket !== undefined && (!config.reuseConnection || !success || checker.receive.length === 0)) {
          state.tcpSocket = undefined;
          state.tcpProxyProtocolSent = false;
          socket.destroy();
        }
        resolve({ success, network, retriable: false });
      };
      const port = endpoint.kind === 'socket_address' ? config.altPort ?? endpoint.port : undefined;
      let socket = state.tcpSocket;
      if (socket === undefined || socket.destroyed) {
        const addressOptions = endpointSocketOptions(endpoint, port);
        const connectionOptions = runtime.tlsOptions === undefined ? undefined : {
          ...runtime.tlsOptions,
          ...addressOptions,
          ...(this.upstreamServername(runtime, endpoint) === undefined ? {} : { servername: this.upstreamServername(runtime, endpoint) }),
          ...(config.alpnProtocols === undefined ? {} : { ALPNProtocols: config.alpnProtocols }),
          ...(endpoint.kind === 'socket_address' && runtime.lookup !== undefined ? { lookup: runtime.lookup } : {}),
        };
        socket = connectionOptions === undefined
          ? connectTcp({ ...addressOptions, ...(endpoint.kind === 'socket_address' && runtime.lookup !== undefined ? { lookup: runtime.lookup } : {}) })
          : connectUpstreamTls(connectionOptions);
        if (config.reuseConnection) {
          state.tcpSocket = socket;
          state.tcpProxyProtocolSent = false;
          socket.on('error', () => undefined);
          socket.once('close', () => {
            if (state.tcpSocket === socket) {
              state.tcpSocket = undefined;
              state.tcpProxyProtocolSent = false;
            }
          });
        }
      }
      const probeSocket = socket;
      const beginRequest = (): void => {
        let data: Buffer = Buffer.alloc(0);
        const includeProxyProtocol = checker.proxyProtocolVersion !== undefined && state.tcpProxyProtocolSent !== true;
        if (includeProxyProtocol) {
          const sourceAddress = probeSocket.localAddress ?? '127.0.0.1';
          const destinationAddress = probeSocket.remoteAddress ?? displayNetworkAddress(endpoint);
          if (checker.proxyProtocolVersion === 'V2') {
            data = encodeProxyProtocolV2HealthCheckHeader();
          } else {
            const family = isIP(sourceAddress) === 6 ? 'TCP6' : 'TCP4';
            data = Buffer.from(`PROXY ${family} ${sourceAddress} ${destinationAddress} ${probeSocket.localPort ?? 0} ${probeSocket.remotePort ?? port ?? 0}\r\n`);
          }
        }
        if (checker.send !== undefined) data = Buffer.concat([data, checker.send]);
        if (data.length > 0) {
          probeSocket.write(data, (error) => {
            if (error) finish(false);
            else {
              if (includeProxyProtocol) state.tcpProxyProtocolSent = true;
              if (checker.receive.length === 0) finish(true, false);
            }
          });
        } else if (checker.receive.length === 0) {
          finish(true, false);
        }
      };
      targetSocket = probeSocket;
      probeSocket.on('data', onData);
      probeSocket.once('error', onError);
      probeSocket.once('close', onClose);
      state.cancelProbe = () => finish(false);
      state.timeoutTimer = setTimeout(() => finish(false), config.timeoutMs);
      state.timeoutTimer.unref();
      const connectionEvent = runtime.tlsOptions === undefined ? 'connect' : 'secureConnect';
      const stillConnecting = runtime.tlsOptions === undefined
        ? probeSocket.connecting
        : (probeSocket as TLSSocket & { secureConnecting: boolean }).secureConnecting;
      if (stillConnecting) probeSocket.once(connectionEvent, onConnect);
      else beginRequest();
    });
  }

  private destroyRetiredRuntimeIfIdle(runtime: ClusterRuntime): void {
    if (!runtime.retired) this.compactDrainingEndpoints(runtime);
    if (!runtime.retired
      || runtime.activeRequests.some((active) => active > 0)
      || runtime.activeConnections.some((active) => active > 0)) return;
    this.retiredClusters.delete(runtime);
    this.destroyRuntime(runtime);
  }

  private destroyRuntime(runtime: ClusterRuntime): void {
    if (runtime.originalDestinationCleanupTimer !== undefined) {
      clearInterval(runtime.originalDestinationCleanupTimer);
      runtime.originalDestinationCleanupTimer = undefined;
    }
    this.stopOrcaOobReportingForRuntime(runtime);
    if (runtime.outlierSweepTimer !== undefined) clearInterval(runtime.outlierSweepTimer);
    runtime.outlierSweepTimer = undefined;
    for (const state of runtime.healthCheckStates.values()) this.disposeActiveHealthCheckState(state);
    runtime.healthCheckStates.clear();
    runtime.http1Agents.DEFAULT.destroy();
    runtime.http1Agents.HIGH.destroy();
    runtime.httpsAgents?.DEFAULT.destroy();
    runtime.httpsAgents?.HIGH.destroy();
    runtime.httpsAgents = undefined;
    const pendingHttp2Requests = [
      ...runtime.http2PendingRequests.DEFAULT,
      ...runtime.http2PendingRequests.HIGH,
    ];
    runtime.http2PendingRequests.DEFAULT = [];
    runtime.http2PendingRequests.HIGH = [];
    for (const pendingRequest of pendingHttp2Requests) {
      pendingRequest.request.destroy(new Error('upstream cluster runtime was stopped'));
    }
    const pendingTcpConnections = [
      ...runtime.tcpPendingConnections.DEFAULT,
      ...runtime.tcpPendingConnections.HIGH,
    ];
    runtime.tcpPendingConnections.DEFAULT = [];
    runtime.tcpPendingConnections.HIGH = [];
    for (const pendingConnection of pendingTcpConnections) pendingConnection.downstream.destroy();
    for (const sessions of runtime.http2Sessions.values()) {
      for (const entry of sessions) entry.session.destroy();
    }
    runtime.http2Sessions.clear();
    runtime.connectionPoolLimiter.clear();
  }

  private recordCorsOrigin(listener: HttpListener, allowed: boolean): void {
    const name = `${listener.statPrefix}.cors.origin_${allowed ? 'valid' : 'invalid'}`;
    this.incrementCounter(name);
  }

  private applyHeadersWithUnderscoresAction(
    listener: HttpListener,
    rawHeaders: string[],
    headers: IncomingHttpHeaders,
  ): boolean {
    if (listener.headersWithUnderscoresAction === 'ALLOW') return false;
    if (!rawHeaders.some((name, index) => index % 2 === 0 && name.includes('_'))) return false;
    if (listener.headersWithUnderscoresAction === 'REJECT_REQUEST') {
      this.incrementCounter(`http.${listener.statPrefix}.requests_rejected_with_underscores_in_headers`);
      return true;
    }
    const dropped = dropHeadersWithUnderscores(rawHeaders, headers);
    if (dropped > 0) this.incrementCounter(`http.${listener.statPrefix}.dropped_headers_with_underscores`, dropped);
    return false;
  }

  private incrementCounter(name: string, amount = 1): void {
    this.counters.set(name, (this.counters.get(name) ?? 0) + amount);
  }

  private consumeLocalRateLimitToken(
    config: HttpLocalRateLimitConfig,
    request: ProxyHttpRequest,
    requestDescriptors: HttpLocalRateLimitRequestDescriptor[],
  ): {
    allowed: boolean;
    retryAfterSeconds: number;
    shadowMode: boolean;
    bucketContext?: LocalRateLimitBucketContext;
  } {
    let buckets: LocalRateLimitBucketSet | undefined;
    if (config.perDownstreamConnection) {
      const socket = requestSocket(request);
      let connectionBuckets = this.localRateLimitConnectionBuckets.get(socket);
      if (connectionBuckets === undefined) {
        connectionBuckets = new WeakMap<HttpLocalRateLimitConfig, LocalRateLimitBucketSet>();
        this.localRateLimitConnectionBuckets.set(socket, connectionBuckets);
      }
      buckets = connectionBuckets.get(config);
      if (buckets === undefined) {
        buckets = { descriptorBuckets: new WeakMap(), dynamicDescriptorBuckets: new WeakMap() };
        connectionBuckets.set(config, buckets);
      }
    } else {
      buckets = this.localRateLimitBuckets.get(config);
      if (buckets === undefined) {
        buckets = { descriptorBuckets: new WeakMap(), dynamicDescriptorBuckets: new WeakMap() };
        this.localRateLimitBuckets.set(config, buckets);
      }
    }
    const consume = (
      bucket: HttpLocalRateLimitConfig['tokenBucket'] & {},
      state: LocalRateLimitBucketState,
      hitsAddend = 1,
      isNegativeHits = false,
    ) => {
      const now = performance.now();
      const elapsedMs = Math.max(0, now - state.lastRefillAtMs);
      const tokensPerMs = bucket.tokensPerFill / bucket.fillIntervalMs;
      state.tokens = Math.min(bucket.maxTokens, state.tokens + elapsedMs * tokensPerMs);
      state.lastRefillAtMs = now;
      if (isNegativeHits) {
        state.tokens = Math.min(bucket.maxTokens, state.tokens + hitsAddend);
      }
      const allowed = isNegativeHits || (hitsAddend !== 0 && state.tokens >= hitsAddend);
      if (allowed && !isNegativeHits) {
        state.tokens -= hitsAddend;
      }
      const bucketContext = { limit: bucket.maxTokens, state, tokensPerMs };
      const bucketValues = localRateLimitBucketValues(bucketContext);
      return {
        allowed,
        retryAfterSeconds: allowed ? 0 : Math.max(1, bucketValues.resetSeconds),
        bucketContext,
      };
    };
    const matchedDescriptors: Array<{
      descriptor: HttpLocalRateLimitDescriptor;
      state: LocalRateLimitBucketState;
      hitsAddend: number;
      isNegativeHits: boolean;
    }> = [];
    for (const requestDescriptor of requestDescriptors) {
      const descriptor = config.descriptors.find((candidate) =>
        candidate.entries.every(({ value }) => value !== '')
          && localRateLimitDescriptorMatches(candidate.entries, requestDescriptor.entries),
      ) ?? config.descriptors.find((candidate) =>
        candidate.entries.some(({ value }) => value === '')
          && localRateLimitDescriptorMatches(candidate.entries, requestDescriptor.entries),
      );
      if (descriptor === undefined) continue;

      let state: LocalRateLimitBucketState | undefined;
      if (descriptor.entries.some(({ value }) => value === '')) {
        let dynamicBuckets = buckets.dynamicDescriptorBuckets.get(descriptor);
        if (dynamicBuckets === undefined) {
          dynamicBuckets = new Map();
          buckets.dynamicDescriptorBuckets.set(descriptor, dynamicBuckets);
        }
        const descriptorKey = JSON.stringify(requestDescriptor.entries);
        state = dynamicBuckets.get(descriptorKey);
        if (state === undefined) {
          if (dynamicBuckets.size >= config.maxDynamicDescriptors) {
            const oldestKey = dynamicBuckets.keys().next().value;
            if (oldestKey !== undefined) dynamicBuckets.delete(oldestKey);
          }
          state = { tokens: descriptor.tokenBucket.maxTokens, lastRefillAtMs: performance.now() };
          dynamicBuckets.set(descriptorKey, state);
        } else {
          dynamicBuckets.delete(descriptorKey);
          dynamicBuckets.set(descriptorKey, state);
        }
      } else {
        state = buckets.descriptorBuckets.get(descriptor);
        if (state === undefined) {
          state = { tokens: descriptor.tokenBucket.maxTokens, lastRefillAtMs: performance.now() };
          buckets.descriptorBuckets.set(descriptor, state);
        }
      }
      matchedDescriptors.push({
        descriptor,
        state,
        hitsAddend: requestDescriptor.hitsAddend ?? 1,
        isNegativeHits: requestDescriptor.isNegativeHits,
      });
    }

    matchedDescriptors.sort((left, right) =>
      left.descriptor.tokenBucket.tokensPerFill / left.descriptor.tokenBucket.fillIntervalMs
        - right.descriptor.tokenBucket.tokensPerFill / right.descriptor.tokenBucket.fillIntervalMs,
    );
    let firstMatchedBucketContext: LocalRateLimitBucketContext | undefined;
    let failedShadowDescriptor: {
      retryAfterSeconds: number;
      bucketContext: LocalRateLimitBucketContext;
    } | undefined;
    for (const { descriptor, state, hitsAddend, isNegativeHits } of matchedDescriptors) {
      const result = consume(descriptor.tokenBucket, state, hitsAddend, isNegativeHits);
      firstMatchedBucketContext ??= result.bucketContext;
      if (result.allowed) continue;
      if (descriptor.shadowMode) {
        failedShadowDescriptor ??= {
          retryAfterSeconds: result.retryAfterSeconds,
          bucketContext: result.bucketContext,
        };
        continue;
      }
      return {
        allowed: false,
        retryAfterSeconds: result.retryAfterSeconds,
        shadowMode: false,
        bucketContext: result.bucketContext,
      };
    }

    if ((matchedDescriptors.length === 0 || config.alwaysConsumeDefaultTokenBucket) && config.tokenBucket !== undefined) {
      if (config.tokenBucket.maxTokens === 0) {
        return { allowed: false, retryAfterSeconds: 0, shadowMode: false };
      }
      if (buckets.defaultBucket === undefined) {
        buckets.defaultBucket = { tokens: config.tokenBucket.maxTokens, lastRefillAtMs: performance.now() };
      }
      const result = consume(config.tokenBucket, buckets.defaultBucket);
      if (!result.allowed) {
        return {
          allowed: false,
          retryAfterSeconds: result.retryAfterSeconds,
          shadowMode: false,
          bucketContext: result.bucketContext,
        };
      }
      if (matchedDescriptors.length === 0) firstMatchedBucketContext = result.bucketContext;
    }

    return {
      allowed: failedShadowDescriptor === undefined,
      retryAfterSeconds: failedShadowDescriptor?.retryAfterSeconds ?? 0,
      shadowMode: failedShadowDescriptor !== undefined,
      bucketContext: failedShadowDescriptor?.bucketContext ?? firstMatchedBucketContext,
    };
  }

  private recordHistogram(name: string, durationMs: number): void {
    this.histograms.record(name, Math.trunc(Math.max(0, durationMs)));
  }

  private recordUpstreamRequestDuration(name: string, startedAt: bigint | undefined): void {
    if (startedAt === undefined) return;
    this.recordHistogram(name, Number(process.hrtime.bigint() - startedAt) / 1_000_000);
  }

  private startHistogramFlush(): void {
    this.stopHistogramFlush();
    if (this.config.statsFlushOnAdmin === true) return;
    this.histogramFlushTimer = setInterval(
      () => this.histograms.flush(),
      this.config.statsFlushIntervalMs ?? 5_000,
    );
    this.histogramFlushTimer.unref();
  }

  private stopHistogramFlush(): void {
    if (this.histogramFlushTimer !== undefined) clearInterval(this.histogramFlushTimer);
    this.histogramFlushTimer = undefined;
  }

  private matchingHealthCheckFilter(
    listener: HttpListener,
    request: ProxyHttpRequest,
    headers: IncomingHttpHeaders,
    filterPreview?: HttpRequestFilterPreview,
  ): Extract<HttpFilterConfig, { kind: 'health_check' }> | undefined {
    const filters = listener.httpFilters ?? [];
    const filter = filters.find((candidate) => {
      if (candidate.kind !== 'health_check' || !candidate.enabled) return false;
      const filterIndex = filters.indexOf(candidate);
      const shouldDefer = filterIndex > 0 && filters.slice(0, filterIndex).some((earlierFilter) =>
        'enabled' in earlierFilter && earlierFilter.enabled
        && (earlierFilter.kind === 'cors' || earlierFilter.kind === 'buffer' || earlierFilter.kind === 'body_size_limit' || earlierFilter.kind === 'grpc_web'
          || earlierFilter.kind === 'rbac' || earlierFilter.kind === 'csrf'));
      return this.healthCheckFilterMatches(
        listener,
        candidate,
        request,
        headers,
        true,
        filters,
        filterPreview,
        !shouldDefer,
      );
    });
    return filter?.kind === 'health_check' ? filter : undefined;
  }

  private healthCheckFilterMatches(
    listener: HttpListener,
    filter: Extract<HttpFilterConfig, { kind: 'health_check' }>,
    request: ProxyHttpRequest,
    headers: IncomingHttpHeaders,
    applyEarlierFilters: boolean,
    filterChain: HttpFilterConfig[] = listener.httpFilters ?? [],
    filterPreview?: HttpRequestFilterPreview,
    recordEarlierFilterCounters = true,
  ): boolean {
    let effectiveHeaders: IncomingHttpHeaders = {
      ...headers,
      ...(request.url === undefined ? {} : { ':path': request.url }),
    };
    let effectiveRequestPath = request.url ?? '/';
    let dynamicMetadata = new Map<string, Record<string, unknown>>();
    let typedDynamicMetadata = new Map<string, Record<string, unknown>>();
    const filters = filterChain;
    const filterIndex = filters.indexOf(filter);
    if (applyEarlierFilters && filterIndex > 0) {
      const downstreamRemote = formatterDownstreamRemoteAddress(request, listener);
      const originalHeaders = { ...effectiveHeaders };
      for (const configuredFilter of filters.slice(0, filterIndex)) {
        const earlierFilter = resolveHttpFilterRuntime(configuredFilter, this.config.runtimeLayers ?? []);
        if ('enabled' in earlierFilter && !earlierFilter.enabled) continue;
        if (earlierFilter.kind === 'compressor') {
          const config = earlierFilter.config;
          if (config.requestEnabled && requestCompressionEligible(request, effectiveHeaders, config)) {
            effectiveHeaders['content-encoding'] = 'gzip';
            delete effectiveHeaders['content-length'];
          }
          if (config.responseEnabled && config.removeAcceptEncodingHeader) delete effectiveHeaders['accept-encoding'];
        } else if (earlierFilter.kind === 'decompressor') {
          const config = earlierFilter.config;
          if (config.responseEnabled && config.advertiseAcceptEncoding) {
            effectiveHeaders['accept-encoding'] = addEncodingToAcceptEncoding(
              firstHeaderValue(effectiveHeaders, 'accept-encoding'),
              'gzip',
            );
          }
          if (requestHasBody(request, originalHeaders)
            && requestDecompressionEligible(request, originalHeaders, effectiveHeaders, config)) {
            removeFirstContentEncoding(effectiveHeaders);
            delete effectiveHeaders['content-length'];
          }
        } else if (earlierFilter.kind === 'header_to_metadata') {
          const result = applyHeaderToMetadataRules(
            effectiveHeaders,
            dynamicMetadata,
            earlierFilter.config,
            'request',
          );
          effectiveHeaders = result.headers;
          dynamicMetadata = result.dynamicMetadata;
        } else if (earlierFilter.kind === 'set_metadata') {
          const recordOverwriteDenied = recordEarlierFilterCounters
            ? () => this.incrementCounter(`http.${listener.statPrefix}.set_metadata.overwrite_denied`)
            : undefined;
          dynamicMetadata = applySetMetadata(earlierFilter.config, dynamicMetadata, recordOverwriteDenied);
          typedDynamicMetadata = applySetTypedMetadata(earlierFilter.config, typedDynamicMetadata, recordOverwriteDenied);
        } else if (earlierFilter.kind === 'ip_tagging') {
          const fraction = runtimeFractionPerMillion(
            this.config.runtimeLayers ?? [],
            'ip_tagging.http_filter_enabled',
            1_000_000,
          );
          const runtimeEnabled = filterPreview?.ipTaggingRuntimeEnabled.get(earlierFilter)
            ?? randomInt(1_000_000) < fraction;
          const result = applyIpTagging(
            earlierFilter.config,
            effectiveHeaders,
            downstreamRemote.address,
            firstHeaderValue(effectiveHeaders, 'x-envoy-internal')?.trim().toLowerCase() === 'true',
            runtimeEnabled,
            listener.statPrefix,
            recordEarlierFilterCounters ? (name, amount) => this.incrementCounter(name, amount) : undefined,
          );
          effectiveHeaders = result.headers;
        } else if (earlierFilter.kind === 'credential_injector') {
          const result = injectGenericCredential(
            effectiveHeaders,
            earlierFilter.config,
            this.genericCredentialValues.get(earlierFilter.config.credential.secret.name),
          );
          if (result.denied) return false;
          effectiveHeaders = result.headers;
        } else if (earlierFilter.kind === 'header_mutation'
          && listener.headerMutationPerRouteConfig?.disabled !== true) {
          const stages: HeaderMutationLayer[] = [earlierFilter.mutations];
          const listenerMutations = listener.headerMutationPerRouteConfig?.mutations;
          if (listener.headerMutationPerRouteConfig?.disabled === false && listenerMutations !== undefined) {
            stages.push(listenerMutations);
          }
          for (const stage of stages) {
            effectiveHeaders = applyHeaderMutations(effectiveHeaders, [stage], 'request', {
              request,
              requestHeaders: effectiveHeaders,
              dynamicMetadata,
            listenerMetadata: listener.listenerMetadata,
            listenerFilterChainMetadata: listener.filterChainMetadata,
              downstreamRemote,
              target: 'request_headers',
            });
            const requestPath = firstHeaderValue(effectiveHeaders, ':path');
            if (requestPath !== undefined) {
              effectiveRequestPath = applyQueryParameterMutations(
                requestPath,
                stage.queryParameterMutations,
                effectiveHeaders,
                request,
                undefined,
                downstreamRemote,
                dynamicMetadata,
                {
                  listenerMetadata: listener.listenerMetadata,
                  listenerFilterChainMetadata: listener.filterChainMetadata,
                },
              );
              effectiveHeaders[':path'] = effectiveRequestPath;
            }
          }
        }
      }
    }
    const target = requestTargetParts(effectiveRequestPath);
    return headerMatches(
      request,
      effectiveHeaders,
      filter.config.headers,
      request.method ?? '',
      authorityHeader(effectiveHeaders),
      `${target.path}${target.query}`,
      true,
    );
  }

  private healthCheckResponseContext(
    listener: HttpListener,
    request: ProxyHttpRequest,
    requestHeaders: IncomingHttpHeaders,
    filter: Extract<HttpFilterConfig, { kind: 'health_check' }>,
    degraded = false,
    responseFilterCount = (listener.httpFilters?.indexOf(filter) ?? -1) + 1,
    filterChain = listener.httpFilters,
  ): CorsRequestContext | undefined {
    const context = responseFilterContext(
      { ...listener, httpFilters: filterChain },
      undefined,
      requestHeaders,
      this.config.runtimeLayers ?? [],
    );
    if (context === undefined) return undefined;
    context.request = request;
    context.requestHeaders = requestHeaders;
    context.healthCheckRequest = true;
    context.healthCheckClusterName = this.config.clusterName ?? '';
    context.healthCheckDegraded = degraded;
    context.httpFilters = filterChain;
    context.responseFilterCount = responseFilterCount;
    return context;
  }

  private writeHealthCheckReply(
    listener: HttpListener,
    request: ProxyHttpRequest,
    response: ProxyHttpResponse,
    requestHeaders: IncomingHttpHeaders,
    filter: Extract<HttpFilterConfig, { kind: 'health_check' }>,
    status: number,
    options: HealthCheckReplyOptions = {},
    filterChain = listener.httpFilters,
    existingContext?: CorsRequestContext,
  ): void {
    const context = existingContext ?? this.healthCheckResponseContext(
      listener,
      request,
      requestHeaders,
      filter,
      options.degraded,
      (filterChain?.indexOf(filter) ?? -1) + 1,
      filterChain,
    );
    if (context !== undefined) {
      context.healthCheckRequest = true;
      context.healthCheckClusterName = this.config.clusterName ?? '';
      context.healthCheckDegraded = options.degraded ?? false;
      context.responseFilterCount = (filterChain?.indexOf(filter) ?? -1) + 1;
    }
    const finishReply = (): void => {
      if (response.destroyed) return;
      this.recordHealthCheckReply(listener, status, options);
      responseError(response, status, '', listener, requestHeaders, context);
    };
    if (request.readableEnded) {
      finishReply();
      return;
    }
    request.once('end', finishReply);
    request.once('aborted', () => response.destroy());
    request.resume();
  }

  private recordHealthCheckReply(listener: HttpListener, status: number, options: HealthCheckReplyOptions): void {
    const prefix = `${listener.statPrefix}.health_check.`;
    this.incrementCounter(`${prefix}request_total`);
    if (options.cached) this.incrementCounter(`${prefix}cached_response`);
    if (options.missingCluster) this.incrementCounter(`${prefix}failed_cluster_not_found`);
    if (options.emptyCluster) this.incrementCounter(`${prefix}failed_cluster_empty`);
    if (options.unhealthyCluster) this.incrementCounter(`${prefix}failed_cluster_unhealthy`);
    if (status >= 200 && status < 300) this.incrementCounter(`${prefix}ok`);
    else this.incrementCounter(`${prefix}failed`);
    if (options.degraded) this.incrementCounter(`${prefix}degraded`);
  }

  private initializeHealthCheckResponseCache(config: ProxyConfig): void {
    const now = performance.now();
    for (const listener of config.listeners) {
      if (listener.mode !== 'http') continue;
      for (const filter of listener.httpFilters ?? []) {
        if (filter.kind !== 'health_check' || !filter.enabled || filter.config.cacheTimeMs === 0) continue;
        if (this.healthCheckResponseCache.has(filter.config)) continue;
        this.healthCheckResponseCache.set(filter.config, {
          status: 200,
          degraded: false,
          useCachedResponse: false,
          nextInvalidationAt: now + filter.config.cacheTimeMs,
        });
      }
    }
  }

  private currentHealthCheckResponseCache(
    filter: Extract<HttpFilterConfig, { kind: 'health_check' }>,
  ): CachedHealthCheckResponse {
    let cachedResponse = this.healthCheckResponseCache.get(filter.config);
    if (cachedResponse === undefined) {
      cachedResponse = {
        status: 200,
        degraded: false,
        useCachedResponse: false,
        nextInvalidationAt: performance.now() + filter.config.cacheTimeMs,
      };
      this.healthCheckResponseCache.set(filter.config, cachedResponse);
      return cachedResponse;
    }
    const now = performance.now();
    if (now >= cachedResponse.nextInvalidationAt) {
      const elapsedIntervals = Math.floor((now - cachedResponse.nextInvalidationAt) / filter.config.cacheTimeMs) + 1;
      cachedResponse.useCachedResponse = false;
      cachedResponse.nextInvalidationAt += elapsedIntervals * filter.config.cacheTimeMs;
    }
    return cachedResponse;
  }

  private cacheHealthCheckResponse(
    filter: Extract<HttpFilterConfig, { kind: 'health_check' }>,
    response: ProxyHttpResponse,
  ): void {
    if (filter.config.cacheTimeMs === 0) return;
    httpResponseHeaderCallbacks.set(response, (status, responseHeaders) => {
      const cachedResponse = this.currentHealthCheckResponseCache(filter);
      cachedResponse.status = status;
      cachedResponse.degraded = firstHeaderValue(responseHeaders, 'x-envoy-degraded') !== undefined;
      cachedResponse.useCachedResponse = true;
    });
  }

  private clusterHealthEndpoints(runtime: ClusterRuntime, visiting = new Set<string>()): Array<{ endpoint: Endpoint; healthStatus: EndpointHealthStatus }> {
    if (runtime.sourceConfig.discoveryType !== 'AGGREGATE') {
      return runtime.config.endpoints.flatMap((endpoint, index) => runtime.drainingEndpointIndexes.has(index)
        ? []
        : [{ endpoint, healthStatus: this.endpointHealthStatus(runtime, index) }]);
    }
    if (visiting.has(runtime.config.name)) return [];
    visiting.add(runtime.config.name);
    const healthyEndpoints: Array<{ endpoint: Endpoint; healthStatus: EndpointHealthStatus }> = [];
    for (const childName of runtime.sourceConfig.aggregateChildren ?? []) {
      const child = this.clusters.get(childName);
      if (child !== undefined) healthyEndpoints.push(...this.clusterHealthEndpoints(child, visiting));
    }
    visiting.delete(runtime.config.name);
    return healthyEndpoints;
  }

  private immediateHealthCheckFilterReply(
    filter: Extract<HttpFilterConfig, { kind: 'health_check' }>,
  ): HealthCheckFilterReply | undefined {
    if (this.adminHealthCheckFailed) return { status: 503, options: {} };
    if (!filter.config.passThroughMode) {
      let failure: 'missing' | 'empty' | 'unhealthy' | undefined;
      for (const { name, percentage } of filter.config.clusterMinHealthyPercentages) {
        const runtime = this.clusters.get(name);
        if (runtime === undefined) {
          failure = 'missing';
          break;
        }
        const endpoints = this.clusterHealthEndpoints(runtime);
        const total = endpoints.length;
        if (total === 0) {
          if (Math.trunc(percentage) !== 0) failure = 'empty';
          if (failure !== undefined) break;
          continue;
        }
        const healthy = endpoints.filter(({ healthStatus }) =>
          healthStatus === 'UNKNOWN' || healthStatus === 'HEALTHY' || healthStatus === 'DEGRADED').length;
        if (100 * healthy < total * Math.trunc(percentage)) {
          failure = 'unhealthy';
          break;
        }
      }
      return {
        status: failure === undefined ? 200 : 503,
        options: {
          missingCluster: failure === 'missing',
          emptyCluster: failure === 'empty',
          unhealthyCluster: failure === 'unhealthy',
        },
      };
    }
    const cachedResponse = filter.config.cacheTimeMs === 0
      ? undefined
      : this.currentHealthCheckResponseCache(filter);
    return cachedResponse?.useCachedResponse === true
      ? { status: cachedResponse.status, options: { cached: true, degraded: cachedResponse.degraded } }
      : undefined;
  }

  private handleHealthCheckFilterRequest(
    listener: HttpListener,
    request: ProxyHttpRequest,
    response: ProxyHttpResponse,
    requestHeaders: IncomingHttpHeaders,
    filter: Extract<HttpFilterConfig, { kind: 'health_check' }>,
    context?: CorsRequestContext,
  ): boolean {
    const immediateReply = this.immediateHealthCheckFilterReply(filter);
    if (immediateReply !== undefined) {
      this.writeHealthCheckReply(
        listener,
        request,
        response,
        requestHeaders,
        filter,
        immediateReply.status,
        immediateReply.options,
        listener.httpFilters,
        context,
      );
      return true;
    }
    this.cacheHealthCheckResponse(filter, response);
    return false;
  }

  private respondToBufferFailure(
    listener: HttpListener,
    request: ProxyHttpRequest,
    failure: Exclude<BufferRequestBodyResult, { kind: 'buffered' }> | undefined,
    writeReply: (status: number, message: string) => void,
  ): boolean {
    if (failure === undefined) return false;
    if (failure.kind === 'aborted') return true;
    request.resume();
    if (failure.kind === 'too_large') {
      if (failure.source !== 'body_size_limit') {
        this.incrementCounter(`http.${listener.statPrefix}.downstream_rq_too_large`);
      }
      writeReply(413, failure.message ?? 'request body too large');
    } else {
      const error = failure.kind === 'transform_error' ? failure.error : undefined;
      writeReply(requestBodyTransformErrorStatus(error), requestBodyTransformErrorMessage(error));
    }
    return true;
  }

  private respondToHealthCheckFilterReply(
    listener: HttpListener,
    request: ProxyHttpRequest,
    result: CorsDecodeResult,
    writeReply: (status: number) => void,
  ): boolean {
    if (result.healthCheckReply === undefined) return false;
    request.resume();
    this.recordHealthCheckReply(listener, result.healthCheckReply.status, result.healthCheckReply.options);
    writeReply(result.healthCheckReply.status);
    return true;
  }

  private respondToLocalRateLimitFilterReply(
    request: ProxyHttpRequest,
    result: CorsDecodeResult,
    writeReply: (reply: NonNullable<CorsDecodeResult['localRateLimitReply']>, context: CorsRequestContext | undefined) => void,
  ): boolean {
    const reply = result.localRateLimitReply;
    if (reply === undefined) return false;
    request.resume();
    writeReply(reply, result.context);
    return true;
  }

  private respondToFaultOrCdnLoopReply(
    request: ProxyHttpRequest,
    result: CorsDecodeResult,
    writeReply: (reply: HttpFaultReply, context: CorsRequestContext | undefined) => void,
  ): boolean {
    const reply = result.faultReply ?? result.cdnLoopReply;
    if (reply === undefined) return false;
    request.resume();
    writeReply(reply, result.context);
    return true;
  }

  private tryAcquireHttpFault(
    listener: HttpListener,
    config: HttpFaultConfig,
    useRuntime: boolean,
  ): (() => void) | undefined {
    const statPrefix = `http.${listener.statPrefix}.fault`;
    const current = this.activeHttpFaults.get(statPrefix) ?? 0;
    const configuredMaximum = config.maxActiveFaults ?? Number.MAX_SAFE_INTEGER;
    const maximum = useRuntime
      ? runtimeInteger(this.config.runtimeLayers ?? [], config.maxActiveFaultsRuntime, configuredMaximum)
      : configuredMaximum;
    if (current >= maximum) {
      this.incrementCounter(`${statPrefix}.faults_overflow`);
      return undefined;
    }
    this.activeHttpFaults.set(statPrefix, current + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const active = this.activeHttpFaults.get(statPrefix) ?? 0;
      this.activeHttpFaults.set(statPrefix, Math.max(0, active - 1));
    };
  }

  private recordHttpFaultEvent(
    listener: HttpListener,
    config: HttpFaultConfig,
    requestHeaders: IncomingHttpHeaders,
    event: 'aborts_injected' | 'delays_injected' | 'response_rl_injected',
  ): void {
    const prefix = `http.${listener.statPrefix}.fault`;
    this.incrementCounter(`${prefix}.${event}`);
    if (event === 'response_rl_injected' || config.disableDownstreamClusterStats) return;
    const downstreamCluster = firstHeaderValue(requestHeaders, 'x-envoy-downstream-service-cluster');
    if (downstreamCluster !== undefined && downstreamCluster !== '') {
      this.incrementCounter(`${prefix}.${downstreamCluster}.${event}`);
    }
  }

  private recordHttpFaultMetadata(config: HttpFaultConfig, dynamicMetadata: Map<string, Record<string, unknown>>): void {
    dynamicMetadata.set('envoy.filters.http.fault', config.filterMetadata ?? {});
  }

  private respondToRbacFilterReply(
    request: ProxyHttpRequest,
    result: CorsDecodeResult,
    writeReply: (context: CorsRequestContext | undefined) => void,
  ): boolean {
    if (result.rbacDenied !== true) return false;
    request.resume();
    writeReply(result.context);
    return true;
  }

  private respondToCsrfFilterReply(
    request: ProxyHttpRequest,
    result: CorsDecodeResult,
    writeReply: (context: CorsRequestContext | undefined) => void,
  ): boolean {
    if (result.csrfDenied !== true) return false;
    request.resume();
    writeReply(result.context);
    return true;
  }

  private respondToCredentialInjectorReply(
    request: ProxyHttpRequest,
    result: CorsDecodeResult,
    writeReply: (context: CorsRequestContext | undefined) => void,
  ): boolean {
    if (result.credentialDenied !== true) return false;
    request.resume();
    writeReply(result.context);
    return true;
  }

  private async decodeUnmatchedHttpFilters(
    listener: HttpListener,
    request: ProxyHttpRequest,
    headers: IncomingHttpHeaders,
    upgradeType?: string,
    filterPreview?: HttpRequestFilterPreview,
  ): Promise<CorsDecodeResult & { headers: IncomingHttpHeaders; bufferFailure?: Exclude<BufferRequestBodyResult, { kind: 'buffered' }> } | undefined> {
    const configuredFilters = upgradeFilterConfig(listener, upgradeType)?.filters ?? listener.httpFilters;
    if (upgradeType === undefined && !configuredFilters?.some((filter) =>
      (filter.kind === 'fault' || filter.kind === 'buffer' || filter.kind === 'local_rate_limit' || filter.kind === 'grpc_web'
        || filter.kind === 'grpc_stats'
        || filter.kind === 'header_to_metadata' || filter.kind === 'set_metadata' || filter.kind === 'set_filter_state' || filter.kind === 'ip_tagging'
        || filter.kind === 'rbac' || filter.kind === 'csrf' || filter.kind === 'cdn_loop'
        || filter.kind === 'header_mutation' || filter.kind === 'credential_injector')
      && filter.enabled)) {
      return undefined;
    }
    return this.decodeHttpFilters(listener, request, headers, undefined, undefined, undefined, upgradeType, filterPreview);
  }

  private async decodeHttpFilters(
    listener: HttpListener,
    request: ProxyHttpRequest,
    headers: IncomingHttpHeaders,
    virtualHost: VirtualHost | undefined,
    route: HttpRoute | undefined,
    weightedCluster: WeightedCluster | undefined,
    upgradeType?: string,
    filterPreview?: HttpRequestFilterPreview,
  ): Promise<CorsDecodeResult & {
    headers: IncomingHttpHeaders;
    bufferFailure?: Exclude<BufferRequestBodyResult, { kind: 'buffered' }>;
  }> {
    const selectedUpgradeConfig = upgradeFilterConfig(listener, upgradeType);
    const configuredHttpFilters = selectedUpgradeConfig?.filters ?? listener.httpFilters;
    const strictCheckHeaders = selectedUpgradeConfig?.strictCheckHeaders ?? listener.strictCheckHeaders;
    const suppressEnvoyHeaders = selectedUpgradeConfig?.suppressEnvoyHeaders ?? listener.suppressEnvoyHeaders;
    const corsFilterEnabled = configuredHttpFilters === undefined
      ? listener.corsFilterEnabled
      : configuredHttpFilters.some((filter) => filter.kind === 'cors' && filter.enabled);
    const initialRequestTarget = request.url;
    const downstreamRemote = formatterDownstreamRemoteAddress(request, listener);
    const routeClusterName = route?.action.kind === 'cluster'
      ? route.action.cluster
      : route?.action.kind === 'weighted_clusters' ? weightedCluster?.name : undefined;
    const faultRouteClusterName = route?.action.kind === 'cluster' ? route.action.cluster : undefined;
    const routeClusterMetadata = routeClusterName === undefined
      ? undefined
      : this.clusters.get(routeClusterName)?.config.metadata;
    const hasRequestPath = request.method !== 'CONNECT'
      || isHttp2Request(request) && firstHeaderValue(request.headers, ':protocol') !== undefined;
    let effectiveHeaders: IncomingHttpHeaders = {
      ...headers,
      ...(hasRequestPath && initialRequestTarget !== undefined ? { ':path': initialRequestTarget } : {}),
    };
    let corsResult: CorsDecodeResult = {};
    const canUseCors = corsFilterEnabled
      && virtualHost !== undefined
      && route !== undefined
      && (route.action.kind === 'cluster' || route.action.kind === 'weighted_clusters');
    const routeConfigScopes = [
      route?.headerMutationPerRouteConfig,
      virtualHost?.headerMutationPerRouteConfig,
      listener.headerMutationPerRouteConfig,
    ];
    const compressorRouteConfig = [
      weightedCluster?.compressorPerRouteConfig,
      route?.compressorPerRouteConfig,
      virtualHost?.compressorPerRouteConfig,
      listener.compressorPerRouteConfig,
    ].find((config): config is CompressorPerRouteConfig => config !== undefined);
    const bufferRouteConfig = [
      weightedCluster?.bufferPerRouteConfig,
      route?.bufferPerRouteConfig,
      virtualHost?.bufferPerRouteConfig,
      listener.bufferPerRouteConfig,
    ].find((config) => config !== undefined);
    const bodySizeLimitRouteConfig = [
      weightedCluster?.bodySizeLimitPerRouteConfig,
      route?.bodySizeLimitPerRouteConfig,
      virtualHost?.bodySizeLimitPerRouteConfig,
      listener.bodySizeLimitPerRouteConfig,
    ].find((config): config is BodySizeLimitPerRouteConfig => config !== undefined);
    const localRateLimitRouteConfig = [
      weightedCluster?.localRateLimitPerRouteConfig,
      route?.localRateLimitPerRouteConfig,
      virtualHost?.localRateLimitPerRouteConfig,
      listener.localRateLimitPerRouteConfig,
    ].find((config) => config !== undefined);
    const rbacRouteConfig = [
      weightedCluster?.rbacPerRouteConfig,
      route?.rbacPerRouteConfig,
      virtualHost?.rbacPerRouteConfig,
      listener.rbacPerRouteConfig,
    ].find((config) => config !== undefined);
    const faultRouteConfig = [
      weightedCluster?.faultPerRouteConfig,
      route?.faultPerRouteConfig,
      virtualHost?.faultPerRouteConfig,
      listener.faultPerRouteConfig,
    ].find((config) => config !== undefined);
    const csrfRouteConfig = [
      weightedCluster?.csrfPerRouteConfig,
      route?.csrfPerRouteConfig,
      virtualHost?.csrfPerRouteConfig,
      listener.csrfPerRouteConfig,
    ].find((config) => config !== undefined);
    const jsonToMetadataRouteConfig = filterPreview?.jsonToMetadataPerRouteConfig ?? [
      weightedCluster?.jsonToMetadataPerRouteConfig,
      route?.jsonToMetadataPerRouteConfig,
      virtualHost?.jsonToMetadataPerRouteConfig,
      listener.jsonToMetadataPerRouteConfig,
    ].find((config): config is JsonToMetadataPerRouteConfig => config !== undefined);
    const mostSpecificRouteConfig = routeConfigScopes.find((config) => config !== undefined);
    let compressorRequest: {
      config: HttpCompressorConfig;
      enabled: boolean;
      acceptEncoding?: string;
      removeAcceptEncodingHeader: boolean;
      requestCompression?: GzipCompressorConfig;
    } | undefined;
    const requestBodyTransforms: HttpBodyTransform[] = [];
    let bufferedRequestBody: Buffer | undefined = filterPreview?.bufferedRequestBody;
    let bufferedRequestDecompressionMetrics: DecompressionByteTotals[] | undefined;
    let bufferFailure: Exclude<BufferRequestBodyResult, { kind: 'buffered' }> | undefined = filterPreview?.bufferFailure;
    let bufferFailureResponseFilterCount: number | undefined;
    let requestBodyDecompressionMetrics: DecompressionByteTotals[] = [];
  let grpcWebRequest: { textResponse: boolean } | undefined;
  let grpcWebFilter: HttpFilterConfig | undefined;
    let grpcHttp1Bridge: CorsRequestContext['grpcHttp1Bridge'];
    let dynamicMetadata = new Map<string, Record<string, unknown>>();
    const filterState = new Map<string, string>();
    let typedDynamicMetadata = new Map<string, Record<string, unknown>>();
    const requestMutationStages = new Map<HttpFilterConfig, HeaderMutationLayer[]>();
    const routeConfiguredFaultFilters = new WeakSet<object>();
    const runtimeLayers = this.config.runtimeLayers ?? [];
    const httpFilters = (configuredHttpFilters ?? []).map((configuredFilter): HttpFilterConfig => {
      const filter = resolveHttpFilterRuntime(configuredFilter, runtimeLayers);
      if (filter.kind === 'fault' && faultRouteConfig !== undefined) {
        const effectiveFilter = { ...filter, config: faultRouteConfig };
        routeConfiguredFaultFilters.add(effectiveFilter);
        return effectiveFilter;
      }
      if (filter.kind === 'compressor') {
        const config: HttpCompressorConfig = {
          ...filter.config,
          responseEnabled: compressorRouteConfig?.responseEnabled ?? filter.config.responseEnabled,
          ...(compressorRouteConfig?.gzip === undefined ? {} : { gzip: compressorRouteConfig.gzip }),
        };
        const enabled = filter.enabled
          && compressorRouteConfig?.disabled !== true;
        return { ...filter, enabled, config };
      }
      if (filter.kind === 'buffer') {
        return {
          ...filter,
          enabled: filter.enabled && bufferRouteConfig?.disabled !== true,
          config: {
            ...filter.config,
            maxRequestBytes: bufferRouteConfig?.maxRequestBytes ?? filter.config.maxRequestBytes,
          },
        };
      }
      if (filter.kind === 'local_rate_limit') {
        if (localRateLimitRouteConfig?.disabled === true) return { ...filter, enabled: false };
        if (localRateLimitRouteConfig?.config !== undefined) {
          return { ...filter, config: localRateLimitRouteConfig.config };
        }
        return filter;
      }
      if (filter.kind === 'rbac') {
        if (rbacRouteConfig?.disabled === true) return { ...filter, enabled: false };
        if (rbacRouteConfig?.config !== undefined) return { ...filter, config: rbacRouteConfig.config };
        return filter;
      }
      if (filter.kind === 'json_to_metadata') {
        if (jsonToMetadataRouteConfig?.disabled === true) return { ...filter, enabled: false };
        if (jsonToMetadataRouteConfig?.disabled === false) return { ...filter, config: jsonToMetadataRouteConfig.config };
        return filter;
      }
      if (filter.kind !== 'header_mutation') return filter;
      const enabled = filter.enabled && mostSpecificRouteConfig?.disabled !== true;
      if (!enabled) return { ...filter, enabled: false };
      const scopedConfigs = filter.mostSpecificHeaderMutationsWins
        ? [
          listener.headerMutationPerRouteConfig,
          virtualHost?.headerMutationPerRouteConfig,
          route?.headerMutationPerRouteConfig,
        ]
        : routeConfigScopes;
      const scopedMutations = scopedConfigs.flatMap((config) =>
        config?.disabled === false && config.mutations !== undefined ? [config.mutations] : []);
      const effectiveFilter: HttpFilterConfig = {
        ...filter,
        mutations: {
          ...filter.mutations,
          requestTrailerOperations: [
            ...(filter.mutations.requestTrailerOperations ?? []),
            ...scopedMutations.flatMap((mutations) => mutations.requestTrailerOperations ?? []),
          ],
          responseOperations: [
            ...(filter.mutations.responseOperations ?? []),
            ...scopedMutations.flatMap((mutations) => mutations.responseOperations ?? []),
          ],
          responseTrailerOperations: [
            ...(filter.mutations.responseTrailerOperations ?? []),
            ...scopedMutations.flatMap((mutations) => mutations.responseTrailerOperations ?? []),
          ],
        },
      };
      requestMutationStages.set(effectiveFilter, [filter.mutations, ...scopedMutations]);
      return effectiveFilter;
    });
    let passThroughHealthCheckFilter: Extract<HttpFilterConfig, { kind: 'health_check' }> | undefined;
    const decorateFilterContext = (
      context: CorsRequestContext,
      requestHeaders: IncomingHttpHeaders,
      responseFilterCount: number,
    ): CorsRequestContext => {
      context.httpFilters = configuredHttpFilters === undefined ? undefined : httpFilters;
      context.strictCheckHeaders = strictCheckHeaders;
      context.suppressEnvoyHeaders = suppressEnvoyHeaders;
      context.request = request;
      context.requestHeaders = requestHeaders;
      context.dynamicMetadata = dynamicMetadata;
      context.stringFilterState = filterState;
      context.typedDynamicMetadata = typedDynamicMetadata;
      context.routeMetadata = route?.metadata;
      context.virtualHostMetadata = virtualHost?.metadata;
      context.includeAttemptCountInResponse = virtualHost?.includeAttemptCountInResponse === true;
      context.listenerMetadata = listener.listenerMetadata;
      context.listenerFilterChainMetadata = listener.filterChainMetadata;
      context.routeName = route?.name;
      context.downstreamRemote = downstreamRemote;
      if (compressorRequest !== undefined) {
        context.compressorConfig = compressorRequest.config;
        context.compressorEnabled = compressorRequest.enabled;
        context.compressorRemoveAcceptEncodingHeader = compressorRequest.removeAcceptEncodingHeader;
        context.acceptEncoding = compressorRequest.acceptEncoding;
      }
      context.requestBodyTransforms = requestBodyTransforms;
      context.grpcWebRequest = grpcWebRequest;
      context.grpcWebFilter = grpcWebFilter;
      if (grpcHttp1Bridge !== undefined) context.grpcHttp1Bridge = grpcHttp1Bridge;
      if (bufferedRequestBody !== undefined) context.bufferedRequestBody = bufferedRequestBody;
      if (bufferedRequestDecompressionMetrics !== undefined) {
        context.bufferedRequestDecompressionMetrics = bufferedRequestDecompressionMetrics;
      }
      context.responseFilterCount = responseFilterCount;
      context.recordCounter = (name, amount) => this.incrementCounter(name, amount);
      context.recordHistogram = (name, durationMs) => this.recordHistogram(name, durationMs);
      return context;
    };
    for (let index = 0; index < httpFilters.length; index += 1) {
      const filter = httpFilters[index];
      if (bufferFailure !== undefined) break;
      if (filter.kind === 'csrf' && filter.enabled) {
        if (csrfRouteConfig?.disabled === true) continue;
        const config = csrfRouteConfig?.disabled === false ? csrfRouteConfig.config : filter.config;
        const filterEnabledFraction = config.filterEnabled.runtimeKey === undefined
          ? config.filterEnabled.fractionPerMillion
          : runtimeFractionPerMillion(
            runtimeLayers,
            config.filterEnabled.runtimeKey,
            config.filterEnabled.fractionPerMillion,
          );
        const filterEnabled = corsFractionIncludes(filterEnabledFraction);
        const shadowEnabledFraction = config.shadowEnabled === undefined
          ? 0
          : config.shadowEnabled.runtimeKey === undefined
            ? config.shadowEnabled.fractionPerMillion
            : runtimeFractionPerMillion(
              runtimeLayers,
              config.shadowEnabled.runtimeKey,
              config.shadowEnabled.fractionPerMillion,
            );
        const shadowEnabled = corsFractionIncludes(shadowEnabledFraction);
        if (!filterEnabled && !shadowEnabled) continue;
        const method = request.method ?? firstHeaderValue(effectiveHeaders, ':method') ?? '';
        if (!['POST', 'PUT', 'DELETE', 'PATCH'].includes(method)) continue;

        const sourceOrigin = csrfSourceOrigin(effectiveHeaders);
        const statsPrefix = `${listener.statPrefix}.csrf.`;
        let originValid = false;
        if (sourceOrigin === '') {
          this.incrementCounter(`${statsPrefix}missing_source_origin`);
        } else {
          originValid = csrfOriginIsValid(config, sourceOrigin, csrfTargetOrigin(request, effectiveHeaders));
          this.incrementCounter(`${statsPrefix}request_${originValid ? 'valid' : 'invalid'}`);
        }
        if (originValid || (!filterEnabled && shadowEnabled)) continue;

        const context = corsResult.context ?? { originAllowed: false, policies: [] };
        context.responseFilterCount = index + 1;
        corsResult.context = context;
        corsResult.csrfDenied = true;
        break;
      } else if (filter.kind === 'cdn_loop' && filter.enabled) {
        const currentValue = effectiveHeaders['cdn-loop'];
        const currentHeader = Array.isArray(currentValue)
          ? currentValue.map((value) => String(value)).join(',')
          : typeof currentValue === 'string' ? currentValue : undefined;
        if (currentHeader !== undefined) {
          const occurrences = countCdnLoopOccurrences(currentHeader, filter.config.cdnId);
          if (occurrences === undefined || occurrences > filter.config.maxAllowedOccurrences) {
            const context = corsResult.context ?? { originAllowed: false, policies: [] };
            context.responseFilterCount = index + 1;
            corsResult.context = context;
            corsResult.cdnLoopReply = {
              status: occurrences === undefined ? 400 : 502,
              body: Buffer.from(occurrences === undefined
                ? 'Invalid CDN-Loop header in request.'
                : 'The server has detected a loop between CDNs.'),
            };
            break;
          }
        }
        effectiveHeaders['cdn-loop'] = currentHeader === undefined
          ? filter.config.cdnId
          : `${currentHeader},${filter.config.cdnId}`;
      } else if (filter.kind === 'fault' && filter.enabled) {
        const config = filter.config;
        if (config.upstreamCluster !== undefined && config.upstreamCluster !== faultRouteClusterName) continue;
        if (config.downstreamNodes.length > 0
          && !config.downstreamNodes.includes(firstHeaderValue(effectiveHeaders, 'x-envoy-downstream-service-node') ?? '')) continue;
        const faultPath = firstHeaderValue(effectiveHeaders, ':path') ?? request.url ?? '';
        if (!headerMatches(
          request,
          effectiveHeaders,
          config.headers,
          request.method ?? firstHeaderValue(effectiveHeaders, ':method') ?? '',
          authorityHeader(effectiveHeaders) || authorityHeader(request.headers),
          faultPath,
          true,
        )) continue;

        const routeConfigured = routeConfiguredFaultFilters.has(filter);
        const downstreamCluster = firstHeaderValue(effectiveHeaders, 'x-envoy-downstream-service-cluster');
        const percentageMatches = (headerName: string, percentage: HttpFaultFraction, runtimeKey: string): boolean => {
          const headerPercentage = faultPercentageWithHeader(effectiveHeaders, headerName, percentage);
          let effectivePercentage = headerPercentage;
          if (routeConfigured) return corsFractionIncludes(effectivePercentage);
          let scopedRuntimeKey: string | undefined;
          if (downstreamCluster !== undefined && downstreamCluster !== '') {
            scopedRuntimeKey = headerName === 'x-envoy-fault-delay-request-percentage'
              ? `fault.http.${downstreamCluster}.delay.fixed_delay_percent`
              : headerName === 'x-envoy-fault-abort-request-percentage'
                ? `fault.http.${downstreamCluster}.abort.abort_percent`
                : undefined;
          }
          effectivePercentage = scopedRuntimeKey === undefined
            ? runtimeFractionPerMillion(runtimeLayers, runtimeKey, headerPercentage)
            : runtimeFractionPerMillion(runtimeLayers, scopedRuntimeKey, headerPercentage);
          return corsFractionIncludes(effectivePercentage);
        };
        const context = corsResult.context ?? { originAllowed: false, policies: [] };
        let faultActive = false;
        let responseRateLimitActive = false;
        const acquireFault = (): boolean => {
          if (faultActive) return true;
          const release = this.tryAcquireHttpFault(listener, config, !routeConfigured);
          if (release === undefined) return false;
          faultActive = true;
          context.releaseFault = release;
          return true;
        };

        const rateLimit = config.responseRateLimit;
        if (rateLimit !== undefined && percentageMatches(
          'x-envoy-fault-throughput-response-percentage',
          rateLimit.percentage,
          config.responseRateLimitPercentRuntime,
        )) {
          const rateKbps = rateLimit.kind === 'fixed'
            ? rateLimit.rateKbps
            : faultHeaderInteger(effectiveHeaders, 'x-envoy-fault-throughput-response');
          if (rateKbps !== undefined && rateKbps > 0 && acquireFault()) {
            context.faultResponseRateLimits ??= new Map();
            context.faultResponseRateLimits.set(filter, rateKbps);
            responseRateLimitActive = true;
            this.recordHttpFaultEvent(listener, config, effectiveHeaders, 'response_rl_injected');
          }
        }

        let delayInjected = false;
        if (config.delay !== undefined && percentageMatches(
          'x-envoy-fault-delay-request-percentage',
          config.delay.percentage,
          config.delayPercentRuntime,
        )) {
          let delayMs = config.delay.kind === 'fixed'
            ? config.delay.durationMs
            : faultHeaderInteger(effectiveHeaders, 'x-envoy-fault-delay-request');
          if (delayMs !== undefined && !routeConfigured) {
            delayMs = runtimeInteger(runtimeLayers, config.delayDurationRuntime, delayMs);
            if (downstreamCluster !== undefined && downstreamCluster !== '') {
              delayMs = runtimeInteger(runtimeLayers, `fault.http.${downstreamCluster}.delay.fixed_duration_ms`, delayMs);
            }
          }
          if (delayMs !== undefined && delayMs > 0 && acquireFault()) {
            delayInjected = true;
            this.recordHttpFaultEvent(listener, config, effectiveHeaders, 'delays_injected');
            this.recordHttpFaultMetadata(config, dynamicMetadata);
            const completed = await waitForHttpFaultDelay(request, delayMs);
            if (!completed) {
              context.releaseFault?.();
              context.releaseFault = undefined;
              corsResult.context = context;
              corsResult.faultCancelled = true;
              break;
            }
          }
        }

        let abortReply: HttpFaultReply | undefined;
        if (config.abort !== undefined && percentageMatches(
          'x-envoy-fault-abort-request-percentage',
          config.abort.percentage,
          config.abortPercentRuntime,
        )) {
          const abort = config.abort;
          const runtimeHttpStatus = (status: number): number => {
            if (routeConfigured) return status;
            let effectiveStatus = runtimeInteger(runtimeLayers, config.abortHttpStatusRuntime, status);
            if (downstreamCluster !== undefined && downstreamCluster !== '') {
              effectiveStatus = runtimeInteger(runtimeLayers, `fault.http.${downstreamCluster}.abort.http_status`, effectiveStatus);
            }
            return Math.max(200, Math.min(599, effectiveStatus));
          };
          const runtimeGrpcStatus = (status: number): number => {
            if (routeConfigured) return status;
            let effectiveStatus = runtimeInteger(runtimeLayers, config.abortGrpcStatusRuntime, status);
            if (downstreamCluster !== undefined && downstreamCluster !== '') {
              effectiveStatus = runtimeInteger(runtimeLayers, `fault.http.${downstreamCluster}.abort.grpc_status`, effectiveStatus);
            }
            return Math.max(0, Math.min(16, effectiveStatus));
          };
          if (abort.kind === 'http') {
            abortReply = {
              status: runtimeHttpStatus(abort.status),
              body: Buffer.from(abort.responseBody ?? 'fault filter abort'),
            };
          } else if (abort.kind === 'grpc') {
            abortReply = {
              status: 200,
              grpcStatus: runtimeGrpcStatus(abort.status),
              body: Buffer.from(abort.responseBody ?? 'fault filter abort'),
            };
          } else {
            const httpStatus = faultHeaderInteger(effectiveHeaders, 'x-envoy-fault-abort-request');
            const grpcStatus = faultHeaderInteger(effectiveHeaders, 'x-envoy-fault-abort-grpc-request');
            if (httpStatus !== undefined && httpStatus >= 200 && httpStatus < 600) {
              abortReply = { status: runtimeHttpStatus(httpStatus), body: Buffer.from(abort.responseBody ?? 'fault filter abort') };
            } else if (grpcStatus !== undefined && grpcStatus <= 16) {
              abortReply = {
                status: 200,
                grpcStatus: runtimeGrpcStatus(grpcStatus),
                body: Buffer.from(abort.responseBody ?? 'fault filter abort'),
              };
            }
          }
          if (abortReply !== undefined && acquireFault()) {
            this.recordHttpFaultEvent(listener, config, effectiveHeaders, 'aborts_injected');
            this.recordHttpFaultMetadata(config, dynamicMetadata);
            context.responseFilterCount = index + 1;
            corsResult.context = context;
            corsResult.faultReply = abortReply;
            break;
          }
        }

        if (delayInjected && rateLimit === undefined) {
          context.releaseFault?.();
          context.releaseFault = undefined;
        }
        if (responseRateLimitActive) context.responseFilterCount = index + 1;
        if (faultActive) corsResult.context = context;
      } else if (filter.kind === 'credential_injector' && filter.enabled) {
        const result = injectGenericCredential(
          effectiveHeaders,
          filter.config,
          this.genericCredentialValues.get(filter.config.credential.secret.name),
        );
        effectiveHeaders = result.headers;
        if (result.denied) {
          corsResult.credentialDenied = true;
          break;
        }
      } else if (filter.kind === 'body_size_limit' && filter.enabled) {
        if (bodySizeLimitRouteConfig?.disabled === true || filter.config.maxRequestBytes === '0') continue;
        const maxRequestBytes = filter.config.maxRequestBytes;
        if (requestContentLengthExceedsLimit(firstHeaderValue(effectiveHeaders, 'content-length'), maxRequestBytes)) {
          bufferFailure = { kind: 'too_large', source: 'body_size_limit', message: 'content length too large' };
          bufferFailureResponseFilterCount = index + 1;
          break;
        }
        if (bufferedRequestBody !== undefined && BigInt(bufferedRequestBody.length) > BigInt(maxRequestBytes)) {
          bufferFailure = { kind: 'too_large', source: 'body_size_limit', message: 'request too long' };
          bufferFailureResponseFilterCount = index + 1;
          break;
        }
        requestBodyTransforms.push({ kind: 'body_size_limit', maxRequestBytes });
      } else if (filter.kind === 'buffer' && filter.enabled) {
        const result = bufferedRequestBody === undefined
          ? await bufferRequestBody(
            request,
            requestBodyTransforms,
            filter.config.maxRequestBytes,
            (metrics) => { requestBodyDecompressionMetrics = metrics; },
          )
          : await bufferExistingRequestBody(
            bufferedRequestBody,
            requestBodyTransforms,
            filter.config.maxRequestBytes,
            (metrics) => { requestBodyDecompressionMetrics = metrics; },
          );
        if (result.kind !== 'buffered') {
          bufferFailure = result;
          bufferFailureResponseFilterCount = index + 1;
          break;
        }
        bufferedRequestBody = result.body;
        const decompressionMetrics = [
          ...(bufferedRequestDecompressionMetrics ?? []),
          ...requestBodyDecompressionMetrics,
        ];
        bufferedRequestDecompressionMetrics = decompressionMetrics.length === 0 ? undefined : decompressionMetrics;
        requestBodyDecompressionMetrics = [];
        requestBodyTransforms.length = 0;
        if (firstHeaderValue(effectiveHeaders, 'content-length') === undefined
          && runtimeBoolean(runtimeLayers, 'envoy.reloadable_features.buffer_filter_populate_content_length', true)) {
          effectiveHeaders['content-length'] = String(bufferedRequestBody.length);
        }
      } else if (filter.kind === 'compressor' && filter.enabled) {
        const acceptEncoding = filter.config.responseEnabled
          ? firstHeaderValue(effectiveHeaders, 'accept-encoding')
          : undefined;
        const removeAcceptEncodingHeader = filter.config.responseEnabled && (compressorRouteConfig?.removeAcceptEncodingHeader
          ?? filter.config.removeAcceptEncodingHeader);
        const requestCompression = filter.config.requestEnabled
          && requestCompressionEligible(request, effectiveHeaders, filter.config)
          ? filter.config.gzip
          : undefined;
        compressorRequest = {
          config: filter.config,
          enabled: true,
          ...(acceptEncoding === undefined ? {} : { acceptEncoding }),
          removeAcceptEncodingHeader,
          ...(requestCompression === undefined ? {} : { requestCompression }),
        };
        if (requestCompression !== undefined) {
          effectiveHeaders['content-encoding'] = 'gzip';
          delete effectiveHeaders['content-length'];
          requestBodyTransforms.push({ kind: 'compress', config: requestCompression });
        }
        if (removeAcceptEncodingHeader) delete effectiveHeaders['accept-encoding'];
      } else if (filter.kind === 'decompressor' && filter.enabled) {
        const config = filter.config;
        const hasRequestBody = requestHasBody(request, headers);
        const shouldDecompress = requestDecompressionEligible(request, headers, effectiveHeaders, config);
        if (hasRequestBody) {
          const counter = shouldDecompress ? 'decompressed' : 'not_decompressed';
          this.incrementCounter(`${gzipDecompressorStatsPrefix(listener, 'request')}${counter}`);
        }
        if (config.responseEnabled && config.advertiseAcceptEncoding) {
          effectiveHeaders['accept-encoding'] = addEncodingToAcceptEncoding(
            firstHeaderValue(effectiveHeaders, 'accept-encoding'),
            'gzip',
          );
        }
        if (shouldDecompress) {
          removeFirstContentEncoding(effectiveHeaders);
          delete effectiveHeaders['content-length'];
          requestBodyTransforms.push({
            kind: 'decompress',
            config: config.gzip,
            statsPrefix: gzipDecompressorStatsPrefix(listener, 'request'),
          });
        }
      } else if (filter.kind === 'grpc_web' && filter.enabled
        && firstHeaderValue(effectiveHeaders, ':path') !== undefined) {
        const contentType = firstHeaderValue(effectiveHeaders, 'content-type');
        if (contentType !== undefined && grpcWebRequestContentTypes.has(contentType)) {
          const textRequest = contentType === 'application/grpc-web-text'
            || contentType === 'application/grpc-web-text+proto';
          const accept = firstHeaderValue(effectiveHeaders, 'accept');
          grpcWebRequest = {
            textResponse: accept === 'application/grpc-web-text' || accept === 'application/grpc-web-text+proto',
          };
          grpcWebFilter = filter;
          delete effectiveHeaders['content-length'];
          effectiveHeaders['content-type'] = 'application/grpc';
          effectiveHeaders.te = 'trailers';
          if ((firstHeaderValue(effectiveHeaders, 'grpc-accept-encoding') ?? '') === '') {
            effectiveHeaders['grpc-accept-encoding'] = 'identity';
          }
          if (textRequest) requestBodyTransforms.push({ kind: 'grpc_web_text_decode' });
        }
      } else if (filter.kind === 'grpc_http1_bridge' && filter.enabled) {
        const requestPath = firstHeaderValue(effectiveHeaders, ':path');
        const upgradedProtobuf = filter.config.upgradeProtobufToGrpc
          && requestPath !== undefined
          && firstHeaderValue(effectiveHeaders, 'content-type') === 'application/x-protobuf';
        const hasRequestBody = upgradedProtobuf && requestHasBody(request, effectiveHeaders);
        if (upgradedProtobuf) {
          effectiveHeaders['content-type'] = 'application/grpc';
          delete effectiveHeaders['content-length'];
        }
        if (!isHttp2Request(request) && requestPath !== undefined && isGrpcRequest(effectiveHeaders)) {
          if (filter.config.ignoreQueryParameters) {
            const pathWithoutQuery = requestTargetParts(requestPath).path;
            effectiveHeaders[':path'] = pathWithoutQuery;
            request.url = pathWithoutQuery;
          }
          grpcHttp1Bridge = {
            filter,
            frameResponse: upgradedProtobuf,
            maxBufferBytes: listener.perConnectionBufferLimitBytes ?? 1_048_576,
          };
          if (hasRequestBody) {
            requestBodyTransforms.push({
              kind: 'grpc_frame_encode',
              maxBytes: listener.perConnectionBufferLimitBytes ?? 1_048_576,
            });
          }
        }
      } else if (filter.kind === 'grpc_stats' && filter.enabled) {
        const context = corsResult.context ?? { originAllowed: false, policies: [] };
        context.grpcStatsFilterSnapshots ??= [];
        context.grpcStatsFilterSnapshots.push({
          config: filter.config,
          ...(firstHeaderValue(effectiveHeaders, ':path') === undefined
            ? {}
            : { path: firstHeaderValue(effectiveHeaders, ':path') }),
          ...(firstHeaderValue(effectiveHeaders, 'content-type') === undefined
            ? {}
            : { contentType: firstHeaderValue(effectiveHeaders, 'content-type') }),
          hasConnectProtocolVersion: firstHeaderValue(effectiveHeaders, 'connect-protocol-version') !== undefined,
        });
        corsResult.context = context;
      } else if (filter.kind === 'header_to_metadata' && filter.enabled) {
        const result = applyHeaderToMetadataRules(
          effectiveHeaders,
          dynamicMetadata,
          filter.config,
          'request',
          (name, amount) => this.incrementCounter(name, amount),
        );
        effectiveHeaders = result.headers;
        dynamicMetadata = result.dynamicMetadata;
      } else if (filter.kind === 'json_to_metadata' && filter.enabled && filter.config.requestRules !== undefined) {
        if (bufferedRequestBody !== undefined && requestBodyTransforms.length > 0) {
          try {
            bufferedRequestBody = transformBodySync(
              bufferedRequestBody,
              requestBodyTransforms,
              (metrics) => { requestBodyDecompressionMetrics = metrics; },
            );
            const decompressionMetrics = [
              ...(bufferedRequestDecompressionMetrics ?? []),
              ...requestBodyDecompressionMetrics,
            ];
            bufferedRequestDecompressionMetrics = decompressionMetrics.length === 0 ? undefined : decompressionMetrics;
            requestBodyDecompressionMetrics = [];
            requestBodyTransforms.length = 0;
          } catch (error) {
            bufferFailure = error instanceof HttpRequestBodyTooLargeError
              ? { kind: 'too_large' }
              : { kind: 'transform_error', error: error instanceof Error ? error : new Error(String(error)) };
            bufferFailureResponseFilterCount = index + 1;
            break;
          }
        }
        const result = applyJsonToMetadataRules(
          effectiveHeaders,
          bufferedRequestBody,
          dynamicMetadata,
          filter.config.requestRules,
          'request',
          listener.statPrefix,
          (name, amount) => this.incrementCounter(name, amount),
        );
        dynamicMetadata = result.dynamicMetadata;
      } else if (filter.kind === 'set_metadata' && filter.enabled) {
        const recordOverwriteDenied = () => this.incrementCounter(
          `http.${listener.statPrefix}.set_metadata.overwrite_denied`,
        );
        dynamicMetadata = applySetMetadata(filter.config, dynamicMetadata, recordOverwriteDenied);
        typedDynamicMetadata = applySetTypedMetadata(filter.config, typedDynamicMetadata, recordOverwriteDenied);
      } else if (filter.kind === 'set_filter_state' && filter.enabled) {
        applySetFilterStateValues(filter.config.values, filterState, {
          request,
          requestHeaders: effectiveHeaders,
          dynamicMetadata,
          routeMetadata: route?.metadata,
          virtualHostMetadata: virtualHost?.metadata,
          listenerMetadata: listener.listenerMetadata,
          listenerFilterChainMetadata: listener.filterChainMetadata,
          clusterMetadata: routeClusterMetadata,
          downstreamRemote,
          routeName: route?.name,
        });
      } else if (filter.kind === 'ip_tagging' && filter.enabled) {
        const fraction = runtimeFractionPerMillion(runtimeLayers, 'ip_tagging.http_filter_enabled', 1_000_000);
        const runtimeEnabled = filterPreview?.ipTaggingRuntimeEnabled.get(filter)
          ?? randomInt(1_000_000) < fraction;
        const result = applyIpTagging(
          filter.config,
          effectiveHeaders,
          downstreamRemote.address,
          firstHeaderValue(effectiveHeaders, 'x-envoy-internal')?.trim().toLowerCase() === 'true',
          runtimeEnabled,
          listener.statPrefix,
          (name, amount) => this.incrementCounter(name, amount),
        );
        effectiveHeaders = result.headers;
      } else if (filter.kind === 'rbac' && filter.enabled) {
        const socket = requestSocket(request);
        const tlsSocket = socket instanceof TLSSocket ? socket : undefined;
        const peerCertificate = tlsSocket?.getPeerCertificate(true);
        let authenticatedPrincipalNames: string[] = [];
        let uriSubjectAltNames: string[] = [];
        let dnsSubjectAltNames: string[] = [];
        let certificateSubject: string | undefined;
        if (peerCertificate?.raw !== undefined && peerCertificate.raw.length > 0) {
          try {
            const certificate = new X509Certificate(peerCertificate.raw);
            const subjectAltNames = certificateSubjectAltNames(peerCertificate.raw);
            uriSubjectAltNames = subjectAltNames.filter((san) => san.type === 'URI').map((san) => san.value);
            dnsSubjectAltNames = subjectAltNames.filter((san) => san.type === 'DNS').map((san) => san.value);
            certificateSubject = certificate.subject === '' ? undefined : certificate.subject;
            authenticatedPrincipalNames = uriSubjectAltNames.length > 0
              ? uriSubjectAltNames
              : dnsSubjectAltNames.length > 0
                ? dnsSubjectAltNames
                : certificateSubject === undefined ? [] : [certificateSubject];
          } catch {
            authenticatedPrincipalNames = [];
          }
        }
        const path = firstHeaderValue(effectiveHeaders, ':path') ?? request.url ?? '';
        const headerInputValue = (name: string): string | undefined => {
          if (name === ':method') return request.method ?? firstHeaderValue(effectiveHeaders, ':method');
          if (name === ':authority') return authorityHeader(effectiveHeaders) || authorityHeader(request.headers) || undefined;
          if (name === ':path') return path;
          if (name === ':scheme') return firstHeaderValue(effectiveHeaders, ':scheme') ?? requestScheme(request, effectiveHeaders);
          const value = effectiveHeaders[name];
          if (Array.isArray(value)) return value.join(',');
          return typeof value === 'string' ? value : undefined;
        };
        const destinationPort = socket.localPort;
        const destinationAddress = socket.localAddress;
        const directRemoteAddress = socket.remoteAddress;
        const rbacResult = applyHttpRbac(filter.config, {
          headerMatches: (matcher) => headerMatches(
            request,
            effectiveHeaders,
            [matcher],
            request.method ?? firstHeaderValue(effectiveHeaders, ':method') ?? '',
            authorityHeader(effectiveHeaders) || authorityHeader(request.headers),
            path,
            true,
          ),
          path,
          ...(destinationAddress === undefined ? {} : { destinationAddress }),
          ...(destinationPort === undefined ? {} : { destinationPort }),
          ...(socket.remotePort === undefined ? {} : { sourcePort: socket.remotePort }),
          ...(directRemoteAddress === undefined ? {} : {
            sourceAddress: directRemoteAddress,
            directRemoteAddress,
          }),
          ...(downstreamRemote.address === undefined ? {} : { remoteAddress: downstreamRemote.address }),
          ...(typeof tlsSocket?.servername === 'string' ? { requestedServerName: tlsSocket.servername } : {}),
          tlsConnection: tlsSocket !== undefined,
          requestHeaderValue: headerInputValue,
          uriSubjectAltNames,
          dnsSubjectAltNames,
          ...(certificateSubject === undefined ? {} : { certificateSubject }),
          authenticatedPrincipalNames,
          dynamicMetadata,
          ...(route?.metadata === undefined ? {} : { routeMetadata: route.metadata }),
        }, dynamicMetadata, listener.statPrefix, (name, amount) => this.incrementCounter(name, amount));
        if (!rbacResult.allowed) {
          const formatterRequestHeaders = { ...effectiveHeaders };
          corsResult.context = decorateFilterContext(
            corsResult.context ?? { originAllowed: false, policies: [] },
            formatterRequestHeaders,
            index + 1,
          );
          corsResult.rbacDenied = true;
          break;
        }
      } else if (filter.kind === 'header_mutation' && filter.enabled) {
        for (const stage of requestMutationStages.get(filter) ?? [filter.mutations]) {
          effectiveHeaders = applyHeaderMutations(effectiveHeaders, [stage], 'request', {
            request,
            requestHeaders: effectiveHeaders,
            dynamicMetadata,
            routeMetadata: route?.metadata,
            virtualHostMetadata: virtualHost?.metadata,
            listenerMetadata: listener.listenerMetadata,
            listenerFilterChainMetadata: listener.filterChainMetadata,
            routeName: route?.name,
            downstreamRemote,
            target: 'request_headers',
          });
          const requestPath = firstHeaderValue(effectiveHeaders, ':path');
          if (requestPath !== undefined) {
            request.url = requestPath;
            const updatedRequestPath = applyQueryParameterMutations(
              requestPath,
              stage.queryParameterMutations,
              effectiveHeaders,
              request,
              route?.name,
              downstreamRemote,
              dynamicMetadata,
              {
                routeMetadata: route?.metadata,
                virtualHostMetadata: virtualHost?.metadata,
                listenerMetadata: listener.listenerMetadata,
                listenerFilterChainMetadata: listener.filterChainMetadata,
              },
            );
            effectiveHeaders[':path'] = updatedRequestPath;
            request.url = updatedRequestPath;
          }
        }
      } else if (filter.kind === 'local_rate_limit' && filter.enabled) {
        const config = filter.config;
        const enabledFraction = config.filterEnabled.runtimeKey === undefined
          ? config.filterEnabled.fractionPerMillion
          : runtimeFractionPerMillion(
            runtimeLayers,
            config.filterEnabled.runtimeKey,
            config.filterEnabled.fractionPerMillion,
          );
        if (!corsFractionIncludes(enabledFraction)) continue;
        const statsPrefix = `http.${listener.statPrefix}.${config.statPrefix}.http_local_rate_limit.`;
        this.incrementCounter(`${statsPrefix}enabled`);
        const requestDescriptors = populateLocalRateLimitRequestDescriptors(
          config,
          request,
          effectiveHeaders,
          route,
          virtualHost,
          weightedCluster,
          downstreamRemote,
          dynamicMetadata,
          {
            routeMetadata: route?.metadata,
            virtualHostMetadata: virtualHost?.metadata,
            listenerMetadata: listener.listenerMetadata,
            listenerFilterChainMetadata: listener.filterChainMetadata,
            clusterMetadata: routeClusterMetadata,
          },
          this.config.clusterName ?? '',
        );
        const decision = this.consumeLocalRateLimitToken(config, request, requestDescriptors);
        if (config.enableXRateLimitHeaders && decision.bucketContext !== undefined) {
          const context = corsResult.context ?? { originAllowed: false, policies: [] };
          context.localRateLimitBucketContexts ??= new Map();
          context.localRateLimitBucketContexts.set(filter, decision.bucketContext);
          corsResult.context = context;
        }
        if (decision.allowed && !decision.shadowMode) {
          this.incrementCounter(`${statsPrefix}ok`);
          continue;
        }
        this.incrementCounter(`${statsPrefix}rate_limited`);
        if (decision.shadowMode) {
          this.incrementCounter(`${statsPrefix}shadow_mode`);
          continue;
        }
        const enforcedFraction = config.filterEnforced.runtimeKey === undefined
          ? config.filterEnforced.fractionPerMillion
          : runtimeFractionPerMillion(
            runtimeLayers,
            config.filterEnforced.runtimeKey,
            config.filterEnforced.fractionPerMillion,
          );
        if (!corsFractionIncludes(enforcedFraction)) {
          if (config.requestHeadersToAddWhenNotEnforced.length > 0) {
            effectiveHeaders = applyHeaderMutations(effectiveHeaders, [{
              requestAdditions: config.requestHeadersToAddWhenNotEnforced,
              requestRemovals: [],
              responseAdditions: [],
              responseRemovals: [],
            }], 'request', {
              request,
              requestHeaders: effectiveHeaders,
              routeName: route?.name,
              downstreamRemote,
              target: 'request_headers',
            });
          }
          continue;
        }
        this.incrementCounter(`${statsPrefix}enforced`);
        const context = corsResult.context ?? { originAllowed: false, policies: [] };
        context.localRateLimitResponseFilter = filter;
        if (decision.bucketContext !== undefined) {
          context.localRateLimitRetryAfterSeconds = decision.retryAfterSeconds;
        }
        context.responseFilterCount = index + 1;
        corsResult.context = context;
        corsResult.localRateLimitReply = {
          status: config.status,
          body: Buffer.from('local_rate_limited'),
        };
        break;
      } else if (filter.kind === 'health_check' && filter.enabled && upgradeType !== undefined
        && this.healthCheckFilterMatches(listener, filter, request, effectiveHeaders, false, httpFilters)) {
        const immediateReply = this.immediateHealthCheckFilterReply(filter);
        if (immediateReply !== undefined) {
          const formatterRequestHeaders = { ...effectiveHeaders };
          const responseRequestHeaders = { ...effectiveHeaders };
          delete responseRequestHeaders[':path'];
          const context = corsResult.context
            ?? this.healthCheckResponseContext(
              { ...listener, httpFilters },
              request,
              formatterRequestHeaders,
              filter,
              immediateReply.options.degraded,
              index + 1,
              httpFilters,
            )
            ?? { originAllowed: false, policies: [] };
          decorateFilterContext(context, formatterRequestHeaders, index + 1);
          context.healthCheckRequest = true;
          context.healthCheckClusterName = this.config.clusterName ?? '';
          context.healthCheckDegraded = immediateReply.options.degraded;
          return { headers: responseRequestHeaders, context, healthCheckReply: immediateReply };
        }
        passThroughHealthCheckFilter ??= filter;
      } else if (filter.kind === 'cors' && filter.enabled && canUseCors) {
        const previousContext = corsResult.context;
        const corsRequestResult = decodeCorsRequest(
          listener,
          virtualHost!,
          route!,
          weightedCluster,
          this.config.runtimeLayers,
          request,
          effectiveHeaders,
          (allowed) => this.recordCorsOrigin(listener, allowed),
        );
        corsResult = {
          ...corsResult,
          ...corsRequestResult,
          context: previousContext === undefined
            ? corsRequestResult.context
            : corsRequestResult.context === undefined
              ? previousContext
              : { ...previousContext, ...corsRequestResult.context },
        };
        if (corsResult.context !== undefined) corsResult.context.responseFilterCount = index + 1;
        if (corsResult.preflightResponseHeaders !== undefined) break;
      }
    }
    const formatterRequestHeaders = { ...effectiveHeaders };
    delete effectiveHeaders[':path'];
    if (configuredHttpFilters === undefined && canUseCors) {
      corsResult = decodeCorsRequest(
        listener,
        virtualHost!,
        route!,
        weightedCluster,
        this.config.runtimeLayers,
        request,
        effectiveHeaders,
        (allowed) => this.recordCorsOrigin(listener, allowed),
      );
    }
    const responseFilterCount = bufferFailureResponseFilterCount
      ?? corsResult.context?.responseFilterCount
      ?? httpFilters.length;
    const context = decorateFilterContext(
      corsResult.context ?? { originAllowed: false, policies: [] },
      formatterRequestHeaders,
      responseFilterCount,
    );
    if (passThroughHealthCheckFilter !== undefined) {
      context.healthCheckRequest = true;
      context.healthCheckClusterName = this.config.clusterName ?? '';
      context.healthCheckDegraded = false;
      if (passThroughHealthCheckFilter.config.cacheTimeMs > 0) {
        context.recordHealthCheckResponse = (status, responseHeaders) => {
          const cachedResponse = this.currentHealthCheckResponseCache(passThroughHealthCheckFilter!);
          cachedResponse.status = status;
          cachedResponse.degraded = firstHeaderValue(responseHeaders, 'x-envoy-degraded') !== undefined;
          cachedResponse.useCachedResponse = true;
        };
      }
    }
    corsResult.context = context;
    return {
      headers: effectiveHeaders,
      ...corsResult,
      ...(bufferFailure === undefined ? {} : { bufferFailure }),
    };
  }

  private async prepareUpstreamTls(runtimes = this.clusters): Promise<void> {
    for (const runtime of runtimes.values()) {
      if (runtime.config.upstreamTls === undefined || runtime.tlsOptions !== undefined) continue;
      const tlsOptions = await upstreamTlsOptions(runtime.config.upstreamTls, this.tlsSecrets);
      if (tlsOptions === undefined) continue;
      runtime.tlsOptions = tlsOptions;
      if (runtime.config.upstreamProtocol === 'HTTP1') {
        runtime.httpsAgents = {
          DEFAULT: this.createRuntimeHttp1Agent(runtime, 'DEFAULT', runtime.tlsOptions) as HttpsAgent,
          HIGH: this.createRuntimeHttp1Agent(runtime, 'HIGH', runtime.tlsOptions) as HttpsAgent,
        };
      }
    }
  }

  private async applyTlsSecretSnapshot(nextSecrets: ReadonlyMap<string, EnvoySecretConfig>): Promise<void> {
    const genericCredentialValues = await loadCredentialSecretValues(this.config.listeners, nextSecrets);
    const upstreamUpdates: Array<{ runtime: ClusterRuntime; options: ConnectionOptions | undefined }> = [];
    for (const runtime of this.clusters.values()) {
      if (runtime.config.upstreamTls === undefined) continue;
      const options = await upstreamTlsOptions(runtime.config.upstreamTls, nextSecrets);
      if (options !== undefined) createSecureContext(options);
      upstreamUpdates.push({ runtime, options });
    }

    const downstreamUpdates: Array<{
      listener: RunningListener;
      chain: ProxyFilterChain;
      servers: TlsServer[];
      certificateOptions: TlsOptions[];
      certificateMetadata: DownstreamTlsCertificateMetadata[];
      sessionTicketKeys?: Buffer[];
    }> = [];
    for (const listener of this.listeners) {
      for (const [chain, servers] of listener.tlsServers) {
        if (chain.tls === undefined) continue;
        const downstream = await downstreamTlsOptions(chain.tls, nextSecrets);
        for (const options of downstream.certificateOptions) createSecureContext(options);
        downstreamUpdates.push({
          listener,
          chain,
          servers,
          certificateOptions: downstream.certificateOptions,
          certificateMetadata: downstream.certificateMetadata,
          ...(downstream.sessionTicketKeys === undefined ? {} : { sessionTicketKeys: downstream.sessionTicketKeys }),
        });
      }
    }

    this.tlsSecrets.clear();
    for (const [name, secret] of nextSecrets) this.tlsSecrets.set(name, secret);
    this.genericCredentialValues.clear();
    for (const [name, value] of genericCredentialValues) this.genericCredentialValues.set(name, value);
    for (const { runtime, options } of upstreamUpdates) {
      this.stopOrcaOobReportingForRuntime(runtime);
      runtime.httpsAgents?.DEFAULT.destroy();
      runtime.httpsAgents?.HIGH.destroy();
      runtime.httpsAgents = undefined;
      for (const sessions of runtime.http2Sessions.values()) {
        for (const entry of sessions) entry.session.destroy();
      }
      runtime.http2Sessions.clear();
      for (const priority of ['DEFAULT', 'HIGH'] as const) {
        for (const pending of runtime.http2PendingRequests[priority]) pending.request.destroy();
        runtime.http2PendingRequests[priority] = [];
      }
      runtime.tlsOptions = options;
      if (runtime.config.upstreamProtocol === 'HTTP1' && options !== undefined) {
        runtime.httpsAgents = {
          DEFAULT: this.createRuntimeHttp1Agent(runtime, 'DEFAULT', options) as HttpsAgent,
          HIGH: this.createRuntimeHttp1Agent(runtime, 'HIGH', options) as HttpsAgent,
        };
      }
    }
    for (const { listener, chain, servers, certificateOptions, certificateMetadata, sessionTicketKeys } of downstreamUpdates) {
      for (const [index, server] of servers.entries()) {
        server.setSecureContext(certificateOptions[index] ?? certificateOptions[0]!);
        installDownstreamSessionTicketKeys(server, sessionTicketKeys);
      }
      listener.tlsCertificateMetadata.set(chain, certificateMetadata);
    }
    if (this.started && !this.starting) {
      this.syncActiveHealthChecks();
      this.syncOrcaOobReporting();
    }
  }

  private currentHttpListener(listener: HttpListener): HttpListener {
    const configured = this.config.listeners.find((candidate) => candidate.name === listener.name);
    if (configured?.mode !== 'http') return listener;
    const match = (listener as ProxyFilterChain).filterChainMatch;
    const chain = listenerFilterChains(configured).find((candidate) => candidate.mode === 'http'
      && isDeepStrictEqual(candidate.filterChainMatch, match));
    return chain?.mode === 'http' ? chain : listener;
  }

  private upstreamServername(runtime: ClusterRuntime, endpoint: Endpoint): string | undefined {
    const tls = runtime.config.upstreamTls;
    if (tls === undefined) return undefined;
    if (tls.sni !== undefined) return tls.sni;
    if (tls.autoHostSni) return endpoint.hostname;
    return undefined;
  }

  private upstreamHttp2Session(
    runtime: ClusterRuntime,
    endpointIndex: number,
    priority: 'DEFAULT' | 'HIGH',
  ): Http2UpstreamSession | undefined | null {
    const configuredLimit = runtime.config.http2ProtocolOptions.maxConcurrentStreams;
    const maxConnections = runtime.config.circuitBreakerMaxConnections[priority];
    const sessions = (runtime.http2Sessions.get(endpointIndex) ?? [])
      .filter((entry) => !entry.session.closed);
    const hostConnectionKey = endpointHostConnectionKey(runtime, endpointIndex);
    const hostSessions = sessions.filter((entry) => entry.priority === priority);
    const prioritySessions = [...runtime.http2Sessions.values()]
      .flat()
      .filter((entry) => entry.priority === priority && !entry.session.closed);
    const activeConnections = prioritySessions.length
      + totalAgentSocketCount(runtimeHttp1Agent(runtime, priority))
      + runtime.tcpActiveConnectionsByPriority[priority];
    const reusable = hostSessions.find((entry) => entry.ready
      && !entry.draining
      && !entry.session.closed
      && !entry.session.destroyed
      && entry.activeStreams < entry.maxConcurrentStreams);
    if (reusable !== undefined) return reusable;

    const hasUsableHostSession = hostSessions.some((entry) => !entry.draining && !entry.session.destroyed);
    const hostConnections = runtime.activeConnectionsByHost.get(hostConnectionKey) ?? 0;
    const maxConnectionsPerHost = runtime.config.circuitBreakerMaxConnectionsPerHost[priority]
      ?? Number.POSITIVE_INFINITY;
    const canCreateByHostLimit = hostConnections < maxConnectionsPerHost || !hasUsableHostSession;
    if ((activeConnections < maxConnections || !hasUsableHostSession) && canCreateByHostLimit) {
      const poolKey = `http2:${runtime.outlierEndpointKeys[endpointIndex] ?? endpointIndex}`;
      const poolAcquired = runtime.connectionPoolLimiter.acquire(priority, poolKey, {
        isIdle: () => [...runtime.http2Sessions.values()]
          .flat()
          .filter((entry) => entry.poolKey === poolKey && !entry.session.closed)
          .every((entry) => entry.activeStreams === 0),
        evict: () => {
          for (const entry of [...runtime.http2Sessions.values()].flat()) {
            if (entry.poolKey === poolKey && !entry.session.closed) entry.session.destroy();
          }
        },
      });
      if (!poolAcquired) return null;
      return this.createUpstreamHttp2Session(runtime, endpointIndex, priority, poolKey, sessions, configuredLimit);
    }

    return hostSessions.find((entry) => !entry.ready
      && !entry.draining
      && !entry.session.destroyed
      && entry.activeStreams === 0);
  }

  private createUpstreamHttp2Session(
    runtime: ClusterRuntime,
    endpointIndex: number,
    priority: 'DEFAULT' | 'HIGH',
    poolKey: string,
    sessions: Http2UpstreamSession[],
    configuredLimit: number,
  ): Http2UpstreamSession {
    const endpoint = runtime.config.endpoints[endpointIndex];
    const tls = runtime.config.upstreamTls;
    const authority = endpointAuthorityUrl(endpoint, tls === undefined ? 'http' : 'https');
    const tlsSettings = tls === undefined
      ? {}
      : {
        ...runtime.tlsOptions,
        ALPNProtocols: ['h2'],
        ...(this.upstreamServername(runtime, endpoint) === undefined
          ? {}
          : { servername: this.upstreamServername(runtime, endpoint) }),
      };
    const session = connectHttp2(authority, {
      ...tlsSettings,
      ...(endpoint.kind === 'socket_address' && runtime.lookup !== undefined ? { lookup: runtime.lookup } : {}),
      ...(endpoint.kind === 'pipe'
        ? {
          createConnection: () => tls === undefined
            ? connectTcp({ path: nodeSocketPath(endpoint.path) })
            : connectUpstreamTls({
              path: nodeSocketPath(endpoint.path),
              ...runtime.tlsOptions,
              ALPNProtocols: ['h2'],
              ...(this.upstreamServername(runtime, endpoint) === undefined
                ? {}
                : { servername: this.upstreamServername(runtime, endpoint) }),
            }),
        }
        : {}),
      peerMaxConcurrentStreams: runtime.config.http2ProtocolOptions.maxConcurrentStreams,
      settings: {
        headerTableSize: runtime.config.http2ProtocolOptions.hpackTableSize,
        initialWindowSize: runtime.config.http2ProtocolOptions.initialStreamWindowSize,
        enableConnectProtocol: runtime.config.http2ProtocolOptions.allowConnect,
      },
    });
    const managed: Http2UpstreamSession = {
      session,
      endpointIndex,
      priority,
      poolKey,
      hostConnectionKey: endpointHostConnectionKey(runtime, endpointIndex),
      ready: false,
      draining: false,
      activeStreams: 0,
      requestsStarted: 0,
      maxConcurrentStreams: configuredLimit,
      readyCallbacks: new Set(),
    };
    adjustActiveHostConnectionCount(runtime, managed.hostConnectionKey, 1);
    sessions.push(managed);
    runtime.http2Sessions.set(endpointIndex, sessions);
    const forgetSession = (): void => {
      const current = runtime.http2Sessions.get(managed.endpointIndex);
      if (current === undefined) return;
      const retained = current.filter((entry) => entry !== managed);
      if (retained.length === 0) runtime.http2Sessions.delete(managed.endpointIndex);
      else runtime.http2Sessions.set(managed.endpointIndex, retained);
    };
    session.on('error', () => undefined);
    session.once('goaway', () => {
      managed.draining = true;
      this.drainPendingHttp2Requests(runtime, priority);
    });
    session.once('close', () => {
      forgetSession();
      adjustActiveHostConnectionCount(runtime, managed.hostConnectionKey, -1);
      if (![...runtime.http2Sessions.values()].flat().some((entry) => entry.poolKey === managed.poolKey
        && !entry.session.closed)) {
        runtime.connectionPoolLimiter.release(priority, managed.poolKey);
      }
      this.drainPendingHttp2Requests(runtime, priority);
      this.drainPendingTcpUpstreamConnections(runtime, priority);
    });
    session.on('remoteSettings', () => {
      managed.ready = true;
      const peerLimit = session.remoteSettings.maxConcurrentStreams ?? configuredLimit;
      managed.maxConcurrentStreams = Math.min(configuredLimit, peerLimit);
      for (const callback of [...managed.readyCallbacks]) callback();
      this.drainPendingHttp2Requests(runtime, priority);
    });
    session.once('connect', () => {
      if (tls !== undefined && session.socket instanceof TLSSocket
        && !upstreamPeerCertificateIsAllowed(tls, this.tlsSecrets, session.socket)) {
        session.destroy(new Error('upstream TLS certificate validation failed'));
        return;
      }
      if (!session.destroyed) {
        try {
          session.setLocalWindowSize(runtime.config.http2ProtocolOptions.initialConnectionWindowSize);
        } catch {
          session.destroy();
        }
      }
    });
    return managed;
  }

  private createHttp1UpstreamRequest(
    runtime: ClusterRuntime,
    endpointIndex: number,
    method: string,
    path: string,
    headers: IncomingHttpHeaders,
    priority: 'DEFAULT' | 'HIGH' = 'DEFAULT',
    reportOutlier = false,
  ): ClientRequest {
    const endpoint = runtime.config.endpoints[endpointIndex];
    const tls = runtime.config.upstreamTls;
    const hostConnectionKey = endpointHostConnectionKey(runtime, endpointIndex);
    const addressOptions = endpoint.kind === 'pipe'
      ? { socketPath: nodeSocketPath(endpoint.path) }
      : { host: endpoint.host, port: endpoint.port };
    const options = {
      ...addressOptions,
      envoyHostConnectionKey: hostConnectionKey,
      method,
      path,
      headers: normalizeHttp2Headers(headers),
      agent: tls === undefined ? runtime.http1Agents[priority] : runtime.httpsAgents?.[priority],
      ...(tls === undefined
        ? {}
        : {
          ALPNProtocols: ['http/1.1'],
          ...(this.upstreamServername(runtime, endpoint) === undefined
            ? {}
            : { servername: this.upstreamServername(runtime, endpoint) }),
        }),
    };
    const request = tls === undefined ? httpRequest(options) : httpsRequest(options);
    if (reportOutlier) {
      let hostRequestStarted = false;
      const recordRequestStarted = (): void => {
        if (hostRequestStarted) return;
        hostRequestStarted = true;
        this.recordHostRequestStarted(runtime, endpointIndex);
      };
      this.trackHttp1LocalOriginConnectSuccess(request, runtime, endpointIndex, tls !== undefined, recordRequestStarted);
      let resultReported = false;
      const reportResponse = (response: IncomingMessage): void => {
        if (resultReported) return;
        resultReported = true;
        recordRequestStarted();
        this.recordHostRequestResponse(runtime, endpointIndex, headers, response);
        this.reportOutlierHttpResponse(runtime, endpointIndex, response);
      };
      request.once('response', reportResponse);
      request.once('upgrade', (response) => reportResponse(response));
      request.once('connect', (response) => reportResponse(response));
      request.once('error', (error) => {
        if (resultReported || isUpstreamConnectionBreakerOverflowError(error)) return;
        resultReported = true;
        this.recordHostRequestFailure(runtime, endpointIndex, error);
        this.reportOutlierLocalOriginFailure(runtime, endpointIndex, error);
      });
    }
    request.once('socket', (socket) => {
      if (runtime.observedHttp1Sockets.has(socket)) return;
      runtime.observedHttp1Sockets.add(socket);
      adjustActiveHostConnectionCount(runtime, hostConnectionKey, 1);
      socket.once('close', () => {
        adjustActiveHostConnectionCount(runtime, hostConnectionKey, -1);
        this.drainPendingHttp2Requests(runtime, priority);
        this.drainPendingTcpUpstreamConnections(runtime, priority);
      });
    });
    return request;
  }

  private trackHttp1LocalOriginConnectSuccess(
    request: ClientRequest,
    runtime: ClusterRuntime,
    endpointIndex: number,
    secure: boolean,
    onConnected?: () => void,
  ): void {
    request.once('socket', (socket) => {
      const reportSuccess = (): void => {
        onConnected?.();
        this.reportOutlierLocalOriginConnectSuccess(runtime, endpointIndex);
      };
      if (secure) {
        const tlsSocket = socket as TLSSocket;
        if (tlsSocket.connecting || (tlsSocket as TLSSocket & { secureConnecting?: boolean }).secureConnecting === true) {
          tlsSocket.once('secureConnect', reportSuccess);
        }
        else reportSuccess();
      } else if (socket.connecting) {
        socket.once('connect', reportSuccess);
      } else {
        reportSuccess();
      }
    });
  }

  private sendUpstreamRequest(
    runtime: ClusterRuntime,
    endpointIndex: number,
    method: string,
    path: string,
    headers: IncomingHttpHeaders,
    onResponse: (response: UpstreamResponse) => void,
    protocol?: string,
    getRequestTrailers?: () => IncomingHttpHeaders,
    priority: 'DEFAULT' | 'HIGH' = 'DEFAULT',
    reportOutlier = false,
    matchUpstreamScheme = false,
  ): UpstreamRequest {
    let resultReported = false;
    let hostOutcomeReported = false;
    let hostRequestStarted = false;
    const recordRequestStarted = (): void => {
      if (!reportOutlier || hostRequestStarted) return;
      hostRequestStarted = true;
      this.recordHostRequestStarted(runtime, endpointIndex);
    };
    const recordHostOutcome = (isError: boolean): void => {
      if (!reportOutlier || hostOutcomeReported) return;
      hostOutcomeReported = true;
      this.recordHostRequestOutcome(runtime, endpointIndex, isError);
    };
    const handleResponse = (response: UpstreamResponse): void => {
      recordRequestStarted();
      this.recordOrcaLoadReport(runtime, endpointIndex, response.headers);
      response.once('end', () => this.recordOrcaLoadReport(runtime, endpointIndex, response.trailers));
      if (reportOutlier) this.recordHostRequestResponse(runtime, endpointIndex, headers, response, recordHostOutcome);
      if (reportOutlier && !resultReported) {
        resultReported = true;
        this.reportOutlierHttpResponse(runtime, endpointIndex, response);
      }
      onResponse(response);
    };
    const trackRequest = (request: UpstreamRequest): UpstreamRequest => {
      if (reportOutlier) {
        request.once('error', (error) => {
          if (isUpstreamConnectionBreakerOverflowError(error)) return;
          if (!hostOutcomeReported) {
            this.recordHostRequestFailure(runtime, endpointIndex, error, recordHostOutcome);
          }
          if (!resultReported) {
            resultReported = true;
            this.reportOutlierLocalOriginFailure(runtime, endpointIndex, error);
          }
        });
      }
      return request;
    };
    if (runtime.config.upstreamProtocol === 'HTTP1') {
      const request = this.createHttp1UpstreamRequest(runtime, endpointIndex, method, path, headers, priority);
      if (reportOutlier) {
        this.trackHttp1LocalOriginConnectSuccess(
          request,
          runtime,
          endpointIndex,
          runtime.config.upstreamTls !== undefined,
          recordRequestStarted,
        );
      }
      request.once('response', handleResponse);
      return trackRequest(request);
    }

    this.drainPendingHttp2Requests(runtime, priority);
    const pendingRequests = runtime.http2PendingRequests[priority];
    const managedSession = pendingRequests.length === 0
      ? this.upstreamHttp2Session(runtime, endpointIndex, priority)
      : undefined;
    if (managedSession === null) return createUpstreamConnectionBreakerOverflowRequest();
    if (managedSession !== undefined) {
      return trackRequest(this.createUpstreamHttp2RequestStream(
        runtime,
        endpointIndex,
        managedSession,
        method,
        path,
        headers,
        handleResponse,
        protocol,
        getRequestTrailers,
        undefined,
        reportOutlier,
        recordRequestStarted,
        matchUpstreamScheme,
      ));
    }

    if (totalPendingUpstreamRequestCount(runtime, priority) >= runtime.config.circuitBreakerMaxPendingRequests[priority]) {
      return createUpstreamConnectionBreakerOverflowRequest();
    }

    let request: QueuedHttp2UpstreamRequest;
    request = new QueuedHttp2UpstreamRequest(() => {
      const queue = runtime.http2PendingRequests[priority];
      const index = queue.findIndex((entry) => entry.request === request);
      if (index === -1) return;
      queue.splice(index, 1);
      this.drainPendingHttp2Requests(runtime, priority);
    });
    const pendingRequest: PendingHttp2UpstreamRequest = {
      request,
      endpointIndex,
      method,
      path,
      headers,
      onResponse: handleResponse,
      reportOutlier,
      onRequestStarted: recordRequestStarted,
      matchUpstreamScheme,
      ...(protocol === undefined ? {} : { protocol }),
      ...(getRequestTrailers === undefined ? {} : { getRequestTrailers }),
    };
    pendingRequests.push(pendingRequest);
    this.drainPendingHttp2Requests(runtime, priority);
    return trackRequest(request);
  }

  private drainPendingHttp2Requests(runtime: ClusterRuntime, priority: 'DEFAULT' | 'HIGH'): void {
    const pendingRequests = runtime.http2PendingRequests[priority];
    while (pendingRequests.length > 0) {
      let dispatched = false;
      for (let index = 0; index < pendingRequests.length; index += 1) {
        const pendingRequest = pendingRequests[index];
        if (pendingRequest.request.destroyed) {
          pendingRequests.splice(index, 1);
          dispatched = true;
          break;
        }
        const managedSession = this.upstreamHttp2Session(runtime, pendingRequest.endpointIndex, priority);
        if (managedSession === null) {
          pendingRequests.splice(index, 1);
          pendingRequest.request.destroy(new UpstreamConnectionBreakerOverflowError());
          dispatched = true;
          break;
        }
        if (managedSession === undefined) continue;
        pendingRequests.splice(index, 1);
        this.createUpstreamHttp2RequestStream(
          runtime,
          pendingRequest.endpointIndex,
          managedSession,
          pendingRequest.method,
          pendingRequest.path,
          pendingRequest.headers,
          pendingRequest.onResponse,
          pendingRequest.protocol,
          pendingRequest.getRequestTrailers,
          pendingRequest.request,
          pendingRequest.reportOutlier,
          pendingRequest.onRequestStarted,
          pendingRequest.matchUpstreamScheme,
        );
        dispatched = true;
        break;
      }
      if (!dispatched) return;
    }
  }

  private createUpstreamHttp2RequestStream(
    runtime: ClusterRuntime,
    endpointIndex: number,
    managedSession: Http2UpstreamSession,
    method: string,
    path: string,
    headers: IncomingHttpHeaders,
    onResponse: (response: UpstreamResponse) => void,
    protocol?: string,
    getRequestTrailers?: () => IncomingHttpHeaders,
    queuedRequest?: QueuedHttp2UpstreamRequest,
    reportOutlier = false,
    onRequestStarted?: () => void,
    matchUpstreamScheme = false,
  ): ClientHttp2Stream {
    const endpoint = runtime.config.endpoints[endpointIndex];
    const session = managedSession.session;
    const requestHeaders = http2UpstreamRequestHeaders(runtime.config, endpoint, method, path, headers, protocol, matchUpstreamScheme);
    const stream = session.request(
      requestHeaders as Record<string, string | string[] | number | undefined>,
      getRequestTrailers === undefined ? undefined : { waitForTrailers: true },
    );
    const requestEventTarget = queuedRequest ?? stream;
    if (getRequestTrailers !== undefined) {
      stream.once('wantTrailers', () => {
        if (stream.destroyed) return;
        try {
          stream.sendTrailers(getRequestTrailers());
        } catch {
          stream.destroy();
        }
      });
    }
    managedSession.activeStreams += 1;
    managedSession.requestsStarted += 1;
    if (runtime.config.maxRequestsPerConnection !== undefined
      && runtime.config.maxRequestsPerConnection > 0
      && managedSession.requestsStarted >= runtime.config.maxRequestsPerConnection) {
      managedSession.draining = true;
      const closeAfterStreamIsReady = (): void => {
        if (!session.closed && !session.destroyed) session.close();
      };
      if (stream.id === undefined) stream.once('ready', closeAfterStreamIsReady);
      else setImmediate(closeAfterStreamIsReady);
    }
    let reportLocalOriginSuccess: (() => void) | undefined;
    stream.once('close', () => {
      managedSession.activeStreams = Math.max(0, managedSession.activeStreams - 1);
      if (managedSession.draining && managedSession.activeStreams === 0 && !session.closed && !session.destroyed) {
        session.close();
      }
      if (reportLocalOriginSuccess !== undefined) managedSession.readyCallbacks.delete(reportLocalOriginSuccess);
      this.drainPendingHttp2Requests(runtime, managedSession.priority);
    });
    if (reportOutlier) {
      const onReady = (): void => {
        managedSession.readyCallbacks.delete(onReady);
        if (!stream.destroyed) {
          onRequestStarted?.();
          this.reportOutlierLocalOriginConnectSuccess(runtime, endpointIndex);
        }
      };
      reportLocalOriginSuccess = onReady;
      if (managedSession.ready) onReady();
      else managedSession.readyCallbacks.add(onReady);
    }
    stream.on('headers', (responseHeaders) => {
      if (Number(responseHeaders[':status']) === 100) requestEventTarget.emit('continue');
    });
    stream.once('response', (responseHeaders, flags) => {
      const response = stream as Http2ClientResponse;
      response.statusCode = Number(responseHeaders[':status']) || 502;
      response.headers = normalizeHttp2Headers(responseHeaders);
      response.headersOnly = (flags & http2Constants.NGHTTP2_FLAG_END_STREAM) !== 0;
      response.trailers = {};
      response.complete = false;
      stream.once('trailers', (trailers) => { response.trailers = normalizeHttp2Headers(trailers); });
      stream.once('end', () => { response.complete = true; });
      onResponse(response);
    });
    try {
      const socket = session.socket;
      queueMicrotask(() => {
        if (!requestEventTarget.destroyed) requestEventTarget.emit('socket', socket);
      });
    } catch {
      session.once('connect', () => {
        if (!requestEventTarget.destroyed) requestEventTarget.emit('socket', session.socket);
      });
    }
    queuedRequest?.bind(stream);
    return stream;
  }

  private createUdpListener(listener: UdpListener): RunningListener {
    if (listener.address.kind !== 'socket_address') {
      throw new ConfigurationError(`UDP listener ${listener.name} requires a socket address`);
    }
    const addressFamily = isIP(listener.address.host) === 6 ? 'udp6' : 'udp4';
    const server = createUdpSocket(addressFamily);
    const sessions = new Map<string, UdpProxySession>();
    server.on('message', (message, remote) => {
      if (message.length > listener.downstreamMaxRxDatagramSize) {
        this.incrementCounter(`udp.${listener.udpProxy.statPrefix}.downstream_sess_rx_errors`);
        return;
      }
      this.handleUdpDatagram(listener, server, sessions, message, remote);
    });
    server.on('error', () => {
      this.incrementCounter(`udp.${listener.udpProxy.statPrefix}.downstream_sess_rx_errors`);
    });
    return {
      name: listener.name,
      udpStatPrefix: listener.udpProxy.statPrefix,
      server,
      sockets: new Set(),
      udpSessions: sessions,
      http1ParserServers: new Set(),
      tlsServers: new Map(),
      tlsCertificateMetadata: new Map(),
      http2Sessions: new Map(),
      http2DrainTimers: new Map(),
      http2ConnectionDurationTimers: new Map(),
      http2ConnectionIdleTimers: new Map(),
      http2DrainStarted: new WeakSet(),
    };
  }

  private handleUdpDatagram(
    listener: UdpListener,
    downstream: DgramSocket,
    sessions: Map<string, UdpProxySession>,
    message: Buffer,
    remote: RemoteInfo,
  ): void {
    const config = listener.udpProxy;
    const statsPrefix = `udp.${config.statPrefix}`;
    this.incrementCounter(`${statsPrefix}.downstream_sess_rx_datagrams`);
    this.incrementCounter(`${statsPrefix}.downstream_sess_rx_bytes`, message.length);
    const key = [remote.family, remote.address, remote.port].join('\u0000');
    const now = performance.now();
    let session = sessions.get(key);
    if (session !== undefined && config.idleTimeoutMs > 0
      && now - session.lastActivityAt >= config.idleTimeoutMs) {
      this.expireUdpProxySession(listener, sessions, session);
      session = undefined;
    }
    if (session === undefined) {
      session = {
        key,
        remoteAddress: remote.address,
        remotePort: remote.port,
        family: remote.family,
        upstreamSockets: new Map(),
        lastActivityAt: now,
      };
      sessions.set(key, session);
      this.incrementCounter(`${statsPrefix}.downstream_sess_total`);
    }
    this.touchUdpProxySession(listener, sessions, session);

    let clusterName = session.clusterName;
    if (clusterName === undefined) {
      const boundAddress = downstream.address();
      const boundIp = typeof boundAddress === 'string' ? '' : boundAddress.address;
      const boundIsWildcard = ipAddressesEqual(boundIp, '0.0.0.0') || ipAddressesEqual(boundIp, '::');
      const destinationIp = listener.address.kind === 'socket_address'
        ? (boundIsWildcard ? listener.address.host : boundIp)
        : '';
      const destinationPort = typeof boundAddress === 'string'
        ? (listener.address.kind === 'socket_address' ? listener.address.port : 0)
        : boundAddress.port;
      const sourceIsLocal = ipAddressIsLoopback(remote.address)
        || ipAddressesEqual(remote.address, destinationIp)
        || Object.values(networkInterfaces()).some((interfaces) => interfaces?.some(
          (networkInterface) => ipAddressesEqual(remote.address, networkInterface.address),
        ));
      clusterName = config.cluster ?? (config.matcher === undefined
        ? undefined
        : evaluateUdpMatcher(config.matcher, {
          sourceIp: remote.address,
          sourcePort: remote.port,
          destinationIp,
          destinationPort,
          sourceType: sourceIsLocal ? 'local' : 'external',
          transportProtocol: 'raw_buffer',
          applicationProtocol: '',
          networkNamespace: '',
          filterState: new Map(),
          dynamicMetadata: new Map(),
        }));
      if (clusterName === undefined) {
        this.incrementCounter(`${statsPrefix}.downstream_sess_no_route`);
        return;
      }
      session.clusterName = clusterName;
    }
    if (!this.clusters.has(clusterName)) {
      this.incrementCounter(`${statsPrefix}.downstream_sess_no_route`);
      return;
    }

    let selected = config.usePerPacketLoadBalancing ? undefined : session.selectedEndpoint;
    if (selected === undefined) {
      selected = this.selectUdpUpstream(clusterName, listener, remote);
      if (selected === undefined) {
        this.incrementCounter(`cluster.${clusterName}.upstream_cx_none_healthy`);
        return;
      }
      const endpoint = selected.runtime.config.endpoints[selected.endpointIndex];
      if (endpoint === undefined || endpoint.kind !== 'socket_address') {
        this.incrementCounter(`${statsPrefix}.downstream_sess_no_route`);
        return;
      }
      selected = { ...selected, endpoint: { ...endpoint } };
      if (!config.usePerPacketLoadBalancing) session.selectedEndpoint = selected;
    }
    const endpoint = selected.endpoint;
    if (endpoint.kind !== 'socket_address') return;
    const upstreamKey = [selected.runtime.config.name, selected.endpointIndex, endpoint.host, endpoint.port].join('\u0000');
    let upstream = session.upstreamSockets.get(upstreamKey);
    if (upstream === undefined) {
      upstream = this.createUdpUpstreamSocket(
        listener,
        downstream,
        sessions,
        session,
        upstreamKey,
        selected.runtime,
        selected.endpointIndex,
        endpoint,
      );
      if (upstream === undefined) return;
      session.upstreamSockets.set(upstreamKey, upstream);
    }
    this.sendUdpUpstreamDatagram(listener, sessions, session, upstream, message);
  }

  private selectUdpUpstream(
    clusterName: string,
    listener: UdpListener,
    remote: RemoteInfo,
  ): { runtime: ClusterRuntime; endpointIndex: number; endpoint: NetworkAddress } | undefined {
    const rootRuntime = this.clusters.get(clusterName);
    if (rootRuntime === undefined) return undefined;
    const hashPolicy: TcpProxyHashPolicy | undefined = listener.udpProxy.hashPolicy === undefined
      ? undefined
      : listener.udpProxy.hashPolicy.kind === 'source_ip'
        ? { kind: 'source_ip' }
        : { kind: 'filter_state', key: listener.udpProxy.hashPolicy.key };
    const filterState = listener.udpProxy.hashPolicy?.kind === 'key'
      ? new Map([[listener.udpProxy.hashPolicy.key, xxHash64(listener.udpProxy.hashPolicy.key)]])
      : undefined;
    const selected = this.selectUpstream(rootRuntime, 'connection', undefined, {
      sourceIp: remote.address,
      hashPolicy,
      filterState,
    });
    if (selected === undefined || selected.runtime.config.upstreamTls !== undefined) return undefined;
    const endpoint = selected.runtime.config.endpoints[selected.endpointIndex];
    return endpoint === undefined ? undefined : { ...selected, endpoint };
  }

  private createUdpUpstreamSocket(
    listener: UdpListener,
    downstream: DgramSocket,
    sessions: Map<string, UdpProxySession>,
    session: UdpProxySession,
    upstreamKey: string,
    runtime: ClusterRuntime,
    endpointIndex: number,
    endpoint: Extract<NetworkAddress, { kind: 'socket_address' }>,
  ): UdpUpstreamSocket | undefined {
    const config = listener.udpProxy;
    const statsPrefix = `udp.${config.statPrefix}`;
    const hostConnectionKey = endpointHostConnectionKey(runtime, endpointIndex);
    const activeConnections = runtime.tcpActiveConnectionsByPriority.DEFAULT
      + totalAgentSocketCount(runtimeHttp1Agent(runtime, 'DEFAULT'))
      + totalHttp2SessionCount(runtime.http2Sessions, 'DEFAULT');
    const hostConnections = runtime.activeConnectionsByHost.get(hostConnectionKey) ?? 0;
    const maximumHostConnections = runtime.config.circuitBreakerMaxConnectionsPerHost.DEFAULT
      ?? Number.POSITIVE_INFINITY;
    if (activeConnections >= runtime.config.circuitBreakerMaxConnections.DEFAULT
      || hostConnections >= maximumHostConnections) {
      this.incrementCounter(`cluster.${runtime.config.name}.upstream_cx_overflow`);
      return undefined;
    }
    const socket = createUdpSocket(isIP(endpoint.host) === 6 ? 'udp6' : 'udp4');
    const upstream: UdpUpstreamSocket = {
      socket,
      runtimeName: runtime.config.name,
      ready: false,
      queuedDatagrams: [],
      released: false,
      release: () => undefined,
    };
    upstream.release = () => this.releaseUdpUpstreamSocket(runtime, hostConnectionKey, endpointIndex, upstream);
    runtime.tcpActiveConnectionsByPriority.DEFAULT += 1;
    runtime.tcpActiveConnectionsByHostKey.set(
      hostConnectionKey,
      (runtime.tcpActiveConnectionsByHostKey.get(hostConnectionKey) ?? 0) + 1,
    );
    runtime.activeConnections[endpointIndex] = (runtime.activeConnections[endpointIndex] ?? 0) + 1;
    adjustActiveHostConnectionCount(runtime, hostConnectionKey, 1);
    socket.on('message', (message) => {
      if (upstream.released || sessions.get(session.key) !== session) return;
      if (message.length > config.upstreamMaxRxDatagramSize) {
        this.incrementCounter(`cluster.${runtime.config.name}.udp.sess_rx_datagrams_dropped`);
        return;
      }
      this.incrementCounter(`cluster.${runtime.config.name}.udp.sess_rx_datagrams`);
      this.incrementCounter(`cluster.${runtime.config.name}.upstream_cx_rx_bytes_total`, message.length);
      this.touchUdpProxySession(listener, sessions, session);
      downstream.send(message, session.remotePort, session.remoteAddress, (error) => {
        if (error !== null) {
          this.incrementCounter(`${statsPrefix}.downstream_sess_tx_errors`);
          return;
        }
        this.incrementCounter(`${statsPrefix}.downstream_sess_tx_datagrams`);
        this.incrementCounter(`${statsPrefix}.downstream_sess_tx_bytes`, message.length);
      });
    });
    socket.on('error', () => {
      this.incrementCounter(`cluster.${runtime.config.name}.udp.sess_rx_errors`);
      if (session.upstreamSockets.get(upstreamKey) === upstream) session.upstreamSockets.delete(upstreamKey);
      try {
        socket.close();
      } catch {}
      upstream.release();
    });
    socket.once('connect', () => {
      if (upstream.released) return;
      upstream.ready = true;
      for (const queued of upstream.queuedDatagrams.splice(0)) {
        this.sendUdpUpstreamDatagram(listener, sessions, session, upstream, queued);
      }
    });
    try {
      socket.connect(endpoint.port, endpoint.host);
    } catch {
      this.incrementCounter(`cluster.${runtime.config.name}.udp.sess_tx_errors`);
      try {
        socket.close();
      } catch {}
      upstream.release();
      return undefined;
    }
    this.incrementCounter(`cluster.${runtime.config.name}.upstream_cx_total`);
    return upstream;
  }

  private releaseUdpUpstreamSocket(
    runtime: ClusterRuntime,
    hostConnectionKey: string,
    endpointIndex: number,
    upstream: UdpUpstreamSocket,
  ): void {
    if (upstream.released) return;
    upstream.released = true;
    runtime.tcpActiveConnectionsByPriority.DEFAULT = Math.max(0, runtime.tcpActiveConnectionsByPriority.DEFAULT - 1);
    const activeEndpointConnections = runtime.tcpActiveConnectionsByHostKey.get(hostConnectionKey) ?? 0;
    if (activeEndpointConnections <= 1) runtime.tcpActiveConnectionsByHostKey.delete(hostConnectionKey);
    else runtime.tcpActiveConnectionsByHostKey.set(hostConnectionKey, activeEndpointConnections - 1);
    runtime.activeConnections[endpointIndex] = Math.max(0, (runtime.activeConnections[endpointIndex] ?? 0) - 1);
    adjustActiveHostConnectionCount(runtime, hostConnectionKey, -1);
    if (!this.draining) this.drainPendingTcpUpstreamConnections(runtime, 'DEFAULT');
    this.destroyRetiredRuntimeIfIdle(runtime);
  }

  private sendUdpUpstreamDatagram(
    listener: UdpListener,
    sessions: Map<string, UdpProxySession>,
    session: UdpProxySession,
    upstream: UdpUpstreamSocket,
    message: Buffer,
  ): void {
    if (upstream.released || sessions.get(session.key) !== session) return;
    const statsPrefix = `udp.${listener.udpProxy.statPrefix}`;
    if (!upstream.ready) {
      if (upstream.queuedDatagrams.length >= 64) {
        this.incrementCounter(`cluster.${upstream.runtimeName}.udp.sess_tx_errors`);
        return;
      }
      upstream.queuedDatagrams.push(Buffer.from(message));
      return;
    }
    upstream.socket.send(message, (error) => {
      if (error !== null) {
        this.incrementCounter(`cluster.${upstream.runtimeName}.udp.sess_tx_errors`);
        return;
      }
      if (sessions.get(session.key) !== session) return;
      this.touchUdpProxySession(listener, sessions, session);
      this.incrementCounter(`cluster.${upstream.runtimeName}.udp.sess_tx_datagrams`);
      this.incrementCounter(`cluster.${upstream.runtimeName}.upstream_cx_tx_bytes_total`, message.length);
    });
  }

  private touchUdpProxySession(
    listener: UdpListener,
    sessions: Map<string, UdpProxySession>,
    session: UdpProxySession,
  ): void {
    session.lastActivityAt = performance.now();
    if (listener.udpProxy.idleTimeoutMs === 0) return;
    if (session.idleTimer !== undefined) clearTimeout(session.idleTimer);
    const checkExpiry = (): void => {
      if (sessions.get(session.key) !== session) return;
      const remainingMs = listener.udpProxy.idleTimeoutMs - (performance.now() - session.lastActivityAt);
      if (remainingMs > 0) {
        session.idleTimer = setTimeout(checkExpiry, Math.min(remainingMs, 2_147_483_647));
        session.idleTimer.unref();
        return;
      }
      this.expireUdpProxySession(listener, sessions, session);
    };
    session.idleTimer = setTimeout(checkExpiry, Math.min(listener.udpProxy.idleTimeoutMs, 2_147_483_647));
    session.idleTimer.unref();
  }

  private expireUdpProxySession(
    listener: UdpListener,
    sessions: Map<string, UdpProxySession>,
    session: UdpProxySession,
  ): void {
    if (sessions.get(session.key) !== session) return;
    sessions.delete(session.key);
    if (session.idleTimer !== undefined) clearTimeout(session.idleTimer);
    for (const upstream of session.upstreamSockets.values()) {
      try {
        upstream.socket.close();
      } catch {}
      upstream.release();
    }
    session.upstreamSockets.clear();
    this.incrementCounter(`udp.${listener.udpProxy.statPrefix}.idle_timeout`);
  }

  private async createListener(listener: ProxyListener): Promise<RunningListener> {
    if (listener.mode === 'udp') return this.createUdpListener(listener);
    const chains = listenerFilterChains(listener);
    const defaultFilterChain = listener.defaultFilterChain;
    const allChains = [...chains, ...(defaultFilterChain === undefined ? [] : [defaultFilterChain])];
    const chainForMode = chains[0] ?? defaultFilterChain;
    if (chainForMode === undefined) throw new ConfigurationError(`listener ${listener.name} has no filter chain`);

    const selectedChains = new WeakMap<Socket, ProxyFilterChain>();
    const http1RequestsPerSocket = new WeakMap<Socket, number>();
    const http2RequestsPerSession = new WeakMap<object, { count: number; highestStreamId: number }>();
    const http1ConnectionStates = new WeakMap<Socket, Http1ConnectionState>();
    const http2DrainStarted = new WeakSet<object>();
    const http2Sessions = new Map<ServerHttp2Session, HttpListener>();
    const http2DrainTimers = new Map<ServerHttp2Session, () => void>();
    const http2ConnectionDurationTimers = new Map<ServerHttp2Session, () => void>();
    const http2ConnectionIdleTimers = new Map<ServerHttp2Session, () => void>();
    const http2ActiveStreams = new Map<ServerHttp2Session, number>();
    const http2DrainContext = { http2ConnectionIdleTimers, http2DrainTimers, http2DrainStarted };
    const armHttp1ConnectionIdleTimeout = (
      httpListener: HttpListener,
      socket: Socket,
      state: Http1ConnectionState,
    ): void => {
      if (httpListener.connectionIdleTimeoutMs <= 0 || state.activeRequests > 0 || state.idleDrainStarted || socket.destroyed) return;
      state.cancelIdleTimer?.();
      state.cancelIdleTimer = scheduleDeadlineTimeout(performance.now() + httpListener.connectionIdleTimeoutMs, () => {
        state.cancelIdleTimer = undefined;
        if (socket.destroyed || state.activeRequests > 0 || state.idleDrainStarted) return;
        state.idleDrainStarted = true;
        this.incrementCounter(`http.${httpListener.statPrefix}.downstream_cx_idle_timeout`);
        state.cancelIdleDrainTimer = scheduleDeadlineTimeout(
          performance.now() + httpConnectionDrainGraceMs(httpListener),
          () => {
            state.cancelIdleDrainTimer = undefined;
            state.closeAfterResponse = true;
            for (const activeResponse of state.responses) activeResponse.shouldKeepAlive = false;
            if (state.responses.size === 0 && !socket.destroyed && !socket.writableEnded) socket.end();
          },
        );
      });
    };
    const startHttp1ConnectionLifecycle = (httpListener: HttpListener, socket: Socket): void => {
      const hasMaximumDuration = httpListener.maxConnectionDurationMs !== undefined
        && httpListener.maxConnectionDurationMs > 0;
      if ((!hasMaximumDuration && httpListener.connectionIdleTimeoutMs <= 0) || http1ConnectionStates.has(socket)) return;
      const state: Http1ConnectionState = {
        safeDrain: httpListener.http1SafeMaxConnectionDuration,
        expired: false,
        closeAfterResponse: false,
        responses: new Set(),
        activeRequests: 0,
        idleDrainStarted: false,
      };
      http1ConnectionStates.set(socket, state);
      socket.once('close', () => {
        state.cancelDurationTimer?.();
        state.cancelDrainTimer?.();
        state.cancelIdleTimer?.();
        state.cancelIdleDrainTimer?.();
        state.responses.clear();
        http1ConnectionStates.delete(socket);
      });
      if (hasMaximumDuration) {
        state.cancelDurationTimer = scheduleDeadlineTimeout(
          performance.now() + jitteredConnectionDurationMs(
            httpListener.maxConnectionDurationMs!,
            httpListener.maxConnectionDurationJitterPercent,
          ),
          () => {
            state.cancelDurationTimer = undefined;
            if (socket.destroyed) return;
            state.expired = true;
            this.incrementCounter(`http.${httpListener.statPrefix}.downstream_cx_max_duration_reached`);
            if (state.safeDrain) return;
            state.cancelDrainTimer = scheduleDeadlineTimeout(
              performance.now() + httpConnectionDrainGraceMs(httpListener),
              () => {
                state.cancelDrainTimer = undefined;
                state.closeAfterResponse = true;
                for (const activeResponse of state.responses) activeResponse.shouldKeepAlive = false;
                if (state.responses.size === 0 && !socket.destroyed && !socket.writableEnded) socket.end();
              },
            );
          },
        );
      }
      armHttp1ConnectionIdleTimeout(httpListener, socket, state);
    };
    const cancelHttp1ConnectionLifecycle = (socket: Socket): void => {
      const state = http1ConnectionStates.get(socket);
      if (state === undefined) return;
      state.cancelDurationTimer?.();
      state.cancelDrainTimer?.();
      state.cancelIdleTimer?.();
      state.cancelIdleDrainTimer?.();
      http1ConnectionStates.delete(socket);
    };
    const observeHttp1Request = (
      httpListener: HttpListener,
      request: IncomingMessage,
      response: ProxyHttpResponse | Duplex | undefined,
    ): void => {
      const socket = request.socket;
      const state = http1ConnectionStates.get(socket);
      if (state === undefined) return;
      state.activeRequests += 1;
      state.cancelIdleTimer?.();
      state.cancelIdleTimer = undefined;
      let completed = false;
      const completeRequest = (): void => {
        if (completed) return;
        completed = true;
        state.activeRequests = Math.max(0, state.activeRequests - 1);
        if (state.closeAfterResponse && state.activeRequests === 0 && !socket.destroyed && !socket.writableEnded) socket.end();
        else armHttp1ConnectionIdleTimeout(httpListener, socket, state);
      };
      if (response instanceof ServerResponse) {
        state.responses.add(response);
        if (state.idleDrainStarted || (state.safeDrain && state.expired) || state.closeAfterResponse) {
          state.closeAfterResponse = true;
          response.shouldKeepAlive = false;
        }
        let requestComplete = request.complete || request.readableEnded;
        let responseComplete = response.writableFinished;
        const tryCompleteRequest = (): void => {
          if (requestComplete && responseComplete) {
            state.responses.delete(response);
            completeRequest();
          }
        };
        const markRequestComplete = (): void => {
          requestComplete = true;
          tryCompleteRequest();
        };
        const markResponseComplete = (): void => {
          responseComplete = true;
          if (!requestComplete) request.resume();
          tryCompleteRequest();
        };
        if (!requestComplete) {
          request.once('end', markRequestComplete);
          request.once('aborted', markRequestComplete);
          request.once('close', () => {
            if (request.complete || request.aborted) markRequestComplete();
          });
        }
        if (!responseComplete) {
          response.once('finish', markResponseComplete);
          response.once('close', markResponseComplete);
        } else {
          state.responses.delete(response);
          tryCompleteRequest();
        }
      } else if (response instanceof Duplex) {
        response.once('close', completeRequest);
        if (response.destroyed) completeRequest();
      } else {
        request.once('aborted', completeRequest);
        socket.once('close', completeRequest);
      }
    };
    const accountRequestForConnection = (
      httpListener: HttpListener,
      request: ProxyHttpRequest,
      response?: ProxyHttpResponse | Duplex,
    ): boolean => {
      if (!isHttp2Request(request)) {
        startHttp1ConnectionLifecycle(httpListener, request.socket);
        observeHttp1Request(httpListener, request, response);
      }
      const maximum = httpListener.maxRequestsPerConnection;
      if (maximum === undefined || maximum === 0) return true;
      if (isHttp2Request(request)) {
        const session = request.stream.session as ServerHttp2Session | undefined;
        if (session === undefined) return true;
        const previous = http2RequestsPerSession.get(session) ?? { count: 0, highestStreamId: 0 };
        const count = previous.count + 1;
        const highestStreamId = Math.max(previous.highestStreamId, request.stream.id ?? 0);
        http2RequestsPerSession.set(session, { count, highestStreamId });
        if (count > maximum) {
          request.stream.close(http2Constants.NGHTTP2_REFUSED_STREAM);
          return false;
        }
        if (count === maximum) {
          const idleTimer = http2ConnectionIdleTimers.get(session);
          if (idleTimer !== undefined) idleTimer();
          http2ConnectionIdleTimers.delete(session);
          http2DrainStarted.add(session);
          session.goaway(http2Constants.NGHTTP2_NO_ERROR, highestStreamId);
        }
        return true;
      }
      const count = (http1RequestsPerSocket.get(request.socket) ?? 0) + 1;
      http1RequestsPerSocket.set(request.socket, count);
      if (count > maximum) {
        request.socket.destroy();
        return false;
      }
      if (count === maximum && response !== undefined) {
        (response as ServerResponse).shouldKeepAlive = false;
      }
      return true;
    };
    const hasRtdsRuntimeLayer = this.config.runtimeLayers?.some((layer) => layer.kind === 'rtds') === true;
    const http1MaxHeaderSize = allChains.reduce((maximum, chain) => {
      if (chain.mode !== 'http' || chain.codecType === 'HTTP2') return maximum;
      const maxRequestHeadersKb = chain.maxRequestHeadersKbRuntimeDefault === true && hasRtdsRuntimeLayer
        ? 8_192
        : effectiveRequestHeadersKb(chain, this.config.runtimeLayers);
      return Math.max(maximum, maxRequestHeadersKb * 1_024 + 4_096);
    }, 16_384);
    const http1ServersByTimeout = new Map<number, HttpServer>();
    const http1ServerByChain = new Map<ProxyFilterChain, HttpServer>();
    if (chainForMode.mode === 'http') {
      for (const chain of allChains) {
        if (chain.mode !== 'http' || chain.codecType === 'HTTP2') continue;
        let httpServer = http1ServersByTimeout.get(chain.requestHeadersTimeoutMs);
        if (httpServer === undefined) {
          const connectionsCheckingInterval = chain.requestHeadersTimeoutMs === 0
            ? 1_000
            : Math.max(1, Math.min(1_000, Math.ceil(chain.requestHeadersTimeoutMs / 10)));
          httpServer = createHttpServer({
            maxHeaderSize: http1MaxHeaderSize,
            headersTimeout: chain.requestHeadersTimeoutMs,
            requestTimeout: 0,
            connectionsCheckingInterval,
          }, (request, response) => {
            const selected = selectedChains.get(request.socket);
            if (selected?.mode !== 'http') {
              request.socket.destroy();
              return;
            }
            const httpListener = selected as HttpListener;
            if (!accountRequestForConnection(httpListener, request, response)) return;
            if (requestHeadersTooLarge(httpListener, request, this.config.runtimeLayers)) {
              responseError(response, 431, 'request headers too large', httpListener, request.headers);
              return;
            }
            if (this.applyHeadersWithUnderscoresAction(httpListener, request.rawHeaders, request.headers)) {
              responseError(response, 400, '', httpListener);
              return;
            }
            if (requestHeadersCountExceeded(httpListener, request, this.config.runtimeLayers)) {
              responseError(response, 431, 'request headers too large', httpListener, request.headers);
              return;
            }
            void this.handleHttp(httpListener, request, response)
              .catch(() => responseError(response, 500, 'proxy request failed', httpListener))
              .finally(() => request.resume());
          });
          httpServer.maxHeadersCount = 0;
          if (chain.requestHeadersTimeoutMs > 0) httpServer.emit('listening');
          httpServer.on('clientError', (error: Error & { code?: string }, socket) => {
            const downstreamSocket = socket as Socket;
            const selected = selectedChains.get(downstreamSocket);
            if (error.code === 'ERR_HTTP_REQUEST_TIMEOUT' && selected?.mode === 'http') {
              this.incrementCounter(`http.${selected.statPrefix}.downstream_rq_header_timeout`);
            }
            if (downstreamSocket.destroyed) return;
            const currentResponse = (downstreamSocket as Socket & { _httpMessage?: ServerResponse })._httpMessage;
            if (!downstreamSocket.writable || currentResponse?.headersSent === true) {
              downstreamSocket.destroy(error);
              return;
            }
            const status = error.code === 'ERR_HTTP_REQUEST_TIMEOUT'
              ? 408
              : error.code === 'HPE_HEADER_OVERFLOW'
                ? 431
                : error.code === 'HPE_CHUNK_EXTENSIONS_OVERFLOW'
                  ? 413
                  : 400;
            const reason = STATUS_CODES[status] ?? 'Bad Request';
            downstreamSocket.end(Buffer.from(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\n\r\n`, 'ascii'));
          });
          http1ServersByTimeout.set(chain.requestHeadersTimeoutMs, httpServer);
        }
        http1ServerByChain.set(chain, httpServer);
      }
    }

    const dispatchHttp1Socket = (socket: Socket, chain: ProxyFilterChain): void => {
      const httpServer = http1ServerByChain.get(chain);
      if (httpServer === undefined) {
        socket.destroy();
        return;
      }
      const dispatchAfterFirstData = (chunk: Buffer): void => {
        socket.pause();
        socket.removeListener('data', dispatchAfterFirstData);
        socket.unshift(chunk);
        httpServer.emit('connection', socket);
        socket.resume();
      };
      socket.once('data', dispatchAfterFirstData);
      socket.resume();
    };

    const configureHttp1Server = (httpServer: HttpServer): void => {
      httpServer.on('connect', (request, socket, head) => {
        const httpListener = httpListenerForRequest(request);
        if (httpListener === undefined) {
          socket.destroy();
          return;
        }
        if (!accountRequestForConnection(httpListener, request, socket)) return;
        if (requestHeadersTooLarge(httpListener, request, this.config.runtimeLayers)) {
          connectErrorResponse(socket, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(request, httpListener));
          return;
        }
        if (this.applyHeadersWithUnderscoresAction(httpListener, request.rawHeaders, request.headers)) {
          connectErrorResponse(socket, 400, '', httpListener, {});
          return;
        }
        if (requestHeadersCountExceeded(httpListener, request, this.config.runtimeLayers)) {
          connectErrorResponse(socket, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(request, httpListener));
          return;
        }
        void this.handleConnect(httpListener, request, socket, head).catch(() => {
          connectErrorResponse(socket, 500, 'proxy request failed', httpListener, this.getHcmRequestHeaders(request, httpListener));
        });
      });
      httpServer.on('checkContinue', (request, response) => {
        const httpListener = httpListenerForRequest(request);
        if (httpListener === undefined) {
          request.socket.destroy();
          return;
        }
        if (!accountRequestForConnection(httpListener, request, response)) return;
        if (requestHeadersTooLarge(httpListener, request, this.config.runtimeLayers)) {
          responseError(response, 431, 'request headers too large', httpListener, request.headers);
          return;
        }
        if (this.applyHeadersWithUnderscoresAction(httpListener, request.rawHeaders, request.headers)) {
          responseError(response, 400, '', httpListener);
          return;
        }
        if (requestHeadersCountExceeded(httpListener, request, this.config.runtimeLayers)) {
          responseError(response, 431, 'request headers too large', httpListener, request.headers);
          return;
        }
        if (!httpListener.proxy100Continue) response.writeContinue();
        void this.handleHttp(httpListener, request, response)
          .catch(() => responseError(response, 500, 'proxy request failed', httpListener))
          .finally(() => request.resume());
      });
      httpServer.on('upgrade', (request, socket, head) => {
        const httpListener = httpListenerForRequest(request);
        if (httpListener === undefined) {
          socket.destroy();
          return;
        }
        if (!accountRequestForConnection(httpListener, request, socket)) return;
        if (requestHeadersTooLarge(httpListener, request, this.config.runtimeLayers)) {
          connectErrorResponse(socket, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(request, httpListener));
          return;
        }
        if (this.applyHeadersWithUnderscoresAction(httpListener, request.rawHeaders, request.headers)) {
          connectErrorResponse(socket, 400, '', httpListener, {});
          return;
        }
        if (requestHeadersCountExceeded(httpListener, request, this.config.runtimeLayers)) {
          connectErrorResponse(socket, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(request, httpListener));
          return;
        }
        void this.handleUpgrade(httpListener, request, socket, head).catch(() => {
          connectErrorResponse(socket, 500, 'proxy request failed', httpListener, this.getHcmRequestHeaders(request, httpListener));
        });
      });
    };
    for (const httpServer of http1ServersByTimeout.values()) configureHttp1Server(httpServer);

    const httpListenerForRequest = (request: IncomingMessage): HttpListener | undefined => {
      const selected = selectedChains.get(request.socket);
      return selected?.mode === 'http' ? selected as HttpListener : undefined;
    };

    const armHttp2ConnectionIdleTimeout = (session: ServerHttp2Session, httpListener: HttpListener): void => {
      if (httpListener.connectionIdleTimeoutMs <= 0
        || session.closed
        || session.destroyed
        || (http2ActiveStreams.get(session) ?? 0) > 0
        || http2DrainStarted.has(session)) return;
      const previousTimer = http2ConnectionIdleTimers.get(session);
      if (previousTimer !== undefined) previousTimer();
      const idleTimer = scheduleDeadlineTimeout(performance.now() + httpListener.connectionIdleTimeoutMs, () => {
        http2ConnectionIdleTimers.delete(session);
        if (session.closed || session.destroyed || (http2ActiveStreams.get(session) ?? 0) > 0 || http2DrainStarted.has(session)) return;
        this.incrementCounter(`http.${httpListener.statPrefix}.downstream_cx_idle_timeout`);
        startHttp2SessionDrain(http2DrainContext, session, httpListener);
      });
      http2ConnectionIdleTimers.set(session, idleTimer);
    };

    const configureHttp2Server = (server: EventEmitter, httpListener: HttpListener): void => {
      server.on('stream', (value: unknown, _headers: unknown, flags: unknown) => {
        const stream = value as ServerHttp2Stream;
        const session = stream.session as ServerHttp2Session | undefined;
        if (session !== undefined) {
          const idleTimer = http2ConnectionIdleTimers.get(session);
          if (idleTimer !== undefined) idleTimer();
          http2ConnectionIdleTimers.delete(session);
          http2ActiveStreams.set(session, (http2ActiveStreams.get(session) ?? 0) + 1);
          stream.once('close', () => {
            const activeStreams = Math.max(0, (http2ActiveStreams.get(session) ?? 1) - 1);
            if (activeStreams === 0) http2ActiveStreams.delete(session);
            else http2ActiveStreams.set(session, activeStreams);
            armHttp2ConnectionIdleTimeout(session, httpListener);
          });
        }
        if (typeof flags === 'number' && (flags & http2Constants.NGHTTP2_FLAG_END_STREAM) !== 0) {
          http2RequestsEndedWithHeaders.add(stream);
        }
      });
      server.on('request', (request: unknown, response: unknown) => {
        const proxyRequest = request as ProxyHttpRequest;
        const proxyResponse = response as ProxyHttpResponse;
        if (!accountRequestForConnection(httpListener, proxyRequest, proxyResponse)) return;
        if (this.applyHeadersWithUnderscoresAction(httpListener, proxyRequest.rawHeaders, proxyRequest.headers)) {
          if (isHttp2Request(proxyRequest)) proxyRequest.stream.close(http2Constants.NGHTTP2_PROTOCOL_ERROR);
          else responseError(proxyResponse, 400, '', httpListener);
          return;
        }
        if (requestHeadersTooLarge(httpListener, proxyRequest, this.config.runtimeLayers)) {
          responseError(proxyResponse, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(proxyRequest, httpListener));
          return;
        }
        if (requestHeadersCountExceeded(httpListener, proxyRequest, this.config.runtimeLayers)) {
          if (isHttp2Request(proxyRequest)) proxyRequest.stream.close(http2Constants.NGHTTP2_ENHANCE_YOUR_CALM);
          else responseError(proxyResponse, 431, 'request headers too large', httpListener, proxyRequest.headers);
          return;
        }
        void this.handleHttp(httpListener, proxyRequest, proxyResponse)
          .catch(() => {
            responseError(proxyResponse, 500, 'proxy request failed', httpListener);
          })
          .finally(() => proxyRequest.resume());
      });
      server.on('checkContinue', (request: unknown, response: unknown) => {
        const proxyRequest = request as ProxyHttpRequest;
        const proxyResponse = response as ProxyHttpResponse;
        if (!accountRequestForConnection(httpListener, proxyRequest, proxyResponse)) return;
        if (this.applyHeadersWithUnderscoresAction(httpListener, proxyRequest.rawHeaders, proxyRequest.headers)) {
          if (isHttp2Request(proxyRequest)) proxyRequest.stream.close(http2Constants.NGHTTP2_PROTOCOL_ERROR);
          else responseError(proxyResponse, 400, '', httpListener);
          return;
        }
        if (requestHeadersTooLarge(httpListener, proxyRequest, this.config.runtimeLayers)) {
          responseError(proxyResponse, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(proxyRequest, httpListener));
          return;
        }
        if (requestHeadersCountExceeded(httpListener, proxyRequest, this.config.runtimeLayers)) {
          if (isHttp2Request(proxyRequest)) proxyRequest.stream.close(http2Constants.NGHTTP2_ENHANCE_YOUR_CALM);
          else responseError(proxyResponse, 431, 'request headers too large', httpListener, proxyRequest.headers);
          return;
        }
        if (!httpListener.proxy100Continue) proxyResponse.writeContinue();
        void this.handleHttp(httpListener, proxyRequest, proxyResponse)
          .catch(() => {
            responseError(proxyResponse, 500, 'proxy request failed', httpListener, this.getHcmRequestHeaders(proxyRequest, httpListener));
          })
          .finally(() => proxyRequest.resume());
      });
      server.on('connect', (request: unknown, socket: unknown, head: unknown) => {
        const possibleHttp2Request = request as ProxyHttpRequest;
        if (isHttp2Request(possibleHttp2Request)) {
          const http2Response = socket as Http2ServerResponse;
          if (!accountRequestForConnection(httpListener, possibleHttp2Request, http2Response)) return;
          if (this.applyHeadersWithUnderscoresAction(httpListener, possibleHttp2Request.rawHeaders, possibleHttp2Request.headers)) {
            possibleHttp2Request.stream.close(http2Constants.NGHTTP2_PROTOCOL_ERROR);
            return;
          }
          if (requestHeadersTooLarge(httpListener, possibleHttp2Request, this.config.runtimeLayers)) {
            responseError(http2Response, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(possibleHttp2Request, httpListener));
            return;
          }
          if (requestHeadersCountExceeded(httpListener, possibleHttp2Request, this.config.runtimeLayers)) {
            possibleHttp2Request.stream.close(http2Constants.NGHTTP2_ENHANCE_YOUR_CALM);
            return;
          }
          void this.handleHttp2Connect(httpListener, possibleHttp2Request, http2Response).catch(() => {
            responseError(
              http2Response,
              500,
              'proxy request failed',
              httpListener,
              this.getHcmRequestHeaders(possibleHttp2Request, httpListener),
            );
          });
          return;
        }
        const http1Request = request as IncomingMessage;
        const downstream = socket as Duplex;
        const connectHead = Buffer.isBuffer(head) ? head : Buffer.alloc(0);
        if (!accountRequestForConnection(httpListener, http1Request, downstream)) return;
        if (requestHeadersTooLarge(httpListener, http1Request, this.config.runtimeLayers)) {
          connectErrorResponse(downstream, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(http1Request, httpListener));
          return;
        }
        if (this.applyHeadersWithUnderscoresAction(httpListener, http1Request.rawHeaders, http1Request.headers)) {
          connectErrorResponse(downstream, 400, '', httpListener, {});
          return;
        }
        if (requestHeadersCountExceeded(httpListener, http1Request, this.config.runtimeLayers)) {
          connectErrorResponse(downstream, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(http1Request, httpListener));
          return;
        }
        void this.handleConnect(httpListener, http1Request, downstream, connectHead).catch(() => {
          connectErrorResponse(downstream, 500, 'proxy request failed', httpListener, this.getHcmRequestHeaders(http1Request, httpListener));
        });
      });
      server.on('upgrade', (request: unknown, socket: unknown, head: unknown) => {
        const http1Request = request as IncomingMessage;
        const downstream = socket as Duplex;
        const upgradeHead = Buffer.isBuffer(head) ? head : Buffer.alloc(0);
        if (!accountRequestForConnection(httpListener, http1Request, downstream)) return;
        if (requestHeadersTooLarge(httpListener, http1Request, this.config.runtimeLayers)) {
          connectErrorResponse(downstream, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(http1Request, httpListener));
          return;
        }
        if (this.applyHeadersWithUnderscoresAction(httpListener, http1Request.rawHeaders, http1Request.headers)) {
          connectErrorResponse(downstream, 400, '', httpListener, {});
          return;
        }
        if (requestHeadersCountExceeded(httpListener, http1Request, this.config.runtimeLayers)) {
          connectErrorResponse(downstream, 431, 'request headers too large', httpListener, this.getHcmRequestHeaders(http1Request, httpListener));
          return;
        }
        void this.handleUpgrade(httpListener, http1Request, downstream, upgradeHead).catch(() => {
          connectErrorResponse(downstream, 500, 'proxy request failed', httpListener, this.getHcmRequestHeaders(http1Request, httpListener));
        });
      });
      server.on('session', (value: unknown) => {
        const session = value as ServerHttp2Session;
        http2Sessions.set(session, httpListener);
        session.on('error', () => undefined);
        session.setLocalWindowSize(httpListener.http2ProtocolOptions.initialConnectionWindowSize);
        armHttp2ConnectionIdleTimeout(session, httpListener);
        if (httpListener.maxConnectionDurationMs !== undefined && httpListener.maxConnectionDurationMs > 0) {
          const durationDelayMs = jitteredConnectionDurationMs(
            httpListener.maxConnectionDurationMs,
            httpListener.maxConnectionDurationJitterPercent,
          );
          const durationTimer = scheduleDeadlineTimeout(performance.now() + durationDelayMs, () => {
            http2ConnectionDurationTimers.delete(session);
            this.incrementCounter(`http.${httpListener.statPrefix}.downstream_cx_max_duration_reached`);
            startHttp2SessionDrain(http2DrainContext, session, httpListener);
          });
          http2ConnectionDurationTimers.set(session, durationTimer);
        }
        session.once('close', () => {
          http2Sessions.delete(session);
          const drainTimer = http2DrainTimers.get(session);
          if (drainTimer !== undefined) drainTimer();
          http2DrainTimers.delete(session);
          const durationTimer = http2ConnectionDurationTimers.get(session);
          if (durationTimer !== undefined) durationTimer();
          http2ConnectionDurationTimers.delete(session);
          const idleTimer = http2ConnectionIdleTimers.get(session);
          if (idleTimer !== undefined) idleTimer();
          http2ConnectionIdleTimers.delete(session);
          http2ActiveStreams.delete(session);
        });
      });
      if (httpListener.codecType === 'AUTO') {
        server.on('secureConnection', (value: unknown) => {
          const socket = value as TLSSocket;
          if (socket.alpnProtocol !== 'h2') startHttp1ConnectionLifecycle(httpListener, socket);
        });
      }
      server.on('sessionError', () => undefined);
      server.on('unknownProtocol', (value: unknown) => (value as Socket).destroy());
    };

    const tlsServers = new Map<ProxyFilterChain, TlsServer[]>();
    const tlsCertificateMetadata = new Map<ProxyFilterChain, DownstreamTlsCertificateMetadata[]>();
    const http2Servers = new Map<ProxyFilterChain, EventEmitter[]>();
    const configureClientCertificateGuard = (server: TlsServer, chain: ProxyFilterChain): void => {
      if (chain.tls === undefined) return;
      server.on('secureConnection', (socket: TLSSocket) => {
        const policy = downstreamClientCertificatePolicy(chain.tls!, this.tlsSecrets);
        if (!policy.requestCertificate) return;
        if (!downstreamPeerCertificateIsAllowed(policy, socket)) socket.destroy();
      });
    };
    for (const chain of allChains) {
      if (chain.mode === 'http' && chain.codecType !== 'HTTP1') {
        const httpListener = chain as HttpListener;
        const settings = {
          headerTableSize: httpListener.http2ProtocolOptions.hpackTableSize,
          maxConcurrentStreams: httpListener.http2ProtocolOptions.maxConcurrentStreams,
          initialWindowSize: httpListener.http2ProtocolOptions.initialStreamWindowSize,
          maxHeaderListSize: 16_777_215,
          enableConnectProtocol: httpListener.http2ProtocolOptions.allowConnect,
        };
        if (chain.tls === undefined) {
          const http2Server = createHttp2Server({ maxHeaderListPairs: 1_000_000, settings });
          configureHttp2Server(http2Server, httpListener);
          http2Servers.set(chain, [http2Server]);
        } else {
          const downstream = await downstreamTlsOptions(chain.tls, this.tlsSecrets);
          const secureServers = downstream.certificateOptions.map((options) => {
            const secureServerOptions = {
              ...options,
              allowHTTP1: httpListener.codecType === 'AUTO',
              maxHeaderListPairs: 1_000_000,
              maxHeaderSize: http1MaxHeaderSize,
              settings,
            } as Parameters<typeof createHttp2SecureServer>[0] & { maxHeaderSize: number };
            const secureServer = createHttp2SecureServer(secureServerOptions);
            Object.assign(secureServer, { maxHeaderSize: http1MaxHeaderSize, maxHeadersCount: 0 });
            configureClientCertificateGuard(secureServer, chain);
            configureDownstreamSessionCache(secureServer, chain.tls!);
            installDownstreamSessionTicketKeys(secureServer, downstream.sessionTicketKeys);
            configureHttp2Server(secureServer, httpListener);
            return secureServer;
          });
          tlsServers.set(chain, secureServers);
          tlsCertificateMetadata.set(chain, downstream.certificateMetadata);
          http2Servers.set(chain, secureServers);
        }
        continue;
      }
      if (chain.tls === undefined) continue;
      const downstream = await downstreamTlsOptions(chain.tls, this.tlsSecrets);
      const secureServers = downstream.certificateOptions.map((options) => createTlsServer(options, (secureSocket) => {
        const policy = downstreamClientCertificatePolicy(chain.tls!, this.tlsSecrets);
        if (policy.requestCertificate) {
          if (!downstreamPeerCertificateIsAllowed(policy, secureSocket)) {
            secureSocket.destroy();
            return;
          }
        }
        selectedChains.set(secureSocket, chain);
        if (chain.mode === 'http') {
          startHttp1ConnectionLifecycle(chain as HttpListener, secureSocket);
          dispatchHttp1Socket(secureSocket, chain);
        } else {
          this.handleTcp(chain as Extract<ProxyFilterChain, { mode: 'tcp' }>, secureSocket);
        }
      }));
      for (const secureServer of secureServers) {
        configureClientCertificateGuard(secureServer, chain);
        configureDownstreamSessionCache(secureServer, chain.tls);
        installDownstreamSessionTicketKeys(secureServer, downstream.sessionTicketKeys);
      }
      tlsServers.set(chain, secureServers);
      tlsCertificateMetadata.set(chain, downstream.certificateMetadata);
    }

    const requiresSniInspection = allChains.some((chain) => chain.tls?.requireSni === true);
    const requiresCertificateInspection = listener.tlsInspector !== undefined
      || requiresSniInspection
      || allChains.some((chain) => (chain.tls?.certificates.length ?? 0) > 1);
    const server = createTcpServer({ pauseOnConnect: true }, (downstream) => {
      void (async () => {
        let inspection: ClientHelloInfo | undefined;
        if (requiresCertificateInspection) {
          const configuredListenerFilterSettings: ListenerFilterSettings = listener.listenerFilters ?? {
            timeoutMs: 15_000,
            continueOnTimeout: false,
          };
          const listenerFilterSettings = listener.tlsInspector === undefined
            ? { ...configuredListenerFilterSettings, continueOnTimeout: !requiresSniInspection }
            : configuredListenerFilterSettings;
          inspection = await inspectClientHello(downstream, {
            maxClientHelloSize: listener.tlsInspector?.maxClientHelloSize ?? 65_536,
            timeoutMs: listenerFilterSettings.timeoutMs,
            continueOnTimeout: listenerFilterSettings.continueOnTimeout,
          });
          if (inspection?.timedOut === true
            || (inspection?.malformed === true
              && listener.tlsInspector?.closeConnectionOnClientHelloParsingErrors === true)) {
            downstream.destroy();
            return;
          }
        }
        const selected = selectFilterChain(listener, downstream, inspection);
        if (selected === undefined) {
          downstream.destroy();
          return;
        }
        if (selected.tls?.requireSni === true) {
          const serverName = inspection?.serverName;
          const certificateMetadata = tlsCertificateMetadata.get(selected) ?? [];
          const serverNameMatchesCertificate = serverName !== undefined && certificateMetadata.some((certificate) => (
            certificate.available
            && certificate.serverNames.some((pattern) => dnsNameMatches(serverName, pattern))
          ));
          if (!serverNameMatchesCertificate) {
            downstream.destroy();
            return;
          }
        }
        if (selected.tls !== undefined) {
          const servers = tlsServers.get(selected);
          if (servers === undefined || servers.length === 0) {
            downstream.destroy();
            return;
          }
          const certificateIndex = selectDownstreamCertificateIndex(
            selected.tls,
            tlsCertificateMetadata.get(selected) ?? [],
            inspection,
          );
          const tlsServer = servers[certificateIndex] ?? servers[0]!;
          tlsServer.emit('connection', downstream);
          return;
        }
        if (selected.mode === 'http') {
          const http2Server = http2Servers.get(selected)?.[0];
          if (http2Server !== undefined && selected.codecType === 'HTTP2') {
            http2Server.emit('connection', downstream);
            if (selected.tls === undefined) downstream.resume();
            return;
          }
          if (http2Server !== undefined && selected.codecType === 'AUTO') {
            const httpListener = selected as HttpListener;
            startHttp1ConnectionLifecycle(httpListener, downstream);
            if (await inspectHttp2Preface(downstream)) {
              cancelHttp1ConnectionLifecycle(downstream);
              http2Server.emit('connection', downstream);
              downstream.resume();
              return;
            }
          }
          selectedChains.set(downstream, selected);
          startHttp1ConnectionLifecycle(selected as HttpListener, downstream);
          dispatchHttp1Socket(downstream, selected);
        } else {
          this.handleTcp(selected as Extract<ProxyFilterChain, { mode: 'tcp' }>, downstream);
        }
      })().catch(() => downstream.destroy());
    });
    return {
      name: listener.name,
      server,
      sockets: trackSockets(server),
      udpSessions: new Map(),
      http1ParserServers: new Set(http1ServersByTimeout.values()),
      tlsServers,
      tlsCertificateMetadata,
      http2Sessions,
      http2DrainTimers,
      http2ConnectionDurationTimers,
      http2ConnectionIdleTimers,
      http2DrainStarted,
    };
  }

  private createHttpStreamIdleTimeout(
    listener: HttpListener,
    request: ProxyHttpRequest,
    response: ProxyHttpResponse | Duplex,
  ): HttpStreamIdleTimeout {
    let streamIdleTimeout: HttpStreamIdleTimeout;
    streamIdleTimeout = new HttpStreamIdleTimeout(request, response, listener.streamIdleTimeoutMs, (status, responseStarted, reason) => {
      if (reason === 'max_duration') this.incrementCounter(`http.${listener.statPrefix}.downstream_rq_max_duration_reached`);
      if (response instanceof Duplex) {
        if (responseStarted || response.destroyed || response.writableEnded) {
          streamIdleTimeout.cancelUpstreamRequest();
          response.destroy();
          return;
        }
        response.once('finish', () => streamIdleTimeout.cancelUpstreamRequest());
        connectErrorResponse(response, status, reason === 'max_duration' ? 'downstream duration timeout' : 'stream timeout', listener, this.getHcmRequestHeaders(request, listener));
        return;
      }
      if (responseStarted || response.headersSent || response.destroyed || response.writableEnded) {
        streamIdleTimeout.cancelUpstreamRequest();
        response.destroy();
        return;
      }
      if (status === 408 && !isHttp2Request(request) && response instanceof ServerResponse) response.shouldKeepAlive = false;
      response.once('finish', () => streamIdleTimeout.cancelUpstreamRequest());
      responseError(response, status, reason === 'max_duration' ? 'downstream duration timeout' : 'stream timeout', listener, this.getHcmRequestHeaders(request, listener));
    });
    if (listener.maxStreamDurationMs !== undefined && listener.maxStreamDurationMs > 0) {
      streamIdleTimeout.setMaxDuration(listener.maxStreamDurationMs);
    }
    return streamIdleTimeout;
  }

  private createHttpRequestTimeout(
    listener: HttpListener,
    request: ProxyHttpRequest,
    response: ProxyHttpResponse | Duplex,
  ): HttpRequestTimeout {
    let requestTimeout: HttpRequestTimeout;
    requestTimeout = new HttpRequestTimeout(request, response, listener.requestTimeoutMs, (requestComplete, responseStarted) => {
      this.incrementCounter(`http.${listener.statPrefix}.downstream_rq_timeout`);
      const status = requestComplete ? 504 : 408;
      if (response instanceof Duplex) {
        if (responseStarted || response.destroyed || response.writableEnded) {
          requestTimeout.cancelUpstreamRequest();
          response.destroy();
          return;
        }
        connectErrorResponse(response, status, 'request timeout', listener, this.getHcmRequestHeaders(request, listener));
        return;
      }
      if (responseStarted || response.headersSent || response.destroyed || response.writableEnded) {
        requestTimeout.cancelUpstreamRequest();
        response.destroy();
        return;
      }
      if (status === 408 && !isHttp2Request(request) && response instanceof ServerResponse) {
        response.shouldKeepAlive = false;
      }
      responseError(response, status, 'request timeout', listener, this.getHcmRequestHeaders(request, listener));
      if (status === 408 && isHttp2Request(request)) {
        request.stream.close(http2Constants.NGHTTP2_CANCEL);
      }
    });
    return requestTimeout;
  }

  private setRouteStreamIdleTimeout(
    streamIdleTimeout: HttpStreamIdleTimeout,
    route: HttpRoute,
    listener: HttpListener,
    headers: IncomingHttpHeaders,
    updateGrpcTimeoutHeader = false,
  ): void {
    if (route.action.kind === 'cluster' || route.action.kind === 'weighted_clusters') {
      if (route.action.idleTimeoutMs !== undefined) streamIdleTimeout.setTimeout(route.action.idleTimeoutMs);
      if (usesRouteMaxStreamDuration(route.action)) {
        const timeoutMs = routeMaxStreamDurationMs(route.action, headers, listener.maxStreamDurationMs);
        streamIdleTimeout.setMaxDuration(timeoutMs);
        if (updateGrpcTimeoutHeader && isGrpcRequest(headers)) {
          if (timeoutMs !== undefined) headers['grpc-timeout'] = formatGrpcTimeoutHeader(timeoutMs);
          else if (listener.maxStreamDurationMs !== undefined && listener.maxStreamDurationMs > 0) delete headers['grpc-timeout'];
        }
      }
    }
  }

  private async handleHttp(listener: HttpListener, request: ProxyHttpRequest, response: ProxyHttpResponse): Promise<void> {
    listener = this.currentHttpListener(listener);
    const streamIdleTimeout = this.createHttpStreamIdleTimeout(listener, request, response);
    const requestTimeout = this.createHttpRequestTimeout(listener, request, response);
    listener = await this.listenerForScopedRequest(listener, request);
    let requestTrailersRejected = false;
    const rejectExcessiveRequestTrailers = (): boolean => {
      if (requestTrailersRejected) return true;
      const trailersTooLargeBeforeAction = requestTrailerListSizeBytes(request)
        > effectiveRequestHeadersKb(listener, this.config.runtimeLayers) * 1_024;
      const rejectTrailerBlock = (status: number, resetCode: number, trailersTooLarge = false): true => {
        requestTrailersRejected = true;
        if (isHttp2Request(request)) {
          if (status === 431 && trailersTooLarge && !response.headersSent && !response.writableEnded) {
            responseError(response, status, 'request headers too large', listener, this.getHcmRequestHeaders(request, listener));
          } else {
            request.stream.close(resetCode);
          }
        } else if (!response.headersSent && !response.writableEnded) {
          responseError(response, status, status === 400 ? '' : 'request headers too large', listener, this.getHcmRequestHeaders(request, listener));
        } else {
          request.socket.destroy();
        }
        return true;
      };
      if (!isHttp2Request(request) && trailersTooLargeBeforeAction) {
        return rejectTrailerBlock(431, http2Constants.NGHTTP2_ENHANCE_YOUR_CALM, true);
      }
      if (this.applyHeadersWithUnderscoresAction(listener, request.rawTrailers, request.trailers)) {
        return rejectTrailerBlock(400, http2Constants.NGHTTP2_PROTOCOL_ERROR);
      }
      const trailersTooLarge = requestTrailerListSizeBytes(request)
        > effectiveRequestHeadersKb(listener, this.config.runtimeLayers) * 1_024;
      const trailersCountExceeded = request.rawTrailers.length / 2
        > effectiveRequestHeadersCount(listener, this.config.runtimeLayers);
      if (!trailersTooLarge && !trailersCountExceeded) return false;
      return rejectTrailerBlock(431, http2Constants.NGHTTP2_ENHANCE_YOUR_CALM, trailersTooLarge);
    };
    request.once('end', rejectExcessiveRequestTrailers);
    if (request.readableEnded && rejectExcessiveRequestTrailers()) return;
    const downstreamRequestStartedAt = performance.now();
    let downstreamRequestRecorded = false;
    const recordDownstreamRequestDuration = (): void => {
      if (downstreamRequestRecorded) return;
      downstreamRequestRecorded = true;
      this.recordHistogram(`http.${listener.statPrefix}.downstream_rq_time`, performance.now() - downstreamRequestStartedAt);
    };
    response.once('finish', recordDownstreamRequestDuration);
    response.once('close', recordDownstreamRequestDuration);
    const pathPolicy = applyHttpPathPolicy(request, listener);
    let connectionHeaders = this.getHcmRequestHeaders(request, listener);
    if (pathPolicy.kind !== 'continue') {
      writeHttpPathPolicyResponse(response, pathPolicy, listener, connectionHeaders);
      return;
    }
    if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
    let routeFilterPreview = await previewRequestHttpFiltersWithBody(
      listener,
      request,
      connectionHeaders,
      this.config.runtimeLayers,
      this.genericCredentialValues,
    );
    if (routeFilterPreview.credentialDenied) {
      request.resume();
      responseError(response, 401, '', listener, connectionHeaders);
      return;
    }
    const matchedHealthCheckFilter = this.matchingHealthCheckFilter(listener, request, connectionHeaders, routeFilterPreview);
    const healthCheckFilterIndex = matchedHealthCheckFilter === undefined
      ? -1
      : listener.httpFilters?.indexOf(matchedHealthCheckFilter) ?? -1;
    const hasEarlierCorsFilter = healthCheckFilterIndex > 0
      && listener.httpFilters?.slice(0, healthCheckFilterIndex).some((filter) => filter.kind === 'cors' && filter.enabled) === true;
    const hasEarlierBufferFilter = healthCheckFilterIndex > 0
      && listener.httpFilters?.slice(0, healthCheckFilterIndex).some((filter) => filter.kind === 'buffer' && filter.enabled) === true;
    const hasEarlierBodySizeLimitFilter = healthCheckFilterIndex > 0
      && listener.httpFilters?.slice(0, healthCheckFilterIndex).some((filter) => filter.kind === 'body_size_limit' && filter.enabled) === true;
    const hasEarlierGrpcWebFilter = healthCheckFilterIndex > 0
      && listener.httpFilters?.slice(0, healthCheckFilterIndex).some((filter) => filter.kind === 'grpc_web' && filter.enabled) === true;
    const hasEarlierRbacFilter = healthCheckFilterIndex > 0
      && listener.httpFilters?.slice(0, healthCheckFilterIndex).some((filter) => filter.kind === 'rbac' && filter.enabled) === true;
    const hasEarlierCsrfFilter = healthCheckFilterIndex > 0
      && listener.httpFilters?.slice(0, healthCheckFilterIndex).some((filter) => filter.kind === 'csrf' && filter.enabled) === true;
    const hasEarlierFaultFilter = healthCheckFilterIndex > 0
      && listener.httpFilters?.slice(0, healthCheckFilterIndex).some((filter) => filter.kind === 'fault' && filter.enabled) === true;
    const deferHealthCheckFilter = hasEarlierCorsFilter || hasEarlierBufferFilter || hasEarlierBodySizeLimitFilter || hasEarlierGrpcWebFilter
      || hasEarlierRbacFilter || hasEarlierCsrfFilter || hasEarlierFaultFilter;
    const deferredHealthCheckFilter = deferHealthCheckFilter ? matchedHealthCheckFilter : undefined;
    let healthCheckFilter = deferHealthCheckFilter ? undefined : matchedHealthCheckFilter;
    if (healthCheckFilter !== undefined
      && this.handleHealthCheckFilterRequest(listener, request, response, connectionHeaders, healthCheckFilter)) return;
    const host = hostHeader(request, listener.ignorePortInHostMatching === true, listener.vhostHeader, routeFilterPreview.headers);
    const virtualHost = host === undefined ? undefined : await this.selectVirtualHostForRequest(listener, host);
    let route = selectVirtualHostRoute(
      virtualHost,
      request,
      routeFilterPreview.headers,
      listener.ignorePathParametersInPathMatching,
      this.config.runtimeLayers,
      listener.httpFilters?.some((filter) => filter.kind === 'grpc_web' && filter.enabled) === true,
      listener.addUserAgent === true || listener.useRemoteAddress || routeFilterPreview.preferEffectiveHeaderMatches,
      routeFilterPreview.dynamicMetadata,
      routeFilterPreview.filterState,
    );
    const routeSelection = refreshRouteForJsonToMetadataPerRouteConfig(
      listener,
      request,
      connectionHeaders,
      this.config.runtimeLayers,
      this.genericCredentialValues,
      routeFilterPreview,
      virtualHost,
      route,
    );
    routeFilterPreview = routeSelection.preview;
    route = routeSelection.route;
    const weightedCluster = routeSelection.weightedCluster;
    if (!route) {
      const unmatchedFilterResult = await this.decodeUnmatchedHttpFilters(
        listener,
        request,
        connectionHeaders,
        undefined,
        routeFilterPreview,
      );
      releaseHttpFaultWhenResponseEnds(response, unmatchedFilterResult?.context);
      if (unmatchedFilterResult?.faultCancelled === true) return;
      if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
      if (request.readableEnded || !requestHasBody(request, connectionHeaders)) requestTimeout.disarm();
      if (unmatchedFilterResult !== undefined) {
        connectionHeaders = unmatchedFilterResult.headers;
        if (unmatchedFilterResult.bufferFailure !== undefined) requestTrailersRejected = true;
        if (this.respondToBufferFailure(listener, request, unmatchedFilterResult.bufferFailure, (status, message) => {
          responseError(response, status, message, listener, connectionHeaders, unmatchedFilterResult.context);
        })) return;
        if (this.respondToFaultOrCdnLoopReply(request, unmatchedFilterResult, (reply, context) => {
          responseError(response, reply.status, '', listener, connectionHeaders, context, reply.body, reply.grpcStatus);
        })) return;
        if (this.respondToLocalRateLimitFilterReply(request, unmatchedFilterResult, (reply, context) => {
          responseError(response, reply.status, 'local_rate_limited', listener, connectionHeaders, context, reply.body);
        })) return;
        if (this.respondToCredentialInjectorReply(request, unmatchedFilterResult, (context) => {
          responseError(response, 401, '', listener, connectionHeaders, context);
        })) return;
                if (this.respondToCsrfFilterReply(request, unmatchedFilterResult, (context) => {
          responseError(response, 403, 'Invalid origin', listener, connectionHeaders, context, Buffer.from('Invalid origin'));
        })) return;
if (this.respondToRbacFilterReply(request, unmatchedFilterResult, (context) => {
          responseError(response, 403, 'RBAC: access denied', listener, connectionHeaders, context, Buffer.from('RBAC: access denied'));
        })) return;
        if (requestTrailersRejected) return;
      }
      if (deferredHealthCheckFilter !== undefined) {
        healthCheckFilter = deferredHealthCheckFilter;
        if (this.handleHealthCheckFilterRequest(
          listener,
          request,
          response,
          connectionHeaders,
          deferredHealthCheckFilter,
          unmatchedFilterResult?.context,
        )) return;
      }
      const healthContext = healthCheckFilter === undefined
        ? undefined
        : this.healthCheckResponseContext(
          listener,
          request,
          connectionHeaders,
          healthCheckFilter,
          false,
          listener.httpFilters?.length ?? 0,
        );
      responseError(response, 404, '', listener, connectionHeaders, healthContext ?? unmatchedFilterResult?.context);
      return;
    }
    this.setRouteStreamIdleTimeout(streamIdleTimeout, route, listener, connectionHeaders);
    if (streamIdleTimeout.hasExpired) return;
    const filterResult = await this.decodeHttpFilters(
      listener,
      request,
      connectionHeaders,
      virtualHost,
      route,
      weightedCluster,
      undefined,
      routeFilterPreview,
    );
    releaseHttpFaultWhenResponseEnds(response, filterResult.context);
    if (filterResult.faultCancelled === true) return;
    if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
    if (request.readableEnded || !requestHasBody(request, connectionHeaders)) requestTimeout.disarm();
    connectionHeaders = filterResult.headers;
    this.setRouteStreamIdleTimeout(streamIdleTimeout, route, listener, connectionHeaders, true);
    if (streamIdleTimeout.hasExpired) return;
    const corsContext = filterResult.context;
    if (filterResult.bufferFailure !== undefined) requestTrailersRejected = true;
    if (this.respondToBufferFailure(listener, request, filterResult.bufferFailure, (status, message) => {
      responseError(response, status, message, listener, connectionHeaders, corsContext);
    })) return;
    if (this.respondToFaultOrCdnLoopReply(request, filterResult, (reply, context) => {
      responseError(response, reply.status, '', listener, connectionHeaders, context, reply.body, reply.grpcStatus);
    })) return;
    if (this.respondToLocalRateLimitFilterReply(request, filterResult, (reply, context) => {
      responseError(response, reply.status, 'local_rate_limited', listener, connectionHeaders, context, reply.body);
    })) return;
    if (this.respondToCredentialInjectorReply(request, filterResult, (context) => {
      responseError(response, 401, '', listener, connectionHeaders, context);
    })) return;
        if (this.respondToCsrfFilterReply(request, filterResult, (context) => {
      responseError(response, 403, 'Invalid origin', listener, connectionHeaders, context, Buffer.from('Invalid origin'));
    })) return;
if (this.respondToRbacFilterReply(request, filterResult, (context) => {
      responseError(response, 403, 'RBAC: access denied', listener, connectionHeaders, context, Buffer.from('RBAC: access denied'));
    })) return;
    if (requestTrailersRejected) return;
    if (filterResult.preflightResponseHeaders !== undefined) {
      request.resume();
      const responseHeaders = applyServerHeader(applyRequestIdResponse({
        ...filterResult.preflightResponseHeaders,
        'content-length': '0',
      }, connectionHeaders, listener), listener);
      writeHttpResponseHead(response, 200, applyHttpFilterResponseHeaders(listener, responseHeaders, corsContext, 200));
      response.end();
      return;
    }
    if (deferredHealthCheckFilter !== undefined
      && this.healthCheckFilterMatches(listener, deferredHealthCheckFilter, request, connectionHeaders, false)) {
      healthCheckFilter = deferredHealthCheckFilter;
      if (this.handleHealthCheckFilterRequest(listener, request, response, connectionHeaders, deferredHealthCheckFilter, corsContext)) return;
    }
    if (healthCheckFilter !== undefined && corsContext !== undefined) {
      corsContext.healthCheckRequest = true;
      corsContext.healthCheckClusterName = this.config.clusterName ?? '';
    }
    if (route.action.kind === 'direct_response') {
      const body = route.action.body;
      const responseHeaders = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations({
        'content-length': String(body.length),
        ...(body.length > 0 ? { 'content-type': 'text/plain; charset=utf-8' } : {}),
      }, route.headerMutationLayers, corsContext, route.action.status), corsContext, route.action.status, undefined, body.length, false, body), connectionHeaders, listener), listener);
      if (corsContext?.grpcWebRequest !== undefined) {
        writeHttpResponseHead(
          response,
          route.action.status,
          stripHopByHop(grpcWebLocalResponseHeaders(responseHeaders, route.action.status, body)),
        );
        response.end();
        return;
      }
      const canSendResponseTrailers = body.length > 0
        && request.method?.toUpperCase() !== 'HEAD'
        && route.action.status !== 204
        && route.action.status !== 304
        && !(route.action.status >= 100 && route.action.status < 200);
      writeHttpResponseHead(response, route.action.status, canSendResponseTrailers
        ? prepareDownstreamResponseTrailerHeaders(stripHopByHop(responseHeaders), {}, 'HTTP1', request, listener, corsContext)
        : stripHopByHop(responseHeaders));
      pipeBufferedResponseBody(body, response, corsContext, () => {
        if (!canSendResponseTrailers || response.destroyed || response.writableEnded) return;
        const responseTrailers = applyHttpFilterResponseTrailers(listener, {}, corsContext);
        if (Object.keys(responseTrailers).length > 0) response.addTrailers(responseTrailers);
      });
      return;
    }
    if (route.action.kind === 'redirect') {
      const responseHeaders = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations({
        location: redirectLocation(route, request, connectionHeaders),
        'content-length': '0',
      }, route.headerMutationLayers, corsContext, route.action.status), corsContext), connectionHeaders, listener), listener);
      if (corsContext?.grpcWebRequest !== undefined) {
        writeHttpResponseHead(
          response,
          route.action.status,
          stripHopByHop(grpcWebLocalResponseHeaders(responseHeaders, route.action.status, '')),
        );
        response.end();
        return;
      }
      writeHttpResponseHead(response, route.action.status, stripHopByHop(responseHeaders));
      response.end();
      return;
    }

    const clusterName = route.action.kind === 'cluster' ? route.action.cluster : weightedCluster?.name;
    if (clusterName === undefined) {
      responseError(response, 503, 'upstream cluster is unavailable', listener, connectionHeaders, corsContext);
      return;
    }
    const clusterRuntime = this.clusters.get(clusterName);
    if (!clusterRuntime) {
      responseError(response, route.action.clusterNotFoundResponseCode, '', listener, connectionHeaders, corsContext);
      return;
    }
    initializeGrpcStatsRequests(corsContext, clusterName);
    const strictHeaderError = strictRouterHeaderError(listener, connectionHeaders);
    if (strictHeaderError !== undefined) {
      responseError(response, 400, `invalid header '${strictHeaderError.name}' with value '${strictHeaderError.value}'`, listener, connectionHeaders, corsContext);
      return;
    }
    const configuredRetryPolicy = route.retryPolicy ?? virtualHost?.retryPolicy;
    const retryPolicy = requestRetryPolicy(configuredRetryPolicy, connectionHeaders);
    const retryRequestEligible = retryPolicy === undefined || retryRequestHeadersMatch(retryPolicy, request, connectionHeaders);
    const routeTimeoutMs = requestTimeoutMs(route, connectionHeaders);
    if (retryPolicy !== undefined && (
      retryPolicy.perTryTimeoutMs > 0
      || (retryPolicy.retryOn.length > 0 && retryPolicy.numRetries > 0 && retryRequestEligible)
    )) {
      const effectiveRetryPolicy = retryRequestEligible ? retryPolicy : { ...retryPolicy, retryOn: [] };
      await this.handleRetriableHttp(
        listener,
        request,
        response,
        route,
        virtualHost!,
        weightedCluster,
        clusterRuntime,
        connectionHeaders,
        effectiveRetryPolicy,
        routeTimeoutMs,
        streamIdleTimeout,
        requestTimeout,
        corsContext,
        rejectExcessiveRequestTrailers,
      );
      return;
    }
    if (corsContext !== undefined) corsContext.attemptCount = 1;
    const selectedUpstream = this.selectUpstream(clusterRuntime, 'request', {
      route,
      request,
      requestHeaders: connectionHeaders,
      responseContext: corsContext,
      subsetMetadata: routeSubsetMetadata(route, weightedCluster),
    });
    if (selectedUpstream === undefined) {
      const message = this.isRequestCircuitBreakerOpen(clusterRuntime, route.priority ?? 'DEFAULT')
        ? 'upstream overflow'
        : 'no healthy upstream';
      responseError(response, 503, message, listener, connectionHeaders, corsContext);
      return;
    }
    const runtime = selectedUpstream.runtime;
    const selected = selectedUpstream.endpointIndex;
    const endpoint = runtime.config.endpoints[selected];
    const releaseRequest = this.acquireActiveRequest(runtime, selected, route.priority ?? 'DEFAULT');
    this.startRequestMirrors(listener, request, response, route, virtualHost!, connectionHeaders, runtime, routeTimeoutMs, corsContext);
    const release = releaseRequest;
    const headerMutationLayers = weightedCluster === undefined
      ? route.headerMutationLayers
      : [weightedCluster.headerMutationLayer, ...(route.headerMutationLayers ?? [])];
    const requestTrailers = requestTrailerState(request, listener, connectionHeaders, corsContext);
    let headers = stripHopByHop(stripRouterControlHeaders(connectionHeaders));
    headers = applyRouterAttemptHeaders(headers, virtualHost!, 1);
    headers = stripHopByHop(applyRequestHeaderMutations(headers, headerMutationLayers, corsContext));
    headers = prepareUpstreamRequestTrailerHeaders(
      headers,
      runtime.config.upstreamProtocol,
      requestTrailers.names,
      requestTrailers.mayHaveTrailers,
    );
    rewriteRequestHost(headers, route, weightedCluster, endpoint, request, listener.suppressEnvoyHeaders);
    const originalPath = requestTargetParts(request.url ?? '/');
    const upstreamPath = this.upstreamPath(route, firstHeaderValue(connectionHeaders, ':path') ?? request.url ?? '/', headers, request);
    if (!listener.suppressEnvoyHeaders && hasRoutePathRewrite(route) && upstreamPath !== '') {
      headers['x-envoy-original-path'] = `${originalPath.path}${originalPath.query}`;
    }

    let timedOut = false;
    let connectionTimedOut = false;
    let requestTimer: NodeJS.Timeout | undefined;
    let connectionTimer: NodeJS.Timeout | undefined;
    const clearRequestTimer = (): void => {
      if (requestTimer) clearTimeout(requestTimer);
      requestTimer = undefined;
    };
    const clearConnectionTimer = (): void => {
      if (connectionTimer) clearTimeout(connectionTimer);
      connectionTimer = undefined;
    };
    let upstreamRequest;
    let stopRequestBody = (): void => undefined;
    let requestTransformError: Error | undefined;
    let bridgeResponseBuffering = false;
    let requestCompleteAt = request.readableEnded ? process.hrtime.bigint() : undefined;
    request.once('end', () => { requestCompleteAt = process.hrtime.bigint(); });
    let upstreamRequestTimeRecorded = false;
    const recordUpstreamRequestTime = (): void => {
      if (upstreamRequestTimeRecorded) return;
      upstreamRequestTimeRecorded = true;
      this.recordUpstreamRequestDuration(`cluster.${runtime.config.name}.upstream_rq_time`, requestCompleteAt);
    };
    try {
      upstreamRequest = this.sendUpstreamRequest(runtime, selected, request.method ?? 'GET', upstreamPath, headers, (upstreamResponse) => {
        if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) {
          upstreamResponse.destroy();
          return;
        }
        requestTimeout.disarm();
        clearConnectionTimer();
        if (corsContext?.grpcHttp1Bridge !== undefined && !upstreamResponseHeadersOnly(upstreamResponse)) {
          const bridge = corsContext.grpcHttp1Bridge;
          bridgeResponseBuffering = true;
          void bufferGrpcHttp1BridgeResponse(
            upstreamResponse,
            bridge.maxBufferBytes,
            bridge.frameResponse,
            () => streamIdleTimeout.noteActivity(),
          ).then((bufferedResponse) => {
            const status = bufferedResponse.statusCode ?? 502;
            const filteredResponseHeaders = applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations(
              upstreamServiceTimeHeaders(
                stripHopByHop(bufferedResponse.headers),
                requestCompleteAt,
                listener.suppressEnvoyHeaders,
              ),
              headerMutationLayers,
              corsContext,
              status,
            ), corsContext, status, bufferedResponse.headers, bufferedResponse.bufferedBody.length, false,
            bufferedResponse.bufferedBody);
            const responseHeaders = stripHopByHop(applyServerHeader(
              applyRequestIdResponse(filteredResponseHeaders, headers, listener),
              listener,
            ));
            writeHttpResponseHead(response, status, responseHeaders);
            bufferedResponse.once('end', () => {
              recordUpstreamRequestTime();
              clearRequestTimer();
              if (!request.readableEnded) stopRequestBody();
              release();
            });
            bufferedResponse.once('close', () => {
              if (bufferedResponse.complete) recordUpstreamRequestTime();
              clearRequestTimer();
              if (!request.readableEnded) stopRequestBody();
              release();
            });
            pipeUpstreamResponse(response, bufferedResponse, (trailers) =>
              applyHttpFilterResponseTrailers(listener, trailers, corsContext), corsContext);
          }).catch((error: unknown) => {
            recordUpstreamRequestTime();
            clearRequestTimer();
            if (!request.readableEnded) stopRequestBody();
            release();
            if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
            if (error instanceof GrpcHttp1BridgeResponseBufferLimitError) {
              responseError(response, 200, '', listener, connectionHeaders, corsContext, undefined, 2);
              return;
            }
            const didTimeOut = timedOut || connectionTimedOut;
            responseError(
              response,
              didTimeOut ? 504 : 502,
              didTimeOut ? 'upstream request timed out' : 'upstream response ended before completion',
              listener,
              headers,
              corsContext,
              undefined,
              didTimeOut ? grpcTimeoutStatus(headers, this.config.runtimeLayers) : undefined,
            );
          });
          return;
        }
        const responseStatus = upstreamResponse.statusCode ?? 502;
        const responseHeadersBeforeFilters = applyResponseHeaderMutations(
          upstreamServiceTimeHeaders(
            stripHopByHop(upstreamResponse.headers),
            requestCompleteAt,
            listener.suppressEnvoyHeaders,
          ),
          headerMutationLayers,
          corsContext,
          responseStatus,
        );
        if (responseRequiresJsonToMetadataBuffer(listener, corsContext, responseHeadersBeforeFilters)
          && !upstreamResponseHeadersOnly(upstreamResponse)) {
          void bufferUpstreamResponseForJsonToMetadata(
            upstreamResponse,
            () => streamIdleTimeout.noteActivity(),
          ).then((bufferedResponse) => {
            const filteredResponseHeaders = applyHttpFilterResponseHeaders(
              listener,
              responseHeadersBeforeFilters,
              corsContext,
              responseStatus,
              bufferedResponse.headers,
              bufferedResponse.bufferedBody.length,
              false,
              bufferedResponse.bufferedBody,
            );
            const responseHeaders = stripHopByHop(applyServerHeader(
              applyRequestIdResponse(filteredResponseHeaders, headers, listener),
              listener,
            ));
            if (corsContext?.grpcWebRequest !== undefined
              && grpcWebResponseNeedsHttpErrorTranslation(
                responseStatus,
                bufferedResponse.headers,
                false,
              )) {
              void collectGrpcWebErrorBody(bufferedResponse).then((body) => {
                recordUpstreamRequestTime();
                clearRequestTimer();
                if (!request.readableEnded) stopRequestBody();
                release();
                writeGrpcWebHttpErrorResponse(response, responseStatus, responseHeaders, body);
              }).catch(() => {
                recordUpstreamRequestTime();
                clearRequestTimer();
                stopRequestBody();
                release();
                responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
              });
              return;
            }
            const grpcResponseHeaders = prepareGrpcResponseHeaders(response, request, connectionHeaders, responseHeaders, corsContext);
            writeHttpResponseHead(
              response,
              responseStatus,
              prepareDownstreamResponseTrailerHeaders(
                grpcResponseHeaders,
                filteredResponseHeaders,
                runtime.config.upstreamProtocol,
                request,
                listener,
                corsContext,
              ),
            );
            bufferedResponse.once('end', () => {
              recordUpstreamRequestTime();
              clearRequestTimer();
              if (!request.readableEnded) stopRequestBody();
              release();
            });
            bufferedResponse.once('close', () => {
              if (bufferedResponse.complete) recordUpstreamRequestTime();
              clearRequestTimer();
              if (!request.readableEnded) stopRequestBody();
              release();
            });
            bufferedResponse.once('aborted', () => {
              recordUpstreamRequestTime();
              clearRequestTimer();
              stopRequestBody();
              release();
              responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
            });
            pipeUpstreamResponse(response, bufferedResponse, (trailers) =>
              applyHttpFilterResponseTrailers(listener, trailers, corsContext), corsContext);
          }).catch(() => {
            recordUpstreamRequestTime();
            clearRequestTimer();
            stopRequestBody();
            release();
            if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
            const didTimeOut = timedOut || connectionTimedOut;
            responseError(
              response,
              didTimeOut ? 504 : 502,
              didTimeOut ? 'upstream request timed out' : 'upstream response ended before completion',
              listener,
              headers,
              corsContext,
              undefined,
              didTimeOut ? grpcTimeoutStatus(headers, this.config.runtimeLayers) : undefined,
            );
          });
          return;
        }
        const filteredResponseHeaders = applyHttpFilterResponseHeaders(
          listener,
          responseHeadersBeforeFilters,
          corsContext,
          responseStatus,
          upstreamResponse.headers,
          upstreamResponseHeadersOnly(upstreamResponse) ? 0 : undefined,
        );
        const responseHeaders = stripHopByHop(applyServerHeader(applyRequestIdResponse(filteredResponseHeaders, headers, listener), listener));
        if (corsContext?.grpcWebRequest !== undefined
          && grpcWebResponseNeedsHttpErrorTranslation(
            responseStatus,
            upstreamResponse.headers,
            upstreamResponseHeadersOnly(upstreamResponse),
          )) {
          void collectGrpcWebErrorBody(upstreamResponse).then((body) => {
            recordUpstreamRequestTime();
            clearRequestTimer();
            if (!request.readableEnded) stopRequestBody();
            release();
            writeGrpcWebHttpErrorResponse(response, responseStatus, responseHeaders, body);
          }).catch(() => {
            recordUpstreamRequestTime();
            clearRequestTimer();
            stopRequestBody();
            release();
            responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
          });
          return;
        }
        const grpcResponseHeaders = prepareGrpcResponseHeaders(response, request, connectionHeaders, responseHeaders, corsContext);
        writeHttpResponseHead(
          response,
          responseStatus,
          prepareDownstreamResponseTrailerHeaders(
            grpcResponseHeaders,
            filteredResponseHeaders,
            runtime.config.upstreamProtocol,
            request,
            listener,
            corsContext,
          ),
        );
        upstreamResponse.once('end', () => {
          recordUpstreamRequestTime();
          clearRequestTimer();
          if (!request.readableEnded) stopRequestBody();
          release();
        });
        upstreamResponse.once('close', () => {
          if (upstreamResponse.complete) recordUpstreamRequestTime();
          clearRequestTimer();
          if (!request.readableEnded) stopRequestBody();
          release();
        });
        upstreamResponse.once('aborted', () => {
          recordUpstreamRequestTime();
          clearRequestTimer();
          stopRequestBody();
          release();
          responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
        });
        pipeUpstreamResponse(response, upstreamResponse, (trailers) =>
          applyHttpFilterResponseTrailers(listener, trailers, corsContext), corsContext);
      }, undefined, requestTrailers.mayHaveTrailers ? requestTrailers.getTrailers : undefined, route.priority ?? 'DEFAULT', true, shouldMatchUpstreamScheme(listener));
    } catch {
      release();
      responseError(response, 502, 'upstream request could not be created', listener, headers, corsContext);
      return;
    }
    streamIdleTimeout.setCancelUpstream(() => upstreamRequest.destroy());
    requestTimeout.setCancelUpstream(() => upstreamRequest.destroy());
    upstreamRequest.once('finish', () => noteGrpcStatsUpstreamRequestFinished(corsContext));
    upstreamRequest.once('socket', (socket) => {
      if (!socket.connecting) return;
      connectionTimer = setTimeout(() => {
        connectionTimedOut = true;
        clearConnectionTimer();
        upstreamRequest.destroy(new Error('upstream connection timed out'));
      }, runtime.config.connectTimeoutMs);
      socket.once('connect', clearConnectionTimer);
      socket.once('close', clearConnectionTimer);
    });
    if (listener.proxy100Continue && firstHeaderValue(headers, 'expect')?.toLowerCase() === '100-continue') {
      upstreamRequest.once('continue', () => {
        if (!response.destroyed && !response.writableEnded) response.writeContinue();
      });
      flushUpstreamHeaders(upstreamRequest);
    }
    if (routeTimeoutMs > 0) {
      requestTimer = setTimeout(() => {
        timedOut = true;
        clearRequestTimer();
        upstreamRequest.destroy(new Error('upstream request timed out'));
      }, routeTimeoutMs);
    }
    upstreamRequest.once('error', (error) => {
      clearRequestTimer();
      clearConnectionTimer();
      if (bridgeResponseBuffering) return;
      stopRequestBody();
      release();
      if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
      if (isUpstreamConnectionBreakerOverflowError(error)) {
        responseError(response, 503, 'upstream overflow', listener, headers, corsContext);
        return;
      }
      const didTimeOut = timedOut || connectionTimedOut;
      const status = requestTransformError === undefined
        ? (didTimeOut ? 504 : 502)
        : requestBodyTransformErrorStatus(requestTransformError);
      const message = requestTransformError === undefined
        ? (didTimeOut ? 'upstream request timed out' : 'upstream connection failed')
        : requestBodyTransformErrorMessage(requestTransformError);
      responseError(
        response,
        status,
        message,
        listener,
        headers,
        corsContext,
        undefined,
        didTimeOut ? grpcTimeoutStatus(headers, this.config.runtimeLayers) : undefined,
      );
    });
    request.once('aborted', () => {
      stopRequestBody();
      upstreamRequest.destroy();
    });
    response.once('close', () => {
      clearRequestTimer();
      clearConnectionTimer();
      if (!response.writableEnded) {
        stopRequestBody();
        upstreamRequest.destroy();
      }
      release();
    });
    stopRequestBody = pipeRequestBody(
      request,
      upstreamRequest,
      requestTrailers.getTrailers,
      corsContext?.requestBodyTransforms,
      (error) => { requestTransformError = error; },
      corsContext,
      rejectExcessiveRequestTrailers,
      () => {
        requestTimeout.disarm();
        finishGrpcStatsRequestBody(corsContext);
      },
      (chunk) => observeGrpcStatsRequestChunk(corsContext, chunk),
    );
  }

  private async handleRetriableHttp(
    listener: HttpListener,
    request: ProxyHttpRequest,
    response: ProxyHttpResponse,
    route: HttpRoute,
    virtualHost: VirtualHost,
    weightedCluster: WeightedCluster | undefined,
    clusterRuntime: ClusterRuntime,
    connectionHeaders: IncomingHttpHeaders,
    retryPolicy: RetryPolicy,
    routeTimeoutMs: number,
    streamIdleTimeout: HttpStreamIdleTimeout,
    requestTimeout: HttpRequestTimeout,
    corsContext?: CorsRequestContext,
    requestTrailersExceedLimit?: () => boolean,
  ): Promise<void> {
    if (route.action.kind !== 'cluster' && route.action.kind !== 'weighted_clusters') return;
    const headerMutationLayers = weightedCluster === undefined
      ? route.headerMutationLayers
      : [weightedCluster.headerMutationLayer, ...(route.headerMutationLayers ?? [])];
    const requestTrailers = requestTrailerState(request, listener, connectionHeaders, corsContext);
    const overrideHostStates = new Map<OverrideHostLoadBalancingPolicy, OverrideHostRequestState>();
    const bodyBufferLimit = requestBodyBufferLimit(route, virtualHost, listener);
    const alreadyBufferedBody = corsContext?.bufferedRequestBody;
    if (alreadyBufferedBody !== undefined) {
      observeGrpcStatsRequestChunk(corsContext, alreadyBufferedBody);
      finishGrpcStatsRequestBody(corsContext);
    }
    const bodyChunks: Buffer[] = alreadyBufferedBody === undefined ? [] : [Buffer.from(alreadyBufferedBody)];
    let bufferedBodyLength = alreadyBufferedBody?.length ?? 0;
    let bodyReplayable = retryPolicy.retryOn.length > 0
      && retryPolicy.numRetries > 0
      && bufferedBodyLength <= bodyBufferLimit;
    if (!bodyReplayable) {
      bodyChunks.length = 0;
      bufferedBodyLength = 0;
    }
    let requestComplete = request.readableEnded || alreadyBufferedBody !== undefined;
    let requestCompleteAt = requestComplete ? process.hrtime.bigint() : undefined;
    let pendingFailure: { status: number; message: string; retryable: boolean; isTimeoutRetry: boolean } | undefined;
    let attemptsRemaining = retryPolicy.numRetries;
    let retriesStarted = 0;
    let attemptCount = 0;
    let terminal = false;
    let activeRequest: UpstreamRequest | undefined;
    let stopActiveRequestBody = (): void => undefined;
    let activeRelease: (() => void) | undefined;
    let pendingRetryRelease: (() => void) | undefined;
    let activeAttemptHasRetryReservation = false;
    let clearActiveTimers = (): void => undefined;
    let retryTimer: NodeJS.Timeout | undefined;
    let globalTimer: NodeJS.Timeout | undefined;

    const clearGlobalTimer = (): void => {
      if (globalTimer) clearTimeout(globalTimer);
      globalTimer = undefined;
    };
    const releaseActive = (): void => {
      activeRelease?.();
      activeRelease = undefined;
    };
    const releasePendingRetry = (): void => {
      pendingRetryRelease?.();
      pendingRetryRelease = undefined;
    };
    const finishError = (status: number, message: string, headers = connectionHeaders): void => {
      if (terminal) return;
      terminal = true;
      clearGlobalTimer();
      clearActiveTimers();
      if (retryTimer) clearTimeout(retryTimer);
      retryTimer = undefined;
      if (activeRequest) {
        stopActiveRequestBody();
        stopActiveRequestBody = () => undefined;
        activeRequest.destroy();
        activeRequest = undefined;
      }
      releaseActive();
      releasePendingRetry();
      request.resume();
      responseError(
        response,
        status,
        message,
        listener,
        headers,
        corsContext,
        undefined,
        status === 504 ? grpcTimeoutStatus(headers, this.config.runtimeLayers) : undefined,
      );
    };
    const finishResponse = (): void => {
      if (terminal) return;
      terminal = true;
      clearGlobalTimer();
      clearActiveTimers();
      releaseActive();
      releasePendingRetry();
      if (!requestComplete && activeRequest) {
        stopActiveRequestBody();
        stopActiveRequestBody = () => undefined;
        activeRequest.destroy();
        request.resume();
      }
      activeRequest = undefined;
    };
    const cancel = (): void => {
      if (terminal) return;
      terminal = true;
      clearGlobalTimer();
      clearActiveTimers();
      if (retryTimer) clearTimeout(retryTimer);
      retryTimer = undefined;
      if (activeRequest) {
        stopActiveRequestBody();
        stopActiveRequestBody = () => undefined;
        activeRequest.destroy();
        activeRequest = undefined;
      }
      releaseActive();
      releasePendingRetry();
    };
    streamIdleTimeout.setCancelUpstream(cancel);
    requestTimeout.setCancelUpstream(cancel);
    const makeRetryBody = (): Buffer => Buffer.concat(bodyChunks, bufferedBodyLength);
    const scheduleRetry = (
      attemptRequest?: UpstreamRequest,
      discardResponse?: UpstreamResponse,
      isTimeoutRetry = false,
    ): boolean => {
      if (terminal || attemptsRemaining <= 0 || !bodyReplayable || !requestComplete) return false;
      const priority = route.priority ?? 'DEFAULT';
      const activeRetriesWithoutCurrent = clusterRuntime.activeRetriesByTrafficPriority[priority]
        - (activeAttemptHasRetryReservation ? 1 : 0);
      if (activeRetriesWithoutCurrent >= clusterRuntime.config.circuitBreakerMaxRetries[priority]) return false;
      releaseActive();
      const retryRelease = this.acquireActiveRetry(clusterRuntime, priority);
      if (retryRelease === undefined) return false;
      pendingRetryRelease = retryRelease;
      attemptsRemaining -= 1;
      retriesStarted += 1;
      const delayMs = retryDelayMs(retryPolicy, retriesStarted);
      clearActiveTimers();
      if (attemptRequest) {
        stopActiveRequestBody();
        stopActiveRequestBody = () => undefined;
        if (activeRequest === attemptRequest) activeRequest = undefined;
        attemptRequest.destroy();
      }
      discardResponse?.destroy();
      retryTimer = setTimeout(() => {
        retryTimer = undefined;
        const reservation = pendingRetryRelease;
        pendingRetryRelease = undefined;
        if (!terminal) startAttempt(makeRetryBody(), reservation, isTimeoutRetry);
        else reservation?.();
      }, delayMs);
      return true;
    };

    request.on('data', (chunk: Buffer) => {
      observeGrpcStatsRequestChunk(corsContext, chunk);
      if (terminal || !bodyReplayable) return;
      if (bufferedBodyLength + chunk.length > bodyBufferLimit) {
        bodyReplayable = false;
        bodyChunks.length = 0;
        bufferedBodyLength = 0;
        if (pendingFailure) {
          const failure = pendingFailure;
          pendingFailure = undefined;
          finishError(failure.status, failure.message);
        }
        return;
      }
      bodyChunks.push(Buffer.from(chunk));
      bufferedBodyLength += chunk.length;
    });
    request.once('end', () => {
      finishGrpcStatsRequestBody(corsContext);
      requestComplete = true;
      requestCompleteAt = process.hrtime.bigint();
      if (pendingFailure) {
        const failure = pendingFailure;
        pendingFailure = undefined;
        if (!failure.retryable || !scheduleRetry(undefined, undefined, failure.isTimeoutRetry)) {
          finishError(failure.status, failure.message);
        }
      }
    });
    request.once('aborted', cancel);
    request.once('error', cancel);
    response.once('close', () => {
      if (!response.writableEnded) cancel();
    });

    const totalTimeoutMs = routeTimeoutMs;
    if (totalTimeoutMs > 0) {
      globalTimer = setTimeout(() => {
        if (terminal) return;
        terminal = true;
        globalTimer = undefined;
        clearActiveTimers();
        if (retryTimer) clearTimeout(retryTimer);
        retryTimer = undefined;
        if (activeRequest) {
          stopActiveRequestBody();
          stopActiveRequestBody = () => undefined;
          activeRequest.destroy();
          activeRequest = undefined;
        }
        releaseActive();
        releasePendingRetry();
        request.resume();
        responseError(
          response,
          504,
          'upstream request timed out',
          listener,
          connectionHeaders,
          corsContext,
          undefined,
          grpcTimeoutStatus(connectionHeaders, this.config.runtimeLayers),
        );
      }, totalTimeoutMs);
    }

    const canRetryError = (connectionTimedOut: boolean, perTryTimedOut: boolean, hadConnected: boolean, headersSent: boolean): boolean => {
      if (perTryTimedOut) {
        return retryPolicy.retryOn.includes('5xx') || retryPolicy.retryOn.includes('gateway-error');
      }
      if (connectionTimedOut || !hadConnected) {
        return retryPolicy.retryOn.includes('connect-failure')
          || retryPolicy.retryOn.includes('reset')
          || (!headersSent && retryPolicy.retryOn.includes('reset-before-request'));
      }
      return retryPolicy.retryOn.includes('reset')
        || (!headersSent && retryPolicy.retryOn.includes('reset-before-request'));
    };

    let mirrorsStarted = false;
    const startAttempt = (replayBody?: Buffer, retryReservation?: () => void, isTimeoutRetry = false): void => {
      if (terminal) {
        retryReservation?.();
        return;
      }
      attemptCount += 1;
      if (corsContext !== undefined) corsContext.attemptCount = attemptCount;
      const selectedUpstream = this.selectUpstream(clusterRuntime, 'request', {
        route,
        request,
        requestHeaders: connectionHeaders,
        responseContext: corsContext,
        subsetMetadata: routeSubsetMetadata(route, weightedCluster),
        overrideHostStates,
      });
      if (selectedUpstream === undefined) {
        retryReservation?.();
        const message = this.isRequestCircuitBreakerOpen(clusterRuntime, route.priority ?? 'DEFAULT')
          ? 'upstream overflow'
          : 'no healthy upstream';
        finishError(503, message);
        return;
      }
      const runtime = selectedUpstream.runtime;
      const selected = selectedUpstream.endpointIndex;
      const endpoint = runtime.config.endpoints[selected];
      const releaseRequest = this.acquireActiveRequest(runtime, selected, route.priority ?? 'DEFAULT');
      activeAttemptHasRetryReservation = retryReservation !== undefined;
      if (!mirrorsStarted) {
        mirrorsStarted = true;
        this.startRequestMirrors(listener, request, response, route, virtualHost, connectionHeaders, runtime, routeTimeoutMs, corsContext);
      }
      const release = (): void => {
        releaseRequest();
        retryReservation?.();
        if (activeRelease === release) {
          activeRelease = undefined;
          activeAttemptHasRetryReservation = false;
        }
      };
      activeRelease = release;

      let headers = stripHopByHop(stripRouterControlHeaders(connectionHeaders));
      if (attemptCount === 1) headers = applyRouterAttemptHeaders(headers, virtualHost, attemptCount);
      headers = stripHopByHop(applyRequestHeaderMutations(headers, headerMutationLayers, corsContext));
      if (attemptCount > 1) headers = applyRouterAttemptHeaders(headers, virtualHost, attemptCount, isTimeoutRetry);
      headers = prepareUpstreamRequestTrailerHeaders(
        headers,
        runtime.config.upstreamProtocol,
        requestTrailers.names,
        requestTrailers.mayHaveTrailers,
      );
      rewriteRequestHost(headers, route, weightedCluster, endpoint, request, listener.suppressEnvoyHeaders);
      const originalPath = requestTargetParts(request.url ?? '/');
      const upstreamPath = this.upstreamPath(route, firstHeaderValue(connectionHeaders, ':path') ?? request.url ?? '/', headers, request);
      if (!listener.suppressEnvoyHeaders && hasRoutePathRewrite(route) && upstreamPath !== '') {
        headers['x-envoy-original-path'] = `${originalPath.path}${originalPath.query}`;
      }

      let connectionTimedOut = false;
      let perTryTimedOut = false;
      let hadConnected = false;
      let receivedResponse = false;
      let attemptRetrying = false;
      let connectionTimer: NodeJS.Timeout | undefined;
      let perTryTimer: NodeJS.Timeout | undefined;
      let requestTransformError: Error | undefined;
      let upstreamRequestTimeRecorded = false;
      const recordUpstreamRequestTime = (): void => {
        if (upstreamRequestTimeRecorded) return;
        upstreamRequestTimeRecorded = true;
        this.recordUpstreamRequestDuration(`cluster.${runtime.config.name}.upstream_rq_time`, requestCompleteAt);
      };
      const clearAttemptTimers = (): void => {
        if (connectionTimer) clearTimeout(connectionTimer);
        if (perTryTimer) clearTimeout(perTryTimer);
        connectionTimer = undefined;
        perTryTimer = undefined;
      };
      clearActiveTimers = clearAttemptTimers;

      let upstreamRequest: UpstreamRequest;
      try {
        upstreamRequest = this.sendUpstreamRequest(runtime, selected, request.method ?? 'GET', upstreamPath, headers, (upstreamResponse) => {
          receivedResponse = true;
          clearAttemptTimers();
          if (attemptRetrying || terminal) {
            upstreamResponse.destroy();
            return;
          }
          requestTimeout.disarm();
          const status = upstreamResponse.statusCode ?? 502;
          if (retryPolicyMatchesResponse(retryPolicy, status, upstreamResponse.headers)) {
            attemptRetrying = true;
            if (scheduleRetry(upstreamRequest, upstreamResponse)) return;
            attemptRetrying = false;
          }

          if (corsContext?.grpcHttp1Bridge !== undefined && !upstreamResponseHeadersOnly(upstreamResponse)) {
            const bridge = corsContext.grpcHttp1Bridge;
            void bufferGrpcHttp1BridgeResponse(
              upstreamResponse,
              bridge.maxBufferBytes,
              bridge.frameResponse,
              () => streamIdleTimeout.noteActivity(),
            ).then((bufferedResponse) => {
              const bridgedStatus = bufferedResponse.statusCode ?? 502;
              const filteredResponseHeaders = applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations(
                upstreamServiceTimeHeaders(
                  stripHopByHop(bufferedResponse.headers),
                  requestCompleteAt,
                  listener.suppressEnvoyHeaders,
                ),
                headerMutationLayers,
                corsContext,
                bridgedStatus,
              ), corsContext, bridgedStatus, bufferedResponse.headers, bufferedResponse.bufferedBody.length, false,
              bufferedResponse.bufferedBody);
              const responseHeaders = stripHopByHop(applyServerHeader(
                applyRequestIdResponse(filteredResponseHeaders, headers, listener),
                listener,
              ));
              writeHttpResponseHead(response, bridgedStatus, responseHeaders);
              bufferedResponse.once('end', () => {
                recordUpstreamRequestTime();
                finishResponse();
              });
              bufferedResponse.once('close', () => {
                if (bufferedResponse.complete) recordUpstreamRequestTime();
                finishResponse();
              });
              pipeUpstreamResponse(response, bufferedResponse, (trailers) =>
                applyHttpFilterResponseTrailers(listener, trailers, corsContext), corsContext);
            }).catch((error: unknown) => {
              if (terminal) return;
              recordUpstreamRequestTime();
              finishResponse();
              if (error instanceof GrpcHttp1BridgeResponseBufferLimitError) {
                responseError(response, 200, '', listener, connectionHeaders, corsContext, undefined, 2);
                return;
              }
              responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
            });
            return;
          }

          const responseHeadersBeforeFilters = applyResponseHeaderMutations(
            upstreamServiceTimeHeaders(
              stripHopByHop(upstreamResponse.headers),
              requestCompleteAt,
              listener.suppressEnvoyHeaders,
            ),
            headerMutationLayers,
            corsContext,
            status,
          );
          if (responseRequiresJsonToMetadataBuffer(listener, corsContext, responseHeadersBeforeFilters)
            && !upstreamResponseHeadersOnly(upstreamResponse)) {
            void bufferUpstreamResponseForJsonToMetadata(
              upstreamResponse,
              () => streamIdleTimeout.noteActivity(),
            ).then((bufferedResponse) => {
              if (terminal) return;
              const bufferedStatus = bufferedResponse.statusCode ?? 502;
              const filteredResponseHeaders = applyHttpFilterResponseHeaders(
                listener,
                responseHeadersBeforeFilters,
                corsContext,
                bufferedStatus,
                bufferedResponse.headers,
                bufferedResponse.bufferedBody.length,
                false,
                bufferedResponse.bufferedBody,
              );
              const responseHeaders = stripHopByHop(applyServerHeader(
                applyRequestIdResponse(filteredResponseHeaders, headers, listener),
                listener,
              ));
              if (corsContext?.grpcWebRequest !== undefined
                && grpcWebResponseNeedsHttpErrorTranslation(bufferedStatus, bufferedResponse.headers, false)) {
                void collectGrpcWebErrorBody(bufferedResponse).then((body) => {
                  recordUpstreamRequestTime();
                  finishResponse();
                  writeGrpcWebHttpErrorResponse(response, bufferedStatus, responseHeaders, body);
                }).catch(() => {
                  recordUpstreamRequestTime();
                  finishResponse();
                  responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
                });
                return;
              }
              const grpcResponseHeaders = prepareGrpcResponseHeaders(response, request, connectionHeaders, responseHeaders, corsContext);
              writeHttpResponseHead(
                response,
                bufferedStatus,
                prepareDownstreamResponseTrailerHeaders(
                  grpcResponseHeaders,
                  filteredResponseHeaders,
                  runtime.config.upstreamProtocol,
                  request,
                  listener,
                  corsContext,
                ),
              );
              bufferedResponse.once('end', () => {
                recordUpstreamRequestTime();
                finishResponse();
              });
              bufferedResponse.once('close', () => {
                if (bufferedResponse.complete) recordUpstreamRequestTime();
                finishResponse();
              });
              bufferedResponse.once('aborted', () => {
                if (terminal) return;
                recordUpstreamRequestTime();
                finishResponse();
                responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
              });
              pipeUpstreamResponse(response, bufferedResponse, (trailers) =>
                applyHttpFilterResponseTrailers(listener, trailers, corsContext), corsContext);
            }).catch(() => {
              if (terminal) return;
              recordUpstreamRequestTime();
              finishResponse();
              responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
            });
            return;
          }

          const filteredResponseHeaders = applyHttpFilterResponseHeaders(
            listener,
            responseHeadersBeforeFilters,
            corsContext,
            status,
            upstreamResponse.headers,
            upstreamResponseHeadersOnly(upstreamResponse) ? 0 : undefined,
          );
          const responseHeaders = stripHopByHop(applyServerHeader(applyRequestIdResponse(filteredResponseHeaders, headers, listener), listener));
          if (corsContext?.grpcWebRequest !== undefined
            && grpcWebResponseNeedsHttpErrorTranslation(status, upstreamResponse.headers, upstreamResponseHeadersOnly(upstreamResponse))) {
            void collectGrpcWebErrorBody(upstreamResponse).then((body) => {
              recordUpstreamRequestTime();
              finishResponse();
              writeGrpcWebHttpErrorResponse(response, status, responseHeaders, body);
            }).catch(() => {
              recordUpstreamRequestTime();
              finishResponse();
              responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
            });
            return;
          }
          const grpcResponseHeaders = prepareGrpcResponseHeaders(response, request, connectionHeaders, responseHeaders, corsContext);
          writeHttpResponseHead(
            response,
            status,
            prepareDownstreamResponseTrailerHeaders(
              grpcResponseHeaders,
              filteredResponseHeaders,
              runtime.config.upstreamProtocol,
              request,
              listener,
              corsContext,
            ),
          );
          upstreamResponse.once('end', () => {
            recordUpstreamRequestTime();
            finishResponse();
          });
          upstreamResponse.once('close', () => {
            if (upstreamResponse.complete) {
              recordUpstreamRequestTime();
              finishResponse();
            }
          });
          upstreamResponse.once('aborted', () => {
            if (terminal) return;
            recordUpstreamRequestTime();
            finishResponse();
            responseError(response, 502, 'upstream response ended before completion', listener, headers, corsContext);
          });
          pipeUpstreamResponse(response, upstreamResponse, (trailers) =>
            applyHttpFilterResponseTrailers(listener, trailers, corsContext), corsContext);
        }, undefined, requestTrailers.mayHaveTrailers ? requestTrailers.getTrailers : undefined, route.priority ?? 'DEFAULT', true, shouldMatchUpstreamScheme(listener));
      } catch {
        release();
        finishError(502, 'upstream request could not be created', headers);
        return;
      }
      upstreamRequest.once('finish', () => noteGrpcStatsUpstreamRequestFinished(corsContext));
      activeRequest = upstreamRequest;
      upstreamRequest.once('socket', (socket) => {
        hadConnected = !socket.connecting;
        if (!socket.connecting) return;
        connectionTimer = setTimeout(() => {
          connectionTimedOut = true;
          if (connectionTimer) clearTimeout(connectionTimer);
          connectionTimer = undefined;
          upstreamRequest.destroy(new Error('upstream connection timed out'));
        }, runtime.config.connectTimeoutMs);
        socket.once('connect', () => {
          hadConnected = true;
          if (connectionTimer) clearTimeout(connectionTimer);
          connectionTimer = undefined;
        });
        socket.once('close', () => {
          if (connectionTimer) clearTimeout(connectionTimer);
          connectionTimer = undefined;
        });
      });
      if (listener.proxy100Continue && firstHeaderValue(headers, 'expect')?.toLowerCase() === '100-continue') {
        upstreamRequest.once('continue', () => {
          if (replayBody === undefined && !response.destroyed && !response.writableEnded) response.writeContinue();
        });
        flushUpstreamHeaders(upstreamRequest);
      }
      if (retryPolicy.perTryTimeoutMs > 0) {
        upstreamRequest.once('finish', () => {
          perTryTimer = setTimeout(() => {
            perTryTimedOut = true;
            perTryTimer = undefined;
            upstreamRequest.destroy(new Error('upstream per-try timeout'));
          }, retryPolicy.perTryTimeoutMs);
        });
      }
      upstreamRequest.once('error', (error) => {
        clearAttemptTimers();
        if (attemptRetrying || terminal || receivedResponse) return;
        stopActiveRequestBody();
        stopActiveRequestBody = () => undefined;
        if (activeRequest === upstreamRequest) activeRequest = undefined;
        release();
        if (isUpstreamConnectionBreakerOverflowError(error)) {
          finishError(503, 'upstream overflow', headers);
          return;
        }
        if (requestTransformError !== undefined) {
          finishError(requestBodyTransformErrorStatus(requestTransformError), requestBodyTransformErrorMessage(requestTransformError), headers);
          return;
        }
        const canRetry = canRetryError(connectionTimedOut, perTryTimedOut, hadConnected, upstreamHeadersSent(upstreamRequest));
        const status = connectionTimedOut || perTryTimedOut ? 504 : 502;
        const message = status === 504 ? 'upstream request timed out' : 'upstream connection failed';
        if (canRetry && attemptsRemaining > 0 && bodyReplayable) {
          if (requestComplete) {
            if (!scheduleRetry(undefined, undefined, perTryTimedOut)) finishError(status, message, headers);
          } else {
            pendingFailure = { status, message, retryable: true, isTimeoutRetry: perTryTimedOut };
          }
          return;
        }
        finishError(status, message, headers);
      });
      if (replayBody === undefined) {
        stopActiveRequestBody = pipeRequestBody(
          request,
          upstreamRequest,
          requestTrailers.getTrailers,
          corsContext?.requestBodyTransforms,
          (error) => { requestTransformError = error; },
          corsContext,
          requestTrailersExceedLimit,
          () => requestTimeout.disarm(),
        );
      } else {
        stopActiveRequestBody = () => undefined;
        let body: Buffer;
        try {
          body = transformBodySync(
            replayBody,
            corsContext?.requestBodyTransforms,
            (metrics) => {
              if (corsContext !== undefined) {
                corsContext.requestDecompressionMetrics = [
                  ...(corsContext.bufferedRequestDecompressionMetrics ?? []),
                  ...metrics,
                ];
              }
            },
          );
        } catch (error) {
          requestTransformError = error instanceof Error ? error : new Error(String(error));
          finishError(requestBodyTransformErrorStatus(requestTransformError), requestBodyTransformErrorMessage(requestTransformError), headers);
          return;
        }
        reportDecompressionTotals(corsContext, 'request');
        if (requestTrailersExceedLimit?.() === true) {
          upstreamRequest.destroy();
          return;
        }
        endUpstreamRequest(upstreamRequest, requestTrailers.getTrailers(), body);
      }
    };

    startAttempt();
  }

  private proxyHttp2Tunnel(
    listener: HttpListener,
    request: IncomingMessage,
    downstream: Duplex,
    head: Buffer,
    runtime: ClusterRuntime,
    endpointIndex: number,
    path: string,
    headers: IncomingHttpHeaders,
    headerMutationLayers: HeaderMutationLayer[] | undefined,
    corsContext: CorsRequestContext | undefined,
    upgradeType: string | undefined,
    priority: 'DEFAULT' | 'HIGH',
    timeoutMs: number,
    release: () => void,
    streamIdleTimeout: HttpStreamIdleTimeout,
  ): void {
    let timedOut = false;
    let connectionTimedOut = false;
    let requestTimer: NodeJS.Timeout | undefined;
    let connectionTimer: NodeJS.Timeout | undefined;
    let receivedResponse = false;
    let upstreamRequest: UpstreamRequest;
    const clearRequestTimer = (): void => {
      if (requestTimer) clearTimeout(requestTimer);
      requestTimer = undefined;
    };
    const clearConnectionTimer = (): void => {
      if (connectionTimer) clearTimeout(connectionTimer);
      connectionTimer = undefined;
    };
    downstream.pause();
    try {
      upstreamRequest = this.sendUpstreamRequest(runtime, endpointIndex, 'CONNECT', path, headers, (upstreamResponse) => {
        if (streamIdleTimeout.hasExpired) {
          upstreamResponse.destroy();
          return;
        }
        receivedResponse = true;
        clearRequestTimer();
        clearConnectionTimer();
        const status = upstreamResponse.statusCode ?? 502;
        const acceptedUpgrade = upgradeType !== undefined && status === 200;
        let responseHeaders = applyHttpFilterResponseHeaders(listener,
          applyResponseHeaderMutations(stripHopByHop(upstreamResponse.headers), headerMutationLayers, corsContext, status),
          corsContext,
          status,
          upstreamResponse.headers,
          undefined,
          acceptedUpgrade,
        );
        responseHeaders = stripHopByHop(applyServerHeader(applyRequestIdResponse(responseHeaders, headers, listener), listener));
        if (upgradeType === undefined ? status >= 200 && status < 300 : status === 200) {
          if (upgradeType !== undefined) {
            responseHeaders.connection = 'Upgrade';
            responseHeaders.upgrade = firstHeaderValue(responseHeaders, 'upgrade') ?? upgradeType;
          }
          downstream.write(serializeHttp1Response(upgradeType === undefined ? status : 101, responseHeaders, upgradeType === undefined ? undefined : 'Switching Protocols'));
          if (head.length > 0) (upstreamResponse as ClientHttp2Stream).write(head);
          pipeFaultLimitedTunnelResponse(upstreamResponse, downstream, corsContext);
          downstream.pipe(upstreamRequest);
          downstream.resume();
          upstreamResponse.once('end', release);
          upstreamResponse.once('close', release);
          return;
        }
        responseHeaders.connection = 'close';
        delete responseHeaders['transfer-encoding'];
        downstream.write(serializeHttp1Response(status, responseHeaders, undefined, true));
        upstreamResponse.once('end', release);
        upstreamResponse.once('close', release);
        pipeResponseBody(upstreamResponse, downstream, corsContext);
      }, upgradeType, undefined, priority, true, shouldMatchUpstreamScheme(listener));
    } catch {
      release();
      connectErrorResponse(downstream, 502, 'upstream request could not be created', listener, headers, corsContext);
      return;
    }
    streamIdleTimeout.setCancelUpstream(() => upstreamRequest.destroy());
    upstreamRequest.once('socket', (socket) => {
      if (!socket.connecting) return;
      connectionTimer = setTimeout(() => {
        connectionTimedOut = true;
        clearConnectionTimer();
        upstreamRequest.destroy(new Error('upstream connection timed out'));
      }, runtime.config.connectTimeoutMs);
      socket.once('connect', clearConnectionTimer);
      socket.once('close', clearConnectionTimer);
    });
    if (timeoutMs > 0) {
      requestTimer = setTimeout(() => {
        timedOut = true;
        clearRequestTimer();
        upstreamRequest.destroy(new Error('upstream request timed out'));
      }, timeoutMs);
    }
    upstreamRequest.once('error', (error) => {
      clearRequestTimer();
      clearConnectionTimer();
      if (receivedResponse) {
        release();
        downstream.destroy();
        return;
      }
      release();
      if (!downstream.destroyed && !downstream.writableEnded) {
        if (isUpstreamConnectionBreakerOverflowError(error)) {
          connectErrorResponse(downstream, 503, 'upstream overflow', listener, headers, corsContext);
          return;
        }
        const didTimeOut = timedOut || connectionTimedOut;
        connectErrorResponse(
          downstream,
          didTimeOut ? 504 : 502,
          didTimeOut ? 'upstream request timed out' : 'upstream connection failed',
          listener,
          headers,
          corsContext,
        );
      }
    });
    request.once('aborted', () => upstreamRequest.destroy());
    downstream.once('close', () => {
      clearRequestTimer();
      clearConnectionTimer();
      if (!upstreamRequest.destroyed) upstreamRequest.destroy();
      release();
    });
  }

  private async handleHttp2Connect(
    listener: HttpListener,
    request: Http2ServerRequest,
    response: Http2ServerResponse,
  ): Promise<void> {
    listener = this.currentHttpListener(listener);
    const streamIdleTimeout = this.createHttpStreamIdleTimeout(listener, request, response);
    const requestTimeout = this.createHttpRequestTimeout(listener, request, response);
    const rawProtocol = firstHeaderValue(request.headers, ':protocol');
    const upgradeType = rawProtocol === undefined ? undefined : rawProtocol.trim().toLowerCase();
    if (rawProtocol !== undefined && (upgradeType === undefined || upgradeType === '')) {
      responseError(response, 400, 'invalid extended CONNECT protocol', listener, this.getHcmRequestHeaders(request, listener));
      return;
    }
    listener = await this.listenerForScopedRequest(listener, request);
    const pathPolicy = applyHttpPathPolicy(request, listener);
    let connectionHeaders = this.getHcmRequestHeaders(request, listener);
    if (pathPolicy.kind !== 'continue') {
      writeHttpPathPolicyResponse(response, pathPolicy, listener, connectionHeaders);
      return;
    }
    if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
    const routeFilterUpgradeType = upgradeType ?? 'connect';
    let routeFilterPreview = await previewRequestHttpFiltersWithBody(
      listener,
      request,
      connectionHeaders,
      this.config.runtimeLayers,
      this.genericCredentialValues,
      routeFilterUpgradeType,
    );
    if (routeFilterPreview.credentialDenied) {
      request.resume();
      responseError(response, 401, '', listener, connectionHeaders);
      return;
    }
    const host = hostHeader(request, listener.ignorePortInHostMatching === true, listener.vhostHeader, routeFilterPreview.headers);
    const virtualHost = host === undefined ? undefined : await this.selectVirtualHostForRequest(listener, host);
    let route = selectVirtualHostRoute(
      virtualHost,
      request,
      routeFilterPreview.headers,
      listener.ignorePathParametersInPathMatching,
      this.config.runtimeLayers,
      false,
      listener.addUserAgent === true || listener.useRemoteAddress || routeFilterPreview.preferEffectiveHeaderMatches,
      routeFilterPreview.dynamicMetadata,
      routeFilterPreview.filterState,
    );
    const routeSelection = refreshRouteForJsonToMetadataPerRouteConfig(
      listener,
      request,
      connectionHeaders,
      this.config.runtimeLayers,
      this.genericCredentialValues,
      routeFilterPreview,
      virtualHost,
      route,
      routeFilterUpgradeType,
    );
    routeFilterPreview = routeSelection.preview;
    route = routeSelection.route;
    if (!route) {
      const unmatchedFilterResult = await this.decodeUnmatchedHttpFilters(
        listener,
        request,
        connectionHeaders,
        routeFilterUpgradeType,
        routeFilterPreview,
      );
      releaseHttpFaultWhenResponseEnds(response, unmatchedFilterResult?.context);
      if (unmatchedFilterResult?.faultCancelled === true) return;
      if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
      requestTimeout.disarm();
      if (unmatchedFilterResult !== undefined) {
        connectionHeaders = unmatchedFilterResult.headers;
        if (this.respondToBufferFailure(listener, request, unmatchedFilterResult.bufferFailure, (status, message) => {
          responseError(response, status, message, listener, connectionHeaders, unmatchedFilterResult.context);
        })) return;
        if (this.respondToFaultOrCdnLoopReply(request, unmatchedFilterResult, (reply, context) => {
          responseError(response, reply.status, '', listener, connectionHeaders, context, reply.body, reply.grpcStatus);
        })) return;
        if (this.respondToLocalRateLimitFilterReply(request, unmatchedFilterResult, (reply, context) => {
          responseError(response, reply.status, 'local_rate_limited', listener, connectionHeaders, context, reply.body);
        })) return;
        if (this.respondToCredentialInjectorReply(request, unmatchedFilterResult, (context) => {
          responseError(response, 401, '', listener, connectionHeaders, context);
        })) return;
                if (this.respondToCsrfFilterReply(request, unmatchedFilterResult, (context) => {
          responseError(response, 403, 'Invalid origin', listener, connectionHeaders, context, Buffer.from('Invalid origin'));
        })) return;
if (this.respondToRbacFilterReply(request, unmatchedFilterResult, (context) => {
          responseError(response, 403, 'RBAC: access denied', listener, connectionHeaders, context, Buffer.from('RBAC: access denied'));
        })) return;
        if (this.respondToHealthCheckFilterReply(listener, request, unmatchedFilterResult, (status) => {
          responseError(response, status, '', listener, connectionHeaders, unmatchedFilterResult.context);
        })) return;
      }
      responseError(response, 404, '', listener, connectionHeaders, unmatchedFilterResult?.context);
      return;
    }
    this.setRouteStreamIdleTimeout(streamIdleTimeout, route, listener, connectionHeaders);
    if (streamIdleTimeout.hasExpired) return;
    const weightedCluster = route.action.kind === 'weighted_clusters'
      ? selectWeightedCluster(route.action, routeFilterPreview.headers, request, route.hashPolicies ?? [], this.config.runtimeLayers)
      : undefined;
    const filterResult = await this.decodeHttpFilters(
      listener,
      request,
      connectionHeaders,
      virtualHost,
      route,
      weightedCluster,
      routeFilterUpgradeType,
      routeFilterPreview,
    );
    releaseHttpFaultWhenResponseEnds(response, filterResult.context);
    if (filterResult.faultCancelled === true) return;
    if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
    requestTimeout.disarm();
    connectionHeaders = filterResult.headers;
    this.setRouteStreamIdleTimeout(streamIdleTimeout, route, listener, connectionHeaders, true);
    if (streamIdleTimeout.hasExpired) return;
    const corsContext = filterResult.context;
    const suppressEnvoyHeaders = corsContext?.suppressEnvoyHeaders ?? listener.suppressEnvoyHeaders;
    if (this.respondToBufferFailure(listener, request, filterResult.bufferFailure, (status, message) => {
      responseError(response, status, message, listener, connectionHeaders, corsContext);
    })) return;
    if (this.respondToFaultOrCdnLoopReply(request, filterResult, (reply, context) => {
      responseError(response, reply.status, '', listener, connectionHeaders, context, reply.body, reply.grpcStatus);
    })) return;
    if (this.respondToLocalRateLimitFilterReply(request, filterResult, (reply, context) => {
      responseError(response, reply.status, 'local_rate_limited', listener, connectionHeaders, context, reply.body);
    })) return;
    if (this.respondToCredentialInjectorReply(request, filterResult, (context) => {
      responseError(response, 401, '', listener, connectionHeaders, context);
    })) return;
        if (this.respondToCsrfFilterReply(request, filterResult, (context) => {
      responseError(response, 403, 'Invalid origin', listener, connectionHeaders, context, Buffer.from('Invalid origin'));
    })) return;
if (this.respondToRbacFilterReply(request, filterResult, (context) => {
      responseError(response, 403, 'RBAC: access denied', listener, connectionHeaders, context, Buffer.from('RBAC: access denied'));
    })) return;
    if (this.respondToHealthCheckFilterReply(listener, request, filterResult, (status) => {
      responseError(response, status, '', listener, connectionHeaders, corsContext);
    })) return;
    if (filterResult.preflightResponseHeaders !== undefined) {
      request.resume();
      const responseHeaders = applyServerHeader(applyRequestIdResponse({
        ...filterResult.preflightResponseHeaders,
        'content-length': '0',
      }, connectionHeaders, listener), listener);
      writeHttpResponseHead(response, 200, applyHttpFilterResponseHeaders(listener, responseHeaders, corsContext, 200));
      response.end();
      return;
    }
    if (route.action.kind !== 'redirect' && !upgradeEnabled(listener, route, upgradeType ?? 'connect')) {
      responseError(response, 403, '', listener, connectionHeaders, corsContext);
      return;
    }
    if (route.action.kind === 'direct_response') {
      const body = route.action.body;
      const responseHeaders = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations({
        'content-length': String(body.length),
        ...(body.length > 0 ? { 'content-type': 'text/plain; charset=utf-8' } : {}),
      }, route.headerMutationLayers, corsContext, route.action.status), corsContext, route.action.status, undefined, body.length, false, body), connectionHeaders, listener), listener);
      writeHttpResponseHead(response, route.action.status, stripHopByHop(responseHeaders));
      pipeBufferedResponseBody(body, response, corsContext);
      return;
    }
    if (route.action.kind === 'redirect') {
      const responseHeaders = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations({
        location: redirectLocation(route, request, connectionHeaders),
        'content-length': '0',
      }, route.headerMutationLayers, corsContext, route.action.status), corsContext), connectionHeaders, listener), listener);
      writeHttpResponseHead(response, route.action.status, stripHopByHop(responseHeaders));
      response.end();
      return;
    }

    const clusterName = route.action.kind === 'cluster' ? route.action.cluster : weightedCluster?.name;
    if (clusterName === undefined) {
      responseError(response, 503, 'upstream cluster is unavailable', listener, connectionHeaders, corsContext);
      return;
    }
    const clusterRuntime = this.clusters.get(clusterName);
    if (!clusterRuntime) {
      responseError(response, route.action.clusterNotFoundResponseCode, '', listener, connectionHeaders, corsContext);
      return;
    }
    const strictHeaderError = strictRouterHeaderError(listener, connectionHeaders, corsContext?.strictCheckHeaders);
    if (strictHeaderError !== undefined) {
      responseError(response, 400, `invalid header '${strictHeaderError.name}' with value '${strictHeaderError.value}'`, listener, connectionHeaders, corsContext);
      return;
    }
    if (corsContext !== undefined) corsContext.attemptCount = 1;
    const selectedUpstream = this.selectUpstream(clusterRuntime, 'connection', {
      route,
      request,
      requestHeaders: connectionHeaders,
      responseContext: corsContext,
      subsetMetadata: routeSubsetMetadata(route, weightedCluster),
    });
    if (selectedUpstream === undefined) {
      responseError(response, 503, 'no healthy upstream', listener, connectionHeaders, corsContext);
      return;
    }
    const runtime = selectedUpstream.runtime;
    const selected = selectedUpstream.endpointIndex;
    const endpoint = runtime.config.endpoints[selected];
    runtime.activeConnections[selected] += 1;
    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      runtime.activeConnections[selected] -= 1;
      this.destroyRetiredRuntimeIfIdle(runtime);
    };
    const headerMutationLayers = weightedCluster === undefined
      ? route.headerMutationLayers
      : [weightedCluster.headerMutationLayer, ...(route.headerMutationLayers ?? [])];
    let headers = stripHopByHop(connectionHeaders);
    headers = applyRouterAttemptHeaders(headers, virtualHost!, 1);
    headers = stripHopByHop(applyRequestHeaderMutations(headers, headerMutationLayers, corsContext));
    restoreConnectHostPort(request, listener, headers);
    rewriteRequestHost(headers, route, weightedCluster, endpoint, request, suppressEnvoyHeaders);
    const requestTarget = upgradeType === undefined ? request.authority ?? request.url ?? '' : request.url ?? '/';
    const upstreamPath = upgradeType === undefined
      ? requestTarget
      : this.upstreamPath(route, requestTarget, headers, request);

    if (runtime.config.upstreamProtocol === 'HTTP2') {
      this.proxyHttp2StreamTunnel(
        listener,
        request,
        response,
        runtime,
        selected,
        upstreamPath,
        headers,
        headerMutationLayers,
        corsContext,
        upgradeType,
        route.priority ?? 'DEFAULT',
        route.action.timeoutMs,
        release,
        streamIdleTimeout,
      );
      return;
    }
    this.proxyHttp1TunnelFromHttp2(
      listener,
      request,
      response,
      runtime,
      selected,
      upstreamPath,
      headers,
      headerMutationLayers,
      corsContext,
      upgradeType,
      route.priority ?? 'DEFAULT',
      route.action.timeoutMs,
      release,
      streamIdleTimeout,
    );
  }

  private proxyHttp2StreamTunnel(
    listener: HttpListener,
    request: Http2ServerRequest,
    response: Http2ServerResponse,
    runtime: ClusterRuntime,
    endpointIndex: number,
    path: string,
    headers: IncomingHttpHeaders,
    headerMutationLayers: HeaderMutationLayer[] | undefined,
    corsContext: CorsRequestContext | undefined,
    upgradeType: string | undefined,
    priority: 'DEFAULT' | 'HIGH',
    timeoutMs: number,
    release: () => void,
    streamIdleTimeout: HttpStreamIdleTimeout,
  ): void {
    let timedOut = false;
    let connectionTimedOut = false;
    let requestTimer: NodeJS.Timeout | undefined;
    let connectionTimer: NodeJS.Timeout | undefined;
    let receivedResponse = false;
    let upstreamRequest: UpstreamRequest;
    const clearRequestTimer = (): void => {
      if (requestTimer) clearTimeout(requestTimer);
      requestTimer = undefined;
    };
    const clearConnectionTimer = (): void => {
      if (connectionTimer) clearTimeout(connectionTimer);
      connectionTimer = undefined;
    };
    request.pause();
    try {
      upstreamRequest = this.sendUpstreamRequest(runtime, endpointIndex, 'CONNECT', path, headers, (upstreamResponse) => {
        if (streamIdleTimeout.hasExpired) {
          upstreamResponse.destroy();
          return;
        }
        receivedResponse = true;
        clearRequestTimer();
        clearConnectionTimer();
        const status = upstreamResponse.statusCode ?? 502;
        const accepted = status >= 200 && status < 300;
        const responseHeaders = stripHopByHop(applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener,
          applyResponseHeaderMutations(stripHopByHop(upstreamResponse.headers), headerMutationLayers, corsContext, status),
          corsContext,
        ), headers, listener), listener));
        writeHttpResponseHead(response, status, responseHeaders);
        if (accepted) {
          request.pipe(upstreamRequest);
          pipeResponseBody(upstreamResponse, response, corsContext);
        } else {
          request.resume();
          pipeResponseBody(upstreamResponse, response, corsContext);
        }
        upstreamResponse.once('end', release);
        upstreamResponse.once('close', release);
      }, upgradeType, undefined, priority, true, shouldMatchUpstreamScheme(listener));
    } catch {
      release();
      request.resume();
      responseError(response, 502, 'upstream request could not be created', listener, headers, corsContext);
      return;
    }
    streamIdleTimeout.setCancelUpstream(() => upstreamRequest.destroy());
    upstreamRequest.once('socket', (socket) => {
      if (!socket.connecting) return;
      connectionTimer = setTimeout(() => {
        connectionTimedOut = true;
        clearConnectionTimer();
        upstreamRequest.destroy(new Error('upstream connection timed out'));
      }, runtime.config.connectTimeoutMs);
      socket.once('connect', clearConnectionTimer);
      socket.once('close', clearConnectionTimer);
    });
    if (timeoutMs > 0) {
      requestTimer = setTimeout(() => {
        timedOut = true;
        clearRequestTimer();
        upstreamRequest.destroy(new Error('upstream request timed out'));
      }, timeoutMs);
    }
    upstreamRequest.once('error', (error) => {
      clearRequestTimer();
      clearConnectionTimer();
      if (receivedResponse) {
        release();
        response.destroy();
        return;
      }
      release();
      if (isUpstreamConnectionBreakerOverflowError(error)) {
        request.resume();
        responseError(response, 503, 'upstream overflow', listener, headers, corsContext);
        return;
      }
      const didTimeOut = timedOut || connectionTimedOut;
      request.resume();
      responseError(response, didTimeOut ? 504 : 502, didTimeOut ? 'upstream request timed out' : 'upstream connection failed', listener, headers, corsContext);
    });
    request.once('aborted', () => upstreamRequest.destroy());
    request.once('error', () => upstreamRequest.destroy());
    response.once('close', () => {
      clearRequestTimer();
      clearConnectionTimer();
      if (!response.writableEnded && !upstreamRequest.destroyed) upstreamRequest.destroy();
      release();
    });
  }

  private proxyHttp1TunnelFromHttp2(
    listener: HttpListener,
    request: Http2ServerRequest,
    response: Http2ServerResponse,
    runtime: ClusterRuntime,
    endpointIndex: number,
    path: string,
    headers: IncomingHttpHeaders,
    headerMutationLayers: HeaderMutationLayer[] | undefined,
    corsContext: CorsRequestContext | undefined,
    upgradeType: string | undefined,
    priority: 'DEFAULT' | 'HIGH',
    timeoutMs: number,
    release: () => void,
    streamIdleTimeout: HttpStreamIdleTimeout,
  ): void {
    let timedOut = false;
    let connectionTimedOut = false;
    let requestTimer: NodeJS.Timeout | undefined;
    let connectionTimer: NodeJS.Timeout | undefined;
    let upstreamSocket: Duplex | undefined;
    let receivedResponse = false;
    let upstreamRequest: ClientRequest;
    const clearRequestTimer = (): void => {
      if (requestTimer) clearTimeout(requestTimer);
      requestTimer = undefined;
    };
    const clearConnectionTimer = (): void => {
      if (connectionTimer) clearTimeout(connectionTimer);
      connectionTimer = undefined;
    };
    const responseHeaders = (status: number, rawHeaders: IncomingHttpHeaders): IncomingHttpHeaders => stripHopByHop(applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener,
      applyResponseHeaderMutations(stripHopByHop(rawHeaders), headerMutationLayers, corsContext, status),
      corsContext,
    ), headers, listener), listener));
    const startTunnel = (status: number, rawHeaders: IncomingHttpHeaders, socket: Duplex, head: Buffer): void => {
      if (streamIdleTimeout.hasExpired) {
        socket.destroy();
        return;
      }
      receivedResponse = true;
      clearRequestTimer();
      clearConnectionTimer();
      const downstreamStatus = upgradeType === undefined ? status : 200;
      const outputHeaders = responseHeaders(downstreamStatus, rawHeaders);
      writeHttpResponseHead(response, downstreamStatus, outputHeaders);
      upstreamSocket = socket;
      request.pipe(socket);
      pipeFaultLimitedTunnelResponse(socket, response, corsContext, head);
      socket.once('close', release);
      response.once('close', () => {
        socket.destroy();
        release();
      });
    };
    request.pause();
    try {
      const method = upgradeType === undefined ? 'CONNECT' : 'GET';
      const upstreamHeaders = { ...headers };
      if (upgradeType !== undefined) {
        upstreamHeaders.connection = 'Upgrade';
        upstreamHeaders.upgrade = upgradeType;
      }
      upstreamRequest = this.createHttp1UpstreamRequest(runtime, endpointIndex, method, path, upstreamHeaders, priority, true);
    } catch {
      release();
      request.resume();
      responseError(response, 502, 'upstream request could not be created', listener, headers, corsContext);
      return;
    }
    streamIdleTimeout.setCancelUpstream(() => {
      upstreamRequest.destroy();
      upstreamSocket?.destroy();
    });
    upstreamRequest.once('socket', (socket) => {
      if (!socket.connecting) return;
      connectionTimer = setTimeout(() => {
        connectionTimedOut = true;
        clearConnectionTimer();
        upstreamRequest.destroy(new Error('upstream connection timed out'));
      }, runtime.config.connectTimeoutMs);
      socket.once('connect', clearConnectionTimer);
      socket.once('close', clearConnectionTimer);
    });
    if (timeoutMs > 0) {
      requestTimer = setTimeout(() => {
        timedOut = true;
        clearRequestTimer();
        upstreamRequest.destroy(new Error('upstream request timed out'));
      }, timeoutMs);
    }
    if (upgradeType === undefined) {
      upstreamRequest.once('connect', (upstreamResponse, socket, head) => {
        if (streamIdleTimeout.hasExpired) {
          socket.destroy();
          return;
        }
        if ((upstreamResponse.statusCode ?? 502) >= 200 && (upstreamResponse.statusCode ?? 502) < 300) {
          startTunnel(upstreamResponse.statusCode ?? 502, upstreamResponse.headers, socket, head);
          return;
        }
        receivedResponse = true;
        clearRequestTimer();
        clearConnectionTimer();
        const status = upstreamResponse.statusCode ?? 502;
        writeHttpResponseHead(response, status, responseHeaders(status, upstreamResponse.headers));
        upstreamResponse.once('end', release);
        upstreamResponse.once('close', release);
        pipeResponseBody(upstreamResponse, response, corsContext);
      });
    } else {
      upstreamRequest.once('upgrade', (upstreamResponse, socket, head) => {
        if (streamIdleTimeout.hasExpired) {
          socket.destroy();
          return;
        }
        startTunnel(101, upstreamResponse.headers, socket, head);
      });
    }
    upstreamRequest.once('response', (upstreamResponse) => {
      if (streamIdleTimeout.hasExpired) {
        upstreamResponse.destroy();
        return;
      }
      receivedResponse = true;
      clearRequestTimer();
      clearConnectionTimer();
      request.resume();
      const status = upstreamResponse.statusCode ?? 502;
      writeHttpResponseHead(response, status, responseHeaders(status, upstreamResponse.headers));
      upstreamResponse.once('end', release);
      upstreamResponse.once('close', release);
      upstreamResponse.once('aborted', () => {
        release();
        response.destroy();
      });
      pipeResponseBody(upstreamResponse, response, corsContext);
    });
    upstreamRequest.once('error', (error) => {
      clearRequestTimer();
      clearConnectionTimer();
      release();
      if (receivedResponse) {
        upstreamSocket?.destroy();
        response.destroy();
        return;
      }
      if (response.destroyed || response.writableEnded) return;
      if (isUpstreamConnectionBreakerOverflowError(error)) {
        request.resume();
        responseError(response, 503, 'upstream overflow', listener, headers, corsContext);
        return;
      }
      const didTimeOut = timedOut || connectionTimedOut;
      request.resume();
      responseError(response, didTimeOut ? 504 : 502, didTimeOut ? 'upstream request timed out' : 'upstream connection failed', listener, headers, corsContext);
    });
    request.once('aborted', () => upstreamRequest.destroy());
    request.once('error', () => upstreamRequest.destroy());
    response.once('close', () => {
      clearRequestTimer();
      clearConnectionTimer();
      if (!upstreamRequest.destroyed) upstreamRequest.destroy();
      upstreamSocket?.destroy();
      release();
    });
    upstreamRequest.end();
  }

  private async handleUpgrade(listener: HttpListener, request: IncomingMessage, downstream: Duplex, head: Buffer): Promise<void> {
    listener = this.currentHttpListener(listener);
    const streamIdleTimeout = this.createHttpStreamIdleTimeout(listener, request, downstream);
    const requestTimeout = this.createHttpRequestTimeout(listener, request, downstream);
    listener = await this.listenerForScopedRequest(listener, request);
    const upgradeType = requestUpgradeType(request);
    const pathPolicy = applyHttpPathPolicy(request, listener);
    let connectionHeaders = this.getHcmRequestHeaders(request, listener);
    if (pathPolicy.kind !== 'continue') {
      writeSocketPathPolicyResponse(downstream, pathPolicy, listener, connectionHeaders);
      return;
    }
    if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
    let routeFilterPreview = await previewRequestHttpFiltersWithBody(
      listener,
      request,
      connectionHeaders,
      this.config.runtimeLayers,
      this.genericCredentialValues,
      upgradeType,
    );
    if (routeFilterPreview.credentialDenied) {
      request.resume();
      connectErrorResponse(downstream, 401, '', listener, connectionHeaders);
      return;
    }
    const host = hostHeader(request, listener.ignorePortInHostMatching === true, listener.vhostHeader, routeFilterPreview.headers);
    const virtualHost = host === undefined ? undefined : await this.selectVirtualHostForRequest(listener, host);
    let route = selectVirtualHostRoute(
      virtualHost,
      request,
      routeFilterPreview.headers,
      listener.ignorePathParametersInPathMatching,
      this.config.runtimeLayers,
      false,
      listener.addUserAgent === true || listener.useRemoteAddress || routeFilterPreview.preferEffectiveHeaderMatches,
      routeFilterPreview.dynamicMetadata,
      routeFilterPreview.filterState,
    );
    const routeSelection = refreshRouteForJsonToMetadataPerRouteConfig(
      listener,
      request,
      connectionHeaders,
      this.config.runtimeLayers,
      this.genericCredentialValues,
      routeFilterPreview,
      virtualHost,
      route,
      upgradeType,
    );
    routeFilterPreview = routeSelection.preview;
    route = routeSelection.route;
    if (!route) {
      const unmatchedFilterResult = await this.decodeUnmatchedHttpFilters(
        listener,
        request,
        connectionHeaders,
        upgradeType,
        routeFilterPreview,
      );
      releaseHttpFaultWhenResponseEnds(downstream, unmatchedFilterResult?.context);
      if (unmatchedFilterResult?.faultCancelled === true) return;
      if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
      requestTimeout.disarm();
      if (unmatchedFilterResult !== undefined) {
        connectionHeaders = unmatchedFilterResult.headers;
        if (this.respondToBufferFailure(listener, request, unmatchedFilterResult.bufferFailure, (status, message) => {
          connectErrorResponse(downstream, status, message, listener, connectionHeaders, unmatchedFilterResult.context);
        })) return;
        if (this.respondToFaultOrCdnLoopReply(request, unmatchedFilterResult, (reply, context) => {
          connectErrorResponse(downstream, reply.status, '', listener, connectionHeaders, context, reply.body, reply.grpcStatus);
        })) return;
        if (this.respondToLocalRateLimitFilterReply(request, unmatchedFilterResult, (reply, context) => {
          connectErrorResponse(downstream, reply.status, 'local_rate_limited', listener, connectionHeaders, context, reply.body);
        })) return;
        if (this.respondToCredentialInjectorReply(request, unmatchedFilterResult, (context) => {
          connectErrorResponse(downstream, 401, '', listener, connectionHeaders, context);
        })) return;
                if (this.respondToCsrfFilterReply(request, unmatchedFilterResult, (context) => {
          connectErrorResponse(downstream, 403, 'Invalid origin', listener, connectionHeaders, context, Buffer.from('Invalid origin'));
        })) return;
if (this.respondToRbacFilterReply(request, unmatchedFilterResult, (context) => {
          connectErrorResponse(downstream, 403, 'RBAC: access denied', listener, connectionHeaders, context, Buffer.from('RBAC: access denied'));
        })) return;
        if (this.respondToHealthCheckFilterReply(listener, request, unmatchedFilterResult, (status) => {
          connectErrorResponse(downstream, status, '', listener, connectionHeaders, unmatchedFilterResult.context);
        })) return;
      }
      connectErrorResponse(downstream, 404, '', listener, connectionHeaders, unmatchedFilterResult?.context);
      return;
    }
    this.setRouteStreamIdleTimeout(streamIdleTimeout, route, listener, connectionHeaders);
    if (streamIdleTimeout.hasExpired) return;
    const weightedCluster = route.action.kind === 'weighted_clusters'
      ? selectWeightedCluster(route.action, routeFilterPreview.headers, request, route.hashPolicies ?? [], this.config.runtimeLayers)
      : undefined;
    const filterResult = await this.decodeHttpFilters(
      listener,
      request,
      connectionHeaders,
      virtualHost,
      route,
      weightedCluster,
      upgradeType,
      routeFilterPreview,
    );
    releaseHttpFaultWhenResponseEnds(downstream, filterResult.context);
    if (filterResult.faultCancelled === true) return;
    if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
    requestTimeout.disarm();
    connectionHeaders = filterResult.headers;
    this.setRouteStreamIdleTimeout(streamIdleTimeout, route, listener, connectionHeaders, true);
    if (streamIdleTimeout.hasExpired) return;
    const corsContext = filterResult.context;
    const suppressEnvoyHeaders = corsContext?.suppressEnvoyHeaders ?? listener.suppressEnvoyHeaders;
    if (this.respondToBufferFailure(listener, request, filterResult.bufferFailure, (status, message) => {
      connectErrorResponse(downstream, status, message, listener, connectionHeaders, corsContext);
    })) return;
    if (this.respondToFaultOrCdnLoopReply(request, filterResult, (reply, context) => {
      connectErrorResponse(downstream, reply.status, '', listener, connectionHeaders, context, reply.body, reply.grpcStatus);
    })) return;
    if (this.respondToLocalRateLimitFilterReply(request, filterResult, (reply, context) => {
      connectErrorResponse(downstream, reply.status, 'local_rate_limited', listener, connectionHeaders, context, reply.body);
    })) return;
    if (this.respondToCredentialInjectorReply(request, filterResult, (context) => {
      connectErrorResponse(downstream, 401, '', listener, connectionHeaders, context);
    })) return;
        if (this.respondToCsrfFilterReply(request, filterResult, (context) => {
      connectErrorResponse(downstream, 403, 'Invalid origin', listener, connectionHeaders, context, Buffer.from('Invalid origin'));
    })) return;
if (this.respondToRbacFilterReply(request, filterResult, (context) => {
      connectErrorResponse(downstream, 403, 'RBAC: access denied', listener, connectionHeaders, context, Buffer.from('RBAC: access denied'));
    })) return;
    if (this.respondToHealthCheckFilterReply(listener, request, filterResult, (status) => {
      connectErrorResponse(downstream, status, '', listener, connectionHeaders, corsContext);
    })) return;
    if (filterResult.preflightResponseHeaders !== undefined) {
      request.resume();
      const responseHeaders = applyServerHeader(applyRequestIdResponse({
        ...filterResult.preflightResponseHeaders,
        'content-length': '0',
      }, connectionHeaders, listener), listener);
      socketHttpResponse(downstream, 200, applyHttpFilterResponseHeaders(listener, responseHeaders, corsContext, 200), Buffer.alloc(0));
      return;
    }
    if (route.action.kind !== 'redirect' && (upgradeType === undefined || !upgradeEnabled(listener, route, upgradeType))) {
      connectErrorResponse(downstream, 403, '', listener, connectionHeaders, corsContext);
      return;
    }
    if (route.action.kind === 'direct_response') {
      const body = route.action.body;
      const responseHeaders = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations({
        'content-length': String(body.length),
        ...(body.length > 0 ? { 'content-type': 'text/plain; charset=utf-8' } : {}),
      }, route.headerMutationLayers, corsContext, route.action.status), corsContext, route.action.status, undefined, body.length, false, body), connectionHeaders, listener), listener);
      socketHttpResponse(downstream, route.action.status, responseHeaders, body, corsContext);
      return;
    }
    if (route.action.kind === 'redirect') {
      const responseHeaders = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations({
        location: redirectLocation(route, request, connectionHeaders),
        'content-length': '0',
      }, route.headerMutationLayers, corsContext, route.action.status), corsContext), connectionHeaders, listener), listener);
      socketHttpResponse(downstream, route.action.status, responseHeaders, Buffer.alloc(0));
      return;
    }

    const clusterName = route.action.kind === 'cluster' ? route.action.cluster : weightedCluster?.name;
    if (clusterName === undefined) {
      connectErrorResponse(downstream, 503, 'upstream cluster is unavailable', listener, connectionHeaders, corsContext);
      return;
    }
    const clusterRuntime = this.clusters.get(clusterName);
    if (!clusterRuntime) {
      connectErrorResponse(downstream, route.action.clusterNotFoundResponseCode, '', listener, connectionHeaders, corsContext);
      return;
    }
    const strictHeaderError = strictRouterHeaderError(listener, connectionHeaders, corsContext?.strictCheckHeaders);
    if (strictHeaderError !== undefined) {
      connectErrorResponse(downstream, 400, `invalid header '${strictHeaderError.name}' with value '${strictHeaderError.value}'`, listener, connectionHeaders, corsContext);
      return;
    }
    if (corsContext !== undefined) corsContext.attemptCount = 1;
    const selectedUpstream = this.selectUpstream(clusterRuntime, 'connection', {
      route,
      request,
      requestHeaders: connectionHeaders,
      responseContext: corsContext,
      subsetMetadata: routeSubsetMetadata(route, weightedCluster),
    });
    if (selectedUpstream === undefined) {
      connectErrorResponse(downstream, 503, 'no healthy upstream', listener, connectionHeaders, corsContext);
      return;
    }
    const runtime = selectedUpstream.runtime;
    const selected = selectedUpstream.endpointIndex;
    const endpoint = runtime.config.endpoints[selected];
    runtime.activeConnections[selected] += 1;
    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      runtime.activeConnections[selected] -= 1;
      this.destroyRetiredRuntimeIfIdle(runtime);
    };
    const headerMutationLayers = weightedCluster === undefined
      ? route.headerMutationLayers
      : [weightedCluster.headerMutationLayer, ...(route.headerMutationLayers ?? [])];
    let headers = stripHopByHop(connectionHeaders);
    headers = applyRouterAttemptHeaders(headers, virtualHost!, 1);
    headers = stripHopByHop(applyRequestHeaderMutations(headers, headerMutationLayers, corsContext));
    rewriteRequestHost(headers, route, weightedCluster, endpoint, request, suppressEnvoyHeaders);
    const upstreamPath = this.upstreamPath(route, request.url ?? '/', headers, request);
    if (!suppressEnvoyHeaders && hasRoutePathRewrite(route) && upstreamPath !== '') {
      const originalPath = requestTargetParts(request.url ?? '/');
      headers['x-envoy-original-path'] = `${originalPath.path}${originalPath.query}`;
    }
    headers.connection = 'Upgrade';
    headers.upgrade = upgradeType;

    if (runtime.config.upstreamProtocol === 'HTTP2') {
      this.proxyHttp2Tunnel(
        listener,
        request,
        downstream,
        head,
        runtime,
        selected,
        upstreamPath,
        headers,
        headerMutationLayers,
        corsContext,
        upgradeType,
        route.priority ?? 'DEFAULT',
        route.action.timeoutMs,
        release,
        streamIdleTimeout,
      );
      return;
    }

    let timedOut = false;
    let connectionTimedOut = false;
    let requestTimer: NodeJS.Timeout | undefined;
    let connectionTimer: NodeJS.Timeout | undefined;
    let upstreamSocket: Duplex | undefined;
    let upstreamResponse: IncomingMessage | undefined;
    let receivedUpstreamResponse = false;
    const clearRequestTimer = (): void => {
      if (requestTimer) clearTimeout(requestTimer);
      requestTimer = undefined;
    };
    const clearConnectionTimer = (): void => {
      if (connectionTimer) clearTimeout(connectionTimer);
      connectionTimer = undefined;
    };
    let upstreamRequest;
    try {
      upstreamRequest = this.createHttp1UpstreamRequest(runtime, selected, request.method ?? 'GET', upstreamPath, headers, route.priority ?? 'DEFAULT', true);
    } catch {
      release();
      connectErrorResponse(downstream, 502, 'upstream request could not be created', listener, headers, corsContext);
      return;
    }
    streamIdleTimeout.setCancelUpstream(() => {
      upstreamRequest.destroy();
      upstreamSocket?.destroy();
      upstreamResponse?.destroy();
    });
    downstream.pause();
    upstreamRequest.once('socket', (socket) => {
      if (!socket.connecting) return;
      connectionTimer = setTimeout(() => {
        connectionTimedOut = true;
        clearConnectionTimer();
        upstreamRequest.destroy(new Error('upstream connection timed out'));
      }, runtime.config.connectTimeoutMs);
      socket.once('connect', clearConnectionTimer);
      socket.once('close', clearConnectionTimer);
    });
    if (route.action.timeoutMs > 0) {
      requestTimer = setTimeout(() => {
        timedOut = true;
        clearRequestTimer();
        upstreamRequest.destroy(new Error('upstream request timed out'));
      }, route.action.timeoutMs);
    }
    upstreamRequest.once('upgrade', (response, socket, upstreamHead) => {
      if (streamIdleTimeout.hasExpired) {
        socket.destroy();
        return;
      }
      receivedUpstreamResponse = true;
      clearRequestTimer();
      clearConnectionTimer();
      upstreamSocket = socket;
      const rawUpgrade = firstHeaderValue(response.headers, 'upgrade') ?? upgradeType;
      let responseHeaders = applyHttpFilterResponseHeaders(listener,
        applyResponseHeaderMutations(stripHopByHop(response.headers), headerMutationLayers, corsContext, response.statusCode ?? 502),
        corsContext,
        response.statusCode ?? 502,
        response.headers,
      );
      const responseUpgrade = firstHeaderValue(responseHeaders, 'upgrade') ?? rawUpgrade;
      responseHeaders = stripHopByHop(applyServerHeader(applyRequestIdResponse(responseHeaders, headers, listener), listener));
      responseHeaders.connection = 'Upgrade';
      responseHeaders.upgrade = responseUpgrade;
      downstream.write(serializeHttp1Response(response.statusCode ?? 502, responseHeaders, response.statusMessage));
      if (head.length > 0) socket.write(head);
      downstream.pipe(socket);
      pipeFaultLimitedTunnelResponse(socket, downstream, corsContext, upstreamHead);
      downstream.resume();
      downstream.once('close', () => {
        clearRequestTimer();
        clearConnectionTimer();
        socket.destroy();
        release();
      });
      socket.once('close', () => {
        downstream.destroy();
        release();
      });
    });
    upstreamRequest.once('response', (response) => {
      if (streamIdleTimeout.hasExpired) {
        response.destroy();
        return;
      }
      receivedUpstreamResponse = true;
      clearRequestTimer();
      clearConnectionTimer();
      upstreamResponse = response;
      let responseHeaders = applyHttpFilterResponseHeaders(listener,
        applyResponseHeaderMutations(stripHopByHop(response.headers), headerMutationLayers, corsContext, response.statusCode ?? 502),
        corsContext,
        response.statusCode ?? 502,
        response.headers,
      );
      responseHeaders = stripHopByHop(applyServerHeader(applyRequestIdResponse(responseHeaders, headers, listener), listener));
      delete responseHeaders['transfer-encoding'];
      downstream.write(serializeHttp1Response(response.statusCode ?? 502, responseHeaders, response.statusMessage, true));
      response.once('end', release);
      response.once('close', release);
      response.once('aborted', () => {
        release();
        downstream.destroy();
      });
      pipeResponseBody(response, downstream, corsContext);
    });
    upstreamRequest.once('error', (error) => {
      clearRequestTimer();
      clearConnectionTimer();
      release();
      if (downstream.destroyed || downstream.writableEnded) return;
      if (receivedUpstreamResponse) {
        downstream.destroy();
        return;
      }
      if (isUpstreamConnectionBreakerOverflowError(error)) {
        connectErrorResponse(downstream, 503, 'upstream overflow', listener, headers, corsContext);
        return;
      }
      const didTimeOut = timedOut || connectionTimedOut;
      connectErrorResponse(
        downstream,
        didTimeOut ? 504 : 502,
        didTimeOut ? 'upstream request timed out' : 'upstream connection failed',
        listener,
        headers,
        corsContext,
      );
    });
    request.once('aborted', () => upstreamRequest.destroy());
    downstream.once('close', () => {
      clearRequestTimer();
      clearConnectionTimer();
      if (!upstreamRequest.destroyed) upstreamRequest.destroy();
      upstreamResponse?.destroy();
      upstreamSocket?.destroy();
      release();
    });
    upstreamRequest.end();
  }

  private async handleConnect(listener: HttpListener, request: IncomingMessage, downstream: Duplex, head: Buffer): Promise<void> {
    listener = this.currentHttpListener(listener);
    const streamIdleTimeout = this.createHttpStreamIdleTimeout(listener, request, downstream);
    const requestTimeout = this.createHttpRequestTimeout(listener, request, downstream);
    listener = await this.listenerForScopedRequest(listener, request);
    const pathPolicy = applyHttpPathPolicy(request, listener);
    let connectionHeaders = this.getHcmRequestHeaders(request, listener);
    if (pathPolicy.kind !== 'continue') {
      writeSocketPathPolicyResponse(downstream, pathPolicy, listener, connectionHeaders);
      return;
    }
    if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
    let routeFilterPreview = await previewRequestHttpFiltersWithBody(
      listener,
      request,
      connectionHeaders,
      this.config.runtimeLayers,
      this.genericCredentialValues,
      'connect',
    );
    if (routeFilterPreview.credentialDenied) {
      request.resume();
      connectErrorResponse(downstream, 401, '', listener, connectionHeaders);
      return;
    }
    const host = hostHeader(request, listener.ignorePortInHostMatching === true, listener.vhostHeader, routeFilterPreview.headers);
    const virtualHost = host === undefined ? undefined : await this.selectVirtualHostForRequest(listener, host);
    let route = selectVirtualHostRoute(
      virtualHost,
      request,
      routeFilterPreview.headers,
      listener.ignorePathParametersInPathMatching,
      this.config.runtimeLayers,
      false,
      listener.addUserAgent === true || listener.useRemoteAddress || routeFilterPreview.preferEffectiveHeaderMatches,
      routeFilterPreview.dynamicMetadata,
      routeFilterPreview.filterState,
    );
    const routeSelection = refreshRouteForJsonToMetadataPerRouteConfig(
      listener,
      request,
      connectionHeaders,
      this.config.runtimeLayers,
      this.genericCredentialValues,
      routeFilterPreview,
      virtualHost,
      route,
      'connect',
    );
    routeFilterPreview = routeSelection.preview;
    route = routeSelection.route;
    if (!route) {
      const unmatchedFilterResult = await this.decodeUnmatchedHttpFilters(
        listener,
        request,
        connectionHeaders,
        'connect',
        routeFilterPreview,
      );
      releaseHttpFaultWhenResponseEnds(downstream, unmatchedFilterResult?.context);
      if (unmatchedFilterResult?.faultCancelled === true) return;
      if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
      requestTimeout.disarm();
      if (unmatchedFilterResult !== undefined) {
        connectionHeaders = unmatchedFilterResult.headers;
        if (this.respondToBufferFailure(listener, request, unmatchedFilterResult.bufferFailure, (status, message) => {
          connectErrorResponse(downstream, status, message, listener, connectionHeaders, unmatchedFilterResult.context);
        })) return;
        if (this.respondToFaultOrCdnLoopReply(request, unmatchedFilterResult, (reply, context) => {
          connectErrorResponse(downstream, reply.status, '', listener, connectionHeaders, context, reply.body, reply.grpcStatus);
        })) return;
        if (this.respondToLocalRateLimitFilterReply(request, unmatchedFilterResult, (reply, context) => {
          connectErrorResponse(downstream, reply.status, 'local_rate_limited', listener, connectionHeaders, context, reply.body);
        })) return;
        if (this.respondToCredentialInjectorReply(request, unmatchedFilterResult, (context) => {
          connectErrorResponse(downstream, 401, '', listener, connectionHeaders, context);
        })) return;
                if (this.respondToCsrfFilterReply(request, unmatchedFilterResult, (context) => {
          connectErrorResponse(downstream, 403, 'Invalid origin', listener, connectionHeaders, context, Buffer.from('Invalid origin'));
        })) return;
if (this.respondToRbacFilterReply(request, unmatchedFilterResult, (context) => {
          connectErrorResponse(downstream, 403, 'RBAC: access denied', listener, connectionHeaders, context, Buffer.from('RBAC: access denied'));
        })) return;
        if (this.respondToHealthCheckFilterReply(listener, request, unmatchedFilterResult, (status) => {
          connectErrorResponse(downstream, status, '', listener, connectionHeaders, unmatchedFilterResult.context);
        })) return;
      }
      connectErrorResponse(downstream, 404, '', listener, connectionHeaders, unmatchedFilterResult?.context);
      return;
    }
    this.setRouteStreamIdleTimeout(streamIdleTimeout, route, listener, connectionHeaders);
    if (streamIdleTimeout.hasExpired) return;
    const weightedCluster = route.action.kind === 'weighted_clusters'
      ? selectWeightedCluster(route.action, routeFilterPreview.headers, request, route.hashPolicies ?? [], this.config.runtimeLayers)
      : undefined;
    const filterResult = await this.decodeHttpFilters(
      listener,
      request,
      connectionHeaders,
      virtualHost,
      route,
      weightedCluster,
      'connect',
      routeFilterPreview,
    );
    releaseHttpFaultWhenResponseEnds(downstream, filterResult.context);
    if (filterResult.faultCancelled === true) return;
    if (streamIdleTimeout.hasExpired || requestTimeout.hasExpired) return;
    requestTimeout.disarm();
    connectionHeaders = filterResult.headers;
    this.setRouteStreamIdleTimeout(streamIdleTimeout, route, listener, connectionHeaders, true);
    if (streamIdleTimeout.hasExpired) return;
    const corsContext = filterResult.context;
    const suppressEnvoyHeaders = corsContext?.suppressEnvoyHeaders ?? listener.suppressEnvoyHeaders;
    if (this.respondToBufferFailure(listener, request, filterResult.bufferFailure, (status, message) => {
      connectErrorResponse(downstream, status, message, listener, connectionHeaders, corsContext);
    })) return;
    if (this.respondToFaultOrCdnLoopReply(request, filterResult, (reply, context) => {
      connectErrorResponse(downstream, reply.status, '', listener, connectionHeaders, context, reply.body, reply.grpcStatus);
    })) return;
    if (this.respondToLocalRateLimitFilterReply(request, filterResult, (reply, context) => {
      connectErrorResponse(downstream, reply.status, 'local_rate_limited', listener, connectionHeaders, context, reply.body);
    })) return;
    if (this.respondToCredentialInjectorReply(request, filterResult, (context) => {
      connectErrorResponse(downstream, 401, '', listener, connectionHeaders, context);
    })) return;
        if (this.respondToCsrfFilterReply(request, filterResult, (context) => {
      connectErrorResponse(downstream, 403, 'Invalid origin', listener, connectionHeaders, context, Buffer.from('Invalid origin'));
    })) return;
if (this.respondToRbacFilterReply(request, filterResult, (context) => {
      connectErrorResponse(downstream, 403, 'RBAC: access denied', listener, connectionHeaders, context, Buffer.from('RBAC: access denied'));
    })) return;
    if (this.respondToHealthCheckFilterReply(listener, request, filterResult, (status) => {
      connectErrorResponse(downstream, status, '', listener, connectionHeaders, corsContext);
    })) return;
    if (route.action.kind !== 'redirect' && !upgradeEnabled(listener, route, 'connect')) {
      connectErrorResponse(downstream, 403, '', listener, connectionHeaders, corsContext);
      return;
    }
    if (route.action.kind === 'direct_response') {
      const body = route.action.body;
      const responseHeaders = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations({
        'content-length': String(body.length),
        ...(body.length > 0 ? { 'content-type': 'text/plain; charset=utf-8' } : {}),
      }, route.headerMutationLayers, corsContext, route.action.status), corsContext, route.action.status, undefined, body.length, false, body), connectionHeaders, listener), listener);
      downstream.write(serializeHttp1Response(route.action.status, stripHopByHop(responseHeaders), undefined, true));
      pipeBufferedResponseBody(body, downstream, corsContext);
      return;
    }
    if (route.action.kind === 'redirect') {
      const responseHeaders = applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations({
        location: redirectLocation(route, request, connectionHeaders),
        'content-length': '0',
      }, route.headerMutationLayers, corsContext, route.action.status), corsContext), connectionHeaders, listener), listener);
      downstream.end(serializeHttp1Response(route.action.status, stripHopByHop(responseHeaders), undefined, true));
      return;
    }

    const clusterName = route.action.kind === 'cluster' ? route.action.cluster : weightedCluster?.name;
    const clusterRuntime = clusterName === undefined ? undefined : this.clusters.get(clusterName);
    if (!clusterRuntime) {
      connectErrorResponse(downstream, route.action.clusterNotFoundResponseCode, '', listener, connectionHeaders, corsContext);
      return;
    }
    const strictHeaderError = strictRouterHeaderError(listener, connectionHeaders, corsContext?.strictCheckHeaders);
    if (strictHeaderError !== undefined) {
      connectErrorResponse(downstream, 400, `invalid header '${strictHeaderError.name}' with value '${strictHeaderError.value}'`, listener, connectionHeaders, corsContext);
      return;
    }
    if (corsContext !== undefined) corsContext.attemptCount = 1;
    const selectedUpstream = this.selectUpstream(clusterRuntime, 'connection', {
      route,
      request,
      requestHeaders: connectionHeaders,
      responseContext: corsContext,
      subsetMetadata: routeSubsetMetadata(route, weightedCluster),
    });
    if (selectedUpstream === undefined) {
      connectErrorResponse(downstream, 503, 'no healthy upstream', listener, connectionHeaders, corsContext);
      return;
    }
    const runtime = selectedUpstream.runtime;
    const selected = selectedUpstream.endpointIndex;
    const endpoint = runtime.config.endpoints[selected];
    runtime.activeConnections[selected] += 1;
    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      runtime.activeConnections[selected] -= 1;
      this.destroyRetiredRuntimeIfIdle(runtime);
    };
    const headerMutationLayers = weightedCluster === undefined
      ? route.headerMutationLayers
      : [weightedCluster.headerMutationLayer, ...(route.headerMutationLayers ?? [])];
    let headers = stripHopByHop(connectionHeaders);
    headers = applyRouterAttemptHeaders(headers, virtualHost!, 1);
    headers = stripHopByHop(applyRequestHeaderMutations(headers, headerMutationLayers, corsContext));
    restoreConnectHostPort(request, listener, headers);
    rewriteRequestHost(headers, route, weightedCluster, endpoint, request, suppressEnvoyHeaders);

    if (runtime.config.upstreamProtocol === 'HTTP2') {
      this.proxyHttp2Tunnel(
        listener,
        request,
        downstream,
        head,
        runtime,
        selected,
        request.url ?? '',
        headers,
        headerMutationLayers,
        corsContext,
        undefined,
        route.priority ?? 'DEFAULT',
        0,
        release,
        streamIdleTimeout,
      );
      return;
    }

    let timedOut = false;
    let connectionTimer: NodeJS.Timeout | undefined;
    let upstreamSocket: Duplex | undefined;
    let upstreamRequest;
    const clearConnectionTimer = (): void => {
      if (connectionTimer) clearTimeout(connectionTimer);
      connectionTimer = undefined;
    };
    try {
      upstreamRequest = this.createHttp1UpstreamRequest(runtime, selected, 'CONNECT', request.url ?? '', headers, route.priority ?? 'DEFAULT', true);
    } catch {
      release();
      connectErrorResponse(downstream, 502, 'upstream request could not be created', listener, headers, corsContext);
      return;
    }
    streamIdleTimeout.setCancelUpstream(() => {
      upstreamRequest.destroy();
      upstreamSocket?.destroy();
    });
    upstreamRequest.once('socket', (socket) => {
      if (!socket.connecting) return;
      connectionTimer = setTimeout(() => {
        timedOut = true;
        clearConnectionTimer();
        upstreamRequest.destroy(new Error('upstream connection timed out'));
      }, runtime.config.connectTimeoutMs);
      socket.once('connect', clearConnectionTimer);
      socket.once('close', clearConnectionTimer);
    });
    upstreamRequest.once('connect', (upstreamResponse, socket, upstreamHead) => {
      if (streamIdleTimeout.hasExpired) {
        socket.destroy();
        return;
      }
      clearConnectionTimer();
      upstreamSocket = socket;
      const responseHeaders = stripHopByHop(applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations(
        stripHopByHop(upstreamResponse.headers),
        headerMutationLayers,
        corsContext,
        upstreamResponse.statusCode ?? 502,
      ), corsContext), headers, listener), listener));
      downstream.write(serializeHttp1Response(upstreamResponse.statusCode ?? 502, responseHeaders, upstreamResponse.statusMessage));
      if (upstreamResponse.statusCode !== undefined && upstreamResponse.statusCode >= 200 && upstreamResponse.statusCode < 300) {
        if (head.length > 0) socket.write(head);
        downstream.pipe(socket);
        pipeFaultLimitedTunnelResponse(socket, downstream, corsContext, upstreamHead);
        downstream.once('close', () => {
          socket.destroy();
          release();
        });
        socket.once('close', () => {
          downstream.destroy();
          release();
        });
      } else {
        if (upstreamHead.length > 0) downstream.write(upstreamHead);
        downstream.end();
        socket.destroy();
        release();
      }
    });
    upstreamRequest.once('response', (upstreamResponse) => {
      if (streamIdleTimeout.hasExpired) {
        upstreamResponse.destroy();
        return;
      }
      clearConnectionTimer();
      const responseHeaders = stripHopByHop(applyServerHeader(applyRequestIdResponse(applyHttpFilterResponseHeaders(listener, applyResponseHeaderMutations(
        stripHopByHop(upstreamResponse.headers),
        headerMutationLayers,
        corsContext,
        upstreamResponse.statusCode ?? 502,
      ), corsContext), headers, listener), listener));
      downstream.write(serializeHttp1Response(upstreamResponse.statusCode ?? 502, responseHeaders, upstreamResponse.statusMessage, true));
      upstreamResponse.once('end', release);
      upstreamResponse.once('close', release);
      upstreamResponse.once('aborted', () => {
        release();
        downstream.destroy();
      });
      upstreamResponse.pipe(downstream);
    });
    upstreamRequest.once('error', (error) => {
      clearConnectionTimer();
      release();
      if (!downstream.destroyed && !downstream.writableEnded) {
        if (isUpstreamConnectionBreakerOverflowError(error)) {
          connectErrorResponse(downstream, 503, 'upstream overflow', listener, headers, corsContext);
          return;
        }
        const didTimeOut = timedOut;
        connectErrorResponse(
          downstream,
          didTimeOut ? 504 : 502,
          didTimeOut ? 'upstream request timed out' : 'upstream connection failed',
          listener,
          headers,
          corsContext,
        );
      }
    });
    request.once('aborted', () => upstreamRequest.destroy());
    downstream.once('close', () => {
      clearConnectionTimer();
      if (!upstreamRequest.destroyed) upstreamRequest.destroy();
      upstreamSocket?.destroy();
      release();
    });
    upstreamRequest.end();
  }

  private handleTcp(listener: Extract<ProxyListener, { mode: 'tcp' }>, downstream: Socket): void {
    const clusterRuntime = this.clusters.get(listener.cluster);
    if (!clusterRuntime) {
      downstream.destroy();
      return;
    }
    const selectedUpstream = this.selectUpstream(clusterRuntime, 'connection', undefined, {
      sourceIp: downstream.remoteAddress,
      hashPolicy: listener.hashPolicy,
      subsetMetadata: listener.metadataMatch,
      downstreamSocket: downstream,
    });
    if (selectedUpstream === undefined) {
      downstream.destroy();
      return;
    }
    const runtime = selectedUpstream.runtime;
    const endpoint = runtime.config.endpoints[selectedUpstream.endpointIndex];
    const priority = 'DEFAULT';
    const endpointKey = dnsEndpointIdentity(endpoint);
    const hostConnectionKey = endpointHostConnectionKey(runtime, selectedUpstream.endpointIndex);
    if (this.canCreateTcpUpstreamConnection(runtime, priority, hostConnectionKey)) {
      this.startTcpUpstreamConnection(runtime, priority, endpoint, hostConnectionKey, selectedUpstream.endpointIndex, downstream);
      return;
    }
    const pendingConnections = runtime.tcpPendingConnections[priority];
    if (totalPendingUpstreamRequestCount(runtime, priority) >= runtime.config.circuitBreakerMaxPendingRequests[priority]) {
      downstream.destroy();
      return;
    }
    const pendingConnection: PendingTcpUpstreamConnection = { downstream, endpointKey };
    pendingConnections.push(pendingConnection);
    downstream.once('close', () => {
      const pendingIndex = pendingConnections.indexOf(pendingConnection);
      if (pendingIndex === -1) return;
      pendingConnections.splice(pendingIndex, 1);
      this.drainPendingTcpUpstreamConnections(runtime, priority);
    });
  }

  private canCreateTcpUpstreamConnection(
    runtime: ClusterRuntime,
    priority: 'DEFAULT' | 'HIGH',
    hostConnectionKey: string,
  ): boolean {
    const activeConnections = runtime.tcpActiveConnectionsByPriority[priority]
      + totalAgentSocketCount(runtimeHttp1Agent(runtime, priority))
      + totalHttp2SessionCount(runtime.http2Sessions, priority);
    const endpointConnections = runtime.tcpActiveConnectionsByHostKey.get(hostConnectionKey) ?? 0;
    const hostConnections = runtime.activeConnectionsByHost.get(hostConnectionKey) ?? 0;
    const maxConnectionsPerHost = runtime.config.circuitBreakerMaxConnectionsPerHost[priority]
      ?? Number.POSITIVE_INFINITY;
    const firstConnectionForEndpoint = endpointConnections === 0;
    return (activeConnections < runtime.config.circuitBreakerMaxConnections[priority]
      || firstConnectionForEndpoint)
      && (hostConnections < maxConnectionsPerHost || firstConnectionForEndpoint);
  }

  private startTcpUpstreamConnection(
    runtime: ClusterRuntime,
    priority: 'DEFAULT' | 'HIGH',
    endpoint: Endpoint,
    hostConnectionKey: string,
    endpointIndex: number,
    downstream: Socket,
  ): void {
    runtime.tcpActiveConnectionsByPriority[priority] += 1;
    runtime.tcpActiveConnectionsByHostKey.set(
      hostConnectionKey,
      (runtime.tcpActiveConnectionsByHostKey.get(hostConnectionKey) ?? 0) + 1,
    );
    adjustActiveHostConnectionCount(runtime, hostConnectionKey, 1);
    runtime.activeConnections[endpointIndex] += 1;
    this.recordHostRequestStarted(runtime, endpointIndex);
    let hostRequestOutcomeReported = false;
    const reportHostRequestOutcome = (isError: boolean): void => {
      if (hostRequestOutcomeReported) return;
      hostRequestOutcomeReported = true;
      this.recordHostRequestOutcome(runtime, endpointIndex, isError);
    };
    let released = false;
    let timeout: NodeJS.Timeout | undefined;
    let upstream: Socket;
    const release = (): void => {
      if (released) return;
      released = true;
      if (timeout !== undefined) clearTimeout(timeout);
      runtime.tcpActiveConnectionsByPriority[priority] -= 1;
      const endpointConnections = (runtime.tcpActiveConnectionsByHostKey.get(hostConnectionKey) ?? 1) - 1;
      if (endpointConnections <= 0) runtime.tcpActiveConnectionsByHostKey.delete(hostConnectionKey);
      else runtime.tcpActiveConnectionsByHostKey.set(hostConnectionKey, endpointConnections);
      adjustActiveHostConnectionCount(runtime, hostConnectionKey, -1);
      runtime.activeConnections[endpointIndex] = Math.max(0, runtime.activeConnections[endpointIndex] - 1);
      this.drainPendingHttp2Requests(runtime, priority);
      this.drainPendingTcpUpstreamConnections(runtime, priority);
      this.destroyRetiredRuntimeIfIdle(runtime);
    };
    const upstreamTls = runtime.config.upstreamTls;
    try {
      const addressOptions = endpointSocketOptions(endpoint);
      upstream = upstreamTls === undefined
        ? connectTcp({
          ...addressOptions,
          ...(endpoint.kind === 'socket_address' && runtime.lookup !== undefined ? { lookup: runtime.lookup } : {}),
        })
        : connectUpstreamTls({
          ...addressOptions,
          ...runtime.tlsOptions,
          ...(endpoint.kind === 'socket_address' && runtime.lookup !== undefined ? { lookup: runtime.lookup } : {}),
          ...(this.upstreamServername(runtime, endpoint) === undefined
            ? {}
            : { servername: this.upstreamServername(runtime, endpoint) }),
          ...(upstreamTls.alpnProtocols.length === 0 ? {} : { ALPNProtocols: upstreamTls.alpnProtocols }),
        });
    } catch {
      downstream.destroy();
      reportHostRequestOutcome(true);
      this.reportOutlierLocalOriginFailure(runtime, endpointIndex, new Error('upstream connection failed'));
      release();
      return;
    }
    timeout = setTimeout(() => upstream.destroy(new Error('upstream connection timed out')), runtime.config.connectTimeoutMs);
    upstream.once(upstreamTls === undefined ? 'connect' : 'secureConnect', () => {
      if (timeout !== undefined) clearTimeout(timeout);
      timeout = undefined;
      if (upstreamTls !== undefined && upstream instanceof TLSSocket
        && !upstreamPeerCertificateIsAllowed(upstreamTls, this.tlsSecrets, upstream)) {
        const error = new Error('upstream TLS certificate validation failed');
        upstream.destroy(error);
        if (!downstream.destroyed) downstream.destroy();
        reportHostRequestOutcome(true);
        this.reportOutlierLocalOriginFailure(runtime, endpointIndex, error);
        release();
        return;
      }
      if (downstream.destroyed) {
        upstream.destroy();
        release();
        return;
      }
      reportHostRequestOutcome(false);
      const hostKey = runtime.outlierEndpointKeys[endpointIndex];
      if (hostKey !== undefined) runtime.outlierDetector?.recordLocalOriginFinalSuccess(hostKey);
      downstream.pipe(upstream);
      upstream.pipe(downstream);
    });
    upstream.once('error', (error) => {
      if (timeout !== undefined) clearTimeout(timeout);
      timeout = undefined;
      reportHostRequestOutcome(true);
      if (!downstream.destroyed) {
        this.reportOutlierLocalOriginFailure(runtime, endpointIndex, error);
      }
      downstream.destroy();
      release();
    });
    upstream.once('close', () => {
      if (timeout !== undefined) clearTimeout(timeout);
      timeout = undefined;
      downstream.destroy();
      release();
    });
    downstream.once('error', () => upstream.destroy());
    downstream.once('close', () => {
      upstream.destroy();
      release();
    });
  }

  private drainPendingTcpUpstreamConnections(runtime: ClusterRuntime, priority: 'DEFAULT' | 'HIGH'): void {
    const pendingConnections = runtime.tcpPendingConnections[priority];
    while (pendingConnections.length > 0) {
      let dispatched = false;
      for (let index = 0; index < pendingConnections.length; index += 1) {
        const pendingConnection = pendingConnections[index];
        if (pendingConnection.downstream.destroyed) {
          pendingConnections.splice(index, 1);
          dispatched = true;
          break;
        }
        const endpointIndex = runtime.config.endpoints.findIndex(
          (candidate) => dnsEndpointIdentity(candidate) === pendingConnection.endpointKey,
        );
        if (endpointIndex === -1) {
          pendingConnections.splice(index, 1);
          pendingConnection.downstream.destroy();
          dispatched = true;
          break;
        }
        const hostConnectionKey = endpointHostConnectionKey(runtime, endpointIndex);
        if (!this.canCreateTcpUpstreamConnection(
          runtime,
          priority,
          hostConnectionKey,
        )) continue;
        pendingConnections.splice(index, 1);
        this.startTcpUpstreamConnection(
          runtime,
          priority,
          runtime.config.endpoints[endpointIndex],
          hostConnectionKey,
          endpointIndex,
          pendingConnection.downstream,
        );
        dispatched = true;
        break;
      }
      if (!dispatched) return;
    }
  }

  private startRequestMirrors(
    listener: HttpListener,
    request: ProxyHttpRequest,
    response: ProxyHttpResponse,
    route: HttpRoute,
    virtualHost: VirtualHost,
    connectionHeaders: IncomingHttpHeaders,
    primaryRuntime: ClusterRuntime,
    timeoutMs: number,
    corsContext?: CorsRequestContext,
  ): void {
    if (request.method === 'CONNECT' || response.destroyed) return;
    const requestTrailers = requestTrailerState(request, listener, connectionHeaders, corsContext);
    const mirrors: Array<{
      request: UpstreamRequest;
      release: () => void;
      bodyComplete: boolean;
      bodyTransforms: Transform[];
      decompressionMetrics: DecompressionByteTotals[];
    }> = [];
    const policies = primaryRuntime.config.requestMirrorPolicies?.length
      ? primaryRuntime.config.requestMirrorPolicies
      : route.requestMirrorPolicies ?? [];
    const stableSample = randomInt(1_000_000);
    for (const policy of policies) {
      const fractionPerMillion = policy.runtimeKey === undefined
        ? policy.fractionPerMillion
        : runtimeFractionPerMillion(this.config.runtimeLayers ?? [], policy.runtimeKey, policy.fractionPerMillion);
      if (stableSample >= fractionPerMillion) continue;
      const clusterName = policy.cluster ?? (
        firstRequestHeaderValue(request, policy.clusterHeader!)
      );
      if (clusterName === undefined || clusterName === '') continue;
      const clusterRuntime = this.clusters.get(clusterName);
      if (!clusterRuntime) continue;
      const priority = route.priority ?? 'DEFAULT';
      const selectedUpstream = this.selectUpstream(clusterRuntime, 'request', undefined, undefined, priority);
      if (selectedUpstream === undefined) continue;
      const { runtime, endpointIndex } = selectedUpstream;
      const endpoint = runtime.config.endpoints[endpointIndex];
      const releaseRequest = this.acquireActiveRequest(runtime, endpointIndex, priority);
      let released = false;
      let mirrorTimer: NodeJS.Timeout | undefined;
      const release = (): void => {
        if (released) return;
        released = true;
        if (mirrorTimer) clearTimeout(mirrorTimer);
        releaseRequest();
      };
      let headers = stripHopByHop(stripRouterControlHeaders(connectionHeaders));
      headers = applyRouterAttemptHeaders(headers, virtualHost, corsContext?.attemptCount ?? 1);
      headers = applyRequestMirrorHeaderMutations(headers, policy.requestHeadersMutations, {
        request,
        requestHeaders: headers,
        downstreamRemote: corsContext?.downstreamRemote,
        target: 'request_headers',
      });
      const hostRewrite = policy.hostRewriteLiteral;
      const currentHost = firstHeaderValue(headers, 'host');
      if (hostRewrite !== undefined && hostRewrite !== '') {
        headers.host = hostRewrite;
      } else if (!policy.disableShadowHostSuffixAppend && currentHost !== undefined && currentHost !== '') {
        headers.host = shadowAppendedHost(currentHost);
      }
      headers = prepareUpstreamRequestTrailerHeaders(
        headers,
        runtime.config.upstreamProtocol,
        requestTrailers.names,
        requestTrailers.mayHaveTrailers,
      );
      const bufferedDecompressionMetrics = corsContext?.bufferedRequestDecompressionMetrics ?? [];
      let mirrorDecompressionMetrics: DecompressionByteTotals[] = [...bufferedDecompressionMetrics];
      const bodyTransforms = createHttpBodyTransformStreams(
        corsContext?.requestBodyTransforms ?? [],
        (metrics) => { mirrorDecompressionMetrics = [...bufferedDecompressionMetrics, ...metrics]; },
      );
      let upstreamRequest: UpstreamRequest;
      let responseReceived = false;
      try {
        upstreamRequest = this.sendUpstreamRequest(runtime, endpointIndex, request.method ?? 'GET', request.url ?? '/', headers, (upstreamResponse) => {
          responseReceived = true;
          upstreamResponse.once('end', release);
          upstreamResponse.once('close', release);
          upstreamResponse.once('aborted', release);
          upstreamResponse.once('error', release);
          upstreamResponse.resume();
        }, undefined, requestTrailers.mayHaveTrailers
          ? () => requestTrailers.getTrailers(mirrorDecompressionMetrics)
          : undefined, priority, true, shouldMatchUpstreamScheme(listener));
      } catch {
        for (const transform of bodyTransforms) transform.destroy();
        release();
        continue;
      }
      upstreamRequest.once('error', () => {
        for (const transform of bodyTransforms) transform.destroy();
        release();
      });
      for (let index = 0; index < bodyTransforms.length; index += 1) {
        const transform = bodyTransforms[index];
        const next = bodyTransforms[index + 1];
        transform.once('error', () => {
          upstreamRequest.destroy();
          release();
        });
        if (next === undefined) transform.pipe(upstreamRequest, { end: false });
        else transform.pipe(next);
      }
      upstreamRequest.once('close', () => {
        if (!responseReceived) {
          for (const transform of bodyTransforms) transform.destroy();
          release();
        }
      });
      if (timeoutMs > 0) {
        mirrorTimer = setTimeout(() => {
          upstreamRequest.destroy();
          release();
        }, timeoutMs);
      }
      mirrors.push({
        request: upstreamRequest,
        release,
        bodyComplete: false,
        bodyTransforms,
        decompressionMetrics: mirrorDecompressionMetrics,
      });
    }
    if (mirrors.length === 0) return;

    const cancelOpenMirrors = (): void => {
      for (const mirror of mirrors) {
        if (mirror.bodyComplete) continue;
        for (const transform of mirror.bodyTransforms) transform.destroy();
        mirror.request.destroy();
        mirror.release();
      }
    };
    const finishMirrorBodies = (): void => {
      for (const mirror of mirrors) {
        const finish = (): void => {
          mirror.bodyComplete = true;
          if (!mirror.request.destroyed) endUpstreamRequest(mirror.request, requestTrailers.getTrailers(mirror.decompressionMetrics));
        };
        if (mirror.bodyTransforms.length === 0) finish();
        else {
          mirror.bodyTransforms.at(-1)!.once('end', finish);
          mirror.bodyTransforms[0].end();
        }
      }
    };
    const mirrorBufferLimit = Math.max(1, requestBodyBufferLimit(route, virtualHost, listener));
    const writeMirrorChunk = (chunk: Buffer): void => {
      for (const mirror of mirrors) {
        if (mirror.bodyComplete || mirror.request.destroyed) continue;
        try {
          const bodyWriter = mirror.bodyTransforms[0] ?? mirror.request;
          bodyWriter.write(chunk);
          if (bodyWriter.writableLength > mirrorBufferLimit || mirror.request.writableLength > mirrorBufferLimit) {
            for (const transform of mirror.bodyTransforms) transform.destroy();
            mirror.request.destroy();
            mirror.release();
          }
        } catch {
          for (const transform of mirror.bodyTransforms) transform.destroy();
          mirror.request.destroy();
          mirror.release();
        }
      }
    };
    request.on('data', writeMirrorChunk);
    if (corsContext?.bufferedRequestBody !== undefined) writeMirrorChunk(corsContext.bufferedRequestBody);
    if (request.readableEnded) finishMirrorBodies();
    else request.once('end', finishMirrorBodies);
    request.once('aborted', cancelOpenMirrors);
    request.once('error', cancelOpenMirrors);
    response.once('close', cancelOpenMirrors);
  }

  private upstreamPath(route: HttpRoute, requestPath: string, headers: IncomingHttpHeaders, request: ProxyHttpRequest): string {
    const target = requestTargetParts(requestPath);
    if (route.action.kind !== 'cluster' && route.action.kind !== 'weighted_clusters') {
      return `${target.path}${target.query}`;
    }
    if (route.action.pathRewrite !== undefined) {
      const pathRewrite = formatRequestHeaderTemplate(route.action.pathRewrite, headers, request);
      return pathRewrite === '' ? `${target.path}${target.query}` : `${pathRewrite}${target.query}`;
    }
    if (route.action.uriTemplateRewrite !== undefined && route.match.uriTemplate !== undefined) {
      const rewrittenPath = rewriteUriTemplatePath(target.path, route.match.uriTemplate, route.action.uriTemplateRewrite);
      return `${rewrittenPath || target.path}${target.query}`;
    }
    if (route.action.regexRewrite !== undefined) {
      const rewrittenPath = rewriteWithSafeRegex(route.action.regexRewrite.pattern, route.action.regexRewrite.substitution, target.path);
      return `${rewrittenPath || target.path}${target.query}`;
    }
    if (route.action.prefixRewrite === undefined) {
      return `${target.path}${target.query}`;
    }
    const suffix = target.path.slice(route.match.value.length);
    return `${route.action.prefixRewrite}${suffix}${target.query}`;
  }

  private hashPoliciesForCluster(cluster: Cluster, route: HttpRoute): readonly RouteHashPolicy[] {
    if (cluster.consistentHashing?.hashPolicies !== undefined
      && cluster.consistentHashing.hashPolicies.length > 0) return cluster.consistentHashing.hashPolicies;
    if (cluster.upstreamHashPolicies !== undefined && cluster.upstreamHashPolicies.length > 0) {
      return cluster.upstreamHashPolicies;
    }
    return route.hashPolicies ?? [];
  }

  private generateRequestHash(
    cluster: Cluster,
    context: RequestHashContext,
    createCookie: boolean,
  ): RouteHashResult {
    const socket = requestSocket(context.request);
    const policies = this.hashPoliciesForCluster(cluster, context.route);
    return generateRouteHash(policies, {
      headers: context.requestHeaders,
      url: firstHeaderValue(context.requestHeaders, ':path') ?? context.request.url,
      sourceIp: socket.remoteAddress,
      rawHeaders: context.request.rawHeaders,
      filterState: context.responseContext?.filterState,
      ...(createCookie ? {
        createCookie: (policy: Extract<RouteHashPolicy, { kind: 'cookie' }>) =>
          generatedRouteHashCookie(policy, context.request),
      } : {}),
    });
  }

  private generateTcpProxyHash(cluster: Cluster, context: TcpProxyHashContext): bigint | undefined {
    const clusterPolicies = cluster.consistentHashing?.hashPolicies;
    const tcpPolicy = context.hashPolicy === undefined
      ? []
      : [context.hashPolicy.kind === 'source_ip'
        ? { kind: 'source_ip' as const, sourceIp: true, terminal: false }
        : { kind: 'filter_state' as const, key: context.hashPolicy.key, terminal: false }];
    const policies = clusterPolicies !== undefined && clusterPolicies.length > 0
      ? clusterPolicies
      : tcpPolicy;
    return generateRouteHash(policies, {
      headers: {},
      sourceIp: context.sourceIp,
      filterState: context.filterState,
    }).hash;
  }

  private retainGeneratedHashCookies(context: RequestHashContext, result: RouteHashResult): void {
    if (result.generatedCookies.length === 0 || context.responseContext === undefined) return;
    context.responseContext.generatedHashCookies = [
      ...(context.responseContext.generatedHashCookies ?? []),
      ...result.generatedCookies,
    ];
  }

  private selectOverrideHostEndpoint(
    runtime: ClusterRuntime,
    overrideHost: OverrideHostLoadBalancingPolicy,
    context: RequestHashContext,
    states: Map<OverrideHostLoadBalancingPolicy, OverrideHostRequestState>,
    allowedEndpointIndices?: readonly number[],
  ): number | undefined {
    let state = states.get(overrideHost);
    if (state === undefined) {
      const hosts: string[] = [];
      for (const source of overrideHost.sources) {
        const value = source.kind === 'header'
          ? firstHeaderValue(context.requestHeaders, source.header)
          : dynamicMetadataString(context.responseContext?.dynamicMetadata, source.metadata);
        if (value === undefined) continue;
        for (const host of value.split(',')) {
          const trimmedHost = host.trim();
          if (trimmedHost !== '') hosts.push(trimmedHost);
        }
      }
      state = { hosts, nextHostIndex: 0 };
      states.set(overrideHost, state);
    }
    while (state.nextHostIndex < state.hosts.length) {
      const host = state.hosts[state.nextHostIndex];
      const endpointIndex = runtime.config.endpoints.findIndex((endpoint) => displayNetworkAddress(endpoint) === host);
      if (endpointIndex === -1) {
        state.nextHostIndex += 1;
        continue;
      }
      if (allowedEndpointIndices !== undefined && !allowedEndpointIndices.includes(endpointIndex)) return undefined;
      state.nextHostIndex += 1;
      return endpointIndex;
    }
    return undefined;
  }

  private selectOverrideHostFromPolicy(
    runtime: ClusterRuntime,
    policy: ClusterLoadBalancingPolicy,
    context: RequestHashContext,
    states: Map<OverrideHostLoadBalancingPolicy, OverrideHostRequestState>,
    allowedEndpointIndices?: readonly number[],
  ): OverrideHostSelection | undefined {
    let currentPolicy: ClusterLoadBalancingPolicy | undefined = policy;
    const policies: OverrideHostLoadBalancingPolicy[] = [];
    while (currentPolicy?.overrideHost !== undefined) {
      const overrideHost: OverrideHostLoadBalancingPolicy = currentPolicy.overrideHost;
      policies.push(overrideHost);
      const endpointIndex = this.selectOverrideHostEndpoint(
        runtime,
        overrideHost,
        context,
        states,
        allowedEndpointIndices,
      );
      if (endpointIndex !== undefined) return { endpointIndex, policies };
      currentPolicy = overrideHost.fallbackPolicy;
    }
    return undefined;
  }

  private updateSelectedUpstreamContext(
    runtime: ClusterRuntime,
    endpointIndex: number,
    context: RequestHashContext | undefined,
    policies: readonly OverrideHostLoadBalancingPolicy[],
  ): void {
    if (context?.responseContext === undefined) return;
    const endpoint = runtime.config.endpoints[endpointIndex];
    if (endpoint === undefined) return;
    context.responseContext.clusterMetadata = runtime.config.metadata;
    context.responseContext.upstreamHostMetadata = endpoint.metadata;
    for (let index = policies.length - 1; index >= 0; index -= 1) {
      setDynamicMetadataString(
        context.responseContext.dynamicMetadata,
        policies[index]!.selectedHostKey,
        displayNetworkAddress(endpoint),
      );
    }
  }

  private acquireActiveRequest(
    runtime: ClusterRuntime,
    endpointIndex: number,
    priority: 'DEFAULT' | 'HIGH',
  ): () => void {
    runtime.activeRequests[endpointIndex] += 1;
    runtime.activeRequestsByTrafficPriority[priority] += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      runtime.activeRequests[endpointIndex] -= 1;
      runtime.activeRequestsByTrafficPriority[priority] -= 1;
      this.destroyRetiredRuntimeIfIdle(runtime);
    };
  }

  private acquireActiveRetry(
    runtime: ClusterRuntime,
    priority: 'DEFAULT' | 'HIGH',
  ): (() => void) | undefined {
    if (runtime.activeRetriesByTrafficPriority[priority] >= runtime.config.circuitBreakerMaxRetries[priority]) {
      return undefined;
    }
    runtime.activeRetriesByTrafficPriority[priority] += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      runtime.activeRetriesByTrafficPriority[priority] -= 1;
      this.destroyRetiredRuntimeIfIdle(runtime);
    };
  }

  private isRequestCircuitBreakerOpen(
    runtime: ClusterRuntime,
    priority: 'DEFAULT' | 'HIGH',
    visiting = new Set<string>(),
  ): boolean {
    if (runtime.sourceConfig.discoveryType !== 'AGGREGATE') {
      return runtime.activeRequestsByTrafficPriority[priority]
        >= runtime.config.circuitBreakerMaxRequests[priority];
    }
    if (visiting.has(runtime.config.name)) return true;
    visiting.add(runtime.config.name);
    const children = (runtime.sourceConfig.aggregateChildren ?? [])
      .map((name) => this.clusters.get(name))
      .filter((child): child is ClusterRuntime => child !== undefined);
    const open = children.length === 0 || children.every((child) =>
      this.isRequestCircuitBreakerOpen(child, priority, visiting));
    visiting.delete(runtime.config.name);
    return open;
  }

  private selectUpstream(
    runtime: ClusterRuntime,
    metric: 'request' | 'connection',
    hashContext?: RequestHashContext,
    tcpHashContext?: TcpProxyHashContext,
    trafficPriorityOverride?: 'DEFAULT' | 'HIGH',
    ignoreSubset = false,
  ): SelectedUpstream | undefined {
    if (runtime.sourceConfig.discoveryType === 'ORIGINAL_DST') {
      const trafficPriority = trafficPriorityOverride ?? hashContext?.route.priority ?? 'DEFAULT';
      if (metric === 'request' && this.isRequestCircuitBreakerOpen(runtime, trafficPriority)) return undefined;
      if (runtime.config.upstreamTls !== undefined && runtime.tlsOptions === undefined) return undefined;
      const endpointIndex = this.selectOriginalDestinationEndpoint(runtime, hashContext, tcpHashContext);
      if (endpointIndex === undefined) return undefined;
      runtime.trafficSeen = true;
      if (hashContext !== undefined) this.updateSelectedUpstreamContext(runtime, endpointIndex, hashContext, []);
      return { runtime, endpointIndex };
    }
    const isAggregate = runtime.sourceConfig.discoveryType === 'AGGREGATE';
    const trafficPriority = trafficPriorityOverride ?? hashContext?.route.priority ?? 'DEFAULT';
    const overrideHostStates = hashContext?.overrideHostStates ?? new Map();
    if (hashContext !== undefined) hashContext.overrideHostStates = overrideHostStates;
    const overrideHostCanSelect = metric !== 'request' || !this.isRequestCircuitBreakerOpen(runtime, trafficPriority);
    if (!isAggregate && overrideHostCanSelect
      && (runtime.config.upstreamTls === undefined || runtime.tlsOptions !== undefined)
      && hashContext !== undefined && runtime.config.lbPolicyConfig?.overrideHost !== undefined) {
      const overrideSelection = this.selectOverrideHostFromPolicy(
        runtime,
        runtime.config.lbPolicyConfig,
        hashContext,
        overrideHostStates,
      );
      if (overrideSelection !== undefined) {
        runtime.trafficSeen = true;
        this.updateSelectedUpstreamContext(
          runtime,
          overrideSelection.endpointIndex,
          hashContext,
          overrideSelection.policies,
        );
        return { runtime, endpointIndex: overrideSelection.endpointIndex };
      }
    }
    let hash: bigint | undefined;
    if (tcpHashContext !== undefined
      && (isAggregate || runtime.config.lbPolicy === 'RING_HASH' || runtime.config.lbPolicy === 'MAGLEV')) {
      hash = this.generateTcpProxyHash(runtime.config, tcpHashContext);
    } else if (hashContext !== undefined
      && (isAggregate || runtime.config.lbPolicy === 'RING_HASH' || runtime.config.lbPolicy === 'MAGLEV')) {
      const result = this.generateRequestHash(runtime.config, hashContext, !isAggregate);
      hash = result.hash;
      if (!ignoreSubset) this.retainGeneratedHashCookies(hashContext, result);
    }
    const subsetMetadata = hashContext?.subsetMetadata ?? tcpHashContext?.subsetMetadata;
    const priorities = (runtime.sourceConfig.discoveryType === 'AGGREGATE'
      ? this.aggregatePriorities(runtime, subsetMetadata, ignoreSubset, hashContext, tcpHashContext)
      : this.clusterPriorities(runtime, subsetMetadata, ignoreSubset))
      .filter((priority) => metric !== 'request'
        || !this.isRequestCircuitBreakerOpen(priority.runtime, trafficPriority))
      .filter((priority) => priority.runtime.config.upstreamTls === undefined || priority.runtime.tlsOptions !== undefined);
    const selectedPriority = this.selectPriority(priorities, runtime.config, undefined, hash);
    if (selectedPriority === undefined) {
      return !ignoreSubset && !isAggregate && this.hasSubsetDefaultFallbackPanicModeAny(runtime, subsetMetadata)
        ? this.selectUpstream(runtime, metric, hashContext, tcpHashContext, trafficPriorityOverride, true)
        : undefined;
    }
    if (hashContext !== undefined
      && selectedPriority.candidate.runtime !== runtime
      && (selectedPriority.candidate.runtime.config.lbPolicy === 'RING_HASH'
        || selectedPriority.candidate.runtime.config.lbPolicy === 'MAGLEV')) {
      const result = this.generateRequestHash(selectedPriority.candidate.runtime.config, hashContext, true);
      hash = result.hash;
      if (!ignoreSubset) this.retainGeneratedHashCookies(hashContext, result);
    }
    if (tcpHashContext !== undefined
      && selectedPriority.candidate.runtime !== runtime
      && (selectedPriority.candidate.runtime.config.lbPolicy === 'RING_HASH'
        || selectedPriority.candidate.runtime.config.lbPolicy === 'MAGLEV')) {
      hash = this.generateTcpProxyHash(selectedPriority.candidate.runtime.config, tcpHashContext);
    }
    const endpointIndex = selectedPriority.candidate.runtime.sourceConfig.discoveryType === 'ORIGINAL_DST'
      ? this.selectOriginalDestinationEndpoint(selectedPriority.candidate.runtime, hashContext, tcpHashContext)
      : this.selectEndpointAtPriority(
        selectedPriority.candidate,
        metric,
        selectedPriority.availability,
        hash,
        subsetMetadata,
        ignoreSubset,
        selectedPriority.candidate.runtime.config.lbPolicyConfig,
        hashContext,
        overrideHostStates,
      );
    if (endpointIndex === undefined && !ignoreSubset
      && this.hasSubsetDefaultFallbackPanicModeAny(selectedPriority.candidate.runtime, subsetMetadata)) {
      return this.selectUpstream(
        selectedPriority.candidate.runtime,
        metric,
        hashContext,
        tcpHashContext,
        trafficPriorityOverride,
        true,
      );
    }
    if (endpointIndex !== undefined) selectedPriority.candidate.runtime.trafficSeen = true;
    if (endpointIndex !== undefined) {
      this.updateSelectedUpstreamContext(
        selectedPriority.candidate.runtime,
        endpointIndex,
        hashContext,
        [],
      );
    }
    return endpointIndex === undefined
      ? undefined
      : { runtime: selectedPriority.candidate.runtime, endpointIndex };
  }

  private selectOriginalDestinationEndpoint(
    runtime: ClusterRuntime,
    hashContext: RequestHashContext | undefined,
    tcpHashContext: TcpProxyHashContext | undefined,
    touch = true,
  ): number | undefined {
    const originalDestination = runtime.config.originalDestination;
    if (originalDestination === undefined) return undefined;
    const metadataValue = hashContext === undefined || originalDestination.metadataKey === undefined
      ? undefined
      : dynamicMetadataString(hashContext.responseContext?.dynamicMetadata, originalDestination.metadataKey);
    const headerValue = hashContext !== undefined
      && originalDestination.useHttpHeader && originalDestination.httpHeaderName !== undefined
      ? firstRequestHeaderValue(hashContext.request, originalDestination.httpHeaderName, hashContext.requestHeaders)
      : undefined;
    const parsedDestination = [metadataValue, headerValue]
      .flatMap((value) => value === undefined ? [] : [parseOriginalDestinationAddress(value)])
      .find((value) => value !== undefined);
    if (parsedDestination === undefined) {
      if (metadataValue !== undefined || headerValue !== undefined) {
        this.incrementCounter(`cluster.${runtime.config.name}.original_dst.invalid_address`);
        return undefined;
      }
      const downstreamSocket = hashContext === undefined
        ? tcpHashContext?.downstreamSocket
        : requestSocket(hashContext.request);
      if (downstreamSocket === undefined) return undefined;
      const originalDestinationAddress = originalDestinationForSocket(downstreamSocket);
      if (originalDestinationAddress === undefined) return undefined;
      const port = originalDestination.upstreamPortOverride ?? originalDestinationAddress.port;
      return this.findOrCreateOriginalDestinationEndpoint(runtime, originalDestinationAddress.address, port, touch);
    }
    const port = originalDestination.upstreamPortOverride ?? parsedDestination.port;
    return this.findOrCreateOriginalDestinationEndpoint(runtime, parsedDestination.host, port, touch);
  }

  private findOrCreateOriginalDestinationEndpoint(
    runtime: ClusterRuntime,
    destinationHost: string,
    port: number,
    touch = true,
  ): number {
    const host = destinationHost.toLowerCase();
    const hostKey = upstreamHostAddressIdentity(host, port);
    const existingIndex = runtime.config.endpoints.findIndex((endpoint) => endpoint.kind === 'socket_address'
      && upstreamHostAddressIdentity(endpoint.host, endpoint.port) === hostKey);
    if (touch) runtime.originalDestinationLastUsedAt.set(hostKey, performance.now());
    this.ensureOriginalDestinationCleanupTimer(runtime);
    if (existingIndex !== -1) {
      runtime.drainingEndpointIndexes.delete(existingIndex);
      return existingIndex;
    }

    const endpoint: Endpoint = {
      kind: 'socket_address',
      host,
      port,
      weight: 1,
      healthStatus: 'UNKNOWN',
    };
    const endpoints = [...runtime.config.endpoints, endpoint];
    const endpointIndex = endpoints.length - 1;
    runtime.config = { ...runtime.config, endpoints };
    runtime.originalDestinationLastUsedAt.set(hostKey, performance.now());
    runtime.currentWeights.push(0);
    runtime.activeRequests.push(0);
    runtime.activeConnections.push(0);
    runtime.outlierEndpointKeys = runtimeEndpointKeys(endpoints);
    runtime.randomSubsettingEndpointSets.clear();
    runtime.pickFirstMembershipRevision += 1;
    runtime.pickFirstEndpointOrders.clear();
    this.syncHostRequestStats(runtime, runtime.outlierEndpointKeys);
    runtime.outlierDetector?.syncHosts(runtime.outlierEndpointKeys);
    if ((runtime.config.slowStart?.windowMs ?? 0) > 0) {
      const endpointKey = runtime.outlierEndpointKeys[endpointIndex];
      if (endpointKey !== undefined) runtime.endpointSlowStartStartedAtByKey.set(endpointKey, performance.now());
    }
    this.updateUpstreamHttp1AgentConnectionCapacities(runtime);
    runtime.weightedLeastRequestSchedulers.clear();
    runtime.localitySchedulers.clear();
    runtime.consistentHashTables.clear();
    if (this.started) this.reconcileActiveHealthChecks(runtime);
    if (this.started) this.reconcileOrcaOobReporting(runtime);
    return endpointIndex;
  }

  private ensureOriginalDestinationCleanupTimer(runtime: ClusterRuntime): void {
    if (runtime.originalDestinationCleanupTimer !== undefined) return;
    const intervalMs = runtime.config.cleanupIntervalMs ?? 5_000;
    runtime.originalDestinationCleanupTimer = setInterval(() => {
      const now = performance.now();
      for (const [index, endpoint] of runtime.config.endpoints.entries()) {
        if (endpoint.kind !== 'socket_address') continue;
        const hostKey = upstreamHostAddressIdentity(endpoint.host, endpoint.port);
        const lastUsedAt = runtime.originalDestinationLastUsedAt.get(hostKey);
        if (lastUsedAt === undefined || now - lastUsedAt >= intervalMs) {
          runtime.drainingEndpointIndexes.add(index);
        }
      }
      this.compactDrainingEndpoints(runtime);
    }, intervalMs);
    runtime.originalDestinationCleanupTimer.unref();
  }

  private aggregatePriorities(
    runtime: ClusterRuntime,
    subsetMetadata?: Record<string, unknown>,
    ignoreSubset = false,
    hashContext?: RequestHashContext,
    tcpHashContext?: TcpProxyHashContext,
    visiting = new Set<string>(),
  ): ClusterPriorityCandidate[] {
    if (runtime.sourceConfig.discoveryType !== 'AGGREGATE') {
      if (runtime.sourceConfig.discoveryType === 'ORIGINAL_DST'
        && this.selectOriginalDestinationEndpoint(runtime, hashContext, tcpHashContext, false) === undefined) return [];
      return this.clusterPriorities(runtime, subsetMetadata, ignoreSubset);
    }
    if (visiting.has(runtime.config.name)) return [];
    visiting.add(runtime.config.name);
    const priorities: ClusterPriorityCandidate[] = [];
    for (const childName of runtime.sourceConfig.aggregateChildren ?? []) {
      const child = this.clusters.get(childName);
      if (child !== undefined) {
        priorities.push(...this.aggregatePriorities(
          child,
          subsetMetadata,
          ignoreSubset,
          hashContext,
          tcpHashContext,
          visiting,
        ));
      }
    }
    visiting.delete(runtime.config.name);
    return priorities;
  }

  private selectRandomSubsettingEndpoints(
    runtime: ClusterRuntime,
    endpointIndices: number[],
    subsetSize: number,
  ): number[] {
    if (endpointIndices.length <= subsetSize) return endpointIndices;
    const endpointKeys = endpointIndices.map((index) => runtime.outlierEndpointKeys[index] ?? `endpoint:${index}`);
    const cacheKey = JSON.stringify([subsetSize, endpointKeys]);
    let selectedIndices = runtime.randomSubsettingEndpointSets.get(cacheKey);
    if (selectedIndices === undefined) {
      selectedIndices = new Set(selectRandomSubsetEndpointIndices(
        endpointIndices.map((endpointIndex, offset) => ({
          endpointIndex,
          key: endpointKeys[offset]!,
        })),
        subsetSize,
        `${this.loadBalancingClientIdentity}\u0000${runtime.config.name}`,
      ));
      runtime.randomSubsettingEndpointSets.set(cacheKey, selectedIndices);
      if (runtime.randomSubsettingEndpointSets.size > 64) {
        const oldestKey = runtime.randomSubsettingEndpointSets.keys().next().value;
        if (oldestKey !== undefined) runtime.randomSubsettingEndpointSets.delete(oldestKey);
      }
    }
    return endpointIndices.filter((index) => selectedIndices.has(index));
  }

  private selectPickFirstEndpointOrder(runtime: ClusterRuntime, priority: ClusterPriorityCandidate): number[] {
    let endpointOrder = runtime.pickFirstEndpointOrders.get(priority.priority);
    if (endpointOrder === undefined) {
      endpointOrder = runtime.config.endpoints.flatMap((endpoint, index) =>
        (endpoint.priority ?? 0) === priority.priority ? [index] : []);
      for (let index = endpointOrder.length - 1; index > 0; index -= 1) {
        const selectedIndex = Math.floor(Math.random() * (index + 1));
        [endpointOrder[index], endpointOrder[selectedIndex]] = [endpointOrder[selectedIndex]!, endpointOrder[index]!];
      }
      runtime.pickFirstEndpointOrders.set(priority.priority, endpointOrder);
    }
    return endpointOrder;
  }

  private clusterPriorities(
    runtime: ClusterRuntime,
    subsetMetadata?: Record<string, unknown>,
    ignoreSubset = false,
  ): ClusterPriorityCandidate[] {
    const subsetSelection = ignoreSubset
      ? undefined
      : selectSubsetEndpoints(runtime.config.endpoints, runtime.config.subset, subsetMetadata);
    const subsetFallbackPanicAny = subsetSelection?.endpointIndices.length === 0
      && subsetSelection.usesGlobalFallbackPolicy
      && runtime.config.subset?.fallbackPolicy === 'DEFAULT_SUBSET'
      && runtime.config.subset.panicModeAny === true;
    const subsetEndpointIndices = subsetSelection === undefined || subsetFallbackPanicAny
      ? undefined
      : new Set(subsetSelection.endpointIndices);
    const endpointGroups = new Map<number, number[]>();
    runtime.config.endpoints.forEach((endpoint, index) => {
      if (subsetEndpointIndices !== undefined && !subsetEndpointIndices.has(index)) return;
      if (runtime.drainingEndpointIndexes.has(index) || this.endpointHealthStatus(runtime, index) === 'DRAINING') return;
      const priority = endpoint.priority ?? 0;
      const indices = endpointGroups.get(priority) ?? [];
      indices.push(index);
      endpointGroups.set(priority, indices);
    });
    const randomSubsetting = runtime.config.lbPolicyConfig?.randomSubsetting;
    return [...endpointGroups.entries()]
      .sort(([left], [right]) => left - right)
      .map(([priority, allEndpointIndices]) => {
        const endpointIndices = randomSubsetting === undefined
          ? allEndpointIndices
          : this.selectRandomSubsettingEndpoints(runtime, allEndpointIndices, randomSubsetting.subsetSize);
        const healthyCount = endpointIndices.filter((index) =>
          this.endpointHealthStatus(runtime, index) === 'UNKNOWN' || this.endpointHealthStatus(runtime, index) === 'HEALTHY').length;
        const degradedCount = endpointIndices.filter((index) =>
          this.endpointHealthStatus(runtime, index) === 'DEGRADED').length;
        return {
          runtime,
          priority,
          endpointIndices,
          healthyCount,
          degradedCount,
          healthyAvailability: Math.min(100, Math.floor(140 * healthyCount / endpointIndices.length)),
          degradedAvailability: Math.min(100, Math.floor(140 * degradedCount / endpointIndices.length)),
        };
      });
  }

  private hasSubsetDefaultFallbackPanicModeAny(
    runtime: ClusterRuntime,
    subsetMetadata: Record<string, unknown> | undefined,
    visiting = new Set<string>(),
  ): boolean {
    if (runtime.sourceConfig.discoveryType === 'AGGREGATE') {
      if (visiting.has(runtime.config.name)) return false;
      visiting.add(runtime.config.name);
      const matches = (runtime.sourceConfig.aggregateChildren ?? [])
        .map((name) => this.clusters.get(name))
        .some((child) => child !== undefined
          && this.hasSubsetDefaultFallbackPanicModeAny(child, subsetMetadata, visiting));
      visiting.delete(runtime.config.name);
      return matches;
    }
    const subsetConfig = runtime.config.subset;
    if (subsetConfig?.fallbackPolicy !== 'DEFAULT_SUBSET' || !subsetConfig.panicModeAny) return false;
    return selectSubsetEndpoints(runtime.config.endpoints, subsetConfig, subsetMetadata)?.usesGlobalFallbackPolicy === true;
  }

  private selectPriority(
    priorities: ClusterPriorityCandidate[],
    config: Cluster,
    forcedPriority?: number,
    hash?: bigint,
  ): SelectedClusterPriority | undefined {
    if (forcedPriority !== undefined) {
      priorities = priorities.filter((priority) => priority.priority === forcedPriority);
    }
    if (priorities.length === 0) return undefined;

    const normalizedAvailability = Math.min(100, priorities.reduce(
      (total, priority) => total + priority.healthyAvailability + priority.degradedAvailability,
      0,
    ));
    const priorityIsInPanic = (priority: ClusterPriorityCandidate): boolean => normalizedAvailability < 100
      && 100 * (priority.healthyCount + priority.degradedCount) / priority.endpointIndices.length
        < config.healthyPanicThreshold;
    const totalPanic = priorities.every(priorityIsInPanic);

    if (totalPanic) {
      if (config.failTrafficOnPanic) return undefined;
      const totalHosts = priorities.reduce((total, priority) => total + priority.endpointIndices.length, 0);
      const loads = priorities.map((priority) =>
        Math.floor(100 * priority.endpointIndices.length / totalHosts));
      const assignedLoad = loads.reduce((total, load) => total + load, 0);
      loads[0] += 100 - assignedLoad;
      return this.choosePriorityLane(
        priorities,
        loads,
        'ALL',
        hash === undefined ? Math.floor(Math.random() * 100) + 1 : Number(hash % 100n) + 1,
      );
    }

    if (normalizedAvailability === 0) return undefined;
    const distributeLoad = (availability: number[], totalLoad: number) => {
      let remainingLoad = totalLoad;
      let firstAvailable = -1;
      const loads = availability.map((value, index) => {
        if (firstAvailable < 0 && value > 0) firstAvailable = index;
        const load = Math.min(remainingLoad, Math.floor(value * 100 / normalizedAvailability));
        remainingLoad -= load;
        return load;
      });
      return { loads, remainingLoad, firstAvailable };
    };
    const healthyDistribution = distributeLoad(
      priorities.map((priority) => priority.healthyAvailability),
      100,
    );
    const degradedDistribution = distributeLoad(
      priorities.map((priority) => priority.degradedAvailability),
      healthyDistribution.remainingLoad,
    );
    const healthyLoads = healthyDistribution.loads;
    const degradedLoads = degradedDistribution.loads;
    const roundingLoad = degradedDistribution.remainingLoad;
    if (roundingLoad > 0) {
      const firstLaneIndex = healthyDistribution.firstAvailable >= 0
        ? healthyDistribution.firstAvailable
        : degradedDistribution.firstAvailable;
      if (firstLaneIndex < 0) return undefined;
      if (healthyDistribution.firstAvailable >= 0) healthyLoads[firstLaneIndex] += roundingLoad;
      else degradedLoads[firstLaneIndex] += roundingLoad;
    }

    const ticket = hash === undefined ? Math.floor(Math.random() * 100) + 1 : Number(hash % 100n) + 1;
    return this.choosePriorityLane(priorities, healthyLoads, 'HEALTHY', ticket)
      ?? this.choosePriorityLane(
        priorities,
        degradedLoads,
        'DEGRADED',
        ticket,
        healthyLoads.reduce((total, load) => total + load, 0),
      );
  }

  private choosePriorityLane(
    priorities: ClusterPriorityCandidate[],
    loads: number[],
    availability: PriorityHostAvailability,
    ticket: number,
    initialLoad = 0,
  ): SelectedClusterPriority | undefined {
    let aggregateLoad = initialLoad;
    for (let index = 0; index < priorities.length; index += 1) {
      aggregateLoad += loads[index];
      if (ticket <= aggregateLoad) {
        return { candidate: priorities[index], availability };
      }
    }
    return undefined;
  }

  private selectEndpoint(
    runtime: ClusterRuntime,
    metric: 'request' | 'connection',
    forcedPriority?: number,
    subsetMetadata?: Record<string, unknown>,
  ): number | undefined {
    const selectedPriority = this.selectPriority(this.clusterPriorities(runtime, subsetMetadata), runtime.config, forcedPriority);
    if (selectedPriority === undefined) return undefined;
    const endpointIndex = this.selectEndpointAtPriority(
      selectedPriority.candidate,
      metric,
      selectedPriority.availability,
      undefined,
      subsetMetadata,
    );
    if (endpointIndex !== undefined) selectedPriority.candidate.runtime.trafficSeen = true;
    return endpointIndex;
  }

  private endpointHealthStatus(runtime: ClusterRuntime, endpointIndex: number): EndpointHealthStatus {
    const endpoint = runtime.config.endpoints[endpointIndex];
    if (endpoint === undefined) return 'UNHEALTHY';
    if (endpoint.healthStatus !== 'UNKNOWN' && endpoint.healthStatus !== 'HEALTHY' && endpoint.healthStatus !== 'DEGRADED') {
      return endpoint.healthStatus;
    }
    const identity = activeHealthEndpointIdentity(endpoint);
    let activeDegraded = false;
    for (const state of runtime.healthCheckStates.values()) {
      if (state.endpointKey !== identity) continue;
      if (state.unhealthy) return 'UNHEALTHY';
      if (state.degraded) activeDegraded = true;
    }
    const outlierKey = runtime.outlierEndpointKeys[endpointIndex];
    if (outlierKey !== undefined && runtime.outlierDetector?.isEjected(outlierKey)) return 'UNHEALTHY';
    const outlierDegraded = outlierKey !== undefined && runtime.outlierDetector?.isDegraded(outlierKey) === true;
    return activeDegraded || outlierDegraded ? 'DEGRADED' : endpoint.healthStatus;
  }

  private syncHostRequestStats(runtime: ClusterRuntime, endpointKeys: string[]): void {
    const current = runtime.hostRequestStats;
    runtime.hostRequestStats = new Map(endpointKeys.map((key) => [
      key,
      current.get(key) ?? { rqError: 0, rqSuccess: 0, rqTimeout: 0, rqTotal: 0 },
    ]));
  }

  private hostRequestStats(runtime: ClusterRuntime, endpointIndex: number): HostRequestStats | undefined {
    const endpointKey = runtime.outlierEndpointKeys[endpointIndex];
    if (endpointKey === undefined) return undefined;
    let stats = runtime.hostRequestStats.get(endpointKey);
    if (stats === undefined) {
      stats = { rqError: 0, rqSuccess: 0, rqTimeout: 0, rqTotal: 0 };
      runtime.hostRequestStats.set(endpointKey, stats);
    }
    return stats;
  }

  private recordHostRequestStarted(runtime: ClusterRuntime, endpointIndex: number): void {
    const stats = this.hostRequestStats(runtime, endpointIndex);
    if (stats !== undefined) stats.rqTotal += 1;
  }

  private recordHostRequestOutcome(runtime: ClusterRuntime, endpointIndex: number, isError: boolean): void {
    const stats = this.hostRequestStats(runtime, endpointIndex);
    if (stats === undefined) return;
    if (isError) stats.rqError += 1;
    else stats.rqSuccess += 1;
  }

  private recordHostRequestTimeout(runtime: ClusterRuntime, endpointIndex: number): void {
    const stats = this.hostRequestStats(runtime, endpointIndex);
    if (stats !== undefined) stats.rqTimeout += 1;
  }

  private recordHostRequestFailure(
    runtime: ClusterRuntime,
    endpointIndex: number,
    error: Error,
    recordOutcome?: (isError: boolean) => void,
  ): void {
    if (recordOutcome === undefined) this.recordHostRequestOutcome(runtime, endpointIndex, true);
    else recordOutcome(true);
    if (/timed?\s*out|timeout|ETIMEDOUT/i.test(error.message)) {
      this.recordHostRequestTimeout(runtime, endpointIndex);
    }
  }

  private recordHostRequestResponse(
    runtime: ClusterRuntime,
    endpointIndex: number,
    requestHeaders: IncomingHttpHeaders,
    response: UpstreamResponse,
    recordOutcome?: (isError: boolean) => void,
  ): void {
    const recordOutcomeOnce = (isError: boolean): void => {
      if (recordOutcome === undefined) this.recordHostRequestOutcome(runtime, endpointIndex, isError);
      else recordOutcome(isError);
    };
    if (!isGrpcRequest(requestHeaders)) {
      recordOutcomeOnce((response.statusCode ?? 502) >= 500);
      return;
    }
    const grpcStatus = firstHeaderValue(response.headers, 'grpc-status');
    if (grpcStatus !== undefined) {
      recordOutcomeOnce(grpcStatusIs5xx(grpcStatus));
      return;
    }
    let completed = false;
    const finish = (isError: boolean): void => {
      if (completed) return;
      completed = true;
      recordOutcomeOnce(isError);
    };
    response.once('end', () => finish(grpcStatusIs5xx(firstHeaderValue(response.trailers, 'grpc-status'))));
    response.once('aborted', () => finish(true));
  }

  private reportOutlierHttpResponse(runtime: ClusterRuntime, endpointIndex: number, response: UpstreamResponse): void {
    const hostKey = runtime.outlierEndpointKeys[endpointIndex];
    if (hostKey === undefined) return;
    runtime.outlierDetector?.recordHttpResponse(
      hostKey,
      response.statusCode ?? 502,
      firstHeaderValue(response.headers, 'x-envoy-degraded') !== undefined,
    );
  }

  private recordOrcaLoadReport(
    runtime: ClusterRuntime,
    endpointIndex: number,
    headers: IncomingHttpHeaders,
  ): void {
    try {
      const report = parseOrcaLoadReportHeaders(headers);
      if (report === undefined) return;
      this.recordOrcaLoadReportValue(runtime, endpointIndex, report);
    } catch {
      return;
    }
  }

  private recordOrcaLoadReportValue(runtime: ClusterRuntime, endpointIndex: number, report: Parameters<typeof calculateOrcaEndpointWeight>[0]): boolean {
    const endpointKey = runtime.outlierEndpointKeys[endpointIndex];
    if (endpointKey === undefined) return false;
    const policy = runtime.config.lbPolicyConfig;
    const clientSidePolicy = clientSideWeightedRoundRobinPolicy(policy);
    const loadAwarePolicy = policy?.loadAwareLocality;
    if (clientSidePolicy === undefined && loadAwarePolicy === undefined) return false;
    const now = performance.now();
    const previous = runtime.orcaEndpointWeights.get(endpointKey);
    const sample: OrcaEndpointReportSample = { ...previous };
    let updated = false;
    if (clientSidePolicy !== undefined) {
      const weight = calculateOrcaEndpointWeight(
        report,
        clientSidePolicy.metricNamesForComputingUtilization,
        clientSidePolicy.errorUtilizationPenalty,
      );
      if (weight !== undefined) {
        const previousWeightIsFresh = previous?.weightLastReportAt !== undefined
          && now - previous.weightLastReportAt <= clientSidePolicy.weightExpirationPeriodMs;
        sample.weight = weight;
        sample.weightFirstReportAt = previousWeightIsFresh ? previous.weightFirstReportAt : now;
        sample.weightLastReportAt = now;
        updated = true;
      }
    }
    if (loadAwarePolicy !== undefined) {
      const utilization = calculateOrcaEndpointUtilization(
        report,
        loadAwarePolicy.metricNamesForComputingUtilization,
      );
      if (utilization !== undefined) {
        sample.utilization = utilization;
        sample.utilizationLastReportAt = now;
        updated = true;
      }
    }
    if (!updated) return false;
    runtime.orcaEndpointWeights.set(endpointKey, sample);
    return true;
  }

  private syncOrcaOobReporting(): void {
    if (!this.started) return;
    for (const runtime of this.clusters.values()) this.reconcileOrcaOobReporting(runtime);
  }

  private reconcileOrcaOobReporting(runtime: ClusterRuntime): void {
    const policy = orcaOobReportingPolicy(runtime.config.lbPolicyConfig);
    if (!this.started || runtime.retired || policy === undefined
      || (runtime.config.upstreamTls !== undefined && runtime.tlsOptions === undefined)) {
      this.stopOrcaOobReportingForRuntime(runtime);
      return;
    }
    const wanted = new Map<string, number>();
    for (const [endpointIndex, endpointKey] of runtime.outlierEndpointKeys.entries()) {
      if (runtime.drainingEndpointIndexes.has(endpointIndex)) continue;
      wanted.set(endpointKey, endpointIndex);
    }
    for (const [endpointKey, state] of runtime.orcaOobSessions) {
      const endpointIndex = wanted.get(endpointKey);
      if (endpointIndex === undefined) {
        this.disposeOrcaOobEndpointSession(state);
        runtime.orcaOobSessions.delete(endpointKey);
      } else {
        state.endpointIndex = endpointIndex;
      }
    }
    for (const [endpointKey, endpointIndex] of wanted) {
      if (runtime.orcaOobSessions.has(endpointKey)) continue;
      const state: OrcaOobEndpointSession = {
        endpointKey,
        endpointIndex,
        receiveBuffer: Buffer.alloc(0),
        retryAttempt: 0,
        reconnectAfterReport: false,
        stopped: false,
      };
      runtime.orcaOobSessions.set(endpointKey, state);
      const initialDelay = Math.min(
        2_147_483_647,
        Math.floor(Math.random() * policy.oobReportingPeriodMs),
      );
      state.initialTimer = setTimeout(() => {
        state.initialTimer = undefined;
        this.startOrcaOobEndpointSession(runtime, state);
      }, initialDelay);
      state.initialTimer.unref();
    }
  }

  private stopOrcaOobReporting(): void {
    for (const runtime of [...this.clusters.values(), ...this.retiredClusters]) {
      this.stopOrcaOobReportingForRuntime(runtime);
    }
  }

  private stopOrcaOobReportingForRuntime(runtime: ClusterRuntime): void {
    for (const state of runtime.orcaOobSessions.values()) this.disposeOrcaOobEndpointSession(state);
    runtime.orcaOobSessions.clear();
  }

  private disposeOrcaOobEndpointSession(state: OrcaOobEndpointSession): void {
    state.stopped = true;
    if (state.initialTimer !== undefined) clearTimeout(state.initialTimer);
    if (state.retryTimer !== undefined) clearTimeout(state.retryTimer);
    if (state.inactivityTimer !== undefined) clearTimeout(state.inactivityTimer);
    state.initialTimer = undefined;
    state.retryTimer = undefined;
    state.inactivityTimer = undefined;
    this.closeOrcaOobAttempt(state);
  }

  private closeOrcaOobAttempt(state: OrcaOobEndpointSession): void {
    const stream = state.stream;
    const session = state.session;
    state.stream = undefined;
    state.session = undefined;
    state.receiveBuffer = Buffer.alloc(0);
    if (stream !== undefined && !stream.closed && !stream.destroyed) {
      stream.close(http2Constants.NGHTTP2_CANCEL);
    }
    if (session !== undefined && !session.closed && !session.destroyed) session.destroy();
  }

  private startOrcaOobEndpointSession(runtime: ClusterRuntime, state: OrcaOobEndpointSession): void {
    if (state.stopped || runtime.orcaOobSessions.get(state.endpointKey) !== state || state.session !== undefined) return;
    const policy = orcaOobReportingPolicy(runtime.config.lbPolicyConfig);
    const endpoint = runtime.config.endpoints[state.endpointIndex];
    if (policy === undefined || endpoint === undefined) return;
    const scheme = runtime.config.upstreamTls === undefined ? 'http' : 'https';
    const port = policy.oobReportingPort;
    const address = endpoint.kind === 'pipe'
      ? `${scheme}://${endpoint.hostname ?? 'localhost'}`
      : `${scheme}://${endpointAuthorityHost(endpoint.host)}:${port ?? endpoint.port}`;
    const servername = this.upstreamServername(runtime, endpoint);
    const tlsOptions = runtime.tlsOptions;
    const connectionOptions = {
      ...(tlsOptions ?? {}),
      ...(endpoint.kind === 'socket_address' && runtime.lookup !== undefined ? { lookup: runtime.lookup } : {}),
      ...(servername === undefined ? {} : { servername }),
      ...(tlsOptions === undefined ? {} : { ALPNProtocols: ['h2'] }),
      ...(endpoint.kind !== 'pipe' ? {} : {
        createConnection: () => tlsOptions === undefined
          ? connectTcp(endpointSocketOptions(endpoint))
          : connectUpstreamTls({
            ...tlsOptions,
            ...endpointSocketOptions(endpoint),
            ALPNProtocols: ['h2'],
            ...(servername === undefined ? {} : { servername }),
          }),
      }),
    };
    let session: ClientHttp2Session;
    try {
      session = connectHttp2(address, connectionOptions);
    } catch {
      this.retryOrcaOobEndpointSession(runtime, state);
      return;
    }
    state.session = session;
    state.receiveBuffer = Buffer.alloc(0);
    session.on('error', () => this.retryOrcaOobEndpointSession(runtime, state, session));
    session.once('close', () => this.retryOrcaOobEndpointSession(runtime, state, session));
    session.once('goaway', (errorCode) => {
      if (errorCode === http2Constants.NGHTTP2_NO_ERROR) state.reconnectAfterReport = true;
      else this.retryOrcaOobEndpointSession(runtime, state, session);
    });
    if (runtime.config.upstreamTls !== undefined) {
      session.once('connect', () => {
        const socket = session.socket as TLSSocket;
        if (socket instanceof TLSSocket
          && !upstreamPeerCertificateIsAllowed(runtime.config.upstreamTls!, this.tlsSecrets, socket)) {
          this.retryOrcaOobEndpointSession(runtime, state, session);
        }
      });
    }

    const authority = policy.oobReportingAuthority
      ?? endpoint.hostname
      ?? (endpoint.kind === 'pipe' ? runtime.config.name : displayNetworkAddress({ ...endpoint, port: port ?? endpoint.port }));
    let stream: ClientHttp2Stream;
    try {
      stream = session.request({
        ':method': 'POST',
        ':path': '/xds.service.orca.v3.OpenRcaService/StreamCoreMetrics',
        ':scheme': scheme,
        ':authority': authority,
        'content-type': 'application/grpc',
        'grpc-accept-encoding': 'identity',
        'grpc-encoding': 'identity',
        te: 'trailers',
      });
    } catch {
      this.retryOrcaOobEndpointSession(runtime, state, session);
      return;
    }
    state.stream = stream;
    stream.once('response', (headers) => {
      const status = headers[':status'];
      const contentType = headers['content-type'];
      const grpcStatus = headers['grpc-status'];
      if (grpcStatus !== undefined) {
        if (String(grpcStatus) === '12') this.terminateOrcaOobEndpointSession(runtime, state, session);
        else this.retryOrcaOobEndpointSession(runtime, state, session);
        return;
      }
      if (status !== 200 || typeof contentType !== 'string' || !contentType.startsWith('application/grpc')) {
        this.retryOrcaOobEndpointSession(runtime, state, session);
      }
    });
    stream.on('data', (chunk: Buffer | Uint8Array) => {
      this.receiveOrcaOobData(runtime, state, session, Buffer.from(chunk));
    });
    stream.once('trailers', (trailers) => {
      const grpcStatus = trailers['grpc-status'];
      if (grpcStatus !== undefined && String(grpcStatus) === '12') {
        this.terminateOrcaOobEndpointSession(runtime, state, session);
      } else {
        this.retryOrcaOobEndpointSession(runtime, state, session);
      }
    });
    stream.once('aborted', () => this.retryOrcaOobEndpointSession(runtime, state, session));
    stream.once('error', () => this.retryOrcaOobEndpointSession(runtime, state, session));
    stream.once('close', () => this.retryOrcaOobEndpointSession(runtime, state, session));
    stream.end(encodeOrcaLoadReportRequest(policy.oobReportingPeriodMs));
    this.resetOrcaOobInactivityTimer(runtime, state, policy.oobReportingPeriodMs);
  }

  private receiveOrcaOobData(
    runtime: ClusterRuntime,
    state: OrcaOobEndpointSession,
    session: ClientHttp2Session,
    chunk: Buffer,
  ): void {
    if (state.session !== session || state.stopped) return;
    state.receiveBuffer = state.receiveBuffer.length === 0
      ? chunk
      : Buffer.concat([state.receiveBuffer, chunk]);
    while (state.receiveBuffer.length >= 5) {
      const compressed = state.receiveBuffer[0] !== 0;
      const messageLength = state.receiveBuffer.readUInt32BE(1);
      if (compressed || messageLength > 64 * 1024) {
        this.retryOrcaOobEndpointSession(runtime, state, session);
        return;
      }
      const frameLength = 5 + messageLength;
      if (state.receiveBuffer.length < frameLength) return;
      const message = state.receiveBuffer.subarray(5, frameLength);
      state.receiveBuffer = state.receiveBuffer.subarray(frameLength);
      if (messageLength === 0) continue;
      let report: ReturnType<typeof decodeOrcaLoadReport>;
      try {
        report = decodeOrcaLoadReport(message);
      } catch {
        this.retryOrcaOobEndpointSession(runtime, state, session);
        return;
      }
      this.incrementCounter(`cluster.${runtime.config.name}.lb_orca_oob.reports_received`);
      if (!this.recordOrcaLoadReportValue(runtime, state.endpointIndex, report)) {
        this.incrementCounter(`cluster.${runtime.config.name}.lb_orca_oob.report_errors`);
      }
      state.retryAttempt = 0;
      const policy = orcaOobReportingPolicy(runtime.config.lbPolicyConfig);
      if (policy !== undefined) this.resetOrcaOobInactivityTimer(runtime, state, policy.oobReportingPeriodMs);
      if (state.reconnectAfterReport) {
        this.retryOrcaOobEndpointSession(runtime, state, session);
        return;
      }
    }
  }

  private resetOrcaOobInactivityTimer(
    runtime: ClusterRuntime,
    state: OrcaOobEndpointSession,
    reportingPeriodMs: number,
  ): void {
    if (state.inactivityTimer !== undefined) clearTimeout(state.inactivityTimer);
    const timeoutMs = Math.min(2_147_483_647, reportingPeriodMs * 3);
    state.inactivityTimer = setTimeout(() => {
      const session = state.session;
      if (session !== undefined) this.retryOrcaOobEndpointSession(runtime, state, session);
    }, timeoutMs);
    state.inactivityTimer.unref();
  }

  private retryOrcaOobEndpointSession(
    runtime: ClusterRuntime,
    state: OrcaOobEndpointSession,
    expectedSession?: ClientHttp2Session,
  ): void {
    if (state.stopped || runtime.orcaOobSessions.get(state.endpointKey) !== state
      || (expectedSession !== undefined && state.session !== expectedSession)
      || (expectedSession === undefined && state.session !== undefined)) return;
    this.incrementCounter(`cluster.${runtime.config.name}.lb_orca_oob.stream_failures`);
    if (expectedSession !== undefined) {
      this.closeOrcaOobAttempt(state);
    }
    if (state.retryTimer !== undefined) clearTimeout(state.retryTimer);
    const baseDelay = Math.min(30_000, 1_000 * 2 ** Math.min(state.retryAttempt, 5));
    state.retryAttempt = Math.min(state.retryAttempt + 1, 5);
    const delay = Math.floor(baseDelay * (0.5 + Math.random() * 0.5));
    state.retryTimer = setTimeout(() => {
      state.retryTimer = undefined;
      this.startOrcaOobEndpointSession(runtime, state);
    }, delay);
    state.retryTimer.unref();
  }

  private terminateOrcaOobEndpointSession(
    runtime: ClusterRuntime,
    state: OrcaOobEndpointSession,
    session: ClientHttp2Session,
  ): void {
    if (state.stopped || state.session !== session) return;
    this.incrementCounter(`cluster.${runtime.config.name}.lb_orca_oob.stream_terminated`);
    this.disposeOrcaOobEndpointSession(state);
    if (runtime.orcaOobSessions.get(state.endpointKey) === state) runtime.orcaOobSessions.delete(state.endpointKey);
  }

  private clientSideWeightedEndpointWeights(
    priority: ClusterPriorityCandidate,
    policy: NonNullable<ClusterLoadBalancingPolicy['clientSideWeightedRoundRobin']>,
  ): Map<number, number> {
    const { runtime } = priority;
    const now = performance.now();
    const cacheKey = JSON.stringify([priority.priority, priority.endpointIndices]);
    const cached = runtime.orcaPriorityWeightCaches.get(cacheKey);
    if (cached !== undefined && now - cached.updatedAt < policy.weightUpdatePeriodMs) return cached.weights;

    const validWeights = new Map<number, number>();
    const medianWeights: number[] = [];
    for (const endpointIndex of priority.endpointIndices) {
      const endpointKey = runtime.outlierEndpointKeys[endpointIndex];
      if (endpointKey === undefined) continue;
      let sample = runtime.orcaEndpointWeights.get(endpointKey);
      if (sample?.weightLastReportAt !== undefined
        && now - sample.weightLastReportAt > policy.weightExpirationPeriodMs) {
        sample = { ...sample, weight: undefined, weightFirstReportAt: undefined, weightLastReportAt: undefined };
        if (sample.utilizationLastReportAt === undefined) runtime.orcaEndpointWeights.delete(endpointKey);
        else runtime.orcaEndpointWeights.set(endpointKey, sample);
      }
      if (sample?.weight === undefined || sample.weightFirstReportAt === undefined
        || sample.weightLastReportAt === undefined
        || now - sample.weightFirstReportAt < policy.blackoutPeriodMs) continue;
      validWeights.set(endpointIndex, sample.weight);
      medianWeights.push(sample.weight);
    }

    let defaultWeight = 1;
    if (medianWeights.length > 0) {
      medianWeights.sort((left, right) => left - right);
      const middle = Math.floor(medianWeights.length / 2);
      defaultWeight = medianWeights.length % 2 === 1
        ? medianWeights[middle]!
        : Math.floor((medianWeights[middle - 1]! + medianWeights[middle]!) / 2);
    }
    const weights = new Map(priority.endpointIndices.map((endpointIndex) => [
      endpointIndex,
      validWeights.get(endpointIndex) ?? defaultWeight,
    ]));
    runtime.orcaPriorityWeightCaches.set(cacheKey, { updatedAt: now, weights });
    if (runtime.orcaPriorityWeightCaches.size > 256) {
      const oldestEntry = [...runtime.orcaPriorityWeightCaches.entries()]
        .sort((left, right) => left[1].updatedAt - right[1].updatedAt)[0];
      if (oldestEntry !== undefined && oldestEntry[0] !== cacheKey) {
        runtime.orcaPriorityWeightCaches.delete(oldestEntry[0]);
      }
    }
    return weights;
  }

  private reportOutlierLocalOriginConnectSuccess(runtime: ClusterRuntime, endpointIndex: number): void {
    const hostKey = runtime.outlierEndpointKeys[endpointIndex];
    if (hostKey === undefined) return;
    runtime.outlierDetector?.recordLocalOriginConnectSuccess(hostKey);
  }

  private reportOutlierLocalOriginFailure(runtime: ClusterRuntime, endpointIndex: number, error: Error): void {
    const hostKey = runtime.outlierEndpointKeys[endpointIndex];
    if (hostKey === undefined) return;
    const statusCode = /timed?\s*out/i.test(error.message) ? 504 : 503;
    runtime.outlierDetector?.recordLocalOriginFailure(hostKey, statusCode);
  }

  private selectEndpointAtPriority(
    priority: ClusterPriorityCandidate,
    metric: 'request' | 'connection',
    availability: PriorityHostAvailability,
    hash?: bigint,
    subsetMetadata?: Record<string, unknown>,
    ignoreSubset = false,
    policyConfig?: ClusterLoadBalancingPolicy,
    requestContext?: RequestHashContext,
    overrideHostStates?: Map<OverrideHostLoadBalancingPolicy, OverrideHostRequestState>,
    skipPanicCheck = false,
  ): number | undefined {
    const { runtime } = priority;
    const { endpoints, healthyPanicThreshold, failTrafficOnPanic } = runtime.config;
    const policy = policyConfig ?? runtime.config.lbPolicyConfig;
    if (policy?.overrideHost !== undefined) {
      if (requestContext !== undefined && overrideHostStates !== undefined) {
        const overrideSelection = this.selectOverrideHostFromPolicy(
          runtime,
          policy,
          requestContext,
          overrideHostStates,
          priority.endpointIndices,
        );
        if (overrideSelection !== undefined) {
          this.updateSelectedUpstreamContext(
            runtime,
            overrideSelection.endpointIndex,
            requestContext,
            overrideSelection.policies,
          );
          return overrideSelection.endpointIndex;
        }
      }
      const fallbackEndpointIndex = this.selectEndpointAtPriority(
        priority,
        metric,
        availability,
        hash,
        subsetMetadata,
        ignoreSubset,
        policy.overrideHost.fallbackPolicy,
        requestContext,
        overrideHostStates,
        skipPanicCheck,
      );
      if (fallbackEndpointIndex !== undefined) {
        this.updateSelectedUpstreamContext(runtime, fallbackEndpointIndex, requestContext, [policy.overrideHost]);
      }
      return fallbackEndpointIndex;
    }
    if (policy?.randomSubsetting !== undefined) {
      const endpointIndices = this.selectRandomSubsettingEndpoints(
        runtime,
        priority.endpointIndices,
        policy.randomSubsetting.subsetSize,
      );
      if (endpointIndices.length === 0) return undefined;
      const healthyCount = endpointIndices.filter((index) => {
        const health = this.endpointHealthStatus(runtime, index);
        return health === 'UNKNOWN' || health === 'HEALTHY';
      }).length;
      const degradedCount = endpointIndices.filter((index) => this.endpointHealthStatus(runtime, index) === 'DEGRADED').length;
      const subsetPriority: ClusterPriorityCandidate = {
        ...priority,
        endpointIndices,
        healthyCount,
        degradedCount,
        healthyAvailability: Math.min(100, Math.floor(140 * healthyCount / endpointIndices.length)),
        degradedAvailability: Math.min(100, Math.floor(140 * degradedCount / endpointIndices.length)),
      };
      const subsetAvailability: PriorityHostAvailability = healthyCount > 0
        ? 'HEALTHY'
        : degradedCount > 0 ? 'DEGRADED' : 'ALL';
      return this.selectEndpointAtPriority(
        subsetPriority,
        metric,
        subsetAvailability,
        hash,
        subsetMetadata,
        ignoreSubset,
        policy.randomSubsetting.childPolicy,
        requestContext,
        overrideHostStates,
        skipPanicCheck,
      );
    }
    const lbPolicy = policy?.lbPolicy ?? runtime.config.lbPolicy;
    const leastRequestSelectionMethod = policy?.selectionMethod ?? runtime.config.leastRequestSelectionMethod;
    const leastRequestChoiceCount = policy?.choiceCount ?? runtime.config.leastRequestChoiceCount;
    const slowStart = policy?.slowStart ?? runtime.config.slowStart;
    const localityWeighted = policy?.localityWeighted ?? runtime.config.localityWeighted;
    const zoneAware = policy?.zoneAware ?? runtime.config.zoneAware;
    const allEndpointIndices = priority.endpointIndices.filter((index) =>
      !runtime.drainingEndpointIndexes.has(index) && this.endpointHealthStatus(runtime, index) !== 'DRAINING');
    if (allEndpointIndices.length === 0) return undefined;
    const runtimePriorities = this.clusterPriorities(runtime, subsetMetadata, ignoreSubset);
    const normalizedAvailability = Math.min(100, runtimePriorities.reduce(
      (total, candidate) => total + candidate.healthyAvailability + candidate.degradedAvailability,
      0,
    ));
    const inPanic = !skipPanicCheck && normalizedAvailability < 100
      && 100 * (priority.healthyCount + priority.degradedCount) / priority.endpointIndices.length
        < healthyPanicThreshold;
    if (inPanic && failTrafficOnPanic) return undefined;

    let candidateIndices = allEndpointIndices;
    if (!inPanic && availability === 'HEALTHY') {
      candidateIndices = allEndpointIndices.filter((index) =>
        this.endpointHealthStatus(runtime, index) === 'UNKNOWN' || this.endpointHealthStatus(runtime, index) === 'HEALTHY');
    } else if (!inPanic && availability === 'DEGRADED') {
      candidateIndices = allEndpointIndices.filter((index) => this.endpointHealthStatus(runtime, index) === 'DEGRADED');
    }
    if (candidateIndices.length === 0) return undefined;
    if (policy?.loadAwareLocality !== undefined) {
      const selectedLocalityEndpointIndices = this.selectLoadAwareLocalityEndpoints(
        priority,
        candidateIndices,
        policy.loadAwareLocality,
        availability,
      );
      if (selectedLocalityEndpointIndices === undefined || selectedLocalityEndpointIndices.length === 0) return undefined;
      const localizedPriority: ClusterPriorityCandidate = {
        ...priority,
        endpointIndices: selectedLocalityEndpointIndices,
        healthyCount: selectedLocalityEndpointIndices.filter((index) => {
          const health = this.endpointHealthStatus(runtime, index);
          return health === 'UNKNOWN' || health === 'HEALTHY';
        }).length,
        degradedCount: selectedLocalityEndpointIndices.filter((index) =>
          this.endpointHealthStatus(runtime, index) === 'DEGRADED').length,
        healthyAvailability: 0,
        degradedAvailability: 0,
      };
      localizedPriority.healthyAvailability = Math.min(
        100,
        Math.floor(140 * localizedPriority.healthyCount / localizedPriority.endpointIndices.length),
      );
      localizedPriority.degradedAvailability = Math.min(
        100,
        Math.floor(140 * localizedPriority.degradedCount / localizedPriority.endpointIndices.length),
      );
      return this.selectEndpointAtPriority(
        localizedPriority,
        metric,
        availability,
        hash,
        subsetMetadata,
        ignoreSubset,
        policy.loadAwareLocality.endpointPickingPolicy,
        requestContext,
        overrideHostStates,
        true,
      );
    }
    if (!inPanic && availability !== 'ALL' && localityWeighted) {
      candidateIndices = this.selectLocalityEndpoints(priority, availability) ?? candidateIndices;
    }
    if (!inPanic && availability !== 'ALL' && zoneAware !== undefined) {
      candidateIndices = this.selectZoneAwareEndpoints(priority, candidateIndices) ?? candidateIndices;
      if (candidateIndices.length === 0) return undefined;
    }
    if (lbPolicy === 'PICK_FIRST') {
      if (policy?.pickFirst?.shuffleAddressList !== true) return candidateIndices[0];
      const eligibleEndpoints = new Set(candidateIndices);
      return this.selectPickFirstEndpointOrder(runtime, priority)
        .find((endpointIndex) => eligibleEndpoints.has(endpointIndex));
    }
    if (lbPolicy === 'RING_HASH' || lbPolicy === 'MAGLEV') {
      const consistentHashing = policy?.consistentHashing ?? runtime.config.consistentHashing;
      const ringHash = policy?.ringHash ?? runtime.config.ringHash;
      const maglev = policy?.maglev ?? runtime.config.maglev;
      const useHostname = consistentHashing?.useHostnameForHashing ?? false;
      const hosts = candidateIndices.map((endpointIndex) => {
        const endpoint = endpoints[endpointIndex];
        const key = endpoint.hashKey
          ?? (useHostname && endpoint.hostname !== undefined && endpoint.hostname !== ''
            ? endpoint.hostname
            : displayNetworkAddress(endpoint));
        return { endpointIndex, key, weight: endpoint.weight };
      });
      const tableOptions = lbPolicy === 'RING_HASH'
        ? {
          kind: lbPolicy,
          minimumRingSize: ringHash?.minimumRingSize ?? 1_024,
          maximumRingSize: ringHash?.maximumRingSize ?? 8_388_608,
          hashFunction: ringHash?.hashFunction ?? 'XX_HASH',
        }
        : { kind: lbPolicy, tableSize: maglev?.tableSize ?? 65_537 };
      const signature = JSON.stringify([tableOptions, hosts]);
      let table = runtime.consistentHashTables.get(signature);
      if (table === undefined) {
        table = lbPolicy === 'RING_HASH'
          ? createRingHashTable(
            hosts,
            ringHash?.minimumRingSize ?? 1_024,
            ringHash?.maximumRingSize ?? 8_388_608,
            ringHash?.hashFunction ?? 'XX_HASH',
          )
          : createMaglevTable(hosts, maglev?.tableSize ?? 65_537);
        runtime.consistentHashTables.set(signature, table);
      }
      const selectionHash = hash ?? randomHash64();
      const selectedEndpoint = selectConsistentHashEndpoint(table, selectionHash);
      const hashBalanceFactor = consistentHashing?.hashBalanceFactor;
      return selectedEndpoint === undefined || hashBalanceFactor === undefined
        ? selectedEndpoint
        : this.selectBoundedHashEndpoint(
          runtime,
          metric,
          candidateIndices,
          selectedEndpoint,
          selectionHash,
          hashBalanceFactor,
        );
    }
    if (lbPolicy === 'RANDOM') {
      return candidateIndices[Math.floor(Math.random() * candidateIndices.length)];
    }
    if (lbPolicy === 'LEAST_REQUEST') {
      const active = metric === 'request' ? runtime.activeRequests : runtime.activeConnections;
      if ((slowStart?.windowMs ?? 0) > 0
        || candidateIndices.some((index) => endpoints[index].weight !== endpoints[candidateIndices[0]].weight)) {
        return this.selectWeightedLeastRequestEndpoint(runtime, metric, active, candidateIndices);
      }
      let selected = -1;
      if (leastRequestSelectionMethod === 'FULL_SCAN') {
        let tiedForLeast = 0;
        for (const index of candidateIndices) {
          if (selected === -1 || active[index] < active[selected]) {
            selected = index;
            tiedForLeast = 1;
          } else if (active[index] === active[selected]) {
            tiedForLeast += 1;
            if (Math.floor(Math.random() * tiedForLeast) === 0) selected = index;
          }
        }
        return selected;
      }
      for (let choice = 0; choice < leastRequestChoiceCount; choice += 1) {
        const sampled = candidateIndices[Math.floor(Math.random() * candidateIndices.length)];
        if (selected === -1 || active[sampled] < active[selected]) selected = sampled;
      }
      return selected;
    }
    let selected = candidateIndices[0];
    let selectionWeight = 0;
    const orcaWeights = policy?.clientSideWeightedRoundRobin === undefined
      ? undefined
      : this.clientSideWeightedEndpointWeights(priority, policy.clientSideWeightedRoundRobin);
    for (const index of candidateIndices) {
      const weight = this.slowStartAdjustedEndpointWeight(
        runtime,
        index,
        slowStart,
        orcaWeights?.get(index),
      );
      if (weight === 0) continue;
      runtime.currentWeights[index] += weight;
      selectionWeight += weight;
      if (runtime.currentWeights[index] > runtime.currentWeights[selected]) selected = index;
    }
    runtime.currentWeights[selected] -= selectionWeight;
    return selected;
  }

  private selectLoadAwareLocalityEndpoints(
    priority: ClusterPriorityCandidate,
    eligibleEndpointIndices: number[],
    policy: NonNullable<ClusterLoadBalancingPolicy['loadAwareLocality']>,
    availability: PriorityHostAvailability,
  ): number[] | undefined {
    const { runtime } = priority;
    const endpoints = runtime.config.endpoints;
    const groups = new Map<string, {
      key: string;
      endpointIndices: number[];
      utilizationSamples: Array<{ utilization: number; lastReportAt: number }>;
    }>();
    for (const endpointIndex of eligibleEndpointIndices) {
      const endpoint = endpoints[endpointIndex];
      if (endpoint === undefined) continue;
      const key = localityIdentityKey(endpoint.locality);
      const group = groups.get(key) ?? { key, endpointIndices: [], utilizationSamples: [] };
      group.endpointIndices.push(endpointIndex);
      const endpointKey = runtime.outlierEndpointKeys[endpointIndex];
      const sample = endpointKey === undefined ? undefined : runtime.orcaEndpointWeights.get(endpointKey);
      if (sample?.utilization !== undefined && sample.utilizationLastReportAt !== undefined) {
        group.utilizationSamples.push({
          utilization: sample.utilization,
          lastReportAt: sample.utilizationLastReportAt,
        });
      }
      groups.set(key, group);
    }
    if (groups.size === 0) return undefined;

    const groupValues = [...groups.values()];
    const localLocalityKey = this.config.nodeLocality === undefined
      ? undefined
      : localityIdentityKey(this.config.nodeLocality);
    const signature = JSON.stringify([
      localLocalityKey,
      groupValues.map((group) => [
        group.key,
        group.endpointIndices.map((endpointIndex) => runtime.outlierEndpointKeys[endpointIndex] ?? endpointIndex),
      ]),
    ]);
    const stateKey = `${priority.priority}:${availability}`;
    const previous = runtime.loadAwareLocalityStates.get(stateKey);
    const state = computeLoadAwareLocalityWeights(
      groupValues.map((group) => ({
        key: group.key,
        hostCount: group.endpointIndices.length,
        utilizationSamples: group.utilizationSamples,
      })),
      localLocalityKey,
      policy,
      performance.now(),
      signature,
      previous,
    );
    if (state !== previous) {
      runtime.loadAwareLocalityStates.set(stateKey, state);
      this.incrementCounter(`cluster.${runtime.config.name}.load_aware_locality.recompute_total`);
      if (state.allOverloaded) this.incrementCounter(`cluster.${runtime.config.name}.load_aware_locality.all_overloaded_total`);
      if (state.localPreferred) this.incrementCounter(`cluster.${runtime.config.name}.load_aware_locality.local_preferred_total`);
      if (state.probeActive) this.incrementCounter(`cluster.${runtime.config.name}.load_aware_locality.probe_active_total`);
      if (state.spillActive) this.incrementCounter(`cluster.${runtime.config.name}.load_aware_locality.spill_active_total`);
      if (availability === 'ALL' && state.staleLocalityCount > 0) {
        this.incrementCounter(`cluster.${runtime.config.name}.load_aware_locality.stale_locality_total`, state.staleLocalityCount);
      }
      if (runtime.loadAwareLocalityStates.size > 256) {
        const oldestEntry = [...runtime.loadAwareLocalityStates.entries()]
          .sort((left, right) => left[1].updatedAt - right[1].updatedAt)[0];
        if (oldestEntry !== undefined && oldestEntry[0] !== stateKey) {
          runtime.loadAwareLocalityStates.delete(oldestEntry[0]);
        }
      }
    }

    const weightedGroups = groupValues.flatMap((group, index) => {
      const weight = state.localityWeights.get(group.key) ?? 0;
      return weight > 0 ? [{ index, weight }] : [];
    });
    if (weightedGroups.length === 0) return undefined;
    const schedulerKey = `load-aware:${stateKey}`;
    const schedulerSignature = JSON.stringify(weightedGroups.map((group) => [
      group.index,
      group.weight,
      groupValues[group.index]?.endpointIndices,
    ]));
    let cached = runtime.localitySchedulers.get(schedulerKey);
    if (cached === undefined || cached.signature !== schedulerSignature) {
      cached = {
        signature: schedulerSignature,
        scheduler: createWeightedEdfScheduler(weightedGroups, runtime.leastRequestSchedulerSeed, groupValues.length),
      };
      runtime.localitySchedulers.set(schedulerKey, cached);
    }
    const selected = popEdfEntry(cached.scheduler);
    if (selected === undefined) return undefined;
    cached.scheduler.currentTime = Math.max(cached.scheduler.currentTime, selected.deadline);
    const selectedWeight = weightedGroups.find((group) => group.index === selected.endpointIndex)?.weight;
    if (selectedWeight === undefined) return undefined;
    pushEdfEntry(cached.scheduler, {
      deadline: cached.scheduler.currentTime + 1 / selectedWeight,
      order: cached.scheduler.nextOrder,
      endpointIndex: selected.endpointIndex,
    });
    cached.scheduler.nextOrder += 1;
    return groupValues[selected.endpointIndex]?.endpointIndices;
  }

  private selectBoundedHashEndpoint(
    runtime: ClusterRuntime,
    metric: 'request' | 'connection',
    candidateIndices: number[],
    selectedEndpoint: number,
    hash: bigint,
    hashBalanceFactor: number,
  ): number {
    const active = metric === 'request' ? runtime.activeRequests : runtime.activeConnections;
    const totalActive = active.reduce((total, value) => total + value, 0);
    const totalSlots = Math.ceil((totalActive + 1) * hashBalanceFactor / 100);
    const totalWeight = candidateIndices.reduce((total, index) => total + runtime.config.endpoints[index].weight, 0);
    const overloadFactor = (endpointIndex: number): number => {
      const weight = runtime.config.endpoints[endpointIndex].weight / totalWeight;
      const slots = Math.max(Math.ceil(totalSlots * weight), 1);
      return active[endpointIndex] / slots;
    };
    let leastOverloadedEndpoint = selectedEndpoint;
    let leastOverloadFactor = overloadFactor(selectedEndpoint);
    if (leastOverloadFactor <= 1) return selectedEndpoint;

    const random = new Mt19937(hash);
    const shuffled = [...candidateIndices];
    for (let index = 0; index < shuffled.length; index += 1) {
      const swapIndex = index + mtUniformInt(random, shuffled.length - index);
      [shuffled[index], shuffled[swapIndex]] = [shuffled[swapIndex], shuffled[index]];
      const alternative = shuffled[index];
      if (alternative === selectedEndpoint) continue;
      const alternativeOverloadFactor = overloadFactor(alternative);
      if (alternativeOverloadFactor <= 1) return alternative;
      if (alternativeOverloadFactor < leastOverloadFactor) {
        leastOverloadedEndpoint = alternative;
        leastOverloadFactor = alternativeOverloadFactor;
      }
    }
    return leastOverloadedEndpoint;
  }

  private selectLocalityEndpoints(
    priority: ClusterPriorityCandidate,
    availability: Exclude<PriorityHostAvailability, 'ALL'>,
  ): number[] | undefined {
    const { runtime } = priority;
    const endpoints = runtime.config.endpoints;
    const localityKeyForEndpoint = (endpointIndex: number): string => {
      const locality = endpoints[endpointIndex]?.locality;
      return locality === undefined
        ? 'missing-locality'
        : `locality:${JSON.stringify([locality.region ?? '', locality.zone ?? '', locality.subZone ?? ''])}`;
    };
    const originalLocalityCounts = new Map<string, number>();
    if (runtime.config.subset?.scaleLocalityWeight === true) {
      endpoints.forEach((endpoint, index) => {
        if ((endpoint.priority ?? 0) !== priority.priority) return;
        const localityKey = localityKeyForEndpoint(index);
        originalLocalityCounts.set(localityKey, (originalLocalityCounts.get(localityKey) ?? 0) + 1);
      });
    }
    const localities = new Map<string, {
      endpointIndices: number[];
      eligibleEndpointIndices: number[];
      localityWeight?: number;
    }>();
    for (const index of priority.endpointIndices) {
      const healthStatus = this.endpointHealthStatus(runtime, index);
      if (runtime.drainingEndpointIndexes.has(index) || healthStatus === 'DRAINING') continue;
      const endpoint = endpoints[index];
      const localityKey = localityKeyForEndpoint(index);
      const locality = localities.get(localityKey) ?? {
        endpointIndices: [],
        eligibleEndpointIndices: [],
      };
      locality.endpointIndices.push(index);
      if (endpoint.locality !== undefined && endpoint.localityWeight !== undefined) {
        locality.localityWeight = endpoint.localityWeight;
      }
      const isEligible = availability === 'HEALTHY'
        ? healthStatus === 'UNKNOWN' || healthStatus === 'HEALTHY'
        : healthStatus === 'DEGRADED';
      if (isEligible) locality.eligibleEndpointIndices.push(index);
      localities.set(localityKey, locality);
    }

    const localityGroups = [...localities.values()];
    for (const [localityKey, locality] of localities) {
      const originalCount = originalLocalityCounts.get(localityKey);
      if (locality.localityWeight !== undefined && originalCount !== undefined && originalCount > 0) {
        locality.localityWeight = Math.round(locality.localityWeight * locality.endpointIndices.length / originalCount);
      }
    }
    const weightedGroups = localityGroups.flatMap((locality, index) => {
      if (locality.localityWeight === undefined || locality.eligibleEndpointIndices.length === 0) return [];
      const availabilityRatio = Math.min(1, 1.4 * locality.eligibleEndpointIndices.length / locality.endpointIndices.length);
      const effectiveWeight = locality.localityWeight * availabilityRatio;
      return effectiveWeight > 0 ? [{ index, weight: effectiveWeight }] : [];
    });
    if (weightedGroups.length === 0) return undefined;

    const schedulerKey = `${priority.priority}:${availability}`;
    const signature = JSON.stringify(localityGroups.map((locality) => [
      locality.endpointIndices,
      locality.eligibleEndpointIndices,
      locality.localityWeight,
    ]));
    let cached = runtime.localitySchedulers.get(schedulerKey);
    if (cached === undefined || cached.signature !== signature) {
      cached = {
        signature,
        scheduler: createWeightedEdfScheduler(weightedGroups, runtime.leastRequestSchedulerSeed, localityGroups.length),
      };
      runtime.localitySchedulers.set(schedulerKey, cached);
    }
    const selectedLocality = popEdfEntry(cached.scheduler);
    if (selectedLocality === undefined) return undefined;
    cached.scheduler.currentTime = Math.max(cached.scheduler.currentTime, selectedLocality.deadline);
    const selectedWeight = weightedGroups.find((locality) => locality.index === selectedLocality.endpointIndex)?.weight;
    if (selectedWeight === undefined) return undefined;
    pushEdfEntry(cached.scheduler, {
      deadline: cached.scheduler.currentTime + 1 / selectedWeight,
      order: cached.scheduler.nextOrder,
      endpointIndex: selectedLocality.endpointIndex,
    });
    cached.scheduler.nextOrder += 1;
    return localityGroups[selectedLocality.endpointIndex]?.eligibleEndpointIndices;
  }

  private selectZoneAwareEndpoints(
    priority: ClusterPriorityCandidate,
    candidateIndices: number[],
  ): number[] | undefined {
    const { runtime } = priority;
    const zoneAware = runtime.config.zoneAware;
    const localClusterName = this.config.localClusterName;
    if (zoneAware === undefined || priority.priority !== 0 || localClusterName === undefined || this.serviceZone === undefined) {
      return undefined;
    }
    if (Math.random() * 100 >= zoneAware.routingEnabledPercent) return undefined;

    const localRuntime = this.clusters.get(localClusterName);
    if (localRuntime === undefined) return undefined;
    const isHealthy = (candidateRuntime: ClusterRuntime, index: number): boolean =>
      this.endpointHealthStatus(candidateRuntime, index) === 'UNKNOWN' || this.endpointHealthStatus(candidateRuntime, index) === 'HEALTHY';
    const isActive = (candidateRuntime: ClusterRuntime, index: number): boolean =>
      !candidateRuntime.drainingEndpointIndexes.has(index) && this.endpointHealthStatus(candidateRuntime, index) !== 'DRAINING';
    const localSourceEndpoints = localRuntime.config.endpoints
      .flatMap((endpoint, index) => (endpoint.priority ?? 0) === 0 && isActive(localRuntime, index) ? [{ endpoint, index }] : []);
    const localSourceHealthy = localSourceEndpoints.filter(({ index }) => isHealthy(localRuntime, index));
    const localSourceHealthPercent = localSourceEndpoints.length === 0
      ? 0
      : 100 * localSourceEndpoints.filter(({ index }) => isHealthy(localRuntime, index) || this.endpointHealthStatus(localRuntime, index) === 'DEGRADED').length
        / localSourceEndpoints.length;
    if (localSourceEndpoints.length === 0
      || localSourceHealthPercent < runtime.config.healthyPanicThreshold) {
      return zoneAware.failTrafficOnPanic ? [] : undefined;
    }
    const sourceLocalityZones = new Set(localSourceEndpoints.map(({ endpoint }) => endpoint.locality?.zone ?? ''));
    const sourceLocalityCounts = new Map<string, number>();
    const sourceLocalityWeights = new Map<string, number>();
    for (const { endpoint } of localSourceHealthy) {
      const zone = endpoint.locality?.zone ?? '';
      sourceLocalityCounts.set(zone, (sourceLocalityCounts.get(zone) ?? 0) + 1);
      sourceLocalityWeights.set(zone, (sourceLocalityWeights.get(zone) ?? 0) + endpoint.weight);
    }

    const targetHealthyByZone = new Map<string, number[]>();
    const targetLocalityZones = new Set<string>();
    for (const index of priority.endpointIndices) {
      const endpoint = runtime.config.endpoints[index];
      if (endpoint === undefined || runtime.drainingEndpointIndexes.has(index) || this.endpointHealthStatus(runtime, index) === 'DRAINING') continue;
      const zone = endpoint.locality?.zone ?? '';
      targetLocalityZones.add(zone);
      if (!isHealthy(runtime, index)) continue;
      const zoneEndpoints = targetHealthyByZone.get(zone) ?? [];
      zoneEndpoints.push(index);
      targetHealthyByZone.set(zone, zoneEndpoints);
    }
    const forceLocalZoneMinSize = zoneAware.forceLocalZoneMinSize
      ?? (zoneAware.forceLocalityDirectRouting ? 1 : undefined);
    if (!sourceLocalityZones.has(this.serviceZone)
      || (sourceLocalityZones.size < 2 && forceLocalZoneMinSize === undefined)
      || targetLocalityZones.size < 2
      || priority.healthyCount < zoneAware.minClusterSize) {
      return undefined;
    }

    const targetLocalityCounts = new Map<string, number>();
    const targetLocalityWeights = new Map<string, number>();
    for (const [zone, indices] of targetHealthyByZone) {
      targetLocalityCounts.set(zone, indices.length);
      targetLocalityWeights.set(
        zone,
        indices.reduce((total, index) => total + runtime.config.endpoints[index].weight, 0),
      );
    }
    const sourceWeights = zoneAware.localityBasis === 'HEALTHY_HOSTS_WEIGHT'
      ? sourceLocalityWeights
      : sourceLocalityCounts;
    const targetWeights = zoneAware.localityBasis === 'HEALTHY_HOSTS_WEIGHT'
      ? targetLocalityWeights
      : targetLocalityCounts;
    const totalSourceWeight = [...sourceWeights.values()].reduce((total, weight) => total + weight, 0);
    const totalTargetWeight = [...targetWeights.values()].reduce((total, weight) => total + weight, 0);
    if (totalTargetWeight === 0) {
      const eligibleZones = [...new Set(candidateIndices.map((index) =>
        runtime.config.endpoints[index].locality?.zone ?? ''))];
      const selectedZone = eligibleZones[Math.floor(Math.random() * eligibleZones.length)];
      return selectedZone === undefined
        ? undefined
        : candidateIndices.filter((index) => (runtime.config.endpoints[index].locality?.zone ?? '') === selectedZone);
    }
    const sourceLocalWeight = sourceWeights.get(this.serviceZone) ?? 0;
    const targetLocalWeight = targetWeights.get(this.serviceZone) ?? 0;
    const sourceLocalPercent = totalSourceWeight === 0 ? 0 : Math.floor(10_000 * sourceLocalWeight / totalSourceWeight);
    const targetLocalPercent = Math.floor(10_000 * targetLocalWeight / totalTargetWeight);
    const localTargetEndpoints = targetHealthyByZone.get(this.serviceZone) ?? [];
    const forceLocalZone = forceLocalZoneMinSize !== undefined && localTargetEndpoints.length >= forceLocalZoneMinSize;
    if (localTargetEndpoints.length > 0
      && ((targetLocalPercent > 0 && targetLocalPercent >= sourceLocalPercent) || forceLocalZone)) {
      return candidateIndices.filter((index) =>
        (runtime.config.endpoints[index].locality?.zone ?? '') === this.serviceZone);
    }

    const localPercentToRoute = localTargetEndpoints.length > 0 && sourceLocalPercent > 0
      ? Math.floor(targetLocalPercent * 10_000 / sourceLocalPercent)
      : 0;
    if (Math.floor(Math.random() * 10_000) < localPercentToRoute) {
      const localCandidates = candidateIndices.filter((index) =>
        (runtime.config.endpoints[index].locality?.zone ?? '') === this.serviceZone);
      return localCandidates.length === 0 ? undefined : localCandidates;
    }

    const residualZones: Array<{ zone: string; cumulativeCapacity: number }> = [];
    let residualCapacity = 0;
    for (const zone of targetLocalityZones) {
      if (zone === this.serviceZone) continue;
      const localWeight = sourceWeights.get(zone) ?? 0;
      const upstreamWeight = targetWeights.get(zone) ?? 0;
      const localPercent = totalSourceWeight === 0 ? 0 : Math.floor(10_000 * localWeight / totalSourceWeight);
      const upstreamPercent = Math.floor(10_000 * upstreamWeight / totalTargetWeight);
      if (upstreamPercent > localPercent) residualCapacity += upstreamPercent - localPercent;
      residualZones.push({ zone, cumulativeCapacity: residualCapacity });
    }
    let selectedZone: string | undefined;
    if (residualCapacity === 0) {
      const zones = [...targetHealthyByZone.keys()];
      selectedZone = zones[Math.floor(Math.random() * zones.length)];
    } else {
      const threshold = Math.floor(Math.random() * residualCapacity);
      selectedZone = residualZones.find((zone) => threshold < zone.cumulativeCapacity)?.zone;
    }
    if (selectedZone === undefined) return undefined;
    const selectedCandidates = candidateIndices.filter((index) =>
      (runtime.config.endpoints[index].locality?.zone ?? '') === selectedZone);
    return selectedCandidates.length === 0 ? undefined : selectedCandidates;
  }

  private selectWeightedLeastRequestEndpoint(
    runtime: ClusterRuntime,
    metric: EndpointSelectionMetric,
    active: number[],
    candidateIndices: number[],
  ): number {
    const activeEndpointIndices = runtime.config.endpoints
      .map((_endpoint, index) => index)
      .filter((index) => !runtime.drainingEndpointIndexes.has(index));
    const allEndpointsSelected = candidateIndices.length === activeEndpointIndices.length
      && candidateIndices.every((index, position) => index === activeEndpointIndices[position]);
    const schedulerKey = allEndpointsSelected ? metric : `${metric}:${candidateIndices.join(',')}`;
    let scheduler = runtime.weightedLeastRequestSchedulers.get(schedulerKey);
    if (scheduler === undefined) {
      scheduler = createWeightedEdfScheduler(
        candidateIndices.map((index) => ({
          index,
          weight: this.leastRequestEffectiveWeight(runtime, active, index),
        })),
        runtime.leastRequestSchedulerSeed,
        runtime.config.endpoints.length,
      );
      runtime.weightedLeastRequestSchedulers.set(schedulerKey, scheduler);
    }
    const selected = popEdfEntry(scheduler);
    if (selected === undefined) return candidateIndices[0];
    scheduler.currentTime = Math.max(scheduler.currentTime, selected.deadline);
    const effectiveWeight = this.leastRequestEffectiveWeight(runtime, active, selected.endpointIndex);
    const interval = Number.isFinite(effectiveWeight) && effectiveWeight > 0
      ? 1 / effectiveWeight
      : Number.MAX_SAFE_INTEGER;
    pushEdfEntry(scheduler, {
      deadline: scheduler.currentTime + interval,
      order: scheduler.nextOrder,
      endpointIndex: selected.endpointIndex,
    });
    scheduler.nextOrder += 1;
    return selected.endpointIndex;
  }

  private leastRequestEffectiveWeight(runtime: ClusterRuntime, active: number[], endpointIndex: number): number {
    const activeRequestCount = active[endpointIndex];
    const denominator = Math.pow(activeRequestCount + 1, runtime.config.leastRequestActiveRequestBias ?? 1);
    const effectiveWeight = this.slowStartAdjustedEndpointWeight(runtime, endpointIndex) / denominator;
    return Number.isFinite(effectiveWeight) && effectiveWeight > 0 ? effectiveWeight : 0;
  }

  private slowStartAdjustedEndpointWeight(
    runtime: ClusterRuntime,
    endpointIndex: number,
    slowStart = runtime.config.slowStart,
    configuredWeight?: number,
  ): number {
    const endpoint = runtime.config.endpoints[endpointIndex];
    if (endpoint === undefined) return 0;
    const baseWeight = configuredWeight ?? endpoint.weight;
    if (slowStart === undefined || slowStart.windowMs <= 0
      || !endpointIsHealthyForSlowStart(this.endpointHealthStatus(runtime, endpointIndex))) {
      return baseWeight;
    }
    const endpointKey = runtime.outlierEndpointKeys[endpointIndex];
    const startedAt = endpointKey === undefined
      ? undefined
      : runtime.endpointSlowStartStartedAtByKey.get(endpointKey);
    if (startedAt === undefined) return baseWeight;
    const elapsedMs = Math.max(1, performance.now() - startedAt);
    if (elapsedMs >= slowStart.windowMs) return baseWeight;
    const timeFactor = elapsedMs / slowStart.windowMs;
    const aggression = slowStart.aggression > 0 ? slowStart.aggression : 1;
    const rampFactor = Math.max(slowStart.minWeightPercent / 100, Math.pow(timeFactor, 1 / aggression));
    return baseWeight * rampFactor;
  }

  private destroyAgents(): void {
    for (const runtime of this.clusters.values()) {
      this.destroyRuntime(runtime);
      runtime.http1Agents = {
        DEFAULT: this.createRuntimeHttp1Agent(runtime, 'DEFAULT'),
        HIGH: this.createRuntimeHttp1Agent(runtime, 'HIGH'),
      };
      if (runtime.config.upstreamProtocol === 'HTTP1' && runtime.tlsOptions !== undefined) {
        runtime.httpsAgents = {
          DEFAULT: this.createRuntimeHttp1Agent(runtime, 'DEFAULT', runtime.tlsOptions) as HttpsAgent,
          HIGH: this.createRuntimeHttp1Agent(runtime, 'HIGH', runtime.tlsOptions) as HttpsAgent,
        };
      }
    }
    for (const runtime of this.retiredClusters) this.destroyRuntime(runtime);
    this.retiredClusters.clear();
  }
}
