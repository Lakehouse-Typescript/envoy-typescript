import type { IncomingHttpHeaders } from 'node:http';
import type {
  HttpListener, HttpRoute, HttpRouteTracingConfig, HttpTracingConfig, RuntimeLayerConfig,
} from '../config.js';
import { runtimeFractionPerMillion } from '../runtime.js';
import {
  b3TraceHeaders, createHttpTraceContext, datadogTraceHeaders, datadogTraceState,
  parseB3TraceContext, parseDatadogTraceContext, parseTraceParent, parseTraceState,
  traceParentHeader, traceSamplingValue, type HttpTraceContext,
} from '../tracing.js';
import {
  createXRayTraceId, parseXRayTraceContext, XRaySamplingStrategy, xRayTraceHeader,
} from '../xray.js';
import { firstHeaderValue } from './http-timeouts.js';

export function createRequestTraceContext(
  listener: HttpListener,
  headers: IncomingHttpHeaders,
  runtimeLayers: RuntimeLayerConfig[] | undefined,
  requestMethod: string,
  requestPath: string,
  xraySampler: XRaySamplingStrategy | undefined,
): HttpTraceContext | undefined {
  const tracing = listener.tracing;
  const provider = tracing?.provider;
  if (tracing === undefined || provider === undefined
    || (provider.serviceCluster === undefined && provider.kind !== 'xray')) return undefined;
  if (provider.kind === 'xray') {
    const incoming = parseXRayTraceContext(headers);
    const authority = firstHeaderValue(headers, ':authority') ?? firstHeaderValue(headers, 'host') ?? '';
    let host = authority;
    try {
      if (authority !== '') host = new URL(`http://${authority}`).hostname;
    } catch {
      host = authority;
    }
    let urlPath = requestPath.split('?', 1)[0] || '/';
    try {
      urlPath = new URL(requestPath, 'http://envoy.invalid').pathname;
    } catch {
      urlPath = urlPath || '/';
    }
    const sampled = incoming?.sampled
      ?? xraySampler?.shouldSample(host, requestMethod, urlPath)
      ?? false;
    const context = createHttpTraceContext(undefined, undefined, sampled);
    context.traceId = incoming?.traceId ?? createXRayTraceId(Number(context.startTimeUnixNano / 1_000_000n));
    if (incoming?.parentSpanId !== undefined) context.parentSpanId = incoming.parentSpanId;
    context.traceDecisionLocked = true;
    applyRequestTraceContext(headers, tracing, context);
    return context;
  }
  const zipkin = provider.kind === 'zipkin' ? provider : undefined;
  const datadogHeadersContext = provider.kind === 'datadog' ? parseDatadogTraceContext(headers) : undefined;
  const b3Context = zipkin === undefined ? undefined : parseB3TraceContext(headers);
  const hasB3SpanContext = b3Context?.traceId !== undefined && b3Context.spanId !== undefined;
  const hasDatadogHeaderSpanContext = datadogHeadersContext?.traceId !== undefined && datadogHeadersContext.parentSpanId !== undefined;
  const useW3cPropagation = zipkin === undefined || zipkin.traceContextOption === 'USE_B3_WITH_W3C_PROPAGATION';
  const traceParent = hasB3SpanContext || hasDatadogHeaderSpanContext || !useW3cPropagation ? undefined : headers.traceparent;
  const parentTraceParent = Array.isArray(traceParent)
    ? traceParent.length === 1 ? traceParent[0] : undefined
    : traceParent;
  const parent = parseTraceParent(parentTraceParent);
  const rawTraceState = useW3cPropagation ? headers.tracestate : undefined;
  const traceStateValue = Array.isArray(rawTraceState) ? rawTraceState.join(',') : rawTraceState;
  const traceState = provider.kind === 'datadog'
    ? parseTraceState(traceStateValue)
    : parent === undefined ? undefined : parseTraceState(traceStateValue);
  const datadog = provider.kind === 'datadog' ? parseDatadogTraceContext(headers, traceState) : undefined;
  const hasDatadogSpanContext = datadog?.traceId !== undefined && datadog.parentSpanId !== undefined;
  const internalRequest = firstHeaderValue(headers, 'x-envoy-internal') === 'true';
  const forceTrace = internalRequest && headers['x-envoy-force-trace'] !== undefined;
  if (!internalRequest) delete headers['x-envoy-force-trace'];
  const clientTraceRequested = firstHeaderValue(headers, 'x-client-trace-id') !== undefined;
  const clientFraction = runtimeFractionPerMillion(runtimeLayers ?? [], 'tracing.client_enabled', tracing.clientSamplingFraction);
  const randomFraction = runtimeFractionPerMillion(runtimeLayers ?? [], 'tracing.random_sampling', tracing.randomSamplingFraction);
  const overallFraction = runtimeFractionPerMillion(runtimeLayers ?? [], 'tracing.global_enabled', tracing.overallSamplingFraction);
  const samplingValue = traceSamplingValue(firstHeaderValue(headers, 'x-request-id'));
  const samplingMatches = (fraction: number): boolean => samplingValue !== undefined && samplingValue * 100 < fraction;
  const requestedSample = (clientTraceRequested && samplingMatches(clientFraction))
    || forceTrace
    || samplingMatches(randomFraction);
  const sampled = datadog?.samplingPriority !== undefined
    ? datadog.samplingPriority > 0
    : b3Context?.sampled
      ?? (provider.kind === 'datadog' && parent !== undefined
        ? parent.sampled
        : requestedSample && samplingMatches(overallFraction));
  const context = createHttpTraceContext(parentTraceParent, traceState, sampled, zipkin === undefined
    ? {}
    : {
      traceIdBytes: zipkin.traceId128Bit === true ? 16 : 8,
      timestampTraceIds: zipkin.timestampTraceIds === true,
    });
  if (hasDatadogSpanContext) {
    context.traceId = Buffer.from(datadog.traceId!);
    context.parentSpanId = Buffer.from(datadog.parentSpanId!);
    context.samplingPriority = datadog.samplingPriority;
    context.origin = datadog.origin;
    context.datadogTags = datadog.tags === undefined ? undefined : { ...datadog.tags };
    context.traceDecisionLocked = datadog.samplingPriority !== undefined;
  } else if (hasB3SpanContext) {
    context.traceId = Buffer.from(b3Context.traceId!);
    if (zipkin?.sharedSpanContext !== false) {
      context.spanId = Buffer.from(b3Context.spanId!);
      context.parentSpanId = b3Context.parentSpanId === undefined ? undefined : Buffer.from(b3Context.parentSpanId);
      context.shared = true;
    } else {
      context.parentSpanId = Buffer.from(b3Context.spanId!);
      context.shared = false;
    }
    context.debug = b3Context.debug === true;
    context.traceDecisionLocked = b3Context.sampled !== undefined;
  } else if (parent !== undefined && zipkin !== undefined) {
    context.sampled = parent.sampled;
    context.traceDecisionLocked = true;
    if (zipkin.sharedSpanContext !== false) {
      context.spanId = Buffer.from(parent.parentSpanId);
      context.parentSpanId = undefined;
      context.shared = true;
    } else {
      context.parentSpanId = Buffer.from(parent.parentSpanId);
      context.shared = false;
    }
  } else if (b3Context?.sampled !== undefined) {
    context.traceDecisionLocked = true;
  } else if (provider.kind === 'datadog' && parent !== undefined) {
    context.samplingPriority = parent.sampled ? 1 : 0;
    context.traceDecisionLocked = true;
  }
  if (datadog !== undefined) {
    context.samplingPriority = datadog.samplingPriority ?? context.samplingPriority;
    context.origin = datadog.origin;
    context.datadogTags = datadog.tags === undefined ? undefined : { ...datadog.tags };
  }
  context.forceTrace = forceTrace;
  applyRequestTraceContext(headers, tracing, context);
  return context;
}

export function applyRequestTraceContext(
  headers: IncomingHttpHeaders,
  tracing: HttpTracingConfig | undefined,
  context: HttpTraceContext | undefined,
): void {
  if (tracing?.noContextPropagation === true) {
    delete headers.traceparent;
    delete headers.tracestate;
    delete headers.b3;
    delete headers['x-b3-traceid'];
    delete headers['x-b3-spanid'];
    delete headers['x-b3-parentspanid'];
    delete headers['x-b3-sampled'];
    delete headers['x-b3-flags'];
    delete headers['x-datadog-trace-id'];
    delete headers['x-datadog-parent-id'];
    delete headers['x-datadog-sampling-priority'];
    delete headers['x-datadog-origin'];
    delete headers['x-datadog-tags'];
    delete headers['x-amzn-trace-id'];
    return;
  }
  if (context === undefined) return;
  if (tracing?.provider?.kind === 'xray') {
    headers['x-amzn-trace-id'] = xRayTraceHeader(context);
    return;
  }
  if (tracing?.provider?.kind === 'datadog') {
    Object.assign(headers, datadogTraceHeaders(context));
    headers.traceparent = traceParentHeader(context);
    headers.tracestate = datadogTraceState(context);
    delete headers.b3;
    delete headers['x-b3-traceid'];
    delete headers['x-b3-spanid'];
    delete headers['x-b3-parentspanid'];
    delete headers['x-b3-sampled'];
    delete headers['x-b3-flags'];
    return;
  }
  if (tracing?.provider?.kind === 'zipkin') {
    Object.assign(headers, b3TraceHeaders(context));
    if (tracing.provider.traceContextOption === 'USE_B3_WITH_W3C_PROPAGATION') {
      headers.traceparent = traceParentHeader(context);
      if (context.traceState === undefined) delete headers.tracestate;
      else headers.tracestate = context.traceState;
    } else {
      delete headers.traceparent;
      delete headers.tracestate;
    }
    delete headers.b3;
    delete headers['x-b3-parentspanid'];
    return;
  }
  headers.traceparent = traceParentHeader(context);
  if (context.traceState === undefined) delete headers.tracestate;
  else headers.tracestate = context.traceState;
}

export function applyResolvedRouteTraceConfig(
  listener: HttpListener,
  route: HttpRoute | undefined,
  headers: IncomingHttpHeaders,
  context: HttpTraceContext | undefined,
  runtimeLayers: RuntimeLayerConfig[] | undefined,
): void {
  const tracing = listener.tracing;
  if (tracing === undefined || context === undefined) return;
  const routeTracing: HttpRouteTracingConfig | undefined = route?.tracing;
  const samplingValue = traceSamplingValue(firstHeaderValue(headers, 'x-request-id'));
  const samplingMatches = (fraction: number): boolean => samplingValue !== undefined && samplingValue * 100 < fraction;
  const clientFraction = runtimeFractionPerMillion(
    runtimeLayers ?? [],
    'tracing.client_enabled',
    routeTracing?.clientSamplingFraction ?? tracing.clientSamplingFraction,
  );
  const randomFraction = runtimeFractionPerMillion(
    runtimeLayers ?? [],
    'tracing.random_sampling',
    routeTracing?.randomSamplingFraction ?? tracing.randomSamplingFraction,
  );
  const overallFraction = runtimeFractionPerMillion(
    runtimeLayers ?? [],
    'tracing.global_enabled',
    routeTracing?.overallSamplingFraction ?? tracing.overallSamplingFraction,
  );
  const clientTraceRequested = firstHeaderValue(headers, 'x-client-trace-id') !== undefined;
  const requestedSample = (clientTraceRequested && samplingMatches(clientFraction))
    || context.forceTrace === true
    || samplingMatches(randomFraction);
  if (context.traceDecisionLocked !== true) {
    context.sampled = requestedSample && samplingMatches(overallFraction);
    if (tracing.provider?.kind === 'datadog') context.samplingPriority = context.sampled ? 2 : -1;
  }
  context.operationTemplate = routeTracing?.operation;
  applyRequestTraceContext(headers, tracing, context);
}
