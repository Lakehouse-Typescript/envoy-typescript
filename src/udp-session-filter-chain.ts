import type { UdpSessionFilterConfig, UdpSetFilterStateConfig } from './config.js';
import { encodeUdpDatagramCapsule, encodedUdpDatagramCapsuleLength, UdpDatagramCapsuleDecoder } from './udp-capsule.js';

export const UDP_PROXY_PROPAGATE_RESPONSE_HEADERS_FILTER_STATE_KEY =
  'envoy.udp_proxy.propagate_response_headers';
export const UDP_PROXY_PROPAGATE_RESPONSE_TRAILERS_FILTER_STATE_KEY =
  'envoy.udp_proxy.propagate_response_trailers';

export interface UdpSessionFilterContext {
  readonly filterState: ReadonlyMap<string, unknown>;
  setFilterState(key: string, value: unknown): void;
}

interface UdpSessionFilter {
  onNewSession?(context: UdpSessionFilterContext): void;
  downstreamDatagramSize(inputSize: number): number;
  onDownstreamDatagram(datagram: Buffer, context: UdpSessionFilterContext): Buffer[];
  onUpstreamData(data: Buffer, context: UdpSessionFilterContext): Buffer[];
}

class HttpCapsuleSessionFilter implements UdpSessionFilter {
  private readonly decoder = new UdpDatagramCapsuleDecoder();

  downstreamDatagramSize(inputSize: number): number {
    return encodedUdpDatagramCapsuleLength(inputSize);
  }

  onDownstreamDatagram(datagram: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return [encodeUdpDatagramCapsule(datagram)];
  }

  onUpstreamData(data: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return this.decoder.push(data);
  }
}

class ExtAuthzSessionFilter implements UdpSessionFilter {
  downstreamDatagramSize(inputSize: number): number {
    return inputSize;
  }

  onDownstreamDatagram(datagram: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return [datagram];
  }

  onUpstreamData(data: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return [data];
  }
}

class DynamicForwardProxySessionFilter implements UdpSessionFilter {
  downstreamDatagramSize(inputSize: number): number {
    return inputSize;
  }

  onDownstreamDatagram(datagram: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return [datagram];
  }

  onUpstreamData(data: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return [data];
  }
}

class SetFilterStateSessionFilter implements UdpSessionFilter {
  constructor(private readonly config: UdpSetFilterStateConfig) {}

  onNewSession(context: UdpSessionFilterContext): void {
    for (const value of this.config.values) {
      context.setFilterState(value.key, 'stringValue' in value ? value.stringValue : value.uint32Value);
    }
  }

  downstreamDatagramSize(inputSize: number): number {
    return inputSize;
  }

  onDownstreamDatagram(datagram: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return [datagram];
  }

  onUpstreamData(data: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return [data];
  }
}

export class UdpSessionFilterChain {
  private readonly filters: UdpSessionFilter[];
  private readonly filterState = new Map<string, unknown>();
  private readonly context: UdpSessionFilterContext = {
    filterState: this.filterState,
    setFilterState: (key, value) => this.filterState.set(key, value),
  };

  constructor(configs: readonly UdpSessionFilterConfig[]) {
    this.filters = configs.map((config) => {
      if (config.kind === 'http_capsule') return new HttpCapsuleSessionFilter();
      if (config.kind === 'ext_authz') return new ExtAuthzSessionFilter();
      if (config.kind === 'dynamic_forward_proxy') return new DynamicForwardProxySessionFilter();
      if (config.kind === 'set_filter_state') return new SetFilterStateSessionFilter(config);
      throw new Error('unsupported UDP session filter');
    });
  }

  onNewSession(filterIndex: number): void {
    const filter = this.filters[filterIndex];
    if (filter === undefined) throw new RangeError('UDP session filter index is out of range');
    filter.onNewSession?.(this.context);
  }

  setFilterState(key: string, value: unknown): void {
    this.filterState.set(key, value);
  }

  getFilterState<T = unknown>(key: string): T | undefined {
    return this.filterState.get(key) as T | undefined;
  }

  getFilterStateSnapshot(): ReadonlyMap<string, unknown> {
    return new Map(this.filterState);
  }

  downstreamDatagramSizeBeforeFilter(datagram: Buffer, filterIndex: number): number {
    if (!Number.isSafeInteger(filterIndex) || filterIndex < 0 || filterIndex > this.filters.length) {
      throw new RangeError('UDP session filter index is out of range');
    }
    let size = datagram.length;
    for (let index = 0; index < filterIndex; index += 1) {
      size = this.filters[index]!.downstreamDatagramSize(size);
    }
    return size;
  }

  onDownstreamDatagram(datagram: Buffer): Buffer[] {
    let data: Buffer[] = [Buffer.from(datagram)];
    for (const filter of this.filters) {
      data = data.flatMap((value) => filter.onDownstreamDatagram(value, this.context));
    }
    return data;
  }

  onUpstreamData(data: Buffer): Buffer[] {
    let output: Buffer[] = [Buffer.from(data)];
    for (const filter of this.filters) {
      output = output.flatMap((value) => filter.onUpstreamData(value, this.context));
    }
    return output;
  }
}
