import type { UdpSessionFilterConfig } from './config.js';
import { encodeUdpDatagramCapsule, UdpDatagramCapsuleDecoder } from './udp-capsule.js';

export const UDP_PROXY_PROPAGATE_RESPONSE_HEADERS_FILTER_STATE_KEY =
  'envoy.udp_proxy.propagate_response_headers';
export const UDP_PROXY_PROPAGATE_RESPONSE_TRAILERS_FILTER_STATE_KEY =
  'envoy.udp_proxy.propagate_response_trailers';

export interface UdpSessionFilterContext {
  readonly filterState: ReadonlyMap<string, unknown>;
}

interface UdpSessionFilter {
  onDownstreamDatagram(datagram: Buffer, context: UdpSessionFilterContext): Buffer[];
  onUpstreamData(data: Buffer, context: UdpSessionFilterContext): Buffer[];
}

class HttpCapsuleSessionFilter implements UdpSessionFilter {
  private readonly decoder = new UdpDatagramCapsuleDecoder();

  onDownstreamDatagram(datagram: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return [encodeUdpDatagramCapsule(datagram)];
  }

  onUpstreamData(data: Buffer, _context: UdpSessionFilterContext): Buffer[] {
    return this.decoder.push(data);
  }
}

export class UdpSessionFilterChain {
  private readonly filters: UdpSessionFilter[];
  private readonly filterState = new Map<string, unknown>();
  private readonly context: UdpSessionFilterContext = { filterState: this.filterState };

  constructor(configs: readonly UdpSessionFilterConfig[]) {
    this.filters = configs.map((config) => {
      if (config.kind === 'http_capsule') return new HttpCapsuleSessionFilter();
      throw new Error('unsupported UDP session filter');
    });
  }

  setFilterState(key: string, value: unknown): void {
    this.filterState.set(key, value);
  }

  getFilterState<T = unknown>(key: string): T | undefined {
    return this.filterState.get(key) as T | undefined;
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
