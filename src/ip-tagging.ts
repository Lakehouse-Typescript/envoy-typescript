import type { IncomingHttpHeaders } from 'node:http';
import type { HttpIpTaggingConfig } from './config.js';
import { ipAddressMatchesPrefix } from './ip.js';

export function applyIpTagging(
  config: HttpIpTaggingConfig,
  inputHeaders: IncomingHttpHeaders,
  remoteAddress: string | undefined,
  isInternalRequest: boolean,
  runtimeEnabled: boolean,
  statPrefix: string,
  recordCounter?: (name: string, amount: number) => void,
): { headers: IncomingHttpHeaders; headersChanged: boolean; tags: string[] } {
  const headers: IncomingHttpHeaders = { ...inputHeaders };
  const appliesToRequest = config.requestType === 'BOTH'
    || config.requestType === 'INTERNAL' && isInternalRequest
    || config.requestType === 'EXTERNAL' && !isInternalRequest;
  if (!runtimeEnabled || !appliesToRequest) return { headers, headersChanged: false, tags: [] };

  const tags = config.tags
    .filter((tag) => tag.ipList.some((prefix) => ipAddressMatchesPrefix(remoteAddress, prefix)))
    .map((tag) => tag.name);
  const headerName = config.header ?? 'x-envoy-ip-tags';
  const previousHeader = headers[headerName];
  if (tags.length === 0) {
    if (config.headerAction === 'SANITIZE') delete headers[headerName];
  } else {
    const tagValue = tags.join(',');
    if (config.headerAction === 'SANITIZE') {
      headers[headerName] = tagValue;
    } else {
      const previousValue = Array.isArray(previousHeader) ? previousHeader.join(',') : previousHeader;
      headers[headerName] = previousValue === undefined || previousValue === ''
        ? tagValue
        : `${previousValue},${tagValue}`;
    }
  }
  const currentHeader = headers[headerName];
  const headersChanged = Array.isArray(previousHeader)
    ? !Array.isArray(currentHeader) || previousHeader.join('\u0000') !== currentHeader.join('\u0000')
    : Array.isArray(currentHeader) || previousHeader !== currentHeader;

  recordCounter?.(`http.${statPrefix}.ip_tagging.total`, 1);
  if (tags.length === 0) {
    recordCounter?.(`http.${statPrefix}.ip_tagging.no_hit`, 1);
  } else {
    for (const tag of tags) recordCounter?.(`http.${statPrefix}.ip_tagging.${tag}.hit`, 1);
  }
  return { headers, headersChanged, tags };
}
