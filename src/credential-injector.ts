import { validateHeaderValue, type IncomingHttpHeaders } from 'node:http';
import type { CredentialInjectorConfig } from './config.js';

export function injectGenericCredential(
  inputHeaders: IncomingHttpHeaders,
  config: CredentialInjectorConfig,
  credentialValue: Buffer | undefined,
): { headers: IncomingHttpHeaders; denied: boolean } {
  const headers: IncomingHttpHeaders = { ...inputHeaders };
  if (headers[config.credential.headerName] !== undefined && !config.overwrite) {
    return { headers, denied: false };
  }
  if (credentialValue === undefined) {
    return { headers, denied: !config.allowRequestWithoutCredential };
  }

  const value = Buffer.concat([
    Buffer.from(config.credential.headerValuePrefix, 'utf8'),
    credentialValue,
  ]).toString('latin1');
  try {
    validateHeaderValue(config.credential.headerName, value);
  } catch {
    return { headers, denied: !config.allowRequestWithoutCredential };
  }
  headers[config.credential.headerName] = value;
  return { headers, denied: false };
}
