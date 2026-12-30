import { ConfigurationError } from '../error-definitions.js';
import type {
  CorsOriginMatcher, GzipCompressorConfig, GzipDecompressorConfig, HttpBodySizeLimitConfig,
  HttpBufferConfig, HttpCompressorConfig, HttpDecompressorConfig,
} from '../config.js';
import {
  array, booleanValue, field, integer, object, parseBooleanWrapper, parseRuntimeFeatureFlag,
  parseUInt32Wrapper, parseUInt64Wrapper, requiredString, stringValue, validateProtoFields,
} from './fields.js';
import { parseStringMatcher } from './matchers.js';

const defaultCompressorContentTypes = [
  'text/html',
  'text/plain',
  'text/css',
  'application/javascript',
  'application/x-javascript',
  'text/javascript',
  'text/x-javascript',
  'text/ecmascript',
  'text/js',
  'text/jscript',
  'text/x-js',
  'application/ecmascript',
  'application/x-json',
  'application/xml',
  'application/json',
  'image/svg+xml',
  'text/xml',
  'application/xhtml+xml',
  'application/grpc-web',
  'application/grpc-web+proto',
];

function parseCompressorCommonDirectionConfig(
  value: unknown,
  path: string,
): { enabled: boolean; runtimeKey?: string; minContentLength: number; contentTypes: CorsOriginMatcher[] } {
  const common = value === undefined ? {} : object(value, path);
  validateProtoFields(common, path, 'compressorCommonDirectionConfig');
  const enabled = parseRuntimeFeatureFlag(field(common, 'enabled'), `${path}.enabled`);
  const minContentLengthValue = field(common, 'min_content_length');
  const minContentLength = minContentLengthValue === undefined
    ? 30
    : parseUInt32Wrapper(minContentLengthValue, `${path}.min_content_length`) || 30;
  const matcherValues = field(common, 'content_type_matcher');
  const matchers = matcherValues === undefined ? [] : array(matcherValues, `${path}.content_type_matcher`).map((matcher, index) =>
      parseStringMatcher(matcher, `${path}.content_type_matcher[${index}]`));
  const values = field(common, 'content_type');
  const legacyTypes = values === undefined ? [] : array(values, `${path}.content_type`).map((contentType, index) => ({
    kind: 'exact' as const,
    value: requiredString(contentType, `${path}.content_type[${index}]`),
    ignoreCase: true,
  }));
  const contentTypes = matchers.length > 0
    ? matchers
    : legacyTypes.length > 0
      ? legacyTypes
      : defaultCompressorContentTypes.map((contentType) => ({ kind: 'exact' as const, value: contentType, ignoreCase: true }));
  return {
    enabled: enabled.enabled,
    ...(enabled.runtimeKey === undefined ? {} : { runtimeKey: enabled.runtimeKey }),
    minContentLength,
    contentTypes,
  };
}

export function parseGzipCompressorConfig(value: unknown, path: string): GzipCompressorConfig {
  const library = object(value, path);
  validateProtoFields(library, path, 'typedExtensionConfig');
  if (field(library, 'name') !== 'envoy.compression.gzip.compressor') {
    throw new ConfigurationError(`${path}.name must be envoy.compression.gzip.compressor`);
  }
  const gzip = object(field(library, 'typed_config'), `${path}.typed_config`);
  validateProtoFields(gzip, `${path}.typed_config`, 'gzipCompressor');
  const typeUrl = field(gzip, '@type') ?? field(gzip, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.compression.gzip.compressor.v3.Gzip') {
    throw new ConfigurationError(`${path}.typed_config must identify envoy.extensions.compression.gzip.compressor.v3.Gzip`);
  }
  const compressionLevels: Record<string, number> = {
    DEFAULT_COMPRESSION: 6,
    BEST_SPEED: 1,
    COMPRESSION_LEVEL_1: 1,
    COMPRESSION_LEVEL_2: 2,
    COMPRESSION_LEVEL_3: 3,
    COMPRESSION_LEVEL_4: 4,
    COMPRESSION_LEVEL_5: 5,
    COMPRESSION_LEVEL_6: 6,
    COMPRESSION_LEVEL_7: 7,
    COMPRESSION_LEVEL_8: 8,
    COMPRESSION_LEVEL_9: 9,
    BEST_COMPRESSION: 9,
  };
  const levelValue = field(gzip, 'compression_level');
  const level = levelValue === undefined
    ? 6
    : typeof levelValue === 'number'
      ? integer(levelValue, `${path}.typed_config.compression_level`, 0, 9) || 6
      : compressionLevels[stringValue(levelValue, `${path}.typed_config.compression_level`)];
  if (level === undefined) {
    throw new ConfigurationError(`${path}.typed_config.compression_level must be a defined gzip compression level`);
  }
  const compressionStrategies = ['DEFAULT_STRATEGY', 'FILTERED', 'HUFFMAN_ONLY', 'RLE', 'FIXED'] as const;
  const strategyValue = field(gzip, 'compression_strategy');
  const strategy = strategyValue === undefined
    ? 0
    : typeof strategyValue === 'number'
      ? integer(strategyValue, `${path}.typed_config.compression_strategy`, 0, compressionStrategies.length - 1)
      : compressionStrategies.indexOf(stringValue(strategyValue, `${path}.typed_config.compression_strategy`) as (typeof compressionStrategies)[number]);
  if (strategy < 0 || strategy >= compressionStrategies.length) {
    throw new ConfigurationError(`${path}.typed_config.compression_strategy must be DEFAULT_STRATEGY, FILTERED, HUFFMAN_ONLY, RLE, or FIXED`);
  }
  return {
    level,
    strategy,
    memoryLevel: field(gzip, 'memory_level') === undefined
      ? 5
      : integer(parseUInt32Wrapper(field(gzip, 'memory_level'), `${path}.typed_config.memory_level`), `${path}.typed_config.memory_level`, 1, 9),
    windowBits: field(gzip, 'window_bits') === undefined
      ? 12
      : integer(parseUInt32Wrapper(field(gzip, 'window_bits'), `${path}.typed_config.window_bits`), `${path}.typed_config.window_bits`, 9, 15),
    chunkSize: field(gzip, 'chunk_size') === undefined
      ? 4_096
      : integer(parseUInt32Wrapper(field(gzip, 'chunk_size'), `${path}.typed_config.chunk_size`), `${path}.typed_config.chunk_size`, 4_096, 65_536),
  };
}

function parseGzipDecompressorConfig(value: unknown, path: string): GzipDecompressorConfig {
  const library = object(value, path);
  validateProtoFields(library, path, 'typedExtensionConfig');
  if (field(library, 'name') !== 'envoy.compression.gzip.decompressor') {
    throw new ConfigurationError(`${path}.name must be envoy.compression.gzip.decompressor`);
  }
  const gzip = object(field(library, 'typed_config'), `${path}.typed_config`);
  validateProtoFields(gzip, `${path}.typed_config`, 'gzipDecompressor');
  const typeUrl = field(gzip, '@type') ?? field(gzip, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.compression.gzip.decompressor.v3.Gzip') {
    throw new ConfigurationError(`${path}.typed_config must identify envoy.extensions.compression.gzip.decompressor.v3.Gzip`);
  }
  return {
    windowBits: field(gzip, 'window_bits') === undefined
      ? 15
      : integer(parseUInt32Wrapper(field(gzip, 'window_bits'), `${path}.typed_config.window_bits`), `${path}.typed_config.window_bits`, 9, 15),
    chunkSize: field(gzip, 'chunk_size') === undefined
      ? 4_096
      : integer(parseUInt32Wrapper(field(gzip, 'chunk_size'), `${path}.typed_config.chunk_size`), `${path}.typed_config.chunk_size`, 4_096, 65_536),
    maxInflateRatio: field(gzip, 'max_inflate_ratio') === undefined
      ? 100
      : integer(parseUInt32Wrapper(field(gzip, 'max_inflate_ratio'), `${path}.typed_config.max_inflate_ratio`), `${path}.typed_config.max_inflate_ratio`, 1, 1_032),
  };
}

function parseDecompressorCommonDirectionConfig(
  value: unknown,
  path: string,
): { enabled: boolean; runtimeKey?: string; ignoreNoTransformHeader: boolean } {
  const common = value === undefined ? {} : object(value, path);
  validateProtoFields(common, path, 'decompressorCommonDirectionConfig');
  const enabled = parseRuntimeFeatureFlag(field(common, 'enabled'), `${path}.enabled`);
  return {
    enabled: enabled.enabled,
    ...(enabled.runtimeKey === undefined ? {} : { runtimeKey: enabled.runtimeKey }),
    ignoreNoTransformHeader: booleanValue(
      field(common, 'ignore_no_transform_header'),
      `${path}.ignore_no_transform_header`,
      false,
    ),
  };
}

export function parseHttpDecompressorConfig(value: unknown, path: string): HttpDecompressorConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'decompressorFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.decompressor.v3.Decompressor') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.decompressor.v3.Decompressor`);
  }
  const gzip = parseGzipDecompressorConfig(field(config, 'decompressor_library'), `${path}.decompressor_library`);
  const requestValue = field(config, 'request_direction_config');
  let requestEnabled = true;
  let requestEnabledRuntimeKey: string | undefined;
  let requestIgnoreNoTransformHeader = false;
  let advertiseAcceptEncoding = true;
  if (requestValue !== undefined) {
    const request = object(requestValue, `${path}.request_direction_config`);
    validateProtoFields(request, `${path}.request_direction_config`, 'decompressorRequestDirectionConfig');
    const common = parseDecompressorCommonDirectionConfig(
      field(request, 'common_config'),
      `${path}.request_direction_config.common_config`,
    );
    requestEnabled = common.enabled;
    requestEnabledRuntimeKey = common.runtimeKey;
    requestIgnoreNoTransformHeader = common.ignoreNoTransformHeader;
    const advertiseValue = field(request, 'advertise_accept_encoding');
    advertiseAcceptEncoding = advertiseValue === undefined
      ? true
      : parseBooleanWrapper(advertiseValue, `${path}.request_direction_config.advertise_accept_encoding`);
  }
  const responseValue = field(config, 'response_direction_config');
  let responseEnabled = true;
  let responseEnabledRuntimeKey: string | undefined;
  let responseIgnoreNoTransformHeader = false;
  if (responseValue !== undefined) {
    const response = object(responseValue, `${path}.response_direction_config`);
    validateProtoFields(response, `${path}.response_direction_config`, 'decompressorResponseDirectionConfig');
    const common = parseDecompressorCommonDirectionConfig(
      field(response, 'common_config'),
      `${path}.response_direction_config.common_config`,
    );
    responseEnabled = common.enabled;
    responseEnabledRuntimeKey = common.runtimeKey;
    responseIgnoreNoTransformHeader = common.ignoreNoTransformHeader;
  }
  return {
    requestEnabled,
    ...(requestEnabledRuntimeKey === undefined ? {} : { requestEnabledRuntimeKey }),
    responseEnabled,
    ...(responseEnabledRuntimeKey === undefined ? {} : { responseEnabledRuntimeKey }),
    advertiseAcceptEncoding,
    requestIgnoreNoTransformHeader,
    responseIgnoreNoTransformHeader,
    gzip,
  };
}

export function parseHttpCompressorConfig(value: unknown, path: string): HttpCompressorConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'compressorFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.compressor.v3.Compressor') {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.compressor.v3.Compressor`);
  }
  const gzip = parseGzipCompressorConfig(field(config, 'compressor_library'), `${path}.compressor_library`);
  const requestConfigValue = field(config, 'request_direction_config');
  let requestEnabled = false;
  let requestEnabledRuntimeKey: string | undefined;
  let requestMinContentLength = 30;
  let requestContentTypes: CorsOriginMatcher[] = defaultCompressorContentTypes.map((contentType) => ({
    kind: 'exact' as const,
    value: contentType,
    ignoreCase: true,
  }));
  if (requestConfigValue !== undefined) {
    const requestConfig = object(requestConfigValue, `${path}.request_direction_config`);
    validateProtoFields(requestConfig, `${path}.request_direction_config`, 'compressorRequestDirectionConfig');
    const requestCommon = parseCompressorCommonDirectionConfig(
      field(requestConfig, 'common_config'),
      `${path}.request_direction_config.common_config`,
    );
    requestEnabled = requestCommon.enabled;
    requestEnabledRuntimeKey = requestCommon.runtimeKey;
    requestMinContentLength = requestCommon.minContentLength;
    requestContentTypes = requestCommon.contentTypes;
  }
  const responseConfigValue = field(config, 'response_direction_config');
  let responseEnabled: boolean;
  let responseEnabledRuntimeKey: string | undefined;
  let minContentLength: number;
  let contentTypes: CorsOriginMatcher[];
  let disableOnEtagHeader: boolean;
  let weakenEtagOnCompress: boolean;
  let removeAcceptEncodingHeader: boolean;
  let uncompressibleResponseCodes: number[];
  let statusHeaderEnabled: boolean;
  if (responseConfigValue !== undefined) {
    const responseConfig = object(responseConfigValue, `${path}.response_direction_config`);
    validateProtoFields(responseConfig, `${path}.response_direction_config`, 'compressorResponseDirectionConfig');
    const common = parseCompressorCommonDirectionConfig(
      field(responseConfig, 'common_config'),
      `${path}.response_direction_config.common_config`,
    );
    responseEnabled = common.enabled;
    responseEnabledRuntimeKey = common.runtimeKey;
    minContentLength = common.minContentLength;
    contentTypes = common.contentTypes;
    disableOnEtagHeader = booleanValue(
      field(responseConfig, 'disable_on_etag_header'),
      `${path}.response_direction_config.disable_on_etag_header`,
      false,
    );
    weakenEtagOnCompress = booleanValue(
      field(responseConfig, 'weaken_etag_on_compress'),
      `${path}.response_direction_config.weaken_etag_on_compress`,
      false,
    );
    removeAcceptEncodingHeader = booleanValue(
      field(responseConfig, 'remove_accept_encoding_header'),
      `${path}.response_direction_config.remove_accept_encoding_header`,
      false,
    );
    uncompressibleResponseCodes = field(responseConfig, 'uncompressible_response_codes') === undefined
      ? []
      : array(field(responseConfig, 'uncompressible_response_codes'), `${path}.response_direction_config.uncompressible_response_codes`)
        .map((code, index) => integer(code, `${path}.response_direction_config.uncompressible_response_codes[${index}]`, 200, 599));
    if (new Set(uncompressibleResponseCodes).size !== uncompressibleResponseCodes.length) {
      throw new ConfigurationError(`${path}.response_direction_config.uncompressible_response_codes must contain unique status codes`);
    }
    statusHeaderEnabled = booleanValue(
      field(responseConfig, 'status_header_enabled'),
      `${path}.response_direction_config.status_header_enabled`,
      false,
    );
  } else {
    const responseEnabledFlag = parseRuntimeFeatureFlag(field(config, 'runtime_enabled'), `${path}.runtime_enabled`);
    responseEnabled = responseEnabledFlag.enabled;
    responseEnabledRuntimeKey = responseEnabledFlag.runtimeKey;
    const contentLengthValue = field(config, 'content_length');
    minContentLength = contentLengthValue === undefined
      ? 30
      : parseUInt32Wrapper(contentLengthValue, `${path}.content_length`) || 30;
    const contentTypeValue = field(config, 'content_type');
    const contentTypeValues: CorsOriginMatcher[] = contentTypeValue === undefined ? [] : array(contentTypeValue, `${path}.content_type`).map((contentType, index) => ({
        kind: 'exact' as const,
        value: requiredString(contentType, `${path}.content_type[${index}]`),
        ignoreCase: true,
      }));
    contentTypes = contentTypeValues.length === 0
      ? defaultCompressorContentTypes.map((contentType) => ({ kind: 'exact' as const, value: contentType, ignoreCase: true }))
      : contentTypeValues;
    disableOnEtagHeader = booleanValue(field(config, 'disable_on_etag_header'), `${path}.disable_on_etag_header`, false);
    weakenEtagOnCompress = false;
    removeAcceptEncodingHeader = booleanValue(
      field(config, 'remove_accept_encoding_header'),
      `${path}.remove_accept_encoding_header`,
      false,
    );
    uncompressibleResponseCodes = [];
    statusHeaderEnabled = false;
  }
  if (statusHeaderEnabled) {
    throw new ConfigurationError(`${path}.response_direction_config.status_header_enabled requires compression status reporting`);
  }
  return {
    requestEnabled,
    ...(requestEnabledRuntimeKey === undefined ? {} : { requestEnabledRuntimeKey }),
    requestMinContentLength,
    requestContentTypes,
    responseEnabled,
    ...(responseEnabledRuntimeKey === undefined ? {} : { responseEnabledRuntimeKey }),
    minContentLength,
    contentTypes,
    disableOnEtagHeader,
    weakenEtagOnCompress,
    removeAcceptEncodingHeader,
    uncompressibleResponseCodes,
    statusHeaderEnabled,
    gzip,
  };
}

export function parseHttpBufferConfig(value: unknown, path: string, requireTypeUrl = true): HttpBufferConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'bufferFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeUrl !== undefined
    && (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.buffer.v3.Buffer')) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.buffer.v3.Buffer`);
  }
  if (requireTypeUrl && typeUrl === undefined) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.buffer.v3.Buffer`);
  }
  const maxRequestBytesValue = field(config, 'max_request_bytes');
  if (maxRequestBytesValue === undefined) throw new ConfigurationError(`${path}.max_request_bytes is required`);
  return {
    maxRequestBytes: integer(
      parseUInt32Wrapper(maxRequestBytesValue, `${path}.max_request_bytes`),
      `${path}.max_request_bytes`,
      1,
      4_294_967_295,
    ),
  };
}

export function parseHttpBodySizeLimitConfig(value: unknown, path: string, requireTypeUrl = true): HttpBodySizeLimitConfig {
  const config = object(value, path);
  validateProtoFields(config, path, 'bodySizeLimitFilter');
  const typeUrl = field(config, '@type') ?? field(config, 'type_url');
  if (typeUrl !== undefined
    && (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit')) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit`);
  }
  if (requireTypeUrl && typeUrl === undefined) {
    throw new ConfigurationError(`${path} must identify envoy.extensions.filters.http.body_size_limit.v3.BodySizeLimit`);
  }
  const maxRequestBytesValue = field(config, 'max_request_bytes');
  return {
    maxRequestBytes: maxRequestBytesValue === undefined
      ? '0'
      : parseUInt64Wrapper(maxRequestBytesValue, `${path}.max_request_bytes`),
  };
}
