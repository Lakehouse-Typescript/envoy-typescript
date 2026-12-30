import { compileSafeRegex } from '../regex.js';
import { ConfigurationError } from '../error-definitions.js';
import type {
  CorsOriginMatcher, DynamicMetadataMatcher, DynamicMetadataValueMatcher,
  HistogramBucketSetting, MetadataKey, MetadataPathSegment,
} from '../config.js';
import {
  array, booleanValue, field, finiteNumber, hasConfiguredValue, integer, object, oneof,
  parseBooleanWrapper, parseUInt32Wrapper, requiredString, stringValue, validateProtoFields,
} from './fields.js';

export function parseRegexMatcher(value: unknown, path: string): string {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'regexMatcher');
  let maximumProgramSize = 100;
  const googleRe2Value = field(matcher, 'google_re2');
  if (googleRe2Value !== undefined) {
    const googleRe2 = object(googleRe2Value, `${path}.google_re2`);
    validateProtoFields(googleRe2, `${path}.google_re2`, 'googleRe2');
    const sizeValue = field(googleRe2, 'max_program_size');
    if (sizeValue !== undefined) {
      const unwrappedSize = typeof sizeValue === 'object' && sizeValue !== null
        ? (() => {
          const wrapper = object(sizeValue, `${path}.google_re2.max_program_size`);
          validateProtoFields(wrapper, `${path}.google_re2.max_program_size`, 'uint32Value');
          return field(wrapper, 'value');
        })()
        : sizeValue;
      maximumProgramSize = integer(unwrappedSize, `${path}.google_re2.max_program_size`, 0, 4_294_967_295);
    }
  }
  const pattern = requiredString(field(matcher, 'regex'), `${path}.regex`);
  let programSize: number;
  try {
    programSize = compileSafeRegex(pattern).programSize();
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ConfigurationError(`${path}.regex is not a valid RE2 expression: ${detail}`);
  }
  if (programSize > maximumProgramSize) {
    throw new ConfigurationError(`${path}.regex has program size ${programSize}, exceeding max_program_size ${maximumProgramSize}`);
  }
  return pattern;
}

export function parseStringMatcher(value: unknown, path: string): CorsOriginMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'stringMatcher');
  const selected = oneof(matcher, path, ['exact', 'prefix', 'suffix', 'safe_regex', 'contains', 'custom']);
  if (selected === 'custom') {
    throw new ConfigurationError(`${path}.custom requires a configured string matcher extension`);
  }
  const ignoreCase = booleanValue(field(matcher, 'ignore_case'), `${path}.ignore_case`, false);
  if (selected === 'safe_regex') {
    return {
      kind: 'regex',
      value: '',
      regex: parseRegexMatcher(field(matcher, 'safe_regex'), `${path}.safe_regex`),
      ignoreCase: false,
    };
  }
  const pattern = stringValue(field(matcher, selected), `${path}.${selected}`);
  if (selected !== 'exact' && pattern.length === 0) {
    throw new ConfigurationError(`${path}.${selected} must be non-empty`);
  }
  return {
    kind: selected as CorsOriginMatcher['kind'],
    value: pattern,
    ignoreCase,
  };
}

function parseDynamicMetadataValueMatcher(value: unknown, path: string): DynamicMetadataValueMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'valueMatcher');
  const selected = oneof(matcher, path, [
    'null_match',
    'double_match',
    'string_match',
    'bool_match',
    'present_match',
    'list_match',
    'or_match',
  ]);
  if (selected === 'null_match') {
    const nullMatch = object(field(matcher, selected), `${path}.null_match`);
    validateProtoFields(nullMatch, `${path}.null_match`, 'empty');
    if (Object.keys(nullMatch).length > 0) throw new ConfigurationError(`${path}.null_match does not support fields`);
    return { kind: 'null' };
  }
  if (selected === 'double_match') {
    const doubleMatcher = object(field(matcher, selected), `${path}.double_match`);
    validateProtoFields(doubleMatcher, `${path}.double_match`, 'doubleMatcher');
    const pattern = oneof(doubleMatcher, `${path}.double_match`, ['range', 'exact']);
    if (pattern === 'exact') {
      return { kind: 'double_exact', value: finiteNumber(field(doubleMatcher, pattern), `${path}.double_match.exact`) };
    }
    const range = object(field(doubleMatcher, pattern), `${path}.double_match.range`);
    validateProtoFields(range, `${path}.double_match.range`, 'doubleRange');
    const start = finiteNumber(field(range, 'start'), `${path}.double_match.range.start`);
    const end = finiteNumber(field(range, 'end'), `${path}.double_match.range.end`);
    if (start > end) throw new ConfigurationError(`${path}.double_match.range.start must not exceed end`);
    return { kind: 'double_range', start, end };
  }
  if (selected === 'string_match') {
    return { kind: 'string', matcher: parseStringMatcher(field(matcher, selected), `${path}.string_match`) };
  }
  if (selected === 'bool_match' || selected === 'present_match') {
    return { kind: selected === 'bool_match' ? 'bool' : 'present', value: booleanValue(field(matcher, selected), `${path}.${selected}`, false) };
  }
  if (selected === 'list_match') {
    const listMatcher = object(field(matcher, selected), `${path}.list_match`);
    validateProtoFields(listMatcher, `${path}.list_match`, 'listMatcher');
    return {
      kind: 'list',
      matcher: parseDynamicMetadataValueMatcher(field(listMatcher, 'one_of'), `${path}.list_match.one_of`),
    };
  }
  const orMatcher = object(field(matcher, selected), `${path}.or_match`);
  validateProtoFields(orMatcher, `${path}.or_match`, 'orMatcher');
  const matchers = array(field(orMatcher, 'value_matchers'), `${path}.or_match.value_matchers`)
    .map((entry, index) => parseDynamicMetadataValueMatcher(entry, `${path}.or_match.value_matchers[${index}]`));
  if (matchers.length < 2) throw new ConfigurationError(`${path}.or_match.value_matchers must contain at least two matchers`);
  return { kind: 'or', matchers };
}

export function parseDynamicMetadataMatchers(value: unknown, path: string): DynamicMetadataMatcher[] {
  if (value === undefined) return [];
  return array(value, path).map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const matcher = object(entry, itemPath);
    validateProtoFields(matcher, itemPath, 'metadataMatcher');
    const pathSegments = array(field(matcher, 'path'), `${itemPath}.path`)
      .map((segment, segmentIndex) => parseMetadataPathSegment(
        segment,
        `${itemPath}.path[${segmentIndex}]`,
        'metadataPathSegment',
      ));
    if (pathSegments.length === 0) throw new ConfigurationError(`${itemPath}.path must contain at least one segment`);
    return {
      filter: requiredString(field(matcher, 'filter'), `${itemPath}.filter`),
      path: pathSegments,
      matcher: parseDynamicMetadataValueMatcher(field(matcher, 'value'), `${itemPath}.value`),
      invert: booleanValue(field(matcher, 'invert'), `${itemPath}.invert`, false),
    };
  });
}

export function parseMetadataPathSegment(
  value: unknown,
  path: string,
  schema: 'metadataPathSegment' | 'udpMatcherMetadataPathSegment' = 'metadataPathSegment',
): MetadataPathSegment {
  const segment = object(value, path);
  validateProtoFields(segment, path, schema);
  const selected = oneof(segment, path, schema === 'metadataPathSegment' ? ['key', 'index'] : ['key']);
  if (selected === 'index') {
    if (schema === 'udpMatcherMetadataPathSegment') {
      throw new ConfigurationError(`${path} only supports key path segments`);
    }
    return { kind: 'index', index: integer(field(segment, 'index'), `${path}.index`, 0, 4_294_967_295) };
  }
  const key = requiredString(field(segment, 'key'), `${path}.key`);
  if (key.length === 0) throw new ConfigurationError(`${path}.key must not be empty`);
  return { kind: 'key', key };
}

export function parseMetadataKey(value: unknown, path: string): MetadataKey {
  const metadataKey = object(value, path);
  validateProtoFields(metadataKey, path, 'metadataKey');
  const metadataPath = array(field(metadataKey, 'path'), `${path}.path`)
    .map((segment, index) => parseMetadataPathSegment(segment, `${path}.path[${index}]`));
  if (metadataPath.length === 0) throw new ConfigurationError(`${path}.path must contain at least one segment`);
  return {
    namespace: requiredString(field(metadataKey, 'key'), `${path}.key`),
    path: metadataPath,
  };
}

export function parseHistogramBucketSettings(value: unknown, path: string): HistogramBucketSetting[] {
  if (value === undefined) return [];
  const config = object(value, path);
  validateProtoFields(config, path, 'statsConfig');
  const customTagsValue = field(config, 'stats_tags');
  if (customTagsValue !== undefined && hasConfiguredValue(customTagsValue)) {
    throw new ConfigurationError(`${path}.stats_tags requires its corresponding behavior`);
  }
  const statsMatcherValue = field(config, 'stats_matcher');
  if (statsMatcherValue !== undefined && hasConfiguredValue(statsMatcherValue)) {
    throw new ConfigurationError(`${path}.stats_matcher requires its corresponding behavior`);
  }
  const useAllDefaultTagsValue = field(config, 'use_all_default_tags');
  if (useAllDefaultTagsValue !== undefined
    && !parseBooleanWrapper(useAllDefaultTagsValue, `${path}.use_all_default_tags`)) {
    throw new ConfigurationError(`${path}.use_all_default_tags requires its corresponding behavior`);
  }
  const allowDefaultTagOverridesValue = field(config, 'allow_default_tag_overrides');
  if (allowDefaultTagOverridesValue !== undefined
    && parseBooleanWrapper(allowDefaultTagOverridesValue, `${path}.allow_default_tag_overrides`)) {
    throw new ConfigurationError(`${path}.allow_default_tag_overrides requires its corresponding behavior`);
  }
  const settingsValue = field(config, 'histogram_bucket_settings');
  if (settingsValue === undefined) return [];
  return array(settingsValue, `${path}.histogram_bucket_settings`).map((settingValue, index) => {
    const settingPath = `${path}.histogram_bucket_settings[${index}]`;
    const setting = object(settingValue, settingPath);
    validateProtoFields(setting, settingPath, 'histogramBucketSetting');
    const matchValue = field(setting, 'match');
    if (matchValue === undefined) throw new ConfigurationError(`${settingPath}.match is required`);
    const bucketValues = field(setting, 'buckets');
    const buckets = bucketValues === undefined
      ? []
      : array(bucketValues, `${settingPath}.buckets`).map((bucketValue, bucketIndex) => {
        const bucketPath = `${settingPath}.buckets[${bucketIndex}]`;
        const bucket = finiteNumber(bucketValue, bucketPath);
        if (bucket <= 0) throw new ConfigurationError(`${bucketPath} must be greater than 0`);
        return bucket;
      });
    if (new Set(buckets).size !== buckets.length) {
      throw new ConfigurationError(`${settingPath}.buckets must contain unique values`);
    }
    const binsValue = field(setting, 'bins');
    const bins = binsValue === undefined
      ? undefined
      : integer(parseUInt32Wrapper(binsValue, `${settingPath}.bins`), `${settingPath}.bins`, 1, 46_082);
    return {
      match: parseStringMatcher(matchValue, `${settingPath}.match`),
      buckets: buckets.sort((left, right) => left - right),
      ...(bins === undefined ? {} : { bins }),
    };
  });
}
