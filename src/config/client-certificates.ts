import { ConfigurationError } from '../error-definitions.js';
import type {
  ForwardClientCertAction, ForwardClientCertMatcher, ForwardClientCertMatcherOnMatch,
  ForwardClientCertMatcherPredicate, HttpListener,
} from '../config.js';
import {
  array, booleanValue, field, integer, object, oneof, parseBooleanWrapper, requiredString,
  stringValue, validateProtoFields,
} from './fields.js';
import { parseStringMatcher } from './matchers.js';

export function parseForwardClientCertDetailsMode(value: unknown, path: string): HttpListener['forwardClientCertDetails'] {
  const values = ['SANITIZE', 'FORWARD_ONLY', 'APPEND_FORWARD', 'SANITIZE_SET', 'ALWAYS_FORWARD_ONLY'] as const;
  const selected = value === undefined
    ? 0
    : typeof value === 'number'
      ? integer(value, path, 0, values.length - 1)
      : values.indexOf(stringValue(value, path) as (typeof values)[number]);
  if (selected < 0 || selected >= values.length) {
    throw new ConfigurationError(`${path} must be SANITIZE, FORWARD_ONLY, APPEND_FORWARD, SANITIZE_SET, or ALWAYS_FORWARD_ONLY`);
  }
  return values[selected]!;
}

export function parseSetCurrentClientCertDetails(value: unknown, path: string): NonNullable<HttpListener['setCurrentClientCertDetails']> {
  const details = object(value, path);
  validateProtoFields(details, path, 'setCurrentClientCertDetails');
  const formats = ['TEXT', 'JSON'] as const;
  const formatValue = field(details, 'format');
  const format = formatValue === undefined
    ? 0
    : typeof formatValue === 'number'
      ? integer(formatValue, `${path}.format`, 0, formats.length - 1)
      : formats.indexOf(stringValue(formatValue, `${path}.format`) as (typeof formats)[number]);
  if (format < 0 || format >= formats.length) {
    throw new ConfigurationError(`${path}.format must be TEXT or JSON`);
  }
  return {
    subject: field(details, 'subject') === undefined
      ? false
      : parseBooleanWrapper(field(details, 'subject'), `${path}.subject`),
    cert: booleanValue(field(details, 'cert'), `${path}.cert`, false),
    chain: booleanValue(field(details, 'chain'), `${path}.chain`, false),
    dns: booleanValue(field(details, 'dns'), `${path}.dns`, false),
    uri: booleanValue(field(details, 'uri'), `${path}.uri`, false),
    issuer: booleanValue(field(details, 'issuer'), `${path}.issuer`, false),
    format: formats[format]!,
  };
}

function parseForwardClientCertMatcherInput(value: unknown, path: string): { headerName: string } {
  const input = object(value, path);
  validateProtoFields(input, path, 'typedExtensionConfig');
  if (field(input, 'name') !== 'envoy.matching.inputs.request_headers') {
    throw new ConfigurationError(`${path}.name must be envoy.matching.inputs.request_headers`);
  }
  const typedPath = `${path}.typed_config`;
  const typed = object(field(input, 'typed_config'), typedPath);
  const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
  if (typeof typeUrl !== 'string' || typeUrl.split('/').at(-1) !== 'envoy.type.matcher.v3.HttpRequestHeaderMatchInput') {
    throw new ConfigurationError(`${typedPath} must identify envoy.type.matcher.v3.HttpRequestHeaderMatchInput`);
  }
  validateProtoFields(typed, typedPath, 'httpRequestHeaderMatchInput');
  const headerName = requiredString(field(typed, 'header_name'), `${typedPath}.header_name`).toLowerCase();
  if (!/^:?[!#$%&'*+.^_`|~0-9a-z-]+$/.test(headerName)) {
    throw new ConfigurationError(`${typedPath}.header_name must be an HTTP header name`);
  }
  return { headerName };
}

function parseForwardClientCertMatcherAction(value: unknown, path: string): ForwardClientCertAction {
  const action = object(value, path);
  validateProtoFields(action, path, 'typedExtensionConfig');
  if (field(action, 'name') !== 'forward_client_cert') {
    throw new ConfigurationError(`${path}.name must be forward_client_cert`);
  }
  const typedPath = `${path}.typed_config`;
  const typed = object(field(action, 'typed_config'), typedPath);
  const typeUrl = field(typed, '@type') ?? field(typed, 'type_url');
  if (typeof typeUrl !== 'string'
    || typeUrl.split('/').at(-1) !== 'envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig') {
    throw new ConfigurationError(`${typedPath} must identify envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig`);
  }
  validateProtoFields(typed, typedPath, 'forwardClientCertConfig');
  const detailsValue = field(typed, 'set_current_client_cert_details');
  return {
    forwardClientCertDetails: parseForwardClientCertDetailsMode(
      field(typed, 'forward_client_cert_details'),
      `${typedPath}.forward_client_cert_details`,
    ),
    ...(detailsValue === undefined ? {} : {
      setCurrentClientCertDetails: parseSetCurrentClientCertDetails(detailsValue, `${typedPath}.set_current_client_cert_details`),
    }),
  };
}

function parseForwardClientCertMatcherOnMatch(value: unknown, path: string): ForwardClientCertMatcherOnMatch {
  const onMatch = object(value, path);
  validateProtoFields(onMatch, path, 'forwardClientCertMatcherOnMatch');
  const selected = oneof(onMatch, path, ['matcher', 'action']);
  const keepMatching = booleanValue(field(onMatch, 'keep_matching'), `${path}.keep_matching`, false);
  return selected === 'action'
    ? {
      kind: 'action',
      action: parseForwardClientCertMatcherAction(field(onMatch, 'action'), `${path}.action`),
      keepMatching,
    }
    : {
      kind: 'matcher',
      matcher: parseForwardClientCertMatcher(field(onMatch, 'matcher'), `${path}.matcher`),
      keepMatching,
    };
}

export function parseForwardClientCertMatcher(value: unknown, path: string): ForwardClientCertMatcher {
  const matcher = object(value, path);
  validateProtoFields(matcher, path, 'forwardClientCertMatcher');
  const selected = oneof(matcher, path, ['matcher_list', 'matcher_tree']);
  const onNoMatchValue = field(matcher, 'on_no_match');
  const onNoMatch = onNoMatchValue === undefined
    ? undefined
    : parseForwardClientCertMatcherOnMatch(onNoMatchValue, `${path}.on_no_match`);

  if (selected === 'matcher_tree') {
    const treePath = `${path}.matcher_tree`;
    const tree = object(field(matcher, selected), treePath);
    validateProtoFields(tree, treePath, 'forwardClientCertMatcherTree');
    const matchType = oneof(tree, treePath, ['exact_match_map', 'prefix_match_map', 'custom_match']);
    if (matchType === 'custom_match') {
      throw new ConfigurationError(`${treePath}.custom_match requires its matching extension`);
    }
    const mapPath = `${treePath}.${matchType}`;
    const matchMap = object(field(tree, matchType), mapPath);
    validateProtoFields(matchMap, mapPath, 'forwardClientCertMatchMap');
    const entries = object(field(matchMap, 'map'), `${mapPath}.map`);
    const matches = new Map<string, ForwardClientCertMatcherOnMatch>();
    for (const [key, entry] of Object.entries(entries)) {
      matches.set(key, parseForwardClientCertMatcherOnMatch(entry, `${mapPath}.map.${key}`));
    }
    if (matches.size === 0) throw new ConfigurationError(`${mapPath}.map must contain at least one entry`);
    return {
      kind: 'tree',
      ...parseForwardClientCertMatcherInput(field(tree, 'input'), `${treePath}.input`),
      matchType: matchType === 'exact_match_map' ? 'exact' : 'prefix',
      matches,
      ...(onNoMatch === undefined ? {} : { onNoMatch }),
    };
  }

  const listPath = `${path}.matcher_list`;
  const list = object(field(matcher, selected), listPath);
  validateProtoFields(list, listPath, 'forwardClientCertMatcherList');
  const matchers = array(field(list, 'matchers'), `${listPath}.matchers`).map((entry, index) => {
    const fieldPath = `${listPath}.matchers[${index}]`;
    const fieldMatcher = object(entry, fieldPath);
    validateProtoFields(fieldMatcher, fieldPath, 'forwardClientCertMatcherField');
    return {
      predicate: parseForwardClientCertMatcherPredicate(field(fieldMatcher, 'predicate'), `${fieldPath}.predicate`),
      onMatch: parseForwardClientCertMatcherOnMatch(field(fieldMatcher, 'on_match'), `${fieldPath}.on_match`),
    };
  });
  if (matchers.length === 0) throw new ConfigurationError(`${listPath}.matchers must contain at least one matcher`);
  return { kind: 'list', matchers, ...(onNoMatch === undefined ? {} : { onNoMatch }) };
}

function parseForwardClientCertMatcherPredicate(value: unknown, path: string): ForwardClientCertMatcherPredicate {
  const predicate = object(value, path);
  validateProtoFields(predicate, path, 'forwardClientCertMatcherPredicate');
  const selected = oneof(predicate, path, ['single_predicate', 'or_matcher', 'and_matcher', 'not_matcher']);
  if (selected === 'single_predicate') {
    const singlePath = `${path}.single_predicate`;
    const single = object(field(predicate, selected), singlePath);
    validateProtoFields(single, singlePath, 'forwardClientCertSinglePredicate');
    const matchType = oneof(single, singlePath, ['value_match', 'custom_match']);
    if (matchType === 'custom_match') {
      throw new ConfigurationError(`${singlePath}.custom_match requires its matching extension`);
    }
    const input = parseForwardClientCertMatcherInput(field(single, 'input'), `${singlePath}.input`);
    return {
      kind: 'single',
      headerName: input.headerName,
      matcher: parseStringMatcher(field(single, 'value_match'), `${singlePath}.value_match`),
    };
  }
  if (selected === 'not_matcher') {
    return {
      kind: 'not',
      predicate: parseForwardClientCertMatcherPredicate(field(predicate, selected), `${path}.not_matcher`),
    };
  }
  const listPath = `${path}.${selected}`;
  const list = object(field(predicate, selected), listPath);
  validateProtoFields(list, listPath, 'forwardClientCertPredicateList');
  const predicates = array(field(list, 'predicate'), `${listPath}.predicate`)
    .map((entry, index) => parseForwardClientCertMatcherPredicate(entry, `${listPath}.predicate[${index}]`));
  if (predicates.length < 2) throw new ConfigurationError(`${listPath}.predicate must contain at least two predicates`);
  return { kind: selected === 'or_matcher' ? 'or' : 'and', predicates };
}
