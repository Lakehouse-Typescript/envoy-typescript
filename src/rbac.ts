import type {
  CorsOriginMatcher,
  DynamicMetadataMatcher,
  FilterMetadata,
  HeaderMatch,
  HttpRbacConfig,
  HttpRbacMatcher,
  HttpRbacMatcherInput,
  HttpRbacMatcherOnMatch,
  HttpRbacMatcherPredicate,
  HttpRbacMatcherAction,
  HttpRbacPolicy,
  HttpRbacPolicySet,
  HttpRbacRule,
} from './config.js';
import { dynamicMetadataMatcherMatches } from './metadata-matcher.js';
import { ipAddressIsLoopback, ipAddressMatchesPrefix, ipAddressesEqual } from './ip.js';
import { safeRegexMatches } from './regex.js';

export interface HttpRbacRequestContext {
  headerMatches: (matcher: HeaderMatch) => boolean;
  path: string;
  destinationAddress?: string;
  destinationPort?: number;
  sourcePort?: number;
  sourceAddress?: string;
  directRemoteAddress?: string;
  remoteAddress?: string;
  requestedServerName?: string;
  networkNamespace?: string;
  requestHeaderValue: (name: string) => string | undefined;
  uriSubjectAltNames?: string[];
  dnsSubjectAltNames?: string[];
  certificateSubject?: string;
  tlsConnection: boolean;
  authenticatedPrincipalNames: string[];
  dynamicMetadata: ReadonlyMap<string, Record<string, unknown>>;
  routeMetadata?: FilterMetadata;
}

export interface HttpRbacPolicySetDecision {
  allowed: boolean;
  matched: boolean;
  policyId?: string;
  action?: HttpRbacMatcherAction;
}

export interface HttpRbacEvaluationResult {
  allowed: boolean;
  enforced?: HttpRbacPolicySetDecision;
  shadow?: HttpRbacPolicySetDecision;
}

function stringMatcherMatches(matcher: CorsOriginMatcher, value: string): boolean {
  if (matcher.kind === 'regex') return safeRegexMatches(matcher.regex!, value);
  const actual = matcher.ignoreCase ? value.toLowerCase() : value;
  const expected = matcher.ignoreCase ? matcher.value.toLowerCase() : matcher.value;
  if (matcher.kind === 'exact') return actual === expected;
  if (matcher.kind === 'prefix') return actual.startsWith(expected);
  if (matcher.kind === 'suffix') return actual.endsWith(expected);
  return actual.includes(expected);
}

function metadataMatcherMatches(
  matcher: DynamicMetadataMatcher,
  source: 'DYNAMIC' | 'ROUTE',
  context: HttpRbacRequestContext,
): boolean {
  const metadata = source === 'DYNAMIC'
    ? context.dynamicMetadata
    : new Map(Object.entries(context.routeMetadata ?? {}));
  return dynamicMetadataMatcherMatches(matcher, metadata);
}

function ruleMatches(rule: HttpRbacRule, context: HttpRbacRequestContext): boolean {
  switch (rule.kind) {
    case 'any':
      return true;
    case 'header':
      return context.headerMatches(rule.matcher);
    case 'url_path':
      return stringMatcherMatches(rule.matcher, context.path);
    case 'uri_template':
      return safeRegexMatches(rule.template.regex, context.path);
    case 'destination_ip':
      return ipAddressMatchesPrefix(context.destinationAddress, rule.prefix);
    case 'source_ip':
      return ipAddressMatchesPrefix(context.sourceAddress, rule.prefix);
    case 'direct_remote_ip':
      return ipAddressMatchesPrefix(context.directRemoteAddress, rule.prefix);
    case 'remote_ip':
      return ipAddressMatchesPrefix(context.remoteAddress, rule.prefix);
    case 'destination_port':
      return context.destinationPort === rule.port;
    case 'destination_port_range':
      return context.destinationPort !== undefined
        && context.destinationPort >= rule.start
        && context.destinationPort < rule.end;
    case 'requested_server_name':
      return context.requestedServerName !== undefined
        && stringMatcherMatches(rule.matcher, context.requestedServerName);
    case 'authenticated':
      if (!context.tlsConnection) return false;
      return rule.principalName === undefined
        || context.authenticatedPrincipalNames.some((principal) => stringMatcherMatches(rule.principalName!, principal));
    case 'metadata':
      return metadataMatcherMatches(rule.matcher, rule.source, context);
    case 'and':
      return rule.rules.every((entry) => ruleMatches(entry, context));
    case 'or':
      return rule.rules.some((entry) => ruleMatches(entry, context));
    case 'not':
      return !ruleMatches(rule.rule, context);
  }
}

function policyMatches(policy: HttpRbacPolicy, context: HttpRbacRequestContext): boolean {
  return policy.permissions.some((permission) => ruleMatches(permission, context))
    && policy.principals.some((principal) => ruleMatches(principal, context));
}

export function resolveHttpRbacMatcherInputValue(
  input: HttpRbacMatcherInput,
  context: HttpRbacRequestContext,
): string | undefined {
  if (input.kind === 'request_header') return context.requestHeaderValue(input.name);
  if (input.kind === 'dynamic_metadata') {
    let value: unknown = context.dynamicMetadata.get(input.filter);
    for (const segment of input.path) {
      if (segment.kind === 'key') {
        if (value instanceof Map) value = value.get(segment.key);
        else if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
          value = (value as Record<string, unknown>)[segment.key];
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
  if (input.kind === 'source_ip') return context.remoteAddress ?? context.sourceAddress;
  if (input.kind === 'direct_source_ip') return context.directRemoteAddress;
  if (input.kind === 'destination_ip') return context.destinationAddress;
  if (input.kind === 'source_port') return context.sourcePort?.toString();
  if (input.kind === 'destination_port') return context.destinationPort?.toString();
  if (input.kind === 'source_type') {
    const directSourceAddress = context.directRemoteAddress;
    return directSourceAddress !== undefined
      && (ipAddressIsLoopback(directSourceAddress)
        || (context.destinationAddress !== undefined && ipAddressesEqual(directSourceAddress, context.destinationAddress)))
      ? 'local'
      : undefined;
  }
  if (input.kind === 'server_name') return context.requestedServerName;
  if (input.kind === 'network_namespace') {
    return context.networkNamespace === undefined || context.networkNamespace.length === 0
      ? undefined
      : context.networkNamespace;
  }
  if (input.kind === 'uri_san') {
    return context.uriSubjectAltNames !== undefined && context.uriSubjectAltNames.length > 0
      ? context.uriSubjectAltNames.join(',')
      : undefined;
  }
  if (input.kind === 'dns_san') {
    return context.dnsSubjectAltNames !== undefined && context.dnsSubjectAltNames.length > 0
      ? context.dnsSubjectAltNames.join(',')
      : undefined;
  }
  return context.certificateSubject;
}

function matcherPredicateMatches(
  predicate: HttpRbacMatcherPredicate,
  context: HttpRbacRequestContext,
): boolean {
  if (predicate.kind === 'single') {
    const value = resolveHttpRbacMatcherInputValue(predicate.input, context);
    return value !== undefined && stringMatcherMatches(predicate.matcher, value);
  }
  if (predicate.kind === 'and') return predicate.rules.every((rule) => matcherPredicateMatches(rule, context));
  if (predicate.kind === 'or') return predicate.rules.some((rule) => matcherPredicateMatches(rule, context));
  if (predicate.kind === 'not') return !matcherPredicateMatches(predicate.rule, context);
  return false;
}

function evaluateHttpRbacMatcherOnMatch(
  onMatch: HttpRbacMatcherOnMatch,
  context: HttpRbacRequestContext,
): HttpRbacPolicySetDecision | undefined {
  const decision = onMatch.kind === 'matcher'
    ? evaluateHttpRbacMatcher(onMatch.matcher, context)
    : {
      allowed: onMatch.action === 'ALLOW' || onMatch.action === 'LOG',
      matched: true,
      policyId: onMatch.name,
      action: onMatch.action,
    };
  return onMatch.keepMatching ? undefined : decision;
}

export function evaluateHttpRbacMatcher(
  matcher: HttpRbacMatcher,
  context: HttpRbacRequestContext,
): HttpRbacPolicySetDecision | undefined {
  if (matcher.kind === 'list') {
    for (const entry of matcher.matchers) {
      if (!matcherPredicateMatches(entry.predicate, context)) continue;
      const decision = evaluateHttpRbacMatcherOnMatch(entry.onMatch, context);
      if (decision !== undefined) return decision;
    }
  } else {
    const value = resolveHttpRbacMatcherInputValue(matcher.input, context);
    if (value !== undefined && matcher.exactMatchMap !== undefined) {
      const entry = matcher.exactMatchMap[value];
      if (entry !== undefined) {
        const decision = evaluateHttpRbacMatcherOnMatch(entry, context);
        if (decision !== undefined) return decision;
      }
    }
    if (value !== undefined && matcher.prefixMatchMap !== undefined) {
      const prefix = Object.keys(matcher.prefixMatchMap)
        .filter((entry) => value.startsWith(entry))
        .sort((left, right) => right.length - left.length)[0];
      if (prefix !== undefined) {
        const decision = evaluateHttpRbacMatcherOnMatch(matcher.prefixMatchMap[prefix]!, context);
        if (decision !== undefined) return decision;
      }
    }
  }
  return matcher.onNoMatch === undefined
    ? undefined
    : evaluateHttpRbacMatcherOnMatch(matcher.onNoMatch, context);
}

export function evaluateHttpRbacPolicySet(
  policySet: HttpRbacPolicySet,
  context: HttpRbacRequestContext,
): HttpRbacPolicySetDecision {
  const matchedPolicy = policySet.policies.find((policy) => policyMatches(policy, context));
  const matched = matchedPolicy !== undefined;
  return {
    allowed: policySet.action === 'LOG' || (policySet.action === 'ALLOW' ? matched : !matched),
    matched,
    action: policySet.action,
    ...(matchedPolicy === undefined ? {} : { policyId: matchedPolicy.name }),
  };
}

function statPrefixJoin(prefix: string, token: string): string {
  if (prefix.length === 0) return token;
  return prefix.endsWith('.') ? `${prefix}${token}` : `${prefix}.${token}`;
}

function recordPolicySetStats(
  decision: HttpRbacPolicySetDecision,
  listenerStatPrefix: string,
  rulesStatPrefix: string,
  shadow: boolean,
  trackPerRuleStats: boolean,
  recordCounter: (name: string, amount: number) => void,
): void {
  const base = statPrefixJoin(`http.${listenerStatPrefix}`, 'rbac.');
  const rulesPrefix = statPrefixJoin(base, rulesStatPrefix);
  const counter = shadow
    ? decision.allowed ? 'shadow_allowed' : 'shadow_denied'
    : decision.allowed ? 'allowed' : 'denied';
  recordCounter(statPrefixJoin(rulesPrefix, counter), 1);
  if (trackPerRuleStats && decision.policyId !== undefined) {
    const policyPrefix = statPrefixJoin(rulesPrefix, 'policy.');
    const suffix = shadow
      ? decision.allowed ? 'shadow_allowed' : 'shadow_denied'
      : decision.allowed ? 'allowed' : 'denied';
    recordCounter(`${policyPrefix}${decision.policyId}.${suffix}`, 1);
  }
}

function policySetMetadata(
  decision: HttpRbacPolicySetDecision,
  rulesStatPrefix: string,
  shadow: boolean,
): Record<string, unknown> {
  const prefix = rulesStatPrefix;
  const fields: Record<string, unknown> = {
    [`${prefix}${shadow ? 'shadow_engine_result' : 'enforced_engine_result'}`]: decision.allowed ? 'allowed' : 'denied',
  };
  if (decision.policyId !== undefined) {
    fields[`${prefix}${shadow ? 'shadow_effective_policy_id' : 'enforced_effective_policy_id'}`] = decision.policyId;
  }
  return fields;
}

export function applyHttpRbac(
  config: HttpRbacConfig,
  context: HttpRbacRequestContext,
  dynamicMetadata: Map<string, Record<string, unknown>>,
  listenerStatPrefix: string,
  recordCounter: (name: string, amount: number) => void,
): HttpRbacEvaluationResult {
  const result: HttpRbacEvaluationResult = { allowed: true };
  const rbacMetadata = { ...(dynamicMetadata.get('envoy.filters.http.rbac') ?? {}) };
  const shadowDecision = config.shadowMatcher === undefined
    ? config.shadowRules === undefined ? undefined : evaluateHttpRbacPolicySet(config.shadowRules, context)
    : evaluateHttpRbacMatcher(config.shadowMatcher, context) ?? { allowed: false, matched: false };
  if (shadowDecision !== undefined) {
    result.shadow = shadowDecision;
    recordPolicySetStats(
      shadowDecision,
      listenerStatPrefix,
      config.shadowRulesStatPrefix,
      true,
      config.trackPerRuleStats,
      recordCounter,
    );
    Object.assign(rbacMetadata, policySetMetadata(shadowDecision, config.shadowRulesStatPrefix, true));
  }
  const enforcedDecision = config.matcher === undefined
    ? config.rules === undefined ? undefined : evaluateHttpRbacPolicySet(config.rules, context)
    : evaluateHttpRbacMatcher(config.matcher, context) ?? { allowed: false, matched: false };
  if (enforcedDecision !== undefined) {
    result.enforced = enforcedDecision;
    result.allowed = enforcedDecision.allowed;
    recordPolicySetStats(
      enforcedDecision,
      listenerStatPrefix,
      config.rulesStatPrefix,
      false,
      config.trackPerRuleStats,
      recordCounter,
    );
    Object.assign(rbacMetadata, policySetMetadata(enforcedDecision, config.rulesStatPrefix, false));
    if (enforcedDecision.action === 'LOG') {
      dynamicMetadata.set('envoy.common', {
        ...(dynamicMetadata.get('envoy.common') ?? {}),
        access_log_hint: enforcedDecision.matched,
      });
    }
  }
  if (shadowDecision !== undefined || enforcedDecision !== undefined) {
    dynamicMetadata.set('envoy.filters.http.rbac', rbacMetadata);
  }
  return result;
}
