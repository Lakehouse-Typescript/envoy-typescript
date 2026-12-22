import assert from 'node:assert/strict';
import test from 'node:test';
import { applyHttpRbac, evaluateHttpRbacMatcher, evaluateHttpRbacPolicySet, resolveHttpRbacMatcherInputValue } from '../dist/rbac.js';
import { compileUriTemplateMatch } from '../dist/uri-template.js';

function context(overrides = {}) {
  return {
    headerMatches: (matcher) => matcher.name === ':method' && matcher.kind === 'exact' && matcher.value === 'GET',
    requestHeaderValue: (name) => name === ':method' ? 'GET' : undefined,
    path: '/catalog/items?view=full',
    destinationAddress: '192.0.2.10',
    destinationPort: 8080,
    sourceAddress: '198.51.100.12',
    directRemoteAddress: '198.51.100.12',
    remoteAddress: '203.0.113.25',
    requestedServerName: 'api.example.test',
    tlsConnection: true,
    authenticatedPrincipalNames: ['spiffe://example.test/team/catalog'],
    dynamicMetadata: new Map([['envoy.test', { role: 'reader', tier: 2 }]]),
    routeMetadata: { 'envoy.test': { environment: 'prod' } },
    ...overrides,
  };
}

test('resolves HTTP matching inputs with trusted and direct downstream addresses', () => {
  assert.equal(resolveHttpRbacMatcherInputValue({ kind: 'source_ip' }, context()), '203.0.113.25');
  assert.equal(resolveHttpRbacMatcherInputValue({ kind: 'direct_source_ip' }, context()), '198.51.100.12');
  assert.equal(resolveHttpRbacMatcherInputValue({ kind: 'source_type' }, context()), undefined);
  assert.equal(resolveHttpRbacMatcherInputValue({ kind: 'source_type' }, context({ directRemoteAddress: '127.0.0.1' })), 'local');
  assert.equal(resolveHttpRbacMatcherInputValue({ kind: 'network_namespace' }, context()), undefined);
  assert.equal(resolveHttpRbacMatcherInputValue({ kind: 'uri_san' }, context({ uriSubjectAltNames: [] })), undefined);
});

test('evaluates nested RBAC request, connection, and metadata matchers', () => {
  const policySet = {
    action: 'ALLOW',
    policies: [{
      name: 'catalog-reader',
      permissions: [{
        kind: 'and',
        rules: [
          { kind: 'header', matcher: { name: ':method', kind: 'exact', value: 'GET', invert: false, missingAsEmpty: false } },
          { kind: 'url_path', matcher: { kind: 'prefix', value: '/catalog', ignoreCase: false } },
          { kind: 'destination_port_range', start: 8000, end: 9000 },
          { kind: 'destination_ip', prefix: { addressPrefix: '192.0.2.0', prefixLength: 24 } },
          { kind: 'requested_server_name', matcher: { kind: 'exact', value: 'api.example.test', ignoreCase: false } },
          {
            kind: 'metadata',
            source: 'DYNAMIC',
            matcher: {
              filter: 'envoy.test',
              path: [{ kind: 'key', key: 'tier' }],
              matcher: { kind: 'double_exact', value: 2 },
              invert: false,
            },
          },
          {
            kind: 'metadata',
            source: 'ROUTE',
            matcher: {
              filter: 'envoy.test',
              path: [{ kind: 'key', key: 'environment' }],
              matcher: { kind: 'string', matcher: { kind: 'exact', value: 'prod', ignoreCase: false } },
              invert: false,
            },
          },
          {
            kind: 'authenticated',
            principalName: { kind: 'prefix', value: 'spiffe://example.test/', ignoreCase: false },
          },
        ],
      }],
      principals: [{ kind: 'remote_ip', prefix: { addressPrefix: '203.0.113.0', prefixLength: 24 } }],
    }],
  };

  assert.deepEqual(evaluateHttpRbacPolicySet(policySet, context()), {
    allowed: true,
    matched: true,
    action: 'ALLOW',
    policyId: 'catalog-reader',
  });
  assert.equal(evaluateHttpRbacPolicySet(policySet, context({ destinationPort: 9000 })).allowed, false);
  assert.equal(evaluateHttpRbacPolicySet(policySet, context({ tlsConnection: false })).allowed, false);
});

test('matches RBAC URI-template permissions', () => {
  const policySet = {
    action: 'ALLOW',
    policies: [{
      name: 'catalog-item',
      permissions: [{ kind: 'uri_template', template: compileUriTemplateMatch('/catalog/{item}') }],
      principals: [{ kind: 'any' }],
    }],
  };
  assert.equal(evaluateHttpRbacPolicySet(policySet, context({ path: '/catalog/42' })).allowed, true);
  assert.equal(evaluateHttpRbacPolicySet(policySet, context({ path: '/catalog' })).allowed, false);
});

test('evaluates RBAC matcher lists, nested matchers, and longest prefix trees', () => {
  const matcher = {
    kind: 'list',
    matchers: [{
      predicate: {
        kind: 'and',
        rules: [
          {
            kind: 'single',
            input: { kind: 'request_header', name: ':method' },
            matcher: { kind: 'exact', value: 'GET', ignoreCase: false },
          },
          {
            kind: 'not',
            rule: {
              kind: 'single',
              input: { kind: 'request_header', name: 'x-blocked' },
              matcher: { kind: 'exact', value: 'true', ignoreCase: false },
            },
          },
        ],
      },
      onMatch: {
        kind: 'matcher',
        matcher: {
          kind: 'tree',
          input: { kind: 'source_ip' },
          prefixMatchMap: {
            '198.51.100.': { kind: 'action', name: 'source-allowed', action: 'ALLOW' },
            '198.51.100.12': { kind: 'action', name: 'specific-deny', action: 'DENY' },
          },
          onNoMatch: { kind: 'action', name: 'source-default-deny', action: 'DENY' },
        },
      },
    }],
    onNoMatch: { kind: 'action', name: 'request-default-deny', action: 'DENY' },
  };
  const request = context({
    remoteAddress: '198.51.100.12',
    requestHeaderValue: (name) => name === ':method' ? 'GET' : undefined,
  });
  assert.deepEqual(evaluateHttpRbacMatcher(matcher, request), {
    allowed: false,
    matched: true,
    policyId: 'specific-deny',
    action: 'DENY',
  });
  assert.equal(evaluateHttpRbacMatcher(matcher, context({
    remoteAddress: '203.0.113.5',
    requestHeaderValue: (name) => name === ':method' ? 'GET' : undefined,
  }))?.policyId, 'source-default-deny');
  assert.equal(evaluateHttpRbacMatcher(matcher, context({
    remoteAddress: '198.51.100.5',
    requestHeaderValue: (name) => name === ':method' ? 'GET' : undefined,
  }))?.policyId, 'source-allowed');
  assert.equal(evaluateHttpRbacMatcher(matcher, context({
    requestHeaderValue: (name) => name === ':method' ? 'POST' : undefined,
  }))?.policyId, 'request-default-deny');
});

test('continues RBAC matcher evaluation when an action or nested matcher keeps matching', () => {
  const matcher = {
    kind: 'list',
    matchers: [
      {
        predicate: {
          kind: 'single',
          input: { kind: 'request_header', name: 'x-role' },
          matcher: { kind: 'exact', value: 'reader', ignoreCase: false },
        },
        onMatch: {
          kind: 'action',
          name: 'deferred-deny',
          action: 'DENY',
          keepMatching: true,
        },
      },
      {
        predicate: {
          kind: 'single',
          input: { kind: 'request_header', name: 'x-role' },
          matcher: { kind: 'exact', value: 'reader', ignoreCase: false },
        },
        onMatch: {
          kind: 'matcher',
          keepMatching: true,
          matcher: {
            kind: 'tree',
            input: { kind: 'request_header', name: 'x-region' },
            exactMatchMap: {
              east: {
                kind: 'action',
                name: 'nested-deferred-deny',
                action: 'DENY',
                keepMatching: true,
              },
            },
            onNoMatch: {
              kind: 'action',
              name: 'nested-default-deny',
              action: 'DENY',
              keepMatching: false,
            },
          },
        },
      },
      {
        predicate: {
          kind: 'single',
          input: { kind: 'request_header', name: 'x-role' },
          matcher: { kind: 'exact', value: 'reader', ignoreCase: false },
        },
        onMatch: {
          kind: 'action',
          name: 'reader-allowed',
          action: 'ALLOW',
          keepMatching: false,
        },
      },
    ],
    onNoMatch: {
      kind: 'action',
      name: 'default-deny',
      action: 'DENY',
      keepMatching: false,
    },
  };
  assert.deepEqual(evaluateHttpRbacMatcher(matcher, context({
    requestHeaderValue: (name) => name === 'x-role' ? 'reader' : name === 'x-region' ? 'east' : undefined,
  })), {
    allowed: true,
    matched: true,
    policyId: 'reader-allowed',
    action: 'ALLOW',
  });
  assert.equal(evaluateHttpRbacMatcher(matcher, context())?.policyId, 'default-deny');
});

test('evaluates RBAC dynamic-metadata matcher inputs', () => {
  const matcher = {
    kind: 'tree',
    input: {
      kind: 'dynamic_metadata',
      filter: 'envoy.test',
      path: [{ kind: 'key', key: 'identity' }, { kind: 'key', key: 'role' }],
    },
    exactMatchMap: {
      reader: { kind: 'action', name: 'metadata-reader', action: 'ALLOW', keepMatching: false },
    },
    onNoMatch: { kind: 'action', name: 'metadata-default-deny', action: 'DENY', keepMatching: false },
  };
  assert.equal(evaluateHttpRbacMatcher(matcher, context({
    dynamicMetadata: new Map([['envoy.test', { identity: { role: 'reader' } }]]),
  }))?.policyId, 'metadata-reader');
  assert.equal(evaluateHttpRbacMatcher(matcher, context({
    dynamicMetadata: new Map([['envoy.test', { identity: { role: 42 } }]]),
  }))?.policyId, 'metadata-default-deny');
});

test('evaluates network-namespace inputs when a namespace is available', () => {
  const matcher = {
    kind: 'tree',
    input: { kind: 'network_namespace' },
    exactMatchMap: {
      '': { kind: 'action', name: 'default-network-namespace', action: 'ALLOW', keepMatching: false },
      blue: { kind: 'action', name: 'configured-network-namespace', action: 'ALLOW', keepMatching: false },
    },
  };
  assert.equal(evaluateHttpRbacMatcher(matcher, context()), undefined);
  assert.equal(evaluateHttpRbacMatcher(matcher, context({ networkNamespace: '' })), undefined);
  assert.equal(evaluateHttpRbacMatcher(matcher, context({ networkNamespace: 'blue' }))?.policyId, 'configured-network-namespace');
});

test('applies matcher actions as RBAC decisions and writes LOG metadata', () => {
  const metadata = new Map();
  const counters = [];
  const result = applyHttpRbac({
    matcher: {
      kind: 'tree',
      input: { kind: 'request_header', name: 'x-role' },
      exactMatchMap: {
        auditor: { kind: 'action', name: 'audit-request', action: 'LOG' },
      },
    },
    rulesStatPrefix: '',
    shadowRulesStatPrefix: '',
    trackPerRuleStats: true,
  }, context({ requestHeaderValue: (name) => name === 'x-role' ? 'auditor' : undefined }), metadata, 'ingress',
  (name, amount) => counters.push([name, amount]));

  assert.equal(result.allowed, true);
  assert.deepEqual(result.enforced, {
    allowed: true,
    matched: true,
    policyId: 'audit-request',
    action: 'LOG',
  });
  assert.deepEqual(metadata.get('envoy.common'), { access_log_hint: true });
  assert.deepEqual(counters, [
    ['http.ingress.rbac.allowed', 1],
    ['http.ingress.rbac.policy.audit-request.allowed', 1],
  ]);
});

test('implements deny and log actions with enforced and shadow metadata and counters', () => {
  const counters = [];
  const metadata = new Map();
  const result = applyHttpRbac({
    rules: {
      action: 'LOG',
      policies: [{
        name: 'audit',
        permissions: [{ kind: 'any' }],
        principals: [{ kind: 'any' }],
      }],
    },
    rulesStatPrefix: 'enforce',
    shadowRules: {
      action: 'ALLOW',
      policies: [],
    },
    shadowRulesStatPrefix: 'shadow',
    trackPerRuleStats: true,
  }, context(), metadata, 'ingress', (name, amount) => counters.push([name, amount]));

  assert.equal(result.allowed, true);
  assert.equal(result.enforced?.matched, true);
  assert.equal(result.shadow?.allowed, false);
  assert.deepEqual(metadata.get('envoy.common'), { access_log_hint: true });
  assert.deepEqual(metadata.get('envoy.filters.http.rbac'), {
    shadowshadow_engine_result: 'denied',
    enforceenforced_engine_result: 'allowed',
    enforceenforced_effective_policy_id: 'audit',
  });
  assert.deepEqual(counters, [
    ['http.ingress.rbac.shadow.shadow_denied', 1],
    ['http.ingress.rbac.enforce.allowed', 1],
    ['http.ingress.rbac.enforce.policy.audit.allowed', 1],
  ]);

  const deny = evaluateHttpRbacPolicySet({
    action: 'DENY',
    policies: [{ name: 'block', permissions: [{ kind: 'any' }], principals: [{ kind: 'any' }] }],
  }, context());
  assert.deepEqual(deny, { allowed: false, matched: true, action: 'DENY', policyId: 'block' });
});
