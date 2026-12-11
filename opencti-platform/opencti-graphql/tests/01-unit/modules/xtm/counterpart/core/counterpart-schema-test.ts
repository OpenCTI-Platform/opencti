import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { graphql, parse } from 'graphql';
import { makeExecutableSchema } from '@graphql-tools/schema';

// The two queries carry no feature flag: whatever the platform's enabled_dev_features, they reach
// their resolvers and answer what the domain answers.
const COUNTERPART_SCHEMA = readFileSync(new URL('../../../../../../src/modules/xtm/counterpart/core/counterpart.graphql', import.meta.url), 'utf8');
const DIRECTIVES = `
  directive @auth(for: [Capabilities] = [], and: Boolean = false, forDraft: [Capabilities] = []) on OBJECT | FIELD_DEFINITION
  directive @ff(flags: [String!]!, softFail: Boolean = false, defaultValue: String = null) on FIELD_DEFINITION
  enum Capabilities { KNOWLEDGE }
`;

const QUERY = '{ xtmConnections { product connected } xtmCounterpartsOf(ids: ["id-1"]) { id product status } }';

describe('XTM counterparts schema: no feature flag on the two queries', () => {
  it('declares no @ff directive on the counterpart queries', () => {
    expect(COUNTERPART_SCHEMA).not.toContain('@ff');
  });

  it('reaches the resolvers with every feature flag off', async () => {
    vi.resetModules();
    vi.doMock('../../../../../../src/config/conf', () => ({ isFeatureEnabled: vi.fn(() => false) }));
    try {
      const { makeFeatureFlagDirectiveTransformer } = await import('../../../../../../src/graphql/featureFlagDirective');
      const xtmConnections = vi.fn(() => [{ product: 'openaev', connected: false }]);
      const xtmCounterpartsOf = vi.fn(() => []);
      const schema = makeFeatureFlagDirectiveTransformer()(
        makeExecutableSchema({ typeDefs: parse(DIRECTIVES + COUNTERPART_SCHEMA), resolvers: { Query: { xtmConnections, xtmCounterpartsOf } } }),
      );
      const result = await graphql({ schema, source: QUERY });
      expect(result.errors).toBeUndefined();
      expect(result.data).toEqual({ xtmConnections: [{ product: 'openaev', connected: false }], xtmCounterpartsOf: [] });
      expect(xtmConnections).toHaveBeenCalledTimes(1);
      expect(xtmCounterpartsOf).toHaveBeenCalledTimes(1);
    } finally {
      vi.doUnmock('../../../../../../src/config/conf');
    }
  });
});
