import { describe, expect, it } from 'vitest';
// Registers all entity/relation modules so the schema definitions are populated (in-memory only)
import '../../../src/modules/index';
import { makeExecutableSchema } from '@graphql-tools/schema';
import { parse, subscribe } from 'graphql/index.js';
import type { ExecutionResult } from 'graphql';
import { makeFilterArgsValidationTransformer } from '../../../src/graphql/filterArgsValidation';
import type { AuthUser } from '../../../src/types/user';

const user = { id: 'user-id', capabilities: [{ name: 'BYPASS' }] } as unknown as AuthUser;
const typeDefs = `
  input FilterGroup { mode: String, filters: [Filter], filterGroups: [FilterGroup] }
  input Filter { key: [String]!, values: [String] }
  type Query { hello(filters: FilterGroup): String }
  type Subscription { watch(filters: FilterGroup): String }
`;

const buildSchema = (calls: string[]) => {
  const schema = makeExecutableSchema({
    typeDefs,
    resolvers: {
      Query: { hello: () => {
        calls.push('resolve');
        return 'ok';
      } },
      Subscription: {
        watch: {
          subscribe: async function* generate() {
            calls.push('subscribe');
            yield { watch: 'event' };
          },
        },
      },
    },
  });
  return makeFilterArgsValidationTransformer()(schema);
};

describe('filter arguments validation transformer', () => {
  it('refuses a non filterable key on a subscription field before subscribing (#20945)', async () => {
    const calls: string[] = [];
    const schema = buildSchema(calls);
    const document = parse('subscription { watch(filters: { mode: "and", filters: [{ key: ["x_opencti_graph_data"], values: ["x"] }] }) }');
    const result = await subscribe({ schema, document, contextValue: { user } }) as ExecutionResult;
    expect(result.errors?.[0].message).toEqual('Incorrect filter keys not filterable');
    expect(calls).toEqual([]);
  });

  it('subscribes when the filter keys are valid', async () => {
    const calls: string[] = [];
    const schema = buildSchema(calls);
    const document = parse('subscription { watch(filters: { mode: "and", filters: [{ key: ["entity_type"], values: ["Report"] }] }) }');
    const result = await subscribe({ schema, document, contextValue: { user } });
    expect(Symbol.asyncIterator in (result as object)).toBe(true);
    await (result as AsyncGenerator).next();
    expect(calls).toEqual(['subscribe']);
  });
});
