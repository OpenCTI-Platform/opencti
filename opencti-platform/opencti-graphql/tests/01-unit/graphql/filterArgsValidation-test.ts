import { describe, expect, it } from 'vitest';
// Registers all entity/relation modules so the schema definitions are populated (in-memory only)
import '../../../src/modules/index';
import { makeExecutableSchema } from '@graphql-tools/schema';
import { graphql, parse, subscribe } from 'graphql';
import type { ExecutionResult } from 'graphql';
import { makeFilterArgsValidationTransformer } from '../../../src/graphql/filterArgsValidation';
import { buildLocalMustFilter } from '../../../src/database/engine-query-builder';
import { BAD_USER_INPUT_ERROR, UNSUPPORTED_ERROR } from '../../../src/config/errors';
import { convertRelationRefsFilterKeys } from '../../../src/utils/filtering/filtering-utils';
import type { Filter, FilterGroup } from '../../../src/generated/graphql';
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

interface SearchArgs {
  filters: FilterGroup;
}

// The resolver reaches the real query builder, as a list query does
const search = async (requestedValues: string, buildFilter: (args: SearchArgs) => Filter | undefined, requestedKey = 'id') => {
  const schema = makeFilterArgsValidationTransformer()(makeExecutableSchema({
    typeDefs,
    resolvers: {
      Query: { hello: async (_: unknown, args: SearchArgs) => {
        const filter = buildFilter(args);
        if (filter) buildLocalMustFilter(filter);
        return 'ok';
      } },
    },
  }));
  const source = `{ hello(filters: { mode: "and", filters: [{ key: ["${requestedKey}"], values: ${requestedValues} }] }) }`;
  return graphql({ schema, source, contextValue: { user } });
};

const emptyInternalFilter = (): Filter => ({ key: ['id'], values: [] });

describe('filter arguments validation transformer on a refused empty filter', () => {
  it('reports the empty list sent by the caller as a bad input', async () => {
    const result = await search('[]', (args) => args.filters.filters[0]);
    expect(result.errors?.[0].message).toEqual('Invalid filter configuration');
    expect(result.errors?.[0].extensions.code).toEqual(BAD_USER_INPUT_ERROR);
    expect(result.errors?.[0].extensions.data).toMatchObject({ http_status: 400 });
  });

  it('keeps the internal error when the caller sent values', async () => {
    const result = await search('["id"]', emptyInternalFilter);
    expect(result.errors?.[0].extensions.code).toEqual(UNSUPPORTED_ERROR);
  });

  it('keeps the internal error on another key than the empty list of the caller', async () => {
    const result = await search('[]', () => ({ key: ['standard_id'], values: [] }));
    expect(result.errors?.[0].extensions.code).toEqual(UNSUPPORTED_ERROR);
  });

  it('matches the caller filter once its key is converted', async () => {
    const convertedFilter = (args: SearchArgs) => convertRelationRefsFilterKeys(args.filters).filters[0];
    const result = await search('[]', convertedFilter, 'createdBy');
    expect(result.errors?.[0].extensions.code).toEqual(BAD_USER_INPUT_ERROR);
  });

  it('accepts an empty list the resolver does not search with', async () => {
    const result = await search('[]', () => undefined);
    expect(result.errors).toBeUndefined();
  });
});
