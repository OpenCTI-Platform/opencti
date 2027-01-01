import { describe, expect, it, vi } from 'vitest';
import { makeExecutableSchema } from '@graphql-tools/schema';
import { graphql, isEnumType, isInterfaceType, isObjectType } from 'graphql';
import type { GraphQLSchema } from 'graphql';
import '../../../../src/modules/index';
import createSchema from '../../../../src/graphql/schema';
import { isFeatureEnabled } from '../../../../src/config/conf';
import { schemaAttributesDefinition } from '../../../../src/schema/schema-attributes';
import { isStixDomainObject } from '../../../../src/schema/stixDomainObject';
import { isStixCyberObservable } from '../../../../src/schema/stixCyberObservable';
import { addDataTableOrderingValues } from '../../../../src/modules/dataTableView/dataTableView-ordering';

vi.mock('../../../../src/config/conf', async (importOriginal) => {
  const conf = await importOriginal<typeof import('../../../../src/config/conf')>();
  return { ...conf, isFeatureEnabled: vi.fn(conf.isFeatureEnabled) };
});

const enumValues = (schema: GraphQLSchema, name: string) => {
  const type = schema.getType(name);
  return isEnumType(type) ? type.getValues().map(({ value }) => value) : [];
};

describe('addDataTableOrderingValues, on the schema of the platform', () => {
  const schema = createSchema();

  it('should let the list of an entity type be sorted by every attribute a column can display', () => {
    expect(enumValues(schema, 'IntrusionSetsOrdering')).toEqual(expect.arrayContaining([
      // Already in the enum
      'name', 'created', 'modified', 'resource_level', 'primary_motivation', 'confidence', 'x_opencti_score', 'objectMarking', 'x_opencti_workflow_id', '_score',
      // Added: values of their own, multiple ones included, and the references the search engine can sort by
      'first_seen', 'last_seen', 'goals', 'aliases', 'secondary_motivations', 'createdBy', 'creator',
    ]));
    expect(enumValues(schema, 'MalwaresOrdering')).toEqual(expect.arrayContaining(['capabilities', 'implementation_languages', 'is_family', 'first_seen']));
  });

  it('should not let a list be sorted by what the search engine cannot sort', () => {
    const values = enumValues(schema, 'IntrusionSetsOrdering');
    // A long text is not indexed as a keyword, and these references have no sort script.
    ['description', 'objectLabel', 'externalReferences', 'objectOrganization'].forEach((value) => expect(values).not.toContain(value));
    // Custom fields are not in the data model.
    expect(values.some((value) => value.startsWith('x_opencti_cf_'))).toBe(false);
  });

  it('should add the attributes of all the types a list of several types can return', () => {
    const values = enumValues(schema, 'StixCoreObjectsOrdering');
    expect(values).toEqual(expect.arrayContaining(['goals', 'capabilities', 'x_opencti_cvss_base_score']));
  });

  it('should not change the lists of other objects', () => {
    expect(enumValues(schema, 'StixCoreRelationshipsOrdering')).not.toContain('goals');
    expect(enumValues(schema, 'UsersOrdering')).not.toContain('goals');
  });

  it('should find the GraphQL type of every entity type a list can display', () => {
    // Abstract types (e.g. Stix-Domain-Object, Container) are GraphQL interfaces.
    const graphqlTypes = new Set(Object.values(schema.getTypeMap()).filter((type) => isObjectType(type) || isInterfaceType(type)).map(({ name }) => name.toLowerCase()));
    const unknown = schemaAttributesDefinition.getRegisteredTypes()
      .filter((type) => isStixDomainObject(type) || isStixCyberObservable(type))
      .filter((type) => !graphqlTypes.has(type.replaceAll('-', '').toLowerCase()));
    expect(unknown).toEqual([]);
  });
});

describe('addDataTableOrderingValues, feature flag', () => {
  const schema = addDataTableOrderingValues(makeExecutableSchema({
    typeDefs: `
      enum IntrusionSetsOrdering { name }
      type IntrusionSet { id: ID! name: String }
      type IntrusionSetEdge { node: IntrusionSet! }
      type IntrusionSetConnection { edges: [IntrusionSetEdge] }
      type Query { intrusionSets(orderBy: IntrusionSetsOrdering): String }
    `,
    resolvers: { Query: { intrusionSets: (_: unknown, { orderBy }: { orderBy?: string }) => orderBy ?? 'default order' } },
  }));
  // The list of the fake schema returns a string: no entity type, so nothing would be added. Use the platform enum shape instead.
  const listSchema = addDataTableOrderingValues(makeExecutableSchema({
    typeDefs: `
      enum IntrusionSetsOrdering { name }
      type IntrusionSet { id: ID! name: String }
      type IntrusionSetEdge { node: IntrusionSet! }
      type IntrusionSetConnection { edges: [IntrusionSetEdge] order: String }
      type Query { intrusionSets(orderBy: IntrusionSetsOrdering): IntrusionSetConnection }
    `,
    resolvers: { Query: { intrusionSets: (_: unknown, { orderBy }: { orderBy?: string }) => ({ edges: [], order: orderBy ?? 'default order' }) } },
  }));
  const sortBy = async (value: string) => {
    const result = await graphql({ schema: listSchema, source: `{ intrusionSets(orderBy: ${value}) { order } }` });
    return result.errors ? result.errors[0].message : (result.data?.intrusionSets as { order: string }).order;
  };

  it('should ignore an added value on a nested list when the feature is disabled', async () => {
    const nestedSchema = addDataTableOrderingValues(makeExecutableSchema({
      typeDefs: `
        enum IntrusionSetsOrdering { name }
        type IntrusionSet { id: ID! name: String }
        type IntrusionSetEdge { node: IntrusionSet! }
        type IntrusionSetConnection { edges: [IntrusionSetEdge] order: String }
        type Vulnerability { id: ID! softwares(orderBy: IntrusionSetsOrdering): IntrusionSetConnection }
        type Query { vulnerability: Vulnerability intrusionSets(orderBy: IntrusionSetsOrdering): IntrusionSetConnection }
      `,
      resolvers: {
        Query: {
          vulnerability: () => ({ id: 'v1' }),
          intrusionSets: () => ({ edges: [], order: 'x' }),
        },
        Vulnerability: { softwares: (_: unknown, { orderBy }: { orderBy?: string }) => ({ edges: [], order: orderBy ?? 'default order' }) },
      },
    }));
    const nestedSortBy = async () => {
      const result = await graphql({ schema: nestedSchema, source: '{ vulnerability { softwares(orderBy: first_seen) { order } } }' });
      return (result.data?.vulnerability as { softwares: { order: string } }).softwares.order;
    };
    vi.mocked(isFeatureEnabled).mockReturnValue(true);
    expect(await nestedSortBy()).toBe('first_seen');
    vi.mocked(isFeatureEnabled).mockReturnValue(false);
    expect(await nestedSortBy()).toBe('default order');
  });

  it('should leave a list that returns no entity unchanged', () => {
    expect(enumValues(schema, 'IntrusionSetsOrdering')).toEqual(['name']);
  });

  it('should sort by an added value only when the feature is enabled', async () => {
    vi.mocked(isFeatureEnabled).mockReturnValue(true);
    expect(await sortBy('first_seen')).toBe('first_seen');
    vi.mocked(isFeatureEnabled).mockReturnValue(false);
    expect(await sortBy('first_seen')).toBe('default order');
    // The values the enum had keep working.
    expect(await sortBy('name')).toBe('name');
  });
});
