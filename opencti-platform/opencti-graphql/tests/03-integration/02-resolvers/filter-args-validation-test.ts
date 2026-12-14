import { describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { print } from 'graphql';
import { adminQueryWithError as queryAsAdminWithError, queryAsAdminWithSuccess, queryAsUser } from '../../utils/testQueryHelper';
import { UNSUPPORTED_ERROR, FORBIDDEN_ACCESS } from '../../../src/config/errors';
import { createUnauthenticatedClient, executeInternalQuery, USER_PARTICIPATE } from '../../utils/testQuery';

const queryAsAnonymous = async (request: { query: any; variables: any }) => {
  return executeInternalQuery(createUnauthenticatedClient(), print(request.query), request.variables);
};

const groupOf = (key: string, values: unknown[] = ['Malware']) => ({
  mode: 'and',
  filters: [{ key: [key], values }],
  filterGroups: [],
});

const NOT_FILTERABLE_MESSAGE = 'Incorrect filter keys not filterable';

const STIX_CORE_OBJECTS_QUERY = gql`
  query StixCoreObjectsFilterArgs($filters: FilterGroup) {
    stixCoreObjects(filters: $filters, first: 5) {
      edges { node { id } }
    }
  }
`;
const DISTRIBUTION_QUERY = gql`
  query StixCoreObjectsDistributionFilterArgs($filters: FilterGroup) {
    stixCoreObjectsDistribution(field: "entity_type", operation: count, filters: $filters) {
      label
      value
    }
  }
`;
const MULTI_DISTRIBUTION_QUERY = gql`
  query StixCoreObjectsMultiDistributionFilterArgs($distributionParameters: StixCoreObjectsDistributionParameters) {
    stixCoreObjectsMultiDistribution(field: "entity_type", operation: count, distributionParameters: $distributionParameters) {
      data { label }
    }
  }
`;
const STIX_RELATIONSHIPS_QUERY = gql`
  query StixRelationshipsFilterArgs($dynamicFrom: FilterGroup) {
    stixRelationships(dynamicFrom: $dynamicFrom, first: 5) {
      edges { node { id } }
    }
  }
`;

describe('Filter arguments validation at the API boundary', () => {
  it('should reject a non filterable key in a top level filters argument', async () => {
    await queryAsAdminWithError(
      { query: STIX_CORE_OBJECTS_QUERY, variables: { filters: groupOf('x_opencti_graph_data') } },
      NOT_FILTERABLE_MESSAGE,
      UNSUPPORTED_ERROR,
    );
  });

  it('should reject a non filterable key in the filters of a distribution', async () => {
    await queryAsAdminWithError(
      { query: DISTRIBUTION_QUERY, variables: { filters: groupOf('x_opencti_graph_data') } },
      NOT_FILTERABLE_MESSAGE,
      UNSUPPORTED_ERROR,
    );
  });

  it('should reject a non filterable key in a filter group nested in an input object', async () => {
    await queryAsAdminWithError(
      {
        query: MULTI_DISTRIBUTION_QUERY,
        variables: { distributionParameters: { filters: groupOf('x_opencti_graph_data') } },
      },
      NOT_FILTERABLE_MESSAGE,
      UNSUPPORTED_ERROR,
    );
  });

  it('should reject a non filterable key in a dynamic filters argument', async () => {
    await queryAsAdminWithError(
      { query: STIX_RELATIONSHIPS_QUERY, variables: { dynamicFrom: groupOf('x_opencti_graph_data') } },
      NOT_FILTERABLE_MESSAGE,
      UNSUPPORTED_ERROR,
    );
  });

  it('should reject a wildcard key outside the relation keys (#20945)', async () => {
    await queryAsAdminWithError(
      { query: STIX_CORE_OBJECTS_QUERY, variables: { filters: { mode: 'and', filters: [{ key: ['context_data.*'], values: ['x'], operator: 'match' }], filterGroups: [] } } },
      NOT_FILTERABLE_MESSAGE,
      UNSUPPORTED_ERROR,
    );
  });

  it('should reject a dotted key resolving to a non filterable sub-field (#20945)', async () => {
    await queryAsAdminWithError(
      { query: STIX_CORE_OBJECTS_QUERY, variables: { filters: groupOf('draft_change.draft_updates_patch', ['x']) } },
      NOT_FILTERABLE_MESSAGE,
      UNSUPPORTED_ERROR,
    );
  });

  it('should accept a relation key with a wildcard (#20945)', async () => {
    const { data } = await queryAsAdminWithSuccess({
      query: STIX_CORE_OBJECTS_QUERY,
      variables: { filters: groupOf('rel_object-label.*', ['label-id']) },
    });
    expect(data?.stixCoreObjects.edges).toBeDefined();
  });

  it('should accept the filters built for a draft list (#20945)', async () => {
    const filters = {
      mode: 'and',
      filters: [
        { key: ['entity_type'], values: ['Stix-Core-Object'], operator: 'eq', mode: 'or' },
        { key: ['draft_ids'], values: ['00000000-0000-4000-8000-000000000000'] },
        { key: ['draft_change'], operator: 'not_nil', values: [] },
      ],
      filterGroups: [],
    };
    const { data } = await queryAsAdminWithSuccess({ query: STIX_CORE_OBJECTS_QUERY, variables: { filters } });
    expect(data?.stixCoreObjects.edges).toEqual([]);
  });

  it('should accept a filterable key', async () => {
    const { data } = await queryAsAdminWithSuccess({
      query: STIX_CORE_OBJECTS_QUERY,
      variables: { filters: groupOf('entity_type') },
    });
    expect(data?.stixCoreObjects.edges).toBeDefined();
  });

  it('should accept a regardingOf filter with its relationship_type sub-filter', async () => {
    const filters = {
      mode: 'and',
      filters: [{ key: ['regardingOf'], values: [{ key: 'relationship_type', values: ['uses'] }] }],
      filterGroups: [],
    };
    const { data } = await queryAsAdminWithSuccess({ query: STIX_CORE_OBJECTS_QUERY, variables: { filters } });
    expect(data?.stixCoreObjects).toBeDefined();
  });

  it('should accept a dynamicFrom filter group with an entity_type filter', async () => {
    const { data } = await queryAsAdminWithSuccess({
      query: STIX_RELATIONSHIPS_QUERY,
      variables: { dynamicFrom: groupOf('entity_type', ['Intrusion-Set']) },
    });
    expect(data?.stixRelationships).toBeDefined();
  });

  describe('with a user who is not an administrator', () => {
    const RETENTION_RULES_QUERY = gql`
      query RetentionRulesFilterArgs($filters: FilterGroup) {
        retentionRules(filters: $filters, first: 5) {
          edges { node { id } }
        }
      }
    `;
    it('should reject user_email in a top level filters argument', async () => {
      const result = await queryAsUser(USER_PARTICIPATE.client, { query: STIX_CORE_OBJECTS_QUERY, variables: { filters: groupOf('user_email', ['admin@opencti.io']) } });
      expect(result.errors?.[0].message).toContain('Restricted filter keys');
      expect(result.errors?.[0].extensions?.code).toBe(UNSUPPORTED_ERROR);
    });
    it('should reject a non filterable key for this user too', async () => {
      const result = await queryAsUser(USER_PARTICIPATE.client, { query: STIX_CORE_OBJECTS_QUERY, variables: { filters: groupOf('x_opencti_graph_data') } });
      expect(result.errors?.[0].message).toContain(NOT_FILTERABLE_MESSAGE);
      expect(result.errors?.[0].extensions?.code).toBe(UNSUPPORTED_ERROR);
    });
    it('should check the capability of the field before the filters', async () => {
      // the filters check runs inside the auth check: a user who cannot read the field gets FORBIDDEN_ACCESS, not a filters error
      const result = await queryAsUser(USER_PARTICIPATE.client, { query: RETENTION_RULES_QUERY, variables: { filters: groupOf('x_opencti_graph_data') } });
      expect(result.errors?.[0].extensions?.code).toBe(FORBIDDEN_ACCESS);
    });
  });

  describe('without any user, on a public field', () => {
    const PUBLIC_STREAMS_QUERY = gql`
      query StreamCollectionsFilterArgs($filters: FilterGroup) {
        streamCollections(filters: $filters, first: 5) {
          edges { node { id } }
        }
      }
    `;
    it('should reject a non filterable key', async () => {
      const result = await queryAsAnonymous({ query: PUBLIC_STREAMS_QUERY, variables: { filters: groupOf('x_opencti_graph_data') } });
      expect(result.errors?.[0].message).toContain(NOT_FILTERABLE_MESSAGE);
      expect(result.errors?.[0].extensions?.code).toBe(UNSUPPORTED_ERROR);
    });
    it('should reject user_email, as a caller with no capability', async () => {
      const result = await queryAsAnonymous({ query: PUBLIC_STREAMS_QUERY, variables: { filters: groupOf('user_email', ['admin@opencti.io']) } });
      expect(result.errors?.[0].message).toContain('Restricted filter keys');
      expect(result.errors?.[0].extensions?.code).toBe(UNSUPPORTED_ERROR);
    });
  });
});
