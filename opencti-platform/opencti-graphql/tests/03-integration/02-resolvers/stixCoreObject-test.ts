import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import gql from 'graphql-tag';
import Upload from 'graphql-upload/Upload.mjs';
import {
  findUnknownStixCoreObjects,
  stixCoreObjectsDistribution,
  stixCoreObjectsDistributionByEntity,
  stixCoreObjectsMultiDistribution,
  stixCoreObjectsTimeSeriesByAuthor,
} from '../../../src/domain/stixCoreObject';
import { stixCyberObservableDistribution, stixCyberObservableDistributionByEntity, stixCyberObservablesTimeSeries } from '../../../src/domain/stixCyberObservable';
import { stixDomainObjectsDistributionByEntity, stixDomainObjectsTimeSeriesByAuthor } from '../../../src/domain/stixDomainObject';
import { distributionEntities } from '../../../src/database/middleware';
import { ADMIN_USER, getUserIdByEmail, testContext, USER_CONNECTOR, USER_DISINFORMATION_ANALYST, USER_PARTICIPATE } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithError, queryAsAdminWithSuccess, queryAsUser, queryAsUserWithSuccess } from '../../utils/testQueryHelper';
import { elLoadById } from '../../../src/database/engine';
import { MARKING_TLP_AMBER } from '../../../src/schema/identifier';
import { deleteFile, fileToReadStream } from '../../../src/database/file-storage';
import { createEntity, createRelation, deleteElementById, updateAttribute } from '../../../src/database/middleware';
import { createStatus, createStatusTemplate, statusDelete, statusTemplateDelete } from '../../../src/domain/status';
import { ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { StatusScope } from '../../../src/generated/graphql';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { ABSTRACT_STIX_RELATIONSHIP } from '../../../src/schema/general';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../src/schema/stixSightingRelationship';

describe('StixCoreObject resolver standard behavior', () => {
  it('findUnknownStixCoreObjects: should return unknown entities', async () => {
    const md5Hash = '757a71f0fbd6b3d993be2a213338d1f2';
    const malwareName = 'Paradise Ransomware';
    const locationName = 'france';
    const organizationAlias = 'Computer Incident';
    // no values provided
    let unknownValues = await findUnknownStixCoreObjects(testContext, ADMIN_USER, { values: [] });
    expect(unknownValues.length).toEqual(0);
    // some values are representative or hashes of a sco, some are unknown
    unknownValues = await findUnknownStixCoreObjects(testContext, ADMIN_USER, { values: ['unknownValue', locationName, md5Hash] });
    expect(unknownValues.length).toEqual(1);
    expect(unknownValues[0]).toEqual('unknownValue');
    // should be case insensitive
    unknownValues = await findUnknownStixCoreObjects(testContext, ADMIN_USER, { values: ['unknownValue', locationName.toUpperCase(), md5Hash] });
    expect(unknownValues.length).toEqual(1);
    expect(unknownValues[0]).toEqual('unknownValue');
    // some values are aliases
    unknownValues = await findUnknownStixCoreObjects(testContext, ADMIN_USER, { values: ['unknownValue', organizationAlias] });
    expect(unknownValues.length).toEqual(1);
    expect(unknownValues[0]).toEqual('unknownValue');
    // values returned in alphabetical order
    unknownValues = await findUnknownStixCoreObjects(testContext, ADMIN_USER, { values: [malwareName, 'aa', locationName, 'cc', 'bb'], orderBy: 'value', orderMode: 'asc' });
    expect(unknownValues.length).toEqual(3);
    expect(unknownValues).toEqual(['aa', 'bb', 'cc']);
  });
});

describe('stixCoreObjectsDistributionByEntity', () => {
  // Malware Paradise Ransomware (malware--faa5b705-cf44-4e50-8472-29e5fec43c3c)
  // has relationships with attack-patterns and intrusion-set in test data

  it('should return distribution of related entities by entity_type', async () => {
    const malware = await elLoadById(testContext, ADMIN_USER, 'malware--faa5b705-cf44-4e50-8472-29e5fec43c3c');
    expect(malware).toBeDefined();
    const distribution = await stixCoreObjectsDistributionByEntity(testContext, ADMIN_USER, {
      objectId: malware!.internal_id,
      field: 'entity_type',
      operation: 'count',
    });
    expect(distribution).toBeDefined();
    expect(distribution.length).toBeGreaterThan(0);
    const aggregationMap = new Map(distribution.map((i: { label: string; value: number }) => [i.label, i.value]));
    // Malware Paradise Ransomware is related to Attack-Patterns and Intrusion-Set
    expect(aggregationMap.get('Attack-Pattern')).toEqual(2);
    expect(aggregationMap.get('Intrusion-Set')).toEqual(1);
  });

  it('should throw ResourceNotFoundError for unknown objectId', async () => {
    await expect(stixCoreObjectsDistributionByEntity(testContext, ADMIN_USER, {
      objectId: '00000000-0000-0000-0000-000000000000',
      field: 'entity_type',
      operation: 'count',
    })).rejects.toThrow('Specified ids not found or restricted');
  });

  it('should support array of objectIds', async () => {
    const malware = await elLoadById(testContext, ADMIN_USER, 'malware--faa5b705-cf44-4e50-8472-29e5fec43c3c');
    expect(malware).toBeDefined();
    const distribution = await stixCoreObjectsDistributionByEntity(testContext, ADMIN_USER, {
      objectId: [malware!.internal_id],
      field: 'entity_type',
      operation: 'count',
    });
    expect(distribution).toBeDefined();
    expect(distribution.length).toEqual(6);
  });

  it('should scope a given regardingOf filter to the entity', async () => {
    // Keys come as arrays from the API: the entity id must still be injected in the regardingOf filter,
    // otherwise every object having a "uses" relationship with anything would be counted
    const malware = await elLoadById(testContext, ADMIN_USER, 'malware--faa5b705-cf44-4e50-8472-29e5fec43c3c');
    expect(malware).toBeDefined();
    const distribution = await stixCoreObjectsDistributionByEntity(testContext, ADMIN_USER, {
      objectId: malware!.internal_id,
      field: 'entity_type',
      operation: 'count',
      filters: {
        mode: 'and',
        filters: [{ key: ['regardingOf'], values: [{ key: 'relationship_type', values: ['uses'] }] }],
        filterGroups: [],
      },
    });
    const aggregationMap = new Map(distribution.map((i: { label: string; value: number }) => [i.label, i.value]));
    // Paradise Ransomware uses 2 attack patterns and is used by 1 intrusion set
    expect(aggregationMap).toEqual(new Map([['Attack-Pattern', 2], ['Intrusion-Set', 1]]));
  });

  it('should support limit option', async () => {
    const malware = await elLoadById(testContext, ADMIN_USER, 'malware--faa5b705-cf44-4e50-8472-29e5fec43c3c');
    expect(malware).toBeDefined();
    const distribution = await stixCoreObjectsDistributionByEntity(testContext, ADMIN_USER, {
      objectId: malware!.internal_id,
      field: 'entity_type',
      operation: 'count',
      limit: 1,
    });
    expect(distribution).toBeDefined();
    expect(distribution.length).toEqual(1);
  });

  it('should keep the order of a distribution out of its aggregation', async () => {
    // The order of the distribution APIs only sorts their result: any value must reach Elasticsearch unchanged
    const DISTRIBUTION_QUERY = gql`
      query StixCoreObjectsDistributionOrder($order: String) {
        stixCoreObjectsDistribution(field: "entity_type", operation: count, types: ["Stix-Domain-Object"], limit: 3, order: $order) {
          label
          value
        }
      }
    `;
    const withoutOrder = await queryAsAdminWithSuccess({ query: DISTRIBUTION_QUERY, variables: {} });
    const withUnknownOrder = await queryAsAdminWithSuccess({ query: DISTRIBUTION_QUERY, variables: { order: 'descending' } });
    expect(withoutOrder.data?.stixCoreObjectsDistribution.length).toEqual(3);
    expect(withUnknownOrder.data?.stixCoreObjectsDistribution).toEqual(withoutOrder.data?.stixCoreObjectsDistribution);
  });
});

describe('StixCoreObject externalReferences field', () => {
  // Malware Paradise Ransomware has 3 external references in test data
  const MALWARE_STIX_ID = 'malware--faa5b705-cf44-4e50-8472-29e5fec43c3c';
  const EXTERNAL_REFERENCES_QUERY = gql`
    query StixCoreObjectExternalReferences($id: String!, $first: Int, $after: ID) {
      stixCoreObject(id: $id) {
        externalReferences(first: $first, after: $after) {
          edges {
            cursor
            node {
              id
              created_at
            }
          }
          pageInfo {
            endCursor
            hasNextPage
            globalCount
          }
        }
      }
    }
  `;
  type ExternalReferencesPage = {
    edges: { cursor: string; node: { id: string; created_at: string | Date } }[];
    pageInfo: { endCursor: string; hasNextPage: boolean; globalCount: number };
  };
  const queryPage = async (variables: { first: number; after?: string }) => {
    const result = await queryAsAdminWithSuccess({ query: EXTERNAL_REFERENCES_QUERY, variables: { id: MALWARE_STIX_ID, ...variables } });
    return result.data?.stixCoreObject.externalReferences as ExternalReferencesPage;
  };

  it('should page through the external references with the cursor of the last one loaded', async () => {
    const firstPage = await queryPage({ first: 2 });
    const { globalCount } = firstPage.pageInfo;
    expect(globalCount).toBeGreaterThanOrEqual(3);
    expect(firstPage.edges.length).toEqual(2);
    expect(firstPage.pageInfo.hasNextPage).toEqual(true);

    const nextPage = await queryPage({ first: 100, after: firstPage.pageInfo.endCursor });
    expect(nextPage.edges.length).toEqual(globalCount - 2);
    expect(nextPage.pageInfo.hasNextPage).toEqual(false);
    // The total does not depend on the page
    expect(nextPage.pageInfo.globalCount).toEqual(globalCount);

    // Every reference is loaded once: no overlap between the pages
    const firstIds = firstPage.edges.map(({ node }) => node.id);
    const nextIds = nextPage.edges.map(({ node }) => node.id);
    expect(nextIds.some((id) => firstIds.includes(id))).toEqual(false);
    const allPagesIds = [...firstIds, ...nextIds];
    const allAtOnce = await queryPage({ first: 100 });
    expect(allPagesIds).toEqual(allAtOnce.edges.map(({ node }) => node.id));
  });

  it('should list the newest external references first', async () => {
    const page = await queryPage({ first: 100 });
    const creationDates = page.edges.map(({ node }) => new Date(node.created_at).getTime());
    const newestFirst = [...creationDates].sort((a, b) => b - a);
    expect(creationDates).toEqual(newestFirst);
  });

  describe('search', () => {
    const SEARCH_QUERY = gql`
      query StixCoreObjectExternalReferencesSearch($id: String!, $first: Int, $search: String) {
        stixCoreObject(id: $id) {
          externalReferences(first: $first, search: $search) {
            edges {
              node {
                id
                source_name
              }
            }
            pageInfo {
              globalCount
            }
          }
        }
      }
    `;
    type SearchPage = { edges: { node: { id: string; source_name: string } }[]; pageInfo: { globalCount: number } };
    const search = async (term: string | undefined, first = 100) => {
      const result = await queryAsAdminWithSuccess({ query: SEARCH_QUERY, variables: { id: MALWARE_STIX_ID, first, search: term } });
      return result.data?.stixCoreObject.externalReferences as SearchPage;
    };

    it('should only list the external references of the entity matching the search', async () => {
      const all = await search(undefined);
      expect(all.edges.length).toBeGreaterThanOrEqual(3);
      const { source_name: sourceName } = all.edges[0].node;
      const found = await search(sourceName);
      expect(found.edges.map(({ node }) => node.id)).toContain(all.edges[0].node.id);
      // The references of the entity matching are a part of its references: never another entity's ones
      const allIds = all.edges.map(({ node }) => node.id);
      expect(found.edges.every(({ node }) => allIds.includes(node.id))).toEqual(true);
      expect(found.pageInfo.globalCount).toEqual(found.edges.length);
    });

    it('should list no external reference when nothing matches the search', async () => {
      // A single token: a hyphenated or multi-word term is split into words, any of which can match (OR)
      const found = await search('zzqxnomatchxqzz');
      expect(found.edges.length).toEqual(0);
      expect(found.pageInfo.globalCount).toEqual(0);
    });

    it('should list all the external references without search', async () => {
      const all = await search(undefined);
      const emptySearch = await search('');
      expect(emptySearch.edges.length).toEqual(all.edges.length);
    });

    it('should page the results of a search', async () => {
      const all = await search(undefined);
      const { source_name: sourceName } = all.edges[0].node;
      const found = await search(sourceName);
      const firstResult = await search(sourceName, 1);
      expect(firstResult.edges.length).toEqual(1);
      expect(firstResult.pageInfo.globalCount).toEqual(found.pageInfo.globalCount);
    });
  });
});

describe('Distributions on the status', () => {
  // Each entity type has its own Status for a shared template: a distribution on the status must count a template once
  const DISTRIBUTION_QUERY = gql`
    query StixCoreObjectsDistributionStatus($types: [String], $filters: FilterGroup, $limit: Int) {
      stixCoreObjectsDistribution(field: "x_opencti_workflow_id", operation: count, types: $types, filters: $filters, limit: $limit) {
        label
        value
        entity {
          ... on Status {
            type
            template {
              id
              name
            }
          }
        }
      }
    }
  `;
  const suffix = Date.now();
  const templateIds: string[] = [];
  const statuses: { type: string; id: string }[] = [];
  const entities: { type: string; id: string }[] = [];
  const relationIds: string[] = [];
  const addEntity = async (type: string, statusId: string | undefined) => {
    const entity = await createEntity(testContext, ADMIN_USER, { name: `Status distribution ${type} ${entities.length} ${suffix}`, x_opencti_workflow_id: statusId }, type);
    entities.push({ type, id: entity.internal_id });
    return entity.internal_id;
  };
  const addStatus = async (type: string, templateId: string, scope = StatusScope.Global) => {
    const status = await createStatus(testContext, ADMIN_USER, type, { template_id: templateId, order: 99, scope });
    statuses.push({ type, id: status.id });
    return status.id;
  };

  beforeAll(async () => {
    const shared = await createStatusTemplate(testContext, ADMIN_USER, { name: `Shared ${suffix}`, color: '#000000' });
    const other = await createStatusTemplate(testContext, ADMIN_USER, { name: `Other ${suffix}`, color: '#ffffff' });
    templateIds.push(shared.id, other.id);
    // shared template: 2 Malware, 1 Campaign and 1 Organization, each type on its own Status
    const sharedMalware = await addStatus(ENTITY_TYPE_MALWARE, shared.id);
    const malware = await addEntity(ENTITY_TYPE_MALWARE, sharedMalware);
    const otherMalware = await addEntity(ENTITY_TYPE_MALWARE, sharedMalware);
    await addEntity(ENTITY_TYPE_CAMPAIGN, await addStatus(ENTITY_TYPE_CAMPAIGN, shared.id));
    const organization = await addEntity(ENTITY_TYPE_IDENTITY_ORGANIZATION, await addStatus(ENTITY_TYPE_IDENTITY_ORGANIZATION, shared.id));
    // another template: 2 Campaign on a single Status
    const otherCampaign = await addStatus(ENTITY_TYPE_CAMPAIGN, other.id);
    await addEntity(ENTITY_TYPE_CAMPAIGN, otherCampaign);
    await addEntity(ENTITY_TYPE_CAMPAIGN, otherCampaign);
    // relationships: 2 sightings, each on its own Status of the shared template (a global one and a request access one)
    // a relationship status is only kept by an update, not at creation
    const sightingStatuses = [
      await addStatus(STIX_SIGHTING_RELATIONSHIP, shared.id),
      await addStatus(STIX_SIGHTING_RELATIONSHIP, shared.id, StatusScope.RequestAccess),
    ];
    for (const [index, fromId] of [malware, otherMalware].entries()) {
      const sighting = await createRelation(testContext, ADMIN_USER, { fromId, toId: organization, relationship_type: STIX_SIGHTING_RELATIONSHIP });
      await updateAttribute(testContext, ADMIN_USER, sighting.internal_id, STIX_SIGHTING_RELATIONSHIP, [{ key: 'x_opencti_workflow_id', value: [sightingStatuses[index]] }]);
      relationIds.push(sighting.internal_id);
    }
  });

  afterAll(async () => {
    for (const id of relationIds) {
      await deleteElementById(testContext, ADMIN_USER, id, ABSTRACT_STIX_RELATIONSHIP);
    }
    for (const { type, id } of entities) {
      await deleteElementById(testContext, ADMIN_USER, id, type);
    }
    for (const { type, id } of statuses) {
      await statusDelete(testContext, ADMIN_USER, type, id);
    }
    for (const templateId of templateIds) {
      await statusTemplateDelete(testContext, ADMIN_USER, templateId);
    }
  });

  it('should count the statuses sharing a template in a single entry', async () => {
    const filters = { mode: 'and', filters: [{ key: 'id', values: entities.map((e) => e.id) }], filterGroups: [] };
    const result = await queryAsAdminWithSuccess({ query: DISTRIBUTION_QUERY, variables: { types: [ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_MALWARE], filters } });
    const distribution = result.data?.stixCoreObjectsDistribution;
    expect(distribution.map((d: { value: number; entity: { type: string; template: { name: string } } }) => [d.entity.template.name, d.entity.type, d.value])).toEqual([
      // the entry of a shared template is the Status holding the highest value
      [`Shared ${suffix}`, ENTITY_TYPE_MALWARE, 3],
      [`Other ${suffix}`, ENTITY_TYPE_CAMPAIGN, 2],
    ]);
  });

  it('should merge the statuses sharing a template before the limit', async () => {
    // without the second Malware, each Status of the shared template counts 1 and the other template counts 2:
    // only the merged total (3) puts the shared template first
    const [, otherMalware] = entities;
    const ids = entities.filter((e) => e.id !== otherMalware.id).map((e) => e.id);
    const filters = { mode: 'and', filters: [{ key: 'id', values: ids }], filterGroups: [] };
    const types = [ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_MALWARE, ENTITY_TYPE_IDENTITY_ORGANIZATION];
    const result = await queryAsAdminWithSuccess({ query: DISTRIBUTION_QUERY, variables: { types, filters, limit: 1 } });
    const distribution = result.data?.stixCoreObjectsDistribution;
    expect(distribution.map((d: { value: number; entity: { template: { name: string } } }) => [d.entity.template.name, d.value])).toEqual([[`Shared ${suffix}`, 3]]);
  });

  it('should count the relationship statuses sharing a template in a single entry', async () => {
    const RELATIONSHIPS_DISTRIBUTION_QUERY = gql`
      query StixRelationshipsDistributionStatus($relationshipTypes: [String], $filters: FilterGroup) {
        stixRelationshipsDistribution(field: "x_opencti_workflow_id", operation: count, relationship_type: $relationshipTypes, filters: $filters) {
          value
          entity {
            ... on Status {
              template {
                name
              }
            }
          }
        }
      }
    `;
    const filters = { mode: 'and', filters: [{ key: 'id', values: relationIds }], filterGroups: [] };
    const variables = { relationshipTypes: [STIX_SIGHTING_RELATIONSHIP], filters };
    const result = await queryAsAdminWithSuccess({ query: RELATIONSHIPS_DISTRIBUTION_QUERY, variables });
    const distribution = result.data?.stixRelationshipsDistribution;
    expect(distribution.map((d: { value: number; entity: { template: { name: string } } }) => [d.entity.template.name, d.value])).toEqual([[`Shared ${suffix}`, 2]]);
  });
});

describe('Distributions on relationship types', () => {
  const REF_DISTRIBUTION_QUERY = gql`
    query StixRefRelationshipsDistributionTypes($relationshipTypes: [String]) {
      stixRefRelationshipsDistribution(field: "entity_type", operation: count, relationship_type: $relationshipTypes) {
        label
        value
      }
    }
  `;
  const ENTITY_DISTRIBUTION_QUERY = gql`
    query StixCoreRelationshipsDistributionTypes($id: String!, $relationshipTypes: [String]) {
      stixCoreObject(id: $id) {
        stixCoreRelationshipsDistribution(field: "entity_type", operation: count, relationship_type: $relationshipTypes) {
          label
          value
        }
      }
    }
  `;
  const INVALID_TYPE_MESSAGE = 'Invalid argument: relationship_type is not a stix-relationship';
  // the message names the kind of relationship the query expects
  const INVALID_REF_TYPE_MESSAGE = 'Invalid argument: relationship_type is not a stix-ref-relationship';
  // Malware Paradise Ransomware, from the injected data
  const malwareId = 'malware--faa5b705-cf44-4e50-8472-29e5fec43c3c';

  it('rejects an invalid relationship type in distributions', async () => {
    const refResult = await queryAsAdmin({ query: REF_DISTRIBUTION_QUERY, variables: { relationshipTypes: ['Settings'] } });
    expect(refResult.errors?.[0].message).toEqual(INVALID_REF_TYPE_MESSAGE);
    expect(refResult.errors?.[0].extensions?.code).toEqual('BAD_USER_INPUT');
    // A core relationship type is not a ref relationship type
    const refWithCoreResult = await queryAsAdmin({ query: REF_DISTRIBUTION_QUERY, variables: { relationshipTypes: ['uses'] } });
    expect(refWithCoreResult.errors?.[0].message).toEqual(INVALID_REF_TYPE_MESSAGE);
    expect(refWithCoreResult.errors?.[0].extensions?.code).toEqual('BAD_USER_INPUT');
    const entityResult = await queryAsAdmin({ query: ENTITY_DISTRIBUTION_QUERY, variables: { id: malwareId, relationshipTypes: ['Settings'] } });
    expect(entityResult.errors?.[0].message).toEqual(INVALID_TYPE_MESSAGE);
    expect(entityResult.errors?.[0].extensions?.code).toEqual('BAD_USER_INPUT');
    // A ref relationship type is accepted on an entity, an internal one is not
    const entityWithRefResult = await queryAsAdmin({ query: ENTITY_DISTRIBUTION_QUERY, variables: { id: malwareId, relationshipTypes: ['object-marking'] } });
    expect(entityWithRefResult.errors).toBeUndefined();
    const entityWithInternalResult = await queryAsAdmin({ query: ENTITY_DISTRIBUTION_QUERY, variables: { id: malwareId, relationshipTypes: ['participate-to'] } });
    expect(entityWithInternalResult.errors?.[0].extensions?.code).toEqual('BAD_USER_INPUT');
  });

  it('accepts valid and empty relationship types in distributions', async () => {
    const refResult = await queryAsAdminWithSuccess({ query: REF_DISTRIBUTION_QUERY, variables: { relationshipTypes: ['object-marking'] } });
    expect(refResult.data?.stixRefRelationshipsDistribution).toBeDefined();
    const refDefaultResult = await queryAsAdminWithSuccess({ query: REF_DISTRIBUTION_QUERY, variables: {} });
    expect(refDefaultResult.data?.stixRefRelationshipsDistribution).toBeDefined();
    const entityResult = await queryAsAdminWithSuccess({ query: ENTITY_DISTRIBUTION_QUERY, variables: { id: malwareId, relationshipTypes: ['uses'] } });
    expect(entityResult.data?.stixCoreObject.stixCoreRelationshipsDistribution).toBeDefined();
    const entityDefaultResult = await queryAsAdminWithSuccess({ query: ENTITY_DISTRIBUTION_QUERY, variables: { id: malwareId } });
    expect(entityDefaultResult.data?.stixCoreObject.stixCoreRelationshipsDistribution).toBeDefined();
  });
});

describe('stixCoreObjectsTimeSeriesBreakdown', () => {
  const LABEL_ADD_QUERY = gql`
    mutation LabelAdd($input: LabelAddInput!) {
      labelAdd(input: $input) {
        id
      }
    }
  `;
  const LABEL_DELETE_QUERY = gql`
    mutation LabelDelete($id: ID!) {
      labelEdit(id: $id) {
        delete
      }
    }
  `;
  const ORGANIZATION_ADD_QUERY = gql`
    mutation OrganizationAdd($input: OrganizationAddInput!) {
      organizationAdd(input: $input) {
        id
      }
    }
  `;
  const ORGANIZATION_DELETE_QUERY = gql`
    mutation OrganizationDelete($id: ID!) {
      organizationDelete(id: $id)
    }
  `;
  const REPORT_ADD_QUERY = gql`
    mutation ReportAdd($input: ReportAddInput!) {
      reportAdd(input: $input) {
        id
      }
    }
  `;
  const REPORT_DELETE_QUERY = gql`
    mutation ReportDelete($id: ID!) {
      reportEdit(id: $id) {
        delete
      }
    }
  `;
  const VOCABULARY_ADD_QUERY = gql`
    mutation VocabularyAdd($input: VocabularyAddInput!) {
      vocabularyAdd(input: $input) {
        id
      }
    }
  `;
  const VOCABULARY_DELETE_QUERY = gql`
    mutation VocabularyDelete($id: ID!) {
      vocabularyDelete(id: $id)
    }
  `;
  const BREAKDOWN_QUERY = gql`
    query StixCoreObjectsTimeSeriesBreakdown(
      $field: String!
      $dateAttribute: String
      $startDate: DateTime!
      $endDate: DateTime
      $interval: String!
      $limit: Int
      $orderMode: OrderingMode
      $includeOther: Boolean
      $types: [String]
      $filters: FilterGroup
    ) {
      stixCoreObjectsTimeSeriesBreakdown(
        field: $field
        dateAttribute: $dateAttribute
        startDate: $startDate
        endDate: $endDate
        interval: $interval
        limit: $limit
        orderMode: $orderMode
        includeOther: $includeOther
        types: $types
        filters: $filters
      ) {
        truncated
        dates
        series {
          label
          total
          isOther
          entity {
            ... on Label {
              value
            }
            ... on Organization {
              name
            }
          }
          values
        }
      }
    }
  `;
  type Serie = { label: string; total: number; isOther: boolean; entity: { value?: string; name?: string } | null; values: number[] };
  const LABELS = { a: 'bkd-int-a', b: 'bkd-int-b', c: 'bkd-int-c' };
  // Reports (label, creation date, marking): a=3, b=2, c=1 and one report without label, over January to March 2021.
  // Their author, the report of b of February and the report without label are amber: a user of the green group
  // reads 5 reports out of 7 (a=3, b=1, c=1, from January to March 2, 1 and 2), and not their author.
  const REPORTS: { label: keyof typeof LABELS | null; created: string; marking: string | null }[] = [
    { label: 'a', created: '2021-01-10T12:00:00.000Z', marking: null },
    { label: 'a', created: '2021-01-20T12:00:00.000Z', marking: null },
    { label: 'a', created: '2021-02-10T12:00:00.000Z', marking: null },
    { label: 'b', created: '2021-02-20T12:00:00.000Z', marking: MARKING_TLP_AMBER },
    { label: 'b', created: '2021-03-10T12:00:00.000Z', marking: null },
    { label: 'c', created: '2021-03-20T12:00:00.000Z', marking: null },
    { label: null, created: '2021-01-25T12:00:00.000Z', marking: MARKING_TLP_AMBER },
  ];
  let organizationId: string;
  const labelIds: Record<string, string> = {};
  const reportIds: string[] = [];

  type Breakdown = { truncated: boolean; dates: (Date | string)[]; series: Serie[] };
  const breakdownRequest = (variables: Record<string, unknown>) => ({
    query: BREAKDOWN_QUERY,
    variables: {
      dateAttribute: 'created',
      startDate: '2021-01-01T00:00:00.000Z',
      endDate: '2021-03-31T23:59:59.999Z',
      interval: 'month',
      types: ['Report'],
      // Isolate the reports of this test from the ones of the other tests
      filters: { mode: 'and', filters: [{ key: ['createdBy'], values: [organizationId] }], filterGroups: [] },
      ...variables,
    },
  });
  const breakdown = async (variables: Record<string, unknown>) => {
    const result = await queryAsAdminWithSuccess(breakdownRequest(variables));
    // DateTime values are Date objects when the query runs in process, ISO strings over HTTP
    return result.data?.stixCoreObjectsTimeSeriesBreakdown as Breakdown;
  };
  // As a user of the green group, who reads neither the amber reports nor their amber author
  const breakdownAsGreenUser = async (variables: Record<string, unknown>) => {
    const result = await queryAsUserWithSuccess(USER_PARTICIPATE, breakdownRequest(variables));
    return result.data?.stixCoreObjectsTimeSeriesBreakdown as Breakdown;
  };
  const sumOf = (serie: Serie) => serie.values.reduce((total, value) => total + value, 0);
  const expectBreakdownError = (variables: Record<string, unknown>, message: string) => {
    const request = {
      query: BREAKDOWN_QUERY,
      variables: { dateAttribute: 'created', startDate: '2021-01-01T00:00:00.000Z', interval: 'month', types: ['Report'], ...variables },
    };
    return queryAsAdminWithError(request, message, 'FUNCTIONAL_ERROR');
  };

  beforeAll(async () => {
    const organization = await queryAsAdminWithSuccess({
      query: ORGANIZATION_ADD_QUERY,
      variables: { input: { name: 'bkd-int-author', objectMarking: [MARKING_TLP_AMBER] } },
    });
    organizationId = organization.data?.organizationAdd.id;
    for (const [key, value] of Object.entries(LABELS)) {
      const label = await queryAsAdminWithSuccess({ query: LABEL_ADD_QUERY, variables: { input: { value } } });
      labelIds[key] = label.data?.labelAdd.id;
    }
    for (let i = 0; i < REPORTS.length; i += 1) {
      const { label, created, marking } = REPORTS[i];
      const report = await queryAsAdminWithSuccess({
        query: REPORT_ADD_QUERY,
        variables: {
          input: {
            name: `bkd-int-report-${i}`,
            published: created,
            created,
            report_types: ['threat-report'],
            createdBy: organizationId,
            objectLabel: label ? [labelIds[label]] : [],
            objectMarking: marking ? [marking] : [],
          },
        },
      });
      reportIds.push(report.data?.reportAdd.id);
    }
  });

  afterAll(async () => {
    for (let i = 0; i < reportIds.length; i += 1) {
      await queryAsAdminWithSuccess({ query: REPORT_DELETE_QUERY, variables: { id: reportIds[i] } });
    }
    for (const id of Object.values(labelIds)) {
      await queryAsAdminWithSuccess({ query: LABEL_DELETE_QUERY, variables: { id } });
    }
    if (organizationId) {
      await queryAsAdminWithSuccess({ query: ORGANIZATION_DELETE_QUERY, variables: { id: organizationId } });
    }
  });

  it('should break down by label in descending order', async () => {
    const { truncated, dates, series } = await breakdown({ field: 'objectLabel', orderMode: 'desc', limit: 2 });
    expect(series.map((s) => s.entity?.value)).toEqual([LABELS.a, LABELS.b]);
    expect(series.map((s) => s.total)).toEqual([3, 2]);
    expect(series.map((s) => s.isOther)).toEqual([false, false]);
    // The label c is left out by the limit
    expect(truncated).toEqual(true);
    series.forEach((serie) => expect(sumOf(serie)).toEqual(serie.total));
    // One point per month, from January to March, on dates shared by every serie
    expect(dates.map((date) => new Date(date).toISOString())).toEqual(['2021-01-01T00:00:00.000Z', '2021-02-01T00:00:00.000Z', '2021-03-01T00:00:00.000Z']);
    expect(series[0].values).toEqual([2, 1, 0]);
    expect(series[1].values).toEqual([0, 1, 1]);
    // With a limit above the number of labels, nothing is left out and the unlabeled report is not a serie
    const all = await breakdown({ field: 'objectLabel', orderMode: 'desc', limit: 10 });
    expect(all.truncated).toEqual(false);
    expect(all.series.map((s) => s.entity?.value)).toEqual([LABELS.a, LABELS.b, LABELS.c]);
  });

  it('should break down with many values for the series kept, the other values in Other', async () => {
    // 3 labels for 1 series
    const { truncated, series } = await breakdown({ field: 'objectLabel', orderMode: 'desc', limit: 1, includeOther: true });
    expect(truncated).toEqual(true);
    expect(series.map((s) => s.entity?.value ?? s.label)).toEqual([LABELS.a, 'Other']);
    expect(series[0].values).toEqual([2, 1, 0]);
    expect(series[0].total).toEqual(3);
    // Other: the reports of the labels b and c, and the unlabeled report
    expect(series[1].values).toEqual([1, 1, 2]);
    expect(series[1].total).toEqual(4);
  });

  it('should count an entity in the series of each of its values, and never in Other with one of them', async () => {
    // A report of March with the labels a and b: a=4, b=3, c=1
    const report = await queryAsAdminWithSuccess({
      query: REPORT_ADD_QUERY,
      variables: {
        input: {
          name: 'bkd-int-report-two-labels',
          published: '2021-03-25T12:00:00.000Z',
          created: '2021-03-25T12:00:00.000Z',
          report_types: ['threat-report'],
          createdBy: organizationId,
          objectLabel: [labelIds.a, labelIds.b],
        },
      },
    });
    const reportId = report.data?.reportAdd.id;
    try {
      // Only a is selected: the report is in its series, not in Other, which still counts b of February and
      // March, c and the unlabeled report, as without the report
      const top = await breakdown({ field: 'objectLabel', orderMode: 'desc', limit: 1, includeOther: true });
      expect(top.series.map((s) => [s.entity?.value ?? s.label, s.total, s.values])).toEqual([
        [LABELS.a, 4, [2, 1, 1]],
        ['Other', 4, [1, 1, 2]],
      ]);
      // a and b are selected: the report is counted in both, the totals add up to one more than the 8 reports
      const both = await breakdown({ field: 'objectLabel', orderMode: 'desc', limit: 2, includeOther: true });
      expect(both.series.map((s) => [s.entity?.value ?? s.label, s.total, s.values])).toEqual([
        [LABELS.a, 4, [2, 1, 1]],
        [LABELS.b, 3, [0, 1, 2]],
        ['Other', 2, [1, 0, 1]],
      ]);
      expect(both.series.reduce((sum, s) => sum + s.total, 0)).toEqual(REPORTS.length + 2);
    } finally {
      await queryAsAdminWithSuccess({ query: REPORT_DELETE_QUERY, variables: { id: reportId } });
    }
  });

  it('should break down by label in ascending order', async () => {
    const { truncated, series } = await breakdown({ field: 'objectLabel', orderMode: 'asc', limit: 2 });
    expect(series.map((s) => s.entity?.value)).toEqual([LABELS.c, LABELS.b]);
    expect(series.map((s) => s.total)).toEqual([1, 2]);
    expect(series.map((s) => s.isOther)).toEqual([false, false]);
    expect(truncated).toEqual(true);
    series.forEach((serie) => expect(sumOf(serie)).toEqual(serie.total));
  });

  it('should add the Other serie for the entities outside of the selected series', async () => {
    // desc: Other counts the report of the label c and the unlabeled report
    const desc = await breakdown({ field: 'objectLabel', orderMode: 'desc', limit: 2, includeOther: true });
    expect(desc.series.map((s) => s.isOther)).toEqual([false, false, true]);
    expect(desc.series.slice(0, 2).map((s) => s.entity?.value)).toEqual([LABELS.a, LABELS.b]);
    const descOther = desc.series[2];
    expect(descOther.label).toEqual('Other');
    expect(descOther.entity).toBeNull();
    expect(descOther.total).toEqual(2);
    expect(sumOf(descOther)).toEqual(2);
    expect(descOther.values).toEqual([1, 0, 1]);
    // asc: Other counts the reports of the label a and the unlabeled report
    const asc = await breakdown({ field: 'objectLabel', orderMode: 'asc', limit: 2, includeOther: true });
    expect(asc.series.map((s) => s.isOther)).toEqual([false, false, true]);
    expect(asc.series.slice(0, 2).map((s) => s.entity?.value)).toEqual([LABELS.c, LABELS.b]);
    expect(asc.series[2].total).toEqual(4);
    expect(sumOf(asc.series[2])).toEqual(4);
  });

  it('should break down by a scalar field', async () => {
    const byType = await breakdown({ field: 'entity_type' });
    expect(byType.truncated).toEqual(false);
    expect(byType.series.map((s) => [s.label, s.total, s.entity])).toEqual([['Report', REPORTS.length, null]]);
    expect(sumOf(byType.series[0])).toEqual(REPORTS.length);
    const byReportType = await breakdown({ field: 'report_types' });
    expect(byReportType.series.map((s) => [s.label, s.total])).toEqual([['threat-report', REPORTS.length]]);
  });

  it('should count a vocabulary value indexed with an uppercase letter in its own series only', async () => {
    // `bkd-ᴀ` (small capital) is indexed as `bkd-A`, which a term query would look for as `bkd-a`, another value.
    // A report keeps only the values of its vocabulary: both are added to it first.
    const vocabularyIds: string[] = [];
    const reportIdsOfValues: string[] = [];
    try {
      for (const name of ['bkd-ᴀ', 'bkd-a']) {
        const vocabulary = await queryAsAdminWithSuccess({ query: VOCABULARY_ADD_QUERY, variables: { input: { name, category: 'report_types_ov' } } });
        vocabularyIds.push(vocabulary.data?.vocabularyAdd.id);
      }
      const added = [{ type: 'bkd-ᴀ', created: '2021-02-15T12:00:00.000Z' }, { type: 'bkd-a', created: '2021-03-15T12:00:00.000Z' }, { type: 'bkd-a', created: '2021-03-16T12:00:00.000Z' }];
      for (let i = 0; i < added.length; i += 1) {
        const { type, created } = added[i];
        const report = await queryAsAdminWithSuccess({
          query: REPORT_ADD_QUERY,
          variables: { input: { name: `bkd-int-report-vocabulary-${i}`, published: created, created, report_types: [type], createdBy: organizationId } },
        });
        reportIdsOfValues.push(report.data?.reportAdd.id);
      }
      const { series } = await breakdown({ field: 'report_types', orderMode: 'desc', limit: 10, includeOther: true });
      expect(Object.fromEntries(series.map((s) => [s.label, [s.total, s.values]]))).toEqual({
        'threat-report': [REPORTS.length, [3, 2, 2]],
        'bkd-ᴀ': [1, [0, 1, 0]],
        'bkd-a': [2, [0, 0, 2]],
        Other: [0, [0, 0, 0]],
      });
      // Left out of the series, the value is counted in Other, and the other value is not
      const top = await breakdown({ field: 'report_types', orderMode: 'desc', limit: 2, includeOther: true });
      expect(top.series.map((s) => [s.label, s.total, s.values])).toEqual([
        ['threat-report', REPORTS.length, [3, 2, 2]],
        ['bkd-a', 2, [0, 0, 2]],
        ['Other', 1, [0, 1, 0]],
      ]);
    } finally {
      for (const id of reportIdsOfValues) {
        await queryAsAdminWithSuccess({ query: REPORT_DELETE_QUERY, variables: { id } });
      }
      for (const id of vocabularyIds) {
        await queryAsAdminWithSuccess({ query: VOCABULARY_DELETE_QUERY, variables: { id } });
      }
    }
  });

  it('should not count the entities above the markings of the user, neither in the series nor in Other', async () => {
    // The top label is the same for both: Other loses the amber reports of February (b) and January (no label)
    const top = await breakdownAsGreenUser({ field: 'objectLabel', orderMode: 'desc', limit: 1, includeOther: true });
    expect(top.truncated).toEqual(true);
    expect(top.series.map((s) => [s.entity?.value ?? s.label, s.total, s.values])).toEqual([
      [LABELS.a, 3, [2, 1, 0]],
      // [1, 1, 2] for the admin
      ['Other', 2, [0, 0, 2]],
    ]);
    // The series of b loses its amber report; b and c then tie, so the series are compared by label
    const all = await breakdownAsGreenUser({ field: 'objectLabel', orderMode: 'desc', limit: 10, includeOther: true });
    expect(all.truncated).toEqual(false);
    expect(Object.fromEntries(all.series.map((s) => [s.entity?.value ?? s.label, [s.total, s.values]]))).toEqual({
      [LABELS.a]: [3, [2, 1, 0]],
      [LABELS.b]: [1, [0, 0, 1]],
      [LABELS.c]: [1, [0, 0, 1]],
      // The only report without any of the labels is amber
      Other: [0, [0, 0, 0]],
    });
    const byType = await breakdownAsGreenUser({ field: 'entity_type' });
    expect(byType.series.map((s) => [s.label, s.total, s.values])).toEqual([['Report', 5, [2, 1, 2]]]);
  });

  it('should break down by an author the user cannot read as a restricted entity', async () => {
    const asAdmin = await breakdown({ field: 'createdBy' });
    expect(asAdmin.series.map((s) => [s.label, s.entity?.name, s.total, s.values])).toEqual([[organizationId, 'bkd-int-author', 7, [3, 2, 2]]]);
    // The reports the user reads are counted, under the id of their author, which is restricted
    const asGreenUser = await breakdownAsGreenUser({ field: 'createdBy' });
    expect(asGreenUser.series.map((s) => [s.label, s.entity?.name, s.total, s.values])).toEqual([[organizationId, 'Restricted', 5, [2, 1, 2]]]);
  });

  it('should refuse a field that cannot be broken down', async () => {
    const message = 'Time series breakdown does not support this field for these entity types';
    const { errors } = await expectBreakdownError({ field: 'objects' }, message);
    expect(errors?.[0].extensions?.data).toMatchObject({ reason: 'unsupported_field', field: 'objects', types: ['Report'] });
    await expectBreakdownError({ field: 'externalReferences' }, message);
  });

  it('should refuse a date attribute that is not a date of the types, without sending the request', async () => {
    const message = 'Time series breakdown does not support this date attribute for these types';
    for (const dateAttribute of ['name', 'description', 'report_types', 'first_seen']) {
      const { errors } = await expectBreakdownError({ field: 'objectLabel', dateAttribute }, message);
      // Refused before any request to the engine: the error holds the refusal only, never the request
      expect(errors?.[0].extensions?.data).toMatchObject({ reason: 'unsupported_date_attribute', dateAttribute, types: ['Report'] });
      expect(errors?.[0].extensions?.data).not.toHaveProperty('query');
    }
  });

  it('should refuse an invalid limit', async () => {
    const message = 'Time series breakdown limit must be an integer between 1 and the maximum';
    await expectBreakdownError({ field: 'objectLabel', limit: 0 }, message);
    const { errors } = await expectBreakdownError({ field: 'objectLabel', limit: 51 }, message);
    expect(errors?.[0].extensions?.data).toMatchObject({ reason: 'invalid_limit', limit: 51, max: 50 });
  });
});

describe('timeSeriesBreakdownFields', () => {
  const FIELDS_QUERY = gql`
    query TimeSeriesBreakdownFields($perspective: WidgetPerspective!, $types: [String!]) {
      timeSeriesBreakdownFields(perspective: $perspective, types: $types)
    }
  `;
  const fieldsOf = async (perspective: string, types?: string[]) => {
    const result = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: FIELDS_QUERY, variables: { perspective, types } });
    return result.data?.timeSeriesBreakdownFields as string[];
  };

  it('should give any user the fields the editor offers, read from the schema', async () => {
    expect(await fieldsOf('entities', ['Report'])).toEqual(expect.arrayContaining(['createdBy', 'objectLabel', 'objectMarking', 'creator_id', 'report_types']));
    expect(await fieldsOf('entities', ['Report'])).not.toContain('entity_type');
    expect(await fieldsOf('entities')).toContain('entity_type');
    expect(await fieldsOf('relationships', ['uses'])).toEqual(expect.arrayContaining(['fromTypes', 'toTypes']));
    expect(await fieldsOf('audits')).toEqual(['event_type', 'event_scope', 'user_id', 'group_ids', 'organization_ids', 'entity_type', 'context_data.entity_type']);
  });
});

describe('StixCoreObjects export resolvers', () => {
  const EXPORT_CONNECTOR_ID = '4f7b3c1e-2a9d-4e8b-9c6f-1d2e3f4a5b6c';
  const EXPORT_CONNECTOR_NAME = 'TestExportConnector';
  const LIST_EXPORT_CONTEXT = { entity_type: 'Report' };

  const REGISTER_CONNECTOR_QUERY = gql`
    mutation RegisterConnector($input: RegisterConnectorInput) {
      registerConnector(input: $input) {
        id
      }
    }
  `;
  const DELETE_CONNECTOR_QUERY = gql`
    mutation ConnectorDeletionMutation($id: ID!) {
      deleteConnector(id: $id)
    }
  `;
  const CREATE_MALWARE_QUERY = gql`
    mutation MalwareAdd($input: MalwareAddInput!) {
      malwareAdd(input: $input) {
        id
      }
    }
  `;
  const DELETE_STIX_CORE_OBJECT_QUERY = gql`
    mutation StixCoreObjectDelete($id: ID!) {
      stixCoreObjectEdit(id: $id) {
        delete
      }
    }
  `;
  const EXPORTS_ASK_QUERY = gql`
    mutation StixCoreObjectsExportAsk($input: StixCoreObjectsExportAskInput!) {
      stixCoreObjectsExportAsk(input: $input) {
        id
        name
        uploadStatus
      }
    }
  `;
  const EXPORTS_PUSH_QUERY = gql`
    mutation StixCoreObjectsExportPush($entity_type: String!, $file: Upload!, $file_markings: [String]!) {
      stixCoreObjectsExportPush(entity_type: $entity_type, file: $file, file_markings: $file_markings)
    }
  `;
  const EXPORT_ASK_QUERY = gql`
    mutation StixCoreObjectExportAsk($id: ID!, $input: ExportAskInput!) {
      stixCoreObjectEdit(id: $id) {
        exportAsk(input: $input) {
          id
          name
          uploadStatus
        }
      }
    }
  `;
  const EXPORT_PUSH_QUERY = gql`
    mutation StixCoreObjectExportPush($id: ID!, $file: Upload!) {
      stixCoreObjectEdit(id: $id) {
        exportPush(file: $file)
      }
    }
  `;
  const EXPORT_FILES_QUERY = gql`
    query StixCoreObjectsExportFiles($exportContext: ExportContext!, $first: Int) {
      stixCoreObjectsExportFiles(exportContext: $exportContext, first: $first) {
        edges {
          node {
            id
            name
            uploadStatus
            metaData {
              creator_id
            }
          }
        }
      }
    }
  `;

  type ExportFile = { id: string; name: string; uploadStatus: string; metaData?: { creator_id?: string } };
  type ExportContext = { entity_type: string; entity_id?: string };
  const listExportFiles = async (user: typeof USER_CONNECTOR | null, exportContext: ExportContext) => {
    const request = { query: EXPORT_FILES_QUERY, variables: { exportContext, first: 500 } };
    const result = user ? await queryAsUserWithSuccess(user, request) : await queryAsAdminWithSuccess(request);
    return result.data?.stixCoreObjectsExportFiles.edges.map((e: { node: ExportFile }) => e.node) as ExportFile[];
  };
  const toUpload = (fileName: string) => {
    const readStream = fileToReadStream('./tests/data/', 'poisonivy.json', fileName, 'application/json');
    const fileUpload = { ...readStream, encoding: 'utf8' };
    const upload = new Upload();
    upload.promise = new Promise((executor) => {
      executor(fileUpload);
    });
    upload.file = fileUpload;
    return upload;
  };
  // The applicant and bypass users see the export, other users allowed to get exports do not
  const expectOnlyVisibleToApplicant = async (exportContext: ExportContext, predicate: (f: ExportFile) => boolean) => {
    const applicantFiles = await listExportFiles(USER_DISINFORMATION_ANALYST, exportContext);
    expect(applicantFiles.find(predicate)).toBeDefined();
    const otherUserFiles = await listExportFiles(USER_CONNECTOR, exportContext);
    expect(otherUserFiles.find(predicate)).toBeUndefined();
    const adminFiles = await listExportFiles(null, exportContext);
    expect(adminFiles.find(predicate)).toBeDefined();
    return applicantFiles.find(predicate);
  };

  let applicantId: string;
  let malwareId: string;
  const exportFilePaths: string[] = [];

  beforeAll(async () => {
    applicantId = await getUserIdByEmail(USER_DISINFORMATION_ANALYST.email);
    // An alive export connector is required for the export ask to create a work
    await queryAsUserWithSuccess(USER_CONNECTOR, {
      query: REGISTER_CONNECTOR_QUERY,
      variables: {
        input: {
          id: EXPORT_CONNECTOR_ID,
          name: EXPORT_CONNECTOR_NAME,
          type: 'INTERNAL_EXPORT_FILE',
          scope: ['application/json'],
          auto: false,
          only_contextual: false,
        },
      },
    });
    const malware = await queryAsAdminWithSuccess({
      query: CREATE_MALWARE_QUERY,
      variables: { input: { name: 'Malware for export tests' } },
    });
    malwareId = malware.data?.malwareAdd.id;
  });

  afterAll(async () => {
    for (let i = 0; i < exportFilePaths.length; i += 1) {
      await deleteFile(testContext, ADMIN_USER, exportFilePaths[i]);
    }
    if (malwareId) {
      await queryAsAdminWithSuccess({ query: DELETE_STIX_CORE_OBJECT_QUERY, variables: { id: malwareId } });
    }
    // Deleting the connector also deletes its works
    await queryAsAdminWithSuccess({ query: DELETE_CONNECTOR_QUERY, variables: { id: EXPORT_CONNECTOR_ID } });
  });

  describe('list export', () => {
    let exportFileName: string;
    let exportWorkId: string;

    it('stixCoreObjectsExportAsk: should create an export work for the asking user', async () => {
      const result = await queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST, {
        query: EXPORTS_ASK_QUERY,
        variables: {
          input: {
            format: 'application/json',
            exportType: 'simple',
            contentMaxMarkings: [],
            fileMarkings: [],
            exportContext: LIST_EXPORT_CONTEXT,
          },
        },
      });
      const askedFiles = result.data?.stixCoreObjectsExportAsk;
      expect(askedFiles.length).toEqual(1);
      expect(askedFiles[0].name).toContain(`(${EXPORT_CONNECTOR_NAME})_Report_simple.json`);
      expect(askedFiles[0].uploadStatus).not.toEqual('complete');
      exportFileName = askedFiles[0].name;
      exportWorkId = askedFiles[0].id;
    });

    it('stixCoreObjectsExportFiles: should only list the ongoing export to the user who asked for it', async () => {
      await expectOnlyVisibleToApplicant(LIST_EXPORT_CONTEXT, (f) => f.id === exportWorkId);
    });

    it('stixCoreObjectsExportPush: should register the user who asked for the export as file creator', async () => {
      // The export connector pushes the generated file with its own user
      const pushResult = await queryAsUserWithSuccess(USER_CONNECTOR, {
        query: EXPORTS_PUSH_QUERY,
        variables: { entity_type: LIST_EXPORT_CONTEXT.entity_type, file: toUpload(exportFileName), file_markings: [] },
      });
      expect(pushResult.data?.stixCoreObjectsExportPush).toEqual(true);
      exportFilePaths.push(`export/${LIST_EXPORT_CONTEXT.entity_type}/${exportFileName}`);

      const isGeneratedFile = (f: ExportFile) => f.name === exportFileName && f.uploadStatus === 'complete';
      const applicantFile = await expectOnlyVisibleToApplicant(LIST_EXPORT_CONTEXT, isGeneratedFile);
      expect(applicantFile?.metaData?.creator_id).toEqual(applicantId);
    });
  });

  describe('entity export', () => {
    let exportContext: ExportContext;
    let exportFileName: string;
    let exportWorkId: string;

    it('exportAsk: should create an export work for the asking user', async () => {
      exportContext = { entity_type: 'Malware', entity_id: malwareId };
      const result = await queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST, {
        query: EXPORT_ASK_QUERY,
        variables: {
          id: malwareId,
          input: { format: 'application/json', exportType: 'simple', contentMaxMarkings: [], fileMarkings: [] },
        },
      });
      const askedFiles = result.data?.stixCoreObjectEdit.exportAsk;
      expect(askedFiles.length).toEqual(1);
      expect(askedFiles[0].name).toContain(`(${EXPORT_CONNECTOR_NAME})_Malware-Malware for export tests_simple.json`);
      expect(askedFiles[0].uploadStatus).not.toEqual('complete');
      exportFileName = askedFiles[0].name;
      exportWorkId = askedFiles[0].id;
    });

    it('stixCoreObjectsExportFiles: should only list the ongoing entity export to the user who asked for it', async () => {
      await expectOnlyVisibleToApplicant(exportContext, (f) => f.id === exportWorkId);
    });

    it('exportPush: should register the user who asked for the export as file creator', async () => {
      // The export connector pushes the generated file with its own user
      const pushResult = await queryAsUserWithSuccess(USER_CONNECTOR, {
        query: EXPORT_PUSH_QUERY,
        variables: { id: malwareId, file: toUpload(exportFileName) },
      });
      expect(pushResult.data?.stixCoreObjectEdit.exportPush).toEqual(true);
      exportFilePaths.push(`export/Malware/${malwareId}/${exportFileName}`);

      const isGeneratedFile = (f: ExportFile) => f.name === exportFileName && f.uploadStatus === 'complete';
      const applicantFile = await expectOnlyVisibleToApplicant(exportContext, isGeneratedFile);
      expect(applicantFile?.metaData?.creator_id).toEqual(applicantId);
    });
  });
});

describe('regardingOf on the channel side of publishes', () => {
  const CHANNEL_TYPE = 'Twitter';
  const CHANNEL_ADD_QUERY = gql`
    mutation ChannelAdd($input: ChannelAddInput!) {
      channelAdd(input: $input) { id }
    }
  `;
  const CHANNEL_DELETE_QUERY = gql`
    mutation ChannelDelete($id: ID!) {
      channelDelete(id: $id)
    }
  `;
  const MEDIA_CONTENT_ADD_QUERY = gql`
    mutation MediaContentAdd($input: MediaContentAddInput) {
      stixCyberObservableAdd(type: "Media-Content", MediaContent: $input) { id }
    }
  `;
  const OBSERVABLE_DELETE_QUERY = gql`
    mutation ObservableDelete($id: ID!) {
      stixCyberObservableEdit(id: $id) { delete }
    }
  `;
  const RELATION_ADD_QUERY = gql`
    mutation RelationAdd($input: StixCoreRelationshipAddInput!) {
      stixCoreRelationshipAdd(input: $input) { id }
    }
  `;
  const CHANNELS_QUERY = gql`
    query Channels($filters: FilterGroup) {
      stixCoreObjects(filters: $filters, first: 50) {
        edges { node { id ... on Channel { channel_types } } }
      }
    }
  `;
  const DISTRIBUTION_QUERY = gql`
    query ChannelTypesDistribution($filters: FilterGroup) {
      stixCoreObjectsDistribution(field: "channel_types", operation: count, filters: $filters) {
        label
        value
      }
    }
  `;
  let publishingChannelId: string;
  let otherChannelId: string;
  let mediaContentId: string;

  const channelFilters = (regardingOfFilter: any) => ({
    mode: 'and',
    filters: [{ key: ['entity_type'], values: ['Channel'] }, regardingOfFilter],
    filterGroups: [],
  });
  const dynamicRegardingOf = () => ({
    key: ['dynamicRegardingOf'],
    values: [
      { key: 'relationship_type', values: ['publishes'] },
      {
        key: 'dynamic',
        values: [{
          mode: 'and',
          filters: [{ key: ['entity_type'], values: ['Media-Content'] }, { key: ['ids'], values: [mediaContentId] }],
          filterGroups: [],
        }],
      },
    ],
  });
  const regardingOf = () => ({
    key: ['regardingOf'],
    values: [{ key: 'id', values: [mediaContentId] }, { key: 'relationship_type', values: ['publishes'] }],
  });

  beforeAll(async () => {
    const publishingChannel = await queryAsAdminWithSuccess({
      query: CHANNEL_ADD_QUERY,
      variables: { input: { name: 'regarding-of-publishing-channel', channel_types: [CHANNEL_TYPE] } },
    });
    publishingChannelId = publishingChannel.data?.channelAdd.id;
    const otherChannel = await queryAsAdminWithSuccess({
      query: CHANNEL_ADD_QUERY,
      variables: { input: { name: 'regarding-of-other-channel', channel_types: [CHANNEL_TYPE] } },
    });
    otherChannelId = otherChannel.data?.channelAdd.id;
    const mediaContent = await queryAsAdminWithSuccess({
      query: MEDIA_CONTENT_ADD_QUERY,
      variables: { input: { url: 'https://regarding-of-publishes.test/media' } },
    });
    mediaContentId = mediaContent.data?.stixCyberObservableAdd.id;
    await queryAsAdminWithSuccess({
      query: RELATION_ADD_QUERY,
      variables: { input: { fromId: publishingChannelId, toId: mediaContentId, relationship_type: 'publishes' } },
    });
  });

  afterAll(async () => {
    await queryAsAdminWithSuccess({ query: CHANNEL_DELETE_QUERY, variables: { id: publishingChannelId } });
    await queryAsAdminWithSuccess({ query: CHANNEL_DELETE_QUERY, variables: { id: otherChannelId } });
    await queryAsAdminWithSuccess({ query: OBSERVABLE_DELETE_QUERY, variables: { id: mediaContentId } });
  });

  it('should list only the channel publishing the media content', async () => {
    for (const filter of [regardingOf(), dynamicRegardingOf()]) {
      const result = await queryAsAdminWithSuccess({ query: CHANNELS_QUERY, variables: { filters: channelFilters(filter) } });
      expect(result.data?.stixCoreObjects.edges.map((e: any) => e.node)).toEqual([{ id: publishingChannelId, channel_types: [CHANNEL_TYPE] }]);
    }
  });

  it('should distribute the channel types of the channels publishing the media content', async () => {
    const direct = await queryAsAdminWithSuccess({
      query: DISTRIBUTION_QUERY,
      variables: { filters: channelFilters({ key: ['ids'], values: [publishingChannelId] }) },
    });
    for (const filter of [regardingOf(), dynamicRegardingOf()]) {
      const result = await queryAsAdminWithSuccess({ query: DISTRIBUTION_QUERY, variables: { filters: channelFilters(filter) } });
      const distribution = result.data?.stixCoreObjectsDistribution;
      expect(distribution).toHaveLength(1);
      expect(distribution[0].value).toEqual(1);
      expect(distribution).toEqual(direct.data?.stixCoreObjectsDistribution);
    }
  });
});

describe('aggregation types restricted to STIX objects', () => {
  const INTERNAL_TYPE = 'Settings';
  const labels = (distribution: { label: string }[]) => distribution.map((d) => d.label);

  it('rejects a list made only of non STIX types in distributions', async () => {
    // sanity check: the internal type is aggregated when asked through the generic entry point
    const baseline = await distributionEntities(testContext, ADMIN_USER, [INTERNAL_TYPE], { field: 'entity_type' });
    expect(labels(baseline)).toContain(INTERNAL_TYPE);

    await expect(async () => stixCoreObjectsDistribution(testContext, ADMIN_USER, { field: 'entity_type', operation: 'count', types: [INTERNAL_TYPE] })).rejects.toThrow('Incorrect types');
    await expect(async () => stixCyberObservableDistribution(testContext, ADMIN_USER, { field: 'entity_type', operation: 'count', types: [INTERNAL_TYPE] })).rejects.toThrow('Incorrect types');
    await expect(async () => {
      const multi = await stixCoreObjectsMultiDistribution(testContext, ADMIN_USER, {
        field: 'entity_type',
        operation: 'count',
        distributionParameters: [{ types: [INTERNAL_TYPE] }],
      });
      return multi[0].data;
    }).rejects.toThrow('Incorrect types');
  });

  const timeArgs = { field: 'created_at', operation: 'count', interval: 'month', startDate: '2020-01-01T00:00:00.000Z', endDate: '2030-01-01T00:00:00.000Z' };
  const entityArgs = { field: 'entity_type', operation: 'count', objectId: ['some-id'], relationship_type: ['related-to'] };
  const AGGREGATIONS: [string, (types: string[]) => Promise<unknown>][] = [
    ['stixDomainObjectsDistributionByEntity', async (types) => stixDomainObjectsDistributionByEntity(testContext, ADMIN_USER, { ...entityArgs, types })],
    ['stixDomainObjectsTimeSeriesByAuthor', async (types) => stixDomainObjectsTimeSeriesByAuthor(testContext, ADMIN_USER, { ...timeArgs, authorId: 'some-id', types })],
    ['stixCyberObservablesTimeSeries', async (types) => stixCyberObservablesTimeSeries(testContext, ADMIN_USER, { ...timeArgs, types })],
    ['stixCyberObservableDistributionByEntity', async (types) => stixCyberObservableDistributionByEntity(testContext, ADMIN_USER, { ...entityArgs, types })],
    ['stixCoreObjectsTimeSeriesByAuthor', async (types) => stixCoreObjectsTimeSeriesByAuthor(testContext, ADMIN_USER, { ...timeArgs, authorId: 'some-id', types })],
    ['stixCoreObjectsDistributionByEntity', async (types) => stixCoreObjectsDistributionByEntity(testContext, ADMIN_USER, { ...entityArgs, types })],
  ];
  it.each(AGGREGATIONS)('%s rejects a list made only of non STIX types', async (_name, call) => {
    await expect(async () => call([INTERNAL_TYPE])).rejects.toThrow('Incorrect types');
  });

  it('keeps the STIX types of a distribution', async () => {
    const core = await stixCoreObjectsDistribution(testContext, ADMIN_USER, { field: 'entity_type', operation: 'count', types: [INTERNAL_TYPE, 'Stix-Domain-Object'] });
    expect(labels(core)).not.toContain(INTERNAL_TYPE);
  });
});

describe('stixCoreObjectsDistribution field validation', () => {
  const DISTRIBUTION_FIELD_QUERY = gql`
    query StixCoreObjectsDistributionField($field: String!) {
      stixCoreObjectsDistribution(field: $field, operation: count, types: ["Stix-Domain-Object"], limit: 3) {
        label
        value
      }
    }
  `;
  it.each(['entity_type', 'created-by.internal_id', 'x_opencti_cf_unknown', 'x_mitre_id', 'latitude'])('accepts the distribution field %s', async (field) => {
    await queryAsAdminWithSuccess({ query: DISTRIBUTION_FIELD_QUERY, variables: { field } });
  });
  it('rejects a restricted distribution field for a non-admin user', async () => {
    const result = await queryAsUser(USER_PARTICIPATE, { query: DISTRIBUTION_FIELD_QUERY, variables: { field: 'user_email' } });
    expect(result.errors?.length).toEqual(1);
    expect(result.errors?.[0].extensions?.code).toEqual('BAD_USER_INPUT_ERROR');
  });
});
