import { describe, it, expect } from 'vitest';
import gql from 'graphql-tag';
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
import { ADMIN_USER, testContext, USER_PARTICIPATE } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithSuccess, queryAsUser } from '../../utils/testQueryHelper';
import { elLoadById } from '../../../src/database/engine';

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
    expect(result.errors?.[0].extensions?.code).toEqual('UNSUPPORTED_ERROR');
  });
});
