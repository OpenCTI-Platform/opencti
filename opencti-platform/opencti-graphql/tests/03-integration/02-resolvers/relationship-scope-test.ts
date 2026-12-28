import { describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import stixCoreObjectResolvers from '../../../src/resolvers/stixCoreObject';
import { UNTIL_END_STR } from '../../../src/utils/format';

const REF_DISTRIBUTION_QUERY = gql`
  query RefDistributionDefaultScope($field: String!, $relationship_type: [String]) {
    stixRefRelationshipsDistribution(field: $field, operation: count, relationship_type: $relationship_type, isTo: true, toTypes: ["Group"]) {
      label
      entity {
        __typename
      }
    }
  }
`;

const TIME_SERIES_RANGE = { operation: 'count', startDate: '2020-01-01T00:00:00.000Z', endDate: UNTIL_END_STR, interval: 'year' };

describe('Relationship scope of aggregations', () => {
  it('does not aggregate internal relationships by default', async () => {
    const result = await queryAsAdmin({ query: REF_DISTRIBUTION_QUERY, variables: { field: 'internal_id' } });
    expect(result.errors).toBeUndefined();
    const groupBuckets = (result.data?.stixRefRelationshipsDistribution ?? []).filter((d: any) => d.entity?.__typename === 'Group');
    expect(groupBuckets).toEqual([]);
  });

  it('does not aggregate internal relationships by default on an entity', async () => {
    const resolver = stixCoreObjectResolvers.StixCoreObject.stixCoreRelationshipsDistribution;
    const context = { ...testContext, user: ADMIN_USER };
    const args = { field: 'internal_id', operation: 'count', isTo: true, toTypes: ['Group'], endDate: UNTIL_END_STR };
    const buckets = await resolver({ id: ADMIN_USER.id }, args, context);
    expect(buckets).toEqual([]);
  });

  it('accepts the sighting and ref relationship types on an entity, and refuses the internal ones', async () => {
    const resolver = stixCoreObjectResolvers.StixCoreObject.stixCoreRelationshipsDistribution;
    const context = { ...testContext, user: ADMIN_USER };
    const baseArgs = { field: 'internal_id', operation: 'count', isTo: true, toTypes: ['Group'], endDate: UNTIL_END_STR };
    await expect(resolver({ id: ADMIN_USER.id }, { ...baseArgs, relationship_type: ['stix-sighting-relationship'] }, context)).resolves.toBeDefined();
    await expect(resolver({ id: ADMIN_USER.id }, { ...baseArgs, relationship_type: ['object-marking'] }, context)).resolves.toBeDefined();
    expect(() => resolver({ id: ADMIN_USER.id }, { ...baseArgs, relationship_type: ['participate-to'] }, context)).toThrow('relationship_type is not a stix-relationship');
  });

  it('refuses an internal relationship type in a multi time series parameter', async () => {
    const MULTI = gql`
      query MultiTimeSeriesScope($operation: StatsOperation!, $startDate: DateTime!, $endDate: DateTime, $interval: String!, $timeSeriesParameters: [StixRelationshipsTimeSeriesParameters]) {
        stixRelationshipsMultiTimeSeries(operation: $operation, startDate: $startDate, endDate: $endDate, interval: $interval, timeSeriesParameters: $timeSeriesParameters) {
          data { date value }
        }
      }
    `;
    const result = await queryAsAdmin({
      query: MULTI,
      variables: { ...TIME_SERIES_RANGE, timeSeriesParameters: [{ field: 'created_at', relationship_type: ['participate-to'] }] },
    });
    expect(result.errors?.[0].message).toEqual('Invalid argument: relationship_type is not a stix-relationship');
  });

  it('refuses an internal relationship type in a core multi time series parameter', async () => {
    const MULTI = gql`
      query CoreMultiTimeSeriesScope($operation: StatsOperation!, $startDate: DateTime!, $endDate: DateTime, $interval: String!, $timeSeriesParameters: [StixCoreRelationshipsTimeSeriesParameters]) {
        stixCoreRelationshipsMultiTimeSeries(operation: $operation, startDate: $startDate, endDate: $endDate, interval: $interval, timeSeriesParameters: $timeSeriesParameters) {
          data { date value }
        }
      }
    `;
    const result = await queryAsAdmin({
      query: MULTI,
      variables: { ...TIME_SERIES_RANGE, timeSeriesParameters: [{ field: 'created_at', relationship_type: ['participate-to'] }] },
    });
    expect(result.errors?.[0].message).toEqual('Invalid argument: relationship_type is not a stix-core-relationship');
  });

  it('refuses an internal relationship type in the core time series', async () => {
    const SERIES = gql`
      query CoreTimeSeriesScope($field: String!, $operation: StatsOperation!, $startDate: DateTime!, $endDate: DateTime, $interval: String!, $relationship_type: [String]) {
        stixCoreRelationshipsTimeSeries(field: $field, operation: $operation, startDate: $startDate, endDate: $endDate, interval: $interval, relationship_type: $relationship_type) {
          date
          value
        }
      }
    `;
    const result = await queryAsAdmin({
      query: SERIES,
      variables: { ...TIME_SERIES_RANGE, field: 'created_at', relationship_type: ['participate-to'] },
    });
    expect(result.errors?.[0].message).toEqual('Invalid argument: relationship_type is not a stix-core-relationship');
  });
});
