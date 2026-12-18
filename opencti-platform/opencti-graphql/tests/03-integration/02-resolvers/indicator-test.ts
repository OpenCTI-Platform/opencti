import { describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { ENTITY_DOMAIN_NAME } from '../../../src/schema/stixCyberObservable';
import { MARKING_TLP_GREEN } from '../../../src/schema/identifier';
import type { BasicNodeEdge } from '../../../src/types/store';
import type { BasicStoreEntityIndicator } from '../../../src/modules/indicator/indicator-types';
import { queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import type { DecayHistory } from '../../../src/modules/decayRule/decayRule-domain';
import { BUILT_IN_DECAY_RULE_DOMAIN_NAME } from '../../../src/modules/decayRule/decayRule-domain';

const LIST_QUERY = gql`
    query indicators(
        $first: Int
        $after: ID
        $orderBy: IndicatorsOrdering
        $orderMode: OrderingMode
        $filters: FilterGroup
        $search: String
    ) {
        indicators(
            first: $first
            after: $after
            orderBy: $orderBy
            orderMode: $orderMode
            filters: $filters
            search: $search
        ) {
            edges {
                node {
                    id
                    standard_id
                    name
                    description
                }
            }
        }
    }
`;

const READ_QUERY = gql`
    query indicator($id: String!) {
        indicator(id: $id) {
            id
            standard_id
            name
            description
            toStix
            x_opencti_observable_values {
              type
              value
            }
            decay_base_score
            decay_base_score_date
            decay_applied_rule {
                decay_rule_id
                decay_lifetime
                decay_pound
                decay_points
                decay_revoke_score
            }
            decay_history {
                updated_at
                score
            }
            decayLiveDetails {
                live_score
                live_points {
                    updated_at
                    score
                }
            }
            decayChartData {
                live_score_serie {
                    updated_at
                    score
                }
            }
        }
    }
`;

const CREATE_QUERY = gql`
    mutation IndicatorAdd($input: IndicatorAddInput!) {
        indicatorAdd(input: $input) {
            id
            name
            description
            x_opencti_observable_values {
              type
              value
            }
            observables {
                edges {
                    node {
                        id
                        standard_id
                    }
                }
            }
        }
    }
`;

const UPDATE_QUERY = gql`
  mutation IndicatorFieldPatch($id: ID!, $input: [EditInput!]!) {
    indicatorFieldPatch(id: $id, input: $input) {
      id
      name
      standard_id
      pattern
    }
  }
`;

describe('Indicator resolver standard behavior', () => {
  let firstIndicatorInternalId: string;
  let secondIndicatorInternalId: string;
  let indicatorStixId = 'indicator--f6ad652c-166a-43e6-98b8-8ff078e2349f';
  const indicatorForTestName = 'Indicator in indicator-test';

  it('should not create indicator with score value higher than 100', async () => {
    // Create the indicator
    const INDICATOR_TO_CREATE = {
      input: {
        name: indicatorForTestName,
        stix_id: indicatorStixId,
        pattern: "[domain-name:value = 'www.payah.rest']",
        pattern_type: 'stix',
        x_opencti_score: 142,
      },
    };
    const indicator = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: INDICATOR_TO_CREATE,
    });
    expect(indicator.errors?.[0]?.message).toEqual('The score should be an integer between 0 and 100');
  });
  it('should indicator created', async () => {
    // Create the indicator
    const INDICATOR_TO_CREATE = {
      input: {
        name: indicatorForTestName,
        stix_id: indicatorStixId,
        description: 'Indicator created for test purpose that will be deleted at the end of this test file.',
        pattern: "[domain-name:value = 'www.payah.rest']",
        pattern_type: 'stix',
        x_opencti_main_observable_type: ENTITY_DOMAIN_NAME,
      },
    };
    const indicator = await queryAsAdminWithSuccess({
      query: CREATE_QUERY,
      variables: INDICATOR_TO_CREATE,
    });
    expect(indicator.data?.indicatorAdd).toBeDefined();
    expect(indicator.data?.indicatorAdd.name).toEqual(indicatorForTestName);
    expect(indicator.data?.indicatorAdd.observables.edges.length).toEqual(0);
    expect(indicator.data?.indicatorAdd.x_opencti_observable_values).toBeDefined();
    const observablesValues = indicator.data?.indicatorAdd.x_opencti_observable_values;
    expect(observablesValues?.[0].type).toEqual('Domain-Name');
    expect(observablesValues?.[0].value).toEqual('www.payah.rest');
    firstIndicatorInternalId = indicator.data?.indicatorAdd.id;
  });
  it('should indicator with same name be created also (no upsert) (see issues/5819)', async () => {
    const INDICATOR_TO_CREATE = {
      input: {
        name: indicatorForTestName,
        description: 'Indicator that should be created as new and not upsert even if name already exists.',
        pattern: "[domain-name:value = 'www.test2.rest']", // pattern is different so it should be a new indicator
        pattern_type: 'stix',
        x_opencti_main_observable_type: ENTITY_DOMAIN_NAME,
      },
    };
    const indicator = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: INDICATOR_TO_CREATE,
    });
    expect(indicator.data?.indicatorAdd).toBeDefined();
    expect(indicator.data?.indicatorAdd.name).toEqual(indicatorForTestName);
    expect(indicator.data?.indicatorAdd.observables.edges.length).toEqual(0);
    expect(indicator.data?.indicatorAdd.x_opencti_observable_values).toBeDefined();
    const observablesValues = indicator.data?.indicatorAdd.x_opencti_observable_values;
    expect(observablesValues?.[0].type).toEqual('Domain-Name');
    expect(observablesValues?.[0].value).toEqual('www.test2.rest');
    expect(indicator.data?.indicatorAdd.id, 'A new indicator should be created, if not it is an upsert and it is a bug').not.toEqual(firstIndicatorInternalId);
    secondIndicatorInternalId = indicator.data?.indicatorAdd.id;
  });

  it('should indicator with same pattern be upsert (not created)', async () => {
    // Create the indicator
    const INDICATOR_TO_CREATE = {
      input: {
        name: `New name for ${indicatorForTestName}`, // name is different
        description: 'Indicator that should be upsert from the first one created on this test.',
        pattern: "[domain-name:value = 'www.payah.rest']", // same pattern as first creation test
        pattern_type: 'stix',
        x_opencti_main_observable_type: ENTITY_DOMAIN_NAME,
      },
    };
    const indicator = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: INDICATOR_TO_CREATE,
    });
    expect(indicator.data?.indicatorAdd).toBeDefined();
    expect(indicator.data?.indicatorAdd.name).toEqual(`New name for ${indicatorForTestName}`);
    expect(indicator.data?.indicatorAdd.observables.edges.length).toEqual(0);
    expect(indicator.data?.indicatorAdd.id).toEqual(firstIndicatorInternalId);
    expect(indicator.data?.indicatorAdd.id).toEqual(firstIndicatorInternalId);
  });

  it('should indicator loaded by internal id, with decay data', async () => {
    const queryResult = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: firstIndicatorInternalId } });
    expect(queryResult.data?.indicator).toBeDefined();
    expect(queryResult.data?.indicator.id).toEqual(firstIndicatorInternalId);
    expect(queryResult.data?.indicator.toStix.length).toBeGreaterThan(5);

    // Validating some Decay rule data in indicator.
    expect(queryResult.data?.indicator.decay_applied_rule).toBeDefined();
    const decayRule = queryResult.data?.indicator.decay_applied_rule;
    expect(decayRule.decay_lifetime).toBe(BUILT_IN_DECAY_RULE_DOMAIN_NAME.decay_lifetime); // Domain name decay rule
    expect(decayRule.decay_revoke_score).toBe(BUILT_IN_DECAY_RULE_DOMAIN_NAME.decay_revoke_score); // Domain name decay rule

    expect(queryResult.data?.indicator.decay_base_score).toBe(50);
    const startDecayDate: Date = queryResult.data?.indicator.decay_base_score_date;
    expect(startDecayDate.getTime() / 10000).toBeCloseTo(new Date().getTime() / 10000, 0); // approximately now

    const historyRecords: DecayHistory[] = queryResult.data?.indicator.decay_history;
    expect(historyRecords.length).toBe(1); // just created, should just have creation date

    const decayLiveDetails = queryResult.data?.indicator.decayLiveDetails;
    expect(decayLiveDetails.live_score).toBeLessThanOrEqual(50); // default score is 50
    expect(decayLiveDetails.live_points.length).toBe(1);

    expect(queryResult.data?.indicator.decayChartData.live_score_serie.length).toBe(51); // all scores from 50 -> 0
  });
  it('should indicator loaded by stix id', async () => {
    const queryResult = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: indicatorStixId } });
    expect(queryResult.data?.indicator).toBeDefined();
    expect(queryResult.data?.indicator.id).toEqual(firstIndicatorInternalId);
  });
  it('should list indicators', async () => {
    const queryResult = await queryAsAdminWithSuccess({ query: LIST_QUERY, variables: { first: 50 } });
    const indicatorList: [] = queryResult.data?.indicators.edges;
    expect(indicatorList).toBeDefined();
    if (indicatorList) {
      const indicatorCreatedEarlier = indicatorList.find((indicator: BasicNodeEdge<BasicStoreEntityIndicator>) => indicator.node.name === indicatorForTestName);
      expect(indicatorCreatedEarlier).toBeDefined();
    }
  });
  it('should not update indicator with score negative value and value higher than 100', async () => {
    const queryResulAbove100 = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: firstIndicatorInternalId, input: { key: 'x_opencti_score', value: ['142'] } },
    });
    expect(queryResulAbove100.errors).toBeDefined();
    expect(queryResulAbove100.errors?.[0].message).toBe('The score should be an integer between 0 and 100');
    const queryResultBelow0 = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: firstIndicatorInternalId, input: { key: 'x_opencti_score', value: ['-42'] } },
    });
    expect(queryResultBelow0.errors).toBeDefined();
    expect(queryResultBelow0.errors?.[0].message).toBe('The score should be an integer between 0 and 100');
  });
  it('should not update indicator with incorrectly formatted pattern', async () => {
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: firstIndicatorInternalId, input: { key: 'pattern', value: ["[domain-name:value &&& 'www.wrong.pattern']"] } },
    });
    expect(queryResult.errors).toBeDefined();
    expect(queryResult.errors?.[0].message).toBe('Indicator of type stix is not correctly formatted.');
    const errorData = queryResult.errors?.[0].extensions?.data as { doc_code?: string; reason?: string } | undefined;
    expect(errorData?.doc_code).toBe('INCORRECT_INDICATOR_FORMAT');
    expect(errorData?.reason).toMatch(/^ValueError: /);
  });
  it('should not create a sigma indicator with an invalid id, and name the reason', async () => {
    const queryResult = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: {
        input: {
          name: 'Sigma indicator with an invalid id',
          pattern_type: 'sigma',
          pattern: [
            'title: Sigma indicator with an invalid id',
            'id: not-a-uuid',
            'status: test',
            'logsource:',
            '  category: process_creation',
            '  product: windows',
            'detection:',
            '  selection:',
            '    Image|endswith: \'\\evil.exe\'',
            '  condition: selection',
            'level: high',
          ].join('\n'),
          x_opencti_main_observable_type: 'StixFile',
        },
      },
    });
    expect(queryResult.errors).toBeDefined();
    expect(queryResult.errors?.[0].message).toBe('Indicator of type sigma is not correctly formatted.');
    const errorData = queryResult.errors?.[0].extensions?.data as { doc_code?: string; reason?: string } | undefined;
    expect(errorData?.doc_code).toBe('INCORRECT_INDICATOR_FORMAT');
    expect(errorData?.reason).toBe('SigmaIdentifierError: Sigma rule identifier must be an UUID');
  });
  it('should update indicator', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: UPDATE_QUERY,
      variables: { id: firstIndicatorInternalId, input: { key: 'name', value: ['Indicator - test'] } },
    });
    expect(queryResult.data?.indicatorFieldPatch.name).toEqual('Indicator - test');
  });
  it('should update indicator pattern, causing change in stix id', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: UPDATE_QUERY,
      variables: { id: firstIndicatorInternalId, input: { key: 'pattern', value: ["[domain-name:value = 'www.newvalue.com']"] } },
    });
    const newIndicator = queryResult.data?.indicatorFieldPatch;
    expect(newIndicator?.pattern).toEqual("[domain-name:value = 'www.newvalue.com']");
    expect(newIndicator?.standard_id).not.toEqual(indicatorStixId);
    indicatorStixId = newIndicator?.standard_id; // update id for next tests
  });
  it('should context patch indicator', async () => {
    const CONTEXT_PATCH_QUERY = gql`
        mutation IndicatorContextPatch($id: ID!, $input: EditContext) {
            indicatorContextPatch(id: $id, input: $input) {
              id
            }
        }
    `;
    const queryResult = await queryAsAdminWithSuccess({
      query: CONTEXT_PATCH_QUERY,
      variables: { id: firstIndicatorInternalId, input: { focusOn: 'description' } },
    });
    expect(queryResult.data?.indicatorContextPatch.id).toEqual(firstIndicatorInternalId);
  });
  it('should context clean indicator', async () => {
    const CONTEXT_PATCH_QUERY = gql`
        mutation IndicatorContextClean($id: ID!) {
            indicatorContextClean(id: $id) {
              id
            }
        }
    `;
    const queryResult = await queryAsAdminWithSuccess({
      query: CONTEXT_PATCH_QUERY,
      variables: { id: firstIndicatorInternalId },
    });
    expect(queryResult.data?.indicatorContextClean.id).toEqual(firstIndicatorInternalId);
  });
  it('should add relation in indicator', async () => {
    const RELATION_ADD_QUERY = gql`
        mutation IndicatorRelationAdd($id: ID!, $input: StixRefRelationshipAddInput!) {
            indicatorRelationAdd(id: $id, input: $input) {
                id
                from {
                    ... on Indicator {
                        objectMarking {
                            id
                        }
                    }
                }
            }
        }
    `;
    const queryResult = await queryAsAdminWithSuccess({
      query: RELATION_ADD_QUERY,
      variables: {
        id: firstIndicatorInternalId,
        input: {
          toId: MARKING_TLP_GREEN,
          relationship_type: 'object-marking',
        },
      },
    });
    expect(queryResult.data?.indicatorRelationAdd.from.objectMarking.length).toEqual(1);
  });

  it('should delete relation in indicator', async () => {
    const RELATION_DELETE_QUERY = gql`
        mutation IndicatorRelationDelete($id: ID!, $toId: StixRef!, $relationship_type: String!) {
            indicatorRelationDelete(id: $id, toId: $toId, relationship_type: $relationship_type) {
                id
                objectMarking {
                    id
                }
            }
        }
    `;
    const queryResult = await queryAsAdminWithSuccess({
      query: RELATION_DELETE_QUERY,
      variables: {
        id: firstIndicatorInternalId,
        toId: MARKING_TLP_GREEN,
        relationship_type: 'object-marking',
      },
    });
    expect(queryResult.data?.indicatorRelationDelete.objectMarking.length).toEqual(0);
  });
  it('should indicators be deleted', async () => {
    const DELETE_QUERY = gql`
        mutation indicatorDelete($id: ID!) {
            indicatorDelete(id: $id)
        }
    `;
    // Delete the indicator
    await queryAsAdminWithSuccess({
      query: DELETE_QUERY,
      variables: { id: firstIndicatorInternalId },
    });

    await queryAsAdminWithSuccess({
      query: DELETE_QUERY,
      variables: { id: secondIndicatorInternalId },
    });

    // Verify is no longer found
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: indicatorStixId } });
    expect(queryResult).toBeDefined();
    expect(queryResult.data?.indicator).toBeNull();
  });
});
