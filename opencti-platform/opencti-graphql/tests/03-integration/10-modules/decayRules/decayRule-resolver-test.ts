import { describe, it, expect } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, USER_EDITOR, USER_PARTICIPATE } from '../../../utils/testQuery';
import { queryAsAdmin } from '../../../utils/testQueryHelper';
import { ENTITY_BANK_ACCOUNT, ENTITY_EMAIL_ADDR, ENTITY_EMAIL_MESSAGE, ENTITY_IPV6_ADDR, ENTITY_SOFTWARE } from '../../../../src/schema/stixCyberObservable';
import { BUILT_IN_DECAY_RULE_IP_URL, checkDecayRules, type DecayRuleConfiguration, FALLBACK_DECAY_RULE, initDecayRules } from '../../../../src/modules/decayRule/decayRule-domain';
import type { AuthContext } from '../../../../src/types/user';
import { queryAsAdminWithError, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden } from '../../../utils/testQueryHelper';
import { UNSUPPORTED_ERROR } from '../../../../src/config/errors';
import type { BasicStoreEntityDecayRule } from '../../../../src/modules/decayRule/decayRule-types';
import { logApp } from '../../../../src/config/conf';
import type { BasicNodeEdge } from '../../../../src/types/store';

export const INDICATOR_WITH_DECAY_RULE_READ_QUERY = gql`
  query indicator($id: String!) {
    indicator(id: $id) {
      id
      standard_id
      name
      description
      decay_base_score
      decay_base_score_date
      decay_applied_rule {
        decay_rule_id
        decay_lifetime
        decay_pound
        decay_points
        decay_revoke_score
      }
    }
  }
`;

export const DECAY_RULE_READ_QUERY = gql`
  query decayRule($id: String!) {
    decayRule(id: $id) {
      id
      active
      decay_lifetime
      decay_filters
      decay_points
      decay_pound
      decay_revoke_score
      description
      name
      order
      appliedIndicatorsCount
      decaySettingsChartData {
        live_score_serie {
          updated_at
          score
        }
      }
    }
  }
`;

const CREATE_QUERY = gql`
  mutation decayRuleAdd($input: DecayRuleAddInput!) {
    decayRuleAdd(input: $input) {
      id
      active
      decay_lifetime
      decay_filters
      decay_points
      decay_pound
      decay_revoke_score
      description
      name
      order
    }
  }
`;

const DECAY_RULE_LIST_QUERY = gql`
  query decayRule(
    $first: Int
    $after: ID
    $filters: FilterGroup
    $search: String
  ) {
    decayRules(
      first: $first
      after: $after
      filters: $filters
      search: $search
    ) {
      edges {
        node {
          id
          name
          order
          built_in
          decay_lifetime
          decay_filters
          decay_revoke_score
        }
      }
    }
  }
`;

const DELETE_QUERY = gql`
  mutation decayRuleDelete($id: ID!) {
    decayRuleDelete(id: $id)
  }
`;

// To help when built-in decay rule are changing
const TEST_IP_DECAY_RULE = BUILT_IN_DECAY_RULE_IP_URL;
const TEST_FALLBACK_DECAY_RULE = FALLBACK_DECAY_RULE;
describe('DecayRule resolver standard behavior', () => {
  const adminContext = { user: ADMIN_USER, source: 'decay-integration-test', otp_mandatory: false, user_inside_platform_organization: false } as AuthContext;
  let customDecayRuleId = '';
  const indicatorsToCleanup: string [] = [];
  let defaultDecayRuleId: string = '';

  it('should initDecayRules not fail', async () => {
    await initDecayRules(adminContext, ADMIN_USER);
  });

  it('should list built-in decay rules', async () => {
    const getAllBuiltInDecayRules = await queryAsAdminWithSuccess({ query: DECAY_RULE_LIST_QUERY, variables: { first: 10 } });

    const allRules: [] = getAllBuiltInDecayRules.data?.decayRules.edges;
    expect(allRules, 'Built-in decay rules not found').toBeDefined();
    if (allRules) {
      allRules.forEach((rule: BasicNodeEdge<BasicStoreEntityDecayRule>) => {
        const decayRule: DecayRuleConfiguration = rule.node;
        expect(decayRule.id).toBeDefined();
        expect(decayRule.name).toBeDefined();
        expect(decayRule.decay_lifetime).toBeDefined();
        expect(decayRule.decay_revoke_score).toBeDefined();
        expect(decayRule.order).toBeDefined();
        expect(decayRule).toHaveProperty('decay_filters');
        logApp.info('One built-in decay rule is', { decayRule });
        if (decayRule.name === TEST_FALLBACK_DECAY_RULE.name) {
          defaultDecayRuleId = decayRule.id || '';
        }
      });
    }
  });

  it('should DecayRule be created', async () => {
    // Create the decayRule
    const DECAY_RULE_TO_CREATE = {
      input: {
        active: true,
        decay_lifetime: 42,
        decay_filters: JSON.stringify({
          mode: 'and',
          filters: [{
            key: ['x_opencti_main_observable_type'],
            operator: 'eq',
            values: [ENTITY_EMAIL_MESSAGE, ENTITY_EMAIL_ADDR],
            mode: 'or',
          }],
          filterGroups: [],
        }),
        decay_points: [90, 15, 45, -1], // disorder and negative number in purpose, to check of ordering is done correctly.
        decay_pound: 0.5,
        decay_revoke_score: 10,
        description: 'Decay rule for email message and email address.',
        name: 'decay rule email',
        order: 12,
      },
    };

    const resolvedIndicator = {
      _index: 'opencti_stix_domain_objects',
      pattern_type: 'stix',
      pattern: "[email-addr:value = 'test@example.com']",
      name: 'test D',
      description: '',
      indicator_types: [],
      valid_from: null,
      valid_until: null,
      confidence: 100,
      x_opencti_score: 50,
      x_opencti_detection: false,
      x_opencti_main_observable_type: ENTITY_EMAIL_ADDR,
      x_mitre_platforms: [],
      killChainPhases: [],
      objectMarking: [],
      objectLabel: [],
      externalReferences: [],
      entity_type: 'Indicator',
    };

    const decayRule = await queryAsAdminWithSuccess({
      query: CREATE_QUERY,
      variables: DECAY_RULE_TO_CREATE,
    });
    expect(decayRule.data?.decayRuleAdd).toBeDefined();
    const customDecayRule = decayRule.data?.decayRuleAdd;
    if (customDecayRule) {
      expect(customDecayRule.id).toBeDefined();
      customDecayRuleId = customDecayRule.id;
    }
    logApp.info('[TEST]Custom decay rule is', { customDecayRule });

    // Verify that this decay rule is find for observable
    const indicatorDecayRule = await checkDecayRules(adminContext, ADMIN_USER, resolvedIndicator);
    expect(indicatorDecayRule).toBeDefined();
    expect(indicatorDecayRule.name).toBe('decay rule email');
    expect(indicatorDecayRule.decay_points, 'Decay point should be ordered and positive numbers.').toStrictEqual([90, 45, 15]);

    // Verify that other observable got the right decay rule
    // No built-in for ENTITY_SOFTWARE, so should be FALLBACK
    resolvedIndicator.x_opencti_main_observable_type = ENTITY_SOFTWARE;
    const indicatorDecayRuleOther = await checkDecayRules(adminContext, ADMIN_USER, resolvedIndicator);
    expect(indicatorDecayRuleOther).toBeDefined();
    expect(indicatorDecayRuleOther.name).toBe(TEST_FALLBACK_DECAY_RULE.name);

    resolvedIndicator.x_opencti_main_observable_type = ENTITY_IPV6_ADDR;
    const indicatorDecayRuleIP = await checkDecayRules(adminContext, ADMIN_USER, resolvedIndicator);
    expect(indicatorDecayRuleIP).toBeDefined();
    expect(indicatorDecayRuleIP.name).toBe(TEST_IP_DECAY_RULE.name);
  });

  it.each([0, -1, 100001])('should reject a decay rule with lifetime %i', async (decayLifetime) => {
    await queryAsAdminWithError({
      query: CREATE_QUERY,
      variables: {
        input: {
          active: true,
          decay_lifetime: decayLifetime,
          decay_pound: 0.5,
          decay_points: [90, 45],
          decay_revoke_score: 10,
          description: 'Invalid decay lifetime test',
          name: `invalid decay lifetime ${decayLifetime}`,
          order: 12,
        },
      },
    }, 'The decay lifetime must be an integer between 1 and 100000 days', 'VALIDATION_ERROR');
  });

  it.each([0, -1, 100001, 1.5])('should reject patching a decay rule with lifetime %i', async (decayLifetime) => {
    const PATCH_QUERY = gql`
      mutation decayRuleFieldPatch($id: ID!, $input: [EditInput!]!) {
        decayRuleFieldPatch(id: $id, input: $input) { id }
      }
    `;

    await queryAsAdminWithError({
      query: PATCH_QUERY,
      variables: {
        id: customDecayRuleId,
        input: { key: 'decay_lifetime', value: [decayLifetime] },
      },
    }, 'The decay lifetime must be an integer between 1 and 100000 days', 'VALIDATION_ERROR');
  });

  it('should validate every decay lifetime edit in a patch', async () => {
    const PATCH_QUERY = gql`
      mutation decayRuleFieldPatch($id: ID!, $input: [EditInput!]!) {
        decayRuleFieldPatch(id: $id, input: $input) { id }
      }
    `;

    for (const lifetimes of [[42, 0], [0, 42]]) {
      await queryAsAdminWithError({
        query: PATCH_QUERY,
        variables: {
          id: customDecayRuleId,
          input: lifetimes.map((decayLifetime) => ({ key: 'decay_lifetime', value: [decayLifetime] })),
        },
      }, 'The decay lifetime must be an integer between 1 and 100000 days', 'VALIDATION_ERROR');
    }
  });

  it.each([1, 100000])('should allow a decay lifetime of %i days', async (decayLifetime) => {
    let lifetimeRuleId: string | undefined;
    try {
      const oneDayRule = await queryAsAdminWithSuccess({
        query: CREATE_QUERY,
        variables: {
          input: {
            active: false,
            decay_lifetime: decayLifetime,
            decay_pound: 0.5,
            decay_points: [90, 45],
            decay_revoke_score: 10,
            description: 'Decay lifetime boundary test',
            name: `decay lifetime ${decayLifetime} days`,
            order: 13,
          },
        },
      });
      lifetimeRuleId = oneDayRule.data?.decayRuleAdd.id;
      expect(oneDayRule.data?.decayRuleAdd.decay_lifetime).toBe(decayLifetime);
    } finally {
      if (lifetimeRuleId) {
        await queryAsAdminWithSuccess({
          query: DELETE_QUERY,
          variables: { id: lifetimeRuleId },
        });
      }
    }
  });

  it('should DecayRule be field patch', async () => {
    const PATCH_QUERY = gql`
      mutation decayRuleFieldPatch($id: ID!, $input: [EditInput!]!) {
        decayRuleFieldPatch(id: $id, input: $input) {
            id
        }
      }
    `;

    const FIELD_PATCH_DECAY_RULE = {
      id: customDecayRuleId,
      input: { key: 'decay_points', value: [80, 20, 60, -5] },
    };

    await queryAsAdminWithSuccess({
      query: PATCH_QUERY,
      variables: FIELD_PATCH_DECAY_RULE,
    });

    const queryResult = await queryAsAdminWithSuccess({
      query: DECAY_RULE_READ_QUERY,
      variables: { id: customDecayRuleId },
    });

    const customDecayRule = queryResult.data?.decayRule;
    if (customDecayRule) {
      expect(customDecayRule.id).toBe(customDecayRuleId);
      expect(customDecayRule.decay_points).toStrictEqual([80, 60, 20]);
    }
  });

  it('should indicator with custom DecayRule created', async () => {
    const INDICATOR_CREATE_QUERY = gql`
      mutation IndicatorAdd($input: IndicatorAddInput!) {
        indicatorAdd(input: $input) {
          id
          name
          description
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

    const INDICATOR_TO_CREATE = {
      input: {
        name: 'Indicator custom DecayRule on ENTITY_EMAIL_ADDR',
        description: 'Indicator that matches DecayRule named decay rule email',
        pattern: "[email-addr:value = 'test@octi.io']\n",
        pattern_type: 'stix',
        x_opencti_main_observable_type: ENTITY_EMAIL_ADDR,
      },
    };

    const indicatorWithDecay = await queryAsAdminWithSuccess({
      query: INDICATOR_CREATE_QUERY,
      variables: INDICATOR_TO_CREATE,
    });

    const indicatorInternalId = indicatorWithDecay.data?.indicatorAdd.id;
    expect(indicatorInternalId, 'Something is wrong, Indicator has not been created').toBeDefined();
    indicatorsToCleanup.push(indicatorInternalId);

    const getIndicatorResult = await queryAsAdminWithSuccess({ query: INDICATOR_WITH_DECAY_RULE_READ_QUERY, variables: { id: indicatorInternalId } });
    expect(getIndicatorResult.data?.indicator).toBeDefined();
    const decayAppliedRule = getIndicatorResult.data?.indicator.decay_applied_rule;
    expect(decayAppliedRule).toBeDefined();
    expect(decayAppliedRule.decay_rule_id).toBe(customDecayRuleId);
    expect(decayAppliedRule.decay_lifetime).toBe(42);
  });

  it('should indicator with no custom DecayRule created', async () => {
    const INDICATOR_CREATE_QUERY_2 = gql`
      mutation IndicatorAdd($input: IndicatorAddInput!) {
        indicatorAdd(input: $input) {
          id
          name
          description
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

    const INDICATOR_TO_CREATE_2 = {
      input: {
        name: 'Indicator ENTITY_HASHED_OBSERVABLE_STIX_FILE',
        description: 'Indicator that does not match any decay rule',
        pattern: "[file:hashes.'SHA-256' = 'ea4c2f895f7b1c46aa8de559e7a6d8201b49437332d6d5e859052276db50c6c4']",
        pattern_type: 'stix',
        x_opencti_main_observable_type: ENTITY_BANK_ACCOUNT,
      },
    };

    const indicatorWithDecay = await queryAsAdminWithSuccess({
      query: INDICATOR_CREATE_QUERY_2,
      variables: INDICATOR_TO_CREATE_2,
    });
    expect(indicatorWithDecay.data?.indicatorAdd.id).toBeDefined();
    const indicatorInternalId = indicatorWithDecay.data?.indicatorAdd.id;
    indicatorsToCleanup.push(indicatorInternalId);

    const getIndicatorResult = await queryAsAdminWithSuccess({ query: INDICATOR_WITH_DECAY_RULE_READ_QUERY, variables: { id: indicatorInternalId } });
    expect(getIndicatorResult.data?.indicator).toBeDefined();

    const decayAppliedRule = getIndicatorResult.data?.indicator.decay_applied_rule;
    expect(decayAppliedRule).toBeDefined();
    expect(decayAppliedRule.decay_rule_id).toBe(defaultDecayRuleId);
    expect(decayAppliedRule.decay_lifetime).toBe(TEST_FALLBACK_DECAY_RULE.decay_lifetime);
  });

  it('should custom DecayRule have one impacted indicator and graph data.', async () => {
    const queryResult = await queryAsAdminWithSuccess({ query: DECAY_RULE_READ_QUERY, variables: { id: customDecayRuleId } });
    expect(queryResult.data?.decayRule).toBeDefined();
    expect(queryResult.data?.decayRule.appliedIndicatorsCount).toBe(1);
    expect(queryResult.data?.decayRule.decaySettingsChartData).toBeDefined();
    expect(queryResult.data?.decayRule.decaySettingsChartData.live_score_serie).toBeDefined();
    expect(queryResult.data?.decayRule.decaySettingsChartData.live_score_serie.length).toBe(101);
  });

  it('should custom DecayRule be deleted', async () => {
    await queryAsAdmin({
      query: DELETE_QUERY,
      variables: { id: customDecayRuleId },
    });

    const queryResult = await queryAsAdminWithSuccess({ query: DECAY_RULE_READ_QUERY, variables: { id: customDecayRuleId } });
    expect(queryResult.data?.decayRule).toBeNull();
  });

  it('Should built-in default DecayRule NEVER be deleted', async () => {
    const deleteQueryResult = await queryAsAdmin({
      query: DELETE_QUERY,
      variables: { id: defaultDecayRuleId },
    });
    expect(deleteQueryResult.errors).toBeDefined();
    expect(deleteQueryResult.errors?.length).toBe(1);

    const queryResult = await queryAsAdminWithSuccess({
      query: DECAY_RULE_READ_QUERY,
      variables: { id: defaultDecayRuleId },
    });
    expect(queryResult.data?.decayRule).toBeDefined();
    expect(queryResult.data?.decayRule.decay_lifetime).toBe(TEST_FALLBACK_DECAY_RULE.decay_lifetime);
  });

  it('should all Indicators created in this test file be deleted.', async () => {
    const deleteIndicator = async (indicatorId: string) => {
      const INDICATOR_DELETE_QUERY = gql`
        mutation indicatorDelete($id: ID!) {
          indicatorDelete(id: $id)
        }
      `;
      // Delete the indicator
      await queryAsAdminWithSuccess({
        query: INDICATOR_DELETE_QUERY,
        variables: { id: indicatorId },
      });
      // Verify is no longer found
      const queryResult = await queryAsAdminWithSuccess({
        query: INDICATOR_WITH_DECAY_RULE_READ_QUERY,
        variables: { id: indicatorId },
      });
      expect(queryResult.data?.indicator).toBeNull();
    };
    for (let i = 0; i < indicatorsToCleanup.length; i += 1) {
      await deleteIndicator(indicatorsToCleanup[i]);
    }
  });
});

describe('DecayRule rights management checks', () => {
  it('should Participant/Editor user not be allowed to create a DecayRule.', async () => {
    const DECAY_RULE_TO_CREATE = {
      input: {
        active: true,
        decay_lifetime: 42,
        decay_filters: JSON.stringify({
          mode: 'and',
          filters: [
            {
              key: ['x_opencti_main_observable_type'],
              operator: 'eq',
              values: [ENTITY_EMAIL_MESSAGE, ENTITY_EMAIL_ADDR],
              mode: 'or',
            },
          ],
          filterGroups: [],
        }),
        decay_points: [90, 15, 45, -1], // disorder and negative number in purpose, to check of ordering is done correctly.
        decay_pound: 0.5,
        decay_revoke_score: 10,
        description: 'Decay rule for email message and email address.',
        name: 'decay rule email',
        order: 12,
      },
    };
    await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
      query: CREATE_QUERY,
      variables: DECAY_RULE_TO_CREATE,
    });

    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: CREATE_QUERY,
      variables: DECAY_RULE_TO_CREATE,
    });
  });

  it('should Participant/Editor user not be allowed to list DecayRules.', async () => {
    await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, { query: DECAY_RULE_LIST_QUERY, variables: { first: 10 } });

    await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: DECAY_RULE_LIST_QUERY, variables: { first: 10 } });
  });

  it('should Participant/Editor user not be allowed to delete DecayRules.', async () => {
    await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
      query: DELETE_QUERY,
      variables: { id: 'dummy-id' },
    });

    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: DELETE_QUERY,
      variables: { id: 'dummy-id' },
    });
  });
});

describe('DecayRule filters validation', () => {
  const PATCH_QUERY = gql`
    mutation decayRuleFieldPatch($id: ID!, $input: [EditInput!]!) {
      decayRuleFieldPatch(id: $id, input: $input) {
        id
        decay_filters
      }
    }
  `;
  // name is an attribute of an indicator, but stix filtering, used to select the decay rule of an indicator, does not support it
  const UNSUPPORTED_KEY_FILTERS = JSON.stringify({
    mode: 'and',
    filters: [{ key: ['name'], operator: 'eq', values: ['my indicator'], mode: 'or' }],
    filterGroups: [],
  });
  const SUPPORTED_KEY_FILTERS = JSON.stringify({
    mode: 'and',
    filters: [{ key: ['pattern_type'], operator: 'eq', values: ['stix'], mode: 'or' }],
    filterGroups: [],
  });
  const decayRuleInput = (decay_filters: string) => ({
    input: {
      active: false,
      decay_lifetime: 30,
      decay_filters,
      decay_points: [],
      decay_pound: 1,
      decay_revoke_score: 0,
      name: 'decay rule filters validation',
      order: 1,
    },
  });
  let decayRuleId = '';

  it('should not create a DecayRule on a filter key stix filtering does not support', async () => {
    await queryAsAdminWithError(
      { query: CREATE_QUERY, variables: decayRuleInput(UNSUPPORTED_KEY_FILTERS) },
      'Stix filtering is not compatible with the provided filter key',
      UNSUPPORTED_ERROR,
    );
  });

  it('should not create a DecayRule on a filter key stix filtering does not support, inside a filter group', async () => {
    const nestedFilters = JSON.stringify({ mode: 'and', filters: [], filterGroups: [JSON.parse(UNSUPPORTED_KEY_FILTERS)] });
    await queryAsAdminWithError(
      { query: CREATE_QUERY, variables: decayRuleInput(nestedFilters) },
      'Stix filtering is not compatible with the provided filter key',
      UNSUPPORTED_ERROR,
    );
  });

  it('should not create a DecayRule on an empty filter group in an incorrect format', async () => {
    const incorrectEmptyFilters = JSON.stringify({ mode: 'xor', filters: [], filterGroups: [] });
    await queryAsAdminWithError(
      { query: CREATE_QUERY, variables: decayRuleInput(incorrectEmptyFilters) },
      'Incorrect filters format',
      UNSUPPORTED_ERROR,
    );
  });

  it('should create a DecayRule on a filter key stix filtering supports', async () => {
    const created = await queryAsAdminWithSuccess({ query: CREATE_QUERY, variables: decayRuleInput(SUPPORTED_KEY_FILTERS) });
    decayRuleId = created.data?.decayRuleAdd.id;
    expect(decayRuleId).toBeDefined();
  });

  it('should not patch the DecayRule filters to a filter key stix filtering does not support', async () => {
    await queryAsAdminWithError(
      { query: PATCH_QUERY, variables: { id: decayRuleId, input: { key: 'decay_filters', value: [UNSUPPORTED_KEY_FILTERS] } } },
      'Stix filtering is not compatible with the provided filter key',
      UNSUPPORTED_ERROR,
    );
    const read = await queryAsAdminWithSuccess({ query: DECAY_RULE_READ_QUERY, variables: { id: decayRuleId } });
    expect(read.data?.decayRule.decay_filters).toBe(SUPPORTED_KEY_FILTERS);
  });

  it('should not patch the DecayRule filters when one of several decay_filters edits is not supported', async () => {
    await queryAsAdminWithError(
      {
        query: PATCH_QUERY,
        variables: {
          id: decayRuleId,
          input: [
            { key: 'decay_filters', value: [SUPPORTED_KEY_FILTERS] },
            { key: 'decay_filters', value: [UNSUPPORTED_KEY_FILTERS] },
          ],
        },
      },
      'Stix filtering is not compatible with the provided filter key',
      UNSUPPORTED_ERROR,
    );
    const read = await queryAsAdminWithSuccess({ query: DECAY_RULE_READ_QUERY, variables: { id: decayRuleId } });
    expect(read.data?.decayRule.decay_filters).toBe(SUPPORTED_KEY_FILTERS);
  });

  it('should patch the DecayRule filters to empty filters', async () => {
    const emptyFilters = JSON.stringify({ mode: 'and', filters: [], filterGroups: [] });
    const patched = await queryAsAdminWithSuccess({
      query: PATCH_QUERY,
      variables: { id: decayRuleId, input: { key: 'decay_filters', value: [emptyFilters] } },
    });
    expect(patched.data?.decayRuleFieldPatch.decay_filters).toBe(emptyFilters);
  });

  it('should delete the DecayRule', async () => {
    await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: decayRuleId } });
  });
});
