import gql from 'graphql-tag';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { now } from 'moment';
import { ADMIN_USER, buildStandardUser, ONE_MINUTE, testContext } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { FilterMode, FilterOperator, PirRuleKind, PirSubjectSide, PirType, StatsOperation } from '../../../src/generated/graphql';
import { SYSTEM_USER } from '../../../src/utils/access';
import { internalLoadById, pageEntitiesConnection, pageRelationsConnection } from '../../../src/database/middleware-loader';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import type { BasicStoreEntity } from '../../../src/types/store';
import { ABSTRACT_STIX_DOMAIN_OBJECT } from '../../../src/schema/general';
import { resetCacheForEntity } from '../../../src/database/cache';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR } from '../../../src/modules/pir/pir-types';
import { parsePirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-state';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { connectorsForWorker } from '../../../src/modules/connector/connector-domain';
import { pirRelationshipsDistribution, pirRelationshipsMultiTimeSeries } from '../../../src/modules/pir/pir-domain';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import * as entrepriseEdition from '../../../src/enterprise-edition/ee';
import * as pirHistory from '../../../src/modules/pir/pir-history';
import { logApp } from '../../../src/config/conf';
import { LAST_PIR_SCORE_DATE_FILTER, PIR_SCORE_FILTER } from '../../../src/utils/filtering/filtering-constants';

const LIST_QUERY = gql`
  query pirs(
    $first: Int
    $after: ID
    $filters: FilterGroup
    $search: String
  ) {
    pirs(
      first: $first
      after: $after
      filters: $filters
      search: $search
    ) {
      edges {
        node {
          id
          name
          pir_type
          pir_filters
          pir_criteria {
            id
            weight
            subject_types
            mode
            rules {
              kind
              subject_side
              filters
            }
          }
        }
      }
    }
  }
`;

const LIST_RELS_QUERY = gql`
  query pirRelationships(
    $pirId: ID!
    $filters: FilterGroup
  ) {
    pirRelationships(
      pirId: $pirId
      filters: $filters
    ) {
      edges {
        node {
          id
          from {
            id
          }
          to {
            id
          }
          ... on PirRelationship {
            pir_explanation {
              dependencies {
                element_id
                author_id
              }
              criterion {
                id
              }
            }
            pir_score
          }
        }
      }
    }
  }
`;

const READ_QUERY = gql`
  query pir($id: ID!) {
    pir(id: $id) {
      id
      standard_id
      name
      pir_type
      pir_criteria {
        id
        weight
        subject_types
        mode
        rules {
          kind
          subject_side
          filters
        }
      }
      pir_filters
    }
  }
`;

const MALWARE_QUERY = gql`
  query malware($id: String, $pirId: ID!) {
    malware(id: $id) {
      id
      entity_type
      refreshed_at
      pirInformation(pirId: $pirId) {
        pir_score
        last_pir_score_date
        pir_explanation {
          criterion {
            id
          }
        }
      }
    }
  }
`;

const ADD_REPORT_QUERY = gql`
  mutation reportAdd($input: ReportAddInput!) {
    reportAdd(input: $input) {
      id
    }
  }
`;

const DELETE_REPORT_QUERY = gql`
  mutation reportDelete($id: ID!) {
    reportEdit(id: $id) {
      delete
    }
  }
`;

const PIR_CONTAINERS_QUERY = gql`
  query pirContainers($id: ID!) {
    pir(id: $id) {
      pirContainers {
        edges {
          node {
            id
          }
        }
      }
    }
  }
`;

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const DELETE_PIR_QUERY = gql`
  mutation pirDelete($id: ID!) {
    pirDelete(id: $id)
  }
`;

const ADD_PIR_QUERY = gql`
  mutation PirAdd($input: PirAddInput!) {
    pirAdd(input: $input) {
      id
    }
  }
`;

/**
 * Build the filters of a relationship rule: relationships of type targets going to the given entity.
 *
 * @param toId The id of the target.
 * @returns A filter group.
 */
const buildTargetsFilters = (toId: string) => ({
  mode: FilterMode.And,
  filterGroups: [],
  filters: [
    { key: ['entity_type'], values: ['targets'], operator: FilterOperator.Eq, mode: FilterMode.Or },
    { key: ['toId'], values: [toId], operator: FilterOperator.Eq, mode: FilterMode.Or },
  ],
});

/**
 * Build a valid criterion, with a relationship rule and an optional filter group for its rule.
 *
 * @param overrides The rule filters to use instead of the default ones.
 * @returns A criterion input.
 */
const buildCriterion = (overrides: { filters?: unknown } = {}) => ({
  weight: 1,
  subject_types: ['Malware'],
  mode: FilterMode.And,
  rules: [{
    kind: PirRuleKind.Relationship,
    subject_side: PirSubjectSide.From,
    filters: overrides.filters ?? buildTargetsFilters('24b6365f-dd85-4ee3-a28d-bb4b37e1619c'),
  }],
});

/**
 * Create a Pir as admin.
 *
 * @param input The Pir fields, the others are set with default values.
 * @returns The query result.
 */
const addPir = (input: Record<string, unknown>) => queryAsAdmin({
  query: ADD_PIR_QUERY,
  variables: { input: { name: 'MyInvalidPir', pir_rescan_days: 0, ...input } },
});

const FLAG_QUERY = gql`
  mutation pirFlagElement($id: ID!, $input: PirFlagElementInput!) {
    pirFlagElement(id: $id, input: $input)
  }
`;

const UNFLAG_QUERY = gql`
  mutation pirUnflagElement($id: ID!, $input: PirUnflagElementInput!) {
    pirUnflagElement(id: $id, input: $input)
  }
`;

const ADD_MALWARE_QUERY = gql`
  mutation malwareAdd($input: MalwareAddInput!) {
    malwareAdd(input: $input) {
      id
    }
  }
`;

const DELETE_MALWARE_QUERY = gql`
  mutation malwareDelete($id: ID!) {
    malwareEdit(id: $id) {
      delete
    }
  }
`;

type FlagExplanationInput = {
  criterion_id: string;
  dependencies: { element_id: string; author_id?: string }[];
};

/**
 * Flag an element for a pir, as admin.
 *
 * @param pirId The id of the pir.
 * @param sourceId The id of the element to flag.
 * @param explanations One explanation per matching criterion.
 * @returns The query result.
 */
const flagElement = (pirId: string, sourceId: string, explanations: FlagExplanationInput[]) => queryAsAdmin({
  query: FLAG_QUERY,
  variables: { id: pirId, input: { sourceId, explanations } },
});

/**
 * Unflag an element for some criteria of a pir, as admin.
 *
 * @param pirId The id of the pir.
 * @param sourceId The id of the element to unflag.
 * @param criterionIds The criteria that no longer match.
 * @returns The query result.
 */
const unflagElement = (pirId: string, sourceId: string, criterionIds: string[]) => queryAsAdmin({
  query: UNFLAG_QUERY,
  variables: { id: pirId, input: { sourceId, criterionIds } },
});

/**
 * Find the explanation of a criterion in a list of explanations.
 *
 * @param explanations The explanations returned by the api.
 * @param criterionId The id of the criterion.
 * @returns The explanation of the criterion.
 */
const findExplanation = (
  explanations: { criterion: { id: string }; dependencies: { element_id: string; author_id: string | null }[] }[],
  criterionId: string,
) => {
  const explanation = explanations.find((e) => e.criterion.id === criterionId);
  expect(explanation).toBeDefined();
  return explanation!;
};

/**
 * Load the malware used as flagged element, from the database.
 *
 * @returns The malware with its pir information.
 */
const loadFlaggedMalware = () => internalLoadById<BasicStoreEntity>(
  testContext,
  SYSTEM_USER,
  'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88',
  { type: ENTITY_TYPE_MALWARE },
);

describe('PIR resolver standard behavior', () => {
  let pirInternalId1: string = '';
  let pirInternalId2: string = '';
  let flaggedElementId: string = '';
  let deletedElementId: string = '';
  let pir1CriterionIds: string[] = [];
  let pir2CriterionIds: string[] = [];
  const userUpdate = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNUPDATE' }]);
  let relationshipAuthorId: string = ''; // id of Allied Universal

  beforeAll(async () => {
    // Activate EE for this test
    vi.spyOn(entrepriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(entrepriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
    const author = await internalLoadById<BasicStoreEntity>(
      testContext,
      SYSTEM_USER,
      'identity--732421a0-8471-52de-8d9f-18c8b260813c',
      { type: ENTITY_TYPE_IDENTITY_ORGANIZATION },
    );
    relationshipAuthorId = author.id;
  });

  it('should pir created', async () => {
    const CREATE_QUERY = gql`
      mutation PirAdd($input: PirAddInput!) {
        pirAdd(input: $input) {
          id
          standard_id
          name
          pir_type
          pir_criteria {
            id
            weight
            subject_types
            mode
            rules {
              kind
              subject_side
              filters
            }
          }
        }
      }
    `;
    // Create the PIRs: the first one without pir_type, it defaults to THREAT_LANDSCAPE
    const PIR_TO_CREATE_1 = {
      input: {
        name: 'MyPir1',
        pir_rescan_days: 30,
        pir_filters: {
          mode: FilterMode.And,
          filterGroups: [],
          filters: [
            { key: ['confidence'], values: ['80'], operator: FilterOperator.Gt },
          ],
        },
        pir_criteria: [
          {
            weight: 2,
            subject_types: ['Malware'],
            mode: FilterMode.And,
            rules: [
              {
                kind: PirRuleKind.Relationship,
                subject_side: PirSubjectSide.From,
                filters: buildTargetsFilters('24b6365f-dd85-4ee3-a28d-bb4b37e1619c'),
              },
            ],
          },
          {
            weight: 1,
            subject_types: ['Malware'],
            mode: FilterMode.And,
            rules: [
              {
                kind: PirRuleKind.Relationship,
                subject_side: PirSubjectSide.From,
                filters: buildTargetsFilters('d17360d5-0b58-4a21-bebc-84aa5a3f32b4'),
              },
            ],
          },
        ],
      },
    };
    const PIR_TO_CREATE_2 = {
      input: {
        name: 'MyPir2',
        pir_type: PirType.ThreatLandscape,
        pir_rescan_days: 0,
        pir_filters: {
          mode: FilterMode.And,
          filterGroups: [],
          filters: [
            { key: ['confidence'], values: ['60'], operator: FilterOperator.Gt },
          ],
        },
        pir_criteria: [
          {
            weight: 1,
            subject_types: ['Malware'],
            mode: FilterMode.And,
            rules: [
              {
                kind: PirRuleKind.Relationship,
                subject_side: PirSubjectSide.From,
                filters: buildTargetsFilters('d17360d5-0b58-4a21-bebc-84aa5a3f32b4'), // this id is also present in pir1 criteria
              },
            ],
          },
          {
            weight: 1,
            subject_types: ['Malware'],
            mode: FilterMode.And,
            rules: [
              {
                kind: PirRuleKind.Relationship,
                subject_side: PirSubjectSide.From,
                filters: buildTargetsFilters('527e5e30-02c5-4ba9-a698-45954d1f3763'),
              },
            ],
          },
        ],
      },
    };
    const pir1 = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: PIR_TO_CREATE_1,
    });
    const pir2 = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: PIR_TO_CREATE_2,
    });
    expect(pir1).not.toBeNull();
    expect(pir1.data?.pirAdd).not.toBeNull();
    expect(pir1.data?.pirAdd.name).toEqual('MyPir1');
    // pir_type is optional and defaults to THREAT_LANDSCAPE
    expect(pir1.data?.pirAdd.pir_type).toEqual(PirType.ThreatLandscape);
    // each criterion has its own generated id
    const [criterion1, criterion2] = pir1.data?.pirAdd.pir_criteria ?? [];
    expect(criterion1.id).toMatch(UUID_REGEX);
    expect(criterion2.id).toMatch(UUID_REGEX);
    expect(criterion1.id).not.toEqual(criterion2.id);
    expect(criterion1.weight).toEqual(2);
    expect(criterion1.subject_types).toEqual(['Malware']);
    expect(criterion1.mode).toEqual(FilterMode.And);
    expect(criterion1.rules[0].kind).toEqual('relationship');
    expect(criterion1.rules[0].subject_side).toEqual('from');
    expect(JSON.parse(criterion1.rules[0].filters)).toEqual(PIR_TO_CREATE_1.input.pir_criteria[0].rules[0].filters);
    pirInternalId1 = pir1.data?.pirAdd.id;
    pir1CriterionIds = [criterion1.id, criterion2.id];
    expect(pir2.data?.pirAdd.name).toEqual('MyPir2');
    pirInternalId2 = pir2.data?.pirAdd.id;
    pir2CriterionIds = (pir2.data?.pirAdd.pir_criteria ?? []).map((criterion: { id: string }) => criterion.id);
    // reset cache for Pir
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  it('should not create a pir with filters not supported in stix matching', async () => {
    const validFilters = {
      mode: FilterMode.And,
      filterGroups: [],
      filters: [{ key: ['toId'], values: ['24b6365f-dd85-4ee3-a28d-bb4b37e1619c'] }],
    };
    const invalidFilters = {
      mode: FilterMode.And,
      filterGroups: [],
      filters: [{ key: ['regardingOf'], values: [{ key: 'id', values: ['24b6365f-dd85-4ee3-a28d-bb4b37e1619c'] }] }],
    };
    const pirFiltersResult = await addPir({
      pir_filters: invalidFilters,
      pir_criteria: [buildCriterion()],
    });
    expect(pirFiltersResult.errors?.[0].message).toEqual('Stix filtering is not compatible with the provided filter key');
    // Rules filters are not evaluated in stix matching: a rule can use any filter key
    const rulesResult = await addPir({
      pir_filters: { ...validFilters, filters: [] },
      pir_criteria: [buildCriterion({
        filters: {
          ...invalidFilters,
          filters: [
            { key: ['entity_type'], values: ['targets'] },
            ...invalidFilters.filters,
          ],
        },
      })],
    });
    expect(rulesResult.errors).toBeUndefined();
    const createdPirId = rulesResult.data?.pirAdd.id;
    await queryAsAdmin({ query: DELETE_PIR_QUERY, variables: { id: createdPirId } });
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  it('should not create a pir with an invalid criterion', async () => {
    // A relationship rule without subject_side
    const result = await addPir({
      pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [] },
      pir_criteria: [{
        weight: 1,
        subject_types: ['Malware'],
        mode: FilterMode.And,
        rules: [{ kind: PirRuleKind.Relationship, filters: buildTargetsFilters('24b6365f-dd85-4ee3-a28d-bb4b37e1619c') }],
      }],
    });
    expect(result.errors?.[0].message).toEqual('A relationship rule must have a subject_side');
    // No criterion
    const noCriterionResult = await addPir({
      pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [] },
      pir_criteria: [],
    });
    expect(noCriterionResult.errors?.[0].message).toEqual('A PIR must have at least one criterion');
  });

  it('should not create a pir with duplicate criterion ids or duplicate scoring rule ids', async () => {
    const pir_filters = { mode: FilterMode.And, filterGroups: [], filters: [] };
    const dup = await addPir({ pir_filters, pir_criteria: [{ ...buildCriterion(), id: 'same-criterion' }, { ...buildCriterion(), id: 'same-criterion' }] });
    expect(dup.errors?.[0].message).toEqual('Criterion ids must be unique');
    const scoringRule = {
      id: 'same-rule',
      points: 5,
      condition: { kind: 'link', relationship_type: 'targets', direction: 'from', target_ids: ['24b6365f-dd85-4ee3-a28d-bb4b37e1619c'] },
    };
    const dupRules = await addPir({ pir_filters, pir_criteria: [{ ...buildCriterion(), scoring_rules: [scoringRule, scoringRule] }] });
    expect(dupRules.errors?.[0].message).toEqual('Scoring rule ids must be unique');
  });

  it('should pir loaded by internal id', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: pirInternalId1 } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pir).not.toBeNull();
    expect(queryResult.data?.pir.id).toEqual(pirInternalId1);
    expect(queryResult.data?.pir.pir_type).toEqual(PirType.ThreatLandscape);
    expect(queryResult.data?.pir.pir_criteria.length).toEqual(2);
    expect(queryResult.data?.pir.pir_criteria[0].id).toMatch(UUID_REGEX);
    expect(queryResult.data?.pir.pir_criteria[0].weight).toEqual(2);
    expect(queryResult.data?.pir.pir_criteria[0].rules[0].kind).toEqual('relationship');
    expect(JSON.parse(queryResult.data?.pir.pir_criteria[0].rules[0].filters).filters[1].key[0]).toEqual('toId');
  });

  it('should list pirs', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { first: 10 } });
    expect(queryResult.data?.pirs.edges.length).toEqual(2);
  });

  it('should exist associated pir connector queue for worker', async () => {
    const connectors = await connectorsForWorker(testContext, ADMIN_USER);
    const pirConnectors = connectors.filter((c) => c.id === pirInternalId1);
    expect(pirConnectors.length).toEqual(1);
  });

  it('should update a pir', async () => {
    const UPDATE_QUERY = gql`
      mutation PirUpdate($id: ID!, $input: [EditInput!]!) {
        pirFieldPatch(id: $id, input: $input) {
          id
          standard_id
          name
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: pirInternalId1, input: [{ key: 'name', value: ['myPirNewName'] }] },
    });
    expect(queryResult.data?.pirFieldPatch.name).toEqual('myPirNewName');
  });

  it('should not update some pir fields', async () => {
    const UPDATE_QUERY = gql`
      mutation PirUpdate($id: ID!, $input: [EditInput!]!) {
        pirFieldPatch(id: $id, input: $input) {
          id
          standard_id
          name
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: pirInternalId1, input: [{ key: 'pir_filters', value: [undefined] }] },
    });
    expect(queryResult.errors?.[0].message).toEqual('Error while updating the PIR, invalid or forbidden key.');
  });

  it('should not fetch pir relationships for a not accessible Pir', async () => {
    // Verify in-pir relations are not accessible for a not accessible Pir
    const relationshipsQueryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: 'fakeId' },
    });
    expect(relationshipsQueryResult).not.toBeNull();
    expect(relationshipsQueryResult.errors?.length).toEqual(1);
    expect(relationshipsQueryResult.errors?.[0].message).toEqual('No PIR found');
  });

  it('should flag an element with two criteria and create a pir relationship', async () => {
    // fetch an element standard id
    const malware = await internalLoadById<BasicStoreEntity>(
      testContext,
      SYSTEM_USER,
      'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88',
      { type: ENTITY_TYPE_MALWARE },
    );
    flaggedElementId = malware.id;
    // flag the element for both criteria of the first pir
    const flagStartDatetime = now();
    await flagElement(pirInternalId1, flaggedElementId, [
      { criterion_id: pir1CriterionIds[0], dependencies: [{ element_id: 'relationship1', author_id: relationshipAuthorId }] },
      { criterion_id: pir1CriterionIds[1], dependencies: [{ element_id: 'relationship2' }] },
    ]);
    // Verify the in-pir relation has been created
    const queryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: pirInternalId1 },
    });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pirRelationships.edges.length).toEqual(1);
    const inPirRel = queryResult.data?.pirRelationships.edges[0].node;
    expect(inPirRel.from.id).toEqual(flaggedElementId);
    expect(inPirRel.to.id).toEqual(pirInternalId1);
    expect(inPirRel.pir_score).toEqual(100);
    expect(inPirRel.pir_explanation.length).toEqual(2);
    const explanation1 = findExplanation(inPirRel.pir_explanation, pir1CriterionIds[0]);
    expect(explanation1.dependencies).toEqual([{ element_id: 'relationship1', author_id: relationshipAuthorId }]);
    const explanation2 = findExplanation(inPirRel.pir_explanation, pir1CriterionIds[1]);
    expect(explanation2.dependencies.map((dependency: { element_id: string }) => dependency.element_id)).toEqual(['relationship2']);
    // Verify the pir information has been updated at the entity level
    const malwareAfterFlag = await loadFlaggedMalware();
    expect(malwareAfterFlag.pir_information).toBeDefined();
    expect(malwareAfterFlag.pir_information!.length).toEqual(1);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId1).length).toEqual(1);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId1)[0].pir_score).toEqual(100);
    // should fetch stix domain object pir information & refreshed_at
    const malwareQueryResult = await queryAsAdmin({
      query: MALWARE_QUERY,
      variables: {
        id: flaggedElementId,
        pirId: pirInternalId1,
      },
    });
    expect(malwareQueryResult.data?.malware).not.toBeNull();
    expect(flagStartDatetime < malwareQueryResult.data?.malware.refreshed_at).toBeTruthy();
    expect(malwareQueryResult.data?.malware.pirInformation.pir_score).toEqual(100);
    expect(malwareQueryResult.data?.malware.pirInformation.pir_explanation.length).toEqual(2);
    expect(malwareQueryResult.data?.malware.pirInformation.pir_explanation.map((e: { criterion: { id: string } }) => e.criterion.id).sort())
      .toEqual([...pir1CriterionIds].sort());
  });

  it('should display top sources distribution for in-pir relationships', async () => {
    const args = {
      dateAttribute: 'created_at',
      field: 'pir_explanation.dependencies.author_id',
      isTo: false,
      relationship_type: ['in-pir'],
      pirId: pirInternalId1,
      operation: StatsOperation.Count,
    };
    const distribution = await pirRelationshipsDistribution(testContext, ADMIN_USER, args);
    expect(distribution.length).toEqual(1);
    expect(distribution[0].value).toEqual(1);
    expect(distribution[0].entity.entity_type).toEqual(ENTITY_TYPE_IDENTITY_ORGANIZATION);
    expect(distribution[0].entity.name).toEqual('Allied Universal');
  });

  it('should display pir relationship time series', async () => {
    // we count the number of pir relationships created in the last minute over time with intervals of 1 day
    const args = {
      interval: 'day',
      operation: StatsOperation.Count,
      relationship_type: ['in-pir'],
      startDate: now() - ONE_MINUTE, // the last minute
      timeSeriesParameters: [{ field: 'created_at', pirId: pirInternalId1 }],
    };
    const timeSeries = await pirRelationshipsMultiTimeSeries(testContext, ADMIN_USER, args);
    expect(timeSeries.length).toEqual(1);
    expect(timeSeries[0].data.length).toEqual(1); // 1 interval of 1 day between now and the last minute
    expect(timeSeries[0].data[0].value).toEqual(1); // in the last interval: 1 pir relationship created between the malware and pir1
  });

  it('should filter entities by a pir score', async () => {
    // return no entities if the pir id matches no PIR
    const filtersWithFakePirId = {
      mode: FilterMode.And,
      filters: [{
        key: [PIR_SCORE_FILTER],
        values: [
          { key: 'score', values: ['50'], operator: 'gt' },
          { key: 'pir_ids', values: ['fakeId'] },
        ],
      }],
      filterGroups: [],
    };
    await expect(async () => {
      await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithFakePirId });
    }).rejects.toThrowError('No PIR found');
    // return error if no pir id is provided
    const filtersInIncorrectFormat = {
      mode: FilterMode.And,
      filters: [{
        key: [PIR_SCORE_FILTER],
        values: [
          { key: 'score', values: ['50'], operator: 'gt' },
        ],
      }],
      filterGroups: [],
    };
    await expect(async () => {
      await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersInIncorrectFormat });
    }).rejects.toThrowError('This filter should be related to at least 1 Pir');
    // return error if the pir is not accessible for the user
    const filtersWithGtOperator = {
      mode: FilterMode.And,
      filters: [{
        key: [PIR_SCORE_FILTER],
        values: [
          { key: 'score', values: ['50'], operator: 'gt' },
          { key: 'pir_ids', values: [pirInternalId1] },
        ],
      }],
      filterGroups: [],
    };
    await expect(async () => {
      await pageEntitiesConnection(testContext, userUpdate, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithGtOperator });
    }).rejects.toThrowError('Unauthorized Pir access');
    // fetch entities with a score > 50 for a given PIR
    const stixDomainObjects1 = await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithGtOperator });
    expect(stixDomainObjects1.edges.length).toEqual(1);
    expect(stixDomainObjects1.edges[0].node.internal_id).toEqual(flaggedElementId);
    // fetch entities with a score < 50 for a given PIR
    const filtersWithLtOperator = {
      mode: FilterMode.And,
      filters: [{
        key: [PIR_SCORE_FILTER],
        values: [
          { key: 'score', values: ['50'], operator: 'lt' },
          { key: 'pir_ids', values: [pirInternalId1] },
        ],
      }],
      filterGroups: [],
    };
    const stixDomainObjects2 = await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithLtOperator });
    expect(stixDomainObjects2.edges.length).toEqual(0);
  });

  it('should filter entities by last pir score date', async () => {
    // return no entities if the pir id matches no PIR
    const filtersWithFakePirId = {
      mode: FilterMode.And,
      filters: [{
        key: [LAST_PIR_SCORE_DATE_FILTER],
        values: [
          { key: 'date', values: [now().toString()], operator: 'lt' },
          { key: 'pir_ids', values: ['fakeId'] },
        ],
      }],
      filterGroups: [],
    };
    await expect(async () => {
      await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithFakePirId });
    }).rejects.toThrowError('No PIR found');
    // return error if no pir id is provided
    const filtersInIncorrectFormat = {
      mode: FilterMode.And,
      filters: [{
        key: [LAST_PIR_SCORE_DATE_FILTER],
        values: [
          { key: 'date', values: [now().toString()], operator: 'lt' },
        ],
      }],
      filterGroups: [],
    };
    await expect(async () => {
      await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersInIncorrectFormat });
    }).rejects.toThrowError('This filter should be related to at least 1 Pir');
    // fetch entities scored before now for the pir
    const filtersWithLtOperator = {
      mode: FilterMode.And,
      filters: [{
        key: [LAST_PIR_SCORE_DATE_FILTER],
        values: [
          { key: 'date', values: [now().toString()], operator: 'lt' },
          { key: 'pir_ids', values: [pirInternalId1] },
        ],
      }],
      filterGroups: [],
    };
    const stixDomainObjects1 = await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithLtOperator });
    expect(stixDomainObjects1.edges.length).toEqual(1);
    expect(stixDomainObjects1.edges[0].node.internal_id).toEqual(flaggedElementId);
    // fetch entities scored after now for the pir
    const filtersWithGtOperator = {
      mode: FilterMode.And,
      filters: [{
        key: [LAST_PIR_SCORE_DATE_FILTER],
        values: [
          { key: 'date', values: [now().toString()], operator: 'gt' },
          { key: 'pir_ids', values: [pirInternalId1] },
        ],
      }],
      filterGroups: [],
    };
    const stixDomainObjects2 = await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithGtOperator });
    expect(stixDomainObjects2.edges.length).toEqual(0);
    // fetch entities scored today
    const filtersWithinToday = {
      mode: FilterMode.And,
      filters: [{
        key: [LAST_PIR_SCORE_DATE_FILTER],
        values: [
          { key: 'date', values: ['now-1d', 'now'], operator: 'within' },
          { key: 'pir_ids', values: [pirInternalId1] },
        ],
      }],
      filterGroups: [],
    };
    const stixDomainObjects3 = await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithinToday });
    expect(stixDomainObjects3.edges.length).toEqual(1);
    expect(stixDomainObjects3.edges[0].node.internal_id).toEqual(flaggedElementId);
    // fetch entities scored tomorrow
    const filtersWithinTomorrow = {
      mode: FilterMode.And,
      filters: [{
        key: [LAST_PIR_SCORE_DATE_FILTER],
        values: [
          { key: 'date', values: ['now', 'now+1d'], operator: 'within' },
          { key: 'pir_ids', values: [pirInternalId1] },
        ],
      }],
      filterGroups: [],
    };
    const stixDomainObjects4 = await pageEntitiesConnection(testContext, SYSTEM_USER, [ABSTRACT_STIX_DOMAIN_OBJECT], { filters: filtersWithinTomorrow });
    expect(stixDomainObjects4.edges.length).toEqual(0);
  });

  it('should replace the explanation of a criterion when it is flagged again', async () => {
    // flag again the first criterion of pir1 with other dependencies, and a criterion of pir2 for the same element
    await Promise.all([
      flagElement(pirInternalId1, flaggedElementId, [
        { criterion_id: pir1CriterionIds[0], dependencies: [{ element_id: 'relationship3' }] },
      ]),
      flagElement(pirInternalId2, flaggedElementId, [
        { criterion_id: pir2CriterionIds[0], dependencies: [{ element_id: 'relationship3' }] },
      ]),
    ]);
    // Verify the in-pir rel has been updated: only the new dependencies of the first criterion remain
    const queryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: pirInternalId1 },
    });
    expect(queryResult.data?.pirRelationships.edges.length).toEqual(1);
    const inPirRel = queryResult.data?.pirRelationships.edges[0].node;
    expect(inPirRel.pir_score).toEqual(100);
    expect(inPirRel.pir_explanation.length).toEqual(2);
    const explanation1 = findExplanation(inPirRel.pir_explanation, pir1CriterionIds[0]);
    expect(explanation1.dependencies).toEqual([{ element_id: 'relationship3', author_id: null }]);
    // the explanation of the other criterion is untouched
    const explanation2 = findExplanation(inPirRel.pir_explanation, pir1CriterionIds[1]);
    expect(explanation2.dependencies.map((dependency: { element_id: string }) => dependency.element_id)).toEqual(['relationship2']);
    // Verify the pir information has been updated at the entity level for all the PIRs concerned
    const malwareAfterFlag = await loadFlaggedMalware();
    expect(malwareAfterFlag.pir_information).toBeDefined();
    expect(malwareAfterFlag.pir_information!.length).toEqual(2);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId1)[0].pir_score).toEqual(100);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId2)[0].pir_score).toEqual(50);
  });

  it('should unflag a criterion and keep the others', async () => {
    await unflagElement(pirInternalId1, flaggedElementId, [pir1CriterionIds[0]]);
    // Verify the in-pir rel has been updated: the second criterion (weight 1 out of 3) remains
    const queryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: pirInternalId1 },
    });
    expect(queryResult.data?.pirRelationships.edges.length).toEqual(1);
    const inPirRel = queryResult.data?.pirRelationships.edges[0].node;
    expect(inPirRel.from.id).toEqual(flaggedElementId);
    expect(inPirRel.to.id).toEqual(pirInternalId1);
    expect(inPirRel.pir_score).toEqual(33);
    expect(inPirRel.pir_explanation.length).toEqual(1);
    expect(inPirRel.pir_explanation[0].criterion.id).toEqual(pir1CriterionIds[1]);
    // Verify the score has been updated at the entity level
    const malwareAfterUnflag = await loadFlaggedMalware();
    expect(malwareAfterUnflag.pir_information!.filter((s) => s.pir_id === pirInternalId1)[0].pir_score).toEqual(33);
  });

  it('should unflag the last criterion and delete the pir relationship', async () => {
    await unflagElement(pirInternalId1, flaggedElementId, [pir1CriterionIds[1]]);
    // Verify the in-pir rel has been deleted
    const queryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: pirInternalId1 },
    });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pirRelationships.edges.length).toEqual(0);
    // Verify the pir information of this pir has been removed at the entity level, the other pir is untouched
    const malwareAfterUnflag = await loadFlaggedMalware();
    expect(malwareAfterUnflag.pir_information!.filter((s) => s.pir_id === pirInternalId1)).toEqual([]);
    expect(malwareAfterUnflag.pir_information!.filter((s) => s.pir_id === pirInternalId2).length).toEqual(1);
  });

  it('should drop the explanations of a criterion no longer on the pir', async () => {
    // A decision taken before an edit removed the criterion, applied after it.
    await flagElement(pirInternalId1, flaggedElementId, [
      { criterion_id: 'criterion-removed-by-an-edit', dependencies: [{ element_id: 'relationship1' }] },
    ]);
    const noRel = await queryAsAdmin({ query: LIST_RELS_QUERY, variables: { pirId: pirInternalId1 } });
    expect(noRel.data?.pirRelationships.edges.length).toEqual(0);
    await flagElement(pirInternalId1, flaggedElementId, [
      { criterion_id: 'criterion-removed-by-an-edit', dependencies: [{ element_id: 'relationship1' }] },
      { criterion_id: pir1CriterionIds[1], dependencies: [{ element_id: 'relationship2' }] },
    ]);
    const oneRel = await queryAsAdmin({ query: LIST_RELS_QUERY, variables: { pirId: pirInternalId1 } });
    const inPirRel = oneRel.data?.pirRelationships.edges[0].node;
    expect(inPirRel.pir_explanation.map((explanation: { criterion: { id: string } }) => explanation.criterion.id)).toEqual([pir1CriterionIds[1]]);
    expect(inPirRel.pir_score).toEqual(33);
    await unflagElement(pirInternalId1, flaggedElementId, [pir1CriterionIds[1]]);
  });

  it('unflag on an entity never flagged is a no-op', async () => {
    const neverFlagged = await queryAsAdmin({
      query: ADD_MALWARE_QUERY,
      variables: { input: { name: 'PIR never flagged malware' } },
    });
    const neverFlaggedId = neverFlagged.data?.malwareAdd.id;
    const result = await unflagElement(pirInternalId1, neverFlaggedId, [pir1CriterionIds[0]]);
    expect(result.errors).toBeUndefined();
    expect(result.data?.pirUnflagElement).toEqual(pirInternalId1);
    const pirRelations = await pageRelationsConnection<BasicStoreRelationPir>(testContext, SYSTEM_USER, RELATION_IN_PIR, { fromId: neverFlaggedId });
    expect(pirRelations.edges.length).toEqual(0);
    // keep this entity for the next test, where it is deleted
    deletedElementId = neverFlaggedId;
  });

  it('flag on a deleted entity is a no-op', async () => {
    await queryAsAdmin({
      query: DELETE_MALWARE_QUERY,
      variables: { id: deletedElementId },
    });
    const result = await flagElement(pirInternalId1, deletedElementId, [
      { criterion_id: pir1CriterionIds[0], dependencies: [{ element_id: 'relationship1' }] },
    ]);
    expect(result.errors).toBeUndefined();
    expect(result.data?.pirFlagElement).toEqual(pirInternalId1);
    const pirRelations = await pageRelationsConnection<BasicStoreRelationPir>(testContext, SYSTEM_USER, RELATION_IN_PIR, { toId: [pirInternalId1] });
    expect(pirRelations.edges.length).toEqual(0);
  });

  it('unflag on a deleted entity is a no-op', async () => {
    // the entity was deleted in the previous test, a few seconds ago
    const result = await unflagElement(pirInternalId1, deletedElementId, [pir1CriterionIds[0]]);
    expect(result.errors).toBeUndefined();
    expect(result.data?.pirUnflagElement).toEqual(pirInternalId1);
  });

  it('pirContainers lists the report containing an entity referenced by a fromId rule', async () => {
    // an entity that no rule references but through a fromId filter
    const referenced = await queryAsAdmin({
      query: ADD_MALWARE_QUERY,
      variables: { input: { name: 'PIR containers referenced malware' } },
    });
    const referencedId = referenced.data?.malwareAdd.id;
    const report = await queryAsAdmin({
      query: ADD_REPORT_QUERY,
      variables: {
        input: {
          name: 'PIR containers report',
          published: '2026-01-01T00:00:00.000Z',
          report_types: ['threat-report'],
          objects: [referencedId],
        },
      },
    });
    const reportId = report.data?.reportAdd.id;
    // a report that contains nothing the pir references
    const otherReport = await queryAsAdmin({
      query: ADD_REPORT_QUERY,
      variables: {
        input: {
          name: 'PIR containers other report',
          published: '2026-01-01T00:00:00.000Z',
          report_types: ['threat-report'],
        },
      },
    });
    const otherReportId = otherReport.data?.reportAdd.id;
    const pir = await addPir({
      name: 'PIR containers pir',
      pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [] },
      pir_criteria: [{
        weight: 1,
        subject_types: ['Organization'],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Relationship,
          subject_side: PirSubjectSide.To,
          filters: {
            mode: FilterMode.And,
            filterGroups: [],
            filters: [
              { key: ['entity_type'], values: ['targets'], operator: FilterOperator.Eq, mode: FilterMode.Or },
              { key: ['fromId'], values: [referencedId], operator: FilterOperator.Eq, mode: FilterMode.Or },
            ],
          },
        }],
      }],
    });
    const pirId = pir.data?.pirAdd.id;
    try {
      expect(pirId).toBeDefined();
      resetCacheForEntity(ENTITY_TYPE_PIR);
      const result = await queryAsAdmin({ query: PIR_CONTAINERS_QUERY, variables: { id: pirId } });
      expect(result.errors).toBeUndefined();
      const containerIds = result.data?.pir.pirContainers.edges.map((edge: { node: { id: string } }) => edge.node.id);
      expect(containerIds).toContain(reportId);
      expect(containerIds).not.toContain(otherReportId);
    } finally {
      await queryAsAdmin({ query: DELETE_PIR_QUERY, variables: { id: pirId } });
      await queryAsAdmin({ query: DELETE_REPORT_QUERY, variables: { id: reportId } });
      await queryAsAdmin({ query: DELETE_REPORT_QUERY, variables: { id: otherReportId } });
      await queryAsAdmin({ query: DELETE_MALWARE_QUERY, variables: { id: referencedId } });
    }
  });

  describe('rescan of a pir', () => {
    const RESCAN_FIELDS = `
      id
      lastEventId
      pir_rescan {
        status
        start_date
        requested_at
        started_at
        ended_at
        expected
        processed
        flagged
        unchanged
        out_of_period
        error
      }
    `;
    const ADD_RESCAN_PIR_QUERY = gql`
      mutation PirAddRescan($input: PirAddInput!) {
        pirAdd(input: $input) {
          ${RESCAN_FIELDS}
        }
      }
    `;
    const RESCAN_QUERY = gql`
      mutation PirRescan($id: ID!, $start_date: DateTime) {
        pirRescan(id: $id, start_date: $start_date) {
          ${RESCAN_FIELDS}
        }
      }
    `;
    const RESCAN_CANCEL_QUERY = gql`
      mutation PirRescanCancel($id: ID!) {
        pirRescanCancel(id: $id) {
          ${RESCAN_FIELDS}
        }
      }
    `;
    const DELETE_RESCAN_PIR_QUERY = gql`
      mutation pirDelete($id: ID!) {
        pirDelete(id: $id)
      }
    `;
    const DAY_MS = 24 * 3600 * 1000;

    /**
     * Create a Pir with a rescan period, as admin.
     *
     * @param pirRescanDays The rescan period in days.
     * @returns The query result.
     */
    const addRescanPir = (pirRescanDays: number) => queryAsAdmin({
      query: ADD_RESCAN_PIR_QUERY,
      variables: {
        input: {
          name: `MyRescanPir${pirRescanDays}`,
          pir_rescan_days: pirRescanDays,
          pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [] },
          pir_criteria: [buildCriterion()],
        },
      },
    });

    it('should create a pir with a pending rescan and start lastEventId at its creation', async () => {
      const result = await addRescanPir(30);
      const created = result.data?.pirAdd;
      try {
        expect(created.pir_rescan.status).toEqual('pending');
        const startDate = new Date(created.pir_rescan.start_date).getTime();
        expect(Math.abs(startDate - (Date.now() - 30 * DAY_MS))).toBeLessThan(ONE_MINUTE);
        const lastEventTime = Number(created.lastEventId.split('-')[0]);
        expect(Math.abs(lastEventTime - Date.now())).toBeLessThan(ONE_MINUTE);
        expect(created.pir_rescan.expected).toEqual(0);
        expect(created.pir_rescan.processed).toEqual(0);
        expect(created.pir_rescan.error).toBeNull();
      } finally {
        await queryAsAdmin({ query: DELETE_RESCAN_PIR_QUERY, variables: { id: created.id } });
      }
    });

    it('should create a pir without rescan when the period is 0', async () => {
      const result = await addRescanPir(0);
      const created = result.data?.pirAdd;
      try {
        expect(created.pir_rescan).toBeNull();
        const lastEventTime = Number(created.lastEventId.split('-')[0]);
        expect(Math.abs(lastEventTime - Date.now())).toBeLessThan(ONE_MINUTE);
      } finally {
        await queryAsAdmin({ query: DELETE_RESCAN_PIR_QUERY, variables: { id: created.id } });
      }
    });

    it('should refuse a rescan while one is pending, then cancel and request again', async () => {
      const created = (await addRescanPir(30)).data?.pirAdd;
      try {
        const refused = await queryAsAdmin({ query: RESCAN_QUERY, variables: { id: created.id } });
        expect(refused.errors?.[0].message).toEqual('A rescan is already pending or running for this PIR');

        const cancelled = await queryAsAdmin({ query: RESCAN_CANCEL_QUERY, variables: { id: created.id } });
        expect(cancelled.data?.pirRescanCancel.pir_rescan.status).toEqual('cancelled');
        expect(cancelled.data?.pirRescanCancel.pir_rescan.ended_at).not.toBeNull();

        const cancelledAgain = await queryAsAdmin({ query: RESCAN_CANCEL_QUERY, variables: { id: created.id } });
        expect(cancelledAgain.errors?.[0].message).toEqual('No rescan to cancel for this PIR');

        const requested = await queryAsAdmin({ query: RESCAN_QUERY, variables: { id: created.id } });
        expect(requested.data?.pirRescan.pir_rescan.status).toEqual('pending');
        expect(requested.data?.pirRescan.pir_rescan.start_date).toBeNull();
      } finally {
        await queryAsAdmin({ query: DELETE_RESCAN_PIR_QUERY, variables: { id: created.id } });
      }
    });

    it('should request a rescan with a start date', async () => {
      const created = (await addRescanPir(0)).data?.pirAdd;
      try {
        const startDate = '2026-01-10T00:00:00.000Z';
        const requested = await queryAsAdmin({
          query: RESCAN_QUERY,
          variables: { id: created.id, start_date: startDate },
        });
        expect(requested.data?.pirRescan.pir_rescan.status).toEqual('pending');
        expect(new Date(requested.data?.pirRescan.pir_rescan.start_date).toISOString()).toEqual(startDate);
      } finally {
        await queryAsAdmin({ query: DELETE_RESCAN_PIR_QUERY, variables: { id: created.id } });
      }
    });

    it('should not cancel when there is no rescan', async () => {
      const created = (await addRescanPir(0)).data?.pirAdd;
      try {
        const result = await queryAsAdmin({ query: RESCAN_CANCEL_QUERY, variables: { id: created.id } });
        expect(result.errors?.[0].message).toEqual('No rescan to cancel for this PIR');
      } finally {
        await queryAsAdmin({ query: DELETE_RESCAN_PIR_QUERY, variables: { id: created.id } });
      }
    });

    it('should still refuse to patch pir_rescan with pirFieldPatch', async () => {
      const created = (await addRescanPir(0)).data?.pirAdd;
      try {
        const PATCH_QUERY = gql`
          mutation PirPatchRescan($id: ID!, $input: [EditInput!]!) {
            pirFieldPatch(id: $id, input: $input) {
              id
            }
          }
        `;
        const result = await queryAsAdmin({
          query: PATCH_QUERY,
          variables: { id: created.id, input: [{ key: 'pir_rescan', value: ['{}'] }] },
        });
        expect(result.errors?.[0].message).toEqual('Error while updating the PIR, invalid or forbidden key.');
      } finally {
        await queryAsAdmin({ query: DELETE_RESCAN_PIR_QUERY, variables: { id: created.id } });
      }
    });
  });

  describe('update of a pir', () => {
    const UPDATE_QUERY = gql`
      mutation PirUpdate($id: ID!, $input: PirUpdateInput!) {
        pirUpdate(id: $id, input: $input) {
          id
          name
          pir_rescan_days
          pir_criteria { id name weight subject_types }
          pir_rescan { status start_date }
        }
      }
    `;
    const READ_QUERY = gql`
      query PirUpdateRead($id: ID!) {
        pir(id: $id) {
          name
          pir_rescan_days
          pir_criteria { id name weight subject_types }
          pir_rescan { status }
        }
      }
    `;
    const CANCEL_QUERY = gql`
      mutation PirUpdateCancel($id: ID!) {
        pirRescanCancel(id: $id) { id }
      }
    `;
    const DELETE_UPDATE_PIR_QUERY = gql`
      mutation pirDeleteUpdate($id: ID!) {
        pirDelete(id: $id)
      }
    `;
    const addUpdatablePir = async (pirRescanDays: number) => {
      const added = await queryAsAdmin({
        query: gql`
          mutation PirAddForUpdate($input: PirAddInput!) {
            pirAdd(input: $input) { id pir_criteria { id } }
          }
        `,
        variables: {
          input: {
            name: 'MyUpdatablePir',
            pir_rescan_days: pirRescanDays,
            pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [] },
            pir_criteria: [buildCriterion()],
          },
        },
      });
      return added.data?.pirAdd;
    };
    const withPir = async (pirRescanDays: number, run: (pir: { id: string; pir_criteria: { id: string }[] }) => Promise<void>) => {
      const pir = await addUpdatablePir(pirRescanDays);
      try {
        await run(pir);
      } finally {
        await queryAsAdmin({ query: DELETE_UPDATE_PIR_QUERY, variables: { id: pir.id } });
      }
    };

    const expectRecheckMode = async (id: string) => {
      const stored = await internalLoadById<BasicStoreEntityPir>(testContext, SYSTEM_USER, id, { type: ENTITY_TYPE_PIR });
      expect(parsePirRescanState(stored)?.mode).toEqual('recheck');
    };

    const expectPirUnchanged = async (id: string, criteria: { id: string }[]) => {
      const read = (await queryAsAdmin({ query: READ_QUERY, variables: { id } })).data?.pir;
      expect(read.pir_criteria.map((c: { id: string }) => c.id)).toEqual(criteria.map((c) => c.id));
      expect(read.pir_criteria[0].weight).toEqual(1);
      expect(read.pir_criteria[0].subject_types).toEqual(['Malware']);
      expect(read.pir_rescan).toBeNull();
    };

    it('should queue a recheck at now for a 0-day look-back when criteria change', async () => {
      await withPir(0, async (pir) => {
        const result = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: { id: pir.id, input: { pir_criteria: [{ ...buildCriterion(), id: pir.pir_criteria[0].id, weight: 4 }] } },
        });
        expect(result.errors).toBeUndefined();
        const rescan = result.data?.pirUpdate.pir_rescan;
        expect(rescan.status).toEqual('pending');
        await expectRecheckMode(pir.id);
        expect(Math.abs(new Date(rescan.start_date).getTime() - Date.now())).toBeLessThan(ONE_MINUTE);
      });
    });

    it('should queue a recheck when only the look-back changes', async () => {
      await withPir(0, async (pir) => {
        const result = await queryAsAdmin({ query: UPDATE_QUERY, variables: { id: pir.id, input: { pir_rescan_days: 14 } } });
        expect(result.errors).toBeUndefined();
        await expectRecheckMode(pir.id);
        expect(result.data?.pirUpdate.pir_rescan.status).toEqual('pending');
      });
    });

    it('should update the criteria, keep the ids sent and start a rescan', async () => {
      await withPir(0, async (pir) => {
        const criterionId = pir.pir_criteria[0].id;
        const result = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: {
            id: pir.id,
            input: {
              pir_rescan_days: 7,
              pir_criteria: [
                { ...buildCriterion(), id: criterionId, name: 'Renamed', weight: 3 },
                { ...buildCriterion(), name: 'Second', weight: 2 },
              ],
            },
          },
        });
        expect(result.errors).toBeUndefined();
        const updated = result.data?.pirUpdate;
        expect(updated.pir_rescan_days).toEqual(7);
        expect(updated.pir_criteria.length).toEqual(2);
        const kept = updated.pir_criteria.find((c: { id: string }) => c.id === criterionId);
        expect(kept.name).toEqual('Renamed');
        expect(kept.weight).toEqual(3);
        expect(updated.pir_rescan.status).toEqual('pending');
        await expectRecheckMode(pir.id);
        const expectedStart = Date.now() - (7 * 24 * 3600 * 1000);
        expect(Math.abs(new Date(updated.pir_rescan.start_date).getTime() - expectedStart)).toBeLessThan(ONE_MINUTE);
      });
    });

    it('should refuse a manual rescan while a recheck is pending and keep the recheck mode', async () => {
      await withPir(0, async (pir) => {
        const updated = await queryAsAdmin({ query: UPDATE_QUERY, variables: { id: pir.id, input: { pir_rescan_days: 5 } } });
        expect(updated.errors).toBeUndefined();
        const refused = await queryAsAdmin({
          query: gql`mutation PirManualRescan($id: ID!) { pirRescan(id: $id) { id } }`,
          variables: { id: pir.id },
        });
        expect(refused.errors?.[0].message).toEqual('A rescan is already pending or running for this PIR');
        await expectRecheckMode(pir.id);
      });
    });

    it('should refuse an update while the look-back check is pending', async () => {
      await withPir(30, async (pir) => {
        const result = await queryAsAdmin({ query: UPDATE_QUERY, variables: { id: pir.id, input: { name: 'Other name' } } });
        expect(result.errors?.[0].message).toEqual('The PIR is checking its look-back period, update it once the check finishes');
      });
    });

    it('should not start a rescan for a name-only update', async () => {
      await withPir(0, async (pir) => {
        const result = await queryAsAdmin({ query: UPDATE_QUERY, variables: { id: pir.id, input: { name: 'Only a name' } } });
        expect(result.errors).toBeUndefined();
        expect(result.data?.pirUpdate.name).toEqual('Only a name');
        expect(result.data?.pirUpdate.pir_rescan).toBeNull();
      });
    });

    it('should write the changed fields to the history of the pir', async () => {
      await withPir(0, async (pir) => {
        const result = await queryAsAdmin({ query: UPDATE_QUERY, variables: { id: pir.id, input: { name: 'Renamed', pir_rescan_days: 7 } } });
        expect(result.errors).toBeUndefined();
        const logs = await queryAsAdmin({
          query: gql`
            query PirUpdateLogs($pirId: ID!) {
              pirLogs(pirId: $pirId, first: 10) {
                edges { node { event_scope context_data { entity_type entity_name pir_changed_fields } } }
              }
            }
          `,
          variables: { pirId: pir.id },
        });
        expect(logs.errors).toBeUndefined();
        const entries = logs.data?.pirLogs.edges.map((e: { node: unknown }) => e.node);
        expect(entries).toContainEqual({
          event_scope: 'update',
          context_data: { entity_type: 'Pir', entity_name: 'Renamed', pir_changed_fields: ['name', 'pir_rescan_days'] },
        });
      });
    });

    it('should leave an unchanged name and description out of the history of the pir', async () => {
      await withPir(0, async (pir) => {
        const { name } = (await queryAsAdmin({ query: READ_QUERY, variables: { id: pir.id } })).data?.pir ?? {};
        const result = await queryAsAdmin({ query: UPDATE_QUERY, variables: { id: pir.id, input: { name, description: '', pir_rescan_days: 7 } } });
        expect(result.errors).toBeUndefined();
        const logs = await queryAsAdmin({
          query: gql`
            query PirUnchangedNameLogs($pirId: ID!) {
              pirLogs(pirId: $pirId, first: 10) { edges { node { event_scope context_data { pir_changed_fields } } } }
            }
          `,
          variables: { pirId: pir.id },
        });
        const entries = logs.data?.pirLogs.edges.map((e: { node: unknown }) => e.node);
        expect(entries).toContainEqual({ event_scope: 'update', context_data: { pir_changed_fields: ['pir_rescan_days'] } });
      });
    });

    it('should apply the edit when its history entry cannot be written', async () => {
      await withPir(0, async (pir) => {
        const writeSpy = vi.spyOn(pirHistory, 'writePirHistoryEntry').mockRejectedValue(new Error('History write failure for the test'));
        const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
        try {
          const result = await queryAsAdmin({ query: UPDATE_QUERY, variables: { id: pir.id, input: { name: 'Renamed anyway' } } });
          expect(result.errors).toBeUndefined();
          expect(result.data?.pirUpdate.name).toEqual('Renamed anyway');
          expect(errorSpy.mock.calls.some(([message]) => message === '[PIR-POC] Edit history entry not written')).toBe(true);
        } finally {
          writeSpy.mockRestore();
          errorSpy.mockRestore();
        }
      });
    });

    it('should not start a rescan when the criteria are sent unchanged', async () => {
      await withPir(0, async (pir) => {
        const result = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: { id: pir.id, input: { pir_criteria: [{ ...buildCriterion(), id: pir.pir_criteria[0].id }] } },
        });
        expect(result.errors).toBeUndefined();
        expect(result.data?.pirUpdate.pir_rescan).toBeNull();
      });
    });

    it('should allow a new update once the rescan is cancelled', async () => {
      await withPir(30, async (pir) => {
        await queryAsAdmin({ query: CANCEL_QUERY, variables: { id: pir.id } });
        const result = await queryAsAdmin({ query: UPDATE_QUERY, variables: { id: pir.id, input: { name: 'Again' } } });
        expect(result.errors).toBeUndefined();
        expect(result.data?.pirUpdate.name).toEqual('Again');
      });
    });

    it('should refuse duplicate criterion ids and duplicate scoring rule ids', async () => {
      await withPir(0, async (pir) => {
        const id = pir.pir_criteria[0].id;
        const dup = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: { id: pir.id, input: { pir_criteria: [{ ...buildCriterion(), id }, { ...buildCriterion(), id }] } },
        });
        expect(dup.errors?.[0].message).toEqual('Criterion ids must be unique');
        const scoringRule = {
          id: 'same-rule',
          points: 5,
          condition: { kind: 'link', relationship_type: 'targets', direction: 'from', target_ids: ['24b6365f-dd85-4ee3-a28d-bb4b37e1619c'] },
        };
        const dupRules = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: {
            id: pir.id,
            input: { pir_criteria: [{ ...buildCriterion(), scoring_rules: [scoringRule, scoringRule] }] },
          },
        });
        expect(dupRules.errors?.[0].message).toEqual('Scoring rule ids must be unique');
        await expectPirUnchanged(pir.id, pir.pir_criteria);
      });
    });

    it('should refuse to change the flagged entity types of a threat landscape PIR', async () => {
      await withPir(0, async (pir) => {
        const result = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: { id: pir.id, input: { pir_criteria: [{ ...buildCriterion(), id: pir.pir_criteria[0].id, subject_types: ['Malware', 'Tool'] }] } },
        });
        expect(result.errors?.[0].message).toEqual("Flagged entity types can't be changed for this PIR type");
        await expectPirUnchanged(pir.id, pir.pir_criteria);
      });
    });
  });

  it('should pir deleted', async () => {
    const DELETE_QUERY = gql`
      mutation pirDelete($id: ID!) {
        pirDelete(id: $id)
      }
    `;
    // Delete the PIRs
    await queryAsAdmin({
      query: DELETE_QUERY,
      variables: { id: pirInternalId1 },
    });
    await queryAsAdmin({
      query: DELETE_QUERY,
      variables: { id: pirInternalId2 },
    });
    // Verify the in-pir relations have been deleted
    const pirRelations = await pageRelationsConnection<BasicStoreRelationPir>(testContext, SYSTEM_USER, RELATION_IN_PIR, { toId: [pirInternalId1] });
    expect(pirRelations).not.toBeNull();
    expect(pirRelations.edges.length).toEqual(0);
    // Verify the pir information has been removed for the PIR at entities levels
    const malwareAfterFlag = await internalLoadById<BasicStoreEntity>(
      testContext,
      SYSTEM_USER,
      'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88',
      { type: ENTITY_TYPE_MALWARE },
    );
    expect(malwareAfterFlag.pir_information).toBeDefined();
    expect(malwareAfterFlag.pir_information!.length).toEqual(0);
    // Verify the associated connector queue is no longer found
    const connectors = await connectorsForWorker(testContext, ADMIN_USER);
    const pirConnector = connectors.filter((c) => c.id === pirInternalId1 || c.id === pirInternalId2);
    expect(pirConnector.length).toEqual(0);
    // Verify the PIR is no longer found
    let queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: pirInternalId1 } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pir).toBeNull();
    queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: pirInternalId2 } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pir).toBeNull();
  });
});
