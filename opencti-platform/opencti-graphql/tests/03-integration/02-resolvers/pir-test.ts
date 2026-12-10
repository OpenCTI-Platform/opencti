import gql from 'graphql-tag';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { now } from 'moment';
import { ADMIN_USER, buildStandardUser, ONE_MINUTE, testContext } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { FilterMode, FilterOperator, PirRuleKind, PirRelationshipSide, PirType, StatsOperation } from '../../../src/generated/graphql';
import { SYSTEM_USER } from '../../../src/utils/access';
import { internalLoadById, pageEntitiesConnection, pageRelationsConnection } from '../../../src/database/middleware-loader';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import type { BasicStoreEntity } from '../../../src/types/store';
import { ABSTRACT_STIX_DOMAIN_OBJECT } from '../../../src/schema/general';
import { resetCacheForEntity } from '../../../src/database/cache';
import { type BasicStoreRelationPir, ENTITY_TYPE_PIR } from '../../../src/modules/pir/pir-types';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { connectorsForWorker } from '../../../src/modules/connector/connector-domain';
import { pirRelationshipsDistribution, pirRelationshipsMultiTimeSeries } from '../../../src/modules/pir/pir-domain';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import * as entrepriseEdition from '../../../src/enterprise-edition/ee';
import { LAST_PIR_SCORE_DATE_FILTER, PIR_SCORE_FILTER } from '../../../src/utils/filtering/filtering-constants';
import { fetchStreamInfo } from '../../../src/database/stream/stream-handler';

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
            name
            weight
            entity_types_to_flag
            mode
            rules {
              kind
              relationship_side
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
        name
        weight
        entity_types_to_flag
        mode
        rules {
          kind
          relationship_side
          filters
        }
      }
      pir_filters
    }
  }
`;

const READ_RESCAN_QUERY = gql`
  query pirRescan($id: ID!) {
    pir(id: $id) {
      id
      created_at
      lastEventId
      pir_rescan {
        status
        period_start
        requested_at
        started_at
        ended_at
        step
        step_count
        checked
        flagged
        unflagged
        refreshed
        unchanged
        out_of_period
        error
      }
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

describe('PIR resolver standard behavior', () => {
  let pirCriteria1: Array<{ id: string }> = [];
  let pirCriteria2: Array<{ id: string }> = [];
  let pirInternalId1: string = '';
  let pirInternalId2: string = '';
  let flaggedElementId: string = '';
  const userUpdate = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNUPDATE' }]);
  let relationshipAuthorId: string = ''; // id of Allied Universal
  const FLAG_ELEMENT_QUERY = gql`
    mutation pirFlagElement($id: ID!, $input: PirFlagElementInput!) {
      pirFlagElement(id: $id, input: $input)
    }
  `;

  /**
   * Read what a write of a flag would have moved: the update date of the in-pir relationship and the score date of
   * the flagged entity.
   *
   * @param pirId The internal id of the PIR.
   * @returns The relationship update date and the last score date of the entity.
   */
  const readFlagDates = async (pirId: string) => {
    const inPirRels = await pageRelationsConnection<BasicStoreRelationPir>(
      testContext,
      SYSTEM_USER,
      RELATION_IN_PIR,
      {
        fromId: flaggedElementId,
        toId: pirId,
      },
    );
    const malware = await internalLoadById<BasicStoreEntity>(testContext, SYSTEM_USER, flaggedElementId);
    return {
      relationshipUpdatedAt: inPirRels.edges[0].node.updated_at,
      lastScoreDate: malware.pir_information?.find((info) => info.pir_id === pirId)?.last_pir_score_date,
    };
  };

  /**
   * Read the explanations of the in-pir relationship of the flagged element.
   *
   * @param pirId The internal id of the PIR.
   * @returns The explanations, none when the element is not flagged.
   */
  const readFlagExplanations = async (pirId: string) => {
    const inPirRels = await pageRelationsConnection<BasicStoreRelationPir>(
      testContext,
      SYSTEM_USER,
      RELATION_IN_PIR,
      {
        fromId: flaggedElementId,
        toId: pirId,
      },
    );
    return inPirRels.edges[0]?.node.pir_explanation ?? [];
  };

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
            name
            weight
            entity_types_to_flag
            mode
            rules {
              kind
              relationship_side
              filters
            }
          }
        }
      }
    `;
    // Create the PIRs
    const PIR_TO_CREATE_1 = {
      input: {
        name: 'MyPir1',
        pir_type: PirType.ThreatCustom,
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
            name: 'Ransomware',
            weight: 2,
            entity_types_to_flag: ['Malware'],
            mode: FilterMode.And,
            rules: [
              {
                kind: PirRuleKind.Entity,
                filters: {
                  mode: FilterMode.And,
                  filterGroups: [],
                  filters: [
                    { key: ['entity_type'], values: ['Malware'] },
                  ],
                },
              },
            ],
          },
          {
            name: 'Targets finance',
            weight: 1,
            entity_types_to_flag: ['Malware'],
            mode: FilterMode.And,
            rules: [
              {
                kind: PirRuleKind.Relationship,
                relationship_side: PirRelationshipSide.From,
                filters: {
                  mode: FilterMode.And,
                  filterGroups: [],
                  filters: [
                    { key: ['toId'], values: ['d17360d5-0b58-4a21-bebc-84aa5a3f32b4'] },
                    { key: ['entity_type'], values: ['targets'] },
                  ],
                },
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
            name: 'Targets finance',
            weight: 1,
            entity_types_to_flag: ['Malware'],
            mode: FilterMode.And,
            rules: [
              {
                kind: PirRuleKind.Relationship,
                relationship_side: PirRelationshipSide.From,
                filters: {
                  mode: FilterMode.And,
                  filterGroups: [],
                  filters: [
                    { key: ['toId'], values: ['d17360d5-0b58-4a21-bebc-84aa5a3f32b4'] }, // this id is also present in pir1 criteria
                    { key: ['entity_type'], values: ['targets'] },
                  ],
                },
              },
            ],
          },
          {
            name: 'Targets energy',
            weight: 1,
            entity_types_to_flag: ['Malware'],
            mode: FilterMode.And,
            rules: [
              {
                kind: PirRuleKind.Relationship,
                relationship_side: PirRelationshipSide.From,
                filters: {
                  mode: FilterMode.And,
                  filterGroups: [],
                  filters: [
                    { key: ['toId'], values: ['527e5e30-02c5-4ba9-a698-45954d1f3763'] },
                    { key: ['entity_type'], values: ['targets'] },
                  ],
                },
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
    pirInternalId1 = pir1.data?.pirAdd.id;
    // each criterion has its own generated id and keeps its name, weight, entity types to flag, mode and rules
    const [criterion1, criterion2] = pir1.data?.pirAdd.pir_criteria ?? [];
    expect(pir1.data?.pirAdd.pir_type).toEqual(PirType.ThreatCustom);
    expect(criterion1.id).toMatch(UUID_REGEX);
    expect(criterion2.id).toMatch(UUID_REGEX);
    expect(criterion1.id).not.toEqual(criterion2.id);
    expect(criterion1.name).toEqual('Ransomware');
    expect(criterion1.weight).toEqual(2);
    expect(criterion1.entity_types_to_flag).toEqual(['Malware']);
    expect(criterion1.mode).toEqual(FilterMode.And);
    expect(criterion1.rules.length).toEqual(1);
    expect(criterion1.rules[0].kind).toEqual(PirRuleKind.Entity);
    expect(criterion1.rules[0].relationship_side).toBeNull();
    expect(JSON.parse(criterion1.rules[0].filters)).toEqual(PIR_TO_CREATE_1.input.pir_criteria[0].rules[0].filters);
    expect(criterion2.name).toEqual('Targets finance');
    expect(criterion2.rules[0].kind).toEqual(PirRuleKind.Relationship);
    expect(criterion2.rules[0].relationship_side).toEqual(PirRelationshipSide.From);
    expect(JSON.parse(criterion2.rules[0].filters)).toEqual(PIR_TO_CREATE_1.input.pir_criteria[1].rules[0].filters);
    pirCriteria1 = pir1.data?.pirAdd.pir_criteria;
    expect(pir2.data?.pirAdd.name).toEqual('MyPir2');
    pirInternalId2 = pir2.data?.pirAdd.id;
    pirCriteria2 = pir2.data?.pirAdd.pir_criteria;
    // reset cache for Pir
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  it('a created pir starts its live cursor at its creation and has a pending creation scan', async () => {
    const queryResult = await queryAsAdmin({ query: READ_RESCAN_QUERY, variables: { id: pirInternalId1 } });
    const pir = queryResult.data?.pir;
    const createdAt = new Date(pir.created_at).getTime();
    const periodStart = new Date(pir.pir_rescan.period_start).getTime();
    const thirtyDays = 30 * 24 * 3600 * 1000;

    // The live stream is read from the creation, the past is covered by the scan.
    const cursorTime = parseInt(pir.lastEventId.split('-')[0], 10);
    expect(Math.abs(Date.now() - cursorTime)).toBeLessThan(5000);
    expect(pir.pir_rescan).toMatchObject({
      status: 'PENDING',
      started_at: null,
      ended_at: null,
      step: 0,
      checked: 0,
      flagged: 0,
      error: null,
    });
    // The period is computed when the PIR is created: it starts the rescan days before its creation, at most a few
    // milliseconds earlier than created_at minus the days (created_at is set while the PIR is stored).
    expect(createdAt - thirtyDays - periodStart).toBeGreaterThanOrEqual(0);
    expect(createdAt - thirtyDays - periodStart).toBeLessThan(5000);
  });

  it('a pir created with 0 rescan days has no scan', async () => {
    const queryResult = await queryAsAdmin({ query: READ_RESCAN_QUERY, variables: { id: pirInternalId2 } });

    expect(queryResult.data?.pir.pir_rescan).toBeNull();
  });

  it('should not create a pir with filters not supported in stix matching', async () => {
    const CREATE_QUERY = gql`
      mutation PirAdd($input: PirAddInput!) {
        pirAdd(input: $input) {
          id
        }
      }
    `;
    const validFilters = {
      mode: FilterMode.And,
      filterGroups: [],
      filters: [
        { key: ['toId'], values: ['24b6365f-dd85-4ee3-a28d-bb4b37e1619c'] },
        { key: ['entity_type'], values: ['targets'] },
      ],
    };
    const invalidFilters = {
      mode: FilterMode.And,
      filterGroups: [],
      filters: [{ key: ['regardingOf'], values: [{ key: 'id', values: ['24b6365f-dd85-4ee3-a28d-bb4b37e1619c'] }] }],
    };

    /**
     * Create a threat landscape PIR through the API.
     *
     * @param pirFilters The filters of the PIR.
     * @param criterionFilters The filters of the rule of its only criterion.
     * @returns The result of the mutation.
     */
    const addPir = (pirFilters: typeof validFilters | typeof invalidFilters, criterionFilters: typeof validFilters) => queryAsAdmin({
      query: CREATE_QUERY,
      variables: {
        input: {
          name: 'MyInvalidPir',
          pir_type: PirType.ThreatLandscape,
          pir_rescan_days: 0,
          pir_filters: pirFilters,
          pir_criteria: [{
            name: 'Invalid',
            weight: 1,
            entity_types_to_flag: ['Malware'],
            mode: FilterMode.And,
            rules: [{ kind: PirRuleKind.Relationship, relationship_side: PirRelationshipSide.From, filters: criterionFilters }],
          }],
        },
      },
    });
    // Invalid Pir filters
    const pirFiltersResult = await addPir(invalidFilters, validFilters);
    expect(pirFiltersResult.errors?.[0].message).toEqual('Stix filtering is not compatible with the provided filter key');
  });

  it('should not create a pir with an invalid criterion', async () => {
    const CREATE_QUERY = gql`
      mutation PirAdd($input: PirAddInput!) {
        pirAdd(input: $input) {
          id
        }
      }
    `;
    const entityRule = {
      kind: PirRuleKind.Entity,
      filters: {
        mode: FilterMode.And,
        filterGroups: [],
        filters: [{ key: ['entity_type'], values: ['Malware'] }],
      },
    };
    const result = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: {
        input: {
          name: 'MyPirWithInvalidCriterion',
          pir_type: PirType.ThreatCustom,
          pir_rescan_days: 0,
          pir_filters: {
            mode: FilterMode.And,
            filterGroups: [],
            filters: [{ key: ['confidence'], values: ['60'], operator: FilterOperator.Gt }],
          },
          pir_criteria: [
            {
              name: 'Valid',
              weight: 1,
              entity_types_to_flag: ['Malware'],
              mode: FilterMode.And,
              rules: [entityRule],
            },
            {
              name: 'Without rule',
              weight: 1,
              entity_types_to_flag: ['Malware'],
              mode: FilterMode.And,
              rules: [],
            },
          ],
        },
      },
    });
    expect(result.errors?.[0].message).toEqual('Criterion 2 must have at least one rule');
    // nothing has been created
    const pirs = await queryAsAdmin({ query: LIST_QUERY, variables: { first: 10 } });
    expect(pirs.data?.pirs.edges.length).toEqual(2);
  });

  it('should not create a pir with a dynamicFrom nested in a dynamicTo', async () => {
    const CREATE_QUERY = gql`
      mutation PirAdd($input: PirAddInput!) {
        pirAdd(input: $input) {
          id
        }
      }
    `;
    const nestedDynamicFrom = {
      mode: FilterMode.And,
      filterGroups: [],
      filters: [
        { key: ['entity_type'], values: ['Vulnerability'] },
        {
          key: ['dynamicFrom'],
          values: [{
            mode: FilterMode.And,
            filterGroups: [],
            filters: [{ key: ['entity_type'], values: ['Malware'] }],
          }],
        },
      ],
    };
    const result = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: {
        input: {
          name: 'MyPirWithDeeperCriterion',
          pir_type: PirType.ThreatCustom,
          pir_rescan_days: 0,
          pir_filters: {
            mode: FilterMode.And,
            filterGroups: [],
            filters: [{ key: ['confidence'], values: ['60'], operator: FilterOperator.Gt }],
          },
          pir_criteria: [{
            name: 'Deeper condition',
            weight: 1,
            entity_types_to_flag: ['Malware'],
            mode: FilterMode.And,
            rules: [{
              kind: PirRuleKind.Relationship,
              relationship_side: PirRelationshipSide.From,
              filters: {
                mode: FilterMode.And,
                filterGroups: [],
                filters: [
                  { key: ['entity_type'], values: ['uses'] },
                  { key: ['dynamicTo'], values: [nestedDynamicFrom] },
                ],
              },
            }],
          }],
        },
      },
    });
    expect(result.errors?.[0].message).toEqual(
      'Criterion 1 uses a condition more than one step away from the related entity (dynamicFrom inside dynamicTo): the PIR cannot keep it up to date. Use a condition on the related entity or on its own relationships.',
    );
    // nothing has been created
    const pirs = await queryAsAdmin({ query: LIST_QUERY, variables: { first: 10 } });
    expect(pirs.data?.pirs.edges.length).toEqual(2);
  });

  it('should pir loaded by internal id', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: pirInternalId1 } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pir).not.toBeNull();
    expect(queryResult.data?.pir.id).toEqual(pirInternalId1);
    expect(queryResult.data?.pir.pir_type).toEqual(PirType.ThreatCustom);
    expect(queryResult.data?.pir.pir_criteria.length).toEqual(2);
    expect(queryResult.data?.pir.pir_criteria[0].id).toEqual(pirCriteria1[0].id);
    expect(queryResult.data?.pir.pir_criteria[0].name).toEqual('Ransomware');
    expect(queryResult.data?.pir.pir_criteria[0].weight).toEqual(2);
    expect(queryResult.data?.pir.pir_criteria[1].name).toEqual('Targets finance');
    expect(JSON.parse(queryResult.data?.pir.pir_criteria[1].rules[0].filters).filters[0].key[0]).toEqual('toId');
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

  it('should flag an element and create a pir relationship', async () => {
    // fetch an element standard id
    const malware = await internalLoadById<BasicStoreEntity>(
      testContext,
      SYSTEM_USER,
      'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88',
      { type: ENTITY_TYPE_MALWARE },
    );
    flaggedElementId = malware.id;
    // flag the element
    const flagStartDatetime = now();
    const FLAG_QUERY = gql`
      mutation pirFlagElement($id: ID!, $input: PirFlagElementInput!) {
        pirFlagElement(id: $id, input: $input)
      }
    `;
    const relationshipId = 'relationship1';
    // the criterion "Ransomware" of the first Pir, weight 2 out of 3
    const explanations = [{
      criterion_id: pirCriteria1[0].id,
      dependencies: [{ element_id: relationshipId, author_id: relationshipAuthorId }],
    }];
    await queryAsAdmin({
      query: FLAG_QUERY,
      variables: { id: pirInternalId1, input: { sourceId: flaggedElementId, explanations } },
    });
    // Verify the in-pir relation has been created
    const queryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: pirInternalId1 },
    });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pirRelationships.edges.length).toEqual(1);
    expect(queryResult.data?.pirRelationships.edges[0].node.from.id).toEqual(flaggedElementId);
    expect(queryResult.data?.pirRelationships.edges[0].node.to.id).toEqual(pirInternalId1);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_score).toEqual(67);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_explanation.length).toEqual(1);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_explanation[0].dependencies[0].element_id).toEqual(relationshipId);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_explanation[0].dependencies[0].author_id).toEqual(relationshipAuthorId);
    // Verify the pir information has been updated at the entity level
    const malwareAfterFlag = await internalLoadById<BasicStoreEntity>(
      testContext,
      SYSTEM_USER,
      'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88',
      { type: ENTITY_TYPE_MALWARE },
    );
    expect(malwareAfterFlag.pir_information).toBeDefined();
    expect(malwareAfterFlag.pir_information!.length).toEqual(1);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId1).length).toEqual(1);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId1)[0].pir_score).toEqual(67);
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
    expect(malwareQueryResult.data?.malware.pirInformation.pir_score).toEqual(67);
    expect(malwareQueryResult.data?.malware.pirInformation.pir_explanation.length).toEqual(1);
    expect(malwareQueryResult.data?.malware.pirInformation.pir_explanation[0].criterion.id).toEqual(pirCriteria1[0].id);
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

  it('should update a pir relationship by adding a new explanation', async () => {
    const FLAG_QUERY = gql`
      mutation pirFlagElement($id: ID!, $input: PirFlagElementInput!) {
        pirFlagElement(id: $id, input: $input)
      }
    `;
    const relationshipId = 'relationship2';
    // the "Targets finance" criterion of each Pir, both on the same target
    await Promise.all([
      queryAsAdmin({
        query: FLAG_QUERY,
        variables: {
          id: pirInternalId1,
          input: {
            sourceId: flaggedElementId,
            explanations: [{ criterion_id: pirCriteria1[1].id, dependencies: [{ element_id: relationshipId }] }],
          },
        },
      }),
      queryAsAdmin({
        query: FLAG_QUERY,
        variables: {
          id: pirInternalId2,
          input: {
            sourceId: flaggedElementId,
            explanations: [{ criterion_id: pirCriteria2[0].id, dependencies: [{ element_id: relationshipId }] }],
          },
        },
      }),
    ]);
    // Verify the in-pir rel has been updated
    const queryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: pirInternalId1 },
    });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pirRelationships.edges.length).toEqual(1);
    expect(queryResult.data?.pirRelationships.edges[0].node.from.id).toEqual(flaggedElementId);
    expect(queryResult.data?.pirRelationships.edges[0].node.to.id).toEqual(pirInternalId1);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_score).toEqual(100);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_explanation.length).toEqual(2);
    // the explanation added by the second flag does not replace the first one
    const explainedCriterionIds = queryResult.data?.pirRelationships.edges[0].node.pir_explanation.map((e: { criterion: { id: string } }) => e.criterion.id);
    expect(explainedCriterionIds).toContain(pirCriteria1[0].id);
    expect(explainedCriterionIds).toContain(pirCriteria1[1].id);
    // Verify the pir information has been updated at the entity level for all the PIRs concerned
    const malwareAfterFlag = await internalLoadById<BasicStoreEntity>(
      testContext,
      SYSTEM_USER,
      'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88',
      { type: ENTITY_TYPE_MALWARE },
    );

    expect(malwareAfterFlag.pir_information).toBeDefined();
    expect(malwareAfterFlag.pir_information!.length).toEqual(2);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId1).length).toEqual(1);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId1)[0].pir_score).toEqual(100);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId2).length).toEqual(1);
    expect(malwareAfterFlag.pir_information!.filter((s) => s.pir_id === pirInternalId2)[0].pir_score).toEqual(50);
  });

  it('should not write anything when explanations already applied are sent again, in any order', async () => {
    const before = await readFlagDates(pirInternalId1);
    const ransomware = {
      criterion_id: pirCriteria1[0].id,
      dependencies: [{ element_id: 'relationship1', author_id: relationshipAuthorId }],
    };
    const finance = {
      criterion_id: pirCriteria1[1].id,
      dependencies: [{ element_id: 'relationship2' }],
    };
    // the first explanation alone, then both in the reverse order of the stored ones
    await queryAsAdmin({
      query: FLAG_ELEMENT_QUERY,
      variables: { id: pirInternalId1, input: { sourceId: flaggedElementId, explanations: [ransomware] } },
    });
    await queryAsAdmin({
      query: FLAG_ELEMENT_QUERY,
      variables: { id: pirInternalId1, input: { sourceId: flaggedElementId, explanations: [finance, ransomware] } },
    });
    expect(await readFlagDates(pirInternalId1)).toEqual(before);
  });

  it('should store the new author of a dependency sent again', async () => {
    const anotherAuthorId = pirInternalId2;
    await queryAsAdmin({
      query: FLAG_ELEMENT_QUERY,
      variables: {
        id: pirInternalId1,
        input: {
          sourceId: flaggedElementId,
          explanations: [{
            criterion_id: pirCriteria1[0].id,
            dependencies: [{ element_id: 'relationship1', author_id: anotherAuthorId }],
          }],
        },
      },
    });
    const ransomwareExplanation = (await readFlagExplanations(pirInternalId1))
      .find((explanation) => explanation.criterion.id === pirCriteria1[0].id);
    expect(ransomwareExplanation?.dependencies).toEqual([{ element_id: 'relationship1', author_id: anotherAuthorId }]);
  });

  it('should update a pir relationship by removing an explanation', async () => {
    const UNFLAG_QUERY = gql`
      mutation pirUnflagElement($id: ID!, $input: PirUnflagElementInput!) {
        pirUnflagElement(id: $id, input: $input)
      }
    `;
    // the "Targets finance" criterion of the first Pir
    await queryAsAdmin({
      query: UNFLAG_QUERY,
      variables: { id: pirInternalId1, input: { sourceId: flaggedElementId, criterionIds: [pirCriteria1[1].id] } },
    });
    // Verify the in-pir rel has been updated
    const queryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: pirInternalId1 },
    });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pirRelationships.edges.length).toEqual(1);
    expect(queryResult.data?.pirRelationships.edges[0].node.from.id).toEqual(flaggedElementId);
    expect(queryResult.data?.pirRelationships.edges[0].node.to.id).toEqual(pirInternalId1);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_score).toEqual(67);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_explanation.length).toEqual(1);
    expect(queryResult.data?.pirRelationships.edges[0].node.pir_explanation[0].criterion.id).toEqual(pirCriteria1[0].id);
    // the score is updated at the entity level too
    const malwareAfterUnflag = await internalLoadById<BasicStoreEntity>(
      testContext,
      SYSTEM_USER,
      'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88',
      { type: ENTITY_TYPE_MALWARE },
    );
    expect(malwareAfterUnflag.pir_information!.filter((s) => s.pir_id === pirInternalId1)[0].pir_score).toEqual(67);
  });

  it('should not write anything when unflagging a criterion the source is not flagged for', async () => {
    const before = await readFlagDates(pirInternalId1);
    const { lastEventId } = await fetchStreamInfo();
    // the element is flagged for the "ransomware" criterion only, not for "Targets finance" any more
    await queryAsAdmin({
      query: gql`
        mutation pirUnflagElement($id: ID!, $input: PirUnflagElementInput!) {
          pirUnflagElement(id: $id, input: $input)
        }
      `,
      variables: { id: pirInternalId1, input: { sourceId: flaggedElementId, criterionIds: [pirCriteria1[1].id] } },
    });
    expect(await readFlagDates(pirInternalId1)).toEqual(before);
    expect((await readFlagExplanations(pirInternalId1)).map((explanation) => explanation.criterion.id)).toEqual([pirCriteria1[0].id]);
    expect((await fetchStreamInfo()).lastEventId).toEqual(lastEventId);
  });

  it('should unflag an element', async () => {
    const UNFLAG_QUERY = gql`
      mutation pirUnflagElement($id: ID!, $input: PirUnflagElementInput!) {
        pirUnflagElement(id: $id, input: $input)
      }
    `;
    // the last criterion explained: nothing is left
    await queryAsAdmin({
      query: UNFLAG_QUERY,
      variables: { id: pirInternalId1, input: { sourceId: flaggedElementId, criterionIds: [pirCriteria1[0].id] } },
    });
    // Verify the in-pir rel has been deleted
    const queryResult = await queryAsAdmin({
      query: LIST_RELS_QUERY,
      variables: { pirId: pirInternalId1 },
    });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.pirRelationships.edges.length).toEqual(0);
    // the score of the entity for this pir is back to 0
    const malwareAfterUnflag = await internalLoadById<BasicStoreEntity>(
      testContext,
      SYSTEM_USER,
      'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88',
      { type: ENTITY_TYPE_MALWARE },
    );
    expect(malwareAfterUnflag.pir_information?.filter((s) => s.pir_id === pirInternalId1) ?? []).toEqual([]);
  });

  it('should not flag an element for a criterion the pir does not have', async () => {
    await queryAsAdmin({
      query: FLAG_ELEMENT_QUERY,
      variables: {
        id: pirInternalId1,
        input: {
          sourceId: flaggedElementId,
          explanations: [{ criterion_id: 'not-a-criterion', dependencies: [{ element_id: 'relationship1' }] }],
        },
      },
    });
    expect(await readFlagExplanations(pirInternalId1)).toEqual([]);
    const malware = await internalLoadById<BasicStoreEntity>(testContext, SYSTEM_USER, flaggedElementId);
    expect(malware.pir_information?.filter((s) => s.pir_id === pirInternalId1) ?? []).toEqual([]);
  });

  it('should keep only the explanations of the criteria the pir has', async () => {
    await queryAsAdmin({
      query: FLAG_ELEMENT_QUERY,
      variables: {
        id: pirInternalId1,
        input: {
          sourceId: flaggedElementId,
          explanations: [
            { criterion_id: 'not-a-criterion', dependencies: [{ element_id: 'relationship1' }] },
            { criterion_id: pirCriteria1[0].id, dependencies: [{ element_id: 'relationship1' }] },
          ],
        },
      },
    });
    const explanations = await readFlagExplanations(pirInternalId1);
    expect(explanations.map((explanation) => explanation.criterion.id)).toEqual([pirCriteria1[0].id]);
    const malware = await internalLoadById<BasicStoreEntity>(testContext, SYSTEM_USER, flaggedElementId);
    expect(malware.pir_information?.find((s) => s.pir_id === pirInternalId1)?.pir_score).toEqual(67);
    // back to the element not flagged, for the next tests
    await queryAsAdmin({
      query: gql`
        mutation pirUnflagElement($id: ID!, $input: PirUnflagElementInput!) {
          pirUnflagElement(id: $id, input: $input)
        }
      `,
      variables: { id: pirInternalId1, input: { sourceId: flaggedElementId, criterionIds: [pirCriteria1[0].id] } },
    });
  });

  describe('messages queued by the previous version', () => {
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
    const legacyFilters = {
      mode: 'and',
      filters: [
        { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
        { key: ['toId'], values: ['d17360d5-0b58-4a21-bebc-84aa5a3f32b4'], operator: 'eq', mode: 'or' },
      ],
      filterGroups: [],
    };
    let legacyPirId = '';
    let legacyCriterionId = '';

    /**
     * List the in-pir relationships of the legacy pir.
     *
     * @returns The relationships of the pir.
     */
    const listLegacyRels = async () => {
      const result = await queryAsAdmin({ query: LIST_RELS_QUERY, variables: { pirId: legacyPirId } });
      return result.data?.pirRelationships.edges.map((edge: { node: any }) => edge.node) ?? [];
    };

    /**
     * Send a flag message shaped like the ones of the previous version.
     *
     * @param relationshipId The id of the relationship that matched.
     * @param filters The filters of the matching criterion.
     * @returns The query result.
     */
    const legacyFlag = (relationshipId: string, filters: unknown) => queryAsAdmin({
      query: FLAG_QUERY,
      variables: {
        id: legacyPirId,
        input: {
          relationshipId,
          sourceId: flaggedElementId,
          matchingCriteria: [{ weight: 1, filters }],
          relationshipAuthorId,
        },
      },
    });

    it('should create the pir used by the legacy messages', async () => {
      const result = await queryAsAdmin({
        query: gql`
          mutation PirAdd($input: PirAddInput!) {
            pirAdd(input: $input) {
              id
              pir_criteria {
                id
              }
            }
          }
        `,
        variables: {
          input: {
            name: 'MyLegacyPir',
            pir_type: PirType.ThreatCustom,
            pir_rescan_days: 0,
            pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [] },
            pir_criteria: [{
              name: 'Targets finance',
              weight: 1,
              entity_types_to_flag: ['Malware'],
              mode: FilterMode.And,
              rules: [{
                kind: PirRuleKind.Relationship,
                relationship_side: PirRelationshipSide.From,
                filters: legacyFilters,
              }],
            }],
          },
        },
      });
      expect(result.errors).toBeUndefined();
      legacyPirId = result.data?.pirAdd.id;
      legacyCriterionId = result.data?.pirAdd.pir_criteria[0].id;
      resetCacheForEntity(ENTITY_TYPE_PIR);
    });

    it('should add the dependency to the explanation of the matching criterion', async () => {
      await legacyFlag('legacy-relationship-1', legacyFilters);
      const rels = await listLegacyRels();
      expect(rels.length).toEqual(1);
      expect(rels[0].pir_score).toEqual(100);
      expect(rels[0].pir_explanation.length).toEqual(1);
      expect(rels[0].pir_explanation[0].criterion.id).toEqual(legacyCriterionId);
      expect(rels[0].pir_explanation[0].dependencies).toEqual([
        { element_id: 'legacy-relationship-1', author_id: relationshipAuthorId },
      ]);
    });

    it('should add a second dependency to the same explanation', async () => {
      await legacyFlag('legacy-relationship-2', legacyFilters);
      const rels = await listLegacyRels();
      expect(rels.length).toEqual(1);
      expect(rels[0].pir_explanation.length).toEqual(1);
      expect(rels[0].pir_explanation[0].dependencies.map((d: { element_id: string }) => d.element_id).sort())
        .toEqual(['legacy-relationship-1', 'legacy-relationship-2']);
      // the same message received twice does not duplicate the dependency
      await legacyFlag('legacy-relationship-2', legacyFilters);
      const relsAfterRepeat = await listLegacyRels();
      expect(relsAfterRepeat[0].pir_explanation[0].dependencies.length).toEqual(2);
    });

    it('should return the pir id and write nothing when no criterion matches', async () => {
      const unmatchable = {
        ...legacyFilters,
        filters: [{ key: ['entity_type'], values: ['uses'], operator: 'eq', mode: 'or' }],
      };
      const result = await legacyFlag('legacy-relationship-3', unmatchable);
      expect(result.errors).toBeUndefined();
      expect(result.data?.pirFlagElement).toEqual(legacyPirId);
      const rels = await listLegacyRels();
      expect(rels[0].pir_explanation[0].dependencies.map((d: { element_id: string }) => d.element_id))
        .not.toContain('legacy-relationship-3');
    });

    it('should not write anything when the message changes nothing', async () => {
      const before = await readFlagDates(legacyPirId);
      // an unflag naming a relationship that is not a dependency
      await queryAsAdmin({
        query: UNFLAG_QUERY,
        variables: { id: legacyPirId, input: { relationshipId: 'legacy-relationship-unknown', sourceId: flaggedElementId } },
      });
      // an unflag naming a criterion that is not explained
      await queryAsAdmin({
        query: UNFLAG_QUERY,
        variables: { id: legacyPirId, input: { criterionIds: ['unknown-criterion'], sourceId: flaggedElementId } },
      });
      // a flag already applied
      await legacyFlag('legacy-relationship-2', legacyFilters);
      expect(await readFlagDates(legacyPirId)).toEqual(before);
    });

    it('should remove only the dependency of the unflagged relationship', async () => {
      await queryAsAdmin({
        query: UNFLAG_QUERY,
        variables: { id: legacyPirId, input: { relationshipId: 'legacy-relationship-1', sourceId: flaggedElementId } },
      });
      const rels = await listLegacyRels();
      expect(rels.length).toEqual(1);
      expect(rels[0].pir_explanation[0].dependencies.map((d: { element_id: string }) => d.element_id))
        .toEqual(['legacy-relationship-2']);
    });

    it('should delete the in-pir relationship when the last dependency is removed', async () => {
      await queryAsAdmin({
        query: UNFLAG_QUERY,
        variables: { id: legacyPirId, input: { relationshipId: 'legacy-relationship-2', sourceId: flaggedElementId } },
      });
      expect(await listLegacyRels()).toEqual([]);
    });

    it('should refuse inputs with neither shape', async () => {
      const flagResult = await queryAsAdmin({
        query: FLAG_QUERY,
        variables: { id: legacyPirId, input: { sourceId: flaggedElementId } },
      });
      expect(flagResult.errors?.[0].message).toEqual('PIR flag input must have explanations');
      const unflagResult = await queryAsAdmin({
        query: UNFLAG_QUERY,
        variables: { id: legacyPirId, input: { sourceId: flaggedElementId } },
      });
      expect(unflagResult.errors?.[0].message).toEqual('PIR unflag input must have criterionIds');
    });

    it('should delete the pir used by the legacy messages', async () => {
      await queryAsAdmin({
        query: gql`
          mutation pirDelete($id: ID!) {
            pirDelete(id: $id)
          }
        `,
        variables: { id: legacyPirId },
      });
    });
  });

  describe('pir analyses', () => {
    const PIR_DELETE_QUERY = gql`
      mutation pirDelete($id: ID!) {
        pirDelete(id: $id)
      }
    `;
    const PIR_FLAG_QUERY = gql`
      mutation pirFlagElement($id: ID!, $input: PirFlagElementInput!) {
        pirFlagElement(id: $id, input: $input)
      }
    `;

    /**
     * Create a malware.
     *
     * @param name The name of the malware.
     * @returns The id of the malware.
     */
    const addMalware = async (name: string): Promise<string> => {
      const result = await queryAsAdmin({
        query: ADD_MALWARE_QUERY,
        variables: { input: { name } },
      });
      return result.data?.malwareAdd.id;
    };

    /**
     * Create a report containing the given entities.
     *
     * @param name The name of the report.
     * @param objects The ids of the entities the report contains.
     * @returns The id of the report.
     */
    const addReport = async (name: string, objects: string[]): Promise<string> => {
      const result = await queryAsAdmin({
        query: ADD_REPORT_QUERY,
        variables: {
          input: {
            name,
            published: '2026-01-01T00:00:00.000Z',
            report_types: ['threat-report'],
            objects,
          },
        },
      });
      return result.data?.reportAdd.id;
    };

    /**
     * Create a PIR whose only criterion is an entity rule on the given filters.
     *
     * @param name The name of the PIR.
     * @param filters The filters of the rule.
     * @returns The id of the PIR and the id of its criterion.
     */
    const addPirWithRule = async (name: string, filters: object) => {
      const result = await queryAsAdmin({
        query: gql`
          mutation PirAdd($input: PirAddInput!) {
            pirAdd(input: $input) {
              id
              pir_criteria {
                id
              }
            }
          }
        `,
        variables: {
          input: {
            name,
            pir_type: PirType.ThreatCustom,
            pir_rescan_days: 0,
            pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [] },
            pir_criteria: [{
              name: `${name} criterion`,
              weight: 1,
              entity_types_to_flag: ['Malware'],
              mode: FilterMode.And,
              rules: [{ kind: PirRuleKind.Entity, filters }],
            }],
          },
        },
      });
      expect(result.errors).toBeUndefined();
      resetCacheForEntity(ENTITY_TYPE_PIR);
      return {
        pirId: result.data?.pirAdd.id as string,
        criterionId: result.data?.pirAdd.pir_criteria[0].id as string,
      };
    };

    /**
     * List the ids of the containers of a PIR.
     *
     * @param pirId The id of the PIR.
     * @returns The ids of its containers.
     */
    const listContainerIds = async (pirId: string): Promise<string[]> => {
      const result = await queryAsAdmin({
        query: PIR_CONTAINERS_QUERY,
        variables: { id: pirId },
      });
      expect(result.errors).toBeUndefined();
      return result.data?.pir.pirContainers.edges.map((edge: { node: { id: string } }) => edge.node.id);
    };

    it('lists the report containing an entity referenced through regardingOf', async () => {
      const referencedId = await addMalware('PIR analyses referenced malware');
      const reportId = await addReport('PIR analyses referencing report', [referencedId]);
      const otherReportId = await addReport('PIR analyses unrelated report', []);
      const { pirId } = await addPirWithRule('PIR analyses regardingOf pir', {
        mode: FilterMode.And,
        filterGroups: [],
        filters: [{
          key: ['regardingOf'],
          values: [
            { key: 'relationship_type', values: ['uses'] },
            { key: 'id', values: [referencedId] },
          ],
          operator: FilterOperator.Eq,
          mode: FilterMode.Or,
        }],
      });
      try {
        const containerIds = await listContainerIds(pirId);
        expect(containerIds).toContain(reportId);
        expect(containerIds).not.toContain(otherReportId);
      } finally {
        await queryAsAdmin({ query: PIR_DELETE_QUERY, variables: { id: pirId } });
        await queryAsAdmin({ query: DELETE_REPORT_QUERY, variables: { id: reportId } });
        await queryAsAdmin({ query: DELETE_REPORT_QUERY, variables: { id: otherReportId } });
        await queryAsAdmin({ query: DELETE_MALWARE_QUERY, variables: { id: referencedId } });
      }
    });

    it('lists the report containing a flagged entity', async () => {
      const flaggedId = await addMalware('PIR analyses flagged malware');
      const reportId = await addReport('PIR analyses flagged report', [flaggedId]);
      const otherReportId = await addReport('PIR analyses other flagged report', []);
      const {
        pirId,
        criterionId,
      } = await addPirWithRule('PIR analyses flagged pir', {
        mode: FilterMode.And,
        filterGroups: [],
        filters: [{ key: ['entity_type'], values: ['Malware'], operator: FilterOperator.Eq, mode: FilterMode.Or }],
      });
      try {
        expect(await listContainerIds(pirId)).not.toContain(reportId);
        const flag = await queryAsAdmin({
          query: PIR_FLAG_QUERY,
          variables: {
            id: pirId,
            input: {
              sourceId: flaggedId,
              explanations: [{ criterion_id: criterionId, dependencies: [{ element_id: 'analyses-dependency' }] }],
            },
          },
        });
        expect(flag.errors).toBeUndefined();
        const containerIds = await listContainerIds(pirId);
        expect(containerIds).toContain(reportId);
        expect(containerIds).not.toContain(otherReportId);
      } finally {
        await queryAsAdmin({ query: PIR_DELETE_QUERY, variables: { id: pirId } });
        await queryAsAdmin({ query: DELETE_REPORT_QUERY, variables: { id: reportId } });
        await queryAsAdmin({ query: DELETE_REPORT_QUERY, variables: { id: otherReportId } });
        await queryAsAdmin({ query: DELETE_MALWARE_QUERY, variables: { id: flaggedId } });
      }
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
